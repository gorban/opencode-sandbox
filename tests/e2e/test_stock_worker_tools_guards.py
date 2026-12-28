"""Inert guards for the offline worker-tools proof fixtures."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from copy import deepcopy
from datetime import date
import errno
import hashlib
from http.client import HTTPConnection
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import textwrap
from threading import Event, Thread
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, call, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]

from oc_openai.session_broker import SessionBroker, SessionPolicy
from oc_openai.session_protocol import ReasoningVault, SessionStreamProjector, StreamAborted, encode_chunk
from oc_providers.catalog import plan_interactive_launch
from oc_providers.config import LaunchDefaults, ProviderConfig
from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ReadinessState
import stock_worker_tools_capture as capture_fixture
import stock_worker_tools_guest as guest_fixture
import stock_worker_tools_history as history_fixture
import stock_worker_tools_projection as projection_fixture
from stock_worker_tools_capture import AUTHORITY, Observer, Terminal, WireHandler, await_idle, capture, verify_scope
from stock_worker_tools_history import CaptureDate, digest, stock_history, upstream_body
from stock_worker_tools_stream import project_stream, scripted_response
from stock_worker_tools_turns import HANDOFF_END, FixtureTurns, PinnedLedger
from stock_worker_tools_guest import (
    HOLD_READER, TCP_CONNECT, WIRE, broker_exchange, confirm_foreground, reap_held_child, run_cleanup,
    verify_direct_broker, verify_loopback_listener, verify_outside_candidates, verify_relay_mcs,
)
from stock_worker_tools_host import firewall_shape
from stock_worker_tools_projection import capsule, describe_source, project_sources
from stock_worker_tools_protocol import (
    LABEL, MODEL, PROMPT, PROVIDER, REFUSED_FILE, TITLE, TITLE_PROMPT, TOOL_NAMES, FixtureMismatch, ToolScript, call_id,
    expected_result, refused_events, response_events,
)

from oc_providers.launch_limits import LaunchBudgetCoordinator as _L1BudgetCoordinator
def _l1_test_budget(scoped_id: str = 'openai--test', display_name: str = 'openai/test'):
    return _L1BudgetCoordinator().budget_for(scoped_id, display_name)


class SealedGuestInventoryTests(unittest.TestCase):
    def setUp(self):
        self.sealed = {"containers": ["devbox"], "images": ["base"], "networks": ["podman"],
                       "secrets": [], "pods": [], "volumes": []}
        self.warm = {**self.sealed, "containers": ["browser", "devbox", "infra"], "pods": ["support"],
                     "volumes": ["oc-chrome", "oc-openai-home"]}
        self.seeded = {**self.warm, "volumes": ["oc-chrome", "oc-home", "oc-openai-home"]}
        self.current = self.sealed
        self.phases = []
        self.marker_checks = 0
        self.drift = ""

    def launch(self, state, case, verify_active=None, *, verify_inventory):
        self.phases.append(case)
        if case == "tools" or (case == "decline" and self.drift == "decline"):
            self.current = self.warm
        if case == "hosted" and self.drift == "warm":
            self.current = self.sealed
        verify_inventory()
        if case == "held" and self.drift == "final":
            self.current = self.sealed

    def inventory(self, podman, uid):
        return self.current

    def inspect_support(self, *args):
        if args == ("volume", "create", "--label", "oc.sandbox=1", "--label", "oc.instance=shared", "oc-home"):
            self.phases.append("volume-create")
            self.current = self.seeded
            return SimpleNamespace(stdout=b"oc-home\n")
        self.assertEqual(args, ("pod", "inspect", "support"))
        self.phases.append("support")
        result = {"Name": "oc", "InfraContainerID": "infra", "Containers": [
            {"Id": "infra"}, {"Id": "browser", "Name": "oc-chromium"},
        ]}
        return SimpleNamespace(stdout=json.dumps(result))

    def seed_marker(self):
        self.phases.append("seed")
        return "marker"

    def verify_marker(self, identity):
        self.assertEqual(identity, "marker")
        self.marker_checks += 1
        if (self.drift, self.marker_checks) in {("marker", 2), ("final-marker", 11)}:
            raise FixtureMismatch("The synthetic legacy marker changed")

    def run_guest(self):
        output = StringIO()
        state = SimpleNamespace(uid=os.getuid(), source_sha256="source", projection_sha256="projection")
        with (patch.object(sys, "argv", ["fixture"]), patch.object(sys, "stdout", output),
              patch.object(guest_fixture, "capsule", return_value=state),
              patch.object(guest_fixture, "verify", return_value={"inventory": self.sealed}),
              patch.object(guest_fixture, "bootstrap"), patch.object(guest_fixture, "launch", self.launch),
              patch.object(guest_fixture, "inventory", self.inventory),
              patch.object(guest_fixture, "podman", self.inspect_support),
              patch.object(guest_fixture, "seed_legacy_marker", self.seed_marker),
              patch.object(guest_fixture, "verify_legacy_marker", self.verify_marker, create=True)):
            guest_fixture.main()
        return json.loads(output.getvalue())

    def test_sealed_guest_decline_precedes_warm_setup_and_final_report(self):
        result = self.run_guest()
        self.assertEqual(self.phases, ["decline", "tools", "support", "support", "volume-create", "seed",
                                      "hosted", "undeclared", "vault", "vault", "held"])
        self.assertEqual(self.marker_checks, 11)
        self.assertEqual(result["decline_inventory"], self.sealed)
        self.assertEqual(result["inventory"], self.seeded)

    def test_sealed_guest_decline_rejects_support_creation_before_tools(self):
        self.drift = "decline"
        with self.assertRaisesRegex(FixtureMismatch, "sealed inventory changed"):
            self.run_guest()
        self.assertEqual(self.phases, ["decline"])

    def test_sealed_guest_warm_inventory_and_marker_drift_stop_success(self):
        for drift, message in (("warm", "resource survived"), ("marker", "legacy marker changed"),
                               ("final", "resource survived"), ("final-marker", "legacy marker changed")):
            with self.subTest(drift=drift):
                self.current = self.sealed
                self.phases.clear()
                self.marker_checks = 0
                self.drift = drift
                with self.assertRaisesRegex(FixtureMismatch, message):
                    self.run_guest()
                self.assertEqual(self.phases[-1], "held" if drift.startswith("final") else "hosted")


class SealedGuestLegacyMarkerTests(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        home = Path(scratch).resolve()
        host_anchors = {(info.st_dev, info.st_ino) for info in (path.stat() for path in home.parents)}
        self.real_fstat = os.fstat
        self.walked = set()

        def synthetic_anchors(fd):
            info = self.real_fstat(fd)
            if (info.st_dev, info.st_ino) in host_anchors:
                return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino,
                                       st_uid=0, st_mode=info.st_mode & ~0o022)
            self.walked.add((info.st_dev, info.st_ino))
            return info

        # Model the sealed guest's protected ancestors outside the owned fixture.
        # Directory traversal, ownership and file checks below this boundary use real metadata.
        self.enterContext(patch.object(guest_fixture.os, "fstat", side_effect=synthetic_anchors))
        self.storage = home / ".local/share/containers/storage"
        self.mountpoint = self.storage / "volumes/oc-home/_data"
        current = home
        for part in self.mountpoint.relative_to(home).parts:
            current /= part
            current.mkdir(mode=0o700)
        self.marker = self.mountpoint / "legacy-credential-marker"
        self.enterContext(patch.object(guest_fixture, "TEST_HOME", home))
        self.enterContext(patch.object(guest_fixture, "podman", self.inspect_volume))

    def inspect_volume(self, *args):
        self.assertEqual(args, ("volume", "inspect", "oc-home"))
        return SimpleNamespace(stdout=json.dumps([{"Name": "oc-home", "Mountpoint": str(self.mountpoint)}]))

    def test_sealed_guest_legacy_marker_rejects_unsafe_ancestor(self):
        ancestor = self.mountpoint.parent
        outside = self.storage / "target"
        ancestor.rename(outside)
        ancestor.symlink_to(outside)
        with self.assertRaises(OSError):
            guest_fixture.seed_legacy_marker()
        self.assertFalse((outside / self.mountpoint.name / self.marker.name).exists())

    def test_sealed_guest_legacy_marker_rejects_writable_volume_or_parent(self):
        for directory in (self.mountpoint, self.mountpoint.parent):
            with self.subTest(directory=directory.name):
                self.walked.clear()
                directory.chmod(0o770)
                info = directory.stat()
                with self.assertRaisesRegex(FixtureMismatch, "unsafe directory"):
                    guest_fixture.seed_legacy_marker()
                self.assertIn((info.st_dev, info.st_ino), self.walked)
                self.assertFalse(self.marker.exists())
                directory.chmod(0o700)

    def test_sealed_guest_legacy_volume_refuses_a_real_writable_host_ancestor(self):
        public_tmp = Path("/tmp").resolve()
        if not public_tmp.stat().st_mode & 0o022:
            self.skipTest("The actual /tmp directory is protected")
        with (tempfile.TemporaryDirectory(dir=public_tmp) as scratch,
              patch.object(guest_fixture.os, "fstat", self.real_fstat)):
            directory = Path(scratch)
            with self.assertRaisesRegex(FixtureMismatch, "unsafe directory"):
                guest_fixture.open_legacy_volume(directory, os.getuid())

    def test_sealed_guest_legacy_marker_rejects_wrong_owner(self):
        target = self.mountpoint.stat()
        fstat = os.fstat
        rejected = []

        def wrong_owner(fd):
            info = fstat(fd)
            if (info.st_dev, info.st_ino) == (target.st_dev, target.st_ino):
                rejected.append(info.st_ino)
                return SimpleNamespace(st_uid=target.st_uid + 1, st_mode=info.st_mode)
            return info

        with patch.object(guest_fixture.os, "fstat", side_effect=wrong_owner):
            with self.assertRaisesRegex(FixtureMismatch, "unsafe directory"):
                guest_fixture.seed_legacy_marker()
        self.assertEqual(rejected, [target.st_ino])
        self.assertFalse(self.marker.exists())

    def test_sealed_guest_legacy_marker_rejects_changed_contents_and_mode(self):
        identity = guest_fixture.seed_legacy_marker()
        guest_fixture.verify_legacy_marker(identity)
        self.marker.chmod(0o644)
        with self.assertRaisesRegex(FixtureMismatch, "unsafe metadata"):
            guest_fixture.verify_legacy_marker(identity)
        self.marker.chmod(0o600)
        self.marker.write_text("different")
        with self.assertRaisesRegex(FixtureMismatch, "legacy marker changed"):
            guest_fixture.verify_legacy_marker(identity)

    def test_sealed_guest_legacy_marker_rejects_absence_and_replacement(self):
        identity = guest_fixture.seed_legacy_marker()
        self.marker.rename(self.marker.with_suffix(".original"))
        with self.assertRaises(FileNotFoundError):
            guest_fixture.verify_legacy_marker(identity)
        guest_fixture.seed_legacy_marker()
        with self.assertRaisesRegex(FixtureMismatch, "marker identity changed"):
            guest_fixture.verify_legacy_marker(identity)


class StockDateFenceTests(unittest.TestCase):
    day = date(2026, 10, 5)
    next_day = date(2026, 10, 6)

    def setUp(self):
        self.clock = MagicMock(return_value=self.day)
        self.capture_date = CaptureDate(self.clock)
        self.history = stock_history([{
            "type": "message", "role": "user", "content": [{"type": "input_text", "text": PROMPT}],
        }])

    def pinned_turns(self, scratch):
        ledger = PinnedLedger("date-exposure.sqlite", scratch)
        return FixtureTurns(scratch.root / ledger.name, AUTHORITY, ledger=ledger,
                            capture_date=self.capture_date), ledger

    def claimed_turn(self, scratch):
        turns, ledger = self.pinned_turns(scratch)
        broker, worker = socket.socketpair()
        self.addCleanup(broker.close)
        self.addCleanup(worker.close)
        broker.settimeout(2)
        worker.settimeout(2)
        upstream = MagicMock()
        request, _ = turns.dispatch(AUTHORITY, "ses_capture", self.history, upstream, worker=broker)
        events = response_events(0, {"patchText": "synthetic"})
        frames, usage = project_stream(scripted_response(events), ReasoningVault(), ("patch",), "resp_local_date")
        return turns, ledger, broker, worker, upstream, request, frames, usage

    def assert_retired(self, turns, upstream, *, writes):
        self.assertTrue(self.capture_date.retired)
        self.clock.side_effect = None
        self.clock.return_value = self.day
        self.clock.reset_mock()
        with self.assertRaisesRegex(FixtureMismatch, "Stale or expired"):
            turns.dispatch(AUTHORITY, "ses_capture", self.history, upstream)

        def publish_after_retirement():
            with turns.report_link():
                self.fail("Retired capture regained publication authority")

        self.assertRaisesRegex(FixtureMismatch, "already retired", publish_after_retirement)
        self.clock.assert_not_called()
        self.assertEqual(upstream.call_count, writes)

    def assert_receipt(self, scratch, turns, ledger, error, *, name="success.json"):
        observer = SimpleNamespace(turns=turns)
        self.assertTrue(capture_fixture.record_capture_failure(scratch, name, observer, True,
                                                              error, ledger, (None, None)))
        receipt = json.loads((scratch.root / "recovery.json").read_text())
        journal = (scratch.root / ledger.name).stat()
        self.assertIn({"device": journal.st_dev, "inode": journal.st_ino}, receipt["owned_ledger_identities"])
        self.assertFalse((scratch.root.parent / name).exists())

    def test_bad_date_and_changed_prompt_bytes_authorize_no_claim_or_send(self):
        prefix = "Measured preface\n"
        date_line = "Today's date: Mon Oct 05 2026"
        tail = "\nMeasured tail\n"
        original = prefix + date_line + tail
        reference = prefix + "Today's date: Sat Nov 28 2026" + tail
        tools = [{"type": "function", "name": name, "parameters": {"properties": properties}}
                 for name, properties in (("patch", {"patchText": {}}), ("read", {"path": {}}), ("shell", {}))]
        body = {"model": MODEL, "input": [{"type": "message", "role": "user",
                "content": [{"type": "input_text", "text": PROMPT}]}], "stream": True,
                "store": False, "prompt_cache_key": "ses_capture", "max_output_tokens": 16_384,
                "include": ["reasoning.encrypted_content"], "tools": tools}
        bad_prompts = (
            reference,
            original.replace("Mon Oct", "Tue Oct"),
            original.replace("Oct 05", "Oct 5"),
            original.replace("05 2026", "05 ２０２６"),
            original.replace(date_line, date_line + "\r"),
            prefix + date_line + "\n" + date_line + tail,
            prefix + date_line + "\nToday's date: invalid" + tail,
            original.replace("tail", "táil"),
            prefix + tail + date_line,
            prefix + tail,
        )
        with tempfile.TemporaryDirectory() as directory, patch.object(capture_fixture, "PORT", 0), \
                patch.multiple("stock_worker_tools_history", _CHAT_INSTRUCTIONS=hashlib.sha256(reference.encode()).hexdigest(),
                               _TOOL_DEFINITIONS={tool["name"]: digest(tool) for tool in tools}), \
                Observer("tools", Path(directory) / "exposure.sqlite", capture_date=self.capture_date) as observer:
            for instructions in bad_prompts:
                with self.subTest(instructions=instructions), self.assertRaisesRegex(FixtureMismatch, "inference envelope"):
                    candidate = {**body, "instructions": instructions}
                    observer.dispatch(candidate, upstream_body(SimpleNamespace(body=candidate)))
                self.assertEqual((observer.turns.records(), observer.upstream.writes), ([], 0))
            candidate = {**body, "instructions": original}
            observer.dispatch(candidate, upstream_body(SimpleNamespace(body=candidate)))
            self.assertEqual(observer.upstream.instructions, [original.encode("utf-8")])
            self.assertEqual((len(observer.turns.records()), observer.upstream.writes), (1, 1))

    def test_real_stock_config_matches_pinned_prompt_and_envelope_contract(self):
        config = capture_fixture.stock_config()
        self.assertEqual(config["model"], f"{PROVIDER}/{MODEL}")
        provider = config["providers"][PROVIDER]
        model = provider["models"][MODEL]
        settings = provider["settings"]
        expected_name = "GPT-6.2 Sol - harbor"
        # Stock OpenCode embeds model["name"] verbatim on line 43 of instructions ("- Name: ...").
        # If catalog formatting drifts from expected_name, _CHAT_INSTRUCTIONS must be re-pinned and re-captured.
        self.assertEqual(model["name"], expected_name)
        self.assertEqual(model["limit"]["output"], 16_384)
        self.assertIs(model["capabilities"]["tools"], True)
        self.assertIs(settings["store"], False)
        self.assertEqual(settings["include"], ["reasoning.encrypted_content"])
        self.assertEqual(
            history_fixture._CHAT_INSTRUCTIONS,
            "1bf0f0cc91bb7db9c7201e4d7b13d1ab71baa7add3042c847995133300aeeb48",
        )

    def test_single_digit_utc_dates_with_real_stock_config_name_stay_strictly_pinned(self):
        config = capture_fixture.stock_config()
        model_name = config["providers"][PROVIDER]["models"][MODEL]["name"]
        prefix = (
            "Measured preface\n"
            "# Your Model\n"
            f"- Name: {model_name}\n"
            f"- Provider ID: {PROVIDER}\n"
            f"- Model ID: {MODEL}\n"
        )
        tail = "\nMeasured tail\n"
        reference = prefix + "Today's date: Sat Nov 28 2026" + tail
        tools = [{"type": "function", "name": name, "parameters": {"properties": properties}}
                 for name, properties in (("patch", {"patchText": {}}), ("read", {"path": {}}), ("shell", {}))]
        body = {"model": MODEL, "input": [{"type": "message", "role": "user",
                "content": [{"type": "input_text", "text": PROMPT}]}], "stream": True,
                "store": False, "prompt_cache_key": "ses_capture", "max_output_tokens": 16_384,
                "include": ["reasoning.encrypted_content"], "tools": tools}
        cases = (
            (date(2026, 12, 4), "Today's date: Fri Dec 04 2026",
             ("Today's date: Fri Dec 4 2026", "Today's date: Fri Dec  4 2026", "Today's date: Thu Dec 04 2026")),
            (date(2027, 1, 1), "Today's date: Fri Jan 01 2027",
             ("Today's date: Fri Jan 1 2027", "Today's date: Fri Jan  1 2027", "Today's date: Thu Jan 01 2027")),
        )
        for day, expected_date_line, bad_date_lines in cases:
            capture_date = CaptureDate(lambda d=day: d)
            self.assertEqual(capture_date.clock_mode, "injected")
            self.assertEqual(capture_date.line, expected_date_line.encode("ascii"))
            original = prefix + expected_date_line + tail
            bad_prompts = (
                reference,
                *(prefix + bad + tail for bad in bad_date_lines),
                original.replace(f"- Name: {model_name}", f"- Name: {MODEL}"),
                original.replace(f"- Name: {model_name}", "- Name: GPT-6.2 Sol"),
            )
            with self.subTest(day=day.isoformat()), tempfile.TemporaryDirectory() as directory, \
                    patch.object(capture_fixture, "PORT", 0), \
                    patch.multiple("stock_worker_tools_history",
                                   _CHAT_INSTRUCTIONS=hashlib.sha256(reference.encode()).hexdigest(),
                                   _TOOL_DEFINITIONS={tool["name"]: digest(tool) for tool in tools}), \
                    Observer("tools", Path(directory) / "exposure.sqlite", capture_date=capture_date) as observer:
                for instructions in bad_prompts:
                    with self.subTest(instructions=instructions), \
                            self.assertRaisesRegex(FixtureMismatch, "inference envelope"):
                        candidate = {**body, "instructions": instructions}
                        observer.dispatch(candidate, upstream_body(SimpleNamespace(body=candidate)))
                    self.assertEqual((observer.turns.records(), observer.upstream.writes), ([], 0))
                candidate = {**body, "instructions": original}
                observer.dispatch(candidate, upstream_body(SimpleNamespace(body=candidate)))
                self.assertEqual(observer.upstream.instructions, [original.encode("utf-8")])
                self.assertEqual((len(observer.turns.records()), observer.upstream.writes), (1, 1))

    def test_initial_clock_failure_precedes_scratch_and_child_authority(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(capture_fixture, "Observer") as observe, \
                patch.object(capture_fixture, "Terminal") as terminal:
            root = Path(directory)
            self.clock.side_effect = OSError("clock failed")
            with self.assertRaisesRegex(FixtureMismatch, "Unable to read"):
                capture(("/unused-stock-fixture",), root / "success.json", "tools", date_clock=self.clock)
            self.assertEqual(list(root.iterdir()), [])
            observe.assert_not_called()
            terminal.assert_not_called()

    def test_clock_changes_after_claim_and_send_prerequisites(self):
        for gate in ("claim", "first send"):
            for failure in (False, True):
                with self.subTest(gate=gate, clock_failure=failure), tempfile.TemporaryDirectory() as directory, \
                        capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
                    self.capture_date = CaptureDate(self.clock)
                    turns, ledger = self.pinned_turns(scratch)
                    upstream = MagicMock()
                    owner, member = ((turns, "_verify_handoffs") if gate == "claim"
                                     else (scratch, "authorize_first_write"))
                    verify = getattr(owner, member)

                    def verify_then_change(*args, **kwargs):
                        verify(*args, **kwargs)
                        if failure:
                            self.clock.side_effect = OSError("clock failed")
                        else:
                            self.clock.return_value = self.next_day

                    with patch.object(owner, member, side_effect=verify_then_change), \
                            self.assertRaisesRegex(FixtureMismatch, "read|changed") as raised:
                        turns.dispatch(AUTHORITY, "ses_capture", self.history, upstream)
                    records, handoffs = turns.verified_evidence()
                    self.assertEqual((len(records), upstream.call_count), (int(gate == "first send"), 0))
                    self.assertEqual(handoffs, [])
                    if records:
                        self.assertEqual((records[0]["actual_input"], records[0]["actual_output"]), (None, None))
                    self.assert_retired(turns, upstream, writes=0)
                    self.assert_receipt(scratch, turns, ledger, raised.exception)

    def test_retirement_preserves_only_previously_authorized_pending_effects(self):
        for phase in ("before pending", "during pending publication"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory, \
                    capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
                self.capture_date = CaptureDate(self.clock)
                turns, ledger, _broker, worker, upstream, request, frames, usage = self.claimed_turn(scratch)
                owner, member = ((turns, "_verify_handoffs") if phase == "before pending" else (ledger, "publish"))
                verify = getattr(owner, member)

                def verify_then_roll(*args, **kwargs):
                    verify(*args, **kwargs)
                    self.clock.return_value = self.next_day

                with patch.object(owner, member, side_effect=verify_then_roll):
                    if phase == "before pending":
                        with self.assertRaisesRegex(FixtureMismatch, "UTC day changed") as raised:
                            turns.settle_handoff(AUTHORITY, request, frames=frames, usage=usage)
                    else:
                        pending = turns.settle_handoff(AUTHORITY, request, frames=frames, usage=usage)
                        with self.assertRaisesRegex(FixtureMismatch, "UTC day changed") as raised:
                            turns.deliver_handoff(AUTHORITY, request, pending, headers=b"headers\r\n\r\n")
                records, handoffs = turns.verified_evidence()
                observed = (records[0]["actual_input"], records[0]["actual_output"])
                settled = phase == "during pending publication"
                self.assertEqual(observed, usage[:2] if settled else (None, None))
                self.assertEqual([row[-1] for row in handoffs], ["pending"] if settled else [])
                worker.setblocking(False)
                with self.assertRaises(BlockingIOError):
                    worker.recv(1)
                self.assert_retired(turns, upstream, writes=1)
                self.assert_receipt(scratch, turns, ledger, raised.exception)

    def test_each_bounded_write_and_submission_follow_the_last_valid_sample(self):
        headers = b"headers\r\n\r\n"
        for phase in ("headers", "first chunk", "terminator", "submitted publication", "submitted readback"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory, \
                    capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
                self.capture_date = CaptureDate(self.clock)
                turns, ledger, broker, worker, upstream, request, frames, usage = self.claimed_turn(scratch)
                pending = turns.settle_handoff(AUTHORITY, request, frames=frames, usage=usage)
                first_chunk = encode_chunk(frames[0])
                full_wire = headers + b"".join(map(encode_chunk, frames)) + HANDOFF_END
                submitted = False
                publish, submit = ledger.publish, turns._submit_handoff
                verify_send, send = scratch.authorize_first_write, socket.socket.sendall

                def witness_write(peer, payload):
                    send(peer, payload)
                    if peer is broker and payload == {"headers": headers, "first chunk": first_chunk,
                                                       "terminator": HANDOFF_END}.get(phase):
                        self.clock.return_value = self.next_day

                def publish_then_roll(*args, **kwargs):
                    publish(*args, **kwargs)
                    if phase == "submitted publication":
                        self.clock.return_value = self.next_day

                def witness_submit(*args):
                    nonlocal submitted
                    submit(*args)
                    submitted = True

                def readback_then_roll(**kwargs):
                    verify_send(**kwargs)
                    if submitted and phase == "submitted readback":
                        self.clock.return_value = self.next_day

                with patch.object(socket.socket, "sendall", witness_write), \
                        patch.object(ledger, "publish", side_effect=publish_then_roll), \
                        patch.object(turns, "_submit_handoff", side_effect=witness_submit), \
                        patch.object(scratch, "authorize_first_write", side_effect=readback_then_roll), \
                        self.assertRaisesRegex(FixtureMismatch, "UTC day changed"):
                    turns.deliver_handoff(AUTHORITY, request, pending, headers=headers)
                expected = {"headers": headers, "first chunk": headers + first_chunk}.get(phase, full_wire)
                with worker.makefile("rb") as received:
                    self.assertEqual(received.read(len(expected)), expected)
                worker.setblocking(False)
                with self.assertRaises(BlockingIOError):
                    worker.recv(1)
                _, handoffs = turns.verified_evidence()
                self.assertEqual([row[-1] for row in handoffs], ["submitted" if phase.startswith("submitted") else "pending"])
                self.assert_retired(turns, upstream, writes=1)

    def test_terminator_race_cannot_open_a_continuation_across_midnight(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, _ledger, broker, worker, upstream, request, frames, usage = self.claimed_turn(scratch)
            pending = turns.settle_handoff(AUTHORITY, request, frames=frames, usage=usage)
            wire = b"".join(map(encode_chunk, frames)) + HANDOFF_END
            continuation = stock_history([{
                "type": "message", "role": "user", "content": [{"type": "input_text", "text": PROMPT}],
            }, {
                "type": "function_call", "id": "fc_local_1", "call_id": call_id(0),
                "name": "patch", "arguments": '{"patchText":"synthetic"}',
            }, {
                "type": "function_call_output", "call_id": call_id(0), "output": "synthetic result",
            }])
            attempting = Event()
            send = socket.socket.sendall

            def roll_during_terminator(peer, payload):
                send(peer, payload)
                if peer is broker and payload == HANDOFF_END:
                    self.assertTrue(attempting.wait(2))
                    self.clock.return_value = self.next_day

            def dispatch_from_worker():
                with worker.makefile("rb") as received:
                    self.assertEqual(received.read(len(wire)), wire)
                attempting.set()
                return turns.dispatch(AUTHORITY, "ses_capture", continuation, upstream)

            with patch.object(socket.socket, "sendall", roll_during_terminator), ThreadPoolExecutor() as pool:
                result = pool.submit(dispatch_from_worker)
                with self.assertRaisesRegex(FixtureMismatch, "UTC day changed"):
                    turns.deliver_handoff(AUTHORITY, request, pending)
                with self.assertRaisesRegex(FixtureMismatch, "Stale or expired"):
                    result.result(timeout=2)
            records, handoffs = turns.verified_evidence()
            self.assertEqual(len(records), 1)
            self.assertEqual([row[-1] for row in handoffs], ["pending"])
            self.assert_retired(turns, upstream, writes=1)

    def test_title_writes_check_the_same_sticky_date_latch(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, _ledger = self.pinned_turns(scratch)
            peer = MagicMock()
            turns.send_local(peer, b"title headers")
            self.clock.side_effect = OSError("clock failed")
            with self.assertRaisesRegex(FixtureMismatch, "Unable to read"):
                turns.send_local(peer, b"title frame")
            self.assert_retired(turns, MagicMock(), writes=0)
            with self.assertRaisesRegex(FixtureMismatch, "already retired"):
                turns.send_local(peer, HANDOFF_END)
            peer.sendall.assert_called_once_with(b"title headers")
            self.assertEqual(turns.verified_evidence(), ([], []))

    def test_report_clock_gate_runs_after_staging_and_journal_verification(self):
        for phase in ("staging", "journal verification"):
            for failure in (False, True):
                with self.subTest(phase=phase, clock_failure=failure), tempfile.TemporaryDirectory() as directory, \
                        capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
                    self.capture_date = CaptureDate(self.clock)
                    turns, ledger = self.pinned_turns(scratch)
                    owner, member = ((capture_fixture, "write_capture_evidence") if phase == "staging"
                                     else (ledger, "verify_published"))
                    action = getattr(owner, member)
                    calls = 0

                    def act_then_change(*args, **kwargs):
                        nonlocal calls
                        result = action(*args, **kwargs)
                        calls += 1
                        if calls == (1 if phase == "staging" else 2):
                            if failure:
                                self.clock.side_effect = OSError("clock failed")
                            else:
                                self.clock.return_value = self.next_day
                        return result

                    with patch.object(owner, member, side_effect=act_then_change), \
                            self.assertRaisesRegex(FixtureMismatch, "read|changed") as raised:
                        capture_fixture.write_verified_capture_evidence(scratch, ledger, "success.json", {}, turns=turns)
                    self.assertEqual(turns.verified_evidence(), ([], []))
                    self.assert_retired(turns, MagicMock(), writes=0)
                    self.assert_receipt(scratch, turns, ledger, raised.exception)
                    self.assertEqual(list(Path(directory).iterdir()), [scratch.root])

    def test_rollover_during_final_link_or_sync_preserves_checked_publication(self):
        for sync_error in (False, True):
            with self.subTest(sync_error=sync_error), tempfile.TemporaryDirectory() as directory, \
                    capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
                self.capture_date = CaptureDate(self.clock)
                turns, ledger = self.pinned_turns(scratch)
                link, sync = os.link, os.fsync
                linked = False

                def link_after_rollover(*args, **kwargs):
                    nonlocal linked
                    if not sync_error:
                        self.clock.return_value = self.next_day
                    link(*args, **kwargs)
                    linked = True

                def sync_after_rollover(fd):
                    if linked and sync_error:
                        self.clock.return_value = self.next_day
                        raise OSError("uncertain directory sync")
                    sync(fd)

                expected = self.assertRaisesRegex(OSError, "uncertain directory sync") if sync_error else nullcontext()
                with patch.object(capture_fixture.os, "link", side_effect=link_after_rollover), \
                        patch.object(capture_fixture.os, "fsync", side_effect=sync_after_rollover), expected:
                    capture_fixture.write_verified_capture_evidence(scratch, ledger, "success.json", {}, turns=turns)
                self.assertEqual(scratch.evidence_commit, "uncertain" if sync_error else "durable")
                self.assertEqual(json.loads((Path(directory) / "success.json").read_text()), {})
                with self.assertRaisesRegex(FixtureMismatch, "UTC day changed"):
                    capture_fixture.write_verified_capture_evidence(scratch, ledger, "second.json", {}, turns=turns)
                self.assertFalse((Path(directory) / "second.json").exists())
                self.assert_retired(turns, MagicMock(), writes=0)


class CaptureGuardTests(unittest.TestCase):
    def test_refuses_non_loopback_namespace_before_workspace_access(self):
        with patch("stock_worker_tools_capture.socket.if_nameindex", return_value=[(1, "lo"), (2, "eth0")]):
            with self.assertRaisesRegex(FixtureMismatch, "loopback-only"):
                verify_scope()

    def test_exposure_parent_sync_failure_precedes_observer_and_terminal_start(self):
        primary = OSError("synthetic evidence-parent sync failed")
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "failure.json"
            with patch("stock_worker_tools_capture.os.fsync", side_effect=primary), \
                    patch("stock_worker_tools_capture.Observer") as observer, \
                    patch("stock_worker_tools_capture.Terminal") as terminal:
                with self.assertRaises(OSError) as raised:
                    capture(("/unused-stock-fixture",), evidence, "tools")
            self.assertIs(raised.exception, primary)
            observer.assert_not_called()
            terminal.assert_not_called()
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_failed_observer_bind_records_empty_exposure_and_removes_owned_scratch(self):
        with tempfile.TemporaryDirectory() as directory, closing(socket.socket()) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            root = Path(directory)
            evidence = root / "failure.json"
            with patch("stock_worker_tools_capture.PORT", listener.getsockname()[1]), \
                    patch("stock_worker_tools_capture.Terminal") as terminal, patch("sys.stderr", StringIO()):
                with self.assertRaises(OSError) as raised:
                    capture(("/unused-stock-fixture",), evidence, "tools")
            self.assertEqual(raised.exception.errno, errno.EADDRINUSE)
            terminal.assert_not_called()
            self.assertEqual(list(root.iterdir()), [evidence])
            self.assertEqual(json.loads(evidence.read_text()), {
                "phase": "failed", "exposure": {"status": "verified", "claims": []}, "requests": [],
            })

    def test_observer_socket_allocation_failure_cleans_empty_owned_scratch(self):
        primary = OSError(errno.EMFILE, "synthetic socket allocation failure")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "failure.json"
            with patch("stock_worker_tools_capture.socket.socket", side_effect=primary), \
                    patch("stock_worker_tools_capture.Terminal") as terminal:
                with self.assertRaises(OSError) as raised:
                    capture(("/unused-stock-fixture",), evidence, "tools")
            self.assertIs(raised.exception, primary)
            terminal.assert_not_called()
            self.assertEqual(list(root.iterdir()), [evidence])
            self.assertEqual(json.loads(evidence.read_text()),
                             {"phase": "failed", "exposure": {"status": "unavailable"}})

    def test_initial_publication_sync_uncertainty_retains_owned_ledger_and_receipt(self):
        primary = OSError("synthetic initial ledger directory sync failed")
        sync = os.fsync
        injected = False
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            identity = root.stat()
            evidence = root / "failure.json"

            def fail_initial_publication(fd):
                nonlocal injected
                info = os.fstat(fd)
                if not injected and stat.S_ISDIR(info.st_mode) and not os.path.samestat(info, identity):
                    injected = True
                    raise primary
                return sync(fd)

            with patch("stock_worker_tools_turns.os.fsync", side_effect=fail_initial_publication), \
                    patch("stock_worker_tools_capture.Terminal") as terminal:
                with self.assertRaises(OSError) as raised:
                    capture(("/unused-stock-fixture",), evidence, "tools")
            self.assertIs(raised.exception, primary)
            terminal.assert_not_called()
            (ledger,) = root.glob("*/synthetic-exposure.sqlite")
            receipt = json.loads((ledger.parent / "recovery.json").read_text())
            self.assertEqual(receipt["exposure_ledger"], ledger.name)
            self.assertEqual(receipt["terminal_scratch"], {"status": "unavailable"})
            self.assertTrue(any(str(ledger.parent) in note for note in primary.__notes__))
            with closing(sqlite3.connect(ledger)) as db:
                self.assertEqual(db.execute("SELECT sequence FROM exposure").fetchall(), [])
            self.assertEqual(json.loads(evidence.read_text()),
                             {"phase": "failed", "exposure": {"status": "unavailable"}})

    def capture_with_failed_send(self, destination, *, damage=None, after_commit=False,
                                 retain=False, terminal_error=None, exit_error=None):
        primary = RuntimeError("synthetic send dropped after durable claim")
        observed = {}
        history = stock_history([{"type": "message", "role": "user",
                                  "content": [{"type": "input_text", "text": PROMPT}]}])

        def fail_send(request):
            self.assertFalse(after_commit, "Ambiguous commit reached first write")
            observed["dispatch"] = request
            raise primary

        def start_terminal(term, *_args):
            observed["terminal_scratch"] = Path(term.command[4]).parent
            observed["terminal_client_command"] = getattr(term, "client_command", term.command)
            if retain:
                self.addCleanup(shutil.rmtree, observed["terminal_scratch"], ignore_errors=True)

        def run_terminal(*args, check=True, timeout=10):
            if args == ("kill-server",) and terminal_error is not None:
                if check or isinstance(terminal_error, subprocess.TimeoutExpired):
                    raise terminal_error

        def fail_after_claim(_predicate, _description, observer):
            observed["observer"] = observer
            claim = observer.turns._claim

            def claim_then_fail(request):
                claim(request)
                raise primary

            try:
                with patch.object(observer.turns, "_claim", side_effect=claim_then_fail if after_commit else claim):
                    observer.turns.dispatch(AUTHORITY, "ses_capture", history, fail_send)
            finally:
                observed["rows"] = observer.turns.records()
                if damage is not None:
                    damage(observer.turns._path)

        command = ("/unused-stock-fixture",)
        terminal_server = MagicMock()
        terminal_server.poll.return_value = None
        terminal_server.wait.side_effect = exit_error
        observed["terminal_server"] = terminal_server
        with patch("stock_worker_tools_capture.PORT", 0), patch("stock_worker_tools_capture.stock_config", return_value={}), \
                patch.object(Terminal, "launch_server", return_value=terminal_server, create=True), \
                patch.object(Terminal, "await_server", create=True), \
                patch.object(Terminal, "start", start_terminal), patch.object(Terminal, "run", side_effect=run_terminal), \
                patch.object(Terminal, "await_screen", side_effect=fail_after_claim), patch("sys.stderr", StringIO()):
            with self.assertRaisesRegex(RuntimeError, "synthetic send dropped") as raised:
                capture(command, destination, "tools")
        self.assertIs(raised.exception, primary)
        observer = observed["observer"]
        self.assertEqual(observer.socket.fileno(), -1)
        self.assertEqual(observer.turns._path.parent.exists(), retain)
        self.assertEqual(observed["terminal_scratch"].is_dir(), retain)
        return primary, observed

    def test_failed_capture_preserves_exact_unresolved_claim_after_scratch_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "failure.json"
            _, observed = self.capture_with_failed_send(evidence)
            self.assertEqual(stat.S_IMODE(evidence.stat().st_mode), 0o600)
            report = json.loads(evidence.read_text())
            self.assertEqual(report["phase"], "failed")
            self.assertEqual(report["exposure"], {"status": "verified", "claims": observed["rows"]})
            (row,) = report["exposure"]["claims"]
            self.assertEqual(row["sequence"], observed["dispatch"].sequence)
            self.assertIsNone(row["actual_input"])
            self.assertIsNone(row["actual_output"])

    def test_failed_capture_snapshots_exact_claim_when_commit_returns_error(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "failure.json"
            _, observed = self.capture_with_failed_send(evidence, after_commit=True)
            self.assertEqual(json.loads(evidence.read_text())["exposure"],
                             {"status": "verified", "claims": observed["rows"]})
            row, = observed["rows"]
            self.assertEqual((row["sequence"], row["actual_input"], row["actual_output"]), (1, None, None))

    def test_failed_capture_preserves_primary_when_scratch_cleanup_raises(self):
        cleanup = shutil.rmtree

        def fail_cleanup(path, *args, **kwargs):
            cleanup(path, *args, **kwargs)
            raise OSError("synthetic scratch cleanup failure")

        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "failure.json"
            with patch.object(shutil, "rmtree", fail_cleanup):
                primary, observed = self.capture_with_failed_send(evidence)
            self.assertEqual(json.loads(evidence.read_text())["exposure"],
                             {"status": "verified", "claims": observed["rows"]})
            self.assertTrue(any("scratch cleanup" in note for note in primary.__notes__))

    def test_failed_capture_closes_observer_only_once(self):
        close = Observer.server_close
        closed = []

        def fail_second_close(observer):
            closed.append(observer)
            if len(closed) > 1:
                raise OSError("synthetic duplicate observer close")
            close(observer)

        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "failure.json"
            with patch.object(Observer, "server_close", fail_second_close):
                _, observed = self.capture_with_failed_send(evidence)
            self.assertEqual(closed, [observed["observer"]])

    def test_capture_client_never_autostarts_a_replacement_terminal(self):
        with tempfile.TemporaryDirectory() as directory:
            _, observed = self.capture_with_failed_send(Path(directory) / "failure.json")
            self.assertIn("-N", observed["terminal_client_command"])

    def test_durable_directory_displacement_preserves_owned_journal_and_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "failure.json"
            moved = Path(directory) / "moved-fixture"
            observed_replacement = []

            def displace(ledger):
                root = ledger.parent
                root.rename(moved)
                root.mkdir(mode=0o700)
                sentinel = root / "sentinel"
                sentinel.write_text("separate synthetic directory")
                observed_replacement.append(sentinel)

            primary, _ = self.capture_with_failed_send(evidence, damage=displace, retain=True)
            sentinel, = observed_replacement
            self.assertEqual(sentinel.read_text(), "separate synthetic directory")
            self.assertEqual(list(sentinel.parent.iterdir()), [sentinel])
            receipt = json.loads((moved / "recovery.json").read_text())
            self.assertEqual(receipt["run_id"], sentinel.parent.name)
            self.assertTrue((moved / receipt["exposure_ledger"]).is_file())
            self.assertTrue(any("visible name changed" in note for note in primary.__notes__))
            self.assertEqual(json.loads(evidence.read_text()),
                             {"phase": "failed", "exposure": {"status": "unavailable"}})

    def test_terminal_cleanup_uncertainty_retains_both_roots_after_observer_stops(self):
        cases = (
            ("kill timed out", subprocess.TimeoutExpired("synthetic tmux", 10), None),
            ("kill failed", subprocess.CalledProcessError(1, "synthetic tmux"), None),
            ("owned server exit unproven", None, subprocess.TimeoutExpired("synthetic foreground child", 10)),
        )
        for label, terminal_error, exit_error in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                evidence = Path(directory) / "failure.json"
                primary, observed = self.capture_with_failed_send(
                    evidence, retain=True, terminal_error=terminal_error, exit_error=exit_error,
                )
                if exit_error is not None:
                    observed["terminal_server"].wait.assert_called_once()
                ledger = observed["observer"].turns._path
                receipt = json.loads((ledger.parent / "recovery.json").read_text())
                self.assertEqual(receipt["exposure_ledger"], ledger.name)
                self.assertEqual(receipt["terminal_scratch"]["path"], str(observed["terminal_scratch"]))
                self.assertTrue(ledger.is_file())
                self.assertTrue(any("terminal cleanup" in note for note in primary.__notes__))
                self.assertEqual(json.loads(evidence.read_text()),
                                 {"phase": "failed", "exposure": {"status": "unavailable"}})

    def test_capture_deadline_retains_journal_while_observer_may_still_write(self):
        for stalled_in in ("serving", "handler"):
            with self.subTest(stalled_in=stalled_in), tempfile.TemporaryDirectory() as directory:
                self.assert_stalled_observer_retains_journal(stalled_in, Path(directory) / "failure.json")

    def test_recovery_receipt_and_revocation_do_not_wait_for_stuck_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "failure.json"
            observed = self.assert_stalled_observer_retains_journal("writer", evidence)
            identity, inheritable = observed["borrowed_after_retirement"]
            expected = observed["ledger"].parent.stat()
            self.assertTrue(os.path.samestat(identity, expected))
            self.assertFalse(inheritable)
            self.assertTrue(observed["new_borrow_refused"])
            self.assertTrue(observed["unfinished_write_refused"])
            with closing(sqlite3.connect(observed["ledger"])) as db:
                self.assertEqual(db.execute("SELECT actual_input FROM exposure").fetchall(), [(None,)])

    def test_revocation_before_final_first_write_authorization_has_zero_sends(self):
        checked = Event()
        resume = Event()
        with tempfile.TemporaryDirectory() as directory, \
                capture_fixture.make_exposure_scratch(Path(directory)) as scratch, ThreadPoolExecutor() as pool:
            ledger = scratch.root / "test-exposure.sqlite"
            turns = FixtureTurns(ledger, AUTHORITY, ledger=PinnedLedger(ledger.name, scratch))
            history = self.first_turn()
            upstream = MagicMock()
            authorize = scratch.authorize_first_write

            def stop_before_authorization(**options):
                checked.set()
                self.assertTrue(resume.wait(2))
                authorize(**options)

            with patch.object(scratch, "authorize_first_write", side_effect=stop_before_authorization):
                result = pool.submit(turns.dispatch, AUTHORITY, "ses_capture", history, upstream)
                try:
                    self.assertTrue(checked.wait(2))
                    scratch.revoke()
                finally:
                    resume.set()
                with self.assertRaisesRegex(FixtureMismatch, "directory retired"):
                    result.result(timeout=2)
            upstream.assert_not_called()
            with closing(sqlite3.connect(ledger)) as db:
                self.assertEqual(db.execute("SELECT sequence, actual_input FROM exposure").fetchall(), [(1, None)])

    def test_grant_expiry_during_final_directory_verification_has_zero_sends(self):
        now = 10
        authorizing = False
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            ledger = scratch.root / "test-exposure.sqlite"
            turns = FixtureTurns(ledger, AUTHORITY, ledger=PinnedLedger(ledger.name, scratch), clock=lambda: now)
            authorize = scratch.authorize_first_write
            verify = scratch.verify
            upstream = MagicMock()
            history = self.first_turn()

            def enter_final_authorization(**options):
                nonlocal authorizing
                authorizing = True
                return authorize(**options)

            def slow_verification(*args, **kwargs):
                nonlocal now
                verify(*args, **kwargs)
                if authorizing:
                    now = 310

            with patch.object(scratch, "authorize_first_write", side_effect=enter_final_authorization), \
                    patch.object(scratch, "verify", side_effect=slow_verification):
                with self.assertRaisesRegex(FixtureMismatch, "Stale or expired"):
                    turns.dispatch(AUTHORITY, "ses_capture", history, upstream)
            upstream.assert_not_called()
            with closing(sqlite3.connect(ledger)) as db:
                self.assertEqual(db.execute("SELECT sequence, actual_input FROM exposure").fetchall(), [(1, None)])

    def test_displaced_pinned_ledger_refuses_claim_before_touching_replacement(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            ledger_name = "test-exposure.sqlite"
            turns = FixtureTurns(scratch.root / ledger_name, AUTHORITY, ledger=PinnedLedger(ledger_name, scratch))
            moved = Path(directory) / "owned-fixture"
            scratch.root.rename(moved)
            scratch.root.mkdir(mode=0o700)
            replacement = scratch.root / ledger_name
            replacement.write_bytes((moved / ledger_name).read_bytes())
            sentinel = replacement.read_bytes()
            upstream = MagicMock()
            history = self.first_turn()
            with self.assertRaisesRegex(FixtureMismatch, "Capture exposure directory changed"):
                turns.dispatch(AUTHORITY, "ses_capture", history, upstream)
            upstream.assert_not_called()
            self.assertEqual(replacement.read_bytes(), sentinel)
            with closing(sqlite3.connect(moved / ledger_name)) as db:
                self.assertEqual(db.execute("SELECT sequence FROM exposure").fetchall(), [])

    def test_ambiguous_pinned_replace_retains_exact_claim_with_no_send(self):
        primary = OSError("synthetic replace persisted before error")
        replace = os.replace

        def replace_then_raise(*args, **kwargs):
            replace(*args, **kwargs)
            raise primary

        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            ledger = scratch.root / "test-exposure.sqlite"
            turns = FixtureTurns(ledger, AUTHORITY, ledger=PinnedLedger(ledger.name, scratch))
            upstream = MagicMock()
            history = self.first_turn()
            with patch("stock_worker_tools_turns.os.replace", side_effect=replace_then_raise):
                with self.assertRaises(OSError) as raised:
                    turns.dispatch(AUTHORITY, "ses_capture", history, upstream)
            self.assertIs(raised.exception, primary)
            upstream.assert_not_called()
            with self.assertRaisesRegex(FixtureMismatch, "publication is uncertain"):
                turns.verified_evidence()
            claim, = turns.forensic_records()
            self.assertEqual((claim["sequence"], claim["parent"], claim["actual_input"], claim["actual_output"]),
                             (1, None, None, None))
            with self.assertRaisesRegex(FixtureMismatch, "Stale or expired"):
                turns.dispatch(AUTHORITY, "ses_capture", history, upstream)

    def test_claim_retirement_checks_the_published_ledger_at_sync_and_final_authorization(self):
        sync = os.fsync
        for phase in ("directory sync", "final authorization"):
            for replacement in (False, True):
                with self.subTest(phase=phase, replacement=replacement), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)

                    def displace(ledger):
                        ledger.rename(ledger.with_name("owned-pending.sqlite"))
                        if replacement:
                            ledger.write_bytes(b"unrelated synthetic file")
                            ledger.chmod(0o600)

                    def fault(observer, ledger):
                        if phase == "directory sync":
                            def move_after_sync(fd):
                                result = sync(fd)
                                if stat.S_ISDIR(os.fstat(fd).st_mode):
                                    displace(ledger)
                                return result

                            return patch("stock_worker_tools_turns.os.fsync", side_effect=move_after_sync)
                        scratch = observer.turns._ledger.scratch
                        authorize = scratch.authorize_first_write

                        def move_before_authorization(**options):
                            displace(ledger)
                            return authorize(**options)

                        return patch.object(scratch, "authorize_first_write", side_effect=move_before_authorization)

                    expected = FixtureMismatch if replacement else FileNotFoundError
                    status = "corrupt" if replacement and phase == "final authorization" else "unavailable"
                    ledger, receipt, _ = self.assert_claim_fault_preserves_recovery(root, fault, expected, status=status)
                    owned = ledger.with_name("owned-pending.sqlite")
                    self.assert_unresolved_claim(owned)
                    info = owned.stat()
                    self.assertEqual(receipt["owned_ledger_identities"], [{"device": info.st_dev, "inode": info.st_ino}])
                    if replacement:
                        self.assertEqual(ledger.read_bytes(), b"unrelated synthetic file")
                    else:
                        self.assertFalse(ledger.exists())

    def test_failed_claim_publication_retains_private_claim_and_redacts_report(self):
        sync = os.fsync
        replace = os.replace
        for failure in ("replace then error", "directory sync"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                primary = OSError(f"synthetic claim publication {failure}")

                def fault(_observer, _ledger):
                    if failure == "replace then error":
                        def replace_then_raise(*args, **kwargs):
                            replace(*args, **kwargs)
                            raise primary

                        return patch("stock_worker_tools_turns.os.replace", side_effect=replace_then_raise)

                    def fail_directory_sync(fd):
                        if stat.S_ISDIR(os.fstat(fd).st_mode):
                            raise primary
                        return sync(fd)

                    return patch("stock_worker_tools_turns.os.fsync", side_effect=fail_directory_sync)

                ledger, receipt, error = self.assert_claim_fault_preserves_recovery(Path(directory), fault, OSError)
                self.assertIs(error, primary)
                self.assert_unresolved_claim(ledger)
                info = ledger.stat()
                self.assertIn({"device": info.st_dev, "inode": info.st_ino}, receipt["owned_ledger_identities"])

    def assert_claim_fault_preserves_recovery(self, root, fault, expected_error, *, status="unavailable"):
        upstream = MagicMock()
        observed = {}

        def start_terminal(term, *_args):
            self.addCleanup(shutil.rmtree, Path(term.command[4]).parent, ignore_errors=True)

        def issue_claim(_predicate, _description, observer):
            observed["ledger"] = observer.turns._path
            with fault(observer, observed["ledger"]):
                observer.turns.dispatch(AUTHORITY, "ses_capture", self.first_turn(), upstream)
            self.fail("An ambiguous claim reached the synthetic upstream")

        terminal_server = MagicMock()
        terminal_server.poll.return_value = None
        evidence = root / "failure.json"
        with patch("stock_worker_tools_capture.PORT", 0), \
                patch("stock_worker_tools_capture.stock_config", return_value={}), patch("sys.stderr", StringIO()), \
                patch.object(Terminal, "launch_server", return_value=terminal_server), \
                patch.object(Terminal, "await_server"), patch.object(Terminal, "start", start_terminal), \
                patch.object(Terminal, "await_screen", side_effect=issue_claim), patch.object(Terminal, "run"):
            with self.assertRaises(expected_error) as raised:
                capture(("/unused-stock-fixture",), evidence, "tools")
        upstream.assert_not_called()
        terminal_server.wait.assert_called_once()
        ledger = observed["ledger"]
        receipt = json.loads((ledger.parent / "recovery.json").read_text())
        self.assertEqual(receipt["run_id"], ledger.parent.name)
        self.assertEqual(receipt["exposure_ledger"], ledger.name)
        self.assertTrue(any(str(ledger.parent) in note for note in raised.exception.__notes__))
        self.assertEqual(json.loads(evidence.read_text()), {"phase": "failed", "exposure": {"status": status}})
        return ledger, receipt, raised.exception

    def assert_unresolved_claim(self, ledger):
        with closing(sqlite3.connect(ledger)) as db:
            self.assertEqual(db.execute("SELECT sequence, parent, actual_input, actual_output FROM exposure").fetchall(),
                             [(1, None, None, None)])

    def test_exposure_cleanup_enumerates_fresh_without_changing_held_position(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            ledger = PinnedLedger("test-exposure.sqlite", scratch)
            FixtureTurns(scratch.root / ledger.name, AUTHORITY, ledger=ledger)
            with os.scandir(scratch.directory) as stale:
                self.assertEqual(next(stale).name, ledger.name)
                offset = os.lseek(scratch.directory, 0, os.SEEK_CUR)
                scratch.discard(ledger)
                self.assertEqual(os.lseek(scratch.directory, 0, os.SEEK_CUR), offset)
            self.assertFalse(scratch.root.exists())

    def test_settlement_sync_uncertainty_retains_exact_usage_and_receipt(self):
        primary = OSError("synthetic settlement directory sync failed")
        sync = os.fsync

        def fail_directory_sync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise primary
            return sync(fd)

        self.assert_settlement_uncertainty_retains_usage(primary, "stock_worker_tools_turns.os.fsync", fail_directory_sync)

    def test_settlement_late_borrow_close_retains_exact_usage_and_receipt(self):
        primary = OSError("synthetic late settlement descriptor close failed")
        close = os.close
        injected = False

        def close_directory_then_fail(fd):
            nonlocal injected
            directory = stat.S_ISDIR(os.fstat(fd).st_mode)
            close(fd)
            if directory and not injected:
                injected = True
                raise primary

        self.assert_settlement_uncertainty_retains_usage(
            primary, "stock_worker_tools_capture.os.close", close_directory_then_fail,
        )

    def assert_settlement_uncertainty_retains_usage(self, primary, fault_target, fault):
        observed = {}

        def start_terminal(term, *_args):
            observed["local_root"] = Path(term.command[4]).parent
            self.addCleanup(shutil.rmtree, observed["local_root"], ignore_errors=True)

        def fail_settlement(_predicate, _description, observer):
            observed["ledger"] = observer.turns._path
            request, _ = observer.turns.dispatch(AUTHORITY, "ses_capture", self.first_turn(), lambda _request: None)
            with patch(fault_target, side_effect=fault):
                observer.turns.settle(AUTHORITY, request, calls=(), completed_message="synthetic", usage=(2, 3, 5))

        terminal_server = MagicMock()
        terminal_server.poll.return_value = None
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "failure.json"
            with patch("stock_worker_tools_capture.PORT", 0), \
                    patch("stock_worker_tools_capture.stock_config", return_value={}), patch("sys.stderr", StringIO()), \
                    patch.object(Terminal, "launch_server", return_value=terminal_server), \
                    patch.object(Terminal, "await_server"), patch.object(Terminal, "start", start_terminal), \
                    patch.object(Terminal, "await_screen", side_effect=fail_settlement), patch.object(Terminal, "run"):
                with self.assertRaises(OSError) as raised:
                    capture(("/unused-stock-fixture",), evidence, "tools")
            self.assertIs(raised.exception, primary)
            terminal_server.wait.assert_called_once()
            ledger = observed["ledger"]
            self.assertTrue(ledger.is_file())
            self.assertTrue(observed["local_root"].is_dir())
            receipt = json.loads((ledger.parent / "recovery.json").read_text())
            self.assertEqual(receipt["exposure_ledger"], ledger.name)
            self.assertTrue(any(str(ledger.parent) in note for note in primary.__notes__))
            with closing(sqlite3.connect(ledger)) as db:
                self.assertEqual(db.execute("SELECT sequence, actual_input, actual_output FROM exposure").fetchall(),
                                 [(1, 2, 3)])
            self.assertEqual(json.loads(evidence.read_text()),
                             {"phase": "failed", "exposure": {"status": "unavailable"}})

    @staticmethod
    def first_turn():
        return stock_history([{"type": "message", "role": "user",
                               "content": [{"type": "input_text", "text": PROMPT}]}])

    def test_loopback_observer_publishes_pending_before_worker_response(self):
        prefix = "Synthetic stock tool instructions\n"
        reference = prefix + "Today's date: Sat Nov 28 2026"
        tools = [
            {"type": "function", "name": name, "parameters": {"properties": props}}
            for name, props in (("patch", {"patchText": {}}), ("read", {"path": {}}), ("shell", {}))
        ]
        body = {"model": MODEL, "input": [{"type": "message", "role": "user",
                "content": [{"type": "input_text", "text": PROMPT}]}],
                "stream": True, "store": False, "prompt_cache_key": "ses_capture",
                "include": ["reasoning.encrypted_content"], "max_output_tokens": 16_384, "tools": tools}
        observed = []
        send_headers = WireHandler._stream_headers

        def witness_headers(handler):
            with closing(sqlite3.connect(journal)) as db:
                observed.extend(db.execute("SELECT sequence, state FROM handoff").fetchall())
            return send_headers(handler)

        with tempfile.TemporaryDirectory() as directory, patch.object(capture_fixture, "PORT", 0):
            journal = Path(directory) / "exposure.sqlite"
            with Observer("tools", journal) as observer:
                body["instructions"] = prefix + observer.capture_date.line.decode("ascii")
                port = observer.server_address[1]
                serving = Thread(target=observer.serve_until_stopped, daemon=True)
                serving.start()
                try:
                    with patch.object(capture_fixture, "PORT", port), patch.object(WireHandler, "_stream_headers", witness_headers), \
                            patch.multiple("stock_worker_tools_history",
                                           _CHAT_INSTRUCTIONS=hashlib.sha256(reference.encode()).hexdigest(),
                                           _TOOL_DEFINITIONS={tool["name"]: digest(tool) for tool in tools}), \
                            closing(HTTPConnection("127.0.0.1", port, timeout=3)) as connection:
                        connection.request("POST", AUTHORITY.route, json.dumps(body), {
                            "Content-Type": "application/json",
                            "Authorization": f"Bearer {capture_fixture.FIXTURE_BEARER}",
                        })
                        try:
                            response = connection.getresponse()
                        except OSError:
                            if observer.error is not None:
                                raise observer.error
                            raise
                        self.assertEqual(response.status, 200)
                        self.assertIn(b"call_worker_proof_patch", response.read())
                finally:
                    observer.stop(serving, capture_fixture.time.monotonic() + 4)
                self.assertEqual(observed, [(1, "pending")])
                self.assertIsNone(observer.error)
                self.assertEqual(observer.upstream.writes, 1)
                self.assertEqual(len(observer.turns.records()), 1)
                with closing(sqlite3.connect(journal)) as db:
                    self.assertEqual(db.execute("SELECT sequence, state FROM handoff").fetchall(), [(1, "submitted")])

    def stage_pinned_handoff(self, scratch, *, text_reply=None):
        ledger = PinnedLedger("exposure.sqlite", scratch)
        path = scratch.root / ledger.name
        turns = FixtureTurns(path, AUTHORITY, ledger=ledger)
        broker, worker = socket.socketpair()
        self.addCleanup(broker.close)
        self.addCleanup(worker.close)
        broker.settimeout(1)
        worker.settimeout(1)
        upstream = MagicMock()
        request, _ = turns.dispatch(AUTHORITY, "ses_capture", self.first_turn(), upstream, worker=broker)
        events = (response_events(0, {"patchText": "synthetic"}) if text_reply is None
                  else response_events("title", reply=text_reply))
        frames, usage = project_stream(scripted_response(events), ReasoningVault(), ("patch",), "resp_local_guard")
        pending = turns.settle_handoff(AUTHORITY, request, frames=frames, usage=usage)
        return turns, ledger, worker, upstream, request, pending

    def assert_handoff_recovery(self, scratch, turns, ledger, error):
        observer = MagicMock(turns=turns, requests=[])
        with patch("sys.stderr", StringIO()):
            retained = capture_fixture.record_capture_failure(scratch, "failure.json", observer, True,
                                                              error, ledger, (None, None))
        self.assertTrue(retained)
        receipt = json.loads((scratch.root / "recovery.json").read_text())
        self.assertEqual(receipt["exposure_ledger"], ledger.name)
        retained = (scratch.root / ledger.name).stat()
        self.assertIn({"device": retained.st_dev, "inode": retained.st_ino}, receipt["owned_ledger_identities"])
        self.assertNotEqual(json.loads((scratch.root.parent / "failure.json").read_text())["exposure"]["status"],
                            "verified")

    def test_malformed_pinned_handoff_retires_during_recovery_snapshot(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, ledger, _worker, upstream, _request, _pending = self.stage_pinned_handoff(scratch)
            with closing(sqlite3.connect(scratch.root / ledger.name)) as db, db:
                db.execute("UPDATE handoff SET batch = X'73656e74696e656c'")
            self.assert_handoff_recovery(scratch, turns, ledger, FixtureMismatch("synthetic capture failure"))
            history = self.first_turn()
            with self.assertRaisesRegex(FixtureMismatch, "Stale or expired"):
                turns.dispatch(AUTHORITY, "ses_capture", history, upstream)
            upstream.assert_called_once()

    def test_published_handoff_version_drift_before_frames_or_after_submission_retires(self):
        for phase in ("before frames", "after submission"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory, \
                    capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
                turns, ledger, worker, upstream, request, pending = self.stage_pinned_handoff(scratch)
                path = scratch.root / ledger.name
                def drift():
                    original = path.stat()
                    os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns + 42_000_000))

                submit = turns._submit_handoff

                def drift_after_submit(*args):
                    submit(*args)
                    drift()

                mutation = nullcontext()
                if phase == "before frames":
                    drift()
                else:
                    mutation = patch.object(turns, "_submit_handoff", side_effect=drift_after_submit)
                with mutation, self.assertRaisesRegex(FixtureMismatch, "Published capture exposure ledger changed") as raised:
                    turns.deliver_handoff(AUTHORITY, request, pending)
                if phase == "before frames":
                    worker.setblocking(False)
                    with self.assertRaises(BlockingIOError):
                        worker.recv(1)
                else:
                    self.assertIn(b"event: ", worker.recv(4096))
                self.assert_handoff_recovery(scratch, turns, ledger, raised.exception)
                history = self.first_turn()
                with self.assertRaisesRegex(FixtureMismatch, "Stale or expired"):
                    turns.dispatch(AUTHORITY, "ses_capture", history, upstream)
                upstream.assert_called_once()

    def test_published_handoff_version_drift_before_continuation_never_claims_or_sends(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, ledger, _worker, upstream, request, pending = self.stage_pinned_handoff(scratch)
            turns.deliver_handoff(AUTHORITY, request, pending)
            path = scratch.root / ledger.name
            version = path.stat()
            os.utime(path, ns=(version.st_atime_ns, version.st_mtime_ns + 42_000_000))
            causal_history = stock_history([
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": PROMPT}]},
                {"type": "function_call", "id": "fc_local_1", "call_id": call_id(0),
                 "name": "patch", "arguments": '{"patchText":"synthetic"}'},
                {"type": "function_call_output", "call_id": call_id(0), "output": "synthetic tool result"},
            ])
            with self.assertRaisesRegex(FixtureMismatch, "Published capture exposure ledger changed") as raised:
                turns.dispatch(AUTHORITY, "ses_capture", causal_history, upstream)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT sequence FROM exposure").fetchall(), [(1,)])
            self.assert_handoff_recovery(scratch, turns, ledger, raised.exception)
            upstream.assert_called_once()

    def drift_completed_text_ledger(self, scratch):
        reply = "completed synthetic text"
        turns, ledger, _worker, upstream, request, pending = self.stage_pinned_handoff(scratch, text_reply=reply)
        turns.deliver_handoff(AUTHORITY, request, pending)
        path = scratch.root / ledger.name
        version = path.stat()
        os.utime(path, ns=(version.st_atime_ns, version.st_mtime_ns + 42_000_000))
        next_turn = stock_history([
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": PROMPT}]},
            {"type": "message", "id": "msg_local_1", "role": "assistant", "status": "completed",
             "content": [{"type": "output_text", "text": reply}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "synthetic follow-up"}]},
        ])
        return turns, ledger, upstream, next_turn

    def test_drift_after_completed_text_never_claims_or_sends_next_turn(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, ledger, upstream, next_turn = self.drift_completed_text_ledger(scratch)
            with self.assertRaisesRegex(FixtureMismatch, "Published capture exposure ledger changed") as raised:
                turns.dispatch(AUTHORITY, "ses_capture", next_turn, upstream)
            with closing(sqlite3.connect(scratch.root / ledger.name)) as db:
                self.assertEqual(db.execute("SELECT sequence FROM exposure").fetchall(), [(1,)])
            self.assert_handoff_recovery(scratch, turns, ledger, raised.exception)
            upstream.assert_called_once()

    def test_drift_after_completed_text_never_produces_verified_evidence(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, ledger, upstream, next_turn = self.drift_completed_text_ledger(scratch)
            self.assert_handoff_recovery(scratch, turns, ledger, FixtureMismatch("synthetic capture failure"))
            with self.assertRaisesRegex(FixtureMismatch, "Stale or expired"):
                turns.dispatch(AUTHORITY, "ses_capture", next_turn, upstream)
            upstream.assert_called_once()

    def test_drift_first_seen_by_normal_capture_report_is_preserved_as_corrupt(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, ledger, upstream, _next_turn = self.drift_completed_text_ledger(scratch)
            observer = MagicMock(turns=turns, requests=[])
            with self.assertRaisesRegex(FixtureMismatch, "Published capture exposure ledger changed") as raised:
                capture_fixture.capture_report(observer, "tools", {})
            with patch.object(turns, "verified_evidence", side_effect=AssertionError("unsafe evidence reread")) as snapshot:
                self.assert_handoff_recovery(scratch, turns, ledger, raised.exception)
            snapshot.assert_not_called()
            report = json.loads((scratch.root.parent / "failure.json").read_text())
            self.assertEqual(report, {"phase": "failed", "exposure": {"status": "corrupt"}})
            upstream.assert_called_once()

    @staticmethod
    def drift_journal_version(path):
        version = path.stat()
        os.utime(path, ns=(version.st_atime_ns, version.st_mtime_ns + 42_000_000))

    def test_drift_during_export_validation_retracts_success_and_retains_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "failure.json"
            observed = {}
            terminal_server = MagicMock()
            terminal_server.poll.return_value = None

            def start_terminal(term, *_args):
                self.addCleanup(shutil.rmtree, Path(term.command[4]).parent, ignore_errors=True)

            def seed_capture(_predicate, _description, observer):
                observer.turns.dispatch(AUTHORITY, "ses_capture", self.first_turn(), lambda _: None)
                observer.abort = "unsupported_event"
                observer.upstream.writes = observer.local_titles = 1
                observer.chat_ingress.append(b"synthetic ingress")
                observer.upstream.instructions.append(b"synthetic ingress")
                observed["journal"] = observer.turns._path

            def drift_in_export(_exported):
                self.drift_journal_version(observed["journal"])

            with patch.object(capture_fixture, "PORT", 0), patch.object(capture_fixture, "stock_config", return_value={}), \
                    patch.object(capture_fixture, "await_idle", return_value={}), \
                    patch.object(capture_fixture, "validate_refused_export", side_effect=drift_in_export), \
                    patch.object(Terminal, "launch_server", return_value=terminal_server), \
                    patch.object(Terminal, "await_server"), patch.object(Terminal, "start", start_terminal), \
                    patch.object(Terminal, "await_screen", side_effect=seed_capture), patch.object(Terminal, "run"), \
                    patch("sys.stdout", StringIO()), patch("sys.stderr", StringIO()):
                with self.assertRaisesRegex(FixtureMismatch, "Published capture exposure ledger changed"):
                    capture(("/unused-stock-fixture",), evidence, "hosted")
            report = json.loads(evidence.read_text())
            self.assertEqual(report, {"phase": "failed", "exposure": {"status": "corrupt"}})
            journal = observed["journal"]
            self.assertTrue(journal.is_file())
            self.assertTrue(journal.with_name("recovery.json").is_file())
            self.assertEqual(list(root.glob(".capture-report-*")), [])

    def test_drift_during_report_staging_never_exposes_verified_report(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, ledger, _worker, upstream, request, pending = self.stage_pinned_handoff(scratch, text_reply="done")
            turns.deliver_handoff(AUTHORITY, request, pending)
            evidence = scratch.root.parent / "failure.json"
            observed = []
            sync = os.fsync

            def drift_at_stage_sync(fd):
                result = sync(fd)
                stages = list(scratch.root.parent.glob(".capture-report-*"))
                if stages and not observed and os.path.samestat(os.fstat(fd), stages[0].stat()):
                    observed.append(evidence.exists())
                    self.drift_journal_version(scratch.root / ledger.name)
                return result

            with patch.object(capture_fixture.os, "fsync", side_effect=drift_at_stage_sync):
                self.assert_handoff_recovery(scratch, turns, ledger, FixtureMismatch("synthetic capture failure"))
            self.assertEqual(observed, [False])
            self.assertEqual(json.loads(evidence.read_text()), {"phase": "failed", "exposure": {"status": "corrupt"}})
            self.assertEqual(list(scratch.root.parent.glob(".capture-report-*")), [])
            upstream.assert_called_once()

    def commit_report_with_retirement_fault(self, scratch, turns, ledger):
        observer = MagicMock(turns=turns, requests=[])
        with patch("sys.stderr", StringIO()):
            keep = capture_fixture.record_capture_failure(scratch, "failure.json", observer, True,
                                                           FixtureMismatch("synthetic capture failure"), ledger, (None, None))
        self.assertTrue(keep)
        receipt = json.loads((scratch.root / "recovery.json").read_text())
        self.assertEqual(receipt["exposure_ledger"], ledger.name)
        self.assertEqual(list(scratch.root.parent.glob(".capture-report-*")), [])
        return receipt

    def test_post_link_drift_preserves_report_snapshot_without_retraction(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, ledger, _worker, upstream, request, pending = self.stage_pinned_handoff(scratch, text_reply="done")
            turns.deliver_handoff(AUTHORITY, request, pending)
            evidence = scratch.root.parent / "failure.json"
            observed = []
            retractions = []
            sync, unlink = os.fsync, os.unlink

            def drift_at_final_sync(fd):
                result = sync(fd)
                if evidence.is_file() and not observed:
                    observed.append(json.loads(evidence.read_text())["exposure"]["status"])
                    self.drift_journal_version(scratch.root / ledger.name)
                return result

            def reject_report_retraction(name, *args, **kwargs):
                if name == evidence.name:
                    retractions.append(name)
                    raise OSError(errno.EIO, "synthetic report retraction failure")
                return unlink(name, *args, **kwargs)

            with patch.object(capture_fixture.os, "fsync", side_effect=drift_at_final_sync), \
                    patch.object(capture_fixture.os, "unlink", side_effect=reject_report_retraction):
                receipt = self.commit_report_with_retirement_fault(scratch, turns, ledger)
            self.assertEqual(observed, ["verified"])
            self.assertEqual(retractions, [])
            self.assertEqual(receipt["report"], {"name": evidence.name, "publication": "durable"})
            self.assertEqual(json.loads(evidence.read_text())["exposure"]["status"], "verified")
            self.assertTrue((scratch.root / ledger.name).is_file())
            upstream.assert_called_once()

    def test_ambiguous_report_link_or_parent_sync_preserves_report_and_journal(self):
        link, sync = os.link, os.fsync
        for fault in ("link before installation", "link after installation", "parent sync"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory, \
                    capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
                turns, ledger, _worker, upstream, request, pending = self.stage_pinned_handoff(scratch, text_reply="done")
                turns.deliver_handoff(AUTHORITY, request, pending)
                evidence = scratch.root.parent / "failure.json"

                def fault_link(source, destination, **options):
                    if destination != evidence.name or fault == "parent sync":
                        return link(source, destination, **options)
                    if fault == "link after installation":
                        link(source, destination, **options)
                    raise OSError(errno.EIO, "synthetic final report link failure")

                def fault_sync(fd):
                    if (fault == "parent sync" and evidence.is_file()
                            and os.path.samestat(os.fstat(fd), scratch.root.parent.stat())):
                        raise OSError(errno.EIO, "synthetic report parent sync failure")
                    return sync(fd)

                with patch.object(capture_fixture.os, "link", side_effect=fault_link), \
                        patch.object(capture_fixture.os, "fsync", side_effect=fault_sync):
                    receipt = self.commit_report_with_retirement_fault(scratch, turns, ledger)
                self.assertEqual(receipt["report"], {"name": evidence.name, "publication": "uncertain"})
                self.assertTrue((scratch.root / ledger.name).is_file())
                if fault == "link before installation":
                    self.assertFalse(evidence.exists())
                else:
                    self.assertEqual(json.loads(evidence.read_text())["exposure"]["status"], "verified")
                upstream.assert_called_once()

    def test_failed_rmdir_after_journal_unlink_preserves_durable_verified_report(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            turns, ledger, _worker, upstream, request, pending = self.stage_pinned_handoff(scratch, text_reply="done")
            turns.deliver_handoff(AUTHORITY, request, pending)
            evidence = scratch.root.parent / "failure.json"
            rmdir = os.rmdir

            def fault_rmdir(path, **options):
                if path == scratch.root.name:
                    self.assertFalse((scratch.root / ledger.name).exists())
                    raise OSError(errno.EIO, "synthetic scratch rmdir failure")
                return rmdir(path, **options)

            with patch.object(capture_fixture.os, "rmdir", side_effect=fault_rmdir):
                receipt = self.commit_report_with_retirement_fault(scratch, turns, ledger)
            self.assertTrue(evidence.is_file(), "A durable report was lost after unlinking the journal")
            self.assertEqual(json.loads(evidence.read_text())["exposure"]["status"], "verified")
            self.assertEqual(receipt["report"], {"name": evidence.name, "publication": "durable"})
            self.assertIs(receipt["journal_unlinked"], True)
            upstream.assert_called_once()

    def test_failed_report_stage_or_collision_preserves_owned_settled_journal(self):
        sync = os.fsync
        for failure in ("stage sync", "canonical collision"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory, \
                    capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
                turns, ledger, _worker, upstream, request, pending = self.stage_pinned_handoff(scratch, text_reply="done")
                turns.deliver_handoff(AUTHORITY, request, pending)
                evidence = scratch.root.parent / "failure.json"
                if failure == "canonical collision":
                    evidence.write_bytes(b"pre-existing report")
                faulted = []

                def fail_stage_sync(fd):
                    stages = list(scratch.root.parent.glob(".capture-report-*"))
                    if failure == "stage sync" and stages and os.path.samestat(os.fstat(fd), stages[0].stat()):
                        faulted.append(True)
                        raise OSError(errno.EIO, "synthetic report stage sync failure")
                    return sync(fd)

                with patch.object(capture_fixture.os, "fsync", side_effect=fail_stage_sync):
                    receipt = self.commit_report_with_retirement_fault(scratch, turns, ledger)
                journal = scratch.root / ledger.name
                version = journal.stat()
                self.assertEqual(receipt["owned_ledger_identities"], [{"device": version.st_dev, "inode": version.st_ino}])
                self.assertNotIn("report", receipt)
                with closing(sqlite3.connect(journal)) as db:
                    self.assertEqual(db.execute("SELECT sequence, state FROM handoff").fetchall(), [(1, "submitted")])
                if failure == "stage sync":
                    self.assertEqual(faulted, [True])
                    self.assertFalse(evidence.exists())
                else:
                    self.assertEqual(evidence.read_bytes(), b"pre-existing report")
                upstream.assert_called_once()

    def test_status_only_report_retains_owned_journal_when_verification_is_unavailable(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            ledger = PinnedLedger("exposure.sqlite", scratch)
            path = scratch.root / ledger.name
            turns = FixtureTurns(path, AUTHORITY, ledger=ledger)
            upstream = MagicMock()
            turns.dispatch(AUTHORITY, "ses_capture", self.first_turn(), upstream)
            with patch.object(sqlite3, "connect", side_effect=sqlite3.OperationalError("synthetic unavailable snapshot")):
                receipt = self.commit_report_with_retirement_fault(scratch, turns, ledger)
            report = json.loads((scratch.root.parent / "failure.json").read_text())
            self.assertEqual(report, {"phase": "failed", "exposure": {"status": "unavailable"}, "requests": []})
            self.assertFalse(ledger.publication_uncertain)
            self.assertFalse(turns.settlement_uncertain)
            info = path.stat()
            self.assertEqual(receipt["owned_ledger_identities"], [{"device": info.st_dev, "inode": info.st_ino}])
            self.assertNotIn("report", receipt)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT sequence, actual_input FROM exposure").fetchall(), [(1, None)])
            upstream.assert_called_once()

    def test_failed_report_save_does_not_retain_empty_uninitialized_scratch(self):
        with tempfile.TemporaryDirectory() as directory, capture_fixture.make_exposure_scratch(Path(directory)) as scratch:
            ledger = PinnedLedger("uninitialized.sqlite", scratch)
            primary = RuntimeError("synthetic capture failure")
            with patch.object(capture_fixture, "write_capture_evidence", side_effect=OSError(errno.EIO, "report failure")):
                retained = capture_fixture.record_capture_failure(scratch, "failure.json", None, True, primary, ledger,
                                                                  (None, None))
            self.assertFalse(retained)
            scratch.discard(ledger)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_observer_joins_serving_and_handlers_with_one_remaining_budget(self):
        with tempfile.TemporaryDirectory() as directory, patch("stock_worker_tools_capture.PORT", 0), \
                patch("stock_worker_tools_capture.time.monotonic", side_effect=[10, 13, 14]):
            observer = Observer("tools", Path(directory) / "exposure.sqlite")
            self.addCleanup(observer.server_close)
            serving, first, second = [MagicMock() for _ in range(3)]
            for thread in (serving, first, second):
                thread.is_alive.side_effect = [True, False]
            observer._handlers = [first, second]
            observer.stop(serving, deadline=15)
        serving.join.assert_called_once_with(5)
        first.join.assert_called_once_with(2)
        second.join.assert_called_once_with(1)

    def test_private_recovery_survives_fixture_scope_and_volatile_scratch_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            durable = Path(directory) / "evidence"
            volatile = Path(directory) / "volatile"
            for folder in (durable, volatile):
                folder.mkdir(mode=0o700)
            evidence = durable / "failure.json"
            result = subprocess.run((sys.executable, "-B", "-c",
                                     "from pathlib import Path\n"
                                     "from sys import argv\n"
                                     "from test_stock_worker_tools_guards import CaptureGuardTests\n"
                                     "CaptureGuardTests().assert_stalled_observer_retains_journal('handler', Path(argv[1]))",
                                     str(evidence)),
                                    cwd=Path(__file__).resolve().parent, env={"TMPDIR": str(volatile)},
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            shutil.rmtree(volatile)
            (journal,) = durable.glob("*/synthetic-exposure.sqlite")
            self.assertEqual(stat.S_IMODE(journal.parent.stat().st_mode), 0o700)
            with closing(sqlite3.connect(journal)) as db:
                self.assertEqual(db.execute("SELECT sequence, actual_input FROM exposure").fetchall(), [(1, None)])
            receipt = journal.parent / "recovery.json"
            self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
            details = json.loads(receipt.read_text())
            self.assertEqual(details["run_id"], journal.parent.name)
            self.assertEqual(details["exposure_ledger"], journal.name)
            scratch = details["terminal_scratch"]
            self.assertFalse(Path(scratch["path"]).exists())
            self.assertTrue(Path(scratch["path"]).is_relative_to(volatile))
            self.assertTrue(type(scratch["device"]) is int and type(scratch["inode"]) is int)
            socket_identity = details["terminal_socket"]
            self.assertEqual(Path(socket_identity["path"]), Path(scratch["path"]) / "t")
            self.assertTrue(type(socket_identity["device"]) is int and type(socket_identity["inode"]) is int)
            self.assertEqual(json.loads(evidence.read_text()),
                             {"phase": "failed", "exposure": {"status": "unavailable"}})

    def test_private_recovery_receipt_survives_unavailable_socket_probe(self):
        cases = (
            ("scratch mode changed", lambda root: root.chmod(0o750), nullcontext()),
            ("socket probe failed", None, patch("stock_worker_tools_capture.terminal_socket_identity",
                                               side_effect=OSError("synthetic private socket probe failure"))),
        )
        for reason, change_scratch, probe in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory, probe:
                observed = self.assert_stalled_observer_retains_journal(
                    "handler", Path(directory) / "failure.json", change_scratch=change_scratch,
                )
                ledger = observed["ledger"]
                with closing(sqlite3.connect(ledger)) as db:
                    self.assertEqual(db.execute("SELECT sequence, actual_input FROM exposure").fetchall(), [(1, None)])
                scratch = observed["terminal_scratch"]
                identity = scratch.stat()
                receipt = ledger.parent / "recovery.json"
                self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
                self.assertEqual(json.loads(receipt.read_text()), {
                    "run_id": ledger.parent.name,
                    "exposure_ledger": ledger.name,
                    "terminal_scratch": {"path": str(scratch), "device": identity.st_dev, "inode": identity.st_ino},
                    "terminal_socket": {"status": "unavailable"},
                })

    def assert_stalled_observer_retains_journal(self, stalled_in, evidence, *, change_scratch=None):
        entered = Event()
        released = Event()
        finished = Event()
        writer_done = Event()
        primary = RuntimeError("synthetic terminal failure")
        observed = {}
        accept = Observer.get_request

        def wait_for_release():
            entered.set()
            try:
                self.assertTrue(released.wait(5))
            finally:
                finished.set()

        def stall_serving(observer):
            client, address = accept(observer)
            wait_for_release()
            return client, address

        def stall_handler(handler):
            handler.server.requests.append({"synthetic_private_marker": "unsettled request"})
            if stalled_in != "writer":
                wait_for_release()
                return
            scratch = observed["scratch"]
            try:
                with handler.server.turns._lock, scratch.borrow() as (descriptor, _verify):
                    try:
                        with handler.server.turns._database(write=True) as db, db:
                            db.execute("UPDATE exposure SET actual_input = 7")
                            wait_for_release()
                    except FixtureMismatch as error:
                        observed["unfinished_write_refused"] = str(error) == "Capture exposure directory retired"
                    observed["borrowed_after_retirement"] = os.fstat(descriptor), os.get_inheritable(descriptor)
                    try:
                        with scratch.borrow():
                            observed["new_borrow_refused"] = False
                    except FixtureMismatch as error:
                        observed["new_borrow_refused"] = str(error) == "Capture exposure directory retired"
            finally:
                writer_done.set()

        def observe_scope(command, evidence_name, case, scratch, *, capture_date):
            observed["scratch"] = scratch
            return original_scope(command, evidence_name, case, scratch, capture_date=capture_date)

        def start_terminal(term, *_args):
            socket_path = Path(term.command[4])
            observed["terminal_scratch"] = socket_path.parent
            with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as listener:
                listener.bind(str(socket_path))

        def fail_terminal(_predicate, _description, observer):
            observed["ledger"] = observer.turns._path
            observed["observer"] = observer
            observed["snapshot"] = MagicMock(wraps=observer.turns.verified_evidence)
            observer.turns.verified_evidence = observed["snapshot"]
            history = stock_history([{"type": "message", "role": "user",
                                      "content": [{"type": "input_text", "text": PROMPT}]}])
            observer.turns.dispatch(AUTHORITY, "ses_capture", history, lambda _request: None)
            with socket.create_connection(observer.server_address, timeout=2) as client:
                client.sendall(b"GET /fixture HTTP/1.1\r\nHost: localhost\r\n\r\n")
                self.assertTrue(entered.wait(2))
            if change_scratch is not None:
                change_scratch(observed["terminal_scratch"])
            raise primary

        fixture = "stock_worker_tools_capture"
        terminal_server = MagicMock()
        terminal_server.poll.return_value = None
        original_scope = getattr(capture_fixture, "capture_in_scope", None)
        scope_probe = (patch.object(capture_fixture, "capture_in_scope", observe_scope) if stalled_in == "writer"
                       else nullcontext())
        stall = (patch.object(Observer, "get_request", stall_serving) if stalled_in == "serving"
                 else patch.object(WireHandler, "do_GET", stall_handler, create=True))
        with scope_probe, stall, patch(f"{fixture}.PORT", 0), patch(f"{fixture}.OBSERVER_STOP_SECONDS", .2, create=True), \
                patch.object(Terminal, "launch_server", return_value=terminal_server, create=True), \
                patch.object(Terminal, "await_server", create=True), \
                patch(f"{fixture}.stock_config", return_value={}), patch.object(Terminal, "start", start_terminal), \
                patch.object(Terminal, "run"), patch.object(Terminal, "await_screen", side_effect=fail_terminal), \
                patch("sys.stderr", StringIO()) as stderr, ThreadPoolExecutor() as pool:
            result = pool.submit(capture, ("/unused-stock-fixture",), evidence, "tools")
            try:
                with self.assertRaisesRegex(RuntimeError, "synthetic terminal failure") as raised:
                    result.result(timeout=2)
                self.assertIs(raised.exception, primary)
                ledger = observed["ledger"]
                self.assertTrue(ledger.is_file())
                self.assertEqual(stat.S_IMODE(ledger.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(ledger.stat().st_mode), 0o600)
                self.assertEqual(observed["observer"].socket.fileno(), -1)
                self.assertTrue(any(str(ledger.parent) in note for note in primary.__notes__))
                self.assertFalse(finished.is_set())
                observed["snapshot"].assert_not_called()
                if stalled_in == "writer":
                    self.assertTrue((ledger.parent / "recovery.json").is_file())
                self.assertEqual(json.loads(evidence.read_text()),
                                 {"phase": "failed", "exposure": {"status": "unavailable"}})
                self.assertEqual(stderr.getvalue(), "")
            finally:
                released.set()
                self.assertTrue(finished.wait(2))
                for root in {observed["ledger"].parent, observed["terminal_scratch"]}:
                    self.addCleanup(shutil.rmtree, root, ignore_errors=True)
                if stalled_in == "writer":
                    self.assertTrue(writer_done.wait(2))
        return observed

    def test_failed_capture_marks_damaged_journal_without_inventing_claims(self):
        def alter_ledger(path):
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE exposure SET actual_input = 12")

        for damage, status in ((alter_ledger, "corrupt"), (Path.unlink, "unavailable")):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                evidence = Path(directory) / "failure.json"
                primary, observed = self.capture_with_failed_send(evidence, damage=damage, retain=True)
                self.assertEqual(json.loads(evidence.read_text())["exposure"], {"status": status})
                self.assertIn(f"Synthetic exposure evidence {status}", primary.__notes__)
                path = observed["observer"].turns._path
                receipt = json.loads(path.with_name("recovery.json").read_text())
                self.assertEqual(receipt["exposure_ledger"], path.name)

    def test_failed_capture_never_changes_existing_evidence_leaf(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            existing = root / "preserve"
            existing.write_text("sentinel")
            evidence = root / "failure.json"
            evidence.symlink_to(existing)
            primary, _ = self.capture_with_failed_send(evidence, retain=True)
            self.assertTrue(evidence.is_symlink())
            self.assertEqual(existing.read_text(), "sentinel")
            self.assertTrue(any("Unable to save secondary evidence" in note for note in primary.__notes__))

    def test_capsule_cannot_run_from_checkout(self):
        with self.assertRaisesRegex(RuntimeError, "outside its fixed root-owned"):
            capsule()

    def test_copied_projection_mutates_only_the_exact_tls_function(self):
        source = ROOT / "oc_openai/responses.py"
        with tempfile.TemporaryDirectory() as work:
            location = Path(work) / "oc_openai"
            location.mkdir()
            copied = location / source.name
            before = source.read_text()
            copied.write_text(before)
            project_sources(Path(work))
            after = copied.read_text()
            marker = "def _connect(host, cancellation):\n"
            boundary = "\n\ndef _validate_http(response):"
            self.assertEqual(before.split(marker)[0], after.split(marker)[0])
            self.assertEqual(before.split(boundary)[1], after.split(boundary)[1])
            self.assertIn("stock_worker_tools_projection.py", after)
            compile(after, str(copied), "exec")
            copied.write_text(before.replace(marker, "def different_function():\n"))
            with self.assertRaisesRegex(RuntimeError, "TLS seam changed"):
                project_sources(Path(work))

    def test_source_inventory_covers_driver_and_real_admission(self):
        files = describe_source(ROOT)
        for name in ("oc-sandbox", "oc-openai-session.py", "oc_openai/session_protocol.py",
                     "oc_openai/session_broker.py", "tests/e2e/stock_worker_tools_guest.py",
                     "tests/e2e/stock_worker_tools_peer.py"):
            self.assertIn(name, files)


class DriverGuardTests(unittest.TestCase):
    def test_measured_admission_supervisor_and_driver_have_distinct_exact_argv(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "measured"
            project.mkdir()
            proc = root / "proc/25"
            proc.mkdir(parents=True)
            python = Path(sys.executable)
            (proc / "exe").symlink_to(python.resolve())
            (proc / "cwd").symlink_to(project)
            (proc / "status").write_text("Uid:\t1001\t1001\t1001\t1001\n")
            supervisor = project / projection_fixture.SUPERVISOR
            supervisor.write_text("measured supervisor")
            driver = project / projection_fixture.LAUNCH_DRIVER
            driver.parent.mkdir(parents=True)
            driver.write_text("measured fixture driver")
            state = SimpleNamespace(uid=1001, supervisor_sha256=projection_fixture.path_digest(supervisor),
                                    driver_sha256=projection_fixture.path_digest(driver))

            def argv(source, *arguments, executable=python):
                (proc / "cmdline").write_bytes(b"\0".join((os.fsencode(executable), b"-IB", os.fsencode(source),
                                                          *arguments, b"")))

            with patch.multiple(
                projection_fixture, PROJECTED_TREE=project, PYTHON=python, Path=lambda _: root / "proc",
                checked_node=MagicMock(), process_start=lambda _: 9,
            ):
                argv(supervisor, b"--admission", b"distrobox")
                projection_fixture.verify_supervisor(25, 9, state)
                for extra in ((), (b"--admission",), (b"--admission", b"--admission"), (b"--other",),
                              (b"--other", b"--admission")):
                    argv(supervisor, *extra)
                    with self.subTest(extra=extra), self.assertRaisesRegex(RuntimeError, "outside the measured"):
                        projection_fixture.verify_supervisor(25, 9, state)
                argv(supervisor, b"--admission", b"distrobox")
                (proc / "cmdline").write_bytes((proc / "cmdline").read_bytes().removesuffix(b"\0"))
                with self.assertRaisesRegex(RuntimeError, "outside the measured"):
                    projection_fixture.verify_supervisor(25, 9, state)
                for source, executable in ((driver, python), (supervisor, "/other/python3")):
                    argv(source, b"--admission", b"distrobox", executable=executable)
                    with self.assertRaisesRegex(RuntimeError, "outside the measured"):
                        projection_fixture.verify_supervisor(25, 9, state)
                argv(supervisor, b"--admission", b"distrobox")
                for start, uid in ((8, 1001), (9, 1002)):
                    refused = SimpleNamespace(uid=uid, supervisor_sha256=state.supervisor_sha256)
                    with self.assertRaisesRegex(RuntimeError, "outside the measured"):
                        projection_fixture.verify_supervisor(25, start, refused)
                argv(driver)
                projection_fixture.verify_process(25, 9, state, projection_fixture.LAUNCH_DRIVER,
                                                  state.driver_sha256)
                argv(driver, b"--admission")
                with self.assertRaisesRegex(RuntimeError, "outside the measured"):
                    projection_fixture.verify_process(25, 9, state, projection_fixture.LAUNCH_DRIVER,
                                                      state.driver_sha256)

    def test_measured_process_rejects_invalid_argument_types(self):
        for arguments in ([b"--admission"], (b"",), ("--admission",), (b"--admission\0",)):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(ValueError, "Invalid measured"):
                projection_fixture.verify_process(25, 9, None, "unused", "unused", arguments=arguments)

    def test_foreground_wait_returns_the_matching_terminal_capture(self):
        term = Terminal(Path("/tmp/unopened"), {})
        expected = "Start interactive OpenCode session for instance 'default'? [y/N]"
        with patch.object(term, "run", return_value=expected + "\n"):
            self.assertEqual(term.await_screen(lambda line: expected in line, "route approval"), expected + "\n")

    def test_http_status_survives_timeout_after_headers(self):
        request = {"host": "127.0.0.1", "port": 8401, "method": "GET",
                   "path": "/v1/models", "body": None, "token": "test"}
        response = MagicMock(status=200)
        response.read.side_effect = TimeoutError("body did not arrive")
        stdout = StringIO()
        with patch("http.client.HTTPConnection") as connection, patch("sys.stdout", stdout), \
                patch("sys.stdin", StringIO(json.dumps(request))):
            connection.return_value.getresponse.return_value = response
            exec(WIRE, {})
            connection.return_value.close.assert_called_once_with()
        self.assertEqual(json.loads(stdout.getvalue()), {"status": 200, "body": ""})

    def test_egress_probe_performs_only_bounded_socket_connect(self):
        stdout = StringIO()
        with patch("socket.create_connection") as connect, patch("sys.stdout", stdout), \
                patch("sys.stdin", StringIO('["192.0.2.1", 443]')):
            exec(TCP_CONNECT, {})
        connect.assert_called_once_with(("192.0.2.1", 443), timeout=3)
        self.assertTrue(json.loads(stdout.getvalue()))
        self.assertEqual([entry[0] for entry in connect.return_value.mock_calls], ["__enter__", "__exit__"])

    def test_held_reader_reap_escalates_and_bounds_both_waits(self):
        child = MagicMock()
        child.poll.return_value = None
        timeout = subprocess.TimeoutExpired("held-reader", 2)
        child.wait.side_effect = [timeout, timeout]
        with self.assertRaises(subprocess.TimeoutExpired):
            reap_held_child(child)
        self.assertEqual(child.mock_calls, [
            call.poll(), call.terminate(), call.wait(timeout=2), call.kill(), call.wait(timeout=2),
        ])

    def test_outside_tcp_connection_without_http_headers_is_still_reachable(self):
        request = {"host": "192.0.2.1", "port": 8401, "method": "GET",
                   "path": "/v1/models", "body": None, "token": "test"}
        stdout = StringIO()
        with patch("http.client.HTTPConnection") as connection, patch("sys.stdout", stdout), \
                patch("sys.stdin", StringIO(json.dumps(request))):
            connection.return_value.getresponse.side_effect = ConnectionResetError()
            exec(WIRE, {})
        self.assertIsNone(json.loads(stdout.getvalue())["status"])  # The earlier predicate accepted this.
        host, sibling = object(), object()
        with patch("stock_worker_tools_guest.tcp_connect", side_effect=[False, False, False, True]) as connect:
            with self.assertRaisesRegex(FixtureMismatch, "independently networked container connected"):
                verify_outside_candidates(host, sibling, ("192.0.2.1",))
        self.assertEqual(connect.call_args_list, [
            call(host, "127.0.0.1", 8401), call(sibling, "127.0.0.1", 8401),
            call(host, "192.0.2.1", 8401), call(sibling, "192.0.2.1", 8401),
        ])

    def test_direct_broker_control_authenticates_the_exact_private_frame(self):
        support = runpy.run_path(str(ROOT / "tests/test_openai_session_broker.py"))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        lease, fd = support["_make_lease"](root)
        self.addCleanup(os.close, fd)
        (root / "provider").mkdir()
        (root / "proof").mkdir()
        proof = os.urandom(32)
        (root / "proof/relay").write_bytes(proof)
        upstream = MagicMock(side_effect=AssertionError("Local model catalog must not dispatch upstream"))
        broker = SessionBroker(socket_path=root / "provider/provider.sock", relay_proof=proof,
                               worker_token="test-token", lease=lease, connection=support["_FakeConn"](upstream),
                               binding=object(), models=(MODEL,), profile_label=LABEL, policy=SessionPolicy(request_budget=_l1_test_budget()))
        broker.start()
        self.addCleanup(broker.close)
        # The earlier unframed probe closes regardless of whether the caller knows the actual proof.
        raw = (b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
               b"Authorization: Bearer test-token\r\n\r\n")
        self.assertEqual(broker_exchange(broker.socket_path, raw), b"")
        verify_direct_broker(root, "test-token")
        with patch("stock_worker_tools_guest.broker_exchange", return_value=b""):
            with self.assertRaisesRegex(FixtureMismatch, "framed private relay control"):
                verify_direct_broker(root, "test-token")
        upstream.assert_not_called()

    def test_foreground_checks_complete_disclosure_before_sending_yes(self):
        provider = (f"Provider {LABEL} [{PROVIDER}]: auth=subscription, "
                    f"policy=subscription (no verified spending ceiling) (models: {MODEL})")
        launch = (f"Initial active model: {PROVIDER}/{MODEL} | UI: OpenCode (default) | "
                  f"Workspace: automatic selection for {ascii(str(guest_fixture.PROJECTED_TREE))}")
        prompt = "Start interactive OpenCode session for instance 'default'? [y/N]"
        term = MagicMock()
        fallback = "No API-key fallback will be forwarded. Provider tokens stay on the workstation"
        valid = (provider, launch, fallback, "behind isolated relays.", prompt)
        for altered in (launch.replace(MODEL, MODEL + "-unexpected"), launch + "/unexpected",
                        launch.replace("automatic selection for", "explicit selection for")):
            with self.subTest(altered=altered), patch("stock_worker_tools_guest.assert_no_slot") as no_slot:
                term.await_screen.return_value = "\n".join(
                    (provider, altered, fallback, prompt))
                self.assertIn(f"Initial active model: {PROVIDER}/{MODEL}", altered)
                with self.assertRaisesRegex(FixtureMismatch, "differs from the approved launch"):
                    confirm_foreground(term, approve=True)
                term.type_line.assert_not_called()
                no_slot.assert_not_called()
        for altered in (valid[:1] + valid[:1] + valid[1:],
                        (launch, provider, *valid[2:]),
                        (*valid[:-1], prompt, "Unexpected trailing text"),
                        ("Excluded provider google/other", *valid),
                        (provider, launch, prompt, fallback)):
            with self.subTest(altered=altered), patch("stock_worker_tools_guest.assert_no_slot") as no_slot:
                term.await_screen.return_value = "\n".join(altered)
                with self.assertRaisesRegex(FixtureMismatch, "differs from the approved launch"):
                    confirm_foreground(term, approve=True)
                term.type_line.assert_not_called()
                no_slot.assert_not_called()
        term.await_screen.return_value = "\n".join(valid)
        with patch("stock_worker_tools_guest.assert_no_slot") as no_slot:
            confirm_foreground(term, approve=True)
        no_slot.assert_called_once_with()
        term.type_line.assert_called_once_with("y")
        term.type_line.reset_mock()
        with patch("stock_worker_tools_guest.assert_no_slot"):
            confirm_foreground(term, approve=False)
        term.type_line.assert_called_once_with("n")

    def test_foreground_launch_directory_is_explicit_and_absolute(self):
        term = Terminal(Path("/tmp/unused-stock-terminal"), {})
        with patch.object(term, "run") as run:
            term.start("/source/oc-sandbox", width=160, cwd=guest_fixture.PROJECTED_TREE)
            self.assertEqual(run.call_args.args[0:11],
                             ("new-session", "-d", "-s", "stock", "-x", "160", "-y", "38", "-c",
                              str(guest_fixture.PROJECTED_TREE), "/usr/bin/bash"))
            run.reset_mock()
            with self.assertRaisesRegex(ValueError, "absolute"):
                term.start("/source/oc-sandbox", cwd="relative")
            run.assert_not_called()

    def test_current_admission_disclosure_survives_terminal_wrapping(self):
        spec = ProviderInstanceSpec("openai", LABEL, True, "subscription")
        ready = InstancePreflight(spec, ReadinessState.READY, (MODEL,),
                                  route_policy="subscription (no verified spending ceiling)")
        config = ProviderConfig((spec,), {}, LaunchDefaults(("openai", LABEL), MODEL))
        adapter = MagicMock(requires_prepared_grant=False)
        adapter.is_qualified.return_value = True
        lines = []
        terminal = MagicMock()
        terminal.write.side_effect = lines.append
        terminal.confirm.side_effect = lambda prompt: lines.append(prompt + " [y/N]") or True
        plan_interactive_launch(
            instance_name="default", cwd="construct", provider_filter="", cli_ui_mode="default",
            config=config, adapters={"openai": adapter}, terminal=terminal,
            workspace_description=f"automatic selection for {ascii(str(guest_fixture.PROJECTED_TREE))}",
            preflight=lambda _adapter, _spec: ready,
        )
        wrapped = "\n".join(part for line in lines for part in textwrap.wrap(line, width=160))
        self.assertIn("No API-key fallback will be forwarded.", wrapped)
        screen = MagicMock()
        screen.await_screen.return_value = wrapped + "\n" * 33
        with patch("stock_worker_tools_guest.assert_no_slot"):
            confirm_foreground(screen, approve=False)
        screen.type_line.assert_called_once_with("n")

    def test_worker_directory_is_verified_before_any_worker_command(self):
        worker = {"Id": "worker", "Pod": "owned", "State": {"Running": True},
                  "Config": {"WorkingDir": "/wrong"}}
        relay = {"Id": "relay", "Pod": "owned", "State": {"Running": True}}
        with patch("stock_worker_tools_guest.run_worker") as run_worker:
            with self.assertRaisesRegex(FixtureMismatch, "working directory"):
                guest_fixture.verify_isolation(worker, relay)
            run_worker.assert_not_called()

    def test_idle_requires_the_final_title(self):
        pending = {"messages": [{"type": "idle"}], "info": {"title": "pending"}}
        complete = {"messages": [{"type": "idle"}], "info": {"title": TITLE}}
        observed = iter((pending, complete))
        with patch("stock_worker_tools_capture.time.sleep"):
            self.assertIs(await_idle(lambda: next(observed)), complete)

    def test_listener_accepts_exact_ipv4_loopback_and_rejects_wildcards(self):
        local = "0: 0100007F:20D1 00000000:0000 0A"
        self.assertIsNone(verify_loopback_listener(local))
        for wildcard in ("00000000", "00000000000000000000000000000000"):
            with self.subTest(wildcard=wildcard), self.assertRaisesRegex(FixtureMismatch, "only on IPv4 loopback"):
                verify_loopback_listener(local + f"\n1: {wildcard}:20D1 00000000:0000 0A")

    def test_failed_proof_preserves_primary_and_checks_all_cleanup(self):
        def action(log):
            executed.append(log)
            raise RuntimeError(log)

        executed = []
        primary = RuntimeError("primary fixture error")
        run_cleanup(primary, lambda: action("container"), lambda: action("lease"))
        self.assertEqual(str(primary), "primary fixture error")
        self.assertEqual(executed, ["container", "lease"])
        self.assertEqual(primary.__notes__, ["Fixture cleanup: RuntimeError: container",
                                            "Fixture cleanup: RuntimeError: lease"])

    def test_held_reader_requires_framed_http_and_sse_and_compiles(self):
        compile(HOLD_READER, "held-reader", "exec")
        self.assertIn("response.status != 200", HOLD_READER)
        self.assertIn("event: response.created", HOLD_READER)
        self.assertIn("'event': 'timeout'", HOLD_READER)
        self.assertIn("'event': 'closed'", HOLD_READER)


class PodMcsGuardTests(unittest.TestCase):
    def setUp(self):
        pod_id = "a" * 64
        process_prefix = "system_u:system_r:container_t:"
        mount_prefix = "system_u:object_r:container_file_t:"
        self.infra = {
            "Id": "b" * 64, "Pod": pod_id, "IsInfra": True,
            "ProcessLabel": process_prefix + "s0:c349,c422",
            "Image": "", "ImageName": "", "Path": "/catatonit", "Args": ["-P"],
            "Mounts": [], "HostConfig": {"Privileged": False},
        }
        self.worker = {"Id": "c" * 64, "Pod": pod_id, "IsInfra": False,
                       "ProcessLabel": process_prefix + "s0:c643,c775"}
        self.relay = {"Id": "d" * 64, "Pod": pod_id, "IsInfra": False,
                      "ProcessLabel": process_prefix + "s0:c349,c422",
                      "MountLabel": mount_prefix + "s0:c349,c422"}
        self.browser = {"Id": "e" * 64, "Pod": pod_id, "IsInfra": False,
                        "ProcessLabel": process_prefix + "s0:c17,c332"}
        self.details = [self.infra, self.worker, self.relay, self.browser]
        self.pod = {"Id": pod_id, "InfraContainerID": self.infra["Id"], "InfraConfig": {"PortBindings": {}},
                    "Containers": [{"Id": item["Id"]} for item in self.details]}

    def verify(self, *, details=None):
        verify_relay_mcs(self.pod, self.worker, self.relay, self.details if details is None else details)

    def test_measured_pause_label_was_rejected_by_old_all_sibling_predicate(self):
        level = self.relay["ProcessLabel"].split(":", 3)[-1]
        self.assertFalse(all(other["Id"] == self.relay["Id"] or other["ProcessLabel"].split(":", 3)[-1] != level
                             for other in self.details))
        self.verify()

    def test_rejects_changed_pause_process_image_mounts_or_privilege(self):
        changes = {
            "Image": "f" * 64, "ImageName": "substitute", "Path": "/bin/sh", "Args": ["-c"],
            "Mounts": [{"Destination": "/sandbox"}], "HostConfig": {"Privileged": True}, "IsInfra": False,
        }
        for field, value in changes.items():
            with self.subTest(field=field), self.assertRaisesRegex(FixtureMismatch, "qualified pause"):
                self.verify(details=[{**self.infra, field: value}, *self.details[1:]])

    def test_rejects_duplicate_missing_and_foreign_inspected_membership(self):
        with self.assertRaisesRegex(FixtureMismatch, "inspection changed membership"):
            self.verify(details=[*self.details[:-1], self.infra])
        with self.assertRaisesRegex(FixtureMismatch, "inspection changed membership"):
            self.verify(details=[*self.details[:-1], {**self.browser, "Pod": "f" * 64}])
        with self.assertRaisesRegex(FixtureMismatch, "Duplicate infrastructure"):
            self.verify(details=[*self.details[:-1], {**self.browser, "IsInfra": True}])
        self.pod["Containers"].append({"Id": self.relay["Id"]})
        with self.assertRaisesRegex(FixtureMismatch, "membership is missing or ambiguous"):
            self.verify()

    def test_rejects_real_sibling_collision_with_categories_in_reverse_order(self):
        self.browser["ProcessLabel"] = self.relay["ProcessLabel"].replace("c349,c422", "c422,c349")
        with self.assertRaisesRegex(FixtureMismatch, "shared with an application sibling"):
            self.verify()

    def test_rejects_unqualified_real_sibling_category(self):
        for suffix in ("s0", "s0:c3,c3", "s0:c17,c1024"):
            with self.subTest(suffix=suffix), self.assertRaisesRegex(FixtureMismatch, "category"):
                self.verify(details=[*self.details[:-1], {**self.browser, "ProcessLabel":
                                     "system_u:system_r:container_t:" + suffix}])


def nft_table():
    name = "oc_gemini_fixture"
    base = {"family": "inet", "table": name}
    rules = [
        {**base, "chain": "output", "expr": [
            {"match": {"left": {"meta": {"key": "oifname"}}, "op": "==", "right": "lo"}},
            {"accept": None},
        ]},
        {**base, "chain": "output", "expr": [
            {"match": {"left": {"ct": {"key": "direction"}}, "op": "==", "right": "reply"}},
            {"match": {"left": {"payload": {"protocol": "tcp", "field": "sport"}}, "op": "==", "right": 22}},
            {"match": {"left": {"ct": {"key": "state"}}, "op": "in", "right": "established"}},
            {"accept": None},
        ]},
    ]
    return [{"table": {"family": "inet", "name": name}}, *(
        {"chain": {**base, "name": hook, "type": "filter", "hook": hook, "prio": 0, "policy": "drop"}}
        for hook in ("output", "forward")), *({"rule": rule} for rule in rules)]


class FirewallGuardTests(unittest.TestCase):
    def test_accepts_only_expected_loopback_and_management_reply(self):
        table = nft_table()
        expected = firewall_shape(json.dumps({"nftables": table}))
        self.assertEqual(len(expected), 64)
        table[-1]["rule"]["expr"][0]["match"]["right"] = "original"
        with self.assertRaisesRegex(RuntimeError, "Unexpected exception"):
            firewall_shape(json.dumps({"nftables": table}))


class ProtocolGuardTests(unittest.TestCase):
    workspace = "/sandbox/construct"
    tools = [
        {"type": "function", "name": name, "parameters": {"type": "object", "properties": properties}}
        for name, properties in (
            ("patch", {"patchText": {"type": "string"}}),
            ("read", {"path": {"type": "string"}}),
            ("shell", {"command": {"type": "string"}, "timeout": {"type": "integer"},
                       "workdir": {"type": "string"}}),
        )
    ]

    def setUp(self):
        self.script = ToolScript(self.workspace)
        self.base = {"model": MODEL, "store": False, "stream": True,
                     "input": [{"role": "user", "content": PROMPT}], "tools": self.tools}

    def request(self, count):
        value = deepcopy(self.base)
        for stage in range(count):
            value["input"].extend([
                {"type": "function_call", "name": TOOL_NAMES[stage], "call_id": call_id(stage),
                 "arguments": json.dumps(self.script.arguments[stage])},
                {"type": "function_call_output", "call_id": call_id(stage),
                 "output": expected_result(stage, self.workspace)},
            ])
        return value

    def test_public_fixture_script_requires_exact_results_and_auxiliary_title(self):
        self.script.respond({**self.base, "tools": [], "input": [{"role": "user", "content": TITLE_PROMPT}]})
        for stage in range(4):
            self.script.respond(self.request(stage))
        self.script.verify_done()
        extra_inference = self.request(3)
        with self.assertRaisesRegex(FixtureMismatch, "Unexpected stock inference"):
            self.script.respond(extra_inference)

    def test_rejects_changed_tool_result_before_sending_later_tool(self):
        self.script.respond(self.request(0))
        invalid = self.request(1)
        invalid["input"][-1]["output"] += "changed"
        with self.assertRaisesRegex(FixtureMismatch, "patch result differed"):
            self.script.respond(invalid)
        self.assertEqual(len(self.script.requests), 1)

    def test_negative_hosted_fixture_precedes_rejection_with_a_valid_buffered_worker_call(self):
        events = list(refused_events("hosted", self.base, self.workspace))
        self.assertEqual(events[-2]["item"]["name"], "patch")
        self.assertIn(REFUSED_FILE, events[-2]["item"]["arguments"])
        projector = SessionStreamProjector(model=MODEL, local_response_id="resp_local_probe",
                                           vault=ReasoningVault(), allowed_tools=frozenset({"patch"}))
        observed = [frame for item in events[:-1] for frame in projector.feed(item)]
        self.assertNotIn(b"function_call", b"".join(observed))
        with self.assertRaisesRegex(StreamAborted, "unsupported_event"):
            projector.feed(events[-1])

    def test_hosted_event_cannot_release_earlier_buffered_tool_frames(self):
        for event in ("response.web_search_call.completed", "response.mcp_call.completed",
                      "response.code_interpreter_call.completed"):
            with self.subTest(event=event):
                projector = SessionStreamProjector(model=MODEL, local_response_id="resp_local_probe",
                                                   vault=ReasoningVault(), allowed_tools=frozenset({"patch"}))
                sequence = list(response_events(0, {"patchText": "synthetic"}))
                observed = [frame for item in sequence[:-1] for frame in projector.feed(item)]
                self.assertNotIn(b"function_call", b"".join(observed))
                with self.assertRaises(StreamAborted):
                    projector.feed({"type": event})


if __name__ == "__main__":
    unittest.main()
