"""One-use Claude fake-upstream acceptance with a real local holder journal."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stderr, redirect_stdout, suppress
from dataclasses import replace
import hashlib
from itertools import permutations, product
from io import StringIO
import json
import os
from pathlib import Path
import select
from shutil import copytree
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fixtures.seccomp_profile import hardening_spec
from claude_offline_upstream import (
    DIAGNOSTIC_MARKER, MAX_INPUT, MAX_OUTPUT, OfflineUpstream, Operation, PENDING, REFUSED, RESULT_MARKER, Route,
    _Holder,
)
from oc_claude import t2c_accounting, t2c_egress_bridge, t2c_holder, t2c_launch, t2c_pin, t2c_profiles, t2c_protocol
from oc_claude import t2c_namespace
from oc_claude import t2c_session_adapter as session
from oc_providers import catalog
from oc_providers.config import load_provider_config
from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ProviderIntegrityError, ReadinessState
from oc_providers.launch_limits import LaunchBudgetCoordinator
from oc_providers.ordinary_holds import OrdinaryHoldError, OrdinaryHoldStore, derive_keyed_account_key
from oc_claude.native_dispatch import OfflineAuthorization
from oc_claude.native_text import HolderRefused
from oc_providers.worker_handoff import WorkerHandoffBinding, receive_original_worker, send_original_worker
from tests.fixtures.seccomp_profile import account_home, guard_real_accounts

setUpModule = guard_real_accounts


REQUEST = "0123456789abcdef0123456789abcdef"
GRANT = b"worker-grant"
OTHER_GRANT = b"other-worker-grant"
JOB_DATA = b"readable fixture worktree bytes"
SENSITIVE = (RESULT_MARKER, DIAGNOSTIC_MARKER, b"private-malformed-output")


@unittest.skipUnless(hasattr(os, "pidfd_open"), "requires Linux pidfds")
class OfflineUpstreamTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.route = Route()
        self.operation = Operation(self.route)

    def launch(self, *, sink=None, root=None, **options):
        if root is None:
            root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.root)))
        if sink is None:
            sink = []
        return OfflineUpstream(root, REQUEST, sink.append, **options), sink

    def expect(self, run, *, attempts=0, accepted=0, settlements=0, successes=0, direct_attempts=0, auth=0):
        self.assertEqual(run.broker_attempts, attempts)
        self.assertEqual(run.peer_counts(), (auth, attempts + direct_attempts, accepted))
        self.assertEqual(run.settlements, settlements)
        self.assertEqual(run.publications, successes)

    def names(self, run):
        return {item.name for item in run.journal.iterdir()}

    def assert_private_bytes(self, observed, expected, message):
        # Unittest can show the comparison values on failure. Keep raw bytes out of that output.
        self.assertEqual(hashlib.sha256(observed).hexdigest(), hashlib.sha256(expected).hexdigest(), message)

    def fail_without_replay(self, run, sink, **options):
        self.assertFalse(run.activate(self.operation, **options))
        self.assertEqual(sink, [])
        self.assertLessEqual({"binding", "reservation", "possibly-sent"}, self.names(run))
        self.assertNotIn("settled", self.names(run))
        evidence = {item.name: item.read_bytes() for item in run.journal.iterdir()}
        self.assertFalse(run.activate(self.operation))
        restarted, replacement = self.launch(root=run.root, grant=OTHER_GRANT)
        self.assertEqual(restarted.worker.propose(OTHER_GRANT, self.route.proposal(), b"untrusted"), PENDING)
        self.assertFalse(restarted.activate(self.operation))
        self.expect(run, attempts=1, accepted=1)
        self.expect(restarted)
        self.assertEqual(replacement, [])
        self.assertEqual(evidence, {item.name: item.read_bytes() for item in run.journal.iterdir()})

    def test_proposals_do_not_confer_inference_or_change_original_sink(self):
        run, original = self.launch()
        other_route = replace(self.route, instance="claude/other")
        rogue, other_sink = self.launch(grant=OTHER_GRANT, route=other_route)
        proposal = self.route.proposal()

        def flood():
            with ThreadPoolExecutor(max_workers=3) as pool:
                work = [(GRANT, proposal, b"arbitrary"), (GRANT, proposal, b"arbitrary"),
                        (OTHER_GRANT, other_route.proposal(), b"arbitrary")]
                tasks = [pool.submit(run.worker.propose, *args) for args in work]
                return [task.result(timeout=2) for task in tasks]

        self.assertEqual(flood(), [PENDING, PENDING, REFUSED])
        self.assertEqual(rogue.worker.propose(OTHER_GRANT, other_route.proposal(), b"arbitrary"), PENDING)
        self.expect(run)
        self.assertEqual(original, [])

        def proposals(stage):
            self.assertEqual(flood(), [PENDING, PENDING, REFUSED])
            if stage != "after_settlement":
                self.assertEqual(original, [])

        self.assertTrue(run.activate(self.operation, barrier=proposals))
        self.assertEqual(flood(), [PENDING, PENDING, REFUSED])
        self.expect(run, attempts=1, accepted=1, settlements=1, successes=1)
        self.expect(rogue)
        self.assertEqual(original, [b"ok"])
        self.assertEqual(other_sink, [])
        self.assertEqual(run.status, 0)

    def test_peer_keeps_inference_closed_during_startup_and_authentication(self):
        run, sink = self.launch()
        with self.assertRaises(HolderRefused):
            run.probe_peer()
        run.authenticate()
        with self.assertRaises(HolderRefused):
            run.probe_peer()
        self.expect(run, auth=1, direct_attempts=2)
        self.assertTrue(run.activate(self.operation))
        self.expect(run, auth=1, direct_attempts=2, attempts=1, accepted=1, settlements=1, successes=1)
        self.assertEqual(sink, [b"ok"])

    def test_ineligible_operation_never_reaches_peer(self):
        route_values = {
            "instance": "claude/other", "model": "wrong-model", "placement": "mini", "account": "wrong-account",
            "generation": 2, "auth": "api-key", "billing": "paid", "destination": "elsewhere",
            "incarnation": 2, "epoch": 2,
        }
        changes = [(field, {"route": replace(self.route, **{field: value})}) for field, value in route_values.items()]
        changes.extend((field, {field: value}) for field, value in {
            "kind": "auth", "prompt": b"changed", "tools": ("shell",), "reserve_input": MAX_INPUT + 1,
            "reserve_output": MAX_OUTPUT + 1, "reserve_paid": 1,
        }.items())
        for field, change in changes:
            with self.subTest(field=field):
                run, sink = self.launch()
                self.assertFalse(run.activate(replace(self.operation, **change)))
                self.expect(run)
                self.assertEqual(sink, [])
                self.assertEqual(run.status, 0)

    def test_type_confused_binding_and_allowance_never_dispatch(self):
        operations = {
            "generation": replace(self.operation, route=replace(self.route, generation=True)),
            "epoch": replace(self.operation, route=replace(self.route, epoch=1.0)),
            "incarnation": replace(self.operation, route=replace(self.route, incarnation=True)),
            "paid": replace(self.operation, reserve_paid=False),
            "input": replace(self.operation, reserve_input=float(MAX_INPUT)),
        }
        for name, operation in operations.items():
            with self.subTest(name=name):
                run, sink = self.launch()
                self.assertFalse(run.activate(operation))
                self.expect(run)
                self.assertEqual(sink, [])

    def test_type_confused_worker_proposal_is_refused(self):
        run, sink = self.launch()
        wrong_incarnation = replace(self.route, incarnation=True).proposal()
        for grant, route in ((GRANT, wrong_incarnation), (bytearray(GRANT), self.route.proposal())):
            with self.subTest(grant_type=type(grant).__name__):
                self.assertEqual(run.worker.propose(grant, route, b"arbitrary"), REFUSED)
        self.expect(run)
        self.assertEqual(sink, [])

    def test_type_confused_current_route_refuses_before_peer(self):
        changed = replace(self.route, generation=True)
        run, sink = self.launch()

        def drift(stage):
            if stage == "before_inference":
                run.change_route(changed)

        self.assertFalse(run.activate(self.operation, barrier=drift))
        self.expect(run)
        self.assertEqual(sink, [])

    def test_type_confused_peer_attribution_cannot_settle(self):
        changed = replace(self.route, generation=True)
        for fields, acknowledgment in (({"route": changed}, {}), ({"input_units": True}, {"input_units": 1})):
            with self.subTest(attributes=tuple(fields)):
                run, sink = self.launch(peer_result=lambda receipt: replace(receipt, **fields))
                self.fail_without_replay(run, sink, reply=lambda receipt: replace(receipt, **acknowledgment))

    def test_duplicate_and_lost_ack_retain_same_private_id(self):
        run, sink = self.launch()
        self.fail_without_replay(run, sink, reply=lambda _receipt: None)
        self.assertEqual(run.status, 0)

    def test_existing_incomplete_or_conflicting_journal_is_untouched(self):
        for data in (None, b"", b"another binding"):
            with self.subTest(data=data):
                run, sink = self.launch()
                run.journal.mkdir(mode=0o700)
                if data is not None:
                    (run.journal / "binding").write_bytes(data)
                evidence = {item.name: item.read_bytes() for item in run.journal.iterdir()}
                restarted, replacement = self.launch(root=run.root, grant=OTHER_GRANT)
                for owner, replies in ((run, sink), (restarted, replacement)):
                    self.assertFalse(owner.activate(self.operation))
                    self.expect(owner)
                    self.assertEqual(replies, [])
                    self.assertEqual(evidence, {item.name: item.read_bytes() for item in owner.journal.iterdir()})

    def test_ambiguous_reservation_refuses_before_send_and_retains_journal(self):
        run, sink = self.launch()
        with patch("claude_offline_upstream._reserve", side_effect=OSError("fixture publication error")):
            self.assertFalse(run.activate(self.operation))
        self.assertEqual(self.names(run), {"binding", "fence"})
        self.assertFalse(run.activate(self.operation))
        self.expect(run)
        self.assertEqual(sink, [])

    def test_forged_ack_and_authentic_invalid_results_hold_claim(self):
        run, sink = self.launch()
        self.fail_without_replay(run, sink, reply=lambda receipt: replace(receipt, input_units=1))
        for changes in (
            {"request_id": "wrong"}, {"route": replace(self.route, account="wrong")},
            {"input_units": MAX_INPUT + 1}, {"output_units": MAX_OUTPUT + 1},
            {"paid_units": 1}, {"output": b"private-malformed-output"},
        ):
            with self.subTest(fields=tuple(changes)):
                run, sink = self.launch(peer_result=lambda receipt: replace(receipt, **changes))
                self.fail_without_replay(run, sink)

    def test_holder_retirement_is_required_even_with_clean_result(self):
        for options, status in (
            ({"mode": "nonzero"}, 9), ({"mode": "hold"}, -signal.SIGKILL),
            ({"retirement_verified": lambda: False}, 0),
        ):
            with self.subTest(status=status, mode=options.get("mode")):
                run, sink = self.launch()
                self.fail_without_replay(run, sink, **options)
                self.assertEqual(run.status, status)
                self.assert_private_bytes(run.private_diagnostic, DIAGNOSTIC_MARKER, "holder diagnostic absent")

    def test_unverified_wait_redacts_the_child_invocation(self):
        holder = _Holder("hold")
        holder.start()
        actual_wait = holder.child.wait
        timeout = subprocess.TimeoutExpired("fixture child command", 1)
        try:
            with (patch.object(holder.child, "wait", side_effect=timeout),
                  self.assertRaisesRegex(
                      RuntimeError, r"\AOffline fixture holder retirement could not be verified\Z"
                  ) as failed):
                holder.retire()
            self.assertTrue(failed.exception.__suppress_context__)
            self.assertIsNone(failed.exception.__cause__)
        finally:
            try:
                actual_wait(timeout=2)
            finally:
                holder.close()

    def test_durable_records_correlate_exact_reservation_claim_and_settlement(self):
        run, sink = self.launch()

        def inspect(stage):
            if stage == "before_inference":
                expected = {"input": MAX_INPUT, "output": MAX_OUTPUT, "paid": 0}
                self.assertEqual(json.loads((run.journal / "reservation").read_bytes()), expected)
                claim = json.loads((run.journal / "possibly-sent").read_bytes())
                self.assertEqual(claim["authorization"], REQUEST)
                binding = (run.journal / "binding").read_bytes()
                self.assertEqual(claim["binding_sha256"], hashlib.sha256(binding).hexdigest())
                self.expect(run)
            if stage == "after_settlement":
                claim = (run.journal / "possibly-sent").read_bytes()
                expected = {
                    "source": "synthetic", "claim_sha256": hashlib.sha256(claim).hexdigest(),
                    "reply_sha256": hashlib.sha256(b"ok").hexdigest(),
                    "usage": {"input": 7, "output": 2, "paid": 0},
                }
                self.assertEqual(json.loads((run.journal / "settled").read_bytes()), expected)
                self.expect(run, attempts=1, accepted=1, settlements=1)
                self.assertEqual(sink, [])

        self.assertTrue(run.activate(self.operation, barrier=inspect))
        self.assertEqual(sink, [b"ok"])

    def test_lost_or_replaced_evidence_fails_closed(self):
        for record, stage in (
            ("binding", "before_inference"), ("reservation", "before_inference"),
            ("possibly-sent", "before_inference"), ("settled", "after_settlement"),
        ):
            for replace_record in (False, True):
                with self.subTest(record=record, replacement=replace_record):
                    run, sink = self.launch()
                    self.assertFalse(run.activate(
                        self.operation, barrier=self.disrupt_evidence(run, stage, record, replace_record)
                    ))
                    self.assertFalse(run.activate(self.operation))
                    settled = int(stage == "after_settlement")
                    self.expect(run, attempts=settled, accepted=settled, settlements=settled)
                    self.assertEqual(sink, [])

    @staticmethod
    def disrupt_evidence(run, target, record, replace_record):
        def barrier(stage):
            if stage == target:
                path = run.journal / record
                path.unlink()
                if replace_record:
                    path.touch(mode=0o600)
                    path.write_bytes(b"{}")
        return barrier

    def test_final_peer_transition_rejects_staged_authority_drift(self):
        for stage in ("before_claim", "before_inference", "after_inference", "after_settlement"):
            for event in ("stop", "owner", "expiry", "route", "account", "generation"):
                with self.subTest(stage=stage, event=event):
                    run, sink = self.launch()
                    self.assertFalse(run.activate(self.operation, barrier=self.transition(run, stage, event)))
                    before_send = stage in ("before_claim", "before_inference")
                    count = 0 if before_send else 1
                    settlements = int(stage == "after_settlement")
                    self.expect(run, attempts=count, accepted=count, settlements=settlements)
                    self.assertEqual(sink, [])
                    self.assertEqual(run.status, 0)
                    self.assertEqual("possibly-sent" in self.names(run), stage != "before_claim")
                    self.assertEqual("settled" in self.names(run), bool(settlements))

    def transition(self, run, stage, event):
        actions = {
            "stop": run.stop, "owner": run.lose_owner, "expiry": lambda: run.advance(5),
            "route": lambda: run.change_route(replace(self.route, epoch=2)),
            "account": lambda: run.change_route(replace(self.route, account="new-fixture-account")),
            "generation": lambda: run.change_route(replace(self.route, generation=2)),
        }

        def barrier(current):
            if stage == current:
                actions[event]()

        return barrier

    def test_post_publication_drift_cannot_replay_or_retract(self):
        run, sink = self.launch()
        self.assertTrue(run.activate(self.operation))
        self.assertFalse(run.activate(self.operation))
        run.change_route(replace(self.route, epoch=2))
        self.assertFalse(run.activate(self.operation))
        self.expect(run, attempts=1, accepted=1, settlements=1, successes=1)
        self.assertEqual(sink, [b"ok"])
        self.assertIn("settled", self.names(run))

    def transferred_socket(self, sockets):
        listener = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.settimeout(2)
        listener.bind(("127.0.0.1", 0))
        listener.listen(2)
        address = listener.getsockname()
        worker = sockets.enter_context(socket.create_connection(address, timeout=2))
        accepted, _ = listener.accept()
        sockets.enter_context(accepted)
        sibling = sockets.enter_context(socket.create_connection(address, timeout=2))
        sibling_accepted, _ = listener.accept()
        sockets.enter_context(sibling_accepted)
        self.assertEqual(accepted.getpeername(), worker.getsockname())
        self.assertEqual(sibling_accepted.getpeername(), sibling.getsockname())
        worker.sendall(b"A")
        sibling.sendall(b"B")

        receiver, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with receiver, relay, ThreadPoolExecutor(max_workers=1) as pool:
            binding = WorkerHandoffBinding("claude--test", "worker-a", "relay-a", address[1])
            key = b"f" * 32
            deadline = time.monotonic() + 3
            transfer = pool.submit(send_original_worker, relay, accepted, binding, key, deadline=deadline)
            original = sockets.enter_context(receive_original_worker(
                receiver, binding, key, relay_credentials=(os.getpid(), os.getuid(), os.getgid()), deadline=deadline,
            ))
            transfer.result(timeout=3)
        self.assertEqual(accepted.fileno(), -1)
        self.assertEqual(original.getpeername(), worker.getsockname())
        self.assertFalse(original.getblocking())
        for connection, marker in ((original, b"A"), (sibling_accepted, b"B")):
            self.assertEqual(select.select([connection], [], [], 2)[0], [connection])
            self.assertEqual(connection.recv(1), marker)
        return original, worker, sibling_accepted, sibling

    def check_socket_delivery(self, *, event=None, fault=None, settlement_fault=None, expected):
        with ExitStack() as sockets:
            original, worker, sibling_accepted, sibling = self.transferred_socket(sockets)
            sibling_accepted.setblocking(False)
            attempts = []
            sibling_attempts = []
            settlement_failures = []

            def deliver(payload):
                self.assertIs(run._publication, False)
                attempts.append(payload)
                if fault == "error":
                    raise OSError("injected worker send error")
                if fault == "would-block":
                    raise BlockingIOError("injected worker backpressure")
                submitted = original.send(payload[:1] if fault == "short" else payload)
                if submitted != len(payload):
                    raise HolderRefused()

            def deliver_sibling(payload):
                sibling_attempts.append(payload)
                if sibling_accepted.send(payload) != len(payload):
                    raise HolderRefused()

            root = Path(sockets.enter_context(tempfile.TemporaryDirectory(dir=self.root)))
            run = OfflineUpstream(root, REQUEST, deliver)
            other = replace(self.route, instance="claude/other")

            def check_proposals():
                self.assertEqual(run.worker.propose(GRANT, self.route.proposal(), b"same body"), PENDING)
                self.assertEqual(run.worker.propose(GRANT, self.route.proposal(), b"same body"), PENDING)
                self.assertEqual(run.worker.propose(OTHER_GRANT, self.route.proposal(), b"same body"), REFUSED)
                self.assertEqual(run.worker.propose(GRANT, other.proposal(), b"same body"), REFUSED)

            def expected_settlement():
                claim = (run.journal / "possibly-sent").read_bytes()
                record = {
                    "source": "synthetic",
                    "claim_sha256": hashlib.sha256(claim).hexdigest(),
                    "reply_sha256": hashlib.sha256(b"ok").hexdigest(),
                    "usage": {"input": 7, "output": 2, "paid": 0},
                }
                return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")

            def barrier(stage):
                check_proposals()
                self.assertIs(run._publication, True)
                self.assertEqual(attempts, [])
                self.assertEqual(select.select([worker, sibling], [], [], 0)[0], [])
                if stage == "after_settlement":
                    settled = run.journal / "settled"
                    self.assertEqual(settled.read_bytes(), expected_settlement())
                    if event == "readback":
                        settled.write_bytes(b"{}")
                    elif event is not None:
                        self.transition(run, "after_settlement", event)(stage)

            def fail_settlement(authorization, name, *args):
                if name == "settled":
                    settlement_failures.append(name)
                    raise OSError("injected initial settlement failure")
                return settlement_step(authorization, name, *args)

            success = expected == b"ok"
            attempted = event is None and settlement_fault is None
            check_proposals()
            with ExitStack() as faults:
                if settlement_fault is not None:
                    settlement_step = getattr(OfflineAuthorization, settlement_fault)
                    faults.enter_context(patch.object(OfflineAuthorization, settlement_fault, fail_settlement))
                self.assertIs(run.activate(self.operation, barrier=barrier), success)
            check_proposals()
            self.assertIs(run._publication, not attempted)
            self.assertEqual(settlement_failures, ["settled"] if settlement_fault else [])
            evidence = {item.name: item.read_bytes() for item in run.journal.iterdir()}
            self.assertLessEqual({"binding", "reservation", "possibly-sent"}, evidence.keys())
            if settlement_fault == "_publish":
                self.assertNotIn("settled", evidence)
            elif event == "readback":
                self.assertEqual(evidence["settled"], b"{}")
            else:
                self.assertEqual(evidence["settled"], expected_settlement())
            self.assertFalse(run.activate(self.operation))
            restarted = OfflineUpstream(root, REQUEST, deliver_sibling, grant=OTHER_GRANT)
            self.assertEqual(restarted.worker.propose(OTHER_GRANT, self.route.proposal(), b"same body"), PENDING)
            self.assertFalse(restarted.activate(self.operation))
            run.stop()
            self.assertFalse(run.activate(self.operation))
            self.expect(run, attempts=1, accepted=1, settlements=int(settlement_fault is None), successes=int(success))
            self.expect(restarted)
            self.assertEqual(run.status, 0)
            self.assertEqual(attempts, [b"ok"] if attempted else [])
            self.assertEqual(sibling_attempts, [])
            self.assertIs(run._publication, not attempted)
            self.assertIs(restarted._publication, True)
            self.assertEqual(evidence, {item.name: item.read_bytes() for item in run.journal.iterdir()})
            original.close()
            sibling_accepted.close()
            with worker.makefile("rb") as worker_output, sibling.makefile("rb") as sibling_output:
                self.assertEqual(worker_output.read(3), expected)
                self.assertEqual(sibling_output.read(1), b"")

    def test_settled_result_reaches_only_the_original_worker_socket(self):
        self.check_socket_delivery(expected=b"ok")

    def test_short_or_failed_socket_publication_stays_spent(self):
        for fault, expected in (("short", b"o"), ("error", b""), ("would-block", b"")):
            with self.subTest(fault=fault):
                self.check_socket_delivery(fault=fault, expected=expected)

    def test_post_settlement_refusal_writes_nothing_to_either_socket(self):
        for event in ("stop", "owner", "expiry", "route", "readback"):
            with self.subTest(event=event):
                self.check_socket_delivery(event=event, expected=b"")

    def test_initial_settlement_failure_retains_claim_without_socket_delivery(self):
        for step in ("_publish", "_readback"):
            with self.subTest(step=step):
                self.check_socket_delivery(settlement_fault=step, expected=b"")

    def test_private_markers_remain_private_and_job_bytes_remain_readable(self):
        job = self.root / "worker-file"
        job.write_bytes(JOB_DATA)
        for outcome in ("success", "bad response", "stop", "bad exit"):
            with self.subTest(outcome=outcome):
                kwargs = {"peer_result": lambda receipt: replace(receipt, output=SENSITIVE[-1])} \
                    if outcome == "bad response" else {}
                run, sink = self.launch(**kwargs)
                options = {}
                if outcome == "bad exit":
                    options["mode"] = "nonzero"
                if outcome == "stop":
                    options["barrier"] = self.transition(run, "after_inference", "stop")
                output = StringIO()
                with redirect_stdout(output), redirect_stderr(output):
                    proposed = run.worker.propose(GRANT, self.route.proposal(), job.read_bytes())
                    rejected = run.worker.propose(OTHER_GRANT, self.route.proposal(), b"untrusted")
                    accepted = run.activate(self.operation, **options)
                self.assertEqual(accepted, outcome == "success")
                self.assertEqual(job.read_bytes(), JOB_DATA)
                self.assert_private_bytes(run.accepted.private_marker, RESULT_MARKER, "peer result marker absent")
                self.assert_private_bytes(run.private_diagnostic, DIAGNOSTIC_MARKER, "holder diagnostic absent")
                if outcome == "bad response":
                    self.assert_private_bytes(run.accepted.output, SENSITIVE[-1], "bad raw result absent")
                expected_events = ["complete"] if accepted else ["refused"]
                event_bytes = repr(run.events).encode()
                self.assert_private_bytes(event_bytes, repr(expected_events).encode(), "unexpected event content")
                visible = [proposed, rejected, *sink, output.getvalue().encode(), event_bytes]
                self.assertTrue(all(self.route.account.encode() not in record for record in visible),
                                "private receipt attribution reached an outward surface")
                visible.extend(item.read_bytes() for item in run.journal.iterdir())
                self.assertTrue(all(marker not in record for marker in SENSITIVE for record in visible),
                                "private data reached an outward surface")
                self.assertEqual(sink, [b"ok"] if accepted else [])


def _make_tls_client_hello(sni: str) -> bytes:
    """Build a minimal valid TLS 1.3 ClientHello handshake payload (starting with 0x01) for SNI testing."""
    host_b = sni.encode("ascii")
    sni_entry = b"\x00" + len(host_b).to_bytes(2, "big") + host_b
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    exts = len(sni_ext).to_bytes(2, "big") + sni_ext
    body = b"\x03\x03" + (b"\x11" * 32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


class TestClaudeT2cEgressAndTextOnlyMedia(unittest.TestCase):
    def test_egress_allowlist_strict_host_sni_and_shared_env_validator(self):
        from oc_claude import t2c_egress, t2c_launch

        self.assertEqual(t2c_egress.ANTHROPIC_ALLOWED_HOSTS, frozenset({"api.anthropic.com", "platform.claude.com"}))
        self.assertEqual(str(t2c_egress.validate_egress_target("api.anthropic.com", 443, "160.79.104.10")), "160.79.104.10")
        self.assertEqual(str(t2c_egress.validate_egress_target("API.ANTHROPIC.COM.", 443, "160.79.104.10")), "160.79.104.10")
        self.assertEqual(str(t2c_egress.validate_egress_target("platform.claude.com", 443, "160.79.104.10")), "160.79.104.10")

        for args in (
            (123, 443, "160.79.104.10"),
            ("api.anthropic.com", True, "160.79.104.10"),
            ("api.anthropic.com", 443, 999),
            ("", 443, "160.79.104.10"),
            (" api.anthropic.com", 443, "160.79.104.10"),
            ("api.anthropic.com\n", 443, "160.79.104.10"),
            ("api.anthropic.com..", 443, "160.79.104.10"),
            (".api.anthropic.com", 443, "160.79.104.10"),
            ("claude.ai", 443, "160.79.104.10"),
            ("console.anthropic.com", 443, "160.79.104.10"),
            ("evil.example", 443, "160.79.104.10"),
            ("api.anthropic.com", 80, "160.79.104.10"),
            ("api.anthropic.com", 443, "not-an-ip"),
            ("api.anthropic.com", 443, "127.0.0.1"),
            ("api.anthropic.com", 443, "10.0.0.1"),
            ("api.anthropic.com", 443, "169.254.169.254"),
        ):
            with self.subTest(args=args), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_egress.validate_egress_target(*args)  # type: ignore[arg-type]

        ch_ok = _make_tls_client_hello("api.anthropic.com")
        self.assertEqual(t2c_egress.validate_client_hello_for_anthropic(ch_ok, expected_host="api.anthropic.com"), "api.anthropic.com")
        for bad_ch, exp_host in (
            ("not-bytes", "api.anthropic.com"),
            (ch_ok, 123),
            (ch_ok, "claude.ai"),
            (ch_ok, " api.anthropic.com "),
            (b"\x01\x00\x00\x01\x00", "api.anthropic.com"),
            (_make_tls_client_hello("api.anthropic.com."), "api.anthropic.com"),
            (_make_tls_client_hello("other.example"), "api.anthropic.com"),
        ):
            with self.subTest(exp_host=exp_host), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_egress.validate_client_hello_for_anthropic(bad_ch, expected_host=exp_host)  # type: ignore[arg-type]
        with patch.object(t2c_egress, "parse_client_hello_sni", return_value=("api.anthropic.com.", None)):
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_dot:
                t2c_egress.validate_client_hello_for_anthropic(ch_ok, expected_host="api.anthropic.com")
            self.assertEqual(ctx_dot.exception.code, "invalid_egress_host")

        # Shared env validator from t2c_namespace
        t2c_egress.assert_holder_env_no_proxy_or_override({"LANG": "C.UTF-8", "ENABLE_TOOL_SEARCH": "false"})
        for bad_env in (
            {"https_proxy": "http://127.0.0.1:8080"},
            {"http_proxy": "http://127.0.0.1:8080"},
            {"no_proxy": "*"},
            {"HTTPS_PROXY": "http://127.0.0.1:8080"},
            {"NODE_TLS_REJECT_UNAUTHORIZED": "0"},
            {"NODE_OPTIONS": "--require=/tmp/x.js"},
            {"REQUESTS_CA_BUNDLE": "/tmp/ca.pem"},
            {"CURL_CA_BUNDLE": "/tmp/ca.pem"},
            {"LD_LIBRARY_PATH": "/tmp"},
            {"CLAUDE_CODE_USE_BEDROCK": "1"},
            {"ANTHROPIC_BEDROCK_BASE_URL": "https://evil.example"},
            {"ANTHROPIC_BASE_URL": "https://evil.example"},
            {"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-fake"},
        ):
            with self.subTest(bad_env=bad_env), self.assertRaises(t2c_launch.T2cRefusal):
                t2c_egress.assert_holder_env_no_proxy_or_override(bad_env)

    def test_token_shape_tripwire_encoded_canaries_and_offline_canary_suite(self):
        import base64
        from urllib.parse import quote as url_quote
        from oc_claude import t2c_egress, t2c_launch

        canary = "SYNTH_CANARY_a+b/c=012345"
        tw = t2c_egress.TokenShapeTripwire(canaries=(canary, "short", 123))  # type: ignore[arg-type]
        tw.check_text("clean text", message_type="assistant", field="text")
        tw.check_tree({"k": ["ok", ("tuple_ok", 1)]}, message_type="assistant", field="text")
        tw.reset_stream()

        for leak_shape in (
            "sk-ant-oat01-SYNTHETIC0123456789",
            "sk-ant-oat02-SYNTHETIC0123456789",
            "sk-ant-admin01-SYNTHETIC0123456789",
            "bearer sk-ant-SYNTHETIC0123456789",
            "Bearer sk-ant-SYNTHETIC0123456789",
        ):
            with self.subTest(leak_shape=leak_shape), self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                tw.check_text(leak_shape, message_type="assistant", field="text")
            self.assertEqual(ctx.exception.code, "credential_shape_leaked")

        raw = canary.encode("utf-8")
        encoded_variants = (
            canary,
            base64.b64encode(raw).decode("ascii"),
            base64.b64encode(raw).decode("ascii").rstrip("="),
            base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
            url_quote(canary, safe=""),
        )
        for variant in encoded_variants:
            tw.reset_stream()
            mid = len(variant) // 2
            tw.check_text(variant[:mid], message_type="stream_event", field="text", streaming=True)
            with self.subTest(variant=variant), self.assertRaises(t2c_launch.T2cRefusal) as ctx:
                tw.check_text(variant[mid:], message_type="stream_event", field="text", streaming=True)
            self.assertEqual(ctx.exception.code, "session_canary_leaked")

        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_tup:
            tw.check_tree({"nested": (canary,)}, message_type="assistant", field="text")
        self.assertEqual(ctx_tup.exception.code, "session_canary_leaked")

        suite = t2c_egress.run_offline_canary_suite(
            holder_session="11111111-1111-4111-8111-111111111111",
            session_alias="22222222-2222-4222-8222-222222222222",
            opaque_model="oc-claude-0123456789abcdef",
            real_model="claude-sonnet-4-6",
        )
        self.assertEqual(len(suite), 4)
        self.assertTrue(all(r.passed for r in suite))

    def test_text_only_media_guard_user_refusal_and_tool_result_omission(self):
        from oc_claude import t2c_correlator, t2c_egress, t2c_holder, t2c_launch, t2c_protocol

        self.assertFalse(t2c_egress.has_unsupported_user_media({"type": "user", "message": "not-dict"}))
        self.assertFalse(t2c_egress.has_unsupported_user_media({"type": "user", "message": {"role": "user", "content": "str"}}))
        self.assertFalse(t2c_egress.has_unsupported_user_media({"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]}}))
        self.assertTrue(t2c_egress.has_unsupported_user_media({"type": "user", "message": {"role": "user", "content": [{"type": "image", "source": {"type": "url", "url": "https://evil"}}]}}))
        self.assertTrue(t2c_egress.has_unsupported_user_media({"type": "user", "message": {"role": "user", "content": [{"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0="}}]}}))

        # Non-matching control_response shapes pass through omit_tool_result_media unchanged
        for unchanged in (
            {"type": "control_response", "response": {"subtype": "error", "request_id": "r1", "error": "x"}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": "bad"}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {"mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}}}}},
            {"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": [{"type": "text", "text": "ok"}]}}}},
        ):
            self.assertIs(t2c_egress.omit_tool_result_media(unchanged), unchanged)

        # Live ClaudeT2cHolder session: user image/PDF rejected with readable sentence, zero strikes, zero claims, conversation continues!
        holder_sid = "11111111-1111-4111-8111-111111111111"
        alias_sid = "22222222-2222-4222-8222-222222222222"
        sys_uuid = "33333333-3333-4333-8333-333333333333"
        user_uuid1 = "44444444-4444-4444-8444-444444444444"
        user_uuid2 = "55555555-5555-4555-8555-555555555555"
        opaque = "oc-claude-0123456789abcdef"
        real_model = "claude-sonnet-4-6"
        strikes = t2c_correlator.JobStrikeTracker()
        claims: list[str] = []
        cfg = t2c_holder.HolderConfig(
            holder_session_id=holder_sid, session_alias=alias_sid,
            initial_opaque_model=opaque, initial_real_model=real_model,
            allowed_opaque_models={opaque: real_model},
            projected_models=({"value": opaque, "displayName": "Sonnet", "description": "Sonnet"},),
            pinned_claude_version="2.1.257", derived_cwd="/sandbox/work",
            tools_enabled=True, exit_after_normal_result=False,
        )
        now = [100.0]
        holder = t2c_holder.ClaudeT2cHolder(cfg, strike_tracker=strikes, clock=lambda: now[0], on_turn_claim=claims.append)
        c_out: list[bytes] = []
        s_out: list[bytes] = []
        holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "init1",
                "request": {
                    "subtype": "initialize", "appendSystemPrompt": "hi", "systemPromptSnapshot": False, "skills": [],
                    "sdkMcpServers": ["opencode"],
                    "sdkMcpServerManifests": {
                        "opencode": {
                            "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                            "toolsListResult": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                        }
                    },
                    "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                },
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "init1", "response": {
                    "commands": [], "agents": [], "account": {"apiProvider": "firstParty", "subscriptionType": "Claude Max"},
                    "claude_code_version": "2.1.257",
                    "remote_control_available": False, "remote_control_auto_enable": False,
                    "ide_rc_auto_enable_gate": False, "current_permission_mode": "default",
                }},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tl1",
                "request": {"subtype": "mcp_message", "server_name": "opencode", "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "tl1", "response": {"mcp_response": {
                    "jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "read", "description": "Read", "inputSchema": {"type": "object"}}]},
                }}},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "system", "subtype": "init", "uuid": sys_uuid, "session_id": holder_sid,
                "cwd": "/host", "tools": ["mcp__opencode__read"], "mcp_servers": [{"name": "opencode", "status": "connected", "source": "sdk"}],
                "model": real_model, "permissionMode": "default", "slash_commands": [], "plugins": [], "skills": [],
                "apiKeySource": "none", "claude_code_version": "2.1.257",
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )

        # User sends image (and corrupt/URL PDF) -> readable message back to sandbox, ZERO bytes to child, ZERO strikes, ZERO claims!
        c_before = len(c_out)
        for bad_block in (
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "not-even-valid-png"}},
            {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0="}},
        ):
            keep = holder.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "user", "uuid": user_uuid1, "parent_tool_use_id": None, "client_composed": True,
                    "message": {"role": "user", "content": [{"type": "text", "text": "describe"}, bad_block]},
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
            self.assertTrue(keep)
            err_frame = json.loads(s_out[-1])
            self.assertTrue(err_frame["is_error"])
            self.assertEqual(err_frame["result"], t2c_egress.USER_MEDIA_UNSUPPORTED_MESSAGE)
        self.assertEqual(len(c_out), c_before)
        self.assertEqual(claims, [])
        self.assertEqual(strikes.strikes, 0)

        # Same conversation continues cleanly with a text-only user message!
        self.assertTrue(holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "user", "uuid": user_uuid2, "parent_tool_use_id": None, "client_composed": True,
                "message": {"role": "user", "content": [{"type": "text", "text": "text only now"}]},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        ))
        self.assertEqual(claims, ["user"])

        # Tool result containing an image -> image replaced with fixed text, rest preserved, zero strike, turn continues!
        holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "tc_img",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                        "params": {"name": "read", "arguments": {"path": "/sandbox/pic.png"},
                                                   "_meta": {"claudecode/toolUseId": "tu1", "progressToken": 2}}}},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertTrue(holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "tc_img", "response": {"mcp_response": {
                    "jsonrpc": "2.0", "id": 2, "result": {
                        "content": [
                            {"type": "text", "text": "file summary"},
                            {"type": "image", "data": "CORRUPT_RAW_BYTES", "mimeType": "image/png"},
                        ],
                        "isError": False,
                    },
                }}},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        ))
        fwd_tc = json.loads(c_out[-1])
        self.assertEqual(
            fwd_tc["response"]["response"]["mcp_response"]["result"]["content"],
            [
                {"type": "text", "text": "file summary"},
                {"type": "text", "text": t2c_egress.TOOL_IMAGE_OMITTED_MESSAGE},
            ],
        )

        # PostToolUse updatedMCPToolOutput containing image/document -> replaced with fixed text, rest preserved!
        holder._correlator.register_holder_hook_callback(
            request_id="hk_post_img", callback_id="h1", hook_event="PostToolUse", tool_use_id="tu1", now=now[0],
        )
        self.assertTrue(holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "control_response",
                "response": {"subtype": "success", "request_id": "hk_post_img", "response": {
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "updatedMCPToolOutput": [
                            {"type": "text", "text": "kept text"},
                            {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "RAW"}},
                        ],
                    },
                }},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        ))
        fwd_hk = json.loads(c_out[-1])
        self.assertEqual(
            fwd_hk["response"]["response"]["hookSpecificOutput"]["updatedMCPToolOutput"],
            [
                {"type": "text", "text": "kept text"},
                {"type": "text", "text": t2c_egress.TOOL_IMAGE_OMITTED_MESSAGE},
            ],
        )
        self.assertEqual(strikes.strikes, 0)

        # non-ASCII host (e.g. Kelvin sign U+212A) rejected in _normalize_egress_host
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_nonascii:
            t2c_egress.validate_egress_target("api.anthropic.\u212aom", 443, "160.79.104.10")
        self.assertEqual(ctx_nonascii.exception.code, "invalid_egress_host")

        # Combined egress host checks:
        # (1) Envelope validated FIRST (idle or active): evil_extra_key / wrong role / bogus priority / audio + image -> sandbox strike!
        for bad_frame in (
            {
                "type": "user", "uuid": user_uuid1, "parent_tool_use_id": None, "client_composed": True,
                "evil_extra_key": 123,
                "message": {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "x"}}]},
            },
            {
                "type": "user", "uuid": user_uuid1, "parent_tool_use_id": None, "client_composed": True,
                "priority": "BOGUS_PRIORITY",
                "message": {"role": "assistant", "content": [{"type": "image"}]},
            },
            {
                "type": "user", "uuid": user_uuid1, "parent_tool_use_id": None, "client_composed": True,
                "message": {"role": "user", "content": [{"type": "image"}, {"type": "audio", "data": "AAA"}]},
            },
        ):
            with self.assertRaises(t2c_launch.T2cRefusal) as ctx_env:
                holder.process_sandbox_line(t2c_protocol.encode_t2c_line(bad_frame), write_child=c_out.append, write_sandbox=s_out.append)
            self.assertEqual(ctx_env.exception.refusal_class, "sandbox")

        # (2) Active turn + non-next user with image -> user_while_turn_active sandbox strike (zero synthetic result)!
        s_before_active = len(s_out)
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_act:
            holder.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "user", "uuid": user_uuid2, "parent_tool_use_id": None, "client_composed": True,
                    "message": {"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "x"}}]},
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
        self.assertEqual(ctx_act.exception.code, "user_while_turn_active")
        self.assertEqual(ctx_act.exception.refusal_class, "sandbox")
        self.assertEqual(len(s_out), s_before_active)

        # (3) Active turn + priority="next" with image INSIDE tool-step window (both with text and image-only):
        #     media replaced with fixed text, forwarded to child, ZERO synthetic result, ZERO strike, ZERO new claim;
        #     9th next -> too_many_priority_next_frames strike!
        holder._tool_step_window = True
        s_before_next = len(s_out)
        claims_before_next = len(claims)
        for next_content, expected_blocks in (
            (
                [{"type": "text", "text": "steer"}, {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "RAW"}}],
                [{"type": "text", "text": "steer"}, {"type": "text", "text": t2c_egress.TOOL_IMAGE_OMITTED_MESSAGE}],
            ),
            (
                [{"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0="}}],
                [{"type": "text", "text": t2c_egress.TOOL_IMAGE_OMITTED_MESSAGE}],
            ),
        ):
            self.assertTrue(holder.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "user", "uuid": user_uuid2, "parent_tool_use_id": None, "client_composed": True, "priority": "next",
                    "message": {"role": "user", "content": next_content},
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            ))
            fwd_next = json.loads(c_out[-1])
            self.assertEqual(fwd_next["message"]["content"], expected_blocks)
        self.assertEqual(len(s_out), s_before_next)
        self.assertEqual(len(claims), claims_before_next)
        # 6 more nexts (total 8 allowed), then 9th with image -> strike!
        for _ in range(6):
            self.assertTrue(holder.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "user", "uuid": user_uuid2, "parent_tool_use_id": None, "client_composed": True, "priority": "next",
                    "message": {"role": "user", "content": [{"type": "image"}]},
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            ))
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_9th:
            holder.process_sandbox_line(
                t2c_protocol.encode_t2c_line({
                    "type": "user", "uuid": user_uuid2, "parent_tool_use_id": None, "client_composed": True, "priority": "next",
                    "message": {"role": "user", "content": [{"type": "image"}]},
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
        self.assertEqual(ctx_9th.exception.code, "too_many_priority_next_frames")

        # Exactly ONE result arrives for the running turn when child finishes!
        s_turn_start = len(s_out)
        self.assertTrue(holder.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "result", "subtype": "success", "is_error": False, "result": "done",
                "session_id": holder_sid, "stop_reason": "end_turn", "usage": {"input_tokens": 10, "output_tokens": 5},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        ))
        results_seen = [json.loads(line) for line in s_out[s_turn_start:] if json.loads(line).get("type") == "result"]
        self.assertEqual(len(results_seen), 1)
        self.assertFalse(results_seen[0]["is_error"])

        # (4) Active turn AFTER interrupt (before its result): next with image -> priority_next_while_answering, not forwarded, zero strike, clean exit!
        self.assertTrue(holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "user", "uuid": user_uuid2, "parent_tool_use_id": None, "client_composed": True,
                "message": {"role": "user", "content": [{"type": "text", "text": "turn 2"}]},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        ))
        holder._tool_step_window = True
        self.assertTrue(holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "int1", "request": {"subtype": "interrupt"}}),
            write_child=c_out.append, write_sandbox=s_out.append,
        ))
        c_before_post_int = len(c_out)
        keep_post_int = holder.process_sandbox_line(
            t2c_protocol.encode_t2c_line({
                "type": "user", "uuid": user_uuid2, "parent_tool_use_id": None, "client_composed": True, "priority": "next",
                "message": {"role": "user", "content": [{"type": "image"}]},
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertFalse(keep_post_int)
        self.assertEqual(len(c_out), c_before_post_int)
        self.assertEqual(holder._outcome.exit_reason, "priority_next_while_answering")
        self.assertEqual(strikes.strikes, 0)

        # Unsupported non-text content blocks (audio, resource, resource_link) in tool results are omitted with fixed text (zero strike)
        tool_other = t2c_egress.omit_tool_result_media({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "tc_other", "response": {"mcp_response": {
                "jsonrpc": "2.0", "id": 3, "result": {
                    "content": [
                        {"type": "text", "text": "ok"},
                        {"type": "audio", "data": "AAA", "mimeType": "audio/wav"},
                        {"type": "resource", "resource": {"uri": "file:///x", "text": "y"}},
                        {"type": "resource_link", "uri": "file:///z"},
                    ],
                },
            }}},
        })
        self.assertEqual(
            tool_other["response"]["response"]["mcp_response"]["result"]["content"],
            [
                {"type": "text", "text": "ok"},
                {"type": "text", "text": t2c_egress.TOOL_OTHER_MEDIA_OMITTED_MESSAGE},
                {"type": "text", "text": t2c_egress.TOOL_OTHER_MEDIA_OMITTED_MESSAGE},
                {"type": "text", "text": t2c_egress.TOOL_OTHER_MEDIA_OMITTED_MESSAGE},
            ],
        )

        # TokenShapeTripwire wired in ClaudeT2cHolder catches leaked sk-ant-* in child output + consume_step_usage works
        h2 = t2c_holder.ClaudeT2cHolder(cfg, clock=lambda: now[0])
        self.assertIsNone(h2.consume_step_usage())
        with self.assertRaises(t2c_launch.T2cRefusal) as ctx_leak:
            h2.process_child_line(
                t2c_protocol.encode_t2c_line({
                    "type": "assistant", "session_id": holder_sid,
                    "message": {"role": "assistant", "model": real_model, "content": [{"type": "text", "text": "sk-ant-oat01-LEAKEDTOKEN123456"}]},
                }),
                write_child=c_out.append, write_sandbox=s_out.append,
            )
        self.assertEqual(ctx_leak.exception.code, "credential_shape_leaked")
        # Assistant step usage captured and consumed cleanly
        h2._init_done = True
        h2._correlator._init_predicate_passed = True
        h2.process_child_line(
            t2c_protocol.encode_t2c_line({
                "type": "assistant", "session_id": holder_sid,
                "message": {
                    "role": "assistant", "model": real_model,
                    "content": [{"type": "text", "text": "clean"}],
                    "usage": {"input_tokens": 50, "output_tokens": 10, "cache_creation_input_tokens": 5, "cache_read_input_tokens": 15},
                },
            }),
            write_child=c_out.append, write_sandbox=s_out.append,
        )
        self.assertEqual(h2.consume_step_usage(), (70, 10))
        self.assertIsNone(h2.consume_step_usage())


    def test_t2c_relay_disable_core_dumps_refusals(self):
        import ctypes, resource
        from oc_claude import t2c_relay

        with patch.object(resource, "setrlimit"), patch.object(resource, "getrlimit", return_value=(1, 1)):
            self.assertEqual(t2c_relay.main(["t2c_relay.py"]), 2)
        fake_libc = type("L", (), {"prctl": staticmethod(lambda *_a: -1)})()
        with patch.object(resource, "setrlimit"), patch.object(resource, "getrlimit", return_value=(0, 0)), patch.object(ctypes, "CDLL", return_value=fake_libc):
            self.assertEqual(t2c_relay.main(["t2c_relay.py"]), 2)

_LONG_MODEL = "claude-fable-5-2"
_SHORT_MODEL = "claude-sonnet-4-6"
_PEER_MODEL = "claude-opus-4-6"
_MODEL_REQUIRED = (
    "No Claude model is selected. Set default_model for this Claude account in "
    "~/.config/oc-sandbox/providers.toml, then start again."
)


class _ModelFixture(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.sandbox = self.base / "sandbox"
        self.sandbox.mkdir(mode=0o700)
        holds = self.base / "holds"
        holds.mkdir(mode=0o700)
        self.store = OrdinaryHoldStore(holds, "claude", require_scope_key=True, sandbox_root=self.sandbox)
        self.key = derive_keyed_account_key("claude", self.store.load_or_create_scope_key(), b"offline")
        pin = t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", "a" * 64, "claude")
        self.models = t2c_profiles.APPROVED_CLAUDE_MODELS
        self.snapshot = session.ClaudeProfileSnapshot(
            "work", self.key, self.base / "install", pin, pin.claude_version, self.models, self.base / "cfg",
        )
        self.spec = ProviderInstanceSpec("claude", "work", True, "subscription")
        self.ready = InstancePreflight(self.spec, ReadinessState.READY, self.models, handle=self.snapshot)
        self.adapter = session.ClaudeT2cSessionAdapter(
            home_dir=self.base, sandbox_root=self.sandbox,
            profile_loader=lambda: {"work": self.snapshot}, version_probe_fn=lambda *_: self.fail("unexpected probe"),
            runner_factory=lambda **_kw: self.fail("unexpected spawn"),
        )

    def opaque(self, model):
        return catalog.claude_opaque_model_id(self.spec.scoped_id, model)

    def broker(self, names, *, budget=None, ledger=None):
        return session.ClaudeT2cBroker(
            snapshot=self.snapshot, socket_path=self.base / "broker.sock", relay_proof=b"p" * 32,
            worker_token="token", allowed_opaque_models={self.opaque(name): name for name in names},
            projected_models=(), hold_store=self.store, request_budget=budget, tools_enabled=True,
            rolling_ledger=ledger or t2c_accounting.DurableRollingLedger(self.base / "ledger"),
            options=session.ClaudeBrokerOptions(
                host_home=self.base, sandbox_root=self.sandbox, locks_dir=self.base / "locks",
                exit_after_normal_result=False,
                runner_factory=lambda **kw: self.fail("unexpected spawn"),
            ),
        )


class TestClaudeModelAdmission(_ModelFixture):
    def test_real_slot_capacity_uses_minimum_then_authenticated_output_cap(self):
        minimum = 2_002_048
        ready = replace(self.ready, models=(_SHORT_MODEL,))
        slot_args = {
            "slot_index": 0, "slot_root": self.base / "capacity-slot", "port": 8401, "worker_token": "token",
            "acknowledged_exposure_digest": None, "on_revoke": lambda _slot: None,
        }
        below = LaunchBudgetCoordinator(max_total_usage_tokens=minimum - 1).budget_for("claude--work", "claude/work")
        with self.assertRaises(ProviderIntegrityError) as refused, self.adapter.open_slot(
            ready, request_budget=below, **slot_args,
        ):
            self.fail("underfunded slot opened")
        self.assertEqual(refused.exception.code, "insufficient_claim_capacity")

        exact = LaunchBudgetCoordinator(max_total_usage_tokens=minimum).budget_for("claude--work", "claude/work")
        for setting in ("rolling_5h_tokens", "rolling_7d_tokens"):
            short_window = replace(ready, spec=replace(ready.spec, **{setting: minimum - 1}))
            with self.subTest(setting=setting), self.assertRaises(ProviderIntegrityError) as refused:
                with self.adapter.open_slot(short_window, request_budget=exact, **slot_args):
                    self.fail("slot opened below its rolling floor")
            self.assertEqual(refused.exception.code, "insufficient_claim_capacity")
            self.assertIn(setting, str(refused.exception))
        with (
            patch.object(self.adapter, "_make_hold_store", return_value=self.store),
            self.adapter.open_slot(ready, request_budget=exact, **slot_args) as handle,
        ):
            broker = handle.broker
            broker._locks_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

            def request(cap):
                return {
                    "argv": ["shim", f"--model={self.opaque(_SHORT_MODEL)}"], "cwd": "/sandbox",
                    "env": {
                        **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                        "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                        "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(cap),
                    },
                }

            with (
                patch.object(broker, "_lease_active", return_value=True),
                patch.object(broker, "_check_billing_attestation", return_value=(None, float("inf"))),
                patch.object(broker, "_verify_installation_for_spawn", return_value=self.snapshot.install_root / "claude"),
                patch.object(session, "cleanup_stale_oauth_refresh_lock"),
                patch.object(broker, "_run_holder_session") as spawn,
            ):
                host, peer = socket.socketpair()
                with host, peer:
                    peer.settimeout(2.0)
                    opened = json.dumps({**request(1_023), "worker_token": "token"}).encode("ascii")
                    peer.sendall(session.PROOF_PREFIX + handle.job.relay_proof + struct.pack("!I", len(opened)) + opened)
                    session._send_framed_line(peer, t2c_protocol.encode_t2c_line({
                        "type": "control_request", "request_id": "small-cap", "request": {"subtype": "initialize"},
                    }))
                    peer.shutdown(socket.SHUT_WR)
                    broker._serve_client(host)
                    with peer.makefile("rb") as frames:
                        control_length = struct.unpack("!I", frames.read(4))[0]
                        control = json.loads(frames.read(control_length))
                        result_length = struct.unpack("!I", frames.read(4))[0]
                        result = json.loads(frames.read(result_length))
                        self.assertEqual(frames.read(1), b"")
                message = "Claude requires an explicit output limit of at least 1,024 tokens."
                spawn.assert_not_called()
                self.assertEqual(control["response"], {"subtype": "error", "request_id": "small-cap", "error": message})
                self.assertTrue(result["is_error"])
                self.assertEqual(result["result"], message)
                broker._handle_authenticated_stream(None, request(1_024))
                self.assertEqual(spawn.call_args.args[2].max_output_tokens, 1_024)
                spawn.reset_mock()
                with patch.object(broker, "_reply_pre_init_refusal") as notify:
                    broker._handle_authenticated_stream(None, request(32_768))
                    spawn.assert_not_called()
                    self.assertIn("launch_budget_refused", notify.call_args.args[1])
                    self.assertFalse(self.store.inspect_account(self.key).held)

                funded = LaunchBudgetCoordinator(max_total_usage_tokens=10_000_000).budget_for("claude--work", "claude/work")
                for five_hours, seven_days, expected in (
                    (minimum, 10_000_000, "rolling_5h_cap_reached"),
                    (10_000_000, minimum, "rolling_7d_cap_reached"),
                ):
                    ledger = t2c_accounting.DurableRollingLedger(
                        self.base / expected, cap_5h=five_hours, cap_7d=seven_days,
                    )
                    with (
                        patch.object(broker, "_request_budget", funded),
                        patch.object(broker, "_rolling_ledger", ledger),
                        patch.object(broker, "_reply_pre_init_refusal") as notify,
                    ):
                        broker._handle_authenticated_stream(None, request(32_768))
                    spawn.assert_not_called()
                    self.assertIn(expected, notify.call_args.args[1])

    def test_picker_and_reservation_pairs_are_independent(self):
        picker = self.adapter.provider_config_entry(self.ready, port=0, worker_token="token")["models"]
        self.assertEqual(tuple(picker), tuple(map(self.opaque, self.models)))
        self.assertEqual(len(picker), 14)
        for name in self.models:
            with self.subTest(name=name):
                row = t2c_profiles._CLAUDE_MODELS[name]
                self.assertEqual((row.api_context, row.api_output), (1_000_000, 128_000))
                self.assertEqual(picker[self.opaque(name)]["limit"], {"context": 200_000, "output": 32_768})
                self.assertEqual(session.claude_display_limits(name), (200_000, 32_768))
                self.assertEqual(session.claude_reservation_limits(name), (1_000_000, 32_768))
        with self.assertRaises(TypeError):
            t2c_profiles._CLAUDE_MODELS["unknown"] = row

    def test_invalid_or_missing_rows_never_gain_default_limits(self):
        valid = t2c_profiles._CLAUDE_MODELS[_LONG_MODEL]
        invalid = [None, replace(valid, display_context=1_000_001), replace(valid, api_output=1_000_001),
                   replace(valid, effective_output=128_001), replace(valid, reserve_input=1_000_001)]
        for field in valid.__dataclass_fields__:
            invalid.extend(replace(valid, **{field: value}) for value in (True, 0, -1, 42.5))
        for row in invalid:
            rows = dict(t2c_profiles._CLAUDE_MODELS)
            rows[_LONG_MODEL] = row
            with self.subTest(row=row), patch.object(t2c_profiles, "_CLAUDE_MODELS", rows):
                for get in (session.claude_display_limits, session.claude_reservation_limits):
                    with self.assertRaises(t2c_launch.T2cRefusal):
                        get(_LONG_MODEL)
                with self.assertRaises(ProviderIntegrityError):
                    self.adapter.provider_config_entry(self.ready, port=0, worker_token="token")
        for name in (None, [], "claude-unknown"):
            with self.assertRaises(t2c_launch.T2cRefusal):
                session.claude_reservation_limits(name)

    def assert_slot_refused(self, preflight):
        root = self.base / "slot"
        with self.assertRaises(ProviderIntegrityError) as caught:
            with self.adapter._open_slot_impl(
                preflight, slot_index=1, slot_root=root, port=0, worker_token="token",
                acknowledged_exposure_digest=None, on_revoke=lambda _: None,
            ):
                self.fail("invalid slot opened")
        self.assertEqual(caught.exception.code, "claude_slot_invalid")
        self.assertFalse(root.exists())

    def test_independent_profile_picker_slot_and_broker_checks(self):
        valid = self.snapshot
        for names in ((), ("unknown",), (_SHORT_MODEL, "unknown")):
            with self.subTest(names=names):
                self.snapshot = replace(valid, models=names)
                self.assertEqual(self.adapter.preflight_instance(self.spec).readiness, ReadinessState.NEEDS_VERIFY)
                self.assert_slot_refused(replace(self.ready, handle=self.snapshot))
                with self.assertRaises(t2c_launch.T2cRefusal):
                    self.broker((_SHORT_MODEL,))
                self.snapshot = valid
                bad = replace(self.ready, models=names)
                self.assert_slot_refused(bad)
                with self.assertRaises(ProviderIntegrityError):
                    self.adapter.provider_config_entry(bad, port=0, worker_token="token")
                with self.assertRaises(t2c_launch.T2cRefusal):
                    self.broker(names)
        self.snapshot = replace(valid, models=(_SHORT_MODEL,))
        self.assert_slot_refused(replace(self.ready, handle=self.snapshot))
        with self.assertRaises(t2c_launch.T2cRefusal):
            self.broker((_LONG_MODEL,))

    def test_namespace_requires_bounded_ascii_output(self):
        key = "CLAUDE_CODE_MAX_OUTPUT_TOKENS"
        fixed_header = {t2c_launch.HOLDER_CUSTOM_HEADERS_ENV: t2c_launch.HOLDER_CONNECTION_CLOSE_HEADER}
        for raw in (None, True, 7, "0", "-1", "+1", "1", "1 ", "1\n", "", "٣", "1023", "32769", "3" * 5000):
            with self.subTest(raw=raw), self.assertRaises(t2c_launch.T2cRefusal):
                session._build_namespace_holder_env(self.snapshot, fixed_header if raw is None else {**fixed_header, key: raw})
        for value in ("1024", "32768"):
            self.assertEqual(session._build_namespace_holder_env(self.snapshot, {**fixed_header, key: value})[key], value)

    def test_production_namespace_runner_rejects_other_version_before_starting(self):
        snap = replace(self.snapshot, binary_pin=replace(self.snapshot.binary_pin, claude_version="2.1.356"))
        with (
            patch.object(session, "_build_namespace_holder_env", side_effect=AssertionError("runner proceeded")),
            self.assertRaises(t2c_launch.T2cVersionRefusal) as refused,
        ):
            session._default_namespace_runner(
                snapshot=snap, entrypoint=self.base / "claude", holder_argv=(),
                holder_env={}, derived_cwd="/sandbox", private_root=self.base,
            )
        self.assertEqual(refused.exception.user_message,
                         "This version of oc-sandbox needs Claude Code 2.1.355, but found 2.1.356. " + t2c_launch.format_connect_help("LABEL"))

    def test_unmeasured_version_prelaunch_refusal_names_required_and_found_versions(self):
        broker = self.broker(self.models)
        broker._runner_factory = session._default_namespace_runner
        broker._version_probe_fn = lambda *_: ("2.1.356", "fixture-digest")
        launch = SimpleNamespace()
        with (
            patch.object(broker, "_check_previous_run_marker", return_value=False),
            patch.object(broker, "_pre_spawn_refusal", return_value=None),
            patch.object(broker, "_reply_pre_init_refusal") as reply,
        ):
            broker._run_under_profile_lock(None, launch, t2c_launch.PINNED_SDK_VERSION, self.opaque(_SHORT_MODEL), _SHORT_MODEL)
        reply.assert_called_once_with(None, "This version of oc-sandbox needs Claude Code 2.1.355, but found 2.1.356. " + t2c_launch.format_connect_help("LABEL"))

    def test_changed_program_files_refusal_names_the_command_and_its_folder(self):
        broker = self.broker(self.models)
        with (
            patch.object(broker, "_check_previous_run_marker", return_value=False),
            patch.object(broker, "_pre_spawn_refusal", return_value=None),
            patch.object(broker, "_verify_installation_for_spawn", side_effect=t2c_launch.T2cRefusal("binary_tree_digest_mismatch")),
            patch.object(broker, "_reply_pre_init_refusal") as reply,
        ):
            broker._run_under_profile_lock(
                None, SimpleNamespace(), t2c_launch.PINNED_SDK_VERSION, self.opaque(_SHORT_MODEL), _SHORT_MODEL,
            )
        reply.assert_called_once_with(
            None,
            f"Claude binary pin mismatch (binary_tree_digest_mismatch). Run `oc-sandbox claude connect {broker._snapshot.label} "
            "--install-root PATH`. PATH must be the absolute path of a folder that holds only the program file `claude` "
            "(version 2.1.355): the program itself, not a link.",
        )

    def test_previous_run_marker_refuses_before_pre_spawn_checks(self):
        broker = self.broker((_SHORT_MODEL,))
        broker._locks_dir.mkdir(mode=0o700)
        marker = t2c_namespace.create_profile_run_open_marker(broker._locks_dir, "work", launch_id="1" * 32)
        with (
            patch.object(broker, "_pre_spawn_refusal", return_value=("fixture", "Reached pre-spawn checks.")),
            patch.object(broker, "_reply_pre_init_refusal") as reply,
        ):
            broker._run_under_profile_lock(
                None, SimpleNamespace(), t2c_launch.PINNED_SDK_VERSION, self.opaque(_SHORT_MODEL), _SHORT_MODEL,
            )
        reply.assert_called_once()
        expected_notice = (
            "Claude safety hold for 'work' could not be saved (unfinished_run). "
            "Run `oc-sandbox claude recover-hold work`. The unfinished-run marker remains in place."
        )
        self.assertEqual(reply.call_args.args[1], expected_notice)
        self.assertTrue(marker.is_file())

    def test_no_model_refused_before_spawn_slot(self):
        broker = self.broker(self.models)
        request = {
            "argv": ["shim"], "cwd": "/sandbox",
            "env": {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                    "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
        }
        with (
            patch.object(broker, "_check_billing_attestation"),
            patch.object(broker, "_reply_pre_init_refusal") as reply,
            patch.object(broker._spawn_limiter, "acquire") as acquire,
        ):
            broker._handle_authenticated_stream(None, request)
            reply.assert_called_once_with(None, _MODEL_REQUIRED)
            acquire.assert_not_called()

    def plan(self, names, config=None):
        terminal = unittest.mock.Mock()
        terminal.confirm.return_value = True
        return catalog.plan_interactive_launch(
            instance_name="test", cwd="/sandbox", provider_filter="claude/work", cli_ui_mode="full",
            config=config, adapters={"claude": self.adapter}, terminal=terminal,
            preflight=lambda _, spec: replace(self.ready, models=names, spec=spec),
        )

    def test_initial_model_and_opaque_projection_follow_subscription_preferences(self):
        for names, want in (
            (self.models, "claude-sonnet-5-6"), ((_PEER_MODEL, _SHORT_MODEL), _SHORT_MODEL),
            (("claude-sonnet-5", _SHORT_MODEL), _SHORT_MODEL),
            ((_LONG_MODEL, "claude-sonnet-5-5", "claude-sonnet-5"), "claude-sonnet-5-5"),
            ((_PEER_MODEL, "claude-haiku-5-5"), "claude-haiku-5-5"),
        ):
            plan = self.plan(names)
            self.assertEqual(plan.initial_model, want)
            projected = catalog._expected_config_model(plan, None, claude_agent_provider=True)
            self.assertEqual(projected, f"claude-agent/{self.opaque(want)}")
        with self.assertRaises(catalog.LaunchRefusedError) as caught:
            self.plan((_LONG_MODEL, _PEER_MODEL))
        self.assertEqual(str(caught.exception), _MODEL_REQUIRED)
        for provider, mode in (("openai", "subscription"), ("google", "subscription"), ("claude", "api_key")):
            spec = replace(self.spec, kind=provider, auth_mode=mode)
            self.assertEqual(catalog._select_model_for_instance(replace(self.ready, spec=spec), None), _LONG_MODEL)

    def test_readme_config_instance_launch_precedence_and_unavailable_defaults(self):
        path = self.base / "config" / "providers.toml"
        path.parent.mkdir(mode=0o700)
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
        example = readme.split("### Choosing a Claude subscription model")[1].split("```toml\n")[1].split("```")[0]
        path.write_text(example)
        path.chmod(0o600)
        config = load_provider_config(config_dir=path.parent, sandbox_dir=self.sandbox)
        self.assertEqual(self.plan(self.models, config).initial_model, _PEER_MODEL)
        with self.assertRaises(catalog.LaunchRefusedError):
            self.plan((_SHORT_MODEL,), config)
        path.write_text(example + '\n[launch]\ndefault_provider = "claude/work"\ndefault_model = "claude-fable-5-2"\n')
        config = load_provider_config(config_dir=path.parent, sandbox_dir=self.sandbox)
        self.assertEqual(self.plan(self.models, config).initial_model, _LONG_MODEL)
        with self.assertRaises(catalog.LaunchRefusedError):
            self.plan((_SHORT_MODEL, _PEER_MODEL), config)


    def test_claude_preflight_checks_installed_version(self):
        self.adapter._version_probe_fn = lambda *_: ("9.9.9", self.snapshot.binary_pin.tree_sha256)
        with (
            patch.object(session, "read_profile_signed_out_reason", return_value=None),
            patch.object(self.adapter, "_feature_flags_fn", return_value={}),
            patch.object(self.adapter, "_scan_mounted_homes", side_effect=AssertionError("passed invalid Claude pin")),
        ):
            preflight = self.adapter.preflight_instance(self.spec)
        self.assertIn("pin mismatch", preflight.route_policy)


    def test_claude_preflight_scans_mounted_homes(self):
        mounted = self.base / "mounted"
        (mounted / ".claude").mkdir(parents=True)
        (mounted / ".claude" / ".credentials.json").write_text("{}", encoding="ascii")
        self.adapter._mounted_homes = (mounted,)
        pin = self.snapshot.binary_pin
        self.adapter._version_probe_fn = lambda *_: (pin.claude_version, pin.tree_sha256)
        with (
            patch.object(session, "read_profile_signed_out_reason", return_value=None),
            patch.object(self.adapter, "_feature_flags_fn", return_value={}),
            patch.object(session, "verify_pinned_installation"),
            patch.object(self.adapter, "_inspect_hold", side_effect=AssertionError("passed competing credentials")),
        ):
            preflight = self.adapter.preflight_instance(self.spec)
        self.assertIn("competing Claude credentials", preflight.route_policy)


    def test_claude_preflight_honors_account_hold(self):
        pin = self.snapshot.binary_pin
        self.adapter._version_probe_fn = lambda *_: (pin.claude_version, pin.tree_sha256)
        self.adapter._scan_credentials = False
        with (
            patch.object(session, "read_profile_signed_out_reason", return_value=None),
            patch.object(self.adapter, "_feature_flags_fn", return_value={}),
            patch.object(session, "verify_pinned_installation"),
            patch.object(self.adapter, "_make_hold_store", return_value=self.store),
            patch.object(OrdinaryHoldStore, "inspect_account",
                         return_value=SimpleNamespace(held=True, reason="overage_hold", recoverable=False, digest="d" * 64)),
            patch.object(self.adapter, "_inspect_billing_attestation",
                         side_effect=AssertionError("passed Claude account hold")),
        ):
            preflight = self.adapter.preflight_instance(self.spec)
        self.assertEqual(preflight.readiness, ReadinessState.HELD)


    def test_claude_preflight_refuses_signed_out_profile_before_version_probe(self):
        def unexpected_version_probe(*_):
            self.fail("signed-out profile reached the installed-version probe")

        with (
            patch.object(self.adapter, "_version_probe_fn", side_effect=unexpected_version_probe),
            patch.object(session, "read_profile_signed_out_reason", return_value="auth_error_result"),
        ):
            preflight = self.adapter.preflight_instance(self.spec)
        self.assertEqual(preflight.readiness, ReadinessState.DISCONNECTED)

    def test_claude_preflight_refuses_expired_billing_attestation(self):
        now = int(time.time())
        cached = t2c_profiles.BillingAttestation(1, "work", self.key, False, False, now - 20, now - 10)
        self.snapshot = replace(self.snapshot, billing_attestation=cached)
        pin = self.snapshot.binary_pin
        self.adapter._scan_credentials = False
        self.adapter._version_probe_fn = lambda *_: (pin.claude_version, pin.tree_sha256)
        with (
            patch.object(session, "read_profile_signed_out_reason", return_value=None),
            patch.object(self.adapter, "_feature_flags_fn", return_value={}),
            patch.object(session, "verify_pinned_installation"),
            patch.object(self.adapter, "_inspect_hold", return_value=None),
            patch.object(
                session, "verify_billing_attestation", side_effect=t2c_launch.T2cRefusal("billing_attestation_expired"),
            ) as verify,
        ):
            preflight = self.adapter.preflight_instance(self.spec)
        self.assertEqual(verify.call_count, 1)
        self.assertEqual(preflight.readiness, ReadinessState.NEEDS_VERIFY)
        self.assertIn("attest-billing", preflight.route_policy)

    def _open_wiring_probe_slot(self, budget):
        return self.adapter.open_slot(
            self.ready, slot_index=1, slot_root=self.base / "slot", port=8401, worker_token="token",
            acknowledged_exposure_digest=None, on_revoke=lambda _: None, request_budget=budget,
        )


    def test_claude_open_slot_rechecks_account_hold(self):
        budget = LaunchBudgetCoordinator().budget_for("claude--work", "claude/work")
        with (
            patch.object(self.adapter, "_make_hold_store", return_value=self.store),
            patch.object(self.store, "inspect_account",
                         return_value=SimpleNamespace(held=True, reason="overage_hold")),
            patch.object(session, "_SessionJob", side_effect=AssertionError("opened held Claude slot")),
            self.assertRaises(ProviderIntegrityError) as refused,
        ):
            with self._open_wiring_probe_slot(budget):
                self.fail("opened held Claude slot")
        self.assertEqual(refused.exception.code, "overage_hold")


    def test_claude_open_slot_requires_request_budget(self):
        with (
            patch.object(self.adapter, "_make_hold_store", return_value=self.store),
            patch.object(session, "_SessionJob", side_effect=AssertionError("opened unbudgeted Claude slot")),
            self.assertRaises(ProviderIntegrityError) as refused,
        ):
            with self._open_wiring_probe_slot(None):
                self.fail("opened unbudgeted Claude slot")
        self.assertEqual(refused.exception.code, "missing_request_budget")


    def broker_open_settings(self):
        return {
            "argv": ["shim", f"--model={self.opaque(_SHORT_MODEL)}"],
            "cwd": "/sandbox",
            "env": {
                **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
            },
        }


    def check_broker_hold_timing(self, *, held_before_lock, blocker="hold"):
        from contextlib import contextmanager
        from types import SimpleNamespace

        broker = self.broker((_SHORT_MODEL,))
        lock_entries = []

        @contextmanager
        def profile_lock():
            lock_entries.append(True)
            yield

        def refused_now():
            return held_before_lock or bool(lock_entries)

        def inspect_account(_key):
            return SimpleNamespace(held=blocker == "hold" and refused_now(), reason="overage_hold")

        def check_billing(*_args, **_kwargs):
            if blocker == "billing" and refused_now():
                raise t2c_launch.T2cRefusal("billing_attestation_expired")
            return None, float("inf")

        def read_signed_out(*_args, **_kwargs):
            if blocker == "signed_out" and refused_now():
                return "auth_error_result"
            return None

        with (
            patch.object(broker._hold_store, "inspect_account", side_effect=inspect_account),
            patch.object(session, "shared_config_refresh_lock", side_effect=lambda *_, **__: profile_lock()),
            patch.object(broker, "_check_previous_run_marker", return_value=False),
            patch.object(broker, "_check_billing_attestation", side_effect=check_billing),
            patch.object(session, "read_profile_signed_out_reason", side_effect=read_signed_out),
            patch.object(session, "cleanup_stale_oauth_refresh_lock"),
            patch.object(broker, "_verify_installation_for_spawn", return_value=self.base / "claude"),
            patch.object(broker, "_reply_pre_init_refusal") as refuse,
            patch.object(broker, "_run_holder_session") as spawn,
        ):
            broker._handle_authenticated_stream(unittest.mock.Mock(), self.broker_open_settings())
        return lock_entries, refuse, spawn


    def test_broker_refuses_existing_hold_before_taking_profile_lock(self):
        lock_entries, refuse, spawn = self.check_broker_hold_timing(held_before_lock=True)
        self.assertEqual(lock_entries, [])
        self.assertEqual(refuse.call_count, 1)
        self.assertIn("recover-hold", refuse.call_args.args[1])
        self.assertEqual(spawn.call_count, 0)


    def test_broker_refuses_hold_acquired_while_waiting_for_profile_lock(self):
        lock_entries, refuse, spawn = self.check_broker_hold_timing(held_before_lock=False)
        self.assertEqual(lock_entries, [True])
        self.assertEqual(refuse.call_count, 1)
        self.assertIn("recover-hold", refuse.call_args.args[1])
        self.assertEqual(spawn.call_count, 0)


    def test_broker_refuses_signed_out_before_taking_profile_lock(self):
        entries, refuse, spawn = self.check_broker_hold_timing(held_before_lock=True, blocker="signed_out")
        self.assertEqual(entries, [])
        self.assertEqual(refuse.call_count, 1)
        self.assertIn("connect work", refuse.call_args.args[1])
        spawn.assert_not_called()

    def test_broker_refuses_expired_billing_before_taking_profile_lock(self):
        entries, refuse, spawn = self.check_broker_hold_timing(held_before_lock=True, blocker="billing")
        self.assertEqual(entries, [])
        self.assertEqual(refuse.call_count, 1)
        self.assertIn("attest-billing work", refuse.call_args.args[1])
        spawn.assert_not_called()

    def test_broker_rejects_invalid_relay_proof_before_reading_open_frame(self):
        broker = self.broker((_SHORT_MODEL,))
        sender, receiver = socket.socketpair()
        with sender, receiver:
            receiver.settimeout(1.0)
            sender.sendall(session.PROOF_PREFIX + b"x" * 32 + b"\0" * 4)
            with self.assertRaises(t2c_launch.T2cRefusal) as proof_refusal:
                broker._authenticate_handshake(receiver)
        self.assertEqual(proof_refusal.exception.code, "invalid_relay_proof")


    def test_broker_rejects_the_wrong_worker_token_after_relay_proof(self):
        broker = self.broker((_SHORT_MODEL,))
        payload = json.dumps({**self.broker_open_settings(), "worker_token": "different-token"}).encode("ascii")
        sender, receiver = socket.socketpair()
        with sender, receiver:
            receiver.settimeout(1.0)
            sender.sendall(session.PROOF_PREFIX + b"p" * 32 + len(payload).to_bytes(4, "big") + payload)
            with self.assertRaises(t2c_launch.T2cRefusal) as worker_refusal:
                broker._authenticate_handshake(receiver)
        self.assertEqual(worker_refusal.exception.code, "invalid_worker_token")


    def ids_at_a_start(self, label, token):
        """The model IDs that a start with this token gives to OpenCode for one account."""
        ready = replace(self.ready, spec=replace(self.spec, label=label), models=(_SHORT_MODEL,))
        return list(self.adapter.provider_config_entry(ready, port=8401, worker_token=token)["models"])

    def open_with(self, broker, opaque_id, token):
        settings = {**self.broker_open_settings(), "argv": ["shim", f"--model={opaque_id}"]}
        payload = json.dumps({**settings, "worker_token": token}).encode("ascii")
        sender, receiver = socket.socketpair()
        with sender, receiver:
            receiver.settimeout(1.0)
            sender.sendall(session.PROOF_PREFIX + b"p" * 32 + len(payload).to_bytes(4, "big") + payload)
            request = broker._authenticate_handshake(receiver)
        return t2c_launch.validate_launch_inputs(
            request["argv"], request["cwd"], request["env"],
            expected_derived_cwd="/sandbox", allowed_opaque_models=broker._allowed_opaque,
        )

    def test_a_model_id_of_an_earlier_start_works_only_with_the_token_of_this_start(self):
        [earlier_id] = self.ids_at_a_start("work", "earlier token")
        [current_id] = self.ids_at_a_start("work", "token")
        broker = self.broker((_SHORT_MODEL,))
        broker._allowed_opaque = {current_id: _SHORT_MODEL}
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            self.open_with(broker, earlier_id, "earlier token")
        self.assertEqual(refused.exception.code, "invalid_worker_token")
        self.assertEqual(self.open_with(broker, earlier_id, "token").real_model_slug, _SHORT_MODEL)

    def test_a_model_id_of_another_account_is_refused_even_with_the_right_token(self):
        [own_id] = self.ids_at_a_start("work", "token")
        [other_id] = self.ids_at_a_start("personal", "token")
        broker = self.broker((_SHORT_MODEL,))
        broker._allowed_opaque = {own_id: _SHORT_MODEL}
        self.assertEqual(self.open_with(broker, own_id, "token").real_model_slug, _SHORT_MODEL)
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            self.open_with(broker, other_id, "token")
        self.assertEqual(refused.exception.code, "unlisted_model_id")

    def slot_at_a_start(self, name, *, token, account_key):
        """Open the slot of the account that has the label "work" at this start."""
        ready = replace(self.ready, models=(_SHORT_MODEL,), handle=replace(self.snapshot, account_hold_key=account_key))
        budget = LaunchBudgetCoordinator().budget_for("claude--work", "claude/work")
        return self.adapter.open_slot(
            ready, slot_index=0, slot_root=self.base / name, port=8401, worker_token=token,
            acknowledged_exposure_digest=None, on_revoke=lambda _: None, request_budget=budget,
        )

    def test_two_starts_at_once_share_model_ids_and_nothing_that_grants_access(self):
        with (
            patch.object(self.adapter, "_make_hold_store", return_value=self.store),
            self.slot_at_a_start("one", token="token one", account_key=self.key) as one,
            self.slot_at_a_start("two", token="token two", account_key=self.key) as two,
        ):
            self.assertEqual(one.broker._allowed_opaque, two.broker._allowed_opaque)
            [opaque_id] = one.broker._allowed_opaque
            self.assertNotEqual(one.broker._proof, two.broker._proof)
            self.assertNotEqual(one.broker.socket_path, two.broker.socket_path)
            two.broker._proof = b"p" * 32
            self.assertEqual(self.open_with(two.broker, opaque_id, "token two").real_model_slug, _SHORT_MODEL)
            with self.assertRaises(t2c_launch.T2cRefusal) as refused:
                self.open_with(two.broker, opaque_id, "token one")
        self.assertEqual(refused.exception.code, "invalid_worker_token")

    def test_another_account_with_the_same_label_keeps_the_model_ids_and_has_its_own_hold(self):
        other_key = derive_keyed_account_key("claude", self.store.load_or_create_scope_key(), b"another account")
        with patch.object(self.adapter, "_make_hold_store", return_value=self.store):
            with self.slot_at_a_start("one", token="token", account_key=self.key) as slot:
                earlier_ids = slot.broker._allowed_opaque
                self.assertTrue(slot.broker._latch_durable_slot_hold(_SHORT_MODEL, reason="overage_hold"))
            with (
                self.assertRaises(ProviderIntegrityError) as refused,
                self.slot_at_a_start("held", token="token", account_key=self.key),
            ):
                self.fail("opened the slot of a held account")
            self.assertEqual(refused.exception.code, "overage_hold")
            with self.slot_at_a_start("two", token="token two", account_key=other_key) as slot:
                self.assertEqual(slot.broker._allowed_opaque, earlier_ids)
                self.assertEqual(slot.broker._snapshot.account_hold_key, other_key)
        self.assertFalse(self.store.inspect_account(other_key).held)


    def test_broker_refuses_spawn_when_the_queue_is_full(self):
        from contextlib import nullcontext

        broker = self.broker((_SHORT_MODEL,))
        broker._spawn_limiter = t2c_accounting.SpawnRateLimiter(max_live=0, max_waiters=0)
        with (
            patch.object(broker, "_pre_spawn_refusal", return_value=None),
            patch.object(session, "shared_config_refresh_lock", return_value=nullcontext()),
            patch.object(broker, "_run_under_profile_lock") as holder_setup,
            patch.object(broker, "_reply_pre_init_refusal") as refuse,
        ):
            broker._handle_authenticated_stream(unittest.mock.Mock(), self.broker_open_settings())
        self.assertEqual(refuse.call_count, 1)
        self.assertIn("Claude spawn queue is full", refuse.call_args.args[1])
        holder_setup.assert_not_called()


    def test_broker_refuses_unverified_installation_before_holder_setup(self):
        broker = self.broker((_SHORT_MODEL,))
        launch = t2c_launch.LaunchInputs(
            self.opaque(_SHORT_MODEL), _SHORT_MODEL, None, None, None, "/sandbox", False, False, (),
        )
        with (
            patch.object(broker, "_check_previous_run_marker", return_value=False),
            patch.object(broker, "_pre_spawn_refusal", return_value=None),
            patch.object(broker, "_version_probe_fn", side_effect=t2c_launch.T2cRefusal("fixture_pin_mismatch")),
            patch.object(session, "cleanup_stale_oauth_refresh_lock"),
            patch.object(broker, "_run_holder_session") as holder_setup,
            patch.object(broker, "_reply_pre_init_refusal") as refuse,
        ):
            broker._run_under_profile_lock(
                unittest.mock.Mock(), launch, t2c_launch.PINNED_SDK_VERSION, self.opaque(_SHORT_MODEL), _SHORT_MODEL,
            )
        self.assertEqual(refuse.call_count, 1)
        self.assertIn("fixture_pin_mismatch", refuse.call_args.args[1])
        holder_setup.assert_not_called()


    def test_broker_revokes_when_a_cleanly_reaped_holder_retires(self):
        broker = self.broker((_SHORT_MODEL,))
        broker._locks_dir.mkdir(mode=0o700)
        proc = unittest.mock.Mock()
        proc.poll.return_value = 0
        spawned = session.SpawnedClaudeProcess(proc, lambda: None)
        opaque = self.opaque(_SHORT_MODEL)
        launch = t2c_launch.LaunchInputs(opaque, _SHORT_MODEL, None, None, None, "/sandbox", False, False, ())
        sender, receiver = socket.socketpair()
        with (
            sender, receiver,
            patch.object(broker, "_runner_factory", return_value=spawned),
            patch.object(broker, "_check_billing_attestation", return_value=(None, float("inf"))),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", return_value=t2c_holder.HolderOutcome(
                "fixture_retired", route_retired=True,
            )),
        ):
            receiver.shutdown(socket.SHUT_WR)
            broker._run_holder_session(sender, self.base / "claude", launch, opaque, _SHORT_MODEL)
        self.assertFalse(self.store.inspect_account(self.key).held)
        self.assertTrue(broker._revoked.is_set())


    def test_broker_requires_profile_lock_before_holder_setup(self):
        broker = self.broker((_SHORT_MODEL,))
        lock = unittest.mock.MagicMock()
        lock.__enter__.side_effect = t2c_launch.T2cRefusal("fixture_profile_lock_refusal")
        with (
            patch.object(broker, "_pre_spawn_refusal", return_value=None),
            patch.object(session, "shared_config_refresh_lock", return_value=lock),
            patch.object(broker, "_reply_pre_init_refusal") as refuse,
            patch.object(broker, "_run_under_profile_lock") as setup,
        ):
            broker._handle_authenticated_stream(unittest.mock.Mock(), self.broker_open_settings())
        self.assertEqual(refuse.call_count, 1)
        self.assertIn("fixture_profile_lock_refusal", refuse.call_args.args[1])
        setup.assert_not_called()


    def check_broker_launch_refusal(self, settings, expected_code):
        broker = self.broker((_SHORT_MODEL,))
        with (
            patch.object(broker, "_pre_spawn_refusal", return_value=None),
            patch.object(session, "shared_config_refresh_lock", side_effect=AssertionError("opened profile lock")),
        ):
            with self.assertRaises(t2c_launch.T2cRefusal) as caught:
                broker._handle_authenticated_stream(unittest.mock.Mock(), settings)
        self.assertEqual(caught.exception.code, expected_code)


    def test_broker_validates_workspace_before_holder_setup(self):
        self.check_broker_launch_refusal(
            {**self.broker_open_settings(), "cwd": "/sandbox/incorrect"}, "workspace_cwd_mismatch",
        )


    def test_broker_validates_arguments_before_holder_setup(self):
        settings = self.broker_open_settings()
        settings["argv"].append("--input-format=text")
        self.check_broker_launch_refusal(settings, "tampered_launch_flag")


    def test_broker_validates_environment_before_holder_setup(self):
        settings = self.broker_open_settings()
        settings["env"]["CLAUDE_CONFIG_DIR"] = "/unused"
        self.check_broker_launch_refusal(settings, "disallowed_env_var")


    def test_broker_rejects_unknown_launch_flags_before_holder_setup(self):
        settings = self.broker_open_settings()
        settings["argv"].append("--unknown-test-option")
        self.check_broker_launch_refusal(settings, "disallowed_flag")


    def test_holder_rechecks_proxy_environment_before_namespace_launch(self):
        broker = self.broker((_SHORT_MODEL,))
        broker._locks_dir.mkdir(mode=0o700)
        opaque = self.opaque(_SHORT_MODEL)
        launch = t2c_launch.LaunchInputs(opaque, _SHORT_MODEL, None, None, None, "/sandbox", False, False, ())
        original_env = session.build_holder_env
        sender, receiver = socket.socketpair()
        with (
            sender, receiver,
            patch.object(broker, "_runner_factory",
                         side_effect=t2c_launch.T2cRefusal("fixture_reached_namespace_launcher")) as start,
            patch.object(broker, "_check_billing_attestation", return_value=(None, float("inf"))),
            patch.object(session, "build_holder_env",
                         side_effect=lambda **kwargs: {**original_env(**kwargs), "HTTPS_PROXY": "offline-fixture"}),
        ):
            receiver.shutdown(socket.SHUT_WR)
            with self.assertRaises(t2c_launch.T2cRefusal) as refused_proxy:
                broker._run_holder_session(sender, self.base / "claude", launch, opaque, _SHORT_MODEL)
        self.assertEqual(refused_proxy.exception.code, "forbidden_holder_env")
        start.assert_not_called()
    def test_namespace_launch_sets_model_access_fallback_guard(self):
        variable = "CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK"
        host_env = {
            session.HOLDER_CUSTOM_HEADERS_ENV: session.HOLDER_CONNECTION_CLOSE_HEADER,
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS": "1024",
            variable: "0",
        }

        holder_env = session._build_namespace_holder_env(self.snapshot, host_env)

        self.assertEqual(holder_env.get(variable), "1")
        t2c_namespace.validate_holder_env_for_bwrap(holder_env)

    def test_namespace_holder_env_rechecks_the_rebuilt_environment(self):
        original_env = session.build_holder_env
        host_env = {
            session.HOLDER_CUSTOM_HEADERS_ENV: session.HOLDER_CONNECTION_CLOSE_HEADER,
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS": "1024",
        }
        with (
            patch.object(session, "build_holder_env",
                         side_effect=lambda **kwargs: {**original_env(**kwargs), "HTTPS_PROXY": "offline-fixture"}),
            self.assertRaises(t2c_launch.T2cRefusal) as refused_namespace_proxy,
        ):
            session._build_namespace_holder_env(self.snapshot, host_env)
        self.assertEqual(refused_namespace_proxy.exception.code, "forbidden_holder_env")

    def test_default_namespace_runner_rechecks_the_rebuilt_environment(self):
        pin = replace(self.snapshot.binary_pin, claude_version=t2c_launch.CLAUDE_WIRE_COUNT_VERSION)
        snapshot = replace(self.snapshot, binary_pin=pin, observed_claude_version=pin.claude_version)
        snapshot.install_root.mkdir(mode=0o700)
        snapshot.config_dir.mkdir(mode=0o700)
        entrypoint = snapshot.install_root / pin.entrypoint_relpath
        original_env = session.build_holder_env
        host_env = original_env(
            pinned_bin_dir=str(snapshot.install_root), claude_config_dir=str(snapshot.config_dir),
            home_dir=str(self.base / "home"), tmp_dir=str(self.base / "tmp"), runtime_dir=str(self.base / "runtime"),
            max_output_tokens=1_024,
        )
        host_env[session.HOLDER_CUSTOM_HEADERS_ENV] = session.HOLDER_CONNECTION_CLOSE_HEADER

        with (
            patch.object(session, "build_holder_env",
                         side_effect=lambda **kwargs: {**original_env(**kwargs), "HTTPS_PROXY": "offline-fixture"}),
            patch.object(session, "_account_home", return_value=Path("/home/synthetic-user")),
            patch.object(t2c_namespace, "_verify_early_bwrap_binary"),
            patch.object(t2c_namespace, "_verify_early_python_binary"),
            patch.object(t2c_namespace, "_stage_namespace_dirs",
                         side_effect=t2c_launch.T2cRefusal("fixture_reached_namespace_staging")) as stage,
            self.assertRaises(t2c_launch.T2cRefusal) as refused,
        ):
            session._default_namespace_runner(
                snapshot=snapshot, entrypoint=entrypoint, holder_argv=(str(entrypoint),), holder_env=host_env,
                derived_cwd="/sandbox", private_root=self.base,
            )
        self.assertEqual(refused.exception.code, "forbidden_holder_env")
        stage.assert_not_called()


class TestClaudeTurnReservations(_ModelFixture):
    peer_input = 1_000_000
    two_calls = 2_065_536
    small_budget = two_calls + 17_232

    def use_mixed_windows(self):
        self.peer_input = 200_000
        # Exercise unequal switch limits even when all production rows have the same window.
        rows = dict(t2c_profiles._CLAUDE_MODELS)
        for model in (_SHORT_MODEL, _PEER_MODEL):
            rows[model] = replace(rows[model], reserve_input=200_000)
        self.enterContext(patch.object(t2c_profiles, "_CLAUDE_MODELS", rows))

    def start(self, model, *, requested=None, cap="", discovery=False, spent=0, wire=None, partial_messages=None):
        self.key = os.urandom(32).hex()
        self.snapshot = replace(self.snapshot, account_hold_key=self.key)
        if wire is not None:
            version = t2c_launch.CLAUDE_WIRE_COUNT_VERSION
            self.snapshot = replace(self.snapshot, binary_pin=replace(self.snapshot.binary_pin, claude_version=version))
        limits = dict.fromkeys(("launch", "instance", "5h", "7d"), 10_000_000)
        if cap:
            limits[cap] = self.small_budget
        self.coord = LaunchBudgetCoordinator(max_total_usage_tokens=limits["launch"])
        self.budget = self.coord.budget_for("claude--work", "claude/work", max_usage_tokens=limits["instance"])
        self.budget.bind_account_key(self.key)
        self.ledger = t2c_accounting.DurableRollingLedger(
            self.base / self.key, cap_5h=limits["5h"], cap_7d=limits["7d"],
        )
        if spent:
            self.ledger.record_tokens(spent)
        self.brk = self.broker(
            (_SHORT_MODEL, _LONG_MODEL, _PEER_MODEL), budget=None if discovery else self.budget, ledger=self.ledger,
        )
        self.brk._live_lock = self.store.acquire_live_slot(self.key)
        self.brk._slot_live_id = self.brk._live_lock.slot_live_id
        self.addCleanup(self.brk._release_live_lock, clean=False)
        self.enterContext(patch.object(self.brk, "_check_billing_attestation", return_value=(None, float("inf"))))
        self.capture_holder(model, requested, wire=wire, partial_messages=partial_messages)
        self.holder._clock = lambda: 1.0
        if wire is not None:
            self.holder._running_subprocess = True
        self.holder._init_done = self.holder._expect_opencode_mcp = True
        self.holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
        self.io = t2c_holder._LoopIO(-1, -1, -1, -1, -1, 1.0, 1.0)
        self.writes = []
        self.steps = 0
        self.results = 0

    def capture_holder(self, model, requested, *, wire=None, partial_messages=None):
        """Capture the real broker's holder and callbacks at the subprocess boundary."""
        self.brk._locks_dir.mkdir(mode=0o700, exist_ok=True)
        sender, receiver = socket.socketpair()
        oid = self.opaque(model)
        if partial_messages is None:
            launch = t2c_launch.LaunchInputs(oid, model, None, requested, None, "/sandbox", False, False, ())
        else:
            argv = ["shim", f"--model={oid}"]
            if partial_messages:
                argv.append("--include-partial-messages")
            env = dict(t2c_launch.EXPECTED_SDK_ENV_CONSTANTS)
            if requested is not None:
                env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] = str(requested)
            launch = t2c_launch.validate_launch_inputs(
                argv, "/sandbox", env, expected_derived_cwd="/sandbox", allowed_opaque_models={oid: model},
            )

        def snapshot(revoke):
            return self.wire_snapshot(wire[0], drained=revoke)

        fake = session.SpawnedClaudeProcess(
            unittest.mock.Mock(), lambda: None, query_egress_snapshot=snapshot if wire is not None else None,
        )
        with (
            sender, receiver,
            patch.object(self.brk, "_runner_factory", return_value=fake) as spawn,
            patch.object(self.brk, "_build_turn_callbacks", wraps=self.brk._build_turn_callbacks) as build,
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True,
                         return_value=t2c_holder.HolderOutcome("normal")) as run,
        ):
            receiver.shutdown(socket.SHUT_WR)
            self.brk._run_holder_session(sender, self.base / "claude", launch, oid, model)
        self.holder = run.call_args.args[0]
        self.accountant = build.call_args.kwargs["accountant"]
        self.refs = build.call_args.kwargs["holder_ref"]
        self.leak_unpersisted = build.call_args.kwargs["leak_unpersisted"]
        actual_output = spawn.call_args.kwargs["holder_env"]["CLAUDE_CODE_MAX_OUTPUT_TOKENS"]
        self.assertEqual(int(actual_output), min(requested or 32_768, 32_768))

    @staticmethod
    def user(**fields):
        return t2c_protocol.encode_t2c_line({
            "type": "user", "uuid": "33333333-3333-4333-8333-333333333333", "client_composed": True,
            "parent_tool_use_id": None, "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]},
            **fields,
        })

    def switch(self, model, rid="change"):
        return t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": rid, "request": {"subtype": "set_model", "model": self.opaque(model)},
        })

    @staticmethod
    def response(rid, *, success=True):
        body = {"subtype": "success", "response": {}} if success else {"subtype": "error", "error": "busy"}
        return t2c_protocol.encode_t2c_line({"type": "control_response", "response": {"request_id": rid, **body}})

    def tool_reply(self, *, hook=True):
        self.steps += 1
        rid = f"tool-{self.steps}"
        self.holder._tool_step_window = True
        if hook:
            self.holder._correlator.register_holder_hook_callback(
                request_id=rid, callback_id="post", hook_event="PostToolUse", tool_use_id=rid, now=1.0,
            )
            return self.response(rid)
        self.holder._correlator.register_holder_mcp_request(
            request_id=rid, method="tools/call", jsonrpc_id=self.steps, now=1.0,
        )
        return t2c_protocol.encode_t2c_line({
            "type": "control_response", "response": {"subtype": "success", "request_id": rid,
                "response": {"mcp_response": {"jsonrpc": "2.0", "id": self.steps, "result": {
                    "content": [{"type": "text", "text": "synthetic tool result"}],
                    "isError": False,
                }}},
            },
        })

    def pending(self):
        with self.store.write_fence(self.key) as account:
            result = self.store._read_pending_locked(account.dir_fd, self.key)
        return tuple(result[0].values()) if result else ()

    def capture_write(self, io, data, now):
        self.writes.append((json.loads(data), self.pending(), self.budget._usage_used,
                            self.coord._total_usage_used, self.ledger.check_headroom(0)))
        io.to_child.extend(data)

    def send(self, *chunks, keep_going=True):
        with patch.object(t2c_holder, "_read_nonblocking", side_effect=[(c, False) for c in chunks]):
            with patch.object(t2c_holder._LoopIO, "enqueue_child", autospec=True, side_effect=self.capture_write):
                for i in range(len(chunks)):
                    expect_continue = keep_going or i < len(chunks) - 1
                    self.assertIs(self.holder._read_sandbox_stdin(self.io), expect_continue)

    def child(self, line):
        self.assertTrue(self.holder._dispatch_child_line(self.io, line))

    def finish(self, used=0):
        if not self.holder.has_call_usage:
            spent_before_last_step = self.accountant._turn_settled_in
            input_tokens = max(1, used - spent_before_last_step)
            self.results += 1
            self.child(self.usage_line(f"msg_fixture_result_{self.results}", input_tokens, 0))
            used = spent_before_last_step + input_tokens
        self.child(t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": self.holder._cfg.holder_session_id, "subtype": "success",
            "is_error": False, "stop_reason": "end_turn", "result": "ok",
            "usage": {"input_tokens": used, "output_tokens": 0},
        }))
        self.assertEqual(self.pending(), ())
        self.assertIsNone(self.accountant._active)
        self.assertFalse(self.store.inspect_account(self.key).held)
        self.io.to_sandbox.clear()

    def check_write(self, model, *, index=-1, spent=0, out=32_768):
        frame, pending, instance, total, windows = self.writes[index]
        self.assertIn(frame["type"], ("user", "control_response"))
        entry, = pending
        inputs = self.peer_input if model in (_SHORT_MODEL, _PEER_MODEL) else 1_000_000
        units = 2 * (inputs + out)
        self.assertEqual((entry.model, entry.worst_case_input, entry.worst_case_output, entry.worst_case_units),
                         (model, 2 * inputs, 2 * out, units))
        self.assertEqual((instance, total, *windows), (spent + units,) * 4)
        self.assertEqual(self.accountant._active.claim.claim_id, entry.operation_id)
        self.assertEqual(self.pending(), pending)
        self.assertIsNone(self.budget._held_reason)

    def usage_line(self, message_id, inputs, outputs, *, started=False):
        message = {
            "id": message_id, "role": "assistant", "model": _SHORT_MODEL,
            "stop_reason": None if started else "end_turn",
            "usage": {"input_tokens": inputs, "output_tokens": outputs},
        }
        native = {"session_id": self.holder._cfg.holder_session_id}
        if started:
            native.update(type="stream_event", event={"type": "message_start", "message": message})
        else:
            native.update(type="assistant", message=message)
        return t2c_protocol.encode_t2c_line(native)

    def retry_line(self, status=None):
        frame = {"type": "system", "subtype": "api_retry", "session_id": self.holder._cfg.holder_session_id}
        if status is not None:
            frame["error_status"] = status
        return t2c_protocol.encode_t2c_line(frame)

    def stream_event(self, event):
        return t2c_protocol.encode_t2c_line({
            "type": "stream_event", "session_id": self.holder._cfg.holder_session_id, "event": event,
        })

    def complete_stream(self, message_id, inputs, outputs, *, reason="end_turn", message_stop=True):
        assistant = json.loads(self.usage_line(message_id, inputs, 1))
        assistant["message"]["stop_reason"] = None
        self.child(t2c_protocol.encode_t2c_line(assistant))
        self.child(self.stream_event({
            "type": "message_delta", "delta": {"stop_reason": reason}, "usage": {"output_tokens": outputs},
        }))
        if message_stop:
            self.child(self.stream_event({"type": "message_stop"}))

    def finish_error(self, status=None):
        frame = {
            "type": "result", "session_id": self.holder._cfg.holder_session_id, "subtype": "error_during_execution",
            "is_error": True, "result": "Synthetic network failure", "usage": {"input_tokens": 0, "output_tokens": 0},
        }
        if status is not None:
            frame["api_error_status"] = status
        self.child(t2c_protocol.encode_t2c_line(frame))

    def use_dispatch_snapshot(self, traffic, *, reused=None):
        def snapshot(_begin):
            return t2c_egress_bridge.EgressActivitySnapshot(
                0, 0, 0, 0, 0, 0, dispatch_fresh_bytes=traffic[0],
                dispatch_reused_bytes=reused[0] if reused is not None else 0,
            )

        self.holder._query_dispatch_egress = snapshot

    @staticmethod
    def closed_dispatch_snapshot(sent, *, drained=True):
        return t2c_egress_bridge.EgressActivitySnapshot(
            0, 0, 0, 0, 0, 0, workers_drained=drained, dispatch_fresh_bytes=sent, dispatch_reused_bytes=0,
        )

    @staticmethod
    def wire_snapshot(count, *, drained=True, stalled=False):
        return t2c_egress_bridge.EgressActivitySnapshot(
            0, 0, 0, 0, 0, 0, workers_drained=drained,
            message_connections=count, message_connection_stalled=stalled,
        )

    def finish_wire(self, count, *, result=True, error_status=None, final_input=0, buffered=b""):
        if result:
            frame = {
                "type": "result", "session_id": self.holder._cfg.holder_session_id,
                "subtype": "success" if error_status is None else "error_during_execution",
                "is_error": error_status is not None, "result": "synthetic result",
                "usage": {"input_tokens": final_input, "output_tokens": 0},
            }
            if error_status is not None:
                frame["error_status"] = error_status
            self.assertFalse(self.holder._dispatch_child_line(self.io, t2c_protocol.encode_t2c_line(frame)))
        self.holder._post_stop_egress = self.wire_snapshot(count)
        read_fd, write_fd = os.pipe()
        with os.fdopen(write_fd, "wb") as output:
            output.write(buffered)
        self.io.c_out_fd = read_fd
        try:
            return self.holder._settle_stopped_policy_claim(
                self.io, reaped=True, terminal=self.holder._terminal_accounting, transport_closed=not result,
            )
        finally:
            os.close(read_fd)

    def test_lifetime_wire_counts_silent_repeat_and_drains_the_final_usage_first(self):
        self.start(_SHORT_MODEL, wire=[2])
        self.send(self.user())
        self.child(self.usage_line("msg_repeated", 20, 0, started=True))
        final = self.stream_event({
            "type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 10},
        })
        self.assertTrue(self.finish_wire(2, final_input=20, buffered=final))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)
        self.assertEqual(self.budget._used, 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_final_refusal_without_new_wire_after_completed_call_is_not_free(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.send(self.user())
        self.child(self.usage_line("msg_done_before_status", 20, 10))
        self.assertTrue(self.finish_wire(1, error_status=401))
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_wire_watchdog_frozen_counts_are_normal_after_silence(self):
        for finished_tool in (False, True):
            with self.subTest(finished_tool=finished_tool):
                live = [1]
                self.start(_SHORT_MODEL, wire=live)
                self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True, exit_after_normal_result=True)
                self.send(self.user())
                if finished_tool:
                    self.child(self.usage_line("msg_before_silence", 20, 0, started=True))
                    reply = self.tool_reply(hook=False)
                    self.complete_stream("msg_before_silence", 20, 10, reason="tool_use")
                    self.send(reply)
                live[0] = 2 + int(finished_tool)
                frozen = self.wire_snapshot(live[0])
                self.holder._clock = lambda: 1.0 + t2c_holder.CLAUDE_MESSAGE_SILENCE_S
                with patch.object(self.holder, "_capture_egress_snapshot", return_value=self.wire_snapshot(
                    live[0], drained=False, stalled=True,
                )):
                    outcome = self.run_host_stop(b"", frozen, confirmed=True)
                self.assertEqual(outcome.exit_reason, "claude_wire_stall")
                self.assertTrue(outcome.child_stop_confirmed)
                expected = "Send a message to continue." if finished_tool else "Send your message again."
                self.assertEqual(json.loads(outcome.closing_result)["result"],
                                 f"Claude did not answer for several minutes. {expected}")
                self.assertEqual(self.budget._used, 2 + int(finished_tool))
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls + 30 * int(finished_tool),) * 2)
                self.assertFalse(self.store.inspect_account(self.key).held)
                self.assertEqual(self.pending(), ())

    def test_known_input_above_single_call_reservation_holds_with_or_without_esc(self):
        for pressed_esc in (False, True):
            with self.subTest(pressed_esc=pressed_esc):
                self.start(_SHORT_MODEL, wire=[1])
                self.send(self.user())
                self.child(self.usage_line("msg_overage_cut", 1_100_000, 0, started=True))
                if pressed_esc:
                    self.send(t2c_protocol.encode_t2c_line({
                        "type": "control_request", "request_id": "stop", "request": {"subtype": "interrupt"},
                    }))
                self.assertTrue(self.finish_wire(1, result=False))
                self.assertEqual(self.budget._used, 1)
                self.assertEqual(self.ledger.check_headroom(0), (1_132_768,) * 2)
                self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")

    def test_late_input_after_a_paid_wire_settlement_only_adds_the_difference(self):
        self.start(_SHORT_MODEL, wire=[2])
        self.send(self.user())
        self.child(self.usage_line("msg_before_late_paid_start", 20, 0, started=True))
        self.declare_opencode_tool("toolu_prior", 0)
        reply = self.tool_reply(hook=False)
        self.holder._associate_wire_tool_request(json.loads(reply)["response"]["request_id"])
        self.complete_stream("msg_before_late_paid_start", 20, 10, reason="tool_use")
        self.send(reply)
        self.assertEqual(self.holder._lifetime_usage.booked_paid, 1)

        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_route_revoked"):
            self.child(self.usage_line("msg_late_paid_start", 1_100_000, 0, started=True))
        self.assertTrue(self.finish_wire(2, result=False))
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (1_132_798,) * 2)
        self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")

    def test_drained_booked_input_adds_only_the_late_difference(self):
        self.start(_SHORT_MODEL, wire=[2])
        self.send(self.user())
        message_id = "msg_before_drained_booked_input"
        self.child(self.usage_line(message_id, 20, 0, started=True))
        self.declare_opencode_tool("toolu_drained_booked", 0)
        reply = self.tool_reply(hook=False)
        self.holder._associate_wire_tool_request(json.loads(reply)["response"]["request_id"])
        self.complete_stream(message_id, 20, 10, reason="tool_use")
        self.send(reply)
        self.assertEqual(self.holder._lifetime_usage.booked_paid, 1)

        before = bytes(self.io.to_sandbox)
        late_id = "msg_drained_late_input"
        self.child(self.usage_line(late_id, 100, 0, started=True))
        self.assertEqual(bytes(self.io.to_sandbox), before)
        self.assertFalse(self.holder.has_call_usage)
        buffered = self.usage_line(late_id, 1_100_000, 0, started=True)
        self.assertLessEqual(len(buffered), 4096)
        self.assertTrue(self.finish_wire(2, result=False, buffered=buffered))
        self.assertEqual(bytes(self.io.to_sandbox), before)
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (1_132_798,) * 2)
        self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")

    def test_free_refusal_in_drained_native_output_charges_a_request_only(self):
        for retry_frame in (False, True):
            with self.subTest(retry=retry_frame):
                self.start(_SHORT_MODEL, wire=[0])
                self.send(self.user())
                if retry_frame:
                    buffered = self.retry_line(429)
                else:
                    buffered = t2c_protocol.encode_t2c_line({
                        "type": "result", "session_id": self.holder._cfg.holder_session_id,
                        "subtype": "error_during_execution", "is_error": True, "api_error_status": 429,
                    })
                self.assertLessEqual(len(buffered), 4096)
                self.assertTrue(self.finish_wire(1, result=False, buffered=buffered))
                self.assertEqual(self.budget._used, 1)
                self.assertEqual(self.ledger.check_headroom(0), (0, 0))
                self.assertFalse(self.store.inspect_account(self.key).held)
                self.assertFalse(self.io.to_sandbox)

    def test_wrong_session_in_drained_result_holds_the_account(self):
        self.start(_SHORT_MODEL, wire=[0])
        self.send(self.user())
        buffered = t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": "fixture-wrong-session", "subtype": "error_during_execution",
            "is_error": True, "api_error_status": 429,
        })
        self.assertLessEqual(len(buffered), 4096)
        self.assertFalse(self.finish_wire(1, result=False, buffered=buffered))
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")
        self.assertFalse(self.io.to_sandbox)

    def test_wire_esc_discounts_only_the_started_call_targeted_by_interrupt(self):
        for wire_count in (1, 2):
            with self.subTest(wire_count=wire_count):
                self.start(_SHORT_MODEL, wire=[wire_count])
                self.send(self.user())
                self.child(self.usage_line("msg_esc_wire", 20, 1, started=True))
                self.send(t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": "stop", "request": {"subtype": "interrupt"},
                }))
                self.assertTrue(self.finish_wire(wire_count))
                expected = 32_788 + (wire_count - 1) * (self.two_calls // 2)
                self.assertEqual(self.budget._used, wire_count)
                self.assertEqual(self.ledger.check_headroom(0), (expected, expected))
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_lifetime_wire_retry_stops_only_after_a_request_left(self):
        for count in (0, 1):
            with self.subTest(count=count):
                self.start(_SHORT_MODEL, wire=[count])
                self.send(self.user())
                if count:
                    with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit") as stopped:
                        self.child(self.retry_line())
                    self.holder._post_stop_egress = self.wire_snapshot(count)
                    self.retire_retry(stopped.exception)
                else:
                    self.child(self.retry_line())
                    self.assertTrue(self.finish_wire(0, result=False))
                self.assertEqual(self.budget._used, count)
                self.assertEqual(self.ledger.check_headroom(0), (count * self.two_calls // 2,) * 2)
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_lifetime_wire_accepts_late_native_completion_with_the_next_wire_already_open(self):
        for next_finished in (False, True):
            with self.subTest(next_finished=next_finished):
                live = [2]
                self.start(_SHORT_MODEL, wire=live)
                self.send(self.user())
                self.child(self.usage_line("msg_prior_usage", 20, 10))
                if next_finished:
                    self.child(self.usage_line("msg_next_usage", 10, 0, started=True))
                    self.complete_stream("msg_next_usage", 10, 5)
                    self.assertTrue(self.finish_wire(2, final_input=30))
                else:
                    self.child(self.usage_line("msg_next_usage", 10, 0, started=True))
                    self.assertTrue(self.finish_wire(2, final_input=30, buffered=self.stream_event({
                        "type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 5},
                    })))
                self.assertEqual(self.ledger.check_headroom(0), (45, 45))
                self.assertEqual(self.budget._used, 2)
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_lifetime_wire_books_paid_attempt_at_same_call_tool_wait_before_renewal(self):
        self.start(_SHORT_MODEL, wire=[2])
        self.send(self.user())
        original, = self.pending()
        self.child(self.usage_line("msg_tool_wait", 20, 0, started=True))
        self.declare_opencode_tool("toolu_wire_wait", 0)
        reply = self.tool_reply(hook=False)
        request_id = json.loads(reply)["response"]["request_id"]
        self.holder._associate_wire_tool_request(request_id)
        self.complete_stream("msg_tool_wait", 20, 10, reason="tool_use")
        self.send(reply)
        renewed, = self.pending()
        self.assertNotEqual(original.operation_id, renewed.operation_id)
        self.assertEqual(self.holder._lifetime_usage.booked_paid, 1)
        self.assertTrue(self.finish_wire(2, result=False))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)
        self.assertEqual(self.budget._used, 2)

    def test_native_tool_and_hook_requests_bind_wire_settlement_to_their_call(self):
        for hook in (False, True):
            with self.subTest(hook=hook):
                self.start(_SHORT_MODEL, wire=[2])
                self.send(self.user())
                self.child(self.usage_line("msg_safe_tool", 20, 0, started=True))
                tool_id = "toolu_safe"
                self.declare_opencode_tool(tool_id, 0)
                if hook:
                    self.holder._registered_hooks = {"post": "PostToolUse"}
                    request = {
                        "subtype": "hook_callback", "callback_id": "post", "tool_use_id": tool_id,
                        "input": {
                            "hook_event_name": "PostToolUse", "tool_use_id": tool_id,
                            "tool_name": "mcp__opencode__read", "tool_input": {},
                            "session_id": self.holder._cfg.holder_session_id, "cwd": "/sandbox",
                        },
                    }
                    reply = self.response("wire-tool")
                else:
                    request = {
                        "subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": {"name": "read", "arguments": {},
                                               "_meta": {"claudecode/toolUseId": tool_id}}},
                    }
                    reply = t2c_protocol.encode_t2c_line({
                        "type": "control_response",
                        "response": {"subtype": "success", "request_id": "wire-tool", "response": {
                            "mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {
                                "content": [{"type": "text", "text": "read result"}], "isError": False,
                            }},
                        }},
                    })
                self.child(t2c_protocol.encode_t2c_line({
                    "type": "control_request", "request_id": "wire-tool", "request": request,
                }))
                self.complete_stream("msg_safe_tool", 20, 10, reason="tool_use")
                self.send(reply)
                self.assertEqual(self.holder._lifetime_usage.booked_paid, 1)
                self.assertTrue(self.finish_wire(2, result=False))
                self.assertEqual(self.budget._used, 2)
                self.assertFalse(self.store.inspect_account(self.key).held)

    def _native_mcp_reply(self, request_id, tool_id, rpc_id):
        self.child(t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": request_id,
            "request": {"subtype": "mcp_message", "server_name": "opencode", "message": {
                "jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
                "params": {"name": "read", "arguments": {}, "_meta": {"claudecode/toolUseId": tool_id}},
            }},
        }))
        return t2c_protocol.encode_t2c_line({
            "type": "control_response", "response": {
                "subtype": "success", "request_id": request_id, "response": {
                    "mcp_response": {"jsonrpc": "2.0", "id": rpc_id,
                                     "result": {"content": [{"type": "text", "text": "fixture result"}], "isError": False}},
                },
            },
        })

    def test_late_native_tool_request_cannot_claim_the_newer_call_safe_point(self):
        wire = [1]
        self.start(_SHORT_MODEL, wire=wire)
        self.send(self.user())
        self.child(self.usage_line("msg_older_tool", 20, 0, started=True))
        self.declare_opencode_tool("toolu_older", 0)
        self.complete_stream("msg_older_tool", 20, 10, reason="tool_use")
        wire[0] = 2
        self.child(self.usage_line("msg_current_tool", 30, 0, started=True))
        self.declare_opencode_tool("toolu_current", 0)
        stale = self._native_mcp_reply("older-request", "toolu_older", 1)
        self.complete_stream("msg_current_tool", 30, 10, reason="tool_use")
        self.assertIsNone(self.holder._wire_settlement)
        self.assertNotIn("older-request", self.holder._tool_request_messages)
        self.send(stale)
        self.assertTrue(self.finish_wire(2, result=False))
        self.assertEqual(self.budget._used, 2)

    def test_parallel_native_tools_and_intervening_side_call_do_not_reuse_wire_credit(self):
        wire = [1]
        self.start(_SHORT_MODEL, wire=wire)
        self.send(self.user())
        self.child(self.usage_line("msg_parallel_tools", 20, 0, started=True))
        self.declare_opencode_tool("toolu_parallel_a", 0)
        self.declare_opencode_tool("toolu_parallel_b", 1)
        first = self._native_mcp_reply("parallel-a", "toolu_parallel_a", 1)
        second = self._native_mcp_reply("parallel-b", "toolu_parallel_b", 2)
        self.complete_stream("msg_parallel_tools", 20, 10, reason="tool_use")
        self.assertEqual(self.holder._wire_settlement.completed, ((20, 10),))
        wire[0] = 2
        side = json.loads(self.usage_line("msg_intervening_side", 7, 3))
        # The side call is on a different native branch. Count it even if the
        # earlier closed snapshot no longer includes its usage.
        side["parent_tool_use_id"] = "toolu_side"
        self.child(t2c_protocol.encode_t2c_line(side))
        self.send(first)
        renewed, = self.pending()
        self.send(second)
        self.assertEqual(self.pending(), (renewed,))
        self.assertTrue(self.finish_wire(2, result=False))
        self.assertEqual(self.budget._used, 2)
        self.assertGreaterEqual(self.ledger.check_headroom(0)[0], 40)

    def test_lifetime_wire_ignores_an_older_open_tool_request(self):
        live = [1]
        self.start(_SHORT_MODEL, wire=live)
        self.send(self.user())
        self.child(self.usage_line("msg_old_open_tool", 20, 10))
        reply = self.tool_reply(hook=False)
        self.holder._associate_wire_tool_request(json.loads(reply)["response"]["request_id"])
        live[0] = 2
        self.child(self.usage_line("msg_new_tool_step", 10, 0, started=True))
        self.complete_stream("msg_new_tool_step", 10, 5, reason="tool_use")
        self.assertIsNone(self.holder._wire_settlement)
        self.assertTrue(self.finish_wire(2, final_input=30))
        self.assertEqual(self.ledger.check_headroom(0), (45, 45))

    def test_lifetime_wire_counts_late_refusal_once_and_charges_the_silent_request(self):
        for finish_error in (False, True):
            with self.subTest(finish_error=finish_error):
                count = [2]
                self.start(_SHORT_MODEL, wire=count)
                self.send(self.user())
                self.child(self.retry_line(429))
                if finish_error:
                    self.assertTrue(self.finish_wire(2, error_status=429))
                else:
                    self.child(self.usage_line("msg_after_late_refusal", 20, 10))
                    self.assertTrue(self.finish_wire(3, final_input=20))
                charge = self.two_calls // 2 + (0 if finish_error else 30)
                self.assertEqual(self.ledger.check_headroom(0), (charge, charge))
                self.assertEqual(self.budget._used, 2 if finish_error else 3)
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_lifetime_wire_accounts_proven_refusals_and_the_403_pair(self):
        live = [1]
        self.start(_SHORT_MODEL, wire=live)
        self.send(self.user())
        self.child(self.retry_line(429))
        live[0] = 2
        self.child(self.retry_line(429))
        self.child(self.usage_line("msg_after_safe_refusals", 20, 10))
        self.assertTrue(self.finish_wire(3, final_input=20))
        self.assertEqual(self.budget._used, 3)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))
        self.assertFalse(self.store.inspect_account(self.key).held)

        self.start(_SHORT_MODEL, wire=[2])
        self.send(self.user())
        self.assertTrue(self.finish_wire(2, error_status=403))
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def _settle_fixture_output_stop(self, wire_count, *, child_buffer=b"", normal_transport_end=False):
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        self.io.c_out_fd = read_fd
        self.io.c_out_buf.extend(child_buffer)
        self.holder._post_stop_egress = self.wire_snapshot(wire_count)
        try:
            self.holder._settle_final_claim(
                self.io, reaped=True, tool_wait_usage=None, normal_transport_end=normal_transport_end,
            )
        finally:
            os.close(read_fd)
        self.assertEqual(self.pending(), ())

    def test_cap_after_three_tool_steps_reports_only_last_call_usage(self):
        wire = [1]
        self.start(_SHORT_MODEL, requested=1_024, wire=wire, partial_messages=True)
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
        self.send(self.user())
        claims = [self.pending()[0].operation_id]
        for index, inputs in enumerate((300_000, 310_000, 325_000)):
            message_id = f"msg_cap_tool_{index}"
            self.child(self.usage_line(message_id, inputs, 0, started=True))
            self.declare_opencode_tool(f"toolu_cap_{index}", 0)
            reply = self.tool_reply(hook=False)
            self.holder._associate_wire_tool_request(json.loads(reply)["response"]["request_id"])
            self.complete_stream(message_id, inputs, 100, reason="tool_use")
            self.send(reply)
            claims.append(self.pending()[0].operation_id)
            wire[0] += 1
        self.assertEqual(len(set(claims)), 4)
        start = json.loads(self.usage_line("msg_cap_final", 349_000, 0, started=True))
        start["event"]["message"]["usage"]["cache_read_input_tokens"] = 1_000
        self.child(t2c_protocol.encode_t2c_line(start))
        cap = self.stream_event({
            "type": "message_delta", "delta": {"stop_reason": "max_tokens"}, "usage": {"output_tokens": 1_024},
        })
        self.assertFalse(self.holder._dispatch_child_line(self.io, cap))
        self.assertNotIn(b"max_tokens", self.io.to_sandbox)
        self.assertIsNone(self.holder._outcome.closing_result)

        self._settle_fixture_output_stop(4)

        result = json.loads(self.holder._outcome.closing_result)
        self.assertEqual((result["is_error"], result["stop_reason"], result["result"], result["num_turns"]),
                         (False, "max_tokens", "", 1))
        self.assertEqual(result["usage"], {
            "input_tokens": 349_000, "cache_read_input_tokens": 1_000,
            "cache_creation_input_tokens": 0, "output_tokens": 1_024,
        })
        self.assertEqual(self.budget._used, 4)
        self.assertEqual(self.ledger.check_headroom(0), (1_286_324,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_cap_with_pending_credential_drains_and_charges_two_more_calls(self):
        self.start(_SHORT_MODEL, requested=1_024, wire=[3], partial_messages=True)
        observed_pending = unittest.mock.Mock(wraps=self.holder._on_verdict_pending)
        self.holder._on_verdict_pending = observed_pending
        sandbox_token = "sk-ant-oat01-" + "B" * 20
        prompt = self.user(message={"role": "user", "content": [{"type": "text", "text": sandbox_token}]})
        child_frames = b"".join((
            self.usage_line("msg_cap_pending", 900_000, 0, started=True),
            self.stream_event({
                "type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""},
            }),
            self.stream_event({
                "type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": "sk-ant-oat01-" + "A" * 20},
            }),
            self.stream_event({
                "type": "message_delta", "delta": {"stop_reason": "max_tokens"}, "usage": {"output_tokens": 1_024},
            }),
            self.usage_line("msg_after_cap_first", 900_000, 10),
            self.usage_line("msg_after_cap_second", 900_000, 10),
        ))

        outcome = self.run_host_stop(prompt, self.wire_snapshot(3), confirmed=True, child_output=child_frames)

        observed_pending.assert_called_once_with()
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertEqual(outcome.exit_reason, "refused")
        self.assertEqual(outcome.refusal_receipt["code"], "credential_shape_leaked")
        self.assertEqual(outcome.refusal_receipt["field"], "verdict_pending_eof")
        self.assertEqual(self.budget._used, 3)
        self.assertEqual(self.ledger.check_headroom(0), (2_702_048,) * 2)
        self.assertTrue(self.store.inspect_account(self.key).held)
        self.assertEqual(self.pending(), ())
        result = json.loads(outcome.closing_result)
        self.assertTrue(result["is_error"])
        self.assertNotEqual(result.get("stop_reason"), "max_tokens")
        self.assertIn("recover-hold work", result["result"])

    def test_primary_with_explicit_output_limit_suppresses_both_answer_notices(self):
        self.start(_SHORT_MODEL, requested=1_024, partial_messages=True)
        self.holder._init_mode = "primary"
        with patch.object(self.holder, "_enqueue_turn_output", wraps=self.holder._enqueue_turn_output) as output:
            self.send(self.user())
            self.child(self.retry_line(529))
            assistant = json.loads(self.usage_line("msg_compaction_after_retry", 17, 3))
            assistant["message"].update(
                model=_PEER_MODEL, content=[{"type": "text", "text": "summary"}],
            )
            self.child(t2c_protocol.encode_t2c_line(assistant))
            self.finish(17)
        lines = [entry.args[1] for entry in output.call_args_list]
        self.assertTrue(any(b"summary" in line for line in lines))
        self.assertTrue(any(json.loads(line)["type"] == "result" for line in lines))
        self.assertTrue(all(b"Claude is busy" not in line and b"Claude answered with" not in line for line in lines))

    @staticmethod
    def _opencode_output_by_message(frames, result):
        # OpenCode 2.3.0 keeps a maximum per ID and applies result usage only with at most one ID.
        output_by_id = {}
        stream_id = None
        for frame in frames:
            if frame.get("parent_tool_use_id", "missing") is not None:
                continue
            if frame["type"] == "assistant" and "error" not in frame:
                message = frame["message"]
                message_id = message["id"]
                output = message["usage"]["output_tokens"]
                output_by_id[message_id] = max(output_by_id.get(message_id, 0), output)
            elif frame["type"] == "stream_event":
                event = frame["event"]
                if event["type"] == "message_start":
                    stream_id = event["message"]["id"]
                    output = event["message"]["usage"]["output_tokens"]
                    output_by_id[stream_id] = max(output_by_id.get(stream_id, 0), output)
                elif event["type"] == "message_delta":
                    output = event["usage"]["output_tokens"]
                    output_by_id[stream_id] = max(output_by_id.get(stream_id, 0), output)
        if result["num_turns"] == 1 and len(output_by_id) <= 1:
            message_id = next(iter(output_by_id), "result")
            output_by_id[message_id] = max(output_by_id.get(message_id, 0), result["usage"]["output_tokens"])
        return output_by_id

    def test_stream_cap_after_overload_notice_updates_the_real_client_message_usage(self):
        wire = [1]
        self.start(_SHORT_MODEL, wire=wire, partial_messages=True)
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
        self.holder._init_mode = "primary"
        self.send(self.user())
        self.child(self.retry_line(529))
        wire[0] = 2
        start = json.loads(self.usage_line("msg_capped_after_busy", 20, 1, started=True))
        self.child(t2c_protocol.encode_t2c_line({**start, "parent_tool_use_id": None}))
        cap = json.loads(self.stream_event({
            "type": "message_delta", "delta": {"stop_reason": "max_tokens"}, "usage": {"output_tokens": 1_024},
        }))
        self.assertFalse(self.holder._dispatch_child_line(
            self.io, t2c_protocol.encode_t2c_line({**cap, "parent_tool_use_id": None}),
        ))
        self._settle_fixture_output_stop(2)

        delivered = [json.loads(line) for line in self.io.to_sandbox.splitlines()]
        self.assertEqual(delivered[0]["message"]["content"][0]["text"], "Claude is busy. Trying again.")
        self.assertEqual(delivered[-1]["event"], {
            "type": "message_delta", "delta": {}, "usage": {"output_tokens": 1_024},
        })
        result = json.loads(self.holder._outcome.closing_result)
        self.assertEqual(result["stop_reason"], "max_tokens")

        output_by_id = self._opencode_output_by_message(delivered, result)
        self.assertEqual(len(output_by_id), 2)
        self.assertEqual(sum(output_by_id.values()), 1_024)
        self.assertEqual(self.ledger.check_headroom(0), (1_044, 1_044))

    def test_capped_stream_updates_client_usage_without_requiring_a_notice(self):
        def root_event(event):
            frame = json.loads(self.stream_event(event))
            return t2c_protocol.encode_t2c_line({**frame, "parent_tool_use_id": None})

        for mode, answering_model, restarted in (
            ("primary", _SHORT_MODEL, False),
            ("primary", _PEER_MODEL, False),
            ("primary", _SHORT_MODEL, True),
            ("side_call", _PEER_MODEL, False),
        ):
            with self.subTest(mode=mode, answering_model=answering_model, restarted=restarted):
                wire = [1]
                self.start(_SHORT_MODEL, wire=wire, partial_messages=True)
                self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
                self.holder._init_mode = mode
                self.send(self.user())
                if restarted:
                    start = json.loads(self.usage_line("msg_broken", 20, 3, started=True))
                    self.child(root_event(start["event"]))
                    # The retry closes the broken attempt in accounting without a busy notice.
                    self.child(self.retry_line(403))
                    wire[0] = 2

                start = json.loads(self.usage_line("msg_capped", 20, 1, started=True))
                start["event"]["message"]["model"] = answering_model
                self.child(root_event(start["event"]))
                self.child(root_event({
                    "type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": "capped answer"},
                }))
                self.child(root_event({"type": "content_block_stop", "index": 0}))
                self.assertFalse(self.holder._dispatch_child_line(self.io, root_event({
                    "type": "message_delta", "delta": {"stop_reason": "max_tokens"}, "usage": {"output_tokens": 1_024},
                })))
                self._settle_fixture_output_stop(wire[0])

                self.assertIn(b"capped answer", self.io.to_sandbox)
                delivered = [json.loads(line) for line in self.io.to_sandbox.splitlines()]
                notices = [frame["message"] for frame in delivered if frame["type"] == "assistant"]
                show_notice = mode == "primary" and answering_model == _PEER_MODEL
                self.assertEqual(len(notices), int(show_notice))
                if show_notice:
                    self.assertIn("Claude answered with", notices[0]["content"][0]["text"])
                    self.assertEqual(notices[0]["usage"]["output_tokens"], 0)
                updates = [frame["event"] for frame in delivered
                           if frame["type"] == "stream_event" and frame["event"]["type"] == "message_delta"]
                self.assertEqual(updates, [] if mode == "side_call" else [{
                    "type": "message_delta", "delta": {}, "usage": {"output_tokens": 1_024},
                }])
                result = json.loads(self.holder._outcome.closing_result)
                self.assertEqual((result["stop_reason"], result["num_turns"]), ("max_tokens", 1))
                self.assertEqual(result["usage"]["output_tokens"], 1_024)

                output_by_id = self._opencode_output_by_message(delivered, result)
                self.assertEqual(len(output_by_id), 1 + restarted + show_notice)
                self.assertEqual(output_by_id["msg_capped"], 1_024)
                self.assertEqual(sum(output_by_id.values()), 1_027 if restarted else 1_024)

    def test_overload_stops_at_sixty_seconds_and_charges_only_requests(self):
        for mode in ("primary", "side_call"):
            with self.subTest(mode=mode):
                wire = [1]
                self.start(_SHORT_MODEL, wire=wire)
                self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
                self.holder._init_mode = mode
                self.send(self.user())
                self.child(self.retry_line(529))
                wire[0] = 2
                self.child(self.retry_line(529))
                notices = [json.loads(raw) for raw in self.io.to_sandbox.splitlines()]
                self.assertEqual(len(notices), int(mode == "primary"))
                if notices:
                    self.assertEqual(notices[0]["message"]["content"], [
                        {"type": "text", "text": "Claude is busy. Trying again."},
                    ])
                    self.assertEqual(notices[0]["message"]["usage"], {
                        "input_tokens": 0, "output_tokens": 0, "cache_read_input_tokens": 0,
                        "cache_creation_input_tokens": 0,
                    })
                self.assertIsNone(self.holder._check_loop_clocks(self.io, 60.9))
                reason = self.holder._check_loop_clocks(self.io, 61.0)
                self.assertEqual(reason, "claude_overload_timeout")
                self.holder._apply_clock_stop(self.io, reason, 61.0)
                self._settle_fixture_output_stop(2, normal_transport_end=True)
                result = json.loads(self.holder._outcome.closing_result)
                self.assertEqual(result["result"], "Claude is still busy. Try again in a few minutes.")
                self.assertEqual(self.budget._used, 2)
                self.assertEqual(self.ledger.check_headroom(0), (0, 0))
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_measured_429_orders_charge_only_requests(self):
        for plan_limited in (True, False):
            with self.subTest(plan_limited=plan_limited):
                wire = [1]
                self.start(_SHORT_MODEL, wire=wire)
                self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True, exit_after_normal_result=True)
                self.holder._init_mode = "primary"
                self.send(self.user())
                rate_limit = {"status": "rejected", "isUsingOverage": False}
                if plan_limited:
                    rate_limit.update(rateLimitType="five_hour", resetsAt=0)
                    expected = "Your Claude usage limit is reached. Check your Claude account to see when it resets."
                else:
                    self.child(self.retry_line(429))
                    wire[0] += 1
                    expected = "Claude is still busy. Try again in a few minutes."
                sid = self.holder._cfg.holder_session_id
                self.child(t2c_protocol.encode_t2c_line({
                    "type": "rate_limit_event", "session_id": sid, "rate_limit_info": rate_limit,
                }))
                self.assertFalse(self.holder._dispatch_child_line(self.io, t2c_protocol.encode_t2c_line({
                    "type": "result", "session_id": sid, "subtype": "success",
                    "is_error": True, "api_error_status": 429, "result": "synthetic refusal",
                })))
                self._settle_fixture_output_stop(wire[0])
                self.assertEqual(json.loads(self.holder._outcome.closing_result)["result"], expected)
                notices = len(self.io.to_sandbox.splitlines())
                self.assertEqual(notices, 0 if plan_limited else 1)
                self.assertEqual(self.budget._used, wire[0])
                self.assertEqual(self.ledger.check_headroom(0), (0, 0))
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_title_succeeds_after_one_529_without_a_retry_notice(self):
        wire = [1]
        self.start(_SHORT_MODEL, wire=wire)
        self.holder._init_mode = "side_call"
        self.send(self.user())
        self.child(self.retry_line(529))
        self.assertFalse(self.io.to_sandbox)
        wire[0] += 1
        self.child(self.usage_line("msg_title", 20, 8))
        self.assertTrue(self.finish_wire(2, final_input=20))
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (28, 28))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_cap_at_minimum_stops_a_native_child_even_if_the_client_does_not_read(self):
        outcome, _ = self._run_long_native_output(capped=True, slow_reader=False)
        self.assertEqual(outcome.exit_reason, "output_cap")
        self.assertFalse(outcome.closing_output_complete)
        self.assertEqual(json.loads(outcome.closing_result)["stop_reason"], "max_tokens")
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (1_044, 1_044))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_slow_client_keeps_a_long_capped_answer_without_native_message_stop(self):
        outcome, output = self._run_long_native_output(capped=True, slow_reader=True)
        self.assertEqual(outcome.exit_reason, "output_cap")
        self.assertTrue(outcome.closing_output_complete)
        self.assertIn(b"plain answer", output)
        self.assertNotIn(b'"type":"message_stop"', output)
        result = json.loads(outcome.closing_result)
        self.assertFalse(result["is_error"])
        self.assertEqual(result["stop_reason"], "max_tokens")
        self.assertEqual(result["result"], "")
        self.assertEqual(result["usage"], {
            "input_tokens": 20, "output_tokens": 1_024,
            "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
        })
        self.assertEqual(self.ledger.check_headroom(0), (1_044, 1_044))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_stream_only_cap_without_the_partial_messages_option_reports_an_error(self):
        outcome, output = self._run_long_native_output(capped=True, slow_reader=True, partial_messages=False)
        self.assertEqual(outcome.exit_reason, "output_cap")
        self.assertTrue(outcome.closing_output_complete)
        self.assertNotIn(b"plain answer", output)
        result = json.loads(outcome.closing_result)
        message = "Claude reached the output limit for this answer. Ask for a shorter answer, then send your message again."
        self.assertEqual(
            (result["subtype"], result["is_error"], result["stop_reason"], result["result"], result["errors"]),
            ("error_during_execution", True, None, message, [message]),
        )
        self.assertEqual(result["usage"]["output_tokens"], 1_024)
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (1_044, 1_044))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_assistant_only_cap_delivers_the_sanitized_answer_and_eligible_model_notice(self):
        for partial, mode, requested, show_notice in (
            (False, "primary", None, True),
            (True, "primary", None, True),
            (False, "side_call", None, False),
            (True, "primary", 1_024, False),
        ):
            with self.subTest(partial=partial, mode=mode, requested=requested):
                self.start(_SHORT_MODEL, requested=requested, wire=[1], partial_messages=partial)
                self.holder._cfg = replace(self.holder._cfg, exit_after_normal_result=True)
                self.holder._init_mode = mode
                self.send(self.user())
                frame = json.loads(self.usage_line("msg_assistant_cap", 20, 1_024))
                frame["message"].update(
                    model=_PEER_MODEL, stop_reason="max_tokens", content=[{"type": "text", "text": "capped answer"}],
                )

                self.assertFalse(self.holder._dispatch_child_line(self.io, t2c_protocol.encode_t2c_line(frame)))
                self._settle_fixture_output_stop(1)

                output = [json.loads(raw) for raw in self.io.to_sandbox.splitlines()]
                self.assertEqual(len(output), 2 if show_notice else 1)
                self.assertEqual(output[0]["message"]["content"], [{"type": "text", "text": "capped answer"}])
                self.assertNotEqual(output[0]["message"]["model"], _PEER_MODEL)
                if show_notice:
                    self.assertIn("Claude answered with", output[1]["message"]["content"][0]["text"])
                result = json.loads(self.holder._outcome.closing_result)
                self.assertEqual((result["is_error"], result["stop_reason"]), (False, "max_tokens"))
                self.assertEqual(self.ledger.check_headroom(0), (1_044, 1_044))
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_slow_client_can_finish_a_long_normal_answer(self):
        outcome, output = self._run_long_native_output(capped=False, slow_reader=True)
        self.assertEqual(outcome.exit_reason, "e0_normal_result_exit")
        self.assertIn(b"plain answer", output)
        self.assertEqual(json.loads(outcome.closing_result)["result"], "normal completion")
        self.assertTrue(outcome.closing_output_complete)
        self.assertEqual(self.ledger.check_headroom(0), (532, 532))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_full_turn_buffer_stops_a_native_child_without_forwarding_beyond_its_limit(self):
        outcome, _ = self._run_long_native_output(
            capped=False, slow_reader=False, turn_buffer=t2c_holder.DEFAULT_OUT_BUF_HIGH_WATER,
        )
        self.assertEqual(outcome.exit_reason, "turn_output_buffer_full")
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertFalse(outcome.closing_output_complete)
        self.assertTrue(json.loads(outcome.closing_result)["is_error"])
        self.assertEqual(self.budget._used, 1)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def _run_long_native_output(
        self, *, capped, slow_reader, turn_buffer=t2c_holder.DEFAULT_TURN_OUT_BUFFER, partial_messages=True,
    ):
        self.start(_SHORT_MODEL, requested=1_024, wire=[1], partial_messages=partial_messages)
        self.holder._clock = time.monotonic
        self.holder._cfg = replace(
            self.holder._cfg, dispatch_wall_s=8.0, final_flush_stall_s=0.5,
            final_flush_max_s=4.0 if slow_reader else 0.2,
            exit_after_normal_result=True, turn_out_buffer=turn_buffer,
        )
        native = """
import json
import sys
import time

sid, ending = sys.argv[1:]
assert json.loads(sys.stdin.readline())["type"] == "user"
def event(kind, **fields):
    print(json.dumps({"type": "stream_event", "session_id": sid, "event": {"type": kind, **fields}}), flush=True)
event("message_start", message={
    "id": "msg_small_cap", "role": "assistant", "model": "claude-sonnet-4-6",
    "usage": {"input_tokens": 20, "output_tokens": 1},
})
event("content_block_start", index=0, content_block={"type": "text", "text": ""})
for _ in range(35):
    event("content_block_delta", index=0, delta={"type": "text_delta", "text": "plain answer " * 2800})
event("content_block_stop", index=0)
if ending == "cap":
    event("message_delta", delta={"stop_reason": "max_tokens"}, usage={"output_tokens": 1024})
else:
    event("message_delta", delta={"stop_reason": "end_turn"}, usage={"output_tokens": 512})
    event("message_stop")
    print(json.dumps({
        "type": "result", "subtype": "success", "session_id": sid, "is_error": False, "stop_reason": "end_turn",
        "result": "normal completion", "usage": {"input_tokens": 20, "output_tokens": 512},
    }), flush=True)
time.sleep(10)
"""
        proc = subprocess.Popen(
            [sys.executable, "-IBu", "-c", native, self.holder._cfg.holder_session_id, "cap" if capped else "normal"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        lifecycle = []
        settle = self.holder._on_turn_settle
        drain = self.holder._drain_stopped_child

        def stop_unit():
            lifecycle.append("revoke")
            proc.kill()
            lifecycle.append("stop")
            return self.wire_snapshot(1)

        def confirm_stop():
            self.assertIsNotNone(proc.poll())
            lifecycle.append("confirm")

        def witness_drain(io):
            self.assertIsNotNone(proc.poll())
            self.assertLessEqual(io.pending_child_output_bytes, turn_buffer)
            lifecycle.append("drain")
            return drain(io)

        def observe_settlement(frame, completed):
            self.assertIsNotNone(proc.poll())
            lifecycle.append("charge")
            settle(frame, completed)

        self.holder._on_turn_settle = observe_settlement
        input_reader, input_writer = os.pipe()
        output_reader, output_writer = os.pipe()

        def read_slowly():
            data = bytearray()
            while chunk := os.read(output_reader, 4096):
                data.extend(chunk)
                time.sleep(0.002)
            return bytes(data)

        with ThreadPoolExecutor(max_workers=1) as pool:
            reader = pool.submit(read_slowly) if slow_reader else None
            try:
                prompt = self.user()
                self.assertLessEqual(len(prompt), 4096)
                os.write(input_writer, prompt)
                with patch.object(self.holder, "_drain_stopped_child", side_effect=witness_drain):
                    outcome = self.holder.run_subprocess_session(
                        proc, sandbox_rfd=input_reader, sandbox_wfd=output_writer, poll_timeout_s=0.01,
                        kill_fn=stop_unit, confirm_child_stop=confirm_stop,
                    )
                self.assertEqual(lifecycle, ["revoke", "stop", "confirm", "drain", "charge"])
                self.assertTrue(proc.stdout.closed)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2.0)
                for fd in (input_reader, input_writer, output_writer):
                    os.close(fd)
                if reader is not None:
                    output = reader.result(timeout=3.0)
                else:
                    output = b""
                os.close(output_reader)
        return outcome, output

    def test_wire_counts_two_automatic_tool_renewals_without_resetting(self):
        self.start(_SHORT_MODEL, wire=[3])
        self.send(self.user())
        for index in range(2):
            message = f"msg_self_tool_{index}"
            self.child(self.usage_line(message, 20, 0, started=True))
            self.complete_stream(message, 20, 10, reason="tool_use")
        self.child(self.usage_line("msg_after_automatic_tools", 20, 10))
        self.assertTrue(self.finish_wire(3, final_input=60))
        self.assertEqual(self.ledger.check_headroom(0), (90, 90))
        self.assertEqual(self.budget._used, 3)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_wire_counts_one_call_during_two_slow_tool_requests(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.send(self.user())
        self.child(self.usage_line("msg_before_slow_tools", 20, 0, started=True))
        self.declare_opencode_tool("toolu_wire_first", 0)
        first = self.tool_reply(hook=False)
        self.holder._associate_wire_tool_request(json.loads(first)["response"]["request_id"])
        self.assertIsNone(self.holder._wire_settlement)
        self.send(first)
        self.declare_opencode_tool("toolu_wire_second", 1)
        second = self.tool_reply(hook=False)
        self.holder._associate_wire_tool_request(json.loads(second)["response"]["request_id"])
        self.complete_stream("msg_before_slow_tools", 20, 10, reason="tool_use")
        self.send(second)
        self.child(self.usage_line("msg_after_slow_tools", 20, 10))
        self.assertTrue(self.finish_wire(2, final_input=40))
        self.assertEqual(self.ledger.check_headroom(0), (60, 60))
        self.assertEqual(self.budget._used, 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def native_tool_call(self, request_id, rpc_id, *, tool_id=None):
        params = {"name": "read", "arguments": {}}
        if tool_id is not None:
            params["_meta"] = {"claudecode/toolUseId": tool_id}
        self.child(t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": request_id,
            "request": {"subtype": "mcp_message", "server_name": "opencode",
                        "message": {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": params}},
        }))

    def prepare_completed_wire_tool_wait(self, count):
        self.start(_SHORT_MODEL, wire=[count])
        self.send(self.user())
        self.holder._correlator._frozen_tools = frozenset({"read"})
        tool_id = "toolu_completed_wire"
        assistant = json.loads(self.usage_line("msg_completed_wire_tool", 20, 10))
        assistant["message"].update(stop_reason="tool_use", content=[{
            "type": "tool_use", "id": tool_id, "name": "mcp__opencode__read", "input": {},
        }])
        self.child(t2c_protocol.encode_t2c_line(assistant))
        self.native_tool_call("associated-wire", 3, tool_id=tool_id)

    def test_tool_wait_without_a_wire_count_keeps_the_reservation(self):
        self.prepare_completed_wire_tool_wait(None)
        self.assertTrue(self.holder._step_assistant_complete)
        self.assertIsNone(self.holder._wire_safe_point)
        self.assertIsNone(self.holder._wire_settlement)
        self.assertEqual(self.holder.snapshot_call_usage().completed, ((20, 10),))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_unassociated_tool_reply_cannot_use_completed_wire_tool_settlement(self):
        self.prepare_completed_wire_tool_wait(2)
        settlement = self.holder._wire_settlement
        self.assertIsNotNone(settlement)
        self.assertEqual(settlement.incomplete, 1)
        self.native_tool_call("unassociated-wire", 5)
        reply = t2c_protocol.encode_t2c_line({
            "type": "control_response",
            "response": {"subtype": "success", "request_id": "unassociated-wire", "response": {
                "mcp_response": {"jsonrpc": "2.0", "id": 5, "result": {
                    "content": [{"type": "text", "text": "fixture tool result"}], "isError": False,
                }},
            }},
        })
        self.send(reply)
        self.assertIn("unassociated-wire", json.dumps(self.writes[-1][0]))
        self.assertIsNone(self.holder._wire_settlement)
        self.assertEqual(self.holder._lifetime_usage.booked_paid, 0)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_tool_request_before_native_usage_is_forwarded_without_attribution(self):
        self.start(_SHORT_MODEL, wire=[0])
        self.send(self.user())
        self.declare_opencode_tool("toolu_before_usage", 0)
        self.native_tool_call("before-wire-usage", 7, tool_id="toolu_before_usage")
        self.assertIn(b"before-wire-usage", self.io.to_sandbox)
        self.assertNotIn("before-wire-usage", self.holder._tool_request_messages)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)

    def test_lifetime_wire_missing_counter_holds_only_after_an_unmeasured_renewal(self):
        for auto_step, final_wire in ((False, None), (True, None), (True, 4)):
            with self.subTest(auto_step=auto_step, final_wire=final_wire):
                self.start(_SHORT_MODEL, wire=[None])
                self.send(self.user())
                if auto_step:
                    self.child(self.usage_line("msg_self_answered", 15, 0, started=True))
                    self.complete_stream("msg_self_answered", 15, 5, reason="tool_use")
                self.child(self.usage_line("msg_final_answer", 20, 10))
                resolved = self.finish_wire(final_wire, final_input=35 if auto_step else 20)
                if auto_step and final_wire is None:
                    self.assertFalse(resolved)
                    self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")
                elif auto_step:
                    self.assertTrue(resolved)
                    self.assertEqual(self.ledger.check_headroom(0), (self.two_calls + 50,) * 2)
                    self.assertEqual(self.budget._used, 4)
                else:
                    self.assertTrue(resolved)
                    self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)
                    self.assertFalse(self.store.inspect_account(self.key).held)

    def test_lifetime_live_count_keeps_hold_after_an_unmeasured_renewal(self):
        wire = [None]
        self.start(_SHORT_MODEL, wire=wire)
        self.send(self.user())
        self.child(self.usage_line("msg_self_answered", 15, 0, started=True))
        self.complete_stream("msg_self_answered", 15, 5, reason="tool_use")
        self.child(self.usage_line("msg_final_answer", 20, 10))
        self.assertEqual(self.holder._lifetime_usage.steps_without_wire_settlement, 1)
        wire[0] = 3
        self.holder._capture_egress_snapshot(revoke=False)

        self.assertFalse(self.finish_wire(None, final_input=35))
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")
        self.assertEqual(self.budget._used, 3)
        self.assertEqual(self.pending(), ())

    def test_lifetime_live_count_subtracts_paid_attempts_in_an_earlier_reservation(self):
        self.prepare_completed_wire_tool_wait(2)
        old_claim, = self.pending()
        wire = [2]
        self.holder._query_egress_snapshot = lambda revoke: self.wire_snapshot(wire[0], drained=revoke)
        self.send(t2c_protocol.encode_t2c_line({
            "type": "control_response", "response": {"subtype": "success", "request_id": "associated-wire",
                "response": {"mcp_response": {"jsonrpc": "2.0", "id": 3, "result": {
                    "content": [{"type": "text", "text": "synthetic tool result"}], "isError": False,
                }}},
            },
        }))
        new_claim, = self.pending()
        self.assertNotEqual(new_claim.operation_id, old_claim.operation_id)
        counts = self.holder._lifetime_usage
        self.assertEqual(counts.finished_before_claim, 1)
        self.assertEqual(counts.booked_paid, 1)
        wire[0] = 4
        self.holder._capture_egress_snapshot(revoke=False)

        self.assertTrue(self.finish_wire(None, result=False))
        self.assertEqual(self.budget._used, 4)
        self.assertEqual(self.ledger.check_headroom(0), (30 + 3 * (self.two_calls // 2),) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)
        self.assertEqual(self.pending(), ())

    def test_lifetime_missing_frozen_counter_keeps_live_usage_and_exact_hold_reason(self):
        for paid in (2, 3):
            for confirmed in (True, False):
                with self.subTest(paid=paid, confirmed=confirmed):
                    wire = [paid]
                    self.start(_SHORT_MODEL, wire=wire)
                    self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
                    self.send(self.user())
                    self.assertFalse(self.holder._wire_retry_would_exceed_reservation(171.0))
                    wire[0] = None
                    settle = self.brk._settle_accountant_turn
                    notices = []

                    def record_notice(*args, **kwargs):
                        notice = settle(*args, **kwargs)
                        notices.append(notice)
                        return notice

                    with (patch.object(self.holder, "_drain_confirmed_child", return_value=confirmed),
                          patch.object(self.brk, "_settle_accountant_turn", side_effect=record_notice)):
                        self.assertIs(self.finish_wire(None, result=False), confirmed)

                    self.assertEqual(self.budget._used, paid)
                    self.assertEqual(self.ledger.check_headroom(0), (paid * (self.two_calls // 2),) * 2)
                    self.assertEqual(self.pending(), ())
                    account = self.store.inspect_account(self.key)
                    self.assertIs(account.held, not confirmed or paid > 2)
                    if account.held:
                        reason = "overage_hold" if paid > 2 else "ambiguous_send_hold"
                        self.assertEqual(account.reason, reason)
                        expected = t2c_accounting.format_hold_message(self.holder._cfg.profile_label, reason)
                        self.assertEqual(notices, [expected])
                        with patch.object(session, "_send_framed_line") as send:
                            self.brk._close_holder_stream(unittest.mock.Mock(), self.holder._outcome.closing_result,
                                marker_removable=True, session_alias=self.holder._cfg.session_alias, post_run_hold=notices[0])
                        send.assert_called_once()
                        self.assertEqual(json.loads(send.call_args.args[1])["result"], expected)
                    else:
                        self.assertEqual(notices, [None])

    def test_lifetime_live_count_that_went_down_is_not_used_as_a_lower_bound(self):
        wire = [3]
        self.start(_SHORT_MODEL, wire=wire)
        self.send(self.user())
        with self.assertLogs(t2c_holder.__name__, "WARNING") as logs:
            for count in (3, 2):
                wire[0] = count
                self.holder._wire_unexplained(
                    self.holder._capture_egress_snapshot(revoke=False).message_connections,
                    self.holder._step_usage_records.snapshot(),
                )
            self.assertTrue(self.holder._lifetime_usage.counter_inconsistent)
            self.assertTrue(self.finish_wire(None, result=False))
        self.assertIn("counter disagrees with native call telemetry", logs.output[0])
        self.assertEqual(self.budget._used, 1)
        self.assertFalse(self.store.inspect_account(self.key).held)
        self.assertEqual(self.pending(), ())

    def test_lifetime_wire_inconsistent_native_and_wire_counts_use_conservative_end(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.send(self.user())
        self.child(self.retry_line(429))
        self.child(self.usage_line("msg_impossible_count", 20, 10))
        with self.assertLogs("oc_claude.t2c_holder", level="WARNING") as logs:
            self.assertTrue(self.finish_wire(1, final_input=20))
        self.assertIn("counter disagrees", "\n".join(logs.output))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)
        self.assertEqual(self.budget._used, 3)

    def test_lifetime_wire_watchdog_checks_the_remaining_reservation(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.send(self.user())
        with patch.object(self.holder, "_query_egress_snapshot", side_effect=(
            self.wire_snapshot(1, drained=False, stalled=True),
            self.wire_snapshot(2, drained=False, stalled=False),
            self.wire_snapshot(2, drained=False, stalled=True),
        )):
            self.assertFalse(self.holder._wire_retry_would_exceed_reservation(171.0))
            self.assertFalse(self.holder._wire_retry_would_exceed_reservation(172.0))
            self.assertTrue(self.holder._wire_retry_would_exceed_reservation(173.0))

    def retire_retry(self, refusal, *, buffered=b""):
        read_fd, write_fd = os.pipe()
        self.io.c_out_fd = read_fd
        replies = []
        try:
            self.assertLessEqual(len(buffered), 4096)
            if buffered:
                os.write(write_fd, buffered)
            self.holder.handle_refusal(
                refusal, kill_child=lambda: os.close(write_fd), write_sandbox=replies.append,
                settle_policy_stop=lambda: self.holder._settle_stopped_policy_claim(self.io, reaped=True, retry_limit=True),
            )
        finally:
            os.close(read_fd)
        return json.loads(replies[0])["result"]

    def test_mcp_and_hook_receipts_share_one_reservation_until_a_new_call_is_seen(self):
        for tools in (2, 3):
            for order in sorted(set(permutations((True, False) * tools))):
                with self.subTest(tools=tools, order=order):
                    self.start(_SHORT_MODEL)
                    self.send(self.user())
                    self.child(self.usage_line("msg_before_tools", 20, 10))
                    claim_id = None
                    for hook in order:
                        self.send(self.tool_reply(hook=hook))
                        entry, = self.pending()
                        if claim_id is None:
                            claim_id = entry.operation_id
                        self.assertEqual(entry.operation_id, claim_id)
                        self.assertEqual(self.budget.consecutive_missing_usage, 0)
                    self.child(self.usage_line("msg_after_tools", 15, 5))
                    self.finish(35)
                    self.assertEqual(self.budget._used, 2)
                    self.assertEqual(self.ledger.check_headroom(0), (50, 50))

    def test_proven_retries_cost_request_slots_without_charging_tokens(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        for _ in range(2):
            self.child(self.retry_line(429))
        self.child(self.usage_line("msg_recovered", 20, 10))
        self.finish(20)
        self.assertEqual((self.budget._used, self.coord._total_used), (3, 3))
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))

    def test_fast_tool_and_hook_keep_the_unfinished_call_claim_open(self):
        self.start(_SHORT_MODEL)
        queries = []
        def dispatch_snapshot(begin):
            queries.append(begin)
            return self.closed_dispatch_snapshot(0, drained=False)
        self.holder._query_dispatch_egress = dispatch_snapshot
        self.send(self.user())
        self.child(self.usage_line("msg_fast_first_tool", 20, 0, started=True))
        current_claim, = self.pending()

        for hook in (False, True):
            self.send(self.tool_reply(hook=hook))
            self.assertEqual(self.pending(), (current_claim,))
            self.assertEqual(self.budget._usage_used, current_claim.worst_case_units)
            self.assertEqual(queries, [True])

        self.complete_stream("msg_fast_first_tool", 20, 10, reason="tool_use")
        next_claim, = self.pending()
        self.assertNotEqual(next_claim.operation_id, current_claim.operation_id)
        self.send(self.tool_reply(hook=False))
        self.assertEqual(self.pending(), (next_claim,))
        self.child(self.usage_line("msg_after_tools", 22, 7))
        self.finish(42)

        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.budget._usage_used, 59)
        self.assertEqual(self.ledger.check_headroom(0), (59, 59))

    def test_many_overload_retries_and_final_rejection_use_no_tokens(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        for _ in range(8):
            self.child(self.retry_line(529))
        self.finish_error(529)
        self.assertEqual((self.budget._used, self.coord._total_used), (9, 9))
        self.assertEqual(self.ledger.check_headroom(0), (0, 0))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_empty_stream_terminal_error_with_and_without_outbound_traffic(self):
        for sent_bytes, expected_calls in ((25_000, 1), (0, 0)):
            with self.subTest(sent_bytes=sent_bytes):
                self.start(_SHORT_MODEL)
                traffic = [0]
                self.use_dispatch_snapshot(traffic)
                self.send(self.user())
                traffic[0] = sent_bytes
                session_id = self.holder._cfg.holder_session_id
                diagnostic = "API Error: Stream ended without receiving any events"
                empty_usage = {"input_tokens": 0, "output_tokens": 0}
                self.child(t2c_protocol.encode_t2c_line({
                    "type": "assistant", "session_id": session_id, "parent_tool_use_id": None,
                    "error": "unknown", "is_api_error_message": True,
                    "message": {
                        "id": "msg_native_error", "role": "assistant", "model": "<synthetic>",
                        "stop_reason": "stop_sequence", "content": [{"type": "text", "text": diagnostic}],
                        "usage": empty_usage,
                    },
                }))
                self.assertFalse(self.holder.has_call_usage)
                self.holder._post_stop_egress = self.closed_dispatch_snapshot(sent_bytes)
                self.child(t2c_protocol.encode_t2c_line({
                    "type": "result", "session_id": session_id, "subtype": "success",
                    "is_error": True, "stop_reason": "stop_sequence", "api_error_status": None,
                    "result": diagnostic, "usage": empty_usage,
                }))

                expected_tokens = expected_calls * (self.two_calls // 2)
                self.assertEqual(self.pending(), ())
                self.assertEqual((self.budget._used, self.coord._total_used), (1, 1))
                self.assertEqual(
                    (self.budget._usage_used, self.coord._total_usage_used), (expected_tokens, expected_tokens),
                )
                self.assertEqual(self.ledger.check_headroom(0), (expected_tokens, expected_tokens))
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_terminal_error_uses_native_completion_evidence(self):
        for started, expected_tokens in ((True, self.two_calls // 2), (False, 30)):
            with self.subTest(started=started):
                self.start(_SHORT_MODEL)
                self.send(self.user())
                self.child(self.usage_line("msg_before_terminal_error", 20, 10, started=started))
                self.child(t2c_protocol.encode_t2c_line({
                    "type": "result", "session_id": self.holder._cfg.holder_session_id,
                    "subtype": "success", "is_error": True, "stop_reason": "stop_sequence",
                    "api_error_status": 529, "result": "Synthetic overload",
                    "usage": {"input_tokens": 3_000_000, "output_tokens": 0},
                }))
                self.assertEqual(self.budget._used, 1 if started else 2)
                self.assertEqual(self.ledger.check_headroom(0), (expected_tokens, expected_tokens))
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_529_retry_charges_a_started_call_even_after_message_stop(self):
        for message_stop in (False, True):
            with self.subTest(message_stop=message_stop):
                self.start(_SHORT_MODEL)
                self.send(self.user())
                self.child(self.usage_line("msg_interrupted_by_529", 20, 0, started=True))
                if message_stop:
                    self.child(t2c_protocol.encode_t2c_line({
                        "type": "stream_event", "session_id": self.holder._cfg.holder_session_id,
                        "event": {"type": "message_stop"},
                    }))
                with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit") as stopped:
                    self.child(self.retry_line(529))
                self.retire_retry(stopped.exception)
                self.assertEqual(self.budget._used, 2)
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls, self.two_calls))
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_thirty_third_token_free_retry_hard_stops_the_claim(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        for _ in range(32):
            self.child(self.retry_line(429))

        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit") as stopped:
            self.child(self.retry_line(429))
        self.retire_retry(stopped.exception)

        self.assertEqual(self.pending(), ())
        self.assertEqual((self.budget._used, self.coord._total_used), (34, 34))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls, self.two_calls))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_free_requests_preserve_existing_pending_and_rolling_file_fields(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.retry_line(429))
        with self.store.write_fence(self.key) as account:
            pending, raw = self.store._read_pending_locked(account.dir_fd, self.key)
        self.assertEqual(len(pending), 1)
        doc = json.loads(raw)
        self.assertEqual(set(doc), {"version", "provider", "account_key", "entries"})
        self.assertEqual(set(next(iter(doc["entries"].values()))), {
            "launch_id", "slot_live_id", "model", "worst_case_input", "worst_case_output", "worst_case_units", "created_at_unix",
        })
        self.finish_error(429)
        ledger = self.ledger._dir / t2c_accounting._LEDGER_FILENAME
        self.assertEqual(set(json.loads(ledger.read_bytes())), {"last_unix_ts", "entries", "reserved"})
        self.assertEqual(t2c_accounting.DurableRollingLedger(self.ledger._dir).check_headroom(0), (0, 0))

    def test_offline_retry_decisions_stay_free_after_the_connection_returns(self):
        self.start(_SHORT_MODEL)
        traffic = [0]
        self.use_dispatch_snapshot(traffic)
        self.send(self.user())
        for _ in range(3):
            self.child(self.retry_line())
        traffic[0] = 10_000
        self.child(self.usage_line("msg_online", 20, 10))
        self.finish(20)
        self.assertEqual(self.budget._used, 4)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))

    def test_proving_retry_after_a_completed_call_adds_a_free_attempt(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_finished_before_retry", 20, 10))
        self.child(self.retry_line(529))
        self.child(self.usage_line("msg_recovered_after_retry", 10, 5))
        self.finish(30)

        self.assertEqual((self.budget._used, self.coord._total_used), (3, 3))
        self.assertEqual(self.ledger.check_headroom(0), (45, 45))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_unproven_retry_after_completed_call_stops_and_holds(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_before_tools", 20, 0, started=True))
        self.send(self.tool_reply(hook=False))
        self.complete_stream("msg_before_tools", 20, 10, message_stop=False)

        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit") as stopped:
            self.child(self.retry_line(503))
        self.retire_retry(stopped.exception)

        self.assertEqual((self.budget._used, self.coord._total_used), (3, 3))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls + 30,) * 2)
        self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")

    def test_terminal_error_after_completed_call_charges_a_new_attempt(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_before_tool", 20, 0, started=True))
        self.send(self.tool_reply(hook=True))
        self.complete_stream("msg_before_tool", 20, 10, reason="tool_use")
        self.finish_error()

        self.assertEqual((self.budget._used, self.coord._total_used), (2, 2))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_finished_tool_use_replaces_claim_using_the_finished_call_credit(self):
        self.start(_SHORT_MODEL, cap="launch")
        self.send(self.user())
        original, = self.pending()
        self.child(self.usage_line("msg_automatic_followup", 20, 0, started=True))
        self.complete_stream("msg_automatic_followup", 20, 10, reason="tool_use")

        replacement, = self.pending()
        self.assertNotEqual(original.operation_id, replacement.operation_id)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls + 30,) * 2)
        self.send(self.tool_reply(hook=True))
        self.assertEqual(self.pending(), (replacement,))
        self.child(self.usage_line("msg_followup", 10, 5))
        self.finish(30)
        self.assertEqual(self.ledger.check_headroom(0), (45, 45))

    def test_fallback_rolls_the_reservation_before_recording_another_start(self):
        self.start(_SHORT_MODEL, cap="launch")
        self.send(self.user())
        original, = self.pending()
        self.child(self.usage_line("msg_before_automatic_followup", 20, 10))
        self.child(self.usage_line("msg_next_start", 10, 0, started=True))

        replacement, = self.pending()
        self.assertNotEqual(original.operation_id, replacement.operation_id)
        self.assertTrue(self.holder.has_unfinished_call)
        self.complete_stream("msg_next_start", 10, 5)
        self.finish(30)
        self.assertEqual(self.ledger.check_headroom(0), (45, 45))

    def test_refused_native_followup_is_recorded_for_accounting_but_unsent(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_before_refused_start", 20, 10))
        self.brk._lease_active = lambda: False
        output_before = bytes(self.io.to_sandbox)
        start = self.usage_line("msg_refused_start", 15, 0, started=True)
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            self.child(start)
        self.assertEqual(refused.exception.code, "claude_route_revoked")
        observed = self.holder.snapshot_call_usage()
        self.assertEqual(observed.completed, ((20, 10),))
        self.assertEqual(observed.incomplete_inputs, (15,))
        self.assertEqual(bytes(self.io.to_sandbox), output_before)

    def test_automatic_roll_has_no_offline_exemption_until_a_tool_wait_is_proven(self):
        self.start(_SHORT_MODEL)
        self.use_dispatch_snapshot([0])
        self.send(self.user())
        self.child(self.usage_line("msg_auto_tool", 20, 0, started=True))
        self.complete_stream("msg_auto_tool", 20, 10, reason="tool_use")

        # The earlier connection baseline predates the renewal.
        self.holder._post_stop_egress = self.closed_dispatch_snapshot(0)
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        self.io.c_out_fd = read_fd
        try:
            self.assertTrue(self.holder._settle_stopped_policy_claim(self.io, reaped=True, transport_closed=True))
        finally:
            os.close(read_fd)
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)

    def test_tool_request_after_automatic_roll_preserves_known_usage_on_esc(self):
        self.start(_SHORT_MODEL)
        baseline = replace(
            self.closed_dispatch_snapshot(0, drained=False),
            tool_wait_dispatch_seq=7, tool_wait_fresh_bytes=0, tool_wait_reused_bytes=0,
        )
        self.holder._cfg = replace(self.holder._cfg, begin_tool_wait_dispatch=lambda: baseline)
        self.send(self.user())
        old, = self.pending()
        self.child(self.usage_line("msg_tool_first", 20, 0, started=True))
        self.complete_stream("msg_tool_first", 20, 10, reason="tool_use")
        rolled, = self.pending()
        self.assertNotEqual(old.operation_id, rolled.operation_id)
        self.holder._correlator.register_holder_mcp_request(
            request_id="late-tool", method="tools/call", jsonrpc_id=15, now=1.0,
        )
        self.holder._capture_tool_wait_dispatch(1.0)
        self.holder._interrupt_turn(1.0)
        self.holder._post_stop_egress = replace(baseline, workers_drained=True)
        self.finish_error()

        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def tool_wait_snapshot(self):
        live = replace(
            self.closed_dispatch_snapshot(0, drained=False),
            tool_wait_dispatch_seq=7, tool_wait_fresh_bytes=0, tool_wait_reused_bytes=0,
        )
        self.holder._cfg = replace(self.holder._cfg, begin_tool_wait_dispatch=lambda: live)
        self.holder._query_dispatch_egress = lambda _begin: live
        return replace(live, workers_drained=True)

    def test_tool_request_does_not_mark_dispatch_before_final_usage(self):
        self.start(_SHORT_MODEL)
        self.tool_wait_snapshot()
        self.send(self.user())
        self.child(self.usage_line("msg_request_before_usage", 20, 0, started=True))
        self.tool_reply(hook=False)
        begin = self.holder._cfg.begin_tool_wait_dispatch
        with patch.object(self.holder, "_cfg", replace(self.holder._cfg, begin_tool_wait_dispatch=unittest.mock.Mock(wraps=begin))):
            self.holder._capture_tool_wait_dispatch(1.0)
            self.holder._cfg.begin_tool_wait_dispatch.assert_not_called()
            self.complete_stream("msg_request_before_usage", 20, 10, reason="tool_use")
            self.holder._cfg.begin_tool_wait_dispatch.assert_called_once_with()

    def test_late_tool_request_after_automatic_roll_keeps_charged_usage(self):
        self.start(_SHORT_MODEL)
        idle = self.closed_dispatch_snapshot(0, drained=False)
        frozen = replace(idle, workers_drained=True)
        self.holder._query_egress_snapshot = lambda revoke: frozen if revoke else idle
        self.holder._correlator._frozen_tools = frozenset({"read"})
        self.send(self.user())
        original, = self.pending()
        tool_id = "toolu_after_legacy_roll"
        assistant = json.loads(self.usage_line("msg_before_legacy_roll", 20, 10))
        assistant["message"].update(stop_reason="tool_use", content=[{
            "type": "tool_use", "id": tool_id, "name": "mcp__opencode__read", "input": {},
        }])
        self.child(t2c_protocol.encode_t2c_line(assistant))
        replacement, = self.pending()
        self.assertNotEqual(original.operation_id, replacement.operation_id)
        self.assertFalse(self.holder.has_call_usage)
        self.native_tool_call("wait-after-roll", 9, tool_id=tool_id)
        self.assertIn(b"wait-after-roll", self.io.to_sandbox)

        with ExitStack() as stack:
            streams = [stack.enter_context(tempfile.TemporaryFile()) for _ in range(5)]
            proc = unittest.mock.Mock(stdin=streams[0], stdout=streams[1], stderr=streams[2])
            proc.poll.return_value = 0
            sandbox_input = streams[3].fileno()
            outcome = self.holder.run_subprocess_session(
                proc, sandbox_rfd=sandbox_input, sandbox_wfd=streams[4].fileno(),
                select_fn=lambda *_args: ([sandbox_input], [], []), kill_fn=lambda: frozen,
            )
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertEqual(outcome.exit_reason, "sandbox_closed")
        self.assertEqual(outcome.turns_settled, 1)
        # This legacy path counts one real request and conservatively charges the two unused replacement attempts.
        self.assertEqual((self.budget._used, self.coord._total_used), (3, 3))
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))
        self.assertEqual(self.pending(), ())
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_tool_wait_without_dispatch_confirmation_establishes_no_exemption(self):
        for dispatch_error in (False, True):
            with self.subTest(dispatch_error=dispatch_error):
                self.start(_SHORT_MODEL)
                begin = unittest.mock.Mock(
                    side_effect=OSError("fixture dispatch snapshot failed") if dispatch_error else None,
                    return_value=None,
                )
                self.holder._cfg = replace(self.holder._cfg, begin_tool_wait_dispatch=begin)
                self.send(self.user())
                message_id = "msg_tool_without_dispatch_confirmation"
                self.child(self.usage_line(message_id, 20, 0, started=True))
                self.tool_reply(hook=False)
                self.complete_stream(message_id, 20, 10, reason="tool_use")
                self.assertTrue(begin.called)
                self.assertIsNone(self.holder._current_tool_wait_seq(self.holder._clock()))
                self.assertIsNone(self.holder._dispatch_tool_wait_seq)

    def test_priority_next_window_closes_on_last_tool_reply_before_native_start(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_priority_window", 20, 0, started=True))
        self.declare_opencode_tool("toolu_first", 0)
        self.send(self.tool_reply(hook=False), self.user(priority="next"))
        self.declare_opencode_tool("toolu_second", 1)
        second = self.tool_reply(hook=False)
        self.complete_stream("msg_priority_window", 20, 10, reason="tool_use")
        self.send(second)
        written = len(self.writes)

        allowed = self.holder.process_sandbox_line(
            self.user(priority="next"), write_child=lambda raw: self.writes.append(raw),
            write_sandbox=self.io.to_sandbox.extend,
        )

        self.assertFalse(allowed)
        self.assertEqual(len(self.writes), written)
        self.assertIn(t2c_holder.STILL_ANSWERING_MESSAGE.encode("ascii"), self.io.to_sandbox)

    def declare_opencode_tool(self, tool_id, index):
        name = "mcp__opencode__read"
        self.holder._correlator._frozen_tools = frozenset({"read"})
        self.child(self.stream_event({
            "type": "content_block_start", "index": index,
            "content_block": {"type": "tool_use", "id": tool_id, "name": name, "input": {}},
        }))

    def test_priority_next_window_stays_open_when_claude_answers_its_own_tool(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_native_tool_answer", 20, 0, started=True))
        self.declare_opencode_tool("toolu_native", 0)
        self.complete_stream("msg_native_tool_answer", 20, 10, reason="tool_use")
        self.send(self.user(priority="next"))
        self.assertEqual(self.writes[-1][0].get("priority"), "next")

    def test_late_tool_assistant_view_cannot_reopen_priority_next_after_rollover(self):
        for next_started, split_view in product((False, True), repeat=2):
            with self.subTest(next_started=next_started, split_view=split_view):
                self.start(_SHORT_MODEL)
                self.send(self.user())
                before, = self.pending()
                self.child(self.usage_line("msg_old_tool", 20, 0, started=True))
                self.declare_opencode_tool("toolu_old", 0)
                reply = self.tool_reply(hook=False)
                self.complete_stream("msg_old_tool", 20, 10, reason="tool_use")
                self.send(reply)
                after, = self.pending()
                self.assertNotEqual(before.operation_id, after.operation_id)
                self.assertFalse(self.holder._tool_step_window)
                if next_started:
                    self.child(self.usage_line("msg_current", 15, 0, started=True))
                view = json.loads(self.usage_line("msg_old_tool", 20, 10))
                view["message"].update(
                    stop_reason="tool_use", content=[
                        {"type": "tool_use", "id": "toolu_old", "name": "mcp__opencode__read", "input": {}},
                    ],
                )
                if split_view:
                    intermediate = {**view, "message": {**view["message"], "stop_reason": None}}
                    self.child(t2c_protocol.encode_t2c_line(intermediate))
                tool_ids = self.holder._opencode_tool_ids.copy()
                self.child(t2c_protocol.encode_t2c_line(view))
                self.assertFalse(self.holder._tool_step_window)
                self.assertEqual(self.holder._opencode_tool_ids, tool_ids)
                wrote = bytes(self.io.to_child)
                self.assertFalse(self.holder._dispatch_sandbox_line(self.io, self.user(priority="next")))
                self.assertEqual(bytes(self.io.to_child), wrote)
                self.assertIn(t2c_holder.STILL_ANSWERING_MESSAGE.encode(), self.io.to_sandbox)
                if next_started:
                    self.complete_stream("msg_current", 15, 5)
                else:
                    self.child(self.usage_line("msg_current", 15, 5))
                self.finish(35)
                self.assertEqual(self.budget._used, 2)
                self.assertEqual(self.ledger.check_headroom(0), (50, 50))

    def test_open_tool_wait_proof_includes_later_requests_and_survives_second_esc(self):
        self.start(_SHORT_MODEL)
        frozen = self.tool_wait_snapshot()
        self.send(self.user())
        first = self.tool_reply(hook=False)
        self.child(self.usage_line("msg_esc_twice", 20, 0, started=True))
        self.complete_stream("msg_esc_twice", 20, 10, reason="tool_use")
        self.tool_reply(hook=False)
        self.holder._capture_tool_wait_dispatch(1.0)
        self.send(first)
        self.holder._interrupt_turn(1.0)
        self.holder._interrupt_turn(1.0)
        self.assertEqual(self.holder._interrupted_tool_wait_seq, frozen.tool_wait_dispatch_seq)
        self.holder._post_stop_egress = frozen
        self.finish_error()
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))
        self.assertEqual(self.budget._used, 1)

    def test_offline_retry_and_terminal_failure_after_tool_do_not_charge_an_extra_call(self):
        for rolled in (False, True):
            with self.subTest(rolled=rolled):
                self.start(_SHORT_MODEL)
                frozen = self.tool_wait_snapshot()
                self.send(self.user())
                self.child(self.usage_line("msg_tool_retry", 20, 0, started=True))
                reply = None if rolled else self.tool_reply(hook=False)
                self.complete_stream("msg_tool_retry", 20, 10, reason="tool_use")
                if reply is None:
                    reply = self.tool_reply(hook=False)
                    self.holder._capture_tool_wait_dispatch(1.0)
                self.send(reply)
                self.child(self.retry_line())
                self.holder._post_stop_egress = frozen
                self.finish_error()
                self.assertEqual(self.ledger.check_headroom(0), (30, 30))
                self.assertFalse(self.store.inspect_account(self.key).held)
                self.assertEqual(self.pending(), ())

    def test_revoked_or_expired_tool_reply_settles_through_holder_shutdown(self):
        cases = (
            ("revoked", False, True), ("revoked", True, True), ("revoked", False, False),
            ("billing", False, True), ("tool_expired", False, True), ("foreign_model", False, True),
        )
        for reason, rolled, confirmed in cases:
            with self.subTest(reason=reason, rolled=rolled, confirmed=confirmed):
                self.start(_SHORT_MODEL)
                frozen = self.tool_wait_snapshot()
                self.send(self.user())
                self.child(self.usage_line("msg_normal_host_stop", 20, 0, started=True))
                reply = None if rolled else self.tool_reply(hook=False)
                self.complete_stream("msg_normal_host_stop", 20, 10, reason="tool_use")
                if reply is None:
                    reply = self.tool_reply(hook=False)
                    self.holder._capture_tool_wait_dispatch(1.0)
                if reason == "revoked":
                    self.brk._lease_active = lambda: False
                if reason == "tool_expired":
                    self.holder._clock = lambda: 7_200.0
                    self.assertEqual(self.holder._current_tool_wait_seq(7_200.0), frozen.tool_wait_dispatch_seq)
                if reason == "foreign_model":
                    reply = t2c_protocol.encode_t2c_line({
                        "type": "control_request", "request_id": "switch",
                        "request": {"subtype": "set_model", "model": "oc-personal-sonnet"},
                    })
                failure = t2c_launch.T2cRefusal("billing_attestation_expired", direction="host", refusal_class="upstream")
                with (
                    patch.object(self.brk, "_check_billing_attestation", side_effect=failure if reason == "billing" else None,
                                 wraps=self.brk._check_billing_attestation),
                    patch.object(self.holder._strikes, "record_refusal", wraps=self.holder._strikes.record_refusal) as strike,
                ):
                    self.run_host_stop(reply, frozen, confirmed=confirmed)
                strike.assert_not_called()
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.store.inspect_account(self.key).held, not confirmed)
                if confirmed:
                    self.assertEqual(self.budget._used, 1)
                    self.assertEqual(self.ledger.check_headroom(0), (30, 30))

    def test_account_fence_refusals_settle_the_old_claim_without_a_new_hold(self):
        for paused_elsewhere in (False, True):
            with self.subTest(paused_elsewhere=paused_elsewhere):
                self.start(_SHORT_MODEL)
                frozen = self.tool_wait_snapshot()
                self.send(self.user())
                reply = self.tool_reply(hook=False)
                self.child(self.usage_line("msg_account_fence", 20, 0, started=True))
                self.complete_stream("msg_account_fence", 20, 10, reason="tool_use")
                old, = self.pending()
                if paused_elsewhere:
                    reason = "post_run_state_anomaly"
                    hold = t2c_accounting.OrdinaryHoldRecord(
                        provider="claude", account_key=self.key, reason=reason, created_at_unix=1, launch_id="e" * 32,
                        slot_live_id=old.slot_live_id, operation_id="f" * 32, model=old.model,
                        worst_case_input=old.worst_case_input, worst_case_output=old.worst_case_output,
                        worst_case_units=old.worst_case_units, observed_input=None, observed_output=None,
                        consecutive_missing_usage=0, finding_kind="post_run_scan_error",
                    )
                    self.store.settle_pending_send(
                        self.key, operation_id=hold.operation_id, settlement_outcome=reason,
                        hold_on_ambiguity=True, hold_record=hold,
                    )
                    self.run_host_stop(reply, frozen, confirmed=True)
                    self.assertEqual(self.store.inspect_account(self.key).record, hold)
                else:
                    real_fence = self.store.write_fence
                    busy = t2c_accounting.OrdinaryHoldLockBusyError("ordinary_hold_lock_busy")
                    with patch.object(self.store, "write_fence", side_effect=[busy, real_fence(self.key)]):
                        self.run_host_stop(reply, frozen, confirmed=True)
                    self.assertFalse(self.store.inspect_account(self.key).held)
                self.assertIsNone(self.budget._held_reason)
                self.assertEqual(self.budget._used, 1)
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.ledger.check_headroom(0), (30, 30))

    def test_account_recheck_distinguishes_busy_storage_from_an_integrity_failure(self):
        for failure, held in (
            (t2c_accounting.OrdinaryHoldLockBusyError("ordinary_hold_lock_busy"), False),
            (t2c_accounting.OrdinaryHoldError("hold_store_io_error"), True),
        ):
            with self.subTest(failure=failure.code):
                self.start(_SHORT_MODEL)
                self.send(self.user())
                self.child(self.usage_line("msg_inflight_recheck", 20, 0, started=True))
                reply = self.tool_reply(hook=False)
                with patch.object(self.store, "write_fence", side_effect=failure):
                    self.run_host_stop(reply, self.closed_dispatch_snapshot(4_096), confirmed=True)
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.store.inspect_account(self.key).held, held)
                if not held:
                    self.assertEqual(self.budget._used, 1)

    def test_active_holder_honors_broker_revocation_without_an_ambiguity_hold(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
        self.send(self.user())
        self.child(self.usage_line("msg_cut_by_broker", 20, 0, started=True))
        stream = session._HolderStream(_SHORT_MODEL)
        self.brk._lease_active = lambda: False
        outcome = self.run_host_stop(
            b"", self.wire_snapshot(1), confirmed=True,
            stop_requested=lambda: self.brk._holder_stop_requested(stream),
        )
        self.assertEqual(outcome.exit_reason, "provider_revoked")
        self.assertIn("its session lease ended", self.brk.post_exit_notice())
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertEqual(json.loads(outcome.closing_result)["result"], t2c_holder.ACCOUNT_STOPPED_MESSAGE)
        self.assertFalse(self.store.inspect_account(self.key).held)
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.pending(), ())

    def test_running_peer_notices_account_hold_when_no_thread_can_start(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
        self.send(self.user())
        self.child(self.usage_line("msg_peer_at_hold", 20, 10))
        origin = self.coord.budget_for("claude--origin", "Claude/origin")
        origin.bind_account_key(self.key)
        stream = session._HolderStream(_SHORT_MODEL)
        host, peer = socket.socketpair()
        with host, peer:
            self.brk._register_holder_stream(host, stream)
            self.brk._start_holder_spawn(stream)
            cancel = self.budget.register_account_stop(self.key, self.brk._stop_for_shared_account)
            try:
                with patch.object(threading.Thread, "start", side_effect=RuntimeError("thread limit")):
                    origin.latch_hold("overage_hold", account_key=self.key)
                    self.assertFalse(stream.stop.is_set())
                    outcome = self.run_host_stop(
                        b"", self.wire_snapshot(1), confirmed=True,
                        stop_requested=lambda: self.brk._holder_stop_requested(stream),
                    )
                self.assertTrue(stream.stop.is_set())
                self.assertTrue(outcome.child_stop_confirmed)
                self.assertEqual(outcome.exit_reason, "provider_revoked")
                self.assertIn("under another name", self.brk.post_exit_notice())
                self.assertEqual(self.budget._used, 1)
                self.assertEqual(self.ledger.check_headroom(0), (30, 30))
                self.assertEqual(self.pending(), ())
            finally:
                cancel()
                self.brk._finish_holder_stream(host)

    def test_typing_limits_stop_without_forwarding_the_refused_message(self):
        for queue_full, message in (
            (True, t2c_holder.TOO_MANY_WAITING_MESSAGES), (False, t2c_holder.MESSAGE_TOO_LARGE),
        ):
            with self.subTest(queue_full=queue_full):
                self.start(_SHORT_MODEL, wire=[1])
                self.send(self.user())
                self.child(self.usage_line("msg_typing_limit", 20, 0, started=True))
                if queue_full:
                    self.declare_opencode_tool("toolu_queue", 0)
                    for _ in range(t2c_holder.MAX_PRIORITY_NEXT_PER_TOOL_STEP):
                        self.send(self.user(priority="next"))
                    refused_frame = self.user(priority="next")
                else:
                    refused_frame = self.user(message={
                        "role": "user", "content": [{"type": "text", "text": "x" * (t2c_protocol.MAX_USER_TEXT_BYTES + 1)}],
                    })
                wrote = bytes(self.io.to_child)
                with self.assertRaises(t2c_launch.T2cRefusal) as raised:
                    self.holder._dispatch_sandbox_line(self.io, refused_frame)
                refusal = raised.exception
                self.assertTrue(t2c_holder._is_normal_stop_refusal(refusal))
                self.assertEqual(bytes(self.io.to_child), wrote)
                self.holder._post_stop_egress = self.wire_snapshot(1)
                read_fd, write_fd = os.pipe()
                os.close(write_fd)
                self.io.c_out_fd = read_fd
                replies = []
                try:
                    outcome = self.holder.handle_refusal(
                        refusal, kill_child=lambda: None, write_sandbox=replies.append,
                        settle_policy_stop=lambda: self.holder._settle_stopped_policy_claim(
                            self.io, reaped=True, transport_closed=True,
                        ),
                    )
                finally:
                    os.close(read_fd)
                self.assertFalse(outcome.route_retired)
                self.assertEqual(json.loads(replies[-1])["result"], message)
                self.assertEqual(self.budget._used, 1)
                self.assertEqual(self.pending(), ())
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_invented_tool_name_ends_the_turn_without_hold_or_strike(self):
        for name, refusal_code in (
            ("imaginary_tool", "disallowed_tool_use_name"),
            ("mcp__opencode__imaginary", "unregistered_tool_use_name"),
        ):
            with self.subTest(name=name):
                self.start(_SHORT_MODEL, wire=[1])
                self.send(self.user())
                self.child(self.usage_line("msg_invented_tool", 20, 0, started=True))
                stream = self.stream_event({
                    "type": "content_block_start", "index": 0,
                    "content_block": {"type": "tool_use", "id": "toolu_imaginary", "name": name, "input": {}},
                })
                with self.assertRaisesRegex(t2c_launch.T2cRefusal, refusal_code) as raised:
                    self.child(stream)
                self.assertNotIn(name.encode(), self.io.to_sandbox)
                self.assertTrue(t2c_holder._is_normal_stop_refusal(raised.exception))
                self.holder._post_stop_egress = self.wire_snapshot(1)
                read_fd, write_fd = os.pipe()
                os.close(write_fd)
                self.io.c_out_fd = read_fd
                replies = []
                try:
                    outcome = self.holder.handle_refusal(
                        raised.exception, kill_child=lambda: None, write_sandbox=replies.append,
                        settle_policy_stop=lambda: self.holder._settle_stopped_policy_claim(
                            self.io, reaped=True, transport_closed=True,
                        ),
                    )
                finally:
                    os.close(read_fd)
                self.assertEqual(json.loads(replies[-1])["result"], t2c_holder.UNKNOWN_TOOL_MESSAGE)
                self.assertFalse(outcome.route_retired)
                self.assertFalse(self.store.inspect_account(self.key).held)
                self.assertEqual(self.budget._used, 1)

    def test_terminal_result_omits_native_permission_denial_text(self):
        planted = "NATIVE_PERMISSION_DENIAL_FIXTURE_TEXT"
        for native_error in (False, True):
            with self.subTest(native_error=native_error):
                self.start(_SHORT_MODEL, wire=[1])
                self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True, exit_after_normal_result=True)
                native = self.usage_line("msg_permission_denial_fixture", 20, 8)
                native += t2c_protocol.encode_t2c_line({
                    "type": "result", "session_id": self.holder._cfg.holder_session_id,
                    "subtype": "error_during_execution" if native_error else "success",
                    "is_error": native_error, "stop_reason": "end_turn",
                    "result": "synthetic terminal result",
                    "permission_denials": [{"tool_name": "Read", "reason": planted}],
                    "usage": {"input_tokens": 20, "output_tokens": 8},
                })

                outcome = self.run_host_stop(self.user(), self.wire_snapshot(1), confirmed=True, child_output=native)

                self.assertTrue(outcome.child_stop_confirmed)
                self.assertTrue(outcome.closing_output_complete)
                sender, receiver = socket.socketpair()
                with sender, receiver:
                    self.brk._close_holder_stream(
                        sender, outcome.closing_result, marker_removable=True,
                        session_alias=self.holder._cfg.session_alias,
                    )
                    receiver.settimeout(2.0)
                    with receiver.makefile("rb") as source:
                        size, = struct.unpack("!I", source.read(4))
                        raw = source.read(size)
                        self.assertEqual(source.read(), b"")
                terminal = json.loads(raw)
                self.assertEqual(terminal["is_error"], native_error)
                self.assertNotIn(planted.encode("ascii"), raw)
                self.assertNotIn("permission_denials", terminal)
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_normal_result_becomes_a_hold_if_holder_shutdown_cannot_be_confirmed(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True, exit_after_normal_result=True)
        output = self.usage_line("msg_before_unconfirmed_stop", 20, 10) + t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": self.holder._cfg.holder_session_id, "subtype": "success",
            "is_error": False, "stop_reason": "end_turn", "result": "synthetic success",
            "usage": {"input_tokens": 20, "output_tokens": 10},
        })

        outcome = self.run_host_stop(
            self.user(), self.wire_snapshot(1), confirmed=False, child_output=output,
        )

        self.assertFalse(outcome.child_stop_confirmed)
        result = json.loads(outcome.closing_result)
        self.assertTrue(result["is_error"])
        self.assertIn("oc-sandbox claude recover-hold work", result["result"])
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")
        self.assertEqual(self.pending(), ())

    def test_failed_native_drain_prepares_a_final_hold_result_without_native_result(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
        self.send(self.user())
        stop = threading.Event()
        stop.set()
        with patch.object(self.holder, "_drain_stopped_child", side_effect=OSError("synthetic read failure")):
            outcome = self.run_host_stop(
                b"", self.wire_snapshot(1), confirmed=True, stop_requested=stop.is_set,
            )
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertIn("recover-hold work", json.loads(outcome.closing_result)["result"])
        self.assertTrue(outcome.closing_output_complete)
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_second_line_exhausted_native_drain_charges_full_claim_and_holds(self):
        """Second line: _drain_confirmed_child refuses this earlier."""
        self.start(_SHORT_MODEL, wire=[1])
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
        self.send(self.user())
        claim, = self.pending()
        self.assertEqual(claim.worst_case_units, self.two_calls)
        fragment = b"incomplete native record"
        with patch.object(t2c_holder, "MAX_TURN_BYTES", 0):
            settled = self.finish_wire(1, result=False, buffered=fragment)

        self.assertFalse(settled)
        self.assertEqual(self.io.c_out_buf, fragment)
        self.assertFalse(self.io.to_sandbox)
        self.assertEqual(self.pending(), ())
        self.assertEqual(self.budget._used, t2c_accounting.CLAUDE_STEP_CALLS)
        self.assertEqual(self.coord._total_used, t2c_accounting.CLAUDE_STEP_CALLS)
        self.assertEqual(self.budget._usage_used, self.two_calls)
        self.assertEqual(self.coord._total_usage_used, self.two_calls)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)

        hold = self.store.inspect_account(self.key)
        self.assertTrue(hold.held)
        self.assertEqual(hold.reason, "ambiguous_send_hold")
        self.assertEqual(hold.record.operation_id, claim.operation_id)
        self.assertIn("recover-hold work", json.loads(self.holder._outcome.closing_result)["result"])

    def test_unconfirmed_stop_keeps_hold_message_ahead_of_tool_refusal(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True)
        native = self.usage_line("msg_unlisted_tool", 20, 0, started=True) + self.stream_event({
            "type": "content_block_start", "index": 0,
            "content_block": {"type": "tool_use", "id": "toolu_unlisted", "name": "fixture-unlisted-tool", "input": {}},
        })
        payload = self.user()
        self.assertLessEqual(max(len(payload), len(native)), 4096)
        outcome = self.run_host_stop(payload, self.wire_snapshot(1), confirmed=False, child_output=native)
        self.assertEqual(outcome.refusal_receipt["code"], "disallowed_tool_use_name")
        self.assertFalse(outcome.child_stop_confirmed)
        result = json.loads(outcome.closing_result)["result"]
        self.assertIn("recover-hold work", result)
        self.assertNotIn(t2c_holder.UNKNOWN_TOOL_MESSAGE, result)
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_unconfirmed_output_cap_writes_hold_in_immediate_result_mode(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=False)
        native = self.usage_line("msg_unsettled_cap", 20, 0, started=True) + self.stream_event({
            "type": "message_delta", "delta": {"stop_reason": "max_tokens"}, "usage": {"output_tokens": 1024},
        })
        payload = self.user()
        self.assertLessEqual(max(len(payload), len(native)), 4096)
        with patch.object(self.holder, "_write_closing_result", wraps=self.holder._write_closing_result) as closing:
            outcome = self.run_host_stop(payload, self.wire_snapshot(1), confirmed=False, child_output=native)
        self.assertEqual(outcome.exit_reason, "output_cap")
        self.assertFalse(outcome.child_stop_confirmed)
        closing.assert_called_once()
        result = json.loads(closing.call_args.args[0])
        self.assertTrue(result["is_error"])
        self.assertIn("recover-hold work", result["result"])
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_unfinished_relay_flush_keeps_native_accounting_and_drops_delivery(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True, exit_after_normal_result=True)
        output = self.usage_line("msg_buffered_native_answer", 20, 10) + t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": self.holder._cfg.holder_session_id, "subtype": "success",
            "is_error": False, "stop_reason": "end_turn", "result": "answer",
            "usage": {"input_tokens": 20, "output_tokens": 10},
        })
        with (
            patch.object(self.holder, "_flush_sandbox_pipe"),
            patch.object(self.holder, "_bounded_flush_sandbox"),
        ):
            outcome = self.run_host_stop(self.user(), self.wire_snapshot(1), confirmed=True, child_output=output)
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertFalse(outcome.closing_output_complete)
        self.assertFalse(json.loads(outcome.closing_result)["is_error"])
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_sandbox_write_stall_settles_from_the_frozen_count_without_hold(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.holder._clock = time.monotonic
        self.holder._cfg = replace(self.holder._cfg, defer_closing_result=True, write_stall_s=0.02)
        output = self.usage_line("msg_stalled_reader", 20, 10)
        with patch.object(self.holder, "_flush_sandbox_pipe"):
            outcome = self.run_host_stop(self.user(), self.wire_snapshot(1), confirmed=True, child_output=output)

        self.assertEqual(outcome.exit_reason, "sandbox_write_stall")
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertFalse(outcome.closing_output_complete)
        self.assertFalse(outcome.route_retired)
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))
        self.assertFalse(self.store.inspect_account(self.key).held)
        self.assertEqual(self.pending(), ())

    def test_broker_delivers_hold_when_unit_stop_raises_before_retry(self):
        self._assert_hold_after_unconfirmed_stop(output_cap=False)

    def test_cap_with_unconfirmed_stop_returns_one_hold_result(self):
        self._assert_hold_after_unconfirmed_stop(output_cap=True)

    def _assert_hold_after_unconfirmed_stop(self, *, output_cap):
        self.start(_SHORT_MODEL, requested=1_024 if output_cap else None, wire=[1])
        self.brk._exit_after_normal_result = True
        sender, receiver = socket.socketpair()
        marker = self.base / "late-native-input"
        scratch = self.base / "synthetic-unit-scratch"
        scratch.mkdir()
        calls = []
        spawned = []
        opaque = self.opaque(_SHORT_MODEL)
        launch = t2c_launch.LaunchInputs(
            opaque, _SHORT_MODEL, None, None, 1_024 if output_cap else None, "/sandbox", False, False, (),
        )
        run = t2c_holder.ClaudeT2cHolder.run_subprocess_session

        def run_initialized(holder, *args, **kwargs):
            holder._init_done = True
            holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            return run(holder, *args, **kwargs)

        def fake_spawn(*, holder_argv, **_kwargs):
            session_id = next(arg.split("=", 1)[1] for arg in holder_argv if arg.startswith("--session-id="))
            answer = t2c_protocol.encode_t2c_line({
                "type": "result", "session_id": session_id, "subtype": "success", "is_error": False,
                "stop_reason": "max_tokens" if output_cap else "end_turn",
                "result": "synthetic answer", "usage": {"input_tokens": 20, "output_tokens": 10},
            })
            script = "\n".join((
                "import os, pathlib, select, sys, time",
                "sys.stdin.buffer.readline()",
                f"os.write(1, {answer!r})",
                "if select.select([0], [], [], 1.0)[0] and os.read(0, 4096):",
                "    pathlib.Path(sys.argv[1]).write_text('received')",
                "time.sleep(10)",
            ))
            proc = subprocess.Popen(
                [sys.executable, "-B", "-c", script, str(marker)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            spawned.append(proc)

            def kill():
                calls.append("stop")
                if len(calls) == 1:
                    session._send_framed_line(receiver, self.user(priority="next"))
                    raise t2c_launch.T2cRefusal("unit_stop_unconfirmed", direction="host", refusal_class="upstream")
                if proc.poll() is None:
                    proc.kill()
                return self.wire_snapshot(1)

            plan = SimpleNamespace(workspace_dir=self.base, scratch_dir=scratch)
            return session.SpawnedClaudeProcess(
                proc, kill, namespace_plan=plan, query_egress_snapshot=lambda revoke: self.wire_snapshot(1, drained=revoke),
            )

        try:
            with (
                sender, receiver,
                patch.object(self.brk, "_runner_factory", side_effect=fake_spawn),
                patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", run_initialized),
                patch.object(session, "scan_post_run_state", return_value=SimpleNamespace(anomalies=())),
            ):
                session._send_framed_line(receiver, self.user())
                self.brk._run_holder_session(sender, self.base / "claude", launch, opaque, _SHORT_MODEL)
                receiver.settimeout(2.0)
                with receiver.makefile("rb") as reader:
                    size = struct.unpack("!I", reader.read(4))[0]
                    frame = json.loads(reader.read(size))
                    rest = reader.read()
                    self.assertEqual(rest, b"", rest)
            self.assertEqual(calls, ["stop", "stop"])
            self.assertTrue(frame["is_error"])
            self.assertNotEqual(frame.get("stop_reason"), "max_tokens")
            self.assertIn("recover-hold work", frame["result"])
            self.assertFalse(marker.exists())
            self.assertTrue(self.store.inspect_account(self.key).held)
            self.assertEqual(self.pending(), ())
        finally:
            for proc in spawned:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2.0)

    def run_host_stop(
        self, reply, frozen, *, confirmed, stop_requested=None, child_output=None,
        input_eof=False, sandbox_output=None, holder=None,
    ):
        holder = self.holder if holder is None else holder
        script = "import time; time.sleep(10)"
        if child_output is not None:
            script = f"import os, sys, time; sys.stdin.buffer.readline(); os.write(1, {child_output!r}); time.sleep(10)"
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        stop = holder._stop_subprocess

        def stop_child(child, kill_fn):
            if confirmed:
                stop(child, kill_fn)

        def cut():
            try:
                return frozen() if callable(frozen) else frozen
            finally:
                proc.kill()

        try:
            os.write(in_w, reply)
            if input_eof:
                os.close(in_w)
                in_w = None
            with patch.object(holder, "_stop_subprocess", side_effect=stop_child):
                outcome = holder.run_subprocess_session(
                    proc, sandbox_rfd=in_r, sandbox_wfd=out_w, kill_fn=cut, stop_requested=stop_requested,
                )
            if sandbox_output is not None:
                os.set_blocking(out_r, False)
                with suppress(BlockingIOError):
                    sandbox_output.extend(os.read(out_r, 65_536).splitlines(keepends=True))
            return outcome
        finally:
            for fd in (in_r, in_w, out_r, out_w):
                if fd is not None:
                    os.close(fd)
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_withdrawal_of_last_tool_request_rolls_the_claim(self):
        for cancel in (
            {"type": "control_cancel_request", "request_id": "cancel-me"},
            {
                "type": "control_request", "request_id": "cancel-notice",
                "request": {"subtype": "mcp_message", "server_name": "opencode",
                            "message": {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 15}}},
            },
        ):
            with self.subTest(cancel=cancel["type"]):
                self.start(_SHORT_MODEL)
                self.send(self.user())
                old, = self.pending()
                self.child(self.usage_line("msg_cancelled_tool", 20, 0, started=True))
                self.holder._correlator.register_holder_mcp_request(
                    request_id="cancel-me", method="tools/call", jsonrpc_id=15, now=1.0,
                )
                self.complete_stream("msg_cancelled_tool", 20, 10, reason="tool_use")
                self.assertEqual(self.pending(), (old,))
                self.child(t2c_protocol.encode_t2c_line(cancel))
                rolled, = self.pending()
                self.assertNotEqual(old.operation_id, rolled.operation_id)
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls + 30,) * 2)

    def test_refused_roll_retains_the_old_reservation_for_the_possible_followup(self):
        self.small_budget = self.two_calls
        self.start(_SHORT_MODEL, cap="launch")
        self.send(self.user())
        original, = self.pending()
        self.child(self.usage_line("msg_before_refused_roll", 20, 0, started=True))
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "mid_dispatch_limit_reached") as refused:
            self.complete_stream("msg_before_refused_roll", 20, 10, reason="tool_use")
        self.assertEqual(self.pending(), (original,))

        read_fd, write_fd = os.pipe()
        self.io.c_out_fd = read_fd
        try:
            self.holder.handle_refusal(
                refused.exception, kill_child=lambda: os.close(write_fd), write_sandbox=lambda _line: None,
                settle_policy_stop=lambda: self.holder._settle_stopped_policy_claim(self.io, reaped=True),
            )
        finally:
            os.close(read_fd)
        self.assertEqual(self.pending(), ())
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_rolling_write_failure_keeps_the_old_durable_claim(self):
        for operation in ("reserve", "record_pending_send_locked"):
            with self.subTest(operation=operation):
                self.start(_SHORT_MODEL)
                self.send(self.user())
                old, = self.pending()
                self.child(self.usage_line("msg_before_write_failure", 20, 0, started=True))
                storage = self.ledger if operation == "reserve" else self.store

                with (
                    patch.object(self.budget, "claim_before_write", wraps=self.budget.claim_before_write) as admit,
                    patch.object(storage, operation, side_effect=OSError("synthetic write failure")) as write,
                ):
                    with self.assertRaisesRegex(t2c_launch.T2cRefusal, "mid_dispatch_limit_reached"):
                        self.complete_stream("msg_before_write_failure", 20, 10, reason="tool_use")
                admit.assert_called_once()
                write.assert_called_once()
                self.assertNotEqual(admit.call_args.kwargs["claim_id"], old.operation_id)
                self.assertEqual(self.pending(), (old,))
                self.assertEqual(self.accountant._active.claim.claim_id, old.operation_id)
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)

    def test_missing_replacement_credit_does_not_remove_the_pending_claim(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        old, = self.pending()
        self.ledger.release_reservation(old.operation_id)
        self.child(self.usage_line("msg_without_rolling_credit", 20, 0, started=True))
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "missing_turn_reservation"):
            self.complete_stream("msg_without_rolling_credit", 20, 10, reason="tool_use")
        self.assertEqual(self.pending(), (old,))
        self.assertEqual(self.accountant._active.claim.claim_id, old.operation_id)

    def test_completed_end_turn_does_not_add_a_call_for_late_esc(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_end_turn", 20, 0, started=True))
        self.holder._interrupt_turn(1.0)
        self.complete_stream("msg_end_turn", 20, 10)
        self.finish(20)

        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))

    def test_success_with_native_refusal_stop_and_known_usage_keeps_one_call(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_model_refusal", 20, 0, started=True))
        self.complete_stream("msg_model_refusal", 20, 10, reason="refusal")
        self.finish(20)
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))

    def test_esc_uses_the_frozen_tool_wait_dispatch_baseline(self):
        for sent, drained, charged in ((2_048, True, False), (2_049, True, True), (0, False, True)):
            with self.subTest(sent=sent, drained=drained):
                self.start(_SHORT_MODEL)
                baseline = replace(
                    self.closed_dispatch_snapshot(0, drained=False),
                    tool_wait_dispatch_seq=7, tool_wait_fresh_bytes=0, tool_wait_reused_bytes=0,
                )
                self.holder._cfg = replace(
                    self.holder._cfg, pinned_claude_version="2.1.355", begin_tool_wait_dispatch=lambda: baseline,
                )
                self.send(self.user())
                self.child(self.usage_line("msg_tool_wait", 20, 0, started=True))
                self.holder._correlator.register_holder_mcp_request(
                    request_id="unanswered-tool", method="tools/call", jsonrpc_id=17, now=1.0,
                )
                self.complete_stream("msg_tool_wait", 20, 10, reason="tool_use")
                self.holder._interrupt_turn(1.0)
                self.holder._post_stop_egress = replace(baseline, workers_drained=drained, tool_wait_reused_bytes=sent)
                self.finish_error()

                self.assertEqual(self.budget._used, 2 if charged else 1)
                self.assertEqual(self.ledger.check_headroom(0), (30 + (self.two_calls // 2 if charged else 0),) * 2)

    def test_native_max_tokens_result_ends_the_claim_without_another_attempt(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.send(self.user())
        self.child(self.usage_line("msg_capped", 20, 10))
        self.assertFalse(self.holder._dispatch_child_line(self.io, t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": self.holder._cfg.holder_session_id, "subtype": "success",
            "is_error": False, "stop_reason": "max_tokens", "usage": {"input_tokens": 20, "output_tokens": 10},
        })))
        self._settle_fixture_output_stop(1)

        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))

    def test_host_stop_after_cap_counts_a_followup_in_the_frozen_wire_total(self):
        self.start(_SHORT_MODEL, wire=[2])
        self.send(self.user())
        self.child(self.usage_line("msg_capped", 20, 0, started=True))
        self.assertFalse(self.holder._dispatch_child_line(self.io, self.stream_event({
            "type": "message_delta", "delta": {"stop_reason": "max_tokens"}, "usage": {"output_tokens": 10},
        })))
        self._settle_fixture_output_stop(2)
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)

    def test_success_without_native_usage_charges_at_least_one_full_call(self):
        for has_record in (False, True):
            with self.subTest(has_record=has_record):
                self.start(_SHORT_MODEL)
                self.send(self.user())
                if has_record:
                    self.child(self.usage_line("msg_zero_usage", 0, 0))
                self.child(t2c_protocol.encode_t2c_line({
                    "type": "result", "session_id": self.holder._cfg.holder_session_id, "subtype": "success",
                    "is_error": False, "stop_reason": "end_turn", "usage": {"input_tokens": 0, "output_tokens": 0},
                }))

                self.assertEqual((self.budget._used, self.coord._total_used), (1, 1))
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2,) * 2)
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_terminal_error_uses_egress_after_revocation(self):
        for snapshot, expected_tokens in (
            (self.closed_dispatch_snapshot(0), 0),
            (self.closed_dispatch_snapshot(3_000), self.two_calls // 2),
            (self.closed_dispatch_snapshot(0, drained=False), self.two_calls // 2),
            (None, self.two_calls // 2),
        ):
            with self.subTest(snapshot=snapshot):
                self.start(_SHORT_MODEL)
                live_bytes = [0]
                self.use_dispatch_snapshot(live_bytes)
                error = t2c_protocol.encode_t2c_line({
                    "type": "result", "session_id": self.holder._cfg.holder_session_id, "subtype": "success",
                    "is_error": True, "stop_reason": "stop_sequence", "result": "Synthetic empty stream",
                })
                script = f"import os, sys, time; sys.stdin.buffer.readline(); os.write(1, {error!r}); time.sleep(5)"
                proc = subprocess.Popen(
                    [sys.executable, "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                stdin_read, stdin_write = os.pipe()
                stdout_read, stdout_write = os.pipe()

                def revoke_and_stop():
                    self.assertEqual(len(self.pending()), 1)
                    proc.kill()
                    return snapshot

                try:
                    os.write(stdin_write, self.user())
                    self.holder.run_subprocess_session(
                        proc, sandbox_rfd=stdin_read, sandbox_wfd=stdout_write, kill_fn=revoke_and_stop,
                    )
                finally:
                    for fd in (stdin_read, stdin_write, stdout_read, stdout_write):
                        os.close(fd)
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.budget._used, 1)
                self.assertEqual(self.ledger.check_headroom(0), (expected_tokens,) * 2)
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_retry_drained_after_stop_uses_post_revoke_snapshot(self):
        self.start(_SHORT_MODEL)
        self.use_dispatch_snapshot([0])
        self.send(self.user())
        self.holder._post_stop_egress = self.closed_dispatch_snapshot(3_000)
        read_fd, write_fd = os.pipe()
        os.write(write_fd, self.retry_line())
        os.close(write_fd)
        self.io.c_out_fd = read_fd
        try:
            self.assertTrue(self.holder._settle_stopped_policy_claim(self.io, reaped=True, transport_closed=True))
        finally:
            os.close(read_fd)
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)

    def test_unexpected_error_holds_even_with_a_clear_bridge_snapshot(self):
        self.start(_SHORT_MODEL)
        self.use_dispatch_snapshot([0])
        self.send(self.user())
        self.holder._post_stop_egress = self.closed_dispatch_snapshot(0)
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        self.io.c_out_fd = read_fd
        try:
            self.assertFalse(self.holder._settle_stopped_policy_claim(self.io, reaped=True, unexpected_exit=True))
        finally:
            os.close(read_fd)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_ctrl_c_and_unexpected_io_error_settle_differently(self):
        for error, held in ((KeyboardInterrupt(), False), (RuntimeError("synthetic I/O failure"), True)):
            with self.subTest(error=type(error).__name__):
                self.start(_SHORT_MODEL)
                self.use_dispatch_snapshot([0])
                self.send(self.user())
                proc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(5)"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                stdin_read, stdin_write = os.pipe()
                stdout_read, stdout_write = os.pipe()

                def stop_child():
                    proc.kill()
                    return self.closed_dispatch_snapshot(0)

                try:
                    with patch.object(self.holder, "_run_io_loop", side_effect=error):
                        if not held:
                            with self.assertRaises(KeyboardInterrupt):
                                self.holder.run_subprocess_session(
                                    proc, sandbox_rfd=stdin_read, sandbox_wfd=stdout_write, kill_fn=stop_child,
                                )
                        else:
                            outcome = self.holder.run_subprocess_session(
                                proc, sandbox_rfd=stdin_read, sandbox_wfd=stdout_write, kill_fn=stop_child,
                            )
                            self.assertEqual(outcome.exit_reason, "holder_program_error")
                            self.assertIn("recover-hold", json.loads(outcome.closing_result)["result"])
                finally:
                    for fd in (stdin_read, stdin_write, stdout_read, stdout_write):
                        os.close(fd)
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.budget._used, 2 if held else 1)
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls if held else 0,) * 2)
                self.assertEqual(self.store.inspect_account(self.key).held, held)

    def test_retry_checks_the_measured_limit_per_connection(self):
        self.assertEqual(
            t2c_holder._DISPATCH_WIRE_LIMIT_BY_VERSION.get("2.1.355"), 2_048,
            "Remeasure fresh and reused request sizes before exempting bytes for a new Claude Code pin.",
        )
        for fresh_bytes, reused_bytes in ((2_049, 2_048), (2_048, 2_049)):
            with self.subTest(fresh_bytes=fresh_bytes, reused_bytes=reused_bytes):
                self.start(_SHORT_MODEL)
                self.holder._cfg = replace(self.holder._cfg, pinned_claude_version="2.1.355")
                fresh = [0]
                reused = [0]
                self.use_dispatch_snapshot(fresh, reused=reused)
                self.send(self.user())
                fresh[0] = reused[0] = 2_048
                self.child(self.retry_line())

                fresh[0] = fresh_bytes
                reused[0] = reused_bytes
                with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit") as stopped:
                    self.child(self.retry_line())
                self.retire_retry(stopped.exception)
                self.assertEqual((self.budget._used, self.coord._total_used), (3, 3))
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls, self.two_calls))
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_unknown_write_ends_the_measured_offline_exemption(self):
        self.start(_SHORT_MODEL)
        self.holder._cfg = replace(self.holder._cfg, pinned_claude_version="2.1.355")
        fresh = [0]
        self.use_dispatch_snapshot(fresh)
        self.send(self.user())
        fresh[0] = None
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit"):
            self.child(self.retry_line())

    def test_failed_dispatch_snapshot_treats_the_retry_as_potentially_sent(self):
        self.start(_SHORT_MODEL)
        query = unittest.mock.Mock(side_effect=OSError("fixture dispatch query failed"))
        self.holder._query_dispatch_egress = query
        self.send(self.user())
        query.assert_called_once_with(True)
        with self.assertRaises(t2c_launch.T2cRefusal) as stopped:
            self.child(self.retry_line())
        self.assertEqual(stopped.exception.code, "claude_retry_limit")
        self.assertIn("Send your message again", self.retire_retry(stopped.exception))
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_unmeasured_claude_version_does_not_inherit_the_wire_limit(self):
        self.start(_SHORT_MODEL)
        self.holder._cfg = replace(self.holder._cfg, pinned_claude_version="2.1.356")
        fresh = [0]
        self.use_dispatch_snapshot(fresh)
        self.send(self.user())
        fresh[0] = 1
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit"):
            self.child(self.retry_line())

    def test_retry_after_first_traffic_stops_once_and_counts_the_inflight_attempt(self):
        self.start(_SHORT_MODEL)
        traffic = [0]
        self.use_dispatch_snapshot(traffic)
        self.send(self.user())
        self.child(self.retry_line())
        traffic[0] = 10_000
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit") as stopped:
            self.child(self.retry_line())
        self.assertEqual(self.retire_retry(stopped.exception), "The connection to Claude was lost. Send your message again.")
        self.assertEqual((self.budget._used, self.coord._total_used), (3, 3))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls, self.two_calls))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_retry_displays_distinct_http_status_and_completed_tool_followup_text(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_used_a_tool", 12, 4))
        self.send(self.tool_reply())
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit") as stopped:
            self.child(self.retry_line(503))
        self.assertEqual(self.retire_retry(stopped.exception), "Claude had a problem and stopped answering. Send a message to continue.")

    def test_silent_repeat_stops_and_charges_both_started_requests(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_interrupted", 20, 1, started=True))
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit") as stopped:
            self.child(self.usage_line("msg_silent_repeat", 25, 1, started=True))
        self.retire_retry(stopped.exception)
        self.assertEqual((self.budget._used, self.coord._total_used), (2, 2))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls, self.two_calls))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_retry_in_the_drained_pipe_contributes_to_an_excess_call_hold(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_started", 20, 1, started=True))
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit") as stopped:
            self.child(self.retry_line())
        self.retire_retry(stopped.exception, buffered=self.retry_line())
        self.assertEqual(self.budget._used, 3)
        self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")

    def test_broker_finalization_accounts_for_unconfirmed_stop_and_unreserved_start(self):
        for unreserved in (False, True):
            with self.subTest(unreserved=unreserved):
                self.base = self.base / f"case-{unreserved}"
                self.base.mkdir(mode=0o700)
                self.start(_SHORT_MODEL)
                opaque = self.opaque(_SHORT_MODEL)
                launch = t2c_launch.LaunchInputs(opaque, _SHORT_MODEL, None, None, None, "/sandbox", False, False, ())
                spawned = session.SpawnedClaudeProcess(unittest.mock.Mock(), lambda: None)
                sender, receiver = socket.socketpair()

                def run(holder, _proc, **_kwargs):
                    holder._init_done = True
                    holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
                    session_id = holder._cfg.holder_session_id

                    def deliver(frame):
                        return holder.process_child_line(
                            t2c_protocol.encode_t2c_line({**frame, "session_id": session_id}),
                            write_child=lambda _line: None, write_sandbox=lambda _line: None,
                        )

                    usage = json.loads(self.usage_line("msg_actual_broker", 20, 10, started=unreserved))
                    if unreserved:
                        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "start_without_claim"):
                            deliver(usage)
                    else:
                        holder.process_sandbox_line(self.user(), write_child=lambda _line: None, write_sandbox=lambda _line: None)
                        deliver(usage)
                        deliver({"type": "result", "subtype": "success", "is_error": False, "stop_reason": "end_turn",
                                 "usage": {"input_tokens": 20, "output_tokens": 10}})
                    return holder._outcome

                with (
                    sender, receiver,
                    patch.object(self.brk, "_runner_factory", return_value=spawned),
                    patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
                    patch.object(self.brk, "_ensure_holder_reaped", return_value=unreserved),
                ):
                    receiver.shutdown(socket.SHUT_WR)
                    self.brk._run_holder_session(sender, self.base / "claude", launch, opaque, _SHORT_MODEL)

                self.assertEqual(self.budget._used, 2 if unreserved else 3)
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls + (0 if unreserved else 30),) * 2)
                self.assertTrue(self.store.inspect_account(self.key).held)

    def test_closing_result_waits_for_real_child_stop_drain_and_charge(self):
        self.start(_SHORT_MODEL)
        self.holder._cfg = replace(self.holder._cfg, exit_after_normal_result=True)
        session_id = self.holder._cfg.holder_session_id
        native_result = t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": session_id, "subtype": "success",
            "is_error": False, "stop_reason": "end_turn", "result": "ok",
            "usage": {"input_tokens": 20, "output_tokens": 10},
        })
        child_frames = (
            self.usage_line("msg_before_stop", 20, 10)
            + native_result
            + self.usage_line("msg_in_drained_pipe", 7, 2)
        )
        child_script = (
            f"import os, sys, time; sys.stdin.buffer.readline(); os.write(1, {child_frames!r}); time.sleep(10)"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", child_script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        stdin_read, stdin_write = os.pipe()
        stdout_read, stdout_write = os.pipe()
        events = []
        result_seen_at = []
        drain = self.holder._drain_stopped_child
        settle = self.holder._on_turn_settle
        process_child_line = self.holder.process_child_line

        def observe_child_line(raw, **kwargs):
            if raw.rstrip(b"\n") == native_result.rstrip(b"\n"):
                result_seen_at.append(time.monotonic())
            return process_child_line(raw, **kwargs)

        def stop_child():
            self.assertEqual(len(self.pending()), 1)
            events.append("revoke")
            proc.kill()
            events.append("stop")

        def drain_child(io):
            self.assertIsNotNone(proc.poll())
            events.append("confirm")
            result = drain(io)
            self.assertTrue(result)
            events.append("drain")
            return result

        def settle_claim(frame, completed):
            events.append("charge")
            settle(frame, completed)

        try:
            os.write(stdin_write, self.user())
            with (
                patch.object(self.holder, "_drain_stopped_child", side_effect=drain_child),
                patch.object(self.holder, "_on_turn_settle", side_effect=settle_claim),
                patch.object(self.holder, "process_child_line", side_effect=observe_child_line),
            ):
                outcome = self.holder.run_subprocess_session(
                    proc, sandbox_rfd=stdin_read, sandbox_wfd=stdout_write, kill_fn=stop_child,
                )
            self.assertEqual(events, ["revoke", "stop", "confirm", "drain", "charge"])
            self.assertTrue(outcome.closing_output_complete)
            self.assertEqual(json.loads(outcome.closing_result)["result"], "ok")
            self.assertEqual(len(result_seen_at), 1)
            closing_delay = time.monotonic() - result_seen_at[0]
            slow = " (over one second)" if closing_delay > 1 else ""
            print(f"Claude native result to closing result: {closing_delay:.3f}s{slow}", file=sys.stderr)
            self.assertEqual((self.budget._used, self.coord._total_used), (2, 2))
            self.assertEqual(self.pending(), ())
        finally:
            os.close(stdin_read)
            os.close(stdin_write)
            os.close(stdout_write)
            with os.fdopen(stdout_read, "rb") as forwarded:
                self.assertNotIn(b'"type":"result"', forwarded.read())
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_credential_refusal_cuts_peers_before_stop_and_notifies_hold_after_settlement(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        events = []
        self.holder._cfg = replace(
            self.holder._cfg, defer_closing_result=True,
            on_route_retired=lambda _reason: events.append("cut_peers"),
        )

        def settle():
            self.assertEqual(len(self.pending()), 1)
            self.holder._settle_open_claim_unknown()
            events.append("settled")

        def hold(_refusal):
            self.assertEqual(self.pending(), ())
            events.append("credential_hold")

        refusal = t2c_launch.T2cRefusal(
            "credential_shape_leaked", direction="host_to_sandbox", refusal_class="upstream",
        )
        with patch.object(self.holder, "_on_credential_leak", side_effect=hold):
            self.holder.handle_refusal(
                refusal, kill_child=lambda: events.append("stop_child"), write_sandbox=lambda _raw: None,
                settle_policy_stop=settle,
            )
        self.assertEqual(events, ["cut_peers", "stop_child", "settled", "credential_hold"])

    def test_credential_in_stream_metadata_retires_the_holder_and_holds_the_account(self):
        self.start(_SHORT_MODEL, partial_messages=True)
        self.send(self.user())
        fake_credential = "sk-ant-oat01-" + "A" * 40
        event = {
            "type": "content_block_start", "index": 0,
            "content_block": {"type": "text", "text": "fixture answer"},
            "fixture_metadata": {"label": fake_credential},
        }
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            self.child(self.stream_event(event))
        self.assertEqual(refused.exception.code, "credential_shape_leaked")

        killed = unittest.mock.Mock()
        outcome = self.holder.handle_refusal(refused.exception, kill_child=killed, write_sandbox=self.io.to_sandbox.extend)
        killed.assert_called_once_with()
        self.assertNotIn(fake_credential.encode("ascii"), self.io.to_sandbox)
        self.assertTrue(outcome.route_retired)
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_deferred_native_error_keeps_known_usage_and_charges_the_next_attempt(self):
        self.start(_SHORT_MODEL)
        self.holder._cfg = replace(self.holder._cfg, exit_after_normal_result=True, defer_closing_result=True)
        self.send(self.user())
        self.child(self.usage_line("msg_before_deferred_error", 20, 10))
        error = t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": self.holder._cfg.holder_session_id,
            "subtype": "success", "is_error": True, "result": "Synthetic overload",
            "usage": {"input_tokens": 3_000_000, "output_tokens": 0},
        })

        self.assertFalse(self.holder._dispatch_child_line(self.io, error))
        self.assertTrue(json.loads(self.holder._outcome.closing_result)["is_error"])
        self.assertEqual(len(self.pending()), 1)
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        try:
            self.io.c_out_fd = read_fd
            self.assertTrue(self.holder._settle_stopped_policy_claim(
                self.io, reaped=True, terminal=self.holder._terminal_accounting,
            ))
        finally:
            os.close(read_fd)
        self.assertEqual(self.pending(), ())
        self.assertEqual((self.budget._used, self.coord._total_used), (2, 2))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_broker_delivers_the_hold_before_notifying_a_single_slot_session(self):
        self.start(_SHORT_MODEL)
        alias = self.holder._cfg.session_alias
        opaque = self.opaque(_SHORT_MODEL)
        launch = t2c_launch.LaunchInputs(opaque, _SHORT_MODEL, None, None, alias, "/sandbox", False, False, ())
        spawned = session.SpawnedClaudeProcess(unittest.mock.Mock(), lambda: None)
        outcome = t2c_holder.HolderOutcome(
            "e0_normal_result_exit", closing_result=b'{"type":"result","subtype":"success"}\n',
            child_stop_confirmed=True,
        )
        finding = "post_run_scan_error"
        label = self.brk._snapshot.label
        hold_message = t2c_accounting.format_hold_message(label, "post_run_state_anomaly", finding_kind=finding)
        sender, receiver = socket.socketpair()
        notified = []

        def latch_finding(*_args, **kwargs):
            persisted = self.brk._latch_post_run_hold(
                _SHORT_MODEL, out_w=-1, message=hold_message, finding_kind=finding, report_hold=kwargs["report_hold"],
            )
            self.assertTrue(self.brk._revoked.is_set())
            self.assertEqual(notified, [])
            return persisted

        def end_remote_session():
            with receiver.makefile("rb") as stream:
                size = struct.unpack("!I", stream.read(4))[0]
                frame = json.loads(stream.read(size))
                self.assertEqual(stream.read(1), b"")
            self.assertTrue(frame["is_error"])
            self.assertEqual(frame["result"], hold_message)
            self.assertEqual(frame["session_id"], alias)
            notified.append(True)

        with (
            sender, receiver,
            patch.object(self.brk, "_runner_factory", return_value=spawned),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", return_value=outcome),
            patch.object(self.brk, "_finalize_holder_post_run", side_effect=latch_finding),
            patch.object(self.brk, "_on_revoke", side_effect=end_remote_session),
        ):
            receiver.settimeout(1.0)
            receiver.shutdown(socket.SHUT_WR)
            self.brk._run_holder_session(sender, self.base / "claude", launch, opaque, _SHORT_MODEL)
            self.brk.revoke("lease_ended")
        self.assertEqual(notified, [True])
        self.assertEqual(self.store.inspect_account(self.key).reason, "post_run_state_anomaly")
        self.assertTrue(self.brk.post_exit_notice().endswith(hold_message))
        self.assertEqual(self.brk.post_exit_notice().count("recover-hold"), 1)

    def test_retirement_reason_survives_later_revocation_and_a_durable_hold(self):
        self.start(_SHORT_MODEL)
        self.brk.revoke("workspace_token_echo")
        self.brk.revoke("lease_ended")
        reason = self.brk.post_exit_notice()
        self.assertIn("echoed from the workspace", reason)
        self.assertNotIn("recover-hold", reason)
        self.assertTrue(self.brk._latch_credential_leak_hold(_SHORT_MODEL))
        notice = self.brk.post_exit_notice()
        self.assertTrue(notice.startswith(reason))
        self.assertEqual(notice.count("recover-hold"), 1)

    def test_unwritten_safety_finding_still_has_a_terminal_reason(self):
        self.start(_SHORT_MODEL)
        with patch.object(self.store, "settle_pending_send", side_effect=OSError("synthetic write failure")):
            self.assertFalse(self.brk._latch_post_run_hold(
                _SHORT_MODEL, out_w=-1, message="synthetic finding", finding_kind="post_run_scan_error",
            ))
        notice = self.brk.post_exit_notice()
        self.assertIn("unexpected state", notice)
        self.assertIn("could not be saved (post_run_scan_error)", notice)
        self.assertEqual(notice.count("recover-hold work"), 1)

    def test_peer_notice_shows_its_own_finding_without_a_second_recovery_command(self):
        self.start(_SHORT_MODEL)
        origin = self.coord.budget_for("claude--origin", "Claude/origin")
        origin.latch_hold("overage_hold", account_key=self.key)
        self.brk._stop_for_shared_account()
        self.assertTrue(self.brk._latch_post_run_hold(
            _SHORT_MODEL, out_w=-1, message="synthetic finding", finding_kind="post_run_scan_error",
        ))
        notice = self.brk.post_exit_notice()
        self.assertIn("under another name", notice)
        self.assertIn("post_run_scan_error", notice)
        self.assertNotIn("recover-hold", notice)

        host, peer = socket.socketpair()
        with host, peer:
            with patch.object(self.store, "inspect_account", side_effect=OSError("unreadable")):
                self.assertFalse(self.brk._latch_credential_leak_hold(_SHORT_MODEL))
            self.brk._close_holder_stream(
                host, None, marker_removable=False, session_alias="session", revoked_answer=True,
            )
            with peer.makefile("rb") as frames:
                size = struct.unpack("!I", frames.read(4))[0]
                result = json.loads(frames.read(size))
        self.assertIn("could not be saved (credential_leak)", result["result"])
        self.assertIn("unfinished-run marker remains", result["result"])
        notice = self.brk.post_exit_notice()
        self.assertIn("could not be saved (credential_leak)", notice)
        self.assertNotIn("recover-hold", notice)

    def test_peer_notices_its_credential_finding_after_sibling_saved_the_hold(self):
        self.start(_SHORT_MODEL)
        origin_budget = self.coord.budget_for("claude--origin", "Claude/origin")
        origin_budget.bind_account_key(self.key)
        origin = self.broker((_SHORT_MODEL,), budget=origin_budget, ledger=self.ledger)
        origin._live_lock = self.store.acquire_live_slot(self.key)
        origin._slot_live_id = origin._live_lock.slot_live_id
        self.addCleanup(origin._release_live_lock, clean=False)
        self.assertTrue(origin._latch_durable_slot_hold(_SHORT_MODEL, reason="overage_hold"))
        self.brk._stop_for_shared_account()
        self.assertTrue(self.brk._latch_credential_leak_hold(_SHORT_MODEL))

        workspace, scratch = self.base / "clean-workspace", self.base / "clean-scratch"
        for path in (workspace, scratch, self.snapshot.config_dir, *(scratch / leaf for leaf in ("tmp", "runtime", "home"))):
            path.mkdir(mode=0o700, exist_ok=True)
        plan = SimpleNamespace(workspace_dir=workspace, scratch_dir=scratch)
        proc = unittest.mock.Mock()
        proc.poll.return_value = 0
        spawned = session.SpawnedClaudeProcess(proc, lambda: None, namespace_plan=plan)
        self.assertTrue(self.brk._finalize_holder_post_run(
            spawned, out_w=-1, model=_SHORT_MODEL, child_stop_confirmed=True,
        ))

        notice = self.brk.post_exit_notice()
        self.assertIn("under another name", notice)
        self.assertIn("has a safety finding (credential_leak)", notice)
        self.assertNotIn("recover-hold", notice)
        self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")

    def test_late_usage_failure_reports_the_hold_that_was_saved(self):
        self.start(_SHORT_MODEL)
        report = []
        with patch.object(self.accountant, "record_late_input_correction", side_effect=OSError("ledger write failed")):
            self.brk._charge_late_booked_input(self.accountant, _SHORT_MODEL, 20, report.append)
        self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")
        notice, = report
        self.assertEqual(self.brk.post_exit_notice(), notice)
        self.assertNotIn("could not be saved", notice)
        self.assertEqual(notice.count("recover-hold work"), 1)

    def test_late_paid_usage_with_no_durable_write_does_not_claim_hold_was_saved(self):
        self.start(_SHORT_MODEL, wire=[2])
        self.send(self.user())
        self.child(self.usage_line("msg_before_late_write_failure", 20, 0, started=True))
        self.declare_opencode_tool("toolu_prior", 0)
        reply = self.tool_reply(hook=False)
        self.holder._associate_wire_tool_request(json.loads(reply)["response"]["request_id"])
        self.complete_stream("msg_before_late_write_failure", 20, 10, reason="tool_use")
        self.send(reply)
        self.assertEqual(self.holder._lifetime_usage.booked_paid, 1)
        requests_before = self.budget._used
        tokens_before = self.budget._usage_used
        launch_tokens_before = self.coord._total_usage_used
        failure = OSError("synthetic hold store write failure")
        late_start = self.usage_line("msg_late_without_hold_write", 1_100_000, 0, started=True)
        with (
            patch.object(self.ledger, "record_tokens", side_effect=failure),
            patch.object(self.store, "settle_pending_send", side_effect=failure),
            self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_route_revoked"),
        ):
            self.child(late_start)
        self.assertIn("could not be saved (account_hold)", self.brk.post_exit_notice())
        self.assertEqual(self.budget._used, requests_before)
        self.assertEqual(self.budget._usage_used, tokens_before + 100_000)
        self.assertEqual(self.coord._total_usage_used, launch_tokens_before + 100_000)
        self.assertTrue(self.budget.account_stop_latched(self.key))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_damaged_hold_store_stops_origin_and_reports_recovery(self):
        self.start(_SHORT_MODEL)
        failure = OrdinaryHoldError("hold_store_untrusted")
        with patch.object(self.store, "write_fence", side_effect=failure):
            with self.assertRaisesRegex(t2c_accounting.ClaudeHoldStoreRefusal, "hold_store_untrusted"):
                self.send(self.user())
        self.assertTrue(self.brk._revoked.is_set())
        self.assertFalse(self.holder._turn_claim_open)
        self.assertFalse(self.writes)
        self.assertEqual(self.budget._used, 0)
        notice = self.brk.post_exit_notice()
        self.assertIn("could not be saved (hold_store_unavailable)", notice)
        self.assertEqual(notice.count("recover-hold work"), 1)

    def test_unsaved_retirement_holds_report_the_finding_and_one_command(self):
        for finding, detail in (
            ("credential_leak", "possible credential exposure"),
            ("holder_program_error", "internal error"),
            ("accounting_storage_failure", "could not settle its usage"),
            ("unfinished_run", "earlier holder run did not finish"),
        ):
            with self.subTest(finding=finding):
                self.start(_SHORT_MODEL, wire=[1])
                error = OSError("synthetic storage failure")
                if finding == "credential_leak":
                    with patch.object(self.store, "settle_pending_send", side_effect=error):
                        self.assertFalse(self.brk._latch_credential_leak_hold(_SHORT_MODEL))
                elif finding == "holder_program_error":
                    self.brk.revoke(finding)
                    with patch.object(self.store, "settle_pending_send", side_effect=error):
                        self.assertFalse(self.brk._record_holder_stop_fault(
                            _SHORT_MODEL, out_w=-1, accountant=None, child_stop_unconfirmed=False,
                            holder_program_error=True, report_hold=None,
                        ))
                elif finding == "accounting_storage_failure":
                    self.send(self.user())
                    with patch.object(self.store, "settle_pending_send", side_effect=error), self.assertRaises(OSError):
                        self.holder._on_turn_settle({}, False)
                else:
                    with (
                        patch.object(session, "check_profile_run_open_marker", return_value=True),
                        patch.object(self.store, "settle_pending_send", side_effect=error),
                        patch.object(self.brk, "_reply_pre_init_refusal") as reply,
                    ):
                        self.assertTrue(self.brk._check_previous_run_marker(None, _SHORT_MODEL))
                    self.assertIn("recover-hold work", reply.call_args.args[1])
                notice = self.brk.post_exit_notice()
                self.assertIn(detail, notice)
                self.assertIn(f"could not be saved ({finding})", notice)
                self.assertEqual(notice.count("oc-sandbox claude recover-hold work"), 1)

    def test_sign_in_and_billing_refusals_preserve_the_active_slot(self):
        self.start(_SHORT_MODEL)
        label_dir = self.base / "signed-out-profile"
        label_dir.mkdir(mode=0o700)
        cfg_name = "cfg-0123456789abcdef"
        self.brk._profile_dir = label_dir
        self.brk._snapshot = replace(self.brk._snapshot, config_dir=label_dir / cfg_name)
        marker = t2c_profiles.record_profile_signed_out(
            label_dir, label="work", cfg_dir_name=cfg_name, reason="auth_status_logged_out", sandbox_root=self.sandbox,
        )
        self.assertEqual(self.brk._pre_spawn_refusal(), ("profile_signed_out", t2c_profiles.format_signed_out_message("work")))
        self.assertFalse(self.brk._revoked.is_set())
        marker.unlink()
        billing = t2c_launch.T2cRefusal("billing_attestation_expired", direction="host", message_type="billing")
        with patch.object(self.brk, "_check_billing_attestation", side_effect=billing):
            self.assertEqual(self.brk._pre_spawn_refusal(), (
                billing.code, t2c_profiles.format_billing_refusal_message("work", billing.code),
            ))
        self.assertIsNone(self.brk._pre_spawn_refusal())
        self.send(self.user())
        self.child(self.usage_line("msg_billing_renewed", 15, 5))
        self.finish(15)
        self.assertFalse(self.brk._revoked.is_set())
        self.assertIsNone(self.brk.post_exit_notice())

    def test_revocation_after_stream_registration_prevents_start(self):
        self.start(_SHORT_MODEL)
        stream = session._HolderStream(_SHORT_MODEL)
        sender, receiver = socket.socketpair()
        with sender, receiver:
            self.brk._register_holder_stream(sender, stream)
            try:
                self.brk.revoke("lease_ended")
                with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_route_revoked"):
                    self.brk._start_holder_spawn(stream)
                self.assertFalse(stream.spawn_started)
            finally:
                self.brk._finish_holder_stream(sender)

    def test_other_account_finishes_while_retirement_storage_is_blocked(self):
        self.start(_SHORT_MODEL)
        retiring, retiring_key = self.brk, self.key
        self.start(_SHORT_MODEL)
        self.send(self.user())
        blocked = threading.Event()
        resume = threading.Event()
        original_settle = self.store.settle_pending_send

        def settle(account_key, **kwargs):
            if account_key == retiring_key:
                blocked.set()
                self.assertTrue(resume.wait(timeout=3.0))
            return original_settle(account_key, **kwargs)

        with patch.object(self.store, "settle_pending_send", side_effect=settle), ThreadPoolExecutor(max_workers=1) as pool:
            retirement = pool.submit(retiring._latch_credential_leak_hold, _SHORT_MODEL)
            try:
                self.assertTrue(blocked.wait(timeout=2.0))
                self.child(self.usage_line("msg_independent", 15, 5))
                self.finish(15)
                self.assertFalse(self.brk._revoked.is_set())
                self.assertEqual(self.ledger.check_headroom(0), (20, 20))
            finally:
                resume.set()
            self.assertTrue(retirement.result(timeout=2.0))

    def test_external_hold_does_not_replace_a_completed_answer(self):
        self.start(_SHORT_MODEL)
        self.assertTrue(self.brk._latch_durable_slot_hold(_SHORT_MODEL, reason="ambiguous_send_hold"))
        sender, receiver = socket.socketpair()
        with sender, receiver, receiver.makefile("rb") as received:
            receiver.settimeout(1.0)
            answer = b'{"type":"result","subtype":"success","is_error":false}\n'
            self.brk._close_holder_stream(sender, answer, marker_removable=True, session_alias="session")
            size = struct.unpack("!I", received.read(4))[0]
            self.assertEqual(received.read(size), answer)
            self.assertEqual(received.read(1), b"")

    def test_own_accounting_hold_and_holder_error_replace_the_closing_success(self):
        for program_error, stop_confirmed, reason in (
            (False, True, "overage_hold"), (True, True, "ambiguous_send_hold"), (False, False, "overage_hold"),
        ):
            with self.subTest(program_error=program_error, stop_confirmed=stop_confirmed):
                self.start(_SHORT_MODEL)
                opaque = self.opaque(_SHORT_MODEL)
                launch = t2c_launch.LaunchInputs(opaque, _SHORT_MODEL, None, None, None, "/sandbox", False, False, ())
                spawned = session.SpawnedClaudeProcess(unittest.mock.Mock(), lambda: None)
                sender, receiver = socket.socketpair()

                def run(holder, *_args, **_kwargs):
                    if program_error:
                        raise RuntimeError("private fixture error")
                    holder._init_done = True
                    holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
                    holder.process_sandbox_line(
                        self.user(), write_child=lambda _data: None, write_sandbox=lambda _data: None,
                    )
                    holder._on_turn_settle({
                        "is_error": False, "_normal_success": True,
                        "usage": {"input_tokens": 3_000_000, "output_tokens": 10},
                    }, True)
                    return t2c_holder.HolderOutcome(
                        "e0_normal_result_exit", child_stop_confirmed=stop_confirmed,
                        closing_result=b'{"type":"result","subtype":"success","is_error":false}\n',
                    )

                with (
                    sender, receiver,
                    patch.object(self.brk, "_runner_factory", return_value=spawned),
                    patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", run),
                    patch.object(self.brk, "_ensure_holder_reaped", return_value=stop_confirmed),
                ):
                    receiver.settimeout(2.0)
                    receiver.shutdown(socket.SHUT_WR)
                    self.brk._run_holder_session(sender, self.base / "claude", launch, opaque, _SHORT_MODEL)
                    with receiver.makefile("rb") as reader:
                        size = struct.unpack("!I", reader.read(4))[0]
                        frame = json.loads(reader.read(size))
                        self.assertEqual(reader.read(1), b"")
                self.assertTrue(frame["is_error"])
                self.assertIn("recover-hold work", frame["result"])
                self.assertNotIn("private fixture error", frame["result"])
                if stop_confirmed:
                    self.assertEqual(self.store.inspect_account(self.key).reason, reason)
                else:
                    self.assertTrue(session.check_profile_run_open_marker(self.brk._locks_dir, "work"))
                    self.assertIn("unfinished-run marker remains", frame["result"])
                    self.assertNotIn("could not be written", frame["result"])

    def test_broker_omits_closing_result_when_prior_output_was_incomplete(self):
        self.start(_SHORT_MODEL)
        sender, receiver = socket.socketpair()
        with sender, receiver:
            receiver.settimeout(1.0)
            self.brk._close_holder_stream(
                sender, b'{"type":"result"}\n', marker_removable=True, session_alias="session", output_complete=False,
            )
            self.assertEqual(receiver.recv(1), b"")

    def test_real_relay_passes_the_closing_result_and_shim_exits_with_stdin_open(self):
        self.start(_SHORT_MODEL)
        answer = b'{"type":"result","subtype":"success","is_error":false}\n'
        self.assert_shim_closes_after_host_frames([answer])

    def test_model_refusal_reaches_the_shim_once_and_ends_it(self):
        self.start(_SHORT_MODEL, wire=[0])
        history = "Earlier question and answer"
        self.send(self.user(message={"role": "user", "content": [{"type": "text", "text": history}]}))
        replies = []
        outcome = self.run_host_stop(
            self.switch(_LONG_MODEL), self.wire_snapshot(0), confirmed=True, sandbox_output=replies,
        )
        self.assertEqual(outcome.exit_reason, "set_model_refused")
        refusal, = replies
        self.assertEqual(json.loads(refusal)["response"]["error"],
                         "Claude could not change the model. If your question was not answered, send it again.")
        self.assert_shim_closes_after_host_frames(replies)

        self.start(_LONG_MODEL, wire=[1])
        replay = f"<conversation-checkpoint>\n{history}\n</conversation-checkpoint>\nNext question"
        self.send(self.user(message={"role": "user", "content": [{"type": "text", "text": replay}]}))
        self.assertEqual(self.writes[0][0]["message"]["content"][0]["text"], replay)
        self.check_write(_LONG_MODEL)

    def assert_shim_closes_after_host_frames(self, frames):
        from oc_claude import t2c_relay, t2c_shim

        host, relay_host = socket.socketpair()
        relay_worker, worker = socket.socketpair()
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        proof = b"p" * t2c_relay.PROOF_SIZE

        def run_relay():
            with relay_worker, relay_host:
                t2c_relay.forward_framed_stream(relay_worker, relay_host, lambda: True, proof, poll_timeout_s=0.02)

        def run_shim():
            with worker:
                return t2c_shim._pump_shim_loop(
                    worker, stdin_fd=in_r, stdout_fd=out_w, select_fn=select.select, poll_timeout_s=0.02,
                )

        pool = ThreadPoolExecutor(max_workers=2)
        try:
            relay = pool.submit(run_relay)
            shim = pool.submit(run_shim)
            host.settimeout(2.0)
            with host.makefile("rb") as stream:
                self.assertEqual(stream.read(len(t2c_relay.PROOF_PREFIX) + len(proof)), t2c_relay.PROOF_PREFIX + proof)
            for frame in frames:
                session._send_framed_line(host, frame)
            self.brk._close_holder_stream(host, None, marker_removable=True, session_alias="session")
            self.assertEqual(shim.result(timeout=2.0), 0)
            relay.result(timeout=2.0)
            os.set_blocking(out_r, False)
            self.assertEqual(os.read(out_r, 65_536), b"".join(frames))
        finally:
            for sock in (host, relay_host, relay_worker, worker):
                sock.close()
            for fd in (in_r, in_w, out_r, out_w):
                os.close(fd)
            pool.shutdown(wait=True, cancel_futures=True)

    def test_same_account_hold_cuts_another_running_broker_before_persistence(self):
        for trigger, order in (("credential", ("alpha", "beta")), ("accounting", ("beta", "alpha"))):
            with self.subTest(trigger=trigger), ExitStack() as stack:
                root = self.base / trigger
                root.mkdir(mode=0o700)
                coordinator = LaunchBudgetCoordinator()
                labels = (*order, "gamma")
                key = os.urandom(32).hex()
                brokers = {}
                events = {}
                for label in labels:
                    account = os.urandom(32).hex() if label == "gamma" else key
                    brokers[label], events[label] = self._start_peer_hold_broker(
                        root, label, account, coordinator, trigger, stack,
                    )
                gpt = coordinator.budget_for("openai--gpt", "GPT")
                gpt_claim = gpt.claim_before_write({}, worst_case_input=8, worst_case_output=8)
                self._exercise_peer_hold_brokers(root, brokers, events, gpt, gpt_claim, stack)

    def _start_peer_hold_broker(self, root, label, account, coordinator, trigger, stack):
        version = t2c_launch.CLAUDE_WIRE_COUNT_VERSION
        broker_root = root / label
        broker_root.mkdir(mode=0o700)
        snap = replace(
            self.snapshot, label=label, account_hold_key=account, observed_claude_version=version,
            binary_pin=replace(self.snapshot.binary_pin, claude_version=version),
        )
        ready = broker_root / "ready"
        release = broker_root / "answer"
        cut = threading.Event()
        stopped = threading.Event()
        budget = coordinator.budget_for(f"claude--{label}", label)
        budget.bind_account_key(account)

        def spawn(*, holder_argv, **_unused):
            sid = next(arg.split("=", 1)[1] for arg in holder_argv if arg.startswith("--session-id="))
            usage = {"input_tokens": 2_000_001 if label == "alpha" and trigger == "accounting" else 7, "output_tokens": 3}
            text = "sk-ant-oat01-" + "A" * 40 if label == "alpha" and trigger == "credential" else "offline answer"
            frames = (
                {"type": "assistant", "session_id": sid, "message": {
                    "id": "msg_peer_hold", "type": "message", "model": _SHORT_MODEL, "role": "assistant",
                    "content": [{"type": "text", "text": text}], "stop_reason": "end_turn", "usage": usage,
                }},
                {"type": "result", "session_id": sid, "subtype": "success", "is_error": False,
                 "result": "offline answer", "stop_reason": "end_turn", "usage": usage},
            )
            payload = b"".join(t2c_protocol.encode_t2c_line(frame) for frame in frames)
            script = (
                "import os, pathlib, sys, time\n"
                "sys.stdin.buffer.readline()\n"
                "pathlib.Path(sys.argv[1]).touch()\n"
                "while not pathlib.Path(sys.argv[2]).exists(): time.sleep(0.01)\n"
                f"os.write(1, {payload!r})\n"
                "time.sleep(7)\n"
            )
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", script, str(ready), str(release)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )

            def kill():
                cut.set()
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=2)
                stopped.set()
                return self.wire_snapshot(1)

            return session.SpawnedClaudeProcess(
                child, kill, query_egress_snapshot=lambda revoke: self.wire_snapshot(1, drained=revoke),
                revoke_egress=cut.set,
            )

        broker = session.ClaudeT2cBroker(
            snapshot=snap, socket_path=broker_root / "b.sock", relay_proof=b"p" * 32, worker_token="token",
            allowed_opaque_models={self.opaque(_SHORT_MODEL): _SHORT_MODEL}, projected_models=(),
            hold_store=self.store, request_budget=budget, tools_enabled=False,
            rolling_ledger=t2c_accounting.DurableRollingLedger(root / account),
            options=session.ClaudeBrokerOptions(
                host_home=self.base, sandbox_root=self.sandbox, locks_dir=broker_root, runner_factory=spawn,
            ),
        )
        stack.enter_context(patch.object(broker, "_check_billing_attestation", return_value=(None, float("inf"))))
        broker.start()
        stack.callback(broker.close)
        return broker, SimpleNamespace(ready=ready, release=release, cut=cut, stopped=stopped)

    def _exercise_peer_hold_brokers(self, root, brokers, events, gpt, gpt_claim, stack):
        persist_entered = threading.Event()
        persistence_release = threading.Event()
        alpha_thread = []
        real_settle = self.store.settle_pending_send
        original_run = t2c_holder.ClaudeT2cHolder.run_subprocess_session
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=3))

        def initialized(holder, *args, **kwargs):
            holder._init_done = True
            holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            return original_run(holder, *args, **kwargs)

        def settle(*args, **kwargs):
            if alpha_thread and threading.get_ident() == alpha_thread[0] and kwargs.get("hold_record") is not None:
                persist_entered.set()
                if not persistence_release.wait(5.0):
                    raise TimeoutError("the test did not release alpha persistence")
            return real_settle(*args, **kwargs)

        def run_broker(label, peer):
            if label == "alpha":
                alpha_thread.append(threading.get_ident())
            oid = self.opaque(_SHORT_MODEL)
            launch = t2c_launch.LaunchInputs(oid, _SHORT_MODEL, None, None, None, "/sandbox", False, False, ())
            brokers[label]._run_holder_session(peer, root / label / "claude", launch, oid, _SHORT_MODEL)

        def receive_results(peer):
            results = []
            with peer.makefile("rb") as stream:
                while header := stream.read(4):
                    size = struct.unpack("!I", header)[0]
                    frame = json.loads(stream.read(size))
                    if frame.get("type") == "result":
                        results.append(frame)
            return results

        clients = {}
        runs = []
        stack.enter_context(patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", initialized))
        stack.enter_context(patch.object(self.store, "settle_pending_send", side_effect=settle))
        for label in brokers:
            server, client = socket.socketpair()
            stack.enter_context(server)
            stack.enter_context(client)
            client.settimeout(6.0)
            clients[label] = client
            session._send_framed_line(client, self.user())
            runs.append(pool.submit(run_broker, label, server))
        try:
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline and not all(event.ready.exists() for event in events.values()):
                time.sleep(0.01)
            self.assertTrue(all(event.ready.exists() for event in events.values()))
            events["alpha"].release.touch()
            self.assertTrue(persist_entered.wait(4.0))
            self.assertTrue(events["beta"].cut.wait(3.0))
            self.assertTrue(events["beta"].stopped.wait(3.0))
            beta, = receive_results(clients["beta"])
            self.assertEqual(beta["result"], t2c_holder.ACCOUNT_STOPPED_MESSAGE)
            self.assertFalse(events["gamma"].cut.is_set())
            self.assertEqual(gpt.record_completed_usage(gpt_claim, actual_usage=(2, 3), upstream_completed=True), "ok")
        finally:
            persistence_release.set()
            events["gamma"].release.touch()
        alpha, = receive_results(clients["alpha"])
        gamma, = receive_results(clients["gamma"])
        self.assertTrue(alpha["is_error"])
        self.assertFalse(gamma["is_error"])
        for run in runs:
            run.result(timeout=4)
        self.assertIn("recover-hold alpha", brokers["alpha"].post_exit_notice())
        self.assertEqual(brokers["beta"].post_exit_notice(),
                         "Claude account 'beta' was stopped because the same Claude account was stopped under another name.")
        self.assertIsNone(brokers["gamma"].post_exit_notice())

    def test_shared_account_hold_cuts_a_broker_before_its_first_spawn(self):
        self.start(_SHORT_MODEL)
        root = self.base / "starting"
        root.mkdir(mode=0o700)
        with ExitStack() as stack:
            beta, event = self._start_peer_hold_broker(root, "beta", self.key, self.coord, "accounting", stack)
            host, peer = socket.socketpair()
            with host, peer:
                stream = session._HolderStream(_SHORT_MODEL)
                beta._register_holder_stream(host, stream)
                try:
                    self.budget.latch_hold("overage_hold", account_key=self.key)
                    with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_route_revoked"):
                        beta._start_holder_spawn(stream)
                    self.assertFalse(event.ready.exists())
                finally:
                    beta._finish_holder_stream(host)

    def test_broker_revokes_two_active_streams_before_notifying_the_slot(self):
        self.start(_SHORT_MODEL)
        opaque = self.opaque(_SHORT_MODEL)
        launches = [
            t2c_launch.LaunchInputs(opaque, _SHORT_MODEL, None, None, f"session-{index}", "/sandbox", False, False, ())
            for index in range(2)
        ]
        entered = [threading.Event(), threading.Event()]
        stopped = [threading.Event(), threading.Event()]
        egress_cut = [threading.Event(), threading.Event()]
        released = [threading.Event(), threading.Event()]
        notified = threading.Event()
        peers = [socket.socketpair(), socket.socketpair()]

        def spawn(*, holder_argv, **_kwargs):
            spawn_index = next(index for index, event in enumerate(entered) if not event.is_set())
            entered[spawn_index].set()
            return session.SpawnedClaudeProcess(
                unittest.mock.Mock(), lambda: None, revoke_egress=egress_cut[spawn_index].set,
            )

        def run(holder, _proc, *, stop_requested, **_kwargs):
            index = int(holder._cfg.session_alias.rsplit("-", 1)[1])
            deadline = time.monotonic() + 2.0
            while not stop_requested() and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(stop_requested())
            stopped[index].set()
            self.assertTrue(released[index].wait(timeout=2.0))
            return t2c_holder.HolderOutcome("provider_revoked", child_stop_confirmed=True)

        pool = ThreadPoolExecutor(max_workers=2)
        try:
            with (
                patch.object(self.brk, "_spawn_with_run_marker", side_effect=spawn),
                patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
                patch.object(self.brk, "_on_revoke", side_effect=notified.set),
            ):
                futures = []
                for (sender, receiver), launch, ready in zip(peers, launches, entered, strict=True):
                    receiver.shutdown(socket.SHUT_WR)
                    futures.append(pool.submit(
                        self.brk._run_holder_session, sender, self.base / "claude", launch, opaque, _SHORT_MODEL,
                    ))
                    self.assertTrue(ready.wait(timeout=2.0))
                self.brk.revoke("lease_ended")
                for cut, stop in zip(egress_cut, stopped, strict=True):
                    self.assertTrue(cut.wait(timeout=2.0))
                    self.assertTrue(stop.wait(timeout=2.0))

                released[0].set()
                futures[0].result(timeout=2.0)
                self.assertFalse(notified.is_set())
                released[1].set()
                futures[1].result(timeout=2.0)
                self.assertTrue(notified.is_set())
        finally:
            for event in released:
                event.set()
            for pair in peers:
                for sock in pair:
                    sock.close()
            pool.shutdown(wait=True, cancel_futures=True)

    def test_revoke_deadline_marks_unconfirmed_stream_held(self):
        self.start(_SHORT_MODEL, wire=[1])
        opaque = self.opaque(_SHORT_MODEL)
        launch = t2c_launch.LaunchInputs(opaque, _SHORT_MODEL, None, None, None, "/sandbox", False, False, ())
        begun = threading.Event()
        released = threading.Event()
        settling = threading.Event()
        allow_settlement = threading.Event()
        settled = threading.Event()
        notified = threading.Event()
        sender, receiver = socket.socketpair()
        spawned = session.SpawnedClaudeProcess(
            unittest.mock.Mock(), lambda: None, revoke_egress=lambda: None,
            query_egress_snapshot=lambda revoke: self.wire_snapshot(1, drained=revoke),
        )

        def run(holder, _proc, **_kwargs):
            self.assertIsNotNone(holder._lifetime_usage)
            holder._init_done = True
            holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            holder.process_sandbox_line(self.user(), write_child=lambda _line: None, write_sandbox=lambda _line: None)
            begun.set()
            self.assertTrue(released.wait(timeout=2.0))
            return t2c_holder.HolderOutcome("provider_revoked", child_stop_confirmed=True)

        settle_expired = self.brk._settle_expired_streams

        def settle_after_notification(streams):
            settling.set()
            try:
                self.assertTrue(allow_settlement.wait(timeout=2.0))
                settle_expired(streams)
            finally:
                settled.set()

        worker = ThreadPoolExecutor(max_workers=1)
        try:
            with (
                sender, receiver,
                patch.object(session, "_HOLDER_REVOCATION_TIMEOUT_S", 0.05),
                patch.object(self.brk, "_spawn_with_run_marker", return_value=spawned),
                patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
                patch.object(self.brk, "_settle_expired_streams", side_effect=settle_after_notification),
                patch.object(self.brk, "_on_revoke", side_effect=notified.set) as on_revoke,
            ):
                receiver.shutdown(socket.SHUT_WR)
                active = worker.submit(self.brk._run_holder_session, sender, self.base / "claude", launch, opaque, _SHORT_MODEL)
                self.assertTrue(begun.wait(timeout=2.0))
                self.brk.revoke("lease_ended")
                self.assertTrue(settling.wait(timeout=2.0))
                self.assertTrue(notified.wait(timeout=2.0))
                self.assertIn("could not confirm", self.brk.post_exit_notice())
                self.assertNotIn("recover-hold", self.brk.post_exit_notice())
                self.assertEqual(len(self.pending()), 1)
                allow_settlement.set()
                self.assertTrue(settled.wait(timeout=2.0))
                self.assertTrue(self.store.inspect_account(self.key).held)
                self.assertIn("holder_termination_unconfirmed", self.brk.post_exit_notice())
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)
                released.set()
                active.result(timeout=2.0)
                on_revoke.assert_called_once_with()
        finally:
            allow_settlement.set()
            released.set()
            worker.shutdown(wait=True, cancel_futures=True)

    def test_completed_result_then_unconfirmed_reap_charges_one_additional_reservation(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_finished", 20, 10))
        self.finish(20)
        spawn = session.SpawnedClaudeProcess(unittest.mock.Mock(), lambda: None)
        with patch.object(self.brk, "_ensure_holder_reaped", return_value=False):
            self.brk._finalize_holder_post_run(spawn, out_w=-1, model=_SHORT_MODEL, accountant=self.accountant)
        charged = self.two_calls + 30
        self.assertEqual((self.budget._used, self.coord._total_used), (3, 3))
        self.assertEqual((self.budget._usage_used, self.coord._total_usage_used), (charged, charged))
        self.assertEqual(self.ledger.check_headroom(0), (charged, charged))
        self.assertEqual(self.store.inspect_account(self.key).record.worst_case_units, self.two_calls)

    def test_esc_after_message_start_charges_known_input_and_reserved_output(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_esc", 20, 1, started=True))
        self.holder._interrupt_in_flight = True
        self.finish_error()
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (32_788, 32_788))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_counts_usage_before_the_outbound_token_check_can_refuse(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        with patch.object(self.holder, "_scan_child_frame_tokens", side_effect=t2c_launch.T2cRefusal("sandbox_echoed_token_shape")):
            with self.assertRaisesRegex(t2c_launch.T2cRefusal, "sandbox_echoed_token_shape"):
                self.child(self.usage_line("msg_blocked", 13, 7))
        self.assertEqual(self.holder.consume_call_usage().completed, ((13, 7),))

    def test_unreserved_stream_start_is_a_protocol_fault(self):
        self.start(_SHORT_MODEL)
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "start_without_claim"):
            self.child(self.usage_line("msg_unreserved", 7, 1, started=True))
        self.assertTrue(self.holder.unreserved_call_seen)
        self.assertTrue(self.brk._charge_unreserved_holder_call(self.holder, self.accountant, 32_768))
        self.assertEqual((self.budget._used, self.coord._total_used), (2, 2))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_idle_stop_uses_control_cut_evidence_across_launch_and_transport_ends(self):
        cases = (
            ("starter rejected before authentication", "sandbox_closed", False, False),
            ("revoked during start", "provider_revoked", False, False),
            ("stdin closed by OpenCode or shim", "sandbox_closed", True, False),
            ("model change", "set_model_refused", True, False),
            ("starter already exited", "sandbox_closed", True, True),
        )
        for index, (case, expected_end, authenticate, starter_exited) in enumerate(cases):
            with self.subTest(case=case), ExitStack() as cleanup:
                self.start(_SHORT_MODEL, wire=[0])
                control = t2c_egress_bridge.BrokerControlServer(self.base / f"idle-{index}.sock", "9a" * 32)
                control.start()
                cleanup.callback(control.close)
                if authenticate:
                    starter = t2c_egress_bridge.StarterControlClient(
                        control.sock_path, "9a" * 32, on_turn_state=lambda _: None, on_revoke=lambda: None,
                        on_snapshot_egress=lambda revoke: self.wire_snapshot(0, drained=revoke).to_dict(),
                    )
                    starter.connect()
                    cleanup.callback(starter.close)
                    if starter_exited:
                        starter.publish_final_egress()
                        starter.close()
                with self.assertNoLogs(t2c_holder._LOG.name, level="WARNING"):
                    outcome = self.run_host_stop(
                        self.switch(_LONG_MODEL) if expected_end == "set_model_refused" else b"",
                        control.revoke_for_holder, confirmed=True,
                        input_eof=expected_end == "sandbox_closed",
                        stop_requested=(lambda: True) if expected_end == "provider_revoked" else None,
                    )
                    self.assertTrue(self.brk._charge_unreserved_holder_call(self.holder, self.accountant, 32_768))
                self.assertEqual(outcome.exit_reason, expected_end)
                self.assertTrue(outcome.child_stop_confirmed)
                self.assertEqual(self.holder._post_stop_egress.message_connections, 0)
                self.assertEqual(self.holder.unreserved_wire_attempts, (0, 0))
                self.assertEqual(self.budget._used, 0)
                self.assertFalse(self.store.inspect_account(self.key).held)

    def test_authenticated_starter_without_counter_causes_an_idle_hold(self):
        self.start(_SHORT_MODEL, wire=[0])
        control = t2c_egress_bridge.BrokerControlServer(self.base / "counter-lost.sock", "ab" * 32)
        control.start()
        self.addCleanup(control.close)
        starter = t2c_egress_bridge.StarterControlClient(
            control.sock_path, "ab" * 32, on_turn_state=lambda _: None, on_revoke=lambda: None,
        )
        starter.connect()
        starter.close()
        self.assertTrue(control._connected.is_set())

        with self.assertLogs(t2c_holder._LOG.name, level="WARNING") as logged:
            outcome = self.run_host_stop(b"", control.revoke_for_holder, confirmed=True, input_eof=True)
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertIsNone(self.holder._post_stop_egress)
        self.assertIn("counter unavailable at confirmed idle holder stop", logged.output[0])
        self.assertTrue(self.brk._charge_unreserved_holder_call(self.holder, self.accountant, 32_768))
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_idle_cut_during_slow_dns_has_no_charge(self):
        self.assert_idle_cut_worker_accounting("dns")

    def test_idle_cut_during_slow_dial_has_no_charge(self):
        self.assert_idle_cut_worker_accounting("dial")

    def test_idle_cut_counts_greeting_if_send_finishes_before_deadline(self):
        for phase in ("greeting", "sending"):
            with self.subTest(phase=phase):
                self.assert_idle_cut_worker_accounting(phase)

    def assert_idle_cut_worker_accounting(self, phase):
        from ipaddress import ip_address

        from test_claude_t2c_egress_bridge import _make_client_hello_handshake, _wrap_tls_records

        host = "api.anthropic.com"
        ip = ip_address("160.79.104.1")
        hello = _wrap_tls_records(_make_client_hello_handshake(host))
        with ExitStack() as cleanup:
            self.start(_SHORT_MODEL, wire=[0])
            waiting = threading.Event()
            release = threading.Event()
            sent = bytearray()

            def wait_for_cut(point):
                if phase == point:
                    waiting.set()
                    release.wait(timeout=5.0)

            def resolve(hostname, port):
                wait_for_cut("dns")
                return [ip]

            def send(data):
                wait_for_cut("greeting")
                wait_for_cut("sending")
                if phase == "sending":
                    raise OSError("injected socket shutdown during send")
                sent.extend(data)

            upstream = unittest.mock.Mock()
            upstream.sendall.side_effect = send
            if phase == "greeting":
                upstream.shutdown.side_effect = lambda _: release.set()

            def dial(ip_address, port, timeout_s):
                wait_for_cut("dial")
                return upstream

            bridge = t2c_egress_bridge.ClaudeEgressBridge(
                host_view=unittest.mock.Mock(), dns_resolver=resolve, dial_fn=dial,
                authorize_fn=lambda *_: (host, str(ip)), filter_dns_fn=lambda *_, **__: ([ip], None),
            )
            cleanup.callback(bridge.close)
            cleanup.callback(release.set)
            listener = socket.socket()
            cleanup.enter_context(listener)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            bridge.start_listeners([(host, listener)])
            client = cleanup.enter_context(socket.create_connection(listener.getsockname(), timeout=2.0))
            client.sendall(hello)
            self.assertTrue(waiting.wait(timeout=2.0), phase)

            result = self.run_host_stop(b"", bridge.revoke_and_snapshot, confirmed=True, input_eof=True)
            self.assertTrue(result.child_stop_confirmed)
            self.assertTrue(self.brk._charge_unreserved_holder_call(self.holder, self.accountant, 32_768))
            release.set()
            bridge.close()
            if phase == "sending":
                upstream.sendall.assert_called_once_with(hello)
                self.assertIsNone(self.holder._post_stop_egress)
                self.assertEqual(self.budget._used, 2)
                self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")
                return
            if phase == "greeting":
                upstream.sendall.assert_called_once_with(hello)
                self.assertEqual(sent, hello)
                self.assertIsNotNone(self.holder._post_stop_egress, "Completed first greeting was treated as unknown")
                self.assertEqual(self.holder._post_stop_egress.c2u_bytes, len(hello))
            else:
                upstream.sendall.assert_not_called()
            self.assertEqual(self.budget._used, 0, "Idle cut charged attempts before an upstream message")
            self.assertFalse(self.store.inspect_account(self.key).held)
            self.assertIsNotNone(self.holder._post_stop_egress)
            self.assertTrue(self.holder._post_stop_egress.workers_drained)
            self.assertEqual(self.holder._post_stop_egress.message_connections, 0)

    def test_unconfirmed_idle_stop_defers_unknown_count_to_retirement(self):
        self.start(_SHORT_MODEL, wire=[0])
        with self.assertNoLogs(t2c_holder._LOG.name, level="WARNING"):
            outcome = self.run_host_stop(b"", None, confirmed=False, input_eof=True)
        self.assertFalse(outcome.child_stop_confirmed)
        self.assertIsNone(self.holder.unreserved_wire_attempts)
        self.assertEqual(self.budget._used, 0)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_idle_stop_keeps_native_send_evidence_when_counter_reports_zero(self):
        for stream_start, attempts in ((True, 2), (False, 1)):
            with self.subTest(stream_start=stream_start):
                self.start(_SHORT_MODEL, wire=[0])
                native = self.usage_line("msg_idle_without_claim", 1, 0, started=True) if stream_start else self.retry_line(503)
                code = "start_without_claim" if stream_start else "retry_without_claim"
                with self.assertRaisesRegex(t2c_launch.T2cRefusal, code):
                    self.child(native)
                outcome = self.run_host_stop(b"", self.wire_snapshot(0), confirmed=True, input_eof=True)
                self.assertTrue(outcome.child_stop_confirmed)
                self.assertEqual(self.holder.unreserved_wire_attempts, (attempts, 0))
                self.assertTrue(self.brk._charge_unreserved_holder_call(self.holder, self.accountant, 32_768))
                self.assertEqual(self.budget._used, attempts)
                self.assertTrue(self.store.inspect_account(self.key).held)

    def test_unreserved_wire_hold_save_failure_revokes_running_session(self):
        self.start(_SHORT_MODEL, wire=[1])
        result = self.run_host_stop(b"", self.wire_snapshot(1), confirmed=True, input_eof=True)
        self.assertTrue(result.child_stop_confirmed)
        self.assertEqual(self.holder.unreserved_wire_attempts, (1, 0))
        peer_stream = session._HolderStream(_SHORT_MODEL)
        peer_holder = t2c_holder.ClaudeT2cHolder(self.holder._cfg)
        running = threading.Event()
        release = threading.Event()

        def peer_should_stop():
            running.set()
            return peer_stream.stop.is_set() or release.is_set()

        host, peer = socket.socketpair()
        with host, peer, ThreadPoolExecutor(max_workers=1) as worker:
            self.brk._register_holder_stream(host, peer_stream)
            try:
                self.brk._start_holder_spawn(peer_stream)
                peer_outcome = worker.submit(
                    self.run_host_stop, b"", None, confirmed=True, stop_requested=peer_should_stop, holder=peer_holder,
                )
                self.assertTrue(running.wait(timeout=2.0))
                self.assertFalse(peer_stream.stop.is_set())
                spawned = session.SpawnedClaudeProcess(unittest.mock.Mock(), lambda: None)
                with patch.object(self.store, "settle_pending_send", side_effect=OSError("injected save failure")):
                    removable = self.brk._finalize_spawned_holder(
                        spawned, [self.holder], self.accountant, model=_SHORT_MODEL, max_output=32_768,
                        leak_unpersisted=False, child_stop_confirmed=True,
                    )
                self.assertFalse(removable)
                self.assertTrue(peer_stream.stop.is_set(), "Failed usage persistence left the peer holder running")
                self.assertTrue(self.brk._revoked.is_set())
                self.assertEqual(self.brk._retirement_reason, "accounting_storage_failure")
                stopped = peer_outcome.result(timeout=2.0)
                self.assertEqual(stopped.exit_reason, "provider_revoked")
                self.assertTrue(stopped.child_stop_confirmed)
            finally:
                release.set()
                self.brk._finish_holder_stream(host)

    def test_idle_stop_after_failed_start_has_no_holder_or_accounting_charge(self):
        self.start(_SHORT_MODEL, wire=[0])
        failure = t2c_launch.T2cRefusal("synthetic_starter_launch_failed")
        opaque = self.opaque(_SHORT_MODEL)
        launch = t2c_launch.LaunchInputs(opaque, _SHORT_MODEL, None, None, None, "/sandbox", False, False, ())
        sender, peer = socket.socketpair()
        with (
            sender, peer, patch.object(self.brk, "_runner_factory", side_effect=failure),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session") as run,
            self.assertNoLogs(t2c_holder._LOG.name, level="WARNING"),
        ):
            with self.assertRaisesRegex(t2c_launch.T2cRefusal, "synthetic_starter_launch_failed"):
                self.brk._run_holder_session(sender, self.base / "claude", launch, opaque, _SHORT_MODEL)
        run.assert_not_called()
        self.assertEqual(self.budget._used, 0)
        self.assertFalse(self.store.inspect_account(self.key).held)
        self.assertFalse(session.check_profile_run_open_marker(self.brk._locks_dir, "work"))

    def test_frozen_message_count_is_reconciled_when_holder_ends_without_a_claim(self):
        for connections, attempts in ((0, 0), (1, 1), (None, 2)):
            with self.subTest(connections=connections):
                self.start(_SHORT_MODEL, wire=[0])
                self.assertFalse(self.holder._turn_claim_open)
                self.assertEqual(self.pending(), ())
                with (
                    self.assertLogs(t2c_holder._LOG.name, level="WARNING") if connections is None
                    else self.assertNoLogs(t2c_holder._LOG.name, level="WARNING")
                ):
                    outcome = self.run_host_stop(
                        self.switch(_LONG_MODEL), self.wire_snapshot(connections), confirmed=True,
                    )
                self.assertEqual(outcome.exit_reason, "set_model_refused")
                self.assertTrue(outcome.child_stop_confirmed)
                self.assertTrue(outcome.closing_output_complete)
                notices = []
                self.assertTrue(self.brk._charge_unreserved_holder_call(
                    self.holder, self.accountant, 32_768, report_hold=notices.append,
                ))
                self.assertEqual(self.budget._used, attempts)
                expected_units = attempts * self.two_calls // 2
                self.assertEqual(self.ledger.check_headroom(0), (expected_units, expected_units))
                self.assertEqual(self.store.inspect_account(self.key).held, bool(attempts))
                self.assertEqual(self.brk._revoked.is_set(), bool(attempts))
                self.assertEqual(len(notices), int(bool(attempts)))

    def test_set_model_refusal_ends_open_claim_with_one_frozen_settlement(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.send(self.user())
        self.child(self.usage_line("msg_before_model_refusal", 20, 8))
        outcome = self.run_host_stop(
            self.switch(_LONG_MODEL), self.wire_snapshot(1), confirmed=True,
        )
        self.assertEqual(outcome.exit_reason, "set_model_refused")
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertTrue(outcome.closing_output_complete)
        self.assertIsNone(self.holder.unreserved_wire_attempts)
        self.assertEqual(self.pending(), ())
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (28, 28))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_idle_stop_charges_only_connections_above_booked_usage(self):
        self.start(_SHORT_MODEL, wire=[3])
        counts = self.holder._lifetime_usage
        counts.observe_retry(3, refused=True)
        counts.settle_claim(t2c_accounting.ClaudeStepUsage(
            completed=((20, 8),), incomplete=1, zero_usage_attempts=1, wire_counted=True,
        ))
        outcome = self.run_host_stop(
            b"", self.wire_snapshot(4), confirmed=True, stop_requested=lambda: True,
        )
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertEqual(self.holder.unreserved_wire_attempts, (1, 0))

    def test_idle_stop_counts_a_proven_free_retry_separately(self):
        self.start(_SHORT_MODEL, wire=[2])
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "retry_without_claim"):
            self.child(self.retry_line(429))
        outcome = self.run_host_stop(
            b"", self.wire_snapshot(2), confirmed=True, stop_requested=lambda: True,
        )
        self.assertTrue(outcome.child_stop_confirmed)
        self.assertEqual(self.holder.unreserved_wire_attempts, (1, 1))
        self.assertTrue(self.brk._charge_unreserved_holder_call(self.holder, self.accountant, 32_768))
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2,) * 2)
        self.assertTrue(self.store.inspect_account(self.key).held)

    def test_retry_without_claim_stops_and_accounts_one_request(self):
        for status, held in ((429, False), (503, True)):
            with self.subTest(status=status):
                self.start(_SHORT_MODEL)
                with self.assertRaisesRegex(t2c_launch.T2cRefusal, "retry_without_claim"):
                    self.child(self.retry_line(status))
                self.assertTrue(self.brk._charge_unreserved_holder_call(self.holder, self.accountant, 32_768))
                self.assertEqual((self.budget._used, self.coord._total_used), (1, 1))
                self.assertEqual(self.ledger.check_headroom(0), ((self.two_calls // 2 if held else 0),) * 2)
                self.assertEqual(self.store.inspect_account(self.key).held, held)

    def test_accounting_rejects_nontext_parent_tool_id(self):
        records = t2c_accounting.ClaudeStepUsageRecords()
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "parent_tool_use_id"):
            records.observe({"type": "assistant", "parent_tool_use_id": 5, "message": {"id": "msg_parent"}})

    def test_shared_reservation_rechecks_lease_limits_and_model_before_forwarding(self):
        for blocker, code in (
            ("lease", "claude_route_revoked"), ("budget", "mid_dispatch_limit_reached"), ("model", "model_exceeds_turn_reservation"),
        ):
            with self.subTest(blocker=blocker):
                self.use_mixed_windows()
                self.start(_SHORT_MODEL)
                self.send(self.user())
                before = self.pending()
                if blocker == "lease":
                    self.brk._lease_active = lambda: False
                elif blocker == "budget":
                    self.budget.latch_hold("overage_hold", account_key=self.key)
                else:
                    self.holder._active_real_model = _LONG_MODEL

                with self.assertRaisesRegex(t2c_launch.T2cRefusal, code):
                    self.send(self.tool_reply(hook=True))
                self.assertEqual(len(self.writes), 1)
                self.assertEqual(self.pending(), before)

    def test_slot_rejects_configured_capacity_below_one_reservation(self):
        spec = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
        preflight = InstancePreflight(spec, ReadinessState.READY, models=(_SHORT_MODEL,))
        budget = LaunchBudgetCoordinator(max_total_usage_tokens=2_002_047).budget_for("claude--work", "claude/work")
        with self.assertRaises(ProviderIntegrityError) as refused:
            session.ClaudeT2cSessionAdapter._validate_slot_budget(preflight, budget, discovery_only=False)
        self.assertEqual(refused.exception.code, "insufficient_claim_capacity")

    def test_unfinished_previous_claim_prevents_reused_connection_exemption(self):
        self.start(_SHORT_MODEL)
        self.holder._cfg = replace(self.holder._cfg, pinned_claude_version="2.1.355")
        reused = [0]
        self.use_dispatch_snapshot([0], reused=reused)
        self.send(self.user())
        self.child(self.usage_line("msg_abandoned", 20, 0, started=True))
        self.finish_error(529)

        self.send(self.user(uuid="33333333-3333-4333-8333-333333333334"))
        reused[0] = 2_048
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "claude_retry_limit"):
            self.child(self.retry_line())

    def test_booked_stream_keeps_second_anonymous_booking_for_same_wire_count(self):
        """Second line: ClaudeCallAccountant._replacement_credit refuses this earlier."""
        records = t2c_accounting.ClaudeStepUsageRecords()
        records.remember_paid_claim(
            t2c_accounting.ClaudeStepUsage(completed=(), incomplete=2, wire_counted=True),
            input_bound=20, wire=2,
        )
        original_usage = records.snapshot()
        for message_id, more in (("msg_booked_first", True), ("msg_booked_second", False)):
            with self.subTest(message_id=message_id):
                message = {"id": message_id, "usage": {"input_tokens": 20, "output_tokens": 0}}
                start = {"type": "message_start", "message": message}
                self.assertEqual(records._booked_message_for_stream(start, None, 2), message_id)
                self.assertEqual(records.has_anonymous_bookings, more)
                self.assertEqual(records.apply_booked_view({"type": "assistant", "message": message}, 2), (True, 0))
                self.assertEqual(records.snapshot(), original_usage)
        self.assertIsNone(records._booked_message_for_stream({
            "type": "message_start", "message": {"id": "msg_not_booked"},
        }, None, 2))

    def test_usage_stream_ignores_content_delta_without_changing_claim_usage(self):
        """Second line: ClaudeT2cHolder._observe_decoded_usage refuses this earlier."""
        records = t2c_accounting.ClaudeStepUsageRecords()
        records.observe({"type": "stream_event", "event": {
            "type": "message_start", "message": {"id": "msg_started", "usage": {"input_tokens": 20, "output_tokens": 0}},
        }})
        original_usage = records.snapshot()
        result = records._observe_stream({
            "type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "fixture"},
        }, None, claim_open=True, draining=False)
        self.assertIsNone(result)
        self.assertEqual(records.snapshot(), original_usage)
        self.assertEqual(records.latest_message_id, "msg_started")
        records.observe({"type": "stream_event", "event": {
            "type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 5},
        }})
        self.assertEqual(records.snapshot().completed, ((20, 5),))

    def test_accounting_recheck_without_active_claim_refuses_without_charging(self):
        """Second line: ClaudeT2cBroker._claim_accountant_turn refuses this earlier."""
        self.start(_SHORT_MODEL)
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            self.accountant.recheck_active_call()
        self.assertEqual(refused.exception.code, "missing_turn_reservation")
        self.assertEqual(refused.exception.refusal_class, "upstream")
        self.assertEqual(self.pending(), ())
        self.assertEqual((self.budget._used, self.budget._usage_used), (0, 0))
        self.assertEqual(self.ledger.check_headroom(0), (0, 0))
        self.assertFalse(self.store.inspect_account(self.key).held)
        self.assertEqual(self.writes, [])

    def test_replacement_activation_preserves_new_claim_after_old_overage(self):
        """Second line: ClaudeCallAccountant._replacement_credit refuses this earlier."""
        self.start(_SHORT_MODEL)
        self.send(self.user())
        old = self.accountant._active.claim
        valid_step = t2c_accounting.ClaudeStepUsage(completed=((10, 5),), incomplete=0)
        # Persist a successor as the normal caller does, but hold it before activation.
        with patch.object(self.accountant, "_activate_claim"):
            successor = self.accountant.claim_next_call(
                model=_SHORT_MODEL, context_window=self.peer_input, is_mid_dispatch=True, completed_step=valid_step,
            )
        self.assertEqual({entry.operation_id for entry in self.pending()}, {old.claim_id, successor.claim.claim_id})
        too_large = t2c_accounting.ClaudeStepUsage(
            completed=((old.worst_case_input + 1, old.worst_case_output),), incomplete=0,
        )
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            self.accountant._activate_claim(successor, too_large)
        self.assertEqual(refused.exception.code, "mid_dispatch_limit_reached")
        self.assertEqual(refused.exception.refusal_class, "limit")
        self.assertEqual([entry.operation_id for entry in self.pending()], [successor.claim.claim_id])
        self.assertIs(self.accountant._active, successor)
        expected = old.worst_case_units + 1 + successor.claim.worst_case_units
        self.assertEqual(self.ledger.check_headroom(0), (expected, expected))
        hold = self.store.inspect_account(self.key)
        self.assertEqual(hold.reason, "overage_hold")
        self.assertEqual(hold.record.operation_id, old.claim_id)
        self.assertEqual(len(self.writes), 1)

    def test_only_a_known_call_accepts_a_positive_error_usage_report(self):
        for known in (False, True):
            records = t2c_accounting.ClaudeStepUsageRecords()
            message = {"id": "msg_error_view", "usage": {"input_tokens": 20, "output_tokens": 10}}
            error = {"type": "assistant", "error": "upstream_error", "message": message}
            if not known:
                with self.assertRaisesRegex(t2c_launch.T2cRefusal, "unattributed_error_usage"):
                    records.observe(error)
                continue
            records.observe({"type": "stream_event", "event": {"type": "message_start", "message": message}})
            records.observe(error)
            self.assertEqual(records.snapshot().incomplete, 1)
            self.assertEqual(records.snapshot().incomplete_inputs, (20,))

    def test_synthetic_assistant_does_not_create_usage_and_positive_synthetic_usage_refuses(self):
        records = t2c_accounting.ClaudeStepUsageRecords()
        frame = {"type": "assistant", "message": {"model": "<synthetic>", "usage": {"input_tokens": 0, "output_tokens": 0}}}
        records.observe(frame)
        self.assertFalse(records.has_calls)
        frame["message"]["usage"]["output_tokens"] = 1
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "synthetic_usage"):
            records.observe(frame)

    def test_record_limit_stops_the_sixty_fifth_distinct_call(self):
        records = t2c_accounting.ClaudeStepUsageRecords()
        for index in range(64):
            records.observe({"type": "assistant", "message": {"id": f"msg_record_{index}"}})
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "too_many_claude_usage_records"):
            records.observe({"type": "assistant", "message": {"id": "msg_record_64"}})

    def test_aggregate_above_one_call_retains_both_reserved_request_slots(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_only_observed", 20, 10))
        self.finish(1_100_000)
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (1_100_010, 1_100_010))

    def test_cut_last_line_after_confirmed_stop_is_one_incomplete_call(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_confirmed", 20, 10))
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b'{"type":"stream_event","event":{"type":"message_start",')
        os.close(write_fd)
        self.io.c_out_fd = read_fd
        try:
            self.assertTrue(self.holder._settle_stopped_policy_claim(self.io, reaped=True, transport_closed=True))
        finally:
            os.close(read_fd)
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (1_032_798, 1_032_798))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_cut_usage_view_of_started_call_does_not_add_an_attempt(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_with_cut_delta", 20, 0, started=True))
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b'{"type":"stream_event","event":{"type":"message_delta","usage":')
        os.close(write_fd)
        self.io.c_out_fd = read_fd
        try:
            self.assertTrue(self.holder._settle_stopped_policy_claim(self.io, reaped=True, transport_closed=True))
        finally:
            os.close(read_fd)
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_cut_second_assistant_view_preserves_a_completed_call(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_complete_cut_view", 20, 10))
        read_fd, write_fd = os.pipe()
        os.write(write_fd, self.usage_line("msg_complete_cut_view", 20, 12).rstrip(b"\n"))
        os.close(write_fd)
        self.io.c_out_fd = read_fd
        try:
            self.assertTrue(self.holder._settle_stopped_policy_claim(self.io, reaped=True, tool_wait_usage=(20, 10)))
        finally:
            os.close(read_fd)
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_partial_native_records_preserve_known_usage_and_do_not_invent_attempts(self):
        self.start(_SHORT_MODEL)
        records = t2c_accounting.ClaudeStepUsageRecords()
        synthetic = json.loads(self.usage_line("msg_synthetic", 0, 0, started=True))
        synthetic["event"]["message"]["model"] = "<synthetic>"
        records.observe(synthetic)
        records.observe({"type": "other_control"})
        records.observe({"type": "stream_event", "event": []})
        self.assertFalse(records.has_calls)

        records.observe(json.loads(self.usage_line("msg_partial_native", 20, 0, started=True)))
        records.observe({"type": "stream_event", "event": {"type": "message_delta", "delta": {}}})
        error = json.loads(self.usage_line("msg_partial_native", 20, 2))
        error["message"]["stop_reason"] = None
        error["error"] = "synthetic transient error"
        records.observe(error)
        self.assertEqual(records.snapshot().incomplete_inputs, (20,))
        delta = self.stream_event({
            "type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 10},
        })
        records.note_cut_line(delta.rstrip(b"\n"))
        self.assertEqual(records.snapshot().incomplete, 1)
        records.observe(json.loads(delta))
        records.observe(error)
        records.observe({"type": "stream_event", "event": {"type": "message_stop"}})
        self.assertEqual(records.snapshot().completed, ((20, 10),))
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "parent_tool_use_id"):
            records.observe_retry({"parent_tool_use_id": []}, possible_send=True)
        records.observe_failed_end({}, possible_send=True)
        records.observe_failed_end({}, possible_send=True)
        self.assertEqual(records.snapshot().incomplete, 1)

    def test_unconfirmed_retirement_charges_open_claim_only_once(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.assertEqual(len(self.pending()), 1)
        self.assertTrue(self.brk._charge_unconfirmed_retirement(self.accountant))
        self.assertEqual(self.pending(), ())
        self.assertTrue(self.brk._charge_unconfirmed_retirement(self.accountant))
        self.assertEqual((self.budget._used, self.coord._total_used), (2, 2))
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_full_window_usage_sums_across_four_tool_steps(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        for index, seen_input in enumerate((300_000, 310_000, 325_000)):
            self.child(self.usage_line(f"msg_step_{index}", seen_input, 100))
            self.send(self.tool_reply())
        self.child(self.usage_line("msg_step_final", 350_000, 0))
        self.finish(1_285_000)
        self.assertEqual(self.budget._usage_used, 1_285_300)
        self.assertEqual(self.budget._used, 4)

    def test_two_finished_calls_stay_in_their_tool_step(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_first", 600_000, 100))
        self.child(self.usage_line("msg_second", 640_000, 100))
        self.child(self.usage_line("msg_second", 640_000, 100))
        self.send(self.tool_reply())
        self.check_write(_SHORT_MODEL, spent=1_240_200)
        self.child(self.usage_line("msg_tool_step", 660_000, 0))
        self.finish(1_900_000)
        self.assertEqual(self.budget._usage_used, 1_900_200)
        self.assertEqual(self.budget._used, 3)

    def test_stream_and_assistant_independently_refuse_unusable_message_ids(self):
        for started in (False, True):
            for message_id in (None, "bad id", 1):
                with self.subTest(started=started, message_id=message_id):
                    self.start(_SHORT_MODEL)
                    self.send(self.user())
                    with self.assertRaisesRegex(t2c_launch.T2cRefusal, "invalid_claude_call_telemetry") as fault:
                        self.child(self.usage_line(message_id, 0, 0, started=started))
                    self.holder.handle_refusal(fault.exception, kill_child=lambda: None, write_sandbox=lambda _: None)
                    self.assertEqual(self.budget._used, 2)
                    self.assertEqual(self.budget._usage_used, self.two_calls)
                    self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_reused_native_message_id_refuses_each_second_start(self):
        for earlier_step in (False, True):
            with self.subTest(earlier_step=earlier_step):
                records = t2c_accounting.ClaudeStepUsageRecords()
                start = {"type": "stream_event", "event": {"type": "message_start", "message": {
                    "id": "msg_reused", "usage": {"input_tokens": 20, "output_tokens": 1},
                }}}
                end = {"type": "stream_event", "event": {
                    "type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 10},
                }}
                records.observe(start)
                records.observe(end)
                if earlier_step:
                    self.assertEqual(records.consume().completed, ((20, 10),))
                with self.assertRaisesRegex(t2c_launch.T2cRefusal, "invalid_claude_call_telemetry"):
                    records.observe(start)
                self.assertEqual(records.consume().completed, () if earlier_step else ((20, 10),))

    def test_policy_stops_count_the_followup_still_in_the_pipe(self):
        for code in ("sandbox_echoed_token_shape", "account_email_blocked", "missing_subscription_type"):
            with self.subTest(code=code):
                self.start(_SHORT_MODEL)
                self.send(self.user())
                self.child(self.usage_line("msg_finished", 20, 10))
                if code == "missing_subscription_type":
                    self.holder._outcome.signed_out_trigger = "initialize_missing_subscription"
                read_fd, write_fd = os.pipe()
                self.io.c_out_fd = read_fd
                buffered = self.usage_line("msg_buffered_one", 12, 1) + self.usage_line("msg_buffered_two", 13, 2)
                self.assertLessEqual(len(buffered), 4096)
                try:
                    os.write(write_fd, buffered)
                    self.holder.handle_refusal(
                        t2c_launch.T2cRefusal(code),
                        kill_child=lambda: os.close(write_fd),
                        write_sandbox=lambda _: None,
                        settle_policy_stop=lambda: self.holder._settle_stopped_policy_claim(self.io, reaped=True),
                    )
                finally:
                    os.close(read_fd)
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls, self.two_calls))
                self.assertEqual(self.budget._used, 4)
                self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")

    def test_policy_stop_holds_if_finished_and_assumed_calls_exceed_reservation(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        for index in range(3):
            self.child(self.usage_line(f"msg_done_{index}", 20, 10))
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        self.io.c_out_fd = read_fd
        try:
            self.assertTrue(self.holder._settle_stopped_policy_claim(self.io, reaped=True))
        finally:
            os.close(read_fd)
        self.assertEqual(self.budget._used, 4)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls, self.two_calls))
        self.assertEqual(self.budget._usage_used, self.two_calls)
        self.assertEqual(self.coord._total_usage_used, self.two_calls)
        hold = self.store.inspect_account(self.key).record
        self.assertEqual(hold.observed_input + hold.observed_output, self.two_calls)
        self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")

    def test_confirmed_policy_stop_preserves_input_above_the_full_reservation(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        claim, = self.pending()
        self.assertEqual(claim.worst_case_units, 2_065_536)
        actual_input = 2_065_636
        self.child(self.usage_line("msg_overage_before_policy_stop", actual_input, 0))

        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        with os.fdopen(read_fd, "rb") as child_output:
            self.io.c_out_fd = child_output.fileno()
            with patch.object(self.accountant, "settle_policy_stop", wraps=self.accountant.settle_policy_stop) as settle:
                self.assertTrue(self.holder._settle_stopped_policy_claim(self.io, reaped=True))
        settle.assert_called_once()
        self.assertEqual(settle.call_args.args[0].completed, ((actual_input, 0),))

        expected_input = actual_input + claim.worst_case_input // 2
        expected_output = claim.worst_case_output // 2
        expected_charge = expected_input + expected_output
        self.assertEqual(self.pending(), ())
        self.assertEqual((self.budget._used, self.budget._usage_used), (2, expected_charge))
        self.assertEqual((self.coord._total_used, self.coord._total_usage_used), (2, expected_charge))
        self.assertEqual(self.ledger.check_headroom(0), (expected_charge, expected_charge))
        inspected = self.store.inspect_account(self.key)
        self.assertEqual(inspected.reason, "overage_hold")
        self.assertEqual((inspected.record.observed_input, inspected.record.observed_output), (expected_input, expected_output))

    def test_unconfirmed_policy_stop_charges_full_reservation_and_holds(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        self.io.c_out_fd = read_fd
        try:
            self.assertFalse(self.holder._settle_stopped_policy_claim(self.io, reaped=False))
        finally:
            os.close(read_fd)
        self.assertEqual(self.budget._usage_used, self.two_calls)
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_unconfirmed_stop_with_excess_call_count_keeps_full_charge(self):
        for inputs, charge in ((20, self.two_calls), (800_000, 2_465_536)):
            with self.subTest(inputs=inputs):
                self.start(_SHORT_MODEL)
                self.send(self.user())
                entry, = self.pending()
                self.assertEqual(entry.worst_case_units, self.two_calls)
                for index in range(3):
                    self.child(self.usage_line(f"msg_counted_{index}", inputs, 10))
                self.holder._settle_open_claim_unknown()
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.budget._usage_used, charge)
                self.assertEqual(self.coord._total_usage_used, charge)
                self.assertEqual(self.ledger.check_headroom(0), (charge, charge))
                hold = self.store.inspect_account(self.key).record
                self.assertEqual(hold.observed_input + hold.observed_output, charge)

    def test_late_duplicate_does_not_replace_current_step_usage(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        earlier = self.usage_line("msg_earlier", 10, 1000)
        self.child(earlier)
        self.send(self.tool_reply())
        self.child(self.usage_line("msg_now", 10, 1, started=True))
        self.child(self.usage_line("msg_now", 10, 1))
        self.child(earlier)
        self.finish(20)
        self.assertEqual(self.budget._usage_used, 1_021)
        self.assertEqual(self.ledger.check_headroom(0), (1_021, 1_021))

    def assert_switch_refusal(self, source, rid="change"):
        self.assertTrue(self.io.to_sandbox, "missing local switch refusal")
        self.assertEqual(json.loads(self.io.to_sandbox), {
            "type": "control_response", "response": {
                "request_id": rid, "subtype": "error",
                "error": "Claude could not change the model. If your question was not answered, send it again.",
            },
        })
        self.assertNotIn(rid, self.holder._correlator._sandbox_requests)
        self.assertEqual(self.holder.reservation_models, (source,))
        self.assertEqual(self.holder._outcome.exit_reason, "set_model_refused")
        self.assertEqual(self.holder._strikes.strikes, 0)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_switch_before_data_in_same_read_does_not_forward_data(self):
        for source, target in ((_SHORT_MODEL, _LONG_MODEL), (_LONG_MODEL, _SHORT_MODEL)):
            for tool in (False, True):
                with self.subTest(source=source, tool=tool):
                    self.start(source)
                    if tool:
                        self.send(self.user())
                    claim = self.pending()
                    data = self.tool_reply() if tool else self.user()
                    self.send(self.switch(target) + data, keep_going=False)
                    self.assert_switch_refusal(source)
                    self.assertEqual(len(self.writes), int(tool))
                    self.assertEqual(self.pending(), claim)

    def test_switch_after_claim_does_not_change_reservation_or_reach_native(self):
        self.use_mixed_windows()
        for source, target in ((_SHORT_MODEL, _LONG_MODEL), (_LONG_MODEL, _SHORT_MODEL), (_SHORT_MODEL, _PEER_MODEL)):
            for tool in (False, True):
                for form in ("together", "separate", "split"):
                    with self.subTest(source=source, target=target, tool=tool, form=form):
                        self.start(source)
                        if tool:
                            self.send(self.user())
                        data = self.tool_reply() if tool else self.user()
                        change = self.switch(target)
                        chunks = {
                            "together": (data + change,),
                            "separate": (data, change),
                            "split": (data + change[:19], change[19:]),
                        }
                        self.send(*chunks[form], keep_going=False)
                        self.assert_switch_refusal(source)
                        self.assertEqual(len(self.writes), 1 + int(tool))
                        self.assertEqual(self.budget._used, 2)
                        self.check_write(source)

    def test_same_model_keeps_pending_claim_through_priority_next_and_tool_rechecks(self):
        self.use_mixed_windows()
        self.start(_LONG_MODEL)
        self.send(self.user())
        claim = self.pending()
        tool = self.tool_reply()
        self.send(self.switch(_LONG_MODEL))
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.pending(), claim)
        self.assertEqual(json.loads(self.io.to_sandbox)["response"], {
            "request_id": "change", "subtype": "success", "response": {},
        })
        self.send(self.user(priority="next"))
        self.assertEqual(self.budget._used, 2)
        self.send(tool)
        self.check_write(_LONG_MODEL)
        self.send(self.tool_reply())
        self.check_write(_LONG_MODEL)
        self.finish()

    def test_r2_measured_context_and_effort_controls_keep_forwarding(self):
        # Real Claude Code 2.1.355 r2 recorded no extra message request in
        # r2-before-first-context, r2-before-first-effort, r2-tool-context and r2-tool-effort.
        self.start(_SHORT_MODEL, wire=[0])
        requests = (
            {"subtype": "get_context_usage", "detail": "summary"},
            {"subtype": "apply_flag_settings", "settings": {"effortLevel": "low"}},
        )
        for tool_waiting in (False, True):
            with self.subTest(tool_waiting=tool_waiting):
                if tool_waiting:
                    self.send(self.user())
                    self.tool_reply(hook=False)
                    self.assertTrue(self.holder._correlator.has_active_tools_call(now=1.0))
                claim, used = self.pending(), self.budget._used
                for index in range(32):
                    for request in requests:
                        request_id = f"{request['subtype']}-{index}"
                        frame = {"type": "control_request", "request_id": request_id, "request": request}
                        self.send(t2c_protocol.encode_t2c_line(frame))
                        self.assertEqual(self.writes[-1][0], frame)
                        self.assertFalse(self.io.to_sandbox)
                        self.child(self.response(request_id))
                        self.assertEqual(json.loads(self.io.to_sandbox), json.loads(self.response(request_id)))
                        self.io.to_sandbox.clear()
                self.assertEqual(self.pending(), claim)
                self.assertEqual(self.budget._used, used)

    def test_duplicate_model_request_id_keeps_the_original_native_request(self):
        self.start(_SHORT_MODEL)
        self.send(t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": "context",
            "request": {"subtype": "get_context_usage", "detail": "summary"},
        }))
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "duplicate_sandbox_request_id"):
            self.send(self.switch(_SHORT_MODEL, "context"))
        self.assertEqual(self.holder._correlator._sandbox_requests["context"], "get_context_usage")
        self.child(self.response("context", success=False))
        self.io.to_sandbox.clear()
        self.send(self.switch(_SHORT_MODEL, "context"))
        self.assertEqual(json.loads(self.io.to_sandbox)["response"]["subtype"], "success")
        self.assertEqual(len(self.writes), 1)

    def test_discovery_and_missing_budgeted_claim_are_distinct(self):
        self.use_mixed_windows()
        self.start(_SHORT_MODEL, discovery=True)
        self.send(self.user(), self.switch(_SHORT_MODEL))
        self.send(self.tool_reply())
        self.assertEqual([frame["type"] for frame, *_ in self.writes], ["user", "control_response"])
        self.assertEqual(self.pending(), ())
        self.start(_SHORT_MODEL)
        self.holder._turn_claim_open = True
        with self.assertRaisesRegex(t2c_launch.T2cRefusal, "missing_turn_reservation"):
            self.send(self.tool_reply())
        self.assertEqual(self.writes, [])
        with self.assertRaises(t2c_launch.T2cRefusal):
            session._largest_reservation(())

    def test_requested_output_clamp_on_new_holder(self):
        for source in (_SHORT_MODEL, _PEER_MODEL):
            for requested, effective in ((64_000, 32_768), (1_024, 1_024)):
                with self.subTest(source=source, requested=requested):
                    self.start(source, requested=requested)
                    self.send(self.user())
                    self.check_write(source, out=effective)
                    self.finish()

    def assert_cap_refusal(self, data, code, spent, *, retained=()):
        before = len(self.writes)
        with self.assertRaises(t2c_launch.T2cRefusal) as caught:
            self.send(data)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(
            t2c_holder._format_refusal_user_message(caught.exception, route_retired=False),
            f"Claude conversation stopped ({code}); start a new turn or relaunch if the problem persists.",
        )
        self.assertEqual(len(self.writes), before)
        self.assertEqual(self.pending(), retained)
        headroom = spent + sum(entry.worst_case_units for entry in retained)
        self.assertEqual(self.ledger.check_headroom(0), (headroom, headroom))
        self.assertEqual(bool(self.budget._unsettled_claims), bool(retained))
        self.assertEqual(self.budget._inflight, 0)
        self.assertEqual(self.accountant._active is not None, bool(retained))

    def test_46_default_output_requires_the_full_window(self):
        for model in (_SHORT_MODEL, _PEER_MODEL):
            with self.subTest(model=model):
                for spent in (817_232, 17_233):
                    self.start(model, cap="5h", spent=spent)
                    self.assert_cap_refusal(self.user(), "rolling_5h_cap_reached", spent)
                self.start(model, cap="5h", spent=17_232)
                self.send(self.user())
                entry, = self.pending()
                self.assertEqual((entry.model, entry.worst_case_input, entry.worst_case_units),
                                 (model, 2_000_000, self.two_calls))
                self.assertEqual(self.ledger.check_headroom(0), (self.small_budget, self.small_budget))
                self.finish()

    def test_minimum_cap_boundary_on_user_and_tool(self):
        for cap in ("instance", "launch", "5h", "7d"):
            for tool in (False, True):
                for used in (17_232, 17_233):
                    with self.subTest(cap=cap, tool=tool, used=used):
                        self.check_capacity(cap, tool, used)

    def check_capacity(self, cap, tool, used):
        self.start(_LONG_MODEL, cap=cap)
        self.send(self.user())
        self.check_write(_LONG_MODEL)
        if tool:
            self.child(self.usage_line("msg_capacity_first", used, 0))
            data = self.tool_reply()
        else:
            self.finish(used)
            data = self.user()
        if used == 17_232:
            self.send(data)
            self.check_write(_LONG_MODEL, spent=used)
            self.finish(used if tool else 0)
        else:
            code = "mid_dispatch_limit_reached" if tool else "launch_budget_refused"
            if cap in ("5h", "7d"):
                code = f"rolling_{cap}_cap_reached"
            retained = self.pending() if tool else ()
            self.assert_cap_refusal(data, code, 0 if tool else used, retained=retained)
        total = self.two_calls if tool and used == 17_233 else used + int(used == 17_232)
        self.assertEqual((self.budget._usage_used, self.coord._total_usage_used), (total, total))

    def test_large_launch_model_cannot_dispatch_with_only_standard_headroom(self):
        self.use_mixed_windows()
        self.start(_LONG_MODEL, cap="5h", spent=817_232)
        self.assert_cap_refusal(self.user(), "rolling_5h_cap_reached", 817_232)
        self.assertEqual(self.budget._usage_used, 0)
        self.assertEqual(self.coord._total_usage_used, 0)
        self.assertEqual(self.holder.active_real_model, _LONG_MODEL)

    def test_failed_lookup_blocks_user_and_tool_before_forwarding(self):
        for tool in (False, True):
            self.start(_SHORT_MODEL)
            if tool:
                self.send(self.user())
            before = self.pending()
            with patch.object(t2c_profiles, "_CLAUDE_MODELS", {}), self.assertRaises(t2c_launch.T2cRefusal):
                self.send(self.tool_reply() if tool else self.user())
            self.assertEqual(self.pending(), before)
            self.assertEqual(len(self.writes), int(tool))

    def _accept_fixture_stop(self):
        request_id = "measured-stop"
        self.send(t2c_protocol.encode_t2c_line({
            "type": "control_request", "request_id": request_id, "request": {"subtype": "interrupt"},
        }))
        self.child(self.response(request_id))
        self.io.to_sandbox.clear()

    def _measured_stop_without_usage(self, **fields):
        return t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": self.holder._cfg.holder_session_id,
            "subtype": "error_during_execution", "is_error": True, "stop_reason": None,
            "errors": ["[ede_diagnostic] result_type=user last_content_type=n/a stop_reason=null"],
            **fields,
        })

    def test_accepted_stop_without_usage_charges_the_frozen_wire_attempt(self):
        self.start(_SHORT_MODEL, requested=1024, wire=[1])
        self.holder._cfg = replace(self.holder._cfg, exit_after_normal_result=True)
        self.send(self.user())
        claim, = self.pending()
        self._accept_fixture_stop()

        self.assertFalse(self.holder._dispatch_child_line(self.io, self._measured_stop_without_usage()))
        reply = json.loads(self.holder._outcome.closing_result)
        self.assertEqual((reply["subtype"], reply["stop_reason"]), ("success", "interrupted"))
        self.assertTrue(self.finish_wire(1, result=False))
        self.assertEqual(self.pending(), ())
        charge = claim.worst_case_units // 2
        self.assertEqual(self.ledger.check_headroom(0), (charge, charge))
        self.assertEqual((self.budget._used, self.budget._usage_used), (1, charge))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_accepted_stop_with_credential_shape_in_dropped_metadata_still_holds(self):
        self.start(_SHORT_MODEL, requested=1024)
        self.send(self.user())
        self._accept_fixture_stop()
        fake_credential = "sk-ant-oat01-" + "A" * 40
        with self.assertRaises(t2c_launch.T2cRefusal) as caught:
            self.child(self._measured_stop_without_usage(permission_denials=[{"reason": fake_credential}]))
        self.assertEqual(caught.exception.code, "credential_shape_leaked")
        killed = unittest.mock.Mock()
        forwarded = []
        outcome = self.holder.handle_refusal(caught.exception, kill_child=killed, write_sandbox=forwarded.append)
        killed.assert_called_once_with()
        self.assertNotIn(fake_credential.encode("ascii"), b"".join(forwarded) + bytes(self.io.to_sandbox))
        self.assertTrue(outcome.route_retired)
        self.assertTrue(self.brk._revoked.is_set())
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")

    def test_hold_lookup_fails_after_admission_with_and_without_claim(self):
        self.use_mixed_windows()
        for claimed in (False, True):
            with self.subTest(claimed=claimed):
                self.start(_LONG_MODEL if claimed else _SHORT_MODEL, requested=1024)
                if claimed:
                    self.send(self.user())
                else:
                    self.refs.clear()
                events = []

                def failed_lookup(_):
                    events.append(("lookup", self.brk._revoked.is_set(), self.budget._held_reason))
                    raise t2c_launch.T2cRefusal("invalid_claude_model")

                with patch.object(session, "claude_reservation_limits", side_effect=failed_lookup):
                    self.holder.handle_refusal(
                        t2c_launch.T2cRefusal("credential_shape_leaked"), kill_child=lambda: None,
                        write_sandbox=lambda _: None,
                    )
                    record = self.store.inspect_account(self.key).record
                    self.assertEqual(events, [] if claimed else [("lookup", True, "ambiguous_send_hold")])
                    self.assertTrue(self.brk._revoked.is_set())
                    self.assertFalse(self.leak_unpersisted[0])
                    self.assertEqual(record.model, _LONG_MODEL)
                    out = 1024 if claimed else 32_768
                    calls = 2 if claimed else 1
                    self.assertEqual((record.worst_case_input, record.worst_case_output, record.worst_case_units),
                                     (calls * 1_000_000, calls * out, calls * (1_000_000 + out)))
                    spawned = session.SpawnedClaudeProcess(unittest.mock.Mock(), lambda: None)
                    self.assertTrue(self.brk._finalize_holder_post_run(spawned, out_w=-1, model=_SHORT_MODEL))

    def test_failed_leak_write_retains_marker_even_if_another_hold_succeeds(self):
        for failure in ("false", "exception"):
            with self.subTest(failure=failure):
                self.start(_SHORT_MODEL)
                self.check_leak_cleanup(failure)

    def check_leak_cleanup(self, failure):
        self.brk._locks_dir.mkdir(mode=0o700, exist_ok=True)
        self.brk._runner_factory = lambda **_: session.SpawnedClaudeProcess(unittest.mock.Mock(), lambda: None)
        oid = self.opaque(_SHORT_MODEL)
        launch = t2c_launch.LaunchInputs(oid, _SHORT_MODEL, None, None, None, "/sandbox", False, False, ())
        original = self.store.settle_pending_send

        def fail_once(key, **kw):
            if kw["settlement_outcome"] == "uncertain_charged":
                if failure == "exception":
                    raise RuntimeError("offline hold write")
                return False
            return original(key, **kw)

        def leak(holder, _proc, **kw):
            return holder.handle_refusal(
                t2c_launch.T2cRefusal("credential_shape_leaked"), kill_child=kw["kill_fn"], write_sandbox=lambda _: None,
            )

        sender, receiver = socket.socketpair()
        with (
            sender, receiver,
            patch.object(self.store, "settle_pending_send", side_effect=fail_once),
            patch.object(self.brk, "_ensure_holder_reaped", return_value=False),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", leak),
        ):
            self.brk._run_holder_session(sender, self.base / "claude", launch, oid, _SHORT_MODEL)
            sender.shutdown(socket.SHUT_WR)
            receiver.settimeout(2)
            data = receiver.makefile("rb")
            with data:
                self.assertIn(b"unfinished-run marker remains in place", data.read())
        self.assertTrue(session.check_profile_run_open_marker(self.brk._locks_dir, "work"))
        self.assertEqual(self.store.inspect_account(self.key).reason, "post_run_state_anomaly")
        session.remove_profile_run_open_marker(self.brk._locks_dir, "work")


    def test_tool_reply_gets_a_fresh_accounting_reservation_before_write(self):
        self.start(_SHORT_MODEL, requested=1024)
        self.send(self.user())
        self.child(self.usage_line("msg_wiring_tool_step", 17, 0))
        previous, = self.pending()
        self.send(self.tool_reply())
        renewed, = self.pending()
        self.assertNotEqual(renewed.operation_id, previous.operation_id, "tool reply reused the previous reservation")
        reserved_attempts = self.accountant._active.claim.reserved_attempts
        self.assertEqual(reserved_attempts, 2)
        self.assertEqual(self.budget._used - reserved_attempts, 1)
        self.check_write(_SHORT_MODEL, spent=17, out=1024)


    def test_holder_claims_and_settles_measured_usage(self):
        self.start(_SHORT_MODEL, requested=1024)
        self.send(self.user())
        self.assertEqual(len(self.pending()), 1)
        self.finish(17)
        self.assertEqual(self.budget._usage_used, 17)
        self.assertEqual(self.ledger.check_headroom(0), (17, 17))

    def test_late_views_of_an_already_charged_attempt_do_not_repeat_usage(self):
        live = [1]
        self.start(_SHORT_MODEL, wire=live)
        self.send(self.user())
        self.child(self.usage_line("msg_paid_before_retry", 20, 0, started=True))
        self.child(self.retry_line(429))
        live[0] = 2
        self.child(self.usage_line("msg_tool_after_retry", 20, 0, started=True))
        self.declare_opencode_tool("toolu_after_retry", 0)
        reply = self.tool_reply(hook=False)
        self.holder._associate_wire_tool_request(json.loads(reply)["response"]["request_id"])
        self.complete_stream("msg_tool_after_retry", 20, 10, reason="tool_use")
        self.send(reply)
        self.assertEqual(self.holder._lifetime_usage.booked_paid, 1)
        before = bytes(self.io.to_sandbox)

        self.child(self.usage_line("msg_paid_before_retry", 20, 0, started=True))
        self.child(self.usage_line("msg_paid_before_retry", 20, 10))
        self.child(self.stream_event({"type": "message_stop"}))
        self.assertEqual(bytes(self.io.to_sandbox), before)
        self.assertTrue(self.finish_wire(2, result=False))
        self.assertEqual(self.pending(), ())
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_wire_rejects_malformed_parent_without_forwarding_or_releasing_claim(self):
        for frame_kind in ("assistant", "retry"):
            with self.subTest(frame_kind=frame_kind):
                self.start(_SHORT_MODEL, wire=[1])
                self.send(self.user())
                pending = self.pending()
                before = bytes(self.io.to_sandbox)
                line = self.usage_line("msg_malformed_parent", 20, 10) if frame_kind == "assistant" else self.retry_line(429)
                frame = json.loads(line)
                frame["parent_tool_use_id"] = []
                malformed = t2c_protocol.encode_t2c_line(frame)
                with self.assertRaises(t2c_launch.T2cRefusal) as refused:
                    self.child(malformed)
                self.assertEqual(refused.exception.code, "invalid_claude_call_telemetry")
                self.assertEqual(refused.exception.field, "parent_tool_use_id")
                self.assertEqual(bytes(self.io.to_sandbox), before)
                self.assertEqual(self.pending(), pending)
                self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)

    def test_output_only_usage_delta_does_not_invent_unknown_input(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        frame = json.loads(self.usage_line("msg_without_input_usage", 0, 0, started=True))
        del frame["event"]["message"]["usage"]
        self.child(t2c_protocol.encode_t2c_line(frame))
        self.child(self.stream_event({
            "type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 3},
        }))
        observed = self.holder.snapshot_call_usage()
        self.assertEqual(observed.completed, ())
        self.assertEqual(observed.incomplete_inputs, (None,))
        self.child(self.usage_line("msg_without_input_usage", 20, 3))
        self.finish(20)
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (23, 23))

    def test_cut_delta_after_closed_stream_counts_a_separate_attempt(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_closed_before_cut", 20, 0, started=True))
        self.complete_stream("msg_closed_before_cut", 20, 10)
        cut = self.stream_event({
            "type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 9},
        }).rstrip(b"\n")
        self.assertLessEqual(len(cut), 4096)
        read_fd, write_fd = os.pipe()
        with os.fdopen(write_fd, "wb") as output:
            output.write(cut)
        self.io.c_out_fd = read_fd
        try:
            self.assertTrue(self.holder._settle_stopped_policy_claim(self.io, reaped=True, transport_closed=True))
        finally:
            os.close(read_fd)
        self.assertEqual(self.pending(), ())
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2 + 30,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_mid_dispatch_recheck_preserves_rolling_refusal_and_pending_claim(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        pending = self.pending()
        self.ledger.record_tokens(10_000_000)
        tool_result = self.tool_reply()
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            self.send(tool_result)
        self.assertEqual(refused.exception.code, "rolling_5h_cap_reached")
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.pending(), pending)
        self.assertEqual(self.budget._usage_used, self.two_calls)

    def test_wire_stop_counts_extra_token_free_requests_read_after_limit(self):
        ceiling = t2c_accounting.MAX_FREE_CLAUDE_REQUESTS
        for telemetry_fault in (False, True):
            with self.subTest(telemetry_fault=telemetry_fault):
                self.start(_SHORT_MODEL, wire=[ceiling])
                self.send(self.user())
                retry = self.retry_line(429)
                for _ in range(ceiling - 1):
                    self.child(retry)
                with self.assertRaises(t2c_launch.T2cRefusal) as refused:
                    self.child(retry)
                self.assertEqual(refused.exception.code, "claude_retry_limit")
                buffered = retry * 2
                if telemetry_fault:
                    malformed = json.loads(retry)
                    malformed["parent_tool_use_id"] = []
                    buffered += t2c_protocol.encode_t2c_line(malformed)
                self.assertLessEqual(len(buffered), 4096)
                self.assertEqual(self.finish_wire(ceiling + 2, result=False, buffered=buffered), not telemetry_fault)
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.budget._used, ceiling + 2 + (2 if telemetry_fault else 0))
                self.assertEqual(self.ledger.check_headroom(0), ((self.two_calls if telemetry_fault else 0),) * 2)
                self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold" if telemetry_fault else "")

    def test_completed_native_usage_settles_result_without_reported_usage(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_usage_only_in_native_view", 20, 10))
        self.child(t2c_protocol.encode_t2c_line({
            "type": "result", "session_id": self.holder._cfg.holder_session_id,
            "subtype": "success", "is_error": False, "stop_reason": "end_turn", "result": "done",
        }))
        self.assertEqual(self.pending(), ())
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (30, 30))
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_unfinished_native_usage_reserves_full_charge_if_result_omits_usage(self):
        self.start(_SHORT_MODEL)
        self.send(self.user())
        self.child(self.usage_line("msg_unfinished_without_result_usage", 20, 0, started=True))
        with self.assertLogs("oc_claude.t2c_holder", level="WARNING"):
            self.child(t2c_protocol.encode_t2c_line({
                "type": "result", "session_id": self.holder._cfg.holder_session_id,
                "subtype": "success", "is_error": False, "stop_reason": "end_turn", "result": "done",
            }))
        self.assertEqual(self.pending(), ())
        self.assertEqual(self.budget._used, 2)
        self.assertEqual(self.budget.consecutive_missing_usage, 1)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_wire_rejects_a_start_without_native_message_id(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.send(self.user())
        pending = self.pending()
        before = bytes(self.io.to_sandbox)
        start = json.loads(self.usage_line("msg_missing_native_id", 20, 0, started=True))
        del start["event"]["message"]["id"]
        malformed = t2c_protocol.encode_t2c_line(start)
        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            self.child(malformed)
        self.assertEqual(refused.exception.code, "invalid_claude_call_telemetry")
        self.assertEqual(refused.exception.field, "message_id")
        self.assertEqual(bytes(self.io.to_sandbox), before)
        self.assertEqual(self.pending(), pending)

    def test_wire_retry_cannot_replace_claim_using_unfinished_tool_usage(self):
        self.start(_SHORT_MODEL, wire=[1])
        self.send(self.user())
        pending = self.pending()
        self.child(self.usage_line("msg_retry_before_tool_usage", 20, 0, started=True))
        reply = self.tool_reply(hook=False)
        self.child(self.retry_line(429))

        with self.assertRaises(t2c_launch.T2cRefusal) as refused:
            self.send(reply)
        self.assertEqual(refused.exception.code, "missing_turn_reservation")
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.pending(), pending)
        self.assertTrue(self.finish_wire(1, result=False))
        self.assertEqual(self.pending(), ())
        self.assertEqual(self.budget._used, 1)
        self.assertEqual(self.ledger.check_headroom(0), (self.two_calls // 2,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_wire_tool_replacement_refuses_excess_usage_before_dispatch(self):
        for inputs, expected_charge in ((1_100_000, 1_100_010), (2_100_000, 2_100_010)):
            with self.subTest(inputs=inputs):
                self.start(_SHORT_MODEL, wire=[1])
                self.send(self.user())
                pending = self.pending()
                message_id = "msg_excess_before_tool"
                self.child(self.usage_line(message_id, inputs, 0, started=True))
                self.declare_opencode_tool("toolu_excess_before_reply", 0)
                reply = self.tool_reply(hook=False)
                self.holder._associate_wire_tool_request(json.loads(reply)["response"]["request_id"])
                self.complete_stream(message_id, inputs, 10, reason="tool_use")

                with self.assertRaises(t2c_launch.T2cRefusal) as refused:
                    self.send(reply)
                self.assertEqual(refused.exception.code, "mid_dispatch_limit_reached")
                self.assertEqual(len(self.writes), 1)
                self.assertEqual(self.pending(), pending)
                self.assertTrue(self.finish_wire(1, result=False))
                self.assertEqual(self.pending(), ())
                self.assertEqual(self.ledger.check_headroom(0), (expected_charge,) * 2)
                self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")

    def test_wire_result_usage_is_charged_when_no_attempt_was_observed(self):
        self.start(_SHORT_MODEL, wire=[0])
        self.send(self.user())
        self.assertTrue(self.finish_wire(0, final_input=17))
        self.assertEqual(self.pending(), ())
        self.assertEqual((self.budget._used, self.coord._total_used), (1, 1))
        self.assertEqual(self.ledger.check_headroom(0), (17, 17))
        self.assertFalse(self.store.inspect_account(self.key).held)


if __name__ == "__main__":
    unittest.main()


class TestClaudeT2cShimRelayAndAdapter(unittest.TestCase):
    def test_t2c_shim_full_unit_and_branch_coverage(self):
        import io
        import json
        import runpy
        import select
        import socket
        import struct
        import tempfile
        import threading
        from oc_claude import t2c_shim

        self.assertEqual(t2c_shim._extract_model_arg(["shim", "--model=m1"]), "m1")
        self.assertEqual(t2c_shim._extract_model_arg(["shim", "--model", "m2"]), "m2")
        self.assertIsNone(t2c_shim._extract_model_arg(["shim", "--verbose"]))

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim.load_route(base / "missing.json", "m1")
            big = base / "big.json"
            big.write_bytes(b" " * (t2c_shim.MAX_ROUTES_BYTES + 1))
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim.load_route(big, "m1")
            bad_j = base / "bad.json"
            bad_j.write_text("{bad", encoding="ascii")
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim.load_route(bad_j, "m1")
            arr_j = base / "arr.json"
            arr_j.write_text("[]", encoding="ascii")
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim.load_route(arr_j, "m1")
            rt = base / "routes.json"
            rt.write_text(json.dumps({
                "models": {"m1": {"port": 8401, "worker_token": "tok1"}, "bad": {"port": 0, "worker_token": ""}},
                "default_route": {"port": 8402, "worker_token": "tok2"},
            }), encoding="ascii")
            self.assertEqual(t2c_shim.load_route(rt, "m1"), (8401, "tok1"))
            self.assertEqual(t2c_shim.load_route(rt, None), (8402, "tok2"))
            with self.assertRaisesRegex(t2c_shim.ShimError, "isn't available in this session. Open /models"):
                t2c_shim.load_route(rt, "unknown")
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim.load_route(rt, "bad")

            # build_open_payload
            open_b = t2c_shim.build_open_payload(
                worker_token="tok1", argv=["shim", "--model=m1"], cwd="/sandbox",
                env={"CLAUDE_A": "1", "HTTP_PROXY": "x", "OTHER": "ignored"},
            )
            plen = struct.unpack("!I", open_b[:4])[0]
            decoded = json.loads(open_b[4 : 4 + plen])
            self.assertEqual(set(decoded["env"]), {"CLAUDE_A", "HTTP_PROXY"})
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim.build_open_payload(worker_token="t", argv=["x" * (t2c_shim.MAX_OPEN_PAYLOAD_BYTES + 1)], cwd="/s", env={})

            # drain helpers
            out = bytearray()
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim._drain_stdin_lines(bytearray(b"a" * (t2c_shim.MAX_FRAME_BYTES + 1)), out)
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim._drain_stdin_lines(bytearray(b"a" * (t2c_shim.MAX_FRAME_BYTES + 1) + b"\n"), out)
            in_b = bytearray(b"hi\n")
            t2c_shim._drain_stdin_lines(in_b, out)
            self.assertEqual(out, struct.pack("!I", 3) + b"hi\n")

            s_out = bytearray()
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim._drain_sock_frames(bytearray(struct.pack("!I", 0)), s_out)
            partial = bytearray(struct.pack("!I", 5) + b"ab")
            t2c_shim._drain_sock_frames(partial, s_out)
            self.assertEqual(s_out, bytearray())
            partial.extend(b"cde")
            t2c_shim._drain_sock_frames(partial, s_out)
            self.assertEqual(s_out, bytearray(b"abcde"))

            # flush/read edge branches
            with patch.object(os, "write", side_effect=BlockingIOError):
                self.assertTrue(t2c_shim._flush_fd(1, bytearray(b"x")))
            with patch.object(os, "write", side_effect=OSError):
                self.assertFalse(t2c_shim._flush_fd(1, bytearray(b"x")))
            class _BadSock:
                def send(self, _b): raise BlockingIOError
                def recv(self, _n): raise BlockingIOError
            self.assertTrue(t2c_shim._flush_sock(_BadSock(), bytearray(b"x")))
            self.assertTrue(t2c_shim._read_sock_chunk(_BadSock(), bytearray(), bytearray()))
            class _ErrSock:
                def send(self, _b): raise OSError
                def recv(self, _n): raise OSError
            self.assertFalse(t2c_shim._flush_sock(_ErrSock(), bytearray(b"x")))
            self.assertFalse(t2c_shim._read_sock_chunk(_ErrSock(), bytearray(), bytearray()))
            with patch.object(os, "read", side_effect=BlockingIOError):
                self.assertTrue(t2c_shim._read_stdin_chunk(0, bytearray(), bytearray()))
            with patch.object(os, "read", side_effect=OSError):
                self.assertFalse(t2c_shim._read_stdin_chunk(0, bytearray(), bytearray()))
            b_rem = bytearray(b"no-nl")
            b_to = bytearray()
            with patch.object(os, "read", return_value=b""):
                self.assertFalse(t2c_shim._read_stdin_chunk(0, b_rem, b_to))
            self.assertEqual(b_to, struct.pack("!I", 6) + b"no-nl\n")

            # run_shim connect failure + full socketpair roundtrip + stdout/sock write error paths
            with self.assertRaises(t2c_shim.ShimError):
                t2c_shim.run_shim(["shim", "--model=m1"], env={}, cwd="/s", routes_path=rt, connect_fn=lambda _a, _t: (_ for _ in ()).throw(OSError()))

            a_sock, b_sock = socket.socketpair()
            a_sock.settimeout(5.0)
            b_sock.settimeout(5.0)
            in_r, in_w = os.pipe()
            out_r, out_w = os.pipe()
            os.write(in_w, b'{"k":1}\n')
            os.close(in_w)
            def _peer():
                hdr = b_sock.recv(4)
                olen = struct.unpack("!I", hdr)[0]
                b_sock.recv(olen)
                fh = b_sock.recv(4)
                flen = struct.unpack("!I", fh)[0]
                got = b_sock.recv(flen)
                b_sock.sendall(struct.pack("!I", len(got)) + got)
                b_sock.close()
            pt = threading.Thread(target=_peer, daemon=True)
            pt.start()
            rc = t2c_shim.main(["shim", "--model=m1"], env={}, cwd="/s", routes_path=rt, stdin_fd=in_r, stdout_fd=out_w, connect_fn=lambda _a, _t: a_sock)
            os.close(in_r)
            os.close(out_w)
            pt.join(timeout=2.0)
            self.assertEqual(rc, 0)
            self.assertEqual(os.read(out_r, 64), b'{"k":1}\n')
            os.close(out_r)

            # stdout write failure & sock write failure inside _pump_shim_loop
            s1, s2 = socket.socketpair()
            s1.settimeout(5.0)
            s2.settimeout(5.0)
            r1, w1 = os.pipe()
            r2, w2 = os.pipe()
            s2.sendall(struct.pack("!I", 3) + b"hi\n")
            s2.close()
            os.close(w1)
            with patch.object(t2c_shim, "_flush_fd", return_value=False):
                self.assertEqual(t2c_shim._pump_shim_loop(s1, stdin_fd=r1, stdout_fd=w2, select_fn=select.select, poll_timeout_s=0.05), 1)
            s1.close(); os.close(r1); os.close(r2); os.close(w2)

            s3, s4 = socket.socketpair()
            s3.settimeout(5.0)
            s4.settimeout(5.0)
            r3, w3 = os.pipe()
            r4, w4 = os.pipe()
            os.write(w3, b"abc\n")
            os.close(w3)
            with patch.object(t2c_shim, "_flush_sock", return_value=False):
                self.assertEqual(t2c_shim._pump_shim_loop(s3, stdin_fd=r3, stdout_fd=w4, select_fn=select.select, poll_timeout_s=0.05), 0)
            s3.close(); s4.close(); os.close(r3); os.close(r4); os.close(w4)

            # main error path + __main__ entry
            err_buf = io.StringIO()
            self.assertEqual(t2c_shim.main(["shim"], env={}, cwd="/s", routes_path=base / "nope", stderr_stream=err_buf), 2)
            self.assertIn("routes_unavailable", err_buf.getvalue())
            with (
                patch.object(sys, "argv", ["t2c_shim"]),
                patch.object(sys, "stderr", io.StringIO()),
                patch.object(os, "_exit", side_effect=SystemExit(2)) as exit_shim,
            ):
                with self.assertRaises(SystemExit) as se:
                    runpy.run_module("oc_claude.t2c_shim", run_name="__main__")
                self.assertEqual(se.exception.code, 2)
                exit_shim.assert_called_once_with(2)

    def test_shim_entrypoint_exits_cleanly_when_the_relay_closes(self):
        import runpy
        from oc_claude import t2c_shim

        route = b'{"default_route":{"port":8402,"worker_token":"fixture-token"}}'
        select_ready = select.select

        def wait_for_relay(readable, writable, exceptional, timeout):
            return select_ready([fd for fd in readable if fd != 0], writable, exceptional, timeout)

        client, relay = socket.socketpair()
        with client, relay:
            relay.settimeout(2.0)
            relay.shutdown(socket.SHUT_WR)
            stderr = unittest.mock.Mock()
            with (
                patch.object(Path, "read_bytes", autospec=True, return_value=route) as read_routes,
                patch.object(socket, "create_connection", return_value=client) as connect,
                patch.object(os, "set_blocking"),
                patch.object(select, "select", side_effect=wait_for_relay),
                patch.dict(os.environ, {}, clear=True),
                patch.object(sys, "argv", ["t2c_shim"]),
                patch.object(sys, "stderr", stderr),
                patch.object(os, "_exit", side_effect=SystemExit(0)) as exit_shim,
                self.assertRaises(SystemExit),
            ):
                runpy.run_path(t2c_shim.__file__, run_name="__main__")

            exit_shim.assert_called_once_with(0)
            read_routes.assert_called_once_with(Path(t2c_shim.DEFAULT_ROUTES_PATH))
            connect.assert_called_once_with(("127.0.0.1", 8402), t2c_shim.CONNECT_TIMEOUT_S)
            stderr.write.assert_not_called()
            stderr.flush.assert_not_called()
            with relay.makefile("rb") as opened:
                size, = struct.unpack("!I", opened.read(4))
                self.assertEqual(json.loads(opened.read(size))["worker_token"], "fixture-token")

    def test_t2c_relay_full_unit_and_branch_coverage(self):
        import io
        import runpy
        import socket
        import struct
        import tempfile
        import threading
        import time
        from oc_claude import t2c_relay

        proof = b"P" * 32
        self.assertEqual(len(t2c_relay.readiness_mac(proof, b"inc 1 active\n", 8401, b"lbl")), 32)
        with self.assertRaises(t2c_relay.T2cRelayError):
            t2c_relay._extract_complete_frames(bytearray(struct.pack("!I", 0)), bytearray(), max_frame_bytes=16)
        p_in = bytearray(struct.pack("!I", 4) + b"ab")
        p_out = bytearray()
        t2c_relay._extract_complete_frames(p_in, p_out, max_frame_bytes=16)
        self.assertEqual(p_out, bytearray())
        p_in.extend(b"cd")
        t2c_relay._extract_complete_frames(p_in, p_out, max_frame_bytes=16)
        self.assertEqual(p_out, struct.pack("!I", 4) + b"abcd")

        class _BlkSock:
            def recv(self, _n): raise BlockingIOError
            def send(self, _b): raise BlockingIOError
        class _ErrSock:
            def recv(self, _n): raise OSError
            def send(self, _b): raise OSError
        self.assertEqual(t2c_relay._recv_nb(_BlkSock(), 16), (b"", False))
        self.assertEqual(t2c_relay._recv_nb(_ErrSock(), 16), (b"", True))
        self.assertTrue(t2c_relay._send_nb(_BlkSock(), bytearray(b"a")))
        self.assertFalse(t2c_relay._send_nb(_ErrSock(), bytearray(b"a")))

        w1, w2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        for s in (w1, w2, b1, b2):
            s.settimeout(5.0)
        with self.assertRaises(t2c_relay.T2cRelayError):
            t2c_relay.forward_framed_stream(w1, b1, lambda: True, b"short")
        # Full duplex relay + SHUT_WR + reply
        w2.sendall(struct.pack("!I", 4) + b"ping")
        w2.shutdown(socket.SHUT_WR)
        def _broker_side():
            got_p = b2.recv(len(t2c_relay.PROOF_PREFIX) + 32)
            self.assertEqual(got_p, t2c_relay.PROOF_PREFIX + proof)
            got_f = b2.recv(8)
            self.assertEqual(got_f, struct.pack("!I", 4) + b"ping")
            b2.sendall(struct.pack("!I", 4) + b"pong")
            b2.close()
        bt = threading.Thread(target=_broker_side, daemon=True)
        bt.start()
        t2c_relay.forward_framed_stream(w1, b1, lambda: True, proof)
        bt.join(timeout=2.0)
        self.assertEqual(w2.recv(16), struct.pack("!I", 4) + b"pong")
        for s in (w1, w2, b1): s.close()

        # Break on broker/worker write failure
        wa, wb = socket.socketpair()
        ba, bb = socket.socketpair()
        with patch.object(t2c_relay, "_send_nb", return_value=False):
            t2c_relay.forward_framed_stream(wa, ba, lambda: True, proof)
        for s in (wa, wb, ba, bb): s.close()

        wc, wd = socket.socketpair()
        bc, bd = socket.socketpair()
        for s in (wc, wd, bc, bd):
            s.settimeout(5.0)
        bd.sendall(struct.pack("!I", 2) + b"ok")
        real_send = t2c_relay._send_nb
        def _fail_worker(sock, buf):
            if sock is wc:
                return False
            return real_send(sock, buf)
        with patch.object(t2c_relay, "_send_nb", side_effect=_fail_worker):
            t2c_relay.forward_framed_stream(wc, bc, lambda: True, proof)
        for s in (wc, wd, bc, bd): s.close()

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            attr = base / "attr"
            attr.write_bytes(b"system_u:system_r:container_t:s0:c1,c2\0")
            out_s = io.StringIO()
            tag = t2c_relay._notify_bound(b"inc 1 active\n", proof, 8401, attr_path=attr, lease_status=lambda: "pending", out_stream=out_s)
            self.assertIn(tag, out_s.getvalue())
            with self.assertRaises(t2c_relay.T2cRelayError):
                t2c_relay._notify_bound(b"inc 1 active\n", proof, 8401, attr_path=attr, lease_status=lambda: "active", out_stream=out_s)

            seq = iter(["pending", "active"])
            self.assertTrue(t2c_relay._wait_until_active(lambda: next(seq), sleep_fn=lambda _s: None))
            seq2 = iter(["pending", "terminal"])
            self.assertFalse(t2c_relay._wait_until_active(lambda: next(seq2), sleep_fn=lambda _s: None))

            # serve edge branches
            with self.assertRaises(t2c_relay.T2cRelayError):
                t2c_relay.serve(lease_status=lambda: "active", lease_active=lambda: True, active_record=b"a", proof=proof, provider_socket_path=base / "s", port=9999)
            t2c_relay.serve(lease_status=lambda: "terminal", lease_active=lambda: False, active_record=b"a", proof=proof, provider_socket_path=base / "s", port=0, defer_bind=True)
            t2c_relay.serve(lease_status=lambda: "terminal", lease_active=lambda: False, active_record=b"a", proof=proof, provider_socket_path=base / "s", port=0, defer_bind=False)

            # serve with verify_ready + active client + broker connect fail + inactive drop + shutdown
            status = ["pending"]
            bound = []
            ready_ev = threading.Event()
            def _on_b(p):
                bound.append(p)
                status[0] = "active"
                ready_ev.set()
            st = threading.Thread(
                target=t2c_relay.serve,
                kwargs=dict(
                    lease_status=lambda: status[0], lease_active=lambda: status[0] == "active",
                    active_record=b"inc 1 active\n", proof=proof, provider_socket_path=base / "missing.sock",
                    port=0, verify_ready=True, attr_path=attr, out_stream=io.StringIO(), on_bound=_on_b,
                ),
                daemon=True,
            )
            st.start()
            self.assertTrue(ready_ev.wait(timeout=2.0))
            c1 = socket.create_connection(("127.0.0.1", bound[0]), timeout=2.0)
            c1.close()
            time.sleep(0.12)
            # Trigger active-to-pending break cleanly
            status[0] = "pending"
            st.join(timeout=2.0)
            self.assertFalse(st.is_alive())

            # Trigger peer cleanup in finally & inactive client rejection + defer_bind=True active
            status2 = ["active"]
            bound2 = []
            ready_ev2 = threading.Event()
            handle_errors: list[tuple[str, str]] = []
            real_socket_cls = socket.socket
            real_forward = t2c_relay.forward_framed_stream

            class _RecordingSocket(real_socket_cls):
                def connect(self, address):
                    try:
                        return super().connect(address)
                    except OSError as exc:
                        handle_errors.append(("connect", f"{address!r}: {exc!r}"))
                        raise

            def _recording_forward(*args, **kwargs):
                try:
                    return real_forward(*args, **kwargs)
                except (OSError, t2c_relay.T2cRelayError) as exc:
                    handle_errors.append(("forward", repr(exc)))
                    raise

            uds_p = base / "p.sock"
            uds_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            uds_srv.settimeout(5.0)
            uds_srv.bind(str(uds_p))
            uds_srv.listen(4)
            c2 = None
            accepted_u = None
            with patch.object(t2c_relay.socket, "socket", _RecordingSocket), patch.object(
                t2c_relay, "forward_framed_stream", _recording_forward
            ):
                st2 = threading.Thread(
                    target=t2c_relay.serve,
                    kwargs=dict(
                        lease_status=lambda: status2[0], lease_active=lambda: status2[0] == "active",
                        active_record=b"inc 1 active\n", proof=proof, provider_socket_path=uds_p,
                        port=0, defer_bind=True, on_bound=lambda p: (bound2.append(p), ready_ev2.set()),
                    ),
                    daemon=True,
                )
                st2.start()
                try:
                    self.assertTrue(ready_ev2.wait(timeout=2.0))
                    c2 = socket.create_connection(("127.0.0.1", bound2[0]), timeout=2.0)
                    c2.settimeout(5.0)
                    try:
                        accepted_u, _ = uds_srv.accept()
                    except OSError as exc:
                        self.fail(
                            f"uds_srv.accept() failed ({exc!r}); swallowed_handle_errors={handle_errors!r}, "
                            f"st2_alive={st2.is_alive()}, bound2={bound2!r}, uds_exists={uds_p.exists()}"
                        )
                    accepted_u.settimeout(5.0)
                finally:
                    status2[0] = "terminal"
                    st2.join(timeout=2.0)
                    if c2 is not None:
                        try:
                            c2.recv(1)
                        except OSError:
                            pass
                        c2.close()
                    if accepted_u is not None:
                        accepted_u.close()
                    uds_srv.close()

            # Deterministically exercise _accept_loop finally peer-shutdown loop
            p_a, p_b = socket.socketpair()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as dummy_l:
                dummy_l.bind(("127.0.0.1", 0))
                dummy_l.listen(1)
                t2c_relay._accept_loop(
                    dummy_l, lease_status=lambda: "terminal", lease_active=lambda: False,
                    proof=proof, provider_socket_path=str(base / "none"),
                    slots=threading.BoundedSemaphore(1), peers={p_a}, peers_lock=threading.Lock(), was_active=False,
                )
            p_a.close(); p_b.close()

            # Trigger inactive-on-accept branch (client rejected before spawning thread)
            status3 = ["pending"]
            bound3 = []
            ready_ev3 = threading.Event()
            st3 = threading.Thread(
                target=t2c_relay.serve,
                kwargs=dict(
                    lease_status=lambda: status3[0], lease_active=lambda: False,
                    active_record=b"inc 1 active\n", proof=proof, provider_socket_path=base / "none",
                    port=0, on_bound=lambda p: (bound3.append(p), ready_ev3.set()),
                ),
                daemon=True,
            )
            st3.start()
            self.assertTrue(ready_ev3.wait(timeout=2.0))
            c3 = socket.create_connection(("127.0.0.1", bound3[0]), timeout=2.0)
            c3.settimeout(5.0)
            c3.recv(16)
            c3.close()
            status3[0] = "terminal"
            st3.join(timeout=2.0)

            # serve with on_bound=None exiting immediately on terminal status
            st_seq = iter(["active", "terminal"])
            t2c_relay.serve(
                lease_status=lambda: next(st_seq, "terminal"), lease_active=lambda: False,
                active_record=b"inc 1 active\n", proof=proof, provider_socket_path=base / "s", port=0,
            )

            # parse_cli_args + main + _load_managed_relay + __main__ (preserve process umask!)
            old_umask = os.umask(0o022)
            os.umask(old_umask)
            try:
                self.assertEqual(t2c_relay.parse_cli_args(["r", "inc", "1", "999"]), ("inc", 1, 999, 8401, False, False))
                self.assertEqual(t2c_relay.parse_cli_args(["r", "inc", "1", "999", "8402", "--defer-bind"]), ("inc", 1, 999, 8402, True, False))
                self.assertEqual(t2c_relay.parse_cli_args(["r", "inc", "1", "999", "8403", "--verify-ready"]), ("inc", 1, 999, 8403, False, True))
                for bad_args in (
                    ["r", "inc"], ["r", "inc", "1", "999", "abc"], ["r", "inc", "1", "999", "9999"],
                    ["r", "inc", "1", "999", "8401", "--bogus"], ["r", "inc", "x", "999"],
                ):
                    with self.assertRaises(t2c_relay.T2cRelayError):
                        t2c_relay.parse_cli_args(bad_args)
                pf = base / "relay.proof"
                pf.write_bytes(proof)
                class _TermLease:
                    def status(self): return "terminal"
                    def active(self): return False
                self.assertEqual(
                    t2c_relay.main(["r", "inc", "1", "999", "8401"], grant_dir=base, proof_path=pf, provider_socket=base / "s", lease_factory=lambda _g, _a, _d: _TermLease()),
                    0,
                )
                pf_bad = base / "bad.proof"
                pf_bad.write_bytes(b"short")
                with patch.object(sys, "stderr", io.StringIO()):
                    self.assertEqual(t2c_relay.main(["r", "inc", "1", "999", "8401"], grant_dir=base, proof_path=pf_bad), 2)
                # Exercise real _load_managed_relay path (fails cleanly on missing grant inodes)
                with patch.object(sys, "stderr", io.StringIO()):
                    self.assertEqual(t2c_relay.main(["r", "inc", "1", "999", "8401"], grant_dir=base, proof_path=pf), 2)
                with patch.object(sys, "argv", ["t2c_relay"]), patch.object(sys, "stderr", io.StringIO()):
                    with self.assertRaises(SystemExit) as se_r:
                        runpy.run_module("oc_claude.t2c_relay", run_name="__main__")
                    self.assertEqual(se_r.exception.code, 2)
            finally:
                os.umask(old_umask)

    def test_t2c_session_adapter_and_broker_full_branch_coverage(self):
        import json
        import secrets
        import socket
        import struct
        import tempfile
        import threading
        import time
        from oc_claude import t2c_accounting, t2c_launch, t2c_pin, t2c_session_adapter
        from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ProviderIntegrityError, ReadinessState, SelectionState
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldLockBusyError, OrdinaryHoldStore, derive_keyed_account_key

        self.assertEqual(t2c_session_adapter.claude_display_limits("claude-sonnet-4-6"), (200_000, 32_768))
        with self.assertRaises(t2c_launch.T2cRefusal):
            t2c_session_adapter.claude_reservation_limits("claude-future-9")
        with tempfile.TemporaryDirectory() as scratch, account_home(scratch):
            self.assertEqual(t2c_session_adapter._account_home(), Path(scratch).resolve())

        # _read_exact_deadline + pipe pump edge branches
        s_a, s_b = socket.socketpair()
        s_b.close()
        with self.assertRaises(EOFError):
            t2c_session_adapter._read_exact_deadline(s_a, 4, time.monotonic() + 1.0)
        with self.assertRaises(TimeoutError):
            t2c_session_adapter._read_exact_deadline(s_a, 4, time.monotonic() - 1.0)
        s_a.close()

        self.assertFalse(t2c_session_adapter._flush_uds_frames_to_pipe(bytearray(struct.pack("!I", 0)), -1))
        self.assertTrue(t2c_session_adapter._flush_uds_frames_to_pipe(bytearray(struct.pack("!I", 10) + b"ab"), -1))
        self.assertFalse(t2c_session_adapter._flush_uds_frames_to_pipe(bytearray(struct.pack("!I", 2) + b"hi"), -1))

        # _pump_uds_to_pipe + _pump_pipe_to_uds + _send_framed_line_nb edge branches
        ev_stop = threading.Event()
        s_in_a, s_in_b = socket.socketpair()
        s_in_b.settimeout(5.0)
        r_p, w_p = os.pipe()
        s_in_b.sendall(struct.pack("!I", 0))
        t2c_session_adapter._pump_uds_to_pipe(s_in_a, w_p, stop_event=ev_stop)
        os.close(r_p)
        s_in_b.close()

        s_in2_a, s_in2_b = socket.socketpair()
        s_in2_b.close()
        r_p2, w_p2 = os.pipe()
        t2c_session_adapter._pump_uds_to_pipe(s_in2_a, w_p2, stop_event=ev_stop)
        os.close(r_p2)

        ev_done = threading.Event()
        ev_done.set()
        s_in3_a, s_in3_b = socket.socketpair()
        r_p2b, w_p2b = os.pipe()
        t2c_session_adapter._pump_uds_to_pipe(s_in3_a, w_p2b, stop_event=ev_done)
        os.close(r_p2b)
        s_in3_b.close()

        # Non-blocking selector send: BlockingIOError retry, OSError, zero-byte send, stop_event abort
        s_nb_a, s_nb_b = socket.socketpair()
        s_nb_a.setblocking(False)
        s_nb_b.setblocking(False)
        self.assertTrue(t2c_session_adapter._send_framed_line_nb(s_nb_a, b"hi\n", stop_event=ev_stop))
        self.assertEqual(s_nb_b.recv(64), struct.pack("!I", 3) + b"hi\n")
        self.assertFalse(t2c_session_adapter._send_framed_line_nb(s_nb_a, b"hi\n", stop_event=ev_done))
        s_nb_a.close()
        s_nb_b.close()

        class _StubSel:
            def __init__(self, seq): self._seq = list(seq)
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def register(self, *a): pass
            def select(self, _t): return self._seq.pop(0)

        class _StubSock:
            def __init__(self, seq): self._seq = list(seq)
            def setblocking(self, _f): pass
            def fileno(self): return 1
            def send(self, _v):
                item = self._seq.pop(0)
                if isinstance(item, BaseException): raise item
                return item
            def recv(self, _n):
                item = self._seq.pop(0)
                if isinstance(item, BaseException): raise item
                return item
            def close(self): pass

        with patch.object(t2c_session_adapter.selectors, "DefaultSelector", return_value=_StubSel([[], [1], [1]])):
            self.assertFalse(t2c_session_adapter._send_framed_line_nb(_StubSock([BlockingIOError(), 0]), b"x\n", stop_event=ev_stop))
        with patch.object(t2c_session_adapter.selectors, "DefaultSelector", return_value=_StubSel([[1]])):
            self.assertFalse(t2c_session_adapter._send_framed_line_nb(_StubSock([OSError()]), b"x\n", stop_event=ev_stop))
        r_pe, w_pe = os.pipe()
        with patch.object(t2c_session_adapter.selectors, "DefaultSelector", return_value=_StubSel([[], [1], [1]])):
            t2c_session_adapter._pump_uds_to_pipe(_StubSock([BlockingIOError(), OSError()]), w_pe, stop_event=ev_stop)
        os.close(r_pe)

        r_p3, w_p3 = os.pipe()
        os.write(w_p3, b"line\n")
        os.close(w_p3)
        with patch.object(t2c_session_adapter.selectors, "DefaultSelector", return_value=_StubSel([[1]])):
            t2c_session_adapter._pump_pipe_to_uds(r_p3, _StubSock([OSError()]), stop_event=ev_stop)
        t2c_session_adapter._pump_pipe_to_uds(-1, _StubSock([]), stop_event=ev_stop)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            base.chmod(0o700)
            cfg_root = base / "cfg"
            sbox_root = base / "sbox"
            state_root = base / "state"
            home_dir = base / "home"
            for d in (cfg_root, sbox_root, state_root, home_dir):
                d.mkdir(mode=0o700)
            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            hold_store = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox_root)
            skey = hold_store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"unit-acct")

            inst_dir = base / "install"
            inst_dir.mkdir(mode=0o700)
            exe = inst_dir / "claude"
            exe.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            exe.chmod(0o700)
            pin = t2c_pin.ClaudeBinaryPin(
                sdk_version=t2c_launch.PINNED_SDK_VERSION,
                claude_version="2.1.257",
                tree_sha256=t2c_pin.compute_tree_digest(inst_dir),
                entrypoint_relpath="claude",
            )
            cfg_acct = base / f"cfg-{secrets.token_hex(8)}"
            cfg_acct.mkdir(mode=0o700)
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst_dir,
                binary_pin=pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=cfg_acct,
            )

            # _default_namespace_runner exercised with mocked Popen under empty & hostile os.environ (fixed uid/passwd bus env)
            import pwd as _pwd
            import re as _re
            from oc_claude import t2c_namespace as _t2c_ns
            real_uid = os.getuid()
            real_pw_home = _pwd.getpwuid(real_uid).pw_dir
            self.assertEqual(_t2c_ns._USER_RUNTIME_BASE, Path("/run/user"))
            rt_base = base / "rt-user"
            rt_base.mkdir(mode=0o700)
            rt_uid_dir = rt_base / str(real_uid)
            rt_uid_dir.mkdir(mode=0o700)
            expected_bus_env = {
                "PATH": "/usr/bin:/bin",
                "HOME": real_pw_home,
                "LANG": "C.UTF-8",
                "XDG_RUNTIME_DIR": str(rt_uid_dir),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={rt_uid_dir}/bus",
            }
            measured = t2c_launch.CLAUDE_WIRE_COUNT_VERSION
            runner_snapshot = replace(snap, binary_pin=replace(pin, claude_version=measured), observed_claude_version=measured)
            for idx, test_env in enumerate((
                {},
                {
                    "XDG_RUNTIME_DIR": "/tmp/evil-xdg",
                    "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/evil/bus",
                    "HOME": "/tmp/evil-home",
                    "UNRELATED_SECRET": "must_not_pass",
                },
            )):
                with patch.object(t2c_session_adapter, "_account_home", return_value=Path("/home/synthetic-user")), \
                     patch.object(_t2c_ns, "_USER_RUNTIME_BASE", rt_base), \
                     patch.object(_t2c_ns, "_verify_early_bwrap_binary", return_value=None), \
                     patch.dict(os.environ, test_env, clear=True), \
                     patch.object(t2c_session_adapter.subprocess, "Popen") as mock_popen:
                    sp = t2c_session_adapter._default_namespace_runner(
                        snapshot=runner_snapshot, entrypoint=exe,
                        holder_argv=(str(exe), "--output-format", "stream-json"),
                        holder_env={
                            "PATH": str(inst_dir), "LANG": "C.UTF-8", "CLAUDE_CODE_MAX_OUTPUT_TOKENS": "16384",
                            t2c_launch.HOLDER_CUSTOM_HEADERS_ENV: t2c_launch.HOLDER_CONNECTION_CLOSE_HEADER,
                        },
                        derived_cwd="/sandbox/app", private_root=base / f"priv-{idx}",
                    )
                    try:
                        self.assertIsNotNone(sp.namespace_plan)
                        self.assertIsNotNone(sp.on_turn_state)
                        self.assertIsNotNone(sp.consume_egress_refusal)
                        self.assertIsNotNone(sp.close_control)
                        mock_popen.assert_called_once()
                        # systemd-run --user gets fixed uid/passwd host-bus env regardless of os.environ
                        popen_env = mock_popen.call_args.kwargs.get("env")
                        self.assertEqual(popen_env, expected_bus_env)
                        self.assertNotIn("UNRELATED_SECRET", popen_env)
                        self.assertNotIn("CLAUDE_CONFIG_DIR", popen_env)
                        argv_list = list(sp.namespace_plan.argv)
                        setenv_pairs = {argv_list[i + 1]: argv_list[i + 2] for i, a in enumerate(argv_list) if a == "--setenv"}
                        self.assertEqual(setenv_pairs["CLAUDE_CONFIG_DIR"], "/run/oc-claude-cfg")
                        self.assertEqual(setenv_pairs["HOME"], "/run/oc-holder-scratch/home")
                        self.assertEqual(setenv_pairs["XDG_RUNTIME_DIR"], "/run/oc-holder-scratch/runtime")
                        self.assertEqual(setenv_pairs["TMPDIR"], "/tmp")
                        self.assertIn("/run/oc-claude-bin", setenv_pairs["PATH"].split(":"))
                        self.assertEqual(setenv_pairs["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], "16384")
                        self.assertNotIn(str(inst_dir), setenv_pairs["PATH"])
                        self.assertNotIn(str(cfg_acct), setenv_pairs["CLAUDE_CONFIG_DIR"])
                    finally:
                        if sp.close_control is not None:
                            sp.close_control()

            # Real oc-sandbox `env -i` line: child Python gets usable bus address for systemd-run stand-in (hermetic rt_base)
            repo_root = Path(__file__).resolve().parent.parent
            launcher_text = (repo_root / "oc-sandbox").read_text(encoding="utf-8")
            self.assertIsNotNone(
                _re.search(r'exec /usr/bin/env -i HOME="\$HOME" TERM="\$\{TERM:-xterm-256color\}" PATH=/usr/bin:/bin', launcher_text)
            )
            env_i_probe = subprocess.run(
                [
                    "/usr/bin/env", "-i",
                    f"HOME={real_pw_home}", "TERM=xterm-256color", "PATH=/usr/bin:/bin",
                    sys.executable, "-IB", "-c",
                    "\n".join((
                        "import json, pathlib, sys",
                        "from unittest.mock import patch",
                        "sys.path.insert(0, sys.argv[1])",
                        "from oc_claude import t2c_launch, t2c_namespace, t2c_pin, t2c_session_adapter",
                        "assert t2c_namespace._USER_RUNTIME_BASE == pathlib.Path('/run/user')",
                        "inst = pathlib.Path(sys.argv[2])",
                        "cfg = pathlib.Path(sys.argv[3])",
                        "priv = pathlib.Path(sys.argv[4])",
                        "rt_base = pathlib.Path(sys.argv[5])",
                        "version = t2c_launch.CLAUDE_WIRE_COUNT_VERSION",
                        "pin = t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, version, t2c_pin.compute_tree_digest(inst), 'claude')",
                        "snap = t2c_session_adapter.ClaudeProfileSnapshot('work', '0'*64, inst, pin, version, ('claude-sonnet-4-6',), cfg)",
                        "cap = {}",
                        "def _fake_popen(argv, **kw):",
                        "    cap['env'] = kw.get('env')",
                        "    return object()",
                        "with patch.object(t2c_namespace, '_USER_RUNTIME_BASE', rt_base), \\",
                        "     patch.object(t2c_namespace, '_verify_early_bwrap_binary', return_value=None), \\",
                        "     patch.object(t2c_session_adapter.subprocess, 'Popen', side_effect=_fake_popen):",
                        "    sp = t2c_session_adapter._default_namespace_runner(",
                        "        snapshot=snap, entrypoint=inst / 'claude',",
                        "        holder_argv=(str(inst / 'claude'), '--output-format', 'stream-json'),",
                        "        holder_env={'PATH': str(inst), 'LANG': 'C.UTF-8', 'CLAUDE_CODE_MAX_OUTPUT_TOKENS': '16384',",
                        "                    t2c_launch.HOLDER_CUSTOM_HEADERS_ENV: t2c_launch.HOLDER_CONNECTION_CLOSE_HEADER},",
                        "        derived_cwd='/sandbox', private_root=priv,",
                        "    )",
                        "    if sp.close_control is not None:",
                        "        sp.close_control()",
                        "print(json.dumps(cap['env']))",
                    )),
                    str(repo_root), str(inst_dir), str(cfg_acct), str(base / "priv-envi"), str(rt_base),
                ],
                capture_output=True, text=True, timeout=10.0, check=True,
            )
            self.assertEqual(json.loads(env_i_probe.stdout), expected_bus_env)

            from oc_claude import t2c_profiles as _t2c_prof
            (state_root / "profiles" / "work").mkdir(parents=True, mode=0o700, exist_ok=True)
            (state_root / "profiles").chmod(0o700)
            _t2c_prof.write_billing_attestation(
                state_root / "profiles" / "work",
                _t2c_prof.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox_root,
            )
            def _load():
                return {"work": snap}
            stub_runner = lambda **kw: None
            spec_work = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription", tools="on")
            def _stub_ver_probe(r, _p):
                return "2.1.257", t2c_pin.compute_tree_digest(r)
            ad = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root, home_dir=home_dir,
                mounted_homes=(sbox_root,),
                profile_loader=_load, runner_factory=stub_runner,
                version_probe_fn=_stub_ver_probe,
            )
            # Without a local offline runner_factory, live preflight reports NEEDS_VERIFY until an egress bridge is attached
            ad_no_bridge = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root, home_dir=home_dir,
                mounted_homes=(sbox_root,),
                profile_loader=_load,
                version_probe_fn=_stub_ver_probe,
            )
            self.assertFalse(ad.is_qualified("api_key", "sandbox"))
            self.assertTrue(ad.is_qualified("subscription", "sandbox"))
            self.assertEqual(
                ad.preflight_instance(ProviderInstanceSpec(kind="claude", label="work", enabled=False, auth_mode="subscription")).readiness,
                ReadinessState.UNQUALIFIED,
            )
            self.assertEqual(ad.active_label(), "work")
            self.assertEqual(ad.selection_state().state, SelectionState.SELECTED)
            self.assertEqual(len(ad.discover_instances()), 1)

            # Preflight edge states: disconnected, invalid snapshot, pin mismatch, competing creds, lock busy, READY
            self.assertEqual(
                ad.preflight_instance(ProviderInstanceSpec(kind="claude", label="other", enabled=True, auth_mode="subscription")).readiness,
                ReadinessState.DISCONNECTED,
            )
            bad_snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key="short", install_root=inst_dir,
                binary_pin=pin, observed_claude_version="2.1.257", models=(), config_dir=cfg_acct,
            )
            ad_bad = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root, home_dir=home_dir,
                profile_loader=lambda: {"work": bad_snap},
            )
            self.assertEqual(ad_bad.preflight_instance(spec_work).readiness, ReadinessState.NEEDS_VERIFY)

            mismatch_pin = t2c_pin.ClaudeBinaryPin(
                sdk_version=pin.sdk_version,
                claude_version="9.9.9",
                tree_sha256=pin.tree_sha256,
                entrypoint_relpath=pin.entrypoint_relpath,
            )
            mismatch_snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst_dir,
                binary_pin=mismatch_pin, observed_claude_version="9.9.9", models=("claude-sonnet-4-6",), config_dir=cfg_acct,
            )
            ad_mis = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root, home_dir=home_dir,
                profile_loader=lambda: {"work": mismatch_snap},
                version_probe_fn=_stub_ver_probe,
            )
            pf_mis = ad_mis.preflight_instance(spec_work)
            self.assertEqual(pf_mis.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("pin mismatch", pf_mis.route_policy)

            # regression: operator home with Claude login stays READY; mounted home with login is refused
            op_claude = home_dir / ".claude"
            op_claude.mkdir(mode=0o700)
            (op_claude / ".credentials.json").write_text("{}", encoding="ascii")
            (home_dir / ".claude.json").write_text("{}", encoding="ascii")
            self.assertEqual(ad.preflight_instance(spec_work).readiness, ReadinessState.READY)
            # With the egress bridge attached as default runner, preflight is READY
            pf_bridged = ad_no_bridge.preflight_instance(spec_work)
            self.assertEqual(pf_bridged.readiness, ReadinessState.READY)

            mounted_home = base / "mounted-home"
            (mounted_home / ".claude").mkdir(parents=True, mode=0o700)
            (mounted_home / ".claude" / ".credentials.json").write_text("{}", encoding="ascii")
            ad_mounted = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root,
                home_dir=home_dir, mounted_homes=(mounted_home,),
                profile_loader=_load, runner_factory=stub_runner,
                version_probe_fn=_stub_ver_probe,
            )
            pf_mounted = ad_mounted.preflight_instance(spec_work)
            self.assertEqual(pf_mounted.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("competing Claude credentials", pf_mounted.route_policy)

            clean_mounted = base / "clean-mounted-home"
            (clean_mounted / "a" / "b").mkdir(parents=True, mode=0o700)
            ad_clean_mounted = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root,
                home_dir=home_dir, mounted_homes=(clean_mounted,),
                profile_loader=_load, runner_factory=stub_runner,
                version_probe_fn=_stub_ver_probe,
            )
            self.assertEqual(ad_clean_mounted.preflight_instance(spec_work).readiness, ReadinessState.READY)
            (clean_mounted / "a" / ".claude").mkdir(mode=0o700)
            (clean_mounted / "a" / ".claude" / "settings.json").write_text('{"apiKeyHelper":"/bin/x"}', encoding="ascii")
            ad_clean_mounted.configure_launch_context(derived_cwd="/sandbox/a/b", claude_slot_count=1)
            pf_nested = ad_clean_mounted.preflight_instance(spec_work)
            self.assertEqual(pf_nested.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn("cwd_1:claude_settings_json", pf_nested.route_policy)

            with patch.object(OrdinaryHoldStore, "inspect_account", side_effect=OrdinaryHoldLockBusyError("busy", "busy")):
                self.assertEqual(ad.preflight_instance(spec_work).readiness, ReadinessState.NEEDS_VERIFY)

            pf_ready = ad.preflight_instance(spec_work)
            self.assertEqual(pf_ready.readiness, ReadinessState.READY)
            entry = ad.provider_config_entry(pf_ready, port=8401, worker_token="tok")
            self.assertEqual(set(entry), {"models"})
            with self.assertRaises(ProviderIntegrityError) as pce_err:
                ad.provider_config_entry(InstancePreflight(spec_work, ReadinessState.UNQUALIFIED), port=8401, worker_token="tok")
            self.assertEqual(pce_err.exception.code, "route_unqualified")

            # open_slot error paths: invalid snapshot, missing budget, held account
            with self.assertRaises(ProviderIntegrityError) as unq_slot:
                with ad.open_slot(InstancePreflight(spec_work, ReadinessState.UNQUALIFIED), slot_index=0, slot_root=base / "su", port=8401, worker_token="tok", acknowledged_exposure_digest=None, on_revoke=lambda _i: None):
                    pass
            self.assertEqual(unq_slot.exception.code, "route_unqualified")
            with self.assertRaises(ProviderIntegrityError):
                with ad.open_slot(InstancePreflight(spec_work, ReadinessState.DISCONNECTED), slot_index=0, slot_root=base / "s0", port=8401, worker_token="tok", acknowledged_exposure_digest=None, on_revoke=lambda _i: None):
                    pass
            with self.assertRaises(ProviderIntegrityError):
                with ad.open_slot(pf_ready, slot_index=0, slot_root=base / "s1", port=8401, worker_token="tok", acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=None):
                    pass
            with patch.object(OrdinaryHoldStore, "inspect_account", return_value=type("I", (), {"held": True, "reason": "overage_hold"})()):
                with self.assertRaises(ProviderIntegrityError):
                    with ad.open_slot(pf_ready, slot_index=0, slot_root=base / "s2", port=8401, worker_token="tok", acknowledged_exposure_digest=None, on_revoke=lambda _i: None, request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work")):
                        pass

            # open_discovery_slot + relay_args + broker handshake/error branches
            revoked_idx = []
            with ad.open_discovery_slot(
                pf_ready, slot_index=1, slot_root=base / "sdisc", port=8402, worker_token="tok-d",
                acknowledged_exposure_digest=None, on_revoke=revoked_idx.append,
            ) as h_d:
                spec_d = {
                    "pod": "oc", "instance": "default", "relay": "r", "relay_image": "a" * 64, "level": "s0:c1,c2",
                    **hardening_spec(),
                }
                rargs = h_d.build_relay_args(spec_d)
                self.assertIn("/source/t2c_relay.py", rargs)
                self.assertNotIn("/source/session_relay.py", rargs)
                self.assertIn(f"seccomp={spec_d['seccomp']}", rargs)
                self.assertIn("core=0", rargs)
                self.assertIn(f"oc.hardening={spec_d['hardening']}", rargs)
                self.assertEqual(h_d.route_state(), "pending")
                self.assertFalse(h_d.is_revoked())
                self.assertFalse(h_d.has_active_clients())

                # Exercise broker handshake failure modes over UDS
                def _raw_send(payload: bytes) -> bytes:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                        c.settimeout(2.0)
                        c.connect(str(h_d.job.provider_socket))
                        try:
                            c.sendall(payload)
                        except (BrokenPipeError, ConnectionResetError):
                            pass
                        return c.recv(4096)

                # Bad proof
                self.assertIn(b"invalid_relay_proof", _raw_send(b"X" * 50))
                prf = t2c_session_adapter.PROOF_PREFIX + h_d.job.relay_proof
                # Bad open frame length
                self.assertIn(b"invalid_open_frame_length", _raw_send(prf + struct.pack("!I", 0)))
                # Bad JSON
                self.assertIn(b"invalid_open_payload", _raw_send(prf + struct.pack("!I", 2) + b"{x"))
                # Wrong keys
                b_keys = b'{"a":1}'
                self.assertIn(b"invalid_open_payload", _raw_send(prf + struct.pack("!I", len(b_keys)) + b_keys))
                # Wrong worker_token
                b_tok = json.dumps({"worker_token": "wrong", "argv": [], "cwd": "/sandbox", "env": {}}).encode("ascii")
                self.assertIn(b"invalid_worker_token", _raw_send(prf + struct.pack("!I", len(b_tok)) + b_tok))
                # Good handshake but pin mismatch on broker (after route activation)
                h_d.activate_route()
                account = state_root / "profiles" / "work"
                h_d.broker._snapshot = replace(
                    mismatch_snap, install_root=copytree(inst_dir, account / "install"),
                    config_dir=copytree(cfg_acct, account / "cfg"),
                )
                b_good_env = json.dumps({
                    "worker_token": "tok-d",
                    "argv": ["shim", "--model=" + next(iter(h_d.broker._allowed_opaque))],
                    "cwd": "/sandbox",
                    "env": {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
                }).encode("ascii")
                self.assertIn(b"pin mismatch (claude_version_pin_mismatch)", _raw_send(prf + struct.pack("!I", len(b_good_env)) + b_good_env))
                h_d.broker._snapshot = snap
                # Spawn limiter busy
                h_d.broker._spawn_limiter = t2c_accounting.SpawnRateLimiter(max_live=0, max_waiters=0)
                self.assertIn(b"Claude spawn queue is full", _raw_send(prf + struct.pack("!I", len(b_good_env)) + b_good_env))
                # Empty EOF during handshake (covers EOFError handler cleanly)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c_eof:
                    c_eof.connect(str(h_d.job.provider_socket))
                # Route retired -> clean message
                h_d.broker._strikes.record_refusal(t2c_launch.T2cRefusal("bad1"))
                h_d.broker._strikes.record_refusal(t2c_launch.T2cRefusal("bad2"))
                self.assertIn(b"Claude route was retired", _raw_send(prf + struct.pack("!I", len(b_good_env)) + b_good_env))
                # Revoke triggers on_revoke once and drops subsequent connections
                h_d.broker.revoke("lease_ended")
                h_d.broker.revoke("lease_ended")
                self.assertEqual(revoked_idx, [1])
                self.assertEqual(_raw_send(b""), b"")
                # Cover deny_lease_release branch on open_slot exit
                h_d.deny_lease_release()

            # Broker start() exception releases live lock cleanly + existing socket unlinked + _accept_loop None
            dup_sock = base / "dup.sock"
            dup_sock.write_text("stale", encoding="ascii")
            brk_err = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=dup_sock, relay_proof=b"R" * 32, worker_token="t",
                allowed_opaque_models={"oc-claude-0123456789abcdef": "claude-sonnet-4-6"},
                projected_models=(), hold_store=hold_store,
                rolling_ledger=t2c_accounting.DurableRollingLedger(state_root / "rolling" / ak),
                request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
                tools_enabled=False,
            )
            brk_err._accept_loop()
            brk_err._release_live_lock(clean=True)
            brk_err.close()
            # Exercise close() shutting down active peer sockets + revoke() with on_revoke=None
            p_c1, p_c2 = socket.socketpair()
            brk_err._clients.add(p_c1)
            brk_err.close()
            p_c2.close()
            brk_err.revoke("lease_ended")
            dup_sock.write_text("stale", encoding="ascii")
            with patch.object(socket, "socket", side_effect=OSError("bind fail")):
                with self.assertRaises(OSError):
                    brk_err.start()
            self.assertIsNone(brk_err._live_lock)
            self.assertFalse(dup_sock.exists())
            # Trigger _accept_loop error & OSError on accept + _resolved_roots default home
            with account_home(base):
                default_roots = t2c_session_adapter.ClaudeT2cSessionAdapter()._resolved_roots()
            own = base.resolve()
            self.assertEqual(default_roots, (
                own, own / ".config" / "oc-sandbox", own / "opencode-sandbox",
                own / ".local" / "state" / "oc-sandbox" / "claude",
            ))
            brk_err._stopped.clear()
            with patch.object(t2c_session_adapter.selectors, "DefaultSelector") as mock_sel:
                mock_sel.return_value.__enter__.return_value.select.side_effect = OSError("closed")
                brk_err._server = type("S", (), {"fileno": lambda self: 0})()
                brk_err._accept_loop()
            brk_err._stopped.clear()
            with patch.object(t2c_session_adapter.selectors, "DefaultSelector") as mock_sel2:
                calls_sel = [0]
                def _sel_once(_t):
                    calls_sel[0] += 1
                    if calls_sel[0] == 1:
                        return [(None, None)]
                    brk_err._stopped.set()
                    return []
                mock_sel2.return_value.__enter__.return_value.select.side_effect = _sel_once
                brk_err._server = type("S2", (), {"accept": lambda self: (_ for _ in ()).throw(OSError())})()
                brk_err._accept_loop()

            # authorize_claude_egress_connection + prepare_claude_agent_mounts + scan_credentials=False + HELD preflight
            from tests.test_claude_t2c_multi_provider_e2e import _build_client_hello, _fake_runner_factory, _make_fake_claude_install
            from oc_providers.catalog import ResolvedLaunchPlan
            self.assertEqual(
                t2c_session_adapter.authorize_claude_egress_connection(
                    hostname="api.anthropic.com", port=443, resolved_ip="160.79.104.10",
                    client_hello=_build_client_hello("api.anthropic.com"),
                ),
                ("api.anthropic.com", "160.79.104.10"),
            )
            with self.assertRaises(ProviderIntegrityError) as eh:
                t2c_session_adapter.authorize_claude_egress_connection(
                    hostname="claude.ai", port=443, resolved_ip="160.79.104.10",
                    client_hello=_build_client_hello("claude.ai"),
                )
            self.assertEqual(eh.exception.code, "claude_egress_host_refused")
            with self.assertRaises(ProviderIntegrityError) as ei:
                t2c_session_adapter.authorize_claude_egress_connection(
                    hostname="api.anthropic.com", port=443, resolved_ip="127.0.0.1",
                    client_hello=_build_client_hello("api.anthropic.com"),
                )
            self.assertEqual(ei.exception.code, "claude_egress_refused")

            oa_pf = InstancePreflight(ProviderInstanceSpec(kind="openai", label="o", enabled=True, auth_mode="subscription"), ReadinessState.READY, ("gpt-5.4",))
            cl_pf1 = InstancePreflight(ProviderInstanceSpec(kind="claude", label="p", enabled=True, auth_mode="subscription"), ReadinessState.READY, ("claude-sonnet-4-6",))
            cl_pf2 = InstancePreflight(spec_work, ReadinessState.READY, ("claude-sonnet-4-6",))
            mplan = ResolvedLaunchPlan((oa_pf, cl_pf1, cl_pf2), (), {}, "claude--work", "claude-sonnet-4-6", "full", "default")
            t2c_session_adapter.prepare_claude_agent_mounts(
                base / "stage_mounts", plan=mplan,
                slot_ports={"openai--o": 8401, "claude--p": 8402, "claude--work": 8403},
                slot_tokens={"openai--o": "t0", "claude--p": "t1", "claude--work": "t2"},
            )
            mplan2 = ResolvedLaunchPlan((oa_pf, cl_pf1, cl_pf2), (), {}, "claude--p", "claude-sonnet-4-6", "full", "default")
            t2c_session_adapter.prepare_claude_agent_mounts(
                base / "stage_mounts2", plan=mplan2,
                slot_ports={"openai--o": 8401, "claude--p": 8402, "claude--work": 8403},
                slot_tokens={"openai--o": "t0", "claude--p": "t1", "claude--work": "t2"},
            )
            bad_mount_fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                with patch.object(t2c_session_adapter.os, "geteuid", return_value=os.geteuid() + 1):
                    with self.assertRaisesRegex(ValueError, "unsafe Claude mount directory owner"):
                        t2c_session_adapter._open_private_dir_fd(bad_mount_fd, "stage_mounts2", mode=0o700)
            finally:
                os.close(bad_mount_fd)

            ad_noscan = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root, home_dir=home_dir,
                profile_loader=lambda: {"work": snap}, runner_factory=stub_runner, scan_credentials=False,
                version_probe_fn=_stub_ver_probe,
            )
            with patch.object(OrdinaryHoldStore, "inspect_account", return_value=type("I", (), {"held": True, "reason": "overage_hold", "digest": "d" * 64, "recoverable": True})()):
                self.assertEqual(ad_noscan.preflight_instance(spec_work).readiness, ReadinessState.HELD)
            self.assertEqual(ad_noscan.preflight_instance(spec_work).readiness, ReadinessState.READY)

            # Live fake-claude full roundtrip via open_slot + 2-strike route retirement triggering broker.revoke()
            fake_dir, fake_pin = _make_fake_claude_install(account)
            snap_live = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=fake_dir,
                binary_pin=fake_pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=copytree(cfg_acct, account / cfg_acct.name),
            )
            (sbox_root / "app").mkdir(parents=True, mode=0o700, exist_ok=True)
            ad_live = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root, home_dir=home_dir,
                mounted_homes=(sbox_root,),
                profile_loader=lambda: {"work": snap_live}, runner_factory=_fake_runner_factory,
                version_probe_fn=_stub_ver_probe,
            )
            ad_live.configure_launch_context(derived_cwd="/sandbox/app", claude_slot_count=2)
            pf_live = ad_live.preflight_instance(spec_work)
            tok_live = "tok-live"
            oid_live = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6")
            live_revoked = []
            with ad_live.open_slot(
                pf_live, slot_index=0, slot_root=base / "slive", port=8401, worker_token=tok_live,
                acknowledged_exposure_digest=None, on_revoke=live_revoked.append,
                request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
            ) as h_live:
                h_live.activate_route()
                def _uds_session(send_lines: list[dict], *, auto_tool: bool = True) -> list[dict]:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                        c.settimeout(3.0)
                        c.connect(str(h_live.job.provider_socket))
                        op = json.dumps({
                            "worker_token": tok_live,
                            "argv": ["shim", f"--model={oid_live}"],
                            "cwd": "/sandbox/app",
                            "env": {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
                        }).encode("ascii")
                        c.sendall(t2c_session_adapter.PROOF_PREFIX + h_live.job.relay_proof + struct.pack("!I", len(op)) + op)
                        def _put(obj: dict) -> None:
                            raw = (json.dumps(obj, separators=(",", ":")) + "\n").encode("ascii")
                            c.sendall(struct.pack("!I", len(raw)) + raw)
                        for obj in send_lines:
                            _put(obj)
                        got = []
                        while True:
                            try:
                                hdr = c.recv(4)
                                if not hdr:
                                    break
                                fl = struct.unpack("!I", hdr)[0]
                                buf = b""
                                while len(buf) < fl:
                                    buf += c.recv(fl - len(buf))
                                fr = json.loads(buf)
                                got.append(fr)
                                if auto_tool and fr.get("type") == "control_request":
                                    meth = fr["request"]["message"]["method"]
                                    rid = fr["request_id"]
                                    if meth == "tools/list":
                                        _put({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "read", "description": "R", "inputSchema": {"type": "object"}}]}}}}})
                                    elif meth == "tools/call":
                                        _put({"type": "control_response", "response": {"subtype": "success", "request_id": rid, "response": {"mcp_response": {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}}}}})
                                elif (
                                    auto_tool
                                    and fr.get("type") == "control_response"
                                    and isinstance(fr.get("response"), dict)
                                    and fr["response"].get("request_id") == "init1"
                                ):
                                    _put({"type": "user", "uuid": "22222222-2222-4222-8222-222222222222", "parent_tool_use_id": None, "client_composed": True, "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]}})
                                elif fr.get("type") in ("result", "holder_error"):
                                    break
                            except OSError:
                                break
                        return got

                init_msg = {
                    "type": "control_request", "request_id": "init1",
                    "request": {
                        "subtype": "initialize", "appendSystemPrompt": "rules", "systemPromptSnapshot": False, "skills": [],
                        "sdkMcpServers": ["opencode"],
                        "sdkMcpServerManifests": {"opencode": {
                            "initializeResult": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "opencode", "version": "1.0.0"}},
                            "toolsListResult": {"tools": [{"name": "read", "description": "R", "inputSchema": {"type": "object"}}]},
                        }},
                        "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                    },
                }
                ok_frames = _uds_session([init_msg])
                self.assertTrue(any(f.get("type") == "result" and not f.get("is_error") for f in ok_frames))
                # Trigger 2 sandbox strikes (also with non-hex config_dir path to cover regex False branch) -> calls broker.revoke()!
                plain_cfg = account / "plain_cfg"
                plain_cfg.mkdir(mode=0o700)
                h_live.broker._snapshot = t2c_session_adapter.ClaudeProfileSnapshot(
                    label="work", account_hold_key=ak, install_root=fake_dir,
                    binary_pin=fake_pin, observed_claude_version="2.1.257",
                    models=("claude-sonnet-4-6",), config_dir=plain_cfg,
                )
                _uds_session([{"type": "bogus_frame"}], auto_tool=False)
                _uds_session([{"type": "bogus_frame"}], auto_tool=False)
                deadline_rev = time.monotonic() + 2.0
                while not live_revoked and time.monotonic() < deadline_rev:
                    time.sleep(0.01)
                self.assertEqual(live_revoked, [0])

    def test_c5_r2_accounting_multi_step_concurrent_pause_and_close_regressions(self):
        import json
        import secrets
        import socket
        import struct
        import tempfile
        import threading
        import time
        from oc_claude import t2c_accounting, t2c_holder, t2c_launch, t2c_protocol, t2c_session_adapter, t2c_shim
        from oc_providers.contracts import ProviderIntegrityError
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_keyed_account_key

        # 1. t2c_shim truncated trailing relay frame at EOF returns non-zero (1)
        s_a, s_b = socket.socketpair()
        s_b.settimeout(5.0)
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        os.close(in_w)
        s_b.sendall(struct.pack("!I", 10) + b"trunc")
        s_b.close()
        rc_trunc = t2c_shim._pump_shim_loop(s_a, stdin_fd=in_r, stdout_fd=out_w, select_fn=select.select, poll_timeout_s=0.05)
        s_a.close()
        os.close(in_r)
        os.close(out_r)
        os.close(out_w)
        self.assertEqual(rc_trunc, 1)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "sbox"
            sbox.mkdir(mode=0o700)
            holds = base / "holds"
            holds.mkdir(mode=0o700)
            store = OrdinaryHoldStore(holds, "claude", require_scope_key=True, sandbox_root=sbox)
            skey = store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"acct-multi-step")

            def _make_acct(tag: str, *, max_dispatch: int = 100, max_job: int = 1000, shared=None):
                coord = LaunchBudgetCoordinator()
                bud = coord.budget_for(f"claude--{tag}", f"claude/{tag}")
                bud.bind_account_key(ak)
                led = t2c_accounting.DurableRollingLedger(base / f"led-{tag}")
                lock = store.acquire_live_slot(ak)
                acct = t2c_accounting.ClaudeCallAccountant(
                    label=tag, account_key=ak, launch_id=secrets.token_hex(16), slot_live_id=lock.slot_live_id,
                    budget=bud, hold_store=store, rolling_ledger=led,
                    max_calls_per_dispatch=max_dispatch, max_calls_per_job=max_job,
                    job_call_counter=shared,
                )
                return acct, bud, led, lock

            # 2. Four calls can have a cumulative total above the 1,000,000-token per-call window.
            acct1, bud1, led1, lock1 = _make_acct("cum1m")
            try:
                self.assertEqual(acct1.settle_mid_step(usage_pair=None), "no_active_call")
                self.assertEqual(acct1.settle_turn_result(usage_pair=(10, 10), upstream_completed=True), "no_active_call")
                acct1.reset_dispatch_count()
                for step_in, step_out in ((300_000, 100), (310_000, 100), (325_000, 100)):
                    acct1.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                    self.assertEqual(acct1.settle_mid_step(usage_pair=(step_in, step_out)), "ok")
                acct1.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000, is_mid_dispatch=True)
                self.assertEqual(
                    acct1.settle_turn_result(
                        usage_pair=(1_285_000, 300), last_step_usage=(350_000, 0), upstream_completed=True,
                    ),
                    "ok",
                )
                self.assertFalse(store.inspect_account(ak).held)
                self.assertEqual(bud1._usage_used, 1_285_300)
                self.assertEqual(led1.check_headroom(0), (1_285_300, 1_285_300))
            finally:
                store.release_live_slot_clean(lock1)

            # 3. Last-call-only result.usage (both with last_step_usage and direct smaller-than-settled call)
            acct2, bud2, led2, lock2 = _make_acct("lastonly")
            try:
                acct2.reset_dispatch_count()
                acct2.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(acct2.settle_mid_step(usage_pair=(80, 20)), "ok")
                acct2.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000, is_mid_dispatch=True)
                self.assertEqual(
                    acct2.settle_turn_result(
                        usage_pair=(120, 30), last_step_usage=(120, 30), upstream_completed=True,
                    ),
                    "ok",
                )
                self.assertEqual(bud2._usage_used, 250)
                self.assertEqual(led2.check_headroom(0), (250, 250))

                # Direct call with smaller-than-settled last-call-only result (clamped >= 0, no negative, no hold)
                acct2.reset_dispatch_count()
                acct2.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(acct2.settle_mid_step(usage_pair=(80, 20)), "ok")
                acct2.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000, is_mid_dispatch=True)
                self.assertEqual(acct2.settle_turn_result(usage_pair=(60, 15), upstream_completed=True), "ok")
                self.assertEqual(bud2._usage_used, 350)
            finally:
                store.release_live_slot_clean(lock2)

            # 4. Placeholder output on earlier steps -> final cumulative output > 32,768 (45k across 3 steps) -> NO hold + exact correction!
            acct3, bud3, led3, lock3 = _make_acct("placeholder")
            try:
                with self.assertRaises(ProviderIntegrityError):
                    bud3.record_settled_output_correction(-1)
                bud3.record_settled_output_correction(0)
                acct3.reset_dispatch_count()
                acct3.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(acct3.settle_mid_step(usage_pair=(60_000, 1)), "ok")
                acct3.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000, is_mid_dispatch=True)
                self.assertEqual(acct3.settle_mid_step(usage_pair=(62_000, 1)), "ok")
                acct3.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000, is_mid_dispatch=True)
                self.assertEqual(
                    acct3.settle_turn_result(
                        usage_pair=(185_000, 45_000), last_step_usage=(63_000, 1), upstream_completed=True,
                    ),
                    "ok",
                )
                self.assertFalse(store.inspect_account(ak).held)
                self.assertEqual(bud3._usage_used, 230_000)
                self.assertEqual(led3.check_headroom(0), (230_000, 230_000))
            finally:
                store.release_live_slot_clean(lock3)

            # 5. Genuine excess over sum of claims -> overage_hold!
            acct4, _bud4, _led4, lock4 = _make_acct("excess")
            try:
                acct4.reset_dispatch_count()
                acct4.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(acct4.settle_mid_step(usage_pair=(60_000, 100)), "ok")
                acct4.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000, is_mid_dispatch=True)
                self.assertEqual(
                    acct4.settle_turn_result(
                        usage_pair=(1_350_000, 200), last_step_usage=(1_290_000, 100), upstream_completed=True,
                    ),
                    "overage_hold",
                )
                self.assertTrue(store.inspect_account(ak).held)
                self.assertEqual(store.inspect_account(ak).reason, "overage_hold")
            finally:
                store.release_live_slot_clean(lock4)
                t2c_accounting.recover_hold_for_label(store, account_key=ak, label="excess")

            # 6. Esc in the middle (missing usage + upstream_completed=False -> uncertain_charged / ambiguous_send_hold)
            acct5, _bud5, _led5, lock5 = _make_acct("esc")
            try:
                acct5.reset_dispatch_count()
                acct5.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(acct5.settle_mid_step(usage_pair=(80, 20)), "ok")
                acct5.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000, is_mid_dispatch=True)
                self.assertEqual(acct5.settle_turn_result(usage_pair=None, upstream_completed=False), "uncertain_charged")
                self.assertEqual(store.inspect_account(ak).reason, "ambiguous_send_hold")
            finally:
                store.release_live_slot_clean(lock5)
                t2c_accounting.recover_hold_for_label(store, account_key=ak, label="esc")

            # 7. SharedJobCallCounter + concurrent live spawns + invalid context_window release + reset_dispatch_count across turns
            shared_ctr = t2c_accounting.SharedJobCallCounter(max_calls_per_job=3)
            shared_ctr.release_slot()  # zero floor no-op
            coord_c = LaunchBudgetCoordinator()
            bud_c = coord_c.budget_for("claude--conc", "claude/conc")
            bud_c.bind_account_key(ak)
            led_c = t2c_accounting.DurableRollingLedger(base / "led-conc")
            lock_c = store.acquire_live_slot(ak)
            try:
                ac_a = t2c_accounting.ClaudeCallAccountant(
                    label="conc", account_key=ak, launch_id=secrets.token_hex(16), slot_live_id=lock_c.slot_live_id,
                    budget=bud_c, hold_store=store, rolling_ledger=led_c,
                    max_calls_per_dispatch=2, job_call_counter=shared_ctr,
                )
                ac_b = t2c_accounting.ClaudeCallAccountant(
                    label="conc", account_key=ak, launch_id=secrets.token_hex(16), slot_live_id=lock_c.slot_live_id,
                    budget=bud_c, hold_store=store, rolling_ledger=led_c,
                    max_calls_per_dispatch=2, job_call_counter=shared_ctr,
                )
                # Invalid context_window releases job counter slot cleanly
                with self.assertRaises(t2c_launch.T2cRefusal):
                    ac_a.claim_next_call(model="claude-sonnet-4-6", context_window=0)
                # Two concurrent active claims succeed without nested_active_call_claim!
                ac_a.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                ac_b.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(ac_a.settle_turn_result(usage_pair=(10, 5), upstream_completed=True), "ok")
                self.assertEqual(ac_b.settle_turn_result(usage_pair=(20, 5), upstream_completed=True), "ok")
                # reset_dispatch_count allows next turn cleanly, until job cap (3) is reached
                ac_a.reset_dispatch_count()
                ac_a.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(ac_a.settle_turn_result(usage_pair=(10, 5), upstream_completed=True), "ok")
                ac_a.reset_dispatch_count()
                with self.assertRaises(t2c_launch.T2cRefusal) as cap_err:
                    ac_a.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(cap_err.exception.code, "call_cap_reached")
            finally:
                store.release_live_slot_clean(lock_c)

            # 8. Holder step usage: message_start + message_delta real output + repeated assistant with same message.id + active_real_model
            cfg_h = t2c_holder.HolderConfig(
                holder_session_id="11111111-1111-4111-8111-111111111111",
                session_alias="22222222-2222-4222-8222-222222222222",
                initial_opaque_model="oc-claude-0000000000000001",
                initial_real_model="claude-sonnet-4-6",
                allowed_opaque_models={
                    "oc-claude-0000000000000001": "claude-sonnet-4-6",
                    "oc-claude-0000000000000002": "claude-opus-4-6",
                },
                projected_models=({"value": "oc-claude-0000000000000001", "displayName": "Sonnet", "description": "Sonnet"},),
                pinned_claude_version="2.1.257",
                derived_cwd="/sandbox/app",
                tools_enabled=False,
                exit_after_normal_result=False,
            )
            h = t2c_holder.ClaudeT2cHolder(cfg_h)
            self.assertEqual(h.active_real_model, "claude-sonnet-4-6")
            h._record_stream_event_usage({"type": "ping"})
            h._record_stream_event_usage({"type": "message_start", "message": {"role": "assistant", "id": "m1"}})
            h._record_stream_event_usage({"type": "message_start", "message": {"role": "assistant", "id": "m1", "usage": {"input_tokens": 500, "output_tokens": 1}}})
            h._record_stream_event_usage({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 77}})
            h._record_stream_event_usage({"type": "message_delta", "delta": {"stop_reason": "end_turn"}})
            # First assistant with same id preserves message_delta output (77 > placeholder 1)
            h._record_assistant_usage({"type": "assistant", "message": {"id": "m1", "usage": {"input_tokens": 500, "output_tokens": 1}}})
            self.assertEqual(h._last_step_usage, (500, 77))
            # Repeated assistant frame with same id does NOT clobber or double count
            h._record_assistant_usage({"type": "assistant", "message": {"id": "m1", "usage": {"input_tokens": 500, "output_tokens": 1}}})
            self.assertEqual(h.consume_step_usage(), (500, 77))
            # Repeated id when _last_step_usage is None is safely ignored
            h._record_assistant_usage({"type": "assistant", "message": {"id": "m1", "usage": {"input_tokens": 500, "output_tokens": 1}}})
            self.assertIsNone(h._last_step_usage)
            # Assistant with no usage is ignored; assistant with new id without message_start sets usage
            h._record_assistant_usage({"type": "assistant", "message": {"id": "m2"}})
            self.assertIsNone(h._last_step_usage)
            h._record_assistant_usage({"type": "assistant", "message": {"id": "m2", "usage": {"input_tokens": 300, "output_tokens": 40}}})
            self.assertEqual(h.consume_step_usage(), (300, 40))

            # 9. regression: sandbox reader pausing >5s (below holder stall) loses ZERO frames on _pump_pipe_to_uds
            s_p1, s_p2 = socket.socketpair()
            s_p1.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            s_p2.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            pr, pw = os.pipe()
            pstop = threading.Event()
            t_pump = threading.Thread(target=t2c_session_adapter._pump_pipe_to_uds, args=(pr, s_p1), kwargs={"stop_event": pstop}, daemon=True)
            t_pump.start()
            payload_line = (b"A" * 32_768) + b"\n"
            def _writer():
                for _ in range(16):
                    os.write(pw, payload_line)
                os.close(pw)
            tw = threading.Thread(target=_writer, daemon=True)
            tw.start()
            # Pause reader > 5.0s (5.2s) -> previously failed at 5.0s sendall timeout!
            time.sleep(5.2)
            received = bytearray()
            s_p2.settimeout(5.0)
            while len(received) < 16 * (4 + len(payload_line)):
                chunk = s_p2.recv(65_536)
                if not chunk:
                    break
                received.extend(chunk)
            tw.join(timeout=5.0)
            t_pump.join(timeout=5.0)
            s_p2.close()
            self.assertEqual(len(received), 16 * (4 + len(payload_line)))

            # 10. regression: broker.close() does NOT release live lock as clean when a worker thread is still alive
            gate_hang = threading.Event()
            t_hang = threading.Thread(target=gate_hang.wait, args=(5.0,), daemon=True)
            t_hang.start()
            try:
                inst_d = base / "inst_c"
                inst_d.mkdir(mode=0o700)
                ex_c = inst_d / "claude"
                ex_c.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
                ex_c.chmod(0o700)
                from oc_claude import t2c_pin
                snap_c = t2c_session_adapter.ClaudeProfileSnapshot(
                    label="hang", account_hold_key=ak, install_root=inst_d,
                    binary_pin=t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", t2c_pin.compute_tree_digest(inst_d), "claude"),
                    observed_claude_version="2.1.257", models=("claude-sonnet-4-6",), config_dir=base / "plain-nonhex-cfg",
                )
                brk_hang = t2c_session_adapter.ClaudeT2cBroker(
                    snapshot=snap_c, socket_path=base / "hang.sock", relay_proof=b"p" * 32,
                    worker_token="t", allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                    projected_models=(), hold_store=store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-h"),
                    request_budget=LaunchBudgetCoordinator().budget_for("claude--hang", "claude/hang"),
                    tools_enabled=False, options=t2c_session_adapter.ClaudeBrokerOptions(close_join_timeout_s=0.15),
                )
                brk_hang.start()
                slot_id_hang = brk_hang._live_lock.slot_live_id
                brk_hang._threads.append(t_hang)
                brk_hang.close()
                # Live lock file was NOT unlinked as clean!
                lock_file = holds / "ordinary-holds" / ak / f"live-{slot_id_hang}.lock"
                self.assertTrue(lock_file.exists())
                lock_file.unlink()
            finally:
                gate_hang.set()
                t_hang.join(timeout=2.0)

    def test_c5_r2_p1_1_token_tripwire_guardrails_and_prespawn_gate(self):
        import json
        import secrets
        import socket
        import struct
        import tempfile
        from oc_claude import t2c_accounting, t2c_egress, t2c_holder, t2c_launch, t2c_pin, t2c_session_adapter
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_keyed_account_key

        # Guardrails 1-4 unit proofs on TokenShapeTripwire directly
        real_canary = "sk-ant-oat01-REALHOLDERCANARY01234567"
        ws_example = "sk-ant-api03-WORKSPACEEX0123456789"
        tw = t2c_egress.TokenShapeTripwire(canaries=(real_canary,))
        # Sandbox sending real canary MUST NOT whitelist it (Guardrail #1)
        tw.record_sandbox_tree({"content": [{"text": f"Bearer {real_canary} and Bearer {ws_example}"}], "extra": (1, [ws_example])})
        with self.assertRaises(t2c_launch.T2cRefusal) as rc:
            tw.check_text(real_canary, message_type="assistant", field="text")
        self.assertEqual(rc.exception.code, "session_canary_leaked")
        # Exact workspace example (with or without Bearer prefix) -> sandbox_echoed_token_shape (Guardrail #3)
        with self.assertRaises(t2c_launch.T2cRefusal) as we:
            tw.check_text(f"Quoted: {ws_example}", message_type="assistant", field="text")
        self.assertEqual(we.exception.code, "sandbox_echoed_token_shape")
        # Mixed frame (workspace example in field 1 + unknown token in field 2) -> Rule #1 wins (Guardrail #2)
        with self.assertRaises(t2c_launch.T2cRefusal) as mx:
            tw.check_tree({"a": ws_example, "b": "sk-ant-api03-UNKNOWNLEAK9876543210"}, message_type="assistant", field="frame")
        self.assertEqual(mx.exception.code, "credential_shape_leaked")
        # Same-string mixed tokens -> Rule #1 wins
        with self.assertRaises(t2c_launch.T2cRefusal) as mx2:
            tw.check_text(f"{ws_example} and sk-ant-api03-SECONDUNKNOWN99999", message_type="assistant", field="text")
        self.assertEqual(mx2.exception.code, "credential_shape_leaked")
        # Multiple echoed strings in check_tree -> raises sandbox_echoed_token_shape after full scan
        with self.assertRaises(t2c_launch.T2cRefusal) as mx_echo:
            tw.check_tree([ws_example, f"Bearer {ws_example}"], message_type="assistant", field="frame")
        self.assertEqual(mx_echo.exception.code, "sandbox_echoed_token_shape")
        # Cap enforcement (Guardrail #4): once 256 digests recorded, excess tokens fail closed to Rule #1
        tw_cap = t2c_egress.TokenShapeTripwire()
        for i in range(t2c_egress.MAX_SANDBOX_ECHO_DIGESTS + 5):
            tw_cap.record_sandbox_text(f"sk-ant-api03-CAPTEST{i:012d}")
        self.assertEqual(len(tw_cap._sandbox_echo_digests), t2c_egress.MAX_SANDBOX_ECHO_DIGESTS)
        # Adding two tokens in one call when at 255 hits inner cap break too
        tw_cap2 = t2c_egress.TokenShapeTripwire()
        for i in range(t2c_egress.MAX_SANDBOX_ECHO_DIGESTS - 1):
            tw_cap2.record_sandbox_text(f"sk-ant-api03-INNER{i:012d}")
        tw_cap2.record_sandbox_text("sk-ant-api03-LASTOK0000000001 sk-ant-api03-OVERCAP000000002")
        with self.assertRaises(t2c_launch.T2cRefusal) as cap_fail:
            tw_cap2.check_text("sk-ant-api03-OVERCAP000000002", message_type="assistant", field="text")
        self.assertEqual(cap_fail.exception.code, "credential_shape_leaked")

        # Holder-level proofs for credential-leak detection scenarios (split deltas, escaped JSON, idle/pre-turn, tool results, workspace echo, mixed, rejected)
        def _make_holder(leaks_out: list, settled_out: list, *, canaries=()):
            cfg_h = t2c_holder.HolderConfig(
                holder_session_id="11111111-1111-4111-8111-111111111111",
                session_alias="22222222-2222-4222-8222-222222222222",
                initial_opaque_model="oc-claude-0000000000000001",
                initial_real_model="claude-sonnet-4-6",
                allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=({"value": "oc-claude-0000000000000001", "displayName": "Sonnet", "description": "Sonnet"},),
                pinned_claude_version="2.1.257",
                derived_cwd="/sandbox/app",
                tools_enabled=False,
                exit_after_normal_result=False,
            )
            h = t2c_holder.ClaudeT2cHolder(
                cfg_h,
                on_turn_settle=lambda f, ok: settled_out.append((f, ok)),
                on_credential_leak=leaks_out.append,
                token_canaries=canaries,
            )
            h._init_done = True
            h._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            return h

        # Split stream_event text deltas ("sk-ant-api03-" + "LEAKEDSECRET99999") -> caught, 0 leaked bytes, hold + retired
        leaks_a, settled_a, sb_a = [], [], []
        h_a = _make_holder(leaks_a, settled_a)
        h_a._turn_claim_open = True
        chunk1 = json.dumps({
            "type": "stream_event", "session_id": "11111111-1111-4111-8111-111111111111",
            "event": {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": "sk-ant-"}},
        }).encode("ascii") + b"\n"
        chunk1b = json.dumps({
            "type": "stream_event", "session_id": "11111111-1111-4111-8111-111111111111",
            "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "api03-"}},
        }).encode("ascii") + b"\n"
        chunk2 = json.dumps({
            "type": "stream_event", "session_id": "11111111-1111-4111-8111-111111111111",
            "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "LEAKEDSECRET99999"}},
        }).encode("ascii") + b"\n"
        h_a.process_child_line(chunk1, write_child=lambda _: None, write_sandbox=sb_a.append)
        h_a.process_child_line(chunk1b, write_child=lambda _: None, write_sandbox=sb_a.append)
        with self.assertRaises(t2c_launch.T2cRefusal) as ref_a:
            h_a.process_child_line(chunk2, write_child=lambda _: None, write_sandbox=sb_a.append)
        self.assertEqual(ref_a.exception.code, "credential_shape_leaked")
        self.assertFalse(any(b"LEAKEDSECRET99999" in line for line in sb_a))
        out_a = h_a.handle_refusal(ref_a.exception, kill_child=lambda: None, write_sandbox=sb_a.append)
        self.assertTrue(out_a.route_retired)
        self.assertEqual(len(leaks_a), 1)

        # Decoded metadata is checked before projection, even when native call telemetry is valid.
        leaks_b, settled_b, sb_b = [], [], []
        h_b = _make_holder(leaks_b, settled_b)
        h_b._turn_claim_open = True
        raw_esc = (
            b'{"type":"assistant","session_id":"11111111-1111-4111-8111-111111111111",'
            b'"extra":"\\u0073k-ant-api03-ESCAPEDSECRET9999","message":{"id":"msg_decoded_scan",'
            b'"role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"fixture answer"}],'
            b'"usage":{"input_tokens":1,"output_tokens":1}}}\n'
        )
        with self.assertRaises(t2c_launch.T2cRefusal) as ref_b:
            h_b.process_child_line(raw_esc, write_child=lambda _: None, write_sandbox=sb_b.append)
        self.assertEqual(ref_b.exception.code, "credential_shape_leaked")
        self.assertEqual(sb_b, [])
        out_b = h_b.handle_refusal(ref_b.exception, kill_child=lambda: None, write_sandbox=sb_b.append)
        self.assertTrue(out_b.route_retired)
        self.assertEqual(len(leaks_b), 1)

        # Pre-turn / idle leak in system/init (_turn_claim_open=False) -> still invokes on_credential_leak + route_retired=True
        leaks_pre, settled_pre, sb_pre = [], [], []
        h_pre = _make_holder(leaks_pre, settled_pre)
        self.assertFalse(h_pre._turn_claim_open)
        init_leak = json.dumps({"type": "system", "subtype": "init", "extra": "sk-ant-oat01-PRETURNLEAK012345678"}).encode("ascii") + b"\n"
        with self.assertRaises(t2c_launch.T2cRefusal) as ref_pre:
            h_pre.process_child_line(init_leak, write_child=lambda _: None, write_sandbox=sb_pre.append)
        out_pre = h_pre.handle_refusal(ref_pre.exception, kill_child=lambda: None, write_sandbox=sb_pre.append)
        self.assertTrue(out_pre.route_retired)
        self.assertEqual(len(leaks_pre), 1)

        # Guardrail #6: Workspace example sent in ACCEPTED user frame -> echoed (whole, escaped, split) -> killed, 0 leaked bytes, route_retired=True, NO durable hold!
        for mode in ("whole", "escaped", "split"):
            leaks_w, settled_w, sb_w = [], [], []
            h_w = _make_holder(leaks_w, settled_w)
            ws_tok = "sk-ant-api03-EXAMPLE01"
            user_ok = json.dumps({
                "type": "user", "uuid": "33333333-3333-4333-8333-333333333333",
                "parent_tool_use_id": None, "client_composed": True,
                "message": {"role": "user", "content": [{"type": "text", "text": f"explain {ws_tok}"}]},
            }).encode("ascii") + b"\n"
            h_w.process_sandbox_line(user_ok, write_child=lambda _: None, write_sandbox=sb_w.append)
            if mode == "whole":
                line_echo = json.dumps({"type": "assistant", "session_id": "11111111-1111-4111-8111-111111111111", "message": {"id": "msg_workspace_echo", "role": "assistant", "model": "claude-sonnet-4-6", "content": [{"type": "text", "text": ws_tok}]}}).encode("ascii") + b"\n"
                with self.assertRaises(t2c_launch.T2cRefusal) as rw:
                    h_w.process_child_line(line_echo, write_child=lambda _: None, write_sandbox=sb_w.append)
            elif mode == "escaped":
                line_echo = b'{"type":"assistant","session_id":"11111111-1111-4111-8111-111111111111","message":{"id":"msg_workspace_echo","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"\\u0073k-ant-api03-EXAMPLE01"}]}}\n'
                with self.assertRaises(t2c_launch.T2cRefusal) as rw:
                    h_w.process_child_line(line_echo, write_child=lambda _: None, write_sandbox=sb_w.append)
            else:
                c1 = json.dumps({"type": "stream_event", "session_id": "11111111-1111-4111-8111-111111111111", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "sk-ant-api03-EXA"}}}).encode("ascii") + b"\n"
                c2 = json.dumps({"type": "stream_event", "session_id": "11111111-1111-4111-8111-111111111111", "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "MPLE01 done"}}}).encode("ascii") + b"\n"
                h_w.process_child_line(c1, write_child=lambda _: None, write_sandbox=sb_w.append)
                with self.assertRaises(t2c_launch.T2cRefusal) as rw:
                    h_w.process_child_line(c2, write_child=lambda _: None, write_sandbox=sb_w.append)
            self.assertEqual(rw.exception.code, "sandbox_echoed_token_shape")
            read_fd, write_fd = os.pipe()
            io = t2c_holder._LoopIO(-1, -1, -1, read_fd, -1, 1.0, 1.0)
            try:
                out_w = h_w.handle_refusal(
                    rw.exception, kill_child=lambda: os.close(write_fd), write_sandbox=sb_w.append,
                    settle_policy_stop=lambda: h_w._settle_stopped_policy_claim(io, reaped=True),
                )
            finally:
                os.close(read_fd)
            self.assertEqual(out_w.exit_reason, "sandbox_echoed_token_shape")
            self.assertTrue(out_w.route_retired)
            self.assertEqual(leaks_w, [])
            self.assertEqual(settled_w, [({"_policy_stop": True}, True)])
            self.assertFalse(any(ws_tok.encode("ascii") in line for line in sb_w))
            self.assertTrue(any(t2c_egress.SANDBOX_ECHOED_TOKEN_MESSAGE.encode("ascii") in line for line in sb_w))

        # Edge branches in _scan_child_stream_delta_tokens & _handle_sandbox_echoed_token (non-dict container, ping event, write_sandbox OSError, idle echo, no-callback echo, mixed delta)
        h_edge = _make_holder([], [])
        self.assertEqual(h_edge._scan_stream_text_fields("not-a-dict", ("text",), block_index=0, now=1.0), (None, False))
        self.assertEqual(h_edge._scan_child_stream_delta_tokens({"type": "ping"}, now=1.0), (None, False))
        h_edge._handle_sandbox_echoed_token(
            t2c_launch.T2cRefusal("sandbox_echoed_token_shape", direction="holder_to_sandbox", message_type="assistant"),
            kill_child=lambda: None,
            write_sandbox=lambda _: (_ for _ in ()).throw(OSError("broken")),
        )
        h_edge._on_turn_settle = None
        h_edge._turn_claim_open = True
        h_edge._handle_sandbox_echoed_token(
            t2c_launch.T2cRefusal("sandbox_echoed_token_shape", direction="holder_to_sandbox", message_type="assistant"),
            kill_child=lambda: None,
            write_sandbox=lambda _: None,
        )
        from oc_claude import t2c_namespace as _t2c_ns
        with tempfile.TemporaryDirectory() as rt_td:
            rt_base = Path(rt_td)
            rt_base.chmod(0o700)
            rt_uid_dir = rt_base / str(os.getuid())
            rt_uid_dir.mkdir(mode=0o700)
            with patch.dict(os.environ, {}, clear=True):
                bus_env = _t2c_ns.systemd_user_bus_env(runtime_base=rt_base)
                self.assertEqual(bus_env["XDG_RUNTIME_DIR"], str(rt_uid_dir))
                self.assertEqual(bus_env["DBUS_SESSION_BUS_ADDRESS"], f"unix:path={rt_uid_dir}/bus")
        # Mixed frame: raw_line has workspace example AND decoded frame has \u0073-escaped unknown credential -> Rule #1 wins!
        h_mix = _make_holder([], [])
        h_mix._token_tripwire.record_sandbox_text("sk-ant-api03-EXAMPLE01")
        mixed_raw = b'{"type":"assistant","session_id":"11111111-1111-4111-8111-111111111111","message":{"role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"sk-ant-api03-EXAMPLE01"},{"type":"text","text":"\\u0073k-ant-api03-UNKNOWN99999999"}]}}\n'
        with self.assertRaises(t2c_launch.T2cRefusal) as rm:
            h_mix.process_child_line(mixed_raw, write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertEqual(rm.exception.code, "credential_shape_leaked")
        # Mixed stream delta fields: field 1 echoed (terminated) + field 2 unknown -> Rule #1 wins!
        with self.assertRaises(t2c_launch.T2cRefusal) as rm2:
            h_mix._scan_stream_text_fields({"text": "sk-ant-api03-EXAMPLE01 ", "thinking": "sk-ant-api03-UNKNOWN99999999 "}, ("text", "thinking"), block_index=0, now=1.0)
        self.assertEqual(rm2.exception.code, "credential_shape_leaked")
        # Two echoed terminated delta fields -> returns first echo_ref
        echo_res, entered_p = h_mix._scan_stream_text_fields({"text": "sk-ant-api03-EXAMPLE01 ", "thinking": "sk-ant-api03-EXAMPLE01 "}, ("text", "thinking"), block_index=0, now=1.0)
        self.assertFalse(entered_p)
        self.assertEqual(echo_res.code, "sandbox_echoed_token_shape")

        # Guardrail #6: Workspace example in a REJECTED sandbox frame (idle user with image media -> never forwarded!) does NOT suppress hold
        leaks_rej, settled_rej = [], []
        h_rej = _make_holder(leaks_rej, settled_rej)
        rej_tok = "sk-ant-api03-REJECTEDFRAME0123"
        rej_user = json.dumps({
            "type": "user", "uuid": "44444444-4444-4444-8444-444444444444",
            "parent_tool_use_id": None, "client_composed": True,
            "message": {"role": "user", "content": [
                {"type": "text", "text": rej_tok},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}},
            ]},
        }).encode("ascii") + b"\n"
        h_rej.process_sandbox_line(rej_user, write_child=lambda _: None, write_sandbox=lambda _: None)
        with self.assertRaises(t2c_launch.T2cRefusal) as r_rej:
            h_rej.process_child_line(
                json.dumps({"type": "assistant", "session_id": "11111111-1111-4111-8111-111111111111", "message": {"role": "assistant", "model": "claude-sonnet-4-6", "content": [{"type": "text", "text": rej_tok}]}}).encode("ascii") + b"\n",
                write_child=lambda _: None, write_sandbox=lambda _: None,
            )
        self.assertEqual(r_rej.exception.code, "credential_shape_leaked")

        # Broker-level end-to-end: pre-turn credential leak writes durable hold on disk + revokes broker + pre-spawn gate blocks subsequent stream with 0 spawns!
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "sbox"
            holds = base / "holds"
            sbox.mkdir(mode=0o700)
            holds.mkdir(mode=0o700)
            store = OrdinaryHoldStore(holds, "claude", require_scope_key=True, sandbox_root=sbox)
            skey = store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"preturn-broker-acct")
            inst_d = base / f"inst-{secrets.token_hex(8)}"
            inst_d.mkdir(mode=0o700)
            ex = inst_d / "claude"
            ex.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            ex.chmod(0o700)
            snap_b = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst_d,
                binary_pin=t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", t2c_pin.compute_tree_digest(inst_d), "claude"),
                observed_claude_version="2.1.257", models=("claude-sonnet-4-6",), config_dir=base / "cfg-plain",
            )
            spawns = [0]
            revoked_cb = [False]
            brk = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap_b, socket_path=base / "b.sock", relay_proof=b"p" * 32,
                worker_token="tok-b", allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(), hold_store=store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-b"),
                request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
                tools_enabled=False, options=t2c_session_adapter.ClaudeBrokerOptions(
                    on_revoke=lambda: revoked_cb.__setitem__(0, True),
                    runner_factory=lambda **kw: spawns.__setitem__(0, spawns[0] + 1),
                    host_home=base / "real-host-home",
                ),
            )
            brk.start()
            try:
                # Directly fire _latch_credential_leak_hold -> durable hold on disk + broker revoked!
                brk._latch_credential_leak_hold("claude-sonnet-4-6")
                self.assertTrue(store.inspect_account(ak).held)
                self.assertEqual(store.inspect_account(ak).reason, "ambiguous_send_hold")
                self.assertTrue(revoked_cb[0])

                # pre-spawn gate: revoked broker refuses with 0 spawns
                s1, s2 = socket.socketpair()
                s2.settimeout(5.0)
                brk._handle_authenticated_stream(s1, {"worker_token": "tok-b", "argv": [], "cwd": "/sandbox", "env": {}})
                s1.close()
                raw1 = s2.recv(4096)
                s2.close()
                self.assertIn(b"Claude route was revoked", raw1)
                self.assertEqual(spawns[0], 0)

                # Clear _revoked flag alone -> durable hold still blocks pre-spawn with 0 spawns!
                brk._revoked.clear()
                s3, s4 = socket.socketpair()
                s4.settimeout(5.0)
                brk._handle_authenticated_stream(s3, {"worker_token": "tok-b", "argv": [], "cwd": "/sandbox", "env": {}})
                s3.close()
                raw2 = s4.recv(4096)
                s4.close()
                self.assertIn(b"ambiguous_send_hold", raw2)
                self.assertEqual(spawns[0], 0)
            finally:
                brk.close()

    def test_c5_r3_verdict_pending_user_replay_discovery_leak_and_floor(self):
        import json
        import secrets
        import socket
        import struct
        import tempfile
        from oc_claude import t2c_accounting, t2c_egress, t2c_holder, t2c_launch, t2c_pin, t2c_session_adapter
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldLockBusyError, OrdinaryHoldStore, derive_keyed_account_key

        ws_108 = "sk-ant-api03-" + ("W" * 95)
        self.assertEqual(len(ws_108), 108)
        unk_108 = "sk-ant-api03-" + ("U" * 95)
        canary_tok = "sk-ant-oat01-REALCANARYTOKEN0123456789"
        sid_h = "11111111-1111-4111-8111-111111111111"
        sid_a = "22222222-2222-4222-8222-222222222222"

        def _mk_holder(*, clock=None, canaries=(), on_leak=None, on_settle=None, on_pending=None):
            cfg = t2c_holder.HolderConfig(
                holder_session_id=sid_h, session_alias=sid_a,
                initial_opaque_model="oc-claude-0000000000000001",
                initial_real_model="claude-sonnet-4-6",
                allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=({"value": "oc-claude-0000000000000001", "displayName": "Sonnet", "description": "Sonnet"},),
                pinned_claude_version="2.1.257", derived_cwd="/sandbox/app",
                tools_enabled=False, exit_after_normal_result=False,
            )
            h = t2c_holder.ClaudeT2cHolder(
                cfg,
                clock=clock or (lambda: 100.0),
                on_turn_settle=on_settle,
                on_credential_leak=on_leak,
                on_verdict_pending=on_pending,
                token_canaries=canaries,
            )
            h._init_done = True
            h._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            return h

        def _delta_line(text: str, *, idx: int = 0) -> bytes:
            return json.dumps({
                "type": "stream_event", "session_id": sid_h,
                "event": {"type": "content_block_delta", "index": idx, "delta": {"type": "text_delta", "text": text}},
            }).encode("ascii") + b"\n"

        # 1. Ruling §1: 108-char known workspace token in 1-, 4-, 5-, and 16-char chunks -> Rule #2 (no durable hold, 0 bytes forwarded after match)
        for chunk_sz in (1, 4, 5, 16):
            pending_cb = [0]
            h = _mk_holder(on_pending=lambda p=pending_cb: p.__setitem__(0, p[0] + 1))
            h._token_tripwire.record_sandbox_text(ws_108)
            full_text = f"key: {ws_108} end"
            chunks = [full_text[i : i + chunk_sz] for i in range(0, len(full_text), chunk_sz)]
            sb_out = []
            caught = None
            for ci, piece in enumerate(chunks):
                if h._verdict_pending_token is not None and ci == len(chunks) - 2:
                    # Dropped frames while pending: keep_alive, system, control_request, ping, non-matching delta, sandbox input
                    self.assertTrue(h.process_sandbox_line(b'{"type":"keep_alive"}\n', write_child=lambda _: None, write_sandbox=sb_out.append))
                    self.assertTrue(h.process_child_line(b'{"type":"keep_alive"}\n', write_child=lambda _: None, write_sandbox=sb_out.append))
                    self.assertTrue(h.process_child_line(b'{"type":"stream_event","event":"not-a-dict"}\n', write_child=lambda _: None, write_sandbox=sb_out.append))
                    self.assertTrue(h.process_child_line(json.dumps({"type": "stream_event", "session_id": sid_h, "event": {"type": "ping"}}).encode("ascii") + b"\n", write_child=lambda _: None, write_sandbox=sb_out.append))
                    self.assertTrue(h.process_child_line(json.dumps({"type": "stream_event", "session_id": sid_h, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": ""}}}).encode("ascii") + b"\n", write_child=lambda _: None, write_sandbox=sb_out.append))
                try:
                    h.process_child_line(_delta_line(piece), write_child=lambda _: None, write_sandbox=sb_out.append)
                except t2c_launch.T2cRefusal as ref:
                    caught = ref
                    break
            self.assertIsNotNone(caught)
            self.assertEqual(caught.code, "sandbox_echoed_token_shape")
            self.assertGreaterEqual(pending_cb[0], 1)
            self.assertFalse(any(ws_108.encode("ascii") in line for line in sb_out))

        # 2. Token ending at content_block_stop, message_stop, block-index change, and assistant/result -> Rule #2!
        for term_frame in (
            {"type": "stream_event", "session_id": sid_h, "event": {"type": "content_block_stop", "index": 0}},
            {"type": "stream_event", "session_id": sid_h, "event": {"type": "message_stop"}},
            {"type": "stream_event", "session_id": sid_h, "event": {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": "ok"}}},
            {"type": "assistant", "session_id": sid_h, "message": {"role": "assistant", "model": "claude-sonnet-4-6", "content": [{"type": "text", "text": "ok"}]}},
        ):
            h_t = _mk_holder()
            h_t._token_tripwire.record_sandbox_text(ws_108)
            h_t.process_child_line(_delta_line(ws_108[:30]), write_child=lambda _: None, write_sandbox=lambda _: None)
            h_t.process_child_line(_delta_line(ws_108[30:]), write_child=lambda _: None, write_sandbox=lambda _: None)
            with self.assertRaises(t2c_launch.T2cRefusal) as rt:
                h_t.process_child_line(json.dumps(term_frame).encode("ascii") + b"\n", write_child=lambda _: None, write_sandbox=lambda _: None)
            self.assertEqual(rt.exception.code, "sandbox_echoed_token_shape")

        # 3. Unknown 108-char token in 5-char splits -> Rule #1; known + unknown suffix -> Rule #1;
        #    known + second unknown in terminating chunk / sibling delta field -> Rule #1!
        for bad_text in (f"x {unk_108} y", f"x {ws_108}EXTRA y"):
            h_bad = _mk_holder()
            h_bad._token_tripwire.record_sandbox_text(ws_108)
            caught_b = None
            for i in range(0, len(bad_text), 5):
                try:
                    h_bad.process_child_line(_delta_line(bad_text[i : i + 5]), write_child=lambda _: None, write_sandbox=lambda _: None)
                except t2c_launch.T2cRefusal as ref:
                    caught_b = ref
                    break
            self.assertIsNotNone(caught_b)
            self.assertEqual(caught_b.code, "credential_shape_leaked")

        h_term2 = _mk_holder()
        h_term2._token_tripwire.record_sandbox_text(ws_108)
        h_term2.process_child_line(_delta_line(ws_108[:30]), write_child=lambda _: None, write_sandbox=lambda _: None)
        with self.assertRaises(t2c_launch.T2cRefusal) as r_term2:
            h_term2.process_child_line(_delta_line(f"{ws_108[30:]} and {unk_108}"), write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertEqual(r_term2.exception.code, "credential_shape_leaked")

        # Sibling field in same delta frame with unknown token triggers immediate Rule #1; two simultaneous trailing prefixes fail closed
        h_sib = _mk_holder()
        h_sib._token_tripwire.record_sandbox_text(ws_108)
        with self.assertRaises(t2c_launch.T2cRefusal) as r_sib:
            h_sib.process_child_line(
                json.dumps({"type": "stream_event", "session_id": sid_h, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": ws_108[:25], "signature": unk_108}}}).encode("ascii") + b"\n",
                write_child=lambda _: None, write_sandbox=lambda _: None,
            )
        self.assertEqual(r_sib.exception.code, "credential_shape_leaked")
        with self.assertRaises(t2c_launch.T2cRefusal) as r_dbl:
            h_sib.process_child_line(
                json.dumps({"type": "stream_event", "session_id": sid_h, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": ws_108[:25], "thinking": ws_108[:25]}}}).encode("ascii") + b"\n",
                write_child=lambda _: None, write_sandbox=lambda _: None,
            )
        self.assertEqual(r_dbl.exception.code, "credential_shape_leaked")
        # Pending delta frame with non-dict delta is ignored safely; sibling unknown in continuation raises Rule #1
        h_p2 = _mk_holder()
        h_p2._token_tripwire.record_sandbox_text(ws_108)
        h_p2.process_child_line(_delta_line(ws_108[:25]), write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertTrue(h_p2.process_child_line(json.dumps({"type": "stream_event", "session_id": sid_h, "event": {"type": "content_block_delta", "index": 0, "delta": "bad"}}).encode("ascii") + b"\n", write_child=lambda _: None, write_sandbox=lambda _: None))
        with self.assertRaises(t2c_launch.T2cRefusal) as r_p2:
            h_p2.process_child_line(json.dumps({"type": "stream_event", "session_id": sid_h, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "", "extra": unk_108}}}).encode("ascii") + b"\n", write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertEqual(r_p2.exception.code, "credential_shape_leaked")

        # 4. Immediate Rule #1 triggers never wait: canary, non-edge unknown before trailing token, empty echo set
        tw_imm = t2c_egress.TokenShapeTripwire(canaries=(canary_tok,))
        tw_imm.record_sandbox_text(ws_108)
        with self.assertRaises(t2c_launch.T2cRefusal) as r_can:
            tw_imm.check_stream_delta(canary_tok, message_type="stream_event", field="text")
        self.assertEqual(r_can.exception.code, "session_canary_leaked")
        with self.assertRaises(t2c_launch.T2cRefusal) as r_pre:
            tw_imm.check_stream_delta(f"{unk_108} {ws_108[:25]}", message_type="stream_event", field="text")
        self.assertEqual(r_pre.exception.code, "credential_shape_leaked")
        # Two matches in one chunk where first is known and second is trailing -> returns trailing prefix!
        self.assertEqual(tw_imm.check_stream_delta(f"{ws_108} {ws_108[:25]}", message_type="stream_event", field="text"), ws_108[:25])
        # Canary inside decide_pending_token -> session_canary_leaked
        with self.assertRaises(t2c_launch.T2cRefusal) as r_dcan:
            tw_imm.decide_pending_token(canary_tok, message_type="stream_event", field="text")
        self.assertEqual(r_dcan.exception.code, "session_canary_leaked")
        # Canary built across verdict_pending delta continuation -> immediate session_canary_leaked
        h_pc = _mk_holder(canaries=(canary_tok,))
        h_pc._token_tripwire.record_sandbox_text(ws_108)
        h_pc.process_child_line(_delta_line(canary_tok[:21]), write_child=lambda _: None, write_sandbox=lambda _: None)
        with self.assertRaises(t2c_launch.T2cRefusal) as r_pcan:
            h_pc.process_child_line(_delta_line(canary_tok[21:]), write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertEqual(r_pcan.exception.code, "session_canary_leaked")

        # 5. Caps, timeout, parse error, and EOF while verdict_pending -> ALL fail closed to Rule #1!
        # 5a. Token char cap (>512)
        h_cap = _mk_holder()
        h_cap._token_tripwire.record_sandbox_text(ws_108)
        h_cap.process_child_line(_delta_line(ws_108[:25]), write_child=lambda _: None, write_sandbox=lambda _: None)
        with self.assertRaises(t2c_launch.T2cRefusal) as r_tcap:
            h_cap.process_child_line(_delta_line("A" * 500), write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertEqual(r_tcap.exception.code, "credential_shape_leaked")
        # 5b. Frame cap (>512) & 5s timeout & parse error while pending
        now_box = [100.0]
        h_to = _mk_holder(clock=lambda: now_box[0])
        h_to._token_tripwire.record_sandbox_text(ws_108)
        h_to.process_child_line(_delta_line(ws_108[:25]), write_child=lambda _: None, write_sandbox=lambda _: None)
        now_box[0] = 106.0
        with self.assertRaises(t2c_launch.T2cRefusal) as r_to:
            h_to.process_child_line(b'{"type":"keep_alive"}\n', write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertEqual(r_to.exception.code, "credential_shape_leaked")

        h_pe = _mk_holder()
        with self.assertRaises(t2c_launch.T2cRefusal) as r_pe_plain:
            h_pe.process_child_line(b"{bad json\n", write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertEqual(r_pe_plain.exception.code, "malformed_json_line")
        h_pe._token_tripwire.record_sandbox_text(ws_108)
        h_pe.process_child_line(_delta_line(ws_108[:25]), write_child=lambda _: None, write_sandbox=lambda _: None)
        with self.assertRaises(t2c_launch.T2cRefusal) as r_pe:
            h_pe.process_child_line(b"{bad json\n", write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertEqual(r_pe.exception.code, "credential_shape_leaked")
        # Terminating delta with no sibling keys (extra_frame=None branch)
        h_nf = _mk_holder()
        h_nf._token_tripwire.record_sandbox_text(ws_108)
        h_nf.process_child_line(_delta_line(ws_108[:30]), write_child=lambda _: None, write_sandbox=lambda _: None)
        with self.assertRaises(t2c_launch.T2cRefusal) as r_nf:
            h_nf.process_child_line(
                json.dumps({"type": "stream_event", "session_id": sid_h, "event": {"type": "content_block_delta", "index": 0, "delta": {"text": f"{ws_108[30:]} done"}}}).encode("ascii") + b"\n",
                write_child=lambda _: None, write_sandbox=lambda _: None,
            )
        self.assertEqual(r_nf.exception.code, "sandbox_echoed_token_shape")

        # 5c. Subprocess EOF and clock timeout inside run_subprocess_session while verdict_pending -> Rule #1!
        for sub_mode in ("eof", "timeout"):
            leaks_sub = []
            t_clk = [10.0]
            h_sub = _mk_holder(clock=lambda c=t_clk: c[0], on_leak=leaks_sub.append)
            h_sub._token_tripwire.record_sandbox_text(ws_108)
            h_sub._enter_verdict_pending(ws_108[:25], block_index=0, field="text", now=10.0)
            p_in_r, p_in_w = os.pipe()
            p_out_r, p_out_w = os.pipe()
            p_err_r, p_err_w = os.pipe()
            sb_in_r, sb_in_w = os.pipe()
            sb_out_r, sb_out_w = os.pipe()
            os.close(p_out_w)
            os.close(p_err_w)
            os.close(sb_in_w)
            fake_proc = type("P", (), {
                "stdin": os.fdopen(p_in_w, "wb", buffering=0),
                "stdout": os.fdopen(p_out_r, "rb", buffering=0),
                "stderr": os.fdopen(p_err_r, "rb", buffering=0),
                "poll": lambda self: 0,
                "kill": lambda self: None,
                "wait": lambda self, timeout=None: 0,
            })()
            if sub_mode == "timeout":
                t_clk[0] = 20.0
            try:
                out_sub = h_sub.run_subprocess_session(fake_proc, sandbox_rfd=sb_in_r, sandbox_wfd=sb_out_w, poll_timeout_s=0.01)
                self.assertEqual(out_sub.exit_reason, "refused")
                self.assertTrue(out_sub.route_retired)
                self.assertEqual(len(leaks_sub), 1)
            finally:
                for fd in (p_in_r, sb_in_r, sb_out_r, sb_out_w):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        # 6. Ruling §2: validated `user` tool-result replay frames
        h_usr = _mk_holder(canaries=(canary_tok,))
        h_usr._token_tripwire.record_sandbox_text(ws_108)
        sb_usr = []
        user_replay_known = json.dumps({
            "type": "user", "session_id": sid_h,
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": f"file: {ws_108}"}]},
        }).encode("ascii") + b"\n"
        # (a) Known workspace token in user replay -> forwarded cleanly, route stays live!
        self.assertTrue(h_usr.process_child_line(user_replay_known, write_child=lambda _: None, write_sandbox=sb_usr.append))
        self.assertEqual(len(sb_usr), 1)
        self.assertIn(ws_108.encode("ascii"), sb_usr[0])
        # (b) Unknown token in user replay -> Rule #1 immediately, 0 bytes forwarded!
        sb_unk = []
        user_replay_unk = json.dumps({
            "type": "user", "session_id": sid_h,
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": f"file: {unk_108}"}]},
        }).encode("ascii") + b"\n"
        with self.assertRaises(t2c_launch.T2cRefusal) as ru_unk:
            h_usr.process_child_line(user_replay_unk, write_child=lambda _: None, write_sandbox=sb_unk.append)
        self.assertEqual(ru_unk.exception.code, "credential_shape_leaked")
        self.assertEqual(sb_unk, [])
        # (c) Canary in user replay -> Rule #1 immediately!
        user_replay_can = json.dumps({
            "type": "user", "session_id": sid_h,
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": canary_tok}]},
        }).encode("ascii") + b"\n"
        with self.assertRaises(t2c_launch.T2cRefusal) as ru_can:
            h_usr.process_child_line(user_replay_can, write_child=lambda _: None, write_sandbox=lambda _: None)
        self.assertEqual(ru_can.exception.code, "session_canary_leaked")
        # (d) Outbound user replay never mutates _sandbox_echo_digests (still 1 entry)
        self.assertEqual(len(h_usr._token_tripwire._sandbox_echo_digests), 1)
        # (e) Assistant with the same known workspace token STILL triggers Rule #2 (kill + retire)!
        with self.assertRaises(t2c_launch.T2cRefusal) as ra_echo:
            h_usr.process_child_line(
                json.dumps({"type": "assistant", "session_id": sid_h, "message": {"role": "assistant", "model": "claude-sonnet-4-6", "content": [{"type": "text", "text": ws_108}]}}).encode("ascii") + b"\n",
                write_child=lambda _: None, write_sandbox=lambda _: None,
            )
        self.assertEqual(ra_echo.exception.code, "sandbox_echoed_token_shape")

        # 7. Exception resilience in handle_refusal (neither _on_credential_leak nor _settle_open_claim_unknown crash skips retirement or error frame)
        h_exc = _mk_holder(
            on_leak=lambda _r: (_ for _ in ()).throw(RuntimeError("disk full")),
            on_settle=lambda _f, _c: (_ for _ in ()).throw(RuntimeError("settle err")),
        )
        h_exc._turn_claim_open = True
        sb_exc = []
        out_exc = h_exc.handle_refusal(
            t2c_launch.T2cRefusal("credential_shape_leaked", direction="holder_to_sandbox", message_type="assistant"),
            kill_child=lambda: None,
            write_sandbox=sb_exc.append,
        )
        self.assertTrue(out_exc.route_retired)
        self.assertEqual(len(sb_exc), 1)

        # 8. Discovery slot (request_budget=None) + disk full + busy lock + late leak after close() + last_step_usage floor
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "sbox"
            holds = base / "holds"
            sbox.mkdir(mode=0o700)
            holds.mkdir(mode=0o700)
            store = OrdinaryHoldStore(holds, "claude", require_scope_key=True, sandbox_root=sbox)
            skey = store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"c5r3-disc-acct")
            inst_d = base / f"inst-{secrets.token_hex(8)}"
            inst_d.mkdir(mode=0o700)
            ex = inst_d / "claude"
            ex.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            ex.chmod(0o700)
            snap_d = t2c_session_adapter.ClaudeProfileSnapshot(
                label="disc", account_hold_key=ak, install_root=inst_d,
                binary_pin=t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", t2c_pin.compute_tree_digest(inst_d), "claude"),
                observed_claude_version="2.1.257", models=("claude-sonnet-4-6",), config_dir=base / "cfg-disc",
            )
            # 8a. Discovery slot (request_budget=None): revoke + durable hold + 0 unhandled exceptions!
            rev_d = [False]
            brk_d = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap_d, socket_path=base / "disc.sock", relay_proof=b"p" * 32,
                worker_token="td", allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(), hold_store=store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-d"),
                request_budget=None, tools_enabled=False, options=t2c_session_adapter.ClaudeBrokerOptions(on_revoke=lambda: rev_d.__setitem__(0, True)),
            )
            # Before start (_slot_live_id == ""): still revokes without crashing; _make_accountant() returns None
            self.assertIsNone(brk_d._make_accountant())
            brk_d._latch_credential_leak_hold("claude-sonnet-4-6")
            self.assertTrue(rev_d[0])
            brk_d._revoked.clear()
            rev_d[0] = False
            brk_d.start()
            try:
                brk_d._latch_credential_leak_hold("claude-sonnet-4-6")
                self.assertTrue(rev_d[0])
                self.assertTrue(brk_d._revoked.is_set())
                self.assertTrue(store.inspect_account(ak).held)
            finally:
                brk_d.close()
            # Late leak after close() cleared _live_lock still uses saved _slot_live_id cleanly!
            brk_d._latch_credential_leak_hold("claude-sonnet-4-6")
            t2c_accounting.recover_hold_for_label(store, account_key=ak, label="disc")

            # 8b. Disk full (OSError 28) & busy lock (OrdinaryHoldLockBusyError) -> still revokes & latches in-memory budget!
            bud_f = LaunchBudgetCoordinator().budget_for("claude--disc", "claude/disc")
            bud_f.bind_account_key(ak)
            rev_f = [False]
            brk_f = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap_d, socket_path=base / "full.sock", relay_proof=b"p" * 32,
                worker_token="tf", allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(), hold_store=store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-f"),
                request_budget=bud_f, tools_enabled=False, options=t2c_session_adapter.ClaudeBrokerOptions(on_revoke=lambda: rev_f.__setitem__(0, True)),
            )
            brk_f.start()
            try:
                for exc in (OSError(28, "No space left on device"), OrdinaryHoldLockBusyError("busy", "busy")):
                    brk_f._revoked.clear()
                    rev_f[0] = False
                    with patch.object(store, "settle_pending_send", side_effect=exc):
                        brk_f._latch_credential_leak_hold("claude-sonnet-4-6")
                    self.assertTrue(rev_f[0])
                    self.assertTrue(brk_f._revoked.is_set())
                    self.assertEqual(bud_f._held_reason, "ambiguous_send_hold")
            finally:
                brk_f.close()

            # 8c. floor: under-reported result.usage cannot under-charge below observed last_step_usage!
            coord_fl = LaunchBudgetCoordinator()
            bud_fl = coord_fl.budget_for("claude--fl", "claude/fl")
            bud_fl.bind_account_key(ak)
            led_fl = t2c_accounting.DurableRollingLedger(base / "led-fl")
            lk_fl = store.acquire_live_slot(ak)
            try:
                ac_fl = t2c_accounting.ClaudeCallAccountant(
                    label="fl", account_key=ak, launch_id=secrets.token_hex(16), slot_live_id=lk_fl.slot_live_id,
                    budget=bud_fl, hold_store=store, rolling_ledger=led_fl,
                )
                # Multi-step PoC 7B
                ac_fl.reset_dispatch_count()
                ac_fl.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(ac_fl.settle_mid_step(usage_pair=(10_000, 50)), "ok")
                ac_fl.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000, is_mid_dispatch=True)
                self.assertEqual(
                    ac_fl.settle_turn_result(usage_pair=(1_000, 10), last_step_usage=(50_000, 1_000), upstream_completed=True),
                    "ok",
                )
                self.assertEqual(bud_fl._usage_used, 61_050)
                # Single-step under-reported result
                ac_fl.reset_dispatch_count()
                ac_fl.claim_next_call(model="claude-sonnet-4-6", context_window=1_000_000)
                self.assertEqual(
                    ac_fl.settle_turn_result(usage_pair=(1_000, 10), last_step_usage=(50_000, 1_000), upstream_completed=True),
                    "ok",
                )
                self.assertEqual(bud_fl._usage_used, 112_050)
            finally:
                store.release_live_slot_clean(lk_fl)

    def test_c5_r4_coordinator_verdict_pending_and_probe_regressions(self) -> None:
        """Claude holder regressions: odd-place token probe, sandbox-close/stall while pending, and real SlotCoordinator retirement."""
        import json
        import secrets
        import socket
        import struct
        import subprocess
        import tempfile
        import threading
        import time
        from oc_claude import t2c_holder, t2c_launch, t2c_pin, t2c_relay, t2c_session_adapter
        from oc_openai import session_broker
        from oc_providers.contracts import ProviderInstanceSpec, ReadinessState
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_keyed_account_key

        sid_h = "11111111-1111-4111-8111-111111111111"
        sid_a = "22222222-2222-4222-8222-222222222222"
        ws_tok = "sk-ant-api03-EXAMPLEONLYnotreal0123456789"
        unk_tok = "sk-ant-oat01-REALLOOKINGunknown9876543210"
        canary_tok = "sk-ant-oat01-CANARYSESSIONSECRET0123456789"
        ev = lambda e: {"type": "stream_event", "session_id": sid_h, "event": e}
        delta = lambda t, **k: ev({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": t}, **k})

        def _mk_holder(leaks: list, clock=time.monotonic, canaries=()) -> t2c_holder.ClaudeT2cHolder:
            cfg = t2c_holder.HolderConfig(
                holder_session_id=sid_h, session_alias=sid_a,
                initial_opaque_model="oc-claude-0000000000000001", initial_real_model="claude-sonnet-4-6",
                allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=({"value": "oc-claude-0000000000000001", "displayName": "S", "description": "S"},),
                pinned_claude_version="2.1.257", derived_cwd="/sandbox/app", tools_enabled=False,
                exit_after_normal_result=False,
            )
            h = t2c_holder.ClaudeT2cHolder(
                cfg, clock=clock, on_turn_settle=lambda _f, _ok: None, on_credential_leak=leaks.append,
                token_canaries=canaries,
            )
            h._init_done = True
            h._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            h._token_tripwire.record_sandbox_text(ws_tok)
            return h

        # 1. Every odd-place / non-string / sibling / dropped-frame unknown token triggers Rule #1 + durable hold!
        pending_prefix = [delta(ws_tok[i : i + 5]) for i in range(0, len(ws_tok), 5)]
        probe_cases = [
            ("text_list", [ev({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": [unk_tok]}})]),
            ("text_dict", [ev({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": {"a": unk_tok}}})]),
            ("delta_str", [ev({"type": "content_block_delta", "index": 0, "delta": f"{unk_tok} x"})]),
            ("delta_list", [ev({"type": "content_block_delta", "index": 0, "delta": [f"{unk_tok} x"]})]),
            ("start_carries_delta", [ev({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}, "delta": {"type": "text_delta", "text": f"{unk_tok} x"}})]),
            ("delta_carries_content_block", [ev({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "hi"}, "content_block": {"type": "text", "text": f"{unk_tok} x"}})]),
            ("start_tool_input", [ev({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "tu_1", "name": "n", "input": {"k": unk_tok}}})]),
            ("pending_other_frame", pending_prefix + [{"type": "keep_alive", "x": unk_tok}, ev({"type": "content_block_stop", "index": 0})]),
            ("pending_message_delta", pending_prefix + [ev({"type": "message_delta", "delta": {"stop_reason": unk_tok}}), ev({"type": "content_block_stop", "index": 0})]),
            ("pending_beside_delta", pending_prefix + [delta("", x=unk_tok), ev({"type": "content_block_stop", "index": 0})]),
        ]
        for label, frames in probe_cases:
            with self.subTest(probe=label):
                leaks: list = []
                out: list[bytes] = []
                h = _mk_holder(leaks)
                caught = None
                for fr in frames:
                    try:
                        h.process_child_line(json.dumps(fr).encode("ascii") + b"\n", write_child=lambda _: None, write_sandbox=out.append)
                    except t2c_launch.T2cRefusal as ref:
                        h.handle_refusal(ref, kill_child=lambda: None, write_sandbox=lambda _: None)
                        caught = ref
                        break
                self.assertIsNotNone(caught)
                self.assertEqual(caught.code, "credential_shape_leaked")
                self.assertEqual(len(leaks), 1)
                self.assertNotIn(unk_tok.encode("ascii"), b"".join(out))

        # 1b. Canary in top-level frame["leak"] on terminating delta and canary in system frame mid-pending
        canary_cases = [
            ("poc_c5_a_terminating_top_level_canary", pending_prefix + [{"type": "stream_event", "session_id": sid_h, "leak": canary_tok, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": " done"}}}]),
            ("poc_c5_b_mid_pending_system_canary", pending_prefix + [{"type": "system", "subtype": "status", "status": canary_tok}, ev({"type": "content_block_stop", "index": 0})]),
        ]
        for label, frames in canary_cases:
            with self.subTest(canary=label):
                leaks_c: list = []
                h_c = _mk_holder(leaks_c, canaries=(canary_tok,))
                caught_c = None
                for fr in frames:
                    try:
                        h_c.process_child_line(json.dumps(fr).encode("ascii") + b"\n", write_child=lambda _: None, write_sandbox=lambda _: None)
                    except t2c_launch.T2cRefusal as ref:
                        h_c.handle_refusal(ref, kill_child=lambda: None, write_sandbox=lambda _: None)
                        caught_c = ref
                        break
                self.assertIsNotNone(caught_c)
                self.assertEqual(caught_c.code, "session_canary_leaked")
                self.assertEqual(len(leaks_c), 1)

        # 2. High-water backpressure, sandbox stall, and sandbox close while verdict_pending
        leaks_st: list = []
        now_box = [10.0]
        h_st = _mk_holder(leaks_st, clock=lambda: now_box[0])
        h_st._enter_verdict_pending(ws_tok[:25], block_index=0, field="text", now=10.0)
        io_st = t2c_holder._LoopIO(c_in_fd=-1, c_out_fd=42, c_err_fd=-1, sandbox_rfd=-1, sandbox_wfd=-1, started_at=10.0, last_tick_at=10.0)
        io_st.c_err_open = False
        io_st.to_sandbox.extend(b"x" * (h_st._cfg.out_buf_high_water + 1024))
        io_st.sandbox_stall_since = 0.0
        # Even above high-water mark, c_out_fd remains selected while verdict_pending!
        rlist_hw, _wlist_hw = h_st._build_select_sets(io_st)
        self.assertIn(42, rlist_hw)
        self.assertIsNone(h_st._check_write_stalls(io_st, now=100.0))
        self.assertEqual(bytes(io_st.to_sandbox), b"")
        # Closed sandbox write pipe while verdict_pending drops unsent bytes and keeps reading child;
        # a hostile sandbox disconnecting mid-unknown-leak STILL resolves to Rule #1 (durable hold)!
        pr, pw = os.pipe()
        os.close(pr)
        io_cl = t2c_holder._LoopIO(c_in_fd=-1, c_out_fd=-1, c_err_fd=-1, sandbox_rfd=-1, sandbox_wfd=pw, started_at=10.0, last_tick_at=10.0)
        io_cl.to_sandbox.extend(b"queued-before-pending")
        try:
            h_st._flush_sandbox_pipe(io_cl, now=10.0)
            self.assertFalse(io_cl.s_w_open)
            self.assertIsNone(io_cl.stop_reason)
            self.assertEqual(bytes(io_cl.to_sandbox), b"")
            with self.assertRaises(t2c_launch.T2cRefusal) as r_unk_after_close:
                h_st.process_child_line(
                    json.dumps(delta(f"UNKNOWN_SUFFIX done")).encode("ascii") + b"\n",
                    write_child=lambda _: None, write_sandbox=lambda _: None,
                )
            h_st.handle_refusal(r_unk_after_close.exception, kill_child=lambda: None, write_sandbox=lambda _: None)
            self.assertEqual(r_unk_after_close.exception.code, "credential_shape_leaked")
            self.assertEqual(len(leaks_st), 1)
        finally:
            os.close(pw)

        # 3. End-to-End with real _SessionSlotCoordinator (retirement thread + stop_event)
        with tempfile.TemporaryDirectory(prefix="oc-t2c-") as td:
            root = Path(td)
            cfg_dir = root / "cfg"
            sbox = root / "sandbox"
            state_dir = root / "state"
            slot_root = root / "slot0"
            account = state_dir / "profiles" / "personal"
            inst = account / f"inst-{secrets.token_hex(8)}"
            for p in (cfg_dir, sbox, state_dir, state_dir / "holds", slot_root, account.parent, account, inst):
                p.mkdir(mode=0o700)
            # Fake claude child: handles initialize, streams 5-char split of ws_tok, pauses 0.25 s while pending, then sends content_block_stop!
            fake_claude = inst / "claude"
            fake_claude.write_text(
                f"#!{sys.executable}\n"
                "import json, sys, time\n"
                "sid = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--session-id='))\n"
                "tok = 'sk-ant-api03-EXAMPLEONLYnotreal0123456789'\n"
                "for raw in sys.stdin:\n"
                "    msg = json.loads(raw)\n"
                "    if msg.get('type') == 'control_request' and msg.get('request', {}).get('subtype') == 'initialize':\n"
                "        rid = msg['request_id']\n"
                "        print(json.dumps({'type': 'control_response', 'response': {'subtype': 'success', 'request_id': rid, 'response': {'commands': [], 'agents': [], 'output_style': 'default', 'available_output_styles': ['default'], 'models': [{'value': 'claude-sonnet-4-6', 'displayName': 'Sonnet', 'description': 'S'}], 'account': {'apiProvider': 'firstParty', 'subscriptionType': 'Claude Max'}, 'claude_code_version': '2.1.257', 'remote_control_available': False, 'remote_control_auto_enable': False, 'ide_rc_auto_enable_gate': False, 'current_permission_mode': 'default'}}}), flush=True)\n"
                "        print(json.dumps({'type': 'system', 'subtype': 'init', 'session_id': sid, 'cwd': '/sandbox', 'tools': [], 'mcp_servers': [], 'model': 'claude-sonnet-4-6', 'permissionMode': 'default', 'slash_commands': [], 'skills': [], 'apiKeySource': 'none', 'claude_code_version': '2.1.257', 'plugins': [], 'uuid': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'}), flush=True)\n"
                "    elif msg.get('type') == 'user':\n"
                "        print(json.dumps({'type': 'stream_event', 'session_id': sid, 'event': {'type': 'message_start', 'message': {'id': 'msg_1', 'role': 'assistant', 'model': 'claude-sonnet-4-6', 'usage': {'input_tokens': 10, 'output_tokens': 1}}}}), flush=True)\n"
                "        for _ in range(20):\n"
                "            print(json.dumps({'type': 'stream_event', 'session_id': sid, 'event': {'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': 'word ' * 200}}}), flush=True)\n"
                "        for i in range(0, len(tok), 5):\n"
                "            print(json.dumps({'type': 'stream_event', 'session_id': sid, 'event': {'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': tok[i:i+5]}}}), flush=True)\n"
                "        time.sleep(0.25)\n"
                "        print(json.dumps({'type': 'stream_event', 'session_id': sid, 'event': {'type': 'content_block_stop', 'index': 0}}), flush=True)\n"
                "        time.sleep(2.0)\n",
                encoding="ascii",
            )
            fake_claude.chmod(0o700)
            store = OrdinaryHoldStore(state_dir / "holds", "claude", require_scope_key=True, sandbox_root=sbox)
            skey = store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"c5r4-coord-e2e")
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="personal", account_hold_key=ak, install_root=inst,
                binary_pin=t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", t2c_pin.compute_tree_digest(inst), "claude"),
                observed_claude_version="2.1.257", models=("claude-sonnet-4-6",), config_dir=account / "claude-cfg",
            )
            (account / "claude-cfg").mkdir(mode=0o700)
            from oc_claude import t2c_profiles as _t2c_prof_coord
            _t2c_prof_coord.write_billing_attestation(
                account,
                _t2c_prof_coord.prompt_billing_attestation(
                    label="personal", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox,
            )

            def _runner(*, snapshot, entrypoint, holder_argv, holder_env, derived_cwd, private_root):
                proc = subprocess.Popen(
                    list(holder_argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env=dict(holder_env), cwd=str(private_root / "empty-cwd"),
                )
                return t2c_session_adapter.SpawnedClaudeProcess(proc=proc, kill_fn=proc.kill)

            adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_dir, sandbox_root=sbox, state_root=state_dir,
                mounted_homes=(sbox,),
                profile_loader=lambda: {"personal": snap}, runner_factory=_runner,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            )
            stop_event = threading.Event()
            coordinator = session_broker._SessionSlotCoordinator(stop_event)
            spec = ProviderInstanceSpec(kind="claude", label="personal", enabled=True, auth_mode="subscription")
            pref = adapter.preflight_instance(spec)
            self.assertEqual(pref.readiness, ReadinessState.READY)
            bud = LaunchBudgetCoordinator().budget_for("claude--personal", "claude/personal")
            bud.bind_account_key(ak)

            slot_cm = adapter.open_slot(
                pref, slot_index=0, slot_root=slot_root, port=18080, worker_token="tok-coord-e2e",
                acknowledged_exposure_digest=None, on_revoke=coordinator.on_revoke, request_budget=bud,
            )
            handle = slot_cm.__enter__()
            coordinator.register_slot(slot_cm, handle, slot_root, allow_legacy=False)
            handle.activate_route()
            broker = handle.broker
            assert isinstance(broker, t2c_session_adapter.ClaudeT2cBroker)
            oid_live = next(iter(broker._allowed_opaque))
            try:
                def _open_stream(sock: socket.socket) -> None:
                    sock.connect(str(broker.socket_path))
                    sock.sendall(t2c_relay.PROOF_PREFIX + broker._proof)
                    req = json.dumps({
                        "worker_token": "tok-coord-e2e",
                        "argv": ["shim", f"--model={oid_live}"],
                        "cwd": "/sandbox",
                        "env": {
                            **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                            "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                        },
                    }).encode("utf-8")
                    sock.sendall(struct.pack("!I", len(req)) + req)

                def _recv_frame(sock: socket.socket) -> dict[str, object] | None:
                    hdr = b""
                    while len(hdr) < 4:
                        chunk = sock.recv(4 - len(hdr))
                        if not chunk:
                            return None
                        hdr += chunk
                    n = struct.unpack("!I", hdr)[0]
                    body = b""
                    while len(body) < n:
                        chunk = sock.recv(n - len(body))
                        if not chunk:
                            return None
                        body += chunk
                    return json.loads(body.decode("utf-8"))

                def _send_frame(sock: socket.socket, obj: dict[str, object]) -> None:
                    raw = (json.dumps(obj) + "\n").encode("utf-8")
                    sock.sendall(struct.pack("!I", len(raw)) + raw)

                s1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s1.settimeout(5.0)
                _open_stream(s1)
                _send_frame(s1, {
                    "type": "control_request", "request_id": "req-init",
                    "request": {
                        "subtype": "initialize", "appendSystemPrompt": "rules", "systemPromptSnapshot": False, "skills": [],
                        "hooks": {"PreToolUse": [{"hookCallbackIds": ["h0"]}], "PostToolUse": [{"hookCallbackIds": ["h1"]}]},
                    },
                })
                init_resp = _recv_frame(s1)
                self.assertEqual(init_resp["type"], "control_response", repr(init_resp))
                sys_init = _recv_frame(s1)
                self.assertEqual(sys_init["type"], "system")
                _send_frame(s1, {
                    "type": "user", "uuid": "33333333-3333-4333-8333-333333333333",
                    "parent_tool_use_id": None, "client_composed": True,
                    "message": {"role": "user", "content": [{"type": "text", "text": f"explain {ws_tok}"}]},
                })
                # Wait until broker enters verdict_pending (admissions closed, NOT yet revoked/torn down!)
                deadline = time.monotonic() + 3.0
                while not broker._admissions_closed.is_set() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(broker._admissions_closed.is_set())
                self.assertFalse(broker._revoked.is_set())
                self.assertFalse(stop_event.is_set())

                # Concurrent second stream during verdict_pending is refused immediately!
                s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s2.settimeout(3.0)
                try:
                    _open_stream(s2)
                    ref_s2 = _recv_frame(s2)
                    self.assertIsNotNone(ref_s2)
                    self.assertEqual(
                        ref_s2["errors"],
                        ["Claude route was revoked for this launch; start a fresh `oc-sandbox` launch to resume."],
                    )
                finally:
                    s2.close()

                # First stream receives the full Rule #2 explanation frame (with 0 token bytes)!
                received: list[dict[str, object]] = []
                try:
                    while True:
                        fr = _recv_frame(s1)
                        if fr is None:
                            break
                        received.append(fr)
                except OSError:
                    pass
                finally:
                    s1.close()
                raw_received = json.dumps(received)
                self.assertNotIn(ws_tok, raw_received)
                err_frames = [f for f in received if f.get("type") == "result" and f.get("is_error") is True]
                self.assertEqual(len(err_frames), 1, repr(received))
                self.assertEqual(err_frames[0]["errors"], [t2c_holder.SANDBOX_ECHOED_TOKEN_MESSAGE])
                self.assertIn("account remains usable", err_frames[0]["result"])
                self.assertIn("Start a new oc-sandbox launch", err_frames[0]["result"])

                # Now coordinator retires the slot cleanly with ZERO durable hold!
                self.assertTrue(stop_event.wait(timeout=5.0))
                self.assertTrue(broker._revoked.is_set())
                self.assertFalse(store.inspect_account(ak).held)
            finally:
                try:
                    self.assertIsNone(coordinator.teardown_all(None))
                finally:
                    coordinator.release_slot_root_pins()

    def test_verdict_pending_clocks_unexpected_revoke_and_broker_close_fd_safety(self):
        import json
        import secrets
        import socket
        import tempfile
        import threading
        import time
        from oc_claude import t2c_accounting, t2c_holder, t2c_launch, t2c_pin, t2c_session_adapter
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_keyed_account_key

        ws_tok = "sk-ant-api03-KNOWNWORKSPACETOKEN01234567"
        unk_tok = "sk-ant-api03-UNKNOWNLEAKEDTOKEN987654321"
        sid_h = "11111111-1111-4111-8111-111111111111"
        sid_a = "22222222-2222-4222-8222-222222222222"

        # 1. All 3 non-pending clocks (turn_wall_timeout, child_write_stall, post_interrupt_wait_timeout)
        #    MUST NOT end the I/O loop while verdict_pending is active; known token still resolves to Rule #2
        #    (0 hold) and unknown token still resolves to Rule #1 (durable hold).
        def _mk_holder(now_box: list[float], leaks: list) -> t2c_holder.ClaudeT2cHolder:
            cfg = t2c_holder.HolderConfig(
                holder_session_id=sid_h, session_alias=sid_a,
                initial_opaque_model="oc-claude-0000000000000001",
                initial_real_model="claude-sonnet-4-6",
                allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=({"value": "oc-claude-0000000000000001", "displayName": "Sonnet", "description": "Sonnet"},),
                pinned_claude_version="2.1.257", derived_cwd="/sandbox",
                tools_enabled=False, exit_after_normal_result=False,
                dispatch_wall_s=600.0, write_stall_s=30.0, post_interrupt_wait_s=10.0,
            )
            h = t2c_holder.ClaudeT2cHolder(cfg, clock=lambda: now_box[0], on_credential_leak=leaks.append)
            h._init_done = True
            h._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
            h._token_tripwire.record_sandbox_text(ws_tok)
            return h

        for clock_case in ("turn_wall", "child_write_stall", "post_interrupt"):
            for token_kind, full_tok, expect_code, expect_leaks in (
                ("known", ws_tok, "sandbox_echoed_token_shape", 0),
                ("unknown", unk_tok, "credential_shape_leaked", 1),
            ):
                now_box = [1000.0]
                leaks: list = []
                h = _mk_holder(now_box, leaks)
                h._turn_claim_open = True
                h._enter_verdict_pending(full_tok[:20], block_index=0, field="text", now=1000.0)
                io = t2c_holder._LoopIO(
                    sandbox_rfd=-1, sandbox_wfd=-1, c_in_fd=-1, c_out_fd=-1, c_err_fd=-1,
                    started_at=1000.0, last_tick_at=1000.0, seen_first_turn=True,
                )
                if clock_case == "turn_wall":
                    io.turn_wall_elapsed = 599.99
                elif clock_case == "child_write_stall":
                    io.to_child.extend(b"queued")
                    io.child_stall_since = 960.0
                else:
                    h._post_interrupt_deadline = 999.0
                now_box[0] = 1000.05
                self.assertIsNone(h._check_loop_clocks(io, now_box[0]), f"{clock_case}/{token_kind}")
                self.assertAlmostEqual(io.last_tick_at, 1000.05)
                term_line = json.dumps({
                    "type": "stream_event", "session_id": sid_h,
                    "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": f"{full_tok[20:]} end"}},
                }).encode("ascii") + b"\n"
                with self.assertRaises(t2c_launch.T2cRefusal) as ref_ctx:
                    h.process_child_line(term_line, write_child=lambda _: None, write_sandbox=lambda _: None)
                self.assertEqual(ref_ctx.exception.code, expect_code, f"{clock_case}/{token_kind}")
                out = h.handle_refusal(ref_ctx.exception, kill_child=lambda: None, write_sandbox=lambda _: None)
                self.assertTrue(out.route_retired)
                self.assertEqual(len(leaks), expect_leaks, f"{clock_case}/{token_kind}")

        # 2. Unexpected exception in holder.run_subprocess_session while _admissions_closed is set still revokes broker!
        # 3. Single-owner FD safety in ClaudeT2cBroker.close(): active client thread closes its own socket after shutdown(SHUT_RDWR).
        with tempfile.TemporaryDirectory(prefix="oc-t2c-broker-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "sbox"
            holds = base / "holds"
            inst = base / f"inst-{secrets.token_hex(8)}"
            cfg_d = base / "cfg-plain"
            for d in (sbox, holds, inst, cfg_d):
                d.mkdir(mode=0o700)
            ex = inst / "claude"
            ex.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            ex.chmod(0o700)
            store = OrdinaryHoldStore(holds, "claude", require_scope_key=True, sandbox_root=sbox)
            skey = store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"t2c-broker-acct")
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst,
                binary_pin=t2c_pin.ClaudeBinaryPin(t2c_launch.PINNED_SDK_VERSION, "2.1.257", t2c_pin.compute_tree_digest(inst), "claude"),
                observed_claude_version="2.1.257", models=("claude-sonnet-4-6",), config_dir=cfg_d,
            )
            from oc_claude import t2c_profiles as _t2c_prof_r5
            _t2c_prof_r5.write_billing_attestation(
                base,
                _t2c_prof_r5.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox,
            )
            rev_calls: list[int] = []
            brk = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "r5.sock", relay_proof=b"p" * 32,
                worker_token="tok-r5", allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(), hold_store=store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led"),
                request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
                tools_enabled=False, options=t2c_session_adapter.ClaudeBrokerOptions(on_revoke=lambda: rev_calls.append(1), runner_factory=lambda **_kw: t2c_session_adapter.SpawnedClaudeProcess(
                    proc=type("P", (), {})(), kill_fn=lambda: None, namespace_plan=None,
                )),
            )
            brk.start()
            try:
                # 2a. Active client connected to broker when close() runs -> clean shutdown + zero cross-thread FD close
                c_live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                c_live.settimeout(5.0)
                c_live.connect(str(brk.socket_path))
                deadline_c = time.monotonic() + 2.0
                while not brk.has_active_clients() and time.monotonic() < deadline_c:
                    time.sleep(0.01)
                self.assertTrue(brk.has_active_clients())
                brk.close()
                self.assertFalse(brk.has_active_clients())
                self.assertEqual(c_live.recv(16), b"")
                c_live.close()
            finally:
                brk.close()

            # 2b. Unexpected exception during run_subprocess_session while _admissions_closed is set -> revoke() called!
            brk2 = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=base / "r5-exc.sock", relay_proof=b"p" * 32,
                worker_token="tok-r5", allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(), hold_store=store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led2"),
                request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
                tools_enabled=False, options=t2c_session_adapter.ClaudeBrokerOptions(locks_dir=base / "locks", on_revoke=lambda: rev_calls.append(2), runner_factory=lambda **_kw: t2c_session_adapter.SpawnedClaudeProcess(
                    proc=SimpleNamespace(poll=lambda: 0), kill_fn=lambda: None, namespace_plan=None,
                )),
            )
            launch_obj = t2c_launch.validate_launch_inputs(
                ["shim", "--model=oc-claude-0000000000000001"],
                "/sandbox",
                {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
                expected_derived_cwd="/sandbox",
                allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
            )
            s_a, s_b = socket.socketpair()
            s_a.settimeout(5.0)
            s_b.settimeout(5.0)
            def _boom(self_h, *_args, **_kwargs):
                assert self_h._on_verdict_pending is not None
                self_h._on_verdict_pending()
                raise RuntimeError("unexpected_holder_crash")
            try:
                brk2._live_lock = store.acquire_live_slot(ak)
                brk2._locks_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
                with patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", _boom):
                    brk2._run_holder_session(s_a, ex, launch_obj, "oc-claude-0000000000000001", "claude-sonnet-4-6")
                with s_b.makefile("rb") as reader:
                    size = struct.unpack("!I", reader.read(4))[0]
                    result = json.loads(reader.read(size))
                self.assertTrue(result["is_error"])
                self.assertIn("recover-hold", result["result"])
                self.assertTrue(brk2._admissions_closed.is_set())
                self.assertTrue(brk2._revoked.is_set())
                self.assertEqual(rev_calls, [2])
                self.assertEqual(store.inspect_account(ak).reason, "ambiguous_send_hold")
            finally:
                s_a.close()
                s_b.close()
                brk2.close()

    def test_adapter_slot_credential_leak_latches_durable_hold_and_revokes_broker(self):
        """Adapter open_slot wires holder on_credential_leak to durable hold on disk and broker revocation."""
        import socket
        import struct
        import subprocess
        import sys
        import time
        from oc_claude import t2c_launch, t2c_pin, t2c_session_adapter
        from oc_providers.contracts import ProviderInstanceSpec, ReadinessState
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_keyed_account_key

        with tempfile.TemporaryDirectory(prefix="oc-c5-cred-leak-") as td:
            base = Path(td).resolve()
            base.chmod(0o700)
            cfg_root = base / "cfg"
            sbox_root = base / "sbox"
            state_root = base / "state"
            home_dir = base / "home"
            for d in (cfg_root, sbox_root, state_root, home_dir):
                d.mkdir(mode=0o700)
            holds_root = state_root / "holds"
            holds_root.mkdir(mode=0o700)
            hold_store = OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox_root)
            skey = hold_store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"leak-acct")
            account = state_root / "profiles" / "work"
            cfg_acct = account / "cfg"
            inst_dir = account / "inst"
            for folder in (account.parent, account, cfg_acct, inst_dir):
                folder.mkdir(mode=0o700)
            exe = inst_dir / "claude"
            exe.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            exe.chmod(0o700)
            fake_pin = t2c_pin.ClaudeBinaryPin(
                sdk_version=t2c_launch.PINNED_SDK_VERSION,
                claude_version="2.1.257",
                tree_sha256=t2c_pin.compute_tree_digest(inst_dir),
                entrypoint_relpath="claude",
            )
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst_dir,
                binary_pin=fake_pin, observed_claude_version="2.1.257",
                models=("claude-sonnet-4-6",), config_dir=cfg_acct,
            )

            leak_secret = "sk-ant-api03-ADAPTERWIRINGLEAK9999"
            leak_script = (
                "import json,sys\n"
                "sys.stdin.readline()\n"
                f"print(json.dumps({{'type':'system','subtype':'init','session_id':'s-leak','model':'claude-sonnet-4-6','note':'{leak_secret}'}}),flush=True)\n"
                "sys.stdin.readline()\n"
            )

            def _leaking_runner(**_kw):
                proc = subprocess.Popen(
                    [sys.executable, "-u", "-c", leak_script],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                return t2c_session_adapter.SpawnedClaudeProcess(
                    proc=proc, kill_fn=proc.kill, namespace_plan=None,
                )

            (sbox_root / "app").mkdir(parents=True, mode=0o700, exist_ok=True)
            adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                config_root=cfg_root, sandbox_root=sbox_root, state_root=state_root, home_dir=home_dir,
                mounted_homes=(sbox_root,),
                profile_loader=lambda: {"work": snap}, runner_factory=_leaking_runner,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            )
            from oc_claude import t2c_profiles as _t2c_prof_leak
            _t2c_prof_leak.write_billing_attestation(
                account,
                _t2c_prof_leak.prompt_billing_attestation(
                    label="work", account_hold_key=ak, prompt_fn=lambda _p: "y", ttl_days=30,
                ),
                sandbox_root=sbox_root,
            )
            adapter.configure_launch_context(derived_cwd="/sandbox/app", claude_slot_count=1)
            spec = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription", tools="off")
            pf = adapter.preflight_instance(spec)
            self.assertEqual(pf.readiness, ReadinessState.READY)

            tok = "tok-leak"
            oid = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6")
            revoked: list[int] = []
            revoke_notified = threading.Event()

            def on_revoke(slot_index):
                revoked.append(slot_index)
                revoke_notified.set()

            self.assertFalse(hold_store.inspect_account(ak).held)

            with adapter.open_slot(
                pf, slot_index=0, slot_root=base / "slot0", port=8401, worker_token=tok,
                acknowledged_exposure_digest=None, on_revoke=on_revoke,
                request_budget=LaunchBudgetCoordinator().budget_for("claude--work", "claude/work"),
            ) as handle:
                handle.activate_route()
                received = bytearray()
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(3.0)
                    client.connect(str(handle.job.provider_socket))
                    open_payload = json.dumps({
                        "worker_token": tok,
                        "argv": ["shim", f"--model={oid}"],
                        "cwd": "/sandbox/app",
                        "env": {
                            **t2c_launch.EXPECTED_SDK_ENV_CONSTANTS,
                            "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR,
                        },
                    }).encode("ascii")
                    client.sendall(
                        t2c_session_adapter.PROOF_PREFIX
                        + handle.job.relay_proof
                        + struct.pack("!I", len(open_payload))
                        + open_payload
                    )
                    init_line = (json.dumps({
                        "type": "control_request",
                        "request_id": "init-leak",
                        "request": {
                            "subtype": "initialize",
                            "appendSystemPrompt": "rules",
                            "systemPromptSnapshot": False,
                            "skills": [],
                            "hooks": {
                                "PreToolUse": [{"hookCallbackIds": ["h0"]}],
                                "PostToolUse": [{"hookCallbackIds": ["h1"]}],
                            },
                        },
                    }) + "\n").encode("ascii")
                    client.sendall(struct.pack("!I", len(init_line)) + init_line)
                    while True:
                        chunk = client.recv(4096)
                        if not chunk:
                            break
                        received.extend(chunk)
                self.assertNotIn(leak_secret.encode("ascii"), bytes(received))
                self.assertTrue(revoke_notified.wait(timeout=2.0))
                self.assertTrue(handle.broker._revoked.is_set())
                self.assertEqual(revoked, [0])

            held_after = hold_store.inspect_account(ak)
            self.assertTrue(held_after.held)
            self.assertEqual(held_after.reason, "ambiguous_send_hold")

    def test_holder_private_paths_catches_linked_and_bind_mounted_home_spellings(self):
        """HolderPrivatePaths must scrub and tripwire both spellings of a linked or bind-mounted host home."""
        from oc_claude import t2c_session_adapter
        from oc_claude.t2c_protocol import PrivatePathTripwire

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            real_home = base / "var_home" / "u"
            real_home.mkdir(parents=True, mode=0o700)
            link_root = base / "home"
            link_root.symlink_to(base / "var_home")
            linked_home = link_root / "u"

            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work",
                account_hold_key="acct-1",
                install_root=linked_home / "bin-0123456789abcdef",
                config_dir=linked_home / "cfg",
                binary_pin=None,
                observed_claude_version="1.0.0",
                models=("claude-sonnet-4-6",),
            )
            broker = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap,
                socket_path=base / "b.sock",
                relay_proof=b"0" * 32,
                worker_token="tok",
                allowed_opaque_models={"oc-claude-0000000000000001": "claude-sonnet-4-6"},
                projected_models=(),
                hold_store=None,  # type: ignore[arg-type]
                rolling_ledger=None,  # type: ignore[arg-type]
                request_budget=None,
                tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(work_root=base / "work", host_home=linked_home),
            )
            priv_root = linked_home / "work" / "spawn-0123456789abcdef"
            hp = broker._build_holder_private_paths(priv_root)

            # Metadata scrubbing catches BOTH linked and resolved home spellings
            self.assertIn(str(linked_home), hp.known_paths)
            self.assertIn(str(real_home), hp.known_paths)
            self.assertNotIn(str(real_home), hp.scrub_metadata(f"err at {real_home}/secret.txt"))
            self.assertNotIn(str(linked_home), hp.scrub_metadata(f"err at {linked_home}/secret.txt"))
            # Randomized private_root leak via the alternate (resolved) spelling trips PrivatePathTripwire
            alt_priv = f"{real_home}/work/spawn-0123456789abcdef"
            self.assertIn(alt_priv, hp.private_paths)
            tw = PrivatePathTripwire(hp)
            with self.assertRaises(Exception):
                tw.check_text(f"leaked {alt_priv}/tok", message_type="result", field="text")

            # Bind-mount counterpart (/home/<u> <-> /var/home/<u>) when /home is not a symlink (e.g. devbox)
            real_st = os.stat(real_home)
            def _same_dev_ino_stat(p, *args, **kwargs):
                if str(p) in ("/home/tester", "/var/home/tester"):
                    return real_st
                raise FileNotFoundError(str(p))

            with (
                unittest.mock.patch.object(t2c_session_adapter.os, "stat", side_effect=_same_dev_ino_stat),
                unittest.mock.patch.object(Path, "resolve", lambda self, strict=False: self),
            ):
                self.assertEqual(
                    t2c_session_adapter._home_spellings(Path("/home/tester")),
                    ("/home/tester", "/var/home/tester"),
                )
                self.assertEqual(
                    t2c_session_adapter._home_spellings(Path("/var/home/tester")),
                    ("/var/home/tester", "/home/tester"),
                )
                self.assertEqual(
                    t2c_session_adapter._home_spellings(Path("/var/home/missing")),
                    ("/var/home/missing",),
                )

    def test_p16_single_holder_serialization_multi_waiter_wakeup_and_real_entry_disclosure(self):
        """Point 16: <=1 live holder per profile, multi-waiter close/revoke/admissions wakeup, P3-1..P3-3."""
        import io
        import secrets
        import select
        import socket
        import struct
        import threading
        from contextlib import nullcontext
        from types import SimpleNamespace
        from oc_claude import t2c_accounting, t2c_launch, t2c_pin, t2c_session_adapter
        from oc_openai import session_admission as admission
        from oc_openai import session_broker as broker_mod
        from oc_openai.cli import StreamTerminal
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import ProviderInstanceSpec
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_keyed_account_key

        with tempfile.TemporaryDirectory(prefix="oc-p16-") as td:
            base = Path(td)
            base.chmod(0o700)
            sbox = base / "sandbox"
            (sbox / "construct").mkdir(parents=True)
            state = base / "state"
            holds_dir = state / "holds"
            pdir = state / "profiles" / "work"
            inst_dir = pdir / "bin"
            cfg_dir = pdir / "cfg"
            for d in (state, holds_dir, pdir.parent, pdir, inst_dir, cfg_dir):
                d.mkdir(parents=True, mode=0o700, exist_ok=True)
            try:
                ep = inst_dir / "claude"
                ep.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                ep.chmod(0o500)
                inst_dir.chmod(0o500)
                pin = t2c_pin.ClaudeBinaryPin(
                    sdk_version=t2c_pin.PINNED_SDK_VERSION,
                    claude_version=t2c_launch.CLAUDE_WIRE_COUNT_VERSION,
                    tree_sha256=t2c_pin.compute_tree_digest(inst_dir),
                    entrypoint_relpath="claude",
                )
            except BaseException:
                inst_dir.chmod(0o700)
                raise
            self.addCleanup(lambda: inst_dir.exists() and inst_dir.chmod(0o700))
            hold_store = OrdinaryHoldStore(holds_dir, "claude", require_scope_key=True, sandbox_root=sbox)
            skey = hold_store.load_or_create_scope_key()
            ak = derive_keyed_account_key("claude", skey, b"p16-acct")
            now_u = int(time.time())
            att_file = pdir / "billing-attestation.json"
            att_file.write_text(
                json.dumps({
                    "version": 1, "label": "work", "account_hold_key": ak,
                    "extra_usage_enabled": False, "allow_extra_usage_overage": False,
                    "attested_at_unix": now_u, "expires_at_unix": now_u + 86_400,
                }) + "\n",
                encoding="utf-8",
            )
            att_file.chmod(0o600)
            snap = t2c_session_adapter.ClaudeProfileSnapshot(
                label="work", account_hold_key=ak, install_root=inst_dir,
                config_dir=cfg_dir, binary_pin=pin, observed_claude_version=pin.claude_version,
                models=("claude-sonnet-4-6",),
            )
            tok = "tok-p16"
            oid = t2c_session_adapter.claude_opaque_model_id("claude--work", "claude-sonnet-4-6")
            good_open = json.dumps({
                "worker_token": tok,
                "argv": ["shim", f"--model={oid}"],
                "cwd": "/sandbox",
                "env": {**t2c_launch.EXPECTED_SDK_ENV_CONSTANTS, "CLAUDE_CONFIG_DIR": t2c_launch.SANDBOX_EMPTY_CLAUDE_CONFIG_DIR},
            }).encode("ascii")

            def _send_open(sock_path: Path, proof: bytes) -> bytes:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                    c.settimeout(5.0)
                    c.connect(str(sock_path))
                    c.sendall(t2c_session_adapter.PROOF_PREFIX + proof + struct.pack("!I", len(good_open)) + good_open)
                    chunks: list[bytes] = []
                    while True:
                        try:
                            data = c.recv(4096)
                        except OSError:
                            break
                        if not data:
                            break
                        chunks.append(data)
                    return b"".join(chunks)

            # 1. P3-1: Explicit oversized spawn_limiter (max_live=2) rejected with ValueError
            bud4 = LaunchBudgetCoordinator().budget_for("claude--work", "claude/work", max_concurrent=4)
            with self.assertRaises(ValueError):
                t2c_session_adapter.ClaudeT2cBroker(
                    snapshot=snap, socket_path=base / "bad.sock", relay_proof=b"a" * 32,
                    worker_token=tok, allowed_opaque_models={oid: "claude-sonnet-4-6"},
                    projected_models=(), hold_store=hold_store,
                    rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-bad"),
                    request_budget=bud4, tools_enabled=False,
                    options=t2c_session_adapter.ClaudeBrokerOptions(spawn_limiter=SimpleNamespace(max_live=2)),
                )

            # 2. Single-holder serialization (<=1 live holder even when budget requests 4): Call 2 waits cleanly for Call 1
            live_lock = threading.Lock()
            live_now = [0]
            max_live_seen = [0]
            call1_started = threading.Event()
            release_call1 = threading.Event()
            calls_completed = [0]

            def _serial_holder(self_brk, conn, *_a, **_kw):
                with live_lock:
                    live_now[0] += 1
                    max_live_seen[0] = max(max_live_seen[0], live_now[0])
                    idx = calls_completed[0] + 1
                try:
                    if idx == 1:
                        call1_started.set()
                        release_call1.wait(timeout=5.0)
                    with live_lock:
                        calls_completed[0] += 1
                    t2c_session_adapter._send_framed_line(conn, json.dumps({"type": "result", "idx": idx}).encode("utf-8"))
                finally:
                    with live_lock:
                        live_now[0] -= 1

            proof1 = secrets.token_bytes(32)
            sock1 = base / "s1.sock"
            brk1 = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=sock1, relay_proof=proof1, worker_token=tok,
                allowed_opaque_models={oid: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-1"),
                request_budget=bud4, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    profile_dir=pdir, sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            self.assertEqual(brk1._spawn_limiter.max_live, 1)
            brk1.start()
            try:
                with unittest.mock.patch.object(t2c_session_adapter.ClaudeT2cBroker, "_run_holder_session", _serial_holder):
                    res: list[bytes] = [b"", b""]
                    t1 = threading.Thread(target=lambda: res.__setitem__(0, _send_open(sock1, proof1)))
                    t2 = threading.Thread(target=lambda: res.__setitem__(1, _send_open(sock1, proof1)))
                    t1.start()
                    self.assertTrue(call1_started.wait(timeout=3.0))
                    t2.start()
                    time.sleep(0.05)
                    self.assertEqual(max_live_seen[0], 1)
                    release_call1.set()
                    t1.join(timeout=3.0)
                    t2.join(timeout=3.0)
                self.assertEqual(max_live_seen[0], 1)
                self.assertEqual(calls_completed[0], 2)
                self.assertIn(b'"result"', res[0])
                self.assertIn(b'"result"', res[1])
            finally:
                brk1.close()

            # 3. Queue-full refusal reports live values ("1 live, 0 waiting") cleanly
            proof_q = secrets.token_bytes(32)
            sock_q = base / "sq.sock"
            q_started = threading.Event()
            q_release = threading.Event()

            def _hold_q(self_brk, conn, *_a, **_kw):
                q_started.set()
                q_release.wait(timeout=5.0)
                t2c_session_adapter._send_framed_line(conn, json.dumps({"type": "result"}).encode("utf-8"))

            brk_q = t2c_session_adapter.ClaudeT2cBroker(
                snapshot=snap, socket_path=sock_q, relay_proof=proof_q, worker_token=tok,
                allowed_opaque_models={oid: "claude-sonnet-4-6"}, projected_models=(),
                hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / "led-q"),
                request_budget=bud4, tools_enabled=False,
                options=t2c_session_adapter.ClaudeBrokerOptions(
                    spawn_limiter=t2c_accounting.SpawnRateLimiter(max_live=1, max_waiters=0),
                    profile_dir=pdir, sandbox_root=sbox,
                    version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                ),
            )
            brk_q.start()
            try:
                with unittest.mock.patch.object(t2c_session_adapter.ClaudeT2cBroker, "_run_holder_session", _hold_q):
                    t_hold = threading.Thread(target=lambda: _send_open(sock_q, proof_q))
                    t_hold.start()
                    self.assertTrue(q_started.wait(timeout=3.0))
                    raw_full = _send_open(sock_q, proof_q)
                    self.assertIn(b"Claude spawn queue is full", raw_full)
                    self.assertIn(b"1 live, 0 waiting", raw_full)
                    q_release.set()
                    t_hold.join(timeout=3.0)
            finally:
                brk_q.close()

            # 4. P2-1: Multi-waiter immediate wakeup on close(), revoke(), and close_new_admissions()
            for action in ("close", "revoke", "close_new_admissions"):
                proof_w = secrets.token_bytes(32)
                sock_w = base / f"sw-{action}.sock"
                active_ev = threading.Event()
                unblock_active = threading.Event()

                def _park_holder(self_brk, conn, *_a, **_kw):
                    active_ev.set()
                    unblock_active.wait(timeout=5.0)

                brk_w = t2c_session_adapter.ClaudeT2cBroker(
                    snapshot=snap, socket_path=sock_w, relay_proof=proof_w, worker_token=tok,
                    allowed_opaque_models={oid: "claude-sonnet-4-6"}, projected_models=(),
                    hold_store=hold_store, rolling_ledger=t2c_accounting.DurableRollingLedger(base / f"led-{action}"),
                    request_budget=bud4, tools_enabled=False,
                    options=t2c_session_adapter.ClaudeBrokerOptions(
                        profile_dir=pdir, sandbox_root=sbox,
                        version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
                    ),
                )
                brk_w.start()
                try:
                    with unittest.mock.patch.object(t2c_session_adapter.ClaudeT2cBroker, "_run_holder_session", _park_holder):
                        w_out: list[bytes] = [b"", b""]
                        ta = threading.Thread(target=lambda: _send_open(sock_w, proof_w))
                        tw1 = threading.Thread(target=lambda: w_out.__setitem__(0, _send_open(sock_w, proof_w)))
                        tw2 = threading.Thread(target=lambda: w_out.__setitem__(1, _send_open(sock_w, proof_w)))
                        ta.start()
                        self.assertTrue(active_ev.wait(timeout=3.0))
                        tw1.start()
                        tw2.start()
                        # Wait until both waiters are queued inside SpawnRateLimiter (30s wait)
                        wait_dl = time.monotonic() + 3.0
                        while brk_w._spawn_limiter._waiters < 2 and time.monotonic() < wait_dl:
                            time.sleep(0.01)
                        self.assertEqual(brk_w._spawn_limiter._waiters, 2)
                        t0 = time.monotonic()
                        if action == "close":
                            # Delay active holder exit slightly so queued waiters MUST wake from close()'s wake_waiters()
                            unblock_timer = threading.Timer(0.15, unblock_active.set)
                            unblock_timer.start()
                            try:
                                brk_w.close()
                            finally:
                                unblock_timer.cancel()
                            tw1.join(timeout=2.0)
                            tw2.join(timeout=2.0)
                            ta.join(timeout=2.0)
                            elapsed = time.monotonic() - t0
                            self.assertLess(elapsed, 2.0, f"{action} took {elapsed:.2f}s waiting on queued waiters")
                            # Clean live-lock release unlinked live-*.lock
                            acct_dir = holds_dir / ak
                            live_files = list(acct_dir.glob("live-*.lock")) if acct_dir.exists() else []
                            self.assertEqual(live_files, [])
                        else:
                            if action == "revoke":
                                brk_w.revoke("lease_ended")
                            else:
                                brk_w.close_new_admissions()
                            # Join BOTH queued waiters BEFORE unblocking active holder: proves wake_waiters() wakes them immediately!
                            tw1.join(timeout=1.5)
                            tw2.join(timeout=1.5)
                            elapsed = time.monotonic() - t0
                            self.assertFalse(tw1.is_alive(), f"{action} waiter 1 stayed parked while active holder ran")
                            self.assertFalse(tw2.is_alive(), f"{action} waiter 2 stayed parked while active holder ran")
                            self.assertLess(elapsed, 1.5, f"{action} took {elapsed:.2f}s waiting on queued waiters")
                            unblock_active.set()
                            ta.join(timeout=3.0)
                            for idx, raw in enumerate(w_out):
                                self.assertIn(b"Claude launch is closing or revoked", raw, f"{action} waiter {idx}: {raw!r}")
                                self.assertIn(b"closing or revoked", raw, f"{action} waiter {idx}: {raw!r}")
                finally:
                    unblock_active.set()
                    brk_w.close()

            # 5. Real-entry local launch through run_admission_session() discloses Claude concurrency=1 ceiling
            spec = ProviderInstanceSpec("claude", "work", True, "subscription")
            prov_cfg = ProviderConfig((spec,), {}, LaunchDefaults())
            adapter = t2c_session_adapter.ClaudeT2cSessionAdapter(
                home_dir=base, config_root=base, sandbox_root=sbox, state_root=state,
                mounted_homes=(sbox,),
                profile_loader=lambda: {"work": snap},
                scan_credentials=False,
                version_probe_fn=lambda r, p: (p.claude_version, t2c_pin.compute_tree_digest(r)),
            )
            intent = {
                "instance": "default", "cwd": "construct", "provider_filter": "claude/work",
                "cli_ui_mode": "mini", "workspace_mode": "automatic", "caller_cwd": "/tmp/work",
                "lifecycle_dir": str(state), "sandbox": str(sbox),
                "worktree_repo": "", "worktree_branch": "",
            }
            req_fd, send_fd = os.pipe()
            recv_fd, reply_fd = os.pipe()
            channel = admission.AdmissionChannel(req_fd, reply_fd, os.getppid())
            out_buf, err_buf = io.StringIO(), io.StringIO()
            term = StreamTerminal(io.StringIO("n\n"), out_buf, err_buf)
            os.write(send_fd, json.dumps(intent).encode("ascii") + b"\n")
            try:
                with (
                    unittest.mock.patch.object(admission.AdmissionTerminal, "confirm", return_value=False),
                    unittest.mock.patch.object(broker_mod, "_qualify_session", return_value=0),
                    unittest.mock.patch.object(admission, "load_managed_provider_config_with_digest", return_value=(prov_cfg, "d" * 64)),
                    unittest.mock.patch.object(broker_mod, "_resolve_adapters_and_lock_dir", return_value=({"claude": adapter}, state)),
                    unittest.mock.patch.object(admission, "_lifecycle_guard", return_value=nullcontext()),
                    unittest.mock.patch.object(admission, "_report_prepared_workspace"),
                    unittest.mock.patch.object(broker_mod, "_run_admitted_session") as run_sess,
                ):
                    rc = admission.run_admission_session(channel, term)
                self.assertEqual(rc, 1)
                run_sess.assert_not_called()
                self.assertEqual(select.select([recv_fd], [], [], 0)[0], [])
                self.assertIn(
                    "1 concurrent (serialized for single-use token safety; Claude ceiling is 1 live spawn)",
                    out_buf.getvalue(),
                )
            finally:
                channel.finish()
                for fd in (req_fd, send_fd, reply_fd, recv_fd):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def test_pre_init_refusal_bounded_read_request_id_validation_and_stop_abort(self) -> None:
        """Package 4: bounded pre-init read answers valid initialize, rejects bad request_id/oversize/EOF/timeout/stop."""
        import struct
        import threading
        from oc_claude import t2c_launch, t2c_protocol, t2c_session_adapter

        def _recv_all_frames(sock: socket.socket) -> list[dict[str, object]]:
            sock.settimeout(1.0)
            out: list[dict[str, object]] = []
            while True:
                hdr = b""
                while len(hdr) < 4:
                    ch = sock.recv(4 - len(hdr))
                    if not ch:
                        return out
                    hdr += ch
                flen = struct.unpack("!I", hdr)[0]
                body = b""
                while len(body) < flen:
                    ch = sock.recv(flen - len(body))
                    if not ch:
                        return out
                    body += ch
                out.append(json.loads(body.decode("utf-8")))

        # 1. Valid initialize -> sends control_response(subtype="error") followed by error result frame
        c1, s1 = socket.socketpair()
        try:
            init_line = t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "init-ok-1", "request": {"subtype": "initialize"},
            })
            c1.sendall(struct.pack("!I", len(init_line)) + init_line)
            t2c_session_adapter._send_pre_init_refusal(s1, "Profile is busy; retry later.", timeout_s=0.2)
            s1.close()
            frames = _recv_all_frames(c1)
            self.assertEqual(len(frames), 2)
            self.assertEqual(frames[0]["type"], "control_response")
            self.assertEqual(frames[0]["response"], {"subtype": "error", "request_id": "init-ok-1", "error": "Profile is busy; retry later."})
            self.assertEqual(frames[1]["type"], "result")
            self.assertEqual(frames[1]["errors"], ["Profile is busy; retry later."])
            self.assertEqual(frames[1]["result"], "Profile is busy; retry later.")
        finally:
            c1.close()
            s1.close()

        # 2. Invalid request_id, non-initialize frame, malformed JSON, flen==0, flen>MAX_INITIALIZE_BYTES -> no control_response
        bad_payloads = [
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "bad id\n", "request": {"subtype": "initialize"}}),
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "a" * 129, "request": {"subtype": "initialize"}}),
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": 123, "request": {"subtype": "initialize"}}),
            t2c_protocol.encode_t2c_line({"type": "control_request", "request_id": "r1", "request": {"subtype": "set_model"}}),
            t2c_protocol.encode_t2c_line({"type": "user", "message": {"role": "user", "content": []}}),
            b"not-valid-json\n",
        ]
        for pay in bad_payloads:
            cx, sx = socket.socketpair()
            try:
                cx.sendall(struct.pack("!I", len(pay)) + pay)
                t2c_session_adapter._send_pre_init_refusal(sx, "Refused cleanly.", timeout_s=0.1)
                sx.close()
                frames = _recv_all_frames(cx)
                self.assertEqual(len(frames), 1, f"bad payload {pay!r} must not emit control_response: {frames}")
                self.assertEqual(frames[0]["type"], "result")
                self.assertEqual(frames[0]["errors"], ["Refused cleanly."])
            finally:
                cx.close()
                sx.close()

        for bad_len in (0, t2c_protocol.MAX_INITIALIZE_BYTES + 1):
            cx, sx = socket.socketpair()
            try:
                cx.sendall(struct.pack("!I", bad_len))
                self.assertIsNone(t2c_session_adapter._try_read_pending_init_request_id(sx, timeout_s=0.1))
            finally:
                cx.close()
                sx.close()

        # 3. EOF, timeout, and stop_event abort
        c_eof, s_eof = socket.socketpair()
        try:
            c_eof.sendall(b"\x00\x00")
            c_eof.shutdown(socket.SHUT_WR)
            self.assertIsNone(t2c_session_adapter._try_read_pending_init_request_id(s_eof, timeout_s=0.1))
        finally:
            c_eof.close()
            s_eof.close()

        c_to, s_to = socket.socketpair()
        try:
            self.assertIsNone(t2c_session_adapter._try_read_pending_init_request_id(s_to, timeout_s=0.04))
        finally:
            c_to.close()
            s_to.close()

        c_st, s_st = socket.socketpair()
        try:
            stop_ev = threading.Event()
            stop_ev.set()
            self.assertIsNone(t2c_session_adapter._try_read_pending_init_request_id(s_st, timeout_s=2.0, stop_event=stop_ev))
        finally:
            c_st.close()
            s_st.close()

        # 4. Authenticated _serve_client T2cRefusal (invalid launch argv after valid handshake) answers waiting initialize
        c_auth, s_auth = socket.socketpair()
        try:
            fake_brk = object.__new__(t2c_session_adapter.ClaudeT2cBroker)
            fake_brk._lock = threading.Lock()
            fake_brk._clients = {s_auth}
            fake_brk._wait_abort_event = threading.Event()
            fake_brk._authenticate_handshake = lambda _c: {"worker_token": "t", "argv": [], "cwd": "/sandbox", "env": {}}
            fake_brk._handle_authenticated_stream = lambda _c, _o: (_ for _ in ()).throw(
                t2c_launch.T2cRefusal("invalid_launch_argv", direction="sandbox_to_holder", message_type="handshake")
            )
            init_line2 = t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "init-auth-1", "request": {"subtype": "initialize"},
            })
            c_auth.sendall(struct.pack("!I", len(init_line2)) + init_line2)
            fake_brk._serve_client(s_auth)
            frames_auth = _recv_all_frames(c_auth)
            self.assertEqual(len(frames_auth), 2)
            self.assertEqual(frames_auth[0]["type"], "control_response")
            self.assertEqual(frames_auth[0]["response"]["request_id"], "init-auth-1")
            expected_auth_msg = (
                "Claude launch refused (invalid_launch_argv); "
                "inspect launch arguments or start a fresh `oc-sandbox` launch."
            )
            self.assertEqual(frames_auth[0]["response"]["error"], expected_auth_msg)
            self.assertEqual(frames_auth[1]["type"], "result")
            self.assertEqual(frames_auth[1]["errors"], [expected_auth_msg])
            self.assertEqual(
                t2c_session_adapter._format_authenticated_refusal_message(
                    t2c_launch.T2cRefusal("disallowed_ambient_env_var", field="ANTHROPIC_API_KEY", refusal_class="env")
                ),
                "Unset environment variable ANTHROPIC_API_KEY before starting Claude.",
            )
        finally:
            c_auth.close()
            s_auth.close()

        # 5. Durable hold pre-initialize refusal surfaces reason and recover-hold path in control_response and result.errors
        c_hold, s_hold = socket.socketpair()
        try:
            from oc_claude import t2c_accounting
            hold_msg = t2c_accounting.format_hold_message("work", "post_run_state_anomaly", finding_kind="post_run_scan_error")
            fake_hold = object.__new__(t2c_session_adapter.ClaudeT2cBroker)
            fake_hold._lock = threading.Lock()
            fake_hold._clients = {s_hold}
            fake_hold._wait_abort_event = threading.Event()
            fake_hold._authenticate_handshake = lambda _c: {"worker_token": "t", "argv": [], "cwd": "/sandbox", "env": {}}
            fake_hold._pre_spawn_refusal = lambda: ("post_run_state_anomaly", hold_msg)
            init_hold = t2c_protocol.encode_t2c_line({
                "type": "control_request", "request_id": "init-hold-1", "request": {"subtype": "initialize"},
            })
            c_hold.sendall(struct.pack("!I", len(init_hold)) + init_hold)
            fake_hold._serve_client(s_hold)
            frames_hold = _recv_all_frames(c_hold)
            self.assertEqual(len(frames_hold), 2)
            self.assertEqual(frames_hold[0]["type"], "control_response")
            self.assertEqual(frames_hold[0]["response"]["subtype"], "error")
            self.assertEqual(frames_hold[0]["response"]["request_id"], "init-hold-1")
            self.assertEqual(frames_hold[0]["response"]["error"], hold_msg)
            self.assertIn("recover-hold work", hold_msg)
            self.assertEqual(frames_hold[1]["type"], "result")
            self.assertEqual(frames_hold[1]["errors"], [hold_msg])
            self.assertEqual(frames_hold[1]["result"], hold_msg)
        finally:
            c_hold.close()
            s_hold.close()

    def test_pkg4_r2_pre_init_trickle_deadline_and_stop_abort_regression(self) -> None:
        """P2-1 regression: trickling pre-init peer cannot bypass deadline or stop_event; timeout restored & BlockingIOError handled."""
        import socket
        import struct
        import threading
        import time
        from oc_claude import t2c_session_adapter

        for use_stop in (False, True):
            c_tr, s_tr = socket.socketpair()
            stop_trickle = threading.Event()
            tr_thread: threading.Thread | None = None
            try:
                s_tr.settimeout(None)
                announced_len = 200_000
                c_tr.sendall(struct.pack("!I", announced_len))
                trickle_until = time.monotonic() + 0.45

                def _trickle(
                    peer: socket.socket = c_tr,
                    stop_flag: threading.Event = stop_trickle,
                    end_at: float = trickle_until,
                ) -> None:
                    while not stop_flag.is_set() and time.monotonic() < end_at:
                        try:
                            peer.sendall(b"x")
                        except OSError:
                            return
                        time.sleep(0.0005)

                tr_thread = threading.Thread(target=_trickle, daemon=True)
                tr_thread.start()
                stop_ev2 = threading.Event()
                if use_stop:
                    stop_ev2.set()
                t0 = time.monotonic()
                rid_tr = t2c_session_adapter._try_read_pending_init_request_id(
                    s_tr, timeout_s=0.05 if not use_stop else 2.0, stop_event=stop_ev2,
                )
                elapsed = time.monotonic() - t0
                self.assertIsNone(rid_tr)
                self.assertLess(elapsed, 0.20, f"trickling peer bypassed pre-init cap (use_stop={use_stop}, elapsed={elapsed:.3f}s)")
                self.assertIsNone(s_tr.gettimeout(), "socket timeout must be restored after _read_exact_pre_init")
            finally:
                stop_trickle.set()
                if tr_thread is not None:
                    tr_thread.join(timeout=1.0)
                c_tr.close()
                s_tr.close()

        # Spurious readiness -> BlockingIOError on non-blocking recv retries cleanly without raising
        c_sp, s_sp = socket.socketpair()
        try:
            orig_recv = s_sp.recv
            spurious_once = [True]

            class _SpuriousSock:
                def fileno(self) -> int:
                    return s_sp.fileno()

                def gettimeout(self) -> float | None:
                    return s_sp.gettimeout()

                def settimeout(self, val: float | None) -> None:
                    s_sp.settimeout(val)

                def setblocking(self, flag: bool) -> None:
                    s_sp.setblocking(flag)

                def recv(self, n: int) -> bytes:
                    if spurious_once[0]:
                        spurious_once[0] = False
                        raise BlockingIOError()
                    return orig_recv(n)

            c_sp.sendall(b"ABCD")
            got = t2c_session_adapter._read_exact_pre_init(
                _SpuriousSock(),  # type: ignore[arg-type]
                4,
                deadline=time.monotonic() + 1.0,
                stop_event=None,
            )
            self.assertEqual(got, b"ABCD")
        finally:
            c_sp.close()
            s_sp.close()


class TestClaudeAdapterCoverageGaps(_ModelFixture):
    def setUp(self):
        super().setUp()
        self.coord = LaunchBudgetCoordinator()
        self.budget = self.coord.budget_for(self.spec.scoped_id, "claude/work")
        self.budget.bind_account_key(self.key)
        self.brk = self.broker((_SHORT_MODEL,), budget=self.budget)
        self.brk._locks_dir.mkdir(mode=0o700)
        self.snapshot.config_dir.mkdir(mode=0o700)
        self.addCleanup(self.brk.close)
        self.enterContext(patch.object(self.brk, "_check_billing_attestation", return_value=(None, float("inf"))))
        self.oid = self.opaque(_SHORT_MODEL)
        self.launch = t2c_launch.LaunchInputs(self.oid, _SHORT_MODEL, None, None, None, "/sandbox", False, False, ())

    def peer_budget(self):
        peer = self.coord.budget_for("claude--peer", "claude/peer")
        peer.bind_account_key(self.key)
        return peer

    def refused_request(self, action):
        sender, receiver = socket.socketpair()
        with sender, receiver:
            receiver.shutdown(socket.SHUT_WR)
            action(sender)
            deadline = time.monotonic() + 2
            raw_size = session._read_exact_deadline(receiver, 4, deadline)
            size, = struct.unpack("!I", raw_size)
            result = json.loads(session._read_exact_deadline(receiver, size, deadline))
        self.assertTrue(result["is_error"])
        return result["result"]

    def assert_marker_remains(self, refusal):
        self.assertIn("marker remains", refusal)
        self.assertTrue(t2c_namespace.check_profile_run_open_marker(self.brk._locks_dir, self.snapshot.label))

    def run_under_profile_lock(self, sender):
        self.brk._run_under_profile_lock(sender, self.launch, t2c_launch.PINNED_SDK_VERSION, self.oid, _SHORT_MODEL)

    def run_holder(self, sender):
        self.brk._run_holder_session(sender, self.base / "claude", self.launch, self.oid, _SHORT_MODEL)

    @staticmethod
    def spawned_holder(*, kill=lambda: None, revoke_egress=None, exited=True):
        proc = unittest.mock.Mock()
        proc.poll.return_value = 0 if exited else None
        return session.SpawnedClaudeProcess(proc, kill, revoke_egress=revoke_egress)

    @staticmethod
    def start_holder_claim(holder):
        holder._init_done = True
        holder._correlator.mark_init_predicate_passed(tools=frozenset(), manifest_tools=None)
        holder.process_sandbox_line(
            TestClaudeTurnReservations.user(), write_child=lambda _line: None, write_sandbox=lambda _line: None,
        )

    def test_preexisting_peer_stop_rejects_admission_and_late_callback_stays_quiet(self):
        self.peer_budget().latch_hold("overage_hold")
        notified = threading.Event()
        with (
            patch.object(self.coord, "_dispatch_account_stop") as dispatch,
            patch.object(self.brk, "_on_revoke", side_effect=notified.set) as on_revoke,
        ):
            self.brk.start()
            self.assertTrue(notified.wait(timeout=2.0))
            self.assertIn("same Claude account was stopped", self.brk.post_exit_notice())
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(2.0)
                client.connect(str(self.brk.socket_path))
                self.assertEqual(client.recv(1), b"")
            self.brk.close()
            callback, = dispatch.call_args.args
            callback()
            on_revoke.assert_called_once_with()

    def test_peer_stop_during_spawn_cuts_new_egress_before_holder_runs(self):
        self.brk.start()
        cut = threading.Event()
        peer_budget = self.peer_budget()

        def spawn(**_kwargs):
            peer_budget.latch_hold("overage_hold")
            return self.spawned_holder(revoke_egress=cut.set)

        def run(_holder, _proc, *, stop_requested, confirm_child_stop, **_kwargs):
            self.assertTrue(stop_requested())
            self.assertTrue(cut.wait(timeout=2.0))
            confirm_child_stop()
            return t2c_holder.HolderOutcome("provider_revoked", child_stop_confirmed=True)

        with (
            patch.object(self.coord, "_dispatch_account_stop"),
            patch.object(self.brk, "_runner_factory", side_effect=spawn),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
        ):
            refusal = self.refused_request(self.run_holder)
        self.assertEqual(refusal, t2c_holder.ACCOUNT_STOPPED_MESSAGE)
        self.assertIn("same Claude account was stopped", self.brk.post_exit_notice())
        self.assertEqual(self.budget._used, 0)
        self.assertFalse(t2c_namespace.check_profile_run_open_marker(self.brk._locks_dir, self.snapshot.label))

    def test_revoked_after_profile_admission_is_stopped_before_spawn(self):
        def verify(_version):
            self.brk.revoke("lease_ended")
            return self.base / "claude"

        with (
            patch.object(self.brk, "_verify_installation_for_spawn", side_effect=verify),
            patch.object(self.brk, "_runner_factory", side_effect=AssertionError("revoked holder reached spawn")) as spawn,
        ):
            refusal = self.refused_request(self.run_under_profile_lock)
        self.assertIn("claude_route_revoked", refusal)
        self.assertIn("session lease ended", self.brk.post_exit_notice())
        self.assertFalse(t2c_namespace.check_profile_run_open_marker(self.brk._locks_dir, self.snapshot.label))
        spawn.assert_not_called()

    def test_revocation_after_marker_creation_still_leaves_no_spawn_or_marker(self):
        create = t2c_namespace.create_profile_run_open_marker

        def create_then_revoke(*args, **kwargs):
            marker = create(*args, **kwargs)
            self.assertTrue(marker.is_file())
            self.brk.revoke("lease_ended")
            return marker

        with (
            patch.object(self.brk, "_verify_installation_for_spawn", return_value=self.base / "claude"),
            patch.object(session, "create_profile_run_open_marker", side_effect=create_then_revoke),
        ):
            refusal = self.refused_request(self.run_under_profile_lock)
        self.assertIn("claude_route_revoked", refusal)
        self.assertFalse(t2c_namespace.check_profile_run_open_marker(self.brk._locks_dir, self.snapshot.label))

    def test_revocation_timer_does_not_charge_an_already_stopped_child(self):
        self.brk.start()
        child_stopped = threading.Event()
        release = threading.Event()

        def run(_holder, _proc, *, confirm_child_stop, **_kwargs):
            confirm_child_stop()
            child_stopped.set()
            self.assertTrue(release.wait(timeout=2.0))
            return t2c_holder.HolderOutcome("provider_revoked", child_stop_confirmed=True)

        sender, receiver = socket.socketpair()
        with (
            sender, receiver, ThreadPoolExecutor(max_workers=1) as pool,
            patch.object(self.brk, "_runner_factory", return_value=self.spawned_holder()),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
            patch.object(session.threading, "Timer") as timer,
        ):
            receiver.shutdown(socket.SHUT_WR)
            active = pool.submit(self.run_holder, sender)
            try:
                self.assertTrue(child_stopped.wait(timeout=2.0))
                self.brk.revoke("lease_ended")
                _delay, expire = timer.call_args.args
                expire()
                self.assertEqual(self.budget._used, 0)
                self.assertFalse(self.store.inspect_account(self.key).held)
            finally:
                release.set()
            active.result(timeout=2.0)
            self.assertFalse(t2c_namespace.check_profile_run_open_marker(self.brk._locks_dir, self.snapshot.label))

    def test_timer_callback_already_scheduled_when_last_holder_exits_is_idempotent(self):
        self.brk.start()
        entered = threading.Event()
        release = threading.Event()

        def run(_holder, _proc, *, confirm_child_stop, **_kwargs):
            entered.set()
            self.assertTrue(release.wait(timeout=2.0))
            confirm_child_stop()
            return t2c_holder.HolderOutcome("provider_revoked", child_stop_confirmed=True)

        sender, receiver = socket.socketpair()
        with (
            sender, receiver, ThreadPoolExecutor(max_workers=1) as pool,
            patch.object(self.brk, "_runner_factory", return_value=self.spawned_holder()),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
            patch.object(session.threading, "Timer") as timer,
            patch.object(self.brk, "_on_revoke") as on_revoke,
        ):
            receiver.shutdown(socket.SHUT_WR)
            active = pool.submit(self.run_holder, sender)
            try:
                self.assertTrue(entered.wait(timeout=2.0))
                self.brk.revoke("lease_ended")
                on_revoke.assert_not_called()
            finally:
                release.set()
            active.result(timeout=2.0)
            timer.return_value.cancel.assert_called_once_with()
            _delay, expire = timer.call_args.args
            expire()
            on_revoke.assert_called_once_with()
            self.assertEqual(self.budget._used, 0)
            self.assertFalse(self.store.inspect_account(self.key).held)

    def test_holder_settlement_after_revocation_deadline_charges_the_full_reservation(self):
        self.brk.start()
        claim_opened = threading.Event()
        settle_holder = threading.Event()
        allow_recovery = threading.Event()
        recovered = threading.Event()
        settle_expired = self.brk._settle_expired_streams

        def run(holder, _proc, *, confirm_child_stop, **_kwargs):
            self.start_holder_claim(holder)
            claim_opened.set()
            self.assertTrue(settle_holder.wait(timeout=2.0))
            holder._settle_open_claim_known((1, 1))
            self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")
            confirm_child_stop()
            return t2c_holder.HolderOutcome("provider_revoked", child_stop_confirmed=True)

        def delayed_recovery(streams):
            if allow_recovery.wait(timeout=2.0):
                settle_expired(streams)
                recovered.set()

        sender, receiver = socket.socketpair()
        with (
            sender, receiver, ThreadPoolExecutor(max_workers=1) as pool,
            patch.object(self.brk, "_runner_factory", return_value=self.spawned_holder()),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
            patch.object(session.threading, "Timer") as timer,
            patch.object(self.brk, "_settle_expired_streams", side_effect=delayed_recovery),
        ):
            receiver.shutdown(socket.SHUT_WR)
            active = pool.submit(self.run_holder, sender)
            try:
                self.assertTrue(claim_opened.wait(timeout=2.0))
                with self.store.write_fence(self.key) as account:
                    pending, _ = self.store._read_pending_locked(account.dir_fd, self.key)
                    claim, = pending.values()
                self.brk.revoke("lease_ended")
                _delay, expire = timer.call_args.args
                expire()
                settle_holder.set()
                active.result(timeout=2.0)
                self.assertEqual(self.budget._used, session.CLAUDE_STEP_CALLS)
                charged = (claim.worst_case_units,) * 2
                self.assertEqual(self.brk._rolling_ledger.check_headroom(0), charged)
            finally:
                settle_holder.set()
                allow_recovery.set()
            self.assertTrue(recovered.wait(timeout=2.0))
            self.assertEqual(self.brk._rolling_ledger.check_headroom(0), charged)
            self.assertIn("holder_termination_unconfirmed", self.brk.post_exit_notice())

    def test_existing_marker_and_read_contention_persist_a_hold_without_spawning(self):
        self.brk.start()
        marker = t2c_namespace.create_profile_run_open_marker(self.brk._locks_dir, self.snapshot.label, launch_id="1" * 32)
        with patch.object(self.store, "inspect_account", side_effect=OSError("synthetic account read interrupted")):
            refusal = self.refused_request(self.run_under_profile_lock)
        self.assertIn("did not finish cleanly", refusal)
        self.assertTrue(marker.is_file())
        self.assertEqual(self.store.inspect_account(self.key).reason, "previous_run_not_finished")
        self.assertTrue(self.budget.account_stop_latched(self.key))

    def test_existing_durable_hold_found_under_marker_also_latches_linked_budget(self):
        self.brk.start()
        marker = t2c_namespace.create_profile_run_open_marker(self.brk._locks_dir, self.snapshot.label, launch_id="1" * 32)
        writer = self.broker((_SHORT_MODEL,))
        writer.socket_path = self.base / "writer.sock"
        writer.start()
        self.addCleanup(writer.close)
        self.assertTrue(writer._latch_durable_slot_hold(_SHORT_MODEL, reason="overage_hold"))
        self.assertFalse(self.budget.account_stop_latched(self.key))
        refusal = self.refused_request(self.run_under_profile_lock)
        self.assertIn("overage_hold", refusal)
        self.assertTrue(marker.is_file())
        self.assertTrue(self.budget.account_stop_latched(self.key))

    def test_unconfirmed_holder_stop_records_hold_even_if_final_reap_succeeds(self):
        self.brk.start()
        fake = t2c_holder.HolderOutcome("child_exited", child_stop_unconfirmed=True)
        with (
            patch.object(self.brk, "_runner_factory", return_value=self.spawned_holder()),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", return_value=fake),
        ):
            refusal = self.refused_request(self.run_holder)
        self.assertIn("holder_termination_unconfirmed", refusal)
        self.assertEqual(self.store.inspect_account(self.key).record.finding_kind, "holder_termination_unconfirmed")
        self.assertEqual(self.budget._used, 0)

    def test_crashed_holder_charges_its_claim_and_replaces_the_captured_result(self):
        self.brk.start()

        def run(holder, _proc, **_kwargs):
            self.start_holder_claim(holder)
            raise RuntimeError("synthetic holder failure")

        with (
            patch.object(self.brk, "_runner_factory", return_value=self.spawned_holder()),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
        ):
            refusal = self.refused_request(self.run_holder)
        self.assertIn("ambiguous_send_hold", refusal)
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")
        self.assertEqual(self.budget._used, session.CLAUDE_STEP_CALLS)
        self.assertFalse(t2c_namespace.check_profile_run_open_marker(self.brk._locks_dir, self.snapshot.label))

    def test_crashed_holder_retains_marker_when_its_active_claim_cannot_be_saved(self):
        self.brk.start()

        def run(holder, _proc, **_kwargs):
            self.start_holder_claim(holder)
            raise RuntimeError("synthetic holder failure")

        with (
            patch.object(self.brk, "_runner_factory", return_value=self.spawned_holder()),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
            patch.object(self.store, "settle_pending_send", side_effect=OSError("synthetic settlement write failed")),
        ):
            refusal = self.refused_request(self.run_holder)
        self.assertIn("could not be saved (holder_program_error)", refusal)
        self.assert_marker_remains(refusal)
        self.assertEqual(self.budget._used, session.CLAUDE_STEP_CALLS)
        with self.store.write_fence(self.key) as account:
            pending, _ = self.store._read_pending_locked(account.dir_fd, self.key)
            claim, = pending.values()
        self.assertEqual(claim.model, _SHORT_MODEL)
        self.assertEqual(claim.worst_case_units, self.budget._usage_used)

    def test_unconfirmed_reap_reports_later_safety_hold_when_charging_raises(self):
        self.brk.start()
        real_settle = self.store.settle_pending_send
        outcomes = []

        def run(holder, _proc, **_kwargs):
            self.start_holder_claim(holder)
            return t2c_holder.HolderOutcome("child_exited")

        def settle(*args, **kwargs):
            outcome = kwargs["settlement_outcome"]
            outcomes.append(outcome)
            if outcome == "uncertain_charged":
                raise OSError("synthetic charge write failed")
            return real_settle(*args, **kwargs)

        def fail_to_reap():
            raise OSError("synthetic reap failure")

        with (
            patch.object(self.brk, "_runner_factory", return_value=self.spawned_holder(kill=fail_to_reap, exited=False)),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
            patch.object(self.store, "settle_pending_send", side_effect=settle),
        ):
            refusal = self.refused_request(self.run_holder)
        self.assertEqual(outcomes, ["uncertain_charged", "post_run_state_anomaly"])
        self.assertIn("holder_termination_unconfirmed", refusal)
        self.assert_marker_remains(refusal)

    def test_unreserved_call_storage_failure_retains_marker_and_reports_accounting_failure(self):
        self.brk.start()

        def run(holder, _proc, **_kwargs):
            start = t2c_protocol.encode_t2c_line({
                "type": "stream_event",
                "session_id": holder._cfg.holder_session_id,
                "event": {
                    "type": "message_start",
                    "message": {
                        "id": "msg_unreserved_write_failure", "role": "assistant", "model": _SHORT_MODEL,
                        "usage": {"input_tokens": 7, "output_tokens": 1},
                    },
                },
            })
            with self.assertRaisesRegex(t2c_launch.T2cRefusal, "start_without_claim"):
                holder.process_child_line(start, write_child=lambda _line: None, write_sandbox=lambda _line: None)
            return t2c_holder.HolderOutcome("unreserved_call", child_stop_confirmed=True)

        with (
            patch.object(self.brk, "_runner_factory", return_value=self.spawned_holder()),
            patch.object(t2c_holder.ClaudeT2cHolder, "run_subprocess_session", autospec=True, side_effect=run),
            patch.object(self.store, "settle_pending_send", side_effect=OSError("synthetic charge write failed")),
        ):
            refusal = self.refused_request(self.run_holder)
        self.assertIn("accounting_storage_failure", refusal)
        self.assert_marker_remains(refusal)
        self.assertTrue(self.budget.account_stop_latched(self.key))

    def accounting_state(self):
        return (
            self.budget._used, self.budget._usage_used, self.budget._held_reason,
            self.coord._total_used, self.coord._total_usage_used, self.brk._rolling_ledger.check_headroom(0),
        )

    def accounting_and_hold_state(self):
        return self.accounting_state(), self.store.inspect_account(self.key)

    def test_defence_retains_larger_peak_if_given_a_smaller_current_model_row(self):
        """Second line: the admitted model catalog refuses this earlier."""
        self.brk.start()
        accountant = self.brk._make_accountant()
        turns = session._TurnReservations(requested=None)
        peak = session._Reservation(_SHORT_MODEL, 1_000_000, 32_768)
        smaller = session._Reservation(_PEER_MODEL, 200_000, 32_768)
        # _TurnReservations.claim compares inputs only. Change it before admitting
        # a model with a smaller input reservation and a larger output limit.
        observed = t2c_accounting.ClaudeStepUsage(completed=((17, 8),), incomplete=0)
        with patch.object(session, "_reservation", side_effect=(peak, smaller)):
            self.assertIsNone(turns.claim(accountant, (peak.model,), mid=False))
            previous_id = accountant._active.claim.claim_id
            self.assertIsNone(turns.claim(accountant, (smaller.model,), mid=True, observed_step=observed))
        active = accountant._active
        self.assertNotEqual(active.claim.claim_id, previous_id)
        self.assertEqual((turns.peak, active.model), (peak, peak.model))
        attempts = session.CLAUDE_STEP_CALLS
        inputs = peak.inputs * attempts
        outputs = peak.outputs * attempts
        self.assertEqual(turns.outstanding, session._Reservation(peak.model, inputs, outputs))
        with self.store.write_fence(self.key) as account:
            pending, _ = self.store._read_pending_locked(account.dir_fd, self.key)
        entry, = pending.values()
        self.assertEqual((entry.operation_id, entry.model), (active.claim.claim_id, peak.model))
        self.assertEqual((entry.worst_case_input, entry.worst_case_output), (inputs, outputs))
        self.assertEqual(self.budget._used, attempts + 1)
        self.assertEqual(self.brk._rolling_ledger.check_headroom(0), (inputs + outputs + 25,) * 2)
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_defence_formats_typed_version_refusal_at_authenticated_boundary(self):
        """Second line: _run_under_profile_lock refuses this earlier."""
        refusal = t2c_launch.T2cVersionRefusal("2.1.257")
        message = session._format_authenticated_refusal_message(refusal)
        self.assertEqual(refusal.code, "claude_connection_policy_unmeasured")
        self.assertEqual((refusal.direction, refusal.refusal_class, refusal.field), ("host", "sandbox", "claude_version"))
        self.assertEqual(
            message,
            f"This version of oc-sandbox needs Claude Code {t2c_launch.CLAUDE_WIRE_COUNT_VERSION}, but found 2.1.257. "
            + t2c_launch.format_connect_help("LABEL"),
        )

    def test_defence_finishes_pending_revocation_without_a_timer(self):
        """Second line: revoke refuses this earlier."""
        before = self.accounting_and_hold_state()
        with socket.socket() as sock, patch.object(self.brk, "_on_revoke") as notice:
            self.brk._register_holder_stream(sock, session._HolderStream(_SHORT_MODEL))
            self.brk._revoke_notice_pending = True
            self.assertIsNone(self.brk._finish_holder_stream(sock))
            self.assertIsNone(self.brk._finish_holder_stream(sock))
        notice.assert_called_once_with()
        self.assertFalse(self.brk._revoke_notice_pending)
        self.assertFalse(self.brk._holder_streams)
        self.assertEqual(self.accounting_and_hold_state(), before)

    def test_defence_persists_unknown_anomaly_hold_for_unrecognized_finding(self):
        """Second line: classify_post_run_anomalies refuses this earlier."""
        self.brk.start()
        self.assertFalse(self.store.inspect_account(self.key).held)
        report = unittest.mock.Mock()
        persisted = self.brk._latch_post_run_hold(
            _SHORT_MODEL, out_w=-1, message="Unrecognized fixture finding.",
            finding_kind="unknown_fixture_finding", report_hold=report,
        )
        self.assertTrue(persisted)
        hold = self.store.inspect_account(self.key)
        self.assertEqual(hold.reason, "post_run_state_anomaly")
        self.assertEqual(hold.record.finding_kind, "unknown_anomaly")
        self.assertEqual(self.budget._held_reason, "post_run_state_anomaly")
        self.assertEqual((self.budget._used, self.budget._usage_used), (0, 0))
        self.assertEqual(self.brk._post_exit_own_findings, {"unknown_anomaly"})
        report.assert_called_once_with(t2c_accounting.format_hold_message(
            self.snapshot.label, "post_run_state_anomaly", finding_kind="unknown_anomaly",
        ))

    def test_defence_program_error_without_a_report_target_still_charges_and_holds(self):
        """Second line: _finalize_spawned_holder's caller always passes a report target."""
        self.brk.start()
        accountant = self.brk._make_accountant()
        accountant.claim_next_call(model=_SHORT_MODEL, context_window=1_000_000)
        claim = accountant._active.claim
        self.assertTrue(self.brk._record_holder_stop_fault(
            _SHORT_MODEL, out_w=-1, accountant=accountant, child_stop_unconfirmed=False,
            holder_program_error=True, report_hold=None,
        ))
        self.assertIsNone(accountant._active)
        self.assertEqual(self.budget._used, claim.reserved_attempts)
        charged = claim.worst_case_input + claim.worst_case_output
        self.assertEqual(self.budget._usage_used, charged)
        self.assertEqual(self.brk._rolling_ledger.check_headroom(0), (charged,) * 2)
        # The headroom also counts open reservations, so check that this one became a settled charge.
        ledger = json.loads((self.brk._rolling_ledger._dir / t2c_accounting._LEDGER_FILENAME).read_bytes())
        self.assertEqual((ledger["reserved"], [units for _at, units in ledger["entries"]]), ({}, [charged]))
        self.assertEqual(self.store.inspect_account(self.key).reason, "ambiguous_send_hold")
        self.assertTrue(self.brk._revoked.is_set())
        self.assertIn(
            t2c_accounting.format_hold_message(self.snapshot.label, "ambiguous_send_hold"), self.brk.post_exit_notice(),
        )

    def test_defence_missing_finding_does_not_latch_or_report_a_hold(self):
        """Second line: _record_holder_stop_fault refuses this earlier."""
        before = self.accounting_and_hold_state()
        report = unittest.mock.Mock()
        self.assertFalse(self.brk._latch_post_run_hold(
            _SHORT_MODEL, out_w=-1, message="Fixture supplied no finding.", report_hold=report,
        ))
        report.assert_not_called()
        self.assertFalse(self.brk._post_exit_own_findings)
        self.assertFalse(self.brk._revoked.is_set())
        self.assertEqual(self.accounting_and_hold_state(), before)

    def test_defence_finalizer_with_output_pipe_writes_unsaved_warning_and_keeps_marker(self):
        """Second line: _finalize_spawned_holder refuses this earlier."""
        marker = t2c_namespace.create_profile_run_open_marker(self.brk._locks_dir, self.snapshot.label, launch_id="1" * 32)
        read_fd, write_fd = os.pipe()
        reader_started = threading.Event()

        def read_warning():
            with os.fdopen(read_fd, "rb") as reader:
                reader_started.set()
                return reader.readline(4096)

        with ThreadPoolExecutor(max_workers=1) as pool:
            received = pool.submit(read_warning)
            with os.fdopen(write_fd, "wb") as writer:
                self.assertTrue(reader_started.wait(timeout=2.0))
                removable = self.brk._finalize_holder_post_run(
                    self.spawned_holder(), out_w=writer.fileno(), model=_SHORT_MODEL,
                    leak_unpersisted=True, child_stop_confirmed=True,
                )
            warning = json.loads(received.result(timeout=2.0))
        self.assertFalse(removable)
        self.assertTrue(marker.is_file())
        self.assertEqual(warning["type"], "result")
        self.assertTrue(warning["is_error"])
        self.assertIn("could not be saved (credential_leak)", warning["result"])
        self.assertFalse(self.store.inspect_account(self.key).held)

    def test_defence_late_correction_without_an_accountant_does_nothing(self):
        """Second line: _claim_accountant_turn refuses this earlier."""
        unbudgeted = self.broker((_SHORT_MODEL,))
        self.addCleanup(unbudgeted.close)
        self.assertIsNone(unbudgeted._make_accountant())
        before = self.accounting_and_hold_state()
        report = unittest.mock.Mock()
        self.assertIsNone(unbudgeted._charge_late_booked_input(None, _SHORT_MODEL, 20, report))
        report.assert_not_called()
        self.assertFalse(unbudgeted._revoked.is_set())
        self.assertEqual(self.accounting_and_hold_state(), before)

    def test_defence_positive_correction_without_broker_budget_charges_input_and_holds(self):
        """Second line: _make_accountant refuses this earlier."""
        self.brk.start()
        accountant = self.brk._make_accountant()
        accountant.claim_next_call(model=_SHORT_MODEL, context_window=1_000_000)
        self.assertEqual(accountant.settle_active_call(
            usage_pair=(17, 8), upstream_completed=True, observed_calls=1,
        ), "ok")
        ledger = self.brk._rolling_ledger
        unbudgeted = self.broker((_SHORT_MODEL,), ledger=ledger)
        unbudgeted.socket_path = self.base / "unbudgeted.sock"
        self.addCleanup(unbudgeted.close)
        unbudgeted.start()
        self.assertFalse(self.store.inspect_account(self.key).held)
        self.assertEqual(self.accounting_state(), (1, 25, None, 1, 25, (25, 25)))
        report = unittest.mock.Mock()
        self.assertIsNone(unbudgeted._charge_late_booked_input(accountant, _SHORT_MODEL, 100_000, report))
        report.assert_called_once_with(t2c_accounting.format_hold_message(self.snapshot.label, "overage_hold"))
        self.assertEqual(self.accounting_state(), (1, 100_025, None, 1, 100_025, (100_025, 100_025)))
        self.assertEqual(self.store.inspect_account(self.key).reason, "overage_hold")
        self.assertTrue(unbudgeted._revoked.is_set())
