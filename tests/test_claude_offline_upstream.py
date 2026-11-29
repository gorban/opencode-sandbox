"""One-use Claude fake-upstream acceptance with a real local holder journal."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import replace
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from claude_offline_upstream import (
    DIAGNOSTIC_MARKER, MAX_INPUT, MAX_OUTPUT, OfflineUpstream, Operation, PENDING, REFUSED, RESULT_MARKER, Route,
    _Holder,
)
from oc_claude.native_dispatch import OfflineAuthorization
from oc_claude.native_text import HolderRefused
from oc_providers.worker_handoff import WorkerHandoffBinding, receive_original_worker, send_original_worker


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


if __name__ == "__main__":
    unittest.main()
