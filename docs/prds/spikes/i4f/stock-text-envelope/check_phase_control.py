"""Run the reviewed six-frame checks without an actual clock, pipe, or PTY."""

from dataclasses import replace
from functools import partial
from hashlib import sha256
from pathlib import Path
import sys
import unittest
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parent))

from phase_control import Context, Export, Operation, ProtocolError, decode, encode, frame_size
from phase_replay import Replay, Role
from submit_witness import ClockSample, FlowObservation, RealtimeInterval, SubmitWrite, DELIVERY_DEADLINE_NS


C, O = Role.CONTROLLER, Role.OBSERVER
CTX = Context(UUID(int=1), UUID(int=2), 3, 4, UUID(int=5))
ORIGIN = 2_211_580_800_000_000_000
SECOND_NS = DELIVERY_DEADLINE_NS
DEADLINE = 4 * SECOND_NS
SHUTDOWN = sha256(b"synthetic TUI shutdown proof").digest()
ARM_VECTOR = bytes.fromhex("""
    4f4353504c495431 01 01 0000
    00000000000000000000000000000001
    00000000000000000000000000000002
    0000000000000003 0000000000000004
""")
PHASE_RECEIPT_ERROR = "COMMITTED receipt deadline expired"
PROOF_REQUIRED = "pending accept lacks attributed proof"
SENDER_MISMATCH = "complete control frame differs from current sender"
ARMED_WRITE_ORDER = "submit write began before verified ARMED receipt"
TRAILING_BYTES = "trailing bytes"


def clock(at):
    return ClockSample(ORIGIN + at, at, ORIGIN + at + 1)


def interval(first, last):
    return RealtimeInterval(ORIGIN + first, ORIGIN + last)


def with_byte(raw, at, value):
    return raw[:at] + bytes([value]) + raw[at + 1:]


WRITE = SubmitWrite(CTX.clock_scope, str(CTX.terminal), b"\r", 1, clock(200), clock(210))
FIRST = FlowObservation(CTX.clock_scope, "first", interval(230, 231), interval(232, 233))
SECOND = FlowObservation(CTX.clock_scope, "second", interval(430, 431), interval(432, 433))


class CodecTests(unittest.TestCase):
    def test_exact_wire_vectors_sizes_and_round_trips(self):
        bodies = (None, clock(100), WRITE, clock(300), Export(clock(600), SHUTDOWN), None)
        sizes = (60, 84, 126, 84, 116, 60)
        for op, body, size in zip(Operation, bodies, sizes, strict=True):
            with self.subTest(op=op):
                frame = encode(CTX, op, body)
                self.assertEqual(len(frame), size)
                self.assertEqual(frame_size(op), size)
                self.assertEqual(frame[:60], with_byte(ARM_VECTOR, 9, op))
                self.assertEqual(decode(CTX, op, frame), body)
        submit = encode(CTX, Operation.SUBMIT, WRITE)
        self.assertEqual(submit[60:78], CTX.terminal.bytes + b"\r\x01")
        self.assertEqual(submit[86:94], bytes.fromhex("00000000000000c8"))
        self.assertEqual(CTX.clock_scope.time_namespace, "0000000000000003:0000000000000004")

    def test_all_operations_refuse_wrong_lengths(self):
        valid = (None, clock(100), WRITE, clock(300), Export(clock(600), SHUTDOWN), None)
        for op, body in zip(Operation, valid, strict=True):
            frame = encode(CTX, op, body)
            for length in range(128):
                if length != len(frame):
                    with self.subTest(op=op, length=length):
                        candidate = frame[:length].ljust(length, b"\x00")
                        with self.assertRaisesRegex(ProtocolError, "frame length"):
                            decode(CTX, op, candidate)

    def test_scope_version_opcode_magic_and_reserved_bits(self):
        cases = ((0, 0), (8, 2), (9, 0), (9, 7), (9, 6), (10, 1), (11, 1),
                 (27, 0), (27, 6), (43, 0), (43, 9), (51, 7), (59, 0), (59, 5))
        for offset, value in cases:
            with self.subTest(offset=offset, value=value):
                frame = with_byte(ARM_VECTOR, offset, value)
                with self.assertRaisesRegex(ProtocolError, "header"):
                    decode(CTX, Operation.ARM, frame)

    def test_bound_identity_inputs_and_frame_types(self):
        for field, bad in (("generation", UUID(int=0)), ("boot_id", UUID(int=0)),
                           ("terminal", UUID(int=0)), ("namespace_inode", 0),
                           ("namespace_device", False), ("namespace_inode", 1 << 64)):
            with self.subTest(field=field):
                with self.assertRaises(ProtocolError):
                    replace(CTX, **{field: bad})
        with self.assertRaisesRegex(ProtocolError, "operation"):
            decode(CTX, 1, ARM_VECTOR)
        mutable_frame = bytearray(ARM_VECTOR)
        with self.assertRaisesRegex(ProtocolError, "frame length"):
            decode(CTX, Operation.ARM, mutable_frame)

    def test_submit_values_checked_before_constructing_witness(self):
        frame = encode(CTX, Operation.SUBMIT, WRITE)
        for offset, value in ((75, 0), (75, 9), (76, 10), (77, 0), (77, 2)):
            with self.subTest(offset=offset, value=value):
                altered = with_byte(frame, offset, value)
                with self.assertRaisesRegex(ProtocolError, "submit"):
                    decode(CTX, Operation.SUBMIT, altered)
        for field, value in (("written", True), ("payload", bytearray(b"\r"))):
            with self.subTest(field=field):
                invalid = replace(WRITE, **{field: value})
                with self.assertRaisesRegex(ProtocolError, "write result"):
                    encode(CTX, Operation.SUBMIT, invalid)

    def test_clock_sample_width_and_conservative_bracket(self):
        armed = encode(CTX, Operation.ARMED, clock(100))
        for last in (ORIGIN + 99, ORIGIN + 1_000_101):
            with self.subTest(last=last):
                altered = armed[:-8] + last.to_bytes(8, "big")
                with self.assertRaisesRegex(ProtocolError, "clock bracket"):
                    decode(CTX, Operation.ARMED, altered)
        too_wide = clock(1 << 64)
        with self.assertRaisesRegex(ProtocolError, "clock width"):
            encode(CTX, Operation.ARMED, too_wide)


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.replay = Replay(CTX, startup=clock(10), deadline=DEADLINE, shutdown_digest=SHUTDOWN)

    def move(self, sender, operation, start, end, body=None, **meta):
        target = O if sender is C else C
        wire = self.replay.send(sender, operation, start, body)
        self.replay.receive(target, wire, end, **meta)
        return wire

    def arm(self, armed_receipt_at=120):
        wire = self.replay.send(C, Operation.ARM, 20)
        self.replay.receive(O, wire[:19], 21)
        self.replay.receive(O, None, 22)
        self.replay.receive(O, wire[19:], 100, sample=clock(100))
        self.move(O, Operation.ARMED, 110, armed_receipt_at,
                  sample=clock(armed_receipt_at), continuous=True)

    def submit(self, receipt_at=300, *, pending_first=False):
        wire = self.replay.send(C, Operation.SUBMIT, 220, WRITE)
        if pending_first:
            self.replay.accept("first", ORIGIN + 250, 250)
        self.replay.receive(O, wire, receipt_at, sample=clock(receipt_at), continuous=True)

    def committed(self, receipt_at=300, ack_at=400):
        self.move(O, Operation.COMMITTED, receipt_at + 30, ack_at, sample=clock(ack_at), continuous=True)

    def with_flows(self):
        self.arm()
        self.submit(pending_first=True)
        self.assertEqual(self.replay.qualified_tokens, ())
        self.replay.observe(FIRST, 320)
        self.assertEqual(self.replay.qualified_tokens, ())
        self.committed()
        self.assertEqual(self.replay.qualified_tokens, ("first",))
        self.replay.accept("second", ORIGIN + 450, 450)
        self.replay.observe(SECOND, 470)
        self.assertEqual(self.replay.qualified_tokens, ("first", "second"))

    def export(self, digest=SHUTDOWN):
        self.move(C, Operation.EXPORT, 600, 610, Export(clock(600), digest))

    def export_ack(self):
        self.replay.receive(O, b"", 630, continuous=True)
        self.move(O, Operation.EXPORT_ACK, 640, 650)

    def assert_sticky(self, reason):
        with self.assertRaisesRegex(ProtocolError, reason):
            self.replay.tick(699)
        self.assertFalse(self.replay.ready_for_list_export)

    def test_fast_flow_waits_for_delayed_match_and_report_keeps_trusted_after(self):
        self.with_flows()
        self.export()
        self.replay.receive(O, None, 620)
        self.export_ack()
        self.replay.receive(C, None, 660)
        self.assertFalse(self.replay.ready_for_list_export)
        self.replay.receive(C, b"", 680)
        self.assertTrue(self.replay.ready_for_list_export)
        report = self.replay.report()
        startup, prompt, export = report["phase_events"]
        self.assertEqual([event["phase"] for event in report["phase_events"]],
                         ["startup", "prompt-submitted", "export-only"])
        self.assertEqual((startup["monotonic_ns"], prompt["monotonic_ns"], export["monotonic_ns"]), (10, 210, 600))
        first, second = report["records"]
        self.assertEqual((first["ordinal"], second["ordinal"]), (1, 2))
        self.assertEqual(first["accepted_realtime_ns"], ORIGIN + 250)
        self.assertLess(prompt["realtime_after_ns"], first["accepted_realtime_ns"])
        self.assertLess(first["accepted_realtime_ns"], report["barrier"]["observer_receipt"]["realtime_before_ns"])
        self.assertEqual(report["barrier"]["armed_receipt"]["monotonic_ns"], 120)
        self.assertEqual(report["barrier"]["before"]["monotonic_ns"], 200)
        self.assertEqual(report["barrier"]["controller_receipt"]["monotonic_ns"], 400)

    def test_export_ack_requires_controller_eof(self):
        self.with_flows()
        self.export()
        with self.assertRaisesRegex(ProtocolError, "send turn"):
            self.replay.send(O, Operation.EXPORT_ACK, 640)
        self.assert_sticky("send turn")

    def test_export_ack_valid_prefix_plus_trailing_byte_never_releases_list_export(self):
        self.with_flows()
        self.export()
        self.export_ack()
        self.assertFalse(self.replay.ready_for_list_export)
        with self.assertRaisesRegex(ProtocolError, TRAILING_BYTES):
            self.replay.receive(C, b"x", 660)
        self.assert_sticky(TRAILING_BYTES)

    def test_export_valid_prefix_plus_trailing_byte_never_releases_ack(self):
        self.with_flows()
        self.export()
        with self.assertRaisesRegex(ProtocolError, TRAILING_BYTES):
            self.replay.receive(O, b"x", 620)
        self.assert_sticky(TRAILING_BYTES)

    def test_missing_or_late_eof_each_direction(self):
        for role in (O, C):
            for late_read in (False, True):
                with self.subTest(role=role, late_read=late_read):
                    self.setUp()
                    self.with_flows()
                    self.export()
                    if role is C:
                        self.export_ack()
                    self.replay.receive(role, None, DEADLINE)
                    self.assertFalse(self.replay.ready_for_list_export)
                    if late_read:
                        after_deadline = partial(self.replay.receive, role, b"", DEADLINE + 1)
                    else:
                        after_deadline = partial(self.replay.tick, DEADLINE + 1)
                    with self.assertRaisesRegex(ProtocolError, "generation deadline"):
                        after_deadline()
                    self.assert_sticky("generation deadline")

    def test_delayed_clean_eof_each_direction(self):
        self.with_flows()
        self.export()
        self.replay.receive(O, None, DEADLINE - 10)
        self.replay.receive(O, b"", DEADLINE - 9, continuous=True)
        self.move(O, Operation.EXPORT_ACK, DEADLINE - 8, DEADLINE - 7)
        self.replay.receive(C, None, DEADLINE - 1)
        self.assertFalse(self.replay.ready_for_list_export)
        self.replay.receive(C, b"", DEADLINE)
        self.assertTrue(self.replay.ready_for_list_export)

    def test_wrong_roles_out_of_turn_and_early_eof_stick(self):
        for case in ("encoder role", "reader role", "early EOF", "early event", "duplicate", "oversize"):
            with self.subTest(case=case):
                self.setUp()
                if case == "encoder role":
                    with self.assertRaises(ProtocolError):
                        self.replay.send(O, Operation.ARM, 20)
                    continue
                frame = self.replay.send(C, Operation.ARM, 20)
                bad_sample = clock(22)
                invalid_operations = {
                    "reader role": partial(self.replay.receive, C, frame, 22, sample=bad_sample),
                    "early EOF": partial(self.replay.receive, O, b"", 22),
                    "early event": partial(self.replay.send, C, Operation.SUBMIT, 22, WRITE),
                    "duplicate": partial(self.replay.send, C, Operation.ARM, 22),
                    "oversize": partial(self.replay.receive, O, frame + b"x", 22, sample=bad_sample),
                }
                invalid_operation = invalid_operations[case]
                with self.assertRaises(ProtocolError):
                    invalid_operation()
                retry_sample = clock(23)
                with self.assertRaises(ProtocolError):
                    self.replay.receive(O, frame, 23, sample=retry_sample)

    def test_corrupt_scope_is_sticky_in_replay(self):
        self.replay.send(C, Operation.ARM, 20)
        altered = with_byte(ARM_VECTOR, 59, 9)
        sample = clock(100)
        with self.assertRaisesRegex(ProtocolError, "header"):
            self.replay.receive(O, altered, 100, sample=sample)
        self.assert_sticky("header")

    def test_arm_cannot_overlap_startup(self):
        self.replay.send(C, Operation.ARM, 10)
        sample = clock(10)
        with self.assertRaisesRegex(ProtocolError, "arm does not follow startup"):
            self.replay.receive(O, ARM_VECTOR, 10, sample=sample)
        self.assert_sticky("arm does not follow startup")

    def test_controller_checks_separate_receipt_bound_after_timely_submit(self):
        self.arm()
        self.submit()
        with self.assertRaisesRegex(ProtocolError, PHASE_RECEIPT_ERROR):
            self.committed(ack_at=300 + SECOND_NS + 1)
        self.assert_sticky(PHASE_RECEIPT_ERROR)

    def test_each_deadline_allows_exact_one_second(self):
        self.arm()
        self.submit(receipt_at=100 + SECOND_NS)
        self.committed(receipt_at=100 + SECOND_NS, ack_at=100 + 2 * SECOND_NS)

    def test_expired_submit_observer_ack_send_and_controller_outer_wait(self):
        for phase in ("SUBMIT", "observer ACK send", "controller outer wait"):
            with self.subTest(phase=phase):
                self.setUp()
                self.arm()
                if phase == "SUBMIT":
                    with self.assertRaisesRegex(ProtocolError, "submit receipt deadline"):
                        self.submit(receipt_at=101 + SECOND_NS)
                else:
                    self.submit()
                    if phase == "observer ACK send":
                        with self.assertRaisesRegex(ProtocolError, "COMMITTED send deadline"):
                            self.replay.send(O, Operation.COMMITTED, 301 + SECOND_NS)
                    else:
                        self.replay.send(O, Operation.COMMITTED, 330)
                        with self.assertRaisesRegex(ProtocolError, "controller COMMITTED wait"):
                            self.replay.tick(101 + 2 * SECOND_NS)

    def test_controller_rechecks_its_receipt_clock_and_continuity(self):
        cases = ((ClockSample(ORIGIN + 301, 400, ORIGIN + 302), True), (clock(400), False))
        for local, continuous in cases:
            with self.subTest(local=local, continuous=continuous):
                self.setUp()
                self.arm()
                self.submit()
                wire = self.replay.send(O, Operation.COMMITTED, 330)
                with self.assertRaisesRegex(ProtocolError, "controller submit clock"):
                    self.replay.receive(C, wire, 400, sample=local, continuous=continuous)

    def test_observer_rechecks_its_receipt_clock_and_continuity(self):
        cases = ((ClockSample(ORIGIN + 211, 300, ORIGIN + 212), True), (clock(300), False))
        for local, continuous in cases:
            with self.subTest(local=local, continuous=continuous):
                self.setUp()
                self.arm()
                wire = self.replay.send(C, Operation.SUBMIT, 220, WRITE)
                with self.assertRaisesRegex(ProtocolError, "observer submit clock"):
                    self.replay.receive(O, wire, 300, sample=local, continuous=continuous)

    def test_armed_receipt_requires_timestamp_order_and_continuity(self):
        cases = ((None, True), (clock(120), False), (ClockSample(ORIGIN + 101, 120, ORIGIN + 102), True))
        for local, continuous in cases:
            with self.subTest(local=local, continuous=continuous):
                self.setUp()
                self.move(C, Operation.ARM, 20, 100, sample=clock(100))
                wire = self.replay.send(O, Operation.ARMED, 110)
                with self.assertRaisesRegex(ProtocolError, "clock"):
                    self.replay.receive(C, wire, 120, sample=local, continuous=continuous)

    def test_write_must_follow_complete_delayed_armed_receipt(self):
        self.arm(armed_receipt_at=205)
        with self.assertRaisesRegex(ProtocolError, ARMED_WRITE_ORDER):
            self.replay.send(C, Operation.SUBMIT, 220, WRITE)
        self.assert_sticky(ARMED_WRITE_ORDER)

    def test_write_must_follow_armed_receipt_in_both_clock_domains(self):
        self.move(C, Operation.ARM, 20, 100, sample=clock(100))
        controller_receipt = ClockSample(ORIGIN + 199, 120, ORIGIN + 200)
        self.move(O, Operation.ARMED, 110, 120, sample=controller_receipt, continuous=True)
        with self.assertRaisesRegex(ProtocolError, ARMED_WRITE_ORDER):
            self.replay.send(C, Operation.SUBMIT, 220, WRITE)
        self.assert_sticky(ARMED_WRITE_ORDER)

    def test_shaped_armed_replacement_refused_on_complete_read(self):
        self.move(C, Operation.ARM, 20, 100, sample=clock(100))
        wire = self.replay.send(O, Operation.ARMED, 110)
        replacement = encode(CTX, Operation.ARMED, clock(102))
        self.assertNotEqual(wire, replacement)
        self.replay.receive(C, replacement[:70], 115)
        sample = clock(120)
        with self.assertRaisesRegex(ProtocolError, SENDER_MISMATCH):
            self.replay.receive(C, replacement[70:], 120, sample=sample, continuous=True)
        self.assert_sticky(SENDER_MISMATCH)

    def test_shaped_submit_replacement_cannot_enter_barrier(self):
        self.arm()
        self.replay.send(C, Operation.SUBMIT, 220, WRITE)
        replacement = encode(CTX, Operation.SUBMIT, replace(WRITE, after=clock(212)))
        sample = clock(300)
        with self.assertRaisesRegex(ProtocolError, SENDER_MISMATCH):
            self.replay.receive(O, replacement, 300, sample=sample, continuous=True)
        self.assert_sticky(SENDER_MISMATCH)

    def test_shaped_committed_replacement_cannot_change_receipt(self):
        self.arm()
        self.submit()
        self.replay.send(O, Operation.COMMITTED, 330)
        replacement = encode(CTX, Operation.COMMITTED, clock(305))
        sample = clock(400)
        with self.assertRaisesRegex(ProtocolError, SENDER_MISMATCH):
            self.replay.receive(C, replacement, 400, sample=sample, continuous=True)
        self.assert_sticky(SENDER_MISMATCH)

    def test_shaped_export_replacement_cannot_change_marker_or_digest(self):
        for body in (Export(clock(602), SHUTDOWN), Export(clock(600), bytes(32))):
            with self.subTest(body=body):
                self.setUp()
                self.with_flows()
                self.replay.send(C, Operation.EXPORT, 600, Export(clock(600), SHUTDOWN))
                replacement = encode(CTX, Operation.EXPORT, body)
                with self.assertRaisesRegex(ProtocolError, SENDER_MISMATCH):
                    self.replay.receive(O, replacement, 610)
                self.assert_sticky(SENDER_MISMATCH)

    def test_pre_write_overlapping_or_unmatched_flow_never_release(self):
        for flow, message in (
            (replace(FIRST, first_syn=interval(150, 151)), "startup traffic"),
            (replace(FIRST, first_syn=interval(210, 212)), "overlaps the submit"),
            (replace(FIRST, scope=replace(CTX.clock_scope, generation=UUID(int=8))), "stale flow"),
            (None, PROOF_REQUIRED),
        ):
            with self.subTest(flow=flow):
                self.setUp()
                self.arm()
                self.submit(pending_first=True)
                if flow is not None:
                    self.replay.observe(flow, 320)
                with self.assertRaisesRegex(ProtocolError, message):
                    self.replay.send(O, Operation.COMMITTED, 330)
                self.assert_sticky(message)

    def test_startup_accept_and_third_descriptor_refused(self):
        with self.assertRaisesRegex(ProtocolError, "outside the prompt"):
            self.replay.accept("first", ORIGIN + 19, 19)
        self.setUp()
        self.arm()
        for token in ("first", "second"):
            self.replay.accept(token, ORIGIN + 250, 250)
        with self.assertRaisesRegex(ProtocolError, "flow buffer"):
            self.replay.accept("third", ORIGIN + 250, 250)

    def test_shutdown_digest_mismatch_and_export_before_ack_receipt(self):
        self.with_flows()
        self.export(bytes(32))
        with self.assertRaisesRegex(ProtocolError, "shutdown digest mismatch"):
            self.replay.receive(O, b"", 620, continuous=True)
        self.assert_sticky("shutdown digest mismatch")
        self.setUp()
        self.arm()
        self.submit()
        self.committed()
        early = Export(clock(400), SHUTDOWN)
        with self.assertRaisesRegex(ProtocolError, "export does not follow controller receipt"):
            self.replay.send(C, Operation.EXPORT, 400, early)

    def test_failed_single_write_and_endpoint_loss_remain_closed(self):
        self.arm()
        failed_write = replace(WRITE, written=0)
        with self.assertRaisesRegex(ProtocolError, "invalid submit write result"):
            self.replay.send(C, Operation.SUBMIT, 220, failed_write)
        self.assert_sticky("invalid submit write result")
        self.setUp()
        with self.assertRaisesRegex(ProtocolError, "endpoint"):
            self.replay.abort(20)
        self.assert_sticky("endpoint")


if __name__ == "__main__":
    unittest.main()
