"""Exercise the submit barrier with fixed clock samples and flow tokens."""

from dataclasses import replace
from functools import partial
import unittest
from uuid import UUID

from submit_witness import (
    ClockSample,
    ClockScope,
    DELIVERY_DEADLINE_NS,
    FlowObservation,
    MAX_UNCERTAINTY_NS,
    RealtimeInterval,
    SubmitBarrier,
    SubmitWrite,
    WitnessError,
)


SCOPE = ClockScope(UUID(int=1), UUID(int=2), "fixture-clock")
TERMINAL = "fixture-terminal"
SUBMIT_BYTE = b"s"
REALTIME_ORIGIN = 1_800_000_000_000_000_000
STARTUP_TRAFFIC = "startup traffic"


def sample(offset):
    return ClockSample(REALTIME_ORIGIN + offset - 1, offset, REALTIME_ORIGIN + offset + 1)


def interval(earliest, latest):
    return RealtimeInterval(REALTIME_ORIGIN + earliest, REALTIME_ORIGIN + latest)


ARM = sample(100)
WRITE = SubmitWrite(SCOPE, TERMINAL, SUBMIT_BYTE, 1, sample(400), sample(450))
RECEIPT = sample(800)
EXPORT = sample(1000)
FIRST = FlowObservation(SCOPE, "fixture-1", interval(500, 502), interval(510, 511))
SECOND = FlowObservation(SCOPE, "fixture-2", interval(900, 902), interval(910, 911))


class SubmitWitnessTests(unittest.TestCase):
    def setUp(self):
        self.barrier = SubmitBarrier(SCOPE, TERMINAL, SUBMIT_BYTE)

    def arm(self):
        self.assertIsNone(self.barrier.arm(ARM))

    def commit(self, event=WRITE, receipt=RECEIPT):
        return self.barrier.commit(event, receipt, clock_continuous=True)

    def finish(self, export=EXPORT):
        self.barrier.finish(export, clock_continuous=True)

    def assert_sticky_refusal(self, reason, bad_call, valid_retry):
        with self.assertRaisesRegex(WitnessError, reason):
            bad_call()
        with self.assertRaisesRegex(WitnessError, reason):
            valid_retry()

    def test_startup_flow_is_refused_before_arm(self):
        with self.assertRaisesRegex(WitnessError, STARTUP_TRAFFIC):
            self.barrier.observe(FIRST)

    def test_delayed_write_keeps_earlier_pending_syn_in_startup(self):
        self.arm()
        self.assertEqual(self.barrier.observe(FIRST), ())
        early = replace(SECOND, connect=interval(160, 161), first_syn=interval(300, 302))
        self.assertEqual(self.barrier.observe(early), ())
        with self.assertRaisesRegex(WitnessError, "startup traffic before the submit write"):
            self.commit()
        with self.assertRaisesRegex(WitnessError, STARTUP_TRAFFIC):
            self.finish()

    def test_delayed_delivery_retains_fast_flow_until_write_is_committed(self):
        self.arm()
        self.assertEqual(self.barrier.observe(FIRST), ())
        self.assertEqual(self.commit(), (FIRST,))
        self.assertEqual(self.barrier.observe(SECOND), (SECOND,))
        self.finish()

    def test_two_flows_can_be_held_at_once(self):
        self.arm()
        for flow in (FIRST, SECOND):
            self.assertEqual(self.barrier.observe(flow), ())
        self.assertEqual(self.commit(receipt=sample(950)), (FIRST, SECOND))
        self.finish()

    def test_pending_connect_and_syn_must_end_before_receipt(self):
        for field in ("connect", "first_syn"):
            for bounds in ((798, 799), (798, 805), (810, 811)):
                with self.subTest(field=field, bounds=bounds):
                    self.setUp()
                    self.arm()
                    self.assertEqual(self.barrier.observe(replace(FIRST, **{field: interval(*bounds)})), ())
                    self.assert_sticky_refusal("pending traffic reaches or follows submit receipt", self.commit,
                                               lambda: self.commit(receipt=sample(950)))

    def test_connect_and_first_syn_are_each_required_strictly_after_write(self):
        for field in ("connect", "first_syn"):
            for bounds in ((399, 399), (449, 455), (451, 455)):
                with self.subTest(field=field, bounds=bounds):
                    self.setUp()
                    self.arm()
                    self.assertEqual(self.barrier.observe(replace(FIRST, **{field: interval(*bounds)})), ())
                    with self.assertRaisesRegex(WitnessError, "overlaps the submit write"):
                        self.commit()

    def test_delayed_observation_does_not_rescue_early_first_syn(self):
        self.arm()
        self.assertEqual(self.commit(), ())
        early = replace(FIRST, first_syn=interval(180, 182))
        with self.assertRaisesRegex(WitnessError, STARTUP_TRAFFIC):
            self.barrier.observe(early)

    def test_overflow_is_sticky_even_if_later_write_is_valid(self):
        self.arm()
        self.assertEqual(self.barrier.observe(FIRST), ())
        self.assertEqual(self.barrier.observe(SECOND), ())
        with self.assertRaisesRegex(WitnessError, "flow buffer overflow"):
            self.barrier.observe(replace(SECOND, token="fixture-3"))
        with self.assertRaisesRegex(WitnessError, "flow buffer overflow"):
            self.commit()

    def test_duplicate_flow_is_refused(self):
        self.arm()
        self.assertEqual(self.barrier.observe(FIRST), ())
        with self.assertRaisesRegex(WitnessError, "duplicate flow token"):
            self.barrier.observe(FIRST)

    def test_missing_submit_event_cannot_qualify_pending_flows(self):
        self.arm()
        for flow in (FIRST, SECOND):
            self.assertEqual(self.barrier.observe(flow), ())
        with self.assertRaisesRegex(WitnessError, "missing submit write event"):
            self.finish()
        later_receipt = sample(950)
        with self.assertRaisesRegex(WitnessError, "missing submit write event"):
            self.commit(receipt=later_receipt)

    def test_missing_flow_cannot_qualify(self):
        self.arm()
        self.assertEqual(self.barrier.observe(FIRST), ())
        self.assertEqual(self.commit(), (FIRST,))
        with self.assertRaisesRegex(WitnessError, "missing expected prompt flows"):
            self.finish()

    def test_missing_first_syn_cannot_be_replaced_by_connect(self):
        self.arm()
        self.assert_sticky_refusal("missing connect or first SYN",
                                   lambda: self.barrier.observe(replace(FIRST, first_syn=None)),
                                   lambda: self.barrier.observe(FIRST))

    def test_malformed_arm_sample_invalidates_replay(self):
        for invalid_sample in (None, {}):
            with self.subTest(sample=invalid_sample):
                self.setUp()
                self.assert_sticky_refusal("missing or malformed arm clock sample",
                                           partial(self.barrier.arm, invalid_sample), self.arm)

    def test_malformed_flow_observation_invalidates_replay(self):
        for flow in (None, {}):
            with self.subTest(flow=flow):
                self.setUp()
                self.arm()
                self.assert_sticky_refusal("missing or malformed flow observation",
                                           partial(self.barrier.observe, flow), lambda: self.barrier.observe(FIRST))

    def test_malformed_write_event_or_clock_samples_invalidate_replay(self):
        cases = (
            (None, RECEIPT, "missing or malformed submit write event"),
            ({}, RECEIPT, "missing or malformed submit write event"),
            (replace(WRITE, before=None), RECEIPT, "missing or malformed write clock sample"),
            (replace(WRITE, after={}), RECEIPT, "missing or malformed write clock sample"),
            (WRITE, None, "missing or malformed receipt clock sample"),
            (WRITE, {}, "missing or malformed receipt clock sample"),
        )
        for event, receipt, reason in cases:
            with self.subTest(event=event, receipt=receipt):
                self.setUp()
                self.arm()
                self.assert_sticky_refusal(reason, partial(self.commit, event, receipt), self.commit)

    def test_malformed_export_sample_invalidates_replay(self):
        for export in (None, {}):
            with self.subTest(export=export):
                self.setUp()
                self.arm()
                self.commit()
                self.barrier.observe(FIRST)
                self.barrier.observe(SECOND)
                self.assert_sticky_refusal("missing or malformed export clock sample",
                                           partial(self.finish, export), self.finish)

    def test_wrong_generation_terminal_and_clock_bindings(self):
        scopes = (replace(SCOPE, generation=UUID(int=3)), replace(SCOPE, boot_id=UUID(int=3)),
                  replace(SCOPE, time_namespace="another-clock"))
        for event in [*(replace(WRITE, scope=scope) for scope in scopes), replace(WRITE, terminal="other-terminal")]:
            with self.subTest(event=event):
                self.setUp()
                self.arm()
                with self.assertRaisesRegex(WitnessError, "stale submit generation, terminal or clock domain"):
                    self.commit(event)
        for scope in scopes:
            with self.subTest(scope=scope):
                self.setUp()
                self.arm()
                with self.assertRaisesRegex(WitnessError, "stale flow generation or clock domain"):
                    self.barrier.observe(replace(FIRST, scope=scope))

    def test_submit_event_requires_exact_byte_and_result_and_refuses_replay(self):
        for payload in (b"", b"x", SUBMIT_BYTE * 2, bytearray(SUBMIT_BYTE)):
            with self.subTest(payload=payload):
                self.setUp()
                self.arm()
                with self.assertRaisesRegex(WitnessError, "incorrect submit byte"):
                    self.commit(replace(WRITE, payload=payload))
        for written in (-1, 0, 2, True):
            with self.subTest(written=written):
                self.setUp()
                self.arm()
                with self.assertRaisesRegex(WitnessError, "did not return one byte"):
                    self.commit(replace(WRITE, written=written))
        self.setUp()
        self.arm()
        self.commit()
        with self.assertRaisesRegex(WitnessError, "unexpected submit write event"):
            self.commit()

    def test_delivery_gets_at_most_one_second_from_arm(self):
        limit = ARM.monotonic_ns + DELIVERY_DEADLINE_NS
        self.arm()
        self.assertEqual(self.commit(receipt=sample(limit)), ())
        self.setUp()
        self.arm()
        late = sample(limit + 1)
        with self.assertRaisesRegex(WitnessError, "missed its delivery deadline"):
            self.commit(receipt=late)

    def test_write_cannot_precede_arm_overlap_a_clock_bracket_or_follow_receipt(self):
        bad_events = (replace(WRITE, before=sample(99)), replace(WRITE, before=sample(449)),
                      replace(WRITE, after=sample(801)),
                      replace(WRITE, after=replace(WRITE.after, monotonic_ns=WRITE.before.monotonic_ns)))
        for event in bad_events:
            with self.subTest(event=event):
                self.setUp()
                self.arm()
                with self.assertRaisesRegex(WitnessError, "uncertain submit clock order"):
                    self.commit(event)

    def test_absent_clock_continuity_refuses_both_write_and_export(self):
        self.arm()
        with self.assertRaisesRegex(WitnessError, "uncertain submit clock order or continuity"):
            self.barrier.commit(WRITE, RECEIPT, clock_continuous=False)
        self.setUp()
        self.arm()
        self.commit()
        with self.assertRaisesRegex(WitnessError, "uncertain export clock order or continuity"):
            self.barrier.finish(EXPORT, clock_continuous=False)

    def test_inverted_wide_or_noninteger_intervals_are_refused(self):
        for bounds in ((2, 1), (0, MAX_UNCERTAINTY_NS + 1), (1, 1.5)):
            with self.subTest(bounds=bounds), self.assertRaisesRegex(WitnessError, "uncertain realtime interval"):
                interval(*bounds)
        self.assertEqual(interval(0, MAX_UNCERTAINTY_NS).latest_ns, REALTIME_ORIGIN + MAX_UNCERTAINTY_NS)

    def test_connect_and_first_syn_must_end_strictly_before_export(self):
        for field in ("connect", "first_syn"):
            for latest in (999, 1001):
                with self.subTest(field=field, latest=latest):
                    self.setUp()
                    self.arm()
                    self.commit()
                    self.barrier.observe(FIRST)
                    self.barrier.observe(replace(SECOND, **{field: interval(995, latest)}))
                    with self.assertRaisesRegex(WitnessError, "traffic reaches or overlaps export"):
                        self.finish()


if __name__ == "__main__":
    unittest.main()
