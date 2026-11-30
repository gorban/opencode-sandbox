"""All samples and receipt bytes in these tests are synthetic."""

from dataclasses import replace
import unittest

from clock_readback import (
    CancelOnSet, ClockPins, ClockScope, OutsideElapsed, PairedSample, Participant,
    Timestamp, reconcile,
)
from held_musl_records import Backing, Interval, RecordError


class ClockReadbackTest(unittest.TestCase):
    def setUp(self):
        self.scope = ClockScope("1" * 32, "2" * 32, Backing(7, 9))
        self.pins = ClockPins(self.scope, 10_000_000, 20, 10)
        self.participants = tuple(
            Participant(role, self.scope.initial_time_ns, 0, 0)
            for role in ("sampler", "packet", "destination")
        )
        self.origin = 1_790_000_000_000_000_000
        self.mono = 50_000_000
        self.before = PairedSample(
            self.scope, "clock_gettime", self.origin + self.mono,
            Interval(self.mono - 30, self.mono + 10),
            Interval(self.mono + 4_000_000 - 3, self.mono + 4_000_000 + 6),
            self.participants,
        )
        end = self.mono + 5_000_000
        self.after = replace(
            self.before, realtime_ns=self.origin + end,
            monotonic=Interval(end - 5, end + 50),
            boottime=Interval(end + 4_000_000 - 9, end + 4_000_000 + 7),
        )
        self.cancel = CancelOnSet(
            self.scope, "realtime-abstime-cancel-on-set",
            Interval(self.mono - 1_000, self.mono - 900), Interval(end + 100, end + 120),
            "continuously-armed-and-clear",
        )
        self.outside = OutsideElapsed(
            self.scope, "outside-boottime", self.before.monotonic, self.after.monotonic,
            Interval(4_999_950, 5_000_100), False,
        )
        self.kernel = Timestamp(self.scope, "bpf-ktime-get-ns", self.mono + 1_000_000)
        self.packet = Timestamp(self.scope, "packet-software-realtime", self.origin + self.mono + 2_000_000)
        self.default = {
            "pins": self.pins, "before": self.before, "after": self.after, "cancel": self.cancel,
            "outside": self.outside, "ordered": (self.kernel, self.packet),
        }

    def reconcile(self, **changes):
        return reconcile(**(self.default | changes))

    def refused(self, reason, **changes):
        with self.assertRaises(RecordError) as raised:
            self.reconcile(**changes)
        self.assertEqual(raised.exception.reason, reason)

    def test_asymmetric_hull_and_per_domain_uncertainty(self):
        self.assertEqual(self.reconcile(), (
            Interval(self.kernel.ns - 10, self.kernel.ns + 10),
            Interval(self.packet.ns - self.origin - 50, self.packet.ns - self.origin + 70),
        ))

    def test_hull_contains_every_compatible_fixed_offset_and_packet_error(self):
        for offset_delta in range(-10, 6):
            for error_delta in range(-20, 21):
                actual = self.packet.ns + error_delta - self.origin - offset_delta
                (bound,) = self.reconcile(ordered=(self.packet,))
                self.assertLessEqual(bound.lo_ns, actual)
                self.assertLessEqual(actual, bound.hi_ns)

    def test_missing_receipts_and_unsupported_methods_are_refused(self):
        for reason, changes in (
            ("CLOCK_WATCHER", {"cancel": None}),
            ("CLOCK_WATCHER", {"cancel": replace(self.cancel, method="poll-realtime")}),
            ("CLOCK_OUTSIDE", {"outside": None}),
            ("CLOCK_OUTSIDE", {"outside": replace(self.outside, method="guest-boottime")}),
            ("CLOCK_SAMPLE", {"before": replace(self.before, method="clock_gettime_coarse")}),
            ("CLOCK_TIMESTAMP", {"ordered": (replace(self.packet, method="hardware"),)}),
        ):
            with self.subTest(changes=changes):
                self.refused(reason, **changes)

    def test_reboot_generation_and_namespace_mismatch_in_all_receipt_kinds(self):
        for scope in (replace(self.scope, boot="3" * 32), replace(self.scope, generation="4" * 32),
                      replace(self.scope, initial_time_ns=Backing(7, 10))):
            for field in ("before", "after", "cancel", "outside"):
                with self.subTest(scope=scope, field=field):
                    self.refused("CLOCK_SCOPE", **{field: replace(self.default[field], scope=scope)})
            self.refused("CLOCK_SCOPE", ordered=(replace(self.packet, scope=scope),))

    def test_participants_must_be_complete_and_have_zero_offsets_in_initial_namespace(self):
        sampler, packet, destination = self.participants
        for participant in (replace(packet, monotonic_offset_ns=1),
                            replace(packet, boottime_offset_ns=-1),
                            replace(packet, time_ns=Backing(8, 9)),
                            replace(packet, monotonic_offset_ns=False)):
            with self.subTest(participant=participant):
                self.refused("CLOCK_SCOPE", after=replace(
                    self.after, participants=(sampler, participant, destination),
                ))
        self.refused("CLOCK_SCOPE", before=replace(self.before, participants=(sampler, packet)))
        self.refused("CLOCK_SCOPE", before=replace(
            self.before, participants=(sampler, packet, packet),
        ))

    def test_window_rejects_stale_overlap_and_insufficient_watcher_coverage(self):
        self.refused("CLOCK_WINDOW", pins=replace(self.pins, max_span_ns=5_000_079))
        self.assertEqual(len(self.reconcile(pins=replace(self.pins, max_span_ns=5_000_080))), 2)
        self.refused("CLOCK_WINDOW", after=self.before)
        self.refused("CLOCK_WATCHER", cancel=replace(self.cancel, armed=self.before.monotonic))
        self.refused("CLOCK_WATCHER", cancel=replace(self.cancel, checked=self.after.monotonic))
        self.refused("CLOCK_WATCHER", cancel=replace(self.cancel, armed=Interval(0, 2_000_000)))
        self.refused("CLOCK_OUTSIDE", outside=replace(self.outside, guest_after=self.before.monotonic))

    def test_watch_event_and_realtime_drift_are_separately_refused(self):
        for status in ("canceled", "expired", "rearmed", "poll-error"):
            self.refused("CLOCK_WATCHER", cancel=replace(self.cancel, status=status))
        self.refused("CLOCK_DRIFT", after=replace(self.after, realtime_ns=self.after.realtime_ns + 81))
        self.refused("CLOCK_DRIFT", after=replace(self.after, realtime_ns=self.after.realtime_ns - 16))

    def test_boottime_drift_and_independent_pause_or_difference(self):
        boot = self.after.boottime
        self.refused("CLOCK_DRIFT", after=replace(
            self.after, boottime=Interval(boot.lo_ns + 1_000, boot.hi_ns + 1_000),
        ))
        self.refused("CLOCK_DRIFT", before=replace(self.before, boottime=Interval(0, 1)))
        self.refused("CLOCK_OUTSIDE", outside=replace(self.outside, pause_detected=True))
        self.refused("CLOCK_OUTSIDE", outside=replace(self.outside, pause_detected=0))
        self.refused("CLOCK_OUTSIDE", outside=replace(self.outside, elapsed=Interval(5_000_000, 6_000_000)))
        self.refused("CLOCK_OUTSIDE", outside=replace(self.outside, elapsed=Interval(4_400_000, 5_500_001)))

    def test_raw_packet_and_mapped_bounds_must_both_be_strictly_inside(self):
        self.refused("CLOCK_WINDOW", ordered=(replace(self.packet, ns=self.before.realtime_ns + 20),))
        self.refused("CLOCK_WINDOW", ordered=(replace(self.packet, ns=self.after.realtime_ns - 20),))
        self.refused("ORDER", ordered=(replace(self.packet, ns=self.before.realtime_ns + 60),))
        self.assertEqual(self.reconcile(ordered=(replace(self.packet, ns=self.before.realtime_ns + 61),)),
                         (Interval(self.mono + 11, self.mono + 131),))
        self.refused("ORDER", ordered=(replace(self.kernel, ns=self.after.monotonic.lo_ns - 10),))

    def test_required_order_cannot_be_tied_or_resolved_by_sorting_or_midpoints(self):
        same = replace(self.kernel, ns=self.packet.ns - self.origin)
        touching = replace(self.kernel, ns=self.packet.ns - self.origin - 60)
        self.refused("ORDER", ordered=(same, self.packet))
        self.refused("ORDER", ordered=(touching, self.packet))
        self.refused("ORDER", ordered=(self.packet, self.kernel))
        self.assertEqual(len(self.reconcile(ordered=(replace(touching, ns=touching.ns - 1), self.packet))), 2)

    def test_one_millisecond_output_bound_is_inclusive(self):
        self.assertEqual(self.reconcile(pins=replace(self.pins, fast_mono_error_ns=500_000),
                                        ordered=(self.kernel,)),
                         (Interval(self.kernel.ns - 500_000, self.kernel.ns + 500_000),))
        self.refused("ORDER", pins=replace(self.pins, packet_error_ns=500_000), ordered=(self.packet,))
        self.refused("CLOCK_PINS", pins=replace(self.pins, fast_mono_error_ns=500_001))

    def test_invalid_input_bounds_and_types_are_refused(self):
        for monotonic in (Interval(0, 500_000), Interval(-1, 20), Interval(20, 19),
                          Interval(1 << 64, 1 << 64), Interval(False, True)):
            self.refused("CLOCK_SAMPLE", before=replace(self.before, monotonic=monotonic))
        self.refused("CLOCK_PINS", pins=replace(self.pins, packet_error_ns=None))
        self.refused("CLOCK_TIMESTAMP", ordered=(replace(self.kernel, ns=True),))
        self.refused("CLOCK_TIMESTAMP", ordered=())


if __name__ == "__main__":
    unittest.main()
