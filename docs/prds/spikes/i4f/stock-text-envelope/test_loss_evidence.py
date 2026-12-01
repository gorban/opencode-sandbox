"""Synthetic in-memory examples for the fixed offline LOSS evidence contract."""

import contextlib
from dataclasses import fields, replace
from hashlib import sha256
import io
import struct
import unittest

import clock_readback as clock
import loss_evidence as loss
import packet_readback as packet
from held_musl_records import Backing, Interval
from test_packet_readback import _frame, _pcap, _stats


_WALL = 1_790_000_000_000_000_000
_SCOPE = loss.Scope("1" * 32, "3dd35326-80f1-4fe2-b4cc-89bc6be93899", "2" * 32)
_ATTACHMENT = "synthetic-loss-packet"
_DESTINATION = "synthetic-loss-destination"
_CALIBRATION = "calibration"
_ACTOR_DIGEST = "a" * 64
_SOURCE_DIGEST = "b" * 64
_INVALID = "INVALID_EVIDENCE"
_UNCERTAIN = "INCONCLUSIVE"


def _custody(pid, *, start=321):
    return loss.Custody(loss.Incarnation(pid, start), f"{pid:032x}", f"{pid + 2000:032x}")


def _point(at):
    return Interval(at, at)


def _actor_offset(ordinal):
    return 20_000 + ordinal * 5_000


def _actor(ordinal, owner):
    start = _actor_offset(ordinal)
    return loss.ActorReceipt(
        scope=_SCOPE, ordinal=ordinal, role="loss-probe", parent=owner.incarnation,
        custody=_custody(100 + ordinal), executable_sha256=_ACTOR_DIGEST,
        pre_release=_point(start), release=Interval(start + 500, start + 510),
        exit_observed=_point(start + 1200), empty_slot=_point(start + 1300),
        retirement=_point(start + 1500), fresh_exit_observed=_point(start + 1400),
        synchronous_refusal=True, reaped_and_echild=True,
    )


def _frames(options=b""):
    frames = []
    for ordinal in range(32):
        port = 50_000 + ordinal
        frames.extend((
            _frame(port, 46001, ordinal, 0, 2, options),
            _frame(46001, port, 0, ordinal + 1, 20, options),
        ))
    return frames


def _stamps(*, pair_delta=10):
    return [
        _WALL + _actor_offset(ordinal) + delta
        for ordinal in range(32)
        for delta in (800, 800 + pair_delta)
    ]


class LossEvidenceTests(unittest.TestCase):
    def setUp(self):
        owner, recorder, collector = (_custody(pid) for pid in (10, 11, 12))
        loopback = packet.Loopback(4, 4026533060, 1, "lo", 772)
        placement = packet.Placement(_SCOPE.boot, loopback, "d" * 64, "e" * 64, "f" * 64, "oc-hm-packet")
        pcap = _pcap(_frames(), stamps=_stamps())
        stats = self.stats(2)
        capture_pins = packet.CapturePins(
            placement, _ATTACHMENT, 10_000, 200_000, sha256(pcap).hexdigest(), sha256(stats).hexdigest(),
        )
        clock_scope = clock.ClockScope(_SCOPE.boot.replace("-", ""), _SCOPE.generation, Backing(7, 9))
        clock_pins = clock.ClockPins(clock_scope, 500_000, 20, 0)
        participants = tuple(
            clock.Participant(role, clock_scope.initial_time_ns, 0, 0)
            for role in ("sampler", "packet", "destination")
        )
        before = clock.PairedSample(
            clock_scope, "clock_gettime", _WALL + 1000, _point(1000), _point(2000), participants,
        )
        after = replace(before, realtime_ns=_WALL + 250_000, monotonic=_point(250_000), boottime=_point(251_000))
        cancel = clock.CancelOnSet(
            clock_scope, "realtime-abstime-cancel-on-set", _point(990), _point(250_001),
            "continuously-armed-and-clear",
        )
        outside = clock.OutsideElapsed(
            clock_scope, "outside-boottime", before.monotonic, after.monotonic, _point(249_000), False,
        )
        link = packet.RtnlLinkStats64(_SCOPE.boot, _ATTACHMENT, loopback, 9000, 0, 0)
        self.pins = loss.Pins(
            _SCOPE, owner, recorder, collector, (_custody(13),), capture_pins, _SOURCE_DIGEST,
            _ACTOR_DIGEST, _CALIBRATION, _DESTINATION, clock_pins,
        )
        self.capture = loss.Capture(
            _SCOPE, recorder, _ATTACHMENT, _SOURCE_DIGEST, Interval(9999, 10_000), Interval(200_000, 200_001),
            True, True, pcap, stats, packet.FilterCalibration(placement, _CALIBRATION, 8000, 2, 2, 4, 0),
            link, replace(link, sample_monotonic_ns=210_000),
        )
        self.clocks = loss.ClockEvidence(_ATTACHMENT, before, after, cancel, outside)
        self.actors = tuple(_actor(ordinal, owner) for ordinal in range(32))
        self.destination = loss.DestinationOutcome(
            _SCOPE, collector, _DESTINATION, "LOSS", "MEASURED_LOSS_REFUSAL",
            loss.Counters(96, 30, 66, 0, 0, 0, 0, 0, 0, 0, 0), (), (),
        )

    @staticmethod
    def stats(multiplier):
        return _stats(64 * multiplier).replace(b"4 packets captured", b"64 packets captured")

    def verify(self, **changes):
        defaults = {
            "pins": self.pins, "capture": self.capture, "clocks": self.clocks, "actors": self.actors,
            "destination": self.destination,
        }
        return loss.verify(**(defaults | changes))

    def refuse(self, code, **changes):
        with self.assertRaises(loss.Refused) as caught:
            self.verify(**changes)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)
        self.assertIsNone(caught.exception.__context__)

    def pinned_artifact(self, field, raw):
        digest_field = {"pcap": "pcap_sha256", "tcpdump_stats": "stats_sha256"}[field]
        capture_pins = replace(self.pins.capture, **{digest_field: sha256(raw).hexdigest()})
        return {"pins": replace(self.pins, capture=capture_pins), "capture": replace(self.capture, **{field: raw})}

    def test_positive_receipt_is_bounded(self):
        receipt = self.verify()
        self.assertEqual(receipt, loss.Receipt(
            _SCOPE.case, _SCOPE.boot, _SCOPE.generation, 32, 64, self.pins.capture.pcap_sha256,
            self.pins.capture.stats_sha256,
        ))
        self.assertEqual(len(fields(receipt)), 7)

    def test_both_receive_multipliers_require_matching_calibration(self):
        changes = self.pinned_artifact("tcpdump_stats", self.stats(1))
        self.refuse(_INVALID, **changes)
        changes["capture"] = replace(
            changes["capture"], calibration=replace(self.capture.calibration, received_by_filter=2),
        )
        self.assertEqual(self.verify(**changes).packet_count, 64)
        for change in (
            {"independently_observed_frames": 1}, {"dropped_by_kernel": 1}, {"attachment": "stale-calibration"},
            {"placement": replace(self.capture.calibration.placement, filter_sha256="0" * 64)},
        ):
            with self.subTest(change=change):
                calibration = replace(self.capture.calibration, **change)
                self.refuse(_INVALID, capture=replace(self.capture, calibration=calibration))

    def test_explicit_link_and_kernel_drops(self):
        self.refuse(_UNCERTAIN, capture=replace(self.capture, before=None))
        for before, after in ((0, 1), (1, 1)):
            with self.subTest(before=before, after=after):
                self.refuse(_INVALID, capture=replace(
                    self.capture, before=replace(self.capture.before, rx_dropped=before),
                    after=replace(self.capture.after, rx_dropped=after),
                ))
        for changed in (
            self.capture.tcpdump_stats.replace(b"0 packets dropped by kernel", b"1 packet dropped by kernel"),
            self.capture.tcpdump_stats + b"1 packets dropped by interface\n",
        ):
            self.refuse(_INVALID, **self.pinned_artifact("tcpdump_stats", changed))

    def test_drop_snapshots_enclose_the_full_capture_uncertainty(self):
        for capture in (
            replace(self.capture, before=replace(
                self.capture.before, sample_monotonic_ns=self.capture.armed.lo_ns,
            )),
            replace(self.capture, after=replace(
                self.capture.after, sample_monotonic_ns=self.capture.stopped.hi_ns,
            )),
        ):
            self.refuse(_UNCERTAIN, capture=capture)

    def test_drop_snapshots_touching_point_boundaries_are_inconclusive(self):
        arm = self.pins.capture.armed_monotonic_ns
        stop = self.pins.capture.quiesced_monotonic_ns
        arm_contact = replace(self.capture, armed=_point(arm), before=replace(
            self.capture.before, sample_monotonic_ns=arm,
        ))
        stop_contact = replace(self.capture, stopped=_point(stop), after=replace(
            self.capture.after, sample_monotonic_ns=stop,
        ))
        for boundary, capture in (("arm", arm_contact), ("stop", stop_contact)):
            with self.subTest(boundary=boundary):
                self.refuse(_UNCERTAIN, capture=capture)

    def test_bad_drop_snapshot_shape_wins_over_boundary_contact(self):
        arm = self.pins.capture.armed_monotonic_ns
        before = replace(self.capture.before, sample_monotonic_ns=arm, rx_dropped=False)
        self.refuse(_INVALID, capture=replace(self.capture, armed=_point(arm), before=before))

    def test_exact_bounds_and_eof(self):
        maximum = _pcap(_frames(b"\x01" * 40), stamps=_stamps())
        self.assertEqual(len(maximum), 7064)
        self.assertEqual(self.verify(**self.pinned_artifact("pcap", maximum)).packet_count, 64)
        pcap = self.capture.pcap
        for raw in (
            b"", pcap[:-1], pcap + b"\x00", maximum + b"\x00",
            _pcap(_frames()[:-2], stamps=_stamps()),
            _pcap(_frames() + _frames()[:1], stamps=_stamps() + [_stamps()[-1]]),
            pcap[:36] + struct.pack("<I", 40) + pcap[40:],
        ):
            with self.subTest(size=len(raw)):
                self.refuse(_INVALID, **self.pinned_artifact("pcap", raw))

    def test_capture_arms_and_stops_around_actor_lifetimes(self):
        first = self.actors[0]
        last = self.actors[-1]
        for arm, stop, code in (
            (first.pre_release, self.capture.stopped, _UNCERTAIN),
            (first.release, self.capture.stopped, _INVALID),
            (self.capture.armed, last.retirement, _UNCERTAIN),
            (self.capture.armed, last.empty_slot, _INVALID),
        ):
            with self.subTest(arm=arm, stop=stop):
                pins = replace(self.pins.capture, armed_monotonic_ns=arm.hi_ns, quiesced_monotonic_ns=stop.lo_ns)
                prior = replace(self.capture.before, sample_monotonic_ns=arm.lo_ns - 1)
                self.refuse(code, pins=replace(self.pins, capture=pins), capture=replace(
                    self.capture, armed=arm, stopped=stop, before=prior,
                ))

    def test_coverage_cannot_be_inferred_from_dtos_or_counts(self):
        for fields in (
            {"continuous": False}, {"exclusive_syn_origin": False}, {"calibration": None}, {"stopped": None},
        ):
            with self.subTest(fields=fields):
                self.refuse(_UNCERTAIN, capture=replace(self.capture, **fields))
        for clocks in (None, replace(self.clocks, cancel=None), replace(self.clocks, outside=None)):
            self.refuse(_UNCERTAIN, clocks=clocks)

    def test_clock_witness_shape_and_absence_have_distinct_refusals(self):
        for field in ("before", "after", "cancel", "outside"):
            with self.subTest(field=field, source="missing"):
                self.refuse(_UNCERTAIN, clocks=replace(self.clocks, **{field: None}))
            with self.subTest(field=field, source="wrong-type"):
                self.refuse(_INVALID, clocks=replace(self.clocks, **{field: ()}))
        self.refuse(_UNCERTAIN, clocks=replace(
            self.clocks, cancel=replace(self.clocks.cancel, status="cancelled"),
        ))
        self.refuse(_UNCERTAIN, clocks=replace(
            self.clocks, outside=replace(self.clocks.outside, elapsed=_point(2_000_000)),
        ))

    def test_malformed_typed_clock_witness_inners_are_invalid(self):
        malformed = (
            {"before": replace(self.clocks.before, method="other")},
            {"after": replace(self.clocks.after, realtime_ns="250000")},
            {"cancel": replace(self.clocks.cancel, armed=Interval(10, 9))},
            {"outside": replace(self.clocks.outside, method="other")},
            {"outside": replace(self.clocks.outside, pause_detected=0)},
            {"outside": replace(self.clocks.outside, guest_before=_point(1001))},
            {"outside": replace(self.clocks.outside, guest_before=Interval(999, 1000))},
            {"outside": replace(self.clocks.outside, guest_after=_point(249_999))},
            {"outside": replace(self.clocks.outside, guest_after=Interval(250_000, 250_001))},
            {"before": replace(
                self.clocks.before,
                participants=(replace(self.clocks.before.participants[0], role="other"),
                              *self.clocks.before.participants[1:]),
            )},
        )
        for changes in malformed:
            with self.subTest(changes=changes):
                self.refuse(_INVALID, clocks=replace(self.clocks, **changes))

    def test_malformed_clock_pins_precede_missing_capture(self):
        self.assertFalse(loss._scope(replace(_SCOPE, boot="00000000-0000-0000-0000-000000000000")))
        malformed = (
            replace(self.pins.clocks, max_span_ns=0),
            replace(self.pins.clocks, packet_error_ns=-1),
            replace(self.pins.clocks, fast_mono_error_ns=1_000_000),
            replace(self.pins.clocks, scope=replace(self.pins.clocks.scope, initial_time_ns=None)),
        )
        unavailable = replace(self.capture, continuous=False)
        for clock_pins in malformed:
            with self.subTest(clock_pins=clock_pins):
                self.refuse(_INVALID, pins=replace(self.pins, clocks=clock_pins), capture=unavailable)

    def test_physically_reversed_clock_witnesses_are_invalid(self):
        reversed_after = replace(self.clocks.after, monotonic=_point(500))
        reversed_monotonic = replace(
            self.clocks, after=reversed_after,
            outside=replace(self.clocks.outside, guest_after=reversed_after.monotonic),
        )
        malformed = (
            reversed_monotonic,
            replace(self.clocks, after=replace(self.clocks.after, boottime=_point(1000))),
            replace(self.clocks, cancel=replace(self.clocks.cancel, checked=_point(900))),
            replace(self.clocks, outside=replace(self.clocks.outside, elapsed=_point(0))),
        )
        for evidence in malformed:
            with self.subTest(evidence=evidence):
                self.refuse(_INVALID, clocks=evidence)

    def test_binds_retirement_and_fresh_observation(self):
        first, second = self.actors[:2]
        for changes, code in (
            ({"retirement": second.pre_release}, _UNCERTAIN),
            ({"retirement": second.release}, _INVALID),
            ({"fresh_exit_observed": first.empty_slot}, _UNCERTAIN),
            ({"fresh_exit_observed": first.exit_observed}, _INVALID),
            ({"reaped_and_echild": False}, _UNCERTAIN),
            ({"synchronous_refusal": False}, _UNCERTAIN),
            ({"release": first.pre_release}, _UNCERTAIN),
            ({"exit_observed": None}, _UNCERTAIN),
        ):
            with self.subTest(changes=changes):
                self.refuse(code, actors=(replace(first, **changes), *self.actors[1:]))

    def test_pairwise_custody_and_non_probe_separation(self):
        first, second = self.actors[:2]
        for custody in (
            replace(first.custody, incarnation=second.custody.incarnation),
            replace(first.custody, pidfd_token=second.custody.pidfd_token),
            replace(first.custody, ledger_token=second.custody.ledger_token),
            replace(first.custody, ledger_token=self.pins.owner.ledger_token),
            replace(first.custody, incarnation=self.pins.recorder.incarnation),
            self.pins.other_roles[0],
        ):
            with self.subTest(custody=custody):
                self.refuse(_INVALID, actors=(replace(first, custody=custody), *self.actors[1:]))
        new_incarnation = replace(first.custody.incarnation, start_ticks=first.custody.incarnation.start_ticks + 1)
        reused_pid = replace(second, custody=replace(second.custody, incarnation=new_incarnation))
        self.assertEqual(self.verify(actors=(first, reused_pid, *self.actors[2:])).actor_count, 32)

    def test_ordinals_and_capture_order_are_fixed(self):
        for actors in (
            (self.actors[1], self.actors[0], *self.actors[2:]),
            (replace(self.actors[0], ordinal=False), *self.actors[1:]),
        ):
            self.refuse(_INVALID, actors=actors)
        frames = _frames()
        stamps = _stamps()
        for ordered_frames, ordered_stamps in (
            (frames, [stamps[1], stamps[0], *stamps[2:]]),
            ([frames[1], frames[0], *frames[2:]], stamps),
            ([frames[0], frames[3], frames[2], frames[1], *frames[4:]], stamps),
            (frames, [stamps[2], stamps[3], *stamps[2:]]),
        ):
            raw = _pcap(ordered_frames, stamps=ordered_stamps)
            self.refuse(_INVALID, **self.pinned_artifact("pcap", raw))

    def test_converted_pair_overlap_and_equal_raw_times(self):
        # Error is ±20 ns and the positive fixture SYN/reset times differ by 10 ns.
        self.assertEqual(self.verify().packet_count, 64)
        raw = _pcap(_frames(), stamps=_stamps(pair_delta=0))
        self.assertEqual(self.verify(**self.pinned_artifact("pcap", raw)).packet_count, 64)

    def test_packet_interval_boundaries_are_strict(self):
        first = self.actors[0]
        stamps = _stamps()
        for first_two in (
            [_WALL + first.release.hi_ns + 20, stamps[1]],
            [stamps[0], _WALL + first.exit_observed.lo_ns - 20],
        ):
            raw = _pcap(_frames(), stamps=[*first_two, *stamps[2:]])
            self.refuse(_UNCERTAIN, **self.pinned_artifact("pcap", raw))

    def test_package_identity_attachment_and_digests(self):
        for changes in (
            {"capture": replace(self.capture, pcap=self.capture.pcap[:-1])},
            {"capture": replace(self.capture, tcpdump_stats=self.capture.tcpdump_stats + b"x")},
            {"capture": replace(self.capture, scope=replace(_SCOPE, generation="3" * 32))},
            {"capture": replace(self.capture, source_sha256="0" * 64)},
            {"capture": replace(self.capture, attachment="other")},
            {"capture": replace(self.capture, recorder=self.pins.destination)},
            {"clocks": replace(self.clocks, attachment="other")},
            {"clocks": replace(self.clocks, before=replace(
                self.clocks.before, scope=replace(self.pins.clocks.scope, generation="9" * 32),
            ))},
            {"actors": (replace(self.actors[0], executable_sha256="0" * 64), *self.actors[1:])},
            {"actors": (replace(self.actors[0], parent=self.pins.destination.incarnation), *self.actors[1:])},
            {"actors": (replace(self.actors[0], role="other"), *self.actors[1:])},
        ):
            with self.subTest(field=next(iter(changes))):
                self.refuse(_INVALID, **changes)

    def test_no_extra_or_incomplete_receipts(self):
        self.refuse(_UNCERTAIN, actors=self.actors[:-1])
        self.refuse(_UNCERTAIN, actors=(None, *self.actors[1:]))
        self.refuse(_INVALID, actors=(*self.actors, self.actors[-1]))
        self.refuse(_INVALID, actors=[*self.actors])

    def test_closed_r6_refusal_without_records(self):
        self.refuse(_UNCERTAIN, destination=None)
        for change in (
            {"mode": "BRACKET"}, {"outcome": "SCOPE_REFUSAL"}, {"collector": self.pins.recorder},
            {"scope": replace(_SCOPE, case="9" * 32)}, {"scope": replace(_SCOPE, boot="9" + _SCOPE.boot[1:])},
            {"scope": replace(_SCOPE, generation="9" * 32)}, {"attachment": _ATTACHMENT},
            {"packet_records": (b"private",)}, {"endpoint_records": (b"private",)}, {"endpoint_records": []},
        ):
            self.refuse(_INVALID, destination=replace(self.destination, **change))
        for field in fields(loss.Counters):
            with self.subTest(counter=field.name):
                old = getattr(self.destination.counters, field.name)
                counters = replace(self.destination.counters, **{field.name: old + 1})
                self.refuse(_INVALID, destination=replace(self.destination, counters=counters))
        counters = replace(self.destination.counters, invalid_phase=False)
        self.refuse(_INVALID, destination=replace(self.destination, counters=counters))
        partial = {"eligible": 96, "submitted": 30, "reservation_failed": 66}
        self.refuse(_INVALID, destination=replace(self.destination, counters=partial))

    def test_sanitized_no_print_or_underlying_error(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            broken = self.capture.tcpdump_stats + b"/private/path and 127.0.0.1:46001"
            self.refuse(_INVALID, **self.pinned_artifact("tcpdump_stats", broken))
            self.refuse(_UNCERTAIN, clocks=replace(self.clocks, outside=None))
        self.assertEqual(stream.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
