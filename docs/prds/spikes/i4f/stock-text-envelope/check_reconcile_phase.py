"""Run the offline phase join checks with independently varied samples."""

from dataclasses import replace
import unittest
from uuid import UUID

from phase_control import Context, Export, Operation, ProtocolError
from phase_replay import Replay, Role
from reconcile_phase import (
    AttributedFlow, FlowBoundary, FlowIdentity, OriginalAccept, PhaseBoundaries,
    _reconcile_phase, reconcile_phase,
)
from submit_witness import ClockSample, FlowObservation, RealtimeInterval, SubmitWrite


MS = 1_000_000
CAUSALITY = "invalid phase causality"


def sample(ms, *, width=0, monotonic=None):
    tick = ms * MS
    return ClockSample(tick, tick if monotonic is None else monotonic, tick + width)


def flow(ordinal, connect, syn, handshake, proof, reply, payload):
    identity = FlowIdentity(ordinal, f"accept-{ordinal}", f"lifetime-{ordinal}")
    events = tuple(f"{name}-{ordinal}" for name in ("connect", "bind", "syn"))
    return AttributedFlow(
        identity, sample(connect), sample(syn), sample(handshake), events,
        FlowBoundary(identity, sample(proof)), events, FlowBoundary(identity, sample(reply)),
        sample(payload),
    )


class PhaseJoinTests(unittest.TestCase):
    def setUp(self):
        self.phase = PhaseBoundaries(*map(sample, (5, 10, 120, 500, 550, 580, 880, 900)))
        self.deadline = sample(900)
        self.accepts = (OriginalAccept(1, "accept-1", sample(400)),
                        OriginalAccept(2, "accept-2", sample(700)))
        self.pending = (1,)
        self.first = flow(1, 215, 315, 330, 520, 600, 605)
        self.second = flow(2, 620, 650, 660, 710, 720, 730)

    def reconcile(self):
        return _reconcile_phase(self.phase, self.deadline, self.accepts, self.pending,
                               (self.first, self.second))

    def refuses(self, reason):
        with self.assertRaisesRegex(ProtocolError, reason):
            self.reconcile()

    def second_accept_at(self, tick):
        self.accepts = (self.accepts[0], replace(self.accepts[1], at=sample(tick)))

    def test_fast_pending_with_delayed_proof_and_inclusive_deadline(self):
        self.assertIsNone(self.reconcile())

    def test_pending_is_derived_from_independent_accepts(self):
        for pending in ((), (1, 2), (True,), (2,)):
            with self.subTest(pending=pending):
                self.pending = pending
                self.refuses("pending set")

    def test_accept_bracket_cannot_overlap_submit_receipt(self):
        self.accepts = (replace(self.accepts[0], at=sample(499, width=MS)), self.accepts[1])
        self.refuses(CAUSALITY)

    def test_accept_realtime_order_cannot_override_monotonic_order(self):
        self.accepts = (self.accepts[0], replace(self.accepts[1], at=sample(700, monotonic=499 * MS)))
        self.refuses(CAUSALITY)

    def test_reordered_accept_ordinals_are_refused(self):
        self.accepts = tuple(reversed(self.accepts))
        self.refuses("original accept identity")

    def test_pending_proof_before_accept_or_at_committed_send_is_refused(self):
        for tick in (399, 550):
            with self.subTest(tick=tick):
                self.first = replace(self.first, proof=replace(self.first.proof, at=sample(tick)))
                self.refuses(CAUSALITY)

    def test_nonpending_can_reply_after_send_before_controller_receipt(self):
        self.second_accept_at(530)
        self.second = flow(2, 440, 460, 480, 535, 560, 565)
        self.assertIsNone(self.reconcile())

    def test_nonpending_reply_before_committed_send_is_refused(self):
        self.second_accept_at(530)
        self.second = flow(2, 440, 460, 480, 535, 540, 545)
        self.refuses(CAUSALITY)

    def test_handshake_proof_and_first_reply_precede_their_dependents(self):
        variants = (
            replace(self.second, handshake=sample(701)),
            replace(self.second, proof=replace(self.second.proof, at=sample(720))),
            replace(self.second, first_server_payload=sample(719)),
        )
        for variant in variants:
            with self.subTest(variant=variant):
                self.second = variant
                self.refuses(CAUSALITY)

    def test_stage_and_independent_event_identities_must_match(self):
        variants = (
            replace(self.second, proof=replace(self.second.proof, identity=self.first.identity)),
            replace(self.second, first_reply=replace(self.second.first_reply, identity=self.first.identity)),
        )
        for variant in variants:
            with self.subTest(variant=variant):
                self.second = variant
                self.refuses("stage does not match")
        self.second = replace(variants[0], proof=FlowBoundary(self.second.identity, sample(710)),
                              proof_event_ids=self.first.event_ids)
        self.refuses("proof does not bind")

    def test_reused_lifetime_is_refused_even_when_stages_agree(self):
        identity = replace(self.second.identity, lifetime=self.first.identity.lifetime)
        self.second = replace(self.second, identity=identity,
                              proof=replace(self.second.proof, identity=identity),
                              first_reply=replace(self.second.first_reply, identity=identity))
        self.refuses("reuses a lifetime")

    def test_reused_source_event_is_refused_even_when_proof_agrees(self):
        events = (*self.second.event_ids[:2], self.first.event_ids[2])
        self.second = replace(self.second, event_ids=events, proof_event_ids=events)
        self.refuses("proof does not bind")

    def test_worst_case_connect_to_syn_one_ns_over(self):
        self.first = replace(self.first, first_syn=sample(315, width=1))
        self.refuses("connect-to-SYN span")

    def test_connect_must_strictly_precede_tui_exit(self):
        self.phase = replace(self.phase, tui_exit=self.second.connect)
        self.refuses(CAUSALITY)

    def test_conservative_generation_deadline(self):
        export = self.phase.export
        for sample_over in (replace(export, realtime_after_ns=export.realtime_after_ns + 1),
                            replace(export, monotonic_ns=export.monotonic_ns + 1)):
            with self.subTest(sample_over=sample_over):
                self.phase = replace(self.phase, export=sample_over)
                self.refuses("generation deadline")

    def assert_window(self, field, at_limit):
        baseline = self.phase
        self.phase = replace(baseline, **{field: at_limit})
        self.assertIsNone(self.reconcile())
        for too_late in (replace(at_limit, realtime_after_ns=at_limit.realtime_after_ns + 1),
                         replace(at_limit, monotonic_ns=at_limit.monotonic_ns + 1)):
            with self.subTest(too_late=too_late):
                self.phase = replace(baseline, **{field: too_late})
                self.refuses("delivery window")

    def test_submit_window_boundary_and_independent_overrun_in_each_domain(self):
        # Arm at 10 ms, with both flows pending at the later SUBMIT receipt.
        self.phase = replace(self.phase, committed_sent=sample(1060), committed_read=sample(1090),
                             tui_exit=sample(1300), export=sample(1400))
        self.deadline = sample(1400)
        self.first = flow(1, 215, 315, 330, 1020, 1140, 1150)
        self.second = flow(2, 620, 650, 660, 1030, 1160, 1170)
        self.pending = (1, 2)
        self.assert_window("submit_read", sample(1010))

    def test_committed_window_boundary_and_independent_overrun_in_each_domain(self):
        # The original SUBMIT completes at 500 ms.
        self.phase = replace(self.phase, export=sample(1510))
        self.deadline = sample(1510)
        self.assert_window("committed_read", sample(1500))


class CompletedReplayJoinTests(unittest.TestCase):
    def setUp(self):
        self.complete_replay(second_accept=280, second_proof=320, second_observed=330)

    def complete_replay(self, *, second_accept, second_proof, second_observed):
        self.phase = PhaseBoundaries(*map(sample, (10, 100, 210, 300, 360, 400, 560, 600)))
        self.deadline = sample(800)
        self.accepts = (OriginalAccept(1, "accept-1", sample(250)),
                        OriginalAccept(2, "accept-2", sample(second_accept)))
        self.first = flow(1, 220, 230, 240, 260, 420, 430)
        self.second = flow(2, 225, 235, 245, second_proof, 440, 450)
        context = Context(UUID(int=1), UUID(int=2), 3, 4, UUID(int=5))
        shutdown = b"s" * 32
        self.replay = Replay(
            context, startup=self.phase.startup, deadline=self.deadline.monotonic_ns,
            shutdown_digest=shutdown,
        )

        def exchange(sender, op, start, end, body=None, **metadata):
            receiver = Role.OBSERVER if sender is Role.CONTROLLER else Role.CONTROLLER
            frame = self.replay.send(sender, op, sample(start).monotonic_ns, body)
            self.replay.receive(receiver, frame, sample(end).monotonic_ns, **metadata)

        exchange(Role.CONTROLLER, Operation.ARM, 20, 100, sample=self.phase.arm)
        exchange(Role.OBSERVER, Operation.ARMED, 110, 120, sample=sample(120), continuous=True)
        write = SubmitWrite(context.clock_scope, str(context.terminal), b"\r", 1,
                            sample(200), self.phase.after_write)
        submit = self.replay.send(Role.CONTROLLER, Operation.SUBMIT, sample(215).monotonic_ns, write)

        def accept(original):
            self.replay.accept(original.socket, original.at.realtime_before_ns, original.at.monotonic_ns)

        def observe(attributed, observed):
            connect = RealtimeInterval(attributed.connect.realtime_before_ns, attributed.connect.realtime_after_ns)
            syn = RealtimeInterval(attributed.first_syn.realtime_before_ns, attributed.first_syn.realtime_after_ns)
            proof = FlowObservation(context.clock_scope, attributed.identity.socket, connect, syn)
            self.replay.observe(proof, sample(observed).monotonic_ns)

        accept(self.accepts[0])
        observe(self.first, 265)
        def send_committed():
            nonlocal committed
            committed = self.replay.send(Role.OBSERVER, Operation.COMMITTED, sample(360).monotonic_ns)

        def receive_committed():
            self.replay.receive(Role.CONTROLLER, committed, self.phase.committed_read.monotonic_ns,
                                sample=self.phase.committed_read, continuous=True)

        committed = None
        events = (
            (second_accept, lambda: accept(self.accepts[1])),
            (300, lambda: self.replay.receive(
                Role.OBSERVER, submit, self.phase.submit_read.monotonic_ns,
                sample=self.phase.submit_read, continuous=True,
            )),
            (second_observed, lambda: observe(self.second, second_observed)),
            (360, send_committed),
            (400, receive_committed),
        )
        for _, action in sorted(events, key=lambda item: item[0]):
            action()
        exchange(Role.CONTROLLER, Operation.EXPORT, 600, 620, Export(self.phase.export, shutdown))
        self.replay.receive(Role.OBSERVER, b"", sample(630).monotonic_ns, continuous=True)
        exchange(Role.OBSERVER, Operation.EXPORT_ACK, 640, 650)
        with self.assertRaisesRegex(ProtocolError, "exchange has not completed"):
            self.replay.phase_receipt()
        self.replay.receive(Role.CONTROLLER, b"", sample(680).monotonic_ns)

    def check(self, *, accepts=None, pending=(1, 2), first=None, second=None, phase=None):
        return reconcile_phase(self.replay, phase or self.phase, self.deadline,
                               self.accepts if accepts is None else accepts, pending,
                               (first or self.first, second or self.second))

    def test_completed_round_trip_accepts_early_and_late_pending_proof(self):
        self.assertIsNone(self.check())
        self.assertEqual(self.replay.phase_receipt().pending_tokens, ("accept-1", "accept-2"))

    def test_internally_consistent_substitute_cannot_drop_pending_accept(self):
        accepts = (self.accepts[0], replace(self.accepts[1], at=sample(345)))
        second = replace(self.second, proof=replace(self.second.proof, at=sample(350)))
        _reconcile_phase(self.phase, self.deadline, accepts, (1,), (self.first, second))
        with self.assertRaisesRegex(ProtocolError, "pending set differs from completed replay"):
            self.check(accepts=accepts, pending=(1,), second=second)

    def test_pending_tokens_do_not_substitute_for_original_accept_sample(self):
        accepts = (self.accepts[0], replace(self.accepts[1], at=sample(285)))
        with self.assertRaisesRegex(ProtocolError, "original accept differs from completed replay"):
            self.check(accepts=accepts)

    def test_marker_and_committed_send_substitution_are_refused(self):
        variants = (replace(self.phase, after_write=sample(211)),
                    replace(self.phase, committed_sent=sample(361)))
        for phase in variants:
            with (
                self.subTest(phase=phase),
                self.assertRaisesRegex(ProtocolError, "phase samples differ from completed replay"),
            ):
                self.check(phase=phase)

    def test_connect_interval_or_proof_after_replay_observed_it_is_refused(self):
        variants = (replace(self.second, connect=sample(226)),
                    replace(self.second, proof=replace(self.second.proof, at=sample(331))))
        for second in variants:
            with (
                self.subTest(second=second),
                self.assertRaisesRegex(ProtocolError, "flow proof differs from completed replay"),
            ):
                self.check(second=second)


    def test_nonpending_reply_requires_actual_qualification_strictly_before_reply(self):
        self.complete_replay(second_accept=390, second_proof=410, second_observed=435)
        self.assertIsNone(self.check(pending=(1,)))

        for observed in (440, 500):
            with self.subTest(observed=observed):
                self.complete_replay(second_accept=390, second_proof=410, second_observed=observed)
                with self.assertRaisesRegex(ProtocolError, "first reply does not follow replay qualification"):
                    self.check(pending=(1,))


if __name__ == "__main__":
    unittest.main()
