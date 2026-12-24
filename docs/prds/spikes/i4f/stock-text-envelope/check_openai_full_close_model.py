"""Inert controls for the one-flow Full control close."""

from dataclasses import replace
from hashlib import sha256
import unittest
from uuid import UUID

from openai_full_close import Operation, TerminalFrame, checkpoint_digest, decode, encode
from openai_full_close_model import (
    CheckpointAcceptance, CheckpointReceipt, ClockContinuity, CloseEvent, CloseObservation,
    CloseProofError, CloseScope, Direction, EventKind, ExpectedClose, ReleaseDependencies,
    reconcile_close,
)
from submit_witness import ClockSample, ClockScope


DIRECTION_EVENTS = (
    "pre_send", "send_complete", "write_half_closed", "peer_released", "read_complete", "eof",
)


def sample(tick: int) -> ClockSample:
    return ClockSample(1000 + 10 * tick, 100 + 10 * tick, 1001 + 10 * tick)


def direction(scope: CloseScope, operation: Operation, at: int, checkpoint: bytes,
              echo: bytes | None = None) -> Direction:
    writer = scope.controller_endpoint if echo is None else scope.observer_endpoint
    reader = scope.observer_endpoint if echo is None else scope.controller_endpoint
    raw = encode(TerminalFrame(operation, scope.subject_digest, sample(at), checkpoint, echo))
    digest = sha256(raw).digest()
    roles = ((EventKind.PRE_SEND, writer), (EventKind.SEND_COMPLETE, writer),
             (EventKind.WRITE_HALF_CLOSED, writer), (EventKind.PEER_RELEASED, reader),
             (EventKind.READ_COMPLETE, reader), (EventKind.CLEAN_EOF, reader))
    events = [CloseEvent(kind, scope, endpoint, sample(at + offset), operation, digest)
              for offset, (kind, endpoint) in enumerate(roles)]
    send_id = sha256(b"send occurrence " + digest).digest()
    half_close_id = sha256(b"half-close occurrence " + digest).digest()
    events[1] = replace(events[1], occurrence=send_id)
    events[2] = replace(events[2], occurrence=half_close_id)
    events[3] = replace(events[3], release_after=ReleaseDependencies(send_id, half_close_id))
    return Direction(raw, *events, empty_channel_and_reader_held=True)


def make_case(tag: bytes) -> tuple[ExpectedClose, bytes, CloseObservation]:
    body = b"synthetic canonical checkpoint " + tag
    digest = checkpoint_digest(body)
    committed = sha256(b"committed receipt " + tag).digest()
    scope = CloseScope(sha256(b"subject " + tag).digest(),
                       ClockScope(UUID(bytes=tag * 16), UUID(int=2), "4:5"),
                       sha256(b"controller " + tag).digest(), sha256(b"observer " + tag).digest())
    close = direction(scope, Operation.FULL_CLOSE1, 4, digest)
    ack = direction(scope, Operation.FULL_CLOSE1_ACK, 10, digest, sha256(close.raw).digest())
    early = CloseEvent(EventKind.COMMITTED_READ, scope, scope.controller_endpoint,
                       sample(1), commitment=committed)
    retired = sha256(b"retirement custody " + tag).digest()
    retirement = CloseEvent(EventKind.CHECKPOINT1_RETIREMENT, scope, scope.controller_endpoint,
                            sample(2), commitment=retired)
    receipt_digest = sha256(b"held checkpoint receipt " + tag).digest()
    checkpoint = CheckpointReceipt(scope, receipt_digest, digest, committed, early.sample, retired, retirement.sample)
    accepted = CloseEvent(EventKind.CHECKPOINT1_ACCEPTED, scope, scope.observer_endpoint,
                          ClockSample(1095, 195, 1096), commitment=receipt_digest)
    acceptance = CheckpointAcceptance(accepted, sha256(close.raw).digest())
    # Deliberately observe the observer's close first. Neither close depends
    # on the other once the reciprocal EOF has completed.
    controller_closed = CloseEvent(EventKind.ENDPOINT_CLOSED, scope, scope.controller_endpoint, sample(17))
    observer_closed = CloseEvent(EventKind.ENDPOINT_CLOSED, scope, scope.observer_endpoint, sample(16))
    cutoff = CloseEvent(EventKind.CAPTURE_CUTOFF, scope, None, sample(19))
    return (ExpectedClose(scope, checkpoint, sample(18), sample(20)), body,
            CloseObservation(early, retirement, close, acceptance, ack, controller_closed, observer_closed,
                             cutoff, True, ClockContinuity(scope, early.sample, cutoff.sample)))


def with_wire(value: Direction, frame: TerminalFrame) -> Direction:
    """Re-pin every frame digest while preserving independent event samples."""
    raw = encode(frame)
    digest = sha256(raw).digest()
    events = {name: replace(getattr(value, name), commitment=digest) for name in DIRECTION_EVENTS}
    return replace(value, raw=raw, **events)


class FullCloseModelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.expected, self.body, self.observed = make_case(b"a")

    def refuse(self, observed: CloseObservation, pattern: str,
               expected: ExpectedClose | None = None, body: bytes | None = None) -> None:
        with self.assertRaisesRegex(CloseProofError, pattern):
            reconcile_close(self.expected if expected is None else expected,
                            self.body if body is None else body, observed)

    def test_two_distinct_cases(self) -> None:
        for tag in (b"a", b"b"):
            with self.subTest(tag=tag):
                expected, body, observed = make_case(tag)
                result = reconcile_close(expected, body, observed)
                self.assertEqual(result.checkpoint_sha256, checkpoint_digest(body))
                self.assertEqual(result.close_frame_sha256, sha256(observed.close.raw).digest())
                self.assertEqual(result.ack_frame_sha256, sha256(observed.ack.raw).digest())
                self.assertEqual(repr(result), "CloseProof(<redacted>)")

    def test_input_evidence_repr_is_redacted(self) -> None:
        observed = self.observed
        evidence = (self.expected, self.expected.scope, self.expected.checkpoint, observed,
                    observed.close, observed.committed_read, observed.observer_acceptance,
                    observed.continuity, observed.close.peer_released.release_after)
        for value in evidence:
            name = type(value).__name__
            with self.subTest(name=name):
                self.assertEqual(repr(value), f"{name}(<redacted>)")

    def test_endpoint_closes_need_no_relative_order(self) -> None:
        close = self.observed.controller_closed
        observer = replace(self.observed.observer_closed, sample=close.sample)
        reconcile_close(self.expected, self.body, replace(self.observed, observer_closed=observer))

    def test_independent_cases_cannot_cross(self) -> None:
        _, _, other = make_case(b"b")
        for name in ("committed_read", "checkpoint_retirement", "close", "observer_acceptance", "ack",
                     "controller_closed", "observer_closed", "capture_cutoff", "continuity"):
            with self.subTest(name=name):
                self.refuse(replace(self.observed, **{name: getattr(other, name)}), "crossed|mismatch")

    def test_each_independent_observation_is_required(self) -> None:
        for name in ("committed_read", "checkpoint_retirement", "close", "observer_acceptance", "ack",
                     "controller_closed", "observer_closed", "capture_cutoff", "continuity"):
            with self.subTest(name=name):
                self.refuse(replace(self.observed, **{name: None}), "missing|custody")
        for direction_name in ("close", "ack"):
            transfer = getattr(self.observed, direction_name)
            for name in DIRECTION_EVENTS:
                with self.subTest(direction=direction_name, name=name):
                    self.refuse(replace(self.observed, **{direction_name: replace(transfer, **{name: None})}),
                                "missing")

    def test_each_wire_frame_is_required_closed_and_operation_specific(self) -> None:
        for direction_name, other_name in (("close", "ack"), ("ack", "close")):
            transfer = getattr(self.observed, direction_name)
            for raw in (b"", transfer.raw[:-1], transfer.raw * 2, getattr(self.observed, other_name).raw):
                with self.subTest(direction=direction_name, length=len(raw)):
                    self.refuse(replace(self.observed, **{direction_name: replace(transfer, raw=raw)}), "malformed")

    def test_each_direction_must_hold_reader_before_release(self) -> None:
        for name in ("close", "ack"):
            transfer = replace(getattr(self.observed, name), empty_channel_and_reader_held=False)
            with self.subTest(direction=name):
                self.refuse(replace(self.observed, **{name: transfer}), "custody")

    def test_each_release_requires_the_correct_recipient_and_frame(self) -> None:
        for name, opposite in (("close", "ack"), ("ack", "close")):
            transfer = getattr(self.observed, name)
            other_release = getattr(self.observed, opposite).peer_released
            original = transfer.peer_released
            for release in (replace(original, endpoint=other_release.endpoint),
                            replace(original, commitment=other_release.commitment),
                            replace(original, operation=other_release.operation)):
                with self.subTest(direction=name):
                    self.refuse(replace(self.observed, **{name: replace(transfer, peer_released=release)}),
                                "crossed")

    def test_each_release_strictly_follows_complete_send_and_half_close(self) -> None:
        for name in ("close", "ack"):
            transfer = getattr(self.observed, name)
            before_half_close = replace(transfer.peer_released, sample=transfer.send_complete.sample)
            before_send_complete = replace(transfer.peer_released, sample=transfer.pre_send.sample)
            for release in (before_half_close, before_send_complete):
                with self.subTest(direction=name):
                    self.refuse(replace(self.observed, **{name: replace(transfer, peer_released=release)}),
                                "chronology")

    def test_each_release_binds_the_exact_same_frame_send_occurrence(self) -> None:
        self.check_crossed_release_occurrence("send_complete")

    def test_each_release_binds_the_exact_same_frame_half_close_occurrence(self) -> None:
        self.check_crossed_release_occurrence("write_half_closed")

    def check_crossed_release_occurrence(self, producer: str) -> None:
        for name in ("close", "ack"):
            with self.subTest(direction=name):
                transfer = getattr(self.observed, name)
                event = getattr(transfer, producer)
                different_occurrence = sha256(b"different occurrence " + event.occurrence).digest()
                revised = replace(transfer, **{producer: replace(event, occurrence=different_occurrence)})
                self.refuse(replace(self.observed, **{name: revised}), "crossed release producer occurrence")

    def test_each_direction_requires_distinct_send_and_half_close_occurrences(self) -> None:
        for name in ("close", "ack"):
            transfer = getattr(self.observed, name)
            repeated = transfer.send_complete.occurrence
            revised = replace(
                transfer,
                write_half_closed=replace(transfer.write_half_closed, occurrence=repeated),
                peer_released=replace(transfer.peer_released, release_after=ReleaseDependencies(repeated, repeated)),
            )
            with self.subTest(direction=name):
                self.refuse(replace(self.observed, **{name: revised}), "crossed release producer occurrence")

    def test_close_and_ack_producer_occurrences_must_be_disjoint(self) -> None:
        close = self.observed.close
        ack = self.observed.ack
        for close_role in ("send_complete", "write_half_closed"):
            reused = getattr(close, close_role).occurrence
            for ack_role, dependency in (("send_complete", "send_occurrence"),
                                         ("write_half_closed", "half_close_occurrence")):
                ack_event = replace(getattr(ack, ack_role), occurrence=reused)
                release = replace(ack.peer_released.release_after, **{dependency: reused})
                revised = replace(ack, peer_released=replace(ack.peer_released, release_after=release),
                                  **{ack_role: ack_event})
                with self.subTest(close_role=close_role, ack_role=ack_role):
                    self.refuse(replace(self.observed, ack=revised), "reused close producer occurrence")

    def test_ack_cannot_precede_or_overlap_close_eof(self) -> None:
        transfer = self.observed.ack
        frame = decode(Operation.FULL_CLOSE1_ACK, transfer.raw)
        at_eof = self.observed.close.eof.sample
        ack = with_wire(replace(transfer, pre_send=replace(transfer.pre_send, sample=at_eof)),
                        replace(frame, sample=at_eof))
        self.refuse(replace(self.observed, ack=ack), "chronology")

    def test_wrong_body_even_when_frames_agree(self) -> None:
        self.refuse(self.observed, "checkpoint commitment", body=self.body + b" changed")
        self.refuse(self.observed, "malformed", body=b"x" * (16 * 1024 + 1))

    def test_checkpoint_retirement_must_bind_exact_digest_after_committed_read(self) -> None:
        retirement = self.observed.checkpoint_retirement
        self.refuse(replace(self.observed, checkpoint_retirement=replace(retirement, commitment=b"x" * 32)),
                    "crossed")
        self.refuse(replace(self.observed, checkpoint_retirement=replace(retirement, sample=sample(3))),
                    "crossed checkpoint event sample")
        committed = replace(self.observed.committed_read, commitment=b"x" * 32)
        self.refuse(replace(self.observed, committed_read=committed), "crossed")

    def test_checkpoint_receipt_refuses_a_different_valid_same_scope_committed_read(self) -> None:
        actual = self.observed.committed_read
        changed_digest = sha256(b"alternate otherwise valid committed receipt").digest()
        for crossed in (replace(actual, commitment=changed_digest), replace(actual, sample=sample(0))):
            with self.subTest(digest_changed=crossed.commitment != actual.commitment):
                continuity = replace(self.observed.continuity, committed_read=crossed.sample)
                self.refuse(replace(self.observed, committed_read=crossed, continuity=continuity), "crossed")

    def test_committed_read_and_endpoint_closes_bind_their_roles(self) -> None:
        scope = self.expected.scope
        for name, crossed_endpoint in (("committed_read", scope.observer_endpoint),
                                       ("controller_closed", scope.observer_endpoint),
                                       ("observer_closed", scope.controller_endpoint)):
            crossed = replace(getattr(self.observed, name), endpoint=crossed_endpoint)
            with self.subTest(name=name):
                self.refuse(replace(self.observed, **{name: crossed}), "crossed")

    def test_observer_acceptance_must_bind_observer_receipt_and_exact_close_frame(self) -> None:
        original = self.observed.observer_acceptance
        controller = self.expected.scope.controller_endpoint
        for crossed in (replace(original, event=replace(original.event, endpoint=controller)),
                        replace(original, event=replace(original.event, commitment=b"x" * 32)),
                        replace(original, close_frame_sha256=sha256(self.observed.ack.raw).digest())):
            self.refuse(replace(self.observed, observer_acceptance=crossed), "crossed")

    def test_observer_acceptance_must_follow_close_eof_and_precede_ack(self) -> None:
        original = self.observed.observer_acceptance
        for when in (self.observed.close.eof.sample, self.observed.ack.pre_send.sample):
            accept = replace(original, event=replace(original.event, sample=when))
            self.refuse(replace(self.observed, observer_acceptance=accept), "chronology")

    def test_wrong_subject_or_checkpoint_with_current_event_digests_refuses(self) -> None:
        for name, operation in (("close", Operation.FULL_CLOSE1), ("ack", Operation.FULL_CLOSE1_ACK)):
            transfer = getattr(self.observed, name)
            frame = decode(operation, transfer.raw)
            for field in ("subject_digest", "checkpoint_digest"):
                with self.subTest(direction=name, field=field):
                    revised = with_wire(transfer, replace(frame, **{field: b"x" * 32}))
                    self.refuse(replace(self.observed, **{name: revised}), "frame commitment")

    def test_ack_cannot_echo_a_different_close(self) -> None:
        ack = self.observed.ack
        frame = decode(Operation.FULL_CLOSE1_ACK, ack.raw)
        revised = with_wire(ack, replace(frame, close_frame_sha256=b"x" * 32))
        self.refuse(replace(self.observed, ack=revised), "frame commitment")

    def test_stale_close_sample_with_recomputed_receipts_and_ack_echo(self) -> None:
        close = self.observed.close
        close_frame = decode(Operation.FULL_CLOSE1, close.raw)
        ack = self.observed.ack
        ack_frame = decode(Operation.FULL_CLOSE1_ACK, ack.raw)
        revised = with_wire(close, replace(close_frame, sample=sample(3)))
        close_digest = sha256(revised.raw).digest()
        reecho = with_wire(ack, replace(ack_frame, close_frame_sha256=close_digest))
        acceptance = replace(self.observed.observer_acceptance, close_frame_sha256=close_digest)
        self.refuse(replace(self.observed, close=revised, ack=reecho, observer_acceptance=acceptance),
                    "producer sample")

    def test_stale_ack_sample_with_recomputed_receipts(self) -> None:
        ack = self.observed.ack
        frame = decode(Operation.FULL_CLOSE1_ACK, ack.raw)
        revised = with_wire(ack, replace(frame, sample=sample(8)))
        self.refuse(replace(self.observed, ack=revised), "producer sample")

    def test_stale_exact_frame_digest_cannot_claim_a_successful_send_or_read(self) -> None:
        for name, operation in (("close", Operation.FULL_CLOSE1), ("ack", Operation.FULL_CLOSE1_ACK)):
            transfer = getattr(self.observed, name)
            frame = decode(operation, transfer.raw)
            stale_raw = encode(replace(frame, sample=sample(3)))
            stale_digest = sha256(stale_raw).digest()
            for event_name in ("send_complete", "read_complete"):
                with self.subTest(direction=name, event=event_name):
                    stale = replace(getattr(transfer, event_name), commitment=stale_digest)
                    revised = replace(transfer, **{event_name: stale})
                    self.refuse(replace(self.observed, **{name: revised}), "crossed")

    def test_cutoff_and_terminal_deadline_are_strict_and_independent(self) -> None:
        observer_close = self.observed.observer_closed
        cutoff = self.observed.capture_cutoff
        self.refuse(replace(self.observed, observer_closed=replace(observer_close, sample=cutoff.sample)),
                    "chronology", expected=replace(self.expected, terminal_deadline=sample(22)))
        self.refuse(self.observed, "chronology", expected=replace(self.expected, terminal_deadline=sample(17)))
        self.refuse(self.observed, "chronology", expected=replace(self.expected, capture_deadline=cutoff.sample))

    def test_eof_cannot_precede_the_complete_read(self) -> None:
        for name in ("close", "ack"):
            transfer = getattr(self.observed, name)
            revised = replace(transfer, eof=replace(transfer.eof, sample=transfer.read_complete.sample))
            with self.subTest(direction=name):
                self.refuse(replace(self.observed, **{name: revised}), "chronology")

    def test_clock_continuity_must_cover_the_exact_interval(self) -> None:
        original = self.observed.continuity
        for continuity in (replace(original, committed_read=sample(2)),
                           replace(original, capture_cutoff=sample(18))):
            self.refuse(replace(self.observed, continuity=continuity), "clock continuity")
        self.refuse(replace(self.observed, current=False), "currentness")
        transfer = self.observed.ack
        wrong_clock = replace(self.expected.scope.clock_scope, time_namespace="different")
        wrong_scope = replace(self.expected.scope, clock_scope=wrong_clock)
        reversed_clocks = ClockSample(sample(14).realtime_before_ns, sample(9).monotonic_ns,
                                      sample(14).realtime_after_ns)
        for event, pattern in ((replace(transfer.read_complete, scope=wrong_scope), "crossed"),
                               (replace(transfer.read_complete, sample=reversed_clocks), "chronology")):
            self.refuse(replace(self.observed, ack=replace(transfer, read_complete=event)), pattern)

    def test_wrong_read_binding_is_not_repaired_by_correct_eof(self) -> None:
        for name, opposite in (("close", "ack"), ("ack", "close")):
            transfer = getattr(self.observed, name)
            crossed = getattr(self.observed, opposite).read_complete
            with self.subTest(direction=name):
                self.refuse(replace(self.observed, **{name: replace(transfer, read_complete=crossed)}), "crossed")

    def test_shadowed_clock_methods_cannot_bypass_order_or_bracket_validation(self) -> None:
        original = self.observed.observer_acceptance
        overlapping = sample(10)
        overlapping.__dict__["precedes"] = lambda later: True
        accepted = replace(original, event=replace(original.event, sample=overlapping))
        self.refuse(replace(self.observed, observer_acceptance=accepted), "chronology")

        malformed = sample(9)
        malformed.__dict__["realtime_after_ns"] = malformed.realtime_before_ns - 1
        malformed.__dict__["__post_init__"] = lambda: None
        accepted = replace(original, event=replace(original.event, sample=malformed))
        self.refuse(replace(self.observed, observer_acceptance=accepted), "invalid close clock sample")

    def test_nested_uninitialized_dto_is_a_fixed_refusal(self) -> None:
        broken = object.__new__(CloseEvent)
        self.refuse(replace(self.observed, capture_cutoff=broken), "malformed close evidence")


if __name__ == "__main__":
    unittest.main()
