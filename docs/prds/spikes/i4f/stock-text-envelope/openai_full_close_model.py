"""Reconcile an independently observed OpenAI Full control-channel close.

The fixture supplies immutable, independently verified evidence for the held
subject, endpoint identities, currentness, clock scope and complete coverage.
Event kinds name the actual producer observations, not claims decoded from the
channel. The release identifies the reader and binds the separately witnessed
complete send and write-half-close occurrences that enabled it. A clean EOF
includes the independent check for no surplus records or ancillary data.

The package owner must validate the canonical Checkpoint 1 body, its closed
roster and the independent checkpoint receipt before calling this model. The
model joins the validated receipt's commitments to the exact body, actual
COMMITTED read and retirement observations. It separately checks the observer's
acceptance of that receipt after reading CLOSE1 to EOF. The result covers the
control exchange and cannot establish TCP EOF, the final capture drain,
physical provenance or whole-attempt qualification.
"""

from dataclasses import dataclass
from enum import Enum, auto
from hashlib import sha256
from typing import NamedTuple
from uuid import UUID

from openai_full_close import CloseError, Operation, checkpoint_digest, decode
from phase_control import uint64, valid_digest
from submit_witness import ClockSample, ClockScope, MAX_UNCERTAINTY_NS


class CloseProofError(ValueError):
    """The held observations cannot establish a complete control close."""


class EventKind(Enum):
    COMMITTED_READ = auto()
    CHECKPOINT1_RETIREMENT = auto()
    CHECKPOINT1_ACCEPTED = auto()
    PRE_SEND = auto()
    SEND_COMPLETE = auto()
    WRITE_HALF_CLOSED = auto()
    PEER_RELEASED = auto()
    READ_COMPLETE = auto()
    CLEAN_EOF = auto()
    ENDPOINT_CLOSED = auto()
    CAPTURE_CUTOFF = auto()


class _RedactedEvidence:
    __slots__ = ()

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class CloseScope(_RedactedEvidence):
    subject_digest: bytes
    clock_scope: ClockScope
    controller_endpoint: bytes
    observer_endpoint: bytes


@dataclass(frozen=True, slots=True, repr=False)
class CheckpointReceipt(_RedactedEvidence):
    """Held receipt verified independently of the two control frames."""

    scope: CloseScope
    receipt_digest: bytes
    body_digest: bytes
    committed_read_digest: bytes
    committed_read_sample: ClockSample
    retirement_digest: bytes
    retirement_sample: ClockSample


@dataclass(frozen=True, slots=True, repr=False)
class ExpectedClose(_RedactedEvidence):
    scope: CloseScope
    checkpoint: CheckpointReceipt
    # Comparable in scope. The owner applies other timing ceilings in their
    # own domains and supplies the resulting same-domain limits independently.
    terminal_deadline: ClockSample
    capture_deadline: ClockSample


@dataclass(frozen=True, slots=True, repr=False)
class ReleaseDependencies(_RedactedEvidence):
    """Producer commitments captured independently by the release observer."""

    send_occurrence: bytes
    half_close_occurrence: bytes


@dataclass(frozen=True, slots=True, repr=False)
class CloseEvent(_RedactedEvidence):
    kind: EventKind
    scope: CloseScope
    endpoint: bytes | None
    sample: ClockSample
    operation: Operation | None = None
    commitment: bytes | None = None
    occurrence: bytes | None = None
    release_after: ReleaseDependencies | None = None


@dataclass(frozen=True, slots=True, repr=False)
class CheckpointAcceptance(_RedactedEvidence):
    event: CloseEvent
    close_frame_sha256: bytes


@dataclass(frozen=True, slots=True, repr=False)
class Direction(_RedactedEvidence):
    raw: bytes
    pre_send: CloseEvent
    send_complete: CloseEvent
    write_half_closed: CloseEvent
    peer_released: CloseEvent
    read_complete: CloseEvent
    eof: CloseEvent
    # Independently verified for this direction, including absence of reads
    # before the peer was released and initial room for the full bounded frame.
    empty_channel_and_reader_held: bool


@dataclass(frozen=True, slots=True, repr=False)
class ClockContinuity(_RedactedEvidence):
    """An independently verified continuous same-domain interval."""

    scope: CloseScope
    committed_read: ClockSample
    capture_cutoff: ClockSample


@dataclass(frozen=True, slots=True, repr=False)
class CloseObservation(_RedactedEvidence):
    committed_read: CloseEvent
    checkpoint_retirement: CloseEvent
    close: Direction
    observer_acceptance: CheckpointAcceptance
    ack: Direction
    controller_closed: CloseEvent
    observer_closed: CloseEvent
    capture_cutoff: CloseEvent
    # Independently established across all scoped IPC roles.
    current: bool
    continuity: ClockContinuity


@dataclass(frozen=True, slots=True, repr=False)
class CloseProof:
    checkpoint_sha256: bytes
    close_frame_sha256: bytes
    ack_frame_sha256: bytes

    def __repr__(self) -> str:
        return "CloseProof(<redacted>)"


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise CloseProofError(reason)


class _Sample(NamedTuple):
    realtime_before_ns: int
    monotonic_ns: int
    realtime_after_ns: int


def _sample(sample: ClockSample) -> _Sample:
    _require(type(sample) is ClockSample, "invalid close clock sample")
    snapshot = _Sample(sample.realtime_before_ns, sample.monotonic_ns, sample.realtime_after_ns)
    _require(all(map(uint64, snapshot))
             and 0 <= snapshot.realtime_after_ns - snapshot.realtime_before_ns <= MAX_UNCERTAINTY_NS,
             "invalid close clock sample")
    return snapshot


def _validate_scope(scope: CloseScope) -> None:
    _require(type(scope) is CloseScope and type(scope.clock_scope) is ClockScope,
             "missing close scope")
    clock = scope.clock_scope
    _require(type(clock.generation) is UUID and clock.generation.int != 0
             and type(clock.boot_id) is UUID and clock.boot_id.int != 0
             and type(clock.time_namespace) is str and 0 < len(clock.time_namespace) <= 128,
             "invalid close clock scope")
    _require(all(map(valid_digest, (scope.subject_digest, scope.controller_endpoint,
                                    scope.observer_endpoint)))
             and scope.controller_endpoint != scope.observer_endpoint, "invalid close identity")


def _event(event: CloseEvent, scope: CloseScope, kind: EventKind,
           endpoint: bytes | None, operation: Operation | None = None,
           commitment: bytes | None = None) -> _Sample:
    _require(type(event) is CloseEvent, "missing close event")
    _validate_scope(event.scope)
    _require(event.kind is kind and event.scope == scope
             and type(event.endpoint) is type(endpoint) and event.endpoint == endpoint
             and event.operation is operation
             and type(event.commitment) is type(commitment) and event.commitment == commitment,
             "crossed or missing close event")
    if kind in (EventKind.SEND_COMPLETE, EventKind.WRITE_HALF_CLOSED):
        _require(valid_digest(event.occurrence), "missing producer occurrence")
    else:
        _require(event.occurrence is None, "unexpected producer occurrence")
    if kind is EventKind.PEER_RELEASED:
        _require(type(event.release_after) is ReleaseDependencies, "missing release dependencies")
    else:
        _require(event.release_after is None, "unexpected release dependencies")
    return _sample(event.sample)


def _ordered(*samples: _Sample) -> None:
    _require(all(earlier.realtime_after_ns < later.realtime_before_ns
                 and earlier.monotonic_ns < later.monotonic_ns
                 for earlier, later in zip(samples, samples[1:])),
             "uncertain or late close chronology")


def _direction(direction: Direction, scope: CloseScope, operation: Operation,
               writer: bytes, reader: bytes, checkpoint: bytes,
               after: _Sample, echo: bytes | None = None) -> tuple[_Sample, bytes, frozenset[bytes]]:
    _require(type(direction) is Direction and direction.empty_channel_and_reader_held is True,
             "unconfirmed close release custody")
    frame = decode(operation, direction.raw)
    raw_digest = sha256(direction.raw).digest()
    _require(frame.subject_digest == scope.subject_digest
             and frame.checkpoint_digest == checkpoint and frame.close_frame_sha256 == echo,
             "close frame commitment mismatch")

    roles = (
        (direction.pre_send, EventKind.PRE_SEND, writer),
        (direction.send_complete, EventKind.SEND_COMPLETE, writer),
        (direction.write_half_closed, EventKind.WRITE_HALF_CLOSED, writer),
        (direction.peer_released, EventKind.PEER_RELEASED, reader),
        (direction.read_complete, EventKind.READ_COMPLETE, reader),
        (direction.eof, EventKind.CLEAN_EOF, reader),
    )
    samples = tuple(_event(event, scope, kind, endpoint, operation, raw_digest)
                    for event, kind, endpoint in roles)
    send_occurrence = direction.send_complete.occurrence
    half_close_occurrence = direction.write_half_closed.occurrence
    release = direction.peer_released.release_after
    _require(valid_digest(release.send_occurrence) and valid_digest(release.half_close_occurrence)
             and release.send_occurrence == send_occurrence
             and release.half_close_occurrence == half_close_occurrence
             and send_occurrence != half_close_occurrence, "crossed release producer occurrence")
    _require(_sample(frame.sample) == samples[0], "close frame producer sample mismatch")
    _ordered(after, *samples)
    return samples[-1], raw_digest, frozenset((send_occurrence, half_close_occurrence))


def _reconcile(expected: ExpectedClose, body: bytes, observed: CloseObservation) -> CloseProof:
    _require(type(expected) is ExpectedClose and type(observed) is CloseObservation,
             "missing close evidence")
    scope = expected.scope
    _validate_scope(scope)
    controller = scope.controller_endpoint
    observer = scope.observer_endpoint
    _require(observed.current is True, "unconfirmed close currentness")

    checkpoint = expected.checkpoint
    _require(type(checkpoint) is CheckpointReceipt, "missing checkpoint receipt")
    _validate_scope(checkpoint.scope)
    _require(checkpoint.scope == scope and all(map(valid_digest, (
        checkpoint.receipt_digest, checkpoint.body_digest, checkpoint.committed_read_digest,
        checkpoint.retirement_digest,
    ))), "crossed checkpoint receipt")
    digest = checkpoint_digest(body)
    _require(digest == checkpoint.body_digest, "checkpoint commitment mismatch")
    committed = _event(observed.committed_read, scope, EventKind.COMMITTED_READ, controller,
                       commitment=checkpoint.committed_read_digest)
    retirement = _event(observed.checkpoint_retirement, scope, EventKind.CHECKPOINT1_RETIREMENT,
                        controller, commitment=checkpoint.retirement_digest)
    _require(committed == _sample(checkpoint.committed_read_sample)
             and retirement == _sample(checkpoint.retirement_sample), "crossed checkpoint event sample")
    _ordered(committed, retirement)
    close_eof, close_digest, close_occurrences = _direction(
        observed.close, scope, Operation.FULL_CLOSE1, controller, observer, digest, retirement,
    )
    acceptance = observed.observer_acceptance
    _require(type(acceptance) is CheckpointAcceptance, "missing observer checkpoint acceptance")
    _require(valid_digest(acceptance.close_frame_sha256) and acceptance.close_frame_sha256 == close_digest,
             "crossed observer checkpoint acceptance")
    accepted = _event(acceptance.event, scope, EventKind.CHECKPOINT1_ACCEPTED, observer,
                      commitment=checkpoint.receipt_digest)
    _ordered(close_eof, accepted)
    ack_eof, ack_digest, ack_occurrences = _direction(
        observed.ack, scope, Operation.FULL_CLOSE1_ACK, observer, controller, digest, accepted, close_digest,
    )
    _require(close_occurrences.isdisjoint(ack_occurrences), "reused close producer occurrence")
    cutoff = _event(observed.capture_cutoff, scope, EventKind.CAPTURE_CUTOFF, None)
    continuity = observed.continuity
    _require(type(continuity) is ClockContinuity, "missing close clock continuity")
    _validate_scope(continuity.scope)
    _require(continuity.scope == scope and _sample(continuity.committed_read) == committed
             and _sample(continuity.capture_cutoff) == cutoff, "crossed close clock continuity")
    _ordered(cutoff, _sample(expected.capture_deadline))
    deadline = _sample(expected.terminal_deadline)
    for event, endpoint in ((observed.controller_closed, controller), (observed.observer_closed, observer)):
        closed = _event(event, scope, EventKind.ENDPOINT_CLOSED, endpoint)
        _ordered(ack_eof, closed, cutoff)
        _ordered(closed, deadline)
    return CloseProof(digest, close_digest, ack_digest)


def reconcile_close(expected: ExpectedClose, checkpoint_body: bytes,
                    observed: CloseObservation) -> CloseProof:
    """Return a redacted inert proof or raise a fixed CloseProofError."""
    try:
        return _reconcile(expected, checkpoint_body, observed)
    except (AttributeError, CloseError):
        raise CloseProofError("malformed close evidence") from None
