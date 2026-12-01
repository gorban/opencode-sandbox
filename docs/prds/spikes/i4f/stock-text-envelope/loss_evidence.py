"""Verify supplied offline LOSS evidence and return only a bounded receipt.

The caller establishes package, role, and artifact provenance independently
before supplying trusted pins. DTO claims alone cannot attest any live effect.
"""

from dataclasses import dataclass, fields
from typing import Literal

import clock_readback as clock
import packet_readback as packet
from _r8_pcap import Inconclusive as PacketError, Packet, _pcap_packets
from held_musl_records import Interval, RecordError


_ACTORS = 32
_FRAMES = 2 * _ACTORS
_MAX_PCAP_BYTES = 24 + _FRAMES * (16 + 14 + 20 + 60)
_A_PORT = packet._PORTS[0]

RefusalCode = Literal["INVALID_EVIDENCE", "INCONCLUSIVE"]


class Refused(ValueError):
    """Closed refusal raised with only a fixed public code."""

    def __init__(self, code: RefusalCode):
        super().__init__(code)
        self.code = code


def _require(condition: bool, code: RefusalCode = "INVALID_EVIDENCE") -> None:
    if not condition:
        raise Refused(code)


@dataclass(frozen=True, slots=True)
class Scope:
    case: str
    boot: str
    generation: str


@dataclass(frozen=True, slots=True)
class Incarnation:
    pid: int
    start_ticks: int


@dataclass(frozen=True, slots=True)
class Custody:
    incarnation: Incarnation
    pidfd_token: str
    ledger_token: str


@dataclass(frozen=True, slots=True)
class Pins:
    scope: Scope
    owner: Custody
    recorder: Custody
    destination: Custody
    other_roles: tuple[Custody, ...]
    capture: packet.CapturePins
    recorder_source_sha256: str
    actor_executable_sha256: str
    calibration_attachment: str
    destination_attachment: str
    clocks: clock.ClockPins


@dataclass(frozen=True, slots=True)
class ActorReceipt:
    scope: Scope
    ordinal: int
    role: Literal["loss-probe"]
    parent: Incarnation
    custody: Custody
    executable_sha256: str
    pre_release: Interval
    release: Interval
    exit_observed: Interval
    empty_slot: Interval
    retirement: Interval
    fresh_exit_observed: Interval
    synchronous_refusal: bool
    reaped_and_echild: bool


@dataclass(frozen=True, slots=True)
class Capture:
    scope: Scope
    recorder: Custody
    attachment: str
    source_sha256: str
    armed: Interval
    stopped: Interval
    continuous: bool
    exclusive_syn_origin: bool
    pcap: bytes
    tcpdump_stats: bytes
    calibration: packet.FilterCalibration
    before: packet.RtnlLinkStats64
    after: packet.RtnlLinkStats64


@dataclass(frozen=True, slots=True)
class ClockEvidence:
    attachment: str
    before: clock.PairedSample
    after: clock.PairedSample
    cancel: clock.CancelOnSet
    outside: clock.OutsideElapsed


@dataclass(frozen=True, slots=True)
class Counters:
    eligible: int
    submitted: int
    reservation_failed: int
    invalid_phase: int
    map_failure: int
    leaf_rejected: int
    netns_rejected: int
    outside_window: int
    over_budget: int
    residual_at_task_exit: int
    admission_changed: int


_EXPECTED_COUNTERS = Counters(96, 30, 66, 0, 0, 0, 0, 0, 0, 0, 0)


@dataclass(frozen=True, slots=True)
class DestinationOutcome:
    """Only the closed, independently attested R6 reader outcome."""

    scope: Scope
    collector: Custody
    attachment: str
    mode: Literal["LOSS"]
    outcome: Literal["MEASURED_LOSS_REFUSAL"]
    counters: Counters
    packet_records: tuple[()]
    endpoint_records: tuple[()]


@dataclass(frozen=True, slots=True)
class Receipt:
    case: str
    boot: str
    generation: str
    actor_count: int
    packet_count: int
    pcap_sha256: str
    stats_sha256: str


def _scope(value: object) -> bool:
    return (
        type(value) is Scope and clock._token(value.case)
        and packet._matches(packet._BOOT_ID, value.boot)
        and clock._token(value.boot.replace("-", ""))
        and clock._token(value.generation)
        and len({value.case, value.boot.replace("-", ""), value.generation}) == 3
    )


def _incarnation(value: object) -> bool:
    return (
        type(value) is Incarnation and packet._uint(value.pid, 1, 2**31 - 1)
        and packet._uint(value.start_ticks, 1)
    )


def _custody(value: object) -> bool:
    return (
        type(value) is Custody and _incarnation(value.incarnation)
        and clock._token(value.pidfd_token) and clock._token(value.ledger_token)
    )


def _distinct(roles: tuple[Custody, ...]) -> None:
    incarnations = {role.incarnation for role in roles}
    tokens = {token for role in roles for token in (role.pidfd_token, role.ledger_token)}
    _require(len(incarnations) == len(roles) and len(tokens) == 2 * len(roles))


def _check_pins(pins: Pins) -> tuple[Custody, ...]:
    _require(type(pins) is Pins and _scope(pins.scope))
    _require(type(pins.other_roles) is tuple and len(pins.other_roles) <= 32)
    roles = (pins.owner, pins.recorder, pins.destination, *pins.other_roles)
    _require(all(_custody(role) for role in roles))
    _distinct(roles)
    _require(
        packet._matches(packet._DIGEST, pins.recorder_source_sha256)
        and packet._matches(packet._DIGEST, pins.actor_executable_sha256)
        and packet._matches(packet._TOKEN, pins.calibration_attachment)
        and packet._matches(packet._TOKEN, pins.destination_attachment)
    )
    invalid_capture = False
    try:
        packet._check_pins(pins.capture)
    except PacketError:
        invalid_capture = True
    _require(not invalid_capture)
    _require(
        pins.capture.placement.boot_id == pins.scope.boot
        and len({pins.capture.attachment, pins.calibration_attachment, pins.destination_attachment}) == 3
        and type(pins.clocks) is clock.ClockPins and type(pins.clocks.scope) is clock.ClockScope
        and clock._label(pins.clocks.scope.boot, pins.scope.boot.replace("-", ""))
        and clock._label(pins.clocks.scope.generation, pins.scope.generation)
        and clock._backing(pins.clocks.scope.initial_time_ns)
        and clock._uint(pins.clocks.max_span_ns) and pins.clocks.max_span_ns > 0
        and clock._uint(pins.clocks.packet_error_ns)
        and clock._uint(pins.clocks.fast_mono_error_ns)
        and max(pins.clocks.packet_error_ns, pins.clocks.fast_mono_error_ns) <= clock._MAX_ERROR_NS // 2
    )
    return roles


def _present(value: object) -> None:
    _require(value is not None, "INCONCLUSIVE")


def _before(earlier: Interval, later: Interval) -> None:
    _require(not later.before(earlier))
    _require(earlier.before(later), "INCONCLUSIVE")


def _check_actor(actor: ActorReceipt, ordinal: int, pins: Pins) -> None:
    _present(actor)
    _require(
        type(actor) is ActorReceipt and _scope(actor.scope) and actor.scope == pins.scope
        and packet._uint(actor.ordinal, ordinal, ordinal)
        and clock._label(actor.role, "loss-probe")
        and _incarnation(actor.parent) and actor.parent == pins.owner.incarnation
        and _custody(actor.custody)
        and clock._label(actor.executable_sha256, pins.actor_executable_sha256)
    )
    intervals = (
        actor.pre_release, actor.release, actor.exit_observed, actor.empty_slot,
        actor.fresh_exit_observed, actor.retirement,
    )
    for interval in intervals:
        _present(interval)
        _require(clock._interval(interval))
    for earlier, later in zip(intervals, intervals[1:]):
        _before(earlier, later)
    for claim in (actor.synchronous_refusal, actor.reaped_and_echild):
        _require(type(claim) is bool)
        _require(claim, "INCONCLUSIVE")


def _check_actors(actors: tuple[ActorReceipt, ...], pins: Pins, roles: tuple[Custody, ...]) -> None:
    _present(actors)
    _require(type(actors) is tuple and len(actors) <= _ACTORS)
    _require(len(actors) == _ACTORS, "INCONCLUSIVE")
    for ordinal, actor in enumerate(actors):
        _check_actor(actor, ordinal, pins)
    _distinct((*roles, *(actor.custody for actor in actors)))
    for earlier, later in zip(actors, actors[1:]):
        _before(earlier.retirement, later.pre_release)


def _check_capture(capture: Capture, pins: Pins) -> None:
    _present(capture)
    _require(
        type(capture) is Capture and _scope(capture.scope) and capture.scope == pins.scope
        and _custody(capture.recorder) and capture.recorder == pins.recorder
        and clock._label(capture.attachment, pins.capture.attachment)
        and clock._label(capture.source_sha256, pins.recorder_source_sha256)
    )
    for interval in (capture.armed, capture.stopped):
        _present(interval)
        _require(clock._interval(interval))
    _require(
        capture.armed.hi_ns == pins.capture.armed_monotonic_ns
        and capture.stopped.lo_ns == pins.capture.quiesced_monotonic_ns
    )
    for claim in (capture.continuous, capture.exclusive_syn_origin):
        _require(type(claim) is bool)
        _require(claim, "INCONCLUSIVE")
    for witness in (capture.calibration, capture.before, capture.after):
        _present(witness)
    _require(
        type(capture.calibration) is packet.FilterCalibration
        and clock._label(capture.calibration.attachment, pins.calibration_attachment)
    )


def _read_packets(capture: Capture, pins: packet.CapturePins) -> list[Packet]:
    try:
        packet._check_artifact(capture.pcap, _MAX_PCAP_BYTES, pins.pcap_sha256, "pcap")
        packet._check_artifact(capture.tcpdump_stats, packet._MAX_STATS_BYTES, pins.stats_sha256, "stats")
        multiple = packet._receive_multiplier(pins, capture.calibration)
        packet._check_link_snapshot(pins, capture.before)
        packet._check_link_snapshot(pins, capture.after)
        before_ns = capture.before.sample_monotonic_ns
        after_ns = capture.after.sample_monotonic_ns
        _before(Interval(before_ns, before_ns), capture.armed)
        _before(capture.stopped, Interval(after_ns, after_ns))
        packet._check_link_order(pins, capture.calibration, capture.before, capture.after)
        packet._check_capture_stats(capture.tcpdump_stats, pins.placement.drop_user, multiple, _FRAMES)
        frames = _pcap_packets(capture.pcap, _FRAMES)
        _require(len(frames) == _FRAMES and frames[0].time_ns > 0)
        _require(all(first.time_ns <= second.time_ns for first, second in zip(frames, frames[1:])))
        for syn, reset in zip(frames[::2], frames[1::2], strict=True):
            packet._check_pair(syn, reset, _A_PORT)
        return frames
    except PacketError:
        pass
    # Raise outside the handler so no internal exception is retained as context.
    raise Refused("INVALID_EVIDENCE")


def _clock_scope_shape(value: object) -> bool:
    return (
        type(value) is clock.ClockScope
        and clock._token(value.boot)
        and clock._token(value.generation)
        and clock._backing(value.initial_time_ns)
    )


def _clock_witness_shape(evidence: ClockEvidence) -> bool:
    samples = (evidence.before, evidence.after)
    if not all(
        _clock_scope_shape(sample.scope)
        and clock._label(sample.method, "clock_gettime")
        and clock._uint(sample.realtime_ns)
        and clock._interval(sample.monotonic)
        and clock._interval(sample.boottime)
        and type(sample.participants) is tuple
        and len(sample.participants) == len(clock._ROLES)
        for sample in samples
    ):
        return False
    for sample in samples:
        if not all(
            type(participant) is clock.Participant
            and type(participant.role) is str
            and participant.role in clock._ROLES
            and clock._backing(participant.time_ns)
            and clock._uint(participant.monotonic_offset_ns)
            and clock._uint(participant.boottime_offset_ns)
            for participant in sample.participants
        ):
            return False
        if {participant.role for participant in sample.participants} != clock._ROLES:
            return False
    cancel = evidence.cancel
    outside = evidence.outside
    return (
        _clock_scope_shape(cancel.scope)
        and clock._label(cancel.method, "realtime-abstime-cancel-on-set")
        and clock._interval(cancel.armed)
        and clock._interval(cancel.checked)
        and type(cancel.status) is str
        and cancel.status in {"continuously-armed-and-clear", "cancelled"}
        and _clock_scope_shape(outside.scope)
        and clock._label(outside.method, "outside-boottime")
        and clock._interval(outside.guest_before)
        and outside.guest_before == evidence.before.monotonic
        and clock._interval(outside.guest_after)
        and outside.guest_after == evidence.after.monotonic
        and clock._interval(outside.elapsed)
        and not evidence.after.monotonic.before(evidence.before.monotonic)
        and not evidence.after.boottime.before(evidence.before.boottime)
        and not cancel.checked.before(cancel.armed)
        and outside.elapsed.lo_ns > 0
        and type(outside.pause_detected) is bool
    )


def _intervals(evidence: ClockEvidence, pins: Pins, frames: list[Packet]) -> tuple[Interval, ...]:
    _present(evidence)
    _require(type(evidence) is ClockEvidence and clock._label(evidence.attachment, pins.capture.attachment))
    for witness, expected_type in (
        (evidence.before, clock.PairedSample),
        (evidence.after, clock.PairedSample),
        (evidence.cancel, clock.CancelOnSet),
        (evidence.outside, clock.OutsideElapsed),
    ):
        _present(witness)
        _require(type(witness) is expected_type)
    _require(_clock_witness_shape(evidence))
    try:
        # Multi-event reconcile requires disjoint intervals. Reconcile each
        # event against the same witnesses so a SYN/reset pair can overlap.
        return tuple(
            clock.reconcile(
                pins.clocks, evidence.before, evidence.after, evidence.cancel, evidence.outside,
                (clock.Timestamp(pins.clocks.scope, "packet-software-realtime", frame.time_ns),),
            )[0]
            for frame in frames
        )
    except RecordError as error:
        code = "INVALID_EVIDENCE" if error.reason in {"CLOCK_PINS", "CLOCK_SCOPE"} else "INCONCLUSIVE"
    raise Refused(code)


def _check_destination(outcome: DestinationOutcome, pins: Pins) -> None:
    _present(outcome)
    _require(
        type(outcome) is DestinationOutcome and _scope(outcome.scope) and outcome.scope == pins.scope
        and _custody(outcome.collector) and outcome.collector == pins.destination
        and clock._label(outcome.attachment, pins.destination_attachment)
        and clock._label(outcome.mode, "LOSS") and clock._label(outcome.outcome, "MEASURED_LOSS_REFUSAL")
        and type(outcome.packet_records) is tuple and not outcome.packet_records
        and type(outcome.endpoint_records) is tuple and not outcome.endpoint_records
        and type(outcome.counters) is Counters
    )
    _require(all(type(getattr(outcome.counters, field.name)) is int for field in fields(Counters)))
    _require(outcome.counters == _EXPECTED_COUNTERS)


def verify(
    *,
    pins: Pins,
    capture: Capture,
    clocks: ClockEvidence,
    actors: tuple[ActorReceipt, ...],
    destination: DestinationOutcome,
) -> Receipt:
    """Join one complete LOSS bundle or raise a fixed refusal with no receipt."""
    roles = _check_pins(pins)
    _check_capture(capture, pins)
    _check_actors(actors, pins, roles)
    _check_destination(destination, pins)
    frames = _read_packets(capture, pins.capture)
    _before(capture.armed, actors[0].pre_release)
    _before(actors[-1].retirement, capture.stopped)
    intervals = _intervals(clocks, pins, frames)
    for actor, syn, reset in zip(actors, intervals[::2], intervals[1::2], strict=True):
        _require(not reset.before(syn))
        for interval in (syn, reset):
            _before(capture.armed, interval)
            _before(interval, capture.stopped)
            _before(actor.release, interval)
            _before(interval, actor.exit_observed)
    return Receipt(
        pins.scope.case, pins.scope.boot, pins.scope.generation,
        len(actors), len(frames), pins.capture.pcap_sha256, pins.capture.stats_sha256,
    )
