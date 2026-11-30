"""Offline join over already normalized evidence from one stock generation.

Phase control owns frame/EOF replay. The capture package must independently
bind source identities, clock continuity, the shutdown receipt and all flow
inputs to the same generation before using this check. Post-bind order and
custody, title and first-turn classification, and first-turn reply preceding
independently observed visible ok and TUI exit remain external checks.
Use the same accepted-socket token in both the replay and normalized evidence;
the proof stage's timestamp may precede delivery of that proof to the replay.
"""

from dataclasses import dataclass

from phase_control import require, uint64
from phase_replay import PhaseReceipt, Replay
from submit_witness import ClockSample, DELIVERY_DEADLINE_NS, EXPECTED_FLOWS, RealtimeInterval


CONNECT_TO_SYN_NS = 100_000_000


@dataclass(frozen=True, slots=True)
class PhaseBoundaries:
    startup: ClockSample
    arm: ClockSample
    after_write: ClockSample
    submit_read: ClockSample
    committed_sent: ClockSample
    committed_read: ClockSample
    tui_exit: ClockSample
    export: ClockSample


@dataclass(frozen=True, slots=True)
class OriginalAccept:
    ordinal: int
    socket: str
    at: ClockSample


@dataclass(frozen=True, slots=True)
class FlowIdentity:
    ordinal: int
    socket: str
    lifetime: str


@dataclass(frozen=True, slots=True)
class FlowBoundary:
    identity: FlowIdentity
    at: ClockSample


@dataclass(frozen=True, slots=True)
class AttributedFlow:
    identity: FlowIdentity
    connect: ClockSample
    first_syn: ClockSample
    handshake: ClockSample
    event_ids: tuple[str, str, str]  # connect, post-bind and original SYN
    proof: FlowBoundary
    proof_event_ids: tuple[str, str, str]
    first_reply: FlowBoundary
    first_server_payload: ClockSample


def _ordered(*samples: ClockSample) -> None:
    require(all(earlier.precedes(later) for earlier, later in zip(samples, samples[1:])),
            "invalid phase causality")


def _within_window(start: ClockSample, end: ClockSample, window_ns: int) -> bool:
    return (end.realtime_after_ns - start.realtime_before_ns <= window_ns
            and end.monotonic_ns - start.monotonic_ns <= window_ns)


def _valid_sample(sample: ClockSample) -> bool:
    return type(sample) is ClockSample and all(map(uint64, (
        sample.realtime_before_ns, sample.monotonic_ns, sample.realtime_after_ns,
    )))


def _within_deadline(deadline: ClockSample, *samples: ClockSample) -> None:
    require(all(_valid_sample(sample) and sample.realtime_after_ns <= deadline.realtime_before_ns
                and sample.monotonic_ns <= deadline.monotonic_ns for sample in samples),
            "invalid sample or expired generation deadline")


def _boundaries(phase: PhaseBoundaries, deadline: ClockSample) -> None:
    require(type(phase) is PhaseBoundaries and _valid_sample(deadline), "invalid phase boundaries")
    control = (phase.startup, phase.arm, phase.after_write, phase.submit_read,
               phase.committed_sent, phase.committed_read, phase.export)
    _within_deadline(deadline, *control, phase.tui_exit)
    _ordered(*control)
    _ordered(phase.startup, phase.tui_exit, phase.export)
    require(_within_window(phase.arm, phase.submit_read, DELIVERY_DEADLINE_NS)
            and _within_window(phase.submit_read, phase.committed_read, DELIVERY_DEADLINE_NS),
            "phase delivery window expired")


def _token(value: str) -> bool:
    return type(value) is str and 0 < len(value) <= 96


def _bound_accepts(accepts: tuple[OriginalAccept, ...], phase: PhaseBoundaries,
                   deadline: ClockSample) -> tuple[int, ...]:
    frozen = []
    sockets = set()
    previous = phase.after_write
    for ordinal, accept in enumerate(accepts, 1):
        require(type(accept) is OriginalAccept and type(accept.ordinal) is int
                and accept.ordinal == ordinal and _token(accept.socket) and accept.socket not in sockets,
                "invalid original accept identity")
        sockets.add(accept.socket)
        _within_deadline(deadline, accept.at)
        _ordered(previous, accept.at, phase.export)
        previous = accept.at
        if accept.at.precedes(phase.submit_read):
            frozen.append(ordinal)
        else:
            _ordered(phase.submit_read, accept.at)
    return tuple(frozen)


def _bound_flow(flow: AttributedFlow, accept: OriginalAccept, seen_lifetimes: set[str],
                seen_events: set[str]) -> None:
    require(type(flow) is AttributedFlow and type(flow.identity) is FlowIdentity, "invalid flow identity")
    identity = flow.identity
    require(type(identity.ordinal) is int and identity.ordinal == accept.ordinal
            and _token(identity.socket) and identity.socket == accept.socket
            and _token(identity.lifetime) and identity.lifetime not in seen_lifetimes,
            "flow does not match the original accept or reuses a lifetime")
    seen_lifetimes.add(identity.lifetime)
    for boundary in (flow.proof, flow.first_reply):
        require(type(boundary) is FlowBoundary and type(boundary.identity) is FlowIdentity
                and type(boundary.identity.ordinal) is int and _token(boundary.identity.socket)
                and _token(boundary.identity.lifetime) and boundary.identity == identity,
                "stage does not match the attributed flow")
    events = flow.event_ids
    require(type(events) is tuple and len(events) == 3 and all(map(_token, events))
            and len(set(events)) == 3 and not seen_events.intersection(events)
            and type(flow.proof_event_ids) is tuple and len(flow.proof_event_ids) == 3
            and all(map(_token, flow.proof_event_ids)) and flow.proof_event_ids == events,
            "proof does not bind unique connect, post-bind and SYN events")
    seen_events.update(events)


def _order_flow(flow: AttributedFlow, accept: OriginalAccept, phase: PhaseBoundaries,
                deadline: ClockSample, pending: bool) -> None:
    events = (flow.connect, flow.first_syn, flow.handshake, flow.proof.at,
              flow.first_reply.at, flow.first_server_payload)
    _within_deadline(deadline, *events)
    _ordered(phase.after_write, *events[:3], accept.at, *events[3:], phase.export)
    require(flow.first_syn.realtime_after_ns - flow.connect.realtime_before_ns <= CONNECT_TO_SYN_NS,
            "connect-to-SYN span exceeds bound")
    _ordered(flow.connect, phase.tui_exit)
    _ordered(phase.committed_sent, flow.first_reply.at)
    if pending:
        _ordered(flow.first_syn, phase.submit_read)
        _ordered(flow.proof.at, phase.committed_sent)


def _reconcile_phase(phase: PhaseBoundaries, deadline: ClockSample,
                    accepts: tuple[OriginalAccept, ...], pending: tuple[int, ...],
                    flows: tuple[AttributedFlow, ...]) -> None:
    """Raise ProtocolError if the two normalized causal timelines disagree."""
    _boundaries(phase, deadline)
    require(type(accepts) is tuple and type(flows) is tuple
            and len(accepts) == len(flows) == EXPECTED_FLOWS, "invalid flow inventory")
    frozen = _bound_accepts(accepts, phase, deadline)
    require(type(pending) is tuple and len(pending) == len(frozen)
            and all(type(ordinal) is int for ordinal in pending) and pending == frozen,
            "pending set does not match original accept order")

    seen_lifetimes = set()
    seen_events = set()
    for accept, flow in zip(accepts, flows, strict=True):
        _bound_flow(flow, accept, seen_lifetimes, seen_events)
        _order_flow(flow, accept, phase, deadline, accept.ordinal in frozen)


def _bind_phase_receipt(receipt: PhaseReceipt, phase: PhaseBoundaries,
                        deadline: ClockSample) -> None:
    require(
        (phase.startup, phase.arm, phase.after_write, phase.submit_read,
         phase.committed_read, phase.export)
        == (receipt.startup, receipt.arm, receipt.after_write, receipt.submit_read,
            receipt.committed_read, receipt.export)
        and phase.committed_sent.monotonic_ns == receipt.committed_sent_ns
        and deadline.monotonic_ns == receipt.deadline_ns,
        "phase samples differ from completed replay",
    )


def _bind_accept_receipt(receipt: PhaseReceipt, accepts: tuple[OriginalAccept, ...],
                         pending: tuple[int, ...], flows: tuple[AttributedFlow, ...]) -> None:
    require(tuple(accepts[ordinal - 1].socket for ordinal in pending) == receipt.pending_tokens,
            "pending set differs from completed replay")
    observations = zip(accepts, flows, receipt.accepts, receipt.proofs, receipt.qualified_ns, strict=True)
    for accept, flow, original, observed, qualified_ns in observations:
        require(accept.socket == original.token and accept.at.monotonic_ns == original.monotonic_ns
                and accept.at.realtime_before_ns <= original.realtime_ns <= accept.at.realtime_after_ns,
                "original accept differs from completed replay")
        connect = RealtimeInterval(flow.connect.realtime_before_ns, flow.connect.realtime_after_ns)
        first_syn = RealtimeInterval(flow.first_syn.realtime_before_ns, flow.first_syn.realtime_after_ns)
        require(connect == observed.flow.connect and first_syn == observed.flow.first_syn
                and flow.proof.at.monotonic_ns <= observed.observed_ns,
                "flow proof differs from completed replay")
        require(qualified_ns < flow.first_reply.at.monotonic_ns,
                "first reply does not follow replay qualification")


def reconcile_phase(replay: Replay, phase: PhaseBoundaries, deadline: ClockSample,
                    accepts: tuple[OriginalAccept, ...], pending: tuple[int, ...],
                    flows: tuple[AttributedFlow, ...]) -> None:
    """Verify normalized causal evidence against the completed replay that used it."""
    require(type(replay) is Replay, "missing phase replay")
    receipt = replay.phase_receipt()
    _reconcile_phase(phase, deadline, accepts, pending, flows)
    _bind_phase_receipt(receipt, phase, deadline)
    _bind_accept_receipt(receipt, accepts, pending, flows)
