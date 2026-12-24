"""Replay synthetic prompt-barrier evidence with no terminal or network I/O.

The fixture supplies the expected generation, terminal, submit byte, and clock
domain independently of the write event. It also supplies conservative realtime
bounds and clock continuity proofs for the bound clock domain. The shapes
here are in-memory test inputs. A reviewed controller must establish their
provenance and the export marker's shutdown proof before any live use.
The independent reconciler binds each connect and SYN to the same socket
and checks their causal order; this witness checks their prompt phase.
"""

from dataclasses import dataclass
from typing import NoReturn
from uuid import UUID


MAX_UNCERTAINTY_NS = 1_000_000
DELIVERY_DEADLINE_NS = 1_000_000_000
EXPECTED_FLOWS = 2


class WitnessError(ValueError):
    """The evidence cannot establish prompt phase."""


@dataclass(frozen=True)
class ClockScope:
    generation: UUID
    boot_id: UUID
    time_namespace: str

    def __post_init__(self) -> None:
        if (not isinstance(self.generation, UUID) or not isinstance(self.boot_id, UUID)
                or type(self.time_namespace) is not str or not self.time_namespace):
            raise WitnessError("missing generation or clock identity")


@dataclass(frozen=True)
class RealtimeInterval:
    earliest_ns: int
    latest_ns: int

    def __post_init__(self) -> None:
        if (type(self.earliest_ns) is not int or type(self.latest_ns) is not int
                or not 0 <= self.latest_ns - self.earliest_ns <= MAX_UNCERTAINTY_NS
                or self.earliest_ns < 0):
            raise WitnessError("uncertain realtime interval")


@dataclass(frozen=True)
class ClockSample:
    # Field names match the archived capture report's phase samples.
    realtime_before_ns: int
    monotonic_ns: int
    realtime_after_ns: int

    def __post_init__(self) -> None:
        RealtimeInterval(self.realtime_before_ns, self.realtime_after_ns)
        if type(self.monotonic_ns) is not int or self.monotonic_ns < 0:
            raise WitnessError("uncertain monotonic sample")

    def precedes(self, later: "ClockSample") -> bool:
        return (self.realtime_after_ns < later.realtime_before_ns
                and self.monotonic_ns < later.monotonic_ns)


@dataclass(frozen=True)
class SubmitWrite:
    scope: ClockScope
    terminal: str
    payload: bytes
    written: int
    before: ClockSample
    after: ClockSample


@dataclass(frozen=True)
class FlowObservation:
    scope: ClockScope
    token: str
    connect: RealtimeInterval
    first_syn: RealtimeInterval


class SubmitBarrier:
    """Replay one generation in observer event order, with sticky refusal."""

    def __init__(self, scope: ClockScope, terminal: str, submit_byte: bytes) -> None:
        if type(scope) is not ClockScope:
            raise WitnessError("missing generation or clock identity")
        if type(terminal) is not str or not terminal or type(submit_byte) is not bytes or len(submit_byte) != 1:
            raise WitnessError("missing terminal identity or fixed submit byte")
        self._scope = scope
        self._terminal = terminal
        self._submit_byte = submit_byte
        self._armed: ClockSample | None = None
        self._submit: SubmitWrite | None = None
        self._receipt: ClockSample | None = None
        self._flows: dict[str, FlowObservation] = {}
        self._expected_flows = EXPECTED_FLOWS
        self._finished = False
        self._failure: str | None = None

    def _refuse(self, reason: str) -> NoReturn:
        self._failure = reason
        raise WitnessError(reason)

    def _check_open(self) -> None:
        if self._failure is not None:
            raise WitnessError(self._failure)
        if self._finished:
            self._refuse("event after export")

    def arm(self, sample: ClockSample) -> None:
        """Acknowledge pending state while the fixture holds Enter."""
        self._check_open()
        if self._armed is not None:
            self._refuse("duplicate prompt arm")
        if type(sample) is not ClockSample:
            self._refuse("missing or malformed arm clock sample")
        self._armed = sample

    def _check_after_write(self, flow: FlowObservation, event: SubmitWrite) -> None:
        for interval in (flow.connect, flow.first_syn):
            if interval.latest_ns < event.before.realtime_before_ns:
                self._refuse("startup traffic before the submit write")
            if interval.earliest_ns <= event.after.realtime_after_ns:
                self._refuse("traffic overlaps the submit write")

    def observe(self, flow: FlowObservation) -> tuple[FlowObservation, ...]:
        """Retain a pending flow, or return it once prompt timing is established."""
        self._check_open()
        if type(flow) is not FlowObservation:
            self._refuse("missing or malformed flow observation")
        if self._armed is None:
            self._refuse("startup traffic before prompt arm")
        if type(flow.scope) is not ClockScope or flow.scope != self._scope:
            self._refuse("stale flow generation or clock domain")
        if type(flow.token) is not str or not flow.token or flow.token in self._flows:
            self._refuse("missing or duplicate flow token")
        if len(self._flows) == self._expected_flows:
            self._refuse("flow buffer overflow")
        if type(flow.connect) is not RealtimeInterval or type(flow.first_syn) is not RealtimeInterval:
            self._refuse("missing connect or first SYN interval")
        if self._submit is not None:
            self._check_after_write(flow, self._submit)
        self._flows[flow.token] = flow
        return () if self._submit is None else (flow,)

    def _check_submit_write(self, event: SubmitWrite) -> None:
        if type(event) is not SubmitWrite:
            self._refuse("missing or malformed submit write event")
        if (type(event.scope) is not ClockScope or event.scope != self._scope
                or type(event.terminal) is not str or event.terminal != self._terminal):
            self._refuse("stale submit generation, terminal or clock domain")
        if type(event.payload) is not bytes or event.payload != self._submit_byte:
            self._refuse("incorrect submit byte")
        if type(event.written) is not int or event.written != 1:
            self._refuse("submit write did not return one byte")
        if type(event.before) is not ClockSample or type(event.after) is not ClockSample:
            self._refuse("missing or malformed write clock sample")

    def commit(self, event: SubmitWrite, receipt: ClockSample, *, clock_continuous: bool) -> tuple[FlowObservation, ...]:
        """Check held flows and return those with complete evidence before receipt.

        Receipt is the observer's clock sample on delivery of the write event.
        Pending connect and first SYN intervals must both end before its earliest
        possible time. The clock proof covers the entire window from the arm
        sample's earliest bound through the receipt sample's latest bound.
        """
        self._check_open()
        if self._armed is None or self._submit is not None:
            self._refuse("unexpected submit write event")
        self._check_submit_write(event)
        if type(receipt) is not ClockSample:
            self._refuse("missing or malformed receipt clock sample")
        if (clock_continuous is not True or not self._armed.precedes(event.before)
                or not event.before.precedes(event.after) or not event.after.precedes(receipt)):
            self._refuse("uncertain submit clock order or continuity")
        if receipt.monotonic_ns - self._armed.monotonic_ns > DELIVERY_DEADLINE_NS:
            self._refuse("submit write event missed its delivery deadline")
        for flow in self._flows.values():
            self._check_after_write(flow, event)
            if max(flow.connect.latest_ns, flow.first_syn.latest_ns) >= receipt.realtime_before_ns:
                self._refuse("pending traffic reaches or follows submit receipt")
        self._submit = event
        self._receipt = receipt
        return tuple(self._flows.values())

    def finish(self, export: ClockSample, *, clock_continuous: bool) -> None:
        """Check the completed fixture against its supplied export marker.

        The clock proof covers the entire window from the arm sample's earliest
        bound through the export sample's latest bound.
        """
        self._check_open()
        if self._receipt is None:
            self._refuse("missing submit write event")
        if type(export) is not ClockSample:
            self._refuse("missing or malformed export clock sample")
        if clock_continuous is not True or not self._receipt.precedes(export):
            self._refuse("uncertain export clock order or continuity")
        if len(self._flows) != self._expected_flows:
            self._refuse("missing expected prompt flows")
        for flow in self._flows.values():
            if max(flow.connect.latest_ns, flow.first_syn.latest_ns) >= export.realtime_before_ns:
                self._refuse("traffic reaches or overlaps export")
        self._finished = True


def _single_flow_submit_barrier(scope: ClockScope, terminal: str, submit_byte: bytes) -> SubmitBarrier:
    """Apply the original submit checks to the private single-flow fixture."""
    barrier = SubmitBarrier(scope, terminal, submit_byte)
    barrier._expected_flows = 1
    return barrier
