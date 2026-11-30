"""Join synthetic observer events to one public, memory-backed phase replay."""

from contextlib import contextmanager
from dataclasses import dataclass
from ipaddress import ip_address
from re import compile as compile_pattern
from types import MappingProxyType

from capture import MAX_BODY, MAX_HEAD, TITLE, sha
from phase_control import Context, Operation, ProtocolError, decode, frame_size, require, uint64
from phase_replay import AcceptReceipt, Replay, Role
from reconcile_phase import AttributedFlow, FlowBoundary, FlowIdentity, OriginalAccept, PhaseBoundaries, reconcile_phase
from stock_worker_tools_protocol import encode_sse, response_events
from submit_witness import ClockSample, ClockScope, FlowObservation, RealtimeInterval

_DIGEST = compile_pattern(r"[0-9a-f]{64}")
_FAILURE = "synthetic observer generation refused"
_CLASSES = {"title": TITLE, "turn": "ok"}


@dataclass(frozen=True, slots=True)
class Listener:
    context: Context
    network: str
    socket: str


@dataclass(frozen=True, slots=True)
class AcceptRef:
    listener: Listener
    token: str
    ordinal: int


@dataclass(frozen=True, slots=True)
class EventClock:
    scope: ClockScope
    at: ClockSample
    continuous: bool


@dataclass(frozen=True, slots=True)
class Accept:
    ref: AcceptRef
    peer_address: str
    peer_port: int
    receipt: AcceptReceipt
    clock: EventClock


@dataclass(frozen=True, slots=True)
class Attribution:
    identity: FlowIdentity
    connect: ClockSample
    first_syn: ClockSample
    handshake: ClockSample
    event_ids: tuple[str, str, str]
    proof: FlowBoundary
    proof_event_ids: tuple[str, str, str]


@dataclass(frozen=True, slots=True)
class CommittedEvent:
    context: Context
    sender: Role
    operation: Operation
    clock: EventClock


@dataclass(frozen=True, slots=True)
class Dispatch:
    event: CommittedEvent
    frame: bytes
    digest: str


@dataclass(frozen=True, slots=True)
class Completion:
    event: CommittedEvent
    written: int
    sink: bytes
    digest: str


@dataclass(frozen=True, slots=True)
class Classified:
    ref: AcceptRef
    classification: str
    head_bytes: int
    head_sha256: str
    body_bytes: int
    body_sha256: str


@dataclass(frozen=True, slots=True)
class Reply:
    ref: AcceptRef
    classification: str
    sse: bytes
    byte_count: int
    digest: str


@dataclass(frozen=True, slots=True)
class ReplyWrite:
    ref: AcceptRef
    clock: EventClock
    written: int
    digest: str


@dataclass(frozen=True, slots=True)
class PeerEOF:
    ref: AcceptRef
    clock: EventClock
    read: int


@dataclass(frozen=True, slots=True)
class Continuity:
    scope: ClockScope
    through_final_eofs: bool


def _text_id(value: str) -> bool:
    return type(value) is str and 0 < len(value) <= 96


def _digest(value: str) -> bool:
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _sample_fields(sample: ClockSample) -> bool:
    return type(sample) is ClockSample and all(map(uint64, (
        sample.realtime_before_ns, sample.realtime_after_ns, sample.monotonic_ns,
    )))


def _ordered(*samples: ClockSample) -> None:
    require(all(a.precedes(b) for a, b in zip(samples, samples[1:])), _FAILURE)


def _identity_matches(identity: FlowIdentity, ref: AcceptRef) -> bool:
    return (type(identity) is FlowIdentity and uint64(identity.ordinal) and identity.ordinal == ref.ordinal
            and _text_id(identity.socket) and identity.socket == ref.token and _text_id(identity.lifetime))


class ObserverAdapter:
    """The driver retains the bound Replay and supplies independently owned observations."""

    def __init__(self, context: Context, listener: Listener, *, startup: ClockSample,
                 deadline: ClockSample, shutdown_digest: bytes):
        require(type(context) is Context and type(listener) is Listener
                and type(listener.context) is Context and listener.context == context
                and _text_id(listener.network) and _text_id(listener.socket) and _sample_fields(deadline),
                _FAILURE)
        self._listener = listener
        self._scope = context.clock_scope
        self._deadline = deadline
        self._terminal = False
        # The public receipt does not carry every Context field. Bind the
        # pinned Context at construction and let the driver retain this replay.
        self._replay = Replay(context, startup=self._sample(startup), deadline=deadline.monotonic_ns,
                              shutdown_digest=shutdown_digest)
        self._drop_state()

    @property
    def replay(self) -> Replay:
        require(not self._terminal, _FAILURE)
        return self._replay

    def _drop_state(self) -> None:
        self._accepts = {}
        self._flows = {}
        self._proofs = {}
        self._qualified = {}
        self._prepared = {}
        self._completed = {}
        self._dispatch = None
        self._completion = None
        self._submit_read = None
        self._controller_read = None
        self._export = None

    @contextmanager
    def _transition(self, *, exporting: bool = False):
        try:
            require(not self._terminal and (self._export is not None) == exporting, _FAILURE)
            yield
        except ValueError:
            self._terminal = True
            self._replay = None
            self._drop_state()
            raise ProtocolError(_FAILURE) from None

    def _sample(self, sample: ClockSample) -> ClockSample:
        require(_sample_fields(sample)
                and sample.realtime_after_ns <= self._deadline.realtime_before_ns
                and sample.monotonic_ns <= self._deadline.monotonic_ns, _FAILURE)
        return sample

    def _clock(self, clock: EventClock) -> ClockSample:
        require(type(clock) is EventClock and type(clock.scope) is ClockScope
                and clock.scope == self._scope and clock.continuous is True, _FAILURE)
        return self._sample(clock.at)

    def _accept_ref(self, ref: AcceptRef) -> AcceptRef:
        require(type(ref) is AcceptRef and type(ref.listener) is Listener
                and type(ref.listener.context) is Context and _text_id(ref.listener.network)
                and _text_id(ref.listener.socket) and ref.listener == self._listener
                and _text_id(ref.token) and uint64(ref.ordinal) and 1 <= ref.ordinal <= 2, _FAILURE)
        return ref

    def _accept_receipt(self, accept: Accept) -> ClockSample:
        require(type(accept) is Accept, _FAILURE)
        ref = self._accept_ref(accept.ref)
        at = self._clock(accept.clock)
        receipt = accept.receipt
        require(type(receipt) is AcceptReceipt and _text_id(receipt.token) and receipt.token == ref.token
                and uint64(receipt.monotonic_ns) and receipt.monotonic_ns == at.monotonic_ns
                and uint64(receipt.realtime_ns) and at.realtime_before_ns <= receipt.realtime_ns <= at.realtime_after_ns,
                _FAILURE)
        require(type(accept.peer_address) is str and 0 < len(accept.peer_address) <= 45
                and "%" not in accept.peer_address and uint64(accept.peer_port)
                and 1 <= accept.peer_port <= 65535, _FAILURE)
        ip_address(accept.peer_address)
        return at

    def record_accept(self, accept: Accept) -> None:
        with self._transition():
            at = self._accept_receipt(accept)
            token = accept.ref.token
            require(accept.ref.ordinal == len(self._accepts) + 1 and token not in self._accepts, _FAILURE)
            if self._accepts:
                previous = next(reversed(self._accepts.values()))
                _ordered(previous.clock.at, at)
            self._replay.accept(token, accept.receipt.realtime_ns, at.monotonic_ns)
            self._accepts[token] = accept

    def _check_attribution(self, ref: AcceptRef, flow: Attribution) -> None:
        require(type(flow) is Attribution and _identity_matches(flow.identity, ref), _FAILURE)
        proof = flow.proof
        require(type(proof) is FlowBoundary and _identity_matches(proof.identity, ref)
                and proof.identity == flow.identity, _FAILURE)
        ids = flow.event_ids
        proof_ids = flow.proof_event_ids
        require(type(ids) is tuple and len(ids) == 3 and all(map(_text_id, ids)) and len(set(ids)) == 3
                and type(proof_ids) is tuple and all(map(_text_id, proof_ids)) and proof_ids == ids, _FAILURE)
        _ordered(self._sample(flow.connect), self._sample(flow.first_syn), self._sample(flow.handshake),
                 self._accepts[ref.token].clock.at, self._sample(proof.at))

    def observe(self, ref: AcceptRef, flow: Attribution, observed: FlowObservation, clock: EventClock) -> None:
        """Deliver an attributed proof and bind any new qualification to this event."""
        with self._transition():
            token = self._accept_ref(ref).token
            require(token in self._accepts and self._accepts[token].ref == ref and token not in self._flows,
                    _FAILURE)
            self._check_attribution(ref, flow)
            require(all(flow.identity.lifetime != prior.identity.lifetime
                        and not set(flow.event_ids).intersection(prior.event_ids)
                        for prior in self._flows.values()), _FAILURE)
            at = self._clock(clock)
            # Replay's observe event can coincide with validation of that exact proof.
            require(flow.proof.at == at or flow.proof.at.precedes(at), _FAILURE)
            expected = FlowObservation(self._scope, token,
                                       RealtimeInterval(flow.connect.realtime_before_ns, flow.connect.realtime_after_ns),
                                       RealtimeInterval(flow.first_syn.realtime_before_ns, flow.first_syn.realtime_after_ns))
            require(type(observed) is FlowObservation and type(observed.scope) is ClockScope
                    and type(observed.token) is str and type(observed.connect) is RealtimeInterval
                    and type(observed.first_syn) is RealtimeInterval and observed == expected, _FAILURE)
            before = self._replay.qualified_tokens
            self._replay.observe(observed, at.monotonic_ns)
            self._flows[token] = flow
            self._proofs[token] = (observed, at)
            self._record_new_qualifications(before, at, via_observe=token)

    def _record_new_qualifications(self, before: tuple[str, ...], at: ClockSample,
                                   *, via_observe: str | None = None) -> None:
        for token in self._replay.qualified_tokens:
            if token not in before:
                require(token in self._flows and token not in self._qualified, _FAILURE)
                if via_observe is None:
                    _ordered(self._proofs[token][1], at)
                else:
                    require(token == via_observe and self._dispatch is not None, _FAILURE)
                    _ordered(self._dispatch.event.clock.at, at)
                self._qualified[token] = at

    def _committed_event(self, event: CommittedEvent) -> ClockSample:
        require(type(event) is CommittedEvent and type(event.context) is Context
                and event.context == self._listener.context and event.sender is Role.OBSERVER
                and event.operation is Operation.COMMITTED, _FAILURE)
        return self._clock(event.clock)

    def dispatch_committed(self, event: CommittedEvent) -> Dispatch:
        with self._transition():
            require(self._dispatch is None, _FAILURE)
            at = self._committed_event(event)
            before = self._replay.qualified_tokens
            frame = self._replay.send(event.sender, event.operation, at.monotonic_ns)
            original_submit = self._sample(decode(event.context, event.operation, frame))
            _ordered(original_submit, at)
            self._record_new_qualifications(before, at)
            self._dispatch = Dispatch(event, frame, sha(frame))
            self._submit_read = original_submit
            return self._dispatch

    def record_committed_send(self, dispatch: Dispatch, completion: Completion) -> None:
        with self._transition():
            require(self._dispatch is not None and self._completion is None
                    and type(dispatch) is Dispatch and type(completion) is Completion, _FAILURE)
            sent = self._committed_event(dispatch.event)
            at = self._committed_event(completion.event)
            _ordered(sent, at)
            size = frame_size(Operation.COMMITTED)
            require(type(dispatch.frame) is bytes and type(completion.sink) is bytes
                    and uint64(completion.written) and completion.written == len(completion.sink) == len(dispatch.frame) == size
                    and _digest(dispatch.digest) and _digest(completion.digest)
                    and dispatch.frame == completion.sink
                    and dispatch.digest == completion.digest == sha(completion.sink)
                    and dispatch == self._dispatch, _FAILURE)
            require(decode(dispatch.event.context, dispatch.event.operation, completion.sink) == self._submit_read,
                    _FAILURE)
            self._completion = completion

    def deliver_committed(self, clock: EventClock) -> None:
        with self._transition():
            require(self._completion is not None and self._controller_read is None, _FAILURE)
            at = self._clock(clock)
            _ordered(self._completion.event.clock.at, at)
            self._replay.receive(Role.CONTROLLER, self._completion.sink, at.monotonic_ns,
                                 sample=at, continuous=True)
            self._controller_read = at

    def prepare(self, accept: Accept, flow: Attribution, classified: Classified) -> Reply | None:
        with self._transition():
            self._accept_receipt(accept)
            token = accept.ref.token
            require(self._accepts.get(token) == accept and token not in self._prepared
                    and type(classified) is Classified, _FAILURE)
            require(self._accept_ref(classified.ref) == accept.ref
                    and type(classified.classification) is str and classified.classification in _CLASSES
                    and uint64(classified.head_bytes) and 0 < classified.head_bytes <= MAX_HEAD
                    and uint64(classified.body_bytes) and classified.body_bytes <= MAX_BODY
                    and _digest(classified.head_sha256) and _digest(classified.body_sha256), _FAILURE)
            self._check_attribution(accept.ref, flow)
            if token in self._flows:
                require(flow == self._flows[token], _FAILURE)
            if self._completion is None or token not in self._qualified:
                return None
            require(token in self._replay.qualified_tokens, _FAILURE)
            classification = classified.classification
            require(all(classification != prior.classification for prior, _ in self._prepared.values()), _FAILURE)
            data = encode_sse(response_events(classification, arguments=None, reply=_CLASSES[classification]))
            reply = Reply(accept.ref, classification, data, len(data), sha(data))
            self._prepared[token] = (classified, reply)
            return reply

    def _reply_order(self, token: str, written: ClockSample, eof: ClockSample) -> None:
        for prerequisite in (self._accepts[token].clock.at, self._completion.event.clock.at,
                             self._qualified[token]):
            _ordered(prerequisite, written)
        _ordered(written, eof)

    def complete(self, write: ReplyWrite, eof: PeerEOF) -> None:
        with self._transition():
            require(type(write) is ReplyWrite and type(eof) is PeerEOF, _FAILURE)
            ref = self._accept_ref(write.ref)
            token = ref.token
            require(self._accept_ref(eof.ref) == ref and token in self._prepared and token not in self._completed,
                    _FAILURE)
            _, reply = self._prepared[token]
            require(reply.ref == ref and uint64(write.written) and write.written == reply.byte_count
                    and _digest(write.digest) and write.digest == reply.digest
                    and uint64(eof.read) and eof.read == 0, _FAILURE)
            written, closed = self._clock(write.clock), self._clock(eof.clock)
            self._reply_order(token, written, closed)
            self._completed[token] = (written, closed)

    def begin_export(self, clock: EventClock) -> None:
        with self._transition():
            at = self._clock(clock)
            require(self._controller_read is not None and len(self._accepts) == 2
                    and self._accepts.keys() == self._completed.keys()
                    and {record.classification for record, _ in self._prepared.values()} == _CLASSES.keys(),
                    _FAILURE)
            _ordered(self._controller_read, at)
            for written, closed in self._completed.values():
                _ordered(written, closed, at)
            self._export = at

    def _bind_receipt(self, phase: PhaseBoundaries, continuity: Continuity) -> None:
        require(self._replay.ready_for_list_export and type(phase) is PhaseBoundaries
                and type(continuity) is Continuity and type(continuity.scope) is ClockScope
                and continuity.scope == self._scope and continuity.through_final_eofs is True, _FAILURE)
        receipt = self._replay.phase_receipt()
        sent, completed = self._dispatch.event.clock.at, self._completion.event.clock.at
        require(receipt.accepts == tuple(accept.receipt for accept in self._accepts.values())
                and receipt.submit_read == self._submit_read and receipt.committed_sent_ns == sent.monotonic_ns
                and receipt.committed_read == self._controller_read and receipt.export == self._export
                and receipt.deadline_ns == self._deadline.monotonic_ns
                and phase.committed_sent == sent, _FAILURE)
        _ordered(self._sample(self._submit_read), self._sample(sent), self._sample(completed),
                 self._sample(self._controller_read))
        for token, proof, qualified_ns in zip(self._accepts, receipt.proofs, receipt.qualified_ns, strict=True):
            observed, observed_at = self._proofs[token]
            require(proof.flow.scope == self._scope and proof.flow.token == token
                    and proof.flow == observed and proof.observed_ns == self._sample(observed_at).monotonic_ns
                    and qualified_ns == self._sample(self._qualified[token]).monotonic_ns, _FAILURE)
            written, closed = self._completed[token]
            self._sample(self._accepts[token].clock.at)
            self._reply_order(token, self._sample(written), self._sample(closed))
            _ordered(closed, self._sample(self._export))

    def _bind_flows(self, flows: tuple[AttributedFlow, ...]) -> None:
        require(type(flows) is tuple and len(flows) == len(self._accepts), _FAILURE)
        for token, flow in zip(self._accepts, flows, strict=True):
            require(type(flow) is AttributedFlow and type(flow.first_reply) is FlowBoundary, _FAILURE)
            classified, _ = self._prepared[token]
            attribution = Attribution(flow.identity, flow.connect, flow.first_syn, flow.handshake,
                                      flow.event_ids, flow.proof, flow.proof_event_ids)
            self._check_attribution(classified.ref, attribution)
            require(attribution == self._flows[token] and flow.first_reply.at == self._completed[token][0],
                    _FAILURE)

    def _projection(self):
        replay_report = self._replay.report()
        records = []
        for (token, accept), recorded in zip(self._accepts.items(), replay_report["records"], strict=True):
            request, _ = self._prepared[token]
            require(recorded == {"phase": "prompt-submitted", "ordinal": accept.ref.ordinal,
                                 "accepted_realtime_ns": accept.receipt.realtime_ns}, _FAILURE)
            records.append(MappingProxyType({
                **recorded, "peer_address": accept.peer_address, "peer_port": accept.peer_port,
                "class": request.classification, "head_bytes": request.head_bytes, "head_sha256": request.head_sha256,
                "body_bytes": request.body_bytes, "body_sha256": request.body_sha256, "outcome": "peer-eof",
            }))
        phases = tuple(MappingProxyType(event) for event in replay_report["phase_events"])
        return MappingProxyType({"phase_events": phases, "records": tuple(records)})

    def finish(self, phase: PhaseBoundaries, continuity: Continuity,
               pending: tuple[int, ...], flows: tuple[AttributedFlow, ...]) -> MappingProxyType:
        with self._transition(exporting=True):
            self._bind_receipt(phase, continuity)
            self._bind_flows(flows)
            accepts = tuple(OriginalAccept(accept.ref.ordinal, token, accept.clock.at)
                            for token, accept in self._accepts.items())
            reconcile_phase(self._replay, phase, self._deadline, accepts, pending, flows)
            result = self._projection()
            self._terminal = True
            self._replay = None
            self._drop_state()
            return result
