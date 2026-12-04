"""Verify one Claude fixture capture from independently held offline evidence."""

from dataclasses import dataclass, fields
from hashlib import sha256

import attempt_closure as closure
from fake_pair_probe import CAPTURE_PORT, DestinationAttempt, StockExit, StockFlow, StockIdentity, SubmitEvidence
from fake_pair_probe import TransportIdentity, UserStream, _verify_stock_exit
from oc_providers.contracts import ProviderIntegrityError
from oc_providers.ordinary_composer import _BootMoment, _Submission, _valid_moment
from oc_providers.ordinary_first_request import (
    ApprovedFirstWorkerTurn,
    FirstWorkerTextTarget,
    ObservedFirstWorkerRequest,
    verify_ordinary_first_request,
)
from oc_providers.prepared_route import PreparedRouteBinding, _digest, _opaque_id
from oc_providers.worker_handoff import WorkerHandoffBinding
from submit_witness import (
    DELIVERY_DEADLINE_NS,
    ClockSample,
    ClockScope,
    FlowObservation,
    RealtimeInterval,
    SubmitWrite,
    _single_flow_submit_barrier,
)

_REFUSAL = "claude_single_frame_refused"
_SEPARATOR = b"\r\n\r\n"
_HEAD_LIMIT = 16 * 1024
_WIRE_LIMIT = 32 * 1024
_PEER_EOF = "peer_eof"
_OWNER_CLOSE = "owner_close"
_CHECKPOINT_ROLES = ("before_commit", "after_commit", "arm")


class ClaudeSingleFrameRefused(ValueError):
    def __init__(self):
        super().__init__(_REFUSAL)


class _Redacted:
    __slots__ = ()
    _representation = "<redacted>"

    def __repr__(self):
        return self._representation


@dataclass(frozen=True, slots=True, repr=False)
class _Frontend(_Redacted):
    _representation = "_Frontend(<redacted>)"

    epoch: closure.Epoch
    mode: str
    stock: StockIdentity
    launcher_sha256: str
    image_sha256: str
    discovery_config_sha256: str
    prepared_config_sha256: str
    pane_receipt_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class ClaudeSingleFramePins(_Redacted):
    _representation = "ClaudeSingleFramePins(<redacted>)"

    frontend: _Frontend
    submission: _Submission
    approved: ApprovedFirstWorkerTurn
    handoff: WorkerHandoffBinding
    transfer_id: str
    policy: closure.DynamicPolicyV2
    parent_producer: closure.Producer
    stream_producer: closure.Producer
    boot_id: str
    resume_epoch: str
    submit_observer: str
    flow_token: str
    owner_actor: closure.Actor
    owner_descriptor: closure.SocketFd
    transport: TransportIdentity
    read_operation: str


@dataclass(frozen=True, slots=True, repr=False)
class _ParentScope(_Redacted):
    _representation = "_ParentScope(<redacted>)"

    boot_id: str
    resume_epoch: str
    stock: StockIdentity


@dataclass(frozen=True, slots=True, repr=False)
class _ParentCommit(_Redacted):
    _representation = "_ParentCommit(<redacted>)"

    submission: _Submission
    approved: ApprovedFirstWorkerTurn
    moment: _BootMoment
    request_id: str
    event_id: str
    transfer_id: str
    sequence: int


@dataclass(frozen=True, slots=True, repr=False)
class _ParentCheckpoint(_Redacted):
    _representation = "_ParentCheckpoint(<redacted>)"

    role: str
    sequence: int
    sample: ClockSample
    epoch: closure.Epoch
    producer: closure.Producer
    scope: _ParentScope
    commit: _ParentCommit


@dataclass(frozen=True, slots=True, repr=False)
class _ParentArmContinuity(_Redacted):
    _representation = "_ParentArmContinuity(<redacted>)"

    epoch: closure.Epoch
    producer: closure.Producer
    start: _ParentScope
    end: _ParentScope
    window: closure.Span
    first_seq: int
    next_seq: int
    count: int
    lost: int
    drop: int
    refusal: int
    residual: int
    commit: _ParentCommit
    checkpoints: tuple[_ParentCheckpoint, _ParentCheckpoint, _ParentCheckpoint]


@dataclass(frozen=True, slots=True, repr=False)
class _ParentBeforeArm(_Redacted):
    _representation = "_ParentBeforeArm(<redacted>)"

    epoch: closure.Epoch
    producer: closure.Producer
    scope: _ParentScope
    submission: _Submission
    approved: ApprovedFirstWorkerTurn
    moment: _BootMoment
    binding: PreparedRouteBinding
    handoff: WorkerHandoffBinding
    request_id: str
    event_id: str
    transfer_id: str
    lower: ClockSample
    upper: ClockSample
    arm: ClockSample
    lower_seq: int
    upper_seq: int
    arm_seq: int
    continuity: _ParentArmContinuity


@dataclass(frozen=True, slots=True, repr=False)
class _ClaudeCapturedBytes(_Redacted):
    _representation = "_ClaudeCapturedBytes(<redacted>)"

    head: bytes
    body: bytes


@dataclass(frozen=True, slots=True, repr=False)
class _Ending(_Redacted):
    _representation = "_Ending(<redacted>)"

    epoch: closure.Epoch
    sequence: int
    producer: closure.Producer
    actor: closure.Actor
    descriptor: closure.SocketFd
    flow_token: str
    transfer_id: str
    span: closure.Span
    disposition: str
    operation: str
    result: int


@dataclass(frozen=True, slots=True, repr=False)
class ClaudeFrameBoundary(_Redacted):
    _representation = "ClaudeFrameBoundary(<redacted>)"

    owner: closure.OwnerFdReadbackV1
    stream: UserStream
    ending: _Ending
    coverage: closure.CoverageV1
    owner_closed_ns: int
    owner_close_sequence: int
    seen_end: int
    tail_bytes: int
    extra_frames: int
    extra_endings: int
    earlier_eof: int


@dataclass(frozen=True, slots=True, repr=False)
class ClaudeSingleFrameEvidence(_Redacted):
    _representation = "ClaudeSingleFrameEvidence(<redacted>)"

    frontend: _Frontend
    captured: _ClaudeCapturedBytes
    observed: ObservedFirstWorkerRequest
    batch: closure.DynamicBatchV2
    submit: SubmitEvidence
    parent: _ParentBeforeArm
    boundary: ClaudeFrameBoundary


@dataclass(frozen=True, slots=True, repr=False)
class _Receipt(_Redacted):
    _representation = "_Receipt(<redacted>)"

    frontend: str
    case: str
    route_sha256: str
    transfer_sha256: str
    request_sha256: str
    body_sha256: str
    body_start: int
    body_end: int
    closure_sha256: str
    disposition: str
    tcp_flows: int
    control_flows: int


def _require(condition):
    if not condition:
        raise ClaudeSingleFrameRefused()


def _record(value, expected):
    _require(type(value) is expected and all(hasattr(value, field.name) for field in fields(expected)))


def _zeroes(*values):
    _require(all(type(value) is int and value == 0 for value in values))


def _integer(*values):
    for value in values:
        closure._check_shape(value, int)
        _require(value >= 0)


def _clock(sample):
    closure._check_shape(sample, ClockSample)
    sample.__post_init__()


def _interval(interval):
    closure._check_shape(interval, RealtimeInterval)
    interval.__post_init__()


def _stock(stock):
    closure._check_shape(stock, StockIdentity)
    stock.scope.__post_init__()
    _require(stock.pid > 0 and stock.start > 0 and stock.epoch >= 0)


def _frontend(frontend):
    _record(frontend, _Frontend)
    _stock(frontend.stock)
    closure._check_shape(frontend.epoch, closure.Epoch)
    _require(type(frontend.mode) is str and frontend.mode in ("full", "mini"))
    _require((frontend.epoch.clock, frontend.epoch.generation) == (frontend.stock.scope, frontend.stock.epoch))
    _require(all(_digest(value) for value in (
        frontend.launcher_sha256, frontend.image_sha256, frontend.discovery_config_sha256,
        frontend.prepared_config_sha256, frontend.pane_receipt_sha256,
    )))


def _process(source):
    return source.pid, source.start


def _independent_producer(helper, source):
    return (helper.identifier != source.identifier and helper.output != source.output
            and _process(helper) != _process(source))


def _check_producers(pins):
    common = pins.policy.common
    existing = (common.attempts, common.writes, common.inventory, common.packets, common.peer, common.clock,
                pins.policy.control.producer)
    for producer in (*existing, pins.parent_producer, pins.stream_producer):
        closure._check_shape(producer, closure.Producer)
        _require(closure._producer_valid(producer))
    actors = (pins.frontend.stock, common.capture.relay, common.capture.owner)
    for helper, sources in ((pins.parent_producer, (*existing, pins.stream_producer)),
                            (pins.stream_producer, existing)):
        _require(all(_independent_producer(helper, source) for source in sources))
        _require(all(_process(helper) != _process(actor) for actor in actors))
    _require(pins.parent_producer.identifier != pins.submit_observer)


def _bounded_frame(pins, evidence):
    captured = evidence.captured
    _record(captured, _ClaudeCapturedBytes)
    head, body = captured.head, captured.body
    _require(type(head) is bytes and type(body) is bytes)
    _require(0 < len(head) <= _HEAD_LIMIT and 0 < len(body) <= _WIRE_LIMIT - len(head))
    _require(head.endswith(_SEPARATOR) and _SEPARATOR not in head[:-len(_SEPARATOR)])
    closure._check_single_flow_inputs(pins.policy, evidence.batch)
    ingress = evidence.batch.common.capture.ingress
    _require((head, body) == (ingress.head, ingress.body))
    _require(ingress.authenticated is True and ingress.relay_closed is True)
    raw = head + body
    stream = UserStream(len(head), len(raw), sha256(body).hexdigest(), sha256(raw).hexdigest())
    return raw, stream


def _request(pins, evidence, raw):
    _record(pins.submission, _Submission)
    _record(pins.approved, ApprovedFirstWorkerTurn)
    _record(pins.approved.target, FirstWorkerTextTarget)
    _record(evidence.observed, ObservedFirstWorkerRequest)
    closure._check_shape(pins.handoff, WorkerHandoffBinding)
    _require(type(pins.approved.target.port) is int and pins.approved.target.port == pins.handoff.listening_port == CAPTURE_PORT)
    verified = verify_ordinary_first_request(raw, submission=pins.submission, approved=pins.approved,
                                             observed=evidence.observed)
    binding = verified.binding
    common = pins.policy.common
    registration = binding.registration
    _require(registration.provider == "claude" and binding.auth_mode == "subscription")
    _require(binding.config_digest == pins.frontend.prepared_config_sha256)
    _require(pins.approved.selection.context.placement.ui_mode.value == pins.frontend.mode)
    _require(binding.scoped_id == pins.handoff.scoped_id and verified.transfer_id == pins.transfer_id)
    _require(binding.worker_incarnation == pins.handoff.worker_incarnation == common.pins.worker_incarnation)
    _require(pins.handoff.relay_incarnation == common.pins.relay_incarnation and pins.handoff == common.capture.binding)
    return verified


def _stream(value):
    _record(value, UserStream)
    _integer(value.body_start, value.body_end)
    _require(_digest(value.body_sha256) and _digest(value.stream_sha256))


def _flow(pins, submit, stream):
    _record(submit, SubmitEvidence)
    _require(type(submit.pending) is tuple and type(submit.later) is tuple and len(submit.pending) + len(submit.later) == 1)
    flow = (submit.pending or submit.later)[0]
    _record(flow, StockFlow)
    _record(flow.timing, FlowObservation)
    _stock(flow.stock)
    closure._check_shape(flow.transport, TransportIdentity)
    _stream(flow.first_user)
    _require(flow.stock == pins.frontend.stock and flow.transport == pins.transport and flow.first_user == stream)
    _require(type(flow.timing.token) is str and flow.timing.token == pins.flow_token)
    closure._check_shape(flow.timing.scope, ClockScope)
    _require(flow.timing.scope == pins.frontend.stock.scope)
    return flow


def _check_submit(pins, submit, flow, result):
    stock = pins.frontend.stock
    _record(submit.write, SubmitWrite)
    closure._check_shape(submit.write.scope, ClockScope)
    _require(type(submit.observer) is str and submit.observer == pins.submit_observer)
    _require(submit.observer == pins.policy.common.pins.observer and submit.write.scope == stock.scope)
    closure._check_shape(submit.exit, StockExit)
    _require(submit.exit == result.stock_exit)
    for sample in (submit.arm, submit.receipt, submit.export, submit.write.before, submit.write.after, submit.exit.clock):
        _clock(sample)
    for interval in (flow.timing.connect, flow.timing.first_syn, flow.last_stock_event):
        _interval(interval)
    _require(flow.timing.connect.latest_ns < flow.timing.first_syn.earliest_ns)
    barrier = _single_flow_submit_barrier(stock.scope, stock.terminal, b"\r")
    barrier.arm(submit.arm)
    if submit.pending:
        barrier.observe(flow.timing)
    barrier.commit(submit.write, submit.receipt, clock_continuous=submit.continuous)
    if submit.later:
        barrier.observe(flow.timing)
    barrier.finish(submit.export, clock_continuous=submit.continuous)
    _verify_stock_exit(stock, submit, (flow,), result.stock_exit.clock.monotonic_ns)


def _scope(value, expected):
    _record(value, _ParentScope)
    _stock(value.stock)
    _require(_opaque_id(value.boot_id) and _opaque_id(value.resume_epoch) and value == expected)


def _parent_times(parent, arm):
    for sample in (parent.lower, parent.upper, parent.arm, arm):
        _clock(sample)
    lower, upper, observed_arm = parent.lower, parent.upper, parent.arm
    _require(observed_arm == arm and lower.precedes(upper) and upper.precedes(observed_arm))
    _require(observed_arm.monotonic_ns - lower.monotonic_ns <= DELIVERY_DEADLINE_NS)
    _require(observed_arm.realtime_after_ns - lower.realtime_before_ns <= DELIVERY_DEADLINE_NS)


def _check_parent_commit(commit, parent):
    _record(commit, _ParentCommit)
    _require(commit.submission is parent.submission and commit.approved is parent.approved)
    _require(_valid_moment(commit.moment) and commit.moment == parent.moment)
    _require(all(_opaque_id(value) for value in (commit.request_id, commit.event_id, commit.transfer_id)))
    _require((commit.request_id, commit.event_id, commit.transfer_id)
             == (parent.request_id, parent.event_id, parent.transfer_id))
    _integer(commit.sequence)


def _check_parent_checkpoints(record, parent, expected):
    # The continuity observer owns these entries. The bracket's indexes and
    # samples must name exactly the observations it made around the commit.
    checkpoints = record.checkpoints
    _require(type(checkpoints) is tuple and len(checkpoints) == len(_CHECKPOINT_ROLES))
    expected_entries = zip(_CHECKPOINT_ROLES, (parent.lower_seq, parent.upper_seq, parent.arm_seq),
                           (parent.lower, parent.upper, parent.arm), strict=True)
    for checkpoint, (role, sequence, sample) in zip(checkpoints, expected_entries, strict=True):
        _record(checkpoint, _ParentCheckpoint)
        _integer(checkpoint.sequence)
        _clock(checkpoint.sample)
        closure._check_shape(checkpoint.epoch, closure.Epoch)
        closure._check_shape(checkpoint.producer, closure.Producer)
        _scope(checkpoint.scope, expected)
        _require(type(checkpoint.role) is str and checkpoint.role == role)
        _require((checkpoint.sequence, checkpoint.sample) == (sequence, sample))
        _require((checkpoint.epoch, checkpoint.producer) == (record.epoch, record.producer))
        _require(checkpoint.commit is record.commit)


def _continuity(pins, parent, expected):
    record = parent.continuity
    _record(record, _ParentArmContinuity)
    closure._check_shape(record.epoch, closure.Epoch)
    closure._check_shape(record.producer, closure.Producer)
    _require((record.epoch, record.producer) == (pins.frontend.epoch, pins.parent_producer))
    _scope(record.start, expected)
    _scope(record.end, expected)
    closure._check_shape(record.window, closure.Span)
    _require(0 <= record.window.first <= parent.lower.monotonic_ns <= parent.arm.monotonic_ns <= record.window.last)
    _integer(record.count, record.first_seq, record.next_seq, parent.lower_seq, parent.upper_seq, parent.arm_seq)
    _check_parent_commit(record.commit, parent)
    _require(record.first_seq <= parent.lower_seq < record.commit.sequence < parent.upper_seq
             < parent.arm_seq < record.next_seq)
    _require(record.count == record.next_seq - record.first_seq)
    _zeroes(record.lost, record.drop, record.refusal, record.residual)
    _check_parent_checkpoints(record, parent, expected)


def _parent(pins, evidence, verified):
    parent = evidence.parent
    _record(parent, _ParentBeforeArm)
    closure._check_shape(parent.epoch, closure.Epoch)
    closure._check_shape(parent.producer, closure.Producer)
    _require((parent.epoch, parent.producer) == (pins.frontend.epoch, pins.parent_producer))
    expected = _ParentScope(pins.boot_id, pins.resume_epoch, pins.frontend.stock)
    _scope(parent.scope, expected)
    _require(parent.submission is pins.submission and parent.approved is pins.approved)
    _require(_valid_moment(parent.moment) and parent.moment == pins.submission.submitted_at)
    _require((parent.moment.boot_id, parent.moment.resume_epoch) == (expected.boot_id, expected.resume_epoch))
    _require(str(expected.stock.scope.boot_id) == expected.boot_id)
    _require(all(_opaque_id(value) for value in (parent.request_id, parent.event_id, parent.transfer_id)))
    _require((parent.request_id, parent.event_id, parent.transfer_id)
             == (verified.request_id, verified.event_id, verified.transfer_id))
    closure._check_shape(parent.handoff, WorkerHandoffBinding)
    _require(parent.handoff == pins.handoff and type(parent.binding) is PreparedRouteBinding)
    PreparedRouteBinding.__post_init__(parent.binding)
    _require(parent.binding == verified.binding)
    _parent_times(parent, evidence.submit.arm)
    _continuity(pins, parent, expected)


def _check_transfer(pins, batch, result, flow):
    capture = batch.common.capture
    owner = capture.owner
    _require(capture.handoff.returned == owner and capture.frame.owner == owner)
    _require(owner.actor == pins.owner_actor and owner.descriptor == pins.owner_descriptor)
    _require(capture.accepted.handoff == owner.handoff == pins.transfer_id)
    _require(capture.accepted.binding == owner.binding == capture.ingress.binding == pins.handoff)
    _require(capture.ingress.flow_token == owner.flow_token == pins.flow_token)
    _require(capture.ingress.transport == pins.transport)
    timing = flow.timing
    _require(result.projection == DestinationAttempt(flow.stock, flow.transport, timing.connect, timing.first_syn,
                                                     timing.token))


def _check_stream_coverage(pins, coverage, event, closed, captured):
    closure._check_shape(coverage, closure.CoverageV1)
    _require(coverage.epoch == event.epoch == pins.frontend.epoch)
    _require(coverage.producer == event.producer == pins.stream_producer)
    expected = (closure.CoveredRole(pins.owner_actor, (closure.Capability(pins.read_operation, closure._TCP),
                                                       closure.Capability("close", closure._TCP))),)
    _require(coverage.roles == expected and coverage.window == pins.policy.common.window)
    _require((coverage.count, coverage.first_seq, coverage.next_seq, event.sequence) == (1, 1, 2, 1))
    _zeroes(coverage.lost, coverage.drop, coverage.refusal, coverage.residual)
    for span in (event.span, captured, closure.Span(closed.owner_closed_ns, closed.owner_closed_ns)):
        _require(closure._inside(span, coverage.window))
    stock_exit = closed.stock_exit.clock.monotonic_ns
    _require(closure._inside(closure.Span(stock_exit, stock_exit), coverage.window))


def _ending(pins, boundary, capture, result):
    event = boundary.ending
    _record(event, _Ending)
    closure._check_shape(event.epoch, closure.Epoch)
    closure._check_shape(event.producer, closure.Producer)
    closure._check_shape(event.actor, closure.Actor)
    closure._check_shape(event.descriptor, closure.SocketFd)
    closure._check_shape(event.span, closure.Span)
    _integer(event.sequence, boundary.owner_closed_ns, boundary.owner_close_sequence)
    _zeroes(event.result, boundary.tail_bytes, boundary.extra_frames, boundary.extra_endings, boundary.earlier_eof)
    _require(type(event.disposition) is str and type(event.operation) is str)
    _require(_opaque_id(event.flow_token) and _opaque_id(event.transfer_id))
    _require((event.actor, event.descriptor) == (pins.owner_actor, pins.owner_descriptor))
    _require((event.flow_token, event.transfer_id) == (pins.flow_token, pins.transfer_id))
    _require((boundary.owner_closed_ns, boundary.owner_close_sequence) ==
             (result.owner_closed_ns, result.owner_close_sequence))
    _check_stream_coverage(pins, boundary.coverage, event, result, capture.frame.captured)
    _require(capture.frame.captured.last < event.span.first <= event.span.last)
    if event.disposition == _PEER_EOF:
        _require(event.operation == pins.read_operation and event.span.last < result.owner_closed_ns)
        _require(event.span.last < result.stock_exit.clock.monotonic_ns)
    else:
        _require(event.disposition == _OWNER_CLOSE and event.operation == "close")
        _require(event.span.first == event.span.last == result.owner_closed_ns)
    return event.disposition


def _verify(pins, evidence):
    _record(pins, ClaudeSingleFramePins)
    _record(evidence, ClaudeSingleFrameEvidence)
    for frontend in (pins.frontend, evidence.frontend):
        _frontend(frontend)
    _require(evidence.frontend == pins.frontend)
    _require(all(_opaque_id(value) for value in (pins.flow_token, pins.transfer_id, pins.submit_observer)))
    _require(type(pins.read_operation) is str and pins.read_operation in ("read", "recv"))
    raw, stream = _bounded_frame(pins, evidence)
    closure._check_shape(pins.policy.common.pins.stock, StockIdentity)
    closure._check_shape(pins.policy.common.epoch, closure.Epoch)
    _require(pins.frontend.stock == pins.policy.common.pins.stock and pins.frontend.epoch == pins.policy.common.epoch)
    closure._check_shape(pins.owner_actor, closure.Actor)
    closure._check_shape(pins.owner_descriptor, closure.SocketFd)
    closure._check_shape(pins.transport, TransportIdentity)
    verified = _request(pins, evidence, raw)
    flow = _flow(pins, evidence.submit, stream)
    result = closure._reconcile_dynamic_single_flow(pins.policy, evidence.batch)
    _check_producers(pins)
    _check_transfer(pins, evidence.batch, result, flow)
    _parent(pins, evidence, verified)
    _check_submit(pins, evidence.submit, flow, result)
    boundary = evidence.boundary
    _record(boundary, ClaudeFrameBoundary)
    closure._check_shape(boundary.owner, closure.OwnerFdReadbackV1)
    _integer(boundary.seen_end)
    capture = evidence.batch.common.capture
    _stream(boundary.stream)
    _require(boundary.owner == capture.owner and boundary.stream == stream and boundary.seen_end == stream.body_end)
    disposition = _ending(pins, boundary, capture, result)
    return verified, stream, result, disposition


def _route_commitment(binding):
    route = "\0".join((binding.scoped_id, binding.model, binding.worker_incarnation, binding.config_digest))
    return sha256(b"claude-capture-route-v1\0" + route.encode("ascii")).hexdigest()


def verify_claude_single_frame(pins, evidence, /):
    """Return digest-only agreement, without authorizing any I/O or provider action."""
    try:
        verified, stream, result, disposition = _verify(pins, evidence)
        return _Receipt(
            pins.frontend.mode, pins.frontend.epoch.case,
            _route_commitment(verified.binding),
            sha256(b"claude-capture-transfer-v1\0" + verified.transfer_id.encode("ascii")).hexdigest(),
            verified.request_sha256, stream.body_sha256, stream.body_start, stream.body_end,
            result.closure.metadata_sha256, disposition, 1, 1,
        )
    except (AttributeError, TypeError, ValueError, ProviderIntegrityError, RecursionError):
        raise ClaudeSingleFrameRefused() from None
