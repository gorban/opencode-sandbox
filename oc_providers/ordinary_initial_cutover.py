"""Borrow one full initial worker stream from the retaining foreground owner."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import Enum, auto
from hashlib import sha256
import json
import math
import os
import select
import socket
import struct
import threading
import time

from . import ordinary_first_dispatch as dispatch
from . import ordinary_first_request as request
from . import ordinary_text_delivery as delivery
from . import worker_handoff
from .catalog import DiscoveryUiMode, ResolvedLaunchPlan
from .contracts import InstancePreflight, ProviderIntegrityError
from .ordinary_composer import _BootMoment, _time_in_scope
from .ordinary_selected_route import OrdinarySelection, PreparedSelectionApproval, project_ordinary_selected_route
from .prepared_route import (
    PreparedRouteBinding, PreparedRouteGrant, PreparedRouteGrantRef, PreparedRouteProjection,
    _digest, _opaque_id, build_prepared_worker_config,
)

_REFUSAL = "ordinary_initial_cutover_refused"
_PEERCRED = struct.Struct("3i")


def _require(condition):
    if not condition:
        raise ProviderIntegrityError(_REFUSAL)


class _Redacted:
    __slots__ = ()

    def __repr__(self):
        return "InitialCutover(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _Scope(_Redacted):
    owner_instance: str
    workspace: str
    selection: OrdinarySelection
    proposal_epoch: str
    prompt_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _Retired(_Redacted):
    scope: _Scope
    retirement_id: str
    receipt_sha256: str
    retired_at: _BootMoment
    complete: bool


@dataclass(frozen=True, slots=True, repr=False)
class _Released(_Redacted):
    scope: _Scope
    retired: _Retired
    placement_digest: str
    worker_incarnation: str
    empty_generation_sha256: str
    prepared_at: _BootMoment
    guard_release_sha256: str
    guards_released: bool


@dataclass(frozen=True, slots=True, repr=False)
class _JustIssued(_Redacted):
    expected: delivery._Authority
    outer_guard: object
    grant_fence: object
    canonical_guard: object
    fence_current: dispatch._FenceFirstWriteCurrent
    session: str
    packet_sha256: str
    application_observer: str
    native_observer: str
    usage_observer: str
    disposal_observer: str
    association: str
    usage_policy: delivery.result._UsagePolicy
    observe_submission: Callable
    clock: Callable
    claude: delivery._ClaudeNative | None
    ports: delivery._Ports
    google_turn: delivery._GoogleTurn | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _Issued(_Redacted):
    scope: _Scope
    released: _Released
    approval: PreparedSelectionApproval
    grant: PreparedRouteGrant
    target: request.FirstWorkerTextTarget
    transfer_id: str
    context: _JustIssued


@dataclass(frozen=True, slots=True, repr=False)
class _Published(_Redacted):
    scope: _Scope
    released: _Released
    ref: PreparedRouteGrantRef
    installed_sha256: str
    readback_verified: bool


@dataclass(frozen=True, slots=True, repr=False)
class _Launch(_Redacted):
    """The parent attests relay process and namespace continuity at each lookup."""

    scope: _Scope
    released: _Released
    transfer_id: str
    handoff: worker_handoff.WorkerHandoffBinding
    control: socket.socket
    dev: int
    ino: int
    key: bytes
    relay_credentials: tuple[int, int, int]
    namespace: str
    placement_digest: str
    target: request.FirstWorkerTextTarget
    installation_verified: bool


@dataclass(frozen=True, slots=True, repr=False)
class _ReadyWorker(_Redacted):
    scope: _Scope
    published: _Published
    handoff: worker_handoff.WorkerHandoffBinding
    control_dev: int
    control_ino: int
    relay_credentials: tuple[int, int, int]
    namespace: str
    placement_digest: str
    ready: bool


@dataclass(frozen=True, slots=True, repr=False)
class _SubmittedInput(_Redacted):
    scope: _Scope
    ready_worker: _ReadyWorker
    transfer_id: str
    prompt_sha256: str
    submitted: bool


@dataclass(frozen=True, slots=True, repr=False)
class _Stream(_Redacted):
    scope: _Scope
    handoff: worker_handoff.WorkerHandoffBinding
    transfer_id: str
    peer_port: int
    cookie: int


class _AcquisitionState(Enum):
    EMPTY = auto()
    RECEIVING = auto()
    HELD = auto()


@dataclass(slots=True, repr=False)
class _Acquisition(_Redacted):
    state: _AcquisitionState = _AcquisitionState.EMPTY
    scope: _Scope | None = None
    transfer_id: str | None = None
    handoff: worker_handoff.WorkerHandoffBinding | None = None
    control: socket.socket | None = None
    peer: socket.socket | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _Services(_Redacted):
    """Independently retained owner ports, with one BOOTTIME timeline shared with delivery."""

    retire: Callable[[_Scope], _Retired]
    prepare: Callable[[dispatch._FirstDispatch, _Scope, _Retired], _Released]
    authorize: Callable[[dispatch._FirstDispatch, _Scope, _Released], _Issued]
    publish: Callable[[_Scope, _Released, PreparedRouteGrantRef, bytes], _Published]
    launch_record: Callable[[_Scope, _Released, str], _Launch]
    attach: Callable[[_Scope, _Published], _ReadyWorker]
    submit: Callable[[_Scope, _ReadyWorker, str, bytes], _SubmittedInput]
    observe_stream: Callable[[_Scope, worker_handoff.WorkerHandoffBinding, str], _Stream]
    current: Callable[[_Scope, str, dispatch._PreparedObservation | None], _BootMoment]
    read_authority: Callable[[_Scope, _Issued], delivery._Authority]
    adapters: dict
    acquisition: _Acquisition
    admission_digest: str
    read_google_submit: Callable[[], delivery._GoogleSubmit] | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _BeforeHandoff(_Redacted):
    dispatch: dispatch._FirstDispatch
    first_pins: dispatch._FirstWritePins
    approval: request.ApprovedFirstWorkerTurn
    prepared: dispatch._PreparedObservation
    target: request.FirstWorkerTextTarget
    transfer_id: str
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef
    grant_deadline: float
    io_deadline: float
    outer_guard: object
    grant_fence: object
    canonical_guard: object
    fence_current: dispatch._FenceFirstWriteCurrent
    stop: threading.Event
    clock: Callable
    expected: delivery._Authority
    session: str
    packet_sha256: str
    application_observer: str
    native_observer: str
    usage_observer: str
    disposal_observer: str
    association: str
    usage_policy: delivery.result._UsagePolicy
    observe_submission: Callable
    claude: delivery._ClaudeNative | None
    google_turn: delivery._GoogleTurn | None = None


def _empty(record):
    _require(type(record) is _Acquisition and record.state is _AcquisitionState.EMPTY
             and record.scope is None and record.transfer_id is None and record.handoff is None
             and record.control is None and record.peer is None)


def _same_plan(actual, expected):
    _require(type(actual) is ResolvedLaunchPlan and type(actual.admitted) is tuple
             and len(actual.admitted) == len(expected.admitted)
             and type(actual.acknowledged_digests) is dict
             and all(type(key) is str and _digest(value) for key, value in actual.acknowledged_digests.items()))
    items = []
    for row, original in zip(actual.admitted, expected.admitted, strict=True):
        _require(type(row) is InstancePreflight and row.handle is original.handle)
        items.append(replace(row, handle=None))
    originals = tuple(replace(row, handle=None) for row in expected.admitted)
    return replace(actual, admitted=tuple(items)) == replace(expected, admitted=originals)


def _same_projection(actual, expected):
    return (type(actual) is PreparedRouteProjection and actual.discovery == expected.discovery
            and _same_plan(actual.worker_plan, expected.worker_plan))


def _credentials(value):
    _require(type(value) is tuple and len(value) == 3 and all(type(part) is int for part in value))
    _require(0 < value[0] < 2**31 and all(0 <= part < 2**31 for part in value[1:]))


def _check_handoff(handoff, pins):
    _require(type(handoff) is worker_handoff.WorkerHandoffBinding
             and type(handoff.scoped_id) is str and handoff.scoped_id == pins.expected.binding.scoped_id
             and _opaque_id(handoff.worker_incarnation)
             and handoff.worker_incarnation == pins.prepared.worker_incarnation
             and _opaque_id(handoff.relay_incarnation) and type(handoff.listening_port) is int
             and handoff.listening_port == pins.target.port)


def _control(launch):
    try:
        control = launch.control
        _require(type(control) is socket.socket and type(launch.dev) is int and launch.dev >= 0
                 and type(launch.ino) is int and launch.ino > 0)
        fd = control.fileno()
        _require(fd >= 3 and not os.get_inheritable(fd))
        status = os.fstat(fd)
        _require((status.st_dev, status.st_ino) == (launch.dev, launch.ino))
        _require(control.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX
                 and control.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_SEQPACKET
                 and control.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) == 0
                 and control.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0)
        control.getpeername()
        _credentials(launch.relay_credentials)
        _require(_PEERCRED.unpack(control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size))
                 == launch.relay_credentials)
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        _require(not poller.poll(0))
    finally:
        launch = control = None


class _InitialCutover(_Redacted):
    """Consume the cutover once. All acquired resources remain in the parent ledger."""

    def __init__(self, first_pins, collected, held, services, stop, io_deadline):
        _require(type(services) is _Services and _digest(services.admission_digest))
        _empty(services.acquisition)
        _require(type(stop) is threading.Event and type(io_deadline) is float and math.isfinite(io_deadline))
        ports = (services.retire, services.prepare, services.authorize, services.publish, services.launch_record,
                 services.attach, services.submit, services.observe_stream, services.current, services.read_authority)
        _require(all(callable(port) for port in ports))
        reader = services.read_google_submit
        _require(reader is None or (callable(reader) and all(reader is not port for port in ports)))
        independent = (services.launch_record, services.attach, services.submit, services.observe_stream)
        _require(len({id(port) for port in independent}) == len(independent))
        self._first_pins = first_pins
        self._collected = collected
        self._held = held
        self._services = services
        self._admission_digest = services.admission_digest
        self._stop = stop
        self._io_deadline = io_deadline
        self._pid = os.getpid()
        self._thread = threading.current_thread()
        self._used = self._active = self._violated = False
        self._job = self._started = self._scope = self._prepared = None
        self._issued = self._pins = self._projection = self._expected_projection = self._current = None
        self._released = self._issued_original = self._issued_context = self._google_submit = None
        self._acknowledged = None

    def _same_owner(self):
        return os.getpid() == self._pid and threading.current_thread() is self._thread

    def __call__(self, job):
        _require(self._same_owner())
        if self._active:
            self._violated = True
        _require(not self._used)
        self._used = self._active = True
        try:
            _empty(self._services.acquisition)
            _require(type(job) is dispatch._FirstDispatch)
            self._job, self._started = job, job._state
            self._guard()
            started = self._started
            _require(started.pins is self._first_pins and started.collected is self._collected
                     and started.held is self._held)
            dispatch._validate_pins(started.pins)
            submitted = dispatch._validate_consumed(started.submission, started.pins, started.collected, started.held)
            _require(started.pins.selection.context.placement.ui_mode is DiscoveryUiMode.FULL
                     and type(started.sample) is int and submitted <= started.sample < started.pins.cutoff.nanoseconds)
            self._last = started.sample
            self._scope = _Scope(started.pins.owner_instance, started.pins.workspace, started.pins.selection,
                                 started.pins.composer_pins.proposal_epoch, started.submission.draft.digest)
            self._read_submit_approval(started)
            return self._run()
        except Exception:
            pass
        finally:
            self._active = False
            self._job = self._started = self._scope = self._prepared = None
            self._issued = self._pins = self._projection = self._expected_projection = self._current = None
            self._released = self._issued_original = self._issued_context = self._google_submit = None
            self._acknowledged = None
        raise ProviderIntegrityError(_REFUSAL) from None

    def _read_submit_approval(self, started):
        reader = self._services.read_google_submit
        if started.submission.draft.prompt == delivery._PROMPT:
            _require(reader is None)
            return
        _require(started.pins.selection.target.kind == "google"
                 and reader is not None and reader is not self._job._require_current)
        self._google_submit = self._call(reader)
        delivery._check_google_submit(self._google_submit, started.pins, started.submission)

    def _guard(self):
        job = self._job
        _require(self._same_owner() and self._active and not self._violated and not self._stop.is_set())
        job._returned()
        _require(type(self._started) is dispatch._Started and job._state is self._started
                 and not job._active and job._violations == 0)
        deadline = self._io_deadline
        if self._pins is not None:
            deadline = min(deadline, self._pins.grant_deadline)
            _require(not any(lock.locked() for lock in (
                self._pins.outer_guard, self._pins.grant_fence, self._pins.canonical_guard,
            )))
        _require(time.monotonic() < deadline)

    def _call(self, callback, *args):
        self._guard()
        result = None
        try:
            result = callback(*args)
            self._guard()
            return result
        finally:
            del callback, args, result

    def _checkpoint(self, stage):
        sample = self._call(self._services.current, self._scope, stage, self._prepared)
        timestamp = _time_in_scope(sample, self._first_pins.cutoff)
        _require(timestamp >= self._last)
        self._last = timestamp
        if self._pins is not None:
            self._check_issued()
        if self._google_submit is not None:
            _require(self._call(self._services.read_google_submit) is self._google_submit)
        return timestamp

    def _retire_and_prepare(self):
        before = self._checkpoint("retire")
        retired = self._call(self._services.retire, self._scope)
        after = self._checkpoint("retire")
        _require(type(retired) is _Retired and retired.scope is self._scope and retired.complete is True
                 and _opaque_id(retired.retirement_id) and _digest(retired.receipt_sha256))
        retired_at = _time_in_scope(retired.retired_at, self._first_pins.cutoff)
        _require(before <= retired_at <= after)

        before = self._checkpoint("prepare")
        released = self._call(self._services.prepare, self._job, self._scope, retired)
        _require(type(released) is _Released and released.scope is self._scope and released.retired is retired
                 and released.guards_released is True and _digest(released.guard_release_sha256)
                 and _digest(released.placement_digest) and _opaque_id(released.worker_incarnation)
                 and _digest(released.empty_generation_sha256))
        selection = self._scope.selection
        _require(released.placement_digest != selection.context.placement_digest)
        prepared_at = _time_in_scope(released.prepared_at, self._first_pins.cutoff)
        self._prepared = dispatch._PreparedObservation(
            selection.context.request_id, selection.event_id, selection.context.placement_digest,
            retired.retirement_id, retired.receipt_sha256, released.placement_digest, released.worker_incarnation,
            released.empty_generation_sha256, retired.retired_at, released.prepared_at,
        )
        after = self._checkpoint("prepare")
        _require(retired_at < prepared_at and before <= prepared_at <= after)
        return released

    def _authorize(self, released):
        self._checkpoint("authorize")
        try:
            issued = self._call(self._services.authorize, self._job, self._scope, released)
            self._issued = self._issued_original = issued
            _require(type(issued) is _Issued and issued.scope is self._scope and issued.released is released
                     and type(issued.context) is _JustIssued and type(issued.grant) is PreparedRouteGrant
                     and type(issued.approval) is PreparedSelectionApproval and _opaque_id(issued.transfer_id))
            request._validate_target(issued.target)
            approval = issued.approval
            _require(type(approval.plan) is ResolvedLaunchPlan and type(approval.plan.acknowledged_digests) is dict)
            private = replace(approval, plan=replace(approval.plan,
                                                     acknowledged_digests=approval.plan.acknowledged_digests.copy()))
            self._acknowledged = private.plan.acknowledged_digests.copy()
            self._expected_projection = project_ordinary_selected_route(
                self._collected, held=self._held, selection=self._scope.selection, approval=private,
            )
            dispatch._prepared_floor(self._started, private, self._prepared)
            target = replace(issued.target)
            submission = self._started.submission
            approved = request.ApprovedFirstWorkerTurn(private, self._scope.selection, submission.row,
                                                       self._scope.prompt_sha256, issued.transfer_id, target)
            request._validate_submission(submission, approved)
            context = issued.context
            self._check_issued_turn(context)
            delivery._authority(context.expected)
            pins = _BeforeHandoff(
                self._job, self._first_pins, approved, self._prepared, target, issued.transfer_id, issued.grant,
                issued.grant.reference, context.expected.grant_deadline, self._io_deadline, context.outer_guard,
                context.grant_fence, context.canonical_guard, context.fence_current, self._stop, context.clock,
                context.expected, context.session, context.packet_sha256, context.application_observer,
                context.native_observer, context.usage_observer, context.disposal_observer, context.association,
                context.usage_policy, context.observe_submission, context.claude, context.google_turn,
            )
            _require(type(pins) is _BeforeHandoff)
            delivery._validate_route_inputs(pins, context.ports, context.expected)
            self._issued_context = context
            self._pins = pins
            self._checkpoint("authorize")
        finally:
            issued = approval = private = target = approved = context = pins = None

    def _check_issued_turn(self, context):
        turn = context.google_turn
        if self._google_submit is None:
            _require(turn is None)
            return
        _require(type(turn) is delivery._GoogleTurn and turn.submit is self._google_submit)
        ports = context.ports
        _require(type(ports) is delivery._Ports)
        reader = self._services.read_google_submit
        _require(all(reader is not port for port in (
            context.clock, context.observe_submission, ports.prepare, ports.accepted_spend,
            ports.observe_turn, ports.complete,
        )))

    def _check_issued_records(self):
        try:
            issued, pins = self._issued, self._pins
            _require(type(issued) is _Issued and issued is self._issued_original and issued.scope is self._scope
                     and issued.released is self._released and issued.grant is pins.grant
                     and issued.context is self._issued_context and issued.context.google_turn is pins.google_turn)
            self._check_issued_turn(issued.context)
            grant = pins.grant
            approval = issued.approval
            frozen = pins.approval.approval
            request._validate_target(issued.target)
            _require(issued.target == pins.target and issued.transfer_id == pins.transfer_id
                     and grant.reference is pins.ref and grant._spent is False
                     and type(grant._binding) is PreparedRouteBinding
                     and grant._binding == frozen.binding == pins.expected.binding
                     and type(grant._deadline) is float and grant._deadline == pins.grant_deadline
                     and grant._fence is pins.grant_fence and grant._pending_stop is self._stop
                     and grant._current_binding is pins.fence_current)
            _require(frozen.plan.acknowledged_digests == self._acknowledged
                     and _same_plan(approval.plan, frozen.plan) and replace(approval, plan=frozen.plan) == frozen)
            if self._projection is not None:
                _require(_same_projection(self._projection, self._expected_projection))
        finally:
            issued = pins = grant = approval = frozen = None

    def _grant_call(self, method, *args):
        try:
            self._check_issued_records()
            result = self._call(method, *args)
            self._check_issued_records()
            return result
        finally:
            method = args = result = None

    def _check_issued(self):
        self._check_issued_records()
        issued = self._issued
        self._current = self._call(self._services.read_authority, self._scope, issued)
        _require(self._issued is issued)
        delivery._authority(self._current)
        _require(self._current == self._pins.expected)
        self._grant_call(self._pins.grant.require_prepared, self._pins.ref, self._pins.expected.binding)

    def _publish(self, released):
        try:
            pins = self._pins
            grant = pins.grant
            self._checkpoint("project")
            self._grant_call(grant.require_config_digest, self._admission_digest)
            self._projection = self._grant_call(grant.project_launch, pins.approval.approval.plan)
            projection = self._projection
            _require(_same_projection(projection, self._expected_projection))
            binding = pins.expected.binding
            plan = projection.worker_plan
            item, = plan.admitted
            scoped_id = binding.scoped_id
            _require(item.spec.scoped_id == scoped_id == plan.initial_provider_id
                     and item.models == (binding.model,) and plan.initial_model == binding.model)
            self._checkpoint("project")

            self._checkpoint("build")
            _require(self._grant_call(grant.for_open_slot, item) is pins.ref)
            kind = binding.registration.provider
            config = self._call(build_prepared_worker_config, projection, {kind: self._services.adapters[kind]},
                                {scoped_id: pins.target.port}, {scoped_id: pins.target.worker_token})
            exact_bytes = (json.dumps(config, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
            expected_digest = sha256(exact_bytes).hexdigest()
            self._checkpoint("build")
            _require(self._grant_call(grant.for_open_slot, item) is pins.ref)

            self._checkpoint("publish")
            published = self._call(self._services.publish, self._scope, released, pins.ref, exact_bytes)
            self._checkpoint("publish")
            _require(type(published) is _Published and published.scope is self._scope and published.released is released
                     and published.ref is pins.ref and published.readback_verified is True
                     and _digest(published.installed_sha256) and published.installed_sha256 == expected_digest)
            return published
        finally:
            pins = grant = projection = binding = plan = item = config = exact_bytes = None

    def _read_launch(self, released):
        launch = None
        try:
            self._checkpoint("launch_record")
            launch = self._call(self._services.launch_record, self._scope, released, self._pins.transfer_id)
            self._checkpoint("launch_record")
            pins = self._pins
            _require(type(launch) is _Launch and launch.scope is self._scope and launch.released is released
                     and _opaque_id(launch.transfer_id) and launch.transfer_id == pins.transfer_id
                     and _digest(launch.namespace) and _digest(launch.placement_digest)
                     and launch.placement_digest == released.placement_digest
                     and launch.installation_verified is True and type(launch.key) is bytes and len(launch.key) == 32)
            request._validate_target(launch.target)
            _require(launch.target == pins.target)
            _check_handoff(launch.handoff, pins)
            _control(launch)
            return launch
        finally:
            launch = pins = None

    def _attach(self, published, launch):
        try:
            self._checkpoint("attach")
            ready = self._call(self._services.attach, self._scope, published)
            self._checkpoint("attach")
            _require(type(ready) is _ReadyWorker and ready.scope is self._scope and ready.published is published
                     and ready.ready is True
                     and type(ready.control_dev) is int and type(ready.control_ino) is int
                     and _digest(ready.namespace) and _digest(ready.placement_digest))
            _check_handoff(ready.handoff, self._pins)
            _credentials(ready.relay_credentials)
            _require(ready.handoff == launch.handoff and ready.control_dev == launch.dev
                     and ready.control_ino == launch.ino and ready.relay_credentials == launch.relay_credentials
                     and ready.namespace == launch.namespace and ready.placement_digest == launch.placement_digest)
            return ready
        finally:
            launch = ready = None

    def _receive(self, released, launch, ready):
        try:
            _require(self._read_launch(released) is launch)
            self._checkpoint("submit")
            _control(launch)
            prompt = self._started.submission.draft.prompt
            _require(type(prompt) is bytes and sha256(prompt).hexdigest() == self._scope.prompt_sha256)
            submitted = self._call(self._services.submit, self._scope, ready, self._pins.transfer_id, prompt)
            self._checkpoint("submit")
            _require(type(submitted) is _SubmittedInput and submitted.scope is self._scope
                     and submitted.ready_worker is ready and _opaque_id(submitted.transfer_id)
                     and submitted.transfer_id == self._pins.transfer_id and _digest(submitted.prompt_sha256)
                     and submitted.prompt_sha256 == self._scope.prompt_sha256 and submitted.submitted is True)

            self._checkpoint("observe_stream")
            stream = self._call(self._services.observe_stream, self._scope, launch.handoff, self._pins.transfer_id)
            self._checkpoint("observe_stream")
            _require(type(stream) is _Stream and stream.scope is self._scope
                     and type(stream.handoff) is worker_handoff.WorkerHandoffBinding
                     and _opaque_id(stream.transfer_id) and stream.transfer_id == self._pins.transfer_id
                     and type(stream.peer_port) is int and 1 <= stream.peer_port <= 65535
                     and type(stream.cookie) is int and 0 < stream.cookie < 2**64)

            _check_handoff(stream.handoff, self._pins)
            _require(stream.handoff == launch.handoff)

            _require(self._read_launch(released) is launch)
            self._checkpoint("receive")
            _control(launch)
            self._guard()
            record = self._services.acquisition
            _empty(record)
            now = time.monotonic()
            deadline = min(now + 1.0, self._io_deadline, self._pins.grant_deadline)
            _require(now < deadline)
            record.scope = self._scope
            record.transfer_id = self._pins.transfer_id
            record.handoff = launch.handoff
            record.control = launch.control
            record.state = _AcquisitionState.RECEIVING
            self._guard()
            record.peer = worker_handoff.receive_original_worker(
                launch.control, launch.handoff, launch.key, relay_credentials=launch.relay_credentials,
                deadline=deadline,
            )
            record.state = _AcquisitionState.HELD
            self._checkpoint("receive")
            _require(record.state is _AcquisitionState.HELD and record.scope is self._scope
                     and record.transfer_id is self._pins.transfer_id and record.handoff is launch.handoff
                     and record.control is launch.control)
            return stream
        finally:
            launch = ready = prompt = submitted = stream = record = None

    def _run(self):
        try:
            released = self._retire_and_prepare()
            self._released = released
            self._authorize(released)
            published = self._publish(released)
            launch = self._read_launch(released)
            ready = self._attach(published, launch)
            stream = self._receive(released, launch, ready)
            before = self._pins
            pins = delivery._Pins(
                before.dispatch, before.first_pins, before.approval, before.prepared, before.target, before.transfer_id,
                launch.handoff, stream.cookie, stream.peer_port, before.grant, before.ref, before.grant_deadline,
                before.io_deadline, before.outer_guard, before.grant_fence, before.canonical_guard, before.fence_current,
                before.stop, before.clock, before.expected, before.session, before.packet_sha256,
                before.application_observer, before.native_observer, before.usage_observer, before.disposal_observer,
                before.association, before.usage_policy, before.observe_submission, before.claude, before.google_turn,
            )
            record = self._services.acquisition
            delivery._Socket(record.peer, pins)
            self._checkpoint("return")
            ports = self._issued.context.ports
            delivery._validate_pins(pins, ports, self._current)
            self._guard()
            return delivery._RouteLoan(pins, ports, self._current, record.peer)
        finally:
            launch = ready = stream = before = pins = record = ports = None
