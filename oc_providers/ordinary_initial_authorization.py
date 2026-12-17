"""Issue one fixed initial grant from independently retained parent observations."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import Enum, auto
from hashlib import sha256
import math
import os
import threading
import time

from oc_claude.text_protocol import native_packet
from oc_google.text_protocol import prompt_packet

from . import ordinary_first_dispatch as dispatch
from . import ordinary_first_request as request
from . import ordinary_initial_cutover as cutover
from . import ordinary_text_delivery as delivery
from .catalog import DiscoveryUiMode, ResolvedLaunchPlan
from .contracts import ProviderIntegrityError
from .ordinary_composer import _BootMoment, _literal, _time_in_scope
from .ordinary_selected_route import PreparedSelectionApproval, project_ordinary_selected_route
from .prepared_route import PreparedRouteGrant, _digest, _opaque_id

_REFUSAL = "ordinary_initial_authorization_refused"


def _require(condition):
    if not condition:
        raise ProviderIntegrityError(_REFUSAL)


class _State(Enum):
    EMPTY = auto()
    PREPARED = auto()
    ISSUING = auto()
    ISSUED = auto()
    FAILED = auto()


@dataclass(frozen=True, slots=True, repr=False, kw_only=True)
class _Inputs:
    approval: PreparedSelectionApproval
    target: request.FirstWorkerTextTarget
    transfer_id: str
    expected: delivery._Authority
    cell: dispatch._FirstWriteScopeCell
    session: str
    packet_sha256: str
    application_observer: str
    native_observer: str
    usage_observer: str
    disposal_observer: str
    association: str
    usage_policy: delivery.result._UsagePolicy
    claude: delivery._ClaudeNative | None
    prepare: Callable
    accepted_spend: Callable
    observe_turn: Callable
    complete: Callable
    observe_submission: Callable
    clock: Callable[[], _BootMoment]
    read_before_issue: Callable[[cutover._Scope, cutover._Released], delivery._Authority]

    def __repr__(self):
        return "_Inputs(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False, kw_only=True)
class _IssuerAuthorityInputs:
    approval: PreparedSelectionApproval
    expected: delivery._Authority
    cell: dispatch._FirstWriteScopeCell
    read_before_issue: Callable[[cutover._Scope, cutover._Released], delivery._Authority]
    clock: Callable[[], _BootMoment]

    def __repr__(self):
        return "_IssuerAuthorityInputs(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False, kw_only=True)
class _RootTurnInputs:
    target: request.FirstWorkerTextTarget
    transfer_id: str
    session: str
    application_observer: str
    native_observer: str
    usage_observer: str
    disposal_observer: str
    association: str
    max_input: int
    max_output: int
    claude: delivery._ClaudeNative | None
    prepare: Callable
    accepted_spend: Callable
    observe_turn: Callable
    complete: Callable
    observe_submission: Callable

    def __repr__(self):
        return "_RootTurnInputs(<redacted>)"


def _derive_fixed_inputs(issuer_inputs, root_inputs):
    _require(type(issuer_inputs) is _IssuerAuthorityInputs and type(root_inputs) is _RootTurnInputs)
    delivery._authority(issuer_inputs.expected)
    provider = issuer_inputs.expected.binding.registration.provider
    _require(provider in ("google", "claude"))
    google = provider == "google"
    _require(delivery.number(root_inputs.max_input) and delivery.number(root_inputs.max_output))
    usage_policy = delivery.result._UsagePolicy(
        delivery._TOKENS, root_inputs.max_input, root_inputs.max_output, google,
    )
    if google:
        _require(root_inputs.claude is None and _opaque_id(root_inputs.session))
        packet = prompt_packet(root_inputs.session, _literal(delivery._PROMPT))
    else:
        claude = root_inputs.claude
        _require(type(claude) is delivery._ClaudeNative)
        packet = native_packet(
            _literal(delivery._PROMPT),
            session=root_inputs.session,
            challenge=claude.challenge,
            pipe_buf=delivery._CLAUDE_PIPE_BUF,
        )
    return _Inputs(
        approval=issuer_inputs.approval,
        target=root_inputs.target,
        transfer_id=root_inputs.transfer_id,
        expected=issuer_inputs.expected,
        cell=issuer_inputs.cell,
        session=root_inputs.session,
        packet_sha256=sha256(packet).hexdigest(),
        application_observer=root_inputs.application_observer,
        native_observer=root_inputs.native_observer,
        usage_observer=root_inputs.usage_observer,
        disposal_observer=root_inputs.disposal_observer,
        association=root_inputs.association,
        usage_policy=usage_policy,
        claude=root_inputs.claude,
        prepare=root_inputs.prepare,
        accepted_spend=root_inputs.accepted_spend,
        observe_turn=root_inputs.observe_turn,
        complete=root_inputs.complete,
        observe_submission=root_inputs.observe_submission,
        clock=issuer_inputs.clock,
        read_before_issue=issuer_inputs.read_before_issue,
    )


@dataclass(frozen=True, slots=True, repr=False)
class _Bound:
    job: dispatch._FirstDispatch
    started: dispatch._Started
    scope: cutover._Scope
    released: cutover._Released
    inputs: _Inputs
    approval: PreparedSelectionApproval
    activation: dispatch._FirstWriteScopeState

    def __repr__(self):
        return "_Bound(<redacted>)"


def _copy_approval(approval):
    _require(type(approval) is PreparedSelectionApproval and type(approval.plan) is ResolvedLaunchPlan)
    acknowledgements = approval.plan.acknowledged_digests
    _require(type(acknowledgements) is dict)
    _require(all(type(key) is str and _digest(value) for key, value in acknowledgements.items()))
    return replace(approval, plan=replace(approval.plan, acknowledged_digests=acknowledgements.copy()))


def _prepared_floor(bound):
    started, scope, released = bound.started, bound.scope, bound.released
    pins = started.pins
    dispatch._validate_pins(pins)
    submitted = dispatch._validate_consumed(started.submission, pins, started.collected, started.held)
    draft = started.submission.draft
    _require(type(started.sample) is int and submitted <= started.sample < pins.cutoff.nanoseconds)
    _require(pins.selection.context.placement.ui_mode is DiscoveryUiMode.FULL and draft.prompt == delivery._PROMPT)
    _require(_opaque_id(scope.owner_instance) and _opaque_id(scope.workspace)
             and _opaque_id(scope.proposal_epoch) and _digest(scope.prompt_sha256))
    _require(scope.selection is pins.selection
             and scope == cutover._Scope(pins.owner_instance, pins.workspace, pins.selection,
                                         pins.composer_pins.proposal_epoch, draft.digest))
    _require(type(released) is cutover._Released and released.scope is scope
             and released.guards_released is True and _digest(released.guard_release_sha256))
    retired = released.retired
    _require(type(retired) is cutover._Retired and retired.scope is scope and retired.complete is True)
    selection = pins.selection
    prepared = dispatch._PreparedObservation(
        selection.context.request_id, selection.event_id, selection.context.placement_digest,
        retired.retirement_id, retired.receipt_sha256, released.placement_digest, released.worker_incarnation,
        released.empty_generation_sha256, retired.retired_at, released.prepared_at,
    )
    return dispatch._prepared_floor(started, bound.approval, prepared)


def _validate_route(bound, admission_digest):
    started, inputs = bound.started, bound.inputs
    selection = started.pins.selection
    project_ordinary_selected_route(started.collected, held=started.held, selection=selection, approval=bound.approval)
    binding = bound.approval.binding
    delivery._authority(inputs.expected)
    _require(inputs.expected.binding == binding and inputs.expected.owner_instance == started.pins.owner_instance
             and inputs.expected.credential_generation == binding.registration.generation)
    _require(binding.auth_mode == "subscription" and binding.registration.provider == selection.target.kind
             and binding.config_digest == admission_digest)
    request._validate_target(inputs.target)
    _require(_opaque_id(inputs.transfer_id))
    approved = request.ApprovedFirstWorkerTurn(
        bound.approval, selection, started.submission.row, bound.scope.prompt_sha256, inputs.transfer_id, inputs.target,
    )
    request._validate_submission(started.submission, approved)


def _validate_profile(inputs):
    operations = (inputs.prepare, inputs.accepted_spend, inputs.observe_turn, inputs.complete,
                  inputs.observe_submission, inputs.clock, inputs.read_before_issue)
    _require(all(callable(port) for port in operations) and len({id(port) for port in operations}) == len(operations))
    observers = (inputs.application_observer, inputs.native_observer, inputs.usage_observer, inputs.disposal_observer)
    _require(all(_opaque_id(value) for value in (*observers, inputs.session, inputs.association)))
    _require(inputs.native_observer not in (inputs.application_observer, inputs.usage_observer))
    _require(_digest(inputs.packet_sha256))
    google = inputs.expected.binding.registration.provider == "google"
    delivery._check_policy(inputs.usage_policy, google)
    if google:
        packet = prompt_packet(inputs.session, _literal(delivery._PROMPT))
        _require(inputs.claude is None and sha256(packet).hexdigest() == inputs.packet_sha256)
    else:
        delivery._claude_profile(inputs)


class _InitialAuthorization:
    """The parent retains this slot until it has reconciled any grant, including on failure."""

    def __init__(self, *, stop, io_deadline, admission_digest, outer_guard, grant_fence, canonical_guard):
        self._pid = os.getpid()
        self._thread = threading.current_thread()
        self._guards = outer_guard, grant_fence, canonical_guard
        _require(all(type(lock) is delivery._LOCK for lock in self._guards) and len(set(self._guards)) == 3)
        _require(type(stop) is threading.Event and type(io_deadline) is float and math.isfinite(io_deadline))
        _require(_digest(admission_digest))
        self._stop = stop
        self._deadline = io_deadline
        self._admission = admission_digest
        self._state = _State.EMPTY
        self._busy = self._poisoned = False
        self._bound = self.grant = None

    def __repr__(self):
        return "_InitialAuthorization(<redacted>)"

    def _actor(self):
        _require(os.getpid() == self._pid and threading.current_thread() is self._thread)

    def _enter(self):
        self._actor()
        if self._busy:
            self._poisoned = True
            raise ProviderIntegrityError(_REFUSAL)
        _require(self._state not in (_State.ISSUED, _State.FAILED))
        self._busy = True

    def _bind_with(self, job, scope, released, make_inputs):
        self._enter()
        prepared = False
        try:
            _require(self._state is _State.EMPTY and type(job) is dispatch._FirstDispatch)
            inputs = make_inputs()
            _require(type(inputs) is _Inputs and type(inputs.cell) is dispatch._FirstWriteScopeCell)
            bound = _Bound(job, job._state, scope, released, inputs, _copy_approval(inputs.approval), inputs.cell.state)
            self._bound = bound
            self._guard(bound)
            _require(type(scope) is cutover._Scope and type(released) is cutover._Released
                     and released.scope is scope and released.guards_released is True)
            prepared = True
            return
        except Exception:
            pass
        finally:
            self._state = _State.PREPARED if prepared and not self._poisoned else _State.FAILED
            self._busy = False
        raise ProviderIntegrityError(_REFUSAL) from None

    def bind(self, job, scope, released, inputs):
        """Called inside the parent's prepare port after the generation guards are released."""
        self._bind_with(job, scope, released, lambda: inputs)

    def _guard(self, bound):
        self._actor()
        _require(self._busy and not self._poisoned and self._bound is bound)
        _require(not threading.Event.is_set(self._stop) and not any(lock.locked() for lock in self._guards))
        job, inputs = bound.job, bound.inputs
        job._returned()
        _require(type(bound.started) is dispatch._Started and job._state is bound.started
                 and not job._active and job._violations == 0)
        _require(inputs.cell.state is bound.activation)
        _require(delivery._check_cell(inputs.cell, inputs.expected, None).active is True)
        delivery._authority(inputs.expected)
        _require(time.monotonic() < min(self._deadline, inputs.expected.grant_deadline))
        _require(cutover._same_plan(inputs.approval.plan, bound.approval.plan))

    def _sample(self, bound):
        self._guard(bound)
        sample = bound.inputs.clock()
        self._guard(bound)
        now = _time_in_scope(sample, bound.started.pins.cutoff)
        _require(now >= self._floor)
        self._floor = now

    def _read(self, bound):
        self._sample(bound)
        current = bound.inputs.read_before_issue(bound.scope, bound.released)
        self._guard(bound)
        self._sample(bound)
        delivery._authority(current)
        _require(current == bound.inputs.expected)

    def _issue(self, bound):
        inputs = bound.inputs
        self._guard(bound)
        self._floor = _prepared_floor(bound)
        _validate_route(bound, self._admission)
        _validate_profile(inputs)
        self._read(bound)
        expected = inputs.expected
        checker = dispatch._FenceFirstWriteCurrent(
            expected.binding, expected.operation, self._pid, self._thread, self._stop, inputs.cell,
        )
        self.grant = PreparedRouteGrant(
            expected.binding, fence=self._guards[1], pending_stop=self._stop,
            current_binding=checker, deadline=expected.grant_deadline,
        )
        self._sample(bound)
        self.grant.require_prepared(self.grant.reference, expected.binding)
        self._sample(bound)
        self._read(bound)
        ports = delivery._Ports(inputs.prepare, inputs.accepted_spend, inputs.observe_turn, inputs.complete)
        context = cutover._JustIssued(
            expected, *self._guards, checker, inputs.session, inputs.packet_sha256, inputs.application_observer,
            inputs.native_observer, inputs.usage_observer, inputs.disposal_observer, inputs.association,
            inputs.usage_policy, inputs.observe_submission, inputs.clock, inputs.claude, ports,
        )
        issued = cutover._Issued(
            bound.scope, bound.released, _copy_approval(bound.approval), self.grant, inputs.target,
            inputs.transfer_id, context,
        )
        self._guard(bound)
        return issued

    def __call__(self, job, scope, released):
        self._enter()
        try:
            _require(self._state is _State.PREPARED)
            self._state = _State.ISSUING
            bound = self._bound
            _require(bound.job is job and bound.scope is scope and bound.released is released)
            issued = self._issue(bound)
            self._state = _State.ISSUED
            return issued
        except Exception:
            pass
        finally:
            if self._state is not _State.ISSUED:
                self._state = _State.FAILED
            self._busy = False
        raise ProviderIntegrityError(_REFUSAL) from None


def _bind_prepared_release(slot, job, scope, released, *, issuer_inputs, root_inputs):
    """Derive fixed-turn inputs and bind one prepared release under the slot owner's transaction."""
    _require(type(slot) is _InitialAuthorization)
    slot._bind_with(job, scope, released, lambda: _derive_fixed_inputs(issuer_inputs, root_inputs))
    return released
