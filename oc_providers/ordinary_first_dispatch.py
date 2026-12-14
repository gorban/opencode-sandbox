"""Seal the first owned worker request before a later provider write."""

from contextlib import contextmanager, nullcontext, suppress
from dataclasses import dataclass, replace
from enum import Enum, auto
from hashlib import sha256
import json
import math
from os import getpid
import re
from threading import Event, Lock, current_thread
from types import MethodType
import time
from typing import Callable, Literal, Protocol, cast

from oc_claude.text_protocol import native_packet
from oc_google.text_protocol import PROMPT_ID, prompt_packet

from .catalog import DiscoveryUiMode
from .contracts import (
    AUTH_MODES, PROVIDERS, ActiveBinding, ProviderIntegrityError, is_valid_instance_label, is_valid_model_slug,
)
from .ordinary_composer import (
    _BootMoment, _Composer, _DraftRender, _Owner, _Pins, _Submission,
    _check_pins, _check_submission_route, _literal, _time_in_scope, _valid_moment,
)
from .ordinary_discovery_config import StockDiscoveryConfig
from . import ordinary_exposure_reservation as _reservation
from .exposure_accounting import PoolBinding, _valid_binding
from . import ordinary_generation_switch as _switch
from .ordinary_first_request import (
    ApprovedFirstWorkerTurn, FirstWorkerTextTarget, ObservedFirstWorkerRequest,
    VerifiedFirstWorkerRequest, _validate_selection, _validate_target, verify_ordinary_first_request,
)
from .ordinary_selected_route import (
    HeldOrdinaryDiscovery, OrdinarySelection, PreparedSelectionApproval,
    _resolve_ordinary_row, _validate_plan, project_ordinary_selected_route,
)
from .prepared_route import PreparedRouteBinding, PreparedRouteGrant, PreparedRouteGrantRef, _digest, _opaque_id

_REFUSAL = "ordinary_first_dispatch_refused"
_MAX_FIRST_WRITE_NS = 285_000_000_000
_CLAUDE_NATIVE_ID = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)


def _require(condition: bool) -> None:
    if not condition:
        raise ProviderIntegrityError(_REFUSAL) from None


@dataclass(frozen=True, slots=True, repr=False)
class _FirstWritePins:
    owner_instance: str
    workspace: str
    selection: OrdinarySelection
    composer_pins: _Pins
    cutoff: _BootMoment

    def __repr__(self) -> str:
        return "_FirstWritePins(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _PreparedObservation:
    request_id: str
    event_id: str
    discovery_placement_digest: str
    discovery_retirement_id: str
    retirement_receipt_sha256: str
    prepared_placement_digest: str
    worker_incarnation: str
    empty_generation_sha256: str
    retired_at: _BootMoment
    prepared_at: _BootMoment

    def __repr__(self) -> str:
        return "_PreparedObservation(<redacted>)"


_Phase = Literal["start", "ready", "capture", "write_preflight", "write_return"]
_ReplacementPhase = Literal["replacement_start", "replacement_ready", "replacement_capture"]
_REPLACEMENT_READY: _ReplacementPhase = "replacement_ready"
_REPLACEMENT_CAPTURE: _ReplacementPhase = "replacement_capture"


class _FirstWriteCurrent(Protocol):
    def __call__(self, pins: _FirstWritePins, phase: _Phase, /,
                 prepared: _PreparedObservation | None) -> _BootMoment:
        ...


@dataclass(frozen=True, slots=True, repr=False)
class _ReplacementPins:
    handoff_id: str
    transaction: str
    foreground: str
    workspace: str
    attempt: str
    switch_pins: _switch._SwitchPins

    def __repr__(self) -> str:
        return "_ReplacementPins(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ClaimedReplacement:
    handoff_id: str
    owner_instance: str
    foreground: str
    workspace: str
    attempt: str
    consumed: _switch._Consumed
    release: _switch._Release
    switch_started_at: _BootMoment
    release_received_at: _BootMoment

    def __repr__(self) -> str:
        return "_ClaimedReplacement(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReplacementProvenance:
    handoff_id: str
    transaction: str
    owner_instance: str
    foreground: str
    workspace: str
    attempt: str
    switch_pins: _switch._SwitchPins
    release: _switch._Release
    switch_started_at: _BootMoment
    release_received_at: _BootMoment

    def __repr__(self) -> str:
        return "_ReplacementProvenance(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReplacementReadback:
    evidence: _ReplacementProvenance
    phase: _ReplacementPhase
    prepared: _PreparedObservation | None
    moment: _BootMoment
    foreground_current: bool
    continuous: bool
    stopped: bool
    successor_eligible: bool

    def __repr__(self) -> str:
        return "_ReplacementReadback(<redacted>)"


class _ClaimReplacement(Protocol):
    def __call__(self, pins: _FirstWritePins, replacement: _ReplacementPins, /) -> _ClaimedReplacement:
        ...


class _ReplacementCurrent(Protocol):
    def __call__(self, evidence: _ReplacementProvenance, phase: _ReplacementPhase,
                 prepared: _PreparedObservation | None, /) -> _ReplacementReadback:
        ...


@dataclass(frozen=True, slots=True, repr=False)
class _SuccessorLease:
    release: _switch._Release
    handoff_id: str
    owner_instance: str
    attempt: str
    operation: str
    prior_pool: PoolBinding
    canonical_scope: str

    def __repr__(self) -> str:
        return "_SuccessorLease(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _SuccessorPermit:
    lease: _SuccessorLease
    prior_binding: PreparedRouteBinding
    prior_operation: str
    prior_transfer_commitment: str
    prior_native_session: str
    holder: str
    native_session: str
    native_challenge: str | None
    transfer_id: str
    transfer_commitment: str
    grant_commitment: str
    credential_generation: str
    endpoint_commitment: str
    empty_generation_sha256: str

    def __repr__(self) -> str:
        return "_SuccessorPermit(<redacted>)"


_SuccessorPhase = Literal["successor_preflight", "successor_return"]


@dataclass(frozen=True, slots=True, repr=False)
class _SuccessorCurrentReadback:
    permit: _SuccessorPermit
    provenance: _ReplacementProvenance
    prepared: _PreparedObservation
    phase: _SuccessorPhase
    moment: _BootMoment
    scopes: _switch._ScopeProof
    foreground_current: bool
    custody_current: bool
    continuous: bool
    stopped: bool

    def __repr__(self) -> str:
        return "_SuccessorCurrentReadback(<redacted>)"


class _SuccessorCurrent(Protocol):
    def __call__(self, permit: _SuccessorPermit, provenance: _ReplacementProvenance,
                 prepared: _PreparedObservation, phase: _SuccessorPhase, /) -> _SuccessorCurrentReadback:
        ...


class _Status(Enum):
    FRESH = auto()
    CLOSED = auto()
    QUARANTINED = auto()


@dataclass(frozen=True, slots=True, repr=False)
class _Started:
    pins: _FirstWritePins
    submission: _Submission
    collected: StockDiscoveryConfig
    held: HeldOrdinaryDiscovery
    sample: int

    def __repr__(self) -> str:
        return "_Started(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _Ready:
    pins: _FirstWritePins
    submission: _Submission
    approved: ApprovedFirstWorkerTurn
    prepared: _PreparedObservation
    sample: int
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef

    def __repr__(self) -> str:
        return "_Ready(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _NativePrompt:
    binding: PreparedRouteBinding
    request_id: str
    event_id: str
    transfer_id: str
    holder: str
    attempt: str
    operation: str
    session: str
    challenge: str | None = None

    def __repr__(self) -> str:
        return "_NativePrompt(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _NativePromptCommitment:
    holder: str
    attempt: str
    operation: str
    packet_sha256: str
    native_return_sha256: str

    def __repr__(self) -> str:
        return "_NativePromptCommitment(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _Sealed:
    pins: _FirstWritePins
    prepared: _PreparedObservation
    verified: VerifiedFirstWorkerRequest
    sample: int
    body_readback: "_OriginalWorkerBodyReadback | None"
    native_prompt: _NativePromptCommitment | None
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef

    def __repr__(self) -> str:
        return "_Sealed(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _OriginalWorkerBodyReadback:
    observation_id: str
    observer_id: str
    worker_transfer_commitment: str
    advance_request_id: str
    selection_event_id: str
    transfer_id: str
    binding: PreparedRouteBinding
    frame_sha256: str
    body_start: int
    body_end: int
    body_sha256: str

    def __repr__(self) -> str:
        return "_OriginalWorkerBodyReadback(<redacted>)"


def _validate_original_body(raw: bytes, verified: VerifiedFirstWorkerRequest,
                            observed: _OriginalWorkerBodyReadback) -> None:
    _require(type(observed) is _OriginalWorkerBodyReadback)
    _require(_opaque_id(observed.observation_id) and _opaque_id(observed.observer_id)
             and _digest(observed.worker_transfer_commitment)
             and observed.advance_request_id == verified.request_id
             and observed.selection_event_id == verified.event_id
             and observed.transfer_id == verified.transfer_id
             and observed.binding == verified.binding
             and observed.frame_sha256 == verified.request_sha256)
    boundary = raw.find(b"\r\n\r\n") + 4
    _require(boundary >= 4 and type(observed.body_start) is int and type(observed.body_end) is int
             and observed.body_start == boundary and observed.body_end == len(raw)
             and boundary < len(raw) and _digest(observed.body_sha256)
             and sha256(raw[boundary:]).hexdigest() == observed.body_sha256)


def _native_return_commitment(
    provider: str, holder: str, attempt: str, operation: str, worker_transfer_commitment: str,
    session: str, correlation: str, packet_sha256: str,
) -> str:
    return _reservation._commitment("ordinary-initial-native-return-v1", _native_return_fields(
        provider, holder, attempt, operation, worker_transfer_commitment, session, correlation, packet_sha256,
    ))


def _replacement_native_return_commitment(
    provider: str, holder: str, attempt: str, operation: str, worker_transfer_commitment: str,
    session: str, correlation: str, packet_sha256: str,
) -> str:
    return _reservation._commitment("ordinary-replacement-native-return-v1", _native_return_fields(
        provider, holder, attempt, operation, worker_transfer_commitment, session, correlation, packet_sha256,
    ))


def _native_return_fields(
    provider: str, holder: str, attempt: str, operation: str, worker_transfer_commitment: str,
    session: str, correlation: str, packet_sha256: str,
) -> list[str]:
    _require(type(provider) is str and provider in ("google", "claude"))
    _require(all(_opaque_id(value) for value in (holder, attempt, session, correlation)))
    _require(all(_digest(value) for value in (operation, worker_transfer_commitment, packet_sha256)))
    if provider == "google":
        _require(correlation == str(PROMPT_ID))
    else:
        _require(_CLAUDE_NATIVE_ID.fullmatch(session) is not None
                 and _CLAUDE_NATIVE_ID.fullmatch(correlation) is not None
                 and session != correlation)
    return [provider, holder, attempt, operation, worker_transfer_commitment, session, correlation, packet_sha256]


def _seal_native_prompt(ready: "_Ready | _ReplacementReady", verified: VerifiedFirstWorkerRequest,
                        body_readback: _OriginalWorkerBodyReadback | None,
                        native: _NativePrompt | None) -> _NativePromptCommitment | None:
    if native is None:
        return None
    _require(body_readback is not None and type(native) is _NativePrompt)
    _require(all(_opaque_id(value) for value in (
        native.request_id, native.event_id, native.transfer_id, native.holder, native.attempt, native.session,
    )) and _digest(native.operation))
    _require(native.binding is verified.binding and native.request_id == verified.request_id
             and native.event_id == verified.event_id and native.transfer_id == verified.transfer_id)
    prompt = ready.submission.draft.prompt
    literal = _literal(prompt)
    _require(bool(literal.strip()) and sha256(prompt).hexdigest() == verified.prompt_sha256)
    provider = verified.binding.registration.provider
    if provider == "google":
        _require(native.challenge is None)
        correlation = str(PROMPT_ID)
        packet = prompt_packet(native.session, literal)
    else:
        _require(provider == "claude" and type(native.challenge) is str and native.challenge != native.session)
        correlation = native.challenge
        # The writer separately checks its physical PIPE_BUF.
        packet = native_packet(literal, session=native.session, challenge=correlation, pipe_buf=4096)
    packet_sha256 = sha256(packet).hexdigest()
    domain_commitment = (_native_return_commitment if type(ready) is _Ready
                         else _replacement_native_return_commitment)
    native_return_sha256 = domain_commitment(
        provider, native.holder, native.attempt, native.operation, body_readback.worker_transfer_commitment,
        native.session, correlation, packet_sha256,
    )
    return _NativePromptCommitment(native.holder, native.attempt, native.operation, packet_sha256, native_return_sha256)


_RegistrationProjection = tuple[str, str, str, str, str]
_BindingProjection = tuple[str, str, str, str, str, str, str, str, str, str, str, str, str | None]


@dataclass(frozen=True, slots=True, repr=False)
class _ReplacementBodyReadback:
    observation_id: str
    observer_id: str
    worker_transfer_commitment: str
    advance_request_id: str
    selection_event_id: str
    transfer_id: str
    binding: _BindingProjection
    frame_sha256: str
    body_start: int
    body_end: int
    body_sha256: str

    def __repr__(self) -> str:
        return "_ReplacementBodyReadback(<redacted>)"


def _replacement_registration_projection(registration: ActiveBinding) -> _RegistrationProjection:
    _require(type(registration) is ActiveBinding)
    provider = registration.provider
    registration_id = registration.registration_id
    generation = registration.generation
    label = registration.label
    selection_epoch = registration.selection_epoch
    _require(type(provider) is str and provider in PROVIDERS
             and _opaque_id(registration_id) and _opaque_id(generation)
             and is_valid_instance_label(label) and _opaque_id(selection_epoch))
    return provider, registration_id, generation, label, selection_epoch


def _replacement_binding_projections(
    *bindings: PreparedRouteBinding, policy_length: int | None = None,
) -> tuple[int, tuple[_BindingProjection, ...]]:
    # Aliases share reads only within this checkpoint. Cache by identity because
    # a live binding's equality and hashing would read its fields again.
    registrations: list[tuple[ActiveBinding, _RegistrationProjection]] = []
    captured: list[tuple[PreparedRouteBinding, _BindingProjection]] = []
    projections: list[_BindingProjection] = []
    for binding in bindings:
        _require(type(binding) is PreparedRouteBinding)
        projection = next((slots for source, slots in captured if source is binding), None)
        if projection is None:
            registration = binding.registration
            registration_slots = next(
                (slots for source, slots in registrations if source is registration), None,
            )
            if registration_slots is None:
                registration_slots = _replacement_registration_projection(registration)
                registrations.append((registration, registration_slots))
            auth_mode = binding.auth_mode
            model = binding.model
            route_policy = binding.route_policy
            worker_incarnation = binding.worker_incarnation
            turn = binding.turn
            config_digest = binding.config_digest
            placement_digest = binding.placement_digest
            exposure_digest = binding.exposure_digest
            _require(type(auth_mode) is str and auth_mode in AUTH_MODES
                     and is_valid_model_slug(model) and type(route_policy) is str
                     and _opaque_id(worker_incarnation) and _opaque_id(turn)
                     and _digest(config_digest) and _digest(placement_digest)
                     and (exposure_digest is None or _digest(exposure_digest)))
            if policy_length is None:
                policy_length = len(route_policy)
            _require(len(route_policy) == policy_length)
            projection = (*registration_slots, auth_mode, model, route_policy, worker_incarnation,
                          turn, config_digest, placement_digest, exposure_digest)
            captured.append((binding, projection))
        projections.append(projection)
    _require(policy_length is not None)
    return policy_length, tuple(projections)


@dataclass(frozen=True, slots=True, repr=False)
class _FirstWriteScopeState:
    active: bool
    operation: str
    binding: PreparedRouteBinding
    lease: _SuccessorLease | None = None

    def __repr__(self) -> str:
        return "_FirstWriteScopeState(<redacted>)"


@dataclass(slots=True, repr=False)
class _FirstWriteScopeCell:
    state: _FirstWriteScopeState

    def __repr__(self) -> str:
        return "_FirstWriteScopeCell(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _FenceFirstWriteCurrent:
    binding: PreparedRouteBinding
    operation: str
    pid: int
    thread: object
    stop: Event
    cell: _FirstWriteScopeCell
    lease: _SuccessorLease | None = None

    def __repr__(self) -> str:
        return "_FenceFirstWriteCurrent(<redacted>)"

    def __call__(self) -> PreparedRouteBinding:
        _require(type(self) is _FenceFirstWriteCurrent and getpid() == self.pid
                 and current_thread() is self.thread and type(self.stop) is Event
                 and not Event.is_set(self.stop) and type(self.cell) is _FirstWriteScopeCell)
        state = self.cell.state
        _require(type(state) is _FirstWriteScopeState and state.active is True
                 and state.lease is self.lease
                 and (self.lease is None or type(self.lease) is _SuccessorLease)
                 and type(state.operation) is str and type(self.operation) is str
                 and state.operation == self.operation)
        _check_write_binding(state.binding)
        _check_write_binding(self.binding)
        _require(state.binding == self.binding)
        return self.binding


def _check_write_binding(binding: PreparedRouteBinding) -> None:
    _require(type(binding) is PreparedRouteBinding)
    PreparedRouteBinding.__post_init__(binding)


class _ApplicationScope(Enum):
    PRE_WRITE_PROVIDER_APPLICATION_PLAINTEXT = auto()


class _ApplicationPhase(Enum):
    FIRST_INFERENCE = auto()


class _ApplicationShape(Enum):
    SINGLE_LITERAL_TEXT = auto()


@dataclass(frozen=True, slots=True, repr=False)
class _FirstWriteOffer:
    packet: bytes
    declared_size: int
    packet_sha256: str

    def __repr__(self) -> str:
        return "_FirstWriteOffer(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ObservedApplication:
    observation_id: str
    observer_id: str
    owner_instance: str
    holder: str
    attempt: str
    operation: str
    request_id: str
    event_id: str
    binding: PreparedRouteBinding
    credential_generation: str
    transfer_id: str
    transfer_commitment: str
    grant_commitment: str
    endpoint_commitment: str
    transport_identity: str
    transport_transform: str
    worker_frame_sha256: str
    worker_body_sha256: str
    prompt_sha256: str
    local_handoffs: tuple[str, ...]
    provider_application_request_sha256: str
    provider_application_size: int
    model: str
    scope: _ApplicationScope
    phase: _ApplicationPhase
    shape: _ApplicationShape
    tool_free: bool
    prior_history_count: int
    prior_provider_request_count: int
    admitted_provider_request_count: int
    extra_provider_request_count: int

    def __repr__(self) -> str:
        return "_ObservedApplication(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ProviderWriteAcceptance:
    observer_id: str
    acceptance_id: str
    attempt: str
    operation: str
    endpoint_commitment: str
    transport_identity: str
    transport_transform: str
    provider_application_request_sha256: str
    accepted_count: int
    accepted_at: _BootMoment

    def __repr__(self) -> str:
        return "_ProviderWriteAcceptance(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _LoanRelease:
    attempt: str
    operation: str
    acquisition_id: str
    retired: bool

    def __repr__(self) -> str:
        return "_LoanRelease(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _BorrowedLoan:
    held: _reservation.HeldExposureAppend
    acquisition_id: str
    release: Callable[[], None]
    readback: Callable[[], _LoanRelease]

    def __repr__(self) -> str:
        return "_BorrowedLoan(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _FirstWriteContinuity:
    check: Callable[[], None]
    observe: Callable[[], _reservation._BaseHead | _reservation._WitnessHead]
    stage: Callable[[_reservation._Proposal], _reservation._WitnessHead]
    commit: Callable[[_reservation._WitnessHead], _reservation._WitnessHead]

    def __repr__(self) -> str:
        return "_FirstWriteContinuity(<redacted>)"

    def readback(self) -> _reservation._BaseHead | _reservation._WitnessHead:
        self.check()
        observed = self.observe()
        self.check()
        return observed

    def prepare(self, proposal: _reservation._Proposal) -> _reservation._WitnessHead:
        self.check()
        prepared = self.stage(proposal)
        self.check()
        return prepared

    def complete(self, prepared: _reservation._WitnessHead) -> _reservation._WitnessHead:
        self.check()
        committed = self.commit(prepared)
        self.check()
        return committed


_FIRST_WRITE_CONTINUITY_METHODS = (
    ("readback", _FirstWriteContinuity.readback),
    ("prepare", _FirstWriteContinuity.prepare),
    ("complete", _FirstWriteContinuity.complete),
)


def _validate_first_write_continuity(adapter: _FirstWriteContinuity) -> None:
    _require(type(adapter) is _FirstWriteContinuity)
    namespace = _FirstWriteContinuity.__dict__
    _require("__getattr__" not in namespace and "__getattribute__" not in namespace)
    for name, pinned in _FIRST_WRITE_CONTINUITY_METHODS:
        _require(namespace.get(name) is pinned)
        bound = getattr(adapter, name)
        _require(type(bound) is MethodType and bound.__self__ is adapter and bound.__func__ is pinned)


@dataclass(frozen=True, slots=True, repr=False)
class _FirstWritePorts:
    acquire_loan: Callable[[], _BorrowedLoan]
    expected_held: _reservation.HeldExposureAppend
    held_current: object
    held_measure: object
    held_continuity: _FirstWriteContinuity
    sink: Callable[[bytes], int]
    observe_acceptance: Callable[[], _ProviderWriteAcceptance]
    clock: Callable[[], _BootMoment]
    check_phase: Callable[[str], None]

    def __repr__(self) -> str:
        return "_FirstWritePorts(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _HeldFirstWrite:
    owner_instance: str
    holder: str
    attempt: str
    operation: str
    binding: PreparedRouteBinding
    request_id: str
    event_id: str
    transfer_id: str
    transfer_commitment: str
    body_readback: _OriginalWorkerBodyReadback
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef
    grant_commitment: str
    grant_fence: object
    outer_guard: object
    canonical_guard: object
    fence_current: _FenceFirstWriteCurrent
    scope_cell: _FirstWriteScopeCell
    stop: Event
    prior_pool: PoolBinding
    intent: _reservation.ReservationIntent
    cohort: str
    reserved_usage: int
    credential_generation: str
    endpoint_commitment: str
    transport_identity: str
    transport_transform: str
    egress_evidence: str
    provider_application_request_sha256: str
    provider_application_size: int
    observer_id: str
    observation_id: str
    acceptance_observer_id: str
    local_handoffs: tuple[str, ...]
    cutoff: _BootMoment
    ports: _FirstWritePorts

    def __repr__(self) -> str:
        return "_HeldFirstWrite(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _FirstWriteReceipt:
    binding: PreparedRouteBinding
    owner_instance: str
    holder: str
    attempt: str
    operation: str
    durable_spend_receipt: str
    first_write_receipt: str
    provider_application_sha256: str
    grant_commitment: str
    endpoint_commitment: str
    accepted_at: _BootMoment
    recorded_reservation: _reservation.RecordedReservation
    original_worker_transfer_commitment: str
    native_return_sha256: str

    def __repr__(self) -> str:
        return "_FirstWriteReceipt(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _SuccessorWriteReceipt:
    receipt: _FirstWriteReceipt
    permit: _SuccessorPermit
    provenance: _ReplacementProvenance

    def __repr__(self) -> str:
        return "_SuccessorWriteReceipt(<redacted>)"


class _LoanCustody(Enum):
    UNACQUIRED = auto()
    LIVE = auto()
    RELEASED = auto()
    UNKNOWN = auto()


@dataclass(slots=True, repr=False)
class _Attempting:
    sealed: "_Sealed | _ReplacementWriteSeal"
    held: _HeldFirstWrite
    packet: bytes | None
    last_sample: int
    violation_floor: int
    loan: _BorrowedLoan | None = None
    loan_custody: _LoanCustody = _LoanCustody.UNACQUIRED
    reservation_may_have_begun: bool = False
    sink_may_have_begun: bool = False
    reservation_used: bool = False
    sink_used: bool = False
    recorded: _reservation.RecordedReservation | None = None
    sink_before: int | None = None
    sink_after: int | None = None
    grant_scope_exited: bool = True
    grant_retired: bool = False

    def __repr__(self) -> str:
        return "_Attempting(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _Quarantine:
    binding: PreparedRouteBinding
    attempt: str
    operation: str
    reservation_may_have_begun: bool
    sink_may_have_begun: bool
    durable_spend_receipt: str | None
    loan_custody: _LoanCustody

    def __repr__(self) -> str:
        return "_Quarantine(<redacted>)"


class _FirstWriteRefused(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_first_write_refused")


class _FirstWriteUncertain(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_first_write_uncertain")


def _grant_commitment(ref: PreparedRouteGrantRef) -> str:
    _require(type(ref) is PreparedRouteGrantRef and _opaque_id(ref.value) and ref.value.isascii())
    return sha256(b"ordinary-first-write-grant-v1\0" + ref.value.encode("ascii")).hexdigest()


def _distinct_digests(values: tuple[str, ...]) -> None:
    _require(all(_digest(value) for value in values) and len(set(values)) == len(values))


def _validate_first_write_ports(held: _HeldFirstWrite) -> None:
    ports = held.ports
    _require(type(ports) is _FirstWritePorts and all(callable(port) for port in (
        ports.acquire_loan, ports.sink, ports.observe_acceptance, ports.clock, ports.check_phase,
    )))
    leaf = ports.expected_held
    _require(type(leaf) is _reservation.HeldExposureAppend
             and leaf._pid == getpid() and leaf._thread is current_thread()
             and leaf._used is False and leaf._reentered is False
             and leaf._current is ports.held_current and leaf._measure is ports.held_measure
             and leaf._continuity is ports.held_continuity
             and leaf._authority.intent is held.intent and leaf._authority.cutoff == held.cutoff)
    _validate_first_write_continuity(ports.held_continuity)


def _write_fences_available(held: _HeldFirstWrite) -> bool:
    lock_type = type(Lock())
    fences = (held.grant_fence, held.outer_guard, held.canonical_guard)
    return (
        all(type(fence) is lock_type for fence in fences)
        and held.grant._fence is held.grant_fence
        and len({id(fence) for fence in fences}) == len(fences)
        and held.outer_guard.locked() and not held.grant_fence.locked()
        and not held.canonical_guard.locked()
    )


def _validate_native_handoffs(
    sealed: "_Sealed | _ReplacementWriteSeal", handoffs: tuple[str, ...],
) -> _NativePromptCommitment:
    provider = sealed.verified.binding.registration.provider
    commitment = sealed.native_prompt
    _require(type(commitment) is _NativePromptCommitment and _digest(commitment.packet_sha256)
             and provider in ("google", "claude"))
    count = 1 if provider == "google" else 2
    # Claude's SDK slot is matched separately with the independent observation.
    _require(type(handoffs) is tuple and len(handoffs) == count
             and all(_digest(value) for value in handoffs) and handoffs[-1] == commitment.packet_sha256)
    return commitment


def _validate_first_write_scope(sealed: "_Sealed | _ReplacementWriteSeal", held: _HeldFirstWrite) -> None:
    _require(type(held) is _HeldFirstWrite)
    lease = None
    if type(sealed) is _Sealed:
        _require(type(sealed.body_readback) is _OriginalWorkerBodyReadback
                 and held.body_readback is sealed.body_readback)
    else:
        _validate_successor_write_scope(sealed, held)
        lease = sealed.permit.lease
    commitment = _validate_native_handoffs(sealed, held.local_handoffs)
    verified = sealed.verified
    _require(_opaque_id(held.holder) and _opaque_id(held.attempt) and _digest(held.operation)
             and held.holder == commitment.holder and held.attempt == commitment.attempt
             and held.operation == commitment.operation)
    _require(held.owner_instance == sealed.pins.owner_instance
             and held.binding == verified.binding and held.request_id == verified.request_id
             and held.event_id == verified.event_id and held.transfer_id == verified.transfer_id
             and held.grant is sealed.grant and held.ref is sealed.ref
             and held.grant_commitment == _grant_commitment(sealed.ref))
    _require(held.transfer_commitment == sealed.body_readback.worker_transfer_commitment)
    _require(all(_opaque_id(value) for value in (
        held.owner_instance, held.transfer_id,
        held.credential_generation, held.cohort, held.observer_id,
        held.observation_id, held.acceptance_observer_id, held.egress_evidence,
    )))
    _require(type(held.reserved_usage) is int and held.reserved_usage > 0
             and type(held.provider_application_size) is int
             and 1 <= held.provider_application_size <= 131_072)
    _require(type(held.prior_pool) is PoolBinding and type(held.intent) is _reservation.ReservationIntent
             and held.intent.route == held.binding and held.intent.pool == held.prior_pool
             and held.intent.operation == held.operation and held.intent.owner == held.owner_instance
             and held.intent.cohort == held.cohort and held.intent.reserved_usage == held.reserved_usage
             and held.intent.grant_commitment == held.grant_commitment
             and held.intent.worker_transfer_commitment == held.transfer_commitment
             and held.intent.worker_body_sha256 == held.body_readback.body_sha256)
    _require(_valid_moment(held.cutoff) and held.cutoff == sealed.pins.cutoff
             and type(held.stop) is Event and not Event.is_set(held.stop))
    _require(type(held.grant) is PreparedRouteGrant and held.grant._pending_stop is held.stop
             and held.grant._current_binding is held.fence_current)
    _require(type(held.fence_current) is _FenceFirstWriteCurrent
             and held.fence_current.lease is lease
             and held.fence_current.pid == getpid()
             and held.fence_current.thread is current_thread()
             and held.fence_current.binding == held.binding
             and held.fence_current.operation == held.operation
             and held.fence_current.stop is held.stop
             and held.fence_current.cell is held.scope_cell)
    _require(_write_fences_available(held))
    _distinct_digests((
        verified.request_sha256, verified.prompt_sha256, held.body_readback.body_sha256,
        *held.local_handoffs, held.provider_application_request_sha256,
    ))
    _distinct_digests((held.operation, held.grant_commitment, held.endpoint_commitment,
                       held.provider_application_request_sha256))
    _require(_digest(held.transfer_commitment) and _digest(held.endpoint_commitment)
             and _digest(held.transport_identity) and _digest(held.transport_transform)
             and _digest(held.provider_application_request_sha256))
    _validate_first_write_ports(held)


def _validate_first_write_evidence(sealed: "_Sealed | _ReplacementWriteSeal", held: _HeldFirstWrite,
                                   offer: _FirstWriteOffer, observed: _ObservedApplication) -> bytes:
    _require(type(offer) is _FirstWriteOffer and type(observed) is _ObservedApplication)
    _validate_native_handoffs(sealed, observed.local_handoffs)
    if type(sealed) is _ReplacementWriteSeal:
        _check_write_binding(observed.binding)
        _require(all(_opaque_id(value) for value in (
            observed.observation_id, observed.observer_id, observed.owner_instance, observed.request_id,
            observed.event_id, observed.credential_generation, observed.transfer_id,
        )))
        _require(all(_digest(value) for value in (
            observed.transfer_commitment, observed.grant_commitment, observed.endpoint_commitment,
            observed.transport_identity, observed.transport_transform, observed.worker_frame_sha256,
            observed.worker_body_sha256, observed.prompt_sha256, observed.provider_application_request_sha256,
        )) and type(observed.provider_application_size) is int and type(observed.model) is str)
    _require(_opaque_id(observed.holder) and _opaque_id(observed.attempt) and _digest(observed.operation))
    packet = offer.packet
    _require(type(packet) is bytes and type(offer.declared_size) is int
             and 1 <= offer.declared_size <= 131_072
             and offer.declared_size == held.provider_application_size == len(packet)
             and _digest(offer.packet_sha256)
             and sha256(packet).hexdigest() == offer.packet_sha256
             == held.provider_application_request_sha256)
    _require(observed.observation_id == held.observation_id
             and observed.observer_id == held.observer_id
             and observed.owner_instance == held.owner_instance
             and observed.holder == held.holder and observed.attempt == held.attempt
             and observed.operation == held.operation and observed.request_id == held.request_id
             and observed.event_id == held.event_id and observed.binding == held.binding
             and observed.credential_generation == held.credential_generation
             and observed.transfer_id == held.transfer_id
             and observed.transfer_commitment == held.transfer_commitment
             and observed.grant_commitment == held.grant_commitment
             and observed.endpoint_commitment == held.endpoint_commitment
             and observed.transport_identity == held.transport_identity
             and observed.transport_transform == held.transport_transform)
    _require(observed.worker_frame_sha256 == sealed.verified.request_sha256
             and observed.worker_body_sha256 == held.body_readback.body_sha256
             and observed.prompt_sha256 == sealed.verified.prompt_sha256
             and observed.local_handoffs == held.local_handoffs
             and observed.provider_application_request_sha256 == offer.packet_sha256
             and observed.provider_application_size == offer.declared_size
             and observed.model == held.binding.model)
    _require(observed.scope is _ApplicationScope.PRE_WRITE_PROVIDER_APPLICATION_PLAINTEXT
             and observed.phase is _ApplicationPhase.FIRST_INFERENCE
             and observed.shape is _ApplicationShape.SINGLE_LITERAL_TEXT
             and observed.tool_free is True
             and type(observed.prior_history_count) is int and observed.prior_history_count == 0
             and type(observed.prior_provider_request_count) is int
             and observed.prior_provider_request_count == 0
             and type(observed.admitted_provider_request_count) is int
             and observed.admitted_provider_request_count == 1
             and type(observed.extra_provider_request_count) is int
             and observed.extra_provider_request_count == 0)
    return packet


def _first_write_acceptance_receipt(accepted: _ProviderWriteAcceptance) -> str:
    moment = accepted.accepted_at
    record = [
        1, accepted.observer_id, accepted.acceptance_id, accepted.attempt,
        accepted.operation, accepted.endpoint_commitment, accepted.transport_identity,
        accepted.transport_transform, accepted.provider_application_request_sha256,
        accepted.accepted_count, "CLOCK_BOOTTIME", moment.boot_id,
        moment.resume_epoch, moment.nanoseconds,
    ]
    encoded = json.dumps(record, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return sha256(b"oc-sandbox:ordinary-first-provider-write-acceptance:v1\0" + encoded).hexdigest()


def _validate_recorded(held: _HeldFirstWrite, recorded: _reservation.RecordedReservation) -> None:
    _require(type(recorded) is _reservation.RecordedReservation
             and recorded.operation == held.operation
             and recorded.provider_application_request_sha256 == held.provider_application_request_sha256
             and type(recorded.pool) is PoolBinding)
    prior, current = held.prior_pool, recorded.pool
    _require(current.scope == prior.scope and current.units == prior.units
             and current.window == prior.window and current.epoch == prior.epoch
             and type(current.revision) is int and current.revision == prior.revision + 1)
    _distinct_digests((recorded.file_sha256, recorded.frame_sha256, recorded.commit_id,
                       current.snapshot_digest))


def _validate_acceptance(attempt: _Attempting,
                         accepted: _ProviderWriteAcceptance) -> _FirstWriteReceipt:
    held = attempt.held
    _require(type(accepted) is _ProviderWriteAcceptance
             and _opaque_id(accepted.observer_id) and _opaque_id(accepted.acceptance_id)
             and accepted.observer_id == held.acceptance_observer_id
             and accepted.attempt == held.attempt and accepted.operation == held.operation
             and accepted.endpoint_commitment == held.endpoint_commitment
             and accepted.transport_identity == held.transport_identity
             and accepted.transport_transform == held.transport_transform
             and accepted.provider_application_request_sha256 == held.provider_application_request_sha256
             and type(accepted.accepted_count) is int
             and accepted.accepted_count == held.provider_application_size
             and attempt.sink_before is not None and attempt.sink_after is not None)
    accepted_at = _time_in_scope(accepted.accepted_at, held.cutoff)
    readback = attempt.sealed.body_readback
    if type(attempt.sealed) is _Sealed:
        _require(type(readback) is _OriginalWorkerBodyReadback and readback is held.body_readback)
    else:
        _validate_replacement_write_body(attempt.sealed, held)
    _require(attempt.sink_before <= accepted_at <= attempt.sink_after
             and type(attempt.recorded) is _reservation.RecordedReservation
             and readback.worker_transfer_commitment == held.transfer_commitment)
    commitment = _validate_native_handoffs(attempt.sealed, held.local_handoffs)
    _require((commitment.holder, commitment.attempt, commitment.operation)
             == (held.holder, held.attempt, held.operation))
    first_write_receipt = _first_write_acceptance_receipt(accepted)
    durable_spend_receipt = attempt.recorded.commit_id
    _distinct_digests((durable_spend_receipt, first_write_receipt,
                       held.provider_application_request_sha256, held.grant_commitment,
                       held.endpoint_commitment, commitment.packet_sha256, commitment.native_return_sha256))
    return _FirstWriteReceipt(
        held.binding, held.owner_instance, held.holder, held.attempt, held.operation,
        durable_spend_receipt, first_write_receipt, held.provider_application_request_sha256,
        held.grant_commitment, held.endpoint_commitment, accepted.accepted_at,
        attempt.recorded, readback.worker_transfer_commitment, commitment.native_return_sha256,
    )


@dataclass(frozen=True, slots=True, repr=False)
class _ReplacementStarted:
    pins: _FirstWritePins
    submission: _Submission
    collected: StockDiscoveryConfig
    held: HeldOrdinaryDiscovery
    provenance: _ReplacementProvenance
    current: _ReplacementCurrent
    sample: int

    def __repr__(self) -> str:
        return "_ReplacementStarted(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReplacementReady:
    pins: _FirstWritePins
    submission: _Submission
    approved: ApprovedFirstWorkerTurn
    prepared: _PreparedObservation
    provenance: _ReplacementProvenance
    current: _ReplacementCurrent
    sample: int
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef

    def __repr__(self) -> str:
        return "_ReplacementReady(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReplacementSealed:
    pins: _FirstWritePins
    prepared: _PreparedObservation
    provenance: _ReplacementProvenance
    verified: VerifiedFirstWorkerRequest
    sample: int
    body_readback: _ReplacementBodyReadback | None
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef

    def __repr__(self) -> str:
        return "_ReplacementSealed(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReplacementWriteSeal:
    pins: _FirstWritePins
    prepared: _PreparedObservation
    provenance: _ReplacementProvenance
    verified: VerifiedFirstWorkerRequest
    sample: int
    body_readback: _ReplacementBodyReadback
    policy_length: int
    native_prompt: _NativePromptCommitment
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef
    permit: _SuccessorPermit
    write_current: _SuccessorCurrent

    def __repr__(self) -> str:
        return "_ReplacementWriteSeal(<redacted>)"


def _capture_replacement_body(
    raw: bytes,
    verified: VerifiedFirstWorkerRequest,
    approved: ApprovedFirstWorkerTurn,
    observed: _OriginalWorkerBodyReadback,
) -> tuple[_ReplacementBodyReadback, int]:
    _require(type(observed) is _OriginalWorkerBodyReadback)
    observed_binding = observed.binding
    observation_id = observed.observation_id
    observer_id = observed.observer_id
    worker_transfer_commitment = observed.worker_transfer_commitment
    advance_request_id = observed.advance_request_id
    selection_event_id = observed.selection_event_id
    transfer_id = observed.transfer_id
    frame_sha256 = observed.frame_sha256
    body_start = observed.body_start
    body_end = observed.body_end
    body_sha256 = observed.body_sha256
    request_id = verified.request_id
    event_id = verified.event_id
    verified_transfer_id = verified.transfer_id
    request_sha256 = verified.request_sha256
    verified_binding = verified.binding
    approved_binding = approved.approval.binding

    _require(_opaque_id(observation_id) and _opaque_id(observer_id)
             and _digest(worker_transfer_commitment)
             and _opaque_id(advance_request_id) and _opaque_id(selection_event_id)
             and _opaque_id(transfer_id) and _digest(frame_sha256) and _digest(body_sha256)
             and type(body_start) is int and type(body_end) is int
             and 0 <= body_start < body_end <= len(raw))
    _require(_opaque_id(request_id) and _opaque_id(event_id)
             and _opaque_id(verified_transfer_id) and _digest(request_sha256))
    policy_length, (verified_slots, approved_slots, observed_slots) = _replacement_binding_projections(
        verified_binding, approved_binding, observed_binding,
    )
    _require(advance_request_id == request_id and selection_event_id == event_id
             and transfer_id == verified_transfer_id and frame_sha256 == request_sha256
             and observed_slots == verified_slots == approved_slots)
    boundary = raw.find(b"\r\n\r\n") + 4
    _require(boundary >= 4 and body_start == boundary and body_end == len(raw)
             and sha256(raw[body_start:body_end]).hexdigest() == body_sha256)
    return _ReplacementBodyReadback(
        observation_id, observer_id, worker_transfer_commitment, advance_request_id,
        selection_event_id, transfer_id, observed_slots, frame_sha256, body_start, body_end, body_sha256,
    ), policy_length


def _require_replacement_body_binding(
    verified: VerifiedFirstWorkerRequest,
    approved: ApprovedFirstWorkerTurn,
    body_readback: _ReplacementBodyReadback,
    policy_length: int,
) -> PreparedRouteBinding:
    verified_binding = verified.binding
    approved_binding = approved.approval.binding
    _, (verified_slots, approved_slots) = _replacement_binding_projections(
        verified_binding, approved_binding, policy_length=policy_length,
    )
    _require(verified_slots == body_readback.binding == approved_slots)
    return verified_binding


def _validate_successor_permit(
    permit: _SuccessorPermit, provenance: _ReplacementProvenance, pins: _FirstWritePins,
    prepared: _PreparedObservation, verified: VerifiedFirstWorkerRequest, ref: PreparedRouteGrantRef,
) -> None:
    _require(type(permit) is _SuccessorPermit and type(permit.lease) is _SuccessorLease)
    lease = permit.lease
    release = provenance.release
    _require(pins.selection.context.placement.ui_mode is DiscoveryUiMode.FULL
             and lease.release is release and type(release) is _switch._Release)
    _require(all(_opaque_id(value) for value in (
        lease.handoff_id, lease.owner_instance, lease.attempt, permit.prior_native_session,
        permit.holder, permit.native_session, permit.transfer_id, permit.credential_generation,
    )))
    _require(all(_digest(value) for value in (
        lease.operation, lease.canonical_scope, permit.prior_operation, permit.prior_transfer_commitment,
        permit.transfer_commitment, permit.grant_commitment, permit.endpoint_commitment,
        permit.empty_generation_sha256,
    )))
    _switch._check_scope(release.scopes, release.successor, provenance.switch_pins.hold_authority)
    _require((lease.handoff_id, lease.owner_instance, lease.attempt)
             == (provenance.handoff_id, provenance.owner_instance, provenance.attempt)
             and _valid_binding(lease.prior_pool) and lease.canonical_scope in release.scopes.canonical_scopes)
    _validate_successor_bindings(permit, verified.binding, release)
    _require(permit.prior_operation != lease.operation
             and permit.prior_transfer_commitment != permit.transfer_commitment
             and permit.prior_native_session != permit.native_session
             and permit.transfer_id == verified.transfer_id
             and permit.grant_commitment == _grant_commitment(ref)
             and permit.empty_generation_sha256 == prepared.empty_generation_sha256
             and prepared.discovery_retirement_id == release.switcher.release_id
             and prepared.retirement_receipt_sha256 == release.switcher.receipt_digest)
    _validate_successor_native_ids(verified.binding.registration.provider, permit)


def _validate_successor_bindings(
    permit: _SuccessorPermit, binding: PreparedRouteBinding, release: _switch._Release,
) -> None:
    prior, successor = permit.prior_binding, release.successor.binding
    _check_write_binding(prior)
    _check_write_binding(successor)
    _check_write_binding(binding)
    _replacement_binding_projections(prior)
    _, (successor_slots, binding_slots) = _replacement_binding_projections(successor, binding)
    parked = release.pins.parked
    old, new = prior.registration, binding.registration
    _require(successor_slots == binding_slots
             and old.provider in ("google", "claude") and new.provider in ("google", "claude")
             and prior.auth_mode == binding.auth_mode == "subscription"
             and prior.worker_incarnation == parked.process and prior.placement_digest == parked.placement_digest
             and (old.provider, old.label) != (new.provider, new.label)
             and (old.provider != new.provider or old.registration_id != new.registration_id)
             and old.selection_epoch != new.selection_epoch
             and prior.worker_incarnation != binding.worker_incarnation
             and prior.turn != binding.turn and prior.placement_digest != binding.placement_digest
             and permit.credential_generation == new.generation)


def _validate_successor_native_ids(provider: str, permit: _SuccessorPermit) -> None:
    challenge = permit.native_challenge
    if provider == "google":
        _require(challenge is None)
    else:
        _require(type(challenge) is str and _CLAUDE_NATIVE_ID.fullmatch(challenge) is not None
                 and _CLAUDE_NATIVE_ID.fullmatch(permit.native_session) is not None
                 and challenge not in (permit.native_session, permit.prior_native_session))


def _validate_replacement_write_body(sealed: _ReplacementWriteSeal, held: _HeldFirstWrite) -> None:
    snapshot = sealed.body_readback
    original = held.body_readback
    _require(type(snapshot) is _ReplacementBodyReadback and type(original) is _OriginalWorkerBodyReadback
             and type(sealed.policy_length) is int)
    _, projections = _replacement_binding_projections(
        sealed.verified.binding, sealed.provenance.release.successor.binding, held.binding, original.binding,
        policy_length=sealed.policy_length,
    )
    _require(all(projection == snapshot.binding for projection in projections)
             and _digest(held.transfer_commitment)
             and snapshot.worker_transfer_commitment == held.transfer_commitment)
    identities = (original.observation_id, original.observer_id, original.advance_request_id,
                  original.selection_event_id, original.transfer_id)
    digests = (original.worker_transfer_commitment, original.frame_sha256, original.body_sha256)
    offsets = (original.body_start, original.body_end)
    _require(all(_opaque_id(value) for value in identities)
             and all(_digest(value) for value in digests)
             and all(type(value) is int for value in offsets)
             and identities == (snapshot.observation_id, snapshot.observer_id, snapshot.advance_request_id,
                                snapshot.selection_event_id, snapshot.transfer_id)
             and digests == (snapshot.worker_transfer_commitment, snapshot.frame_sha256, snapshot.body_sha256)
             and offsets == (snapshot.body_start, snapshot.body_end))


def _validate_successor_write_scope(sealed: _ReplacementWriteSeal, held: _HeldFirstWrite) -> None:
    permit = sealed.permit
    _validate_successor_permit(permit, sealed.provenance, sealed.pins, sealed.prepared, sealed.verified, sealed.ref)
    _validate_replacement_write_body(sealed, held)
    _require(type(held.intent) is _reservation.ReservationIntent
             and type(held.fence_current) is _FenceFirstWriteCurrent
             and _valid_binding(held.prior_pool) and held.prior_pool == permit.lease.prior_pool)
    _check_write_binding(held.intent.route)
    _check_write_binding(held.fence_current.binding)
    _require(all(_opaque_id(value) for value in (
        held.owner_instance, held.request_id, held.event_id, held.transfer_id, held.credential_generation,
        held.intent.owner, held.intent.generation, held.intent.cohort,
    )) and type(held.fence_current.operation) is str and _valid_binding(held.intent.pool)
             and type(held.intent.reserved_usage) is int)
    _require(all(_digest(value) for value in (
        held.grant_commitment, held.endpoint_commitment, held.intent.operation, held.intent.grant_commitment,
        held.intent.worker_transfer_commitment, held.intent.worker_body_sha256,
    )))
    _require((held.credential_generation, held.grant_commitment, held.endpoint_commitment, held.transfer_commitment)
             == (permit.credential_generation, permit.grant_commitment, permit.endpoint_commitment,
                 permit.transfer_commitment))
    _validate_successor_intent(sealed, held)


def _validate_successor_intent(sealed: _ReplacementWriteSeal, held: _HeldFirstWrite) -> None:
    permit, provenance, verified = sealed.permit, sealed.provenance, sealed.verified
    lease = permit.lease
    intent, release = held.intent, provenance.release
    _distinct_digests((
        permit.prior_operation, permit.prior_transfer_commitment, lease.canonical_scope,
        intent.submission_commitment, intent.retirement_commitment, intent.custody_commitment,
        lease.operation, permit.grant_commitment, permit.endpoint_commitment, permit.transfer_commitment,
        held.provider_application_request_sha256,
    ))
    _require(type(intent.attempts) is int and intent.attempts == 1
             and intent.generation == verified.binding.registration.generation)
    submitted = _reservation._commitment("ordinary-replacement-submit-v1", [
        lease.handoff_id, provenance.transaction, provenance.foreground, provenance.workspace, lease.attempt,
        provenance.switch_pins.input_epoch, sealed.pins.composer_pins.proposal_epoch, verified.request_id,
        verified.event_id, verified.prompt_sha256, lease.operation,
    ])
    retired = _reservation._commitment("ordinary-replacement-retire-v1", [
        lease.handoff_id, release.parked.release_id, release.parked.receipt_digest,
        release.switcher.release_id, release.switcher.receipt_digest,
    ])
    generation, epoch = release.successor.generation, release.scopes.epoch
    custody = _reservation._commitment("ordinary-replacement-custody-v1", [
        lease.handoff_id, generation.generation, generation.custody_digest, verified.binding.worker_incarnation,
        verified.binding.placement_digest, permit.empty_generation_sha256, permit.grant_commitment,
        permit.transfer_commitment, permit.endpoint_commitment, epoch.authority, epoch.incarnation,
        epoch.revision, lease.canonical_scope,
    ])
    _require((intent.submission_commitment, intent.retirement_commitment, intent.custody_commitment)
             == (submitted, retired, custody))


def _check_successor_fence(
    grant: PreparedRouteGrant, fence: _FenceFirstWriteCurrent, lease: _SuccessorLease,
    binding: PreparedRouteBinding,
) -> None:
    _require(type(fence) is _FenceFirstWriteCurrent and grant._current_binding is fence
             and fence.lease is lease and type(fence.operation) is str and fence.operation == lease.operation
             and grant._pending_stop is fence.stop and fence() == binding)


def _validate_pins(pins: _FirstWritePins) -> None:
    _require(type(pins) is _FirstWritePins)
    _require(_opaque_id(pins.owner_instance) and _opaque_id(pins.workspace))
    _validate_selection(pins.selection)
    _check_pins(pins.composer_pins)
    _require(_valid_moment(pins.cutoff) and pins.selection.target.kind in ("google", "claude"))


def _validate_consumed(submission: _Submission, pins: _FirstWritePins,
                       collected: StockDiscoveryConfig, held: HeldOrdinaryDiscovery) -> int:
    _require(type(submission) is _Submission)
    _check_pins(submission.pins)
    _validate_selection(submission.selection)
    _require(submission.pins == pins.composer_pins and submission.selection == pins.selection)
    row = _resolve_ordinary_row(collected, held=held, selection=pins.selection)
    _require(type(submission.row) is type(row) and submission.row == row)
    _check_submission_route(submission)

    displayed = _time_in_scope(submission.displayed_at, submission.pins.cutoff)
    rendered = _time_in_scope(submission.draft_displayed_at, submission.pins.cutoff)
    submitted = _time_in_scope(submission.submitted_at, submission.pins.cutoff)
    _require(displayed < rendered < submitted)
    _require(type(submission.render_generation) is int
             and submission.render_generation > submission.pins.initial_render_generation)
    draft = submission.draft
    _require(type(draft) is _DraftRender and type(draft.revision) is int and draft.revision > 0)
    _require(bool(_literal(draft.prompt).strip()) and _digest(draft.digest)
             and sha256(draft.prompt).hexdigest() == draft.digest)
    _time_in_scope(submission.submitted_at, pins.cutoff)
    _require(pins.cutoff.nanoseconds <= submitted + _MAX_FIRST_WRITE_NS)
    return submitted


def _prepared_floor(started: _Started, approval: PreparedSelectionApproval,
                    prepared: _PreparedObservation) -> int:
    selection = started.pins.selection
    _require(type(prepared) is _PreparedObservation)
    _require(_opaque_id(prepared.request_id) and prepared.request_id == selection.context.request_id
             and _opaque_id(prepared.event_id) and prepared.event_id == selection.event_id)
    _require(_digest(prepared.discovery_placement_digest)
             and prepared.discovery_placement_digest == selection.context.placement_digest
             and _digest(prepared.prepared_placement_digest)
             and prepared.prepared_placement_digest == approval.binding.placement_digest
             and prepared.discovery_placement_digest != prepared.prepared_placement_digest)
    _require(_opaque_id(prepared.worker_incarnation)
             and prepared.worker_incarnation == approval.binding.worker_incarnation
             and _opaque_id(prepared.discovery_retirement_id)
             and _digest(prepared.retirement_receipt_sha256) and _digest(prepared.empty_generation_sha256))
    retired = _time_in_scope(prepared.retired_at, started.pins.cutoff)
    ready = _time_in_scope(prepared.prepared_at, started.pins.cutoff)
    _require(started.sample <= retired < ready)
    return ready


def _validate_replacement_pins(pins: _FirstWritePins, replacement: _ReplacementPins,
                               collected: StockDiscoveryConfig, held: HeldOrdinaryDiscovery) -> None:
    _validate_pins(pins)
    _require(type(replacement) is _ReplacementPins)
    _require(all(_opaque_id(value) for value in (
        replacement.handoff_id, replacement.transaction, replacement.foreground,
        replacement.workspace, replacement.attempt,
    )))
    switch_pins = replacement.switch_pins
    _switch._check_pins(switch_pins)
    _require(replacement.foreground == switch_pins.foreground
             and replacement.workspace == pins.workspace == switch_pins.workspace
             and replacement.attempt == switch_pins.attempt
             and pins.composer_pins.input_epoch == switch_pins.input_epoch
             and pins.selection.context.placement_digest == switch_pins.switcher.placement_digest)
    _resolve_ordinary_row(collected, held=held, selection=pins.selection)
    _require(pins.cutoff.boot_id == switch_pins.cutoff.boot_id == pins.composer_pins.cutoff.boot_id
             and pins.cutoff.resume_epoch == switch_pins.cutoff.resume_epoch == pins.composer_pins.cutoff.resume_epoch
             and pins.cutoff.domain == switch_pins.cutoff.domain == pins.composer_pins.cutoff.domain
             and pins.cutoff.nanoseconds <= switch_pins.cutoff.nanoseconds
             <= pins.composer_pins.cutoff.nanoseconds)


def _replacement_provenance(pins: _FirstWritePins, replacement: _ReplacementPins,
                            claimed: _ClaimedReplacement, collected: StockDiscoveryConfig,
                            held: HeldOrdinaryDiscovery) -> tuple[_ReplacementProvenance, _Submission, int]:
    _require(type(claimed) is _ClaimedReplacement
             and claimed.handoff_id == replacement.handoff_id
             and claimed.owner_instance == pins.owner_instance
             and claimed.foreground == replacement.foreground
             and claimed.workspace == replacement.workspace
             and claimed.attempt == replacement.attempt
             and type(claimed.consumed) is _switch._Consumed
             and type(claimed.release) is _switch._Release)
    consumed, release = claimed.consumed, claimed.release
    _require(consumed.transaction == release.transaction == replacement.transaction
             and release.pins is replacement.switch_pins
             and release.selection is consumed.submission.selection)
    submitted = _validate_consumed(consumed.submission, pins, collected, held)
    started = _time_in_scope(claimed.switch_started_at, pins.cutoff)
    received = _time_in_scope(claimed.release_received_at, pins.cutoff)
    parked = _switch._checked_retirement(replacement.switch_pins, release.parked,
                                         replacement.switch_pins.parked, started)
    switcher = _switch._checked_retirement(replacement.switch_pins, release.switcher,
                                           replacement.switch_pins.switcher, started)
    _require(release.parked.release_id != release.switcher.release_id
             and release.parked.receipt_digest != release.switcher.receipt_digest)
    _switch._check_successor(replacement.switch_pins, release.successor, pins.selection)
    _switch._check_scope(release.scopes, release.successor, replacement.switch_pins.hold_authority)
    _require(submitted <= started <= release.parked.requested.nanoseconds
             and submitted <= started <= release.switcher.requested.nanoseconds
             and max(parked, switcher) <= received)
    return (_ReplacementProvenance(
        replacement.handoff_id, replacement.transaction, claimed.owner_instance,
        replacement.foreground, replacement.workspace, replacement.attempt,
        replacement.switch_pins, release, claimed.switch_started_at, claimed.release_received_at,
    ), consumed.submission, received)


def _replacement_prepared_floor(started: _ReplacementStarted, approval: PreparedSelectionApproval,
                                prepared: _PreparedObservation) -> int:
    selection = started.pins.selection
    _require(type(prepared) is _PreparedObservation
             and _opaque_id(prepared.request_id) and prepared.request_id == selection.context.request_id
             and _opaque_id(prepared.event_id) and prepared.event_id == selection.event_id
             and _digest(prepared.discovery_placement_digest)
             and prepared.discovery_placement_digest == selection.context.placement_digest
             and _digest(prepared.prepared_placement_digest)
             and prepared.prepared_placement_digest == approval.binding.placement_digest
             and prepared.discovery_placement_digest != prepared.prepared_placement_digest
             and _opaque_id(prepared.worker_incarnation)
             and prepared.worker_incarnation == approval.binding.worker_incarnation
             and _opaque_id(prepared.discovery_retirement_id)
             and _digest(prepared.retirement_receipt_sha256)
             and _digest(prepared.empty_generation_sha256))
    retired = _time_in_scope(prepared.retired_at, started.pins.cutoff)
    floor = _time_in_scope(prepared.prepared_at, started.pins.cutoff)
    release = started.provenance.release
    _require(prepared.discovery_retirement_id == release.switcher.release_id
             and prepared.retirement_receipt_sha256 == release.switcher.receipt_digest
             and retired == release.switcher.custody_released.nanoseconds
             and retired <= started.provenance.release_received_at.nanoseconds <= started.sample < floor
             and approval.binding == release.successor.binding)
    return floor


class _FirstDispatch:
    def __init__(self, *, require_current: _FirstWriteCurrent) -> None:
        _require(callable(require_current))
        self._require_current = require_current
        self._pid = getpid()
        self._thread = current_thread()
        self._active = False
        self._reentered = False
        self._violations = 0
        self._quarantine: _Quarantine | None = None
        self._state: (_Status | _Started | _Ready | _Sealed | _ReplacementStarted
                      | _ReplacementReady | _ReplacementSealed | _ReplacementWriteSeal | _Attempting) = _Status.FRESH

    def __repr__(self) -> str:
        return "_FirstDispatch(<redacted>)"

    def _same_owner(self) -> bool:
        return getpid() == self._pid and current_thread() is self._thread

    def _returned(self) -> None:
        _require(self._same_owner() and not self._reentered)

    def _rank_violation(self) -> None:
        _require(self._same_owner())
        self._violations += 1
        raise ProviderIntegrityError(_REFUSAL) from None

    def _write_guard(self, attempt: _Attempting) -> None:
        _require(self._same_owner() and self._active and self._state is attempt
                 and not self._reentered and self._violations == attempt.violation_floor
                 and not Event.is_set(attempt.held.stop))

    def _write_phase(self, attempt: _Attempting, phase: str) -> None:
        self._write_guard(attempt)
        attempt.held.ports.check_phase(phase)
        self._write_guard(attempt)

    def _write_clock(self, attempt: _Attempting) -> int:
        self._write_guard(attempt)
        sample = attempt.held.ports.clock()
        self._write_guard(attempt)
        timestamp = _time_in_scope(sample, attempt.held.cutoff)
        _require(timestamp >= attempt.last_sample)
        attempt.last_sample = timestamp
        return timestamp

    def _successor_checkpoint(self, attempt: _Attempting) -> None:
        sealed = attempt.sealed
        if type(sealed) is _ReplacementWriteSeal:
            held = attempt.held
            _check_successor_fence(held.grant, held.fence_current, sealed.permit.lease, held.binding)
            self._write_guard(attempt)

    def _successor_write_current(
        self, attempt: _Attempting, sealed: _ReplacementWriteSeal, phase: _SuccessorPhase, *, floor: int,
    ) -> int:
        permit, provenance, prepared = sealed.permit, sealed.provenance, sealed.prepared
        observed = sealed.write_current(permit, provenance, prepared, phase)
        self._write_guard(attempt)
        _require(type(observed) is _SuccessorCurrentReadback
                 and observed.permit is permit and observed.provenance is provenance
                 and observed.prepared is prepared and type(observed.phase) is str and observed.phase == phase
                 and observed.foreground_current is True and observed.custody_current is True
                 and observed.continuous is True and observed.stopped is False)
        release = provenance.release
        _switch._check_scope(observed.scopes, release.successor, provenance.switch_pins.hold_authority)
        _require(observed.scopes.epoch == release.scopes.epoch
                 and observed.scopes.canonical_scopes == release.scopes.canonical_scopes
                 and permit.lease.canonical_scope in observed.scopes.canonical_scopes)
        sample = _time_in_scope(observed.moment, sealed.pins.cutoff)
        _time_in_scope(observed.moment, provenance.switch_pins.cutoff)
        _require(sample >= floor)
        return sample

    def _write_fence_eligible(self, attempt: _Attempting) -> bool:
        held = attempt.held
        return (self._same_owner() and attempt.grant_scope_exited
                and attempt.loan_custody in (_LoanCustody.UNACQUIRED, _LoanCustody.RELEASED)
                and held.grant is attempt.sealed.grant and held.ref is attempt.sealed.ref
                and _write_fences_available(held))

    def _dispose_write(self, attempt: _Attempting) -> bool:
        held = attempt.held
        self._state = _Status.QUARANTINED
        self._quarantine = _Quarantine(
            held.binding, held.attempt, held.operation, attempt.reservation_may_have_begun,
            attempt.sink_may_have_begun,
            attempt.recorded.commit_id if type(attempt.recorded) is _reservation.RecordedReservation else None,
            attempt.loan_custody,
        )
        if not self._write_fence_eligible(attempt) or attempt.grant_retired:
            return False
        attempt.grant_retired = True
        try:
            held.grant.retire()
        except Exception:
            return False
        except BaseException as interruption:
            BaseException.__cause__.__set__(interruption, None)
            raise
        if not attempt.reservation_may_have_begun and not attempt.sink_may_have_begun:
            self._state = _Status.CLOSED
            self._quarantine = None
            return True
        return False

    def _release_write_loan(self, attempt: _Attempting) -> None:
        loan = attempt.loan
        if (not self._same_owner() or type(loan) is not _BorrowedLoan
                or attempt.loan_custody is not _LoanCustody.LIVE):
            return
        before = self._violations
        try:
            loan.release()
            _require(self._same_owner())
            observed = loan.readback()
            _require(type(observed) is _LoanRelease
                     and observed.attempt == attempt.held.attempt
                     and observed.operation == attempt.held.operation
                     and observed.acquisition_id == loan.acquisition_id
                     and observed.retired is True)
            _require(self._same_owner() and self._violations == before
                     and self._violations == attempt.violation_floor)
        except BaseException:
            if self._same_owner():
                attempt.loan_custody = _LoanCustody.UNKNOWN
            raise
        attempt.loan_custody = _LoanCustody.RELEASED

    def _record_first_write(self, attempt: _Attempting,
                            binding: PreparedRouteBinding, digest: str) -> None:
        held = attempt.held
        self._write_phase(attempt, "reservation_entry")
        _require(not attempt.reservation_used and binding == held.binding
                 and digest == held.provider_application_request_sha256)
        self._successor_checkpoint(attempt)
        attempt.reservation_used = True
        attempt.reservation_may_have_begun = True
        attempt.loan_custody = _LoanCustody.UNKNOWN
        primary: BaseException | None = None
        wire: _reservation.FinalProviderWrite | None = None
        try:
            loan = held.ports.acquire_loan()
            _require(type(loan) is _BorrowedLoan and loan.held is held.ports.expected_held
                     and _opaque_id(loan.acquisition_id) and callable(loan.release)
                     and callable(loan.readback))
            attempt.loan = loan
            attempt.loan_custody = _LoanCustody.LIVE
            self._write_guard(attempt)
            self._write_phase(attempt, "known_loan")
            leaf = loan.held
            _require(type(leaf) is _reservation.HeldExposureAppend
                     and leaf._pid == self._pid and leaf._thread is self._thread
                     and leaf._authority.intent is held.intent and leaf._authority.cutoff == held.cutoff
                     and leaf._current is held.ports.held_current
                     and leaf._measure is held.ports.held_measure
                     and leaf._continuity is held.ports.held_continuity
                     and leaf._used is False and leaf._reentered is False)
            _validate_first_write_continuity(held.ports.held_continuity)
            self._write_clock(attempt)
            _require(type(attempt.packet) is bytes)
            wire = _reservation.FinalProviderWrite(
                attempt.packet, held.provider_application_request_sha256,
                held.provider_application_size, held.egress_evidence, held.endpoint_commitment,
            )
            self._successor_checkpoint(attempt)
            recorded = _reservation.record_possible_send(leaf, held.intent, wire)
            _validate_recorded(held, recorded)
            _require(self._same_owner() and self._active and self._state is attempt)
            attempt.recorded = recorded
            self._write_guard(attempt)
            self._write_clock(attempt)
        except BaseException as error:
            primary = error
            raise
        finally:
            try:
                preserve_control = primary is not None and not isinstance(primary, Exception)
                cleanup_scope = suppress(BaseException) if preserve_control else nullcontext()
                with cleanup_scope:
                    self._release_write_loan(attempt)
            except Exception:
                if primary is None:
                    raise
            finally:
                if self._same_owner():
                    attempt.loan = None
                wire = None
        _require(attempt.loan_custody is _LoanCustody.RELEASED)
        self._write_guard(attempt)

    def _sink_first_write(self, attempt: _Attempting) -> int:
        held = attempt.held
        self._write_phase(attempt, "sink_entry")
        _require(not attempt.sink_used and type(attempt.recorded) is _reservation.RecordedReservation
                 and attempt.loan_custody is _LoanCustody.RELEASED
                 and type(attempt.packet) is bytes)
        attempt.sink_used = True
        attempt.sink_before = self._write_clock(attempt)
        if type(attempt.sealed) is _ReplacementWriteSeal:
            self._successor_checkpoint(attempt)
        else:
            _require(held.grant._current_binding is held.fence_current and held.fence_current() == held.binding)
        attempt.sink_may_have_begun = True
        accepted_count = held.ports.sink(attempt.packet)
        self._write_guard(attempt)
        attempt.sink_after = self._write_clock(attempt)
        _require(type(accepted_count) is int and accepted_count == len(attempt.packet))
        return accepted_count

    def _entry(self, *, closing: bool = False, writing: bool = False) -> None:
        _require(self._same_owner())
        if self._active:
            self._reentered = True
            self._violations += 1
            raise ProviderIntegrityError(_REFUSAL) from None
        if self._state is _Status.QUARANTINED:
            if closing or writing:
                raise _FirstWriteUncertain() from None
            raise ProviderIntegrityError(_REFUSAL) from None

    @contextmanager
    def _operation(self, *, closing: bool = False):
        self._entry(closing=closing)
        try:
            self._active = True
            yield
        except Exception:
            if self._same_owner() and self._state is not _Status.QUARANTINED:
                self._retire()
            raise ProviderIntegrityError(_REFUSAL) from None
        except BaseException as interrupted:
            # An active interruption takes precedence over a retirement failure.
            if self._same_owner() and self._state is not _Status.QUARANTINED:
                with suppress(BaseException):
                    self._retire()
            raise interrupted from None
        finally:
            if self._same_owner():
                self._active = False

    def _retire(self) -> None:
        _require(self._same_owner())
        if self._state is _Status.QUARANTINED:
            raise _FirstWriteUncertain() from None
        try:
            state = self._state
            self._state = _Status.CLOSED
            if isinstance(state, (_Ready, _Sealed, _ReplacementReady, _ReplacementSealed, _ReplacementWriteSeal)):
                state.grant.retire()
                self._returned()
        except BaseException as retirement_error:
            if isinstance(retirement_error, Exception):
                raise ProviderIntegrityError(_REFUSAL) from None
            # Preserve the first interruption without exposing a prior refusal.
            raise retirement_error from None

    def _current(self, pins: _FirstWritePins, phase: _Phase,
                 prepared: _PreparedObservation | None, *, floor: int) -> int:
        sample = self._require_current(pins, phase, prepared)
        self._returned()
        timestamp = _time_in_scope(sample, pins.cutoff)
        _require(timestamp >= floor)
        return timestamp

    def _replacement_current(self, pins: _FirstWritePins, evidence: _ReplacementProvenance,
                             current: _ReplacementCurrent,
                             phase: _ReplacementPhase, prepared: _PreparedObservation | None,
                             *, floor: int) -> int:
        observed = current(evidence, phase, prepared)
        self._returned()
        _require(type(observed) is _ReplacementReadback
                 and observed.evidence is evidence and observed.phase == phase
                 and observed.prepared is prepared and observed.foreground_current is True
                 and observed.continuous is True and observed.stopped is False
                 and observed.successor_eligible is True)
        sample = _time_in_scope(observed.moment, evidence.switch_pins.cutoff)
        _time_in_scope(observed.moment, pins.cutoff)
        _require(sample >= floor)
        return sample

    def start_replacement(self, *, pins: _FirstWritePins, replacement: _ReplacementPins,
                          collected: StockDiscoveryConfig, held: HeldOrdinaryDiscovery,
                          claim_replacement: _ClaimReplacement,
                          require_replacement_current: _ReplacementCurrent) -> None:
        with self._operation():
            _require(self._state is _Status.FRESH and callable(claim_replacement)
                     and callable(require_replacement_current)
                     and require_replacement_current is not self._require_current)
            _validate_replacement_pins(pins, replacement, collected, held)
            claimed = claim_replacement(pins, replacement)
            self._returned()
            provenance, submission, floor = _replacement_provenance(
                pins, replacement, claimed, collected, held,
            )
            sample = self._replacement_current(
                pins, provenance, require_replacement_current, "replacement_start", None, floor=floor,
            )
            self._state = _ReplacementStarted(
                pins, submission, collected, held, provenance, require_replacement_current, sample,
            )

    def start(self, composer: _Composer, owner: _Owner, *,
              pins: _FirstWritePins, collected: StockDiscoveryConfig, held: HeldOrdinaryDiscovery) -> None:
        with self._operation():
            _require(self._state is _Status.FRESH and type(composer) is _Composer and type(owner) is _Owner)
            _validate_pins(pins)
            submission = composer.take_submission(owner)
            self._returned()
            submitted = _validate_consumed(submission, pins, collected, held)
            sample = self._current(pins, "start", None, floor=submitted)
            self._state = _Started(pins, submission, collected, held, sample)

    def ready(self, *, approval: PreparedSelectionApproval,
              prepared: _PreparedObservation, target: FirstWorkerTextTarget,
              transfer_id: str, grant: PreparedRouteGrant, ref: PreparedRouteGrantRef) -> None:
        with self._operation():
            started = self._state
            _require(type(started) in (_Started, _ReplacementStarted)
                     and type(approval) is PreparedSelectionApproval)
            pins = started.pins
            _validate_plan(approval.plan, pins.selection)
            plan = replace(approval.plan, acknowledged_digests=approval.plan.acknowledged_digests.copy())
            approved_route = cast(PreparedSelectionApproval, replace(approval, plan=plan))
            project_ordinary_selected_route(started.collected, held=started.held,
                                            selection=pins.selection, approval=approved_route)
            self._returned()
            _require(approved_route.binding.auth_mode == "subscription")
            row = _resolve_ordinary_row(started.collected, held=started.held, selection=pins.selection)
            _require(started.submission.row == row)
            floor = (_prepared_floor(started, approved_route, prepared)
                     if type(started) is _Started
                     else _replacement_prepared_floor(started, approved_route, prepared))
            _validate_target(target)
            _require(_opaque_id(transfer_id))
            approved = ApprovedFirstWorkerTurn(approved_route, pins.selection, row,
                                               started.submission.draft.digest, transfer_id, target)

            if type(started) is _Started:
                sample = self._current(pins, "ready", prepared, floor=floor)
            else:
                sample = self._replacement_current(
                    pins, started.provenance, started.current, _REPLACEMENT_READY, prepared, floor=floor,
                )
            _require(type(grant) is PreparedRouteGrant and type(ref) is PreparedRouteGrantRef
                     and ref is grant.reference)
            grant.require_prepared(ref, approved_route.binding)
            self._returned()
            if type(started) is _Started:
                sample = self._current(pins, "ready", prepared, floor=sample)
                self._state = _Ready(pins, started.submission, approved, prepared, sample, grant, ref)
            else:
                sample = self._replacement_current(
                    pins, started.provenance, started.current, _REPLACEMENT_READY, prepared, floor=sample,
                )
                self._state = _ReplacementReady(
                    pins, started.submission, approved, prepared, started.provenance,
                    started.current, sample, grant, ref,
                )

    def capture(self, raw: bytes, *, observed: ObservedFirstWorkerRequest,
                body_readback: _OriginalWorkerBodyReadback | None = None,
                native_prompt: _NativePrompt | None = None) -> None:
        with self._operation():
            ready = self._state
            _require(type(ready) in (_Ready, _ReplacementReady))
            verified = verify_ordinary_first_request(raw, submission=ready.submission,
                                                     approved=ready.approved, observed=observed)
            self._returned()
            if type(ready) is _Ready:
                if body_readback is not None:
                    _validate_original_body(raw, verified, body_readback)
                commitment = _seal_native_prompt(ready, verified, body_readback, native_prompt)
                self._returned()
                ready.grant.require_prepared(ready.ref, verified.binding)
                self._returned()
                sample = self._current(ready.pins, "capture", ready.prepared, floor=ready.sample)
                self._state = _Sealed(ready.pins, ready.prepared, verified, sample,
                                      body_readback, commitment, ready.grant, ready.ref)
            else:
                _require(native_prompt is None)
                replacement_body = None
                policy_length = 0
                if body_readback is not None:
                    replacement_body, policy_length = _capture_replacement_body(
                        raw, verified, ready.approved, body_readback,
                    )
                sample = self._check_replacement_capture(ready, verified, replacement_body, policy_length)
                self._state = _ReplacementSealed(
                    ready.pins, ready.prepared, ready.provenance, verified, sample,
                    replacement_body, ready.grant, ready.ref,
                )

    def _check_replacement_capture(
        self, ready: _ReplacementReady, verified: VerifiedFirstWorkerRequest,
        body: _ReplacementBodyReadback | None, policy_length: int, *, not_before: int = 0,
    ) -> int:
        sample = self._replacement_current(
            ready.pins, ready.provenance, ready.current, _REPLACEMENT_CAPTURE, ready.prepared,
            floor=max(ready.sample, not_before),
        )
        binding = (verified.binding if body is None else _require_replacement_body_binding(
            verified, ready.approved, body, policy_length,
        ))
        ready.grant.require_prepared(ready.ref, binding)
        self._returned()
        if body is not None:
            _require_replacement_body_binding(verified, ready.approved, body, policy_length)
        sample = self._replacement_current(
            ready.pins, ready.provenance, ready.current, _REPLACEMENT_CAPTURE, ready.prepared, floor=sample,
        )
        if body is not None:
            _require_replacement_body_binding(verified, ready.approved, body, policy_length)
        return sample

    def capture_for_replacement_write(
        self, raw: bytes, *, observed: ObservedFirstWorkerRequest, body_readback: _OriginalWorkerBodyReadback,
        native_prompt: _NativePrompt, permit: _SuccessorPermit, write_current: _SuccessorCurrent,
        not_before: int = 0,
    ) -> None:
        with self._operation():
            _require(type(not_before) is int and not_before >= 0)
            ready = self._state
            _require(type(ready) is _ReplacementReady and callable(write_current)
                     and write_current is not self._require_current and write_current is not ready.current)
            verified = verify_ordinary_first_request(raw, submission=ready.submission,
                                                     approved=ready.approved, observed=observed)
            self._returned()
            body, policy_length = _capture_replacement_body(raw, verified, ready.approved, body_readback)
            _validate_successor_permit(permit, ready.provenance, ready.pins, ready.prepared, verified, ready.ref)
            _require(body.worker_transfer_commitment == permit.transfer_commitment
                     and type(native_prompt) is _NativePrompt)
            commitment = _seal_native_prompt(ready, verified, body_readback, native_prompt)
            self._returned()
            _require(type(commitment) is _NativePromptCommitment
                     and (commitment.holder, commitment.attempt, commitment.operation)
                     == (permit.holder, permit.lease.attempt, permit.lease.operation)
                     and (native_prompt.session, native_prompt.challenge)
                     == (permit.native_session, permit.native_challenge))
            fence = ready.grant._current_binding
            _check_successor_fence(ready.grant, fence, permit.lease, verified.binding)
            sample = self._check_replacement_capture(ready, verified, body, policy_length, not_before=not_before)
            _check_successor_fence(ready.grant, fence, permit.lease, verified.binding)
            self._returned()
            self._state = _ReplacementWriteSeal(
                ready.pins, ready.prepared, ready.provenance, verified, sample, body, policy_length,
                commitment, ready.grant, ready.ref, permit, write_current,
            )

    def write_first(self, pins: _HeldFirstWrite, offer: _FirstWriteOffer,
                    observed: _ObservedApplication, /) -> _FirstWriteReceipt:
        self._entry(writing=True)
        sealed = self._state
        _require(type(sealed) is _Sealed and sealed.body_readback is not None and sealed.native_prompt is not None)
        try:
            _validate_first_write_scope(sealed, pins)
            packet = _validate_first_write_evidence(sealed, pins, offer, observed)
        except (AttributeError, RecursionError, TypeError, ValueError):
            raise ProviderIntegrityError(_REFUSAL) from None
        try:
            return cast(_FirstWriteReceipt, self._dispatch_write(sealed, pins, packet))
        finally:
            packet = offer = observed = None

    def write_replacement(self, held: _HeldFirstWrite, offer: _FirstWriteOffer,
                          observed: _ObservedApplication, /, *, not_before: int = 0) -> _SuccessorWriteReceipt:
        self._entry(writing=True)
        _require(type(not_before) is int and not_before >= 0)
        sealed = self._state
        _require(type(sealed) is _ReplacementWriteSeal)
        try:
            _validate_first_write_scope(sealed, held)
            packet = _validate_first_write_evidence(sealed, held, offer, observed)
        except (ProviderIntegrityError, AttributeError, RecursionError, TypeError, ValueError):
            raise ProviderIntegrityError(_REFUSAL) from None
        try:
            return cast(_SuccessorWriteReceipt, self._dispatch_write(sealed, held, packet, not_before=not_before))
        finally:
            packet = offer = observed = None

    def _write_preflight(self, attempt: _Attempting, sealed: _Sealed | _ReplacementWriteSeal) -> None:
        self._write_phase(attempt, "preflight")
        if type(sealed) is _ReplacementWriteSeal:
            self._successor_checkpoint(attempt)
            attempt.last_sample = self._successor_write_current(
                attempt, sealed, "successor_preflight", floor=attempt.last_sample,
            )
            self._successor_checkpoint(attempt)
        else:
            attempt.last_sample = self._current(
                sealed.pins, "write_preflight", sealed.prepared, floor=attempt.last_sample,
            )
        self._write_guard(attempt)
        self._write_clock(attempt)

    def _write_receipt(
        self, attempt: _Attempting, sealed: _Sealed | _ReplacementWriteSeal, pins: _HeldFirstWrite,
    ) -> _FirstWriteReceipt | _SuccessorWriteReceipt:
        self._write_phase(attempt, "acceptance")
        accepted = pins.ports.observe_acceptance()
        self._write_guard(attempt)
        receipt = _validate_acceptance(attempt, accepted)
        if type(sealed) is _ReplacementWriteSeal:
            returned = self._successor_write_current(
                attempt, sealed, "successor_return", floor=attempt.sink_after,
            )
        else:
            returned = self._current(
                sealed.pins, "write_return", sealed.prepared, floor=attempt.sink_after,
            )
        self._write_guard(attempt)
        _require(_time_in_scope(receipt.accepted_at, pins.cutoff) <= returned)
        attempt.last_sample = returned
        self._write_clock(attempt)
        self._successor_checkpoint(attempt)
        if type(sealed) is _ReplacementWriteSeal:
            return _SuccessorWriteReceipt(receipt, sealed.permit, sealed.provenance)
        return receipt

    def _dispatch_write(self, sealed: _Sealed | _ReplacementWriteSeal, pins: _HeldFirstWrite,
                        packet: bytes, *, not_before: int = 0) -> _FirstWriteReceipt | _SuccessorWriteReceipt:
        attempt = _Attempting(sealed, pins, packet, max(sealed.sample, not_before), self._violations)
        self._active = True
        self._state = attempt
        try:
            self._write_preflight(attempt, sealed)
            self._write_phase(attempt, "grant_entry")
            _require(self._write_fence_eligible(attempt))
            attempt.grant_scope_exited = False
            try:
                result = pins.grant.dispatch_once(
                    pins.ref, pins.binding, pins.provider_application_request_sha256,
                    record_possibly_sent=lambda binding, digest: self._record_first_write(attempt, binding, digest),
                    write=lambda: self._sink_first_write(attempt),
                )
            finally:
                if self._same_owner():
                    attempt.grant_scope_exited = True
            self._write_guard(attempt)
            _require(type(result) is int and result == pins.provider_application_size)
            result_receipt = self._write_receipt(attempt, sealed, pins)
            self._state = _Status.CLOSED
            return result_receipt
        except BaseException as error:
            if not self._same_owner():
                if not isinstance(error, Exception):
                    raise error from None
                raise ProviderIntegrityError(_REFUSAL) from None
            if not isinstance(error, Exception):
                with suppress(BaseException):
                    self._dispose_write(attempt)
                raise error from None
            if self._dispose_write(attempt):
                raise _FirstWriteRefused() from None
            raise _FirstWriteUncertain() from None
        finally:
            packet = None
            if self._same_owner():
                attempt.packet = None
                self._active = False

    def close(self) -> None:
        with self._operation(closing=True):
            self._retire()
