"""Seal the first owned worker request before a later provider write."""

from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from enum import Enum, auto
from hashlib import sha256
from os import getpid
from threading import current_thread
from typing import Literal, Protocol, cast

from .contracts import ProviderIntegrityError
from .ordinary_composer import (
    _BootMoment, _Composer, _DraftRender, _Owner, _Pins, _Submission,
    _check_pins, _literal, _time_in_scope, _valid_moment,
)
from .ordinary_discovery_config import StockDiscoveryConfig
from . import ordinary_generation_switch as _switch
from .ordinary_first_request import (
    ApprovedFirstWorkerTurn, FirstWorkerTextTarget, ObservedFirstWorkerRequest,
    VerifiedFirstWorkerRequest, _validate_selection, _validate_target, verify_ordinary_first_request,
)
from .ordinary_selected_route import (
    HeldOrdinaryDiscovery, OrdinarySelection, PreparedSelectionApproval,
    _resolve_ordinary_row, _validate_plan, project_ordinary_selected_route,
)
from .prepared_route import PreparedRouteGrant, PreparedRouteGrantRef, _digest, _opaque_id

_REFUSAL = "ordinary_first_dispatch_refused"
_MAX_FIRST_WRITE_NS = 285_000_000_000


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


_Phase = Literal["start", "ready", "capture"]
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


class _Status(Enum):
    FRESH = auto()
    CLOSED = auto()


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
class _Sealed:
    pins: _FirstWritePins
    prepared: _PreparedObservation
    verified: VerifiedFirstWorkerRequest
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef

    def __repr__(self) -> str:
        return "_Sealed(<redacted>)"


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
    grant: PreparedRouteGrant
    ref: PreparedRouteGrantRef

    def __repr__(self) -> str:
        return "_ReplacementSealed(<redacted>)"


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
        self._state: (_Status | _Started | _Ready | _Sealed | _ReplacementStarted
                      | _ReplacementReady | _ReplacementSealed) = _Status.FRESH

    def __repr__(self) -> str:
        return "_FirstDispatch(<redacted>)"

    def _same_owner(self) -> bool:
        return getpid() == self._pid and current_thread() is self._thread

    def _returned(self) -> None:
        _require(self._same_owner() and not self._reentered)

    @contextmanager
    def _operation(self):
        _require(self._same_owner())
        if self._active:
            self._reentered = True
            raise ProviderIntegrityError(_REFUSAL) from None
        try:
            self._active = True
            yield
        except Exception:
            if self._same_owner():
                self._retire()
            raise ProviderIntegrityError(_REFUSAL) from None
        except BaseException as interrupted:
            # An active interruption takes precedence over a retirement failure.
            if self._same_owner():
                with suppress(BaseException):
                    self._retire()
            raise interrupted from None
        finally:
            # Coverage cannot merge the fork-child's false edge into the parent data file.
            if self._same_owner():  # pragma: no branch
                self._active = False

    def _retire(self) -> None:
        try:
            state = self._state
            self._state = _Status.CLOSED
            if isinstance(state, (_Ready, _Sealed, _ReplacementReady, _ReplacementSealed)):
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

    def capture(self, raw: bytes, *, observed: ObservedFirstWorkerRequest) -> None:
        with self._operation():
            ready = self._state
            _require(type(ready) in (_Ready, _ReplacementReady))
            verified = verify_ordinary_first_request(raw, submission=ready.submission,
                                                     approved=ready.approved, observed=observed)
            self._returned()
            if type(ready) is _Ready:
                ready.grant.require_prepared(ready.ref, verified.binding)
                self._returned()
                self._current(ready.pins, "capture", ready.prepared, floor=ready.sample)
                self._state = _Sealed(ready.pins, ready.prepared, verified, ready.grant, ready.ref)
            else:
                sample = self._replacement_current(
                    ready.pins, ready.provenance, ready.current, _REPLACEMENT_CAPTURE, ready.prepared,
                    floor=ready.sample,
                )
                ready.grant.require_prepared(ready.ref, verified.binding)
                self._returned()
                sample = self._replacement_current(
                    ready.pins, ready.provenance, ready.current, _REPLACEMENT_CAPTURE, ready.prepared,
                    floor=sample,
                )
                self._state = _ReplacementSealed(
                    ready.pins, ready.prepared, ready.provenance, verified, sample,
                    ready.grant, ready.ref,
                )

    def close(self) -> None:
        with self._operation():
            self._retire()
