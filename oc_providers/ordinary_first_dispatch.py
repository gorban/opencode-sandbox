"""Seal the first owned worker request before a later provider write."""

from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from enum import Enum, auto
from hashlib import sha256
from threading import current_thread
from typing import Literal, Protocol, cast

from .contracts import ProviderIntegrityError
from .ordinary_composer import (
    _BootMoment, _Composer, _DraftRender, _Owner, _Pins, _Submission,
    _check_pins, _literal, _time_in_scope, _valid_moment,
)
from .ordinary_discovery_config import StockDiscoveryConfig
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


class _FirstWriteCurrent(Protocol):
    def __call__(self, pins: _FirstWritePins, phase: _Phase, /,
                 prepared: _PreparedObservation | None) -> _BootMoment:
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


class _FirstDispatch:
    def __init__(self, *, require_current: _FirstWriteCurrent) -> None:
        _require(callable(require_current))
        self._require_current = require_current
        self._thread = current_thread()
        self._active = False
        self._reentered = False
        self._state: _Status | _Started | _Ready | _Sealed = _Status.FRESH

    def __repr__(self) -> str:
        return "_FirstDispatch(<redacted>)"

    @contextmanager
    def _operation(self):
        _require(current_thread() is self._thread)
        if self._active:
            self._reentered = True
            raise ProviderIntegrityError(_REFUSAL) from None
        try:
            self._active = True
            yield
        except Exception:
            self._retire()
            raise ProviderIntegrityError(_REFUSAL) from None
        except BaseException as interrupted:
            # An active interruption takes precedence over a retirement failure.
            with suppress(BaseException):
                self._retire()
            raise interrupted from None
        finally:
            self._active = False

    def _retire(self) -> None:
        try:
            state = self._state
            self._state = _Status.CLOSED
            if isinstance(state, (_Ready, _Sealed)):
                state.grant.retire()
                _require(not self._reentered)
        except BaseException as retirement_error:
            if isinstance(retirement_error, Exception):
                raise ProviderIntegrityError(_REFUSAL) from None
            # Preserve the first interruption without exposing a prior refusal.
            raise retirement_error from None

    def _current(self, pins: _FirstWritePins, phase: _Phase,
                 prepared: _PreparedObservation | None, *, floor: int) -> int:
        sample = self._require_current(pins, phase, prepared)
        _require(not self._reentered)
        timestamp = _time_in_scope(sample, pins.cutoff)
        _require(timestamp >= floor)
        return timestamp

    def start(self, composer: _Composer, owner: _Owner, *,
              pins: _FirstWritePins, collected: StockDiscoveryConfig, held: HeldOrdinaryDiscovery) -> None:
        with self._operation():
            _require(self._state is _Status.FRESH and type(composer) is _Composer and type(owner) is _Owner)
            _validate_pins(pins)
            submission = composer.take_submission(owner)
            _require(not self._reentered)
            submitted = _validate_consumed(submission, pins, collected, held)
            sample = self._current(pins, "start", None, floor=submitted)
            self._state = _Started(pins, submission, collected, held, sample)

    def ready(self, *, approval: PreparedSelectionApproval,
              prepared: _PreparedObservation, target: FirstWorkerTextTarget,
              transfer_id: str, grant: PreparedRouteGrant, ref: PreparedRouteGrantRef) -> None:
        with self._operation():
            started = self._state
            _require(type(started) is _Started and type(approval) is PreparedSelectionApproval)
            pins = started.pins
            _validate_plan(approval.plan, pins.selection)
            plan = replace(approval.plan, acknowledged_digests=approval.plan.acknowledged_digests.copy())
            approved_route = cast(PreparedSelectionApproval, replace(approval, plan=plan))
            project_ordinary_selected_route(started.collected, held=started.held,
                                            selection=pins.selection, approval=approved_route)
            _require(approved_route.binding.auth_mode == "subscription")
            row = _resolve_ordinary_row(started.collected, held=started.held, selection=pins.selection)
            _require(started.submission.row == row)
            floor = _prepared_floor(started, approved_route, prepared)
            _validate_target(target)
            _require(_opaque_id(transfer_id))
            approved = ApprovedFirstWorkerTurn(approved_route, pins.selection, row,
                                               started.submission.draft.digest, transfer_id, target)

            sample = self._current(pins, "ready", prepared, floor=floor)
            _require(type(grant) is PreparedRouteGrant and type(ref) is PreparedRouteGrantRef
                     and ref is grant.reference)
            grant.require_prepared(ref, approved_route.binding)
            _require(not self._reentered)
            sample = self._current(pins, "ready", prepared, floor=sample)
            self._state = _Ready(pins, started.submission, approved, prepared, sample, grant, ref)

    def capture(self, raw: bytes, *, observed: ObservedFirstWorkerRequest) -> None:
        with self._operation():
            ready = self._state
            _require(type(ready) is _Ready)
            verified = verify_ordinary_first_request(raw, submission=ready.submission,
                                                     approved=ready.approved, observed=observed)
            ready.grant.require_prepared(ready.ref, verified.binding)
            _require(not self._reentered)
            self._current(ready.pins, "capture", ready.prepared, floor=ready.sample)
            self._state = _Sealed(ready.pins, ready.prepared, verified, ready.grant, ready.ref)

    def close(self) -> None:
        with self._operation():
            self._retire()
