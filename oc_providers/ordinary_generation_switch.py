"""Host-private retirement barrier for one ordinary foreground replacement."""

from collections.abc import Callable
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from enum import Enum, auto
from hashlib import sha256
from os import getpid
from threading import Lock, current_thread

from .contracts import ProviderIntegrityError
from .ordinary_composer import _BootMoment, _DraftRender, _Owner, _Submission, _literal, _time_in_scope, _valid_moment
from .ordinary_composer import _check_pins as _check_composer_pins
from .ordinary_composer import _check_submission_route
from .ordinary_discovery_config import _check_row
from .ordinary_first_request import _validate_selection
from .ordinary_selected_route import OrdinarySelection
from .prepared_route import PreparedRouteBinding, _digest, _opaque_id

_REFUSAL = "ordinary_generation_switch_refused"


def _require(condition: bool) -> None:
    if not condition:
        raise ProviderIntegrityError(_REFUSAL) from None


class _Private:
    __slots__ = ()

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _Generation(_Private):
    generation: str
    process: str
    slot: str
    relay: str | None
    session: str
    endpoints: tuple[str, ...]
    grants: tuple[str, ...]
    home: str
    xdg: str
    runtime: str
    terminal: str
    placement_digest: str
    custody_digest: str
    retirement_authority: str

    def resources(self) -> tuple[str, ...]:
        return (
            self.generation, self.process, self.slot, self.session, self.home, self.xdg, self.runtime,
            self.terminal, *((self.relay,) if self.relay is not None else ()), *self.endpoints, *self.grants,
        )


@dataclass(frozen=True, slots=True, repr=False)
class _SwitchPins(_Private):
    foreground: str
    workspace: str
    attempt: str
    input_epoch: str
    hold_authority: str
    parked: _Generation
    switcher: _Generation
    cutoff: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _Consumed(_Private):
    transaction: str
    submission: _Submission


@dataclass(frozen=True, slots=True, repr=False)
class _Retirement(_Private):
    pins: _SwitchPins
    generation: _Generation
    producer: str
    release_id: str
    receipt_digest: str
    requested: _BootMoment
    quiescent: _BootMoment
    endpoints_closed: _BootMoment
    custody_released: _BootMoment
    observation_complete: bool


@dataclass(frozen=True, slots=True, repr=False)
class _Successor(_Private):
    generation: _Generation
    binding: PreparedRouteBinding


@dataclass(frozen=True, slots=True, repr=False)
class _HoldEpoch(_Private):
    authority: str
    incarnation: str
    revision: str


@dataclass(frozen=True, slots=True, repr=False)
class _ScopeProof(_Private):
    successor: _Successor
    epoch: _HoldEpoch
    canonical_scopes: tuple[str, ...]
    eligible: bool
    disjoint: bool


@dataclass(frozen=True, slots=True, repr=False)
class _Readback(_Private):
    pins: _SwitchPins
    moment: _BootMoment
    foreground_current: bool
    continuous: bool
    stopped: bool
    parked_fenced: bool
    switcher_keyless: bool
    scopes: _ScopeProof | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _Release(_Private):
    pins: _SwitchPins
    transaction: str
    selection: OrdinarySelection
    parked: _Retirement
    switcher: _Retirement
    successor: _Successor
    scopes: _ScopeProof


class _Phase(Enum):
    OPEN = auto()
    REPLACING = auto()
    ABANDONING = auto()
    CLOSED = auto()


def _check_generation(generation: _Generation) -> None:
    _require(type(generation) is _Generation
             and type(generation.endpoints) is tuple and 1 <= len(generation.endpoints) <= 16
             and type(generation.grants) is tuple and len(generation.grants) <= 16)
    resources = generation.resources()
    _require(all(_opaque_id(value) for value in resources) and len(set(resources)) == len(resources)
             and _digest(generation.placement_digest) and _digest(generation.custody_digest)
             and _opaque_id(generation.retirement_authority))


def _check_pins(pins: _SwitchPins) -> None:
    _require(type(pins) is _SwitchPins and _valid_moment(pins.cutoff)
             and all(_opaque_id(value) for value in (pins.foreground, pins.workspace, pins.attempt,
                                           pins.input_epoch, pins.hold_authority)))
    _check_generation(pins.parked)
    _check_generation(pins.switcher)
    _require(pins.switcher.relay is None and not pins.switcher.grants
             and not set(pins.parked.resources()).intersection(pins.switcher.resources())
             and pins.parked.custody_digest != pins.switcher.custody_digest
             and pins.parked.placement_digest != pins.switcher.placement_digest)


def _checked_retirement(
    pins: _SwitchPins, retirement: _Retirement, expected: _Generation, started: int,
) -> int:
    _require(type(retirement) is _Retirement and retirement.pins is pins and retirement.generation is expected
             and type(retirement.producer) is str and retirement.producer == expected.retirement_authority
             and _opaque_id(retirement.release_id) and _digest(retirement.receipt_digest)
             and retirement.observation_complete is True)
    request, quiet, endpoints, released = (
        _time_in_scope(moment, pins.cutoff) for moment in (
            retirement.requested, retirement.quiescent, retirement.endpoints_closed, retirement.custody_released,
        )
    )
    _require(started <= request < quiet < endpoints < released)
    return released


def _validated_submission_time(pins: _SwitchPins, submission: _Submission) -> int:
    _validate_selection(submission.selection)
    _check_row(submission.row)
    _check_composer_pins(submission.pins)
    _require(submission.selection.target.kind in ("google", "claude")
             and submission.row.target == submission.selection.target
             and submission.pins.input_epoch == pins.input_epoch
             and submission.selection.context.placement_digest == pins.switcher.placement_digest)
    _check_submission_route(submission)

    composer_cutoff = submission.pins.cutoff
    displayed = _time_in_scope(submission.displayed_at, composer_cutoff)
    rendered = _time_in_scope(submission.draft_displayed_at, composer_cutoff)
    submitted = _time_in_scope(submission.submitted_at, composer_cutoff)
    _time_in_scope(submission.submitted_at, pins.cutoff)
    _require(displayed < rendered < submitted and pins.cutoff.nanoseconds <= composer_cutoff.nanoseconds
             and type(submission.render_generation) is int
             and submission.render_generation > submission.pins.initial_render_generation)

    draft = submission.draft
    _require(type(draft) is _DraftRender and type(draft.revision) is int and draft.revision >= 1
             and bool(_literal(draft.prompt).strip()) and _digest(draft.digest)
             and sha256(draft.prompt).hexdigest() == draft.digest)
    return submitted


def _check_successor(pins: _SwitchPins, successor: _Successor, selection: OrdinarySelection) -> None:
    _require(type(successor) is _Successor and type(successor.binding) is PreparedRouteBinding)
    generation, binding = successor.generation, successor.binding
    _check_generation(generation)
    binding.__post_init__()
    target = selection.target
    prior = (*pins.parked.resources(), *pins.switcher.resources())
    _require(not generation.grants and not set(generation.resources()).intersection(prior)
             and generation.custody_digest not in (pins.parked.custody_digest, pins.switcher.custody_digest)
             and generation.placement_digest == binding.placement_digest
             and generation.placement_digest not in (pins.parked.placement_digest, pins.switcher.placement_digest)
             and binding.worker_incarnation == generation.process
             and binding.registration.provider in ("google", "claude")
             and binding.auth_mode == "subscription"
             and (binding.registration.provider, binding.registration.label, binding.model)
             == (target.kind, target.label, target.model))


def _check_scope(proof: _ScopeProof, successor: _Successor, authority: str) -> None:
    _require(type(proof) is _ScopeProof and proof.successor is successor
             and type(proof.epoch) is _HoldEpoch and proof.eligible is True and proof.disjoint is True)
    epoch, scopes = proof.epoch, proof.canonical_scopes
    _require(type(epoch.authority) is str and epoch.authority == authority
             and _opaque_id(epoch.incarnation) and _opaque_id(epoch.revision)
             and type(scopes) is tuple and 1 <= len(scopes) <= 16
             and all(_digest(scope) for scope in scopes) and len(set(scopes)) == len(scopes))


class _GenerationSwitch(_Private):
    """Keep only parent-authenticated evidence and a single private release.

    The parent claims an already-consumed composer transaction across barrier
    instances and supplies current observations on the owning process and thread.
    It owns physical retirement outside these calls. Only the separate issuer may
    apply either effect, conditionally at the actual sink against the same hold epoch.
    """

    def __init__(self, *, owner: _Owner, pins: _SwitchPins,
                 claim_consumed: Callable[[_SwitchPins, _Consumed], bool],
                 require_current: Callable[[_SwitchPins, _Successor | None], _Readback]) -> None:
        try:
            _require(type(owner) is _Owner and owner._thread is current_thread()
                     and callable(claim_consumed) and callable(require_current))
            _check_pins(pins)
        except Exception:
            raise ProviderIntegrityError(_REFUSAL) from None
        self._owner = owner
        self._pins = pins
        self._claim_consumed = claim_consumed
        self._require_current = require_current
        self._pid = getpid()
        self._thread = current_thread()
        self._lock = Lock()
        self._reentered = False
        self._phase = _Phase.OPEN
        self._sample = 0
        self._transaction: tuple[str, OrdinarySelection] | None = None

    def _close(self) -> None:
        self._phase = _Phase.CLOSED
        self._transaction = None

    @contextmanager
    def _operation(self, owner: _Owner, phase: _Phase):
        _require(getpid() == self._pid and current_thread() is self._thread)
        if not self._lock.acquire(blocking=False):
            self._reentered = True
            raise ProviderIntegrityError(_REFUSAL) from None
        try:
            _require(owner is self._owner and self._phase is phase)
            yield
            _require(getpid() == self._pid and current_thread() is self._thread and not self._reentered)
        except Exception:
            self._close()
            raise ProviderIntegrityError(_REFUSAL) from None
        except BaseException as interruption:
            self._phase = _Phase.CLOSED
            with suppress(BaseException):
                self._close()
            raise interruption from None
        finally:
            self._lock.release()

    def _observe(self, successor: _Successor | None = None) -> _Readback:
        observed = self._require_current(self._pins, successor)
        _require(getpid() == self._pid and current_thread() is self._thread
                 and not self._reentered and type(observed) is _Readback and observed.pins is self._pins
                 and observed.foreground_current is True and observed.continuous is True and observed.stopped is False
                 and observed.parked_fenced is True and observed.switcher_keyless is True)
        now = _time_in_scope(observed.moment, self._pins.cutoff)
        _require(self._sample <= now)
        self._sample = now
        return observed

    def begin_replacement(self, owner: _Owner, consumed: _Consumed) -> None:
        with self._operation(owner, _Phase.OPEN):
            _require(type(consumed) is _Consumed and _opaque_id(consumed.transaction)
                     and type(consumed.submission) is _Submission)
            submission = consumed.submission
            submitted = _validated_submission_time(self._pins, submission)
            self._phase = _Phase.REPLACING
            # Spend recognition across barrier instances before currentness callbacks.
            claimed = self._claim_consumed(self._pins, consumed)
            _require(getpid() == self._pid and current_thread() is self._thread
                     and claimed is True and not self._reentered)
            self._observe()
            _require(submitted <= self._sample)
            self._transaction = (consumed.transaction, submission.selection)

    def finish_replacement(self, owner: _Owner, parked: _Retirement,
                           switcher: _Retirement, successor: _Successor) -> _Release:
        with self._operation(owner, _Phase.REPLACING):
            completed = max(
                _checked_retirement(self._pins, parked, self._pins.parked, self._sample),
                _checked_retirement(self._pins, switcher, self._pins.switcher, self._sample),
            )
            _require(parked.release_id != switcher.release_id and parked.receipt_digest != switcher.receipt_digest)
            transaction, selection = self._transaction
            _check_successor(self._pins, successor, selection)
            observed = self._observe(successor)
            _require(completed <= self._sample)
            _check_scope(observed.scopes, successor, self._pins.hold_authority)
            self._close()
            return _Release(self._pins, transaction, selection, parked, switcher, successor, observed.scopes)

    def begin_abandonment(self, owner: _Owner) -> None:
        with self._operation(owner, _Phase.OPEN):
            self._phase = _Phase.ABANDONING
            self._observe()

    def finish_abandonment(self, owner: _Owner, switcher: _Retirement) -> None:
        with self._operation(owner, _Phase.ABANDONING):
            completed = _checked_retirement(self._pins, switcher, self._pins.switcher, self._sample)
            self._observe()
            _require(completed <= self._sample)
            self._close()
