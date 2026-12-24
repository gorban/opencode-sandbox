"""Read-only host liveness after a confirmed first ordinary provider write."""

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum, auto
from os import getpid
from threading import Event, current_thread
from typing import Protocol

from .contracts import ProviderIntegrityError
from .ordinary_composer import _BootMoment, _time_in_scope, _valid_moment
from .prepared_route import PreparedRouteBinding, _digest, _opaque_id

_REFUSAL = "ordinary_active_turn_refused"
_MAX_ORDINAL = (1 << 31) - 1


@dataclass(frozen=True, slots=True, repr=False)
class _TurnKey:
    binding: PreparedRouteBinding
    owner: str
    holder: str
    attempt: str
    grant_commitment: str
    endpoint_commitment: str


@dataclass(frozen=True, slots=True, repr=False)
class _AcceptedSpend:
    key: _TurnKey
    durable_spend_receipt: str
    first_write_receipt: str
    provider_application_sha256: str
    accepted_at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _Terminal:
    terminal_id: str
    observation_sha256: str


class _ObservedState(Enum):
    ACTIVE = auto()
    TERMINAL = auto()


@dataclass(frozen=True, slots=True, repr=False)
class _TurnObservation:
    accepted: _AcceptedSpend
    ordinal: int
    state: _ObservedState
    at: _BootMoment
    terminal: _Terminal | None


class _ObserveTurn(Protocol):
    def __call__(self, key: _TurnKey, ordinal: int, /) -> _TurnObservation: ...


def _require(condition: bool) -> None:
    if not condition:
        raise ProviderIntegrityError(_REFUSAL) from None


def _validate_key(key: _TurnKey) -> None:
    _require(type(key) is _TurnKey and type(key.binding) is PreparedRouteBinding)
    key.binding.__post_init__()
    _require(key.binding.registration.provider in ("google", "claude") and key.binding.auth_mode == "subscription")
    _require(all(_opaque_id(value) for value in (key.owner, key.holder, key.attempt)))
    _require(_digest(key.grant_commitment) and _digest(key.endpoint_commitment))


def _validate_accepted(accepted: _AcceptedSpend) -> None:
    _require(type(accepted) is _AcceptedSpend)
    _validate_key(accepted.key)
    receipts = (accepted.durable_spend_receipt, accepted.first_write_receipt, accepted.provider_application_sha256)
    _require(all(_digest(value) for value in receipts) and _valid_moment(accepted.accepted_at))
    _require(len({*receipts, accepted.key.grant_commitment, accepted.key.endpoint_commitment}) == 5)


def _validate_terminal(terminal: _Terminal) -> None:
    _require(type(terminal) is _Terminal and _opaque_id(terminal.terminal_id) and _digest(terminal.observation_sha256))


class _ActiveTurnView:
    __slots__ = ("_accepted", "_cutoff", "_stop", "_clock", "_observe", "_pid", "_thread",
                 "_ordinal", "_last_after", "_busy", "_poisoned", "_closed")

    def __new__(cls):
        raise ProviderIntegrityError(_REFUSAL) from None

    def _retire(self) -> None:
        self._closed = True
        self._accepted = self._cutoff = self._stop = self._clock = self._observe = None

    def _require_owner(self) -> None:
        _require(getpid() == self._pid and current_thread() is self._thread)
        if self._busy:
            self._poisoned = True
            raise ProviderIntegrityError(_REFUSAL) from None

    @contextmanager
    def _operation(self):
        self._require_owner()
        finished = False
        try:
            self._busy = True
            self._require_live()
            yield
            finished = True
        except (KeyboardInterrupt, SystemExit) as error:
            raise error from None
        except Exception:
            raise ProviderIntegrityError(_REFUSAL) from None
        finally:
            if not finished:
                self._retire()
            self._busy = False

    def _require_live(self) -> None:
        _require(getpid() == self._pid and not self._closed and not self._poisoned and not Event.is_set(self._stop))

    def _clock_sample(self) -> int:
        self._require_live()
        moment = self._clock()
        self._require_live()
        return _time_in_scope(moment, self._cutoff)

    def _observe_current(self, key: _TurnKey) -> tuple[_TurnObservation, int]:
        _validate_key(key)
        _require(key == self._accepted.key and self._ordinal < _MAX_ORDINAL)
        self._ordinal += 1
        before = self._clock_sample()
        _require(self._last_after <= before)
        self._require_live()
        observed = self._observe(self._accepted.key, self._ordinal)
        self._require_live()
        after = self._clock_sample()
        _require(type(observed) is _TurnObservation and type(observed.ordinal) is int
                 and observed.ordinal == self._ordinal)
        _validate_accepted(observed.accepted)
        _require(observed.accepted == self._accepted and before <= _time_in_scope(observed.at, self._cutoff) <= after)
        return observed, after

    def check(self, key: _TurnKey, /) -> None:
        with self._operation():
            observed, after = self._observe_current(key)
            _require(observed.state is _ObservedState.ACTIVE and observed.terminal is None)
            self._last_after = after
            self._require_live()

    def confirm_terminal(self, key: _TurnKey, terminal: _Terminal, /) -> None:
        with self._operation():
            _validate_terminal(terminal)
            observed, _ = self._observe_current(key)
            _require(observed.state is _ObservedState.TERMINAL)
            _validate_terminal(observed.terminal)
            _require(observed.terminal == terminal)
            self._require_live()
            self._retire()

    def close(self) -> None:
        self._require_owner()
        self._retire()


def _open_active_turn(
    accepted: _AcceptedSpend, /, *, cutoff: _BootMoment, stop: Event,
    clock: Callable[[], _BootMoment], observe: _ObserveTurn,
) -> _ActiveTurnView:
    """Observe the first live state under the transition fence held by the owner.

    The owner independently confirms the first write and permits one view for
    the accepted attempt. The same fence must guard every subsequent read.
    """
    try:
        _validate_accepted(accepted)
        _require(_valid_moment(cutoff) and type(stop) is Event and callable(clock) and callable(observe))
        accepted_time = _time_in_scope(accepted.accepted_at, cutoff)
    except (KeyboardInterrupt, SystemExit) as error:
        raise error from None
    except Exception:
        raise ProviderIntegrityError(_REFUSAL) from None

    view = object.__new__(_ActiveTurnView)
    view._accepted, view._cutoff, view._stop = accepted, cutoff, stop
    view._clock, view._observe = clock, observe
    view._pid, view._thread = getpid(), current_thread()
    view._ordinal, view._last_after = 0, accepted_time
    view._busy = view._poisoned = view._closed = False
    view.check(accepted.key)
    return view
