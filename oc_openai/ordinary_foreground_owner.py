"""Keep an inert discovery result private through one held admission call."""

from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
import math
from os import getpid
import threading
import time
from typing import TypeVar

from oc_providers.catalog import DiscoveryCatalog, LaunchRefusedError
from oc_providers.contracts import ProviderIntegrityError
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig

from .cli import StreamTerminal
from .session_admission import (
    AdmissionChannel,
    OrdinaryAdmissionBinding,
    _ordinary_owner_refusal,
    _require_ordinary_binding,
    _validate_intent,
    run_admission_session,
)

_AVAILABLE = object()
_INVOKING = object()
_BOUND = object()
_FINISHED = object()
_Result = TypeVar("_Result")


def _intent_pairs(value: object) -> bool:
    if not isinstance(value, tuple) or type(value) is not tuple:
        return False
    return all(
        type(pair) is tuple and len(pair) == 2 and all(type(part) is str for part in pair)
        for pair in value
    )


def _finite_deadline(value: object) -> bool:
    return type(value) is float and math.isfinite(value)


def _validate_binding(binding: OrdinaryAdmissionBinding) -> None:
    if type(binding) is not OrdinaryAdmissionBinding or not _intent_pairs(binding.intent):
        raise _ordinary_owner_refusal()
    try:
        intent = _validate_intent(dict(binding.intent))
        _require_ordinary_binding(binding, tuple(sorted(intent.items())), intent["cli_ui_mode"])
    except (LaunchRefusedError, ProviderIntegrityError, ValueError):
        raise _ordinary_owner_refusal() from None


@dataclass(frozen=True, repr=False)
class _Accepted:
    result: StockDiscoveryConfig


class _Invocation:
    def __init__(self, owner: "ReservationOrdinaryAdmissionOwner"):
        self.owner = owner
        self.stage: object = _INVOKING
        self.deadline = 0.0


class HeldOrdinaryReservation:
    """Record a reservation the trusted host has established independently.

    The host retains the read loan through admission cleanup and independent
    quiescence, including after logical revocation. Keep expiry beyond #244's
    ADMISSION_SECONDS horizon, with margin for the time before admission starts.
    """

    def __init__(self, binding: OrdinaryAdmissionBinding, *, expires_at: float):
        _validate_binding(binding)
        if not _finite_deadline(expires_at):
            raise _ordinary_owner_refusal()
        self._binding = binding
        self._expires_at = expires_at
        self._pid = getpid()
        self._mutex = threading.RLock()
        self._state: object = _AVAILABLE

    def _require_creator_process(self) -> None:
        if getpid() != self._pid:
            raise _ordinary_owner_refusal() from None

    def _run_fenced(self, action: Callable[[], _Result], *, blocking: bool) -> _Result:
        """Run action under the mutex with one recovery region around it.

        This is a plain call, not a generator context manager: no wrapper frame
        is ever suspended or executing outside this try while the mutex is held,
        so one interruption anywhere under the lock reaches the recovery below.
        Reentry is judged from lock ownership alone, so no separate flag can be
        left set after the lock is free.
        """
        if self._mutex._is_owned():
            # A nested call from the thread that already holds the fence.
            raise _ordinary_owner_refusal()
        acquired = False
        try:
            # Acquire inside the inner try so no statement boundary sits between
            # a successful acquire and the region that releases it.
            try:
                acquired = self._mutex.acquire(blocking=blocking)
                if acquired is not True:
                    # Busy, or an anomalous lock result. Nothing was acquired.
                    raise _ordinary_owner_refusal()
                return action()
            finally:
                if acquired is True:
                    self._mutex.release()
        except BaseException:
            # An interruption can land after acquire returns but before `acquired`
            # is assigned, or before release returns. Release only what this
            # thread still owns; a busy contender never touches the holder's lock.
            if self._mutex._is_owned():
                self._mutex.release()
            raise

    def _finish(self) -> None:
        self._require_creator_process()
        if type(self._state) is _Invocation:
            self._state.stage = _FINISHED
        self._state = _FINISHED

    def revoke(self) -> None:
        """Serialize logical revocation. The host owns physical retirement."""
        self._require_creator_process()

        def revoke() -> None:
            self._require_creator_process()
            self._finish()

        self._run_fenced(revoke, blocking=True)

    def _claim(self, invocation: _Invocation) -> None:
        self._require_creator_process()

        def claim() -> None:
            self._require_creator_process()
            if self._state is not _AVAILABLE:
                raise _ordinary_owner_refusal()
            self._state = invocation

        self._run_fenced(claim, blocking=False)

    def _discard(self, invocation: _Invocation) -> None:
        self._require_creator_process()

        def discard() -> None:
            self._require_creator_process()
            if self._state is invocation:
                self._finish()

        self._run_fenced(discard, blocking=True)


class ReservationOrdinaryAdmissionOwner:
    """Claim once on the main thread and return display input after clean exit."""

    def __init__(self, reservation: HeldOrdinaryReservation):
        if (
            type(reservation) is not HeldOrdinaryReservation
            or reservation._pid != getpid()
            or threading.current_thread() is not threading.main_thread()
        ):
            raise _ordinary_owner_refusal() from None
        self._reservation = reservation
        self._pid = reservation._pid
        self._origin = threading.current_thread()
        self._active: _Invocation | None = None

    def _same_owner(self) -> bool:
        return getpid() == self._pid and threading.current_thread() is self._origin

    def _require_owner(self) -> None:
        if not self._same_owner():
            raise _ordinary_owner_refusal() from None

    def _run_operation(self, action: Callable[[_Invocation], _Result]) -> _Result:
        self._require_owner()
        reservation = self._reservation

        def operate() -> _Result:
            self._require_owner()
            invocation = self._active
            if invocation is None or invocation.owner is not self or reservation._state is not invocation:
                raise _ordinary_owner_refusal()
            try:
                result = action(invocation)
            except Exception:
                if not self._same_owner():
                    raise _ordinary_owner_refusal() from None
                reservation._finish()
                raise
            except BaseException:
                if not self._same_owner():
                    raise
                reservation._finish()
                raise
            self._require_owner()
            return result

        return reservation._run_fenced(operate, blocking=False)

    def bind(self, intent: tuple[tuple[str, str], ...], deadline: float) -> OrdinaryAdmissionBinding:
        def record(invocation: _Invocation) -> OrdinaryAdmissionBinding:
            reservation = self._reservation
            expected = reservation._binding
            observed = time.monotonic()
            self._require_owner()
            if (
                invocation.stage is not _INVOKING
                or not _intent_pairs(intent)
                or intent != expected.intent
                or not _finite_deadline(deadline)
                or not observed < deadline <= reservation._expires_at
            ):
                raise _ordinary_owner_refusal()
            invocation.deadline = deadline
            invocation.stage = _BOUND
            return expected

        return self._run_operation(record)

    def _require_bound(
        self, invocation: _Invocation, binding: OrdinaryAdmissionBinding, deadline: float,
    ) -> None:
        observed = time.monotonic()
        self._require_owner()
        if (
            invocation.stage is not _BOUND
            or binding is not self._reservation._binding
            or not _finite_deadline(deadline)
            or deadline != invocation.deadline
            or observed >= deadline
        ):
            raise _ordinary_owner_refusal()

    def require_current(self, binding: OrdinaryAdmissionBinding, deadline: float) -> None:
        self._run_operation(lambda invocation: self._require_bound(invocation, binding, deadline))

    def accept_discovery(
        self,
        binding: OrdinaryAdmissionBinding,
        result: StockDiscoveryConfig,
        deadline: float,
        window_check: Callable[[], None],
    ) -> None:
        def accept(invocation: _Invocation) -> None:
            self._require_bound(invocation, binding, deadline)
            if (
                type(result) is not StockDiscoveryConfig
                or type(result.config_bytes) is not bytes
                or not result.config_bytes
                or type(result.catalog) is not DiscoveryCatalog
                or not callable(window_check)
            ):
                raise _ordinary_owner_refusal()
            accepted = _Accepted(result)
            if window_check() is not None:
                raise _ordinary_owner_refusal()
            self._require_owner()
            invocation.stage = accepted

        self._run_operation(accept)

    def _collect(
        self, invocation: _Invocation, status: object, channel: AdmissionChannel, cancelled: threading.Event,
    ) -> tuple[int, StockDiscoveryConfig | None]:
        reservation = self._reservation
        if not self._same_owner() or reservation._pid != getpid():
            return (1, None)

        def collect() -> tuple[int, StockDiscoveryConfig | None]:
            if not self._same_owner() or reservation._pid != getpid():
                return (1, None)
            if reservation._state is not invocation:
                return (1, None)
            accepted = invocation.stage
            observed = time.monotonic()
            stopped = cancelled.is_set()
            if not self._same_owner() or reservation._pid != getpid():
                return (1, None)
            reservation._finish()
            if (
                self._active is invocation
                and invocation.owner is self
                and type(accepted) is _Accepted
                and type(status) is int
                and status == 0
                and observed < invocation.deadline
                and channel.cancelled is cancelled
                and stopped is False
            ):
                return (0, accepted.result)
            return (1, None)

        return reservation._run_fenced(collect, blocking=True)

    def run(self, channel: AdmissionChannel, terminal: StreamTerminal) -> tuple[int, StockDiscoveryConfig | None]:
        if (
            not self._same_owner()
            or self._active is not None
            or type(channel) is not AdmissionChannel
            or type(terminal) is not StreamTerminal
        ):
            return (1, None)
        cancelled = channel.cancelled
        if type(cancelled) is not threading.Event:
            return (1, None)
        invocation = _Invocation(self)
        try:
            # Block reentry before claiming. Owner operations also require the
            # reservation's matching claim under the fence.
            self._active = invocation
            try:
                self._reservation._claim(invocation)
            except LaunchRefusedError:
                return (1, None)
            status = run_admission_session(channel, terminal, ordinary_owner=self)
            if not self._same_owner():
                return (1, None)
            return self._collect(invocation, status, channel, cancelled)
        except Exception:
            if not self._same_owner():
                return (1, None)
            with suppress(BaseException):
                self._reservation._discard(invocation)
            raise
        except BaseException:
            if not self._same_owner():
                raise
            # Preserve the original interruption even if discard is interrupted.
            # Closing the local guard also blocks collection after uncertain cleanup.
            with suppress(BaseException):
                self._reservation._discard(invocation)
            raise
        finally:
            if self._same_owner():
                self._active = None
