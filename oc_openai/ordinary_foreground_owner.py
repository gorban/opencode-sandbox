"""Keep an inert discovery result private through one held admission call."""

from collections.abc import Callable
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import math
import threading
import time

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
        self._mutex = threading.RLock()
        self._entry = threading.local()
        self._state: object = _AVAILABLE

    @contextmanager
    def _fence(self, *, blocking: bool):
        if getattr(self._entry, "active", False):
            raise _ordinary_owner_refusal()
        busy = False
        try:
            self._entry.active = True
            if blocking:
                with self._mutex:
                    yield
            else:
                acquired = self._mutex.acquire(blocking=False)
                if acquired is False:
                    busy = True
                elif acquired is True:
                    try:
                        yield
                    finally:
                        self._mutex.release()
                else:
                    raise _ordinary_owner_refusal()
            self._entry.active = False
        except BaseException:
            # An interruption can land before acquire or release returns to Python.
            # RLock recovery only releases a mutex owned by this thread.
            try:
                with suppress(RuntimeError):
                    self._mutex.release()
            finally:
                self._entry.active = False
            raise
        if busy:
            raise _ordinary_owner_refusal()

    def _finish(self) -> None:
        if type(self._state) is _Invocation:
            self._state.stage = _FINISHED
        self._state = _FINISHED

    def revoke(self) -> None:
        """Serialize logical revocation. The host owns physical retirement."""
        with self._fence(blocking=True):
            self._finish()

    def _claim(self, invocation: _Invocation) -> None:
        with self._fence(blocking=False):
            if self._state is not _AVAILABLE:
                raise _ordinary_owner_refusal()
            self._state = invocation

    def _discard(self, invocation: _Invocation) -> None:
        with self._fence(blocking=True):
            if self._state is invocation:
                self._finish()


class ReservationOrdinaryAdmissionOwner:
    """Claim once on the main thread and return display input after clean exit."""

    def __init__(self, reservation: HeldOrdinaryReservation):
        if type(reservation) is not HeldOrdinaryReservation or threading.current_thread() is not threading.main_thread():
            raise _ordinary_owner_refusal()
        self._reservation = reservation
        self._origin = threading.current_thread()
        self._active: _Invocation | None = None

    @contextmanager
    def _operation(self):
        if threading.current_thread() is not self._origin:
            raise _ordinary_owner_refusal()
        reservation = self._reservation
        with reservation._fence(blocking=False):
            invocation = self._active
            if invocation is None or invocation.owner is not self or reservation._state is not invocation:
                raise _ordinary_owner_refusal()
            try:
                yield invocation
            except BaseException:
                reservation._finish()
                raise

    def bind(self, intent: tuple[tuple[str, str], ...], deadline: float) -> OrdinaryAdmissionBinding:
        reservation = self._reservation
        expected = reservation._binding
        with self._operation() as invocation:
            if (
                invocation.stage is not _INVOKING
                or not _intent_pairs(intent)
                or intent != expected.intent
                or not _finite_deadline(deadline)
                or not time.monotonic() < deadline <= reservation._expires_at
            ):
                raise _ordinary_owner_refusal()
            invocation.deadline = deadline
            invocation.stage = _BOUND
            return expected

    def _require_bound(
        self, invocation: _Invocation, binding: OrdinaryAdmissionBinding, deadline: float,
    ) -> None:
        if (
            invocation.stage is not _BOUND
            or binding is not self._reservation._binding
            or not _finite_deadline(deadline)
            or deadline != invocation.deadline
            or time.monotonic() >= deadline
        ):
            raise _ordinary_owner_refusal()

    def require_current(self, binding: OrdinaryAdmissionBinding, deadline: float) -> None:
        with self._operation() as invocation:
            self._require_bound(invocation, binding, deadline)

    def accept_discovery(
        self,
        binding: OrdinaryAdmissionBinding,
        result: StockDiscoveryConfig,
        deadline: float,
        window_check: Callable[[], None],
    ) -> None:
        with self._operation() as invocation:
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
            invocation.stage = accepted

    def _collect(
        self, invocation: _Invocation, status: object, channel: AdmissionChannel, cancelled: threading.Event,
    ) -> tuple[int, StockDiscoveryConfig | None]:
        reservation = self._reservation
        with reservation._fence(blocking=True):
            if reservation._state is not invocation:
                return (1, None)
            accepted = invocation.stage
            reservation._finish()
            if (
                self._active is invocation
                and invocation.owner is self
                and type(accepted) is _Accepted
                and type(status) is int
                and status == 0
                and time.monotonic() < invocation.deadline
                and channel.cancelled is cancelled
                and cancelled.is_set() is False
            ):
                return (0, accepted.result)
            return (1, None)

    def run(self, channel: AdmissionChannel, terminal: StreamTerminal) -> tuple[int, StockDiscoveryConfig | None]:
        if (
            threading.current_thread() is not self._origin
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
            return self._collect(invocation, status, channel, cancelled)
        except BaseException:
            # Preserve the original interruption even if discard is interrupted.
            # Closing the local guard also blocks collection after uncertain cleanup.
            with suppress(BaseException):
                self._reservation._discard(invocation)
            raise
        finally:
            self._active = None
