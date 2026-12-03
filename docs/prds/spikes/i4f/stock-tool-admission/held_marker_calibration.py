"""Stock-free composition of a held fixture owner and the existing marker observer."""

from contextlib import AbstractContextManager
from dataclasses import dataclass, field
import hashlib
import math
import re
from threading import Lock
from typing import Callable, Protocol

from tests.e2e.marker_effect_preflight import MARKER, NAMESPACES, ObservedProcess, Placement, observe_marker


COMMANDS = (b"D", b"O", b"W", b"C", b"E")
MARKER_SHA256 = hashlib.sha256(MARKER).hexdigest()
_UNATTEMPTED = object()


class Refusal(RuntimeError):
    """The calibration could not verify the original synthetic case."""


def _require(condition, reason):
    if not condition:
        raise Refusal(reason)


@dataclass(frozen=True)
class CasePin:
    """Independent fixture reservation and expected placement and mount facts."""

    generation: object
    reservation: object
    placement: Placement
    scratch_identity: tuple[int, int]
    mount_sha256: str
    deadline: float


@dataclass(frozen=True)
class HeldCase:
    pin: CasePin
    process: ObservedProcess
    scratch: int
    request_writer: int
    events: int
    wait_status: Callable[[float], int]


@dataclass(frozen=True)
class HeldReadback:
    """Owner evidence sampled from the original held scratch handle."""

    held: HeldCase
    scratch_handle: int
    scratch_identity: tuple[int, int]


@dataclass(frozen=True)
class CommandReadback:
    """Independent owner evidence of custody and the current subject event."""

    binding: HeldReadback
    writer_custody: object
    ready_for: bytes


@dataclass(frozen=True)
class Retirement:
    # Read before closing the original scratch handle and join to its terminal disposition.
    binding: HeldReadback
    forwarded: tuple[bytes, ...]
    subject_and_observer_retired: bool
    scope_retired: bool
    scratch_retired: bool
    control_closed: bool
    request_eof_clean: bool


@dataclass(frozen=True)
class CalibrationResult:
    mount_sha256: str
    marker_sha256: str
    effect_binding_sha256: str
    status: str = field(init=False, default="stock-free-marker-calibration-unqualified")


class Owner(Protocol):
    """Trusted fixture interface. The actual command writer stays with the owner."""

    def open_held_case(self, deadline: float) -> AbstractContextManager[HeldCase]: ...
    def read_held(self, held: HeldCase) -> HeldReadback: ...
    def stage(self, held: HeldCase, result: CalibrationResult) -> bool: ...
    def read_retirement(self, held: HeldCase) -> Retirement: ...
    def accept(self, retirement: Retirement, result: CalibrationResult) -> CalibrationResult | None:
        """Commit the exact result under the command and retirement arbiter."""
        ...


def _digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _identity(value):
    return (type(value) is tuple and len(value) == 2
            and all(type(part) is int and part >= 0 for part in value) and value[1] > 0)


def _same_case(current, held):
    try:
        _validate_held(current, held.pin.deadline)
    except Refusal:
        return False
    return (current.pin.generation is held.pin.generation
            and current.pin.reservation is held.pin.reservation and current == held)


def _closed_placement(placement):
    return (type(placement.ids) is tuple and len(placement.ids) == 8
            and all(type(value) is int and value >= 0 for value in placement.ids)
            and type(placement.contexts) is tuple and len(placement.contexts) == 3
            and all(_digest(value) for value in placement.contexts)
            and type(placement.namespaces) is tuple and len(placement.namespaces) == len(NAMESPACES)
            and all(_identity(value) for value in placement.namespaces))


def _validate_held(held, deadline):
    _require(type(held) is HeldCase and type(held.pin) is CasePin, "calibration-held-case")
    pin = held.pin
    placement = pin.placement
    _require(pin.generation is not None and pin.reservation is not None
             and type(pin.deadline) in (int, float) and pin.deadline == deadline
             and _identity(pin.scratch_identity) and _digest(pin.mount_sha256), "calibration-held-pin")
    _require(type(placement) is Placement and type(placement.role) is str and placement.role == "worker"
             and type(held.process) is ObservedProcess and type(placement.pid) is int
             and type(held.process.pid) is int and held.process.pid == placement.pid and placement.pid > 0
             and type(placement.start) is int and placement.start > 0
             and _closed_placement(placement), "calibration-held-worker")
    descriptors = (held.process.pidfd, held.process.proc, held.scratch, held.request_writer, held.events)
    _require(all(type(fd) is int and fd >= 0 for fd in descriptors)
             and len(set(descriptors)) == len(descriptors)
             and callable(held.wait_status), "calibration-held-handles")


def _same_binding(readback, held):
    return (type(readback) is HeldReadback and _same_case(readback.held, held)
            and type(readback.scratch_handle) is int and readback.scratch_handle == held.scratch
            and _identity(readback.scratch_identity)
            and readback.scratch_identity == held.pin.scratch_identity)


def _complete(retirement, held):
    return (type(retirement) is Retirement and _same_binding(retirement.binding, held)
            and type(retirement.forwarded) is tuple and retirement.forwarded == COMMANDS
            and all(type(byte) is bytes for byte in retirement.forwarded)
            and retirement.subject_and_observer_retired is True and retirement.scope_retired is True
            and retirement.scratch_retired is True and retirement.control_closed is True
            and retirement.request_eof_clean is True)


def _stage(observed, pin):
    _require(type(observed) is dict and observed.keys() == {
        "status", "role", "job_positive", "marker_sha256", "effect_binding_sha256", "observer_completed",
    }, "calibration-observer-result")
    _require(type(observed["status"]) is str and observed["status"] == "marker-effect-observed"
             and type(observed["role"]) is str and observed["role"] == "worker"
             and observed["job_positive"] is True and observed["observer_completed"] is True
             and type(observed["marker_sha256"]) is str and observed["marker_sha256"] == MARKER_SHA256
             and _digest(observed["effect_binding_sha256"]), "calibration-observer-result")
    return CalibrationResult(pin.mount_sha256, MARKER_SHA256, observed["effect_binding_sha256"])


def calibrate(owner: Owner, deadline: float, *, clock, observer=observe_marker) -> CalibrationResult:
    """Return one immutable observation only after joined retirement and fenced acceptance."""

    staged = None
    try:
        _require(type(deadline) in (int, float) and math.isfinite(deadline)
                 and clock() < deadline, "calibration-deadline")
        with owner.open_held_case(deadline) as held:
            _validate_held(held, deadline)
            _require(_same_binding(owner.read_held(held), held) and clock() < deadline,
                     "calibration-held-readback")
            observed = observer(held.process, held.pin.placement, held.scratch, held.request_writer,
                                held.events, held.wait_status, deadline)
            result = _stage(observed, held.pin)
            _require(owner.stage(held, result) is True, "calibration-staging")
            staged = result
        _require(staged is not None, "calibration-staging")
        retirement = owner.read_retirement(held)
        _require(_complete(retirement, held), "calibration-retirement")
        _require(clock() < deadline and owner.accept(retirement, staged) is staged, "calibration-acceptance")
    except Refusal:
        raise
    except Exception:
        raise Refusal("calibration-owner-or-observer-unavailable") from None
    return staged


class CommandFence:
    """In-process owner model. Trusted commit callbacks are bounded and never re-enter the fence."""

    def __init__(self, held: HeldCase, *, writer_custody, clock, write_one, close_writer):
        self._held = held
        self._custody = writer_custody
        self._clock = clock
        self._write_one = write_one
        self._close_writer = close_writer
        self._lock = Lock()
        self._forwarded = ()
        self._closed = False
        self._cancelled = False
        self._staged = None
        self._retirement = None
        self._publication = _UNATTEMPTED

    def _live(self):
        return not self._cancelled and self._clock() < self._held.pin.deadline

    def _matches(self, readback, request):
        return (type(readback) is CommandReadback and _same_binding(readback.binding, self._held)
                and self._custody is not None and readback.writer_custody is self._custody
                and type(readback.ready_for) is bytes and readback.ready_for == request)

    def _seal(self):
        if not self._closed:
            self._closed = True
            try:
                self._close_writer()
            except BaseException:
                self._cancelled = True
                raise

    def _forward_one(self, request, captured, recheck):
        _require(self._live() and not self._closed, "calibration-command-closed")
        phase = len(self._forwarded)
        _require(type(request) is bytes and (request,) == COMMANDS[phase:phase + 1],
                 "calibration-command-order")
        _require(self._matches(captured, request) and self._matches(recheck(), request)
                 and self._live(), "calibration-command-readback")
        count = self._write_one(request)
        _require(type(count) is int and count == 1, "calibration-command-write")
        self._forwarded += (request,)
        _require(self._live(), "calibration-command-deadline")

    def forward(self, request, *, capture, recheck):
        """Decide exactly one frame. Any failure seals the original writer."""

        try:
            captured = capture()
        except BaseException:
            self.cancel()
            raise
        with self._lock:
            try:
                self._forward_one(request, captured, recheck)
            except BaseException:
                self._cancel()
                raise

    def _cancel(self):
        self._cancelled = True
        self._seal()

    def cancel(self):
        with self._lock:
            self._cancel()

    def close_admission(self):
        with self._lock:
            self._seal()

    def stage(self, result, *, current):
        """Bind the original immutable observation to this exact case once."""

        with self._lock:
            if not (self._staged is None and not self._closed and self._forwarded == COMMANDS and self._live()):
                self._cancel()
                return False
            try:
                matches = _same_binding(current(), self._held)
            except BaseException:
                self._cancel()
                raise
            if not (matches and self._live() and type(result) is CalibrationResult
                    and result.mount_sha256 == self._held.pin.mount_sha256
                    and result.marker_sha256 == MARKER_SHA256 and _digest(result.effect_binding_sha256)):
                self._cancel()
                return False
            self._staged = result
            return True

    def record_retirement(self, retirement):
        """Consume one independently issued terminal receipt after closing admission."""

        with self._lock:
            if (not self._closed or self._retirement is not None
                    or self._forwarded != COMMANDS or not _complete(retirement, self._held)):
                self._cancel()
                return False
            self._retirement = retirement
            return True

    def accept(self, retirement, result, *, current):
        """Commit and return the staged result once using fresh readback under the arbiter."""

        with self._lock:
            if self._publication is not _UNATTEMPTED:
                return None
            self._publication = None
            if not (self._live() and self._retirement is not None and retirement is self._retirement):
                return None
            if self._staged is None or result is not self._staged:
                return None
            if _same_case(current(), self._held) and self._live():
                self._publication = result
            return self._publication
