"""Private, owner-bound placement handoff for managed interactive launches."""

from collections.abc import Callable
from contextlib import contextmanager, ExitStack, nullcontext, suppress
from dataclasses import dataclass, field
import fcntl
import math
import os
from pathlib import Path
import re
import select
import signal
import stat
import termios
import threading
import time
from types import SimpleNamespace
from typing import Protocol

from oc_providers.catalog import (
    DiscoveryPlacement,
    DiscoveryTarget,
    LaunchRefusedError,
    _valid_discovery_digest,
    _validate_discovery_placement,
    _validate_discovery_target,
    plan_interactive_launch,
    preflight_admission_route,
    revalidate_interactive_launch,
    snapshot_launch_selections,
)
from oc_providers.config import load_managed_provider_config_with_digest
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig, build_stock_discovery_config
from oc_providers.ordinary_discovery_reader import DiscoveryReadAuthority, DiscoveryReadSession, OrdinaryDiscoveryReader
from oc_providers.prepared_route import PreparedRouteGrant
from oc_providers.standing_policy import StandingPolicyStore
from oc_providers.standing_policy_fs import ProtectedConfig
from oc_providers.standing_policy_records import ConfigEvidence, ConfigObservation, number

from .cli import StreamTerminal
from .connection_state import decode_json
from .managed.runtime import IMAGE_ID, host_operation_budget
from . import session_broker as broker

MAX_FRAME = 64 * 1024
ADMISSION_SECONDS = 285
SETUP_SECONDS = 3600
CREATION_SECONDS = 115
CLEANUP_SECONDS = 25
WATCHER_SETTLE_SECONDS = 1.0
_INTENT_KEYS = frozenset({
    "instance", "cwd", "provider_filter", "cli_ui_mode", "workspace_mode", "caller_cwd",
    "lifecycle_dir", "sandbox", "worktree_repo", "worktree_branch",
})
_WORKTREE_BRANCH = re.compile(r"[A-Za-z0-9._/@+-]+")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@dataclass(frozen=True)
class OrdinaryAdmissionBinding:
    """Read-only sources and placement established by the trusted foreground owner."""

    intent: tuple[tuple[str, str], ...]
    placement: DiscoveryPlacement
    config_observation: ConfigObservation = field(repr=False)
    config: ProtectedConfig = field(repr=False)
    policy: StandingPolicyStore = field(repr=False)
    authority: DiscoveryReadAuthority = field(repr=False)
    saved_row: DiscoveryTarget | None = None


class OrdinaryAdmissionOwner(Protocol):
    def bind(self, intent: tuple[tuple[str, str], ...], deadline: float) -> OrdinaryAdmissionBinding: ...

    def require_current(self, binding: OrdinaryAdmissionBinding, deadline: float) -> None: ...

    def accept_discovery(
        self, binding: OrdinaryAdmissionBinding, result: StockDiscoveryConfig,
        deadline: float, window_check: Callable[[], None],
    ) -> None:
        """Check the reservation and window before publishing the inert result once."""
        ...


@dataclass(slots=True, repr=False)
class _WatcherOutcome:
    completed: threading.Event = field(default_factory=threading.Event)
    failed: threading.Event = field(default_factory=threading.Event)
    interruption: BaseException | None = None
    watcher: threading.Thread | None = None
    _control_lock: threading.Lock = field(default_factory=threading.Lock)
    _control_closed: bool = False

    def record_failure(self, error: BaseException) -> None:
        with self._control_lock:
            if not self._control_closed and not isinstance(error, Exception):
                self.interruption = error
        self.failed.set()

    def take_interruption(self) -> BaseException | None:
        with self._control_lock:
            self._control_closed = True
            interruption, self.interruption = self.interruption, None
            return interruption

    def abandon_interruption(self) -> None:
        with self._control_lock:
            self._control_closed = True
            self.interruption = None


@dataclass(frozen=True, slots=True, repr=False)
class _WatcherSettlement:
    cancelled: bool
    session_returned: bool = True


def _empty_watcher(channel):
    return (channel._watcher is None and channel._retained_watcher is None
            and channel._watcher_outcome is None and channel._retained_outcome is None
            and channel._watcher_start_succeeded is False and channel._watcher_unsettled is False)


def _original_events(channel):
    return (channel.cancelled is channel._original_cancelled
            and channel._finished is channel._original_finished)


class _WatcherClaim:
    """One creator. Denial prevents evidence but never disposes of a live worker."""

    def __init__(self, channel, owner):
        self._lock = threading.Lock()
        self.pid = os.getpid()
        self.ident = threading.get_ident()
        self.channel = channel
        self.owner = owner
        self.cancelled = channel.cancelled
        self.finished = channel._finished
        self.worker = self.outcome = None
        self.phase = "pristine"
        self.denied = self.taken = self.active = False
        self.attempted = self.permit = self.settling = self.cleared = False

    def require_process(self):
        if os.getpid() != self.pid:
            raise AdmissionChannel._watcher_refusal()

    def creator(self):
        self.require_process()
        if threading.current_thread() is not threading.main_thread() or threading.get_ident() != self.ident:
            with self._lock:
                self.denied = True
            raise AdmissionChannel._watcher_refusal()

    def _detach(self):
        # Keep the dropped objects alive until the lock has been released.
        with self._lock:
            held = (self.owner, self.channel, self.worker, self.outcome, self.finished, self.cancelled)
            self.owner = self.channel = self.worker = self.outcome = self.finished = self.cancelled = None
        del held

    def invalidate(self):
        self.creator()
        with self._lock:
            self.denied = True
            active = self.active
        if not active:
            self._detach()

    def refuse(self):
        self.invalidate()
        raise AdmissionChannel._watcher_refusal()

    def bound(self, channel):
        return (channel is self.channel and channel._original_claim is self and getattr(channel, "_claim", None) is self
                and _original_events(channel) and channel.cancelled is self.cancelled
                and channel._finished is self.finished)

    def require(self, channel, expected, target=None):
        self.creator()
        valid = self.bound(channel)
        with self._lock:
            if valid and self.phase == expected and not self.denied:
                if target is not None:
                    self.phase = target
                return
        self.refuse()

    def enter(self, channel, owner, prepare_route):
        self.creator()
        if (self.active or owner is not self.owner or prepare_route is not None
                or not _empty_watcher(channel) or not self.bound(channel)
                or self.finished.is_set() or self.cancelled.is_set()):
            self.refuse()
        self.require(channel, "pristine", "entered")
        self.active = True

    def leave(self):
        self.creator()
        # A denial before ownership ends must also stop the pending success.
        with self._lock:
            accepted = self.active and self.phase == "restored" and not self.denied
            self.active = False
        if not accepted:
            self.invalidate()
        return accepted

    def reading(self, channel):
        self.require(channel, "reading")
        if self.cancelled.is_set() or self.finished.is_set() or not _empty_watcher(channel):
            self.refuse()

    def start(self, channel):
        self.require(channel, "validated", "starting")
        if not _empty_watcher(channel) or self.finished.is_set() or self.cancelled.is_set():
            self.refuse()
        self.outcome = _WatcherOutcome()
        self.worker = threading.Thread(
            target=channel._watch_marked, args=(self.outcome, self.finished, self.cancelled),
            name="oc-launch-owner", daemon=True,
        )
        self.outcome.watcher = self.worker
        self.require(channel, "starting")
        if not _empty_watcher(channel) or self.finished.is_set() or self.cancelled.is_set():
            self.refuse()
        channel._watcher, channel._watcher_outcome = self.worker, self.outcome
        self.require(channel, "starting", "watching")
        self._start_worker()
        channel._retained_watcher = self.worker
        channel._retained_outcome = self.outcome
        channel._watcher_start_succeeded = True
        if not self._pair(channel) or not self._published(channel):
            self.refuse()
        self.require(channel, "watching", "started")

    def _start_worker(self):
        # From here even a lost start return needs bounded settlement.
        self.attempted = True
        self.worker.start()

    def _pair(self, channel):
        return (self.bound(channel) and self.worker is not None and self.worker is channel._watcher
                and type(self.outcome) is _WatcherOutcome and self.outcome is channel._watcher_outcome
                and self.outcome.watcher is self.worker and channel._watcher_unsettled is False)

    def _published(self, channel):
        return (channel._retained_watcher is self.worker and channel._retained_outcome is self.outcome
                and channel._watcher_start_succeeded is True)

    def _prefix(self, channel):
        # Only prefixes of the three ordered publication stores in start().
        worker, outcome = channel._retained_watcher, channel._retained_outcome
        if self.phase == "started" or channel._watcher_start_succeeded is not False:
            return self._published(channel)
        if worker is None:
            return outcome is None
        return worker is self.worker and (outcome is None or outcome is self.outcome)

    def _intact(self, channel):
        if self.denied or not self.bound(channel) or self.finished.is_set():
            return False
        if self.phase in ("entered", "reading", "decoded", "validated"):
            return self.worker is None and _empty_watcher(channel)
        return (self.phase == "started" and self._pair(channel) and self._published(channel)
                and not self.outcome.failed.is_set())

    def _healthy(self, channel):
        return (self._intact(channel) and not self.cancelled.is_set()
                and not channel._watcher_unavailable() and self._intact(channel))

    def checkpoint(self, channel):
        cancelled = self.cancelled
        if cancelled is None:
            self.invalidate()
            raise AdmissionChannel._watcher_refusal()
        healthy = self._healthy(channel)
        if healthy and not cancelled.is_set():
            missing = channel._marked_owner_lost(0, self.creator)
            healthy = self._healthy(channel)
            if healthy and not missing and not cancelled.is_set():
                return
        if not self._intact(channel):
            self.invalidate()
        cancelled.set()
        raise LaunchRefusedError("launch_owner_lost", "Managed launch cancelled or owner channel closed.")

    def quarantine(self, channel):
        self.invalidate()
        channel._watcher_unsettled = True
        try:
            self.cancelled.set()
        finally:
            if self.outcome is not None:
                self.outcome.abandon_interruption()

    def _verified(self, channel):
        return (self.bound(channel) and self.attempted and self.settling
                and self.finished.is_set() and self.worker.is_alive() is False
                and self.outcome.watcher is self.worker and self.outcome.completed.is_set()
                and not self.outcome.failed.is_set() and self.outcome._control_closed is True
                and self.outcome.interruption is None and self.bound(channel))

    def _idle(self, channel):
        if (getattr(channel, "_claim", None) is not self or not _original_events(channel)
                or not _empty_watcher(channel) or self.permit):
            self.refuse()
        if self.cleared:
            return
        if self.phase == "pristine" and not self.active and not self.denied and self.bound(channel):
            self.cleared = True
            self.invalidate()
            return
        self.refuse()

    def finish(self, channel):
        self.creator()
        if self.cleared or not self.active:
            return self._idle(channel)
        if not self.permit:
            if self.outcome is not None:
                self.quarantine(channel)
            self.refuse()
        self.permit = False
        self.settling = True
        if self.phase in ("entered", "reading", "decoded", "validated"):
            if not self.bound(channel) or not _empty_watcher(channel):
                self.refuse()
            self.phase = "cold"
            return
        self._join(channel)

    def _join(self, channel):
        if not self.attempted or not self._pair(channel) or not self._prefix(channel):
            self.refuse()
        channel._settle_watcher(self.worker, channel._retained_watcher, self.outcome, channel._retained_outcome)
        if (self.phase != "started" or not self._verified(channel)
                or not self._pair(channel) or not self._published(channel)):
            self.refuse()
        self.phase = "joined"
        channel._clear_watcher()

    def settle(self, channel, status, unwinding):
        self.creator()
        try:
            self.permit = True
            try:
                channel.finish()
            finally:
                if os.getpid() == self.pid:
                    self.permit = False
            self.creator()
            self._confirm_finish(channel, status, unwinding)
        except BaseException:
            with suppress(BaseException):
                if self.phase in ("starting", "watching", "started", "joined"):
                    self.quarantine(channel)
                else:
                    self.invalidate()
            raise

    def _confirm_finish(self, channel, status, unwinding):
        if not self.settling or not self.bound(channel) or not _empty_watcher(channel):
            self.refuse()
        if self.phase == "cold":
            if not unwinding and (type(status) is not int or status == 0):
                self.refuse()
            self.cleared = True
            self.invalidate()
            return
        if self.phase != "joined" or not self._verified(channel):
            self.refuse()
        self.cleared = True
        self.require(channel, "joined", "verified")

    def restored(self, channel, status, replaced):
        if self.phase == "cold":
            return
        if (replaced or type(status) is not int or not self.cleared or not _empty_watcher(channel)
                or not self._verified(channel)):
            self.refuse()
        self.require(channel, "verified", "restored")

    def _reserve(self):
        with self._lock:
            eligible = not self.taken and not self.denied and self.phase == "restored" and not self.active
            self.taken = True
            if eligible:
                return (self.channel, self.owner, self.worker, self.outcome, self.finished, self.cancelled)
        self.refuse()

    def _spend(self, snapshot):
        self.creator()
        channel, owner, worker, outcome, finished, cancelled = snapshot
        with self._lock:
            if (self.taken and not self.denied and self.phase == "restored" and not self.active
                    and self.channel is channel and self.owner is owner and self.worker is worker
                    and self.outcome is outcome and self.finished is finished and self.cancelled is cancelled):
                self.phase = "spent"
                # The snapshot keeps all objects alive until after the lock is released.
                self.owner = self.channel = self.worker = self.outcome = self.finished = self.cancelled = None
                return
        self.refuse()

    def take(self, channel, owner):
        self.creator()
        try:
            snapshot = self._reserve()
            if (owner is not self.owner or channel is not self.channel or not self.cleared
                    or not _empty_watcher(channel) or not self._verified(channel)):
                self.refuse()
            cancelled = self.cancelled.is_set()
            if type(cancelled) is not bool or not self.bound(channel) or not _empty_watcher(channel):
                self.refuse()
            self._spend(snapshot)
            return _WatcherSettlement(cancelled)
        except BaseException:
            with suppress(BaseException):
                self.invalidate()
            raise


def _mark_ordinary_watcher(channel, owner):
    if (type(channel) is not AdmissionChannel or owner is None or channel._used
            or threading.current_thread() is not threading.main_thread()
            or channel._original_claim is not None or channel._claim is not None
            or not _original_events(channel) or channel.cancelled is channel._finished
            or type(channel.cancelled) is not threading.Event or type(channel._finished) is not threading.Event
            or channel.cancelled.is_set() or channel._finished.is_set() or not _empty_watcher(channel)):
        raise AdmissionChannel._watcher_refusal()
    claim = _WatcherClaim(channel, owner)
    channel._original_claim = channel._claim = claim
    return claim


def _channel_use(channel):
    if type(channel) is not AdmissionChannel:
        return None
    # Route through the permanent marker even if the working binding is
    # broken. Each operation checks custody and handles its own refusal.
    claim = channel._original_claim
    if claim is not None:
        claim.creator()
    channel._used = True
    return claim


class AdmissionChannel:
    """Receive two delimited frames, then require a live, silent owner until exit."""

    def __init__(self, reader: int, writer: int, parent: int):
        self.reader = reader
        self.writer = writer
        self.parent = parent
        self.cancelled = threading.Event()
        self._finished = threading.Event()
        self._original_finished, self._original_cancelled = self._finished, self.cancelled
        self._claim = self._original_claim = None
        self._used = False
        self._watcher = None
        self._retained_watcher = None
        self._watcher_outcome: _WatcherOutcome | None = None
        self._retained_outcome: _WatcherOutcome | None = None
        self._watcher_start_succeeded = False
        self._watcher_unsettled = False

    @staticmethod
    def _watcher_refusal():
        return LaunchRefusedError("launch_watcher_unsettled", "Managed launch owner watcher did not settle.")

    def _owner_missing(self) -> bool:
        return os.getppid() != self.parent

    def _marked_owner_lost(self, timeout, check_creator):
        # Even a quiet or missing-owner return can cross a process boundary.
        missing = self._owner_missing()
        check_creator()
        if missing:
            return True
        ready = select.select([self.reader], [], [], timeout)[0]
        check_creator()
        return bool(ready)

    def _watcher_unavailable(self) -> bool:
        watcher = self._watcher
        outcome = self._watcher_outcome
        if self._watcher_unsettled or watcher is not self._retained_watcher:
            return True
        if watcher is None:
            return outcome is not None or self._retained_outcome is not None
        return (self._watcher_start_succeeded is not True or type(outcome) is not _WatcherOutcome
                or self._retained_outcome is not outcome
                or outcome.watcher is not watcher or outcome.failed.is_set()
                or watcher.is_alive() is not True)

    def checkpoint(self):
        claim = _channel_use(self)
        if claim is not None:
            return claim.checkpoint(self)
        if (self.cancelled.is_set() or self._watcher_unavailable() or self._owner_missing()
                or select.select([self.reader], [], [], 0)[0] or self.cancelled.is_set()
                or self._watcher_unavailable()):
            self.cancelled.set()
            raise LaunchRefusedError("launch_owner_lost", "Managed launch cancelled or owner channel closed.")

    def read_frame(self, deadline: float):
        claim = _channel_use(self)
        if claim is None:
            return self._read_frame(deadline, None)
        try:
            claim.require(self, "entered", "reading")
            frame = self._read_frame(deadline, claim)
            claim.reading(self)
            claim.require(self, "reading", "decoded")
            return frame
        except BaseException:
            with suppress(BaseException):
                claim.creator()
                if claim.cancelled is not None:
                    claim.cancelled.set()
                claim.invalidate()
            raise

    def _frame_chunk(self, remaining, size, claim):
        if claim is not None:
            claim.reading(self)
        missing = self._owner_missing()
        if claim is not None:
            claim.reading(self)
        if missing:
            return b""
        ready = select.select([self.reader], [], [], min(remaining, 0.1))[0]
        if claim is not None:
            claim.reading(self)
        if not ready:
            return None
        chunk = os.read(self.reader, min(4096, MAX_FRAME + 1 - size))
        if claim is not None:
            claim.creator()
        return chunk

    def _read_frame(self, deadline, claim):
        source = self if claim is None else claim
        buffered = bytearray()
        while not source.cancelled.is_set() and (remaining := deadline - time.monotonic()) > 0:
            chunk = self._frame_chunk(remaining, len(buffered), claim)
            if chunk is None:
                continue
            if not chunk:
                source.cancelled.set()
                break
            buffered.extend(chunk)
            if len(buffered) > MAX_FRAME:
                raise ValueError("Oversized managed launch frame")
            if b"\n" not in buffered:
                continue
            if buffered.count(b"\n") != 1 or not buffered.endswith(b"\n"):
                raise ValueError("Unexpected data after managed launch frame")
            self.checkpoint()
            return decode_json(buffered[:-1])
        raise LaunchRefusedError("launch_interrupted", "Managed launch cancelled or preparation timed out.")

    def acknowledge(self, message: bytes, *, final: bool = False):
        claim = _channel_use(self)
        if claim is not None:
            claim.refuse()
        self.checkpoint()
        if not select.select([], [self.writer], [], 0)[1]:
            raise ValueError("Managed launch acknowledgment channel unavailable")
        if os.write(self.writer, message) != len(message):
            raise ValueError("Managed launch acknowledgment was incomplete")
        if final:
            os.close(self.writer)

    def watch_owner(self):
        claim = _channel_use(self)
        if claim is not None:
            return claim.start(self)
        if self._watcher is not None or self._watcher_unavailable():
            raise self._watcher_refusal()
        self._finished.clear()
        outcome = _WatcherOutcome()
        watcher = threading.Thread(target=self._watch_owner_until_finished, args=(outcome,),
                                   name="oc-launch-owner", daemon=True)
        outcome.watcher = watcher
        self._watcher = watcher
        self._watcher_outcome = outcome
        watcher.start()
        self._retained_watcher = watcher
        self._retained_outcome = outcome
        self._watcher_start_succeeded = True

    def _watch_marked(self, outcome, finished, cancelled):
        # The worker shares the creator process, never its main-thread role.
        check_process = self._original_claim.require_process
        with suppress(BaseException):
            check_process()
            try:
                while not finished.is_set() and not cancelled.is_set():
                    if self._marked_owner_lost(0.1, check_process):
                        cancelled.set()
                        break
                outcome.completed.set()
            except BaseException as error:
                check_process()
                try:
                    outcome.record_failure(error)
                finally:
                    cancelled.set()
                raise

    def _watch_owner_until_finished(self, outcome: _WatcherOutcome) -> None:
        # The caller consumes a recorded control interruption at bounded settlement.
        with suppress(BaseException):
            try:
                while not self._finished.is_set():
                    if self._owner_missing() or select.select([self.reader], [], [], 0.1)[0]:
                        self.cancelled.set()
                        break
                outcome.completed.set()
            except BaseException as error:
                outcome.record_failure(error)
                self.cancelled.set()
                raise

    def _settle_watcher(self, watcher, retained, outcome, retained_outcome):
        if self._watcher_unsettled or (retained is not None and retained is not watcher):
            raise self._watcher_refusal()
        seconds = WATCHER_SETTLE_SECONDS
        if type(seconds) is not float or not math.isfinite(seconds) or seconds <= 0:
            raise self._watcher_refusal()
        self._finished.set()
        watcher.join(timeout=seconds)
        if (watcher.is_alive() is not False or self._watcher is not watcher
                or self._retained_watcher is not retained or retained is not watcher
                or self._watcher_start_succeeded is not True
                or type(outcome) is not _WatcherOutcome or self._watcher_outcome is not outcome
                or retained_outcome is not outcome or self._retained_outcome is not retained_outcome
                or outcome.watcher is not watcher):
            raise self._watcher_refusal()
        if outcome.completed.is_set() and not outcome.failed.is_set():
            outcome.abandon_interruption()
            return
        interruption = outcome.take_interruption()
        if interruption is not None:
            raise interruption from None
        raise self._watcher_refusal()

    def _latch_failed_settlement(self, watcher, outcome):
        self._watcher_unsettled = True
        try:
            self.cancelled.set()
        finally:
            if type(outcome) is _WatcherOutcome and outcome.watcher is watcher:
                outcome.abandon_interruption()

    def finish(self):
        claim = _channel_use(self)
        if claim is not None:
            return claim.finish(self)
        watcher, retained = self._watcher, self._retained_watcher
        outcome, retained_outcome = self._watcher_outcome, self._retained_outcome
        if watcher is None:
            if retained is not None or retained_outcome is not None:
                self._latch_failed_settlement(retained, retained_outcome)
                raise self._watcher_refusal()
            return
        try:
            self._settle_watcher(watcher, retained, outcome, retained_outcome)
        except BaseException as error:
            cleanup_guard = nullcontext() if isinstance(error, Exception) else suppress(BaseException)
            with cleanup_guard:
                incomplete = (retained is watcher and self._watcher is watcher
                              and self._watcher_outcome is outcome and self._retained_watcher is watcher
                              and self._retained_outcome is None)
                if retained_outcome is None and (retained is None or incomplete):
                    self._latch_failed_settlement(watcher, outcome)
                else:
                    self._latch_failed_settlement(retained, retained_outcome)
            raise
        self._clear_watcher()

    def _clear_watcher(self):
        self._retained_watcher = None
        self._watcher = None
        self._watcher_outcome = None
        self._retained_outcome = None
        self._watcher_start_succeeded = False


class AdmissionTerminal(StreamTerminal):
    """Use the same foreground prompts and allow the owner to interrupt idle reads."""

    def __init__(self, terminal: StreamTerminal, channel: AdmissionChannel, deadline: float):
        super().__init__(terminal.reader, terminal.writer, terminal.errors)
        self.channel = channel
        self.deadline = deadline

    def _read_bounded_line(self, fd: int, max_len: int) -> bytes | None:
        answer = bytearray()
        while len(answer) < max_len:
            self.channel.checkpoint()
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise LaunchRefusedError("launch_admission_timeout", "Managed launch admission timed out.")
            ready, _, _ = select.select([self.channel.reader, fd], [], [], min(remaining, 0.1))
            self.channel.checkpoint()
            if fd not in ready:
                continue
            char = os.read(fd, 1)
            if not char:
                return None
            answer.extend(char)
            if char == b"\n":
                return bytes(answer)
        termios.tcflush(fd, termios.TCIFLUSH)
        return None


def _valid_absolute_launch_path(value: str) -> bool:
    return value.startswith("/") and os.path.normpath(value) == value and not any(c in value for c in "\x00\n\r")


def _validate_intent(raw):
    if type(raw) is not dict or set(raw) != _INTENT_KEYS or any(type(v) is not str for v in raw.values()):
        raise ValueError("Invalid managed launch intent")
    broker._validate_session_instance(raw["instance"])
    if (
        not broker._valid_relpath(raw["cwd"])
        or not broker._valid_sandbox_path(raw["sandbox"])
        or raw["workspace_mode"] not in ("explicit", "automatic")
    ):
        raise ValueError("Malformed managed launch workspace selector")
    if raw["workspace_mode"] == "automatic":
        default = "construct" if raw["instance"] == "default" else f"wt/{raw['instance']}"
        if raw["cwd"] != default:
            raise ValueError("Malformed initial automatic workspace")
    if not all(_valid_absolute_launch_path(raw[name]) for name in ("caller_cwd", "lifecycle_dir")):
        raise ValueError("Malformed managed launch path")
    if any(raw[name] for name in ("worktree_repo", "worktree_branch")) and (
        not broker._valid_relpath(raw["worktree_repo"]) or not _WORKTREE_BRANCH.fullmatch(raw["worktree_branch"])
    ):
        raise ValueError("Malformed worktree request")
    return broker._validate_spec_options(raw)


@contextmanager
def _owned_state_dir(state: Path, *, sandbox: Path):
    if state == sandbox or state.is_relative_to(sandbox) or sandbox.is_relative_to(state):
        raise ValueError("Lifecycle state overlaps the sandbox")
    for part in (*reversed(state.parents), state):
        info = part.lstat()
        sticky_ancestor = part != state and info.st_uid in (0, 65534) and info.st_mode & stat.S_ISVTX
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in (os.geteuid(), 0) and not sticky_ancestor
            or info.st_mode & 0o022 and not sticky_ancestor
        ):
            raise ValueError("Untrusted lifecycle state path")
    fd = os.open(state, _DIR_FLAGS)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022 or not os.path.samestat(info, state.lstat()):
            raise ValueError("Untrusted lifecycle state directory")
        yield fd
    finally:
        os.close(fd)


def _owned_file(directory: int, name: str):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    try:
        _verify_owned_file(fd, directory, name)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _verify_owned_file(fd: int, directory: int, name: str):
    info = os.fstat(fd)
    named = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
        or not os.path.samestat(info, named)
    ):
        raise ValueError("Untrusted managed launch state file")
    return info


def _read_worktree(intent: dict, sandbox: Path) -> tuple[str, str, str] | None:
    with ExitStack() as files:
        try:
            state = files.enter_context(_owned_state_dir(Path(intent["lifecycle_dir"]), sandbox=sandbox))
            directory = os.open("worktrees", _DIR_FLAGS, dir_fd=state)
            files.callback(os.close, directory)
            info = os.fstat(directory)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError("Untrusted worktree record directory")
            fd = _owned_file(directory, intent["instance"])
            files.callback(os.close, fd)
        except FileNotFoundError:
            return None
        initial = os.fstat(fd)
        raw = os.read(fd, 4097)
        final = _verify_owned_file(fd, directory, intent["instance"])
        if len(raw) > 4096 or len(raw) != initial.st_size or initial.st_mtime_ns != final.st_mtime_ns:
            raise ValueError("Managed launch worktree record changed")
    cwd, repo, branch, end = raw.decode("ascii").split("\n")
    if end or not broker._valid_relpath(cwd) or not broker._valid_relpath(repo) or not _WORKTREE_BRANCH.fullmatch(branch):
        raise ValueError("Malformed managed launch worktree record")
    return cwd, repo, branch


def _expected_workspace(intent: dict, sandbox: Path):
    cwd = intent["cwd"]
    repo = intent["worktree_repo"]
    branch = intent["worktree_branch"]
    if intent["workspace_mode"] == "automatic":
        saved = _read_worktree(intent, sandbox)
        if saved is not None:
            cwd, saved_repo, saved_branch = saved
            repo, branch = (repo, branch) if repo else (saved_repo, saved_branch)
    return cwd, (cwd, repo, branch) if repo else None


def _verify_workspace(spec: dict, intent: dict, sandbox: Path, expected):
    cwd, expected_record = expected
    automatic = intent["workspace_mode"] == "automatic"
    record = _read_worktree(intent, sandbox) if automatic or expected_record is not None else None
    if automatic and expected_record is None and record is not None:
        # Bash discovers repositories inside a throwaway sandbox container.
        # Accept its recorded selection only when it matches the original selector.
        resolved, repo, branch = record
        if (
            intent["instance"] == "default" or branch != intent["instance"]
            or repo == "wt" or repo.startswith("wt/")
            or resolved != f"wt/{repo}/{branch}"
            or not Path(intent["caller_cwd"]).is_relative_to(sandbox / repo)
        ):
            raise ValueError("Managed launch worktree differs from the approved selector")
        cwd, expected_record = resolved, record
    if (
        any(spec[key] != intent[key] for key in ("instance", "provider_filter", "cli_ui_mode", "sandbox"))
        or spec["cwd"] != cwd
        or Path(spec["sandbox"]).resolve() != sandbox
    ):
        raise ValueError("Managed launch placement differs from the approved request")
    if (
        (expected_record is not None or intent["workspace_mode"] == "automatic")
        and record != expected_record
    ):
        raise ValueError("Managed launch worktree record changed")
    with ExitStack() as opened:
        directory = os.open(sandbox, _DIR_FLAGS)
        opened.callback(os.close, directory)
        for part in cwd.split("/"):
            directory = os.open(part, _DIR_FLAGS, dir_fd=directory)
            opened.callback(os.close, directory)
        if not os.path.samestat(os.fstat(directory), (sandbox / cwd).lstat()):
            raise ValueError("Managed launch workspace changed")
        selected = os.fstat(directory)
        return cwd, record, selected.st_dev, selected.st_ino


def _parent_holds_guard(pid: int, parent: int, expected: os.stat_result) -> bool:
    proc = Path(f"/proc/{pid}")
    try:
        if proc.stat().st_uid != os.geteuid():
            return False
        status = (proc / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
        if int(status[1]) != parent:
            return False
        for entry in (proc / "fd").iterdir():
            try:
                if not os.path.samestat(entry.stat(), expected):
                    continue
                for line in (proc / "fdinfo" / entry.name).read_text(encoding="ascii").splitlines():
                    fields = line.split()
                    if fields[:1] == ["lock:"] and fields[2:6] == ["FLOCK", "ADVISORY", "READ", str(pid)]:
                        return True
            except FileNotFoundError:
                continue
    except (OSError, IndexError, ValueError):
        return False
    return False


@contextmanager
def _lifecycle_guard(intent, sandbox, parent, pid, checkpoint):
    with _owned_state_dir(Path(intent["lifecycle_dir"]), sandbox=sandbox) as state:
        fd = _owned_file(state, "lifecycle.lock")
        try:
            while True:
                checkpoint()
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(0.05)
            info = _verify_owned_file(fd, state, "lifecycle.lock")
            if not _parent_holds_guard(pid, parent, info) or os.getppid() != parent:
                raise ValueError("Launcher did not retain the shared lifecycle guard")
            checkpoint()
            yield
        finally:
            os.close(fd)


def _validate_placement(raw):
    if (type(raw) is not dict or set(raw) - {"fresh_pod"} != {"spec", "pod_id", "lifecycle_pid"}
            or type(raw.get("fresh_pod", False)) is not bool):
        raise ValueError("Invalid managed launch placement")
    pod_id = raw["pod_id"]
    pid = raw["lifecycle_pid"]
    if type(pid) is str and re.fullmatch(r"[1-9]\d{0,9}", pid, re.ASCII):
        pid = int(pid)
    if type(pod_id) is not str or not IMAGE_ID.fullmatch(pod_id) or type(pid) is not int or not 1 < pid < 2**31:
        raise ValueError("Malformed managed launch placement")
    return broker._validate_spec(raw["spec"]), pod_id, pid


def _report_prepared_workspace(cwd, checkpoint):
    # A fresh open description avoids toggling blocking mode on the shell's terminal.
    fd = os.open("/dev/tty", os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        pending = memoryview(f"Prepared workspace: /sandbox/{cwd}\n".encode("ascii"))
        while pending:
            checkpoint()
            if not select.select([], [fd], [], 0.1)[1]:
                continue
            try:
                pending = pending[os.write(fd, pending):]
            except BlockingIOError:
                continue
    finally:
        os.close(fd)


@contextmanager
def _deferred_guard_messages(terminal):
    """Hold back every message of the session until the guard is released, then print them in order."""
    messages = []

    def hold_back(emit):
        return lambda message: messages.append((emit, message))

    try:
        yield SimpleNamespace(error=hold_back(terminal.error), write=hold_back(terminal.write))
    finally:
        for emit, message in messages:
            emit(message)


@contextmanager
def _rollback_disposition(channel, placement):
    safe = type(placement) is dict and placement.get("fresh_pod") is True

    def possible_create():
        nonlocal safe
        safe = False

    try:
        yield possible_create
    finally:
        if safe:
            with suppress(LaunchRefusedError, OSError, ValueError):
                channel.acknowledge(b"FAILED_SAFE\n", final=True)
                # Keep the coprocess alive until the launcher has read EOF and closed its request pipe.
                select.select([channel.reader], [], [], 5)


@contextmanager
def _preserve_admission_control(primary: BaseException | None, note: str):
    if primary is None:
        yield
        return
    with suppress(BaseException):
        try:
            yield
        except BaseException:
            BaseException.add_note(primary, note)
            raise


def run_admission_session(
    channel: AdmissionChannel, terminal: StreamTerminal, *, prepare_route=None,
    ordinary_owner: OrdinaryAdmissionOwner | None = None,
) -> int:
    """Run admission with optional private host composition."""
    claim = _channel_use(channel)
    if claim is None:
        return _session_with_handlers(channel, terminal, prepare_route, ordinary_owner, None)
    try:
        claim.enter(channel, ordinary_owner, prepare_route)
        try:
            status = _session_with_handlers(channel, terminal, prepare_route, ordinary_owner, claim)
        except BaseException:
            with suppress(BaseException):
                claim.leave()
            raise
        if not claim.leave() and status == 0:
            raise channel._watcher_refusal()
        return status
    except BaseException:
        with suppress(BaseException):
            claim.invalidate()
        raise


def _admission_status(channel, terminal, prepare_route, ordinary_owner, claim):
    try:
        return _run_admission_session(channel, terminal, prepare_route=prepare_route, ordinary_owner=ordinary_owner)
    except Exception as error:
        if claim is not None:
            claim.creator()
        if isinstance(error, (ValueError, OSError)):
            terminal.error("Managed launch could not verify its approved placement or owner. Start a fresh launch.")
            return 1
        return broker._report_session_error(terminal, error)


def _session_with_handlers(channel, terminal, prepare_route, ordinary_owner, claim):
    cancelled = claim.cancelled if claim is not None else None

    def cancel(_signal, _frame):
        if claim is None:
            channel.cancelled.set()
        elif os.getpid() == claim.pid:
            cancelled.set()

    replaced = _install_signal_handlers((signal.SIGINT, signal.SIGTERM, signal.SIGHUP), cancel)
    primary = status = None
    returned = settled = False
    try:
        status = _admission_status(channel, terminal, prepare_route, ordinary_owner, claim)
        returned = True
    except BaseException as error:
        if not isinstance(error, Exception):
            primary = error
        raise
    finally:
        try:
            with _preserve_admission_control(primary, "Managed launch watcher settlement failed."):
                if claim is None:
                    channel.finish()
                else:
                    claim.settle(channel, status, not returned)
                    settled = True
        except BaseException as error:
            if not isinstance(error, Exception):
                primary = error
            raise
        finally:
            try:
                with _preserve_admission_control(primary, "Managed launch signal handler restoration failed."):
                    _restore_session(channel, replaced, claim, settled and returned, status)
            finally:
                primary = None
    return status


def _restore_session(channel, replaced, claim, verified, status):
    try:
        if claim is not None:
            claim.creator()
        _restore_signal_handlers(replaced)
        if verified:
            claim.restored(channel, status, replaced)
    except BaseException:
        if claim is not None:
            with suppress(BaseException):
                claim.invalidate()
        raise


def _install_signal_handlers(signals, handler):
    """Install one handler for each signal and return what to restore, or install none.

    A failure here is raised to the caller before admission starts or the channel is used, as
    signal installation failures were before: it is not a placement or owner failure.
    """
    replaced = []
    try:
        for signum in signals:
            previous = signal.getsignal(signum)
            if previous is None:
                # Python cannot put back a handler that was not installed from Python.
                raise ValueError("Managed launch cannot restore an existing signal handler")
            # Record before replacing, so a rollback after any interruption knows this signal.
            replaced.append((signum, previous))
            signal.signal(signum, handler)
    except BaseException:
        _restore_signal_handlers(replaced)
        raise
    return replaced


def _restore_signal_handlers(replaced):
    """Restore every replaced handler in order, then report the first restore that failed.

    The signals stay blocked in this thread until every handler is back. Another thread can still
    take a signal, and Python then runs its handler here between two calls, so the loop also
    finishes restoring before it lets such an exception continue. Empties ``replaced``.
    """
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, [])  # Read the mask to put back first.
    try:
        signal.pthread_sigmask(signal.SIG_BLOCK, [signum for signum, _handler in replaced])
    finally:
        # Restore even if blocking was interrupted.
        try:
            _restore_remaining(replaced)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def _restore_remaining(remaining):
    failure = None
    try:
        while remaining:
            signum, handler = remaining[0]
            try:
                signal.signal(signum, handler)
            except (OSError, TypeError, ValueError) as error:
                failure = failure or error
            # Drop the entry only after its restore, so an interruption repeats it at worst.
            remaining.pop(0)
    except BaseException:
        _restore_remaining(remaining)
        raise
    if failure is not None:
        raise failure


def _plan_admitted_launch(intent, channel, terminal, deadline, prepare_route):
    config, digest = load_managed_provider_config_with_digest()
    adapters, lock_dir = broker._resolve_adapters_and_lock_dir(None, None, None)
    broker._configure_claude_preflight_context_for_intent(adapters, intent)
    selection = snapshot_launch_selections(intent["provider_filter"], adapters, config)
    workspace = (
        f"/sandbox/{intent['cwd']}" if intent["workspace_mode"] == "explicit"
        else f"automatic selection for {ascii(intent['caller_cwd'])}"
    )
    plan = plan_interactive_launch(
        instance_name=intent["instance"], cwd=intent["cwd"], provider_filter=intent["provider_filter"],
        cli_ui_mode=intent["cli_ui_mode"], config=config, adapters=adapters, terminal=terminal,
        workspace_description=workspace, single_turn=prepare_route is not None,
        preflight=lambda adapter, spec: preflight_admission_route(
            adapter, spec, deadline=deadline, cancelled=channel.cancelled,
        ),
    )
    broker._verify_local_claude_workstation_preflight(plan, intent)
    return config, digest, adapters, lock_dir, selection, plan


def _verify_admission_snapshot(intent, config, digest, adapters, selection):
    if load_managed_provider_config_with_digest() != (config, digest) or snapshot_launch_selections(
        intent["provider_filter"], adapters, config
    ) != selection:
        raise LaunchRefusedError("launch_config_drift", "Provider configuration or selection changed. Start a fresh launch.")


def _require_open_admission_window(deadline):
    if time.monotonic() >= deadline:
        raise LaunchRefusedError("launch_admission_timeout", "Managed launch admission timed out.")


def _ordinary_owner_refusal():
    return LaunchRefusedError(
        "ordinary_admission_owner_unavailable", "Managed launch could not verify its ordinary discovery owner.",
    )


def _call_ordinary_owner(owner, operation, *args):
    try:
        return getattr(owner, operation)(*args)
    except Exception:
        raise _ordinary_owner_refusal() from None


def _valid_config_observation(value):
    return (
        type(value) is ConfigObservation
        and number(value.epoch)
        and type(value.evidence) is ConfigEvidence
        and _valid_discovery_digest(value.evidence.digest)
        and _valid_discovery_digest(value.evidence.ancestry)
    )


def _require_ordinary_binding(binding, intent, mode):
    if (
        type(binding) is not OrdinaryAdmissionBinding
        or type(binding.intent) is not tuple
        or len(binding.intent) != len(intent)
        or any(type(pair) is not tuple or len(pair) != 2 or any(type(v) is not str for v in pair)
               for pair in binding.intent)
        or binding.intent != intent
        or not _valid_config_observation(binding.config_observation)
        or type(binding.config) is not ProtectedConfig
        or type(binding.policy) is not StandingPolicyStore
    ):
        raise _ordinary_owner_refusal()
    _validate_discovery_placement(binding.placement)
    _validate_discovery_target(binding.saved_row)
    if mode != "default" and binding.placement.ui_mode.value != mode:
        raise _ordinary_owner_refusal()


class _PinnedDiscoverySession:
    """Expose only the protected read protocol and join each live config sample."""

    def __init__(self, session: DiscoveryReadSession, config_observation: ConfigObservation):
        self._session = session
        self._config_observation = config_observation

    @property
    def policy_binding(self):
        return self._session.policy_binding

    @property
    def observation_id(self):
        return self._session.observation_id

    def config_epoch(self):
        live = self._session.config_epoch()
        if not _valid_config_observation(live) or live != self._config_observation:
            raise _ordinary_owner_refusal()
        return live

    def selection(self, kind):
        return self._session.selection(kind)

    def local_profile(self, target):
        return self._session.local_profile(target)

    def canonical_scopes(self, target):
        return self._session.canonical_scopes(target)

    def billing(self, scope):
        return self._session.billing(scope)

    def exposure(self, scope):
        return self._session.exposure(scope)

    def verify_unchanged(self):
        return self._session.verify_unchanged()


class _PinnedDiscoveryAuthority:
    def __init__(self, binding: OrdinaryAdmissionBinding, deadline: float):
        self._binding = binding
        self._deadline = deadline
        self._used = False

    def open_read(self, placement: DiscoveryPlacement, deadline: float):
        _validate_discovery_placement(placement)
        if self._used or placement != self._binding.placement or type(deadline) is not float or deadline != self._deadline:
            raise _ordinary_owner_refusal()
        self._used = True
        return self._open_session(placement, deadline)

    @contextmanager
    def _open_session(self, placement: DiscoveryPlacement, deadline: float):
        with self._binding.authority.open_read(placement, deadline) as session:
            yield _PinnedDiscoverySession(session, self._binding.config_observation)


def _require_ordinary_window(channel, terminal, deadline):
    channel.checkpoint()
    if terminal.attended() is not True:
        raise LaunchRefusedError(
            "ordinary_admission_not_attended", "Managed discovery requires an attended foreground terminal.",
        )
    # A pipe can become readable while foreground attendance is being checked.
    channel.checkpoint()
    _require_open_admission_window(deadline)


def _deliver_ordinary_discovery(owner, binding, result, channel, terminal, deadline):
    admission_thread = threading.get_ident()
    active = True
    called = failed = False

    def window_check():
        nonlocal called, failed
        passed = False
        try:
            if not active or threading.get_ident() != admission_thread or failed:
                raise _ordinary_owner_refusal()
            _require_ordinary_window(channel, terminal, deadline)
            called = passed = True
        finally:
            if not passed:
                failed = True

    try:
        outcome = _call_ordinary_owner(owner, "accept_discovery", binding, result, deadline, window_check)
    finally:
        active = False
    if outcome is not None or not called or failed:
        raise _ordinary_owner_refusal()


def _require_current_ordinary_owner(owner, binding, deadline):
    if _call_ordinary_owner(owner, "require_current", binding, deadline) is not None:
        raise _ordinary_owner_refusal()


def _run_ordinary_admission(intent, owner, channel, terminal, deadline):
    claim = _channel_use(channel)
    _require_ordinary_window(channel, terminal, deadline)
    frozen_intent = tuple(sorted(intent.items()))
    binding = _call_ordinary_owner(owner, "bind", frozen_intent, deadline)
    _require_ordinary_binding(binding, frozen_intent, intent["cli_ui_mode"])
    _require_current_ordinary_owner(owner, binding, deadline)
    reader = OrdinaryDiscoveryReader(
        config=binding.config, policy=binding.policy, authority=_PinnedDiscoveryAuthority(binding, deadline),
    )
    if claim is not None:
        claim.require(channel, "started")
        channel.checkpoint()
    result = build_stock_discovery_config(
        reader, placement=binding.placement, deadline=deadline, provider_filter=intent["provider_filter"],
        saved_row=binding.saved_row, cancelled=channel.cancelled if claim is None else claim.cancelled,
    )
    _require_ordinary_window(channel, terminal, deadline)
    _require_current_ordinary_owner(owner, binding, deadline)
    _require_ordinary_window(channel, terminal, deadline)
    _deliver_ordinary_discovery(owner, binding, result, channel, terminal, deadline)
    return 0


def _run_admission_session(channel, terminal, *, prepare_route=None, ordinary_owner=None):
    if prepare_route is not None and ordinary_owner is not None:
        raise _ordinary_owner_refusal()
    deadline = time.monotonic() + ADMISSION_SECONDS
    claim = _channel_use(channel)
    intent = _validate_intent(channel.read_frame(deadline))
    if claim is not None:
        claim.require(channel, "decoded", "validated")
    channel.watch_owner()
    if ordinary_owner is not None:
        return _run_ordinary_admission(intent, ordinary_owner, channel, terminal, deadline)
    return _run_legacy_admission(intent, channel, terminal, deadline, prepare_route)


def _run_legacy_admission(intent, channel, terminal, deadline, prepare_route):
    sandbox = Path(intent["sandbox"]).resolve()
    expected = _expected_workspace(intent, sandbox)
    admission_terminal = AdmissionTerminal(terminal, channel, deadline)
    with host_operation_budget(deadline, channel.cancelled):
        qualification_error = broker._qualify_session(admission_terminal)
    if qualification_error:
        return qualification_error

    channel.checkpoint()
    config, digest, adapters, lock_dir, selection, plan = _plan_admitted_launch(
        intent, channel, admission_terminal, deadline, prepare_route,
    )

    def verify_config_and_selection():
        _verify_admission_snapshot(intent, config, digest, adapters, selection)

    verify_config_and_selection()
    _require_open_admission_window(deadline)
    channel.finish()
    channel.acknowledge(b"ADMITTED\n")
    placement = channel.read_frame(time.monotonic() + SETUP_SECONDS)
    channel.watch_owner()
    with (
        _rollback_disposition(channel, placement) as possible_create,
        _deferred_guard_messages(terminal) as guarded_terminal,
        ExitStack() as creation,
    ):
        spec, pod_id, pid = _validate_placement(placement)
        deadline = time.monotonic() + CREATION_SECONDS
        workspace = None

        def checkpoint():
            channel.checkpoint()
            if time.monotonic() >= deadline:
                raise LaunchRefusedError("launch_creation_timeout", "Managed launch timed out during guarded creation.")
            if workspace is not None and _verify_workspace(spec, intent, sandbox, expected) != workspace:
                raise ValueError("Managed launch workspace changed")

        def verify_approved_routes():
            try:
                checkpoint()
                verify_config_and_selection()
                revalidate_interactive_launch(
                    plan, adapters, deadline=deadline, cancelled=channel.cancelled, checkpoint=checkpoint,
                )
                verify_config_and_selection()
                checkpoint()
            except Exception:
                # Retire any already-open slots under the cleanup budget before returning.
                channel.cancelled.set()
                raise

        creation.enter_context(_lifecycle_guard(intent, sandbox, channel.parent, pid, checkpoint))
        creation.enter_context(host_operation_budget(deadline, channel.cancelled))
        workspace = _verify_workspace(spec, intent, sandbox, expected)
        _report_prepared_workspace(spec["cwd"], checkpoint)
        broker._configure_claude_preflight_context(adapters, spec)
        verify_approved_routes()
        broker._verify_local_claude_workstation_preflight(plan, spec)

        guard_held = True

        def before_lease():
            verify_approved_routes()
            possible_create()

        def created():
            nonlocal guard_held
            possible_create()
            verify_approved_routes()
            channel.acknowledge(b"CREATED\n", final=True)
            creation.close()
            guard_held = False

        def cleanup_budget():
            return (
                host_operation_budget(time.monotonic() + CLEANUP_SECONDS)
                if guard_held else nullcontext()
            )

        prepared = None
        if prepare_route is not None:
            prepared = prepare_route(plan, digest, spec, channel.cancelled)
            if type(prepared) is not PreparedRouteGrant:
                raise LaunchRefusedError("prepared_route_unavailable", "Managed launch could not prepare its approved turn.")
        try:
            if prepared is not None:
                prepared.require_config_digest(digest)
            return broker._run_admitted_session(
                spec, plan, adapters, lock_dir, guarded_terminal, None,
                stop_event=channel.cancelled,
                prepared_pod=pod_id, checkpoint=checkpoint, before_lease=before_lease,
                created=created, cleanup_budget=cleanup_budget, prepared_route=prepared,
            )
        finally:
            if prepared is not None:
                prepared.retire()
