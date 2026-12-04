"""Bounded I/O on the supervisor's retained private role-pipe descriptors.

The supervisor binds these endpoints to the exact held process. It separately
verifies exit status and listener, process and cgroup closure. Correct bytes
and EOF establish neither those facts nor physical containment.
"""

from collections.abc import Callable
from contextlib import contextmanager
import fcntl
import hashlib
import os
import selectors
import signal
import stat
import sys
import time

from peer_acquisition_plan import _MAX_PLAN_SIZE, _SHA256
from peer_image_inspect import _MAX_RAW_BYTES
from peer_origin_server import ServeOutcome
from peer_proxy_entry import _MAX_RECORD_BYTES
from peer_proxy_records import ProxyRecordError, ProxyRecordExpectation, parse_outcome, parse_ready


_STDERR_LIMIT = 16 * 1024
_CHUNK = 4096
_MAX_POLL_SECONDS = 0.1
_CLOSE_SIGNALS = (signal.SIGINT, signal.SIGTERM)
_CONTROL = (KeyboardInterrupt, SystemExit)


class RoleIOError(RuntimeError):
    """A role's private pipe operation did not complete within its contract."""


class RoleIO:
    """Own the parent ends of one role's private pipes after successful construction.

    Pass distinct, exclusively owned descriptors of blocking or nonblocking pipes.
    The constructor sets nonblocking mode and never closes caller FDs on failure.
    Thereafter the Linux single-threaded supervisor uses the operations
    serially and must not close, replace, or directly access the endpoints.
    An optional read-only stop latch cancels I/O without disabling cleanup.
    """

    def __init__(
        self, *, stdin_fd: int, stdout_fd: int, stderr_fd: int,
        deadline: float, stop_requested: Callable[[], bool] | None = None,
    ):
        fds = (stdin_fd, stdout_fd, stderr_fd)
        if (any(type(fd) is not int or fd < 3 for fd in fds) or len(set(fds)) != 3
                or type(deadline) not in (int, float) or not 0 < deadline <= sys.float_info.max
                or (stop_requested is not None and not callable(stop_requested))):
            raise RoleIOError("Invalid supervised pipe descriptors or deadline")
        try:
            identity = set()
            for fd, mode in zip(fds, (os.O_WRONLY, os.O_RDONLY, os.O_RDONLY), strict=True):
                info = os.fstat(fd)
                access = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
                if not stat.S_ISFIFO(info.st_mode) or access != mode:
                    raise RoleIOError("Unexpected supervised pipe type or direction")
                identity.add((info.st_dev, info.st_ino))
            if len(identity) != 3:
                raise RoleIOError("Aliased supervised pipe endpoints")
            for fd in fds:
                os.set_blocking(fd, False)
        except OSError:
            raise RoleIOError("Could not qualify supervised pipe descriptors") from None
        self._stdin_fd, self._stdout_fd, self._stderr_fd = fds
        self._deadline = deadline
        self._stop_requested = stop_requested
        self._state = "new"
        self._stderr_count = 0
        self._stderr_eof = False
        self._stdout_eof = False
        self._prefix = bytearray()
        self._plan_sha256 = None
        self._proxy = None

    def __enter__(self):
        return self

    def __exit__(self, _kind, error, _traceback):
        try:
            self.close()
        except RoleIOError:
            if error is None:
                raise
        except _CONTROL:
            if not isinstance(error, _CONTROL):
                raise

    def _close_fds(self, *names):
        if all(getattr(self, name) is None for name in names):
            return
        failed = False
        try:
            previous = signal.pthread_sigmask(signal.SIG_BLOCK, _CLOSE_SIGNALS)
            try:
                for name in names:
                    fd = getattr(self, name)
                    if fd is not None:
                        setattr(self, name, None)
                        try:
                            os.close(fd)
                        except OSError:
                            failed = True
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous)
        except OSError:
            failed = True
        if failed:
            raise RoleIOError("Could not close owned role pipes")

    @contextmanager
    def _retire_plan_input(self):
        active_control = False
        try:
            yield
        except _CONTROL:
            active_control = True
            raise
        finally:
            try:
                self._close_fds("_stdin_fd")
            except (RoleIOError, KeyboardInterrupt, SystemExit):
                if not active_control:
                    raise

    def close(self) -> None:
        """Retire all owned parent descriptors, independently of process cleanup."""
        self._state = "closed"
        self._close_fds("_stdin_fd", "_stdout_fd", "_stderr_fd")

    def _remaining(self):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise RoleIOError("Role pipe deadline expired")
        if self._stop_requested is not None and self._stop_requested() is not False:
            raise RoleIOError("Role pipe stop requested")
        return remaining

    @contextmanager
    def _operation(self, expected, following):
        if self._state != expected:
            if self._state != "closed":
                self._state = "failed"
            raise RoleIOError("Unexpected role pipe operation")
        self._state = "failed"
        try:
            yield
            self._remaining()
        except (OSError, ProxyRecordError):
            raise RoleIOError("Role pipe operation did not complete") from None
        self._state = following

    def _read(self, fd, limit):
        self._remaining()
        try:
            return os.read(fd, limit)
        except BlockingIOError:
            return None

    def _read_length(self, fd, limit):
        data = self._read(fd, limit)
        return None if data is None else len(data)

    def _discard_stderr(self):
        count = self._read_length(self._stderr_fd, min(_CHUNK, _STDERR_LIMIT - self._stderr_count + 1))
        self._remaining()
        if count == 0:
            self._stderr_eof = True
        elif count is not None:
            self._stderr_count += count
            if self._stderr_count > _STDERR_LIMIT:
                raise RoleIOError("Role stderr exceeded its byte limit")

    def _poll(self, *, writing=False, reading=False):
        # Poll supports high-numbered FDs and reports EOF/HUP as readiness.
        with selectors.PollSelector() as selector:
            if writing:
                selector.register(self._stdin_fd, selectors.EVENT_WRITE, "stdin")
            if reading:
                selector.register(self._stdout_fd, selectors.EVENT_READ, "stdout")
            if not self._stderr_eof:
                selector.register(self._stderr_fd, selectors.EVENT_READ, "stderr")
            ready = {key.data for key, _ in selector.select(min(self._remaining(), _MAX_POLL_SECONDS))}
        self._remaining()
        if "stderr" in ready:
            self._discard_stderr()
        return ready

    def send_plan(self, raw: bytes, plan_sha256: str) -> None:
        """Bind the exact plan bytes, write once, then always close stdin."""
        with self._operation("new", "sent"):
            with self._retire_plan_input():
                self._remaining()
                if (type(raw) is not bytes or not 0 < len(raw) <= _MAX_PLAN_SIZE
                        or type(plan_sha256) is not str or _SHA256.fullmatch(plan_sha256) is None
                        or hashlib.sha256(raw).hexdigest() != plan_sha256):
                    raise RoleIOError("Plan pipe payload did not match its bounded hash pin")
                pending = memoryview(raw)
                while pending:
                    ready = self._poll(writing=True, reading=True)
                    if "stdout" in ready and self._read(self._stdout_fd, 1) is not None:
                        raise RoleIOError("Role stdout became active before plan EOF")
                    if "stdin" not in ready:
                        continue
                    try:
                        self._remaining()
                        written = os.write(self._stdin_fd, pending)
                    except BlockingIOError:
                        continue
                    if not 0 < written <= len(pending):
                        raise RoleIOError("Role plan pipe write made no progress")
                    pending = pending[written:]
                    self._remaining()
                self._remaining()
                # Refuse output observed before our close. This can only
                # sample the queue and cannot establish write chronology.
                if self._read(self._stdout_fd, 1) is not None:
                    raise RoleIOError("Role stdout became active before plan EOF")
            self._plan_sha256 = plan_sha256

    def _frame(self):
        while True:
            self._remaining()
            end = self._prefix.find(b"\n") + 1
            if 0 < end <= _MAX_RECORD_BYTES:
                raw = bytes(self._prefix[:end])
                del self._prefix[:end]
                return raw
            if len(self._prefix) >= _MAX_RECORD_BYTES:
                raise RoleIOError("Role stdout frame exceeded its byte limit")
            if "stdout" in self._poll(reading=True):
                data = self._read(self._stdout_fd, _MAX_RECORD_BYTES - len(self._prefix))
                if data == b"":
                    raise RoleIOError("Role stdout ended before a required frame")
                if data:
                    self._prefix.extend(data)

    def _collect(self, limit):
        raw = self._prefix
        if len(raw) > limit:
            raise RoleIOError("Role stdout exceeded its byte limit")
        while not (self._stdout_eof and self._stderr_eof):
            if "stdout" in self._poll(reading=not self._stdout_eof):
                data = self._read(self._stdout_fd, min(_CHUNK, limit - len(raw) + 1))
                if data == b"":
                    self._stdout_eof = True
                elif data:
                    raw.extend(data)
                    if len(raw) > limit:
                        raise RoleIOError("Role stdout exceeded its byte limit")
        return bytes(raw)

    def read_proxy_ready(self, expected: ProxyRecordExpectation) -> None:
        """Verify the first proxy frame for the exact caller-supplied generation."""
        with self._operation("sent", "ready"):
            if (type(expected) is not ProxyRecordExpectation
                    or expected.plan_sha256 != self._plan_sha256):
                raise RoleIOError("Proxy readiness did not identify the sent plan")
            parse_ready(self._frame(), expected)
            self._proxy = expected

    def read_proxy_outcome(self) -> ServeOutcome:
        """Verify the terminal proxy frame, then require both output EOFs."""
        with self._operation("ready", "complete"):
            outcome = parse_outcome(self._frame(), self._proxy)
            self._collect(0)
            return outcome

    def read_command_stdout(self, *, stdout_limit: int) -> bytes:
        """Collect exact command stdout through EOF, pending external exit checks."""
        with self._operation("sent", "complete"):
            if type(stdout_limit) is not int or not 0 <= stdout_limit <= _MAX_RAW_BYTES:
                raise RoleIOError("Invalid bounded role stdout limit")
            return self._collect(stdout_limit)
