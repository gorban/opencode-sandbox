"""Fork and release one approved acquisition role in an owned guest cgroup.

Only a dedicated root supervisor calls this module. It verifies the package,
Python and guest paths, UID/GID assignments, procfs and cgroup namespaces,
fresh cgroup exclusivity, and private matching parent pipe ends. It owns child
reaping from one native task, with default SIGCHLD, no SA_NOCLDWAIT and no
other waiter. Only the approved SIGINT/SIGTERM handlers may raise during
descriptor operations. The supervisor owns external deadlines and terminal
cgroup cleanup. A failed launch stays terminal even if a release write might
have reached the child. Before sending any plan stdin, the supervisor must
check its cancellation state and deadline again after signal-mask restoration.
"""

from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import errno
import fcntl
import math
import os
import signal
import stat
import threading
import time

from peer_acquisition_commands import _check_path
from peer_acquisition_job import _request as job_request
from peer_acquisition_plan import load_plan
from peer_deny_entry import _OFF_LIST_HOST, _PORT as _DENY_PORT
from peer_guest_held_role import _WAIT_FLAGS, place_held_child
from peer_guest_identity import require_unprivileged_uid
from peer_image_archive import _close_on_exit
from peer_origin_server import LOOPBACK_ADDRESS
from peer_proxy_entry import _GENERATION, _PURPOSE_LIMITS


_PYTHON = "/usr/bin/python3"
_SCRIPTS = {"job": "peer_acquisition_job.py", "proxy": "peer_proxy_entry.py", "deny": "peer_deny_entry.py"}
_STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM)
_RELEASE = b"R"
_CHILD_FAILURE = 125


class HeldSpawnError(RuntimeError):
    """The private role launch or owned-child observation could not settle."""


@dataclass(frozen=True, slots=True)
class RoleLaunch:
    role: str
    package_root: str
    gid: int
    plan_bytes: bytes
    arguments: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ChildStdio:
    stdin: int
    stdout: int
    stderr: int

    def _descriptors(self) -> tuple[int, int, int]:
        return self.stdin, self.stdout, self.stderr


class RoleCustody:
    """A retained, one-use sole-parent handle. Polling never reaps the child."""

    __slots__ = ("_used", "_pid", "_role", "_released", "_lost", "_stop_attempted",
                 "_release_writer", "_writer_retirement_attempted", "_retirement_started")

    def __init__(self) -> None:
        self._used = False
        self._pid = None
        self._role = None
        self._released = False
        self._lost = False
        self._stop_attempted = False
        self._release_writer = None
        self._writer_retirement_attempted = False
        self._retirement_started = False

    @property
    def child_stdio_consumed(self) -> bool:
        """Whether child pipe ownership transferred, including on a failed fork."""
        return self._used

    @property
    def release_writer_uncertain(self) -> bool:
        """After a launch attempt, require quarantine if writer retirement is unproved."""
        return self._release_writer is not None

    def _poll_owned(self):
        if self._pid is None or self._lost:
            raise HeldSpawnError("No exact waitable role child")
        try:
            return os.waitid(os.P_PID, self._pid, _WAIT_FLAGS)
        except ChildProcessError:
            self._lost = True
            raise HeldSpawnError("Lost sole-parent role custody") from None
        except OSError:
            raise HeldSpawnError("Unable to observe held role exit") from None

    def poll_exit(self) -> int | None:
        """Return None while live, the exit code, or the negative terminating signal."""
        result = self._poll_owned()
        if result is None:
            return None
        if result.si_code == os.CLD_EXITED:
            return result.si_status
        if result.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
            return -result.si_status
        raise HeldSpawnError("Unexpected owned role wait status")

    def request_graceful_stop(self) -> None:
        """Send SIGTERM once to the exact released proxy, without reaping."""
        if self._role != "proxy" or not self._released or self._stop_attempted:
            raise HeldSpawnError("No released proxy available for graceful stop")
        self._stop_attempted = True
        if self._poll_owned() is not None:
            raise HeldSpawnError("Released proxy exited before its graceful stop")
        try:
            fd = os.pidfd_open(self._pid)
            with _close_on_exit(lambda: os.close(fd)):
                signal.pidfd_send_signal(fd, signal.SIGTERM)
        except OSError:
            raise HeldSpawnError("Unable to confirm graceful proxy stop request") from None


def _validated_launch(spec: RoleLaunch) -> tuple[int, int, tuple[str, ...]]:
    if (type(spec) is not RoleLaunch or type(spec.role) is not str or spec.role not in _SCRIPTS
            or type(spec.gid) is not int or not 1 <= spec.gid <= 2**32 - 2
            or type(spec.arguments) is not tuple or not 2 <= len(spec.arguments) <= 9
            or any(type(value) is not str for value in spec.arguments)):
        raise HeldSpawnError("Invalid fixed guest role request")
    _check_path(spec.package_root)
    script = f"{spec.package_root}/{_SCRIPTS[spec.role]}"
    _check_path(script)
    if spec.role == "job":
        _, plan_hash, _, _ = job_request(spec.arguments)
    elif spec.role == "proxy":
        if (len(spec.arguments) != 3 or not _GENERATION.fullmatch(spec.arguments[1])
                or spec.arguments[2] not in _PURPOSE_LIMITS):
            raise HeldSpawnError("Invalid fixed proxy role arguments")
        plan_hash = spec.arguments[0]
    else:
        if len(spec.arguments) != 2 or not _DENY_PORT.fullmatch(spec.arguments[1]):
            raise HeldSpawnError("Invalid fixed denial role arguments")
        plan_hash = spec.arguments[0]
    plan = load_plan(spec.plan_bytes, plan_hash)
    if spec.role == "deny":
        direct_port = int(spec.arguments[1])
        if (not 1024 <= direct_port <= 65535 or direct_port == plan.proxy_port
                or plan.proxy_address != LOOPBACK_ADDRESS or _OFF_LIST_HOST in plan.origins):
            raise HeldSpawnError("Denial role requires a separate local port and off-list host")
    uid = plan.proxy_uid if spec.role == "proxy" else plan.acquisition_uid
    return uid, spec.gid, (_PYTHON, "-EBsS", script, *spec.arguments)


def _checked_pipes(stdio: ChildStdio) -> tuple[int, int, int]:
    if type(stdio) is not ChildStdio:
        raise HeldSpawnError("Expected the exact private child stdio")
    descriptors = stdio._descriptors()
    if any(type(fd) is not int or fd < 3 for fd in descriptors) or len(set(descriptors)) != 3:
        raise HeldSpawnError("Invalid private child stdio descriptors")
    identities = set()
    for fd, access in zip(descriptors, (os.O_RDONLY, os.O_WRONLY, os.O_WRONLY), strict=True):
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        info = os.fstat(fd)
        if (flags & (os.O_ACCMODE | os.O_NONBLOCK) != access or not stat.S_ISFIFO(info.st_mode)
                or not fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC):
            raise HeldSpawnError("Expected private blocking close-on-exec child pipes")
        identities.add((info.st_dev, info.st_ino))
    if len(identities) != 3:
        raise HeldSpawnError("Child stdio pipes must be distinct")
    return descriptors


def _check_deadline(deadline: float) -> None:
    if type(deadline) not in (int, float) or not math.isfinite(deadline) or time.monotonic() >= deadline:
        raise HeldSpawnError("Held role release deadline expired or invalid")


def _require_no_stop(stop_requested: Callable[[], bool]) -> None:
    if stop_requested() is not False:
        raise HeldSpawnError("Held role stop requested or uncertain")


def _check_release(deadline: float, stop_requested: Callable[[], bool]) -> None:
    _check_deadline(deadline)
    _require_no_stop(stop_requested)
    if signal.sigpending().intersection(_STOP_SIGNALS):
        raise HeldSpawnError("Held role stop signal pending")
    _check_deadline(deadline)


def _close_except(keep: set[int]) -> None:
    for entry in os.listdir("/proc/self/fd"):
        fd = int(entry)
        if fd not in keep:
            try:
                os.close(fd)
            except OSError as error:
                if error.errno != errno.EBADF:
                    raise


def _run_child(reader, descriptors, uid, gid, argv, deadline, previous_mask):
    try:
        _close_except({reader, *descriptors})
        for signum in _STOP_SIGNALS:
            signal.signal(signum, signal.SIG_DFL)
        token = os.read(reader, 1)
        os.close(reader)
        if token != _RELEASE:
            return
        _check_deadline(deadline)
        for std, fd in enumerate(descriptors):
            os.dup2(fd, std, inheritable=True)
            os.close(fd)
        os.chdir("/")
        os.umask(0o077)
        os.setgroups([])
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
        if os.getgroups() or os.getresgid() != (gid,) * 3:
            raise HeldSpawnError("Held role groups did not match")
        require_unprivileged_uid(uid)
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        _check_deadline(deadline)
        os.execve(_PYTHON, argv, {"PATH": "/usr/bin", "LC_ALL": "C"})
    finally:
        os._exit(_CHILD_FAILURE)


@contextmanager
def _cleanup_preserving_control(action):
    control = None
    try:
        yield
    except (KeyboardInterrupt, SystemExit) as active:
        control = active
        raise
    finally:
        try:
            action()
        except BaseException:
            if control is None:
                raise
            control.add_note("Held role cleanup was not confirmed")


def _fork_held(custody, role, descriptors, uid, gid, argv, deadline):
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, _STOP_SIGNALS)
    with _cleanup_preserving_control(lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous)):
        if previous.intersection(_STOP_SIGNALS):
            raise HeldSpawnError("Supervisor stop signals were blocked")
        with ExitStack() as child_ends:
            for fd in descriptors:
                child_ends.enter_context(_close_on_exit(lambda fd=fd: _close_child_end(custody, fd)))
            custody._role = role
            custody._used = True
            reader, writer = os.pipe2(os.O_CLOEXEC)
            custody._release_writer = writer
            child_ends.enter_context(_close_on_exit(lambda: os.close(reader)))
            if min(reader, writer) < 3:
                raise HeldSpawnError("Release pipe overlapped supervisor stdio")
            os.set_blocking(writer, False)
            pid = os.fork()
            if pid == 0:
                _run_child(reader, descriptors, uid, gid, argv, deadline, previous)
            custody._pid = pid


def _close_child_end(custody, fd):
    if custody.child_stdio_consumed:
        os.close(fd)


@contextmanager
def _writer_fence(custody):
    try:
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, _STOP_SIGNALS)
    except BaseException:
        custody._writer_retirement_attempted = True
        raise
    with _cleanup_preserving_control(lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous)):
        yield previous


def _close_recorded_writer(custody):
    custody._writer_retirement_attempted = True
    os.close(custody._release_writer)
    custody._release_writer = None


def _abandon_release(custody):
    if custody._release_writer is None or custody._writer_retirement_attempted:
        return
    with _writer_fence(custody):
        _close_recorded_writer(custody)


def _publish_release(custody, deadline, stop_requested):
    with _writer_fence(custody) as previous:
        with _cleanup_preserving_control(lambda: _close_recorded_writer(custody)):
            if previous.intersection(_STOP_SIGNALS):
                raise HeldSpawnError("Supervisor stop signals were blocked")
            _check_release(deadline, stop_requested)
            if os.write(custody._release_writer, _RELEASE) != len(_RELEASE):
                raise HeldSpawnError("Held role release write was not confirmed")
        # The final stop sample is the publication decision. Failure here
        # leaves a possibly delivered token and no successful publication.
        _check_release(deadline, stop_requested)
        custody._released = True


def spawn_held_role(spec: RoleLaunch, *, cgroup_fd: int, cgroup_dev: int, cgroup_ino: int,
                    stdio: ChildStdio, deadline: float, stop_requested: Callable[[], bool],
                    custody: RoleCustody) -> None:
    """Release after placement. The caller closes child ends only if not consumed."""
    if type(custody) is not RoleCustody or custody._used:
        raise HeldSpawnError("Expected unused owned role custody")
    if (os.getresuid() != (0, 0, 0) or threading.active_count() != 1
            or threading.get_native_id() != os.getpid()
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
        raise HeldSpawnError("Expected dedicated sole-parent root supervisor")
    _check_deadline(deadline)
    _require_no_stop(stop_requested)
    uid, gid, argv = _validated_launch(spec)
    descriptors = _checked_pipes(stdio)
    if (type(cgroup_fd) is not int or cgroup_fd < 3 or cgroup_fd in descriptors
            or type(cgroup_dev) is not int or cgroup_dev < 0
            or type(cgroup_ino) is not int or cgroup_ino <= 0):
        raise HeldSpawnError("Expected one pinned role cgroup descriptor")
    with _cleanup_preserving_control(lambda: _abandon_release(custody)):
        _fork_held(custody, spec.role, descriptors, uid, gid, argv, deadline)
        _check_deadline(deadline)
        place_held_child(cgroup_fd, cgroup_dev, cgroup_ino, custody._pid)
        _publish_release(custody, deadline, stop_requested)
        _check_deadline(deadline)
