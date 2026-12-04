"""Retire one exact child and its independently verified exclusive cgroup.

The sole-parent supervisor supplies the retained descriptor for a fresh role
directory on its independently pinned cgroup2 mount. It prevents foreign
admission and role migration and has no other child waiter or auto-reaper.
This callback does not remove the directory. Any uncertain action requires
outer quarantine. A separate external watchdog bounds kernel operations.
"""

from contextlib import contextmanager
import os
import signal
import sys
import time

from peer_acquisition_quiescence import (
    QuiescenceError, _EVENTS, _check_directory, _check_empty_events, _check_evidence,
    _leaf_identity, _open_evidence, _read_events, require_empty_cgroup,
)
from peer_guest_spawn import HeldSpawnError, RoleCustody
from peer_guest_supervisor import RoleCgroup
from peer_image_archive import _close_on_exit


_KILL = "cgroup.kill"
_KILL_FLAGS = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_REAP_FLAGS = os.WEXITED | os.WNOHANG
_STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM)
_POLL_SECONDS = 0.05
_RETIRE_ERRORS = (OSError, HeldSpawnError, QuiescenceError)


class RoleRetireError(RuntimeError):
    """Exact role retirement could not be confirmed."""


_FORCE_ERRORS = (*_RETIRE_ERRORS, RoleRetireError)


@contextmanager
def _defer_signals():
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, _STOP_SIGNALS)
    with _close_on_exit(lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous)):
        yield


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise RoleRetireError("Guest role cleanup deadline expired")
    return left


def _wait_status(custody, result):
    if result is None:
        return None
    if (type(result.si_pid) is int and result.si_pid == custody._pid
            and type(result.si_code) is int and type(result.si_status) is int):
        if result.si_code == os.CLD_EXITED and 0 <= result.si_status <= 255:
            return result.si_pid, result.si_code, result.si_status
        if result.si_code in (os.CLD_KILLED, os.CLD_DUMPED) and 0 < result.si_status < signal.NSIG:
            return result.si_pid, result.si_code, result.si_status
    custody._lost = True
    raise RoleRetireError("Unexpected wait status for the exact role child")


def _observe(custody, deadline):
    _remaining(deadline)
    return _wait_status(custody, custody._poll_owned())


def _reap(custody, expected, deadline):
    # Reaping and detaching the numeric PID are one local ownership transition.
    with _defer_signals():
        _remaining(deadline)
        try:
            result = os.waitid(os.P_PID, custody._pid, _REAP_FLAGS)
            if _wait_status(custody, result) != expected:
                raise RoleRetireError("Owned role exit differed at reap")
        except BaseException:
            custody._lost = True
            raise
        custody._pid = None


def _signal_exact_live_child(custody, deadline):
    if _observe(custody, deadline) is not None:
        return
    with _defer_signals():
        _remaining(deadline)
        try:
            pidfd = os.pidfd_open(custody._pid, 0)
        except ProcessLookupError:
            if _observe(custody, deadline) is None:
                raise
            return
        with _close_on_exit(lambda: os.close(pidfd)):
            if _observe(custody, deadline) is None:
                try:
                    _remaining(deadline)
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    if _observe(custody, deadline) is None:
                        raise


def _kill_group(group, deadline):
    _remaining(deadline)
    _check_directory(group.fd, group.dev, group.ino)
    identity = _leaf_identity(os.stat(_KILL, dir_fd=group.fd, follow_symlinks=False), group.dev)
    with _defer_signals():
        fd = os.open(_KILL, _KILL_FLAGS, dir_fd=group.fd)
        with _close_on_exit(lambda: os.close(fd)):
            _check_evidence(group.fd, _KILL, fd, identity, group.dev)
            _check_directory(group.fd, group.dev, group.ino)
            _remaining(deadline)
            if os.write(fd, b"1\n") != 2:
                raise RoleRetireError("Guest role cgroup force write was not confirmed")
            _check_evidence(group.fd, _KILL, fd, identity, group.dev)
    _check_directory(group.fd, group.dev, group.ino)


def _populated(group, deadline):
    """Distinguish a normal populated transition from malformed or uncertain evidence."""
    _remaining(deadline)
    _check_directory(group.fd, group.dev, group.ino)
    with _defer_signals(), _open_evidence(group.fd, _EVENTS, group.dev) as (fd, identity):
        lines = _read_events(fd).splitlines(keepends=True)
        busy = b"populated 1\n" in lines
        # Validate the same closed kernel record for either population state.
        _check_empty_events(b"".join(
            b"populated 0\n" if line == b"populated 1\n" else line for line in lines
        ))
        _check_evidence(group.fd, _EVENTS, fd, identity, group.dev)
    _check_directory(group.fd, group.dev, group.ino)
    return busy


def _require_empty(group, deadline):
    _remaining(deadline)
    with _defer_signals():
        require_empty_cgroup(group.fd, group.dev, group.ino)
    _remaining(deadline)


def _await_force(custody, group, deadline):
    while True:
        child_confirmable = custody._pid is not None and not custody._lost
        status = _observe(custody, deadline) if child_confirmable else None
        if not _populated(group, deadline) and (not child_confirmable or status is not None):
            _require_empty(group, deadline)
            return status
        time.sleep(min(_POLL_SECONDS, _remaining(deadline)))


def _force(custody, group, deadline):
    uncertain = custody._lost
    if custody._pid is not None and not custody._lost:
        try:
            _signal_exact_live_child(custody, deadline)
        except _FORCE_ERRORS:
            uncertain = True
    try:
        _kill_group(group, deadline)
    except _FORCE_ERRORS:
        uncertain = True
    status = _await_force(custody, group, deadline)
    if status is not None:
        _reap(custody, status, deadline)
        _require_empty(group, deadline)
    if uncertain or custody.release_writer_uncertain or custody._lost or custody._pid is not None:
        raise RoleRetireError("Forced guest role retirement was uncertain")


def retire_role(custody: RoleCustody, group: RoleCgroup, cleanup_deadline: float, *, force: bool) -> None:
    """Consume one role retirement and return only after exact reap and quiescence."""
    if (type(custody) is not RoleCustody or type(group) is not RoleCgroup or type(force) is not bool
            or type(cleanup_deadline) not in (int, float)
            or not 0 < cleanup_deadline <= sys.float_info.max or custody._retirement_started):
        raise RoleRetireError("Expected a fresh exact guest role retirement")
    custody._retirement_started = True
    try:
        _remaining(cleanup_deadline)
        if force:
            _force(custody, group, cleanup_deadline)
        else:
            status = _observe(custody, cleanup_deadline)
            if status != (custody._pid, os.CLD_EXITED, 0) or custody.release_writer_uncertain:
                raise RoleRetireError("Guest role did not establish a clean waitable exit")
            _require_empty(group, cleanup_deadline)
            _reap(custody, status, cleanup_deadline)
            _require_empty(group, cleanup_deadline)
        _remaining(cleanup_deadline)
    except _RETIRE_ERRORS:
        raise RoleRetireError("Guest role retirement could not confirm exact completion") from None
