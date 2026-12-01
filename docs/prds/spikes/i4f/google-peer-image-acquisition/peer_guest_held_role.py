"""Place a supervisor-created, held child in its dedicated guest cgroup.

The guest supervisor supplies a retained descriptor for the exact fresh,
exclusive cgroup v2 directory. It controls the child's private release pipe
and prevents other processes from joining or moving the child. It is the sole
reaper, with no auto-reaping or concurrent wait, and passes the child's PID
from the supervisor's PID namespace. This custody keeps a child that exits
before placement from having its numeric PID recycled during the check.
"""

from contextlib import contextmanager
import os

from peer_acquisition_quiescence import (
    QuiescenceError,
    _PROCS,
    _check_directory,
    _check_evidence,
    _leaf_identity,
    require_empty_cgroup,
)
from peer_image_archive import _close_on_exit


_MAX_PID = 2**31 - 1
_PROCS_FLAGS = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_WAIT_FLAGS = os.WEXITED | os.WNOHANG | os.WNOWAIT


class HeldRoleError(RuntimeError):
    """The exact held child did not qualify for release."""


def _require_live_child(pid):
    if os.waitid(os.P_PID, pid, _WAIT_FLAGS) is not None:
        raise HeldRoleError("The held child exited during placement")


@contextmanager
def _open_procs(directory, dev):
    info = os.stat(_PROCS, dir_fd=directory, follow_symlinks=False)
    identity = _leaf_identity(info, dev)
    fd = os.open(_PROCS, _PROCS_FLAGS, dir_fd=directory)
    with _close_on_exit(lambda: os.close(fd)):
        _check_evidence(directory, _PROCS, fd, identity, dev)
        yield fd, identity


def _matches_single_member(fd, expected):
    raw = bytearray()
    while len(raw) <= len(expected):
        block = os.pread(fd, len(expected) + 1 - len(raw), len(raw))
        if not block:
            return raw == expected
        raw.extend(block)
    return False


def place_held_child(cgroup_fd: int, expected_dev: int, expected_ino: int, child_pid: int) -> None:
    """Write one PID and require direct, exclusive membership before returning.

    The wait checks observe the supplied PID without reaping. The caller
    establishes the release barrier and child custody separately. On failure
    or interruption, the caller withholds release and owns child and cgroup
    cleanup. A failed or short write may have reached
    the kernel, so the caller treats every failed placement as terminal.
    """
    if type(child_pid) is not int or not 1 <= child_pid <= _MAX_PID:
        raise HeldRoleError("Expected one exact positive child PID")
    member = f"{child_pid}\n".encode("ascii")
    try:
        _require_live_child(child_pid)
        require_empty_cgroup(cgroup_fd, expected_dev, expected_ino)
        with _open_procs(cgroup_fd, expected_dev) as (procs, identity):
            _check_directory(cgroup_fd, expected_dev, expected_ino)
            _require_live_child(child_pid)
            if os.write(procs, member) != len(member):
                raise HeldRoleError("Incomplete cgroup membership write")
            if not _matches_single_member(procs, member):
                raise HeldRoleError("Direct cgroup membership did not match the held child")
            _check_evidence(cgroup_fd, _PROCS, procs, identity, expected_dev)
            _check_directory(cgroup_fd, expected_dev, expected_ino)
            _require_live_child(child_pid)
    except (OSError, QuiescenceError) as exc:
        raise HeldRoleError("Unable to verify held child placement") from exc
