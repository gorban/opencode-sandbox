"""Read-only observations for an acquisition command's pinned cgroup.

The supervisor supplies a retained directory descriptor on the actual cgroup
v2 filesystem, bound to the exact unit before starting the command. It must
prevent additions and migration during the check and establish that command
processes could not escape and that foreign processes did not share the unit.
These observations alone cannot establish those facts.
"""

from contextlib import contextmanager
import os
import stat

from peer_image_archive import _close_on_exit


_EVENTS = "cgroup.events"
_PROCS = "cgroup.procs"
_MAX_EVENTS_BYTES = 64
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class QuiescenceError(RuntimeError):
    """The retained cgroup did not establish the required empty state."""


def _check_directory(fd, dev, ino):
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_nlink == 0
            or (info.st_dev, info.st_ino) != (dev, ino)):
        raise QuiescenceError("The cgroup directory identity changed")


def _leaf_identity(info, dev):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink == 0 or info.st_dev != dev:
        raise QuiescenceError("Invalid cgroup evidence file")
    return info.st_dev, info.st_ino, info.st_mode, info.st_nlink


def _check_evidence(directory, leaf, fd, identity, dev):
    held = os.fstat(fd)
    visible = os.stat(leaf, dir_fd=directory, follow_symlinks=False)
    if _leaf_identity(held, dev) != identity or _leaf_identity(visible, dev) != identity:
        raise QuiescenceError("A cgroup evidence file changed")


@contextmanager
def _open_evidence(directory, leaf, dev):
    info = os.stat(leaf, dir_fd=directory, follow_symlinks=False)
    identity = _leaf_identity(info, dev)
    fd = os.open(leaf, _READ_FLAGS, dir_fd=directory)
    with _close_on_exit(lambda: os.close(fd)):
        _check_evidence(directory, leaf, fd, identity, dev)
        yield fd, identity


def _read_events(fd):
    raw = bytearray()
    while len(raw) <= _MAX_EVENTS_BYTES:
        block = os.pread(fd, _MAX_EVENTS_BYTES + 1 - len(raw), len(raw))
        if not block:
            return bytes(raw)
        raw.extend(block)
    raise QuiescenceError("Cgroup events exceeded the size bound")


def _check_empty_events(raw):
    if not raw.endswith(b"\n"):
        raise QuiescenceError("Malformed cgroup events")
    fields = {}
    for line in raw[:-1].split(b"\n"):
        name, _, value = line.partition(b" ")
        if (name not in {b"populated", b"frozen"} or name in fields
                or value not in {b"0", b"1"}):
            raise QuiescenceError("Malformed cgroup events")
        fields[name] = value
    if fields.get(b"populated") != b"0":
        raise QuiescenceError("Cgroup events did not report an empty group")


def require_empty_cgroup(cgroup_fd: int, expected_dev: int, expected_ino: int) -> None:
    """Require an empty retained cgroup without closing the caller's descriptor.

    The supported events schema contains exactly one populated field and
    optionally one frozen field. Falling out of scope, removed evidence and
    read errors are all failures.
    """
    if (type(cgroup_fd) is not int or cgroup_fd < 0
            or type(expected_dev) is not int or expected_dev < 0
            or type(expected_ino) is not int or expected_ino <= 0):
        raise QuiescenceError("Missing exact cgroup directory pin")
    try:
        _check_directory(cgroup_fd, expected_dev, expected_ino)
        with (_open_evidence(cgroup_fd, _EVENTS, expected_dev) as events,
              _open_evidence(cgroup_fd, _PROCS, expected_dev) as procs):
            events_fd, events_identity = events
            procs_fd, procs_identity = procs
            _check_empty_events(_read_events(events_fd))
            if os.read(procs_fd, 1):
                raise QuiescenceError("Cgroup processes were still present")
            _check_empty_events(_read_events(events_fd))
            _check_evidence(cgroup_fd, _EVENTS, events_fd, events_identity, expected_dev)
            _check_evidence(cgroup_fd, _PROCS, procs_fd, procs_identity, expected_dev)
        _check_directory(cgroup_fd, expected_dev, expected_ino)
    except OSError as exc:
        raise QuiescenceError("Unable to establish cgroup quiescence") from exc
