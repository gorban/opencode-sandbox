"""Read back the inner scope and fixture-only mount before the managed command."""

from dataclasses import dataclass
import errno
import os
from pathlib import Path
import stat

from fixture_case import FixtureRefused
from fixture_peer import fd_layout, require_restricted_status


_NAMES = ("user", "pid", "mnt", "net")
_LIBEXEC = Path("/usr/libexec")


@dataclass(frozen=True, slots=True, repr=False)
class ScopePins:
    outside_namespaces: tuple[tuple[str, int], ...]
    controller_namespaces: tuple[tuple[str, int], ...]
    libexec_device: int
    libexec_inode: int


def _namespaces(proc):
    return tuple((name, (proc / "ns" / name).stat().st_ino) for name in _NAMES)


def _mounts(text):
    entries = {}
    for line in text.splitlines():
        left, separator, right = line.partition(" - ")
        fields = left.split()
        if not separator or len(fields) < 6 or len(right.split()) != 3:
            raise FixtureRefused()
        if any(word == "unbindable" or word.startswith(("shared:", "master:", "propagate_from:"))
               for word in fields[6:]):
            raise FixtureRefused()
        target = fields[4]
        if target in entries:
            raise FixtureRefused()
        entries[target] = frozenset(fields[5].split(","))
    return entries


def _require_network_empty(network=Path("/proc/self/net")):
    names = (line.partition(":")[0].strip() for line in (network / "dev").read_text().splitlines()[2:])
    if tuple(names) != ("lo",):
        raise FixtureRefused()
    ipv4 = (network / "route").read_text().splitlines()
    if not ipv4 or any(line.split()[0] != "lo" for line in ipv4[1:]):
        raise FixtureRefused()
    ipv6 = (network / "ipv6_route").read_text().splitlines()
    if any(line.split()[-1] != "lo" for line in ipv6):
        raise FixtureRefused()
    for table in ("tcp", "tcp6", "udp", "udp6", "unix"):
        lines = (network / table).read_text().splitlines()
        if len(lines) != 1:
            raise FixtureRefused()


def require_held_namespaces(pins):
    """Compare both sides before installing a fixture-only client mount."""
    if type(pins) is not ScopePins or os.getpid() != 1:
        raise FixtureRefused()
    local = _namespaces(Path("/proc/self"))
    if local != pins.controller_namespaces or local != _namespaces(Path("/proc/1")):
        raise FixtureRefused()
    if tuple(name for name, _ in pins.outside_namespaces) != _NAMES:
        raise FixtureRefused()
    if any(previous == current for (_, previous), (_, current) in
           zip(pins.outside_namespaces, local, strict=True)):
        raise FixtureRefused()
    _mounts(Path("/proc/self/mountinfo").read_text())
    _require_network_empty()


def require_command_scope(pins):
    """Use the separately installed fixed client only after mount readback."""
    require_held_namespaces(pins)
    if fd_layout() != {0, 1, 2}:
        raise FixtureRefused()
    require_restricted_status(Path("/proc/self/status").read_text())
    mounts = _mounts(Path("/proc/self/mountinfo").read_text())
    if "ro" not in mounts.get(str(_LIBEXEC), ()):
        raise FixtureRefused()
    if any(target.startswith(f"{_LIBEXEC}/") for target in mounts):
        raise FixtureRefused()
    descriptor = os.open(_LIBEXEC, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        expected = os.fstat(descriptor)
        if (expected.st_dev, expected.st_ino) != (pins.libexec_device, pins.libexec_inode):
            raise FixtureRefused()
        client_dir = os.open(
            "oc-sandbox", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=descriptor,
        )
        try:
            info = os.stat("ordinary-client", dir_fd=client_dir, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o111 == 0:
                raise FixtureRefused()
        finally:
            os.close(client_dir)
        canary = "oc-rehearsal-readonly-canary"
        try:
            unwanted = os.open(
                canary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                0o600, dir_fd=descriptor,
            )
        except OSError as error:
            if error.errno != errno.EROFS:
                raise FixtureRefused() from None
        else:
            try:
                os.close(unwanted)
            finally:
                os.unlink(canary, dir_fd=descriptor)
            raise FixtureRefused()
    finally:
        os.close(descriptor)
