"""Read-only listener evidence for the owned private guest proxy.

The supervisor verifies trusted procfs and cgroup v2 mounts, PID and UID
translation, and the absence of mount replacement and foreign cgroup writers.
It retains the procfs root and expected network namespace descriptors and
stays the sole child reaper. Run after the exact proxy readiness frame and
before any dependent operation. This snapshot does not establish future
listener behavior.
"""

from contextlib import contextmanager
import os
import re
import stat
import sys
import time

from peer_acquisition_quiescence import QuiescenceError, _PROCS, _check_directory, _check_evidence, _open_evidence
from peer_guest_held_role import _matches_single_member
from peer_guest_identity import GuestIdentityError, _MAX_STATUS, _check_status
from peer_guest_spawn import HeldSpawnError, RoleCustody
from peer_image_archive import _close_on_exit
from peer_proxy_records import ProxyRecordExpectation


_READ = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
_LEAF = _READ | os.O_NOFOLLOW
_DIRECTORY = _LEAF | os.O_DIRECTORY
_TABLES = ("tcp", "tcp6")
_TABLE_MAX = 512 * 1024
_ROW_MAX = 4096
_FD_MAX = 128
_FIELDS = b"st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode".split()
_ENDPOINT = {"tcp": re.compile(rb"[0-9A-F]{8}:[0-9A-F]{4}"),
             "tcp6": re.compile(rb"[0-9A-F]{32}:[0-9A-F]{4}")}
_STATE = re.compile(rb"[0-9A-F]{2}")
_UID = re.compile(rb"(?:0|[1-9][0-9]{0,9})")
_INODE = re.compile(rb"(?:0|[1-9][0-9]{0,19})")
_SOCKET_LINK = re.compile(r"socket:\[([1-9][0-9]{0,19})\]")
_UINT32_MAX = 2**32 - 1
_UINT64_MAX = 2**64 - 1
# Linux/amd64 prints IPv4 in little-endian host words in proc TCP tables.
_LOOPBACK = b"0100007F"


class GuestListenerError(RuntimeError):
    """The exact held proxy listener was not independently established."""


def _check_deadline(deadline):
    if type(deadline) not in (int, float) or not 0 < deadline <= sys.float_info.max or time.monotonic() >= deadline:
        raise GuestListenerError("Guest listener observation deadline expired or invalid")


@contextmanager
def _opened(name, flags, parent=None):
    fd = os.open(name, flags, dir_fd=parent)
    with _close_on_exit(lambda: os.close(fd)):
        yield fd


def _namespace_identity(fd):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_ino <= 0:
        raise GuestListenerError("Invalid held network namespace descriptor")
    return info.st_dev, info.st_ino


def _read_leaf(parent, name, limit, deadline):
    raw = bytearray()
    _check_deadline(deadline)
    with _opened(name, _LEAF, parent) as fd:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise GuestListenerError("Unexpected guest proc evidence file type")
        while len(raw) <= limit:
            _check_deadline(deadline)
            block = os.read(fd, min(16 * 1024, limit + 1 - len(raw)))
            if not block:
                _check_deadline(deadline)
                return bytes(raw)
            raw.extend(block)
    raise GuestListenerError("Guest proc evidence exceeded its byte bound")


def _owned_proxy_pid(custody):
    if (type(custody) is not RoleCustody or custody._role != "proxy" or not custody._released
            or custody.release_writer_uncertain or custody._retirement_started or custody._stop_attempted
            or type(custody._pid) is not int or not 1 <= custody._pid <= 2**31 - 1
            or custody.poll_exit() is not None):
        raise GuestListenerError("Guest proxy is not the live released sole-parent child")
    return custody._pid


def _listeners(raw, table, port):
    if not raw.endswith(b"\n") or b"\0" in raw:
        raise GuestListenerError("Malformed guest TCP table")
    header, *rows = raw[:-1].split(b"\n")
    remote = b"rem_address" if table == "tcp" else b"remote_address"
    if header.split() != [b"sl", b"local_address", remote, *_FIELDS] or len(rows) > _ROW_MAX:
        raise GuestListenerError("Unexpected guest TCP table schema or row count")
    endpoint = _ENDPOINT[table]
    for row in rows:
        fields = row.split()
        if (len(fields) < 10 or not endpoint.fullmatch(fields[1]) or not endpoint.fullmatch(fields[2])
                or not _STATE.fullmatch(fields[3]) or not _UID.fullmatch(fields[7])
                or not _INODE.fullmatch(fields[9])):
            raise GuestListenerError("Malformed guest TCP row")
        uid, inode = int(fields[7]), int(fields[9])
        if uid > _UINT32_MAX or inode > _UINT64_MAX:
            raise GuestListenerError("Guest TCP row exceeds the kernel UID or inode range")
        if fields[3] == b"0A" and fields[1].endswith(b":" + port):
            yield fields[1].split(b":")[0], fields[2], uid, inode


def _listener_inode(net, expected, deadline):
    port = f"{expected.port:04X}".encode("ascii")
    found = None
    for table in _TABLES:
        raw = _read_leaf(net, table, _TABLE_MAX, deadline)
        for address, remote, uid, inode in _listeners(raw, table, port):
            if (found is not None or table != "tcp" or address != _LOOPBACK or remote != b"00000000:0000"
                    or uid != expected.proxy_uid or inode == 0):
                raise GuestListenerError("Unexpected or competing guest TCP listener")
            found = inode
    if found is None:
        raise GuestListenerError("Expected guest IPv4 loopback listener was absent")
    return found


def _fd_socket_inode(link):
    if not link.startswith("socket:"):
        return None
    match = _SOCKET_LINK.fullmatch(link)
    if match is None or int(match[1]) > _UINT64_MAX:
        raise GuestListenerError("Malformed guest proxy socket descriptor link")
    return int(match[1])


def _listener_fd(directory, inode, deadline):
    matched = None
    with _opened(".", _DIRECTORY, directory) as snapshot, os.scandir(snapshot) as entries:
        for index, entry in enumerate(entries):
            _check_deadline(deadline)
            if index >= _FD_MAX or not entry.name.isascii() or not entry.name.isdecimal() or len(entry.name) > 10:
                raise GuestListenerError("Unexpected guest proxy descriptor inventory")
            link = os.readlink(entry.name, dir_fd=snapshot)
            if len(link) > 4096:
                raise GuestListenerError("Guest proxy descriptor link exceeded its byte bound")
            if _fd_socket_inode(link) == inode:
                if matched is not None:
                    raise GuestListenerError("Duplicate guest proxy listener descriptor")
                matched = entry.name
    if matched is None:
        raise GuestListenerError("Guest listener was not held by the proxy")
    return matched


class GuestListenerVerifier:
    """Read evidence against independently held, borrowed procfs and netns FDs."""

    def __init__(self, expected_network_fd: int, *, proc_root_fd: int, proc_root_dev: int, proc_root_ino: int):
        if type(expected_network_fd) is not int or expected_network_fd < 3:
            raise GuestListenerError("Expected a retained network namespace descriptor")
        if (type(proc_root_fd) is not int or proc_root_fd < 3 or type(proc_root_dev) is not int
                or proc_root_dev < 0 or type(proc_root_ino) is not int or proc_root_ino <= 0):
            raise GuestListenerError("Expected a retained proc root identity")
        self._proc_root_fd = proc_root_fd
        self._proc_root_dev = proc_root_dev
        self._proc_root_ino = proc_root_ino
        self._check_proc_root(proc_root_fd)
        self._netns_fd = expected_network_fd
        try:
            self._netns = _namespace_identity(expected_network_fd)
        except OSError:
            raise GuestListenerError("Unable to pin guest network namespace") from None

    def _check_proc_root(self, fd):
        try:
            _check_directory(fd, self._proc_root_dev, self._proc_root_ino)
        except (OSError, QuiescenceError):
            raise GuestListenerError("Guest proc root identity did not match") from None

    def _check_namespace(self, directory):
        # Follow only the kernel's anchored ns/net magic link in trusted procfs.
        with _opened("net", _READ, directory) as child_netns:
            if _namespace_identity(child_netns) != self._netns or _namespace_identity(self._netns_fd) != self._netns:
                raise GuestListenerError("Guest proxy network namespace did not match")

    def _snapshot(self, child, namespaces, net, descriptors, expected, deadline):
        _check_deadline(deadline)
        self._check_namespace(namespaces)
        _check_status(_read_leaf(child, "status", _MAX_STATUS, deadline), expected.proxy_uid)
        inode = _listener_inode(net, expected, deadline)
        return inode, _listener_fd(descriptors, inode, deadline)

    def verify_listener(self, expectation, custody, group, deadline) -> None:
        """Bracket same-namespace endpoint and socket ownership with child/cgroup checks."""
        from peer_guest_supervisor import RoleCgroup

        if type(expectation) is not ProxyRecordExpectation or type(group) is not RoleCgroup:
            raise GuestListenerError("Expected exact guest listener and cgroup pins")
        if sys.byteorder != "little":
            raise GuestListenerError("Guest TCP table byte order is unsupported")
        _check_deadline(deadline)
        try:
            pid = _owned_proxy_pid(custody)
            member = f"{pid}\n".encode("ascii")
            self._check_proc_root(self._proc_root_fd)
            _check_directory(group.fd, group.dev, group.ino)
            with (_open_evidence(group.fd, _PROCS, group.dev) as cgroup,
                  _opened(".", _DIRECTORY, self._proc_root_fd) as proc):
                self._check_proc_root(proc)
                members, identity = cgroup
                if not _matches_single_member(members, member):
                    raise GuestListenerError("Guest proxy cgroup membership did not match")
                with (_opened(str(pid), _DIRECTORY, proc) as child,
                      _opened("ns", _DIRECTORY, child) as namespaces,
                      _opened("net", _DIRECTORY, child) as net,
                      _opened("fd", _DIRECTORY, child) as descriptors):
                    first = self._snapshot(child, namespaces, net, descriptors, expectation, deadline)
                    if self._snapshot(child, namespaces, net, descriptors, expectation, deadline) != first:
                        raise GuestListenerError("Guest listener identity changed during observation")
                if not _matches_single_member(members, member):
                    raise GuestListenerError("Guest proxy cgroup membership changed")
                _check_evidence(group.fd, _PROCS, members, identity, group.dev)
                self._check_proc_root(proc)
            _check_directory(group.fd, group.dev, group.ino)
            self._check_proc_root(self._proc_root_fd)
            if _owned_proxy_pid(custody) != pid:
                raise GuestListenerError("Guest proxy child identity changed")
        except HeldSpawnError:
            raise GuestListenerError("Guest proxy child custody could not be confirmed") from None
        except (OSError, GuestIdentityError, QuiescenceError):
            raise GuestListenerError("Unable to verify guest listener evidence") from None
        _check_deadline(deadline)

    __call__ = verify_listener
