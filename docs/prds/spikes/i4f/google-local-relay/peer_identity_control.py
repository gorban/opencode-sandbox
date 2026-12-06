"""Diagnostic primitives for a synthetic, prebound Google relay identity control.

This module grants no provider or relay authority. The physical controller must
also pin process, namespace, cgroup, container and SELinux identities.
"""

import ctypes
import hashlib
import os
import select
import socket
import stat
import struct
from contextlib import ExitStack


PID_FS_MAGIC = 0x50494446
ANON_INODE_FS_MAGIC = 0x09041934
_SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)
_SO_PEERSEC = getattr(socket, "SO_PEERSEC", 31)
_SO_COOKIE = getattr(socket, "SO_COOKIE", 57)
_CRED = struct.Struct("=3i")
_FD = struct.Struct("=i")
_COOKIE = struct.Struct("=Q")
_MAX_PEERSEC = 4096
_NAMESPACES = ("pid", "user", "net", "mnt", "ipc", "cgroup")
_MAX_PROC_FILE = 4096


class EvidenceError(RuntimeError):
    """The diagnostic cannot make a complete, bounded observation."""


class PidfsEvidenceError(EvidenceError):
    def __init__(self, kind):
        self.kind = kind
        super().__init__(f"Pidfd is not pidfs ({kind})")


class _Fsid(ctypes.Structure):
    _fields_ = (("value", ctypes.c_int * 2),)


class _Statfs(ctypes.Structure):
    # Linux x86_64 struct statfs. The guest package pins this ABI before use.
    _fields_ = (
        ("f_type", ctypes.c_long),
        ("f_bsize", ctypes.c_long),
        ("f_blocks", ctypes.c_ulong),
        ("f_bfree", ctypes.c_ulong),
        ("f_bavail", ctypes.c_ulong),
        ("f_files", ctypes.c_ulong),
        ("f_ffree", ctypes.c_ulong),
        ("f_fsid", _Fsid),
        ("f_namelen", ctypes.c_long),
        ("f_frsize", ctypes.c_long),
        ("f_flags", ctypes.c_long),
        ("f_spare", ctypes.c_long * 4),
    )


def pidfs_identity(pidfd):
    """Return a held pidfd's pidfs inode; reject anon-inode and unknown ABIs."""
    if (os.uname().machine != "x86_64" or ctypes.sizeof(_Statfs) != 120
            or type(pidfd) is not int or pidfd < 0):
        raise EvidenceError("Unsupported pidfd observation ABI")
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.fstatfs
    call.argtypes = (ctypes.c_int, ctypes.POINTER(_Statfs))
    call.restype = ctypes.c_int
    result = _Statfs()
    if call(pidfd, ctypes.byref(result)) != 0:
        raise OSError(ctypes.get_errno(), "fstatfs(pidfd) failed")
    if result.f_type != PID_FS_MAGIC:
        kind = "anon_inodefs" if result.f_type == ANON_INODE_FS_MAGIC else "other"
        raise PidfsEvidenceError(kind)
    identity = os.fstat(pidfd)
    return (identity.st_dev, identity.st_ino)


def require_distinct_live_tasks(first_pidfd, second_pidfd):
    """Mandatory same-UID negative self-check before interpreting a peer pidfd."""
    first = pidfs_identity(first_pidfd)
    second = pidfs_identity(second_pidfd)
    if first == second or not pidfd_live(first_pidfd) or not pidfd_live(second_pidfd):
        raise EvidenceError("Distinct live tasks did not have distinct pidfs identities")
    return (first, second)


def pidfd_live(pidfd):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
    return not poller.poll(0)


def parse_start_ticks(raw):
    """Parse field 22 after the final command-name ')' in /proc/PID/stat."""
    if type(raw) is not bytes or len(raw) > _MAX_PROC_FILE:
        raise EvidenceError("Invalid bounded process stat")
    close = raw.rfind(b")")
    if close < 2 or raw[close + 1:close + 2] != b" ":
        raise EvidenceError("Malformed process stat command")
    tail = raw[close + 2:].split()
    if len(tail) < 20 or not tail[19].isascii() or not tail[19].isdigit():
        raise EvidenceError("Missing process start ticks")
    value = int(tail[19])
    if not 0 < value < 2**63:
        raise EvidenceError("Invalid process start ticks")
    return value


def _read_at(parent_fd, member):
    fd = os.open(member, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        data = bytearray()
        while len(data) <= _MAX_PROC_FILE:
            part = os.read(fd, min(1024, _MAX_PROC_FILE + 1 - len(data)))
            if not part:
                break
            data.extend(part)
    finally:
        os.close(fd)
    if not data or len(data) > _MAX_PROC_FILE:
        raise EvidenceError("Unbounded or empty process metadata")
    return bytes(data)


class ProcessPin:
    """Hold a pidfd, proc directory and namespace descriptors for one task."""

    def __init__(self, pid):
        if type(pid) is not int or pid <= 0:
            raise EvidenceError("Invalid expected process")
        self.pid = pid
        self._stack = ExitStack()
        try:
            self.pidfd = self._stack.enter_context(_ClosingFd(os.pidfd_open(pid)))
            self.procfd = self._stack.enter_context(_ClosingFd(os.open(
                f"/proc/{pid}", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            )))
            self.namespaces = {
                name: self._stack.enter_context(_ClosingFd(os.open(
                    f"ns/{name}", os.O_RDONLY | os.O_CLOEXEC, dir_fd=self.procfd,
                )))
                for name in _NAMESPACES
            }
            self.identity = self.readback()
        except BaseException:
            self._stack.close()
            raise

    def readback(self):
        if not pidfd_live(self.pidfd):
            raise EvidenceError("Expected process retired")
        stat_raw = _read_at(self.procfd, "stat")
        cgroup = _read_at(self.procfd, "cgroup")
        label = _read_at(self.procfd, "attr/current").rstrip(b"\0\n")
        if len(cgroup.splitlines()) != 1 or not cgroup.startswith(b"0::/"):
            raise EvidenceError("Expected a single cgroup v2 membership")
        if not label or len(label) > 256 or any(byte < 32 or byte > 126 for byte in label):
            raise EvidenceError("Invalid bounded process security label")
        namespaces = {}
        for name, fd in self.namespaces.items():
            held = os.fstat(fd)
            current = os.stat(f"ns/{name}", dir_fd=self.procfd)
            held_key = (held.st_dev, held.st_ino)
            if (current.st_dev, current.st_ino) != held_key:
                raise EvidenceError("Live process namespace differs from held namespace")
            namespaces[name] = held_key
        return {
            "pidfs": pidfs_identity(self.pidfd),
            "start_ticks": parse_start_ticks(stat_raw),
            "cgroup_hex": cgroup.hex(),
            "selinux_label": label.decode("ascii"),
            "namespaces": namespaces,
        }

    def recheck(self):
        if self.readback() != self.identity:
            raise EvidenceError("Pinned process incarnation or namespace changed")

    def close(self):
        self._stack.close()

    def __enter__(self):
        return self

    def __exit__(self, _type, _value, _traceback):
        self.close()


class _ClosingFd:
    def __init__(self, fd):
        self.fd = fd

    def __enter__(self):
        return self.fd

    def __exit__(self, _type, _value, _traceback):
        os.close(self.fd)


def _sockopt(sock, option, size):
    try:
        return {"ok": sock.getsockopt(socket.SOL_SOCKET, option, size).hex()}
    except OSError as error:
        return {"errno": error.errno}


def _socket_name(sock, operation):
    try:
        value = getattr(sock, operation)()
    except OSError as error:
        return {"errno": error.errno}
    if type(value) is str:
        raw = value.encode("utf-8", "surrogateescape")
    elif type(value) is bytes:
        raw = value
    else:
        raise EvidenceError("Invalid local AF_UNIX endpoint form")
    if len(raw) > 108:
        raise EvidenceError("Unbounded local AF_UNIX endpoint form")
    if not raw:
        kind = "anonymous"
    elif raw.startswith(b"\0"):
        kind = "abstract"
    else:
        kind = "pathname"
    return {"kind": kind, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def observe_peer(sock):
    """Collect receiver-local kernel observations without authenticating a peer."""
    if sock.family != socket.AF_UNIX or sock.type & socket.SOCK_STREAM != socket.SOCK_STREAM:
        raise EvidenceError("Expected an AF_UNIX stream")
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size)
    if len(raw) != _CRED.size:
        raise EvidenceError("Truncated SO_PEERCRED")
    pid, uid, gid = _CRED.unpack(raw)
    try:
        peerpidfd, = _FD.unpack(sock.getsockopt(socket.SOL_SOCKET, _SO_PEERPIDFD, _FD.size))
    except OSError as error:
        peerpidfd = None
        peerpidfd_errno = error.errno
    else:
        peerpidfd_errno = None
    try:
        pidfs = None
        live = None
        fs_type = None
        fstatfs_errno = None
        if peerpidfd is not None:
            try:
                pidfs = pidfs_identity(peerpidfd)
                live = pidfd_live(peerpidfd)
                fs_type = "pidfs"
            except PidfsEvidenceError as error:
                fs_type = error.kind
            except OSError as error:
                fstatfs_errno = error.errno
            except EvidenceError:
                fs_type = "unsupported_abi"
        identity = os.fstat(sock.fileno())
        if not stat.S_ISSOCK(identity.st_mode):
            raise EvidenceError("Connected descriptor is not a socket")
        cookie = _sockopt(sock, _SO_COOKIE, _COOKIE.size)
        label = _sockopt(sock, _SO_PEERSEC, _MAX_PEERSEC)
        namespaces = {}
        for name in ("pid", "user"):
            info = os.stat(f"/proc/self/ns/{name}")
            namespaces[name] = [info.st_dev, info.st_ino]
        return {
            "peercred": {"pid": pid, "uid": uid, "gid": gid},
            "peerpidfd": {
                "errno": peerpidfd_errno,
                "pidfs": pidfs,
                "live": live,
                "fs_type": fs_type,
                "fstatfs_errno": fstatfs_errno,
            },
            "peersec": label,
            "receiver_namespaces": namespaces,
            "local_name": _socket_name(sock, "getsockname"),
            "peer_name": _socket_name(sock, "getpeername"),
            "connected_socket": {
                "socketfs": [identity.st_dev, identity.st_ino],
                "cookie": cookie,
            },
        }
    finally:
        if peerpidfd is not None:
            os.close(peerpidfd)
