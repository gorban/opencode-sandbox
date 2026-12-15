"""Standalone unprivileged bare desktop entry helper (CONTRACT a5bc8279)."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
import ctypes
from dataclasses import dataclass
from enum import Enum, auto
import errno
import fcntl
import hashlib
import json
import os
import select
import signal
import socket
import stat
import struct
import sys
import termios
import threading
import time
import unicodedata


EXIT_OK = 0
EXIT_REFUSED = 64

PROTOCOL_VERSION = 1
MSG_START = 0x01
MSG_DISPLAY = 0x02
MSG_ACK = 0x03
MSG_FINAL = 0x04

START_RECORD = b"\x01\x01\x00"
FINAL_COMPLETED = b"\x01\x04\x00"
FINAL_REFUSED = b"\x01\x04\x40"

CHALLENGE_BYTES = 32
ACK_BYTES = 66
DISPLAY_PREFIX = "oc-sandbox | Workspace: "
DISPLAY_SUFFIX = " | Mode: Full | Providers: all eligible subscriptions"
DISPLAY_PREFIX_BYTES = DISPLAY_PREFIX.encode("ascii")
DISPLAY_SUFFIX_BYTES = DISPLAY_SUFFIX.encode("ascii")
MIN_ESCAPED_LABEL_BYTES = 1
MAX_ESCAPED_LABEL_BYTES = 4019
MIN_DISPLAY_CONTENT_BYTES = 78
MAX_DISPLAY_CONTENT_BYTES = 4096
MIN_DISPLAY_RECORD_BYTES = 2 + CHALLENGE_BYTES + 2 + MIN_DISPLAY_CONTENT_BYTES
MAX_DISPLAY_RECORD_BYTES = 2 + CHALLENGE_BYTES + 2 + MAX_DISPLAY_CONTENT_BYTES

BOOTSTRAP_BUDGET_NS = 5_000_000_000
STATIC_ANCHOR_PATH = "/usr/libexec/oc-sandbox/desktop/interaction-v1.json"
STATIC_ANCHOR_MAX_BYTES = 1024
MAX_SELINUX_RAW_BYTES = 256
MAX_FDINFO_BYTES = 4096
MAX_GID = 4294967294
POLL_SLICE_MS = 50

SOCKET_PATH = "/run/oc-sandbox/desktop-entry.sock"
SOCKET_LEAF = "desktop-entry.sock"
NODE_CONTEXT_TYPE = "desktop_entry_sock_t"
LISTENER_CONTEXT_TYPE = "desktop_entry_listener_t"

ANCHOR_KEYS = (
    "version",
    "interaction_gid",
    "manager_uid",
    "manager_gid",
    "node_context",
    "listener_context",
)
DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
UNESCAPED_ASCII = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
)
_UPPER_HEX = frozenset(b"0123456789ABCDEF")

CLOSE_RANGE_UNSHARE = 2
UINT_MAX = 0xFFFFFFFF
TIOCGDEV = 0x80045432
TIOCGSID = 0x5429
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)
PIDFD_THREAD = os.O_EXCL
PROC_SUPER_MAGIC = 0x9FA0
TMPFS_MAGIC = 0x01021994
PID_FS_MAGIC = 0x50494446
EXT4_SUPER_MAGIC = 0xEF53
BTRFS_SUPER_MAGIC = 0x9123683E
XFS_SUPER_MAGIC = 0x58465342
OVERLAYFS_SUPER_MAGIC = 0x794C7630
EROFS_SUPER_MAGIC = 0xE0F5E1E2
SQUASHFS_MAGIC = 0x73717368
KNOWN_RELEASE_MAGICS = frozenset(
    {
        EXT4_SUPER_MAGIC,
        BTRFS_SUPER_MAGIC,
        XFS_SUPER_MAGIC,
        OVERLAYFS_SUPER_MAGIC,
        EROFS_SUPER_MAGIC,
        SQUASHFS_MAGIC,
    }
)
TTY_ALIAS_RDEV = os.makedev(5, 0)
PTMX_RDEV = os.makedev(5, 2)

_CRED_STRUCT = struct.Struct("=iII")
_INT_STRUCT = struct.Struct("=i")
_UINT_STRUCT = struct.Struct("=I")
_STATFS_TYPE_STRUCT = struct.Struct("=q")
_STATFS_BUF_SIZE = 256
_CMSG_BUF_SIZE = 256

JOB_CONTROL_SIGNALS = (signal.SIGTTIN, signal.SIGTTOU, signal.SIGTSTP, signal.SIGCONT)
CATCH_SIGNALS = (
    signal.SIGTTIN,
    signal.SIGTTOU,
    signal.SIGTSTP,
    signal.SIGCONT,
    signal.SIGINT,
    signal.SIGTERM,
    signal.SIGHUP,
)


class DesktopEntryError(Exception):
    """Base error for unprivileged desktop entry failures."""


class DesktopEntryRefused(DesktopEntryError):
    """Ordinary fail-closed refusal without diagnostic disclosure."""

    def __init__(self) -> None:
        super().__init__("desktop_entry_refused")


class DesktopEntryInterrupted(DesktopEntryError):
    """Sticky interruption preserving the first interrupting signal."""

    def __init__(self, signum: int) -> None:
        self.signum = signum
        super().__init__("desktop_entry_interrupted")


def _require(condition: bool) -> None:
    if not condition:
        raise DesktopEntryRefused()


def _valid_selinux_context(value: object, expected_type: str) -> bool:
    if not isinstance(value, str):
        return False
    if type(value) is not str or not (0 < len(value) <= MAX_SELINUX_RAW_BYTES - 1):
        return False
    if not all(0x21 <= ord(ch) <= 0x7E for ch in value):
        return False
    parts = value.split(":", 3)
    if len(parts) != 4:
        return False
    user, role, stype, level = parts
    return bool(user and role and level and stype == expected_type)


@dataclass(frozen=True, slots=True, repr=False)
class StaticInteractionAnchor:
    version: int
    interaction_gid: int
    manager_uid: int
    manager_gid: int
    node_context: str
    listener_context: str

    def __repr__(self) -> str:
        return "StaticInteractionAnchor(<redacted>)"


def _strict_anchor_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    _require(len(pairs) == len(ANCHOR_KEYS))
    _require(tuple(key for key, _ in pairs) == ANCHOR_KEYS)
    return dict(pairs)


def parse_static_anchor(raw: bytes) -> StaticInteractionAnchor:
    """Parse and strictly validate interaction-v1.json bytes."""
    _require(
        type(raw) is bytes
        and 0 < len(raw) <= STATIC_ANCHOR_MAX_BYTES
        and raw.isascii()
        and b"\\" not in raw
        and raw.startswith(b"{")
        and raw.endswith(b"}")
    )
    try:
        parsed = json.loads(raw.decode("ascii"), object_pairs_hook=_strict_anchor_pairs)
    except (ValueError, RecursionError):
        raise DesktopEntryRefused() from None
    _require(type(parsed) is dict and tuple(parsed.keys()) == ANCHOR_KEYS)
    version = parsed["version"]
    interaction_gid = parsed["interaction_gid"]
    manager_uid = parsed["manager_uid"]
    manager_gid = parsed["manager_gid"]
    node_context = parsed["node_context"]
    listener_context = parsed["listener_context"]
    _require(
        type(version) is int
        and version == PROTOCOL_VERSION
        and type(interaction_gid) is int
        and 1 <= interaction_gid <= MAX_GID
        and type(manager_uid) is int
        and manager_uid == 0
        and type(manager_gid) is int
        and manager_gid == 0
        and _valid_selinux_context(node_context, NODE_CONTEXT_TYPE)
        and _valid_selinux_context(listener_context, LISTENER_CONTEXT_TYPE)
    )
    canonical = json.dumps(
        parsed, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")
    _require(raw == canonical)
    return StaticInteractionAnchor(
        version=version,
        interaction_gid=interaction_gid,
        manager_uid=manager_uid,
        manager_gid=manager_gid,
        node_context=node_context,
        listener_context=listener_context,
    )


def encode_workspace_label(label: str) -> bytes:
    """Encode an approved UTF-8 workspace display label using uppercase %XX."""
    _require(type(label) is str and len(label) > 0)
    _require(
        all(unicodedata.category(ch) not in DISALLOWED_UNICODE_CATEGORIES for ch in label)
    )
    try:
        utf8 = label.encode("utf-8")
    except UnicodeEncodeError:
        raise DesktopEntryRefused() from None
    out = bytearray()
    for byte in utf8:
        if byte in UNESCAPED_ASCII:
            out.append(byte)
        else:
            out.extend(f"%{byte:02X}".encode("ascii"))
    escaped = bytes(out)
    _require(MIN_ESCAPED_LABEL_BYTES <= len(escaped) <= MAX_ESCAPED_LABEL_BYTES)
    return escaped


def decode_workspace_label(escaped: bytes) -> str:
    """Validate and decode a canonically percent-escaped workspace label."""
    _require(
        type(escaped) is bytes
        and MIN_ESCAPED_LABEL_BYTES <= len(escaped) <= MAX_ESCAPED_LABEL_BYTES
    )
    raw = bytearray()
    idx = 0
    total = len(escaped)
    while idx < total:
        byte = escaped[idx]
        if byte == 0x25:
            _require(idx + 2 < total)
            hi = escaped[idx + 1]
            lo = escaped[idx + 2]
            _require(hi in _UPPER_HEX and lo in _UPPER_HEX)
            val = int(escaped[idx + 1 : idx + 3], 16)
            _require(val not in UNESCAPED_ASCII)
            raw.append(val)
            idx += 3
        else:
            _require(byte in UNESCAPED_ASCII)
            raw.append(byte)
            idx += 1
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise DesktopEntryRefused() from None
    _require(len(text) > 0)
    _require(
        all(unicodedata.category(ch) not in DISALLOWED_UNICODE_CATEGORIES for ch in text)
    )
    _require(encode_workspace_label(text) == escaped)
    return text


@dataclass(frozen=True, slots=True, repr=False)
class DisplayFrame:
    challenge: bytes
    content: bytes
    label: str
    raw_packet: bytes

    def __repr__(self) -> str:
        return "DisplayFrame(<redacted>)"


def parse_display_packet(raw: bytes) -> DisplayFrame:
    """Parse and strictly validate a 01 02 DISPLAY packet."""
    _require(
        type(raw) is bytes
        and MIN_DISPLAY_RECORD_BYTES <= len(raw) <= MAX_DISPLAY_RECORD_BYTES
    )
    _require(raw[0] == PROTOCOL_VERSION and raw[1] == MSG_DISPLAY)
    challenge = raw[2 : 2 + CHALLENGE_BYTES]
    _require(any(challenge))
    content_len = struct.unpack_from(">H", raw, 34)[0]
    _require(
        MIN_DISPLAY_CONTENT_BYTES <= content_len <= MAX_DISPLAY_CONTENT_BYTES
        and len(raw) == 36 + content_len
    )
    content = raw[36:]
    _require(all(0x20 <= byte <= 0x7E for byte in content))
    _require(
        content.startswith(DISPLAY_PREFIX_BYTES)
        and content.endswith(DISPLAY_SUFFIX_BYTES)
    )
    escaped = content[len(DISPLAY_PREFIX_BYTES) : len(content) - len(DISPLAY_SUFFIX_BYTES)]
    label = decode_workspace_label(escaped)
    return DisplayFrame(
        challenge=challenge,
        content=content,
        label=label,
        raw_packet=raw,
    )


def build_ack_packet(display: DisplayFrame) -> bytes:
    """Construct the exact 66-byte 01 03 ACK packet over the full DISPLAY packet."""
    _require(isinstance(display, DisplayFrame))
    digest = hashlib.sha256(display.raw_packet).digest()
    return bytes((PROTOCOL_VERSION, MSG_ACK)) + display.challenge + digest


def parse_final_packet(raw: bytes) -> str:
    """Parse the exact 3-byte 01 04 00 / 01 04 40 final disposition record."""
    _require(type(raw) is bytes and len(raw) == 3)
    if raw == FINAL_COMPLETED:
        return "completed"
    if raw == FINAL_REFUSED:
        return "refused"
    raise DesktopEntryRefused()


def validate_node_selinux_raw(raw: bytes, expected_context: str) -> bytes:
    """Require exact node SELinux xattr with exactly one trailing NUL (<= 256 B)."""
    _require(
        type(raw) is bytes
        and 0 < len(raw) <= MAX_SELINUX_RAW_BYTES
        and raw.endswith(b"\x00")
        and b"\x00" not in raw[:-1]
        and raw[:-1] == expected_context.encode("ascii")
    )
    return raw


def validate_peer_selinux_raw(raw: bytes, expected_context: str) -> bytes:
    """Require peer SO_PEERSEC with at most one trailing NUL (<= 256 B), preserving raw."""
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_SELINUX_RAW_BYTES)
    trimmed = raw[:-1] if raw.endswith(b"\x00") else raw
    _require(b"\x00" not in trimmed and trimmed == expected_context.encode("ascii"))
    return raw


def parse_fdinfo_mnt_id(raw: bytes) -> int:
    """Extract the unique mnt_id integer from /proc/self/fdinfo/<fd>."""
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_FDINFO_BYTES and raw.isascii())
    found: int | None = None
    for line in raw.decode("ascii").splitlines():
        if line.startswith("mnt_id:\t"):
            _require(found is None)
            value = line[len("mnt_id:\t") :]
            _require(value.isdigit())
            found = int(value)
    _require(found is not None)
    return found  # type: ignore[return-value]


def verify_pidfd_fdinfo(raw: bytes, expected_pid: int) -> None:
    """Verify non-thread, same-namespace PID identity from /proc/self/fdinfo/<pidfd>."""
    _require(
        type(raw) is bytes
        and 0 < len(raw) <= MAX_FDINFO_BYTES
        and raw.isascii()
        and type(expected_pid) is int
        and expected_pid > 0
    )
    flags_val: int | None = None
    pid_val: str | None = None
    nspid_val: str | None = None
    for line in raw.decode("ascii").splitlines():
        if line.startswith("flags:\t"):
            _require(flags_val is None)
            octal = line[len("flags:\t") :]
            _require(bool(octal) and all(ch in "01234567" for ch in octal))
            flags_val = int(octal, 8)
        elif line.startswith("Pid:\t"):
            _require(pid_val is None)
            pid_val = line[len("Pid:\t") :]
        elif line.startswith("NSpid:\t"):
            _require(nspid_val is None)
            nspid_val = line[len("NSpid:\t") :]
    expected = str(expected_pid)
    _require(
        flags_val is not None
        and (flags_val & PIDFD_THREAD) == 0
        and pid_val == expected
        and nspid_val == expected
    )


class _MonotonicClock:
    """Non-regressing CLOCK_BOOTTIME reader with strict < cutoff semantics."""

    def __init__(self, now_fn: Callable[[], int]) -> None:
        self._now_fn = now_fn
        self._last_ns: int | None = None

    def now_ns(self) -> int:
        sample = self._now_fn()
        _require(type(sample) is int and sample >= 0)
        if self._last_ns is not None:
            _require(sample >= self._last_ns)
        self._last_ns = sample
        return sample

    def require_before(self, deadline_ns: int) -> int:
        _require(type(deadline_ns) is int and deadline_ns > 0)
        now = self.now_ns()
        _require(now < deadline_ns)
        return now

    def poll_timeout_ms(self, deadline_ns: int) -> int:
        now = self.require_before(deadline_ns)
        remaining_ms = (deadline_ns - now + 999_999) // 1_000_000
        return min(POLL_SLICE_MS, remaining_ms)


class _SignalGuard:
    """Catching SIGTTIN/SIGTTOU/interruption guard that raises rather than retrying."""

    def __init__(self, os_port: _LinuxOS) -> None:
        self._os = os_port
        self._first_signal: int | None = None
        self._previous: dict[int, object] = {}
        self._installed = False
        self._teardown = False
        self._handler = self._on_signal

    @property
    def first_signal(self) -> int | None:
        return self._first_signal

    def enter_teardown(self) -> None:
        self._teardown = True

    def record_interruption(self, exc: BaseException) -> None:
        if self._first_signal is None and isinstance(exc, KeyboardInterrupt):
            self._first_signal = signal.SIGINT

    def _on_signal(self, signum: int, _frame: object) -> None:
        if self._first_signal is None:
            self._first_signal = signum
        if not self._teardown:
            raise DesktopEntryInterrupted(self._first_signal)

    def _check_job_control_unblocked_and_not_ignored(self, *, installed: bool) -> None:
        blocked = self._os.get_blocked_signals()
        for sig in JOB_CONTROL_SIGNALS:
            _require(sig not in blocked)
        if installed:
            for sig in JOB_CONTROL_SIGNALS:
                _require(self._os.getsignal(sig) is self._handler)
        else:
            for sig in JOB_CONTROL_SIGNALS:
                _require(self._os.getsignal(sig) != signal.SIG_IGN)

    def install(self) -> None:
        self._check_job_control_unblocked_and_not_ignored(installed=False)
        try:
            for sig in CATCH_SIGNALS:
                prior = self._os.getsignal(sig)
                _require(prior is not None)
                self._previous[sig] = prior
                self._os.setsignal(sig, self._handler)
            self._installed = True
            self._check_job_control_unblocked_and_not_ignored(installed=True)
        except BaseException as exc:
            self.record_interruption(exc)
            if isinstance(exc, (Exception, KeyboardInterrupt)):
                self.restore()
            else:
                with suppress(BaseException):
                    self.restore()
            raise

    def check(self) -> None:
        if self._first_signal is not None:
            raise DesktopEntryInterrupted(self._first_signal)
        if self._installed:
            self._check_job_control_unblocked_and_not_ignored(installed=True)

    def _restore_remaining(self, previous: list[tuple[int, object]]) -> None:
        while previous:
            sig, prev = previous.pop()
            try:
                self._os.setsignal(sig, prev)
            except KeyboardInterrupt:
                if self._first_signal is None:
                    self._first_signal = signal.SIGINT
            except Exception:
                pass
            except BaseException:
                with suppress(BaseException):
                    self._restore_remaining(previous)
                raise

    def restore(self) -> None:
        self._installed = False
        if not self._previous:
            return
        previous = list(self._previous.items())
        self._previous.clear()
        prev_teardown = self._teardown
        self._teardown = True
        try:
            self._restore_remaining(previous)
        finally:
            self._teardown = prev_teardown


@dataclass(frozen=True, slots=True, repr=False)
class _DirPin:
    dev: int
    ino: int
    mode: int
    uid: int
    gid: int

    def __repr__(self) -> str:
        return "_DirPin(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _StatPin:
    dev: int
    ino: int
    mode: int
    uid: int
    gid: int
    nlink: int
    rdev: int
    size: int

    def __repr__(self) -> str:
        return "_StatPin(<redacted>)"


def _dir_pin_from_stat(st: os.stat_result) -> _DirPin:
    return _DirPin(
        dev=st.st_dev,
        ino=st.st_ino,
        mode=st.st_mode,
        uid=st.st_uid,
        gid=st.st_gid,
    )


def _pin_from_stat(st: os.stat_result) -> _StatPin:
    return _StatPin(
        dev=st.st_dev,
        ino=st.st_ino,
        mode=st.st_mode,
        uid=st.st_uid,
        gid=st.st_gid,
        nlink=st.st_nlink,
        rdev=st.st_rdev,
        size=st.st_size,
    )


def _identity_pin(st: os.stat_result) -> _DirPin | _StatPin:
    return _dir_pin_from_stat(st) if stat.S_ISDIR(st.st_mode) else _pin_from_stat(st)


def _node_pin(st: os.stat_result) -> tuple[int, int, int]:
    return (st.st_dev, st.st_ino, st.st_rdev)


class _LinuxOS:
    """Thin bounded Linux syscall adapter for unprivileged host execution."""

    def __init__(self) -> None:
        self._libc: ctypes.CDLL | None = None
        self._on_interrupt: Callable[[BaseException], None] | None = None

    def _load_libc(self) -> ctypes.CDLL:
        if self._libc is None:
            _require(sys.platform == "linux")
            try:
                libc = ctypes.CDLL("libc.so.6", use_errno=True)
                libc.close_range.argtypes = (ctypes.c_uint, ctypes.c_uint, ctypes.c_uint)
                libc.close_range.restype = ctypes.c_int
                libc.fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
                libc.fstatfs.restype = ctypes.c_int
                libc.getxattr.argtypes = (
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_void_p,
                    ctypes.c_size_t,
                )
                libc.getxattr.restype = ctypes.c_ssize_t
            except (OSError, AttributeError):
                raise DesktopEntryRefused() from None
            self._libc = libc
        return self._libc

    def close_unrelated_fds(self) -> None:
        libc = self._load_libc()
        ctypes.set_errno(0)
        rc = libc.close_range(3, UINT_MAX, CLOSE_RANGE_UNSHARE)
        _require(rc == 0)

    def active_thread_count(self) -> int:
        return threading.active_count()

    def boottime_ns(self) -> int:
        try:
            return time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        except OSError:
            raise DesktopEntryRefused() from None

    def get_blocked_signals(self) -> set[int]:
        try:
            return set(signal.pthread_sigmask(signal.SIG_BLOCK, ()))
        except OSError:
            raise DesktopEntryRefused() from None

    def getsignal(self, sig: int) -> object:
        try:
            return signal.getsignal(sig)
        except (OSError, ValueError):
            raise DesktopEntryRefused() from None

    def setsignal(self, sig: int, handler: object) -> object:
        try:
            return signal.signal(sig, handler)  # type: ignore[arg-type]
        except (OSError, ValueError):
            raise DesktopEntryRefused() from None

    def open_path(self, name: str, flags: int, *, dir_fd: int | None = None) -> int:
        try:
            if dir_fd is None:
                return os.open(name, flags)
            return os.open(name, flags, dir_fd=dir_fd)
        except OSError:
            raise DesktopEntryRefused() from None

    def fstat(self, fd: int) -> os.stat_result:
        try:
            return os.fstat(fd)
        except OSError:
            raise DesktopEntryRefused() from None

    def fstatfs_type(self, fd: int) -> int:
        libc = self._load_libc()
        buf = ctypes.create_string_buffer(_STATFS_BUF_SIZE)
        ctypes.set_errno(0)
        rc = libc.fstatfs(fd, buf)
        _require(rc == 0)
        return _STATFS_TYPE_STRUCT.unpack_from(buf.raw, 0)[0]

    def getxattr_bounded(
        self, path: bytes, attr: bytes, max_bytes: int
    ) -> tuple[bytes | None, int]:
        libc = self._load_libc()
        buf = ctypes.create_string_buffer(max_bytes)
        ctypes.set_errno(0)
        size = libc.getxattr(path, attr, buf, max_bytes)
        if size < 0:
            return None, ctypes.get_errno()
        return buf.raw[:size], 0

    def read_bounded(self, fd: int, max_bytes: int) -> bytes:
        chunks = bytearray()
        limit = max_bytes + 1
        while len(chunks) < limit:
            try:
                part = os.read(fd, limit - len(chunks))
            except OSError:
                raise DesktopEntryRefused() from None
            if not part:
                break
            chunks.extend(part)
        _require(len(chunks) <= max_bytes)
        return bytes(chunks)

    def ioctl_uint(self, fd: int, request: int) -> int:
        buf = bytearray(4)
        try:
            fcntl.ioctl(fd, request, buf, True)
        except OSError:
            raise DesktopEntryRefused() from None
        return _UINT_STRUCT.unpack(buf)[0]

    def tcgetpgrp(self, fd: int) -> int:
        try:
            return os.tcgetpgrp(fd)
        except OSError:
            raise DesktopEntryRefused() from None

    def getsid(self) -> int:
        try:
            return os.getsid(0)
        except OSError:
            raise DesktopEntryRefused() from None

    def getpgrp(self) -> int:
        return os.getpgrp()

    def tcflush_input(self, fd: int) -> None:
        try:
            termios.tcflush(fd, termios.TCIFLUSH)
        except (OSError, termios.error):
            raise DesktopEntryRefused() from None

    def write_fd(self, fd: int, data: memoryview | bytes) -> int:
        try:
            return os.write(fd, data)
        except BlockingIOError:
            return -1
        except OSError:
            raise DesktopEntryRefused() from None

    def poll_fd(self, fd: int, events: int, timeout_ms: int) -> int:
        poller = select.poll()
        try:
            poller.register(fd, events)
            ready = poller.poll(timeout_ms)
        except (OSError, ValueError, OverflowError):
            raise DesktopEntryRefused() from None
        if not ready:
            return 0
        return ready[0][1]

    def close_fd(self, fd: int) -> bool:
        try:
            os.close(fd)
            return True
        except OSError:
            return False

    def create_seqpacket(self) -> socket.socket:
        try:
            return socket.socket(
                socket.AF_UNIX,
                socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC,
            )
        except OSError:
            raise DesktopEntryRefused() from None

    def connect_nonblocking(self, sock: socket.socket, address: str) -> bool:
        """Return True if connected synchronously, False only on EINPROGRESS."""
        try:
            sock.connect(address)
            return True
        except BlockingIOError as exc:
            _require(exc.errno == errno.EINPROGRESS)
            return False
        except OSError:
            raise DesktopEntryRefused() from None

    def socket_error(self, sock: socket.socket) -> int:
        try:
            return sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        except OSError:
            raise DesktopEntryRefused() from None

    def peer_cred(self, sock: socket.socket) -> tuple[int, int, int]:
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED_STRUCT.size)
            return _CRED_STRUCT.unpack(raw)
        except (OSError, struct.error):
            raise DesktopEntryRefused() from None

    def peer_sec(self, sock: socket.socket, max_bytes: int) -> bytes:
        try:
            return sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERSEC, max_bytes)
        except OSError:
            raise DesktopEntryRefused() from None

    def peer_pidfd(self, sock: socket.socket) -> int:
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD, _INT_STRUCT.size)
            (pidfd,) = _INT_STRUCT.unpack(raw)
        except (OSError, struct.error):
            raise DesktopEntryRefused() from None
        _require(pidfd >= 0)
        try:
            os.set_inheritable(pidfd, False)
        except OSError:
            _dispose_fds(self, (pidfd,))
            raise DesktopEntryRefused() from None
        except BaseException as exc:
            _dispose_fds_on_error(self, (pidfd,), exc)
            raise
        return pidfd

    def send_seqpacket(self, sock: socket.socket, data: bytes) -> int:
        flags = socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL | socket.MSG_EOR
        try:
            return sock.send(data, flags)
        except BlockingIOError:
            return -1
        except OSError:
            raise DesktopEntryRefused() from None

    def recv_seqpacket(
        self, sock: socket.socket, max_bytes: int
    ) -> tuple[bytes, bool, int] | None:
        """Receive one record, disposing any unexpected received FDs immediately."""
        flags = socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC
        try:
            data, ancdata, msg_flags, _ = sock.recvmsg(max_bytes + 1, _CMSG_BUF_SIZE, flags)
        except BlockingIOError:
            return None
        except OSError:
            raise DesktopEntryRefused() from None
        had_ancillary = bool(ancdata)
        received_fds: list[int] = []
        for level, ctype, cdata in ancdata:
            if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
                count = len(cdata) // _INT_STRUCT.size
                for (fd,) in _INT_STRUCT.iter_unpack(cdata[: count * _INT_STRUCT.size]):
                    received_fds.append(fd)
        if received_fds:
            _dispose_received_fds(self, received_fds)
        return data, had_ancillary, msg_flags

    def close_socket(self, sock: socket.socket) -> bool:
        try:
            sock.close()
            return sock.fileno() == -1
        except OSError:
            return False


def _record_port_interruption(os_port: _LinuxOS, exc: BaseException) -> None:
    hook = getattr(os_port, "_on_interrupt", None)
    if hook is not None:
        hook(exc)


def _dispose_fds(
    os_port: _LinuxOS,
    fds: list[int] | tuple[int, ...],
) -> bool:
    """Close each descriptor once without aborting remaining disposals on interruption."""
    ok = True
    for idx, fd in enumerate(fds):
        try:
            ok = os_port.close_fd(fd) and ok
        except (Exception, KeyboardInterrupt) as exc:
            ok = False
            _record_port_interruption(os_port, exc)
        except BaseException as exc:
            _record_port_interruption(os_port, exc)
            with suppress(BaseException):
                _dispose_fds(os_port, fds[idx + 1 :])
            raise
    return ok


def _dispose_fds_on_error(
    os_port: _LinuxOS,
    fds: list[int] | tuple[int, ...],
    primary: BaseException,
) -> None:
    """Dispose FDs during rollback, preserving fatal primaries while propagating new fatals."""
    _record_port_interruption(os_port, primary)
    if isinstance(primary, (Exception, KeyboardInterrupt)):
        _dispose_fds(os_port, fds)
        return
    with suppress(BaseException):
        _dispose_fds(os_port, fds)


def _dispose_received_fds(os_port: _LinuxOS, fds: list[int]) -> None:
    """Close each unexpected received FD once and re-raise the first failure."""
    for idx, fd in enumerate(fds):
        try:
            os_port.close_fd(fd)
        except BaseException as exc:
            _dispose_fds_on_error(os_port, fds[idx + 1 :], exc)
            raise


class _ProcAnchor:
    """Anchored /proc handle for O_PATH xattr and fdinfo verification."""

    def __init__(
        self, os_port: _LinuxOS, proc_fd: int, pin: _DirPin, mnt_id: int
    ) -> None:
        self._os = os_port
        self._fd: int | None = proc_fd
        self._pin = pin
        self._mnt_id = mnt_id

    @staticmethod
    def _read_fdinfo_from(os_port: _LinuxOS, proc_fd: int, target_fd: int) -> bytes:
        info_fd = os_port.open_path(
            f"self/fdinfo/{target_fd}",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=proc_fd,
        )
        try:
            _require(os_port.fstatfs_type(info_fd) == PROC_SUPER_MAGIC)
            raw = os_port.read_bounded(info_fd, MAX_FDINFO_BYTES)
        except BaseException as exc:
            _dispose_fds_on_error(os_port, (info_fd,), exc)
            raise
        _dispose_fds(os_port, (info_fd,))
        return raw

    @classmethod
    def open(cls, os_port: _LinuxOS) -> _ProcAnchor:
        fd = os_port.open_path(
            "/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        try:
            st = os_port.fstat(fd)
            _require(
                stat.S_ISDIR(st.st_mode)
                and stat.S_IMODE(st.st_mode) == 0o555
                and st.st_uid == 0
                and st.st_gid == 0
                and os_port.fstatfs_type(fd) == PROC_SUPER_MAGIC
            )
            mnt_id = parse_fdinfo_mnt_id(cls._read_fdinfo_from(os_port, fd, fd))
            return cls(os_port, fd, _dir_pin_from_stat(st), mnt_id)
        except BaseException as exc:
            _dispose_fds_on_error(os_port, (fd,), exc)
            raise

    def verify(self) -> None:
        proc_fd = self._fd
        _require(proc_fd is not None)
        st = self._os.fstat(proc_fd)
        _require(
            _dir_pin_from_stat(st) == self._pin
            and self._os.fstatfs_type(proc_fd) == PROC_SUPER_MAGIC
        )
        reopen = self._os.open_path(
            "/proc", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        try:
            _require(
                _dir_pin_from_stat(self._os.fstat(reopen)) == self._pin
                and self._os.fstatfs_type(reopen) == PROC_SUPER_MAGIC
                and parse_fdinfo_mnt_id(
                    self._read_fdinfo_from(self._os, proc_fd, reopen)
                )
                == self._mnt_id
            )
        except BaseException as exc:
            _dispose_fds_on_error(self._os, (reopen,), exc)
            raise
        _dispose_fds(self._os, (reopen,))

    def read_fdinfo(self, target_fd: int) -> bytes:
        self.verify()
        proc_fd = self._fd
        _require(proc_fd is not None)
        raw = self._read_fdinfo_from(self._os, proc_fd, target_fd)
        self.verify()
        return raw

    def mnt_id(self, target_fd: int) -> int:
        return parse_fdinfo_mnt_id(self.read_fdinfo(target_fd))

    def require_no_posix_acl(self, target_fd: int) -> None:
        self.verify()
        before = _identity_pin(self._os.fstat(target_fd))
        path = f"/proc/self/fd/{target_fd}".encode("ascii")
        for attr in (b"system.posix_acl_access", b"system.posix_acl_default"):
            val, err = self._os.getxattr_bounded(path, attr, 1)
            _require(val is None and err == errno.ENODATA)
        after = _identity_pin(self._os.fstat(target_fd))
        _require(before == after)
        self.verify()

    def read_node_selinux(self, target_fd: int, expected_context: str) -> bytes:
        self.verify()
        before = _pin_from_stat(self._os.fstat(target_fd))
        path = f"/proc/self/fd/{target_fd}".encode("ascii")
        val, err = self._os.getxattr_bounded(
            path, b"security.selinux", MAX_SELINUX_RAW_BYTES
        )
        _require(val is not None and err == 0)
        pinned = validate_node_selinux_raw(val, expected_context)
        after = _pin_from_stat(self._os.fstat(target_fd))
        _require(before == after)
        self.verify()
        return pinned

    def close(self) -> bool:
        fd = self._fd
        self._fd = None
        if fd is None:
            return True
        return self._os.close_fd(fd)


def read_anchored_static_anchor(
    os_port: _LinuxOS, proc: _ProcAnchor
) -> StaticInteractionAnchor:
    """Open and verify /usr/libexec/oc-sandbox/desktop/interaction-v1.json through EOF."""
    dir_fds: list[int] = []
    file_fd: int | None = None
    try:
        root_fd = os_port.open_path(
            "/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        )
        dir_fds.append(root_fd)
        _verify_release_dir(os_port, proc, root_fd)
        parent = root_fd
        for component in ("usr", "libexec", "oc-sandbox", "desktop"):
            next_fd = os_port.open_path(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent,
            )
            dir_fds.append(next_fd)
            _verify_release_dir(os_port, proc, next_fd)
            parent = next_fd
        desktop_st = os_port.fstat(parent)
        desktop_mnt = proc.mnt_id(parent)

        file_fd = os_port.open_path(
            "interaction-v1.json",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
            dir_fd=parent,
        )
        before = _verify_anchor_file(os_port, proc, file_fd, desktop_st.st_dev, desktop_mnt)
        raw = os_port.read_bounded(file_fd, STATIC_ANCHOR_MAX_BYTES)
        after = _verify_anchor_file(os_port, proc, file_fd, desktop_st.st_dev, desktop_mnt)
        _require(before == after and len(raw) == before.size)

        # Re-open path leaf to confirm no directory entry swap during read.
        recheck_fd = os_port.open_path(
            "interaction-v1.json",
            os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent,
        )
        try:
            _require(_pin_from_stat(os_port.fstat(recheck_fd)) == before)
            _require(proc.mnt_id(recheck_fd) == desktop_mnt)
        except BaseException as exc:
            _dispose_fds_on_error(os_port, (recheck_fd,), exc)
            raise
        _dispose_fds(os_port, (recheck_fd,))

        anchor = parse_static_anchor(raw)
    except BaseException as exc:
        to_close = [file_fd] if file_fd is not None else []
        to_close.extend(reversed(dir_fds))
        _dispose_fds_on_error(os_port, to_close, exc)
        raise
    _dispose_fds(os_port, [file_fd, *reversed(dir_fds)])
    return anchor


def _verify_release_dir(os_port: _LinuxOS, proc: _ProcAnchor, fd: int) -> None:
    st = os_port.fstat(fd)
    mode = stat.S_IMODE(st.st_mode)
    _require(
        stat.S_ISDIR(st.st_mode)
        and st.st_uid == 0
        and st.st_gid == 0
        and mode in (0o755, 0o555)
        and os_port.fstatfs_type(fd) in KNOWN_RELEASE_MAGICS
    )
    proc.require_no_posix_acl(fd)


def _verify_anchor_file(
    os_port: _LinuxOS,
    proc: _ProcAnchor,
    fd: int,
    expected_dev: int,
    expected_mnt: int,
) -> _StatPin:
    st = os_port.fstat(fd)
    _require(
        stat.S_ISREG(st.st_mode)
        and stat.S_IMODE(st.st_mode) == 0o444
        and st.st_uid == 0
        and st.st_gid == 0
        and st.st_nlink == 1
        and st.st_dev == expected_dev
        and proc.mnt_id(fd) == expected_mnt
        and os_port.fstatfs_type(fd) in KNOWN_RELEASE_MAGICS
    )
    proc.require_no_posix_acl(fd)
    return _pin_from_stat(st)


class _TerminalSession:
    """Retained foreground terminal custodian using a fresh nonblocking /dev/tty OFD."""

    def __init__(
        self,
        os_port: _LinuxOS,
        proc: _ProcAnchor,
        clock: _MonotonicClock,
        signals: _SignalGuard,
        dev_fd: int,
        tty_fd: int,
        stdio_pins: tuple[tuple[int, int, int], tuple[int, int, int], tuple[int, int, int]],
        tty_pin: tuple[int, int, int],
        tty_dev: int,
        dev_mnt_id: int,
        dev_st_dev: int,
    ) -> None:
        self._os = os_port
        self._proc = proc
        self._clock = clock
        self._signals = signals
        self._dev_fd: int | None = dev_fd
        self._tty_fd: int | None = tty_fd
        self._stdio_pins = stdio_pins
        self._tty_pin = tty_pin
        self._tty_dev = tty_dev
        self._dev_mnt_id = dev_mnt_id
        self._dev_st_dev = dev_st_dev

    @classmethod
    def open(
        cls,
        os_port: _LinuxOS,
        proc: _ProcAnchor,
        clock: _MonotonicClock,
        signals: _SignalGuard,
    ) -> _TerminalSession:
        signals.check()
        sid = os_port.getsid()
        pgrp = os_port.getpgrp()
        _require(sid > 0 and pgrp > 0)

        stdio_pins: list[tuple[int, int, int]] = []
        tty_dev: int | None = None
        for fd in (0, 1, 2):
            st = os_port.fstat(fd)
            _require(stat.S_ISCHR(st.st_mode) and st.st_rdev != PTMX_RDEV)
            dev_num = os_port.ioctl_uint(fd, TIOCGDEV)
            _require(dev_num > 0 and st.st_rdev in (dev_num, TTY_ALIAS_RDEV))
            _require(os_port.ioctl_uint(fd, TIOCGSID) == sid)
            _require(os_port.tcgetpgrp(fd) == pgrp)
            pin = _node_pin(st)
            if tty_dev is None:
                tty_dev = dev_num
            else:
                _require(dev_num == tty_dev)
            stdio_pins.append(pin)

        _require(tty_dev is not None)
        dev_fd: int | None = None
        tty_fd: int | None = None
        try:
            dev_fd = os_port.open_path(
                "/dev", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
            dev_st = os_port.fstat(dev_fd)
            _require(
                stat.S_ISDIR(dev_st.st_mode)
                and stat.S_IMODE(dev_st.st_mode) == 0o755
                and dev_st.st_uid == 0
                and dev_st.st_gid == 0
                and os_port.fstatfs_type(dev_fd) == TMPFS_MAGIC
            )
            proc.require_no_posix_acl(dev_fd)
            dev_mnt_id = proc.mnt_id(dev_fd)

            tty_fd = os_port.open_path(
                "tty",
                os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=dev_fd,
            )
            tty_st = os_port.fstat(tty_fd)
            _require(
                stat.S_ISCHR(tty_st.st_mode)
                and tty_st.st_rdev == TTY_ALIAS_RDEV
                and tty_st.st_dev == dev_st.st_dev
                and proc.mnt_id(tty_fd) == dev_mnt_id
                and os_port.ioctl_uint(tty_fd, TIOCGDEV) == tty_dev
                and os_port.ioctl_uint(tty_fd, TIOCGSID) == sid
                and os_port.tcgetpgrp(tty_fd) == pgrp
            )
            return cls(
                os_port=os_port,
                proc=proc,
                clock=clock,
                signals=signals,
                dev_fd=dev_fd,
                tty_fd=tty_fd,
                stdio_pins=(stdio_pins[0], stdio_pins[1], stdio_pins[2]),
                tty_pin=_node_pin(tty_st),
                tty_dev=tty_dev,
                dev_mnt_id=dev_mnt_id,
                dev_st_dev=dev_st.st_dev,
            )
        except BaseException as exc:
            signals.record_interruption(exc)
            to_close = [fd for fd in (tty_fd, dev_fd) if fd is not None]
            _dispose_fds_on_error(os_port, to_close, exc)
            raise

    def verify_foreground(self) -> None:
        self._signals.check()
        _require(self._tty_fd is not None and self._dev_fd is not None)
        sid = self._os.getsid()
        pgrp = self._os.getpgrp()
        _require(sid > 0 and pgrp > 0)
        for fd, expected_pin in zip((0, 1, 2), self._stdio_pins, strict=True):
            st = self._os.fstat(fd)
            _require(
                stat.S_ISCHR(st.st_mode)
                and _node_pin(st) == expected_pin
                and self._os.ioctl_uint(fd, TIOCGDEV) == self._tty_dev
                and self._os.ioctl_uint(fd, TIOCGSID) == sid
                and self._os.tcgetpgrp(fd) == pgrp
            )
        tty_st = self._os.fstat(self._tty_fd)
        _require(
            stat.S_ISCHR(tty_st.st_mode)
            and _node_pin(tty_st) == self._tty_pin
            and tty_st.st_dev == self._dev_st_dev
            and self._proc.mnt_id(self._tty_fd) == self._dev_mnt_id
            and self._os.ioctl_uint(self._tty_fd, TIOCGDEV) == self._tty_dev
            and self._os.ioctl_uint(self._tty_fd, TIOCGSID) == sid
            and self._os.tcgetpgrp(self._tty_fd) == pgrp
        )

    def render_display(
        self,
        content: bytes,
        *,
        deadline_ns: int,
        check_channel: Callable[[], None],
    ) -> None:
        check_channel()
        self.verify_foreground()
        self._clock.require_before(deadline_ns)
        tty_fd = self._tty_fd
        _require(tty_fd is not None)

        self._os.tcflush_input(tty_fd)
        check_channel()
        self.verify_foreground()
        self._clock.require_before(deadline_ns)

        payload = content + b"\n"
        view = memoryview(payload)
        written = 0
        total = len(payload)
        while written < total:
            check_channel()
            self.verify_foreground()
            timeout_ms = self._clock.poll_timeout_ms(deadline_ns)
            ready = self._os.poll_fd(tty_fd, select.POLLOUT, timeout_ms)
            check_channel()
            self.verify_foreground()
            self._clock.require_before(deadline_ns)
            if ready == 0:
                continue
            _require(
                (ready & (select.POLLERR | select.POLLHUP | select.POLLNVAL)) == 0
                and (ready & select.POLLOUT) != 0
            )
            step = self._os.write_fd(tty_fd, view[written:])
            check_channel()
            self.verify_foreground()
            self._clock.require_before(deadline_ns)
            if step == -1:
                continue
            _require(0 < step <= total - written)
            written += step

        self._os.tcflush_input(tty_fd)
        check_channel()
        self.verify_foreground()
        self._clock.require_before(deadline_ns)

    def close(self) -> bool:
        to_close: list[int] = []
        if self._tty_fd is not None:
            to_close.append(self._tty_fd)
            self._tty_fd = None
        if self._dev_fd is not None:
            to_close.append(self._dev_fd)
            self._dev_fd = None
        if not to_close:
            return True
        return _dispose_fds(self._os, to_close)


@dataclass(frozen=True, slots=True, repr=False)
class _PathPins:
    root_pin: _DirPin
    run_pin: _DirPin
    dir_pin: _DirPin
    sock_pin: _StatPin
    root_mnt_id: int
    run_mnt_id: int
    sock_mnt_id: int
    sock_selinux_raw: bytes

    def __repr__(self) -> str:
        return "_PathPins(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _PeerPin:
    pid: int
    uid: int
    gid: int
    sec_raw: bytes

    def __repr__(self) -> str:
        return "_PeerPin(<redacted>)"


class _ChannelPhase(Enum):
    CONNECTED = auto()
    START_SENT = auto()
    BOOTSTRAPPED = auto()
    COMPLETED = auto()
    REFUSED = auto()
    CLOSED = auto()


class _SocketCheck(Enum):
    QUIESCENT = auto()
    POST_SEND = auto()
    RECEIVING = auto()


def _verify_host_dir(
    os_port: _LinuxOS,
    proc: _ProcAnchor,
    fd: int,
    *,
    require_tmpfs: bool,
    expected_dev: int | None = None,
    expected_mnt: int | None = None,
) -> tuple[_DirPin, int]:
    st = os_port.fstat(fd)
    _require(
        stat.S_ISDIR(st.st_mode)
        and stat.S_IMODE(st.st_mode) == 0o755
        and st.st_uid == 0
        and st.st_gid == 0
    )
    if require_tmpfs:
        _require(os_port.fstatfs_type(fd) == TMPFS_MAGIC)
    proc.require_no_posix_acl(fd)
    mnt_id = proc.mnt_id(fd)
    if expected_dev is not None:
        _require(st.st_dev == expected_dev)
    if expected_mnt is not None:
        _require(mnt_id == expected_mnt)
    return _dir_pin_from_stat(st), mnt_id


def _resolve_socket_chain(
    os_port: _LinuxOS,
    proc: _ProcAnchor,
    anchor: StaticInteractionAnchor,
) -> tuple[tuple[int, int, int, int], _PathPins]:
    fds: list[int] = []
    try:
        root_fd = os_port.open_path(
            "/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC
        )
        fds.append(root_fd)
        root_pin, root_mnt_id = _verify_host_dir(os_port, proc, root_fd, require_tmpfs=False)

        run_fd = os_port.open_path(
            "run", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd
        )
        fds.append(run_fd)
        run_pin, run_mnt_id = _verify_host_dir(os_port, proc, run_fd, require_tmpfs=True)

        dir_fd = os_port.open_path(
            "oc-sandbox",
            os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=run_fd,
        )
        fds.append(dir_fd)
        dir_pin, _ = _verify_host_dir(
            os_port,
            proc,
            dir_fd,
            require_tmpfs=True,
            expected_dev=run_pin.dev,
            expected_mnt=run_mnt_id,
        )

        sock_fd = os_port.open_path(
            SOCKET_LEAF, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd
        )
        fds.append(sock_fd)
        sock_st = os_port.fstat(sock_fd)
        _require(
            stat.S_ISSOCK(sock_st.st_mode)
            and stat.S_IMODE(sock_st.st_mode) == 0o620
            and sock_st.st_uid == 0
            and sock_st.st_gid == anchor.interaction_gid
            and sock_st.st_nlink == 1
            and sock_st.st_dev == run_pin.dev
            and os_port.fstatfs_type(sock_fd) == TMPFS_MAGIC
        )
        proc.require_no_posix_acl(sock_fd)
        sock_mnt_id = proc.mnt_id(sock_fd)
        _require(sock_mnt_id == run_mnt_id)
        sock_selinux = proc.read_node_selinux(sock_fd, anchor.node_context)
        pins = _PathPins(
            root_pin=root_pin,
            run_pin=run_pin,
            dir_pin=dir_pin,
            sock_pin=_pin_from_stat(sock_st),
            root_mnt_id=root_mnt_id,
            run_mnt_id=run_mnt_id,
            sock_mnt_id=sock_mnt_id,
            sock_selinux_raw=sock_selinux,
        )
        return (root_fd, run_fd, dir_fd, sock_fd), pins
    except BaseException as exc:
        _dispose_fds_on_error(os_port, list(reversed(fds)), exc)
        raise


def _close_partial_socket(os_port: _LinuxOS, sock: socket.socket) -> None:
    try:
        os_port.close_socket(sock)
    except (Exception, KeyboardInterrupt) as exc:
        _record_port_interruption(os_port, exc)


def _dispose_partial_connect_suppressed(
    os_port: _LinuxOS,
    remaining_path: list[int],
    sock: socket.socket | None,
    pidfd: int | None,
) -> None:
    if pidfd is not None:
        with suppress(BaseException):
            _dispose_fds(os_port, (pidfd,))
    if sock is not None:
        with suppress(BaseException):
            _close_partial_socket(os_port, sock)
    with suppress(BaseException):
        _dispose_fds(os_port, remaining_path)


def _dispose_partial_connect(
    os_port: _LinuxOS,
    path_fds: tuple[int, int, int, int],
    sock: socket.socket | None,
    pidfd: int | None,
    channel: DesktopChannel | None,
    *,
    suppress_fatal: bool,
) -> None:
    if channel is not None:
        if suppress_fatal:
            with suppress(BaseException):
                channel.close()
        else:
            channel.close()
        return
    remaining_path = list(reversed(path_fds))
    if suppress_fatal:
        _dispose_partial_connect_suppressed(os_port, remaining_path, sock, pidfd)
        return
    if pidfd is not None:
        try:
            _dispose_fds(os_port, (pidfd,))
        except BaseException:
            _dispose_partial_connect_suppressed(os_port, remaining_path, sock, None)
            raise
    if sock is not None:
        try:
            _close_partial_socket(os_port, sock)
        except BaseException:
            with suppress(BaseException):
                _dispose_fds(os_port, remaining_path)
            raise
    _dispose_fds(os_port, remaining_path)


class DesktopChannel:
    """Single retained AF_UNIX SOCK_SEQPACKET connection with pinned path and peer."""

    def __init__(
        self,
        os_port: _LinuxOS,
        proc: _ProcAnchor,
        clock: _MonotonicClock,
        signals: _SignalGuard,
        anchor: StaticInteractionAnchor,
        path_fds: tuple[int, int, int, int],
        path_pins: _PathPins,
        sock: socket.socket,
        peer_pin: _PeerPin,
        pidfd: int,
    ) -> None:
        self._os = os_port
        self._proc = proc
        self._clock = clock
        self._signals = signals
        self._anchor = anchor
        self._path_fds: tuple[int, int, int, int] | None = path_fds
        self._path_pins = path_pins
        self._sock: socket.socket | None = sock
        self._peer_pin = peer_pin
        self._pidfd: int | None = pidfd
        self._phase = _ChannelPhase.CONNECTED
        self._seen_challenges: set[bytes] = set()

    @property
    def phase(self) -> _ChannelPhase:
        return self._phase

    @property
    def clock(self) -> _MonotonicClock:
        return self._clock

    @property
    def signals(self) -> _SignalGuard:
        return self._signals

    @classmethod
    def connect(
        cls,
        os_port: _LinuxOS,
        proc: _ProcAnchor,
        clock: _MonotonicClock,
        signals: _SignalGuard,
        anchor: StaticInteractionAnchor,
        terminal: _TerminalSession,
        deadline_ns: int,
    ) -> DesktopChannel:
        signals.check()
        terminal.verify_foreground()
        clock.require_before(deadline_ns)

        path_fds, path_pins = _resolve_socket_chain(os_port, proc, anchor)
        sock: socket.socket | None = None
        pidfd: int | None = None
        channel: DesktopChannel | None = None
        try:
            sock = os_port.create_seqpacket()
            signals.check()
            terminal.verify_foreground()
            clock.require_before(deadline_ns)
            connected = os_port.connect_nonblocking(sock, SOCKET_PATH)
            while not connected:
                signals.check()
                terminal.verify_foreground()
                timeout_ms = clock.poll_timeout_ms(deadline_ns)
                ready = os_port.poll_fd(sock.fileno(), select.POLLOUT, timeout_ms)
                signals.check()
                terminal.verify_foreground()
                clock.require_before(deadline_ns)
                if ready == 0:
                    continue
                _require(
                    (ready & (select.POLLERR | select.POLLHUP | select.POLLNVAL)) == 0
                    and (ready & select.POLLOUT) != 0
                )
                _require(os_port.socket_error(sock) == 0)
                connected = True

            signals.check()
            terminal.verify_foreground()
            clock.require_before(deadline_ns)

            pid, uid, gid = os_port.peer_cred(sock)
            _require(pid > 0 and uid == anchor.manager_uid and gid == anchor.manager_gid)
            sec_raw = validate_peer_selinux_raw(
                os_port.peer_sec(sock, MAX_SELINUX_RAW_BYTES),
                anchor.listener_context,
            )
            pidfd = os_port.peer_pidfd(sock)
            _require(os_port.fstatfs_type(pidfd) == PID_FS_MAGIC)
            verify_pidfd_fdinfo(proc.read_fdinfo(pidfd), pid)
            _require(
                os_port.poll_fd(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR, 0) == 0
            )
            peer_pin = _PeerPin(pid=pid, uid=uid, gid=gid, sec_raw=sec_raw)

            channel = cls(
                os_port=os_port,
                proc=proc,
                clock=clock,
                signals=signals,
                anchor=anchor,
                path_fds=path_fds,
                path_pins=path_pins,
                sock=sock,
                peer_pin=peer_pin,
                pidfd=pidfd,
            )
            channel.verify_current()
            terminal.verify_foreground()
            clock.require_before(deadline_ns)
            return channel
        except BaseException as exc:
            signals.record_interruption(exc)
            _dispose_partial_connect(
                os_port,
                path_fds,
                sock,
                pidfd,
                channel,
                suppress_fatal=not isinstance(exc, (Exception, KeyboardInterrupt)),
            )
            raise

    def verify_current(
        self, *, socket_mode: _SocketCheck = _SocketCheck.QUIESCENT
    ) -> None:
        self._signals.check()
        sock = self._sock
        pidfd = self._pidfd
        path_fds = self._path_fds
        _require(
            sock is not None
            and pidfd is not None
            and path_fds is not None
            and self._phase != _ChannelPhase.CLOSED
        )
        # Verify retained local FDs still match their original pins.
        root_fd, run_fd, dir_fd, sock_fd = path_fds
        _require(_dir_pin_from_stat(self._os.fstat(root_fd)) == self._path_pins.root_pin)
        _require(_dir_pin_from_stat(self._os.fstat(run_fd)) == self._path_pins.run_pin)
        _require(_dir_pin_from_stat(self._os.fstat(dir_fd)) == self._path_pins.dir_pin)
        _require(_pin_from_stat(self._os.fstat(sock_fd)) == self._path_pins.sock_pin)
        _require(self._proc.mnt_id(root_fd) == self._path_pins.root_mnt_id)

        # Re-resolve the host path chain and require exact match to the original pin tuple.
        fresh_fds, fresh_pins = _resolve_socket_chain(self._os, self._proc, self._anchor)
        try:
            _require(fresh_pins == self._path_pins)
        except BaseException as exc:
            _dispose_fds_on_error(self._os, list(reversed(fresh_fds)), exc)
            raise
        _dispose_fds(self._os, list(reversed(fresh_fds)))

        # Re-verify original live manager peer identity and preserved raw SELinux bytes.
        pid, uid, gid = self._os.peer_cred(sock)
        _require((pid, uid, gid) == (self._peer_pin.pid, self._peer_pin.uid, self._peer_pin.gid))
        _require(
            self._os.peer_sec(sock, MAX_SELINUX_RAW_BYTES) == self._peer_pin.sec_raw
        )
        _require(self._os.fstatfs_type(pidfd) == PID_FS_MAGIC)
        verify_pidfd_fdinfo(self._proc.read_fdinfo(pidfd), self._peer_pin.pid)
        _require(
            self._os.poll_fd(
                pidfd, select.POLLIN | select.POLLHUP | select.POLLERR, 0
            )
            == 0
        )

        # Verify the retained socket itself is error-free and matches expected phase quiescence.
        _require(self._os.socket_error(sock) == 0)
        if socket_mode == _SocketCheck.QUIESCENT:
            ready = self._os.poll_fd(
                sock.fileno(),
                select.POLLIN | select.POLLHUP | select.POLLERR | select.POLLNVAL,
                0,
            )
            _require(ready == 0)
        elif socket_mode == _SocketCheck.POST_SEND:
            ready = self._os.poll_fd(
                sock.fileno(),
                select.POLLIN | select.POLLHUP | select.POLLERR | select.POLLNVAL,
                0,
            )
            _require((ready & (select.POLLERR | select.POLLNVAL)) == 0)
            _require((ready & select.POLLHUP) == 0 or (ready & select.POLLIN) != 0)
        else:
            ready = self._os.poll_fd(
                sock.fileno(),
                select.POLLERR | select.POLLNVAL,
                0,
            )
            _require((ready & (select.POLLERR | select.POLLNVAL)) == 0)

    def send_record(
        self,
        data: bytes,
        *,
        terminal: _TerminalSession,
        deadline_ns: int,
    ) -> None:
        self.verify_current(socket_mode=_SocketCheck.QUIESCENT)
        terminal.verify_foreground()
        self._clock.require_before(deadline_ns)
        sock = self._sock
        _require(sock is not None)

        while True:
            self.verify_current(socket_mode=_SocketCheck.QUIESCENT)
            terminal.verify_foreground()
            timeout_ms = self._clock.poll_timeout_ms(deadline_ns)
            ready = self._os.poll_fd(sock.fileno(), select.POLLOUT, timeout_ms)
            self.verify_current(socket_mode=_SocketCheck.QUIESCENT)
            terminal.verify_foreground()
            self._clock.require_before(deadline_ns)
            if ready == 0:
                continue
            _require(
                (ready & (select.POLLERR | select.POLLHUP | select.POLLNVAL)) == 0
                and (ready & select.POLLOUT) != 0
            )
            sent = self._os.send_seqpacket(sock, data)
            self.verify_current(
                socket_mode=_SocketCheck.QUIESCENT
                if sent == -1
                else _SocketCheck.POST_SEND
            )
            terminal.verify_foreground()
            self._clock.require_before(deadline_ns)
            if sent == -1:
                continue
            _require(sent == len(data))
            return

    def recv_record(
        self,
        max_bytes: int,
        *,
        terminal: _TerminalSession,
        deadline_ns: int,
    ) -> bytes:
        self.verify_current(socket_mode=_SocketCheck.RECEIVING)
        terminal.verify_foreground()
        self._clock.require_before(deadline_ns)
        sock = self._sock
        _require(sock is not None)

        while True:
            self.verify_current(socket_mode=_SocketCheck.RECEIVING)
            terminal.verify_foreground()
            timeout_ms = self._clock.poll_timeout_ms(deadline_ns)
            ready = self._os.poll_fd(sock.fileno(), select.POLLIN, timeout_ms)
            self.verify_current(socket_mode=_SocketCheck.RECEIVING)
            terminal.verify_foreground()
            self._clock.require_before(deadline_ns)
            if ready == 0:
                continue
            _require((ready & (select.POLLERR | select.POLLNVAL)) == 0)
            if (ready & select.POLLIN) == 0:
                raise DesktopEntryRefused()
            received = self._os.recv_seqpacket(sock, max_bytes)
            self.verify_current(socket_mode=_SocketCheck.RECEIVING)
            terminal.verify_foreground()
            self._clock.require_before(deadline_ns)
            if received is None:
                continue
            data, had_ancillary, msg_flags = received
            _require(
                not had_ancillary
                and (msg_flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)) == 0
                and 0 < len(data) <= max_bytes
            )
            return data

    def has_unexpected_queued_data(self) -> bool:
        sock = self._sock
        _require(sock is not None)
        received = self._os.recv_seqpacket(sock, 1)
        if received is None:
            ready = self._os.poll_fd(sock.fileno(), select.POLLERR | select.POLLNVAL, 0)
            return (ready & (select.POLLERR | select.POLLNVAL)) != 0
        data, had_ancillary, msg_flags = received
        if (
            data == b""
            and not had_ancillary
            and (msg_flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)) == 0
        ):
            ready = self._os.poll_fd(
                sock.fileno(),
                select.POLLHUP | select.POLLERR | select.POLLNVAL,
                0,
            )
            return (
                (ready & select.POLLHUP) == 0
                or (ready & (select.POLLERR | select.POLLNVAL)) != 0
            )
        return True

    def _mark_start_sent(self) -> None:
        _require(self._phase == _ChannelPhase.CONNECTED)
        self._phase = _ChannelPhase.START_SENT

    def _record_challenge(self, challenge: bytes) -> None:
        _require(challenge not in self._seen_challenges)
        self._seen_challenges.add(challenge)

    def _mark_bootstrapped(self) -> None:
        _require(self._phase == _ChannelPhase.START_SENT)
        self._phase = _ChannelPhase.BOOTSTRAPPED

    def _mark_refused(self) -> None:
        self._phase = _ChannelPhase.REFUSED

    def _mark_completed(self) -> None:
        _require(self._phase == _ChannelPhase.BOOTSTRAPPED)
        self._phase = _ChannelPhase.COMPLETED

    def close(self) -> bool:
        self._phase = _ChannelPhase.CLOSED
        ok = True
        to_close: list[int] = []
        if self._pidfd is not None:
            to_close.append(self._pidfd)
            self._pidfd = None
        if self._path_fds is not None:
            fds = self._path_fds
            self._path_fds = None
            to_close.extend(reversed(fds))
        if self._sock is not None:
            sock = self._sock
            self._sock = None
            try:
                ok = self._os.close_socket(sock) and ok
            except (Exception, KeyboardInterrupt) as exc:
                ok = False
                self._signals.record_interruption(exc)
            except BaseException:
                with suppress(BaseException):
                    _dispose_fds(self._os, to_close)
                raise
        if to_close:
            ok = _dispose_fds(self._os, to_close) and ok
        return ok


def _first_display(
    words: tuple[str, ...],
    channel: DesktopChannel,
    terminal: _TerminalSession,
    deadline_ns: int,
) -> None:
    """Execute START -> DISPLAY -> foreground render -> ACK once on the open connection."""
    _require(type(words) is tuple and len(words) == 0)
    _require(channel.phase == _ChannelPhase.CONNECTED)
    channel.signals.check()
    channel.verify_current()
    terminal.verify_foreground()
    now_ns = channel.clock.require_before(deadline_ns)
    _require(deadline_ns - now_ns <= BOOTSTRAP_BUDGET_NS)

    channel._mark_start_sent()
    channel.send_record(START_RECORD, terminal=terminal, deadline_ns=deadline_ns)

    raw = channel.recv_record(
        MAX_DISPLAY_RECORD_BYTES, terminal=terminal, deadline_ns=deadline_ns
    )
    if raw == FINAL_REFUSED:
        channel._mark_refused()
        raise DesktopEntryRefused()
    display = parse_display_packet(raw)
    channel._record_challenge(display.challenge)

    terminal.render_display(
        display.content,
        deadline_ns=deadline_ns,
        check_channel=channel.verify_current,
    )
    ack = build_ack_packet(display)
    channel.send_record(ack, terminal=terminal, deadline_ns=deadline_ns)
    channel._mark_bootstrapped()
    return None


class DesktopInteractionClient:
    """Outer single-reader / single-closer client owning the desktop association."""

    def __init__(self, channel: DesktopChannel, terminal: _TerminalSession) -> None:
        self._channel = channel
        self._terminal = terminal
        self._closed = False

    def bootstrap(self, words: tuple[str, ...], *, deadline_ns: int) -> None:
        _first_display(words, self._channel, self._terminal, deadline_ns)

    def await_final_disposition(
        self,
        *,
        deadline_ns: int,
        interaction_phases_complete: bool = False,
    ) -> None:
        _require(
            not self._closed
            and self._channel.phase == _ChannelPhase.BOOTSTRAPPED
            and interaction_phases_complete is True
            and type(deadline_ns) is int
            and deadline_ns > 0
        )
        raw = self._channel.recv_record(
            3, terminal=self._terminal, deadline_ns=deadline_ns
        )
        disposition = parse_final_packet(raw)
        if disposition != "completed":
            self._channel._mark_refused()
            raise DesktopEntryRefused()
        _require(not self._channel.has_unexpected_queued_data())
        self._channel.verify_current(socket_mode=_SocketCheck.RECEIVING)
        self._terminal.verify_foreground()
        self._channel.clock.require_before(deadline_ns)
        self._channel._mark_completed()
        self._require_clean_close()

    def _require_clean_close(self) -> None:
        closed_ok = self.close()
        self._channel.signals.check()
        _require(closed_ok)

    def close(self) -> bool:
        if self._closed:
            return True
        self._closed = True
        try:
            chan_ok = self._channel.close()
        except (Exception, KeyboardInterrupt):
            self._terminal.close()
            raise
        except BaseException:
            with suppress(BaseException):
                self._terminal.close()
            raise
        term_ok = self._terminal.close()
        return chan_ok and term_ok


def _dispose_desktop_entry_resources(
    resources: tuple[
        DesktopInteractionClient | DesktopChannel | _TerminalSession | _ProcAnchor | None,
        ...,
    ],
) -> None:
    for idx, resource in enumerate(resources):
        if resource is not None:
            try:
                resource.close()
            except (Exception, KeyboardInterrupt):
                pass
            except BaseException:
                with suppress(BaseException):
                    _dispose_desktop_entry_resources(resources[idx + 1 :])
                raise


def _teardown_desktop_entry(
    port: _LinuxOS,
    signals: _SignalGuard,
    resources: tuple[
        DesktopInteractionClient | DesktopChannel | _TerminalSession | _ProcAnchor | None,
        ...,
    ],
    *,
    suppress_fatal: bool,
) -> None:
    signals.enter_teardown()
    port._on_interrupt = None
    if suppress_fatal:
        with suppress(BaseException):
            _dispose_desktop_entry_resources(resources)
        with suppress(BaseException):
            signals.restore()
        return
    try:
        _dispose_desktop_entry_resources(resources)
    except BaseException:
        with suppress(BaseException):
            signals.restore()
        raise
    signals.restore()


def run_desktop_entry(
    words: tuple[str, ...],
    *,
    os_port: _LinuxOS | None = None,
    lifecycle_driver: Callable[[DesktopChannel, _TerminalSession], int | None] | None = None,
) -> int:
    """Run one bare desktop entry invocation without host/legacy fallback."""
    if type(words) is not tuple or len(words) != 0:
        return EXIT_REFUSED

    port = _LinuxOS() if os_port is None else os_port
    signals = _SignalGuard(port)
    proc: _ProcAnchor | None = None
    terminal: _TerminalSession | None = None
    channel: DesktopChannel | None = None
    client: DesktopInteractionClient | None = None
    primary_fatal = False

    try:
        port.close_unrelated_fds()
        _require(port.active_thread_count() == 1)
        signals.install()
        port._on_interrupt = signals.record_interruption
        clock = _MonotonicClock(port.boottime_ns)
        proc = _ProcAnchor.open(port)
        anchor = read_anchored_static_anchor(port, proc)
        terminal = _TerminalSession.open(port, proc, clock, signals)

        bootstrap_start_ns = clock.now_ns()
        bootstrap_deadline_ns = bootstrap_start_ns + BOOTSTRAP_BUDGET_NS
        channel = DesktopChannel.connect(
            os_port=port,
            proc=proc,
            clock=clock,
            signals=signals,
            anchor=anchor,
            terminal=terminal,
            deadline_ns=bootstrap_deadline_ns,
        )
        client = DesktopInteractionClient(channel, terminal)
        channel = None  # Owned and closed once by client.
        terminal = None  # Owned and closed once by client.

        client.bootstrap(words, deadline_ns=bootstrap_deadline_ns)

        # Missing host-side final lifecycle producer stays honestly unavailable.
        if lifecycle_driver is None:
            signals.enter_teardown()
            return EXIT_REFUSED

        final_deadline_ns = lifecycle_driver(client._channel, client._terminal)
        _require(type(final_deadline_ns) is int and final_deadline_ns > 0)
        client.await_final_disposition(
            deadline_ns=final_deadline_ns,
            interaction_phases_complete=True,
        )
        proc_ok = proc.close()
        proc = None
        _require(proc_ok)
        signals.enter_teardown()
        return EXIT_OK
    except DesktopEntryInterrupted as exc:
        signals.enter_teardown()
        return 128 + exc.signum
    except KeyboardInterrupt:
        signals.enter_teardown()
        sig = signals.first_signal if signals.first_signal is not None else signal.SIGINT
        return 128 + sig
    except Exception:
        signals.enter_teardown()
        if signals.first_signal is not None:
            return 128 + signals.first_signal
        return EXIT_REFUSED
    except BaseException:
        primary_fatal = True
        raise
    finally:
        _teardown_desktop_entry(
            port,
            signals,
            (client, channel, terminal, proc),
            suppress_fatal=primary_fatal,
        )


def main(argv: list[str] | None = None) -> int:
    try:
        raw_argv = sys.argv if argv is None else argv
        words = tuple(raw_argv[1:])
        return run_desktop_entry(words)
    except DesktopEntryInterrupted as exc:
        return 128 + exc.signum
    except KeyboardInterrupt:
        return 128 + signal.SIGINT
    except Exception:
        return EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main())
