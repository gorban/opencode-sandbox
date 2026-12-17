"""Standalone unprivileged bare desktop entry helper (CONTRACT a5bc8279)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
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
STARTUP_BUDGET_NS = 5_000_000_000
PICKER_PHASE_CAP_NS = 120_000_000_000
COMPOSER_PHASE_CAP_NS = 285_000_000_000
ENTER_RAW_SETTLE_NS = 100_000_000
LOCAL_EXIT_BUDGET_NS = 250_000_000
STATUS_WRITE_BUDGET_NS = 250_000_000
DRAIN_POLL_SLICE_MS = 10

MSG_PHASE = 0x10
MSG_OUTPUT = 0x11
MSG_RENDER = 0x12
MSG_RENDER_ACK = 0x13
MSG_INPUT = 0x14
MSG_RESIZE = 0x15
MSG_CANCEL = 0x16

PHASE_PICKER = 1
PHASE_COMPOSER = 2
PHASE_WORKER_VIEW = 3
PHASE_DONE = 4

RENDER_ENTER_RAW_RESET = 1
RENDER_COMPOSER_RESET = 2
RENDER_TRUSTED = 3
RENDER_WORKER_RESET = 4
RENDER_EXIT_RESET = 5

INPUT_FLAG_NONE = 0x00
INPUT_FLAG_SOLO_CR_QUIESCENT = 0x01
INPUT_FLAG_RESERVED = 0x02

CANCEL_USER = 1
CANCEL_SIGNAL = 2
CANCEL_TTY_EIO = 3

INTERACTIVE_MAX_IN_BYTES = 16_398
INTERACTIVE_MAX_OUT_BYTES = 1_034
INTERACTIVE_MAX_PAYLOAD_BYTES = 16_384
INTERACTIVE_MAX_INPUT_BYTES = 1_024

MIN_TTY_ROWS = 1
MAX_TTY_ROWS = 200
MIN_TTY_COLS = 1
MAX_TTY_COLS = 512

TRUSTED_MAX_ROUTE_BYTES = 200
TRUSTED_MAX_PROMPT_BYTES = 512
TRUSTED_DISPLAY_MIN_BYTES = 66
TRUSTED_DISPLAY_MAX_BYTES = 4_795
TRUSTED_DRAFT_MAX_BYTES = 4_896
TRUSTED_PREFIX_BYTES = b"\x1b[H\x1b[2J\x1b[1m"
TRUSTED_ROUTE_SUFFIX_BYTES = b"\x1b[0m"
TRUSTED_WORKSPACE_PREFIX_BYTES = b"Workspace: "
TRUSTED_DRAFT_PREFIX_BYTES = b"Draft: "
TRUSTED_HINT_LINE_BYTES = b"Ctrl-C or Esc to cancel"
TRUSTED_HINT_BYTES = b"Ctrl-C or Esc to cancel\r\n"

STATUS_DELIVERED_BYTES = b"oc-sandbox: reply delivered\n"
STATUS_REFUSED_BYTES = b"oc-sandbox: refused\n"

_RESET_BASE_BYTES = (
    b"\x1b[?2026l"
    b"\x1b[?1049l"
    b"\x1b[?9l\x1b[?1000l\x1b[?1001l\x1b[?1002l\x1b[?1003l"
    b"\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l"
    b"\x1b[?1004l"
    + (b"\x1b[<u" * 8)
    + b"\x1b[>4;0m"
    b"\x1b[?6l"
    b"\x1b[20l"
    b"\x1b[?1l"
    b"\x1b>"
    b"\x1b[r"
    b"\x1b(B"
    b"\x0f"
    b"\x1b]104\x1b\\"
    b"\x1b]110\x1b\\"
    b"\x1b]111\x1b\\"
    b"\x1b[0m"
)
ENTRY_RESET_BYTES = _RESET_BASE_BYTES + b"\x1b[?25h\x1b[2J\x1b[H\x1b[?2004h"
EXIT_RESET_BYTES = _RESET_BASE_BYTES + b"\x1b[?25h\x1b[?2004l"

_WORKER_CANCEL_BYTES = frozenset((0x03, 0x04, 0x1C, 0x1A))
_LOWER_HEX = frozenset(b"0123456789abcdef")
_ASCII_DIGITS = frozenset(b"0123456789")
_BIDI_CONTROL_CODEPOINTS = frozenset(
    (
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    )
)

_PHASE_STRUCT = struct.Struct(">BBBBIQ")
_OUTPUT_HDR_STRUCT = struct.Struct(">BBBBIH")
_RENDER_HDR_STRUCT = struct.Struct(">BBBBIIH")
_RENDER_ACK_STRUCT = struct.Struct(">BBBBIIHH")
_INPUT_HDR_STRUCT = struct.Struct(">BBBBIH")
_RESIZE_STRUCT = struct.Struct(">BBBBIHH")
_CANCEL_STRUCT = struct.Struct(">BBB")
_WINSIZE_STRUCT = struct.Struct("=HHHH")

FIONREAD = termios.FIONREAD
TIOCOUTQ = termios.TIOCOUTQ
TIOCGWINSZ = termios.TIOCGWINSZ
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
    escaped_label: bytes = b""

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
        escaped_label=escaped,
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


def _valid_tty_size(rows: int, cols: int) -> bool:
    return (
        type(rows) is int
        and type(cols) is int
        and MIN_TTY_ROWS <= rows <= MAX_TTY_ROWS
        and MIN_TTY_COLS <= cols <= MAX_TTY_COLS
    )


def _valid_u32(val: int) -> bool:
    return type(val) is int and 0 <= val <= UINT_MAX


@dataclass(frozen=True, slots=True, repr=False)
class _PhaseRecord:
    phase: int
    epoch: int
    rem_ns: int

    def __repr__(self) -> str:
        return "_PhaseRecord(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _OutputRecord:
    epoch: int
    data: bytes

    def __repr__(self) -> str:
        return "_OutputRecord(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _RenderRecord:
    op: int
    epoch: int
    seq: int
    data: bytes

    def __repr__(self) -> str:
        return "_RenderRecord(<redacted>)"


def parse_interactive_record(raw: bytes) -> _PhaseRecord | _OutputRecord | _RenderRecord:
    """Parse one M->C interactive record (v1 BE, reserved=0, exact length)."""
    _require(
        type(raw) is bytes
        and 4 <= len(raw) <= INTERACTIVE_MAX_IN_BYTES
        and raw[0] == PROTOCOL_VERSION
        and raw[3] == 0
    )
    msg_type = raw[1]
    if msg_type == MSG_PHASE:
        _require(len(raw) == _PHASE_STRUCT.size)
        _, _, phase, _, epoch, rem_ns = _PHASE_STRUCT.unpack(raw)
        _require(
            phase in (PHASE_PICKER, PHASE_COMPOSER, PHASE_WORKER_VIEW, PHASE_DONE)
            and epoch >= 1
            and rem_ns > 0
        )
        return _PhaseRecord(phase=phase, epoch=epoch, rem_ns=rem_ns)
    if msg_type == MSG_OUTPUT:
        _require(len(raw) >= _OUTPUT_HDR_STRUCT.size)
        _, _, flags, _, epoch, data_len = _OUTPUT_HDR_STRUCT.unpack_from(raw, 0)
        _require(
            flags == 0
            and 1 <= data_len <= INTERACTIVE_MAX_PAYLOAD_BYTES
            and len(raw) == _OUTPUT_HDR_STRUCT.size + data_len
        )
        return _OutputRecord(epoch=epoch, data=raw[_OUTPUT_HDR_STRUCT.size :])
    if msg_type == MSG_RENDER:
        _require(len(raw) >= _RENDER_HDR_STRUCT.size)
        _, _, op, _, epoch, seq, data_len = _RENDER_HDR_STRUCT.unpack_from(raw, 0)
        _require(
            op
            in (
                RENDER_ENTER_RAW_RESET,
                RENDER_COMPOSER_RESET,
                RENDER_TRUSTED,
                RENDER_WORKER_RESET,
                RENDER_EXIT_RESET,
            )
            and seq >= 1
            and len(raw) == _RENDER_HDR_STRUCT.size + data_len
        )
        if op == RENDER_TRUSTED:
            _require(1 <= data_len <= INTERACTIVE_MAX_PAYLOAD_BYTES)
        else:
            _require(data_len == 0)
        return _RenderRecord(op=op, epoch=epoch, seq=seq, data=raw[_RENDER_HDR_STRUCT.size :])
    raise DesktopEntryRefused()


def build_render_ack_record(epoch: int, seq: int, rows: int, cols: int) -> bytes:
    """Build exact 16-byte 0x13 RENDER_ACK record."""
    _require(_valid_u32(epoch) and _valid_u32(seq) and seq >= 1 and _valid_tty_size(rows, cols))
    return _RENDER_ACK_STRUCT.pack(PROTOCOL_VERSION, MSG_RENDER_ACK, 0, 0, epoch, seq, rows, cols)


def build_input_record(epoch: int, flags: int, raw: bytes) -> bytes:
    """Build exact 10+N 0x14 INPUT record (client never sets reserved flag 0x02)."""
    _require(
        _valid_u32(epoch)
        and flags in (INPUT_FLAG_NONE, INPUT_FLAG_SOLO_CR_QUIESCENT)
        and type(raw) is bytes
        and 1 <= len(raw) <= INTERACTIVE_MAX_INPUT_BYTES
    )
    if flags == INPUT_FLAG_SOLO_CR_QUIESCENT:
        _require(raw == b"\r")
    return _INPUT_HDR_STRUCT.pack(PROTOCOL_VERSION, MSG_INPUT, flags, 0, epoch, len(raw)) + raw


def build_resize_record(epoch: int, rows: int, cols: int) -> bytes:
    """Build exact 12-byte 0x15 RESIZE record."""
    _require(_valid_u32(epoch) and _valid_tty_size(rows, cols))
    return _RESIZE_STRUCT.pack(PROTOCOL_VERSION, MSG_RESIZE, 0, 0, epoch, rows, cols)


def build_cancel_record(reason: int) -> bytes:
    """Build exact 3-byte 0x16 CANCEL record."""
    _require(reason in (CANCEL_USER, CANCEL_SIGNAL, CANCEL_TTY_EIO))
    return _CANCEL_STRUCT.pack(PROTOCOL_VERSION, MSG_CANCEL, reason)


def _decode_safe_trusted_text(raw: bytes, *, allow_empty: bool) -> str:
    if not allow_empty:
        _require(len(raw) > 0)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise DesktopEntryRefused() from None
    for ch in text:
        code = ord(ch)
        _require(
            code >= 0x20
            and code != 0x7F
            and not (0x80 <= code <= 0x9F)
            and code not in _BIDI_CONTROL_CODEPOINTS
            and unicodedata.category(ch) not in DISALLOWED_UNICODE_CATEGORIES
        )
    return text


def _parse_canonical_u32_ascii(raw: bytes) -> int:
    _require(1 <= len(raw) <= 10 and all(byte in _ASCII_DIGITS for byte in raw))
    if len(raw) > 1:
        _require(raw[0] != 0x30)
    value = int(raw.decode("ascii"))
    _require(0 <= value <= UINT_MAX)
    return value


def _parse_trusted_tag_line(line: bytes) -> tuple[int, int, str]:
    _require(line.startswith(b"[r=") and line.endswith(b"]"))
    inner = line[3:-1]
    parts = inner.split(b" ")
    _require(len(parts) == 3 and parts[1].startswith(b"g=") and parts[2].startswith(b"sha256="))
    rev = _parse_canonical_u32_ascii(parts[0])
    gen = _parse_canonical_u32_ascii(parts[1][2:])
    digest = parts[2][7:]
    _require(len(digest) == 64 and all(byte in _LOWER_HEX for byte in digest))
    return rev, gen, digest.decode("ascii")


@dataclass(frozen=True, slots=True, repr=False)
class ParsedTrustedFrame:
    route: bytes
    workspace: bytes
    prompt: bytes
    is_tagged: bool
    revision: int | None
    generation: int | None
    draft_sha256: str | None
    displayed_lines: tuple[str, ...]

    def __repr__(self) -> str:
        return "ParsedTrustedFrame(<redacted>)"


def parse_trusted_frame(raw: bytes) -> ParsedTrustedFrame:
    """Validate exact AGY trusted composer frame grammar (display, echo, or tagged draft)."""
    _require(
        type(raw) is bytes
        and TRUSTED_DISPLAY_MIN_BYTES <= len(raw) <= TRUSTED_DRAFT_MAX_BYTES
        and raw.startswith(TRUSTED_PREFIX_BYTES)
        and raw.endswith(TRUSTED_HINT_BYTES)
    )
    body = raw[len(TRUSTED_PREFIX_BYTES) : len(raw) - len(TRUSTED_HINT_BYTES)]
    parts = body.split(b"\r\n")
    _require(len(parts) in (4, 5) and parts[-1] == b"")
    route_line, ws_line, draft_line = parts[0], parts[1], parts[2]
    _require(
        route_line.endswith(TRUSTED_ROUTE_SUFFIX_BYTES)
        and ws_line.startswith(TRUSTED_WORKSPACE_PREFIX_BYTES)
        and draft_line.startswith(TRUSTED_DRAFT_PREFIX_BYTES)
    )
    route = route_line[: -len(TRUSTED_ROUTE_SUFFIX_BYTES)]
    ws = ws_line[len(TRUSTED_WORKSPACE_PREFIX_BYTES) :]
    prompt = draft_line[len(TRUSTED_DRAFT_PREFIX_BYTES) :]
    _require(1 <= len(route) <= TRUSTED_MAX_ROUTE_BYTES)
    _require(len(prompt) <= TRUSTED_MAX_PROMPT_BYTES)

    route_text = _decode_safe_trusted_text(route, allow_empty=False)
    decode_workspace_label(ws)
    prompt_text = _decode_safe_trusted_text(prompt, allow_empty=True)
    ws_text = ws.decode("ascii")

    if len(parts) == 5:
        tag_line = parts[3]
        rev, gen, draft_sha = _parse_trusted_tag_line(tag_line)
        displayed_lines = (
            route_text,
            f"Workspace: {ws_text}",
            f"Draft: {prompt_text}",
            tag_line.decode("ascii"),
            TRUSTED_HINT_LINE_BYTES.decode("ascii"),
        )
        return ParsedTrustedFrame(
            route=route,
            workspace=ws,
            prompt=prompt,
            is_tagged=True,
            revision=rev,
            generation=gen,
            draft_sha256=draft_sha,
            displayed_lines=displayed_lines,
        )

    _require(len(raw) <= TRUSTED_DISPLAY_MAX_BYTES)
    displayed_lines = (
        route_text,
        f"Workspace: {ws_text}",
        f"Draft: {prompt_text}",
        TRUSTED_HINT_LINE_BYTES.decode("ascii"),
    )
    return ParsedTrustedFrame(
        route=route,
        workspace=ws,
        prompt=prompt,
        is_tagged=False,
        revision=None,
        generation=None,
        draft_sha256=None,
        displayed_lines=displayed_lines,
    )


def _conservative_display_width(text: str) -> int:
    return sum(1 if ord(ch) < 0x80 else 2 for ch in text)


def trusted_frame_fits(parsed: ParsedTrustedFrame, rows: int, cols: int) -> bool:
    """Return True iff the parsed trusted frame fits conservatively within rows x cols."""
    _require(_valid_tty_size(rows, cols))
    needed_rows = 1  # Cursor line after the final CRLF.
    for line in parsed.displayed_lines:
        needed_rows += (_conservative_display_width(line) // cols) + 1
    return needed_rows <= rows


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
    """Catching job-control/interruption/SIGWINCH guard with wakeup pipe and exit lock."""

    def __init__(self, os_port: _LinuxOS) -> None:
        self._os = os_port
        self._first_signal: int | None = None
        self._previous: dict[int, object] = {}
        self._installed = False
        self._teardown = False
        self._defer_depth = 0
        self._locked_exit_code: int | None = None
        self._winch_pending = False
        self._wakeup_r: int | None = None
        self._wakeup_w: int | None = None
        self._wakeup_installed = False
        self._handler = self._on_signal
        self._winch_handler = self._on_sigwinch

    @property
    def first_signal(self) -> int | None:
        return self._first_signal

    @property
    def locked_exit_code(self) -> int | None:
        return self._locked_exit_code

    @property
    def wakeup_r(self) -> int | None:
        return self._wakeup_r

    def resize_latched(self) -> bool:
        return self._winch_pending

    def clear_winch_pending(self) -> None:
        self._winch_pending = False

    def drain_wakeup(self) -> None:
        r_fd = self._wakeup_r
        if r_fd is None:
            return
        for _ in range(64):
            chunk = self._os.read_fd(r_fd, 64)
            if not chunk:
                return

    def enter_teardown(self) -> None:
        self._teardown = True

    def freeze_exit(self, rc: int) -> int:
        """Single uninterrupted exit transition locking the process exit code once."""
        self._teardown = True
        if self._locked_exit_code is None:
            if self._first_signal is not None:
                self._locked_exit_code = 128 + self._first_signal
            else:
                self._locked_exit_code = rc
        return self._locked_exit_code

    @contextmanager
    def defer_raise(self) -> Iterator[None]:
        """Reentrant latch-only section suppressing async raises without changing teardown."""
        self._defer_depth += 1
        try:
            yield
        finally:
            self._defer_depth -= 1

    def record_interruption(self, exc: BaseException) -> None:
        if self._first_signal is None and isinstance(exc, KeyboardInterrupt):
            self._first_signal = signal.SIGINT

    def _on_signal(self, signum: int, _frame: object) -> None:
        if self._first_signal is None:
            self._first_signal = signum
            if not self._teardown and self._defer_depth == 0:
                raise DesktopEntryInterrupted(signum)

    def _on_sigwinch(self, _signum: int, _frame: object) -> None:
        self._winch_pending = True

    def _check_job_control_unblocked_and_not_ignored(self, *, installed: bool) -> None:
        blocked = self._os.get_blocked_signals()
        for sig in (*JOB_CONTROL_SIGNALS, signal.SIGWINCH):
            _require(sig not in blocked)
        if installed:
            for sig in JOB_CONTROL_SIGNALS:
                _require(self._os.getsignal(sig) is self._handler)
            _require(
                self._winch_handler is not self._handler
                and self._os.getsignal(signal.SIGWINCH) is self._winch_handler
            )
        else:
            for sig in (*JOB_CONTROL_SIGNALS, signal.SIGWINCH):
                _require(self._os.getsignal(sig) != signal.SIG_IGN)

    def _install_wakeup_pipe(self) -> None:
        r_fd, w_fd = self._os.pipe_nonblocking()
        self._wakeup_r = r_fd
        self._wakeup_w = w_fd
        self._os.set_wakeup_fd(w_fd, warn_on_full_buffer=False)
        self._wakeup_installed = True

    def _close_wakeup_pipe(self) -> None:
        if self._wakeup_installed:
            self._wakeup_installed = False
            try:
                self._os.set_wakeup_fd(-1, warn_on_full_buffer=False)
            except (Exception, KeyboardInterrupt) as exc:
                self.record_interruption(exc)
        r_fd, w_fd = self._wakeup_r, self._wakeup_w
        self._wakeup_r = None
        self._wakeup_w = None
        _dispose_fds(self._os, (r_fd, w_fd))  # type: ignore[arg-type]

    def install(self) -> None:
        self._check_job_control_unblocked_and_not_ignored(installed=False)
        try:
            self._install_wakeup_pipe()
            for sig in CATCH_SIGNALS:
                prior = self._os.getsignal(sig)
                _require(prior is not None)
                self._previous[sig] = prior
                self._os.setsignal(sig, self._handler)
            prior_winch = self._os.getsignal(signal.SIGWINCH)
            _require(prior_winch is not None)
            self._previous[signal.SIGWINCH] = prior_winch
            self._os.setsignal(signal.SIGWINCH, self._winch_handler)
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
        has_wakeup = (
            self._wakeup_installed
            or self._wakeup_r is not None
            or self._wakeup_w is not None
        )
        if not has_wakeup:
            return
        previous = list(self._previous.items())
        self._previous.clear()
        prev_teardown = self._teardown
        self._teardown = True
        try:
            try:
                self._close_wakeup_pipe()
            except BaseException:
                with suppress(BaseException):
                    self._restore_remaining(previous)
                raise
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

    def pipe_nonblocking(self) -> tuple[int, int]:
        try:
            return os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            raise DesktopEntryRefused() from None

    def set_wakeup_fd(self, fd: int, *, warn_on_full_buffer: bool = False) -> int:
        try:
            return signal.set_wakeup_fd(fd, warn_on_full_buffer=warn_on_full_buffer)
        except (OSError, ValueError):
            raise DesktopEntryRefused() from None

    def read_fd(self, fd: int, max_bytes: int) -> bytes | None:
        try:
            return os.read(fd, max_bytes)
        except BlockingIOError:
            return None
        except OSError:
            raise DesktopEntryRefused() from None

    def tcgetattr(self, fd: int) -> list[object]:
        try:
            return list(termios.tcgetattr(fd))
        except (OSError, termios.error):
            raise DesktopEntryRefused() from None

    def tcsetattr_now(self, fd: int, attrs: list[object]) -> None:
        try:
            termios.tcsetattr(fd, termios.TCSANOW, attrs)  # type: ignore[arg-type]
        except (OSError, termios.error):
            raise DesktopEntryRefused() from None

    def ioctl_int(self, fd: int, request: int) -> int:
        buf = bytearray(4)
        try:
            fcntl.ioctl(fd, request, buf, True)
        except OSError:
            raise DesktopEntryRefused() from None
        return _INT_STRUCT.unpack(buf)[0]

    def ioctl_winsize(self, fd: int) -> tuple[int, int]:
        buf = bytearray(_WINSIZE_STRUCT.size)
        try:
            fcntl.ioctl(fd, TIOCGWINSZ, buf, True)
        except OSError:
            raise DesktopEntryRefused() from None
        rows, cols, _, _ = _WINSIZE_STRUCT.unpack(buf)
        return rows, cols

    def poll_fds(self, fd_events: tuple[tuple[int, int], ...], timeout_ms: int) -> dict[int, int]:
        poller = select.poll()
        try:
            for fd, events in fd_events:
                poller.register(fd, events)
            ready = poller.poll(timeout_ms)
        except (OSError, ValueError, OverflowError):
            raise DesktopEntryRefused() from None
        return dict(ready)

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
        os_port.close_fd(info_fd)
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
        self._os.close_fd(reopen)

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
        os_port.close_fd(recheck_fd)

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


class _TermState(Enum):
    CLEAN = auto()
    RESTORE_REQUIRED = auto()
    RESTORE_ATTEMPTED = auto()


def _make_raw_termios(orig: list[object]) -> list[object]:
    """Return a fresh POSIX cfmakeraw copy without mutating orig."""
    _require(len(orig) == 7)
    raw = list(orig)
    cc_src = orig[6]
    _require(isinstance(cc_src, list))
    cc = list(cc_src)  # type: ignore[arg-type]
    raw[0] = int(orig[0]) & ~(  # type: ignore[arg-type]
        termios.IGNBRK
        | termios.BRKINT
        | termios.PARMRK
        | termios.ISTRIP
        | termios.INLCR
        | termios.IGNCR
        | termios.ICRNL
        | termios.IXON
    )
    raw[1] = int(orig[1]) & ~termios.OPOST  # type: ignore[arg-type]
    raw[2] = (int(orig[2]) & ~(termios.CSIZE | termios.PARENB)) | termios.CS8  # type: ignore[arg-type]
    raw[3] = int(orig[3]) & ~(  # type: ignore[arg-type]
        termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG | termios.IEXTEN
    )
    cc[termios.VMIN] = 1
    cc[termios.VTIME] = 0
    raw[6] = cc
    return raw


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
        self._term_state = _TermState.CLEAN
        self._orig_termios: list[object] | None = None
        self._pinned_workspace_bytes: bytes | None = None
        self._pinned_route_bytes: bytes | None = None
        self.reset_outcome: str | None = None
        self.restore_outcome: str | None = None
        self.status_write_failed = False
        self.terminal_close_failed = False

    @property
    def tty_fd(self) -> int | None:
        return self._tty_fd

    @property
    def term_state(self) -> _TermState:
        return self._term_state

    @property
    def pinned_workspace_bytes(self) -> bytes | None:
        return self._pinned_workspace_bytes

    @property
    def pinned_route_bytes(self) -> bytes | None:
        return self._pinned_route_bytes

    def pin_bootstrap_workspace(self, escaped_label: bytes) -> None:
        _require(self._pinned_workspace_bytes is None and len(escaped_label) > 0)
        self._pinned_workspace_bytes = escaped_label

    def pin_composer_route(self, route: bytes) -> None:
        _require(self._pinned_route_bytes is None and len(route) > 0)
        self._pinned_route_bytes = route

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

    def sample_winsize(self) -> tuple[int, int]:
        tty_fd = self._tty_fd
        _require(tty_fd is not None)
        rows, cols = self._os.ioctl_winsize(tty_fd)
        _require(_valid_tty_size(rows, cols))
        return rows, cols

    def enter_raw_mode(self) -> None:
        """Interruption-safe cfmakeraw entry setting RESTORE_REQUIRED before tcsetattr."""
        self.verify_foreground()
        tty_fd = self._tty_fd
        _require(tty_fd is not None and self._term_state == _TermState.CLEAN)
        orig = self._os.tcgetattr(tty_fd)
        raw = _make_raw_termios(orig)
        self._orig_termios = orig
        with self._signals.defer_raise():
            self._term_state = _TermState.RESTORE_REQUIRED
            self._os.tcsetattr_now(tty_fd, raw)
        self._signals.check()

    def _require_wakeup_r(self) -> int:
        wakeup_r = self._signals.wakeup_r
        _require(wakeup_r is not None)
        return wakeup_r  # type: ignore[return-value]

    def write_all_bounded(
        self,
        payload: bytes,
        *,
        deadline_ns: int,
        check_channel: Callable[[], None],
    ) -> None:
        """Write payload non-blockingly within deadline_ns without calling tcdrain."""
        tty_fd = self._tty_fd
        _require(tty_fd is not None)
        wakeup_r = self._require_wakeup_r()
        view = memoryview(payload)
        written = 0
        total = len(payload)
        while written < total:
            self._signals.drain_wakeup()
            check_channel()
            self.verify_foreground()
            timeout_ms = self._clock.poll_timeout_ms(deadline_ns)
            ready_map = self._os.poll_fds(
                ((tty_fd, select.POLLOUT), (wakeup_r, select.POLLIN)), timeout_ms
            )
            self._signals.drain_wakeup()
            check_channel()
            self.verify_foreground()
            self._clock.require_before(deadline_ns)
            ready = ready_map.get(tty_fd, 0)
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

    def drain_output_bounded(
        self,
        *,
        deadline_ns: int,
        check_channel: Callable[[], None],
    ) -> None:
        """Bounded TIOCOUTQ == 0 drain within deadline_ns (tcdrain is never called)."""
        tty_fd = self._tty_fd
        _require(tty_fd is not None)
        wakeup_r = self._require_wakeup_r()
        while True:
            self._signals.drain_wakeup()
            check_channel()
            self.verify_foreground()
            now = self._clock.require_before(deadline_ns)
            queued = self._os.ioctl_int(tty_fd, TIOCOUTQ)
            _require(queued >= 0)
            if queued == 0:
                return
            rem_ms = (deadline_ns - now + 999_999) // 1_000_000
            wait_ms = min(DRAIN_POLL_SLICE_MS, rem_ms)
            ready_map = self._os.poll_fds(
                ((tty_fd, select.POLLERR | select.POLLHUP), (wakeup_r, select.POLLIN)),
                wait_ms,
            )
            ready = ready_map.get(tty_fd, 0)
            _require((ready & (select.POLLERR | select.POLLHUP | select.POLLNVAL)) == 0)

    def settle_and_flush_enter_raw(
        self,
        *,
        deadline_ns: int,
        check_channel: Callable[[], None],
    ) -> None:
        """100 ms quiet discard window + tcflush ONLY for ENTER_RAW_RESET."""
        tty_fd = self._tty_fd
        _require(tty_fd is not None)
        wakeup_r = self._require_wakeup_r()
        now = self._clock.require_before(deadline_ns)
        settle_end_ns = min(deadline_ns, now + ENTER_RAW_SETTLE_NS)
        while now < settle_end_ns:
            self._signals.drain_wakeup()
            check_channel()
            self.verify_foreground()
            rem_ms = (settle_end_ns - now + 999_999) // 1_000_000
            ready_map = self._os.poll_fds(
                ((tty_fd, select.POLLIN), (wakeup_r, select.POLLIN)),
                min(POLL_SLICE_MS, rem_ms),
            )
            self._signals.drain_wakeup()
            check_channel()
            self.verify_foreground()
            now = self._clock.require_before(deadline_ns)
            ready = ready_map.get(tty_fd, 0)
            _require((ready & (select.POLLERR | select.POLLHUP | select.POLLNVAL)) == 0)
            if (ready & select.POLLIN) != 0:
                chunk = self._os.read_fd(tty_fd, INTERACTIVE_MAX_INPUT_BYTES)
                if chunk is not None:
                    _require(len(chunk) > 0)
        self._os.tcflush_input(tty_fd)
        check_channel()
        self.verify_foreground()
        self._clock.require_before(deadline_ns)

    def require_no_unread_input(self) -> None:
        """Refuse locally if any terminal byte is unread or POLLIN/error is present; never tcflush."""
        tty_fd = self._tty_fd
        _require(tty_fd is not None)
        _require(self._os.ioctl_int(tty_fd, FIONREAD) == 0)
        ready = self._os.poll_fd(
            tty_fd,
            select.POLLIN | select.POLLERR | select.POLLHUP | select.POLLNVAL,
            0,
        )
        _require(ready == 0)

    def _classify_tty_teardown(self) -> str:
        """Non-signal-checked teardown classification: usable, skipped_background, skipped_unusable."""
        tty_fd = self._tty_fd
        if tty_fd is None:
            return "skipped_unusable"
        try:
            st = self._os.fstat(tty_fd)
            if (
                not stat.S_ISCHR(st.st_mode)
                or _node_pin(st) != self._tty_pin
                or self._os.ioctl_uint(tty_fd, TIOCGSID) != self._os.getsid()
            ):
                return "skipped_unusable"
            if self._os.tcgetpgrp(tty_fd) != self._os.getpgrp():
                return "skipped_background"
            ready = self._os.poll_fd(tty_fd, select.POLLOUT, 0)
            if (ready & (select.POLLERR | select.POLLHUP | select.POLLNVAL)) != 0:
                return "skipped_unusable"
            return "usable"
        except Exception:
            return "skipped_unusable"

    def _restore_termios_once(self) -> str:
        """Shared single-attempt TCSANOW restore core inside defer_raise()."""
        with self._signals.defer_raise():
            if self._term_state != _TermState.RESTORE_REQUIRED:
                return self.restore_outcome if self.restore_outcome is not None else "clean"
            self._term_state = _TermState.RESTORE_ATTEMPTED
            cls_status = self._classify_tty_teardown()
            if cls_status != "usable":
                self.restore_outcome = cls_status
                return cls_status
            tty_fd = self._tty_fd
            orig = self._orig_termios
            if tty_fd is None or orig is None:
                self.restore_outcome = "failed"
                return "failed"
            try:
                self._os.tcsetattr_now(tty_fd, orig)
            except Exception:
                self.restore_outcome = "failed"
                return "failed"
            self.restore_outcome = "done"
            return "done"

    def restore_live(self) -> str:
        """Live EXIT_RESET restore: runs core then signals.check(), requiring outcome done."""
        outcome = self._restore_termios_once()
        self._signals.check()
        _require(outcome == "done")
        return outcome

    def _write_local_once(
        self,
        tty_fd: int,
        view: memoryview,
        written: int,
        deadline_ns: int,
    ) -> int:
        now = self._clock.now_ns()
        if now >= deadline_ns:
            return -2
        rem_ms = (deadline_ns - now + 999_999) // 1_000_000
        ready = self._os.poll_fd(tty_fd, select.POLLOUT, min(POLL_SLICE_MS, rem_ms))
        if ready == 0:
            return 0
        if (ready & (select.POLLERR | select.POLLHUP | select.POLLNVAL)) != 0:
            return -2
        if (ready & select.POLLOUT) == 0:
            return -2
        step = self._os.write_fd(tty_fd, view[written:])
        if step == -1:
            return 0
        if not (0 < step <= len(view) - written):
            return -2
        return step

    def _write_local_bounded(self, payload: bytes, budget_ns: int) -> bool:
        """Non-blocking teardown/status write within local CLOCK_BOOTTIME budget."""
        tty_fd = self._tty_fd
        if tty_fd is None:
            return False
        try:
            deadline_ns = self._clock.now_ns() + budget_ns
            view = memoryview(payload)
            written = 0
            total = len(payload)
            while written < total:
                step = self._write_local_once(tty_fd, view, written, deadline_ns)
                if step < 0:
                    return False
                written += step
            return True
        except Exception:
            return False

    def restore_teardown(self) -> None:
        """Teardown-only local-exit reset (250 ms) and single TCSANOW restore; never calls check()."""
        if self._term_state != _TermState.RESTORE_REQUIRED:
            return
        cls_status = self._classify_tty_teardown()
        if cls_status != "usable":
            self.reset_outcome = cls_status
            self._restore_termios_once()
            return
        completed = self._write_local_bounded(EXIT_RESET_BYTES, LOCAL_EXIT_BUDGET_NS)
        self.reset_outcome = "complete" if completed else "partial"
        self._restore_termios_once()

    def write_final_status(self, payload: bytes) -> None:
        """Post-lock bounded 250 ms fixed status write; never retries or changes locked code."""
        if not self._write_local_bounded(payload, STATUS_WRITE_BUDGET_NS):
            self.status_write_failed = True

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
        ok = _dispose_fds(self._os, to_close)
        if not ok:
            self.terminal_close_failed = True
        return ok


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
    INTERACTIVE = auto()
    AWAITING_FINAL = auto()
    COMPLETED = auto()
    REFUSED = auto()
    CLOSED = auto()


class _SocketCheck(Enum):
    QUIESCENT = auto()
    POST_SEND = auto()
    RECEIVING = auto()
    INTERACTIVE = auto()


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

    @property
    def os_port(self) -> _LinuxOS:
        return self._os

    def sock_fd(self) -> int:
        sock = self._sock
        _require(sock is not None)
        return sock.fileno()

    def enter_interactive(self) -> None:
        _require(self._phase == _ChannelPhase.BOOTSTRAPPED)
        self._phase = _ChannelPhase.INTERACTIVE

    def enter_awaiting_final(self) -> None:
        _require(self._phase == _ChannelPhase.INTERACTIVE)
        self._phase = _ChannelPhase.AWAITING_FINAL

    def try_send_interactive(self, data: bytes) -> bool:
        """Send one bounded interactive record (<=1034 B) non-blockingly; False on EAGAIN."""
        _require(
            self._phase == _ChannelPhase.INTERACTIVE
            and 1 <= len(data) <= INTERACTIVE_MAX_OUT_BYTES
        )
        sock = self._sock
        _require(sock is not None)
        sent = self._os.send_seqpacket(sock, data)
        if sent == -1:
            return False
        _require(sent == len(data))
        return True

    def try_recv_interactive(self) -> bytes | None:
        """Receive one bounded interactive record (<=16398 B) non-blockingly; None on EAGAIN."""
        _require(self._phase == _ChannelPhase.INTERACTIVE)
        sock = self._sock
        _require(sock is not None)
        received = self._os.recv_seqpacket(sock, INTERACTIVE_MAX_IN_BYTES)
        if received is None:
            return None
        data, had_ancillary, msg_flags = received
        _require(
            not had_ancillary
            and (msg_flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)) == 0
            and 0 < len(data) <= INTERACTIVE_MAX_IN_BYTES
        )
        return data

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
        elif socket_mode in (_SocketCheck.POST_SEND, _SocketCheck.INTERACTIVE):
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
        _require(self._phase == _ChannelPhase.AWAITING_FINAL)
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
    terminal.pin_bootstrap_workspace(display.escaped_label)

    terminal.render_display(
        display.content,
        deadline_ns=deadline_ns,
        check_channel=channel.verify_current,
    )
    ack = build_ack_packet(display)
    channel.send_record(ack, terminal=terminal, deadline_ns=deadline_ns)
    channel._mark_bootstrapped()
    return None


@dataclass(slots=True)
class DesktopEntryOutcome:
    """Typed client step outcomes for Proof 1 assertions (never printed as status)."""

    reset_outcome: str | None = None
    restore_outcome: str | None = None
    close_failed: bool = False
    status_write_failed: bool = False
    terminal_close_failed: bool = False
    locked_exit_code: int | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _PendingOutbound:
    kind: str
    data: bytes
    is_qualifying_cr: bool = False
    is_tagged_ack: bool = False
    size: tuple[int, int] | None = None

    def __repr__(self) -> str:
        return "_PendingOutbound(<redacted>)"


class _InteractiveClientSession:
    """Single-thread interactive client driver (ACK -> PHASE(DONE) / AWAITING_FINAL)."""

    def __init__(self, channel: DesktopChannel, terminal: _TerminalSession) -> None:
        self._channel = channel
        self._terminal = terminal
        self._os = channel.os_port
        self._clock = channel.clock
        self._signals = channel.signals
        self._phase: int | None = None
        self._epoch = 0
        self._enter_raw_ep = 0
        self._next_render_seq = 1
        self._raw_entered = False
        self._composer_reset_seen = False
        self._composer_display_seen = False
        self._worker_reset_seen = False
        self._exit_reset_done = False
        self._phase_deadline_ns = self._clock.now_ns() + STARTUP_BUDGET_NS
        self._last_reported_size: tuple[int, int] | None = None
        self._pending_out: _PendingOutbound | None = None
        self._deferred_cr: _PendingOutbound | None = None

    def _check_live(self) -> None:
        self._signals.drain_wakeup()
        self._signals.check()
        self._channel.verify_current(socket_mode=_SocketCheck.INTERACTIVE)
        self._terminal.verify_foreground()
        self._clock.require_before(self._phase_deadline_ns)

    def _check_channel_interactive(self) -> None:
        self._channel.verify_current(socket_mode=_SocketCheck.INTERACTIVE)

    def _resize_needed(self) -> bool:
        if self._signals.resize_latched():
            return True
        return self._terminal.sample_winsize() != self._last_reported_size

    def _composer_resize_refuse(self) -> None:
        """Send at most one newest-size RESIZE in COMPOSER, then take §4 local-refusal exit."""
        self._pending_out = None
        self._deferred_cr = None
        while True:
            self._check_live()
            rows, cols = self._terminal.sample_winsize()
            pkt = build_resize_record(self._epoch, rows, cols)
            if self._channel.try_send_interactive(pkt):
                raise DesktopEntryRefused()
            self._poll_for_sock_pollout()

    def _poll_for_sock_pollout(self) -> None:
        timeout_ms = self._clock.poll_timeout_ms(self._phase_deadline_ns)
        wakeup_r = self._terminal._require_wakeup_r()
        ready_map = self._os.poll_fds(
            ((self._channel.sock_fd(), select.POLLOUT), (wakeup_r, select.POLLIN)),
            timeout_ms,
        )
        self._check_live()
        sock_ev = ready_map.get(self._channel.sock_fd(), 0)
        _require((sock_ev & (select.POLLERR | select.POLLHUP | select.POLLNVAL)) == 0)

    def _send_ack_blocking(self, epoch: int, seq: int, rows: int, cols: int) -> None:
        pkt = build_render_ack_record(epoch, seq, rows, cols)
        # The same order for every reset ACK: a pending record is sent first.
        self._flush_pending_input_before_barrier()
        while True:
            self._check_live()
            if self._channel.try_send_interactive(pkt):
                self._last_reported_size = (rows, cols)
                return
            self._poll_for_sock_pollout()

    def _enforce_composer_resize(self) -> None:
        if (
            self._phase == PHASE_COMPOSER
            and self._composer_display_seen
            and not self._worker_reset_seen
            and not self._exit_reset_done
            and self._resize_needed()
        ):
            self._composer_resize_refuse()

    def _flush_pending_input_before_barrier(self, *, composer_resize: bool = True) -> None:
        """Send every held outbound record before a barrier frame/reset, in order; never discard.

        The pending record goes first, so a RESIZE keeps its priority over a picker CR held behind
        it. The held CR follows. No reset ACK can overtake either one. A reset that is already
        decided passes composer_resize=False: a resize from then on is reported only by its ACK.
        In the picker the drain keeps the picker rule: the newest size is reported before the CR."""
        while self._pending_out is not None or self._deferred_cr is not None:
            if self._pending_out is None:
                self._pending_out = self._deferred_cr
                self._deferred_cr = None
            self._send_pending_before_barrier(composer_resize)

    def _picker_barrier_record(self, pending: _PendingOutbound) -> _PendingOutbound:
        """Apply the picker resize rule to a record held at a barrier, before each send attempt.

        A held RESIZE is refreshed to the newest latched size. A qualifying CR waits behind a
        new RESIZE whenever the latch or the live size says one is needed, including on a retry."""
        if self._phase != PHASE_PICKER or self._composer_reset_seen or self._exit_reset_done:
            return pending
        if pending.kind == "resize":
            return self._refresh_pending_picker_resize(pending)
        if not (pending.is_qualifying_cr and self._resize_needed()):
            return pending
        _require(self._deferred_cr is None)
        self._deferred_cr = pending
        return self._hold_newest_picker_resize()

    def _send_pending_before_barrier(self, composer_resize: bool) -> None:
        # Called only with a held record; it returns once that record (or its RESIZE) is sent.
        while True:
            self._check_live()
            if composer_resize:
                self._enforce_composer_resize()
            pending = self._picker_barrier_record(self._pending_out)
            if self._channel.try_send_interactive(pending.data):
                if pending.kind == "resize" and pending.size is not None:
                    self._last_reported_size = pending.size
                self._pending_out = None
                return
            self._poll_for_sock_pollout()

    def _begin_picker_resize(self) -> None:
        """Clear _winch_pending BEFORE TIOCGWINSZ so newer SIGWINCH survives EAGAIN."""
        self._signals.clear_winch_pending()
        rows, cols = self._terminal.sample_winsize()
        pkt = build_resize_record(self._epoch, rows, cols)
        if self._channel.try_send_interactive(pkt):
            self._last_reported_size = (rows, cols)
            return
        self._pending_out = _PendingOutbound(kind="resize", data=pkt, size=(rows, cols))

    def _step_picker_resize_priority(self) -> None:
        if self._phase != PHASE_PICKER or self._composer_reset_seen or self._exit_reset_done:
            return
        if self._pending_out is not None:
            if self._pending_out.kind == "resize":
                return
            if self._pending_out.is_qualifying_cr and self._resize_needed():
                self._deferred_cr = self._pending_out
                self._pending_out = None
                self._begin_picker_resize()
            return
        if self._resize_needed():
            self._begin_picker_resize()
            return
        if self._deferred_cr is not None:
            cr = self._deferred_cr
            self._deferred_cr = None
            if not self._channel.try_send_interactive(cr.data):
                self._pending_out = cr

    def _refresh_pending_picker_resize(self, pending: _PendingOutbound) -> _PendingOutbound:
        if not self._signals.resize_latched():
            return pending
        return self._hold_newest_picker_resize()

    def _hold_newest_picker_resize(self) -> _PendingOutbound:
        """Hold a RESIZE for the newest size. Clear before sampling, so a newer SIGWINCH survives."""
        self._signals.clear_winch_pending()
        rows, cols = self._terminal.sample_winsize()
        refreshed = _PendingOutbound(
            kind="resize",
            data=build_resize_record(self._epoch, rows, cols),
            size=(rows, cols),
        )
        self._pending_out = refreshed
        return refreshed

    def _flush_pending_on_pollout(self, pending: _PendingOutbound) -> None:
        if pending.kind == "resize" and self._phase == PHASE_PICKER:
            pending = self._refresh_pending_picker_resize(pending)
        if not self._channel.try_send_interactive(pending.data):
            return
        if pending.size is not None:
            self._last_reported_size = pending.size
        self._pending_out = None
        if self._phase == PHASE_PICKER:
            self._step_picker_resize_priority()

    def _handle_phase(self, rec: _PhaseRecord) -> int | None:
        now = self._clock.require_before(self._phase_deadline_ns)
        if self._phase is None:
            _require(
                self._raw_entered
                and rec.phase == PHASE_PICKER
                and rec.epoch >= max(1, self._enter_raw_ep)
            )
            self._phase = PHASE_PICKER
            self._epoch = rec.epoch
            self._phase_deadline_ns = now + min(rec.rem_ns, PICKER_PHASE_CAP_NS)
            return None
        _require(rec.epoch > self._epoch and self._pending_out is None and self._deferred_cr is None)
        if rec.phase == PHASE_COMPOSER:
            _require(self._phase == PHASE_PICKER and self._composer_reset_seen)
            self._phase = PHASE_COMPOSER
            self._epoch = rec.epoch
            self._composer_display_seen = False
            self._phase_deadline_ns = now + min(rec.rem_ns, COMPOSER_PHASE_CAP_NS)
            return None
        if rec.phase == PHASE_WORKER_VIEW:
            _require(self._phase == PHASE_COMPOSER and self._worker_reset_seen)
            self._phase = PHASE_WORKER_VIEW
            self._epoch = rec.epoch
            self._phase_deadline_ns = now + rec.rem_ns
            return None
        _require(rec.phase == PHASE_DONE and self._exit_reset_done)
        self._phase = PHASE_DONE
        self._epoch = rec.epoch
        self._channel.enter_awaiting_final()
        return now + rec.rem_ns

    def _handle_output(self, rec: _OutputRecord) -> None:
        in_picker = self._phase == PHASE_PICKER and not self._composer_reset_seen
        in_worker = self._phase == PHASE_WORKER_VIEW and self._worker_reset_seen
        _require((in_picker or in_worker) and not self._exit_reset_done and rec.epoch == self._epoch)
        self._terminal.write_all_bounded(
            rec.data,
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )

    def _handle_render_enter_raw(self, rec: _RenderRecord) -> None:
        _require(self._phase is None and not self._raw_entered)
        self._terminal.enter_raw_mode()
        self._terminal.write_all_bounded(
            ENTRY_RESET_BYTES,
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        self._terminal.drain_output_bounded(
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        self._terminal.settle_and_flush_enter_raw(
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        rows, cols = self._terminal.sample_winsize()
        self._send_ack_blocking(rec.epoch, rec.seq, rows, cols)
        self._raw_entered = True
        self._enter_raw_ep = rec.epoch

    def _handle_render_composer_reset(self, rec: _RenderRecord) -> None:
        _require(
            self._phase == PHASE_PICKER
            and rec.epoch == self._epoch
            and not self._composer_reset_seen
            and not self._exit_reset_done
        )
        self._flush_pending_input_before_barrier()
        self._terminal.write_all_bounded(
            ENTRY_RESET_BYTES,
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        self._terminal.drain_output_bounded(
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        self._terminal.require_no_unread_input()
        rows, cols = self._terminal.sample_winsize()
        self._send_ack_blocking(rec.epoch, rec.seq, rows, cols)
        self._composer_reset_seen = True

    def _handle_render_trusted(self, rec: _RenderRecord) -> None:
        _require(
            self._phase == PHASE_COMPOSER
            and rec.epoch == self._epoch
            and not self._worker_reset_seen
            and not self._exit_reset_done
        )
        parsed = parse_trusted_frame(rec.data)
        _require(parsed.workspace == self._terminal.pinned_workspace_bytes)
        if not self._composer_display_seen:
            _require(not parsed.is_tagged)
            self._terminal.pin_composer_route(parsed.route)
            self._composer_display_seen = True
        else:
            _require(parsed.route == self._terminal.pinned_route_bytes)
        # Every frame's ACK follows any pending INPUT, tagged or not.
        self._flush_pending_input_before_barrier()
        if self._resize_needed():
            self._composer_resize_refuse()
        pre_size = self._terminal.sample_winsize()
        _require(trusted_frame_fits(parsed, pre_size[0], pre_size[1]))
        self._terminal.write_all_bounded(
            rec.data,
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        self._terminal.drain_output_bounded(
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        if parsed.is_tagged:
            self._terminal.require_no_unread_input()
        if self._signals.resize_latched():
            self._composer_resize_refuse()
        post_size = self._terminal.sample_winsize()
        if post_size != pre_size:
            self._composer_resize_refuse()
        ack_pkt = build_render_ack_record(rec.epoch, rec.seq, post_size[0], post_size[1])
        if self._channel.try_send_interactive(ack_pkt):
            self._last_reported_size = post_size
            return
        # A pending record is never replaced.
        _require(self._pending_out is None)
        self._pending_out = _PendingOutbound(
            kind="render_ack",
            data=ack_pkt,
            is_tagged_ack=parsed.is_tagged,
            size=post_size,
        )

    def _handle_render_worker_reset(self, rec: _RenderRecord) -> None:
        _require(
            self._phase == PHASE_COMPOSER
            and rec.epoch == self._epoch
            and not self._worker_reset_seen
            and not self._exit_reset_done
        )
        # Held input goes before the reset bytes, at the reset boundary.
        self._flush_pending_input_before_barrier(composer_resize=False)
        self._terminal.write_all_bounded(
            ENTRY_RESET_BYTES,
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        self._terminal.drain_output_bounded(
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        rows, cols = self._terminal.sample_winsize()
        self._send_ack_blocking(rec.epoch, rec.seq, rows, cols)
        self._worker_reset_seen = True

    def _handle_render_exit_reset(self, rec: _RenderRecord) -> None:
        _require(
            self._phase in (PHASE_PICKER, PHASE_COMPOSER, PHASE_WORKER_VIEW)
            and rec.epoch == self._epoch
            and not self._exit_reset_done
        )
        # Held input goes before the reset bytes, at the reset boundary.
        self._flush_pending_input_before_barrier(composer_resize=False)
        self._terminal.write_all_bounded(
            EXIT_RESET_BYTES,
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        self._terminal.drain_output_bounded(
            deadline_ns=self._phase_deadline_ns,
            check_channel=self._check_channel_interactive,
        )
        self._terminal.restore_live()
        rows, cols = self._terminal.sample_winsize()
        self._send_ack_blocking(rec.epoch, rec.seq, rows, cols)
        self._exit_reset_done = True

    def _handle_render(self, rec: _RenderRecord) -> None:
        _require(
            self._next_render_seq <= UINT_MAX
            and rec.seq == self._next_render_seq
            and (self._pending_out is None or self._pending_out.kind != "render_ack")
        )
        self._next_render_seq += 1
        if rec.op == RENDER_ENTER_RAW_RESET:
            self._handle_render_enter_raw(rec)
        elif rec.op == RENDER_COMPOSER_RESET:
            self._handle_render_composer_reset(rec)
        elif rec.op == RENDER_TRUSTED:
            self._handle_render_trusted(rec)
        elif rec.op == RENDER_WORKER_RESET:
            self._handle_render_worker_reset(rec)
        else:
            self._handle_render_exit_reset(rec)

    def _can_read_tty(self) -> bool:
        if self._pending_out is not None or self._deferred_cr is not None or self._exit_reset_done:
            return False
        if self._phase == PHASE_PICKER:
            return not self._composer_reset_seen
        if self._phase == PHASE_COMPOSER:
            return not self._worker_reset_seen
        return self._phase == PHASE_WORKER_VIEW and self._worker_reset_seen

    def _handle_worker_tty_input(self, raw: bytes) -> None:
        if any(byte in _WORKER_CANCEL_BYTES for byte in raw):
            pkt = build_cancel_record(CANCEL_USER)
            if not self._channel.try_send_interactive(pkt):
                self._pending_out = _PendingOutbound(kind="cancel", data=pkt)

    def _handle_tty_input(self) -> None:
        tty_fd = self._terminal.tty_fd
        _require(tty_fd is not None)
        raw = self._os.read_fd(tty_fd, INTERACTIVE_MAX_INPUT_BYTES)
        if raw is None:
            return
        _require(len(raw) > 0)
        if self._phase == PHASE_WORKER_VIEW:
            self._handle_worker_tty_input(raw)
            return
        is_quiescent_cr = raw == b"\r" and self._os.ioctl_int(tty_fd, FIONREAD) == 0
        flags = INPUT_FLAG_SOLO_CR_QUIESCENT if is_quiescent_cr else INPUT_FLAG_NONE
        pkt = build_input_record(self._epoch, flags, raw)
        item = _PendingOutbound(kind="input", data=pkt, is_qualifying_cr=is_quiescent_cr)
        if is_quiescent_cr:
            self._enforce_composer_resize()
            if self._phase == PHASE_PICKER and self._resize_needed():
                self._deferred_cr = item
                self._begin_picker_resize()
                return
        if not self._channel.try_send_interactive(pkt):
            self._pending_out = item

    def _build_poll_list(self, sock_fd: int, tty_fd: int | None) -> tuple[tuple[int, int], ...]:
        sock_events = select.POLLIN | (select.POLLOUT if self._pending_out is not None else 0)
        wakeup_r = self._terminal._require_wakeup_r()
        poll_list: list[tuple[int, int]] = [(sock_fd, sock_events), (wakeup_r, select.POLLIN)]
        if tty_fd is not None and self._can_read_tty():
            poll_list.append((tty_fd, select.POLLIN))
        return tuple(poll_list)

    def _dispatch_inbound_socket(self, sock_ev: int) -> int | None:
        if (sock_ev & select.POLLIN) == 0:
            _require((sock_ev & select.POLLHUP) == 0)
            return None
        raw_rec = self._channel.try_recv_interactive()
        if raw_rec is None:
            return None
        parsed_rec = parse_interactive_record(raw_rec)
        if isinstance(parsed_rec, _PhaseRecord):
            return self._handle_phase(parsed_rec)
        if isinstance(parsed_rec, _OutputRecord):
            self._handle_output(parsed_rec)
            return None
        self._handle_render(parsed_rec)
        return None

    def _dispatch_tty_event(self, ready_map: dict[int, int], tty_fd: int | None) -> None:
        if tty_fd is None or tty_fd not in ready_map or not self._can_read_tty():
            return
        tty_ev = ready_map[tty_fd]
        _require((tty_ev & (select.POLLERR | select.POLLHUP | select.POLLNVAL)) == 0)
        if (tty_ev & select.POLLIN) != 0:
            self._handle_tty_input()

    def run(self) -> int:
        self._channel.enter_interactive()
        while True:
            self._check_live()
            self._enforce_composer_resize()
            self._step_picker_resize_priority()
            sock_fd = self._channel.sock_fd()
            tty_fd = self._terminal.tty_fd
            poll_list = self._build_poll_list(sock_fd, tty_fd)
            timeout_ms = self._clock.poll_timeout_ms(self._phase_deadline_ns)
            ready_map = self._os.poll_fds(poll_list, timeout_ms)
            self._check_live()
            self._enforce_composer_resize()
            self._step_picker_resize_priority()
            sock_ev = ready_map.get(sock_fd, 0)
            _require((sock_ev & (select.POLLERR | select.POLLNVAL)) == 0)
            if (sock_ev & select.POLLOUT) != 0 and self._pending_out is not None:
                self._flush_pending_on_pollout(self._pending_out)
            final_deadline = self._dispatch_inbound_socket(sock_ev)
            if final_deadline is not None:
                return final_deadline
            self._dispatch_tty_event(ready_map, tty_fd)


def run_interactive_client_session(
    channel: DesktopChannel,
    terminal: _TerminalSession,
) -> int:
    """Default R4f interactive client lifecycle_driver (ACK -> AWAITING_FINAL)."""
    return _InteractiveClientSession(channel, terminal).run()


class DesktopInteractionClient:
    """Outer single-reader / single-closer client owning the desktop association."""

    def __init__(self, channel: DesktopChannel, terminal: _TerminalSession) -> None:
        self._channel = channel
        self._terminal = terminal
        self._channel_closed = False
        self._closed = False

    def bootstrap(self, words: tuple[str, ...], *, deadline_ns: int) -> None:
        _first_display(words, self._channel, self._terminal, deadline_ns)

    def receive_and_validate_final(
        self,
        *,
        deadline_ns: int,
        interaction_phases_complete: bool = False,
    ) -> str:
        """Step 1 of unified FINAL validation for both FINAL_COMPLETED and FINAL_REFUSED."""
        _require(
            not self._closed
            and not self._channel_closed
            and self._channel.phase == _ChannelPhase.AWAITING_FINAL
            and interaction_phases_complete is True
            and type(deadline_ns) is int
            and deadline_ns > 0
        )
        raw = self._channel.recv_record(
            3, terminal=self._terminal, deadline_ns=deadline_ns
        )
        disposition = parse_final_packet(raw)
        _require(not self._channel.has_unexpected_queued_data())
        self._channel.verify_current(socket_mode=_SocketCheck.RECEIVING)
        self._terminal.verify_foreground()
        self._channel.clock.require_before(deadline_ns)
        if disposition == "completed":
            self._channel._mark_completed()
        else:
            self._channel._mark_refused()
        return disposition

    def await_final_disposition(
        self,
        *,
        deadline_ns: int,
        interaction_phases_complete: bool = False,
        outcome: DesktopEntryOutcome | None = None,
    ) -> str:
        disposition = self.receive_and_validate_final(
            deadline_ns=deadline_ns,
            interaction_phases_complete=interaction_phases_complete,
        )
        with self._channel.signals.defer_raise():
            chan_ok = self.close_channel()
        if not chan_ok and outcome is not None:
            outcome.close_failed = True
        self._channel.signals.check()
        _require(chan_ok)
        self._terminal.verify_foreground()
        return disposition

    def close_channel(self) -> bool:
        if self._channel_closed:
            return True
        self._channel_closed = True
        return self._channel.close()

    def close(self) -> bool:
        if self._closed:
            return True
        self._closed = True
        try:
            chan_ok = self.close_channel()
        except (Exception, KeyboardInterrupt):
            self._terminal.restore_teardown()
            self._terminal.close()
            raise
        except BaseException:
            with suppress(BaseException):
                self._terminal.restore_teardown()
            with suppress(BaseException):
                self._terminal.close()
            raise
        try:
            self._terminal.restore_teardown()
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
    if suppress_fatal:
        signals.enter_teardown()
    else:
        signals.freeze_exit(EXIT_REFUSED)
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


def _complete_final_disposition(
    client: DesktopInteractionClient,
    terminal: _TerminalSession,
    proc: _ProcAnchor,
    signals: _SignalGuard,
    *,
    final_deadline_ns: int,
    outcome: DesktopEntryOutcome | None,
) -> int:
    """Unified R4f §3 steps 1..6 for both FINAL_COMPLETED and FINAL_REFUSED."""
    disposition = client.await_final_disposition(
        deadline_ns=final_deadline_ns,
        interaction_phases_complete=True,
        outcome=outcome,
    )

    with signals.defer_raise():
        proc_ok = proc.close()
    if not proc_ok and outcome is not None:
        outcome.close_failed = True
    signals.check()
    _require(proc_ok)

    _require(
        signals.first_signal is None
        and terminal.restore_outcome == "done"
        and terminal._classify_tty_teardown() == "usable"
    )
    target_rc = EXIT_OK if disposition == "completed" else EXIT_REFUSED
    locked_rc = signals.freeze_exit(target_rc)
    if locked_rc == target_rc:
        status_bytes = (
            STATUS_DELIVERED_BYTES if disposition == "completed" else STATUS_REFUSED_BYTES
        )
        terminal.write_final_status(status_bytes)
    return locked_rc


def _sync_outcome(
    outcome: DesktopEntryOutcome | None,
    terminal: _TerminalSession | None,
    signals: _SignalGuard,
) -> None:
    if outcome is None:
        return
    outcome.locked_exit_code = signals.locked_exit_code
    if terminal is not None:
        outcome.reset_outcome = terminal.reset_outcome
        outcome.restore_outcome = terminal.restore_outcome
        outcome.status_write_failed = terminal.status_write_failed
        outcome.terminal_close_failed = terminal.terminal_close_failed


def run_desktop_entry(
    words: tuple[str, ...],
    *,
    os_port: _LinuxOS | None = None,
    lifecycle_driver: Callable[[DesktopChannel, _TerminalSession], int | None] | None = None,
    outcome: DesktopEntryOutcome | None = None,
) -> int:
    """Run one bare desktop entry invocation without host/legacy fallback."""
    if type(words) is not tuple or len(words) != 0:
        return EXIT_REFUSED

    port = _LinuxOS() if os_port is None else os_port
    signals = _SignalGuard(port)
    proc: _ProcAnchor | None = None
    terminal: _TerminalSession | None = None
    terminal_ref: _TerminalSession | None = None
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
        terminal_ref = terminal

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
            return signals.freeze_exit(EXIT_REFUSED)

        final_deadline_ns = lifecycle_driver(client._channel, client._terminal)
        _require(type(final_deadline_ns) is int and final_deadline_ns > 0)
        return _complete_final_disposition(
            client,
            client._terminal,
            proc,
            signals,
            final_deadline_ns=final_deadline_ns,
            outcome=outcome,
        )
    except DesktopEntryInterrupted as exc:
        return signals.freeze_exit(128 + exc.signum)
    except KeyboardInterrupt:
        sig = signals.first_signal if signals.first_signal is not None else signal.SIGINT
        return signals.freeze_exit(128 + sig)
    except Exception:
        return signals.freeze_exit(EXIT_REFUSED)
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
        _sync_outcome(outcome, terminal_ref, signals)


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
