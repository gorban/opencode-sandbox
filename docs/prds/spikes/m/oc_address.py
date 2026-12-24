"""Canonical local and fleet target addressing for PRD M coordination.

Pure Python standard library with zero SQLite, UDS, or server dependencies so
parallel coordination and local-integration lanes can share this module directly.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

RESERVED_INSTANCE_NAMES: frozenset[str] = frozenset(
    {"agent", "chromium", "chrome", "postgres", "pg", "dind", "home"}
)
RESERVED_WORKER_NAMES: frozenset[str] = frozenset({"local", "peer", "workstation"})
VALID_MSG_KINDS: frozenset[str] = frozenset(
    {
        "prompt",
        "review_request",
        "review_findings",
        "question",
        "answer",
        "status_report",
        "cancel",
        "nudge",
        "incident_dossier",
    }
)

_INSTANCE_RE = re.compile(r"^[a-z\d](?:[a-z\d-]{0,22}[a-z\d])?$", re.ASCII)
_REMOTE_RE = re.compile(r"^[a-z\d](?:[a-z\d-]{0,30}[a-z\d])?$", re.ASCII)
_THREAD_ID_RE = re.compile(r"^[a-z\d](?:[a-z\d-]{0,30}[a-z\d])?$", re.ASCII)
_LABEL_SANDBOX_INSTANCE = "sandbox instance name"

_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)) + [0x200E, 0x200F, 0x061C]
)

_FREE_TEXT_FORBIDDEN_CODEPOINT_RANGES: tuple[tuple[int, int], ...] = tuple(
    sorted(
        (
            (0x007F, 0x009F), (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C),
            (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200B),
            (0x200E, 0x200F), (0x2028, 0x202E), (0x2060, 0x206F), (0x2800, 0x2800),
            (0x3164, 0x3164), (0xD800, 0xDFFF), (0xFDD0, 0xFDEF), (0xFE00, 0xFE0D),
            (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFFB),
            (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
            *(((plane << 16) | 0xFFFE, (plane << 16) | 0xFFFF) for plane in range(17)),
        )
    )
)
_FREE_TEXT_BLANK_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x0009,
        0x000A,
        0x0020,
        0x00A0,
        0x1680,
        *range(0x2000, 0x200B),
        0x202F,
        0x205F,
        0x3000,
    }
)
_FREE_TEXT_ZWJ_JOINERS: frozenset[int] = frozenset({0x200C, 0x200D})
_FREE_TEXT_VS_SELECTORS: frozenset[int] = frozenset({0xFE0E, 0xFE0F})
_FREE_TEXT_CONTEXTUAL_JOINERS: frozenset[int] = _FREE_TEXT_ZWJ_JOINERS | _FREE_TEXT_VS_SELECTORS
_FREE_TEXT_EMOJI_ZWJ_VS16_BASES: frozenset[int] = frozenset(
    {0x26D3, 0x26F9, 0x2764, 0x1F3CB, 0x1F3CC, 0x1F3F3, 0x1F441, 0x1F575}
)


class AddressError(ValueError):
    """Raised when a sandbox, worker, peer, thread, or message-kind token is invalid."""


def has_forbidden_control_or_bidi(text: str) -> bool:
    """Return True if text contains ASCII/C1 control, surrogate, or Unicode bidi chars."""
    for ch in text:
        code = ord(ch)
        if (
            code < 0x20
            or 0x7F <= code <= 0x9F
            or 0xD800 <= code <= 0xDFFF
            or code in _BIDI_CODEPOINTS
        ):
            return True
    return False


def _is_forbidden_free_text_codepoint(code: int, *, allow_newlines: bool) -> bool:
    if code < 0x20:
        return not (allow_newlines and code in (0x09, 0x0A))
    return any(lo <= code <= hi for lo, hi in _FREE_TEXT_FORBIDDEN_CODEPOINT_RANGES)


def _is_disallowed_free_text_neighbor(code: int, *, allow_newlines: bool) -> bool:
    return (
        code <= 0x7F
        or code == 0xFFFD
        or code in _FREE_TEXT_BLANK_CODEPOINTS
        or code in _FREE_TEXT_CONTEXTUAL_JOINERS
        or _is_forbidden_free_text_codepoint(code, allow_newlines=allow_newlines)
    )


def _is_allowed_free_text_emoji_pair(
    codes: list[int], idx: int, *, allow_newlines: bool
) -> bool:
    return (
        idx > 0
        and idx + 2 < len(codes)
        and codes[idx] == 0xFE0F
        and codes[idx + 1] == 0x200D
        and codes[idx - 1] in _FREE_TEXT_EMOJI_ZWJ_VS16_BASES
        and not _is_disallowed_free_text_neighbor(codes[idx + 2], allow_newlines=allow_newlines)
    )


def _is_free_text_contextual_allowed(
    codes: list[int], idx: int, *, allow_newlines: bool
) -> bool:
    if codes[idx] in _FREE_TEXT_ZWJ_JOINERS:
        if idx > 0 and _is_allowed_free_text_emoji_pair(
            codes, idx - 1, allow_newlines=allow_newlines
        ):
            return True
        return (
            idx > 0
            and idx + 1 < len(codes)
            and not _is_disallowed_free_text_neighbor(codes[idx - 1], allow_newlines=allow_newlines)
            and not _is_disallowed_free_text_neighbor(codes[idx + 1], allow_newlines=allow_newlines)
        )
    if _is_allowed_free_text_emoji_pair(codes, idx, allow_newlines=allow_newlines):
        return True
    if idx == 0 or _is_disallowed_free_text_neighbor(
        codes[idx - 1], allow_newlines=allow_newlines
    ):
        return False
    return idx + 1 >= len(codes) or codes[idx + 1] not in _FREE_TEXT_CONTEXTUAL_JOINERS


def _is_free_text_forbidden_at(codes: list[int], idx: int, *, allow_newlines: bool) -> bool:
    code = codes[idx]
    if _is_forbidden_free_text_codepoint(code, allow_newlines=allow_newlines):
        return True
    if code in _FREE_TEXT_CONTEXTUAL_JOINERS:
        return not _is_free_text_contextual_allowed(codes, idx, allow_newlines=allow_newlines)
    return False


def has_forbidden_free_text(text: str, *, allow_newlines: bool = False) -> bool:
    """Return True if free text violates the expanded invisible/control/joiner policy."""
    codes = [ord(ch) for ch in text]
    return any(
        _is_free_text_forbidden_at(codes, idx, allow_newlines=allow_newlines)
        for idx in range(len(codes))
    )


def check_no_forbidden_free_text(
    value: object, label: str, *, allow_newlines: bool = False
) -> str:
    """Ensure free text is a str conforming to the expanded invisible/control/joiner policy."""
    if not isinstance(value, str):
        raise AddressError(f"{label} must be a string")
    if has_forbidden_free_text(value, allow_newlines=allow_newlines):
        raise AddressError(f"{label} contains forbidden invisible, control, or joiner characters")
    return value


def sanitise_free_text(
    text: str, *, allow_newlines: bool = False, replacement: str = ""
) -> str:
    """Idempotently strip or replace forbidden invisible/control/joiner characters in free text."""
    source = text.replace("\r\n", "\n") if allow_newlines else text
    codes = [ord(ch) for ch in source]
    return "".join(
        replacement if _is_free_text_forbidden_at(codes, idx, allow_newlines=allow_newlines) else ch
        for idx, ch in enumerate(source)
    )


def check_no_control_or_bidi(value: object, label: str) -> str:
    """Ensure value is a str with zero control, surrogate, or Unicode bidi codepoints."""
    if not isinstance(value, str):
        raise AddressError(f"{label} must be a string")
    if has_forbidden_control_or_bidi(value):
        raise AddressError(f"{label} contains forbidden control, surrogate, or bidi characters")
    return value


def _validate_instance_atom(raw: object, label: str) -> str:
    text = check_no_control_or_bidi(raw, label)
    if _INSTANCE_RE.fullmatch(text) is None:
        raise AddressError(f"Invalid {label}: {text!r}")
    if text in RESERVED_INSTANCE_NAMES:
        raise AddressError(f"Reserved {label} rejected: {text!r}")
    return text


def _validate_remote_atom(raw: object) -> str:
    text = check_no_control_or_bidi(raw, "remote worker name")
    if _REMOTE_RE.fullmatch(text) is None:
        raise AddressError(f"Invalid remote worker name: {text!r}")
    if text in RESERVED_WORKER_NAMES:
        raise AddressError(f"Reserved remote worker name rejected: {text!r}")
    return text


@dataclass(frozen=True, slots=True)
class TargetAddr:
    """Canonical bijective target address ('NAME', 'REMOTE / NAME', or '@PEER')."""

    kind: str  # "local" | "remote" | "peer"
    name: str
    remote: str | None = None

    @property
    def worker_ref(self) -> str:
        if self.kind == "local":
            return "local"
        if self.kind == "peer":
            return "peer"
        return self.remote or ""

    @property
    def canonical(self) -> str:
        return format_canonical_addr(self)


def format_canonical_addr(addr: TargetAddr) -> str:
    """Format a validated TargetAddr into its unique canonical wire string."""
    if not isinstance(addr, TargetAddr):
        raise AddressError("addr must be a TargetAddr")
    if addr.kind == "local":
        if addr.remote is not None:
            raise AddressError("Local TargetAddr must not carry a remote worker")
        return _validate_instance_atom(addr.name, _LABEL_SANDBOX_INSTANCE)
    if addr.kind == "remote":
        rem = _validate_remote_atom(addr.remote)
        inst = _validate_instance_atom(addr.name, _LABEL_SANDBOX_INSTANCE)
        return f"{rem} / {inst}"
    if addr.kind == "peer":
        if addr.remote is not None:
            raise AddressError("External peer TargetAddr must not carry a remote worker")
        peer = _validate_instance_atom(addr.name, "external peer name")
        return f"@{peer}"
    raise AddressError(f"Unsupported TargetAddr kind: {addr.kind!r}")


def parse_canonical_addr(raw: object) -> TargetAddr:
    """Parse canonical 'NAME', 'REMOTE / NAME', or '@PEER' strictly with bijection."""
    text = check_no_control_or_bidi(raw, "target address")
    if not text:
        raise AddressError("target address must not be empty")
    if text.startswith("@"):
        if "/" in text or " " in text:
            raise AddressError(f"Invalid external peer address: {text!r}")
        peer = _validate_instance_atom(text[1:], "external peer name")
        return TargetAddr(kind="peer", name=peer)
    if " / " in text:
        parts = text.split(" / ")
        if len(parts) != 2:
            raise AddressError(f"Invalid remote target address: {text!r}")
        rem = _validate_remote_atom(parts[0])
        inst = _validate_instance_atom(parts[1], _LABEL_SANDBOX_INSTANCE)
        return TargetAddr(kind="remote", name=inst, remote=rem)
    if "/" in text or " " in text:
        raise AddressError(f"Non-canonical separator or whitespace in target address: {text!r}")
    inst = _validate_instance_atom(text, _LABEL_SANDBOX_INSTANCE)
    return TargetAddr(kind="local", name=inst)


def parse_local_target(raw: object) -> TargetAddr:
    """Parse a strictly local sandbox target address ('NAME', rejecting remote and @PEER)."""
    addr = parse_canonical_addr(raw)
    if addr.kind != "local":
        raise AddressError(f"Only local sandbox target addresses are enabled in this slice: {raw!r}")
    return addr


def validate_thread_id(raw: object = "main") -> str:
    """Validate a typed wire thread_id (1..32 lowercase RFC-1123 label chars)."""
    text = check_no_control_or_bidi(raw, "thread_id")
    if _THREAD_ID_RE.fullmatch(text) is None:
        raise AddressError(f"Invalid thread_id: {text!r}")
    return text


def validate_msg_kind(raw: object) -> str:
    """Validate a closed wire message kind token."""
    text = check_no_control_or_bidi(raw, "msg_kind")
    if text not in VALID_MSG_KINDS:
        raise AddressError(f"Unsupported msg_kind: {text!r}")
    return text
