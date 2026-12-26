"""Interactive Claude sign-in (Variant A paste-code), lstat-only credential custody, and confined post-login checks."""

from __future__ import annotations

import codecs
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
import errno
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import termios
import time
import urllib.parse

from oc_providers.signin_ui import SIGNIN_TIMEOUT_SECONDS, format_signin_window

from .live_route import CLAUDE_UNAVAILABLE_MESSAGE, is_live_route_open
from .t2c_egress_bridge import (
    CONTROL_SOCK_NAME,
    BrokerControlServer,
    EgressBridgeError,
    start_bridged_unit_process,
)
from .t2c_launch import PINNED_SDK_VERSION, T2cRefusal, build_holder_env
from .t2c_namespace import (
    T2cNamespacePlan,
    cleanup_stale_oauth_refresh_lock,
    create_profile_run_open_marker,
    remove_profile_run_open_marker,
    scan_post_run_state,
    validate_holder_env_for_bwrap,
)
from .t2c_pin import ClaudeBinaryPin, compute_tree_digest, probe_pinned_claude_version
from .t2c_preflight import _SHORT_TMP_ROOT, WorkstationClaudePreflightError, verify_workstation_claude_preflight
from .t2c_profiles import (
    APPROVED_CLAUDE_MODELS,
    AuthStatusResult,
    ClaudeProfileError,
    _check_dir_stat_trusted,
    _ensure_private_dir,
    _unlink_tree_fd_relative,
    _verify_trusted_ancestor_walk,
    is_valid_instance_label,
)


MIN_CLAUDE_VERSION: tuple[int, int, int] = (2, 1, 248)
MAX_AUTH_URL_LEN = 2048
MAX_AUTH_STATUS_JSON_BYTES = 64 * 1024
MAX_AUTH_JSON_DEPTH = 16
MAX_SECRET_CODE_BYTES = 512
MAX_LOGIN_STDERR_BYTES = 16 * 1024
MAX_ESC_BUF_CHARS = 64
MAX_ST_ESC_CHARS = 4096
MAX_UNIX_SOCKET_PATH_BYTES = 107
LOGIN_TIMEOUT_S = float(SIGNIN_TIMEOUT_SECONDS)
AUTH_STATUS_TIMEOUT_S = 30.0
RELAY_POLL_INTERVAL_S = 0.05
URL_SETTLE_DELAY_S = 0.15
MAX_PASTE_CODE_ATTEMPTS = 3
_MAX_PRE_SEND_DRAIN_READS = 64

ALLOWED_AUTH_URL_HOST = "claude.ai"
ALLOWED_AUTH_URL_PATH = "/oauth/authorize"
ALLOWED_AUTH_METHOD = "claude.ai"
EXPECTED_API_PROVIDER = "firstParty"
CREDENTIALS_FILENAME = ".credentials.json"
CONNECT_NS_PREFIX = "oc-cc-"
LOGIN_TERMINAL_COLUMNS = "2048"

_BIN_MOUNT = "/run/oc-claude-bin"
_CFG_MOUNT = "/run/oc-claude-cfg"
_SCRATCH_MOUNT = "/run/oc-holder-scratch"
_SCRATCH_TMP_DIR = os.path.join(_SCRATCH_MOUNT, "tmp")
_DERIVED_CONNECT_WORKSPACE = "/sandbox"
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_ASCII_WS_BYTES: frozenset[int] = frozenset(b" \t\r\n")
_BIDI_CONTROL_CHARS: frozenset[str] = frozenset({
    "\u061c",
    "\u200e",
    "\u200f",
    *(chr(cp) for cp in range(0x202A, 0x202F)),
    *(chr(cp) for cp in range(0x2066, 0x206A)),
})

_ERR_INVALID_AUTH_STATUS = "invalid_auth_status"
_ERR_INVALID_AUTH_METHOD = "invalid_auth_method"
_ERR_DISALLOWED_AUTH_URL = "disallowed_auth_url"
_ERR_EGRESS_REFUSED = "claude_egress_refused"
_ERR_UNTRUSTED_CFG_DIR = "untrusted_cfg_dir"
_ERR_SIGNIN_CANCELLED = "signin_cancelled"
_ERR_SIGNIN_FAILED = "signin_failed"
_ERR_SIGNIN_TIMEOUT = "signin_timeout"
_ERR_CODE_ATTEMPTS_EXHAUSTED = "signin_code_attempts_exhausted"
_MSG_SIGNIN_CANCELLED = "Claude sign-in was cancelled."
_MSG_SIGNIN_TIMEOUT = "Claude sign-in timed out. Staged files were removed."
_MSG_SIGNIN_AFTER_CODE = (
    "The sign-in may still be listed in your Anthropic account. You can remove it there."
)
_MSG_PASTE_PROMPT = b"Paste the Claude confirmation code (input hidden) and press Enter: "
_MSG_INVALID_CODE_SHAPE = b"That is not the whole code. Copy all of it, including the # in the middle.\n"
_MSG_CHECKING_CODE = b"Checking the code with Claude ...\n"
_MSG_CODE_ATTEMPTS_EXHAUSTED = (
    "Claude sign-in failed after 3 confirmation code attempts; staged files were removed."
)
_SUBJECT_SIGNIN = "Claude sign-in"
_SUBJECT_AUTH_STATUS = "Claude auth status"

_SGR_RE = re.compile(r"^\x1b\[[0-9;]{0,32}m\Z", re.ASCII)
_SGR_INLINE_RE = re.compile(r"\x1b\[[0-9;]{0,32}m", re.ASCII)
_ANY_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.ASCII | re.IGNORECASE)
_URL_CONT_RE = re.compile(r"^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+\Z", re.ASCII)
_SCHEME_PREFIX_RE = re.compile(r"^https?://", re.ASCII | re.IGNORECASE)
_INVALID_GRANT_RE = re.compile(r"\binvalid_grant\b", re.ASCII | re.IGNORECASE)
_CODE_PROMPT_RE = re.compile(r"\bpaste\s+code\b", re.ASCII | re.IGNORECASE)
_SEMVER_PREFIX_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[A-Za-z0-9._-]{1,32})?\Z", re.ASCII)

_ST_NORMAL = 0
_ST_ESC = 1
_ST_CSI = 2
_ST_ST_WAIT = 3
_ST_ST_ESC = 4


def _raise_egress_refusal(subject: str, host: str) -> None:
    raise ClaudeProfileError(
        _ERR_EGRESS_REFUSED,
        f"{subject} attempted a disallowed network connection ({host}).",
    )


def _append_bounded_tail(buf: bytearray, data: bytes, *, cap: int = MAX_LOGIN_STDERR_BYTES) -> None:
    if not data:
        return
    if len(data) >= cap:
        buf[:] = data[-cap:]
        return
    overflow = len(buf) + len(data) - cap
    if overflow > 0:
        del buf[:overflow]
    buf.extend(data)


def is_invalid_grant_output(text: str) -> bool:
    """Return True when redacted error text reports an OAuth invalid_grant failure."""
    return _INVALID_GRANT_RE.search(text) is not None


def is_valid_paste_code_shape(code_buf: bytearray | bytes) -> bool:
    """Return True iff code_buf is printable ASCII without spaces with one '#' and non-empty sides."""
    n = len(code_buf)
    if n < 3:
        return False
    hash_index = -1
    for idx, byte_val in enumerate(code_buf):
        if byte_val < 0x21 or byte_val > 0x7E:
            return False
        if byte_val == 0x23:
            if hash_index != -1:
                return False
            hash_index = idx
    return 0 < hash_index < n - 1


def is_code_prompt_line(text: str) -> bool:
    """Return True when sanitized child output asks to paste the confirmation code."""
    cleaned = _SGR_INLINE_RE.sub("", text).strip()
    return cleaned.endswith(">") and _CODE_PROMPT_RE.search(cleaned) is not None


class _ChildExitedWhilePrompting(Exception):
    """Internal signal that the child exited during a post-send reprompt."""


def format_invalid_grant_message(label: str) -> str:
    """Build the clear user-facing re-sign-in message for an unrecoverable invalid_grant."""
    return (
        "Claude session expired or refresh token was invalidated (invalid_grant); "
        f"sign in again with 'oc-sandbox claude connect {label}'."
    )


def raise_if_invalid_grant(label: str, text: str) -> None:
    """Fail closed with zero automatic retry when invalid_grant is detected."""
    if is_invalid_grant_output(text):
        raise ClaudeProfileError("invalid_grant_reauth_required", format_invalid_grant_message(label))


class TerminalOutputSanitizer:
    """Stateful streaming sanitizer allowing only printable UTF-8 (no BiDi/CR), LF/TAB, and basic SGR."""

    def __init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._state = _ST_NORMAL
        self._esc_buf: list[str] = []
        self._csi_overflow = False
        self._st_count = 0

    def _handle_normal(self, ch: str, out: list[str]) -> None:
        if ch == "\x1b":
            self._state = _ST_ESC
            self._esc_buf = ["\x1b"]
            return
        if ch in _BIDI_CONTROL_CHARS:
            return
        code = ord(ch)
        if ch in ("\n", "\t") or (code >= 0x20 and code != 0x7F and not (0x80 <= code <= 0x9F)):
            out.append(ch)

    def _handle_esc(self, ch: str) -> None:
        if ch == "[":
            self._state = _ST_CSI
            self._esc_buf.append(ch)
            self._csi_overflow = False
            return
        if ch in ("]", "P", "X", "^", "_"):
            self._state = _ST_ST_WAIT
            self._esc_buf = []
            self._st_count = 0
            return
        self._state = _ST_NORMAL
        self._esc_buf = []

    def _handle_csi(self, ch: str, out: list[str]) -> None:
        code = ord(ch)
        if 0x20 <= code <= 0x3F:
            if len(self._esc_buf) < MAX_ESC_BUF_CHARS:
                self._esc_buf.append(ch)
            else:
                self._csi_overflow = True
            return
        if not self._csi_overflow and 0x40 <= code <= 0x7E:
            seq = "".join(self._esc_buf) + ch
            if ch == "m" and _SGR_RE.fullmatch(seq) is not None:
                out.append(seq)
        self._state = _ST_NORMAL
        self._esc_buf = []
        self._csi_overflow = False

    def _handle_st_wait(self, ch: str) -> None:
        if ch == "\x07":
            self._state = _ST_NORMAL
            return
        if ch == "\x1b":
            self._state = _ST_ST_ESC
            return
        self._st_count += 1
        if self._st_count >= MAX_ST_ESC_CHARS:
            self._state = _ST_NORMAL

    def _process_text(self, text: str) -> bytes:
        out: list[str] = []
        for ch in text:
            if self._state == _ST_NORMAL:
                self._handle_normal(ch, out)
            elif self._state == _ST_ESC:
                self._handle_esc(ch)
            elif self._state == _ST_CSI:
                self._handle_csi(ch, out)
            elif self._state == _ST_ST_WAIT:
                self._handle_st_wait(ch)
            else:
                self._state = _ST_NORMAL if ch == "\\" else _ST_ST_WAIT
        return "".join(out).encode("utf-8")

    def feed(self, chunk: bytes) -> bytes:
        """Sanitize one chunk while preserving escape-sequence state across boundaries."""
        if not chunk:
            return b""
        return self._process_text(self._decoder.decode(chunk, final=False))

    def flush(self) -> bytes:
        """Flush trailing UTF-8 bytes and discard any incomplete escape sequence."""
        tail = self._decoder.decode(b"", final=True)
        emitted = self._process_text(tail) if tail else b""
        self._state = _ST_NORMAL
        self._esc_buf = []
        self._st_count = 0
        return emitted


def sanitize_terminal_output(data: bytes) -> bytes:
    """Sanitize a complete byte buffer before writing child output to /dev/tty."""
    san = TerminalOutputSanitizer()
    return san.feed(data) + san.flush()


def _line_ends_with_url(line: str) -> bool:
    last = None
    for match in _ANY_URL_RE.finditer(line):
        last = match
    return last is not None and last.end() == len(line)


def _is_url_continuation_line(merged: list[str], line: str) -> bool:
    return bool(
        merged
        and _line_ends_with_url(merged[-1])
        and line
        and not line.endswith(":")
        and not line.endswith("...")
        and _SCHEME_PREFIX_RE.match(line) is None
        and _URL_CONT_RE.fullmatch(line) is not None
    )


def unwrap_wrapped_urls(text: str) -> str:
    """Join wrapped URL continuation lines after stripping SGR codes and before URL parsing."""
    plain = _SGR_INLINE_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    merged: list[str] = []
    for line in plain.split("\n"):
        if _is_url_continuation_line(merged, line):
            merged[-1] = merged[-1] + line
            continue
        merged.append(line)
    return "\n".join(merged)


def validate_single_auth_url(raw_url: str) -> str:
    """Validate one authorization URL strictly per Decision 1; return unchanged without logging."""
    if not raw_url or len(raw_url) > MAX_AUTH_URL_LEN:
        raise ClaudeProfileError(_ERR_DISALLOWED_AUTH_URL, "Claude sign-in emitted an invalid authorization URL length.")
    if any(not (0x21 <= ord(ch) <= 0x7E) for ch in raw_url):
        raise ClaudeProfileError(_ERR_DISALLOWED_AUTH_URL, "Claude sign-in emitted non-ASCII authorization URL bytes.")
    parsed = urllib.parse.urlsplit(raw_url)
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.netloc.lower() not in (ALLOWED_AUTH_URL_HOST, f"{ALLOWED_AUTH_URL_HOST}:443")
        or parsed.path != ALLOWED_AUTH_URL_PATH
    ):
        raise ClaudeProfileError(
            _ERR_DISALLOWED_AUTH_URL,
            "Claude sign-in emitted an authorization URL outside the allowlisted endpoint.",
        )
    return raw_url


class AuthUrlTracker:
    """Enforce Decision 1: strictly one validated authorization URL per sign-in attempt."""

    def __init__(self) -> None:
        self.seen_url: str | None = None

    def inspect_text(self, text: str) -> str | None:
        """Unwrap wrapped lines, validate every http/https URL, and reject any second distinct URL."""
        unwrapped = unwrap_wrapped_urls(text)
        for match in _ANY_URL_RE.finditer(unwrapped):
            validated = validate_single_auth_url(match.group(0))
            if self.seen_url is None:
                self.seen_url = validated
            elif validated != self.seen_url:
                raise ClaudeProfileError(
                    "multiple_auth_urls",
                    "Claude sign-in emitted more than one authorization URL.",
                )
        return self.seen_url


def require_foreground_tty_fd() -> int:
    """Open /dev/tty with O_NOFOLLOW and verify this process owns the foreground process group."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        raise ClaudeProfileError(
            "no_controlling_tty",
            "Claude connect requires a foreground controlling terminal.",
        ) from None
    try:
        if os.tcgetpgrp(fd) != os.getpgrp():
            raise ClaudeProfileError(
                "not_foreground_tty",
                "Claude connect requires a foreground terminal.",
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


def zero_bytearray(buf: bytearray) -> None:
    """Overwrite a mutable secret buffer in place."""
    for idx in range(len(buf)):
        buf[idx] = 0


def _trim_secret_bytearray_in_place(buf: bytearray) -> None:
    start = 0
    end = len(buf)
    while start < end and buf[start] in _ASCII_WS_BYTES:
        start += 1
    while end > start and buf[end - 1] in _ASCII_WS_BYTES:
        end -= 1
    if end < len(buf):
        for idx in range(end, len(buf)):
            buf[idx] = 0
        del buf[end:]
    if start > 0:
        for idx in range(start):
            buf[idx] = 0
        del buf[:start]


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        try:
            n = os.write(fd, view[written:])
        except InterruptedError:
            continue
        written += n


def _signin_clock() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _check_login_deadline(deadline: float, on_timeout: Callable[[], None]) -> None:
    if _signin_clock() >= deadline:
        on_timeout()
        raise ClaudeProfileError(_ERR_SIGNIN_TIMEOUT, _MSG_SIGNIN_TIMEOUT)


def _check_tty_poll_guards(
    *,
    aborted: list[bool],
    deadline: float,
    consume_egress_refusal: Callable[[], tuple[str, str] | None],
    is_child_done: Callable[[], bool],
    on_abort: Callable[[], None],
) -> None:
    if aborted[0]:
        on_abort()
        raise ClaudeProfileError(_ERR_SIGNIN_CANCELLED, _MSG_SIGNIN_CANCELLED)
    refusal = consume_egress_refusal()
    if refusal is not None:
        on_abort()
        _raise_egress_refusal(_SUBJECT_SIGNIN, refusal[0])
    _check_login_deadline(deadline, on_abort)
    if is_child_done():
        raise ClaudeProfileError(_ERR_SIGNIN_FAILED, "Claude sign-in exited before confirmation code was entered.")


def _read_one_secret_byte(
    sel: selectors.BaseSelector,
    tty_fd: int,
    *,
    poll_interval_s: float,
    guards: Callable[[], None],
) -> bytes | None:
    try:
        events = sel.select(timeout=poll_interval_s)
    except InterruptedError:
        guards()
        return None
    if not events:
        return None
    try:
        return os.read(tty_fd, 1)
    except InterruptedError:
        guards()
        return None


def _read_secret_bytes_loop(
    tty_fd: int,
    *,
    max_bytes: int,
    poll_interval_s: float,
    guards: Callable[[], None],
) -> bytearray:
    buf = bytearray()
    sel = selectors.DefaultSelector()
    sel.register(tty_fd, selectors.EVENT_READ)
    try:
        while True:
            guards()
            ch = _read_one_secret_byte(sel, tty_fd, poll_interval_s=poll_interval_s, guards=guards)
            if ch is None:
                continue
            if not ch or ch in (b"\n", b"\r"):
                break
            if ch[0] < 0x20 or ch[0] == 0x7F:
                raise ClaudeProfileError("invalid_secret_code", "Claude sign-in code contained control characters.")
            buf.extend(ch)
            if len(buf) > max_bytes:
                raise ClaudeProfileError("secret_code_too_long", "Claude sign-in confirmation code exceeded size cap.")
    except BaseException:
        zero_bytearray(buf)
        raise
    finally:
        sel.close()
    return buf


def read_secret_code_from_tty(
    tty_fd: int,
    prompt: bytes,
    *,
    deadline: float,
    consume_egress_refusal: Callable[[], tuple[str, str] | None],
    is_child_done: Callable[[], bool],
    on_abort: Callable[[], None],
    max_bytes: int = MAX_SECRET_CODE_BYTES,
) -> bytearray:
    """Read a bounded paste with echo disabled, under a CLOCK_BOOTTIME deadline, then restore termios."""
    saved = termios.tcgetattr(tty_fd)
    no_echo = list(saved)
    no_echo[3] = no_echo[3] & ~termios.ECHO
    aborted = [False]
    prev_handlers: dict[int, object] = {}

    def _on_signal(_signum: int, _frame: object) -> None:
        aborted[0] = True

    def _guards() -> None:
        _check_tty_poll_guards(
            aborted=aborted,
            deadline=deadline,
            consume_egress_refusal=consume_egress_refusal,
            is_child_done=is_child_done,
            on_abort=on_abort,
        )

    try:
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            prev_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, _on_signal)
        termios.tcflush(tty_fd, termios.TCIFLUSH)
        termios.tcsetattr(tty_fd, termios.TCSANOW, no_echo)
        _write_all_fd(tty_fd, prompt)
        buf = _read_secret_bytes_loop(
            tty_fd,
            max_bytes=max_bytes,
            poll_interval_s=RELAY_POLL_INTERVAL_S,
            guards=_guards,
        )
        _write_all_fd(tty_fd, b"\n")
        _trim_secret_bytearray_in_place(buf)
        if aborted[0] or not buf:
            zero_bytearray(buf)
            on_abort()
            raise ClaudeProfileError(_ERR_SIGNIN_CANCELLED, _MSG_SIGNIN_CANCELLED)
        return buf
    finally:
        with suppress(termios.error, OSError):
            termios.tcsetattr(tty_fd, termios.TCSANOW, saved)
        for sig, prev in prev_handlers.items():
            with suppress(OSError, ValueError):
                signal.signal(sig, prev)  # type: ignore[arg-type]


def verify_credentials_file_lstat(cfg_dir: Path, *, uid: int | None = None) -> None:
    """Verify .credentials.json strictly via dir_fd os.lstat (zero open()/os.open() on .credentials.json)."""
    expected_uid = os.getuid() if uid is None else uid
    try:
        cfg_fd = os.open(cfg_dir, _OPEN_DIR)
    except OSError:
        raise ClaudeProfileError(_ERR_UNTRUSTED_CFG_DIR, "Claude credential directory is missing or untrusted.") from None
    try:
        dir_st = os.fstat(cfg_fd)
        if not stat.S_ISDIR(dir_st.st_mode) or dir_st.st_uid != expected_uid or stat.S_IMODE(dir_st.st_mode) != 0o700:
            raise ClaudeProfileError(
                _ERR_UNTRUSTED_CFG_DIR,
                "Claude credential directory permissions or ownership are invalid.",
            )
        try:
            cred_st = os.lstat(CREDENTIALS_FILENAME, dir_fd=cfg_fd)
        except OSError:
            raise ClaudeProfileError(
                "missing_credentials_file",
                "Claude sign-in did not create a valid local credential store.",
            ) from None
        if (
            not stat.S_ISREG(cred_st.st_mode)
            or cred_st.st_uid != expected_uid
            or cred_st.st_nlink != 1
            or stat.S_IMODE(cred_st.st_mode) != 0o600
            or cred_st.st_size <= 0
        ):
            raise ClaudeProfileError(
                "insecure_credentials_file",
                "Claude credential file failed ownership, link-count, size, or exact 0600 mode checks.",
            )
    finally:
        os.close(cfg_fd)


def _check_json_depth(obj: object) -> None:
    stack: list[tuple[object, int]] = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_AUTH_JSON_DEPTH:
            raise ClaudeProfileError(_ERR_INVALID_AUTH_STATUS, "Claude auth status JSON exceeded maximum nesting depth.")
        children = node.values() if isinstance(node, dict) else node
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))


def _strict_loads_auth_status(raw_stdout: bytes) -> dict[str, object]:
    if len(raw_stdout) > MAX_AUTH_STATUS_JSON_BYTES:
        raise ClaudeProfileError(_ERR_INVALID_AUTH_STATUS, "Claude auth status output exceeded 64 KiB cap.")
    try:
        text = raw_stdout.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise ClaudeProfileError(_ERR_INVALID_AUTH_STATUS, "Claude auth status output was not valid UTF-8.") from None

    def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ClaudeProfileError(_ERR_INVALID_AUTH_STATUS, "Claude auth status JSON had duplicate keys.")
            out[k] = v
        return out

    def _reject_const(_tok: str) -> None:
        raise ClaudeProfileError(_ERR_INVALID_AUTH_STATUS, "Claude auth status JSON had an invalid constant.")

    try:
        parsed = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_reject_const)
    except ClaudeProfileError:
        raise
    except ValueError:
        raise ClaudeProfileError(_ERR_INVALID_AUTH_STATUS, "Claude auth status output was not valid JSON.") from None
    if not isinstance(parsed, dict):
        raise ClaudeProfileError(_ERR_INVALID_AUTH_STATUS, "Claude auth status JSON must be an object.")
    _check_json_depth(parsed)
    return parsed


def parse_auth_status_json(
    raw_stdout: bytes,
    *,
    entrypoint_relpath: str,
    claude_version: str,
) -> AuthStatusResult:
    """Strictly validate claude auth status --json reading only the five approved subscription fields."""
    parsed = _strict_loads_auth_status(raw_stdout)
    if parsed.get("loggedIn") is not True:
        raise ClaudeProfileError("not_logged_in", "Claude sign-in did not complete a logged-in session.")
    if parsed.get("storedClaudeAiLogin") is not True:
        raise ClaudeProfileError(
            _ERR_INVALID_AUTH_METHOD,
            "Only a stored first-party claude.ai subscription login is permitted.",
        )
    if parsed.get("authMethod") != ALLOWED_AUTH_METHOD:
        raise ClaudeProfileError(
            _ERR_INVALID_AUTH_METHOD,
            "Only first-party claude.ai subscription sign-in is permitted.",
        )
    if parsed.get("apiProvider") != EXPECTED_API_PROVIDER:
        raise ClaudeProfileError(
            "invalid_auth_provider",
            "Only first-party Claude subscription login is permitted.",
        )
    if parsed.get("apiKeySource") not in (None, "none"):
        raise ClaudeProfileError(
            _ERR_INVALID_AUTH_METHOD,
            "API key authentication is not permitted for Claude subscription profiles.",
        )
    return AuthStatusResult(
        claude_version=claude_version,
        entrypoint_relpath=entrypoint_relpath,
        canonical_account_id=None,
        auth_method="oauth",
        models=APPROVED_CLAUDE_MODELS,
    )


def parse_auth_status_signed_out(raw_stdout: bytes) -> bool:
    """Return True iff confined `claude auth status --json` explicitly reports logged-out state."""
    parsed = _strict_loads_auth_status(raw_stdout)
    return parsed.get("loggedIn") is False or parsed.get("authMethod") == "none"


def probe_confined_auth_status_signed_out(
    *,
    label: str,
    bin_dir: Path,
    cfg_dir: Path,
    state_root: Path,
    sandbox_root: Path,
    allow_closed_live_route_for_testing: bool = False,
    deps: SigninRuntimeDeps | None = None,
) -> bool:
    """Run confined `claude auth status --json` (zero `.credentials.json` opens) and report signed-out state."""
    if not is_live_route_open(allow_closed_live_route_for_testing=allow_closed_live_route_for_testing):
        raise ClaudeProfileError("claude_live_route_closed", CLAUDE_UNAVAILABLE_MESSAGE)
    if not is_valid_instance_label(label):
        raise ClaudeProfileError("invalid_label", f"Invalid Claude label '{label}'.")
    rt = SigninRuntimeDeps() if deps is None else deps
    uid = os.getuid()
    ns_root = _create_short_connect_ns_root(rt.runtime_tmp_root, sandbox_root=sandbox_root, uid=uid)
    try:
        entrypoint_relpath = resolve_pinned_entrypoint_relpath(bin_dir)
        tree_sha256 = compute_tree_digest(bin_dir, expected_uid=uid)
        locks_dir = _ensure_private_dir(state_root / "locks", sandbox_root=sandbox_root, uid=uid)
        ctx = _SigninContext(
            label=label,
            bin_dir=bin_dir,
            cfg_dir=cfg_dir,
            locks_dir=locks_dir,
            sandbox_root=sandbox_root,
            tree_sha256=tree_sha256,
            entrypoint_relpath=entrypoint_relpath,
            passwd_home=rt.passwd_home_fn(),
            uid=uid,
            allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
            deps=rt,
        )
        _run_preflight_for_connect(ctx, connect_ns_root=ns_root)
        status_ns = ns_root / "status"
        status_ns.mkdir(mode=0o700)
        payload, _rc, plan, refusal = _run_confined_step_with_marker(
            ctx,
            ns_root=status_ns,
            sub_argv=("auth", "status", "--json"),
            for_login=False,
            runtime_max_sec=int(AUTH_STATUS_TIMEOUT_S),
            step_fn=lambda proc, control_srv, kill_fn: _read_bounded_auth_status_streams(
                proc=proc,
                control_srv=control_srv,
                kill_fn=kill_fn,
                timeout_s=AUTH_STATUS_TIMEOUT_S,
            ),
        )
        if refusal is not None:
            _raise_egress_refusal(_SUBJECT_AUTH_STATUS, refusal[0])
        _verify_post_run_state(ctx, plan)
        raw_out, _raw_err = payload  # type: ignore[misc]
        return parse_auth_status_signed_out(raw_out)
    finally:
        _remove_private_dir_tree(ns_root)


def resolve_pinned_entrypoint_relpath(bin_dir: Path) -> str:
    """Validate and return the executable entrypoint relpath inside a copied immutable bin dir."""
    try:
        dfd = os.open(bin_dir, _OPEN_DIR)
    except OSError:
        raise ClaudeProfileError(
            "missing_pinned_entrypoint",
            "Copied Claude installation directory is missing or untrusted.",
        ) from None
    try:
        try:
            st = os.lstat("claude", dir_fd=dfd)
        except OSError:
            raise ClaudeProfileError(
                "missing_pinned_entrypoint",
                "Copied Claude installation does not contain an executable 'claude' entrypoint.",
            ) from None
        if not stat.S_ISREG(st.st_mode) or not (stat.S_IMODE(st.st_mode) & 0o100):
            raise ClaudeProfileError(
                "non_executable_pinned_entrypoint",
                "Copied Claude 'claude' entrypoint must be a regular executable file.",
            )
    finally:
        os.close(dfd)
    return "claude"


def verify_claude_version_floor(
    version: str,
    *,
    min_version: tuple[int, int, int] = MIN_CLAUDE_VERSION,
) -> str:
    """Verify numeric semver floor on a probed Claude version string."""
    match = _SEMVER_PREFIX_RE.fullmatch(version)
    if match is None:
        raise ClaudeProfileError("invalid_claude_version", "Probed Claude version did not match expected format.")
    semver = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if semver < min_version:
        raise ClaudeProfileError(
            "claude_version_below_floor",
            f"Claude version {semver[0]}.{semver[1]}.{semver[2]} is below required minimum "
            f"{min_version[0]}.{min_version[1]}.{min_version[2]}.",
        )
    return version


def verify_signin_claude_version(
    bin_dir: Path,
    *,
    tree_sha256: str,
    entrypoint_relpath: str,
    uid: int | None = None,
    probe_version_fn: Callable[..., tuple[str, str]] = probe_pinned_claude_version,
) -> str:
    """Run zero-network confined version probe, check digest parity, and enforce semver floor."""
    probe_pin = ClaudeBinaryPin(
        sdk_version=PINNED_SDK_VERSION,
        claude_version="0.0.0",
        tree_sha256=tree_sha256,
        entrypoint_relpath=entrypoint_relpath,
    )
    try:
        result = probe_version_fn(bin_dir, probe_pin, expected_uid=uid)
    except T2cRefusal as ref:
        raise ClaudeProfileError(ref.code, f"Claude version verification failed ({ref.code}).") from None
    if (
        type(result) is not tuple
        or len(result) != 2
        or type(result[0]) is not str
        or type(result[1]) is not str
    ):
        raise ClaudeProfileError("invalid_claude_version", "Claude version probe returned an unexpected shape.")
    observed_version, observed_digest = result
    if not hmac.compare_digest(observed_digest, tree_sha256):
        raise ClaudeProfileError("binary_tree_digest_mismatch", "Copied Claude binary digest mismatch during version probe.")
    return verify_claude_version_floor(observed_version)


def _cleanup_oauth_refresh_lock(cfg_dir: Path, *, uid: int) -> tuple[str, ...]:
    try:
        return cleanup_stale_oauth_refresh_lock(cfg_dir, uid=uid)
    except T2cRefusal as ref:
        raise ClaudeProfileError(ref.code, f"Claude OAuth refresh lock custody check failed ({ref.code}).") from None


def _remove_private_dir_tree(target: Path) -> bool:
    """Remove a private directory tree via fd-relative O_NOFOLLOW chmod+unlink; return True iff gone."""
    try:
        pfd = os.open(target.parent, _OPEN_DIR)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        _unlink_tree_fd_relative(pfd, target.name)
        return True
    except OSError:
        return False
    finally:
        os.close(pfd)


def _create_short_connect_ns_root(base_root: Path, *, sandbox_root: Path, uid: int) -> Path:
    """Create a short, private 0700 host-shared runtime directory whose control.sock stays <= 107 bytes."""
    name = f"{CONNECT_NS_PREFIX}{secrets.token_hex(8)}"
    ns_root = _verify_trusted_ancestor_walk(
        base_root / name,
        sandbox_root=sandbox_root,
        uid=uid,
        allow_sticky_tmp_ancestor=True,
    )
    checked_base = ns_root.parent
    try:
        base_fd = os.open(checked_base, _OPEN_DIR)
    except OSError:
        raise ClaudeProfileError("signin_runtime_root_unavailable", "Short host runtime directory is unavailable.") from None
    try:
        _check_dir_stat_trusted(
            os.fstat(base_fd),
            checked_base,
            uid=uid,
            is_target=False,
            allow_sticky_tmp_ancestor=True,
        )
        os.mkdir(name, 0o700, dir_fd=base_fd)
        sub_fd = os.open(name, _OPEN_DIR, dir_fd=base_fd)
        try:
            st = os.fstat(sub_fd)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
                raise ClaudeProfileError("signin_runtime_root_untrusted", "Short runtime directory failed custody checks.")
        finally:
            os.close(sub_fd)
    except ClaudeProfileError:
        _remove_private_dir_tree(ns_root)
        raise
    except OSError:
        raise ClaudeProfileError("signin_runtime_root_unavailable", "Failed to create short runtime directory.") from None
    finally:
        os.close(base_fd)
    worst_sock = ns_root / "status" / CONTROL_SOCK_NAME
    if len(os.fsencode(worst_sock)) > MAX_UNIX_SOCKET_PATH_BYTES:
        _remove_private_dir_tree(ns_root)
        raise ClaudeProfileError(
            "signin_socket_path_too_long",
            "Short runtime directory exceeds the 107-byte AF_UNIX socket path limit.",
        )
    return ns_root


def build_signin_holder_env(*, for_login: bool) -> dict[str, str]:
    """Build closed I1a holder env for auth login (wide columns, login cmd enabled) or auth status."""
    env = build_holder_env(
        pinned_bin_dir=_BIN_MOUNT,
        claude_config_dir=_CFG_MOUNT,
        home_dir=f"{_SCRATCH_MOUNT}/home",
        tmp_dir=_SCRATCH_TMP_DIR,
        runtime_dir=f"{_SCRATCH_MOUNT}/runtime",
    )
    if for_login:
        env.pop("DISABLE_LOGIN_COMMAND", None)
        env["COLUMNS"] = LOGIN_TERMINAL_COLUMNS
    validate_holder_env_for_bwrap(env)
    return env


def _default_passwd_home() -> str:
    return pwd.getpwuid(os.getuid()).pw_dir


@dataclass(frozen=True, slots=True)
class SigninRuntimeDeps:
    """Injectable OS/process hooks for deterministic offline sign-in tests."""

    open_tty_fn: Callable[[], int] = require_foreground_tty_fd
    preflight_fn: Callable[..., None] = verify_workstation_claude_preflight
    probe_version_fn: Callable[..., tuple[str, str]] = probe_pinned_claude_version
    start_bridged_fn: Callable[
        ..., tuple[subprocess.Popen[bytes], T2cNamespacePlan, BrokerControlServer, Callable[[], None]]
    ] = start_bridged_unit_process
    popen_fn: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen
    read_secret_fn: Callable[..., bytearray] = read_secret_code_from_tty
    passwd_home_fn: Callable[[], str] = _default_passwd_home
    runtime_tmp_root: Path = _SHORT_TMP_ROOT


@dataclass(frozen=True, slots=True)
class _SigninContext:
    label: str
    bin_dir: Path
    cfg_dir: Path
    locks_dir: Path
    sandbox_root: Path
    tree_sha256: str
    entrypoint_relpath: str
    passwd_home: str
    uid: int
    allow_closed_live_route_for_testing: bool
    deps: SigninRuntimeDeps


def _open_confined_step(
    ctx: _SigninContext,
    *,
    ns_root: Path,
    sub_argv: Sequence[str],
    for_login: bool,
    runtime_max_sec: int,
) -> tuple[subprocess.Popen[bytes], T2cNamespacePlan, BrokerControlServer, Callable[[], None]]:
    holder_argv = (f"{_BIN_MOUNT}/{ctx.entrypoint_relpath}", *sub_argv)
    holder_env = build_signin_holder_env(for_login=for_login)
    try:
        proc, plan, control_srv, kill_fn = ctx.deps.start_bridged_fn(
            ns_root=ns_root,
            pinned_tree_root=ctx.bin_dir,
            pinned_tree_sha256=ctx.tree_sha256,
            entrypoint_relpath=ctx.entrypoint_relpath,
            claude_config_dir=ctx.cfg_dir,
            derived_workspace_path=_DERIVED_CONNECT_WORKSPACE,
            holder_argv=holder_argv,
            holder_env=holder_env,
            passwd_home=ctx.passwd_home,
            runtime_max_sec=runtime_max_sec,
            popen_fn=ctx.deps.popen_fn,
            allow_closed_live_route_for_testing=ctx.allow_closed_live_route_for_testing,
        )
    except T2cRefusal as ref:
        raise ClaudeProfileError("signin_launch_failed", f"Claude sign-in holder failed to start ({ref.code}).") from None
    except EgressBridgeError:
        raise ClaudeProfileError("signin_launch_failed", "Claude sign-in holder failed to start (egress_bridge_error).") from None
    except OSError:
        raise ClaudeProfileError("signin_launch_failed", "Claude sign-in holder failed to start (os_error).") from None
    return proc, plan, control_srv, kill_fn


def _close_proc_pipes(proc: subprocess.Popen[bytes]) -> None:
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None:
            with suppress(OSError):
                pipe.close()


def _ensure_step_process_reaped(
    proc: subprocess.Popen[bytes],
    kill_fn: Callable[[], None],
    *,
    has_unit: bool,
    wait_timeout_s: float = 5.0,
) -> int | None:
    """Stop unit/process, confirm proc.poll() is not None, and close stdio pipes; return exit code or None."""
    try:
        if proc.poll() is None or has_unit:
            kill_fn()
        if proc.poll() is None:
            proc.wait(timeout=wait_timeout_s)
        return proc.poll()
    except Exception:
        return None
    finally:
        _close_proc_pipes(proc)


def _flush_pending_url_block(
    *,
    pending_lines: list[str],
    tracker: AuthUrlTracker,
    tty_fd: int,
    on_text: Callable[[str], None] | None = None,
) -> None:
    unwrapped = unwrap_wrapped_urls("\n".join(pending_lines))
    pending_lines.clear()
    tracker.inspect_text(unwrapped)
    if on_text is not None:
        for line in unwrapped.split("\n"):
            on_text(line)
    _write_all_fd(tty_fd, (unwrapped + "\n").encode("utf-8"))


def _handle_complete_login_line(
    raw_line: bytes,
    *,
    pending_url_lines: list[str],
    tracker: AuthUrlTracker,
    tty_fd: int,
    on_text: Callable[[str], None] | None = None,
) -> None:
    line_text = raw_line.decode("utf-8", errors="replace")
    if pending_url_lines:
        pending_url_lines.append(line_text)
        joined = unwrap_wrapped_urls("\n".join(pending_url_lines))
        if not _line_ends_with_url(joined.split("\n")[-1]):
            _flush_pending_url_block(
                pending_lines=pending_url_lines,
                tracker=tracker,
                tty_fd=tty_fd,
                on_text=on_text,
            )
        return
    if _line_ends_with_url(_SGR_INLINE_RE.sub("", line_text)):
        pending_url_lines.append(line_text)
        return
    tracker.inspect_text(line_text)
    if on_text is not None:
        on_text(line_text)
    _write_all_fd(tty_fd, raw_line + b"\n")


def _flush_partial_login_tail(
    *,
    line_buf: bytearray,
    pending_url_lines: list[str],
    tracker: AuthUrlTracker,
    tty_fd: int,
    on_text: Callable[[str], None] | None = None,
) -> None:
    if line_buf:
        tail_text = bytes(line_buf).decode("utf-8", errors="replace")
        line_buf.clear()
        if pending_url_lines:
            pending_url_lines.append(tail_text)
            _flush_pending_url_block(
                pending_lines=pending_url_lines,
                tracker=tracker,
                tty_fd=tty_fd,
                on_text=on_text,
            )
            return
        tracker.inspect_text(tail_text)
        if on_text is not None:
            on_text(tail_text)
        _write_all_fd(tty_fd, tail_text.encode("utf-8"))
        return
    if pending_url_lines:
        _flush_pending_url_block(
            pending_lines=pending_url_lines,
            tracker=tracker,
            tty_fd=tty_fd,
            on_text=on_text,
        )


def _flush_login_lines(
    *,
    line_buf: bytearray,
    pending_url_lines: list[str],
    tracker: AuthUrlTracker,
    tty_fd: int,
    flush_partial: bool,
    on_text: Callable[[str], None] | None = None,
) -> None:
    while b"\n" in line_buf:
        raw_line, rest = bytes(line_buf).split(b"\n", 1)
        line_buf[:] = rest
        _handle_complete_login_line(
            raw_line,
            pending_url_lines=pending_url_lines,
            tracker=tracker,
            tty_fd=tty_fd,
            on_text=on_text,
        )
    if flush_partial:
        _flush_partial_login_tail(
            line_buf=line_buf,
            pending_url_lines=pending_url_lines,
            tracker=tracker,
            tty_fd=tty_fd,
            on_text=on_text,
        )


def _send_paste_code_to_child(
    proc: subprocess.Popen[bytes],
    code_buf: bytearray,
    *,
    close_stdin: bool = False,
    progress: _SigninProgress | None = None,
) -> None:
    try:
        assert proc.stdin is not None
        proc.stdin.write(memoryview(code_buf))
        proc.stdin.write(b"\n")
        proc.stdin.flush()
        if progress is not None:
            progress.codes_sent += 1
    except OSError:
        raise ClaudeProfileError(_ERR_SIGNIN_FAILED, "Claude sign-in closed before accepting confirmation code.") from None
    finally:
        zero_bytearray(code_buf)
        if close_stdin and proc.stdin is not None:
            with suppress(OSError):
                proc.stdin.close()


@dataclass(slots=True)
class _StreamLineState:
    sanitizer: TerminalOutputSanitizer
    line_buf: bytearray
    pending_url_lines: list[str]
    tail_capture: bytearray
    url_pending_at: float | None = None


def _handle_login_stream_read(fd: int, stream: _StreamLineState) -> bool:
    try:
        chunk = os.read(fd, 4096)
    except InterruptedError:
        return True
    except OSError as exc:
        if exc.errno == errno.EIO:
            return False
        raise
    if not chunk:
        return False
    clean = stream.sanitizer.feed(chunk)
    if clean:
        _append_bounded_tail(stream.tail_capture, clean)
        stream.line_buf.extend(clean)
    return True


@dataclass(slots=True)
class _SigninProgress:
    codes_sent: int = 0

    def warn_on_abort(self, exc: BaseException, tty_fd: int) -> None:
        if not self.codes_sent:
            return
        if isinstance(exc, KeyboardInterrupt):
            with suppress(OSError):
                _write_all_fd(tty_fd, f"\n{_MSG_SIGNIN_AFTER_CODE}\n".encode("ascii"))
        elif isinstance(exc, ClaudeProfileError) and exc.code in (
            _ERR_SIGNIN_TIMEOUT, _ERR_SIGNIN_CANCELLED, _ERR_EGRESS_REFUSED,
        ):
            raise ClaudeProfileError(exc.code, f"{exc} {_MSG_SIGNIN_AFTER_CODE}") from None


@dataclass(slots=True)
class _LoginRelayState:
    out_stream: _StreamLineState
    err_stream: _StreamLineState
    tracker: AuthUrlTracker
    progress: _SigninProgress = field(default_factory=_SigninProgress)
    reprompt_requested: bool = False
    url_seen_at: float | None = None


def _check_stream_poll_guards(
    *,
    control_srv: BrokerControlServer,
    kill_fn: Callable[[], None],
    deadline: float,
    clock_fn: Callable[[], float],
    subject: str,
    timeout_code: str,
    timeout_msg: str,
) -> None:
    refusal = control_srv.consume_egress_refusal()
    if refusal is not None:
        kill_fn()
        _raise_egress_refusal(subject, refusal[0])
    if clock_fn() >= deadline:
        kill_fn()
        raise ClaudeProfileError(timeout_code, timeout_msg)


def _process_login_events(
    sel: selectors.BaseSelector,
    events: list[tuple[selectors.SelectorKey, int]],
    state: _LoginRelayState,
) -> None:
    for key, _mask in events:
        stream = state.err_stream if key.data == "err" else state.out_stream
        alive = _handle_login_stream_read(key.fd, stream)
        if not alive:
            sel.unregister(key.fd)
            tail = stream.sanitizer.flush()
            if tail:
                _append_bounded_tail(stream.tail_capture, tail)
                stream.line_buf.extend(tail)


@dataclass(frozen=True, slots=True)
class _LoginRelayIO:
    proc: subprocess.Popen[bytes]
    control_srv: BrokerControlServer
    kill_fn: Callable[[], None]
    tty_fd: int
    read_secret_fn: Callable[..., bytearray]
    deadline: float


def _flush_stream_state(
    stream: _StreamLineState,
    *,
    tracker: AuthUrlTracker,
    tty_fd: int,
    has_events: bool,
    streams_open: bool,
    force_partial: bool = False,
    detect_prompt: bool = False,
    on_text: Callable[[str], None] | None = None,
) -> None:
    pending_settled = bool(
        stream.pending_url_lines
        and not has_events
        and stream.url_pending_at is not None
        and time.monotonic() - stream.url_pending_at >= URL_SETTLE_DELAY_S
    )
    prompt_tail = bool(
        detect_prompt
        and not has_events
        and not stream.pending_url_lines
        and stream.line_buf
        and is_code_prompt_line(bytes(stream.line_buf).decode("utf-8", errors="replace"))
    )
    _flush_login_lines(
        line_buf=stream.line_buf,
        pending_url_lines=stream.pending_url_lines,
        tracker=tracker,
        tty_fd=tty_fd,
        flush_partial=force_partial or (not streams_open) or pending_settled or prompt_tail,
        on_text=on_text,
    )
    stream.url_pending_at = (
        (stream.url_pending_at or time.monotonic()) if stream.pending_url_lines else None
    )


def _select_events(
    sel: selectors.BaseSelector,
    timeout: float,
) -> list[tuple[selectors.SelectorKey, int]] | None:
    try:
        return sel.select(timeout=timeout)
    except InterruptedError:
        return None


def _drain_pre_send_child_output(
    sel: selectors.BaseSelector,
    *,
    state: _LoginRelayState,
    io_ctx: _LoginRelayIO,
    max_reads: int = _MAX_PRE_SEND_DRAIN_READS,
) -> bool:
    """Drain buffered pre-send child output under URL/egress guards without triggering stale reprompts."""
    reads = 0
    while sel.get_map() and reads < max_reads:
        _check_stream_poll_guards(
            control_srv=io_ctx.control_srv,
            kill_fn=io_ctx.kill_fn,
            deadline=io_ctx.deadline,
            clock_fn=_signin_clock,
            subject=_SUBJECT_SIGNIN,
            timeout_code=_ERR_SIGNIN_TIMEOUT,
            timeout_msg=_MSG_SIGNIN_TIMEOUT,
        )
        pre_events = _select_events(sel, 0.0)
        if not pre_events:
            break
        reads += 1
        _process_login_events(sel, pre_events, state)
        streams_open = bool(sel.get_map())
        for stream in (state.out_stream, state.err_stream):
            _flush_stream_state(
                stream,
                tracker=state.tracker,
                tty_fd=io_ctx.tty_fd,
                has_events=False,
                streams_open=streams_open,
                force_partial=True,
            )
    for stream in (state.out_stream, state.err_stream):
        _flush_stream_state(
            stream,
            tracker=state.tracker,
            tty_fd=io_ctx.tty_fd,
            has_events=False,
            streams_open=bool(sel.get_map()),
            force_partial=True,
        )
    return bool(sel.get_map())


def _read_valid_paste_code(
    io_ctx: _LoginRelayIO,
    *,
    allow_child_exit: bool = False,
) -> bytearray | None:
    """Prompt until a structurally valid CODE#STATE paste code is entered; zero invalid buffers immediately."""
    def _is_child_done() -> bool:
        if io_ctx.proc.poll() is not None:
            if allow_child_exit:
                raise _ChildExitedWhilePrompting()
            return True
        return False

    while True:
        try:
            code_buf = io_ctx.read_secret_fn(
                io_ctx.tty_fd,
                _MSG_PASTE_PROMPT,
                deadline=io_ctx.deadline,
                consume_egress_refusal=io_ctx.control_srv.consume_egress_refusal,
                is_child_done=_is_child_done,
                on_abort=io_ctx.kill_fn,
            )
        except _ChildExitedWhilePrompting:
            _write_all_fd(io_ctx.tty_fd, b"\n")
            return None
        valid = False
        try:
            valid = is_valid_paste_code_shape(code_buf)
        finally:
            if not valid:
                zero_bytearray(code_buf)
        if valid:
            return code_buf
        _write_all_fd(io_ctx.tty_fd, _MSG_INVALID_CODE_SHAPE)


def _maybe_prompt_paste_code(
    *,
    sel: selectors.BaseSelector,
    state: _LoginRelayState,
    io_ctx: _LoginRelayIO,
    events: list[tuple[selectors.SelectorKey, int]],
    streams_open: bool,
) -> None:
    if state.url_seen_at is None or events:
        return
    if state.progress.codes_sent == 0:
        if streams_open and time.monotonic() - state.url_seen_at < URL_SETTLE_DELAY_S:
            return
    elif not streams_open or not state.reprompt_requested:
        return
    elif state.progress.codes_sent >= MAX_PASTE_CODE_ATTEMPTS:
        state.reprompt_requested = False
        io_ctx.kill_fn()
        raise ClaudeProfileError(_ERR_CODE_ATTEMPTS_EXHAUSTED, _MSG_CODE_ATTEMPTS_EXHAUSTED)
    for stream in (state.out_stream, state.err_stream):
        _flush_stream_state(
            stream,
            tracker=state.tracker,
            tty_fd=io_ctx.tty_fd,
            has_events=False,
            streams_open=streams_open,
            force_partial=True,
        )
    allow_child_exit = state.progress.codes_sent > 0
    code_buf = _read_valid_paste_code(io_ctx, allow_child_exit=allow_child_exit)
    if code_buf is None:
        state.reprompt_requested = False
        return
    try:
        still_open = _drain_pre_send_child_output(sel, state=state, io_ctx=io_ctx)
        if not still_open:
            if allow_child_exit:
                state.reprompt_requested = False
                return
            raise ClaudeProfileError(_ERR_SIGNIN_FAILED, "Claude sign-in closed before accepting confirmation code.")
        _check_login_deadline(io_ctx.deadline, io_ctx.kill_fn)
        _send_paste_code_to_child(io_ctx.proc, code_buf, progress=state.progress)
    finally:
        zero_bytearray(code_buf)
    _write_all_fd(io_ctx.tty_fd, _MSG_CHECKING_CODE)
    state.reprompt_requested = False


def _run_login_relay_loop(
    *,
    proc: subprocess.Popen[bytes],
    control_srv: BrokerControlServer,
    kill_fn: Callable[[], None],
    tty_fd: int,
    read_secret_fn: Callable[..., bytearray],
    deadline: float,
    progress: _SigninProgress | None = None,
) -> tuple[str | None, bytes, bytes]:
    assert proc.stdout is not None and proc.stderr is not None
    state = _LoginRelayState(
        out_stream=_StreamLineState(TerminalOutputSanitizer(), bytearray(), [], bytearray()),
        err_stream=_StreamLineState(TerminalOutputSanitizer(), bytearray(), [], bytearray()),
        tracker=AuthUrlTracker(),
        progress=progress if progress is not None else _SigninProgress(),
    )
    io_ctx = _LoginRelayIO(
        proc=proc,
        control_srv=control_srv,
        kill_fn=kill_fn,
        tty_fd=tty_fd,
        read_secret_fn=read_secret_fn,
        deadline=deadline,
    )

    def _on_login_text(text: str) -> None:
        if state.progress.codes_sent > 0 and is_code_prompt_line(text):
            state.reprompt_requested = True

    sel = selectors.DefaultSelector()
    sel.register(proc.stdout.fileno(), selectors.EVENT_READ, data="out")
    sel.register(proc.stderr.fileno(), selectors.EVENT_READ, data="err")
    try:
        while sel.get_map():
            _check_stream_poll_guards(
                control_srv=control_srv,
                kill_fn=kill_fn,
                deadline=deadline,
                clock_fn=_signin_clock,
                subject=_SUBJECT_SIGNIN,
                timeout_code=_ERR_SIGNIN_TIMEOUT,
                timeout_msg=_MSG_SIGNIN_TIMEOUT,
            )
            events = _select_events(sel, RELAY_POLL_INTERVAL_S)
            if events is None:
                continue
            _process_login_events(sel, events, state)
            streams_open = bool(sel.get_map())
            for stream in (state.out_stream, state.err_stream):
                _flush_stream_state(
                    stream,
                    tracker=state.tracker,
                    tty_fd=tty_fd,
                    has_events=bool(events),
                    streams_open=streams_open,
                    detect_prompt=state.progress.codes_sent > 0,
                    on_text=_on_login_text,
                )
            if state.tracker.seen_url is not None and state.url_seen_at is None:
                state.url_seen_at = time.monotonic()
            _maybe_prompt_paste_code(
                sel=sel,
                state=state,
                io_ctx=io_ctx,
                events=events,
                streams_open=streams_open,
            )
        _check_login_deadline(deadline, kill_fn)
    finally:
        sel.close()
        if proc.stdin is not None:
            with suppress(OSError):
                proc.stdin.close()
    return state.tracker.seen_url, bytes(state.out_stream.tail_capture), bytes(state.err_stream.tail_capture)


def _append_auth_status_chunk(
    *,
    is_stdout: bool,
    chunk: bytes,
    out_buf: bytearray,
    err_buf: bytearray,
    kill_fn: Callable[[], None],
) -> None:
    if is_stdout:
        out_buf.extend(chunk)
        if len(out_buf) > MAX_AUTH_STATUS_JSON_BYTES:
            kill_fn()
            raise ClaudeProfileError(_ERR_INVALID_AUTH_STATUS, "Claude auth status output exceeded 64 KiB cap.")
        return
    _append_bounded_tail(err_buf, chunk)


def _read_auth_status_fd(fd: int) -> bytes | None:
    try:
        return os.read(fd, 4096)
    except InterruptedError:
        return None
    except OSError as exc:
        if exc.errno == errno.EIO:
            return b""
        raise


def _read_bounded_auth_status_streams(
    *,
    proc: subprocess.Popen[bytes],
    control_srv: BrokerControlServer,
    kill_fn: Callable[[], None],
    timeout_s: float = AUTH_STATUS_TIMEOUT_S,
) -> tuple[bytes, bytes]:
    assert proc.stdout is not None and proc.stderr is not None
    if proc.stdin is not None:
        with suppress(OSError):
            proc.stdin.close()
    out_buf = bytearray()
    err_buf = bytearray()
    deadline = time.monotonic() + timeout_s
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout.fileno(), selectors.EVENT_READ, data="out")
    sel.register(proc.stderr.fileno(), selectors.EVENT_READ, data="err")
    try:
        while sel.get_map():
            _check_stream_poll_guards(
                control_srv=control_srv,
                kill_fn=kill_fn,
                deadline=deadline,
                clock_fn=time.monotonic,
                subject="Claude auth status",
                timeout_code="auth_status_timeout",
                timeout_msg="Claude auth status verification timed out.",
            )
            try:
                events = sel.select(timeout=RELAY_POLL_INTERVAL_S)
            except InterruptedError:
                continue
            for key, _mask in events:
                chunk = _read_auth_status_fd(key.fd)
                if chunk is None:
                    continue
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                _append_auth_status_chunk(
                    is_stdout=(key.data == "out"),
                    chunk=chunk,
                    out_buf=out_buf,
                    err_buf=err_buf,
                    kill_fn=kill_fn,
                )
    finally:
        sel.close()
    return bytes(out_buf), bytes(err_buf)


def _verify_post_run_state(ctx: _SigninContext, plan: T2cNamespacePlan) -> None:
    _cleanup_oauth_refresh_lock(ctx.cfg_dir, uid=ctx.uid)
    try:
        scan = scan_post_run_state(
            workspace_dir=plan.workspace_dir,
            scratch_dir=plan.scratch_dir,
            config_dir=ctx.cfg_dir,
        )
    except (OSError, T2cRefusal):
        raise ClaudeProfileError(
            "post_run_state_anomaly",
            f"Claude sign-in post-run scan could not inspect workspace, scratch, or config state for '{ctx.label}'.",
        ) from None
    if scan.anomalies:
        raise ClaudeProfileError(
            "post_run_state_anomaly",
            f"Claude sign-in post-run scan detected an unexpected workspace, scratch, or config artifact for '{ctx.label}'.",
        )


def _run_confined_step_with_marker(
    ctx: _SigninContext,
    *,
    ns_root: Path,
    sub_argv: Sequence[str],
    for_login: bool,
    runtime_max_sec: int,
    step_fn: Callable[[subprocess.Popen[bytes], BrokerControlServer, Callable[[], None]], object],
) -> tuple[object, int, T2cNamespacePlan, tuple[str, str] | None]:
    """Run one confined sign-in step under <label>.run-open; remove marker iff unspawned or confirmed reaped."""
    marker_created = False
    spawned = False
    reap_attempted = False
    reap_confirmed = False
    proc: subprocess.Popen[bytes] | None = None
    plan: T2cNamespacePlan | None = None
    control_srv: BrokerControlServer | None = None
    kill_fn: Callable[[], None] | None = None
    step_err: BaseException | None = None
    try:
        try:
            create_profile_run_open_marker(
                ctx.locks_dir, ctx.label, launch_id=secrets.token_hex(16), uid=ctx.uid,
            )
        except T2cRefusal as ref:
            raise ClaudeProfileError(
                ref.code,
                f"Cannot create pre-run safety marker for '{ctx.label}' ({ref.code}).",
            ) from None
        marker_created = True
        proc, plan, control_srv, kill_fn = _open_confined_step(
            ctx,
            ns_root=ns_root,
            sub_argv=sub_argv,
            for_login=for_login,
            runtime_max_sec=runtime_max_sec,
        )
        spawned = True
        payload = step_fn(proc, control_srv, kill_fn)
        with suppress(subprocess.TimeoutExpired, OSError):
            if proc.poll() is None:
                proc.wait(timeout=3.0)
        reap_attempted = True
        rc = _ensure_step_process_reaped(proc, kill_fn, has_unit=plan is not None)
        reap_confirmed = rc is not None
        if rc is None:
            raise ClaudeProfileError(
                "signin_reap_unconfirmed",
                f"Claude sign-in process termination could not be confirmed for '{ctx.label}'; "
                f"run `oc-sandbox claude disconnect {ctx.label}` (or `oc-sandbox claude recover-hold {ctx.label}` "
                f"if an existing profile is ready).",
            )
        refusal = control_srv.consume_egress_refusal()
        return payload, rc, plan, refusal
    except BaseException as exc:
        step_err = exc
        raise
    finally:
        if spawned and not reap_attempted and proc is not None and kill_fn is not None:
            reap_confirmed = _ensure_step_process_reaped(proc, kill_fn, has_unit=plan is not None) is not None
        if control_srv is not None:
            with suppress(OSError):
                control_srv.close()
        if marker_created and ((not spawned and isinstance(step_err, Exception)) or reap_confirmed):
            removed = remove_profile_run_open_marker(ctx.locks_dir, ctx.label, uid=ctx.uid)
            if not removed and step_err is None:
                raise ClaudeProfileError(
                    "run_marker_remove_failed",
                    f"Could not remove unfinished-run marker for '{ctx.label}'.",
                )


def _run_confined_auth_login(
    ctx: _SigninContext, *, ns_root: Path, tty_fd: int, deadline: float, progress: _SigninProgress,
) -> None:
    payload, rc, plan, refusal = _run_confined_step_with_marker(
        ctx,
        ns_root=ns_root,
        sub_argv=("auth", "login"),
        for_login=True,
        runtime_max_sec=int(LOGIN_TIMEOUT_S),
        step_fn=lambda proc, control_srv, kill_fn: _run_login_relay_loop(
            proc=proc,
            control_srv=control_srv,
            kill_fn=kill_fn,
            tty_fd=tty_fd,
            read_secret_fn=ctx.deps.read_secret_fn,
            deadline=deadline,
            progress=progress,
        ),
    )
    if refusal is not None:
        _raise_egress_refusal(_SUBJECT_SIGNIN, refusal[0])
    seen_url, out_bytes, err_bytes = payload  # type: ignore[misc]
    if rc != 0:
        raise_if_invalid_grant(ctx.label, err_bytes.decode("utf-8", errors="replace"))
        raise_if_invalid_grant(ctx.label, out_bytes.decode("utf-8", errors="replace"))
        raise ClaudeProfileError(_ERR_SIGNIN_FAILED, f"Claude sign-in failed (exit code {rc}).")
    if seen_url is None:
        raise ClaudeProfileError("missing_auth_url", "Claude sign-in did not emit a valid authorization URL.")
    _verify_post_run_state(ctx, plan)


def _run_confined_auth_status(
    ctx: _SigninContext,
    *,
    ns_root: Path,
    claude_version: str,
) -> AuthStatusResult:
    payload, rc, plan, refusal = _run_confined_step_with_marker(
        ctx,
        ns_root=ns_root,
        sub_argv=("auth", "status", "--json"),
        for_login=False,
        runtime_max_sec=int(AUTH_STATUS_TIMEOUT_S),
        step_fn=lambda proc, control_srv, kill_fn: _read_bounded_auth_status_streams(
            proc=proc,
            control_srv=control_srv,
            kill_fn=kill_fn,
            timeout_s=AUTH_STATUS_TIMEOUT_S,
        ),
    )
    if refusal is not None:
        _raise_egress_refusal(_SUBJECT_AUTH_STATUS, refusal[0])
    raw_out, raw_err = payload  # type: ignore[misc]
    if rc != 0:
        raise_if_invalid_grant(ctx.label, raw_err.decode("utf-8", errors="replace"))
        raise_if_invalid_grant(ctx.label, raw_out.decode("utf-8", errors="replace"))
        raise ClaudeProfileError("auth_status_failed", f"Claude auth status verification failed (exit code {rc}).")
    _verify_post_run_state(ctx, plan)
    return parse_auth_status_json(
        raw_out,
        entrypoint_relpath=ctx.entrypoint_relpath,
        claude_version=claude_version,
    )


def _build_disclosure_bytes(label: str, *, wall_start: float | None = None) -> bytes:
    return (
        f"Starting isolated Claude sign-in for profile '{label}'. Press Ctrl-C to cancel.\n"
        f"Workstation sign-in window: {format_signin_window(int(LOGIN_TIMEOUT_S), now=wall_start)}\n"
        "Host ~/.claude is untouched; oc-sandbox never opens, reads, copies, or logs credentials.\n"
        "Credentials stay in the private host holder profile and never enter the sandbox or any remote computer.\n"
        "Claude Code includes your Anthropic account email in model context; oc-sandbox blocks exact outbound "
        "matches unless you send the address in the session, which cannot prevent spelled-out, encoded, or partial leaks.\n"
    ).encode("utf-8")


def _run_preflight_for_connect(
    ctx: _SigninContext,
    *,
    connect_ns_root: Path,
) -> None:
    bridge_script = Path(__file__).resolve().with_name("t2c_egress_bridge.py")
    try:
        ctx.deps.preflight_fn(
            (bridge_script, ctx.bin_dir, ctx.cfg_dir, connect_ns_root),
            sandbox_root=ctx.sandbox_root,
        )
    except WorkstationClaudePreflightError as exc:
        raise ClaudeProfileError(exc.code, f"{exc.detail} ({exc.hint}).") from None


def run_interactive_claude_signin(
    *,
    label: str,
    bin_dir: Path,
    cfg_dir: Path,
    state_root: Path,
    sandbox_root: Path,
    allow_closed_live_route_for_testing: bool = False,
    deps: SigninRuntimeDeps | None = None,
) -> AuthStatusResult:
    """Execute full Variant A paste-code interactive Claude sign-in inside the isolated holder."""
    if not is_live_route_open(allow_closed_live_route_for_testing=allow_closed_live_route_for_testing):
        raise ClaudeProfileError("claude_live_route_closed", CLAUDE_UNAVAILABLE_MESSAGE)
    if not is_valid_instance_label(label):
        raise ClaudeProfileError("invalid_label", f"Invalid Claude label '{label}'.")
    rt = SigninRuntimeDeps() if deps is None else deps
    uid = os.getuid()
    passwd_home = rt.passwd_home_fn()
    tty_fd = rt.open_tty_fn()
    connect_ns_root: Path | None = None
    caught_exc: BaseException | None = None
    progress = _SigninProgress()
    try:
        connect_ns_root = _create_short_connect_ns_root(
            rt.runtime_tmp_root, sandbox_root=sandbox_root, uid=uid,
        )
        entrypoint_relpath = resolve_pinned_entrypoint_relpath(bin_dir)
        tree_sha256 = compute_tree_digest(bin_dir, expected_uid=uid)
        locks_dir = _ensure_private_dir(state_root / "locks", sandbox_root=sandbox_root, uid=uid)
        ctx = _SigninContext(
            label=label,
            bin_dir=bin_dir,
            cfg_dir=cfg_dir,
            locks_dir=locks_dir,
            sandbox_root=sandbox_root,
            tree_sha256=tree_sha256,
            entrypoint_relpath=entrypoint_relpath,
            passwd_home=passwd_home,
            uid=uid,
            allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
            deps=rt,
        )
        _run_preflight_for_connect(ctx, connect_ns_root=connect_ns_root)
        claude_version = verify_signin_claude_version(
            bin_dir,
            tree_sha256=tree_sha256,
            entrypoint_relpath=entrypoint_relpath,
            uid=uid,
            probe_version_fn=rt.probe_version_fn,
        )
        _cleanup_oauth_refresh_lock(cfg_dir, uid=uid)
        login_ns = connect_ns_root / "login"
        login_ns.mkdir(mode=0o700)
        start = _signin_clock()
        wall_start = time.time()
        _write_all_fd(tty_fd, _build_disclosure_bytes(label, wall_start=wall_start))
        _run_confined_auth_login(ctx, ns_root=login_ns, tty_fd=tty_fd, deadline=start + LOGIN_TIMEOUT_S, progress=progress)
        verify_credentials_file_lstat(cfg_dir, uid=uid)
        _write_all_fd(tty_fd, b"Verifying Claude sign-in...\n")
        status_ns = connect_ns_root / "status"
        status_ns.mkdir(mode=0o700)
        auth_res = _run_confined_auth_status(ctx, ns_root=status_ns, claude_version=claude_version)
        verify_credentials_file_lstat(cfg_dir, uid=uid)
        return auth_res
    except BaseException as exc:
        caught_exc = exc
        progress.warn_on_abort(exc, tty_fd)
        raise
    finally:
        with suppress(OSError):
            os.close(tty_fd)
        if connect_ns_root is not None and not _remove_private_dir_tree(connect_ns_root):
            if caught_exc is None:
                raise ClaudeProfileError(
                    "signin_cleanup_failed",
                    "Failed to remove temporary Claude sign-in runtime directory.",
                )
            sys.stderr.write("oc-sandbox claude: failed to remove temporary sign-in runtime directory.\n")


def make_interactive_auth_runner(
    *,
    label: str,
    state_root: Path,
    sandbox_root: Path,
    allow_closed_live_route_for_testing: bool = False,
    deps: SigninRuntimeDeps | None = None,
) -> Callable[[Path, Path], AuthStatusResult]:
    """Bind run_interactive_claude_signin to the (bin_dir, cfg_dir) auth_runner callback shape."""

    def _runner(bin_dir: Path, cfg_dir: Path) -> AuthStatusResult:
        return run_interactive_claude_signin(
            label=label,
            bin_dir=bin_dir,
            cfg_dir=cfg_dir,
            state_root=state_root,
            sandbox_root=sandbox_root,
            allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
            deps=deps,
        )

    return _runner
