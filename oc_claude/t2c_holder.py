"""Full-duplex non-blocking Claude T2c holder supervisor, refusal action, (e0)/(b) policy, and stderr isolation."""

from collections import deque
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import datetime
import logging
import os
import re
import select
import subprocess
import time
import uuid

from oc_providers.claude_effort import CLAUDE_MODEL_EFFORTS, format_effort_refusal
from oc_providers.contracts import format_model_name

from .t2c_accounting import (
    CLAUDE_STEP_CALLS, MAX_FREE_CLAUDE_REQUESTS, ClaudeLifetimeUsage, ClaudeStepUsage, ClaudeStepUsageRecords,
    extract_claude_usage_pair, format_hold_message, native_claude_http_status, native_claude_refusal_is_free,
)
from .t2c_correlator import DEFAULT_TOOL_CALL_TIMEOUT_S, JobStrikeTracker, KeepAliveTracker, ReplyCorrelator
from .t2c_egress_bridge import CLAUDE_MESSAGE_SILENCE_S, EgressActivitySnapshot
from .t2c_egress import (
    ACCOUNT_EMAIL_BLOCKED_CODE,
    ACCOUNT_EMAIL_BLOCKED_MESSAGE,
    AccountEmailFilter,
    LaunchEmailExemptionState,
    SANDBOX_ECHOED_TOKEN_MESSAGE,
    TokenShapeTripwire,
    USER_MEDIA_UNSUPPORTED_MESSAGE,
    VERDICT_PENDING_MAX_FRAMES,
    VERDICT_PENDING_MAX_TOKEN_CHARS,
    VERDICT_PENDING_TIMEOUT_S,
    _CONTENT_BLOCK_START_FIELDS,
    _DELTA_STREAM_FIELDS,
    _FIELD_BY_DELTA_TYPE,
    _TOKEN_CHAR_RE,
    omit_tool_result_media,
    strip_user_media_blocks,
)
from .t2c_launch import CLAUDE_WIRE_COUNT_VERSION, REFUSAL_NORMAL_STOP, T2cRefusal
from .t2c_namespace import T2cNamespacePlan
from .t2c_profiles import APPROVED_CLAUDE_MODELS, format_signed_out_message
from .t2c_protocol import (
    HolderPrivatePaths,
    MAX_LINE_BYTES,
    MAX_TURN_BYTES,
    PrivatePathTripwire,
    StreamByteBudget,
    UnsupportedEffortLevel,
    _HOLDER_CONTROL_ERROR_MESSAGES,
    _KEY_NOTIF_CANCEL,
    _KEY_SESSION_ID,
    apply_error_result_message,
    complete_token_usage,
    decode_t2c_line,
    encode_control_error_response,
    encode_error_result_line,
    encode_t2c_line,
    is_valid_request_id,
    validate_holder_control_request,
    validate_holder_control_response,
    validate_initialize_request,
    validate_sandbox_control_request,
    validate_stream_or_result_frame,
    validate_system_frame,
    validate_user_frame,
    verify_and_redact_initialize_response,
)


MAX_STDERR_RING_BYTES = 16_384
DEFAULT_FIRST_MESSAGE_WAIT_S = 120.0
DEFAULT_POST_INTERRUPT_WAIT_S = 300.0
DEFAULT_IDLE_BETWEEN_TURNS_S = 300.0
DEFAULT_DISPATCH_WALL_S = 1800.0
DEFAULT_WRITE_STALL_S = 60.0
DEFAULT_FINAL_FLUSH_STALL_S = 5.0
DEFAULT_FINAL_FLUSH_MAX_S = 30.0
DEFAULT_CHILD_WAIT_TIMEOUT_S = 2.0
DEFAULT_OUT_BUF_HIGH_WATER = 1 * 1024 * 1024
DEFAULT_TURN_OUT_BUFFER = MAX_TURN_BYTES
OVERLOAD_RETRY_WINDOW_S = 60.0
MAX_PRIORITY_NEXT_PER_TOOL_STEP = 8
CHILD_EXITED_MESSAGE = "Claude stopped unexpectedly. Please send your message again."
UNKNOWN_SERVICE_ERROR_MESSAGE = "Claude could not reach a needed service."
# Only a measured bound may exclude encrypted bytes from possible-request evidence.
# R9 with Sonnet 4.6 measured first writes without a request up to 1,801
# bytes and title HTTP requests of at least 3,792 bytes on this version.
_DISPATCH_WIRE_LIMIT_BY_VERSION = {"2.1.355": 2_048}
_WIRE_WATCHDOG_INTERVAL_S = 1.0
TURN_WALL_TIMEOUT_MESSAGE = "Claude turn timed out; please send your message again."
WRITE_STALL_MESSAGE = "Claude stopped responding while processing your message; please retry."
ACCOUNT_STOPPED_MESSAGE = "This Claude account was stopped in this session. See the terminal after you close OpenCode."
TOO_MANY_WAITING_MESSAGES = "Too many waiting messages. Claude was stopped. Send your message again."
MESSAGE_TOO_LARGE = "This message is too large. Shorten it, or compact the conversation, then send it again."
UNKNOWN_TOOL_MESSAGE = "Claude asked for a tool that does not exist here. Send your message again."
HOLDER_PROGRAM_ERROR_MESSAGE = "Claude stopped because of an internal holder error."
TOOL_CALL_EXPIRED_MESSAGE = "Claude tool call timed out; please send your message again."
STILL_ANSWERING_MESSAGE = "Claude is still answering. Please send your message again when it has finished."
_NORMAL_STOP_REFUSALS = frozenset(("claude_route_revoked", "billing_attestation_expired"))
_NON_FAULT_ACCOUNTING_REFUSALS = _NORMAL_STOP_REFUSALS | {"claude_retry_limit", "mid_dispatch_limit_reached"}
_BOUNDED_STOP_REFUSALS = {
    "sandbox_echoed_token_shape", ACCOUNT_EMAIL_BLOCKED_CODE, "missing_subscription_type",
}
# True permits transport-stop settlement without a native result.
_HOLDER_TRANSPORT_ENDS = {
    "account_email_blocked": True,
    "child_exited": False,
    "child_write_stall": True,
    "claude_overload_timeout": True,
    "claude_retry_limit": True,
    "claude_wire_stall": True,
    "e0_normal_result_exit": False,
    "eof": False,
    "first_message_timeout": True,
    "foreign_set_model_exit": True,
    "holder_program_error": False,
    "idle_timeout": True,
    "output_cap": False,
    "post_interrupt_wait_timeout": True,
    "pre_init_error_result": False,
    "priority_next_while_answering": True,
    "profile_signed_out": True,
    "provider_revoked": True,
    "refused": False,
    "sandbox_closed": True,
    "sandbox_echoed_token_shape": True,
    "sandbox_write_stall": True,
    "set_model_refused": True,
    "tool_call_expired": True,
    "turn_output_buffer_full": False,
    "turn_wall_timeout": True,
}
_LOG = logging.getLogger(__name__)
_ERR_MSG_SIGN_IN = "Claude needs you to sign in again on the host before continuing."
_ERR_MSG_LIMIT = "Claude ran out of credit. Check your Claude account before trying again."
_ERR_MSG_OVERLOADED = "Claude is still busy. Try again in a few minutes."
_ERR_MSG_MODEL = "This account cannot use the selected Claude model. Choose another model."
_ERR_MSG_OTHER = "Claude refused this request. Check your Claude account, then try again."
_ERR_MSG_INCOMPLETE = "Claude did not finish answering. Send your message again."
_ERR_MSG_INCOMPLETE_AFTER_TOOL = "Claude did not finish answering. Send a message to continue."
_ERR_MSG_SERVER = "Claude had a problem and stopped answering."
_STOP_DIAGNOSTICS = {
    None: "[ede_diagnostic] result_type=user last_content_type=n/a stop_reason=null",
    "tool_use": "[ede_diagnostic] result_type=user last_content_type=n/a stop_reason=tool_use",
}
_STOP_API_ERROR_FIELDS = frozenset({
    "result", "error", "api_error", "api_error_status", "api_error_type", "api_error_origin",
    "http_status", "status_code", "http_status_code", "error_status", "status",
})
_PLAN_LIMIT_MESSAGE = "Your Claude usage limit is reached."
_OVERLOAD_RETRY_MESSAGE = "Claude is busy. Trying again."
_UNDISPLAYED_CAP_MESSAGE = (
    "Claude reached the output limit for this answer. Ask for a shorter answer, then send your message again."
)
_OUTPUT_BUFFER_FULL_MESSAGE = "Claude stopped because OpenCode could not read the answer fast enough. Send your message again."
_OVERLOAD_STATUSES = frozenset((429, 529))
_FINAL_STATUS_MESSAGES = {
    401: _ERR_MSG_SIGN_IN,
    402: _ERR_MSG_LIMIT,
    413: MESSAGE_TOO_LARGE,
    **dict.fromkeys(_OVERLOAD_STATUSES, _ERR_MSG_OVERLOADED),
}
_PLAN_LIMIT_TYPE = re.compile(r"[a-z]+(?:_[a-z]+)*\Z", re.ASCII)
_SIGN_IN_PHRASES = (
    "oauth token has been revoked", "oauth token revoked", "oauth session expired and could not be refreshed",
    "your claude.ai login expired", "this login reached its time limit", "login expired",
)
_MODEL_REFUSAL_PHRASES = (
    "there's an issue with the selected model", "access to this model requires an access grant", "model_not_available",
)
# A word too many only brings back the general account sentence, so the list is wide.
_ACCOUNT_ERROR_WORDS = re.compile(
    r"\b(?:not (?:logged|signed) in|(?:sign|log) in again|authenticat\w*|oauth|(?:access|refresh) token|api[ -]key"
    r"|credentials?|accounts?|organizations?|your (?:org|plan)|subscriptions?|billing|credits?|(?:out of|extra) usage"
    r"|(?:usage|spend|session|weekly) limits?|(?:hit|reached) your|(?:permission|rate_limit|billing)_error"
    r"|safeguards?|usage[ _]policy)\b|/login\b"
)
_PROMPT_TOO_LONG_PHRASE = "prompt is too long"
_DNS_FAILURE_TOKENS: tuple[str, ...] = (
    "eai_again", "eai_noname", "enotfound", "getaddrinfo",
    "name or service not known", "temporary failure in name resolution", "could not resolve host",
)

_DIR_S2H = "sandbox_to_holder"
_DIR_H2S = "holder_to_sandbox"
_TYPE_CTRL_REQ = "control_request"
_TYPE_CTRL_RESP = "control_response"
_TYPE_CTRL_CANCEL = "control_cancel_request"
_TYPE_KEEP_ALIVE = "keep_alive"
_TYPE_USER = "user"
_TYPE_SYSTEM = "system"
_TYPE_RESULT = "result"
_SUB_INITIALIZE = "initialize"
_SUB_SET_MODEL = "set_model"
_SUB_APPLY_FLAG = "apply_flag_settings"
_SUB_INTERRUPT = "interrupt"
_SUB_CAN_USE_TOOL = "can_use_tool"
_SUB_MCP_MSG = "mcp_message"
_KEY_TYPE = "type"
_KEY_REQUEST = "request"
_KEY_RESPONSE = "response"
_KEY_REQUEST_ID = "request_id"
_KEY_SUBTYPE = "subtype"


class BoundedStderrRing:
    """Host-only bounded stderr ring buffer (I11: never forwarded to sandbox)."""

    def __init__(self, max_bytes: int = MAX_STDERR_RING_BYTES) -> None:
        self._max_bytes = max_bytes
        self._buf = bytearray()
        self.total_bytes = 0

    def append(self, chunk: bytes) -> None:
        if not chunk:
            return
        self.total_bytes += len(chunk)
        self._buf.extend(chunk)
        if len(self._buf) > self._max_bytes:
            del self._buf[: len(self._buf) - self._max_bytes]

    def snapshot(self) -> bytes:
        return bytes(self._buf)


@dataclass(frozen=True, slots=True)
class HolderConfig:
    """Immutable per-session configuration for one ClaudeT2cHolder."""

    holder_session_id: str
    session_alias: str
    initial_opaque_model: str
    initial_real_model: str
    allowed_opaque_models: Mapping[str, str]
    projected_models: Sequence[Mapping[str, object]]
    pinned_claude_version: str
    derived_cwd: str
    tools_enabled: bool
    exit_after_normal_result: bool
    foreign_model_labels: Mapping[str, str] = field(default_factory=dict)
    private_paths: HolderPrivatePaths = field(default_factory=HolderPrivatePaths)
    first_message_wait_s: float = DEFAULT_FIRST_MESSAGE_WAIT_S
    post_interrupt_wait_s: float = DEFAULT_POST_INTERRUPT_WAIT_S
    idle_between_turns_s: float = DEFAULT_IDLE_BETWEEN_TURNS_S
    dispatch_wall_s: float = DEFAULT_DISPATCH_WALL_S
    write_stall_s: float = DEFAULT_WRITE_STALL_S
    final_flush_stall_s: float = DEFAULT_FINAL_FLUSH_STALL_S
    final_flush_max_s: float = DEFAULT_FINAL_FLUSH_MAX_S
    child_wait_timeout_s: float = DEFAULT_CHILD_WAIT_TIMEOUT_S
    out_buf_high_water: int = DEFAULT_OUT_BUF_HIGH_WATER
    turn_out_buffer: int = DEFAULT_TURN_OUT_BUFFER
    entry_timeout_s: float = 120.0
    tool_entry_timeout_s: float = DEFAULT_TOOL_CALL_TIMEOUT_S
    email_exemption: LaunchEmailExemptionState | None = None
    on_email_filter_inactive: Callable[[], None] | None = None
    profile_label: str = ""
    query_dispatch_egress: Callable[[bool], EgressActivitySnapshot | None] | None = None
    begin_tool_wait_dispatch: Callable[[], EgressActivitySnapshot | None] | None = None
    defer_closing_result: bool = False
    explicit_output_limit: bool = False
    forward_partial_messages: bool = True
    on_route_retired: Callable[[str], None] | None = None
    on_booked_input: Callable[[int], None] | None = None


@dataclass(slots=True)
class _NativeTerminalAccounting:
    frame: dict[str, object]
    native: Mapping[str, object]
    count_failure: bool
    before_init: bool
    tool_wait_seq: int | None


@dataclass(frozen=True, slots=True)
class _OpenToolWait:
    sequence: int
    requests: frozenset[str]


@dataclass(slots=True)
class HolderOutcome:
    """Final redacted outcome of one ClaudeT2cHolder session."""

    exit_reason: str
    refusal_receipt: dict[str, str] | None = None
    route_retired: bool = False
    dropped_late_receipts: list[str] = field(default_factory=list)
    dropped_info_types: list[str] = field(default_factory=list)
    stderr_bytes_captured: int = 0
    turns_settled: int = 0
    account_email_filter_active: bool = False
    signed_out_trigger: str | None = None
    closing_result: bytes | None = field(default=None, repr=False)
    closing_output_complete: bool = True
    child_stop_confirmed: bool = False
    child_stop_unconfirmed: bool = False


@dataclass(slots=True)
class _LoopIO:
    """Non-blocking descriptors, bounded outgoing buffers, and session clocks for one holder loop."""

    sandbox_rfd: int
    sandbox_wfd: int
    c_in_fd: int
    c_out_fd: int
    c_err_fd: int
    started_at: float
    last_tick_at: float
    s_in_buf: bytearray = field(default_factory=bytearray)
    c_out_buf: bytearray = field(default_factory=bytearray)
    to_child: bytearray = field(default_factory=bytearray)
    to_sandbox: bytearray = field(default_factory=bytearray)
    s_r_open: bool = True
    s_w_open: bool = True
    c_in_open: bool = True
    c_out_open: bool = True
    c_err_open: bool = True
    seen_first_turn: bool = False
    idle_since: float | None = None
    turn_wall_elapsed: float = 0.0
    child_stall_since: float | None = None
    sandbox_stall_since: float | None = None
    input_backpressure_since: float | None = None
    stop_reason: str | None = None
    _local_reply_spans: deque[tuple[int, int]] = field(default_factory=deque, init=False)
    _local_reply_bytes: int = field(default=0, init=False)
    _sandbox_output_offset: int = field(default=0, init=False)

    def enqueue_child(self, data: bytes, now: float) -> None:
        if self.c_in_open and data:
            if not self.to_child:
                self.child_stall_since = now
            self.to_child.extend(data)

    @property
    def pending_child_output_bytes(self) -> int:
        return len(self.to_sandbox) - self._local_reply_bytes

    def enqueue_sandbox(self, data: bytes, now: float, *, local_reply: bool = False) -> None:
        if self.s_w_open and data:
            if not self.to_sandbox:
                self.sandbox_stall_since = now
            if local_reply:
                start = self._sandbox_output_offset + len(self.to_sandbox)
                end = start + len(data)
                if self._local_reply_spans and self._local_reply_spans[-1][1] == start:
                    start, _ = self._local_reply_spans.pop()
                self._local_reply_spans.append((start, end))
                self._local_reply_bytes += len(data)
            self.to_sandbox.extend(data)

    def clear_sandbox_output(self) -> None:
        self.to_sandbox.clear()
        self._local_reply_spans.clear()
        self._local_reply_bytes = 0
        self._sandbox_output_offset = 0

    def flush_sandbox(self) -> tuple[bool, bool]:
        before = len(self.to_sandbox)
        alive, progressed = _flush_nonblocking(self.sandbox_wfd, self.to_sandbox)
        if not alive:
            self.clear_sandbox_output()
        elif progressed and self._local_reply_spans:
            self._advance_sandbox_output(before - len(self.to_sandbox))
        return alive, progressed

    def _advance_sandbox_output(self, written: int) -> None:
        # Track local byte ranges in the shared FIFO without moving later ranges on every flush.
        self._sandbox_output_offset += written
        offset = self._sandbox_output_offset
        while self._local_reply_spans and self._local_reply_spans[0][0] < offset:
            start, end = self._local_reply_spans.popleft()
            self._local_reply_bytes -= min(end, offset) - start
            if end > offset:
                self._local_reply_spans.appendleft((offset, end))
                break
        if not self._local_reply_spans:
            self._sandbox_output_offset = 0


class _TurnOutputBufferFull(Exception):
    """The bounded turn output buffer has reached its limit."""


def _final_error_text(frame: Mapping[str, object]) -> str:
    """Return the lowercase text of a final error. Without a status, the entries of `errors` count as well."""
    parts = [frame.get(_TYPE_RESULT)]
    errors = frame.get("errors")
    if frame.get("api_error_status") is None and type(errors) is list:
        parts.extend(errors)
    return "\n".join(part for part in parts if type(part) is str).lower()


def classify_claude_error_message(frame: Mapping[str, object], *, finished_tool_step: bool = False) -> str:
    """Classify numeric statuses and the closed phrases on a final result."""
    status = frame.get("api_error_status")
    if type(status) is int:
        message = _FINAL_STATUS_MESSAGES.get(status)
        if message is not None:
            return message
        if 500 <= status <= 599:
            return _ERR_MSG_SERVER
        if status not in (403, 404):
            return _ERR_MSG_OTHER
    text = _final_error_text(frame)
    if any(phrase in text for phrase in _SIGN_IN_PHRASES):
        return _ERR_MSG_SIGN_IN
    if any(phrase in text for phrase in _MODEL_REFUSAL_PHRASES):
        return _ERR_MSG_MODEL
    if status is not None or _ACCOUNT_ERROR_WORDS.search(text):
        return _ERR_MSG_OTHER
    if _PROMPT_TOO_LONG_PHRASE in text:
        return MESSAGE_TOO_LARGE
    return _ERR_MSG_INCOMPLETE_AFTER_TOOL if finished_tool_step else _ERR_MSG_INCOMPLETE


def _format_plan_limit(reset: int | None, *, now: float) -> str:
    if reset is None or not now < reset <= now + 8 * 86_400:
        return f"{_PLAN_LIMIT_MESSAGE} Check your Claude account to see when it resets."
    local_now = datetime.fromtimestamp(now).astimezone()
    local_reset = datetime.fromtimestamp(reset).astimezone()
    when = local_reset.strftime("%H:%M %Z").strip()
    if local_reset.date() != local_now.date():
        when = f"on {local_reset:%b} {local_reset.day} at {when}"
        return f"{_PLAN_LIMIT_MESSAGE} It resets {when}."
    return f"{_PLAN_LIMIT_MESSAGE} It resets at {when}."


def _wait_child_bounded(proc: subprocess.Popen[bytes], *, timeout_s: float) -> None:
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            pass


def _foreign_switch_message(opaque_id: str, foreign_labels: Mapping[str, str]) -> str:
    label = foreign_labels.get(opaque_id)
    if label:
        return f"Switched to Claude ({label}). Please send your message again."
    return "Switched Claude account. Please send your message again."


def _format_refusal_user_message(refusal: T2cRefusal, *, route_retired: bool) -> str:
    if result_message := _normal_stop_result_message(refusal):
        return result_message
    if refusal.refusal_class == "compaction":
        return "Prompt text exceeds the 2 MiB Claude limit; run compaction to shorten conversation history and retry."
    if route_retired:
        return "Claude route was retired for this launch after repeated protocol violations; start a fresh `oc-sandbox` launch to resume."
    return f"Claude conversation stopped ({refusal.code}); start a new turn or relaunch if the problem persists."


def _is_normal_stop_refusal(refusal: T2cRefusal) -> bool:
    return (
        refusal.refusal_class == REFUSAL_NORMAL_STOP or refusal.code in _NORMAL_STOP_REFUSALS
        or _normal_stop_result_message(refusal) is not None
    )


def _normal_stop_result_message(refusal: T2cRefusal) -> str | None:
    if refusal.direction == _DIR_H2S and refusal.code in ("disallowed_tool_use_name", "unregistered_tool_use_name"):
        return UNKNOWN_TOOL_MESSAGE
    if refusal.direction != _DIR_S2H or refusal.message_type != _TYPE_USER:
        return None
    if refusal.code == "too_many_priority_next_frames":
        return TOO_MANY_WAITING_MESSAGES
    if refusal.code == "text_size_cap" and refusal.refusal_class == "compaction":
        return MESSAGE_TOO_LARGE
    return None


def _is_absent_subscription_type(frame: Mapping[str, object]) -> bool:
    """Return True iff an `initialize` response explicitly omits `subscriptionType` (absent or None)."""
    node: object = frame
    for key in (_KEY_RESPONSE, _KEY_RESPONSE, "account"):
        if not isinstance(node, Mapping):
            return False
        node = node.get(key)
    return isinstance(node, Mapping) and node.get("subscriptionType") is None


def _is_error_result_frame(clean: Mapping[str, object]) -> bool:
    """Return True iff OpenCode 2.3.0 reads this `result` frame as an error (excluding normal interrupts)."""
    if clean.get("is_error") is True:
        return True
    sub = clean.get(_KEY_SUBTYPE)
    return isinstance(sub, str) and sub != "success" and clean.get("stop_reason") != "interrupted"


def _is_output_cap_frame(frame: Mapping[str, object]) -> bool:
    if "error" in frame or frame.get("parent_tool_use_id") is not None:
        return False
    kind = frame.get(_KEY_TYPE)
    if kind == _TYPE_RESULT:
        return (
            frame.get(_KEY_SUBTYPE) == "success" and frame.get("is_error") is False
            and frame.get("stop_reason") == "max_tokens"
        )
    if kind == "assistant":
        message = frame.get("message")
        return isinstance(message, dict) and message.get("stop_reason") == "max_tokens"
    event = frame.get("event")
    if kind != "stream_event" or not isinstance(event, dict) or event.get(_KEY_TYPE) != "message_delta":
        return False
    delta = event.get("delta")
    return "error" not in event and isinstance(delta, dict) and "error" not in delta and delta.get("stop_reason") == "max_tokens"


def _is_opencode_tool_name(name: object) -> bool:
    return isinstance(name, str) and name.startswith("mcp__opencode__")


def _classify_assistant_tool_uses(content: object, opencode_ids: set[str] | None = None) -> tuple[bool, bool]:
    if not isinstance(content, list):
        return False, False
    has_mcp = False
    has_non_mcp = False
    for block in content:
        if isinstance(block, dict) and block.get(_KEY_TYPE) == "tool_use":
            if _is_opencode_tool_name(block.get("name")):
                has_mcp = True
                tool_id = block.get("id")
                if opencode_ids is not None and isinstance(tool_id, str):
                    opencode_ids.add(tool_id)
            else:
                has_non_mcp = True
    return has_mcp, has_non_mcp


def _classify_frame_tool_uses(clean: Mapping[str, object], opencode_ids: set[str] | None = None) -> tuple[bool, bool]:
    """Return (has_opencode_tool_use, has_non_opencode_tool_use) for a validated frame."""
    ftype = clean.get(_KEY_TYPE)
    if ftype == "stream_event":
        ev = clean.get("event")
        cb = ev.get("content_block") if isinstance(ev, dict) and ev.get(_KEY_TYPE) == "content_block_start" else None
        return _classify_assistant_tool_uses([cb], opencode_ids)
    if ftype == "assistant":
        msg = clean.get("message")
        return _classify_assistant_tool_uses(msg.get("content") if isinstance(msg, dict) else None, opencode_ids)
    return False, False


def _frame_starts_opencode_tool_use(clean: Mapping[str, object]) -> bool:
    has_mcp, has_non_mcp = _classify_frame_tool_uses(clean)
    return has_mcp and not has_non_mcp


def _local_can_use_tool_deny(request_id: str) -> bytes:
    return encode_t2c_line({
        _KEY_TYPE: _TYPE_CTRL_RESP,
        _KEY_RESPONSE: {
            _KEY_SUBTYPE: "success",
            _KEY_REQUEST_ID: request_id,
            _KEY_RESPONSE: {"behavior": "deny", "message": "Permission prompts are handled in OpenCode."},
        },
    })


def _typed_error_frame(code: str, message: str) -> bytes:
    return encode_t2c_line({_KEY_TYPE: "holder_error", "code": code, "message": message})


def _read_nonblocking(fd: int, size: int) -> tuple[bytes, bool]:
    try:
        chunk = os.read(fd, size)
    except BlockingIOError:
        return b"", False
    except OSError:
        return b"", True
    return chunk, not chunk


def _flush_nonblocking(fd: int, buf: bytearray) -> tuple[bool, bool]:
    """Attempt one non-blocking write from buf. Returns (fd_alive, made_progress)."""
    try:
        written = os.write(fd, buf)
    except BlockingIOError:
        return True, False
    except OSError:
        buf.clear()
        return False, False
    del buf[:written]
    return True, written > 0


def _drain_buffer_lines(buf: bytearray, *, direction: str, handler: Callable[[bytes], bool]) -> bool:
    if len(buf) > MAX_LINE_BYTES and b"\n" not in buf:
        rclass = "upstream" if direction == _DIR_H2S else "sandbox"
        raise T2cRefusal("line_size_invalid", direction=direction, refusal_class=rclass)
    while b"\n" in buf:
        idx = buf.index(b"\n") + 1
        raw = bytes(buf[:idx])
        del buf[:idx]
        if not handler(raw):
            return False
    return True


class ClaudeT2cHolder:
    """Supervises one pinned `claude` child over non-blocking stdio NDJSON enforcing I1-I11, (e0)/(b), and M1c/M1d."""

    def __init__(
        self,
        config: HolderConfig,
        *,
        strike_tracker: JobStrikeTracker | None = None,
        byte_budget: StreamByteBudget | None = None,
        clock: Callable[[], float] = time.monotonic,
        on_turn_claim: Callable[[str], None] | None = None,
        on_mid_dispatch_recheck: Callable[[str], bool | None] | None = None,
        on_turn_settle: Callable[[Mapping[str, object], bool], None] | None = None,
        on_credential_leak: Callable[[T2cRefusal], None] | None = None,
        on_verdict_pending: Callable[[], None] | None = None,
        on_turn_state: Callable[[bool], None] | None = None,
        consume_egress_refusal: Callable[[], tuple[str, str] | None] | None = None,
        query_egress_snapshot: Callable[[bool], EgressActivitySnapshot | None] | None = None,
        token_canaries: Sequence[str] = (),
    ) -> None:
        self._cfg = config
        self._strikes = JobStrikeTracker() if strike_tracker is None else strike_tracker
        self._budget = StreamByteBudget() if byte_budget is None else byte_budget
        self._clock = clock
        self._correlator = ReplyCorrelator(
            entry_timeout_s=config.entry_timeout_s,
            tool_entry_timeout_s=config.tool_entry_timeout_s,
        )
        self._keepalive = KeepAliveTracker()
        self._tripwire = PrivatePathTripwire(config.private_paths)
        self._token_tripwire = TokenShapeTripwire(canaries=token_canaries)
        self._stderr_tripwire = TokenShapeTripwire(canaries=token_canaries)
        self._email_filter = AccountEmailFilter(exemption=config.email_exemption)
        self._on_email_filter_inactive = config.on_email_filter_inactive
        self._on_turn_claim = on_turn_claim
        self._on_mid_dispatch_recheck = on_mid_dispatch_recheck
        self._on_turn_settle = on_turn_settle
        self._on_credential_leak = on_credential_leak
        self._on_verdict_pending = on_verdict_pending
        self._on_turn_state = on_turn_state
        self._consume_egress_refusal = consume_egress_refusal
        self._query_egress_snapshot = query_egress_snapshot
        self._query_dispatch_egress = config.query_dispatch_egress
        self._dispatch_possible_send = True
        self._dispatch_tool_wait_seq: int | None = None
        self._previous_claim_finished = True
        self._post_stop_egress: EgressActivitySnapshot | None = None
        self._running_subprocess = False
        self._terminal_accounting: _NativeTerminalAccounting | None = None
        self._lifetime_usage = (
            ClaudeLifetimeUsage()
            if query_egress_snapshot is not None and config.pinned_claude_version == CLAUDE_WIRE_COUNT_VERSION
            else None
        )
        self._wire_settlement: ClaudeStepUsage | None = None
        self._wire_settlement_at: int | None = None
        self._wire_safe_point: str | None = None
        self._wire_stop_reconciled = False
        self._tool_request_messages: dict[str, str] = {}
        self._next_wire_watchdog_poll = 0.0
        self._highest_live_message_connections = 0
        self._drained_terminal_refusal = False

        self._active_opaque_model = config.initial_opaque_model
        self._active_real_model = config.initial_real_model
        self._init_req_id: str | None = None
        self._init_done = False
        self._init_mode: str = ""
        self._expect_opencode_mcp = False
        self._report_opencode_mcp = False
        self._manifest_tools: frozenset[str] | None = None
        self._registered_hooks: dict[str, str] = {}
        self._discovered_tools: frozenset[str] | None = None
        self._interrupt_in_flight = False
        self._pending_turn_interrupts: set[str] = set()
        self._turn_interrupt_accepted = False
        self._interrupted_tool_wait_seq: int | None = None
        self._interrupted_message_id: str | None = None
        self._completed_tool_message: str | None = None
        self._opencode_tool_ids: set[str] = set()
        self._tool_replies_handed = 0
        self._open_tool_wait: _OpenToolWait | None = None
        self._post_interrupt_deadline: float | None = None
        self._turn_claim_open = False
        self._tool_step_window = False
        self._tool_step_next_count = 0
        self._last_step_usage: tuple[int, int] | None = None
        self._current_step_msg_id: str | None = None
        self._seen_assistant_msg_ids: set[str] = set()
        self._step_usage_records = ClaudeStepUsageRecords()
        self._answer_usage: dict[str, int] = {}
        self._answer_message_id: str | None = None
        self._last_forwarded_stream_id: str | None = None
        self._delivered_answer_message_id: str | None = None
        self._answering_model: str | None = None
        self._plan_limited = False
        self._plan_reset: int | None = None
        self._overload_started: float | None = None
        self._overload_notice_sent = False
        self.unreserved_call_seen = False
        self.unreserved_retry_free: bool | None = None
        self.unreserved_wire_attempts: tuple[int, int] | None = None  # Paid and free attempts.
        self._finished_tool_step = False
        self._drained_telemetry_fault = False
        self._step_stream_started = False
        self._step_delta_tool_use_final = False
        self._step_message_stopped = False
        self._step_assistant_tool_seen = False
        self._step_nonstream_tool_stop = False
        self._step_assistant_complete = False
        self._step_final_usage: tuple[int, int] | None = None
        self._tool_result_handed_to_child = False
        self._turn_disqualified_tool_wait_eof = False
        self._tool_wait_egress_snapshot: EgressActivitySnapshot | None = None
        self._verdict_pending_token: str | None = None
        self._verdict_pending_block_index: int | None = None
        self._verdict_pending_field: str = ""
        self._verdict_pending_frames: int = 0
        self._verdict_pending_deadline: float | None = None
        self._stderr = BoundedStderrRing()
        self._outcome = HolderOutcome(exit_reason="eof")

    @property
    def active_real_model(self) -> str:
        return self._active_real_model

    @property
    def reservation_models(self) -> tuple[str, ...]:
        return (self._active_real_model,)

    @property
    def stderr_snapshot(self) -> bytes:
        return self._stderr.snapshot()

    def consume_step_usage(self) -> tuple[int, int] | None:
        usage = self._last_step_usage
        self._last_step_usage = None
        self._current_step_msg_id = None
        return usage

    def consume_call_usage(self, *, input_bound: int | None = None) -> ClaudeStepUsage:
        observed = self._step_usage_records.consume()
        if self._wire_settlement is not None:
            observed, self._wire_settlement = self._wire_settlement, None
            if input_bound is not None:
                self._step_usage_records.remember_paid_claim(
                    observed, input_bound=input_bound, wire=self._wire_settlement_at,
                )
        if self._lifetime_usage is not None:
            self._lifetime_usage.settle_claim(observed)
            self._record_wire_progress()
        return observed

    def snapshot_call_usage(self) -> ClaudeStepUsage:
        return self._wire_settlement or self._step_usage_records.snapshot()

    @property
    def has_call_usage(self) -> bool:
        return self._step_usage_records.has_calls

    @property
    def has_unfinished_call(self) -> bool:
        return self._step_usage_records.has_unfinished_call

    def _possible_dispatch(self, snap: EgressActivitySnapshot | None) -> bool:
        if self._dispatch_tool_wait_seq is not None:
            return not self._tool_wait_proves_no_send(snap, self._dispatch_tool_wait_seq)
        if snap is None or snap.dispatch_fresh_bytes is None or snap.dispatch_reused_bytes is None:
            return True
        measured_limit = _DISPATCH_WIRE_LIMIT_BY_VERSION.get(self._cfg.pinned_claude_version, 0)
        return max(snap.dispatch_fresh_bytes, snap.dispatch_reused_bytes) > measured_limit

    def _capture_dispatch_egress(self, *, begin: bool) -> None:
        if self._lifetime_usage is not None:
            return
        if begin:
            self._dispatch_tool_wait_seq = None
            self._dispatch_possible_send = not self._previous_claim_finished
            self._post_stop_egress = None
        if self._dispatch_possible_send:
            return
        try:
            snap = self._query_dispatch_egress(begin) if self._query_dispatch_egress is not None else None
        except (OSError, ValueError):
            snap = None
        self._dispatch_possible_send = self._possible_dispatch(snap)

    def _capture_post_stop_dispatch(self) -> None:
        if not self._dispatch_possible_send:
            snap = self._post_stop_egress
            self._dispatch_possible_send = self._possible_dispatch(snap if snap is not None and snap.workers_drained else None)

    def _check_native_retry(self, frame: Mapping[str, object], *, draining: bool) -> bool:
        if frame.get(_KEY_TYPE) != _TYPE_SYSTEM or frame.get(_KEY_SUBTYPE) != "api_retry":
            return False
        if frame.get(_KEY_SESSION_ID) != self._cfg.holder_session_id:
            raise T2cRefusal("session_id_mismatch", direction=_DIR_H2S, message_type="system", field=_KEY_SESSION_ID,
                             refusal_class="upstream")
        if not self._turn_claim_open:
            self.unreserved_retry_free = native_claude_refusal_is_free(frame)
            raise T2cRefusal("retry_without_claim", direction=_DIR_H2S, message_type="system", refusal_class="upstream")
        if self._lifetime_usage is not None:
            return self._check_wire_retry(frame, draining=draining)
        if not draining:
            self._capture_dispatch_egress(begin=False)
        unproven = self._step_usage_records.observe_retry(
            frame, possible_send=self._dispatch_possible_send, after_tool_wait=self._dispatch_tool_wait_seq is not None,
        )
        if not draining and self._verdict_pending_token is None and unproven:
            field = "http_status" if native_claude_http_status(frame) is not None else ""
            raise T2cRefusal("claude_retry_limit", direction=_DIR_H2S, message_type="system", field=field, refusal_class="limit")
        return True

    def _record_wire_progress(self) -> None:
        counts = self._lifetime_usage
        assert counts is not None
        snap = self._post_stop_egress
        if snap is None:
            snap = self._capture_egress_snapshot(revoke=False)
        counts.observe_progress(None if snap is None else snap.message_connections)

    def _wire_unexplained(self, wire: int | None, observed: ClaudeStepUsage) -> int | None:
        assert self._lifetime_usage is not None
        was_consistent = not self._lifetime_usage.counter_inconsistent
        result = self._lifetime_usage.unexplained(wire, observed)
        if was_consistent and self._lifetime_usage.counter_inconsistent:
            _LOG.warning("Claude message connection counter disagrees with native call telemetry.")
        return result

    def _check_wire_retry(self, frame: Mapping[str, object], *, draining: bool) -> bool:
        counts = self._lifetime_usage
        assert counts is not None
        started = self._step_usage_records.observe_wire_retry(frame)
        snap = self._post_stop_egress if draining else self._capture_egress_snapshot(revoke=False)
        wire = None if snap is None else snap.message_connections
        refused = native_claude_refusal_is_free(frame)
        counts.observe_retry(wire, refused=refused and not started)
        if not draining:
            unexplained = self._wire_unexplained(wire, self._step_usage_records.snapshot())
            exhausted = counts.refused - counts.booked_refused >= MAX_FREE_CLAUDE_REQUESTS
            if self._verdict_pending_token is None and (exhausted or (not refused and unexplained != 0)):
                field = "http_status" if native_claude_http_status(frame) is not None else ""
                raise T2cRefusal("claude_retry_limit", direction=_DIR_H2S, message_type="system", field=field, refusal_class="limit")
        return True

    def _reset_tool_wait_state(self, *, handed_tool_result: bool = False) -> None:
        self._step_stream_started = False
        self._step_delta_tool_use_final = False
        self._step_message_stopped = False
        self._step_assistant_tool_seen = False
        self._step_nonstream_tool_stop = False
        self._step_assistant_complete = False
        self._step_final_usage = None
        self._tool_result_handed_to_child = handed_tool_result
        self._tool_wait_egress_snapshot = None

    def _disqualify_tool_wait_eof(self) -> None:
        self._turn_disqualified_tool_wait_eof = True
        self._reset_tool_wait_state(handed_tool_result=True)

    def _capture_egress_snapshot(self, *, revoke: bool) -> EgressActivitySnapshot | None:
        if self._query_egress_snapshot is None:
            return None
        try:
            snap = self._query_egress_snapshot(revoke)
        except Exception:
            return None
        if not revoke and self._lifetime_usage is not None and snap is not None and snap.message_connections is not None:
            self._highest_live_message_connections = max(self._highest_live_message_connections, snap.message_connections)
        if revoke and snap is not None and snap.workers_drained:
            self._post_stop_egress = snap
        return snap

    def _maybe_complete_tool_wait_step(self) -> None:
        if (
            not self._turn_claim_open
            or self._turn_disqualified_tool_wait_eof
            or self._interrupt_in_flight
            or self._tool_result_handed_to_child
            or self._step_assistant_complete
            or self._last_step_usage is None
            or not self._step_assistant_tool_seen
        ):
            return
        if self._step_stream_started:
            if not (self._step_delta_tool_use_final and self._step_message_stopped):
                return
        elif not self._step_nonstream_tool_stop:
            return
        self._step_assistant_complete = True
        self._step_final_usage = self._last_step_usage
        if self._lifetime_usage is None:
            snap = self._capture_egress_snapshot(revoke=False)
            self._tool_wait_egress_snapshot = snap if (snap is not None and snap.is_idle()) else None

    def process_sandbox_line(self, raw_line: bytes, *, write_child: Callable[[bytes], None], write_sandbox: Callable[[bytes], None]) -> bool:
        """Process one NDJSON line from sandbox. Returns False when the session must exit cleanly."""
        if self._verdict_pending_token is not None:
            return True
        now = self._clock()
        self._budget.record_to_holder(len(raw_line))
        frame = decode_t2c_line(raw_line, direction=_DIR_S2H, max_bytes=MAX_LINE_BYTES)
        ftype = frame.get(_KEY_TYPE)
        if ftype == _TYPE_CTRL_REQ:
            return self._handle_sandbox_ctrl_req(frame, now=now, write_child=write_child, write_sandbox=write_sandbox)
        if ftype == _TYPE_KEEP_ALIVE:
            write_child(encode_t2c_line(self._keepalive.check(frame, now=now)))
            return True
        if not self._init_done:
            raise T2cRefusal("sandbox_frame_before_initialize", direction=_DIR_S2H, message_type=str(ftype))
        if ftype == _TYPE_CTRL_RESP:
            return self._handle_sandbox_ctrl_resp(frame, now=now, write_child=write_child, write_sandbox=write_sandbox)
        if ftype == _TYPE_USER:
            return self._handle_sandbox_user(frame, now=now, write_child=write_child, write_sandbox=write_sandbox)
        if ftype == _TYPE_CTRL_CANCEL:
            req_id = frame.get(_KEY_REQUEST_ID)
            if set(frame) != {_KEY_TYPE, _KEY_REQUEST_ID} or type(req_id) is not str:
                raise T2cRefusal("invalid_cancel_request", direction=_DIR_S2H, message_type=_TYPE_CTRL_CANCEL)
            self._correlator.cancel_request(req_id, now=now)
            self._reset_tool_wait_state(handed_tool_result=True)
            write_child(encode_t2c_line(frame))
            return True
        raise T2cRefusal("disallowed_sandbox_frame", direction=_DIR_S2H, message_type=str(ftype))

    def _handle_sandbox_ctrl_req(
        self, frame: Mapping[str, object], *, now: float,
        write_child: Callable[[bytes], None], write_sandbox: Callable[[bytes], None],
    ) -> bool:
        req = frame.get(_KEY_REQUEST)
        if type(req) is dict and req.get(_KEY_SUBTYPE) == _SUB_INITIALIZE:
            self._handle_initialize_request(frame, write_child=write_child)
            return True
        if not self._init_done:
            raise T2cRefusal("sandbox_control_before_initialize", direction=_DIR_S2H, message_type=_TYPE_CTRL_REQ)
        possible_models, allowed = self._sandbox_effort_capabilities(req)
        try:
            req_id, sub, canonical, foreign_opaque = validate_sandbox_control_request(
                frame, allowed_opaque_models=self._cfg.allowed_opaque_models, supported_efforts=allowed,
            )
        except UnsupportedEffortLevel as refusal:
            self._write_effort_refusal(refusal.request_id, possible_models, allowed, write_sandbox)
            return True
        if foreign_opaque is not None:
            write_sandbox(encode_control_error_response(req_id, _foreign_switch_message(foreign_opaque, self._cfg.foreign_model_labels)))
            self._outcome.exit_reason = "foreign_set_model_exit"
            return False
        if sub == _SUB_INTERRUPT:
            self._interrupt_turn(now)
        self._correlator.register_sandbox_request(req_id, sub)
        if sub == _SUB_INTERRUPT and self._turn_claim_open:
            self._pending_turn_interrupts.add(req_id)
        if sub == _SUB_SET_MODEL:
            self._correlator.consume_sandbox_request(req_id)
            if canonical[_KEY_REQUEST]["model"] == self._active_real_model:
                write_sandbox(encode_t2c_line({
                    _KEY_TYPE: _TYPE_CTRL_RESP,
                    _KEY_RESPONSE: {_KEY_SUBTYPE: "success", _KEY_REQUEST_ID: req_id, _KEY_RESPONSE: {}},
                }))
                return True
            write_sandbox(encode_control_error_response(req_id, _HOLDER_CONTROL_ERROR_MESSAGES[_SUB_SET_MODEL]))
            self._outcome.exit_reason = "set_model_refused"
            return False
        write_child(encode_t2c_line(canonical))
        return True

    def _handle_initialize_request(
        self, frame: Mapping[str, object], *, write_child: Callable[[bytes], None],
    ) -> None:
        if self._init_req_id is not None or self._init_done:
            raise T2cRefusal("duplicate_initialize", direction=_DIR_S2H, message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE)
        # Known before the check, so that a refusal can answer the request instead of only closing the stream.
        request_id = frame.get(_KEY_REQUEST_ID)
        self._init_req_id = request_id if is_valid_request_id(request_id) else None
        validated = validate_initialize_request(frame, tools_enabled=self._cfg.tools_enabled)
        self._init_req_id = validated.request_id
        self._init_mode = validated.mode
        self._expect_opencode_mcp = validated.has_opencode_mcp
        self._report_opencode_mcp = validated.declares_opencode_mcp
        self._manifest_tools = validated.manifest_tools
        if validated.pre_hook_id and validated.post_hook_id:
            self._registered_hooks = {validated.pre_hook_id: "PreToolUse", validated.post_hook_id: "PostToolUse"}
        self._email_filter.observe_pre_init_request(validated.frame)
        write_child(encode_t2c_line(validated.frame))

    def _sandbox_effort_capabilities(self, req: object) -> tuple[tuple[str, ...], tuple[str, ...]]:
        if not isinstance(req, dict) or type(req) is not dict or req.get(_KEY_SUBTYPE) != _SUB_APPLY_FLAG:
            return (), ()
        return self.reservation_models, CLAUDE_MODEL_EFFORTS.get(self._active_real_model, ())

    def _write_effort_refusal(
        self, req_id: str, possible_models: tuple[str, ...], allowed: tuple[str, ...],
        write_sandbox: Callable[[bytes], None],
    ) -> None:
        self._correlator.register_sandbox_request(req_id, _SUB_APPLY_FLAG)
        self._correlator.consume_sandbox_request(req_id)
        model_name = None
        if len(possible_models) == 1 and allowed:
            model_name = format_model_name("claude", possible_models[0])
        write_sandbox(encode_control_error_response(req_id, format_effort_refusal(allowed, model_name)))

    def _interrupt_turn(self, now: float) -> None:
        if self._turn_claim_open:
            self._interrupt_in_flight = True
            self._interrupted_message_id = self._step_usage_records.latest_message_id
            self._interrupted_tool_wait_seq = self._current_tool_wait_seq(now) or self._interrupted_tool_wait_seq
        self._tool_step_window = False
        self._tool_step_next_count = 0
        self._reset_tool_wait_state(handed_tool_result=True)
        self._correlator.cancel_all_in_flight(now=now)

    def _handle_active_turn_user(
        self, clean: Mapping[str, object], *, is_next: bool, now: float,
        write_child: Callable[[bytes], None], write_sandbox: Callable[[bytes], None],
    ) -> bool:
        if is_next and (self._tool_step_window or self._correlator.has_active_tools_call(now=now)):
            if self._tool_step_next_count >= MAX_PRIORITY_NEXT_PER_TOOL_STEP:
                raise T2cRefusal("too_many_priority_next_frames", direction=_DIR_S2H, message_type=_TYPE_USER)
            self._tool_step_next_count += 1
            self._reset_tool_wait_state(handed_tool_result=True)
            self._token_tripwire.record_sandbox_tree(clean)
            self._email_filter.observe_sandbox_user_frame(clean)
            write_child(encode_t2c_line(clean))
            return True
        if is_next:
            self._outcome.exit_reason = "priority_next_while_answering"
            write_sandbox(_typed_error_frame("priority_next_while_answering", STILL_ANSWERING_MESSAGE))
            return False
        raise T2cRefusal("user_while_turn_active", direction=_DIR_S2H, message_type=_TYPE_USER)

    def _set_turn_claim_open(self, active: bool) -> None:
        if self._turn_claim_open != active:
            self._turn_claim_open = active
            if not active:
                self._pending_turn_interrupts.clear()
                self._turn_interrupt_accepted = False
            elif self._lifetime_usage is not None:
                self._next_wire_watchdog_poll = self._clock() + CLAUDE_MESSAGE_SILENCE_S
            if self._on_turn_state is not None:
                self._on_turn_state(active)

    def _handle_sandbox_user(
        self, frame: Mapping[str, object], *, now: float,
        write_child: Callable[[bytes], None], write_sandbox: Callable[[bytes], None],
    ) -> bool:
        stripped, had_media = strip_user_media_blocks(frame)
        clean = validate_user_frame(stripped)
        self._post_interrupt_deadline = None
        is_next = clean.get("priority") == "next"
        if self._turn_claim_open:
            return self._handle_active_turn_user(
                clean, is_next=is_next, now=now, write_child=write_child, write_sandbox=write_sandbox,
            )
        if had_media:
            write_sandbox(encode_error_result_line(USER_MEDIA_UNSUPPORTED_MESSAGE, session_id=self._cfg.session_alias))
            return True
        self._budget.reset_turn()
        self._last_step_usage = None
        self._current_step_msg_id = None
        self._seen_assistant_msg_ids.clear()
        self._step_usage_records = ClaudeStepUsageRecords()
        self._answer_usage.clear()
        self._answer_message_id = None
        self._last_forwarded_stream_id = None
        self._delivered_answer_message_id = None
        self._answering_model = None
        self._plan_limited = False
        self._plan_reset = None
        self._overload_started = None
        self._overload_notice_sent = False
        self._interrupted_tool_wait_seq = None
        self._interrupted_message_id = None
        self._completed_tool_message = None
        self._open_tool_wait = None
        self._tool_request_messages.clear()
        self._wire_safe_point = None
        self._opencode_tool_ids.clear()
        self._tool_replies_handed = 0
        self._finished_tool_step = False
        self._turn_disqualified_tool_wait_eof = False
        self._reset_tool_wait_state(handed_tool_result=False)
        if self._on_turn_claim is not None:
            self._on_turn_claim("user")
        self._capture_dispatch_egress(begin=True)
        self._set_turn_claim_open(True)
        self._token_tripwire.record_sandbox_tree(clean)
        self._email_filter.observe_sandbox_user_frame(clean)
        write_child(encode_t2c_line(clean))
        return True

    def _handle_sandbox_ctrl_resp(
        self, frame: Mapping[str, object], *, now: float,
        write_child: Callable[[bytes], None], write_sandbox: Callable[[bytes], None],
    ) -> bool:
        sanitized = omit_tool_result_media(frame)
        correlated = self._correlator.correlate_sandbox_response(sanitized, now=now)
        if correlated.action == "drop_late_cancelled":
            self._outcome.dropped_late_receipts.append(correlated.receipt_code)
            return True
        if correlated.action == "expired_tool_reply":
            self._outcome.exit_reason = "tool_call_expired"
            write_sandbox(_typed_error_frame("tool_call_expired", TOOL_CALL_EXPIRED_MESSAGE))
            return False
        if correlated.discovered_tools is not None:
            if self._correlator.init_predicate_passed:
                raise T2cRefusal(
                    "post_init_tools_list_refused",
                    direction=_DIR_S2H,
                    message_type=_TYPE_CTRL_RESP,
                    subtype="tools/list",
                    refusal_class="sandbox",
                )
            self._discovered_tools = correlated.discovered_tools
        # The correlator validated the request ID inside the response envelope.
        response = sanitized[_KEY_RESPONSE]
        assert isinstance(response, dict)
        request_id = response[_KEY_REQUEST_ID]
        assert isinstance(request_id, str)
        if correlated.triggers_upstream:
            self._admit_tool_reply(request_id=request_id)
        self._tool_request_messages.pop(request_id, None)
        self._token_tripwire.record_sandbox_tree(correlated.canonical_frame)
        self._email_filter.observe_sandbox_control_response(correlated.canonical_frame)
        write_child(encode_t2c_line(correlated.canonical_frame))
        self._tool_replies_handed += int(correlated.answers_tool)
        self._close_completed_tool_window(now)
        return True

    def _admit_tool_reply(self, *, request_id: object = None) -> None:
        self._finished_tool_step |= self._step_assistant_complete
        self._reset_tool_wait_state(handed_tool_result=True)
        if self._on_mid_dispatch_recheck is not None:
            if self._lifetime_usage is not None and self._wire_settlement is not None:
                belongs_to_current_call = (
                    isinstance(request_id, str) and self._tool_request_messages.get(request_id) == self._wire_safe_point
                )
                if not belongs_to_current_call:
                    self._wire_settlement = None
            prior_finished = self.has_call_usage and not self._step_usage_records.snapshot().incomplete
            if self._on_mid_dispatch_recheck("mid_dispatch_reply") is True:
                self._previous_claim_finished = prior_finished
                self._finished_tool_step = True
                if self._dispatch_tool_wait_seq is None:
                    self._capture_dispatch_egress(begin=True)
        self._set_turn_claim_open(True)

    @staticmethod
    def _run_token_check(check_fn: Callable[[], None], echo_ref: T2cRefusal | None) -> T2cRefusal | None:
        try:
            check_fn()
        except T2cRefusal as ref:
            if ref.code != "sandbox_echoed_token_shape":
                raise
            return ref if echo_ref is None else echo_ref
        return echo_ref

    def _enter_verdict_pending(self, token_prefix: str, *, block_index: int | None, field: str, now: float) -> None:
        self._verdict_pending_token = token_prefix
        self._verdict_pending_block_index = block_index
        self._verdict_pending_field = field
        self._verdict_pending_frames = 1
        self._verdict_pending_deadline = now + VERDICT_PENDING_TIMEOUT_S
        if self._on_verdict_pending is not None:
            self._on_verdict_pending()

    def _clear_verdict_pending(self) -> None:
        self._verdict_pending_token = None
        self._verdict_pending_block_index = None
        self._verdict_pending_field = ""
        self._verdict_pending_frames = 0
        self._verdict_pending_deadline = None

    def _finalize_verdict_pending(
        self, token: str, *, extra_text: str = "", extra_frame: Mapping[str, object],
        extra_raw: bytes | None = None, message_type: str,
    ) -> None:
        self._clear_verdict_pending()
        echo_ref = self._run_token_check(
            lambda: self._token_tripwire.decide_pending_token(token, message_type=message_type, field="verdict_pending"),
            None,
        )
        if extra_text:
            echo_ref = self._run_token_check(
                lambda: self._token_tripwire.check_text(extra_text, message_type=message_type, field="remainder"),
                echo_ref,
            )
        if extra_raw is not None:
            echo_ref = self._run_token_check(
                lambda: self._token_tripwire.check_text(extra_raw.decode("utf-8", errors="replace"), message_type=message_type, field="raw_line"),
                echo_ref,
            )
        echo_ref = self._run_token_check(
            lambda: self._token_tripwire.check_tree(extra_frame, message_type=message_type, field="frame"),
            echo_ref,
        )
        assert echo_ref is not None
        raise echo_ref

    def _scan_pending_rest(self, obj: Mapping[str, object], *, message_type: str, field: str) -> None:
        try:
            self._run_token_check(
                lambda: self._token_tripwire.check_tree(obj, message_type=message_type, field=field),
                None,
            )
        except T2cRefusal:
            self._clear_verdict_pending()
            raise

    def _consume_pending_delta_chunk(self, ev: Mapping[str, object], frame: Mapping[str, object]) -> None:
        rest = self._frame_without_stream_strings(frame, ev, "delta", (self._verdict_pending_field,))
        self._scan_pending_rest(rest, message_type="stream_event", field="pending_rest")
        delta = ev.get("delta")
        if not isinstance(delta, dict):
            return
        val = delta.get(self._verdict_pending_field)
        if type(val) is not str or not val:
            return
        idx = 0
        while idx < len(val) and _TOKEN_CHAR_RE.match(val[idx]):
            idx += 1
        assert self._verdict_pending_token is not None
        self._verdict_pending_token += val[:idx]
        if len(self._verdict_pending_token) > VERDICT_PENDING_MAX_TOKEN_CHARS:
            self._clear_verdict_pending()
            raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type="stream_event", field="verdict_pending_cap", refusal_class="upstream")
        if self._token_tripwire._matches_any_canary(self._verdict_pending_token):
            self._clear_verdict_pending()
            raise T2cRefusal("session_canary_leaked", direction=_DIR_H2S, message_type="stream_event", field="verdict_pending_canary", refusal_class="upstream")
        remainder = val[idx:]
        if remainder:
            self._finalize_verdict_pending(
                self._verdict_pending_token,
                extra_text=remainder,
                extra_frame=rest,
                message_type="stream_event",
            )

    def _advance_verdict_pending(self, raw_line: bytes, frame: Mapping[str, object], *, now: float) -> bool:
        self._verdict_pending_frames += 1
        if (
            self._verdict_pending_deadline is not None and now > self._verdict_pending_deadline
            or self._verdict_pending_frames > VERDICT_PENDING_MAX_FRAMES
        ):
            self._clear_verdict_pending()
            raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type="stream_event", field="verdict_pending_limit", refusal_class="upstream")
        ftype = frame.get(_KEY_TYPE)
        if ftype in ("assistant", _TYPE_RESULT):
            assert self._verdict_pending_token is not None
            self._finalize_verdict_pending(
                self._verdict_pending_token, extra_raw=raw_line, extra_frame=frame, message_type=str(ftype),
            )
        ev = frame.get("event") if ftype == "stream_event" else None
        if not isinstance(ev, dict):
            self._scan_pending_rest(frame, message_type=str(ftype), field="pending_drop")
            return True
        ev_type = ev.get(_KEY_TYPE)
        if ev_type == "content_block_delta" and ev.get("index") == self._verdict_pending_block_index:
            self._consume_pending_delta_chunk(ev, frame)
            return True
        if ev_type in ("content_block_stop", "message_stop") or (
            ev_type in ("content_block_start", "content_block_delta")
            and ev.get("index") != self._verdict_pending_block_index
        ):
            assert self._verdict_pending_token is not None
            self._finalize_verdict_pending(
                self._verdict_pending_token, extra_raw=raw_line, extra_frame=frame, message_type="stream_event",
            )
        self._scan_pending_rest(frame, message_type="stream_event", field="pending_drop")
        return True

    def _scan_stream_text_fields(
        self, container: object, keys: tuple[str, ...], *, block_index: int | None, now: float,
    ) -> tuple[T2cRefusal | None, bool]:
        if not isinstance(container, dict):
            return None, False
        echo_ref: T2cRefusal | None = None
        pending_info: tuple[str, str] | None = None
        for key in keys:
            val = container.get(key)
            if type(val) is str and val:
                pending: list[str | None] = [None]
                def _run(k=key, v=val, p=pending):
                    p[0] = self._token_tripwire.check_stream_delta(v, message_type="stream_event", field=k)
                echo_ref = self._run_token_check(_run, echo_ref)
                if pending[0] is not None:
                    if pending_info is not None:
                        raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type="stream_event", field=key, refusal_class="upstream")
                    pending_info = (pending[0], key)
        if pending_info is not None:
            self._enter_verdict_pending(pending_info[0], block_index=block_index, field=pending_info[1], now=now)
            return None, True
        return echo_ref, False

    def _scan_child_stream_delta_tokens(self, ev: Mapping[str, object], *, now: float) -> tuple[T2cRefusal | None, bool]:
        ev_type = ev.get(_KEY_TYPE)
        block_index = ev.get("index") if type(ev.get("index")) is int else None
        if ev_type in ("message_start", "content_block_start"):
            self._token_tripwire.reset_stream()
            if ev_type == "content_block_start":
                return self._scan_stream_text_fields(ev.get("content_block"), ("text", "thinking"), block_index=block_index, now=now)
            return None, False
        if ev_type == "content_block_delta":
            return self._scan_stream_text_fields(ev.get("delta"), ("text", "partial_json", "thinking", "signature"), block_index=block_index, now=now)
        return None, False

    @staticmethod
    def _frame_without_stream_strings(
        frame: Mapping[str, object], ev: Mapping[str, object], container_key: str, fields: tuple[str, ...],
    ) -> dict[str, object]:
        """Return a copy of frame omitting ONLY string values of active stream fields under event[container_key]."""
        out = dict(frame)
        clean_ev = dict(ev)
        container = ev.get(container_key)
        if isinstance(container, dict):
            clean_ev[container_key] = {
                k: v for k, v in container.items()
                if not (k in fields and type(v) is str)
            }
        out["event"] = clean_ev
        return out

    def _scan_stream_text_frame(
        self, frame: Mapping[str, object], ev: Mapping[str, object], ev_type: str, ftype_str: str, *, now: float,
    ) -> bool:
        container_key = "content_block" if ev_type == "content_block_start" else "delta"
        stream_fields = ("text", "thinking") if ev_type == "content_block_start" else ("text", "partial_json", "thinking", "signature")
        rest = self._frame_without_stream_strings(frame, ev, container_key, stream_fields)
        echo_ref = self._run_token_check(
            lambda: self._token_tripwire.check_tree(rest, message_type=ftype_str, field="frame"),
            None,
        )
        delta_echo, entered_pending = self._scan_child_stream_delta_tokens(ev, now=now)
        if entered_pending:
            return True
        echo_ref = delta_echo if echo_ref is None else echo_ref
        if echo_ref is not None:
            raise echo_ref
        return False

    def _scan_child_frame_tokens(self, raw_line: bytes, frame: Mapping[str, object], ftype: object, *, now: float) -> bool:
        """Scan child frame for leaks. Returns True iff frame entered verdict_pending and must be dropped."""
        ftype_str = str(ftype)
        ev = frame.get("event") if ftype == "stream_event" else None
        ev_type = ev.get(_KEY_TYPE) if isinstance(ev, dict) else None
        if ev_type in ("content_block_delta", "content_block_start"):
            assert isinstance(ev, dict)
            return self._scan_stream_text_frame(frame, ev, str(ev_type), ftype_str, now=now)
        echo_ref = self._run_token_check(
            lambda: self._token_tripwire.check_text(
                raw_line.decode("utf-8", errors="replace"),
                message_type=ftype_str,
                field="raw_line",
                streaming=False,
            ),
            None,
        )
        echo_ref = self._run_token_check(
            lambda: self._token_tripwire.check_tree(frame, message_type=ftype_str, field="frame"),
            echo_ref,
        )
        if isinstance(ev, dict):
            self._scan_child_stream_delta_tokens(ev, now=now)
        if echo_ref is not None:
            # Ruling §2: allow validated `user` tool-result replay frames when 100% of matches are known sandbox echoes.
            if ftype == _TYPE_USER:
                return False
            raise echo_ref
        return False

    def _decode_child_line(self, raw_line: bytes) -> dict[str, object]:
        try:
            return decode_t2c_line(raw_line, direction=_DIR_H2S, max_bytes=MAX_LINE_BYTES)
        except T2cRefusal:
            if self._verdict_pending_token is not None:
                self._clear_verdict_pending()
                raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type="stream_event", field="verdict_pending_parse", refusal_class="upstream") from None
            raise

    def _handle_child_ctrl_cancel(self, frame: Mapping[str, object], *, now: float, write_sandbox: Callable[[bytes], None]) -> bool:
        req_id = frame.get(_KEY_REQUEST_ID)
        if set(frame) != {_KEY_TYPE, _KEY_REQUEST_ID} or type(req_id) is not str:
            raise T2cRefusal("invalid_holder_cancel_request", direction=_DIR_H2S, message_type=_TYPE_CTRL_CANCEL, refusal_class="upstream")
        withdrawing_tool = req_id in self._correlator.open_tool_or_hook_requests(now=now)
        if self._correlator.cancel_holder_request(req_id, now=now):
            self._tool_request_messages.pop(req_id, None)
            write_sandbox(encode_t2c_line({_KEY_TYPE: _TYPE_CTRL_CANCEL, _KEY_REQUEST_ID: req_id}))
            if withdrawing_tool:
                self._roll_if_no_tool_request(now)
        else:
            self._outcome.dropped_info_types.append("child_cancel_unmatched")
        return True

    def _inspect_child_accounting(self, frame: Mapping[str, object]) -> tuple[bool, T2cRefusal | None]:
        try:
            native_retry = self._check_native_retry(frame, draining=False)
            if not native_retry:
                if self._apply_booked_wire_view(frame, draining=False):
                    return True, None
                self._roll_before_native_start(frame)
                self._observe_decoded_usage(frame)
        except T2cRefusal as refusal:
            if refusal.refusal_class != REFUSAL_NORMAL_STOP and refusal.code not in _NON_FAULT_ACCOUNTING_REFUSALS:
                self._drained_telemetry_fault = True
            return False, refusal
        return native_retry, None

    def _apply_booked_wire_view(self, frame: Mapping[str, object], *, draining: bool) -> bool:
        counts = self._lifetime_usage
        if counts is None or frame.get(_KEY_SESSION_ID) != self._cfg.holder_session_id:
            return False
        wire = None
        records = self._step_usage_records
        if records.has_anonymous_bookings and not counts.counter_inconsistent and records.is_new_root_start(frame):
            snap = self._post_stop_egress if draining else self._capture_egress_snapshot(revoke=False)
            wire = None if snap is None else snap.message_connections
        booked, extra_input = records.apply_booked_view(frame, wire)
        if extra_input and self._cfg.on_booked_input is not None:
            self._cfg.on_booked_input(extra_input)
            if not draining:
                raise T2cRefusal("claude_route_revoked", direction="host", refusal_class=REFUSAL_NORMAL_STOP)
        return booked

    def _roll_native_claim(self) -> None:
        if self._on_mid_dispatch_recheck is not None and self._on_mid_dispatch_recheck("native_followup"):
            # Claude can already have sent its follow-up by this event.
            self._previous_claim_finished = False
            self._capture_dispatch_egress(begin=True)

    def _roll_before_native_start(self, frame: Mapping[str, object]) -> None:
        records = self._step_usage_records
        if (
            not self._turn_claim_open or not records.has_calls or frame.get(_KEY_SESSION_ID) != self._cfg.holder_session_id
            or not records.is_new_root_start(frame) or records.snapshot().incomplete
        ):
            return
        try:
            self._roll_native_claim()
        except T2cRefusal:
            self._observe_decoded_usage(frame, draining=True)
            raise

    def _reset_for_stream_start(self, frame: Mapping[str, object]) -> None:
        event = frame.get("event")
        if not isinstance(event, dict) or event.get(_KEY_TYPE) != "message_start":
            return
        if frame.get("parent_tool_use_id") is not None:
            self._disqualify_tool_wait_eof()
            return
        self._completed_tool_message = None
        self._open_tool_wait = None
        self._wire_safe_point = None
        self._interrupted_tool_wait_seq = None
        self._opencode_tool_ids.clear()
        self._tool_replies_handed = 0
        self._budget.reset_model_call()
        self._tool_step_window = False
        self._tool_step_next_count = 0
        self._last_step_usage = None
        self._current_step_msg_id = None
        self._reset_tool_wait_state(handed_tool_result=False)

    def process_child_line(self, raw_line: bytes, *, write_child: Callable[[bytes], None], write_sandbox: Callable[[bytes], None]) -> bool:
        """Process one NDJSON line from child `claude`. Returns False when (e0) exits cleanly."""
        now = self._clock()
        frame = self._decode_child_line(raw_line)
        current_stream = self._step_usage_records.is_current_root_stream(frame)
        native_retry, accounting_refusal = self._inspect_child_accounting(frame)
        if self._verdict_pending_token is not None:
            keep = self._advance_verdict_pending(raw_line, frame, now=now)
            return keep and not (
                self._turn_claim_open and frame.get(_KEY_SESSION_ID) == self._cfg.holder_session_id
                and _is_output_cap_frame(frame)
            )
        ftype = frame.get(_KEY_TYPE)
        if self._scan_child_frame_tokens(raw_line, frame, ftype, now=now):
            return True
        # A credential verdict takes precedence over a billing or retry refusal.
        if accounting_refusal is not None:
            raise accounting_refusal
        if native_retry:
            self._observe_overload_retry(frame, now=now, write_sandbox=write_sandbox)
            return True
        if current_stream:
            self._reset_for_stream_start(frame)
        self._budget.record_to_sandbox(len(raw_line))
        if ftype == "rate_limit_event":
            self._observe_rate_limit(frame)
            return True
        if ftype == _TYPE_CTRL_RESP:
            return self._handle_child_ctrl_resp(frame, write_sandbox=write_sandbox)
        if ftype == _TYPE_CTRL_CANCEL:
            return self._handle_child_ctrl_cancel(frame, now=now, write_sandbox=write_sandbox)
        if ftype == _TYPE_SYSTEM:
            return self._handle_child_system(frame, write_sandbox=write_sandbox)
        if ftype == _TYPE_CTRL_REQ:
            return self._handle_child_ctrl_req(frame, now=now, write_child=write_child, write_sandbox=write_sandbox)
        return self._handle_child_stream_or_result(frame, now=now, write_sandbox=write_sandbox, current_stream=current_stream)

    def _observe_decoded_usage(self, frame: Mapping[str, object], *, draining: bool = False) -> None:
        kind = frame.get(_KEY_TYPE)
        event = frame.get("event")
        call_event = kind == "stream_event" and isinstance(event, dict) and event.get(_KEY_TYPE) in (
            "message_start", "message_delta", "message_stop",
        )
        if kind == "assistant" or call_event:
            if frame.get(_KEY_SESSION_ID) != self._cfg.holder_session_id:
                raise T2cRefusal("session_id_mismatch", direction=_DIR_H2S, message_type=str(kind),
                                 field=_KEY_SESSION_ID, refusal_class="upstream")
            if not self._turn_claim_open and call_event and event.get(_KEY_TYPE) == "message_start":
                message = event.get("message")
                self.unreserved_call_seen = not isinstance(message, dict) or message.get("model") != "<synthetic>"
            self._record_native_usage_progress(frame, draining=draining)

    def _record_native_usage_progress(self, frame: Mapping[str, object], *, draining: bool) -> None:
        records = self._step_usage_records
        sample_progress = self._lifetime_usage is not None and not draining and self._turn_claim_open
        finished = len(records.snapshot().completed) if sample_progress else 0
        records.observe(frame, claim_open=self._turn_claim_open, draining=draining or self._verdict_pending_token is not None)
        if sample_progress and len(records.snapshot().completed) > finished:
            self._record_wire_progress()

    def _observe_rate_limit(self, frame: Mapping[str, object]) -> None:
        if not self._turn_claim_open or frame.get(_KEY_SESSION_ID) != self._cfg.holder_session_id:
            return
        info = frame.get("rate_limit_info")
        kind = info.get("rateLimitType") if isinstance(info, dict) else None
        self._plan_limited = (
            isinstance(info, dict) and info.get("status") == "rejected" and isinstance(kind, str)
            and len(kind) <= 32 and _PLAN_LIMIT_TYPE.fullmatch(kind) is not None
        )
        reset = info.get("resetsAt") if self._plan_limited else None
        self._plan_reset = reset if type(reset) is int else None

    def _observe_overload_retry(
        self, frame: Mapping[str, object], *, now: float, write_sandbox: Callable[[bytes], None],
    ) -> None:
        if native_claude_http_status(frame) not in _OVERLOAD_STATUSES:
            return
        if self._overload_started is None:
            self._overload_started = now
        if self._allows_answer_notices() and not self._overload_notice_sent:
            self._overload_notice_sent = True
            write_sandbox(self._assistant_notice(_OVERLOAD_RETRY_MESSAGE))

    def _assistant_notice(self, text: str, usage: dict[str, int] | None = None) -> bytes:
        message_id = str(uuid.uuid4())
        return encode_t2c_line({
            "type": "assistant", "session_id": self._cfg.session_alias, "parent_tool_use_id": None,
            "uuid": message_id,
            "message": {
                "id": message_id, "type": "message", "role": "assistant", "model": self._active_opaque_model,
                "content": [{"type": "text", "text": text}],
                "stop_reason": None, "stop_sequence": None, "usage": complete_token_usage(usage),
            },
        })

    def _emit_email_flushes(
        self, items: Sequence[tuple[int, str, str]], write_sandbox: Callable[[bytes], None],
    ) -> None:
        if not self._cfg.forward_partial_messages:
            return
        for idx, field_name, text in items:
            flush_frame = self._email_filter.build_flush_frame(
                session_alias=self._cfg.session_alias,
                block_index=idx,
                field_name=field_name,
                text=text,
            )
            write_sandbox(encode_t2c_line(flush_frame))

    def _check_outbound_email_frame(self, clean: Mapping[str, object], *, message_type: str) -> None:
        self._email_filter.check_tree(clean, message_type=message_type, field="frame")
        self._email_filter.check_text(
            encode_t2c_line(clean).decode("utf-8"),
            message_type=message_type,
            field="raw_line",
        )

    def _filter_block_start_email(self, clean: dict[str, object], ev: dict[str, object]) -> None:
        idx = ev["index"]
        assert type(idx) is int
        rest = self._frame_without_stream_strings(clean, ev, "content_block", _CONTENT_BLOCK_START_FIELDS)
        self._check_outbound_email_frame(rest, message_type="stream_event")
        cb = ev["content_block"]
        assert type(cb) is dict
        for fld in _CONTENT_BLOCK_START_FIELDS:
            val = cb.get(fld)
            if type(val) is str and val:
                cb[fld] = self._email_filter.feed_stream(idx, fld, val)

    def _filter_block_delta_email(self, clean: dict[str, object], ev: dict[str, object]) -> bool:
        idx = ev["index"]
        assert type(idx) is int
        rest = self._frame_without_stream_strings(clean, ev, "delta", _DELTA_STREAM_FIELDS)
        self._check_outbound_email_frame(rest, message_type="stream_event")
        delta = ev["delta"]
        assert type(delta) is dict
        fld = _FIELD_BY_DELTA_TYPE[str(delta[_KEY_TYPE])]
        val = delta[fld]
        assert type(val) is str
        emitted = self._email_filter.feed_stream(idx, fld, val)
        if not emitted:
            return False
        delta[fld] = emitted
        return True

    def _apply_email_filter_to_stream_event(
        self, clean: dict[str, object], *, write_sandbox: Callable[[bytes], None],
    ) -> bool:
        ev = clean["event"]
        assert type(ev) is dict
        ev_type = ev[_KEY_TYPE]
        if ev_type == "message_start":
            self._email_filter.reset_message()
            self._check_outbound_email_frame(clean, message_type="stream_event")
            return True
        if ev_type == "content_block_start":
            self._filter_block_start_email(clean, ev)
            return True
        if ev_type == "content_block_delta":
            return self._filter_block_delta_email(clean, ev)
        if ev_type == "content_block_stop":
            idx = ev["index"]
            assert type(idx) is int
            self._check_outbound_email_frame(clean, message_type="stream_event")
            self._emit_email_flushes(self._email_filter.flush_index(idx), write_sandbox)
            return True
        self._check_outbound_email_frame(clean, message_type="stream_event")
        if ev_type != "ping":
            self._emit_email_flushes(self._email_filter.flush_all(), write_sandbox)
        return True

    def _handle_child_ctrl_resp(self, frame: Mapping[str, object], *, write_sandbox: Callable[[bytes], None]) -> bool:
        resp = frame.get(_KEY_RESPONSE)
        req_id = resp.get(_KEY_REQUEST_ID) if type(resp) is dict else None
        if self._init_req_id is not None and not self._init_done and req_id == self._init_req_id:
            self._handle_initialize_response(frame, write_sandbox=write_sandbox)
            return True
        if type(req_id) is not str:
            raise T2cRefusal("invalid_holder_response_id", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, refusal_class="upstream")
        expected_sub = self._correlator.consume_sandbox_request(req_id)
        clean = validate_holder_control_response(
            frame, expected_subtype=expected_sub, private_paths=self._cfg.private_paths,
            opaque_model_id=self._active_opaque_model,
        )
        self._check_outbound_email_frame(clean, message_type=_TYPE_CTRL_RESP)
        success = clean[_KEY_RESPONSE][_KEY_SUBTYPE] == "success"
        write_sandbox(encode_t2c_line(clean))
        if expected_sub == _SUB_INTERRUPT and req_id in self._pending_turn_interrupts:
            self._pending_turn_interrupts.remove(req_id)
            if success:
                self._turn_interrupt_accepted = True
        return True

    def _handle_initialize_response(
        self, frame: Mapping[str, object], *, write_sandbox: Callable[[bytes], None],
    ) -> None:
        try:
            redacted = verify_and_redact_initialize_response(
                frame, expected_request_id=self._init_req_id,
                pinned_claude_version=self._cfg.pinned_claude_version,
                projected_models=self._cfg.projected_models,
            )
        except T2cRefusal as ref:
            if ref.code == "missing_subscription_type" and _is_absent_subscription_type(frame):
                self._outcome.signed_out_trigger = "initialize_missing_subscription"
            raise
        active = self._email_filter.configure_from_initialize_frame(frame)
        self._outcome.account_email_filter_active = active
        if not active and self._on_email_filter_inactive is not None:
            self._on_email_filter_inactive()
        self._check_outbound_email_frame(redacted, message_type=_TYPE_CTRL_RESP)
        self._init_done = True
        write_sandbox(encode_t2c_line(redacted))

    def _expected_init_tools(self) -> frozenset[str]:
        if not self._expect_opencode_mcp:
            return frozenset()
        if self._discovered_tools is not None:
            return self._discovered_tools
        return self._manifest_tools if self._manifest_tools is not None else frozenset()

    def _handle_child_system(self, frame: Mapping[str, object], *, write_sandbox: Callable[[bytes], None]) -> bool:
        if self._correlator.init_predicate_passed:
            expected_tools = self._correlator.frozen_tools or frozenset()
        else:
            expected_tools = self._expected_init_tools()
        clean = validate_system_frame(
            frame,
            expected_holder_session=self._cfg.holder_session_id,
            session_alias=self._cfg.session_alias,
            expected_real_model=self._active_real_model,
            opaque_model_id=self._active_opaque_model,
            pinned_claude_version=self._cfg.pinned_claude_version,
            expected_tools=expected_tools,
            expect_opencode_mcp=self._expect_opencode_mcp,
            derived_cwd=self._cfg.derived_cwd,
            drop_log=self._outcome.dropped_info_types,
            report_opencode_mcp=self._report_opencode_mcp,
        )
        if clean is None:
            return True
        if not self._init_done:
            raise T2cRefusal("system_init_before_initialize", direction=_DIR_H2S, message_type=_TYPE_SYSTEM, subtype="init", refusal_class="upstream")
        self._correlator.mark_init_predicate_passed(tools=expected_tools, manifest_tools=self._manifest_tools)
        self._check_outbound_email_frame(clean, message_type=_TYPE_SYSTEM)
        write_sandbox(encode_t2c_line(clean))
        return True

    def _check_child_ctrl_pre_init(self, req: object, *, init_ready: bool) -> None:
        if init_ready or not isinstance(req, dict):
            return
        sub_raw = req.get(_KEY_SUBTYPE)
        if sub_raw == "hook_callback":
            raise T2cRefusal("hook_callback_before_init_predicate", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=sub_raw, refusal_class="upstream")
        msg_raw = req.get("message")
        if sub_raw == _SUB_MCP_MSG and isinstance(msg_raw, dict) and msg_raw.get("method") in ("tools/call", _KEY_NOTIF_CANCEL):
            raise T2cRefusal("mcp_call_before_init_predicate", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=str(msg_raw.get("method")), refusal_class="upstream")

    def _handle_child_ctrl_req(
        self, frame: Mapping[str, object], *, now: float,
        write_child: Callable[[bytes], None], write_sandbox: Callable[[bytes], None],
    ) -> bool:
        req = frame.get(_KEY_REQUEST)
        req_id_raw = frame.get(_KEY_REQUEST_ID)
        if type(req) is dict and req.get(_KEY_SUBTYPE) == _SUB_CAN_USE_TOOL and type(req_id_raw) is str:
            try:
                write_child(_local_can_use_tool_deny(req_id_raw))
            except OSError:
                pass
            raise T2cRefusal("can_use_tool_refused", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_CAN_USE_TOOL, refusal_class="upstream")
        init_ready = self._init_done and self._correlator.init_predicate_passed
        self._check_child_ctrl_pre_init(req, init_ready=init_ready)
        if type(req) is dict and req.get(_KEY_SUBTYPE) == _SUB_MCP_MSG and not self._expect_opencode_mcp:
            # Claude was given no server: not even a request for tool names may reach OpenCode.
            raise T2cRefusal("mcp_message_without_server", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_MCP_MSG, refusal_class="upstream")
        allowed = (self._correlator.frozen_tools or frozenset()) if init_ready else frozenset()
        req_id, sub, clean = validate_holder_control_request(
            frame,
            allowed_tools=allowed,
            registered_hook_ids=self._registered_hooks,
            expected_holder_session=self._cfg.holder_session_id,
            session_alias=self._cfg.session_alias,
            derived_cwd=self._cfg.derived_cwd,
            tripwire=self._tripwire,
        )
        self._check_outbound_email_frame(clean, message_type=_TYPE_CTRL_REQ)
        self._register_native_tool_control(req_id, sub, clean[_KEY_REQUEST], native_request=req, now=now)
        self._capture_tool_wait_dispatch(now)
        write_sandbox(encode_t2c_line(clean))
        return True

    def _register_native_tool_control(
        self, req_id: str, sub: str, inner: Mapping, *, native_request: object, now: float,
    ) -> None:
        if sub == _SUB_MCP_MSG:
            msg = inner["message"]
            meth = msg["method"]
            jrpc_id = msg["params"]["requestId"] if meth == _KEY_NOTIF_CANCEL else msg.get("id")
            self._correlator.register_holder_mcp_request(
                request_id=req_id, method=meth, jsonrpc_id=jrpc_id, now=now,
            )
            if meth == "tools/call" and self._mcp_targets_current_tool(native_request):
                self._associate_wire_tool_request(req_id)
            if meth == _KEY_NOTIF_CANCEL:
                self._roll_if_no_tool_request(now)
        else:
            hook_inp = inner["input"]
            self._correlator.register_holder_hook_callback(
                request_id=req_id, callback_id=inner["callback_id"],
                hook_event=hook_inp["hook_event_name"], tool_use_id=inner["tool_use_id"], now=now,
            )
            if inner["tool_use_id"] in self._opencode_tool_ids:
                self._associate_wire_tool_request(req_id)

    def _mcp_targets_current_tool(self, request: object) -> bool:
        # The canonical frame strips _meta. Use the validated native envelope
        # only to match an existing tool ID, and never relay the metadata.
        message = request.get("message") if isinstance(request, dict) else None
        params = message.get("params") if isinstance(message, dict) else None
        meta = params.get("_meta") if isinstance(params, dict) else None
        tool_id = meta.get("claudecode/toolUseId") if isinstance(meta, dict) else None
        return isinstance(tool_id, str) and tool_id in self._opencode_tool_ids

    def _record_message_start_usage(self, ev: Mapping[str, object]) -> None:
        pair = extract_claude_usage_pair(ev)
        if pair is None:
            return
        msg = ev.get("message")
        msg_id = msg.get("id") if isinstance(msg, dict) else None
        self._last_step_usage = pair
        self._current_step_msg_id = msg_id if type(msg_id) is str else None

    def _record_message_delta_usage(self, ev: Mapping[str, object]) -> None:
        ev_usage = ev.get("usage")
        out_tok = ev_usage.get("output_tokens") if isinstance(ev_usage, dict) else None
        if type(out_tok) is int and out_tok >= 0:
            prev_in = self._last_step_usage[0] if self._last_step_usage is not None else 0
            self._last_step_usage = (prev_in, out_tok)
            delta = ev.get("delta")
            if isinstance(delta, dict) and delta.get("stop_reason") == "tool_use":
                self._step_delta_tool_use_final = True

    def _record_stream_event_usage(self, ev: Mapping[str, object]) -> None:
        ev_type = ev.get(_KEY_TYPE)
        if ev_type == "message_start":
            self._step_stream_started = True
            self._record_message_start_usage(ev)
        elif ev_type == "message_delta":
            self._record_message_delta_usage(ev)
        elif ev_type == "message_stop":
            self._step_message_stopped = True
            self._maybe_complete_tool_wait_step()

    def _record_assistant_tool_use_signal(self, clean: Mapping[str, object], msg: object) -> None:
        if not _frame_starts_opencode_tool_use(clean):
            return
        self._step_assistant_tool_seen = True
        if not self._step_stream_started and isinstance(msg, dict) and msg.get("stop_reason") == "tool_use":
            self._step_nonstream_tool_stop = True
        self._maybe_complete_tool_wait_step()

    def _record_assistant_usage(self, clean: Mapping[str, object]) -> None:
        if "error" in clean:
            self._reset_tool_wait_state(handed_tool_result=True)
            return
        pair = extract_claude_usage_pair(clean)
        if pair is None:
            return
        msg = clean.get("message")
        msg_id = msg.get("id") if isinstance(msg, dict) else None
        if type(msg_id) is str and msg_id in self._seen_assistant_msg_ids:
            if self._last_step_usage is not None:
                self._last_step_usage = (self._last_step_usage[0], max(self._last_step_usage[1], pair[1]))
            self._record_assistant_tool_use_signal(clean, msg)
            return
        if type(msg_id) is str and msg_id != self._current_step_msg_id:
            self._reset_tool_wait_state(handed_tool_result=False)
        if type(msg_id) is str:
            self._seen_assistant_msg_ids.add(msg_id)
        if self._last_step_usage is not None and msg_id == self._current_step_msg_id:
            self._last_step_usage = (pair[0], max(self._last_step_usage[1], pair[1]))
        else:
            self._last_step_usage = pair
            self._current_step_msg_id = msg_id if type(msg_id) is str else None
        self._record_assistant_tool_use_signal(clean, msg)

    def _filter_and_write_stream_or_result(
        self, clean: dict[str, object], *, write_sandbox: Callable[[bytes], None], stopped: bool = False,
    ) -> bool:
        if clean[_KEY_TYPE] == "stream_event":
            if not self._apply_email_filter_to_stream_event(clean, write_sandbox=write_sandbox):
                return False
            if not self._cfg.forward_partial_messages:
                return True
        else:
            self._check_outbound_email_frame(clean, message_type=str(clean[_KEY_TYPE]))
            if clean[_KEY_TYPE] in ("assistant", _TYPE_RESULT):
                self._emit_email_flushes(self._email_filter.flush_all(), write_sandbox)
        if clean[_KEY_TYPE] == _TYPE_RESULT:
            return self._write_native_result(clean, write_sandbox=write_sandbox, stopped=stopped)
        if clean[_KEY_TYPE] == "assistant" and "error" in clean:
            message = clean["message"]
            assert isinstance(message, dict)
            message["content"] = []
        write_sandbox(encode_t2c_line(clean))
        self._remember_forwarded_child_frame(clean)
        return True

    def _remember_forwarded_child_frame(self, frame: Mapping[str, object]) -> None:
        if frame[_KEY_TYPE] == "assistant":
            self._record_delivered_answer(frame)
            return
        if frame[_KEY_TYPE] != "stream_event" or "parent_tool_use_id" not in frame or frame["parent_tool_use_id"] is not None:
            return
        event = frame["event"]
        assert isinstance(event, dict)
        if event[_KEY_TYPE] == "message_start":
            message = event["message"]
            assert isinstance(message, dict)
            stream_id = message.get("id")
            self._last_forwarded_stream_id = stream_id if isinstance(stream_id, str) else None

    def _record_delivered_answer(self, frame: Mapping[str, object]) -> None:
        message = frame.get("message")
        if (
            not isinstance(message, dict)
            or self._answer_message_id is None
            or message.get("id") != self._answer_message_id
            or frame.get("parent_tool_use_id") is not None
            or "error" in frame
            or message.get("stop_reason") not in ("end_turn", "stop_sequence", "max_tokens", "refusal")
        ):
            return
        content = message.get("content")
        if isinstance(content, list) and any(
            isinstance(block, dict) and block.get(_KEY_TYPE) == "text" and block.get("text") for block in content
        ):
            self._delivered_answer_message_id = self._answer_message_id

    def _result_answer_usage(self, clean: Mapping[str, object]) -> dict[str, int]:
        native_usage = clean.get("usage")
        if not self._answer_usage and not self._finished_tool_step and clean.get("num_turns") == 1 and isinstance(native_usage, dict):
            return native_usage
        return self._answer_usage

    def _result_for_client(self, clean: Mapping[str, object]) -> dict[str, object]:
        usage = self._result_answer_usage(clean)
        has_call = self._answer_message_id is not None or bool(usage)
        wire = {**clean, "num_turns": int(has_call), "usage": complete_token_usage(usage)}
        if _is_error_result_frame(clean) and wire.get("stop_reason") == "max_tokens":
            wire["stop_reason"] = None
        return wire

    def _write_native_result(
        self, clean: dict[str, object], *, write_sandbox: Callable[[bytes], None], stopped: bool,
    ) -> bool:
        if not _is_error_result_frame(clean):
            self._write_answering_model_notice(write_sandbox)
        result = self._result_for_client(clean)
        if stopped:
            result.update(subtype="success", is_error=False, stop_reason="interrupted", result="")
            result.pop("errors", None)
        line = encode_t2c_line(result)
        if self._cfg.exit_after_normal_result:
            self._write_closing_result(line, write_sandbox=write_sandbox)
        else:
            write_sandbox(line)
        return True

    def _allows_answer_notices(self) -> bool:
        return self._init_mode == "primary" and not self._cfg.explicit_output_limit

    def _write_answering_model_notice(self, write_sandbox: Callable[[bytes], None]) -> None:
        model = self._answering_model
        if (
            not self._allows_answer_notices() or model is None
            or not model.startswith("claude-") or model == self._active_real_model
        ):
            return
        display = format_model_name("claude", model) if model in APPROVED_CLAUDE_MODELS else "another Claude model"
        write_sandbox(self._assistant_notice(
            f"Claude answered with {display}.", {**self._answer_usage, "output_tokens": 0},
        ))

    def _write_closing_result(self, line: bytes, *, write_sandbox: Callable[[bytes], None]) -> None:
        if self._cfg.defer_closing_result:
            self._outcome.closing_result = line
        else:
            write_sandbox(line)

    def _classify_error_result_message(self, frame: Mapping[str, object]) -> str:
        if self._plan_limited and type(status := frame.get("api_error_status")) is int and status == 429:
            return _format_plan_limit(self._plan_reset, now=time.time())
        err_msg = classify_claude_error_message(frame, finished_tool_step=self._finished_tool_step)
        if err_msg == _ERR_MSG_SIGN_IN:
            self._outcome.signed_out_trigger = "auth_error_result"
            return format_signed_out_message(self._cfg.profile_label)
        return err_msg

    def _is_measured_stop_result(self, frame: Mapping[str, object]) -> bool:
        reason = frame.get("stop_reason")
        return (
            self._turn_claim_open
            and self._turn_interrupt_accepted
            and frame.get(_KEY_SUBTYPE) == "error_during_execution"
            and frame.get("is_error") is True
            and "stop_reason" in frame
            and reason in (None, "tool_use")
            and frame.get("errors") == [_STOP_DIAGNOSTICS[reason]]
            and _STOP_API_ERROR_FIELDS.isdisjoint(frame)
        )

    def _handle_child_stream_or_result(
        self, frame: Mapping[str, object], *, now: float, write_sandbox: Callable[[bytes], None],
        current_stream: bool = False,
    ) -> bool:
        init_ready = self._init_done and self._correlator.init_predicate_passed
        allowed = self._correlator.frozen_tools if init_ready else frozenset()
        clean = validate_stream_or_result_frame(
            frame,
            expected_holder_session=self._cfg.holder_session_id,
            session_alias=self._cfg.session_alias,
            opaque_model_id=self._active_opaque_model,
            real_model_slug=self._active_real_model,
            allowed_tools=allowed,
            tripwire=self._tripwire,
            private_paths=self._cfg.private_paths,
            drop_log=self._outcome.dropped_info_types,
        )
        if clean is None:
            return True
        stopped = False
        if clean[_KEY_TYPE] == _TYPE_RESULT:
            error_result = _is_error_result_frame(clean)
            if error_result:
                stopped = init_ready and self._is_measured_stop_result(frame)
                if stopped:
                    self._check_outbound_email_frame(clean, message_type=_TYPE_RESULT)
                apply_error_result_message(clean, self._classify_error_result_message(frame))
            if stopped or not error_result:
                self._outcome.signed_out_trigger = None
        if not init_ready:
            return self._handle_pre_init_output(clean, native=frame, now=now, write_sandbox=write_sandbox)
        return self._forward_initialized_child_output(
            frame, clean, now=now, write_sandbox=write_sandbox, current_stream=current_stream, stopped=stopped,
        )

    def _forward_initialized_child_output(
        self, frame: Mapping[str, object], clean: dict[str, object], *, now: float,
        write_sandbox: Callable[[bytes], None], current_stream: bool, stopped: bool,
    ) -> bool:
        current_step = self._record_current_step_view(frame, clean, current_stream=current_stream)
        if current_step:
            self._record_answer_usage(frame, clean)
        if self._stop_at_output_cap(frame, clean, current_step=current_step, write_sandbox=write_sandbox):
            return False
        if not self._filter_and_write_stream_or_result(clean, write_sandbox=write_sandbox, stopped=stopped):
            return True
        if clean[_KEY_TYPE] != _TYPE_RESULT:
            if current_step:
                self._update_completed_tool_window(now)
            return True
        return self._settle_result_frame(clean, native=frame, now=now)

    def _stop_at_output_cap(
        self, frame: Mapping[str, object], clean: Mapping[str, object], *,
        current_step: bool, write_sandbox: Callable[[bytes], None],
    ) -> bool:
        result = clean[_KEY_TYPE] == _TYPE_RESULT
        if not self._turn_claim_open or not (current_step or result) or not _is_output_cap_frame(frame):
            return False
        if clean[_KEY_TYPE] == "assistant":
            # A complete assistant-only cap frame already carries the answer.
            self._filter_and_write_stream_or_result(clean, write_sandbox=write_sandbox)
        else:
            self._check_outbound_email_frame(clean, message_type=str(clean[_KEY_TYPE]))
            self._emit_email_flushes(self._email_filter.flush_all(), write_sandbox)
        if result:
            self._answer_usage = self._result_answer_usage(clean)
        self._outcome.exit_reason = "output_cap"
        return True

    def _record_answer_usage(self, frame: Mapping[str, object], clean: Mapping[str, object]) -> None:
        source = frame.get("event") if frame[_KEY_TYPE] == "stream_event" else frame
        projected = clean.get("event") if clean[_KEY_TYPE] == "stream_event" else clean
        if not isinstance(source, Mapping) or not isinstance(projected, Mapping):
            return
        message = source.get("message")
        if isinstance(message, dict):
            message_id = message.get("id")
            if isinstance(message_id, str) and message_id != self._answer_message_id:
                self._answer_usage.clear()
                self._answer_message_id = message_id
                self._overload_started = None
            model = message.get("model")
            self._answering_model = model if isinstance(model, str) else None
        clean_message = projected.get("message")
        usage = clean_message.get("usage") if isinstance(clean_message, dict) else projected.get("usage")
        if isinstance(usage, dict):
            for key, value in usage.items():
                self._answer_usage[key] = max(value, self._answer_usage.get(key, 0))

    def _record_current_step_view(
        self, frame: Mapping[str, object], clean: Mapping[str, object], *, current_stream: bool,
    ) -> bool:
        records = self._step_usage_records
        if not self._turn_claim_open:
            if clean[_KEY_TYPE] == "assistant" and not records.has_native_history:
                self._last_step_usage = extract_claude_usage_pair(clean)
            return False
        if current_stream or records.is_current_root_assistant(frame):
            self._observe_post_init_step_frame(clean)
            return True
        if clean.get("parent_tool_use_id") is not None or "error" in clean:
            self._disqualify_tool_wait_eof()
        return False

    def _update_completed_tool_window(self, now: float) -> None:
        if self._step_usage_records.latest_stop_reason != "tool_use" or self.has_unfinished_call:
            return
        self._completed_tool_message = self._step_usage_records.latest_message_id
        self._close_completed_tool_window(now)
        self._capture_tool_wait_dispatch(now)
        self._roll_if_no_tool_request(now)

    def _observe_post_init_step_frame(self, clean: Mapping[str, object]) -> None:
        opencode_ids = self._opencode_tool_ids if self._turn_claim_open and clean.get("parent_tool_use_id") is None else None
        has_mcp_tool, has_non_mcp_tool = _classify_frame_tool_uses(clean, opencode_ids)
        if self._turn_claim_open and has_non_mcp_tool:
            self._disqualify_tool_wait_eof()
        if clean.get("parent_tool_use_id") is not None:
            self._disqualify_tool_wait_eof()
            return
        if self._turn_claim_open and has_mcp_tool and not has_non_mcp_tool:
            self._tool_step_window = True
        if clean[_KEY_TYPE] == "stream_event" and isinstance(clean.get("event"), dict):
            self._record_stream_event_usage(clean["event"])
        elif clean[_KEY_TYPE] == "assistant":
            self._record_assistant_usage(clean)

    def _handle_pre_init_output(
        self, clean: Mapping[str, object], *, native: Mapping[str, object], now: float, write_sandbox: Callable[[bytes], None],
    ) -> bool:
        if clean[_KEY_TYPE] == _TYPE_RESULT and _is_error_result_frame(clean):
            self._check_outbound_email_frame(clean, message_type=_TYPE_RESULT)
            self._emit_email_flushes(self._email_filter.flush_all(), write_sandbox)
            self._write_pre_init_control_error(str(clean[_TYPE_RESULT]), write_sandbox)
            self._write_closing_result(encode_t2c_line(self._result_for_client(clean)), write_sandbox=write_sandbox)
            self._interrupt_in_flight = False
            self._tool_step_window = False
            self._tool_step_next_count = 0
            self._turn_disqualified_tool_wait_eof = False
            self._reset_tool_wait_state(handed_tool_result=False)
            self._correlator.cancel_all_in_flight(now=now)
            if self._turn_claim_open:
                self._prepare_native_accounting(clean, native, user_interrupted=False, before_init=True)
            self._outcome.turns_settled += 1
            self._outcome.exit_reason = "pre_init_error_result"
            return False
        raise T2cRefusal("output_before_init_predicate", direction=_DIR_H2S, message_type=str(clean[_KEY_TYPE]), refusal_class="upstream")

    def _capture_tool_wait_dispatch(self, now: float) -> None:
        if self._lifetime_usage is not None:
            self._evaluate_wire_tool_wait(now)
            return
        begin = self._cfg.begin_tool_wait_dispatch
        if begin is None or self._completed_tool_message is None:
            return
        waiting = self._correlator.open_tool_or_hook_requests(now=now)
        if not waiting:
            return
        if self._open_tool_wait is not None:
            self._open_tool_wait = replace(self._open_tool_wait, requests=self._open_tool_wait.requests | waiting)
            return
        try:
            snap = begin()
        except (OSError, ValueError):
            return
        if snap is not None and snap.tool_wait_dispatch_seq is not None:
            self._open_tool_wait = _OpenToolWait(snap.tool_wait_dispatch_seq, waiting)
            self._dispatch_tool_wait_seq = snap.tool_wait_dispatch_seq
            self._dispatch_possible_send = self._possible_dispatch(snap)

    def _associate_wire_tool_request(self, request_id: str) -> None:
        if self._lifetime_usage is None or self._turn_disqualified_tool_wait_eof:
            return
        message_id = self._step_usage_records.latest_message_id
        if message_id is not None:
            self._tool_request_messages[request_id] = message_id

    def _evaluate_wire_tool_wait(self, now: float) -> None:
        counts = self._lifetime_usage
        assert counts is not None
        message_id = self._completed_tool_message
        if (
            message_id is None or message_id == self._wire_safe_point
            or self._turn_disqualified_tool_wait_eof or self._interrupt_in_flight
        ):
            return
        waiting = self._correlator.open_tool_or_hook_requests(now=now)
        if not any(self._tool_request_messages.get(request_id) == message_id for request_id in waiting):
            return
        observed = self._step_usage_records.snapshot()
        snap = self._capture_egress_snapshot(revoke=False)
        paid = self._wire_unexplained(None if snap is None else snap.message_connections, observed)
        if paid is not None:
            self._wire_safe_point = message_id
            self._wire_settlement = counts.settlement(observed, paid=paid)
            self._wire_settlement_at = snap.message_connections if snap is not None else None

    def _roll_if_no_tool_request(self, now: float) -> None:
        if self._lifetime_usage is not None and self._tool_replies_handed < len(self._opencode_tool_ids):
            # A tool request can arrive after its call's final usage.
            return
        if (
            self._turn_claim_open and self._step_usage_records.latest_stop_reason == "tool_use"
            and not self.snapshot_call_usage().incomplete and not self._correlator.unanswered_tool_or_hook_requests(now=now)
        ):
            self._open_tool_wait = None
            self._roll_native_claim()

    def _close_completed_tool_window(self, now: float) -> None:
        if (
            self._completed_tool_message is not None
            and self._tool_replies_handed == len(self._opencode_tool_ids) > 0
            and not self._turn_disqualified_tool_wait_eof
            and not self._correlator.unanswered_tool_or_hook_requests(now=now)
        ):
            self._tool_step_window = False

    def _current_tool_wait_seq(self, now: float) -> int | None:
        tool_wait = self._open_tool_wait
        if tool_wait is not None and tool_wait.requests & self._correlator.unanswered_tool_or_hook_requests(now=now):
            return tool_wait.sequence
        return None

    def _post_stop_proves_tool_wait(self, sequence: int | None) -> bool:
        snap = self._post_stop_egress
        return sequence is not None and snap is not None and snap.workers_drained and self._tool_wait_proves_no_send(snap, sequence)

    def _tool_wait_proves_no_send(self, snap: EgressActivitySnapshot | None, sequence: int) -> bool:
        if snap is None or snap.tool_wait_dispatch_seq != sequence:
            return False
        limit = _DISPATCH_WIRE_LIMIT_BY_VERSION.get(self._cfg.pinned_claude_version, 0)
        counts = snap.tool_wait_fresh_bytes, snap.tool_wait_reused_bytes
        return all(count is not None and count <= limit for count in counts)

    def _prepare_native_accounting(
        self, clean: Mapping[str, object], native: Mapping[str, object], *, user_interrupted: bool,
        before_init: bool = False,
    ) -> bool:
        if not self._turn_claim_open:
            return False
        records = self._step_usage_records
        normal = native.get(_KEY_SUBTYPE) == "success" and native.get("is_error") is False
        end_confirmed = native.get("is_error") is False and records.latest_stop_reason in ("end_turn", "stop_sequence", "max_tokens", "refusal")
        sequence = self._current_tool_wait_seq(self._clock()) or self._interrupted_tool_wait_seq
        normal_answer = normal and not user_interrupted
        if normal_answer and not end_confirmed and records.has_calls:
            _LOG.warning("Claude successful result had no confirmed native end reason for accounting.")
        count_failure = not (end_confirmed or normal_answer or (normal and not records.has_calls and sequence is None))
        frame = {**clean, "_normal_success": normal, "_failed_attempts_accounted": count_failure,
                 "_user_interrupted": user_interrupted}
        if native.get("is_error") is True:
            frame.pop("usage", None)
        terminal = _NativeTerminalAccounting(frame, native, count_failure, before_init, sequence)
        if self._outcome.closing_result is not None or (self._running_subprocess and (count_failure or self._lifetime_usage is not None)):
            self._terminal_accounting = terminal
            return True
        self._count_terminal_failure(terminal)
        self._finish_native_accounting(terminal)
        return False

    def _count_terminal_failure(self, terminal: _NativeTerminalAccounting) -> None:
        if terminal.count_failure:
            if self._post_stop_proves_tool_wait(terminal.tool_wait_seq):
                terminal.frame.pop("usage", None)
                return
            self._capture_post_stop_dispatch()
            self._step_usage_records.observe_failed_end(
                terminal.native, possible_send=self._dispatch_possible_send,
                after_tool_wait=self._dispatch_tool_wait_seq is not None,
            )

    def _finish_native_accounting(self, terminal: _NativeTerminalAccounting) -> None:
        observed = self._step_usage_records.snapshot()
        self._previous_claim_finished = self.has_call_usage and not observed.incomplete
        if terminal.before_init and not self.has_call_usage and observed.incomplete:
            self._settle_open_claim_unknown()
            return
        self._set_turn_claim_open(False)
        if self._on_turn_settle is not None:
            self._on_turn_settle(terminal.frame, True)

    def _settle_result_frame(self, clean: Mapping[str, object], *, native: Mapping[str, object], now: float) -> bool:
        is_interrupt_result = self._interrupt_in_flight or clean.get("stop_reason") == "interrupted"
        self._interrupt_in_flight = False
        stop_for_accounting = self._prepare_native_accounting(clean, native, user_interrupted=is_interrupt_result)
        self._tool_step_window = False
        self._tool_step_next_count = 0
        self._turn_disqualified_tool_wait_eof = False
        self._reset_tool_wait_state(handed_tool_result=False)
        self._correlator.cancel_all_in_flight(now=now)
        self._outcome.turns_settled += 1
        if self._cfg.exit_after_normal_result or stop_for_accounting:
            self._outcome.exit_reason = "e0_normal_result_exit"
            return False
        if is_interrupt_result:
            self._post_interrupt_deadline = now + self._cfg.post_interrupt_wait_s
        return True

    def check_post_interrupt_timeout(self) -> bool:
        """Return True iff the bounded post-interrupt wait has expired (clean exit, zero hold)."""
        if self._post_interrupt_deadline is not None and self._clock() > self._post_interrupt_deadline:
            self._outcome.exit_reason = "post_interrupt_wait_timeout"
            return True
        return False

    def _verify_and_freeze_tool_wait_settlement(self, io: _LoopIO) -> tuple[int, int] | None:
        """Prove step completion, open MCP tool call, zero post-step handoffs, zero subagent/non-MCP ambiguity,
        and unchanged idle egress counters (zero new connections and zero bytes in either direction) before settling."""
        entry_snap = self._tool_wait_egress_snapshot
        if (
            self._lifetime_usage is not None
            or not self._turn_claim_open
            or self._outcome.exit_reason != "sandbox_closed"
            or self._verdict_pending_token is not None
            or self._turn_disqualified_tool_wait_eof
            or self._interrupt_in_flight
            or bool(io.to_child)
            or not self._step_assistant_complete
            or self._step_final_usage is None
            or self._tool_result_handed_to_child
            or entry_snap is None
            or not self._correlator.has_active_tools_call(now=self._clock())
        ):
            return None
        final_snap = self._capture_egress_snapshot(revoke=True)
        if final_snap is None or not entry_snap.matches_unchanged_idle(final_snap):
            return None
        observed = self._step_usage_records.snapshot()
        if observed.incomplete:
            return None
        if observed.completed:
            return observed.total()
        return self._step_final_usage

    def _settle_open_claim_known(self, usage_pair: tuple[int, int]) -> None:
        self._set_turn_claim_open(False)
        self._outcome.turns_settled += 1
        if self._on_turn_settle is not None:
            self._on_turn_settle(
                {"usage": {"input_tokens": usage_pair[0], "output_tokens": usage_pair[1]}},
                True,
            )

    def _settle_open_claim_unknown(self) -> None:
        if self._turn_claim_open:
            self._set_turn_claim_open(False)
            if self._on_turn_settle is not None:
                self._on_turn_settle({}, False)

    def _write_pre_init_control_error(self, message: str, write_sandbox: Callable[[bytes], None]) -> None:
        if not self._init_done and self._init_req_id is not None:
            write_sandbox(encode_control_error_response(self._init_req_id, message))

    def _handle_sandbox_echoed_token(
        self, refusal: T2cRefusal, *, kill_child: Callable[[], None], write_sandbox: Callable[[bytes], None],
        settle_policy_stop: Callable[[], None] | None = None,
    ) -> HolderOutcome:
        if self._cfg.on_route_retired is not None:
            self._cfg.on_route_retired("workspace_token_echo")
        try:
            kill_child()
        finally:
            self._settle_policy_refusal(settle_policy_stop)
            self._outcome.exit_reason = "sandbox_echoed_token_shape"
            self._outcome.refusal_receipt = refusal.receipt()
            self._outcome.route_retired = True
            self._outcome.stderr_bytes_captured = self._stderr.total_bytes
            try:
                self._write_pre_init_control_error(SANDBOX_ECHOED_TOKEN_MESSAGE, write_sandbox)
                write_sandbox(encode_error_result_line(SANDBOX_ECHOED_TOKEN_MESSAGE, session_id=self._cfg.session_alias))
            except OSError:
                pass
        return self._outcome

    def _handle_account_email_blocked(
        self, refusal: T2cRefusal, *, kill_child: Callable[[], None], write_sandbox: Callable[[bytes], None],
        settle_policy_stop: Callable[[], None] | None = None,
    ) -> HolderOutcome:
        try:
            kill_child()
        finally:
            self._settle_policy_refusal(settle_policy_stop)
            self._outcome.exit_reason = ACCOUNT_EMAIL_BLOCKED_CODE
            self._outcome.refusal_receipt = refusal.receipt()
            self._outcome.route_retired = False
            self._outcome.stderr_bytes_captured = self._stderr.total_bytes
            try:
                self._write_pre_init_control_error(ACCOUNT_EMAIL_BLOCKED_MESSAGE, write_sandbox)
                write_sandbox(encode_error_result_line(ACCOUNT_EMAIL_BLOCKED_MESSAGE, session_id=self._cfg.session_alias))
            except OSError:
                pass
        return self._outcome

    def _handle_signed_out_refusal(
        self, refusal: T2cRefusal, *, kill_child: Callable[[], None], write_sandbox: Callable[[bytes], None],
        settle_policy_stop: Callable[[], None] | None = None,
    ) -> HolderOutcome:
        try:
            kill_child()
        finally:
            self._settle_policy_refusal(settle_policy_stop)
            self._outcome.exit_reason = "profile_signed_out"
            self._outcome.refusal_receipt = refusal.receipt()
            self._outcome.route_retired = False
            self._outcome.stderr_bytes_captured = self._stderr.total_bytes
            msg = format_signed_out_message(self._cfg.profile_label)
            try:
                self._write_pre_init_control_error(msg, write_sandbox)
                write_sandbox(encode_error_result_line(msg, session_id=self._cfg.session_alias))
            except OSError:
                pass
        return self._outcome

    def _settle_policy_refusal(self, settle_policy_stop: Callable[[], None] | None) -> None:
        if self._turn_claim_open:
            if settle_policy_stop is not None:
                settle_policy_stop()
            else:
                self._settle_open_claim_unknown()

    def _handle_retry_limit_refusal(
        self, refusal: T2cRefusal, *, kill_child: Callable[[], None], write_sandbox: Callable[[bytes], None],
        settle_policy_stop: Callable[[], None] | None,
    ) -> HolderOutcome:
        try:
            kill_child()
        finally:
            self._settle_policy_refusal(settle_policy_stop)
            self._outcome.exit_reason = refusal.code
            self._outcome.refusal_receipt = refusal.receipt()
            failure = _ERR_MSG_SERVER if refusal.field == "http_status" else "The connection to Claude was lost."
            followup = "Send a message to continue." if self._finished_tool_step else "Send your message again."
            with suppress(OSError):
                write_sandbox(encode_error_result_line(f"{failure} {followup}", session_id=self._cfg.session_alias))
        return self._outcome

    def handle_refusal(
        self, refusal: T2cRefusal, *, kill_child: Callable[[], None], write_sandbox: Callable[[bytes], None],
        settle_policy_stop: Callable[[], None] | None = None,
    ) -> HolderOutcome:
        """Retire the route if needed, stop the child, settle the claim, and report the refusal."""
        if refusal.code == "claude_retry_limit":
            return self._handle_retry_limit_refusal(
                refusal, kill_child=kill_child, write_sandbox=write_sandbox, settle_policy_stop=settle_policy_stop,
            )
        if refusal.code == "sandbox_echoed_token_shape":
            return self._handle_sandbox_echoed_token(
                refusal, kill_child=kill_child, write_sandbox=write_sandbox, settle_policy_stop=settle_policy_stop,
            )
        if refusal.code == ACCOUNT_EMAIL_BLOCKED_CODE:
            return self._handle_account_email_blocked(
                refusal, kill_child=kill_child, write_sandbox=write_sandbox, settle_policy_stop=settle_policy_stop,
            )
        if refusal.code == "missing_subscription_type" and self._outcome.signed_out_trigger == "initialize_missing_subscription":
            return self._handle_signed_out_refusal(
                refusal, kill_child=kill_child, write_sandbox=write_sandbox, settle_policy_stop=settle_policy_stop,
            )
        is_cred_leak = refusal.code in ("credential_shape_leaked", "session_canary_leaked")
        normal_end = _is_normal_stop_refusal(refusal)
        retired = not normal_end and (self._strikes.record_refusal(refusal) or is_cred_leak)
        self._outcome.exit_reason = "refused"
        self._outcome.refusal_receipt = refusal.receipt()
        self._outcome.route_retired = retired
        if retired and self._cfg.on_route_retired is not None:
            self._cfg.on_route_retired("credential_leak" if is_cred_leak else "protocol_violations")
        try:
            kill_child()
        finally:
            self._finish_refusal(
                refusal, write_sandbox=write_sandbox, settle_policy_stop=settle_policy_stop,
                normal_end=normal_end, is_cred_leak=is_cred_leak,
            )
        return self._outcome

    def _finish_refusal(
        self, refusal: T2cRefusal, *, write_sandbox: Callable[[bytes], None],
        settle_policy_stop: Callable[[], None] | None, normal_end: bool, is_cred_leak: bool,
    ) -> None:
        if not self._cfg.defer_closing_result:
            self._notify_credential_refusal(refusal, is_cred_leak=is_cred_leak)
        with suppress(Exception):
            if self._cfg.defer_closing_result or normal_end or refusal.refusal_class == "limit":
                self._settle_policy_refusal(settle_policy_stop)
            else:
                self._settle_open_claim_unknown()
        if self._cfg.defer_closing_result:
            self._notify_credential_refusal(refusal, is_cred_leak=is_cred_leak)
        self._outcome.stderr_bytes_captured = self._stderr.total_bytes
        user_msg = _format_refusal_user_message(refusal, route_retired=self._outcome.route_retired)
        with suppress(OSError):
            self._write_pre_init_control_error(user_msg, write_sandbox)
            if _normal_stop_result_message(refusal) is not None:
                write_sandbox(encode_error_result_line(user_msg, session_id=self._cfg.session_alias))
            else:
                write_sandbox(_typed_error_frame(refusal.code, user_msg))

    def _notify_credential_refusal(self, refusal: T2cRefusal, *, is_cred_leak: bool) -> None:
        if is_cred_leak and self._on_credential_leak is not None:
            with suppress(Exception):
                self._on_credential_leak(refusal)

    def _stop_subprocess(
        self, proc: subprocess.Popen[bytes], kill_fn: Callable[[], EgressActivitySnapshot | None] | None,
    ) -> None:
        try:
            if kill_fn is not None:
                snap = kill_fn()
                if isinstance(snap, EgressActivitySnapshot) and snap.workers_drained:
                    self._post_stop_egress = snap
            elif proc.poll() is None:
                proc.kill()
        finally:
            _wait_child_bounded(proc, timeout_s=self._cfg.child_wait_timeout_s)

    def run_subprocess_session(
        self,
        proc: subprocess.Popen[bytes],
        *,
        sandbox_rfd: int,
        sandbox_wfd: int,
        namespace_plan: T2cNamespacePlan | None = None,
        kill_fn: Callable[[], EgressActivitySnapshot | None] | None = None,
        select_fn: Callable[..., tuple[list[int], list[int], list[int]]] = select.select,
        poll_timeout_s: float = 0.05,
        stop_requested: Callable[[], bool] | None = None,
        confirm_child_stop: Callable[[], None] | None = None,
    ) -> HolderOutcome:
        """Full-duplex non-blocking select loop bridging sandbox <-> child proc pipes with bounded buffers & clocks."""
        if namespace_plan is not None and kill_fn is None:
            raise T2cRefusal("missing_unit_stop_fn", direction="host", message_type="holder", refusal_class="upstream")
        c_in_fd = proc.stdin.fileno()
        c_out_fd = proc.stdout.fileno()
        c_err_fd = proc.stderr.fileno()
        for fd in (sandbox_rfd, sandbox_wfd, c_in_fd, c_out_fd, c_err_fd):
            os.set_blocking(fd, False)
        now0 = self._clock()
        io = _LoopIO(
            sandbox_rfd=sandbox_rfd, sandbox_wfd=sandbox_wfd,
            c_in_fd=c_in_fd, c_out_fd=c_out_fd, c_err_fd=c_err_fd,
            started_at=now0, last_tick_at=now0, idle_since=now0,
        )
        stopped = False
        stopped_cleanly = False

        def _stop_child() -> None:
            nonlocal stopped, stopped_cleanly
            if stopped:
                return
            stopped = True
            stopped_cleanly = self._confirm_subprocess_stop(proc, kill_fn, io, confirm_child_stop)

        tool_wait_usage: tuple[int, int] | None = None
        normal_transport_end = False
        self._running_subprocess = True
        try:
            self._run_io_loop(io, select_fn=select_fn, poll_timeout_s=poll_timeout_s, stop_requested=stop_requested)
            if self._verdict_pending_token is not None:
                self._clear_verdict_pending()
                raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type="stream_event", field="verdict_pending_eof", refusal_class="upstream")
            tool_wait_usage = self._verify_and_freeze_tool_wait_settlement(io)
            normal_transport_end = _HOLDER_TRANSPORT_ENDS[self._outcome.exit_reason]
        except _TurnOutputBufferFull:
            self._outcome.exit_reason = "turn_output_buffer_full"
        except T2cRefusal as ref:
            self.handle_refusal(
                ref, kill_child=_stop_child, write_sandbox=lambda b: self._enqueue_refusal_output(io, b),
                settle_policy_stop=lambda: self._settle_subprocess_refusal(
                    ref, io, reaped=stopped_cleanly and proc.poll() is not None,
                ),
            )
        except KeyboardInterrupt:
            normal_transport_end = True
            raise
        except Exception:
            self._terminal_accounting = None
            if not self._cfg.defer_closing_result:
                raise
            self._record_program_error(io)
        finally:
            self._running_subprocess = False
            try:
                _stop_child()
            finally:
                self._finalize_subprocess_io(
                    io, proc, reaped=stopped_cleanly and proc.poll() is not None, tool_wait_usage=tool_wait_usage,
                    normal_transport_end=normal_transport_end, select_fn=select_fn, poll_timeout_s=poll_timeout_s,
                )
        self._outcome.stderr_bytes_captured = self._stderr.total_bytes
        return self._outcome

    def _confirm_subprocess_stop(
        self, proc: subprocess.Popen[bytes], kill_fn: Callable[[], EgressActivitySnapshot | None] | None,
        io: _LoopIO, confirm_child_stop: Callable[[], None] | None,
    ) -> bool:
        try:
            self._stop_subprocess(proc, kill_fn)
        except Exception as exc:
            if not self._cfg.defer_closing_result:
                raise
            self._outcome.child_stop_unconfirmed = True
            if not isinstance(exc, T2cRefusal) or exc.code != "unit_stop_unconfirmed":
                self._record_program_error(io)
            return False
        if confirm_child_stop is not None and proc.poll() is not None:
            confirm_child_stop()
        return True

    def _settle_subprocess_refusal(self, refusal: T2cRefusal, io: _LoopIO, *, reaped: bool) -> None:
        normal = _is_normal_stop_refusal(refusal)
        self._settle_stopped_policy_claim(
            io, reaped=reaped, retry_limit=refusal.code == "claude_retry_limit", transport_closed=normal,
            force_hold=not normal and refusal.refusal_class != "limit" and refusal.code not in _BOUNDED_STOP_REFUSALS,
        )

    def _record_program_error(self, io: _LoopIO) -> None:
        self._terminal_accounting = None
        self._outcome.exit_reason = "holder_program_error"
        self._outcome.route_retired = True
        if self._cfg.on_route_retired is not None:
            self._cfg.on_route_retired("holder_program_error")
        self._write_closing_result(
            encode_error_result_line(HOLDER_PROGRAM_ERROR_MESSAGE, session_id=self._cfg.session_alias),
            write_sandbox=lambda line: io.enqueue_sandbox(line, self._clock()),
        )

    def _enqueue_refusal_output(self, io: _LoopIO, raw: bytes) -> None:
        frame = self._decode_child_line(raw)
        if frame.get(_KEY_TYPE) == _TYPE_RESULT:
            if self._outcome.closing_result is None:
                self._write_closing_result(raw, write_sandbox=lambda b: io.enqueue_sandbox(b, self._clock()))
        else:
            io.enqueue_sandbox(raw, self._clock())

    def _finalize_subprocess_io(
        self, io: _LoopIO, proc: subprocess.Popen[bytes], *, reaped: bool, tool_wait_usage: tuple[int, int] | None,
        normal_transport_end: bool = False,
        select_fn: Callable[..., tuple[list[int], list[int], list[int]]], poll_timeout_s: float,
    ) -> None:
        self._outcome.child_stop_confirmed = reaped
        try:
            if self._turn_claim_open:
                self._settle_final_claim(
                    io, reaped=reaped, tool_wait_usage=tool_wait_usage, normal_transport_end=normal_transport_end,
                )
            self._reconcile_idle_wire_stop(reaped=reaped)
            if self._outcome.exit_reason != "sandbox_write_stall":
                self._bounded_flush_sandbox(io, select_fn=select_fn, poll_timeout_s=poll_timeout_s)
        finally:
            self._outcome.closing_output_complete = not io.to_sandbox and io.s_w_open
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                stream.close()

    def _reconcile_idle_wire_stop(self, *, reaped: bool) -> None:
        if self._lifetime_usage is None or self._wire_stop_reconciled:
            return
        snap = self._post_stop_egress
        wire = None if snap is None else snap.message_connections
        paid = self._wire_unexplained(wire, ClaudeStepUsage(completed=(), incomplete=0))
        if paid is None:
            if reaped:
                _LOG.warning("Claude message connection counter unavailable at confirmed idle holder stop.")
                self.unreserved_wire_attempts = (CLAUDE_STEP_CALLS, 0)
            return
        free = int(bool(paid) and self.unreserved_retry_free is True and not self.unreserved_call_seen)
        paid -= free
        if paid == 0 and (self.unreserved_call_seen or self.unreserved_retry_free is False):
            paid = CLAUDE_STEP_CALLS if self.unreserved_call_seen else 1
        self.unreserved_wire_attempts = (paid, free)

    def _settle_final_claim(
        self, io: _LoopIO, *, reaped: bool, tool_wait_usage: tuple[int, int] | None, normal_transport_end: bool,
    ) -> None:
        reason = self._outcome.exit_reason
        output_stopped = reason in ("output_cap", "turn_output_buffer_full")
        terminal = self._terminal_accounting
        without_native_result = terminal is None and tool_wait_usage is None
        settled = self._settle_stopped_policy_claim(
            io, reaped=reaped, tool_wait_usage=tool_wait_usage, terminal=terminal,
            transport_closed=without_native_result and normal_transport_end,
            unexpected_exit=reason == "holder_program_error"
            or (without_native_result and not normal_transport_end and not output_stopped),
        )
        if output_stopped:
            self._write_output_stop_result(io, reason=reason, settled=settled)

    def _write_output_stop_result(self, io: _LoopIO, *, reason: str, settled: bool) -> None:
        def write_sandbox(raw: bytes) -> None:
            io.enqueue_sandbox(raw, self._clock())

        if not settled:
            if self._cfg.defer_closing_result:
                return  # Settlement prepared the hold error.
            line = encode_error_result_line(
                format_hold_message(self._cfg.profile_label, "ambiguous_send_hold"), session_id=self._cfg.session_alias,
            )
        elif reason == "output_cap":
            self._write_answering_model_notice(write_sandbox)
            self._write_cap_usage_update(write_sandbox)
            line = self._encode_cap_result()
        else:
            line = encode_error_result_line(_OUTPUT_BUFFER_FULL_MESSAGE, session_id=self._cfg.session_alias)
        self._outcome.turns_settled += 1
        self._write_closing_result(line, write_sandbox=write_sandbox)

    def _write_cap_usage_update(self, write_sandbox: Callable[[bytes], None]) -> None:
        output_tokens = self._answer_usage.get("output_tokens")
        if (
            self._init_mode == "side_call" or output_tokens is None or self._answer_message_id is None
            or self._last_forwarded_stream_id != self._answer_message_id
        ):
            return
        # OpenCode 2.3.0 applies message_delta usage to the latest root message_start ID.
        write_sandbox(encode_t2c_line({
            "type": "stream_event", "session_id": self._cfg.session_alias, "parent_tool_use_id": None,
            "event": {"type": "message_delta", "delta": {}, "usage": {"output_tokens": output_tokens}},
        }))

    def _encode_cap_result(self) -> bytes:
        result: dict[str, object] = {
            "type": "result", "subtype": "success", "stop_reason": "max_tokens", "is_error": False,
            "session_id": self._cfg.session_alias, "result": "", "num_turns": 1,
            "usage": complete_token_usage(self._answer_usage),
        }
        answer_delivered = (
            self._answer_message_id is not None and self._delivered_answer_message_id == self._answer_message_id
        )
        if not (self._cfg.forward_partial_messages or answer_delivered):
            result.update(subtype="error_during_execution", stop_reason=None)
            apply_error_result_message(result, _UNDISPLAYED_CAP_MESSAGE)
        return encode_t2c_line(result)

    def _build_select_sets(self, io: _LoopIO) -> tuple[list[int], list[int]]:
        rlist: list[int] = []
        wlist: list[int] = []
        hw = self._cfg.out_buf_high_water
        pending = self._verdict_pending_token is not None
        if io.c_err_open:
            rlist.append(io.c_err_fd)
        if io.c_out_open and (pending or self._turn_claim_open or io.pending_child_output_bytes < hw):
            rlist.append(io.c_out_fd)
        if self._can_read_sandbox(io):
            rlist.append(io.sandbox_rfd)
        if io.c_in_open and not pending and io.to_child:
            wlist.append(io.c_in_fd)
        if io.s_w_open and io.to_sandbox:
            wlist.append(io.sandbox_wfd)
        return rlist, wlist

    def _sandbox_input_backpressure(self, io: _LoopIO) -> str | None:
        if len(io.to_child) >= self._cfg.out_buf_high_water:
            return "child_write_stall"
        if io._local_reply_bytes >= self._cfg.out_buf_high_water:
            return "sandbox_write_stall"
        return None

    def _can_read_sandbox(self, io: _LoopIO) -> bool:
        return (
            io.s_r_open
            and self._verdict_pending_token is None
            and self._sandbox_input_backpressure(io) is None
        )

    def _check_sandbox_input_backpressure(self, io: _LoopIO, now: float) -> str | None:
        reason = self._sandbox_input_backpressure(io) if io.s_r_open else None
        if reason is None:
            io.input_backpressure_since = None
        elif io.input_backpressure_since is None:
            io.input_backpressure_since = now
        elif now - io.input_backpressure_since > self._cfg.write_stall_s:
            return reason
        return None

    def _check_idle_clock(self, io: _LoopIO, now: float) -> str | None:
        if (
            io.idle_since is None
            or self._turn_claim_open
            or self._post_interrupt_deadline is not None
            or self._correlator.has_active_tools_call(now=now)
        ):
            return None
        elapsed = now - io.idle_since
        if not io.seen_first_turn:
            return "first_message_timeout" if elapsed > self._cfg.first_message_wait_s else None
        return "idle_timeout" if elapsed > self._cfg.idle_between_turns_s else None

    def _check_loop_clocks(self, io: _LoopIO, now: float) -> str | None:
        if self._verdict_pending_deadline is not None and now > self._verdict_pending_deadline:
            self._clear_verdict_pending()
            raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type="stream_event", field="verdict_pending_timeout", refusal_class="upstream")
        dt = max(0.0, now - io.last_tick_at)
        io.last_tick_at = now
        if self._turn_claim_open and not self._correlator.has_active_tools_call(now=now):
            io.turn_wall_elapsed += dt
            if self._verdict_pending_token is None and io.turn_wall_elapsed > self._cfg.dispatch_wall_s:
                return "turn_wall_timeout"
        if self._verdict_pending_token is not None:
            self._check_write_stalls(io, now)
            return None
        backpressure = self._check_sandbox_input_backpressure(io, now)
        if backpressure is not None:
            return backpressure
        if self._turn_claim_open and self._overload_started is not None and now >= self._overload_started + OVERLOAD_RETRY_WINDOW_S:
            return "claude_overload_timeout"
        if self._wire_retry_would_exceed_reservation(now):
            return "claude_wire_stall"
        if self.check_post_interrupt_timeout():
            return "post_interrupt_wait_timeout"
        idle_reason = self._check_idle_clock(io, now)
        if idle_reason is not None:
            return idle_reason
        return self._check_write_stalls(io, now)

    def _wire_retry_would_exceed_reservation(self, now: float) -> bool:
        if self._lifetime_usage is None or not self._turn_claim_open or now < self._next_wire_watchdog_poll:
            return False
        self._next_wire_watchdog_poll = now + _WIRE_WATCHDOG_INTERVAL_S
        snap = self._capture_egress_snapshot(revoke=False)
        if snap is None or not snap.message_connection_stalled:
            return False
        observed = self._step_usage_records.snapshot()
        paid = self._wire_unexplained(snap.message_connections, observed)
        return paid is not None and len(observed.completed) + max(paid, len(observed.incomplete_inputs)) >= CLAUDE_STEP_CALLS

    def _check_write_stalls(self, io: _LoopIO, now: float) -> str | None:
        if io.to_sandbox and io.sandbox_stall_since is not None and (now - io.sandbox_stall_since) > self._cfg.write_stall_s:
            if self._verdict_pending_token is not None:
                io.clear_sandbox_output()
                io.sandbox_stall_since = None
            else:
                return "sandbox_write_stall"
        if self._verdict_pending_token is None and io.to_child and io.child_stall_since is not None and (now - io.child_stall_since) > self._cfg.write_stall_s:
            return "child_write_stall"
        return None

    def _apply_clock_stop(self, io: _LoopIO, reason: str, now: float) -> None:
        self._outcome.exit_reason = reason
        if reason == "turn_wall_timeout":
            io.enqueue_sandbox(_typed_error_frame(reason, TURN_WALL_TIMEOUT_MESSAGE), now)
        elif reason == "claude_wire_stall":
            followup = "Send a message to continue." if self._finished_tool_step else "Send your message again."
            result = encode_error_result_line(
                f"Claude did not answer for several minutes. {followup}", session_id=self._cfg.session_alias,
            )
            self._write_closing_result(result, write_sandbox=lambda line: io.enqueue_sandbox(line, now))
        elif reason == "claude_overload_timeout":
            self._write_closing_result(
                encode_error_result_line(_ERR_MSG_OVERLOADED, session_id=self._cfg.session_alias),
                write_sandbox=lambda line: io.enqueue_sandbox(line, now),
            )
        elif reason == "child_write_stall":
            self._write_pre_init_control_error(WRITE_STALL_MESSAGE, lambda b: io.enqueue_sandbox(b, now))
            io.enqueue_sandbox(_typed_error_frame(reason, WRITE_STALL_MESSAGE), now)

    def _run_io_loop(
        self, io: _LoopIO, *, select_fn: Callable[..., tuple[list[int], list[int], list[int]]], poll_timeout_s: float,
        stop_requested: Callable[[], bool] | None = None,
    ) -> None:
        while True:
            if stop_requested is not None and stop_requested():
                self._outcome.exit_reason = "provider_revoked"
                if self._turn_claim_open:
                    self._write_closing_result(
                        encode_error_result_line(ACCOUNT_STOPPED_MESSAGE, session_id=self._cfg.session_alias),
                        write_sandbox=lambda line: io.enqueue_sandbox(line, self._clock()),
                    )
                return
            now = self._clock()
            clock_reason = self._check_loop_clocks(io, now)
            if clock_reason is not None:
                self._apply_clock_stop(io, clock_reason, now)
                return
            rlist, wlist = self._build_select_sets(io)
            r_ready, w_ready, _ = select_fn(rlist, wlist, [], poll_timeout_s)
            self._service_writes(io, w_ready)
            if io.stop_reason is not None:
                return
            if not self._service_reads(io, r_ready):
                return

    def _flush_child_pipe(self, io: _LoopIO, now: float) -> bool:
        alive, progressed = _flush_nonblocking(io.c_in_fd, io.to_child)
        if not alive:
            io.c_in_open = False
            io.child_stall_since = None
            self._mark_child_exited(io, now)
            return False
        if progressed:
            io.child_stall_since = now if io.to_child else None
        return True

    def _flush_sandbox_pipe(self, io: _LoopIO, now: float) -> None:
        alive, progressed = io.flush_sandbox()
        if not alive:
            io.s_w_open = False
            io.sandbox_stall_since = None
            if self._verdict_pending_token is not None:
                return
            io.stop_reason = "sandbox_closed"
            self._outcome.exit_reason = "sandbox_closed"
            return
        if progressed:
            io.sandbox_stall_since = now if io.to_sandbox else None

    def _service_writes(self, io: _LoopIO, w_ready: Sequence[int]) -> None:
        now = self._clock()
        if io.c_in_fd in w_ready and io.to_child and not self._flush_child_pipe(io, now):
            return
        if io.sandbox_wfd in w_ready and io.to_sandbox:
            self._flush_sandbox_pipe(io, now)

    def _ingest_stderr_chunk(self, chunk: bytes) -> None:
        self._stderr.append(chunk)
        text = chunk.decode("utf-8", errors="replace")
        self._stderr_tripwire.check_text(text, message_type="stderr", field="stderr", streaming=True)

    def _service_reads(self, io: _LoopIO, r_ready: Sequence[int]) -> bool:
        if io.c_err_fd in r_ready:
            chunk, eof = _read_nonblocking(io.c_err_fd, 4096)
            if chunk:
                self._ingest_stderr_chunk(chunk)
            if eof:
                io.c_err_open = False
        if io.c_out_fd in r_ready and not self._read_child_stdout(io):
            return False
        if io.sandbox_rfd in r_ready and self._can_read_sandbox(io) and not self._read_sandbox_stdin(io):
            return False
        return True

    def _read_child_stdout(self, io: _LoopIO) -> bool:
        chunk, eof = _read_nonblocking(io.c_out_fd, 65_536)
        if chunk:
            io.c_out_buf.extend(chunk)
            if not _drain_buffer_lines(io.c_out_buf, direction=_DIR_H2S, handler=lambda ln: self._dispatch_child_line(io, ln)):
                return False
        if eof:
            io.c_out_open = False
            if io.c_out_buf:
                raw = bytes(io.c_out_buf)
                io.c_out_buf.clear()
                if not self._dispatch_child_line(io, raw):
                    return False
            self._drain_remaining_stderr(io)
            self._mark_child_exited(io, self._clock())
            return False
        return True

    def _read_sandbox_stdin(self, io: _LoopIO) -> bool:
        chunk, eof = _read_nonblocking(io.sandbox_rfd, 65_536)
        if chunk:
            io.s_in_buf.extend(chunk)
            if not _drain_buffer_lines(io.s_in_buf, direction=_DIR_S2H, handler=lambda ln: self._dispatch_sandbox_line(io, ln)):
                return False
        if eof:
            io.s_r_open = False
            if io.s_in_buf:
                raw = bytes(io.s_in_buf)
                io.s_in_buf.clear()
                if not self._dispatch_sandbox_line(io, raw):
                    return False
            io.stop_reason = "sandbox_closed"
            self._outcome.exit_reason = "sandbox_closed"
            return False
        return True

    def _dispatch_child_line(self, io: _LoopIO, raw_line: bytes) -> bool:
        prev_turns = self._outcome.turns_settled
        now = self._clock()
        keep = self.process_child_line(
            raw_line,
            write_child=lambda b: io.enqueue_child(b, now),
            write_sandbox=lambda b: self._enqueue_turn_output(io, b, now),
        )
        if self._outcome.turns_settled > prev_turns:
            io.turn_wall_elapsed = 0.0
            io.idle_since = now
        return keep

    def _dispatch_sandbox_line(self, io: _LoopIO, raw_line: bytes) -> bool:
        was_open = self._turn_claim_open
        now = self._clock()
        keep = self.process_sandbox_line(
            raw_line,
            write_child=lambda b: io.enqueue_child(b, now),
            write_sandbox=lambda b: io.enqueue_sandbox(b, now, local_reply=True),
        )
        if not was_open and self._turn_claim_open:
            io.seen_first_turn = True
            io.idle_since = None
            io.turn_wall_elapsed = 0.0
        return keep

    def _enqueue_turn_output(self, io: _LoopIO, frame: bytes, now: float) -> None:
        if self._turn_claim_open and io.pending_child_output_bytes + len(frame) > self._cfg.turn_out_buffer:
            raise _TurnOutputBufferFull
        io.enqueue_sandbox(frame, now)

    def _record_drained_usage(self, raw_line: bytes) -> bool:
        try:
            frame = self._decode_child_line(raw_line)
            if self._lifetime_usage is not None and frame.get(_KEY_TYPE) == _TYPE_RESULT:
                if frame.get(_KEY_SESSION_ID) != self._cfg.holder_session_id:
                    raise T2cRefusal("session_id_mismatch", direction=_DIR_H2S, message_type=_TYPE_RESULT)
                if frame.get("is_error") is True and native_claude_refusal_is_free(frame):
                    self._drained_terminal_refusal = True
            if not self._check_native_retry(frame, draining=True) and not self._apply_booked_wire_view(frame, draining=True):
                self._observe_decoded_usage(frame, draining=True)
        except T2cRefusal:
            self._drained_telemetry_fault = True
        return True

    def _drain_stopped_child(self, io: _LoopIO) -> bool:
        for _ in range(MAX_TURN_BYTES // 65_536 + 1):
            _drain_buffer_lines(io.c_out_buf, direction=_DIR_H2S, handler=self._record_drained_usage)
            chunk = os.read(io.c_out_fd, 65_536)
            if not chunk:
                if io.c_out_buf:
                    self._step_usage_records.note_cut_line(bytes(io.c_out_buf))
                    io.c_out_buf.clear()
                return True
            io.c_out_buf.extend(chunk)
        return False

    def _drain_confirmed_child(self, io: _LoopIO, *, reaped: bool) -> bool:
        try:
            return reaped and self._drain_stopped_child(io)
        except (T2cRefusal, OSError):
            return False

    def _settle_failed_stop(self, observed: ClaudeStepUsage | None = None) -> None:
        self._wire_settlement = observed
        self._settle_open_claim_unknown()
        if self._cfg.defer_closing_result:
            self._outcome.closing_result = encode_error_result_line(
                format_hold_message(self._cfg.profile_label, "ambiguous_send_hold"), session_id=self._cfg.session_alias,
            )

    def _settle_stopped_policy_claim(
        self, io: _LoopIO, *, reaped: bool, retry_limit: bool = False, transport_closed: bool = False,
        force_hold: bool = False,
        unexpected_exit: bool = False, tool_wait_usage: tuple[int, int] | None = None,
        terminal: _NativeTerminalAccounting | None = None,
    ) -> bool:
        if self._lifetime_usage is not None:
            return self._settle_wire_after_stop(io, reaped=reaped, fault=force_hold or unexpected_exit, terminal=terminal)
        self._capture_post_stop_dispatch()
        if terminal is not None:
            self._count_terminal_failure(terminal)
        confirmed = self._drain_confirmed_child(io, reaped=reaped)
        if not confirmed or self._drained_telemetry_fault or unexpected_exit or force_hold:
            self._settle_failed_stop()
            return False
        if tool_wait_usage is not None:
            return self._settle_confirmed_tool_wait(tool_wait_usage)
        if terminal is not None:
            self._finish_native_accounting(terminal)
            return True
        tool_seq = self._current_tool_wait_seq(self._clock()) or self._interrupted_tool_wait_seq or self._dispatch_tool_wait_seq
        no_followup = self._post_stop_proves_tool_wait(tool_seq)
        if retry_limit or (transport_closed and not no_followup):
            self._step_usage_records.observe_failed_end({}, possible_send=self._dispatch_possible_send, force_paid=retry_limit)
        self._set_turn_claim_open(False)
        if self._on_turn_settle is not None:
            self._on_turn_settle({"_failed_attempts_accounted": True} if (retry_limit or transport_closed) else {"_policy_stop": True}, True)
        return True

    def _settle_wire_after_stop(
        self, io: _LoopIO, *, reaped: bool, fault: bool, terminal: _NativeTerminalAccounting | None,
    ) -> bool:
        self._wire_stop_reconciled = True
        if not self._drain_confirmed_child(io, reaped=reaped):
            counts = self._lifetime_usage
            assert counts is not None
            observed = self._step_usage_records.snapshot()
            snap = self._post_stop_egress
            wire = None if snap is None else snap.message_connections
            paid = self._wire_unexplained(wire, observed)
            if paid is None:
                paid = self._live_paid_floor(wire, counts, observed) or None
            self._settle_failed_stop(None if paid is None else counts.settlement(observed, paid=paid))
            return False
        return self._settle_frozen_wire_claim(terminal, force_hold=fault or self._drained_telemetry_fault)

    def _live_paid_floor(self, wire: int | None, counts: ClaudeLifetimeUsage, observed: ClaudeStepUsage) -> int:
        if wire is not None or counts.counter_inconsistent:
            return 0
        accounted = counts.finished_before_claim + len(observed.completed) + counts.refused + counts.booked_paid
        return max(0, self._highest_live_message_connections - accounted)

    def _settle_frozen_wire_claim(
        self, terminal: _NativeTerminalAccounting | None, *, force_hold: bool = False,
    ) -> bool:
        counts = self._lifetime_usage
        assert counts is not None
        observed = self._step_usage_records.snapshot()
        snap = self._post_stop_egress
        wire = None if snap is None else snap.message_connections
        if self._drained_terminal_refusal or (
            terminal is not None and terminal.native.get("is_error") is True and native_claude_refusal_is_free(terminal.native)
        ):
            counts.observe_terminal_refusal(wire, observed)
        paid = self._wire_unexplained(wire, observed)
        if paid is None:
            _LOG.warning("Claude message connection counter unavailable at confirmed holder stop.")
            live_paid = self._live_paid_floor(wire, counts, observed)
            if counts.steps_without_wire_settlement and not live_paid:
                self._settle_failed_stop()
                return False
            paid = max(live_paid, len(observed.incomplete_inputs) + 1)
            force_hold |= bool(counts.steps_without_wire_settlement)
        interrupted = self._interrupt_in_flight or (terminal is not None and terminal.frame.get("_user_interrupted") is True)
        settlement = counts.settlement(
            observed, paid=paid, interrupted_id=self._interrupted_message_id if interrupted else None,
        )
        if force_hold:
            self._settle_failed_stop(settlement)
            return False
        self._wire_settlement = settlement
        self._set_turn_claim_open(False)
        if self._on_turn_settle is not None:
            frame = terminal.frame if terminal is not None else {"_user_interrupted": interrupted}
            self._on_turn_settle(frame, True)
        return True

    def _settle_confirmed_tool_wait(self, usage: tuple[int, int]) -> bool:
        observed = self.snapshot_call_usage()
        if observed.incomplete:
            self._settle_failed_stop()
            return False
        self._settle_open_claim_known(observed.total() or usage)
        return True

    def _drain_remaining_stderr(self, io: _LoopIO) -> None:
        while io.c_err_open:
            chunk, eof = _read_nonblocking(io.c_err_fd, 4096)
            if chunk:
                self._ingest_stderr_chunk(chunk)
            if eof or not chunk:
                io.c_err_open = not eof
                break

    def _mark_child_exited(self, io: _LoopIO, now: float) -> None:
        io.stop_reason = "child_exited"
        self._outcome.exit_reason = "child_exited"
        refusal = self._consume_egress_refusal() if self._consume_egress_refusal is not None else None
        if refusal is not None:
            host, reason = refusal
            msg = f"Claude outbound connection to '{host}' was refused ({reason})."
            code = "claude_egress_refused"
        else:
            stderr_lower = self._stderr.snapshot().decode("utf-8", errors="replace").lower()
            if any(tok in stderr_lower for tok in _DNS_FAILURE_TOKENS):
                code, msg = "unknown_service_unreachable", UNKNOWN_SERVICE_ERROR_MESSAGE
            else:
                code, msg = "child_exited", CHILD_EXITED_MESSAGE
        self._write_pre_init_control_error(msg, lambda b: io.enqueue_sandbox(b, now))
        io.enqueue_sandbox(_typed_error_frame(code, msg), now)

    def _bounded_flush_sandbox(
        self, io: _LoopIO, *, select_fn: Callable[..., tuple[list[int], list[int], list[int]]], poll_timeout_s: float,
    ) -> None:
        if not io.s_w_open or not io.to_sandbox:
            return
        start = self._clock()
        hard_deadline = start + self._cfg.final_flush_max_s
        last_progress = start
        while io.s_w_open and io.to_sandbox:
            now = self._clock()
            remaining = min(hard_deadline - now, (last_progress + self._cfg.final_flush_stall_s) - now)
            if remaining <= 0:
                return
            _, w_ready, _ = select_fn([], [io.sandbox_wfd], [], min(poll_timeout_s, remaining))
            if io.sandbox_wfd in w_ready:
                alive, progressed = io.flush_sandbox()
                if not alive:
                    io.s_w_open = False
                    return
                if progressed:
                    last_progress = self._clock()
