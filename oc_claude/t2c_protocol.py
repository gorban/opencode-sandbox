"""Closed 23-row T2c NDJSON protocol codec, content caps, exact private-path tripwire (I6/I12), and I11 errors."""

import base64
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
import json
import re
from typing import NoReturn

from oc_providers.claude_effort import VALID_EFFORT_LEVELS

from .t2c_launch import T2cRefusal, _has_forbidden_control_chars, is_valid_uuid

MAX_LINE_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_INITIALIZE_BYTES = 1 * 1024 * 1024
MAX_PRIMARY_APPEND_BYTES = 512 * 1024
MAX_SIDE_PROMPT_BYTES = 64 * 1024
MAX_INIT_REPLY_BYTES = 256 * 1024
MAX_USER_TEXT_BYTES = 2 * 1024 * 1024
MAX_USER_TEXT_BLOCKS = 4096
MAX_USER_IMAGES = 8
MAX_USER_PDFS = 2
MAX_TOOL_TEXT_CHARS = 500_000
MAX_TOOL_BLOCKS = 16
MAX_TOOL_IMAGES = 6
MAX_TOOL_PDFS = 2
MAX_IMAGE_INPUT_BYTES = 4 * 1024 * 1024
MAX_PDF_INPUT_BYTES = 8 * 1024 * 1024
MAX_MEDIA_TOTAL_B64_BYTES = 12 * 1024 * 1024
MAX_TOOLS_LIST = 128
MAX_TOOL_DESC_BYTES = 16 * 1024
MAX_TOOL_SCHEMA_BYTES = 64 * 1024
MAX_TOOL_SCHEMA_DEPTH = 16
MAX_MCP_INSTRUCTIONS_BYTES = 16 * 1024
MAX_MCP_SERVER_VERSION_LEN = 64
MAX_ERROR_TEXT_BYTES = 4 * 1024
MAX_HOOK_TOOL_INPUT_BYTES = 1 * 1024 * 1024
MAX_STREAM_FRAME_BYTES = 1 * 1024 * 1024
MAX_DELTA_TEXT_BYTES = 64 * 1024
MAX_SIGNATURE_DELTA_BYTES = MAX_STREAM_FRAME_BYTES
MAX_RESULT_FRAME_BYTES = 2 * 1024 * 1024
MAX_TURN_BYTES = 16 * 1024 * 1024
MAX_TURN_FRAMES = 50_000
MAX_CONV_BYTES_PER_DIR = 256 * 1024 * 1024
MAX_JOB_BYTES_TO_HOLDER = 512 * 1024 * 1024
MAX_JOB_BYTES_TO_SANDBOX = 1024 * 1024 * 1024
MAX_META_RESULT_CHARS = 500_000

_DIR_S2H = "sandbox_to_holder"
_DIR_H2S = "holder_to_sandbox"
_REFUSAL_SANDBOX = "sandbox"
_REFUSAL_UPSTREAM = "upstream"
_REFUSAL_COMPACTION = "compaction"
_TYPE_CTRL_REQ = "control_request"
_TYPE_CTRL_RESP = "control_response"
_TYPE_USER = "user"
_TYPE_SYSTEM = "system"
_TYPE_STREAM_EVENT = "stream_event"
_TYPE_ASSISTANT = "assistant"
_TYPE_RESULT = "result"
_SUB_INITIALIZE = "initialize"
_SUB_SET_MODEL = "set_model"
_SUB_APPLY_FLAG = "apply_flag_settings"
_SUB_CONTEXT_USAGE = "get_context_usage"
_SUB_INTERRUPT = "interrupt"
_SUB_MCP_MSG = "mcp_message"
_SUB_HOOK_CB = "hook_callback"
_SUB_SUCCESS = "success"
_SUB_ERROR = "error"
_SUB_INIT = "init"
_HOLDER_CONTROL_ERROR_MESSAGES = {
    _SUB_SET_MODEL: "Claude could not change the model. If your question was not answered, send it again.",
    _SUB_APPLY_FLAG: "Claude could not change the thinking level. If your question was not answered, send it again.",
    _SUB_CONTEXT_USAGE: "Claude could not report how much context is used.",
    _SUB_INTERRUPT: "Claude could not confirm the stop and may still be working.",
}
_KEY_TYPE = "type"
_KEY_SUBTYPE = "subtype"
_KEY_REQUEST = "request"
_KEY_RESPONSE = "response"
_KEY_REQUEST_ID = "request_id"
_KEY_HOOKS = "hooks"
_KEY_PRE_TOOL = "PreToolUse"
_KEY_POST_TOOL = "PostToolUse"
_KEY_OPENCODE = "opencode"
_KEY_TEXT = "text"
_KEY_IMAGE = "image"
_KEY_DOCUMENT = "document"
_KEY_SOURCE = "source"
_KEY_BASE64 = "base64"
_KEY_MEDIA_TYPE = "media_type"
_KEY_DATA = "data"
_KEY_CONTENT = "content"
_KEY_MESSAGE = "message"
_KEY_TOOLS = "tools"
_KEY_MODEL = "model"
_KEY_SESSION_ID = "session_id"
_KEY_JSONRPC = "jsonrpc"
_KEY_METHOD = "method"
_KEY_MCP_RESP = "mcp_response"
_KEY_ERROR = "error"
_KEY_RESULT = "result"
_KEY_SERVER_NAME = "server_name"
_KEY_SYSTEM_PROMPT = "systemPrompt"
_KEY_APPEND_PROMPT = "appendSystemPrompt"
_KEY_SNAPSHOT = "systemPromptSnapshot"
_KEY_SKILLS = "skills"
_KEY_SDK_MCP = "sdkMcpServers"
_KEY_SDK_MANIFESTS = "sdkMcpServerManifests"
_KEY_MCP_PREFIX = "mcp__opencode__"
_KEY_FIRST_PARTY = "firstParty"
_KEY_NONE_STR = "none"
_KEY_DEFAULT = "default"
_REMOTE_CONTROL_DISABLED_FIELDS: tuple[str, ...] = (
    "remote_control_available",
    "remote_control_auto_enable",
    "ide_rc_auto_enable_gate",
)
_KEY_REDACT_PATH = "<redacted-path>"
_KEY_TOOLS_LIST = "tools/list"
_KEY_TOOLS_CALL = "tools/call"
_KEY_NOTIF_INIT = "notifications/initialized"
_KEY_NOTIF_CANCEL = "notifications/cancelled"
_KEY_META_ALWAYS_LOAD = "anthropic/alwaysLoad"
_KEY_META_MAX_RESULT = "anthropic/maxResultSizeChars"

ALLOWED_IMAGE_MEDIA_TYPES = frozenset({"image/png", "image/jpeg", "image/gif", "image/webp"})
PDF_MEDIA_TYPE = "application/pdf"
DROP_LISTED_SYSTEM_SUBTYPES = frozenset({"status", "retry", "compact_boundary", "api_retry", "hook_started", "hook_response"})
_FORBIDDEN_SCHEMA_KEYWORDS = frozenset({"$id", "$dynamicRef", "$recursiveRef", "$vocabulary"})
_TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}\Z", re.ASCII)
_SHORT_ID_RE = re.compile(r"[A-Za-z0-9._:/-]{1,128}\Z", re.ASCII)
_SUBSCRIPTION_TYPE_RE = re.compile(r"[!-~]+(?: [!-~]+)*\Z", re.ASCII)
_MAX_SUBSCRIPTION_TYPE_LEN = 32
_DISALLOWED_SUBSCRIPTION_TYPES = frozenset({"none", "null", "unknown", "free"})
_ALLOWED_STREAM_EVENTS = frozenset({
    "message_start", "content_block_start", "content_block_delta", "content_block_stop",
    "message_delta", "message_stop", _KEY_ERROR, "ping",
})
_ALLOWED_DELTA_TYPES = frozenset({"text_delta", "thinking_delta", "input_json_delta", "signature_delta"})
_DELTA_FIELD_BY_TYPE: dict[str, str] = {
    "text_delta": _KEY_TEXT,
    "thinking_delta": "thinking",
    "input_json_delta": "partial_json",
    "signature_delta": "signature",
}
_ALLOWED_OUTBOUND_BLOCK_TYPES = frozenset({_KEY_TEXT, "thinking", "tool_use", "redacted_thinking"})
_ALLOWED_MCP_INIT_PARAM_KEYS = frozenset({"protocolVersion", "capabilities", "clientInfo"})
_KNOWN_USAGE_INT_KEYS = frozenset({
    "input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
})
_KNOWN_MODEL_USAGE_NUM_KEYS = frozenset({
    "inputTokens", "outputTokens", "thinkingTokens", "cacheReadInputTokens",
    "cacheCreationInputTokens", "webSearchRequests", "costUSD", "contextWindow", "maxOutputTokens",
})
_KNOWN_CONTEXT_USAGE_NUM_KEYS = frozenset({"totalTokens", "maxTokens", "rawMaxTokens", "percentage"})
_PENDING_CTRL_KEYS = ("pending_permission_requests", "pending_user_dialog_requests")
_PATH_SEPARATOR_RE = re.compile(r"[/\n]")
_HEX_RUN_RE = re.compile(r"[0-9a-f]{16}")
_ALNUM_RUN_RE = re.compile(r"[A-Za-z0-9]{16}")
_DIGIT_RE = re.compile(r"\d", re.ASCII)
_LETTER_RE = re.compile(r"[A-Za-z]")
_SAFE_DROP_NAME_RE = re.compile(r"[^A-Za-z0-9_.:-]", re.ASCII)
MAX_DROP_LOG_ENTRIES = 64
MAX_DROP_NAME_LEN = 40
_CONTROL_FRAME_TYPES = frozenset({_TYPE_CTRL_REQ, _TYPE_CTRL_RESP, "control_cancel_request"})
_UPSTREAM_ERROR_TYPES = frozenset({
    "invalid_request_error", "authentication_error", "permission_error", "not_found_error",
    "request_too_large", "rate_limit_error", "api_error", "overloaded_error",
})
_ALLOWED_MCP_METHODS = frozenset({_SUB_INITIALIZE, _KEY_TOOLS_LIST, _KEY_TOOLS_CALL, "ping", _KEY_NOTIF_INIT, _KEY_NOTIF_CANCEL})
_ALLOWED_STREAM_TOP_KEYS = frozenset({_KEY_TYPE, _KEY_SESSION_ID, "event", "uuid", "parent_tool_use_id"})
_ALLOWED_ASSISTANT_TOP_KEYS = frozenset({_KEY_TYPE, _KEY_SESSION_ID, _KEY_MESSAGE, "uuid", "parent_tool_use_id", _KEY_ERROR})
_ALLOWED_ASSISTANT_MSG_KEYS = frozenset({"id", _KEY_TYPE, "role", _KEY_MODEL, _KEY_CONTENT, "stop_reason", "stop_sequence", "usage"})
_ALLOWED_USER_ECHO_TOP_KEYS = frozenset({_KEY_TYPE, _KEY_SESSION_ID, _KEY_MESSAGE, "uuid", "parent_tool_use_id"})
_ALLOWED_RESULT_KEYS = frozenset({
    _KEY_TYPE, _KEY_SUBTYPE, "is_error", _KEY_RESULT, "stop_reason", "usage", "num_turns",
    "modelUsage", "permission_denials", "errors", _KEY_SESSION_ID, "uuid",
    "duration_ms", "duration_api_ms", "total_cost_usd",
})


def _refuse(
    code: str, *, direction: str = _DIR_S2H, message_type: str = "",
    subtype: str = "", field: str = "", refusal_class: str = _REFUSAL_SANDBOX,
) -> NoReturn:
    raise T2cRefusal(
        code, direction=direction, message_type=message_type,
        subtype=subtype, field=field, refusal_class=refusal_class,
    )


def _is_random_segment(seg: str) -> bool:
    """True for 16 hex digits in a row, or 16 letters and digits in a row with both kinds from there on."""
    if _HEX_RUN_RE.search(seg) is not None:
        return True
    run = _ALNUM_RUN_RE.search(seg)
    if run is None:
        return False
    return _DIGIT_RE.search(seg, run.start()) is not None and _LETTER_RE.search(seg, run.start()) is not None


def _has_random_path_segment(path: str) -> bool:
    if not path.startswith("/"):
        return False
    return any(_is_random_segment(seg) for seg in _PATH_SEPARATOR_RE.split(path))


def _normalize_path_tuple(raw_paths: Sequence[object]) -> tuple[str, ...]:
    return tuple(sorted({p.rstrip("/") for p in raw_paths if type(p) is str and len(p.rstrip("/")) > 1}, key=len, reverse=True))


@dataclass(frozen=True, slots=True)
class HolderPrivatePaths:
    """Split randomized per-launch private paths (content tripwire + metadata) from constant known paths (metadata only)."""

    private_paths: tuple[str, ...] = ()
    known_paths: tuple[str, ...] = ()
    host_home: str | None = None

    def __post_init__(self) -> None:
        cleaned_priv = _normalize_path_tuple(self.private_paths)
        for p in cleaned_priv:
            if not _has_random_path_segment(p):
                _refuse("non_random_private_path", direction=_DIR_H2S, message_type="config", field="private_paths", refusal_class=_REFUSAL_UPSTREAM)
        object.__setattr__(self, "private_paths", cleaned_priv)
        norm_home: str | None = None
        if self.host_home is not None and type(self.host_home) is str:
            h = self.host_home.rstrip("/")
            norm_home = h if len(h) > 1 else None
        object.__setattr__(self, "host_home", norm_home)
        known_all = list(self.known_paths)
        if norm_home is not None:
            known_all.append(norm_home)
        object.__setattr__(self, "known_paths", _normalize_path_tuple(known_all))

    def scrub_metadata(self, text: str) -> str:
        """Replace private paths and known constant paths in metadata/errors only (never user content)."""
        out = text
        for path in self.private_paths:
            out = out.replace(path, _KEY_REDACT_PATH)
        for path in self.known_paths:
            out = out.replace(path, _KEY_REDACT_PATH)
        return out


class PrivatePathTripwire:
    """I12/I6 leak detector for randomized private holder paths across full strings and split stream deltas."""

    def __init__(self, paths: HolderPrivatePaths | None = None) -> None:
        self._paths = HolderPrivatePaths() if paths is None else paths
        self._max_len = max((len(p) for p in self._paths.private_paths), default=0)
        self._delta_tail = ""

    @property
    def paths(self) -> HolderPrivatePaths:
        return self._paths

    def reset_stream(self) -> None:
        self._delta_tail = ""

    def check_text(self, text: str, *, message_type: str, field: str, streaming: bool = False) -> None:
        if not self._paths.private_paths:
            return
        haystack = (self._delta_tail + text) if streaming else text
        for path in self._paths.private_paths:
            if path in haystack:
                _refuse("holder_private_path_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        if streaming:
            self._delta_tail = haystack[-(self._max_len - 1):] if self._max_len > 1 else ""

    def _push_children(self, cur: object, stack: list[object]) -> None:
        if isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)

    def check_tree(self, obj: object, *, message_type: str, field: str) -> None:
        if not self._paths.private_paths:
            return
        stack: list[object] = [obj]
        while stack:
            cur = stack.pop()
            if type(cur) is str:
                self.check_text(cur, message_type=message_type, field=field)
            else:
                self._push_children(cur, stack)


def _has_lone_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8", errors="strict")
        return False
    except UnicodeEncodeError:
        return True


def _replace_lone_surrogates(text: str) -> str:
    try:
        text.encode("utf-8", errors="strict")
        return text
    except UnicodeEncodeError:
        return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text)


def _sanitize_dict_node(
    node: dict[str, object], depth: int, stack: list[tuple[object, int]], *, direction: str, message_type: str, rclass: str,
) -> None:
    for key in list(node.keys()):
        if _has_lone_surrogate(key):
            _refuse("lone_surrogate_json_key", direction=direction, message_type=message_type, refusal_class=rclass)
        val = node[key]
        if type(val) is str:
            node[key] = _replace_lone_surrogates(val)
        elif type(val) in (dict, list):
            stack.append((val, depth + 1))


def _sanitize_list_node(node: list[object], depth: int, stack: list[tuple[object, int]]) -> None:
    for idx, item in enumerate(node):
        if type(item) is str:
            node[idx] = _replace_lone_surrogates(item)
        elif type(item) in (dict, list):
            stack.append((item, depth + 1))


def _sanitize_tree_and_check_depth(obj: dict[str, object], limit: int, *, direction: str, message_type: str) -> None:
    """Enforce JSON depth <= limit, refuse lone surrogates in object keys, and replace them with U+FFFD in string values."""
    stack: list[tuple[object, int]] = [(obj, 0)]
    rclass = _REFUSAL_UPSTREAM if direction == _DIR_H2S else _REFUSAL_SANDBOX
    while stack:
        node, depth = stack.pop()
        if depth > limit:
            _refuse("json_depth_exceeded", direction=direction, message_type=message_type, refusal_class=rclass)
        if type(node) is dict:
            _sanitize_dict_node(node, depth, stack, direction=direction, message_type=message_type, rclass=rclass)
        else:
            _sanitize_list_node(node, depth, stack)


def decode_t2c_line(raw: bytes, *, direction: str = _DIR_S2H, max_bytes: int = MAX_LINE_BYTES) -> dict:
    """Strictly decode one NDJSON line: rejects dup keys/NaN/Infinity/key-surrogates/depth>32; replaces value surrogates with U+FFFD."""
    rclass = _REFUSAL_UPSTREAM if direction == _DIR_H2S else _REFUSAL_SANDBOX
    if type(raw) is not bytes or not raw or len(raw) > max_bytes:
        _refuse("line_size_invalid", direction=direction, refusal_class=rclass)
    body = raw[:-1] if raw.endswith(b"\n") else raw
    if not body or b"\n" in body or b"\r" in body:
        _refuse("line_framing_invalid", direction=direction, refusal_class=rclass)

    def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out = dict(pairs)
        if len(out) != len(pairs):
            _refuse("duplicate_json_key", direction=direction, refusal_class=rclass)
        return out

    def _reject_const(_val: str) -> NoReturn:
        _refuse("non_finite_json_constant", direction=direction, refusal_class=rclass)

    try:
        parsed = json.loads(body.decode("utf-8", errors="strict"), object_pairs_hook=_unique, parse_constant=_reject_const)
    except T2cRefusal:
        raise
    except (ValueError, RecursionError):
        _refuse("malformed_json_line", direction=direction, refusal_class=rclass)
    if type(parsed) is not dict:
        _refuse("json_root_not_object", direction=direction, refusal_class=rclass)
    safe_type = _replace_lone_surrogates(str(parsed.get(_KEY_TYPE, "")))
    _sanitize_tree_and_check_depth(parsed, MAX_JSON_DEPTH, direction=direction, message_type=safe_type)
    return parsed


def encode_t2c_line(payload: Mapping[str, object]) -> bytes:
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


def is_valid_request_id(value: object) -> bool:
    """Return True iff `value` is a bounded ASCII `request_id` accepted by the T2c control protocol."""
    return type(value) is str and _SHORT_ID_RE.fullmatch(value) is not None


def apply_error_result_message(frame: dict[str, object], message: str) -> dict[str, object]:
    """Place `message` in every error-display field OpenCode 2.3.0 reads and drop raw upstream text."""
    frame["is_error"] = True
    frame[_KEY_RESULT] = message
    frame["errors"] = [message]
    frame.pop("permission_denials", None)
    return frame


def complete_token_usage(known: Mapping[str, int] | None = None) -> dict[str, int]:
    """Fill all token counters read by the pinned client."""
    return {key: (known or {}).get(key, 0) for key in sorted(_KNOWN_USAGE_INT_KEYS)}


def build_error_result_frame(
    message: str,
    *,
    session_id: str = "",
    subtype: str = "error_during_execution",
) -> dict[str, object]:
    """Build a synthetic error `result` frame whose readable text OpenCode 2.3.0 always displays."""
    return apply_error_result_message(
        {
            _KEY_TYPE: _TYPE_RESULT,
            _KEY_SUBTYPE: subtype,
            "is_error": True,
            "num_turns": 0,
            "usage": complete_token_usage(),
            _KEY_SESSION_ID: session_id,
        },
        message,
    )


def encode_error_result_line(
    message: str,
    *,
    session_id: str = "",
    subtype: str = "error_during_execution",
) -> bytes:
    """Encode a synthetic error `result` frame as one NDJSON line."""
    return encode_t2c_line(build_error_result_frame(message, session_id=session_id, subtype=subtype))


def encode_control_error_response(request_id: str, message: str) -> bytes:
    """Encode a `control_response` error frame after validating sandbox-supplied `request_id`."""
    if not is_valid_request_id(request_id):
        raise ValueError("invalid request_id")
    return encode_t2c_line({
        _KEY_TYPE: _TYPE_CTRL_RESP,
        _KEY_RESPONSE: {
            _KEY_SUBTYPE: "error",
            _KEY_REQUEST_ID: request_id,
            "error": message,
        },
    })


def sanitize_prompt_text(text: object, *, max_bytes: int, field: str) -> str:
    if not isinstance(text, str):
        _refuse("invalid_prompt_type", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=field)
    if "\x00" in text:
        _refuse("nul_in_prompt", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=field)
    cleaned = "".join(ch if (ord(ch) >= 32 and ord(ch) != 127) or ch in ("\n", "\t") else "?" for ch in text)
    if len(cleaned.encode("utf-8")) > max_bytes:
        _refuse("prompt_size_exceeded", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=field)
    return cleaned


def map_upstream_error_type(raw_error: object) -> str:
    if isinstance(raw_error, dict) and isinstance(raw_error.get(_KEY_TYPE), str) and raw_error[_KEY_TYPE] in _UPSTREAM_ERROR_TYPES:
        return raw_error[_KEY_TYPE]
    return "api_error"


def _matches_magic_bytes(data: bytes, media_type: str) -> bool:
    if media_type == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if media_type == "image/jpeg":
        return data.startswith(b"\xff\xd8\xff")
    if media_type == "image/gif":
        return data.startswith((b"GIF87a", b"GIF89a"))
    if media_type == "image/webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if media_type == PDF_MEDIA_TYPE:
        return data.startswith(b"%PDF-")
    return False


def _validate_base64_media(
    raw_b64: object, media_type: object, *, allowed_types: frozenset[str],
    max_decoded_bytes: int, message_type: str, field: str,
) -> tuple[str, int]:
    if not isinstance(media_type, str) or media_type not in allowed_types:
        _refuse("disallowed_media_type", message_type=message_type, field=field)
    if not isinstance(raw_b64, str) or not raw_b64 or not raw_b64.isascii():
        _refuse("invalid_base64_media", message_type=message_type, field=field)
    if len(raw_b64) > ((max_decoded_bytes + 2) // 3) * 4:
        _refuse("media_size_exceeded", message_type=message_type, field=field)
    try:
        decoded = base64.b64decode(raw_b64, validate=True)
    except ValueError:
        _refuse("malformed_base64_media", message_type=message_type, field=field)
    if not decoded or len(decoded) > max_decoded_bytes:
        _refuse("media_size_exceeded", message_type=message_type, field=field)
    if not _matches_magic_bytes(decoded, media_type):
        _refuse("media_magic_mismatch", message_type=message_type, field=field)
    return raw_b64, len(decoded)


def _validate_anthropic_media_block(block: Mapping[str, object], *, allow_pdf: bool, message_type: str) -> tuple[dict[str, object], str, int]:
    btype = block.get(_KEY_TYPE)
    if set(block) != {_KEY_TYPE, _KEY_SOURCE}:
        _refuse("unexpected_block_fields", message_type=message_type, field=str(btype))
    src = block[_KEY_SOURCE]
    if type(src) is not dict or set(src) != {_KEY_TYPE, _KEY_MEDIA_TYPE, _KEY_DATA} or src[_KEY_TYPE] != _KEY_BASE64:
        _refuse("invalid_media_source", message_type=message_type, field=_KEY_SOURCE)
    if btype == _KEY_IMAGE:
        b64, _ = _validate_base64_media(
            src[_KEY_DATA], src[_KEY_MEDIA_TYPE], allowed_types=ALLOWED_IMAGE_MEDIA_TYPES,
            max_decoded_bytes=MAX_IMAGE_INPUT_BYTES, message_type=message_type, field=_KEY_IMAGE,
        )
        return ({_KEY_TYPE: _KEY_IMAGE, _KEY_SOURCE: {_KEY_TYPE: _KEY_BASE64, _KEY_MEDIA_TYPE: src[_KEY_MEDIA_TYPE], _KEY_DATA: b64}}, _KEY_IMAGE, len(b64))
    if btype == _KEY_DOCUMENT and allow_pdf:
        b64, _ = _validate_base64_media(
            src[_KEY_DATA], src[_KEY_MEDIA_TYPE], allowed_types=frozenset({PDF_MEDIA_TYPE}),
            max_decoded_bytes=MAX_PDF_INPUT_BYTES, message_type=message_type, field=_KEY_DOCUMENT,
        )
        return ({_KEY_TYPE: _KEY_DOCUMENT, _KEY_SOURCE: {_KEY_TYPE: _KEY_BASE64, _KEY_MEDIA_TYPE: PDF_MEDIA_TYPE, _KEY_DATA: b64}}, _KEY_DOCUMENT, len(b64))
    _refuse("disallowed_content_block", message_type=message_type, field=str(btype))


def _validate_mcp_image_block(block: Mapping[str, object], *, message_type: str) -> tuple[dict[str, object], int]:
    if set(block) != {_KEY_TYPE, _KEY_DATA, "mimeType"}:
        _refuse("unexpected_mcp_image_fields", message_type=message_type, field=_KEY_IMAGE)
    b64, _ = _validate_base64_media(
        block[_KEY_DATA], block["mimeType"], allowed_types=ALLOWED_IMAGE_MEDIA_TYPES,
        max_decoded_bytes=MAX_IMAGE_INPUT_BYTES, message_type=message_type, field=_KEY_IMAGE,
    )
    return {_KEY_TYPE: _KEY_IMAGE, _KEY_DATA: b64, "mimeType": block["mimeType"]}, len(b64)


def _validate_text_block(block: Mapping[str, object], *, message_type: str) -> dict[str, str]:
    if set(block) != {_KEY_TYPE, _KEY_TEXT} or type(block[_KEY_TEXT]) is not str:
        _refuse("invalid_text_block", message_type=message_type, field=_KEY_TEXT)
    return {_KEY_TYPE: _KEY_TEXT, _KEY_TEXT: block[_KEY_TEXT]}


@dataclass(slots=True)
class _BlockTotals:
    text_bytes: int = 0
    text_chars: int = 0
    text_blocks: int = 0
    images: int = 0
    pdfs: int = 0
    media_b64: int = 0


def _consume_anthropic_text(
    block: Mapping[str, object], totals: _BlockTotals, *, message_type: str, subtype: str,
    max_text_bytes: int | None, max_text_chars: int | None, max_text_blocks: int | None, text_refusal_class: str,
) -> dict[str, str]:
    clean = _validate_text_block(block, message_type=message_type)
    totals.text_blocks += 1
    totals.text_bytes += len(clean[_KEY_TEXT].encode("utf-8"))
    totals.text_chars += len(clean[_KEY_TEXT])
    if max_text_blocks is not None and totals.text_blocks > max_text_blocks:
        _refuse("text_block_cap", message_type=message_type, subtype=subtype, field=_KEY_CONTENT)
    if (max_text_bytes is not None and totals.text_bytes > max_text_bytes) or (
        max_text_chars is not None and totals.text_chars > max_text_chars
    ):
        _refuse("text_size_cap", message_type=message_type, subtype=subtype, field=_KEY_CONTENT, refusal_class=text_refusal_class)
    return clean


def _consume_anthropic_block(
    block: object, totals: _BlockTotals, *, message_type: str, subtype: str, max_images: int,
    max_pdfs: int, max_text_bytes: int | None, max_text_chars: int | None,
    max_text_blocks: int | None, text_refusal_class: str,
) -> dict[str, object]:
    if not isinstance(block, dict):
        _refuse("invalid_content_block", message_type=message_type, subtype=subtype, field=_KEY_CONTENT)
    btype = block.get(_KEY_TYPE)
    if btype == _KEY_TEXT:
        return _consume_anthropic_text(
            block, totals, message_type=message_type, subtype=subtype, max_text_bytes=max_text_bytes,
            max_text_chars=max_text_chars, max_text_blocks=max_text_blocks, text_refusal_class=text_refusal_class,
        )
    if btype not in (_KEY_IMAGE, _KEY_DOCUMENT):
        _refuse("disallowed_content_block", message_type=message_type, subtype=subtype, field=str(btype))
    clean_media, kind, b64_len = _validate_anthropic_media_block(block, allow_pdf=True, message_type=message_type)
    totals.images += 1 if kind == _KEY_IMAGE else 0
    totals.pdfs += 1 if kind == _KEY_DOCUMENT else 0
    totals.media_b64 += b64_len
    if totals.images > max_images or totals.pdfs > max_pdfs or totals.media_b64 > MAX_MEDIA_TOTAL_B64_BYTES:
        _refuse("media_cap_exceeded", message_type=message_type, subtype=subtype, field=kind)
    return clean_media


def _validate_anthropic_blocks(
    blocks: Sequence[object], *, message_type: str, subtype: str, max_images: int, max_pdfs: int,
    max_text_bytes: int | None, max_text_chars: int | None, max_text_blocks: int | None,
    text_refusal_class: str,
) -> list[dict[str, object]]:
    totals = _BlockTotals()
    return [
        _consume_anthropic_block(
            block, totals, message_type=message_type, subtype=subtype, max_images=max_images, max_pdfs=max_pdfs,
            max_text_bytes=max_text_bytes, max_text_chars=max_text_chars, max_text_blocks=max_text_blocks,
            text_refusal_class=text_refusal_class,
        )
        for block in blocks
    ]


def validate_user_frame(frame: Mapping[str, object]) -> dict[str, object]:
    """Validate sandbox `user` frame (M1 `client_composed: true`, text/image/PDF caps, compaction guidance)."""
    keys = set(frame)
    required = {_KEY_TYPE, "uuid", _KEY_MESSAGE, "parent_tool_use_id", "client_composed"}
    if not (required <= keys <= (required | {"priority"})):
        _refuse("unexpected_user_fields", message_type=_TYPE_USER, field="frame")
    if not is_valid_uuid(frame["uuid"]) or frame["parent_tool_use_id"] is not None or frame["client_composed"] is not True:
        _refuse("invalid_user_metadata", message_type=_TYPE_USER, field="client_composed")
    if "priority" in frame and frame["priority"] != "next":
        _refuse("invalid_user_priority", message_type=_TYPE_USER, field="priority")
    msg = frame[_KEY_MESSAGE]
    if type(msg) is not dict or set(msg) != {"role", _KEY_CONTENT} or msg["role"] != _TYPE_USER:
        _refuse("invalid_user_message", message_type=_TYPE_USER, field=_KEY_MESSAGE)
    blocks = msg[_KEY_CONTENT]
    if type(blocks) is not list or not blocks:
        _refuse("user_content_must_be_array", message_type=_TYPE_USER, field=_KEY_CONTENT)
    out_blocks = _validate_anthropic_blocks(
        blocks, message_type=_TYPE_USER, subtype="", max_images=MAX_USER_IMAGES, max_pdfs=MAX_USER_PDFS,
        max_text_bytes=MAX_USER_TEXT_BYTES, max_text_chars=None, max_text_blocks=MAX_USER_TEXT_BLOCKS,
        text_refusal_class=_REFUSAL_COMPACTION,
    )
    out: dict[str, object] = {
        _KEY_TYPE: _TYPE_USER, "uuid": frame["uuid"],
        _KEY_MESSAGE: {"role": _TYPE_USER, _KEY_CONTENT: out_blocks},
        "parent_tool_use_id": None, "client_composed": True,
    }
    if "priority" in frame:
        out["priority"] = "next"
    return out


def _visit_schema_dict(node: Mapping[str, object], depth: int, stack: list[tuple[object, int]]) -> None:
    for key, val in node.items():
        if key in _FORBIDDEN_SCHEMA_KEYWORDS:
            _refuse("forbidden_schema_keyword", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field=key)
        if key == "$ref" and (type(val) is not str or not val.startswith("#/")):
            _refuse("external_schema_ref", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field="$ref")
        if type(val) in (dict, list):
            stack.append((val, depth + 1))


def _visit_schema_node(node: object, depth: int, stack: list[tuple[object, int]]) -> None:
    if isinstance(node, dict):
        _visit_schema_dict(node, depth, stack)
        return
    for item in node:
        if type(item) in (dict, list):
            stack.append((item, depth + 1))


def _validate_tool_schema(schema: object) -> dict[str, object]:
    if not isinstance(schema, dict):
        _refuse("invalid_tool_schema", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field="inputSchema")
    if len(json.dumps(schema, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("utf-8")) > MAX_TOOL_SCHEMA_BYTES:
        _refuse("tool_schema_size_exceeded", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field="inputSchema")
    stack: list[tuple[object, int]] = [(schema, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_TOOL_SCHEMA_DEPTH:
            _refuse("tool_schema_depth_exceeded", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field="inputSchema")
        _visit_schema_node(node, depth, stack)
    return dict(schema)


def _validate_mcp_caps_and_info(caps: object, sinfo: object) -> tuple[dict[str, object], dict[str, str]]:
    if not isinstance(caps, dict) or set(caps) != {_KEY_TOOLS} or not isinstance(caps[_KEY_TOOLS], dict):
        _refuse("disallowed_mcp_capabilities", message_type=_TYPE_CTRL_RESP, subtype=_SUB_INITIALIZE, field="capabilities")
    tools_cap = caps[_KEY_TOOLS]
    if not set(tools_cap).issubset({"listChanged"}) or ("listChanged" in tools_cap and tools_cap["listChanged"] is not False):
        _refuse("disallowed_mcp_list_changed", message_type=_TYPE_CTRL_RESP, subtype=_SUB_INITIALIZE, field="listChanged")
    if not isinstance(sinfo, dict) or set(sinfo) != {"name", "version"} or sinfo["name"] != _KEY_OPENCODE:
        _refuse("invalid_mcp_server_info", message_type=_TYPE_CTRL_RESP, subtype=_SUB_INITIALIZE, field="serverInfo")
    ver = sinfo["version"]
    if type(ver) is not str or not 1 <= len(ver) <= MAX_MCP_SERVER_VERSION_LEN or _has_forbidden_control_chars(ver, allow_ws=False):
        _refuse("invalid_mcp_server_info", message_type=_TYPE_CTRL_RESP, subtype=_SUB_INITIALIZE, field="serverInfo")
    return {_KEY_TOOLS: dict(tools_cap)}, {"name": _KEY_OPENCODE, "version": ver}


def validate_mcp_initialize_result(result: object) -> dict[str, object]:
    required = {"protocolVersion", "capabilities", "serverInfo"}
    if not isinstance(result, dict) or not (required <= set(result) <= (required | {"instructions"})):
        _refuse("invalid_mcp_init_result", message_type=_TYPE_CTRL_RESP, subtype=_SUB_INITIALIZE, field=_KEY_RESULT)
    proto = result["protocolVersion"]
    if type(proto) is not str or not 1 <= len(proto) <= 32 or _has_forbidden_control_chars(proto, allow_ws=False):
        _refuse("invalid_mcp_protocol_version", message_type=_TYPE_CTRL_RESP, subtype=_SUB_INITIALIZE, field="protocolVersion")
    clean_caps, clean_info = _validate_mcp_caps_and_info(result["capabilities"], result["serverInfo"])
    out: dict[str, object] = {"protocolVersion": proto, "capabilities": clean_caps, "serverInfo": clean_info}
    if "instructions" in result:
        instr = result["instructions"]
        if type(instr) is not str or len(instr.encode("utf-8")) > MAX_MCP_INSTRUCTIONS_BYTES:
            _refuse("invalid_mcp_instructions", message_type=_TYPE_CTRL_RESP, subtype=_SUB_INITIALIZE, field="instructions")
        out["instructions"] = instr
    return out


def _validate_single_tool(tool: object) -> tuple[str, dict[str, object]]:
    required = {"name", "description", "inputSchema"}
    if not isinstance(tool, dict) or not (required <= set(tool) <= (required | {"annotations", "_meta"})):
        _refuse("invalid_tool_entry", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field=_KEY_TOOLS)
    name, desc = tool["name"], tool["description"]
    if type(name) is not str or _TOOL_NAME_RE.fullmatch(name) is None:
        _refuse("invalid_tool_name", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field="name")
    if type(desc) is not str or len(desc.encode("utf-8")) > MAX_TOOL_DESC_BYTES:
        _refuse("invalid_tool_description", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field="description")
    clean: dict[str, object] = {"name": name, "description": desc, "inputSchema": _validate_tool_schema(tool["inputSchema"])}
    if "annotations" in tool:
        ann = tool["annotations"]
        if type(ann) is not dict or set(ann) != {"readOnlyHint"} or type(ann["readOnlyHint"]) is not bool:
            _refuse("invalid_tool_annotations", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field="annotations")
        clean["annotations"] = {"readOnlyHint": ann["readOnlyHint"]}
    if "_meta" in tool:
        clean["_meta"] = _validate_tool_meta(tool["_meta"])
    return name, clean


def _validate_tool_meta(meta: object) -> dict[str, object]:
    if not isinstance(meta, dict) or not set(meta).issubset({_KEY_META_ALWAYS_LOAD, _KEY_META_MAX_RESULT}):
        _refuse("invalid_tool_meta", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field="_meta")
    out: dict[str, object] = {}
    if _KEY_META_ALWAYS_LOAD in meta:
        if type(meta[_KEY_META_ALWAYS_LOAD]) is not bool:
            _refuse("invalid_tool_meta", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field=_KEY_META_ALWAYS_LOAD)
        out[_KEY_META_ALWAYS_LOAD] = meta[_KEY_META_ALWAYS_LOAD]
    if _KEY_META_MAX_RESULT in meta:
        val = meta[_KEY_META_MAX_RESULT]
        if type(val) is not int or not 1 <= val <= MAX_META_RESULT_CHARS:
            _refuse("invalid_tool_meta", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field=_KEY_META_MAX_RESULT)
        out[_KEY_META_MAX_RESULT] = val
    return out


def validate_tools_list_result(result: object) -> tuple[dict[str, object], frozenset[str]]:
    if not isinstance(result, dict) or set(result) != {_KEY_TOOLS} or not isinstance(result[_KEY_TOOLS], list):
        _refuse("invalid_tools_list", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field=_KEY_TOOLS)
    tools = result[_KEY_TOOLS]
    if len(tools) > MAX_TOOLS_LIST:
        _refuse("tools_list_too_large", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field=_KEY_TOOLS)
    seen: set[str] = set()
    cleaned: list[dict[str, object]] = []
    for item in tools:
        name, clean = _validate_single_tool(item)
        if name in seen:
            _refuse("duplicate_tool_name", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_LIST, field="name")
        seen.add(name)
        cleaned.append(clean)
    return {_KEY_TOOLS: cleaned}, frozenset(seen)


def _validate_hooks_declaration(hooks: object) -> tuple[dict[str, object], str, str]:
    if not isinstance(hooks, dict) or set(hooks) != {_KEY_PRE_TOOL, _KEY_POST_TOOL}:
        _refuse("invalid_hooks_declaration", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_HOOKS)
    pre_id = _single_hook_callback_id(hooks[_KEY_PRE_TOOL], _KEY_PRE_TOOL)
    post_id = _single_hook_callback_id(hooks[_KEY_POST_TOOL], _KEY_POST_TOOL)
    if pre_id == post_id:
        _refuse("duplicate_hook_callback_id", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_HOOKS)
    return ({_KEY_PRE_TOOL: [{"hookCallbackIds": [pre_id]}], _KEY_POST_TOOL: [{"hookCallbackIds": [post_id]}]}, pre_id, post_id)


def _single_hook_callback_id(entries: object, event_name: str) -> str:
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict) or set(entries[0]) != {"hookCallbackIds"}:
        _refuse("invalid_hook_entry", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=event_name)
    ids = entries[0]["hookCallbackIds"]
    if type(ids) is not list or len(ids) != 1 or type(ids[0]) is not str or _SHORT_ID_RE.fullmatch(ids[0]) is None:
        _refuse("invalid_hook_callback_id", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=event_name)
    return ids[0]


@dataclass(frozen=True, slots=True)
class ValidatedInitializeRequest:
    request_id: str
    mode: str
    frame: dict[str, object]
    pre_hook_id: str | None
    post_hook_id: str | None
    manifest_tools: frozenset[str] | None
    has_opencode_mcp: bool


def validate_initialize_request(frame: Mapping[str, object], *, tools_enabled: bool) -> ValidatedInitializeRequest:
    if len(encode_t2c_line(frame)) > MAX_INITIALIZE_BYTES:
        _refuse("initialize_size_exceeded", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE)
    req_id, req = _unpack_control_request(frame, expected_subtype=_SUB_INITIALIZE)
    keys = set(req)
    if req.get(_KEY_SKILLS) != []:
        _refuse("disallowed_skills", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_SKILLS)
    if _KEY_APPEND_PROMPT in keys:
        return _validate_primary_init(req_id, req, tools_enabled=tools_enabled)
    if _KEY_SYSTEM_PROMPT in keys and _KEY_HOOKS in keys:
        return _validate_side_call_init(req_id, req)
    if keys == {_KEY_SUBTYPE, _KEY_SKILLS, _KEY_SYSTEM_PROMPT}:
        if req[_KEY_SYSTEM_PROMPT] != [""]:
            _refuse("invalid_probe_prompt", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_SYSTEM_PROMPT)
        out = {_KEY_TYPE: _TYPE_CTRL_REQ, _KEY_REQUEST_ID: req_id, _KEY_REQUEST: {_KEY_SUBTYPE: _SUB_INITIALIZE, _KEY_SYSTEM_PROMPT: [""], _KEY_SKILLS: []}}
        return ValidatedInitializeRequest(req_id, "probe", out, None, None, None, False)
    _refuse("invalid_initialize_shape", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE)


def _validate_primary_init(req_id: str, req: Mapping[str, object], *, tools_enabled: bool) -> ValidatedInitializeRequest:
    no_mcp = {_KEY_SUBTYPE, _KEY_HOOKS, _KEY_APPEND_PROMPT, _KEY_SNAPSHOT, _KEY_SKILLS}
    with_mcp = no_mcp | {_KEY_SDK_MCP, _KEY_SDK_MANIFESTS}
    keys = set(req)
    if keys not in (with_mcp, no_mcp) or req[_KEY_SNAPSHOT] is not False:
        _refuse("unexpected_initialize_keys", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE)
    append_clean = sanitize_prompt_text(req[_KEY_APPEND_PROMPT], max_bytes=MAX_PRIMARY_APPEND_BYTES, field=_KEY_APPEND_PROMPT)
    hooks_clean, pre_id, post_id = _validate_hooks_declaration(req[_KEY_HOOKS])
    body: dict[str, object] = {
        _KEY_SUBTYPE: _SUB_INITIALIZE, _KEY_HOOKS: hooks_clean,
        _KEY_APPEND_PROMPT: append_clean, _KEY_SNAPSHOT: False, _KEY_SKILLS: [],
    }
    manifest_tools: frozenset[str] | None = None
    has_mcp = keys == with_mcp
    if has_mcp:
        if not tools_enabled:
            _refuse("mcp_disallowed_under_tools_off", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_SDK_MCP)
        manifest_clean, manifest_tools = _validate_sdk_mcp_fields(req)
        body[_KEY_SDK_MCP] = [_KEY_OPENCODE]
        body[_KEY_SDK_MANIFESTS] = manifest_clean
    out = {_KEY_TYPE: _TYPE_CTRL_REQ, _KEY_REQUEST_ID: req_id, _KEY_REQUEST: body}
    return ValidatedInitializeRequest(req_id, "primary", out, pre_id, post_id, manifest_tools, has_mcp)


def _validate_sdk_mcp_fields(req: Mapping[str, object]) -> tuple[dict[str, object], frozenset[str]]:
    if req[_KEY_SDK_MCP] != [_KEY_OPENCODE]:
        _refuse("disallowed_sdk_mcp_server", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_SDK_MCP)
    manifests = req[_KEY_SDK_MANIFESTS]
    if type(manifests) is not dict or set(manifests) != {_KEY_OPENCODE}:
        _refuse("invalid_sdk_mcp_manifest", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_SDK_MANIFESTS)
    entry = manifests[_KEY_OPENCODE]
    if type(entry) is not dict or set(entry) != {"initializeResult", "toolsListResult"}:
        _refuse("invalid_sdk_mcp_manifest", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_SDK_MANIFESTS)
    init_res = validate_mcp_initialize_result(entry["initializeResult"])
    tools_res, tool_names = validate_tools_list_result(entry["toolsListResult"])
    if not tool_names:
        _refuse("empty_sdk_mcp_tools", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_SDK_MANIFESTS)
    return {_KEY_OPENCODE: {"initializeResult": init_res, "toolsListResult": tools_res}}, tool_names


def _validate_side_call_init(req_id: str, req: Mapping[str, object]) -> ValidatedInitializeRequest:
    if set(req) != {_KEY_SUBTYPE, _KEY_HOOKS, _KEY_SKILLS, _KEY_SYSTEM_PROMPT}:
        _refuse("unexpected_side_call_keys", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE)
    raw_prompt = req[_KEY_SYSTEM_PROMPT]
    if type(raw_prompt) is list and len(raw_prompt) == 1:
        normalized: object = [sanitize_prompt_text(raw_prompt[0], max_bytes=MAX_SIDE_PROMPT_BYTES, field=_KEY_SYSTEM_PROMPT)]
    elif type(raw_prompt) is str:
        normalized = sanitize_prompt_text(raw_prompt, max_bytes=MAX_SIDE_PROMPT_BYTES, field=_KEY_SYSTEM_PROMPT)
    else:
        _refuse("invalid_side_call_prompt", message_type=_TYPE_CTRL_REQ, subtype=_SUB_INITIALIZE, field=_KEY_SYSTEM_PROMPT)
    hooks_clean, pre_id, post_id = _validate_hooks_declaration(req[_KEY_HOOKS])
    out = {
        _KEY_TYPE: _TYPE_CTRL_REQ, _KEY_REQUEST_ID: req_id,
        _KEY_REQUEST: {_KEY_SUBTYPE: _SUB_INITIALIZE, _KEY_HOOKS: hooks_clean, _KEY_SYSTEM_PROMPT: normalized, _KEY_SKILLS: []},
    }
    return ValidatedInitializeRequest(req_id, "side_call", out, pre_id, post_id, None, False)


def _unpack_control_request(
    frame: Mapping[str, object], *, expected_subtype: str | None = None, direction: str = _DIR_S2H,
) -> tuple[str, dict[str, object]]:
    rclass = _REFUSAL_UPSTREAM if direction == _DIR_H2S else _REFUSAL_SANDBOX
    base_keys = {_KEY_TYPE, _KEY_REQUEST_ID, _KEY_REQUEST}
    extra = set(frame) - base_keys
    flush_ok = direction == _DIR_H2S and extra == {"flush"} and type(frame.get("flush")) is bool
    if not base_keys.issubset(frame) or (extra and not flush_ok) or frame[_KEY_TYPE] != _TYPE_CTRL_REQ:
        _refuse("invalid_control_request", direction=direction, message_type=_TYPE_CTRL_REQ, refusal_class=rclass)
    req_id, req = frame[_KEY_REQUEST_ID], frame[_KEY_REQUEST]
    if type(req_id) is not str or _SHORT_ID_RE.fullmatch(req_id) is None or type(req) is not dict:
        _refuse("invalid_control_request_id", direction=direction, message_type=_TYPE_CTRL_REQ, refusal_class=rclass)
    sub = req.get(_KEY_SUBTYPE)
    if type(sub) is not str or (expected_subtype is not None and sub != expected_subtype):
        _refuse("disallowed_control_subtype", direction=direction, message_type=_TYPE_CTRL_REQ, subtype=str(sub), refusal_class=rclass)
    return req_id, req


def _validate_set_model_req(
    req_id: str, req: Mapping[str, object], allowed_opaque_models: Mapping[str, str],
) -> tuple[str, str, dict[str, object], str | None]:
    if set(req) != {_KEY_SUBTYPE, _KEY_MODEL} or type(req[_KEY_MODEL]) is not str:
        _refuse("invalid_set_model", message_type=_TYPE_CTRL_REQ, subtype=_SUB_SET_MODEL, field=_KEY_MODEL)
    opaque = req[_KEY_MODEL]
    if opaque == "default":
        _refuse("default_model_refused", message_type=_TYPE_CTRL_REQ, subtype=_SUB_SET_MODEL, field=_KEY_MODEL)
    real_slug = allowed_opaque_models.get(opaque)
    if real_slug is None:
        return req_id, _SUB_SET_MODEL, {}, opaque
    frame = {_KEY_TYPE: _TYPE_CTRL_REQ, _KEY_REQUEST_ID: req_id, _KEY_REQUEST: {_KEY_SUBTYPE: _SUB_SET_MODEL, _KEY_MODEL: real_slug}}
    return req_id, _SUB_SET_MODEL, frame, None


class UnsupportedEffortLevel(T2cRefusal):
    """A well-formed effort request that can receive a local control response."""

    def __init__(self, request_id: str) -> None:
        super().__init__(
            "unsupported_effort_level", message_type=_TYPE_CTRL_REQ, subtype=_SUB_APPLY_FLAG, field="effortLevel",
        )
        self.request_id = request_id


def _validate_apply_flag_req(
    req_id: str, req: Mapping[str, object], supported_efforts: Collection[str],
) -> tuple[str, str, dict[str, object], None]:
    if set(req) != {_KEY_SUBTYPE, "settings"} or type(req["settings"]) is not dict or set(req["settings"]) != {"effortLevel"}:
        _refuse("invalid_flag_settings", message_type=_TYPE_CTRL_REQ, subtype=_SUB_APPLY_FLAG, field="settings")
    level = req["settings"]["effortLevel"]
    if level is not None:
        if type(level) is not str or level not in VALID_EFFORT_LEVELS:
            _refuse("invalid_effort_level", message_type=_TYPE_CTRL_REQ, subtype=_SUB_APPLY_FLAG, field="effortLevel")
        if level not in supported_efforts:
            raise UnsupportedEffortLevel(req_id)
    frame = {_KEY_TYPE: _TYPE_CTRL_REQ, _KEY_REQUEST_ID: req_id, _KEY_REQUEST: {_KEY_SUBTYPE: _SUB_APPLY_FLAG, "settings": {"effortLevel": level}}}
    return req_id, _SUB_APPLY_FLAG, frame, None


def validate_sandbox_control_request(
    frame: Mapping[str, object], *, allowed_opaque_models: Mapping[str, str],
    supported_efforts: Collection[str],
) -> tuple[str, str, dict[str, object], str | None]:
    """Validate request shape and effort membership against the supplied model capabilities."""
    req_id, req = _unpack_control_request(frame)
    sub = req[_KEY_SUBTYPE]
    if sub == _SUB_SET_MODEL:
        return _validate_set_model_req(req_id, req, allowed_opaque_models)
    if sub == _SUB_APPLY_FLAG:
        return _validate_apply_flag_req(req_id, req, supported_efforts)
    if sub == _SUB_CONTEXT_USAGE:
        if set(req) != {_KEY_SUBTYPE, "detail"} or req["detail"] != "summary":
            _refuse("invalid_context_usage", message_type=_TYPE_CTRL_REQ, subtype=sub, field="detail")
        return req_id, sub, {_KEY_TYPE: _TYPE_CTRL_REQ, _KEY_REQUEST_ID: req_id, _KEY_REQUEST: {_KEY_SUBTYPE: sub, "detail": "summary"}}, None
    if sub == _SUB_INTERRUPT:
        if set(req) != {_KEY_SUBTYPE}:
            _refuse("invalid_interrupt", message_type=_TYPE_CTRL_REQ, subtype=sub)
        return req_id, sub, {_KEY_TYPE: _TYPE_CTRL_REQ, _KEY_REQUEST_ID: req_id, _KEY_REQUEST: {_KEY_SUBTYPE: sub}}, None
    _refuse("disallowed_control_subtype", message_type=_TYPE_CTRL_REQ, subtype=sub)


def _consume_tool_call_block(block: object, totals: _BlockTotals) -> dict[str, object]:
    if not isinstance(block, dict):
        _refuse("invalid_tool_block", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_CALL, field=_KEY_CONTENT)
    btype = block.get(_KEY_TYPE)
    if btype == _KEY_TEXT:
        clean = _validate_text_block(block, message_type=_TYPE_CTRL_RESP)
        totals.text_chars += len(clean[_KEY_TEXT])
        if totals.text_chars > MAX_TOOL_TEXT_CHARS:
            _refuse("tool_result_text_cap", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_CALL, field=_KEY_TEXT)
        return clean
    if btype != _KEY_IMAGE:
        _refuse("disallowed_tool_result_block", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_CALL, field=str(btype))
    clean_img, b64_len = _validate_mcp_image_block(block, message_type=_TYPE_CTRL_RESP)
    totals.images += 1
    totals.media_b64 += b64_len
    if totals.images > MAX_TOOL_IMAGES or totals.media_b64 > MAX_MEDIA_TOTAL_B64_BYTES:
        _refuse("tool_result_image_cap", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_CALL, field=_KEY_IMAGE)
    return clean_img


def validate_tools_call_result(result: object) -> dict[str, object]:
    if not isinstance(result, dict) or set(result) != {_KEY_CONTENT, "isError"} or type(result["isError"]) is not bool:
        _refuse("invalid_tools_call_result", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_CALL, field=_KEY_RESULT)
    blocks = result[_KEY_CONTENT]
    if type(blocks) is not list or len(blocks) > MAX_TOOL_BLOCKS:
        _refuse("tools_call_blocks_invalid", message_type=_TYPE_CTRL_RESP, subtype=_KEY_TOOLS_CALL, field=_KEY_CONTENT)
    totals = _BlockTotals()
    return {_KEY_CONTENT: [_consume_tool_call_block(blk, totals) for blk in blocks], "isError": result["isError"]}


def validate_hook_callback_response(response_body: object, *, hook_event: str) -> dict[str, object]:
    if not isinstance(response_body, dict):
        _refuse("invalid_hook_response", message_type=_TYPE_CTRL_RESP, subtype=_SUB_HOOK_CB)
    if not response_body:
        return {}
    if hook_event != _KEY_POST_TOOL or set(response_body) != {"hookSpecificOutput"}:
        _refuse("disallowed_hook_response_keys", message_type=_TYPE_CTRL_RESP, subtype=hook_event)
    specific = response_body["hookSpecificOutput"]
    if (
        type(specific) is not dict or set(specific) != {"hookEventName", "updatedMCPToolOutput"}
        or specific["hookEventName"] != _KEY_POST_TOOL or type(specific["updatedMCPToolOutput"]) is not list
    ):
        _refuse("invalid_post_tool_output", message_type=_TYPE_CTRL_RESP, subtype=_KEY_POST_TOOL)
    blocks = specific["updatedMCPToolOutput"]
    if not blocks or len(blocks) > MAX_TOOL_BLOCKS:
        _refuse("post_tool_blocks_cap", message_type=_TYPE_CTRL_RESP, subtype=_KEY_POST_TOOL)
    clean_blocks = _validate_anthropic_blocks(
        blocks, message_type=_TYPE_CTRL_RESP, subtype=_KEY_POST_TOOL, max_images=MAX_TOOL_IMAGES, max_pdfs=MAX_TOOL_PDFS,
        max_text_bytes=None, max_text_chars=MAX_TOOL_TEXT_CHARS, max_text_blocks=None, text_refusal_class=_REFUSAL_SANDBOX,
    )
    return {"hookSpecificOutput": {"hookEventName": _KEY_POST_TOOL, "updatedMCPToolOutput": clean_blocks}}


def _validate_jsonrpc_error_obj(err: object, *, expected_id: int | str, method: str) -> dict[str, object]:
    if (
        not isinstance(err, dict) or set(err) != {"code", _KEY_MESSAGE} or type(err["code"]) is not int
        or type(err[_KEY_MESSAGE]) is not str or len(err[_KEY_MESSAGE].encode("utf-8")) > MAX_ERROR_TEXT_BYTES
    ):
        _refuse("invalid_mcp_jsonrpc_error", message_type=_TYPE_CTRL_RESP, subtype=method, field=_KEY_ERROR)
    return {_KEY_JSONRPC: "2.0", "id": expected_id, _KEY_ERROR: {"code": err["code"], _KEY_MESSAGE: err[_KEY_MESSAGE]}}


def _validate_jsonrpc_result_obj(
    result: object, *, expected_id: int | str, method: str,
) -> tuple[dict[str, object], frozenset[str] | None]:
    if method == _SUB_INITIALIZE:
        return {_KEY_JSONRPC: "2.0", "id": expected_id, _KEY_RESULT: validate_mcp_initialize_result(result)}, None
    if method == _KEY_TOOLS_LIST:
        clean, names = validate_tools_list_result(result)
        return {_KEY_JSONRPC: "2.0", "id": expected_id, _KEY_RESULT: clean}, names
    if method == _KEY_TOOLS_CALL:
        return {_KEY_JSONRPC: "2.0", "id": expected_id, _KEY_RESULT: validate_tools_call_result(result)}, None
    if method == "ping":
        if not isinstance(result, dict) or result:
            _refuse("invalid_ping_result", message_type=_TYPE_CTRL_RESP, subtype="ping", field=_KEY_RESULT)
        return {_KEY_JSONRPC: "2.0", "id": expected_id, _KEY_RESULT: {}}, None
    _refuse("disallowed_mcp_method", message_type=_TYPE_CTRL_RESP, subtype=method)


def validate_jsonrpc_error_or_result(
    mcp_resp: object, *, expected_id: int | str, method: str,
) -> tuple[dict[str, object], frozenset[str] | None]:
    actual_id = mcp_resp.get("id") if isinstance(mcp_resp, dict) else None
    if (
        not isinstance(mcp_resp, dict)
        or mcp_resp.get(_KEY_JSONRPC) != "2.0"
        or type(actual_id) is not type(expected_id)
        or actual_id != expected_id
    ):
        _refuse("invalid_mcp_jsonrpc_envelope", message_type=_TYPE_CTRL_RESP, subtype=method, field=_KEY_MCP_RESP)
    has_res, has_err = _KEY_RESULT in mcp_resp, _KEY_ERROR in mcp_resp
    if has_res == has_err or set(mcp_resp) != {_KEY_JSONRPC, "id", _KEY_RESULT if has_res else _KEY_ERROR}:
        _refuse("invalid_mcp_jsonrpc_keys", message_type=_TYPE_CTRL_RESP, subtype=method, field=_KEY_MCP_RESP)
    if has_err:
        return _validate_jsonrpc_error_obj(mcp_resp[_KEY_ERROR], expected_id=expected_id, method=method), None
    return _validate_jsonrpc_result_obj(mcp_resp[_KEY_RESULT], expected_id=expected_id, method=method)


def _check_no_pending_control_requests(resp: Mapping[str, object]) -> None:
    for key in _PENDING_CTRL_KEYS:
        if key in resp:
            val = resp[key]
            if type(val) is not list or val:
                _refuse("pending_control_requests_refused", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, field=key, refusal_class=_REFUSAL_UPSTREAM)


def _record_drop(drop_log: list[str] | None, raw_name: str) -> None:
    if drop_log is not None and len(drop_log) < MAX_DROP_LOG_ENTRIES:
        safe = _SAFE_DROP_NAME_RE.sub("_", raw_name)[:MAX_DROP_NAME_LEN] or "unknown"
        drop_log.append(safe)


def verify_and_redact_initialize_response(
    frame: Mapping[str, object], *, expected_request_id: str, pinned_claude_version: str,
    projected_models: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    if len(encode_t2c_line(frame)) > MAX_INIT_REPLY_BYTES:
        _refuse("init_reply_too_large", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, refusal_class=_REFUSAL_UPSTREAM)
    if frame.get(_KEY_TYPE) != _TYPE_CTRL_RESP or type(frame.get(_KEY_RESPONSE)) is not dict:
        _refuse("invalid_init_reply", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, refusal_class=_REFUSAL_UPSTREAM)
    resp = frame[_KEY_RESPONSE]
    _check_no_pending_control_requests(resp)
    if resp.get(_KEY_SUBTYPE) != _SUB_SUCCESS or resp.get(_KEY_REQUEST_ID) != expected_request_id or type(resp.get(_KEY_RESPONSE)) is not dict:
        _refuse("invalid_init_reply_envelope", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, refusal_class=_REFUSAL_UPSTREAM)
    body = resp[_KEY_RESPONSE]
    if body.get("claude_code_version") != pinned_claude_version:
        _refuse("claude_version_mismatch", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, field="claude_code_version", refusal_class=_REFUSAL_UPSTREAM)
    for rc_field in _REMOTE_CONTROL_DISABLED_FIELDS:
        if body.get(rc_field) is not False:
            _refuse("remote_control_not_disabled", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, field=rc_field, refusal_class=_REFUSAL_UPSTREAM)
    if body.get("current_permission_mode") != _KEY_DEFAULT:
        _refuse("unexpected_permission_mode", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, field="current_permission_mode", refusal_class=_REFUSAL_UPSTREAM)
    account = _verify_and_redact_account(body.get("account"))
    return {
        _KEY_TYPE: _TYPE_CTRL_RESP,
        _KEY_RESPONSE: {
            _KEY_SUBTYPE: _SUB_SUCCESS, _KEY_REQUEST_ID: expected_request_id,
            _KEY_RESPONSE: {
                "commands": [], "agents": [], "output_style": "default", "available_output_styles": ["default"],
                "models": [dict(entry) for entry in projected_models], "account": account,
                "claude_code_version": pinned_claude_version,
            },
        },
    }


def _verify_and_redact_account(account: object) -> dict[str, str]:
    if not isinstance(account, dict):
        _refuse("missing_account_metadata", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, field="account", refusal_class=_REFUSAL_UPSTREAM)
    api_key_source = account.get("apiKeySource")
    if api_key_source is not None and api_key_source != _KEY_NONE_STR:
        _refuse("unexpected_api_key_source", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, field="apiKeySource", refusal_class=_REFUSAL_UPSTREAM)
    if account.get("apiProvider") != _KEY_FIRST_PARTY:
        _refuse("unexpected_api_provider", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, field="apiProvider", refusal_class=_REFUSAL_UPSTREAM)
    sub_type = account.get("subscriptionType")
    if (
        type(sub_type) is not str
        or not 1 <= len(sub_type) <= _MAX_SUBSCRIPTION_TYPE_LEN
        or _SUBSCRIPTION_TYPE_RE.fullmatch(sub_type) is None
        or sub_type.lower() in _DISALLOWED_SUBSCRIPTION_TYPES
    ):
        _refuse("missing_subscription_type", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, field="subscriptionType", refusal_class=_REFUSAL_UPSTREAM)
    return {"apiKeySource": _KEY_NONE_STR, "apiProvider": _KEY_FIRST_PARTY}


def _check_system_init_frame(
    frame: Mapping[str, object], *, expected_holder_session: str, expected_real_model: str,
    pinned_claude_version: str, expected_tools: frozenset[str], expected_servers: list[dict[str, str]],
) -> None:
    basics_ok = (
        is_valid_uuid(frame.get("uuid"))
        and frame.get(_KEY_SESSION_ID) == expected_holder_session
        and frame.get(_KEY_MODEL) == expected_real_model
        and frame.get("permissionMode") == _KEY_DEFAULT
        and frame.get("apiKeySource") == _KEY_NONE_STR
        and frame.get("claude_code_version") == pinned_claude_version
    )
    if (
        not basics_ok
        or frame.get("plugins") != []
        or frame.get("slash_commands") != []
        or frame.get(_KEY_SKILLS) != []
        or frame.get("terminal_slash_commands") not in (None, [])
        or frame.get("mcp_servers") != expected_servers
    ):
        _refuse("system_init_predicate_failed", direction=_DIR_H2S, message_type=_TYPE_SYSTEM, subtype=_SUB_INIT, refusal_class=_REFUSAL_UPSTREAM)
    tools = frame.get(_KEY_TOOLS)
    expected_prefixed = {f"{_KEY_MCP_PREFIX}{name}" for name in expected_tools}
    if type(tools) is not list or any(type(t) is not str for t in tools) or set(tools) != expected_prefixed or len(tools) != len(expected_prefixed):
        _refuse("system_init_tools_predicate_failed", direction=_DIR_H2S, message_type=_TYPE_SYSTEM, subtype=_SUB_INIT, refusal_class=_REFUSAL_UPSTREAM)


def validate_system_frame(
    frame: Mapping[str, object], *, expected_holder_session: str, session_alias: str,
    expected_real_model: str, opaque_model_id: str, pinned_claude_version: str,
    expected_tools: frozenset[str], expect_opencode_mcp: bool, derived_cwd: str,
    drop_log: list[str] | None = None,
) -> dict[str, object] | None:
    sub = frame.get(_KEY_SUBTYPE)
    if type(sub) is not str or not sub:
        _refuse("invalid_system_subtype", direction=_DIR_H2S, message_type=_TYPE_SYSTEM, refusal_class=_REFUSAL_UPSTREAM)
    if sub != _SUB_INIT:
        _record_drop(drop_log, f"system:{sub}")
        return None
    expected_incoming_servers = (
        [{"name": _KEY_OPENCODE, "status": "connected", _KEY_SOURCE: "sdk"}]
        if expect_opencode_mcp
        else []
    )
    _check_system_init_frame(
        frame, expected_holder_session=expected_holder_session, expected_real_model=expected_real_model,
        pinned_claude_version=pinned_claude_version, expected_tools=expected_tools,
        expected_servers=expected_incoming_servers,
    )
    outbound_servers = [{"name": _KEY_OPENCODE, "status": "connected"}] if expect_opencode_mcp else []
    return {
        _KEY_TYPE: _TYPE_SYSTEM, _KEY_SUBTYPE: _SUB_INIT, "uuid": frame["uuid"],
        _KEY_SESSION_ID: session_alias, "cwd": derived_cwd,
        _KEY_TOOLS: [f"{_KEY_MCP_PREFIX}{name}" for name in sorted(expected_tools)],
        "mcp_servers": outbound_servers, _KEY_MODEL: opaque_model_id,
        "permissionMode": _KEY_DEFAULT, "slash_commands": [], "plugins": [],
        "apiKeySource": _KEY_NONE_STR, "claude_code_version": pinned_claude_version,
    }


def _is_strict_rpc_id(value: object) -> bool:
    return type(value) in (int, str)


MAX_MCP_META_KEYS = 16
MAX_MCP_META_BYTES = 4096
_KEY_META = "_meta"


def _validate_and_drop_mcp_meta(meta: object, *, method: str) -> None:
    if not isinstance(meta, dict) or type(meta) is not dict or len(meta) > MAX_MCP_META_KEYS or len(encode_t2c_line(meta)) > MAX_MCP_META_BYTES:
        _refuse("invalid_mcp_meta", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=method, refusal_class=_REFUSAL_UPSTREAM)


def _validate_mcp_tools_call_params(params: object, allowed_tools: frozenset[str]) -> dict[str, object]:
    if not isinstance(params, dict) or not ({"name"} <= set(params) <= {"name", "arguments", _KEY_META}):
        _refuse("invalid_mcp_tools_call_params", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_KEY_TOOLS_CALL, refusal_class=_REFUSAL_UPSTREAM)
    if _KEY_META in params:
        _validate_and_drop_mcp_meta(params[_KEY_META], method=_KEY_TOOLS_CALL)
    name, args = params["name"], params.get("arguments", {})
    if type(name) is not str or name not in allowed_tools or type(args) is not dict:
        _refuse("unregistered_mcp_tool_call", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_KEY_TOOLS_CALL, refusal_class=_REFUSAL_UPSTREAM)
    return {"name": name, "arguments": args}


def _validate_holder_mcp_params(method: str, msg: Mapping[str, object], allowed_tools: frozenset[str]) -> dict[str, object]:
    params = msg.get("params")
    if method == _KEY_TOOLS_CALL:
        return _validate_mcp_tools_call_params(params, allowed_tools)
    if method == _KEY_NOTIF_CANCEL:
        return _validate_mcp_cancel_params(params)
    if method == _SUB_INITIALIZE:
        if type(params) is not dict or not set(params).issubset(_ALLOWED_MCP_INIT_PARAM_KEYS | {_KEY_META}):
            _refuse("invalid_mcp_params", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=method, refusal_class=_REFUSAL_UPSTREAM)
        if _KEY_META in params:
            _validate_and_drop_mcp_meta(params[_KEY_META], method=method)
        return {k: v for k, v in params.items() if k != _KEY_META}
    if params is not None:
        if type(params) is not dict or not set(params).issubset({_KEY_META}):
            _refuse("invalid_mcp_params", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=method, refusal_class=_REFUSAL_UPSTREAM)
        if _KEY_META in params:
            _validate_and_drop_mcp_meta(params[_KEY_META], method=method)
    return {}


def _validate_mcp_cancel_params(params: object) -> dict[str, object]:
    if not isinstance(params, dict) or not ({"requestId"} <= set(params) <= {"requestId", "reason"}) or not _is_strict_rpc_id(params["requestId"]):
        _refuse("invalid_mcp_cancel_params", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_KEY_NOTIF_CANCEL, refusal_class=_REFUSAL_UPSTREAM)
    out: dict[str, object] = {"requestId": params["requestId"]}
    if "reason" in params:
        if type(params["reason"]) is not str:
            _refuse("invalid_mcp_cancel_reason", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_KEY_NOTIF_CANCEL, refusal_class=_REFUSAL_UPSTREAM)
        out["reason"] = params["reason"]
    return out


def _validate_holder_mcp_msg(
    req_id: str, req: Mapping[str, object], allowed_tools: frozenset[str], tripwire: PrivatePathTripwire,
) -> dict[str, object]:
    if set(req) != {_KEY_SUBTYPE, _KEY_SERVER_NAME, _KEY_MESSAGE} or req[_KEY_SERVER_NAME] != _KEY_OPENCODE:
        _refuse("invalid_holder_mcp_server", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_MCP_MSG, refusal_class=_REFUSAL_UPSTREAM)
    msg = req[_KEY_MESSAGE]
    if type(msg) is not dict or msg.get(_KEY_JSONRPC) != "2.0" or msg.get(_KEY_METHOD) not in _ALLOWED_MCP_METHODS:
        _refuse("disallowed_holder_mcp_method", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_MCP_MSG, refusal_class=_REFUSAL_UPSTREAM)
    if len(encode_t2c_line(msg)) > MAX_HOOK_TOOL_INPUT_BYTES:
        _refuse("mcp_message_too_large", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_MCP_MSG, refusal_class=_REFUSAL_UPSTREAM)
    method = msg[_KEY_METHOD]
    is_notif = method in (_KEY_NOTIF_INIT, _KEY_NOTIF_CANCEL)
    allowed_keys = {_KEY_JSONRPC, _KEY_METHOD, "params"} if is_notif else {_KEY_JSONRPC, _KEY_METHOD, "id", "params"}
    if not set(msg).issubset(allowed_keys):
        _refuse("unexpected_mcp_jsonrpc_keys", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=method, refusal_class=_REFUSAL_UPSTREAM)
    clean_msg: dict[str, object] = {_KEY_JSONRPC: "2.0", _KEY_METHOD: method}
    if not is_notif:
        if "id" not in msg or not _is_strict_rpc_id(msg["id"]):
            _refuse("invalid_mcp_jsonrpc_id", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=method, refusal_class=_REFUSAL_UPSTREAM)
        clean_msg["id"] = msg["id"]
    if "params" in msg or method in (_KEY_TOOLS_CALL, _KEY_NOTIF_CANCEL):
        clean_msg["params"] = _validate_holder_mcp_params(method, msg, allowed_tools)
    tripwire.check_tree(clean_msg, message_type=_TYPE_CTRL_REQ, field=_SUB_MCP_MSG)
    return {_KEY_TYPE: _TYPE_CTRL_REQ, _KEY_REQUEST_ID: req_id, _KEY_REQUEST: {_KEY_SUBTYPE: _SUB_MCP_MSG, _KEY_SERVER_NAME: _KEY_OPENCODE, _KEY_MESSAGE: clean_msg}}


def validate_holder_control_request(
    frame: Mapping[str, object], *, allowed_tools: frozenset[str], registered_hook_ids: Mapping[str, str],
    expected_holder_session: str = "", session_alias: str = "", derived_cwd: str = "",
    tripwire: PrivatePathTripwire | None = None,
) -> tuple[str, str, dict[str, object]]:
    req_id, req = _unpack_control_request(frame, direction=_DIR_H2S)
    sub = req[_KEY_SUBTYPE]
    tw = PrivatePathTripwire() if tripwire is None else tripwire
    if sub == _SUB_HOOK_CB:
        return req_id, sub, _validate_holder_hook_callback(
            req_id, req, allowed_tools=allowed_tools, registered_hook_ids=registered_hook_ids,
            expected_holder_session=expected_holder_session, session_alias=session_alias,
            derived_cwd=derived_cwd, tripwire=tw,
        )
    if sub == _SUB_MCP_MSG:
        return req_id, sub, _validate_holder_mcp_msg(req_id, req, allowed_tools, tw)
    _refuse("disallowed_holder_control_request", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=sub, refusal_class=_REFUSAL_UPSTREAM)


def _validate_hook_input_fields(
    inp: Mapping[str, object], *, cb_id: str, tool_use_id: str,
    allowed_tools: frozenset[str], registered_hook_ids: Mapping[str, str], expected_holder_session: str,
) -> tuple[str, str, dict[str, object]]:
    event_name, tool_name, tool_input = inp.get("hook_event_name"), inp.get("tool_name"), inp.get("tool_input")
    if (
        inp.get(_KEY_SESSION_ID) != expected_holder_session
        or type(inp.get("cwd")) is not str
        or inp.get("tool_use_id") != tool_use_id
        or registered_hook_ids.get(cb_id) != event_name
        or event_name not in (_KEY_PRE_TOOL, _KEY_POST_TOOL)
        or type(tool_name) is not str
        or not tool_name.startswith(_KEY_MCP_PREFIX)
        or tool_name.removeprefix(_KEY_MCP_PREFIX) not in allowed_tools
        or type(tool_input) is not dict
    ):
        _refuse("invalid_holder_hook_callback", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_HOOK_CB, refusal_class=_REFUSAL_UPSTREAM)
    return event_name, tool_name, tool_input


def _validate_holder_hook_callback(
    req_id: str, req: Mapping[str, object], *, allowed_tools: frozenset[str],
    registered_hook_ids: Mapping[str, str], expected_holder_session: str,
    session_alias: str, derived_cwd: str, tripwire: PrivatePathTripwire,
) -> dict[str, object]:
    if not is_valid_uuid(expected_holder_session) or type(session_alias) is not str or not session_alias or type(derived_cwd) is not str or not derived_cwd.startswith("/"):
        _refuse("invalid_hook_context", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_HOOK_CB, refusal_class=_REFUSAL_UPSTREAM)
    if set(req) != {_KEY_SUBTYPE, "callback_id", "input", "tool_use_id"}:
        _refuse("invalid_holder_hook_callback", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_HOOK_CB, refusal_class=_REFUSAL_UPSTREAM)
    cb_id, inp, tool_use_id = req["callback_id"], req["input"], req["tool_use_id"]
    if type(cb_id) is not str or type(inp) is not dict or type(tool_use_id) is not str or _SHORT_ID_RE.fullmatch(tool_use_id) is None:
        _refuse("invalid_holder_hook_callback", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_HOOK_CB, refusal_class=_REFUSAL_UPSTREAM)
    event_name, tool_name, tool_input = _validate_hook_input_fields(
        inp, cb_id=cb_id, tool_use_id=tool_use_id, allowed_tools=allowed_tools,
        registered_hook_ids=registered_hook_ids, expected_holder_session=expected_holder_session,
    )
    if len(encode_t2c_line(tool_input)) > MAX_HOOK_TOOL_INPUT_BYTES:
        _refuse("hook_tool_input_too_large", direction=_DIR_H2S, message_type=_TYPE_CTRL_REQ, subtype=_SUB_HOOK_CB, refusal_class=_REFUSAL_UPSTREAM)
    tripwire.check_tree(tool_input, message_type=_TYPE_CTRL_REQ, field="tool_input")
    clean_input: dict[str, object] = {
        _KEY_SESSION_ID: session_alias, "cwd": derived_cwd, "hook_event_name": event_name,
        "tool_name": tool_name, "tool_input": tool_input, "tool_use_id": tool_use_id,
    }
    return {
        _KEY_TYPE: _TYPE_CTRL_REQ, _KEY_REQUEST_ID: req_id,
        _KEY_REQUEST: {_KEY_SUBTYPE: _SUB_HOOK_CB, "callback_id": cb_id, "input": clean_input, "tool_use_id": tool_use_id},
    }


def _resolve_paths_and_tripwire(
    tripwire: PrivatePathTripwire | None, private_paths: HolderPrivatePaths | None,
) -> tuple[HolderPrivatePaths, PrivatePathTripwire]:
    if tripwire is not None and private_paths is not None and tripwire.paths != private_paths:
        _refuse("mismatched_private_paths", direction=_DIR_H2S, message_type="config", refusal_class=_REFUSAL_UPSTREAM)
    if private_paths is not None:
        paths = private_paths
    elif tripwire is not None:
        paths = tripwire.paths
    else:
        paths = HolderPrivatePaths()
    tw = PrivatePathTripwire(paths) if tripwire is None else tripwire
    return paths, tw


def validate_stream_or_result_frame(
    frame: Mapping[str, object], *, expected_holder_session: str, session_alias: str,
    opaque_model_id: str, real_model_slug: str, allowed_tools: frozenset[str] | None = None,
    tripwire: PrivatePathTripwire | None = None, private_paths: HolderPrivatePaths | None = None,
    drop_log: list[str] | None = None,
) -> dict[str, object] | None:
    """Rebuild known holder->sandbox frames from closed AST, drop unknown metadata/info events, enforce tripwire."""
    kind = frame.get(_KEY_TYPE)
    if type(kind) is not str or not kind or kind in _CONTROL_FRAME_TYPES or (_KEY_REQUEST_ID in frame and _KEY_REQUEST in frame):
        _refuse("disallowed_holder_frame_type", direction=_DIR_H2S, message_type=str(kind), refusal_class=_REFUSAL_UPSTREAM)
    if kind not in (_TYPE_STREAM_EVENT, _TYPE_ASSISTANT, _TYPE_USER, _TYPE_RESULT):
        _record_drop(drop_log, kind)
        return None
    if frame.get(_KEY_SESSION_ID) != expected_holder_session:
        _refuse("session_id_mismatch", direction=_DIR_H2S, message_type=kind, field=_KEY_SESSION_ID, refusal_class=_REFUSAL_UPSTREAM)
    raw_len = len(encode_t2c_line(frame))
    paths, tw = _resolve_paths_and_tripwire(tripwire, private_paths)
    if kind == _TYPE_STREAM_EVENT:
        return _validate_stream_event(frame, raw_len=raw_len, session_alias=session_alias, opaque_model_id=opaque_model_id, allowed_tools=allowed_tools, tripwire=tw)
    if kind == _TYPE_ASSISTANT:
        return _validate_assistant_frame(frame, raw_len=raw_len, session_alias=session_alias, opaque_model_id=opaque_model_id, allowed_tools=allowed_tools, tripwire=tw)
    if kind == _TYPE_USER:
        return _validate_user_echo_frame(frame, raw_len=raw_len, session_alias=session_alias, tripwire=tw)
    return _validate_result_frame(frame, raw_len=raw_len, session_alias=session_alias, opaque_model_id=opaque_model_id, real_model_slug=real_model_slug, tripwire=tw, paths=paths)


def _copy_optional_frame_meta(frame: Mapping[str, object], out: dict[str, object], *, message_type: str) -> None:
    if "uuid" in frame:
        if not is_valid_uuid(frame["uuid"]):
            _refuse("invalid_frame_uuid", direction=_DIR_H2S, message_type=message_type, field="uuid", refusal_class=_REFUSAL_UPSTREAM)
        out["uuid"] = frame["uuid"]
    if "parent_tool_use_id" in frame:
        ptuid = frame["parent_tool_use_id"]
        if ptuid is not None and (type(ptuid) is not str or _SHORT_ID_RE.fullmatch(ptuid) is None):
            _refuse("invalid_parent_tool_use_id", direction=_DIR_H2S, message_type=message_type, field="parent_tool_use_id", refusal_class=_REFUSAL_UPSTREAM)
        out["parent_tool_use_id"] = ptuid


def _rebuild_known_usage(raw_usage: object, *, message_type: str) -> dict[str, int]:
    if not isinstance(raw_usage, dict):
        _refuse("invalid_usage_object", direction=_DIR_H2S, message_type=message_type, field="usage", refusal_class=_REFUSAL_UPSTREAM)
    clean: dict[str, int] = {}
    for key in _KNOWN_USAGE_INT_KEYS:
        if key in raw_usage and raw_usage[key] is not None:
            val = raw_usage[key]
            if type(val) is not int or val < 0:
                _refuse("invalid_usage_counter", direction=_DIR_H2S, message_type=message_type, field=key, refusal_class=_REFUSAL_UPSTREAM)
            clean[key] = val
    return clean


def _validate_outbound_content_blocks(
    blocks: object, *, allowed_tools: frozenset[str] | None, message_type: str,
) -> list[dict[str, object]]:
    if not isinstance(blocks, list):
        _refuse("invalid_outbound_content", direction=_DIR_H2S, message_type=message_type, field=_KEY_CONTENT, refusal_class=_REFUSAL_UPSTREAM)
    cleaned: list[dict[str, object]] = []
    for blk in blocks:
        if type(blk) is not dict or blk.get(_KEY_TYPE) not in _ALLOWED_OUTBOUND_BLOCK_TYPES:
            _refuse("disallowed_outbound_block_type", direction=_DIR_H2S, message_type=message_type, field=_KEY_CONTENT, refusal_class=_REFUSAL_UPSTREAM)
        if blk[_KEY_TYPE] == "tool_use":
            _check_tool_use_name(blk.get("name"), allowed_tools)
        cleaned.append(dict(blk))
    return cleaned


def _rebuild_assistant_message(
    raw_msg: object, *, opaque_model_id: str, allowed_tools: frozenset[str] | None, message_type: str,
) -> dict[str, object]:
    if not isinstance(raw_msg, dict) or raw_msg.get("role") != _TYPE_ASSISTANT:
        _refuse("invalid_assistant_message", direction=_DIR_H2S, message_type=message_type, field=_KEY_MESSAGE, refusal_class=_REFUSAL_UPSTREAM)
    clean: dict[str, object] = {}
    for key in ("id", _KEY_TYPE, "role", "stop_reason", "stop_sequence"):
        if key in raw_msg:
            clean[key] = raw_msg[key]
    clean[_KEY_MODEL] = opaque_model_id
    if _KEY_CONTENT in raw_msg:
        clean[_KEY_CONTENT] = _validate_outbound_content_blocks(raw_msg[_KEY_CONTENT], allowed_tools=allowed_tools, message_type=message_type)
    if "usage" in raw_msg:
        clean["usage"] = _rebuild_known_usage(raw_msg["usage"], message_type=message_type)
    return clean


def _validate_stream_event(
    frame: Mapping[str, object], *, raw_len: int, session_alias: str, opaque_model_id: str,
    allowed_tools: frozenset[str] | None, tripwire: PrivatePathTripwire,
) -> dict[str, object]:
    if raw_len > MAX_STREAM_FRAME_BYTES or type(frame.get("event")) is not dict:
        _refuse("invalid_stream_event", direction=_DIR_H2S, message_type=_TYPE_STREAM_EVENT, refusal_class=_REFUSAL_UPSTREAM)
    ev = frame["event"]
    ev_type = ev.get(_KEY_TYPE)
    if type(ev_type) is not str or ev_type not in _ALLOWED_STREAM_EVENTS:
        _refuse("unlisted_stream_event", direction=_DIR_H2S, message_type=_TYPE_STREAM_EVENT, subtype=str(ev_type), refusal_class=_REFUSAL_UPSTREAM)
    clean_ev = _clean_stream_event_body(ev, ev_type=ev_type, opaque_model_id=opaque_model_id, allowed_tools=allowed_tools, tripwire=tripwire)
    out: dict[str, object] = {_KEY_TYPE: _TYPE_STREAM_EVENT, _KEY_SESSION_ID: session_alias, "event": clean_ev}
    _copy_optional_frame_meta(frame, out, message_type=_TYPE_STREAM_EVENT)
    return out


def _require_block_index(ev: Mapping[str, object]) -> int:
    idx = ev.get("index")
    if type(idx) is not int or idx < 0:
        _refuse("invalid_stream_block_index", direction=_DIR_H2S, message_type=_TYPE_STREAM_EVENT, field="index", refusal_class=_REFUSAL_UPSTREAM)
    return idx


def _clean_message_start_event(
    ev: Mapping[str, object], *, opaque_model_id: str, allowed_tools: frozenset[str] | None, tripwire: PrivatePathTripwire,
) -> dict[str, object]:
    clean_msg = _rebuild_assistant_message(
        ev.get(_KEY_MESSAGE), opaque_model_id=opaque_model_id, allowed_tools=allowed_tools, message_type=_TYPE_STREAM_EVENT,
    )
    tripwire.reset_stream()
    tripwire.check_tree(clean_msg, message_type=_TYPE_STREAM_EVENT, field=_KEY_MESSAGE)
    return {_KEY_TYPE: "message_start", _KEY_MESSAGE: clean_msg}


def _clean_block_start_event(ev: Mapping[str, object], *, allowed_tools: frozenset[str] | None, tripwire: PrivatePathTripwire) -> dict[str, object]:
    idx = _require_block_index(ev)
    blk = ev.get("content_block")
    if type(blk) is not dict or blk.get(_KEY_TYPE) not in _ALLOWED_OUTBOUND_BLOCK_TYPES:
        _refuse("disallowed_outbound_block_type", direction=_DIR_H2S, message_type=_TYPE_STREAM_EVENT, field="content_block", refusal_class=_REFUSAL_UPSTREAM)
    if blk[_KEY_TYPE] == "tool_use":
        _check_tool_use_name(blk.get("name"), allowed_tools)
    tripwire.reset_stream()
    tripwire.check_tree(blk, message_type=_TYPE_STREAM_EVENT, field="content_block")
    return {_KEY_TYPE: "content_block_start", "index": idx, "content_block": dict(blk)}


def _clean_message_delta_event(ev: Mapping[str, object], *, tripwire: PrivatePathTripwire) -> dict[str, object]:
    raw_delta = ev.get("delta")
    if type(raw_delta) is not dict:
        _refuse("invalid_message_delta_event", direction=_DIR_H2S, message_type=_TYPE_STREAM_EVENT, subtype="message_delta", refusal_class=_REFUSAL_UPSTREAM)
    clean_delta = {k: raw_delta[k] for k in ("stop_reason", "stop_sequence") if k in raw_delta}
    clean: dict[str, object] = {_KEY_TYPE: "message_delta", "delta": clean_delta}
    if "usage" in ev:
        clean["usage"] = _rebuild_known_usage(ev["usage"], message_type=_TYPE_STREAM_EVENT)
    tripwire.check_tree(clean, message_type=_TYPE_STREAM_EVENT, field="message_delta")
    return clean


def _clean_stream_event_body(
    ev: Mapping[str, object], *, ev_type: str, opaque_model_id: str,
    allowed_tools: frozenset[str] | None, tripwire: PrivatePathTripwire,
) -> dict[str, object]:
    if ev_type == "content_block_delta":
        return _check_delta_event(ev, tripwire=tripwire)
    if ev_type == "content_block_start":
        return _clean_block_start_event(ev, allowed_tools=allowed_tools, tripwire=tripwire)
    if ev_type == "message_start":
        return _clean_message_start_event(ev, opaque_model_id=opaque_model_id, allowed_tools=allowed_tools, tripwire=tripwire)
    if ev_type == "content_block_stop":
        tripwire.reset_stream()
        return {_KEY_TYPE: ev_type, "index": _require_block_index(ev)}
    if ev_type == "message_delta":
        return _clean_message_delta_event(ev, tripwire=tripwire)
    if ev_type == _KEY_ERROR:
        return {_KEY_TYPE: _KEY_ERROR, _KEY_ERROR: {_KEY_TYPE: map_upstream_error_type(ev.get(_KEY_ERROR))}}
    return {_KEY_TYPE: ev_type}


def _check_delta_event(ev: Mapping[str, object], *, tripwire: PrivatePathTripwire) -> dict[str, object]:
    idx = _require_block_index(ev)
    delta = ev.get("delta")
    dtype = delta.get(_KEY_TYPE) if type(delta) is dict else None
    if type(delta) is not dict or dtype not in _DELTA_FIELD_BY_TYPE:
        _refuse("unlisted_delta_type", direction=_DIR_H2S, message_type=_TYPE_STREAM_EVENT, field="delta", refusal_class=_REFUSAL_UPSTREAM)
    payload_key = _DELTA_FIELD_BY_TYPE[dtype]
    val = delta.get(payload_key)
    max_delta = MAX_SIGNATURE_DELTA_BYTES if dtype == "signature_delta" else MAX_DELTA_TEXT_BYTES
    if type(val) is not str or len(val.encode("utf-8")) > max_delta:
        _refuse("delta_size_exceeded", direction=_DIR_H2S, message_type=_TYPE_STREAM_EVENT, field=payload_key, refusal_class=_REFUSAL_UPSTREAM)
    tripwire.check_text(val, message_type=_TYPE_STREAM_EVENT, field=payload_key, streaming=True)
    return {_KEY_TYPE: "content_block_delta", "index": idx, "delta": {_KEY_TYPE: dtype, payload_key: val}}


def _check_tool_use_name(name: object, allowed_tools: frozenset[str] | None) -> None:
    if not isinstance(name, str) or not name.startswith(_KEY_MCP_PREFIX):
        _refuse("disallowed_tool_use_name", direction=_DIR_H2S, message_type=_TYPE_ASSISTANT, field="tool_use", refusal_class=_REFUSAL_UPSTREAM)
    short = name.removeprefix(_KEY_MCP_PREFIX)
    if allowed_tools is not None and short not in allowed_tools:
        _refuse("unregistered_tool_use_name", direction=_DIR_H2S, message_type=_TYPE_ASSISTANT, field="tool_use", refusal_class=_REFUSAL_UPSTREAM)


def _validate_assistant_frame(
    frame: Mapping[str, object], *, raw_len: int, session_alias: str, opaque_model_id: str,
    allowed_tools: frozenset[str] | None, tripwire: PrivatePathTripwire,
) -> dict[str, object]:
    if raw_len > MAX_STREAM_FRAME_BYTES:
        _refuse("invalid_assistant_frame", direction=_DIR_H2S, message_type=_TYPE_ASSISTANT, refusal_class=_REFUSAL_UPSTREAM)
    msg = _rebuild_assistant_message(
        frame.get(_KEY_MESSAGE), opaque_model_id=opaque_model_id, allowed_tools=allowed_tools, message_type=_TYPE_ASSISTANT,
    )
    tripwire.check_tree(msg, message_type=_TYPE_ASSISTANT, field=_KEY_MESSAGE)
    out: dict[str, object] = {_KEY_TYPE: _TYPE_ASSISTANT, _KEY_SESSION_ID: session_alias, _KEY_MESSAGE: msg}
    _copy_optional_frame_meta(frame, out, message_type=_TYPE_ASSISTANT)
    if _KEY_ERROR in frame:
        out[_KEY_ERROR] = map_upstream_error_type(frame[_KEY_ERROR])
    return out


def _validate_user_echo_frame(
    frame: Mapping[str, object], *, raw_len: int, session_alias: str, tripwire: PrivatePathTripwire,
) -> dict[str, object]:
    raw_msg = frame.get(_KEY_MESSAGE)
    if raw_len > MAX_STREAM_FRAME_BYTES or type(raw_msg) is not dict:
        _refuse("invalid_user_echo", direction=_DIR_H2S, message_type=_TYPE_USER, refusal_class=_REFUSAL_UPSTREAM)
    if raw_msg.get("role") != _TYPE_USER or type(raw_msg.get(_KEY_CONTENT)) not in (list, str):
        _refuse("invalid_user_echo_message", direction=_DIR_H2S, message_type=_TYPE_USER, refusal_class=_REFUSAL_UPSTREAM)
    clean_msg: dict[str, object] = {"role": _TYPE_USER, _KEY_CONTENT: raw_msg[_KEY_CONTENT]}
    tripwire.check_tree(clean_msg, message_type=_TYPE_USER, field=_KEY_MESSAGE)
    out: dict[str, object] = {_KEY_TYPE: _TYPE_USER, _KEY_SESSION_ID: session_alias, _KEY_MESSAGE: clean_msg}
    _copy_optional_frame_meta(frame, out, message_type=_TYPE_USER)
    return out


def _validate_result_numbers(frame: Mapping[str, object]) -> None:
    if "num_turns" in frame and (type(frame["num_turns"]) is not int or frame["num_turns"] < 0):
        _refuse("invalid_result_num_turns", direction=_DIR_H2S, message_type=_TYPE_RESULT, field="num_turns", refusal_class=_REFUSAL_UPSTREAM)
    for num_key in ("duration_ms", "duration_api_ms", "total_cost_usd"):
        if num_key in frame and (type(frame[num_key]) not in (int, float) or frame[num_key] < 0):
            _refuse("invalid_result_metric", direction=_DIR_H2S, message_type=_TYPE_RESULT, field=num_key, refusal_class=_REFUSAL_UPSTREAM)


def _validate_result_types(frame: Mapping[str, object]) -> None:
    if "is_error" in frame and type(frame["is_error"]) is not bool:
        _refuse("invalid_result_is_error", direction=_DIR_H2S, message_type=_TYPE_RESULT, field="is_error", refusal_class=_REFUSAL_UPSTREAM)
    if "uuid" in frame and not is_valid_uuid(frame["uuid"]):
        _refuse("invalid_result_uuid", direction=_DIR_H2S, message_type=_TYPE_RESULT, field="uuid", refusal_class=_REFUSAL_UPSTREAM)
    if "subtype" in frame and (type(frame["subtype"]) is not str or _SHORT_ID_RE.fullmatch(frame["subtype"]) is None):
        _refuse("invalid_result_subtype", direction=_DIR_H2S, message_type=_TYPE_RESULT, field="subtype", refusal_class=_REFUSAL_UPSTREAM)
    if "stop_reason" in frame and frame["stop_reason"] is not None and (type(frame["stop_reason"]) is not str or _SHORT_ID_RE.fullmatch(frame["stop_reason"]) is None):
        _refuse("invalid_result_stop_reason", direction=_DIR_H2S, message_type=_TYPE_RESULT, field="stop_reason", refusal_class=_REFUSAL_UPSTREAM)
    _validate_result_numbers(frame)


def _normalize_result_errors(out: dict[str, object], *, require_list: bool) -> None:
    if "errors" in out:
        raw_errs = out["errors"]
        if type(raw_errs) is list:
            out["errors"] = [map_upstream_error_type({_KEY_TYPE: e}) if type(e) is str else "api_error" for e in raw_errs]
        elif require_list:
            out["errors"] = ["api_error"]
        else:
            _refuse("invalid_result_errors", direction=_DIR_H2S, message_type=_TYPE_RESULT, field="errors", refusal_class=_REFUSAL_UPSTREAM)
    elif require_list:
        out["errors"] = ["api_error"]


def _scrub_metadata_tree(obj: object, paths: HolderPrivatePaths) -> object:
    if isinstance(obj, str):
        return paths.scrub_metadata(obj)
    if isinstance(obj, dict):
        return {(paths.scrub_metadata(k) if type(k) is str else k): _scrub_metadata_tree(v, paths) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_metadata_tree(item, paths) for item in obj]
    return obj


def _rebuild_model_usage_entry(raw_entry: object) -> dict[str, int | float]:
    if not isinstance(raw_entry, dict):
        _refuse("invalid_model_usage", direction=_DIR_H2S, message_type=_TYPE_RESULT, field="modelUsage", refusal_class=_REFUSAL_UPSTREAM)
    clean: dict[str, int | float] = {}
    for key in _KNOWN_MODEL_USAGE_NUM_KEYS:
        if key in raw_entry:
            val = raw_entry[key]
            if type(val) not in (int, float) or val < 0:
                _refuse("invalid_model_usage", direction=_DIR_H2S, message_type=_TYPE_RESULT, field=key, refusal_class=_REFUSAL_UPSTREAM)
            clean[key] = val
    return clean


def _validate_result_extras(
    frame: Mapping[str, object], out: dict[str, object], *, opaque_model_id: str, real_model_slug: str, paths: HolderPrivatePaths,
) -> None:
    if "usage" in frame:
        out["usage"] = _rebuild_known_usage(frame["usage"], message_type=_TYPE_RESULT)
    if "permission_denials" in frame:
        if type(frame["permission_denials"]) is not list:
            _refuse("invalid_permission_denials", direction=_DIR_H2S, message_type=_TYPE_RESULT, field="permission_denials", refusal_class=_REFUSAL_UPSTREAM)
        out["permission_denials"] = _scrub_metadata_tree(frame["permission_denials"], paths)
    if "modelUsage" in frame:
        mu = frame["modelUsage"]
        if type(mu) is not dict:
            _refuse("invalid_model_usage", direction=_DIR_H2S, message_type=_TYPE_RESULT, field="modelUsage", refusal_class=_REFUSAL_UPSTREAM)
        out["modelUsage"] = {opaque_model_id: _rebuild_model_usage_entry(mu[real_model_slug])} if real_model_slug in mu else {}


def _validate_result_frame(
    frame: Mapping[str, object], *, raw_len: int, session_alias: str, opaque_model_id: str,
    real_model_slug: str, tripwire: PrivatePathTripwire, paths: HolderPrivatePaths,
) -> dict[str, object]:
    if raw_len > MAX_RESULT_FRAME_BYTES:
        _refuse("invalid_result_frame", direction=_DIR_H2S, message_type=_TYPE_RESULT, refusal_class=_REFUSAL_UPSTREAM)
    _validate_result_types(frame)
    out = {k: frame[k] for k in frame if k in _ALLOWED_RESULT_KEYS}
    out[_KEY_SESSION_ID] = session_alias
    is_err_flag = out.get("is_error") is True
    is_non_success = is_err_flag or ("subtype" in out and out["subtype"] != _SUB_SUCCESS)
    _normalize_result_errors(out, require_list=is_err_flag)
    if is_non_success:
        if _KEY_RESULT in out:
            out[_KEY_RESULT] = ""
    elif _KEY_RESULT in out:
        if type(out[_KEY_RESULT]) is not str:
            _refuse("invalid_result_value", direction=_DIR_H2S, message_type=_TYPE_RESULT, field=_KEY_RESULT, refusal_class=_REFUSAL_UPSTREAM)
        tripwire.check_text(out[_KEY_RESULT], message_type=_TYPE_RESULT, field=_KEY_RESULT)
    _validate_result_extras(frame, out, opaque_model_id=opaque_model_id, real_model_slug=real_model_slug, paths=paths)
    return out


def _rebuild_context_usage_categories(raw_cats: object, paths: HolderPrivatePaths) -> list[dict[str, object]]:
    if not isinstance(raw_cats, list):
        _refuse("invalid_context_usage_reply", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, subtype=_SUB_CONTEXT_USAGE, refusal_class=_REFUSAL_UPSTREAM)
    cleaned: list[dict[str, object]] = []
    for item in raw_cats:
        if type(item) is not dict or type(item.get("name")) is not str or type(item.get("tokens")) is not int or item["tokens"] < 0:
            _refuse("invalid_context_usage_reply", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, subtype=_SUB_CONTEXT_USAGE, refusal_class=_REFUSAL_UPSTREAM)
        entry: dict[str, object] = {"name": paths.scrub_metadata(item["name"]), "tokens": item["tokens"]}
        if "color" in item and type(item["color"]) is str:
            entry["color"] = paths.scrub_metadata(item["color"])
        if "isDeferred" in item and type(item["isDeferred"]) is bool:
            entry["isDeferred"] = item["isDeferred"]
        cleaned.append(entry)
    return cleaned


def _rebuild_context_usage_body(
    body: Mapping[str, object], *, opaque_model_id: str | None, paths: HolderPrivatePaths,
) -> dict[str, object]:
    clean: dict[str, object] = {}
    for key in _KNOWN_CONTEXT_USAGE_NUM_KEYS:
        if key in body:
            val = body[key]
            if type(val) not in (int, float) or val < 0:
                _refuse("invalid_context_usage_reply", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, subtype=_SUB_CONTEXT_USAGE, refusal_class=_REFUSAL_UPSTREAM)
            clean[key] = val
    if "categories" in body:
        clean["categories"] = _rebuild_context_usage_categories(body["categories"], paths)
    if _KEY_MODEL in body and opaque_model_id is not None:
        clean[_KEY_MODEL] = opaque_model_id
    return clean


def _validate_holder_resp_body(
    req_id: str, body: Mapping[str, object], *, expected_subtype: str,
    opaque_model_id: str | None, paths: HolderPrivatePaths,
) -> dict[str, object]:
    if expected_subtype == _SUB_CONTEXT_USAGE:
        clean_body = _rebuild_context_usage_body(body, opaque_model_id=opaque_model_id, paths=paths)
        return {_KEY_TYPE: _TYPE_CTRL_RESP, _KEY_RESPONSE: {_KEY_SUBTYPE: _SUB_SUCCESS, _KEY_REQUEST_ID: req_id, _KEY_RESPONSE: clean_body}}
    return {_KEY_TYPE: _TYPE_CTRL_RESP, _KEY_RESPONSE: {_KEY_SUBTYPE: _SUB_SUCCESS, _KEY_REQUEST_ID: req_id, _KEY_RESPONSE: {}}}


def validate_holder_control_response(
    frame: Mapping[str, object], *, expected_subtype: str,
    private_paths: HolderPrivatePaths | None = None, opaque_model_id: str | None = None,
) -> dict[str, object]:
    if frame.get(_KEY_TYPE) != _TYPE_CTRL_RESP or type(frame.get(_KEY_RESPONSE)) is not dict:
        _refuse("invalid_holder_control_response", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, refusal_class=_REFUSAL_UPSTREAM)
    resp = frame[_KEY_RESPONSE]
    _check_no_pending_control_requests(resp)
    sub, req_id = resp.get(_KEY_SUBTYPE), resp.get(_KEY_REQUEST_ID)
    if type(req_id) is not str or _SHORT_ID_RE.fullmatch(req_id) is None:
        _refuse("invalid_holder_response_id", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, refusal_class=_REFUSAL_UPSTREAM)
    paths = HolderPrivatePaths() if private_paths is None else private_paths
    if sub == _SUB_ERROR:
        err = resp.get(_KEY_ERROR)
        if type(err) is not str or len(err.encode("utf-8")) > MAX_ERROR_TEXT_BYTES:
            _refuse("invalid_holder_response_error", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, refusal_class=_REFUSAL_UPSTREAM)
        return {
            _KEY_TYPE: _TYPE_CTRL_RESP,
            _KEY_RESPONSE: {
                _KEY_SUBTYPE: _SUB_ERROR, _KEY_REQUEST_ID: req_id,
                _KEY_ERROR: _HOLDER_CONTROL_ERROR_MESSAGES[expected_subtype],
            },
        }
    body = resp.get(_KEY_RESPONSE, {})
    if sub != _SUB_SUCCESS or type(body) is not dict:
        _refuse("invalid_holder_response_body", direction=_DIR_H2S, message_type=_TYPE_CTRL_RESP, refusal_class=_REFUSAL_UPSTREAM)
    return _validate_holder_resp_body(req_id, body, expected_subtype=expected_subtype, opaque_model_id=opaque_model_id, paths=paths)


class StreamByteBudget:
    """Enforces I5 per-model-call (reset at message_start), per-conversation, and per-job byte & frame caps."""

    def __init__(self) -> None:
        self.turn_bytes_to_sandbox = self.turn_frames_to_sandbox = 0
        self.conv_bytes_to_holder = self.conv_bytes_to_sandbox = 0
        self.job_bytes_to_holder = self.job_bytes_to_sandbox = 0

    def reset_model_call(self) -> None:
        self.turn_bytes_to_sandbox = self.turn_frames_to_sandbox = 0

    def reset_turn(self) -> None:
        self.reset_model_call()

    def reset_conversation(self) -> None:
        self.reset_turn()
        self.conv_bytes_to_holder = self.conv_bytes_to_sandbox = 0

    def record_to_holder(self, nbytes: int) -> None:
        if type(nbytes) is not int or nbytes < 0:
            _refuse("invalid_byte_count", direction=_DIR_S2H, message_type="budget")
        self.conv_bytes_to_holder += nbytes
        self.job_bytes_to_holder += nbytes
        if self.conv_bytes_to_holder > MAX_CONV_BYTES_PER_DIR:
            _refuse("conv_bytes_to_holder_cap", direction=_DIR_S2H, message_type="budget")
        if self.job_bytes_to_holder > MAX_JOB_BYTES_TO_HOLDER:
            _refuse("job_bytes_to_holder_cap", direction=_DIR_S2H, message_type="budget")

    def record_to_sandbox(self, nbytes: int) -> None:
        if type(nbytes) is not int or nbytes < 0:
            _refuse("invalid_byte_count", direction=_DIR_H2S, message_type="budget", refusal_class=_REFUSAL_UPSTREAM)
        self.turn_bytes_to_sandbox += nbytes
        self.turn_frames_to_sandbox += 1
        self.conv_bytes_to_sandbox += nbytes
        self.job_bytes_to_sandbox += nbytes
        if self.turn_bytes_to_sandbox > MAX_TURN_BYTES or self.turn_frames_to_sandbox > MAX_TURN_FRAMES:
            _refuse("turn_budget_cap", direction=_DIR_H2S, message_type="budget", refusal_class=_REFUSAL_UPSTREAM)
        if self.conv_bytes_to_sandbox > MAX_CONV_BYTES_PER_DIR:
            _refuse("conv_bytes_to_sandbox_cap", direction=_DIR_H2S, message_type="budget", refusal_class=_REFUSAL_UPSTREAM)
        if self.job_bytes_to_sandbox > MAX_JOB_BYTES_TO_SANDBOX:
            _refuse("job_bytes_to_sandbox_cap", direction=_DIR_H2S, message_type="budget", refusal_class=_REFUSAL_UPSTREAM)
