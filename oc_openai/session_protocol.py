"""Interactive OpenAI Responses sanitizer, vault, and fail-closed SSE projector."""

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets

from .connection_state import decode_json

MAX_INTERACTIVE_HEADER = 16 * 1024
MAX_INTERACTIVE_BODY = 4 * 1024 * 1024
MAX_INTERACTIVE_EVENTS = 16_384
MAX_INPUT_ITEMS = 512
MAX_CONTENT_PARTS = 64
MAX_TOOLS = 128
MAX_VAULT_ENTRIES = 256
MAX_SCAN_DEPTH = 32
MAX_SCAN_NODES = 16_384

HANDLE_PREFIX = "oc_rs_"
_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_EVENT_LABEL = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){0,4}\Z")
_HEADER_NAME_BYTES = (
    b"!#$%&'*+-.^_`|~0123456789"
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)
_JSON_CONTENT_TYPE = re.compile(rb"application/json(?:[ \t]*;[ \t]*charset=utf-8)?\Z")

_ALLOWED_HEADERS = frozenset({
    b"host", b"authorization", b"content-type", b"content-length", b"accept",
    b"accept-encoding", b"connection", b"user-agent", b"x-stainless-lang",
    b"x-stainless-package-version", b"x-stainless-os", b"x-stainless-arch",
    b"x-stainless-runtime", b"x-stainless-runtime-version", b"x-stainless-retry-count",
    b"x-stainless-timeout", b"b3", b"traceparent", b"x-opencode-client",
    b"x-opencode-project", b"x-opencode-session", b"x-opencode-session-id",
    b"x-session-affinity", b"x-session-id",
})
_FORBIDDEN_HEADER_PREFIXES = (b"sec-fetch-", b"sec-ch-")
_FORBIDDEN_HEADERS = frozenset({b"origin", b"referer", b"cookie", b"transfer-encoding"})

_ALLOWED_REQUEST_KEYS = frozenset({
    "model", "input", "instructions", "tools", "tool_choice", "parallel_tool_calls",
    "max_output_tokens", "reasoning", "text", "temperature", "top_p", "truncation",
    "include", "store", "stream", "prompt_cache_key",
})
_ALLOWED_TOOL_KEYS = frozenset({"type", "name", "parameters", "description", "strict"})
_ALLOWED_MESSAGE_KEYS = frozenset({"type", "id", "role", "status", "content", "phase"})
_ALLOWED_CALL_KEYS = frozenset({"type", "id", "call_id", "name", "arguments", "status"})
_ALLOWED_CALL_OUTPUT_KEYS = frozenset({"type", "id", "call_id", "output", "status"})
_ALLOWED_REASONING_KEYS = frozenset({"type", "id", "summary", "content", "encrypted_content", "status"})
_ALLOWED_TEXT_PART_TYPES = frozenset({"input_text", "output_text", "refusal"})
_ALLOWED_ROLES = frozenset({"user", "assistant", "developer", "system"})

_EVENT_CREATED = "response.created"
_EVENT_ITEM_ADDED = "response.output_item.added"
_EVENT_TEXT_DELTA = "response.output_text.delta"
_EVENT_TEXT_DONE = "response.output_text.done"
_EVENT_COMPLETED = "response.completed"
_DELTA_SUFFIX = ".delta"

_ALLOWED_STREAM_EVENTS = frozenset({
    _EVENT_CREATED, "response.in_progress", "response.queued",
    _EVENT_ITEM_ADDED, "response.output_item.done",
    "response.content_part.added", "response.content_part.done",
    _EVENT_TEXT_DELTA, _EVENT_TEXT_DONE,
    "response.refusal.delta", "response.refusal.done",
    "response.function_call_arguments.delta", "response.function_call_arguments.done",
    "response.reasoning_summary_part.added", "response.reasoning_summary_part.done",
    "response.reasoning_summary_text.delta", "response.reasoning_summary_text.done",
    "response.reasoning_text.delta", "response.reasoning_text.done",
    _EVENT_COMPLETED,
})
_UNSUPPORTED_EVENT_PREFIXES = (
    "response.audio.", "response.code_interpreter_", "response.compaction.",
    "response.file_search_", "response.shell_", "response.web_search_",
    "response.image_generation_", "response.mcp_", "response.custom_tool_",
)
_MODERATION_ROOT_KEYS = frozenset({
    "presentation", "prompt", "response", "generation", "tool_call", "tool_response", "schema_version",
})
_MODERATION_SLOT_KEYS = frozenset({"outputs", "results", "is_blocked", "protection_type"})
_MODERATION_ENTRY_KEYS = frozenset({
    "is_blocked", "category", "classifier", "label", "score", "results", "category_flags", "category_scores",
})
_MODERATION_CLASSIFIER_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}\Z", re.ASCII)
MAX_BUFFERED_TOOL_BYTES = 2 * 1024 * 1024


class RequestRefused(ValueError):
    """Worker HTTP request failed closed validation."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class StreamAborted(RuntimeError):
    """Upstream SSE stream failed closed safety or protocol validation."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ParsedRequest:
    route: str
    body: dict | None = None
    model: str | None = None
    allowed_tools: frozenset[str] = frozenset()
    raw_body: bytes = b""


@dataclass(frozen=True)
class _VaultEntry:
    ciphertext: str
    upstream_item_id: str
    local_item_id: str
    model: str


class ReasoningVault:
    """Bounded host-RAM vault binding opaque local handles to authentic reasoning ciphertext."""

    def __init__(self, *, max_entries: int = MAX_VAULT_ENTRIES):
        self._max_entries = max_entries
        self._entries: OrderedDict[str, _VaultEntry] = OrderedDict()
        self._counter = 0
        # Advances on every entry or LRU-order change; an ordinary hop commits only if it is unchanged.
        self._revision = 0

    def next_local_id(self) -> str:
        self._counter += 1
        return f"rs_local_{self._counter}"

    def make_handle(self) -> str:
        return HANDLE_PREFIX + secrets.token_urlsafe(24)

    @staticmethod
    def _check_entry(local_item_id: str, upstream_item_id: str, handle: str, ciphertext: str) -> None:
        if (type(upstream_item_id) is not str or not _ID_RE.fullmatch(upstream_item_id)
                or type(local_item_id) is not str or not _ID_RE.fullmatch(local_item_id)
                or type(handle) is not str or not handle.startswith(HANDLE_PREFIX)
                or type(ciphertext) is not str or not ciphertext or not ciphertext.isascii()
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in ciphertext)):
            raise StreamAborted("invalid_reasoning_ciphertext")

    def _insert(self, handle: str, entry: _VaultEntry) -> None:
        self._revision += 1
        self._entries[handle] = entry
        self._entries.move_to_end(handle)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def commit(self, local_item_id: str, upstream_item_id: str, handle: str,
               ciphertext: str, model: str) -> None:
        self._check_entry(local_item_id, upstream_item_id, handle, ciphertext)
        self._insert(handle, _VaultEntry(ciphertext, upstream_item_id, local_item_id, model))

    def _commit_ordinary(self, base: tuple[int, int], allocated: int, entries: list, model: str) -> None:
        """Apply one settled hop: the counter and every entry change together, or nothing does.

        base is the (counter, revision) pair seen when the hop started; any change since refuses.
        """
        if (self._counter, self._revision) != base:
            raise StreamAborted("vault_changed")
        for local_item_id, upstream_item_id, handle, ciphertext in entries:
            self._check_entry(local_item_id, upstream_item_id, handle, ciphertext)
            if handle in self._entries:
                raise StreamAborted("vault_changed")
        self._counter = base[0] + allocated
        for local_item_id, upstream_item_id, handle, ciphertext in entries:
            self._insert(handle, _VaultEntry(ciphertext, upstream_item_id, local_item_id, model))

    def store(self, upstream_item_id: str, ciphertext: str, model: str) -> tuple[str, str]:
        local_item_id = self.next_local_id()
        handle = self.make_handle()
        self.commit(local_item_id, upstream_item_id, handle, ciphertext, model)
        return local_item_id, handle

    def _peek(self, handle: str, local_item_id: str, model: str) -> tuple[str, str]:
        if type(handle) is not str or not handle.startswith(HANDLE_PREFIX):
            raise RequestRefused(400, "invalid_reasoning_handle", "Invalid reasoning replay handle.")
        entry = self._entries.get(handle)
        if entry is None or entry.local_item_id != local_item_id or entry.model != model:
            raise RequestRefused(400, "invalid_reasoning_handle", "Unknown or mismatched reasoning replay handle.")
        return entry.upstream_item_id, entry.ciphertext

    def resolve(self, handle: str, local_item_id: str, model: str) -> tuple[str, str]:
        resolved = self._peek(handle, local_item_id, model)
        self._revision += 1
        self._entries.move_to_end(handle)
        return resolved


def _require_req(condition: bool, status: int = 400, code: str = "invalid_request",
                 message: str = "Request rejected by workstation broker.") -> None:
    if not condition:
        raise RequestRefused(status, code, message)


def _valid_id(value) -> bool:
    return type(value) is str and bool(_ID_RE.fullmatch(value))


def _sanitize_content(content) -> str | list:
    if type(content) is str:
        return content
    _require_req(type(content) is list and len(content) <= MAX_CONTENT_PARTS)
    cleaned = []
    for part in content:
        _require_req(type(part) is dict)
        kind = part.get("type")
        _require_req(kind in _ALLOWED_TEXT_PART_TYPES)
        if kind == "refusal":
            _require_req(set(part) <= {"type", "refusal"} and type(part.get("refusal")) is str)
            cleaned.append({"type": "refusal", "refusal": part["refusal"]})
        else:
            _require_req(set(part) <= {"type", "text", "annotations", "logprobs"} and type(part.get("text")) is str)
            item = {"type": kind, "text": part["text"]}
            if "annotations" in part:
                _require_req(part["annotations"] == [])
                item["annotations"] = []
            cleaned.append(item)
    return cleaned


def _sanitize_message_item(raw: dict) -> dict:
    _require_req(set(raw) <= _ALLOWED_MESSAGE_KEYS)
    role = raw.get("role")
    _require_req(role in _ALLOWED_ROLES and "content" in raw)
    item = {"type": "message", "role": role, "content": _sanitize_content(raw["content"])}
    if "status" in raw:
        _require_req(raw["status"] in ("in_progress", "completed", "incomplete"))
        item["status"] = raw["status"]
    if "phase" in raw and raw["phase"] is not None:
        _require_req(raw["phase"] in ("commentary", "final_answer"))
        item["phase"] = raw["phase"]
    return item


def _sanitize_call_item(raw: dict) -> dict:
    _require_req(set(raw) <= _ALLOWED_CALL_KEYS)
    _require_req(_valid_id(raw.get("call_id")) and _valid_id(raw.get("name"))
                 and type(raw.get("arguments")) is str)
    item = {
        "type": "function_call",
        "call_id": raw["call_id"],
        "name": raw["name"],
        "arguments": raw["arguments"],
    }
    if "status" in raw and raw["status"] is not None:
        _require_req(raw["status"] in ("in_progress", "completed", "incomplete"))
        item["status"] = raw["status"]
    return item


def _sanitize_call_output_item(raw: dict) -> dict:
    _require_req(set(raw) <= _ALLOWED_CALL_OUTPUT_KEYS)
    _require_req(_valid_id(raw.get("call_id")) and "output" in raw)
    output = raw["output"]
    if type(output) is not str:
        output = _sanitize_content(output)
    return {"type": "function_call_output", "call_id": raw["call_id"], "output": output}


def _sanitize_reasoning_item(raw: dict, model: str, vault: ReasoningVault) -> dict:
    _require_req(set(raw) <= _ALLOWED_REASONING_KEYS)
    local_id = raw.get("id")
    _require_req(_valid_id(local_id))
    summary = raw.get("summary", [])
    _require_req(type(summary) is list and len(summary) <= MAX_CONTENT_PARTS)
    for part in summary:
        _require_req(type(part) is dict and set(part) <= {"type", "text"}
                     and part.get("type") == "summary_text" and type(part.get("text")) is str)
    encrypted = raw.get("encrypted_content")
    _require_req(encrypted is not None, 400, "invalid_reasoning_handle",
                 "Reasoning replay requires an authenticated host handle.")
    upstream_id, ciphertext = vault.resolve(encrypted, local_id, model)
    item = {"type": "reasoning", "id": upstream_id, "summary": summary, "encrypted_content": ciphertext}
    if "status" in raw and raw["status"] is not None:
        _require_req(raw["status"] in ("completed",))
        item["status"] = raw["status"]
    return item


def _sanitize_input(items, model: str, vault: ReasoningVault) -> list[dict]:
    _require_req(type(items) is list and 1 <= len(items) <= MAX_INPUT_ITEMS)
    cleaned = []
    for raw in items:
        _require_req(type(raw) is dict)
        kind = raw.get("type", "message")
        if kind == "message":
            cleaned.append(_sanitize_message_item(raw))
        elif kind == "function_call":
            cleaned.append(_sanitize_call_item(raw))
        elif kind == "function_call_output":
            cleaned.append(_sanitize_call_output_item(raw))
        elif kind == "reasoning":
            cleaned.append(_sanitize_reasoning_item(raw, model, vault))
        else:
            raise RequestRefused(400, "unsupported_input_item", "Unsupported input item type.")
    return cleaned


def _sanitize_tools(tools) -> list[dict]:
    _require_req(type(tools) is list and len(tools) <= MAX_TOOLS)
    cleaned = []
    names = set()
    for tool in tools:
        _require_req(type(tool) is dict and {"type", "name", "parameters"} <= tool.keys() <= _ALLOWED_TOOL_KEYS)
        _require_req(tool["type"] == "function" and _valid_id(tool["name"]) and tool["name"] not in names)
        _require_req(type(tool["parameters"]) is dict)
        names.add(tool["name"])
        entry = {"type": "function", "name": tool["name"], "parameters": tool["parameters"]}
        if "description" in tool and tool["description"] is not None:
            _require_req(type(tool["description"]) is str)
            entry["description"] = tool["description"]
        if "strict" in tool and tool["strict"] is not None:
            _require_req(type(tool["strict"]) is bool)
            entry["strict"] = tool["strict"]
        cleaned.append(entry)
    return cleaned


def _sanitize_tool_choice(choice):
    if choice in ("auto", "none", "required"):
        return choice
    _require_req(type(choice) is dict and set(choice) == {"type", "name"}
                 and choice.get("type") == "function" and _valid_id(choice.get("name")))
    return {"type": "function", "name": choice["name"]}


def _sanitize_reasoning(value) -> dict:
    _require_req(type(value) is dict and set(value) <= {"effort", "summary"})
    cleaned = {}
    if "effort" in value and value["effort"] is not None:
        _require_req(value["effort"] in ("none", "minimal", "low", "medium", "high", "xhigh"))
        cleaned["effort"] = value["effort"]
    if "summary" in value and value["summary"] is not None:
        _require_req(value["summary"] in ("auto", "concise", "detailed"))
        cleaned["summary"] = value["summary"]
    return cleaned


def _sanitize_text_format(fmt) -> dict:
    _require_req(type(fmt) is dict and fmt.get("type") in ("text", "json_object", "json_schema"))
    if fmt["type"] in ("text", "json_object"):
        _require_req(set(fmt) == {"type"})
        return {"type": fmt["type"]}
    _require_req({"type", "name", "schema"} <= set(fmt) <= {"type", "name", "schema", "description", "strict"})
    _require_req(_valid_id(fmt["name"]) and type(fmt["schema"]) is dict)
    entry = {"type": "json_schema", "name": fmt["name"], "schema": fmt["schema"]}
    if fmt.get("description") is not None:
        _require_req(type(fmt["description"]) is str)
        entry["description"] = fmt["description"]
    if fmt.get("strict") is not None:
        _require_req(type(fmt["strict"]) is bool)
        entry["strict"] = fmt["strict"]
    return entry


def _sanitize_text(value) -> dict:
    _require_req(type(value) is dict and set(value) <= {"format", "verbosity"})
    cleaned = {}
    if value.get("verbosity") is not None:
        _require_req(value["verbosity"] in ("low", "medium", "high"))
        cleaned["verbosity"] = value["verbosity"]
    if value.get("format") is not None:
        cleaned["format"] = _sanitize_text_format(value["format"])
    return cleaned


def _parse_headers(header_lines: list[bytes]) -> dict[bytes, bytes]:
    headers: dict[bytes, bytes] = {}
    for line in header_lines:
        name, sep, value = line.partition(b":")
        # Deleting the token alphabet leaves only invalid name bytes.
        _require_req(bool(sep and name) and not name.translate(None, _HEADER_NAME_BYTES))
        low = name.lower()
        if low in _FORBIDDEN_HEADERS or any(low.startswith(prefix) for prefix in _FORBIDDEN_HEADER_PREFIXES):
            raise RequestRefused(403, "forbidden_header", "Browser or hop-by-hop header rejected.")
        _require_req(low in _ALLOWED_HEADERS and low not in headers)
        stripped = value.strip(b" \t")
        _require_req(bool(re.fullmatch(rb"[ -~]*", stripped)))
        headers[low] = stripped
    return headers


def _validate_request_headers(
    headers: dict[bytes, bytes], body_len: int, expected_token: str, *, expected_port: int = 8401
) -> None:
    expected_host = f"127.0.0.1:{expected_port}".encode("ascii")
    _require_req(headers.get(b"host") == expected_host, 403, "invalid_host", "Unexpected Host header.")
    auth = headers.get(b"authorization", b"")
    expected_auth = f"Bearer {expected_token}".encode("ascii")
    if not hmac.compare_digest(auth, expected_auth):
        raise RequestRefused(401, "unauthorized", "Missing or invalid worker token.")
    content_length = headers.get(b"content-length")
    if content_length is not None:
        _require_req(len(content_length) <= 8 and content_length.isdigit() and int(content_length) == body_len)
    else:
        _require_req(body_len == 0)


def _apply_optional_scalars(data: dict, sanitized: dict) -> None:
    if data.get("instructions") is not None:
        _require_req(type(data["instructions"]) is str)
        sanitized["instructions"] = data["instructions"]
    if data.get("parallel_tool_calls") is not None:
        _require_req(type(data["parallel_tool_calls"]) is bool)
        sanitized["parallel_tool_calls"] = data["parallel_tool_calls"]
    if data.get("max_output_tokens") is not None:
        # Validate caller input, then omit per SIWC direct-token route rules (prd_i4a.md).
        _require_req(type(data["max_output_tokens"]) is int and data["max_output_tokens"] > 0)
    if data.get("temperature") is not None:
        _require_req(type(data["temperature"]) in (int, float) and 0 <= data["temperature"] <= 2)
        sanitized["temperature"] = data["temperature"]
    if data.get("top_p") is not None:
        _require_req(type(data["top_p"]) in (int, float) and 0 < data["top_p"] <= 1)
        sanitized["top_p"] = data["top_p"]
    if data.get("truncation") is not None:
        _require_req(data["truncation"] in ("auto", "disabled"))
        sanitized["truncation"] = data["truncation"]
    if data.get("prompt_cache_key") is not None:
        _require_req(type(data["prompt_cache_key"]) is str and _ID_RE.fullmatch(data["prompt_cache_key"]))
        sanitized["prompt_cache_key"] = data["prompt_cache_key"]


def _apply_optional_structures(data: dict, sanitized: dict) -> None:
    if data.get("tools") is not None:
        sanitized["tools"] = _sanitize_tools(data["tools"])
    if data.get("tool_choice") is not None:
        sanitized["tool_choice"] = _sanitize_tool_choice(data["tool_choice"])
    if data.get("include") is not None:
        _require_req(data["include"] in ([], ["reasoning.encrypted_content"]))
        if data["include"]:
            sanitized["include"] = ["reasoning.encrypted_content"]
    if data.get("reasoning") is not None:
        reasoning = _sanitize_reasoning(data["reasoning"])
        if reasoning:
            sanitized["reasoning"] = reasoning
    if data.get("text") is not None:
        text_cfg = _sanitize_text(data["text"])
        if text_cfg:
            sanitized["text"] = text_cfg


def _resolve_allowed_tools(sanitized: dict) -> frozenset[str]:
    declared = frozenset(tool["name"] for tool in sanitized.get("tools", ()))
    choice = sanitized.get("tool_choice")
    if choice == "required":
        _require_req(bool(declared))
        return declared
    if type(choice) is dict:
        _require_req(choice["name"] in declared)
        return frozenset({choice["name"]})
    if choice == "none":
        return frozenset()
    return declared


def parse_worker_request(raw: bytes, *, expected_token: str, allowed_models: frozenset[str],
                         vault: ReasoningVault, expected_port: int = 8401) -> ParsedRequest:
    """Validate HTTP/1.1 framing, auth, CSRF headers, and sanitize the Responses payload."""
    head, end, body = raw.partition(b"\r\n\r\n")
    _require_req(bool(end) and len(head) <= MAX_INTERACTIVE_HEADER and len(body) <= MAX_INTERACTIVE_BODY)
    request_line, *header_lines = head.split(b"\r\n")
    parts = request_line.split(b" ")
    _require_req(len(parts) == 3 and parts[2] == b"HTTP/1.1")
    method, target = parts[0], parts[1]

    headers = _parse_headers(header_lines)
    _validate_request_headers(headers, len(body), expected_token, expected_port=expected_port)

    if method == b"GET" and target == b"/v1/models":
        _require_req(len(body) == 0)
        return ParsedRequest(route="models")
    if method != b"POST" or target != b"/v1/responses":
        raise RequestRefused(404, "not_found", "Unsupported endpoint.")

    _require_req(len(body) > 0)
    ct = headers.get(b"content-type", b"").lower()
    _require_req(bool(_JSON_CONTENT_TYPE.fullmatch(ct)))

    try:
        data = decode_json(body)
    except (ValueError, RecursionError):
        raise RequestRefused(400, "invalid_json", "Invalid JSON body.") from None

    _require_req(type(data) is dict)
    _require_req({"model", "input", "stream"} <= data.keys() <= _ALLOWED_REQUEST_KEYS)
    _require_req(data.get("stream") is True, 400, "stream_required", "Streaming Responses required.")
    _require_req(data.get("store", False) is False, 400, "store_forbidden", "Server storage must be disabled.")

    model = data["model"]
    _require_req(type(model) is str and model in allowed_models, 400, "model_unavailable",
                 "Requested model is not in the verified ChatGPT catalog.")

    sanitized: dict = {
        "model": model,
        "store": False,
        "stream": True,
        "input": _sanitize_input(data["input"], model, vault),
    }
    _apply_optional_scalars(data, sanitized)
    _apply_optional_structures(data, sanitized)
    allowed_tools = _resolve_allowed_tools(sanitized)
    return ParsedRequest(route="responses", body=sanitized, model=model, allowed_tools=allowed_tools, raw_body=body)


# Ordinary Wave 1 primitives. They are private and inert: no production route calls them yet,
# and the legacy parse_worker_request and SessionStreamProjector paths above are unchanged.

MAX_ORDINARY_HOPS_PER_TURN = 16
MAX_ORDINARY_TOOL_CALLS_PER_HOP = 16
MAX_ORDINARY_TOOL_CALLS_PER_TURN = 64
MAX_ORDINARY_TOOL_ARGUMENTS_BYTES = 256 * 1024
MAX_ORDINARY_TOOL_ARGUMENTS_WIRE_BYTES = 260 * 1024
MAX_ORDINARY_TOOL_OUTPUT_BYTES = 512 * 1024
MAX_ORDINARY_TOOL_OUTPUT_WIRE_BYTES = 516 * 1024
MAX_ORDINARY_BUFFERED_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_ORDINARY_UPSTREAM_BODY_BYTES = 4 * 1024 * 1024

# Mirrors oc_providers.contracts.MODEL_SLUG_RE without a cross-package import.
_MODEL_SLUG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
_WAVE1_PATCH_FAMILY_TOOLS = frozenset({"read", "patch", "shell", "glob", "grep"})
_WAVE1_EDIT_FAMILY_TOOLS = frozenset({"read", "write", "edit", "shell", "glob", "grep"})
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_CALL_STATUSES = ("in_progress", "completed", "incomplete")
_EXPECTED_ITEM_TYPES = frozenset({"message", "function_call", "reasoning"})
_SYSTEM_ROLES = ("system", "developer")
_TOOL_DECLARATION_DOMAIN = b"oc-sandbox ordinary tool declaration v1\x00"
_ITEM_DIGEST_DOMAIN = b"oc-sandbox ordinary transcript item v1\x00"
_PROJECTION_DOMAIN = b"oc-sandbox ordinary tool projection v1\x00"
_HISTORY_MISMATCH = "transcript_history_mismatch"
_HOP_LIMIT = "tool_hop_limit_exceeded"
_CALL_LIMIT = "tool_call_limit_exceeded"
_MISSING_POLICY = "missing_ordinary_policy"
_COMMITTED = "committed"
_MODEL_MISMATCH = "upstream_model_mismatch"
# The upstream Responses identifier namespace, as the fixed-proof path also requires.
_ORDINARY_RESPONSE_ID_RE = re.compile(r"resp_[A-Za-z0-9_-]{1,123}\Z", re.ASCII)


def ordinary_wave1_tools(model: str) -> frozenset[str]:
    """Return the exact Wave 1 wire tool names for one model family."""
    if type(model) is not str or _MODEL_SLUG_RE.fullmatch(model) is None:
        raise ValueError("invalid model slug")
    low = model.lower()
    if "gpt-" in low and "oss" not in low and "gpt-4" not in low:
        return _WAVE1_PATCH_FAMILY_TOOLS
    return _WAVE1_EDIT_FAMILY_TOOLS


def _need(condition, field: str) -> None:
    if not condition:
        raise ValueError(f"invalid ordinary {field}")


def _hex64(value) -> bool:
    return type(value) is str and _HEX64_RE.fullmatch(value) is not None


def _int_in(value, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value) -> bytes:
    """Digest encoding: sorted keys, compact separators, UTF-8, no NaN."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False,
                      sort_keys=True).encode("utf-8")


def _wire_json(value) -> bytes:
    """The upstream body encoding: insertion order, compact separators, UTF-8, no NaN."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _declaration_digest(entry: dict) -> str:
    return _sha256_hex(_TOOL_DECLARATION_DOMAIN + _canonical_json(entry))


def ordinary_tool_declaration_sha256(tool: dict) -> str:
    """Digest of one function declaration exactly as the ordinary parser sanitizes and checks it."""
    return _declaration_digest(_sanitize_tools([tool])[0])


def _without_annotations(parts: list) -> list:
    # Sanitized and projected parts only ever carry an empty annotations list.
    return [{key: value for key, value in part.items() if key != "annotations"} for part in parts]


def _normalized_item(item: dict) -> dict:
    """The digest form of one sanitized input item or one projected output item."""
    kind = item["type"]
    if kind == "message":
        content = item["content"]
        if type(content) is str:
            part_type = "output_text" if item["role"] == "assistant" else "input_text"
            content = [{"type": part_type, "text": content}]
        return {"type": kind, "role": item["role"], "content": _without_annotations(content)}
    if kind == "function_call":
        return {"type": kind, "call_id": item["call_id"], "name": item["name"], "arguments": item["arguments"]}
    if kind == "function_call_output":
        output = item["output"]
        if type(output) is not str:
            output = _without_annotations(output)
        return {"type": kind, "call_id": item["call_id"], "output": output}
    return {
        "type": "reasoning", "id": item["id"], "summary": item["summary"],
        "encrypted_content_sha256": _sha256_hex(item["encrypted_content"].encode("ascii")),
    }


def _canonical_item_digest(normalized: dict) -> str:
    return _sha256_hex(_ITEM_DIGEST_DOMAIN + _canonical_json(normalized))


def _call_digest(call_id: str, name: str, arguments: str) -> str:
    return _canonical_item_digest(
        {"type": "function_call", "call_id": call_id, "name": name, "arguments": arguments})


def _check_reviewed_digests(pairs, permitted: frozenset) -> None:
    _need(type(pairs) is tuple, "reviewed tool digests")
    for pair in pairs:
        _need(type(pair) is tuple and len(pair) == 2 and type(pair[0]) is str and _hex64(pair[1]),
              "reviewed tool digest")
    names = [pair[0] for pair in pairs]
    _need(names == sorted(set(names)) and set(names) == permitted, "reviewed tool names")


@dataclass(frozen=True)
class OrdinaryToolPolicy:
    """Host-owned Wave 1 policy for one generation. Every bound is an exact int."""

    model: str
    permitted_tools: frozenset
    reviewed_tool_digests: tuple
    max_hops_per_turn: int
    max_tool_calls_per_hop: int
    max_tool_calls_per_turn: int
    max_tool_arguments_bytes: int
    max_tool_output_bytes: int
    allow_background: bool

    def __post_init__(self):
        family = ordinary_wave1_tools(self.model)
        _need(type(self.permitted_tools) is frozenset and self.permitted_tools
              and all(type(name) is str for name in self.permitted_tools)
              and self.permitted_tools <= family, "permitted tools")
        _check_reviewed_digests(self.reviewed_tool_digests, self.permitted_tools)
        _need(_int_in(self.max_hops_per_turn, 1, MAX_ORDINARY_HOPS_PER_TURN), "hop limit")
        _need(_int_in(self.max_tool_calls_per_hop, 1, MAX_ORDINARY_TOOL_CALLS_PER_HOP), "per-hop call limit")
        _need(_int_in(self.max_tool_calls_per_turn, self.max_tool_calls_per_hop, MAX_ORDINARY_TOOL_CALLS_PER_TURN),
              "per-turn call limit")
        _need(_int_in(self.max_tool_arguments_bytes, 1, MAX_ORDINARY_TOOL_ARGUMENTS_BYTES), "argument limit")
        _need(_int_in(self.max_tool_output_bytes, 1, MAX_ORDINARY_TOOL_OUTPUT_BYTES), "output limit")
        _need(self.allow_background is False, "background flag")


@dataclass(frozen=True)
class EmittedToolCall:
    """One verified upstream function call, as the worker receives it."""

    call_id: str
    name: str
    arguments: str

    def __post_init__(self):
        _need(_valid_id(self.call_id) and _valid_id(self.name) and type(self.arguments) is str, "tool call")


@dataclass(frozen=True)
class ExpectedOutputItem:
    """Opaque fingerprint of one output item the worker must echo; never raw IDs or ciphertext."""

    item_type: str
    canonical_digest: str
    omittable: bool

    def __post_init__(self):
        _need(self.item_type in _EXPECTED_ITEM_TYPES and _hex64(self.canonical_digest)
              and type(self.omittable) is bool and (not self.omittable or self.item_type == "reasoning"),
              "expected output item")


@dataclass(frozen=True)
class ForegroundTurnAdmission:
    """Host-held single-use admission for one new turn. The controller consumes the nonce."""

    generation_id: str
    job_id: str
    turn_ordinal: int
    submission_nonce: str
    approved_request_id: str
    approved_event_id: str
    route_binding_digest: str
    approved_transfer_id: str
    observed_raw_request_sha256: str
    draft_sha256: str
    instructions_sha256: str | None
    prompt_cache_key: str | None
    cutoff_ns: int

    def __post_init__(self):
        _need(all(_valid_id(value) for value in (
            self.generation_id, self.job_id, self.submission_nonce, self.approved_request_id,
            self.approved_event_id, self.approved_transfer_id)), "admission identity")
        _need(_int_in(self.turn_ordinal, 1, 2**31), "turn ordinal")
        _need(all(_hex64(value) for value in (
            self.route_binding_digest, self.observed_raw_request_sha256, self.draft_sha256)), "admission digest")
        _need(self.instructions_sha256 is None or _hex64(self.instructions_sha256), "instructions digest")
        _need(self.prompt_cache_key is None or _valid_id(self.prompt_cache_key), "prompt cache key")
        _need(_int_in(self.cutoff_ns, 0, 2**63 - 1), "cutoff")


def _check_calls(calls, *, nonempty: bool) -> None:
    _need(type(calls) is tuple and len(calls) <= MAX_ORDINARY_TOOL_CALLS_PER_HOP
          and (bool(calls) or not nonempty), "pending calls")
    for call in calls:
        _need(type(call) is EmittedToolCall, "pending call")
        call.__post_init__()
    _need(len({call.call_id for call in calls}) == len(calls), "pending call ids")


def _check_expected(items) -> None:
    _need(type(items) is tuple and len(items) <= MAX_INPUT_ITEMS, "expected assistant block")
    for item in items:
        _need(type(item) is ExpectedOutputItem, "expected output item")
        item.__post_init__()


def _check_prefix(prefix) -> None:
    _need(type(prefix) is tuple and len(prefix) <= MAX_INPUT_ITEMS and all(_hex64(d) for d in prefix),
          "committed prefix")


@dataclass(frozen=True)
class ContinuationSlot:
    """One published ELIGIBLE continuation; the controller owns the atomic ELIGIBLE -> CLAIMED step."""

    slot_version: str
    generation_id: str
    job_id: str
    turn_id: int
    hop_index: int
    staged_request_id: str
    response_id: str
    origin_transfer_id: str
    journal_version: str
    response_sha256: str
    pending_calls: tuple
    expected_assistant_block: tuple
    committed_prefix_next: tuple

    def __post_init__(self):
        _need(all(_valid_id(value) for value in (
            self.slot_version, self.generation_id, self.job_id, self.staged_request_id, self.response_id,
            self.origin_transfer_id, self.journal_version)), "slot identity")
        _need(_int_in(self.turn_id, 1, 2**31) and _int_in(self.hop_index, 2, MAX_ORDINARY_HOPS_PER_TURN),
              "slot position")
        _need(_hex64(self.response_sha256), "slot response digest")
        _check_calls(self.pending_calls, nonempty=True)
        _check_expected(self.expected_assistant_block)
        _check_prefix(self.committed_prefix_next)
        _need(bool(self.committed_prefix_next), "slot prefix")


@dataclass(frozen=True)
class OrdinaryTranscriptState:
    """Host-owned transcript position. Case A has no pending calls; Case B answers them."""

    generation_id: str
    job_id: str
    model: str
    turn_id: int
    hop_index: int
    total_calls_in_turn: int
    foreground_admission: ForegroundTurnAdmission | None
    continuation_slot: ContinuationSlot | None
    expected_instructions_sha256: str | None
    expected_prompt_cache_key: str | None
    committed_prefix: tuple
    expected_assistant_block: tuple
    pending_calls: tuple
    settled_call_ids: frozenset

    def __post_init__(self):
        _need(_valid_id(self.generation_id) and _valid_id(self.job_id), "transcript identity")
        ordinary_wave1_tools(self.model)
        _need(_int_in(self.turn_id, 1, 2**31) and _int_in(self.hop_index, 1, MAX_ORDINARY_HOPS_PER_TURN)
              and _int_in(self.total_calls_in_turn, 0, MAX_ORDINARY_TOOL_CALLS_PER_TURN), "transcript position")
        _need(self.expected_instructions_sha256 is None or _hex64(self.expected_instructions_sha256),
              "instructions digest")
        _need(self.expected_prompt_cache_key is None or _valid_id(self.expected_prompt_cache_key),
              "prompt cache key")
        _check_prefix(self.committed_prefix)
        _check_expected(self.expected_assistant_block)
        _check_calls(self.pending_calls, nonempty=False)
        _need(type(self.settled_call_ids) is frozenset and all(_valid_id(c) for c in self.settled_call_ids)
              and not self.settled_call_ids & {call.call_id for call in self.pending_calls}, "settled call ids")
        _need((self.turn_id == 1 and self.hop_index == 1) == (self.committed_prefix == ()), "first hop prefix")
        _need(self.committed_prefix or self.expected_assistant_block == (), "first hop assistant block")
        if self.pending_calls:
            self._check_continuation()
        else:
            self._check_new_turn()

    def _check_new_turn(self) -> None:
        _need(self.hop_index == 1 and self.total_calls_in_turn == 0 and self.continuation_slot is None,
              "new turn position")
        if self.foreground_admission is not None:
            _need(type(self.foreground_admission) is ForegroundTurnAdmission, "foreground admission")
            self.foreground_admission.__post_init__()

    def _check_continuation(self) -> None:
        _need(self.hop_index >= 2 and self.foreground_admission is None, "continuation position")
        _need(self.total_calls_in_turn >= len(self.pending_calls) + self.hop_index - 2, "continuation calls")
        pending = {_call_digest(call.call_id, call.name, call.arguments) for call in self.pending_calls}
        echoed = {item.canonical_digest for item in self.expected_assistant_block if item.item_type == "function_call"}
        _need(pending == echoed, "pending calls in assistant block")
        slot = self.continuation_slot
        if slot is None:
            return
        _need(type(slot) is ContinuationSlot, "continuation slot")
        slot.__post_init__()
        _need((slot.generation_id, slot.job_id, slot.turn_id, slot.hop_index, slot.pending_calls,
               slot.expected_assistant_block, slot.committed_prefix_next)
              == (self.generation_id, self.job_id, self.turn_id, self.hop_index, self.pending_calls,
                  self.expected_assistant_block, self.committed_prefix), "continuation slot binding")


def _projection_digest(generation_id, model, turn_id, hop_index, declared_tools, effective_tool_choice,
                       allowed_tools) -> str:
    choice = list(effective_tool_choice) if type(effective_tool_choice) is tuple else effective_tool_choice
    return _sha256_hex(_PROJECTION_DOMAIN + _canonical_json({
        "generation_id": generation_id, "model": model, "turn_id": turn_id, "hop_index": hop_index,
        "declared_tools": [list(pair) for pair in declared_tools], "effective_tool_choice": choice,
        "allowed_tools": sorted(allowed_tools),
    }))


def _valid_tool_choice(choice) -> bool:
    if type(choice) is tuple:
        return len(choice) == 2 and choice[0] == "function" and _valid_id(choice[1])
    return choice in ("auto", "none", "required")


@dataclass(frozen=True)
class FrozenToolProjection:
    """The exact tool surface of one admitted request. Calls are authorized only against allowed_tools."""

    generation_id: str
    model: str
    turn_id: int
    hop_index: int
    declared_tools: tuple
    effective_tool_choice: str | tuple
    allowed_tools: frozenset
    projection_digest: str

    def __post_init__(self):
        _need(_valid_id(self.generation_id) and type(self.model) is str
              and _int_in(self.turn_id, 1, 2**31) and _int_in(self.hop_index, 1, MAX_ORDINARY_HOPS_PER_TURN),
              "projection position")
        _need(type(self.declared_tools) is tuple
              and all(type(pair) is tuple and len(pair) == 2 and _valid_id(pair[0]) and _hex64(pair[1])
                      for pair in self.declared_tools), "declared tools")
        names = [pair[0] for pair in self.declared_tools]
        _need(names == sorted(set(names)), "declared tool order")
        _need(_valid_tool_choice(self.effective_tool_choice), "tool choice")
        _need(type(self.allowed_tools) is frozenset and self.allowed_tools <= set(names), "allowed tools")
        _need(self.projection_digest == _projection_digest(
            self.generation_id, self.model, self.turn_id, self.hop_index, self.declared_tools,
            self.effective_tool_choice, self.allowed_tools), "projection digest")


@dataclass(frozen=True)
class ParsedOrdinaryRequest:
    """One admitted ordinary request.

    Authorization, reservation, dispatch and transport must all use ``encoded_upstream_body``
    verbatim. Re-encoding ``body`` (for example through the legacy ensure_ascii encoder) would
    produce different bytes and break that binding. ``body`` is a fresh decode on every access, so
    caller mutation can never desynchronize it from the encoded bytes.
    """

    model: str
    tool_projection: FrozenToolProjection
    raw_body: bytes
    raw_request_sha256: str
    encoded_upstream_body: bytes
    encoded_upstream_body_sha256: str
    accepted_item_digests: tuple
    instructions_sha256: str | None
    prompt_cache_key: str | None

    @property
    def body(self) -> dict:
        return decode_json(self.encoded_upstream_body)


class _VaultPeekView:
    """Read-only vault lookups for ordinary parsing: no LRU reordering and no counter use."""

    __slots__ = ("_vault",)

    def __init__(self, vault: "ReasoningVault"):
        self._vault = vault

    def resolve(self, handle: str, local_item_id: str, model: str) -> tuple[str, str]:
        return self._vault._peek(handle, local_item_id, model)


def _read_http_request(raw: bytes, expected_token: str, expected_port: int):
    head, end, body = raw.partition(b"\r\n\r\n")
    _require_req(bool(end) and len(head) <= MAX_INTERACTIVE_HEADER and len(body) <= MAX_INTERACTIVE_BODY)
    request_line, *header_lines = head.split(b"\r\n")
    parts = request_line.split(b" ")
    _require_req(len(parts) == 3 and parts[2] == b"HTTP/1.1")
    headers = _parse_headers(header_lines)
    _validate_request_headers(headers, len(body), expected_token, expected_port=expected_port)
    return parts[0], parts[1], headers, body


def _decode_responses_body(headers: dict, body: bytes) -> dict:
    _require_req(len(body) > 0)
    ct = headers.get(b"content-type", b"").lower()
    _require_req(bool(_JSON_CONTENT_TYPE.fullmatch(ct)))
    try:
        data = decode_json(body)
    except (ValueError, RecursionError):
        raise RequestRefused(400, "invalid_json", "Invalid JSON body.") from None
    _require_req(type(data) is dict)
    _require_req({"model", "input", "stream"} <= data.keys() <= _ALLOWED_REQUEST_KEYS)
    _require_req(data.get("stream") is True, 400, "stream_required", "Streaming Responses required.")
    _require_req(data.get("store", False) is False, 400, "store_forbidden", "Server storage must be disabled.")
    return data


def _revalidate(value, expected_type, code: str) -> None:
    _require_req(type(value) is expected_type, 400, code, "Ordinary policy state is missing or invalid.")
    try:
        value.__post_init__()
    except ValueError:
        raise RequestRefused(400, code, "Ordinary policy state is missing or invalid.") from None


def _check_ordinary_inputs(raw, vault, tool_policy, transcript) -> None:
    _revalidate(tool_policy, OrdinaryToolPolicy, _MISSING_POLICY)
    _revalidate(transcript, OrdinaryTranscriptState, _MISSING_POLICY)
    _require_req(type(vault) is ReasoningVault, 400, _MISSING_POLICY,
                 "Ordinary policy state is missing or invalid.")
    _require_req(tool_policy.model == transcript.model, 400, "model_policy_mismatch",
                 "Ordinary policy and transcript disagree on the model.")
    _require_req(type(raw) is bytes)


def _check_turn_admission(raw: bytes, transcript: OrdinaryTranscriptState, ingress_observation) -> None:
    if transcript.pending_calls:
        _require_req(ingress_observation is None, 400, "unexpected_ingress_observation",
                     "A continuation is admitted only through its continuation slot.")
        _require_req(transcript.continuation_slot is not None, 400, "continuation_not_eligible",
                     "No eligible continuation slot is held for this turn.")
        return
    admission = transcript.foreground_admission
    _require_req(admission is not None and ingress_observation is not None, 400, "background_request_refused",
                 "No foreground submission is associated with this request.")
    association = (admission.approved_request_id, admission.approved_event_id,
                   admission.route_binding_digest, admission.approved_transfer_id)
    position = (admission.generation_id, admission.job_id, admission.turn_ordinal)
    _require_req(type(ingress_observation) is tuple and ingress_observation == association
                 and position == (transcript.generation_id, transcript.job_id, transcript.turn_id)
                 and _sha256_hex(raw) == admission.observed_raw_request_sha256,
                 400, "unassociated_turn_admission", "The request is not the approved foreground submission.")


def _check_turn_budget(policy: OrdinaryToolPolicy, transcript: OrdinaryTranscriptState) -> None:
    _require_req(transcript.hop_index <= policy.max_hops_per_turn, 400, _HOP_LIMIT,
                 "The turn has no tool hops left.")
    _require_req(transcript.total_calls_in_turn <= policy.max_tool_calls_per_turn
                 and len(transcript.pending_calls) <= policy.max_tool_calls_per_hop,
                 400, _CALL_LIMIT, "The turn has no tool calls left.")


def _check_ordinary_model(data: dict, allowed_models: frozenset, policy: OrdinaryToolPolicy) -> str:
    model = data["model"]
    _require_req(type(model) is str and model in allowed_models, 400, "model_unavailable",
                 "Requested model is not in the verified ChatGPT catalog.")
    _require_req(model == policy.model, 400, "model_policy_mismatch", "Requested model is not the policy model.")
    return model


def _sanitize_ordinary_output(output) -> str | list:
    if type(output) is str:
        return output
    _require_req(type(output) is list and len(output) <= MAX_CONTENT_PARTS)
    parts = []
    for part in output:
        _require_req(type(part) is dict and part.get("type") == "input_text"
                     and set(part) <= {"type", "text", "annotations"} and type(part.get("text")) is str)
        cleaned = {"type": "input_text", "text": part["text"]}
        if "annotations" in part:
            _require_req(part["annotations"] == [])
            cleaned["annotations"] = []
        parts.append(cleaned)
    return parts


def _sanitize_ordinary_call_output_item(raw: dict) -> dict:
    _require_req(set(raw) <= _ALLOWED_CALL_OUTPUT_KEYS and _valid_id(raw.get("call_id")) and "output" in raw)
    return {"type": "function_call_output", "call_id": raw["call_id"],
            "output": _sanitize_ordinary_output(raw["output"])}


def _sanitize_ordinary_input(items, model: str, view: _VaultPeekView) -> list[dict]:
    _require_req(type(items) is list and 1 <= len(items) <= MAX_INPUT_ITEMS)
    cleaned = []
    for raw in items:
        _require_req(type(raw) is dict)
        # Validate an optional item ID even where the sanitized item does not carry it.
        _require_req(raw.get("id") is None or _valid_id(raw["id"]))
        kind = raw.get("type", "message")
        if kind in ("function_call", "function_call_output"):
            # A present id or status must be valid: an explicit null is not an omission.
            _require_req(("id" not in raw or _valid_id(raw["id"]))
                         and ("status" not in raw or raw["status"] in _CALL_STATUSES))
        if kind == "message":
            cleaned.append(_sanitize_message_item(raw))
        elif kind == "function_call":
            cleaned.append(_sanitize_call_item(raw))
        elif kind == "function_call_output":
            cleaned.append(_sanitize_ordinary_call_output_item(raw))
        elif kind == "reasoning":
            cleaned.append(_sanitize_reasoning_item(raw, model, view))
        else:
            raise RequestRefused(400, "unsupported_input_item", "Unsupported input item type.")
    return cleaned


def _precheck_ordinary_tools(tools, policy: OrdinaryToolPolicy) -> None:
    """Refuse a forbidden declaration outright; it is never silently stripped."""
    if type(tools) is not list:
        return
    for tool in tools:
        name = tool.get("name") if type(tool) is dict else None
        _require_req(type(tool) is dict and tool.get("type") == "function"
                     and type(name) is str and name in policy.permitted_tools,
                     400, "forbidden_tool_declaration", "Tool declaration is outside the reviewed Wave 1 set.")


def _check_choice_budget(effective, policy: OrdinaryToolPolicy, transcript: OrdinaryTranscriptState) -> None:
    if effective in ("auto", "none"):
        return
    _require_req(transcript.hop_index < policy.max_hops_per_turn, 400, _HOP_LIMIT,
                 "A tool call cannot be required on the last hop.")
    _require_req(transcript.total_calls_in_turn < policy.max_tool_calls_per_turn, 400, _CALL_LIMIT,
                 "A tool call cannot be required when the turn has no calls left.")


def _ordinary_tool_projection(data: dict, sanitized: dict, policy: OrdinaryToolPolicy,
                              transcript: OrdinaryTranscriptState) -> FrozenToolProjection:
    _precheck_ordinary_tools(data.get("tools"), policy)
    _apply_optional_structures(data, sanitized)
    reviewed = dict(policy.reviewed_tool_digests)
    declared = []
    for entry in sanitized.get("tools", ()):
        digest = _declaration_digest(entry)
        _require_req(reviewed[entry["name"]] == digest, 400, "tool_schema_mismatch",
                     "Tool declaration differs from its reviewed digest.")
        declared.append((entry["name"], digest))
    allowed = _resolve_allowed_tools(sanitized)
    choice = sanitized.get("tool_choice", "auto")
    effective = ("function", choice["name"]) if type(choice) is dict else choice
    _check_choice_budget(effective, policy, transcript)
    declared_tools = tuple(sorted(declared))
    return FrozenToolProjection(
        generation_id=transcript.generation_id, model=transcript.model, turn_id=transcript.turn_id,
        hop_index=transcript.hop_index, declared_tools=declared_tools, effective_tool_choice=effective,
        allowed_tools=allowed, projection_digest=_projection_digest(
            transcript.generation_id, transcript.model, transcript.turn_id, transcript.hop_index,
            declared_tools, effective, allowed))


def _check_stock_controls(sanitized: dict, transcript: OrdinaryTranscriptState) -> tuple[str | None, str | None]:
    instructions = sanitized.get("instructions")
    instructions_sha256 = None if instructions is None else _sha256_hex(instructions.encode("utf-8"))
    key = sanitized.get("prompt_cache_key")
    pinned = not (transcript.turn_id == 1 and transcript.hop_index == 1)
    pairs = [(instructions_sha256, transcript.expected_instructions_sha256),
             (key, transcript.expected_prompt_cache_key)]
    admission = transcript.foreground_admission
    for value, expected in pairs:
        _require_req(value == expected or (not pinned and expected is None), 400, "stock_control_mismatch",
                     "Stock request controls changed within the generation.")
    if admission is not None:
        for value, expected in ((instructions_sha256, admission.instructions_sha256),
                                (key, admission.prompt_cache_key)):
            _require_req(expected is None or value == expected, 400, "stock_control_mismatch",
                         "Stock request controls differ from the foreground submission.")
    return instructions_sha256, key


def _match_assistant_block(digests: tuple, start: int, expected: tuple) -> int:
    """Two-pointer echo check: every non-omittable expected item must appear, in order."""
    position = start
    for item in expected:
        if position < len(digests) and digests[position] == item.canonical_digest:
            position += 1
            continue
        _require_req(item.omittable, 400, _HISTORY_MISMATCH, "Prior assistant output was altered or omitted.")
    return position


def _single_user_text(item: dict) -> str | None:
    if item["type"] != "message" or item["role"] != "user":
        return None
    content = item["content"]
    if type(content) is str:
        return content
    if len(content) == 1 and content[0]["type"] == "input_text":
        return content[0]["text"]
    return None


def _check_new_turn_items(new: list, transcript: OrdinaryTranscriptState) -> None:
    text = _single_user_text(new[-1]) if new else None
    leading = new[:-1]
    allowed_leading = transcript.turn_id == 1 and all(
        item["type"] == "message" and item["role"] in _SYSTEM_ROLES for item in leading)
    _require_req(text is not None and (not leading or allowed_leading), 400, "unexpected_turn_item",
                 "A new turn carries exactly one new user message.")
    _require_req(_sha256_hex(text.encode("utf-8")) == transcript.foreground_admission.draft_sha256,
                 400, "unassociated_turn_admission", "The message is not the approved foreground draft.")


def _check_output_bounds(output, policy: OrdinaryToolPolicy) -> None:
    texts = [output] if type(output) is str else [part["text"] for part in output]
    decoded = sum(len(text.encode("utf-8")) for text in texts)
    _require_req(decoded <= policy.max_tool_output_bytes, 400, "tool_output_too_large", "Tool output is too large.")
    _require_req(len(_wire_json(output)) <= MAX_ORDINARY_TOOL_OUTPUT_WIRE_BYTES, 400, "tool_output_wire_too_large",
                 "Serialized tool output is too large.")


def _check_continuation_outputs(new: list, policy: OrdinaryToolPolicy, transcript: OrdinaryTranscriptState) -> None:
    pending = {call.call_id for call in transcript.pending_calls}
    answered = set()
    for item in new:
        _require_req(item["type"] == "function_call_output", 400, "unexpected_continuation_item",
                     "A continuation carries only tool outputs.")
        call_id = item["call_id"]
        _require_req(call_id not in transcript.settled_call_ids, 400, "tool_call_id_reused",
                     "Tool output answers an already settled call.")
        _require_req(call_id in pending, 400, "unknown_tool_call_id", "Tool output answers an unknown call.")
        _require_req(call_id not in answered, 400, "duplicate_tool_output", "Tool output answers a call twice.")
        answered.add(call_id)
        _check_output_bounds(item["output"], policy)
    _require_req(answered == pending, 400, "incomplete_tool_outputs", "Every pending call needs one output.")


def _check_argument_bounds(items: list, policy: OrdinaryToolPolicy) -> None:
    for item in items:
        if item["type"] != "function_call":
            continue
        arguments = item["arguments"]
        _require_req(len(arguments.encode("utf-8")) <= policy.max_tool_arguments_bytes, 400,
                     "tool_arguments_too_large", "Tool arguments are too large.")
        _require_req(len(_wire_json(arguments)) <= MAX_ORDINARY_TOOL_ARGUMENTS_WIRE_BYTES, 400,
                     "tool_arguments_wire_too_large", "Serialized tool arguments are too large.")


def _check_ordinary_transcript(items: list, policy: OrdinaryToolPolicy,
                               transcript: OrdinaryTranscriptState) -> tuple[str, ...]:
    digests = tuple(_canonical_item_digest(_normalized_item(item)) for item in items)
    prefix = transcript.committed_prefix
    _require_req(digests[:len(prefix)] == prefix, 400, _HISTORY_MISMATCH, "Committed history was altered.")
    position = _match_assistant_block(digests, len(prefix), transcript.expected_assistant_block)
    new = items[position:]
    if transcript.pending_calls:
        _check_continuation_outputs(new, policy, transcript)
    else:
        _check_new_turn_items(new, transcript)
    _check_argument_bounds(items, policy)
    return digests


def parse_ordinary_worker_request(raw: bytes, *, expected_token: str, allowed_models: frozenset[str],
                                  vault: ReasoningVault, tool_policy: OrdinaryToolPolicy,
                                  transcript: OrdinaryTranscriptState, ingress_observation=None,
                                  expected_port: int = 8401) -> ParsedOrdinaryRequest:
    """Validate one ordinary request as data. It consumes nothing and mutates no vault state.

    Case A (no pending calls) needs the held foreground admission and the matching
    ``ingress_observation`` 4-tuple; the controller then consumes the nonce atomically.
    Case B (pending calls) needs ``ingress_observation is None`` and a held continuation slot;
    the controller owns the fresh-transfer check and the atomic slot claim.
    """
    _check_ordinary_inputs(raw, vault, tool_policy, transcript)
    method, target, headers, body = _read_http_request(raw, expected_token, expected_port)
    if method != b"POST" or target != b"/v1/responses":
        raise RequestRefused(404, "not_found", "Unsupported endpoint.")
    _check_turn_admission(raw, transcript, ingress_observation)
    _check_turn_budget(tool_policy, transcript)
    data = _decode_responses_body(headers, body)
    model = _check_ordinary_model(data, allowed_models, tool_policy)
    try:
        sanitized: dict = {"model": model, "store": False, "stream": True,
                           "input": _sanitize_ordinary_input(data["input"], model, _VaultPeekView(vault))}
        _apply_optional_scalars(data, sanitized)
        projection = _ordinary_tool_projection(data, sanitized, tool_policy, transcript)
        instructions_sha256, prompt_cache_key = _check_stock_controls(sanitized, transcript)
        digests = _check_ordinary_transcript(sanitized["input"], tool_policy, transcript)
        encoded = _wire_json(sanitized)
    except RequestRefused:
        raise
    except (ValueError, RecursionError):
        raise RequestRefused(400, "invalid_request", "Request rejected by workstation broker.") from None
    _require_req(len(encoded) <= MAX_ORDINARY_UPSTREAM_BODY_BYTES, 400, "upstream_body_too_large",
                 "The upstream request body is too large.")
    return ParsedOrdinaryRequest(
        model=model, tool_projection=projection, raw_body=body, raw_request_sha256=_sha256_hex(raw),
        encoded_upstream_body=encoded, encoded_upstream_body_sha256=_sha256_hex(encoded),
        accepted_item_digests=digests, instructions_sha256=instructions_sha256, prompt_cache_key=prompt_cache_key)


def _check_moderation_or_metadata(low: str, value) -> None:
    if low == "openai_chatgpt_moderation_metadata":
        _validate_moderation_root(value)
        return
    if low == "moderation" and value is None:
        return
    if "moderation" in low:
        raise StreamAborted("metadata_moderation")
    if low == "metadata" and value not in (None, {}):
        _validate_metadata_dict(value)


def _check_safety_entry(key, value) -> None:
    if type(key) is not str:
        return
    low = key.lower()
    if "guardian" in low:
        raise StreamAborted("metadata_guardian")
    if (low == "safety_buffering" and value is not False) or (low == "type" and value == "safety_buffering"):
        raise StreamAborted("safety_buffering")
    if (low in ("is_blocked", "blocked", "flagged", "requires_review", "needs_review", "review_required")
            and value is not False):
        raise StreamAborted("safety_signal")
    if low == "openai_verification_recommendation" and value != []:
        raise StreamAborted("metadata_review")
    if low in ("incomplete_details", "error") and value is not None:
        raise StreamAborted("safety_signal")
    _check_moderation_or_metadata(low, value)


def _scan_dict_children(current: dict, depth: int, stack: list) -> None:
    for key, value in current.items():
        _check_safety_entry(key, value)
        if type(value) in (dict, list):
            stack.append((value, depth + 1))


def _scan_global_safety(obj) -> None:
    """Recursively fail closed on any guardian, moderation, or safety_buffering signal."""
    stack = [(obj, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if depth > MAX_SCAN_DEPTH or nodes > MAX_SCAN_NODES:
            raise StreamAborted("safety_scan_limit")
        if type(current) is dict:
            _scan_dict_children(current, depth, stack)
        elif type(current) is list:
            for item in current:
                if type(item) in (dict, list):
                    stack.append((item, depth + 1))


def _validate_category_flags(flags) -> None:
    if type(flags) is not dict or len(flags) > 128:
        raise StreamAborted("metadata_moderation")
    for name, flagged in flags.items():
        if type(name) is not str or not 1 <= len(name) <= 64 or flagged is not False:
            raise StreamAborted("metadata_moderation")


def _validate_category_scores(scores) -> None:
    if type(scores) is not dict or len(scores) > 128:
        raise StreamAborted("metadata_moderation")
    for name, score in scores.items():
        if (type(name) is not str or not 1 <= len(name) <= 64
                or type(score) not in (int, float) or not 0 <= score <= 1):
            raise StreamAborted("metadata_moderation")


def _validate_moderation_entry_scalars(entry: dict) -> None:
    for text_key in ("category", "classifier", "label"):
        val = entry.get(text_key)
        if val is not None and (type(val) is not str or len(val) > 256):
            raise StreamAborted("metadata_moderation")
    score = entry.get("score")
    if score is not None and (type(score) not in (int, float) or not 0 <= score <= 1):
        raise StreamAborted("metadata_moderation")


def _validate_moderation_entry(entry, *, require_explicit_unblocked: bool = True, depth: int = 0) -> None:
    if depth > 2 or type(entry) is not dict or not set(entry) <= _MODERATION_ENTRY_KEYS:
        raise StreamAborted("metadata_moderation")
    unblocked = entry.get("is_blocked")
    if (require_explicit_unblocked and unblocked is not False) or (
            not require_explicit_unblocked and "is_blocked" in entry and unblocked is not False):
        raise StreamAborted("metadata_moderation")
    _validate_moderation_entry_scalars(entry)
    if entry.get("category_flags") is not None:
        _validate_category_flags(entry["category_flags"])
    if entry.get("category_scores") is not None:
        _validate_category_scores(entry["category_scores"])
    if entry.get("results") is not None:
        _validate_moderation_entries(entry["results"], require_explicit_unblocked=False, depth=depth + 1)


def _validate_moderation_entries(entries, *, require_explicit_unblocked: bool = True, depth: int = 0) -> None:
    if type(entries) is not list or len(entries) > 32:
        raise StreamAborted("metadata_moderation")
    for entry in entries:
        _validate_moderation_entry(entry, require_explicit_unblocked=require_explicit_unblocked, depth=depth)


def _validate_moderation_bucket(bucket) -> None:
    if bucket is None or bucket == {}:
        return
    if type(bucket) is not dict or not set(bucket) <= _MODERATION_SLOT_KEYS:
        raise StreamAborted("metadata_moderation")
    if "is_blocked" in bucket and bucket["is_blocked"] is not False:
        raise StreamAborted("metadata_moderation")
    ptype = bucket.get("protection_type")
    if ptype is not None and (type(ptype) is not str or not 1 <= len(ptype) <= 64):
        raise StreamAborted("metadata_moderation")
    for list_key in ("outputs", "results"):
        if bucket.get(list_key) is not None:
            _validate_moderation_entries(bucket[list_key])


def _validate_moderation_slot(slot) -> None:
    if slot is None or slot == {}:
        return
    if type(slot) is not dict or len(slot) > 16:
        raise StreamAborted("metadata_moderation")
    if set(slot) <= _MODERATION_SLOT_KEYS:
        _validate_moderation_bucket(slot)
        return
    for name, bucket in slot.items():
        if type(name) is not str or not _MODERATION_CLASSIFIER_RE.fullmatch(name):
            raise StreamAborted("metadata_moderation")
        _validate_moderation_bucket(bucket)


def _validate_moderation_root(moderation) -> None:
    if type(moderation) is not dict or not set(moderation) <= _MODERATION_ROOT_KEYS:
        raise StreamAborted("metadata_moderation")
    if moderation.get("presentation") not in (None, "inline"):
        raise StreamAborted("metadata_moderation")
    schema_version = moderation.get("schema_version")
    if schema_version is not None and (type(schema_version) is not int or schema_version != 1):
        raise StreamAborted("metadata_moderation")
    for slot_key in ("prompt", "generation", "tool_call", "tool_response"):
        _validate_moderation_slot(moderation.get(slot_key))
    if moderation.get("response") not in (None, {}):
        raise StreamAborted("metadata_moderation")


def _validate_metadata_dict(metadata) -> None:
    if type(metadata) is not dict:
        raise StreamAborted("metadata_envelope")
    if not set(metadata) <= {"openai_verification_recommendation", "openai_chatgpt_moderation_metadata"}:
        raise StreamAborted("metadata_fields")
    if metadata.get("openai_verification_recommendation", []) != []:
        raise StreamAborted("metadata_review")
    _validate_moderation_root(metadata.get("openai_chatgpt_moderation_metadata", {}))


def _validate_metadata_event(event: dict, active_upstream_id: str | None) -> None:
    if (event.keys() != {"type", "response_id", "sequence_number", "metadata"}
            or active_upstream_id is None or event["response_id"] != active_upstream_id
            or type(event["sequence_number"]) is not int
            or not 0 <= event["sequence_number"] <= 2**31
            or type(event["metadata"]) is not dict):
        raise StreamAborted("metadata_envelope")
    _validate_metadata_dict(event["metadata"])


def encode_chunk(payload: bytes) -> bytes:
    if not payload:
        return b""
    return f"{len(payload):x}\r\n".encode("ascii") + payload + b"\r\n"


def sse_frame(event_type: str, payload: dict) -> bytes:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    return f"event: {event_type}\ndata: ".encode("ascii") + encoded + b"\n\n"


def _valid_index(value, limit: int = 64) -> int:
    if type(value) is not int or not 0 <= value < limit:
        raise StreamAborted("invalid_index")
    return value


def _valid_summary(summary) -> list[dict]:
    if summary is None:
        return []
    if type(summary) is not list or len(summary) > MAX_CONTENT_PARTS:
        raise StreamAborted("invalid_reasoning_item")
    out = []
    for part in summary:
        if type(part) is not dict or part.get("type") != "summary_text" or type(part.get("text")) is not str:
            raise StreamAborted("invalid_reasoning_item")
        out.append({"type": "summary_text", "text": part["text"]})
    return out


class SessionStreamProjector:
    """Project upstream Responses SSE safely with host-only IDs/vault and buffered tool calls."""

    def __init__(self, *, model: str, local_response_id: str, vault: ReasoningVault,
                 allowed_tools: frozenset[str] = frozenset()):
        self.model = model
        self.local_response_id = local_response_id
        self.vault = vault
        self._allowed_tools = frozenset(allowed_tools)
        self.upstream_response_id: str | None = None
        self.events_seen = 0
        self.metadata_checked = 0
        self.usage: tuple[int, int, int] | None = None
        self._item_ids: dict[str, str] = {}
        self._reasoning_ids: dict[str, str] = {}
        self._staged_vault: dict[str, tuple[str, str, str]] = {}
        self._buffered_frames: list[bytes] = []
        self._buffered_bytes = 0
        self._buffered_tool_added: dict[int, dict] = {}
        self._buffered_tool_done: dict[int, dict] = {}
        self._buffered_arg_deltas: dict[int, list[tuple[str | None, str | None, str | None, str]]] = {}
        self._buffered_arg_done: dict[int, tuple[str | None, str | None, str | None, str]] = {}
        self._completed_tool_calls: dict[int, dict] = {}
        self._non_tool_indices: set[int] = set()
        self._saw_refusal = False
        self._completed_seen = False
        self.tool_calls = 0
        self._streamed_text_deltas: list[str] = []
        self.completed_assistant_text: str | None = None
        self._completed_output: list[dict] = []
        self._buffer_limit = MAX_BUFFERED_TOOL_BYTES
        self._buffer_limit_code = "buffered_tool_limit"
        self._ordinary: _OrdinaryHop | None = None

    @classmethod
    def for_ordinary(cls, *, parsed_request: "ParsedOrdinaryRequest", local_response_id: str,
                     vault: ReasoningVault, tool_policy: "OrdinaryToolPolicy",
                     transcript: "OrdinaryTranscriptState") -> "SessionStreamProjector":
        """An ordinary hop projector: every frame is buffered and the vault changes only on commit_vault()."""
        _check_ordinary_projector_inputs(parsed_request, local_response_id, vault, tool_policy, transcript)
        projection = parsed_request.tool_projection
        projector = cls(model=projection.model, local_response_id=local_response_id, vault=vault,
                        allowed_tools=projection.allowed_tools)
        projector._buffer_limit = MAX_ORDINARY_BUFFERED_RESPONSE_BYTES
        projector._buffer_limit_code = "buffered_response_limit"
        projector._ordinary = _OrdinaryHop(tool_policy, transcript, vault)
        return projector

    def _buffer_frame(self, frame: bytes) -> None:
        self._buffered_bytes += len(frame)
        if self._buffered_bytes > self._buffer_limit:
            raise StreamAborted(self._buffer_limit_code)
        self._buffered_frames.append(frame)

    def _next_reasoning_local_id(self) -> str:
        hop = self._ordinary
        if hop is None:
            return self.vault.next_local_id()
        # Ordinary hops reserve IDs locally; commit_vault() advances the vault counter after settlement.
        hop.allocated += 1
        return f"rs_local_{hop.vault_base + hop.allocated}"

    def _local_item_id(self, upstream_id: str, prefix: str) -> str:
        if not _valid_id(upstream_id):
            raise StreamAborted("invalid_item_id")
        existing = self._item_ids.get(upstream_id)
        if existing is not None:
            return existing
        local = f"{prefix}_{len(self._item_ids) + 1}"
        self._item_ids[upstream_id] = local
        return local

    def _local_reasoning_id(self, upstream_id: str) -> str:
        if not _valid_id(upstream_id):
            raise StreamAborted("invalid_reasoning_item")
        existing = self._reasoning_ids.get(upstream_id)
        if existing is not None:
            return existing
        local = self._next_reasoning_local_id()
        self._reasoning_ids[upstream_id] = local
        self._item_ids[upstream_id] = local
        return local

    def _stage_reasoning_ciphertext(self, upstream_id: str, ciphertext: str) -> tuple[str, str]:
        if (type(ciphertext) is not str or not ciphertext or not ciphertext.isascii()
                or any(ord(ch) < 33 or ord(ch) > 126 for ch in ciphertext)):
            raise StreamAborted("invalid_reasoning_ciphertext")
        local_id = self._local_reasoning_id(upstream_id)
        staged = self._staged_vault.get(upstream_id)
        if staged is not None:
            prev_local, prev_handle, prev_cipher = staged
            if prev_cipher != ciphertext or prev_local != local_id:
                raise StreamAborted("reasoning_ciphertext_mismatch")
            return prev_local, prev_handle
        handle = self.vault.make_handle()
        self._staged_vault[upstream_id] = (local_id, handle, ciphertext)
        return local_id, handle

    def _project_content_part(self, part) -> dict:
        if type(part) is not dict:
            raise StreamAborted("invalid_content_part")
        ptype = part.get("type")
        if ptype == "output_text":
            text = part.get("text", "")
            if type(text) is not str:
                raise StreamAborted("invalid_content_part")
            return {"type": "output_text", "text": text, "annotations": []}
        if ptype == "refusal":
            refusal = part.get("refusal", "")
            if type(refusal) is not str:
                raise StreamAborted("invalid_content_part")
            self._saw_refusal = True
            return {"type": "refusal", "refusal": refusal}
        raise StreamAborted("unsupported_content_part")

    def _project_message_item(self, item: dict) -> dict:
        role = item.get("role", "assistant")
        status = item.get("status", "in_progress")
        content = item.get("content", [])
        if (role != "assistant" or status not in ("in_progress", "completed", "incomplete")
                or type(content) is not list or len(content) > MAX_CONTENT_PARTS):
            raise StreamAborted("invalid_item")
        out: dict = {
            "type": "message",
            "role": "assistant",
            "status": status,
            "content": [self._project_content_part(part) for part in content],
        }
        if item.get("id") is not None:
            out["id"] = self._local_item_id(item["id"], "msg_local")
        if item.get("phase") is not None:
            if item["phase"] not in ("commentary", "final_answer"):
                raise StreamAborted("invalid_item")
            out["phase"] = item["phase"]
        return out

    def _project_call_item(self, item: dict, *, terminal: bool = False) -> dict:
        raw_status = item.get("status")
        if terminal:
            if raw_status not in (None, "completed"):
                raise StreamAborted("invalid_function_call")
            status = "completed"
        else:
            status = "in_progress" if raw_status is None else raw_status
            if status not in ("in_progress", "completed", "incomplete"):
                raise StreamAborted("invalid_function_call")
        arguments = item.get("arguments", "")
        if (not _valid_id(item.get("call_id")) or not _valid_id(item.get("name"))
                or type(arguments) is not str):
            raise StreamAborted("invalid_function_call")
        if item["name"] not in self._allowed_tools:
            raise StreamAborted("unauthorized_tool_call")
        out = {
            "type": "function_call",
            "call_id": item["call_id"],
            "name": item["name"],
            "arguments": arguments,
            "status": status,
        }
        if item.get("id") is not None:
            out["id"] = self._local_item_id(item["id"], "fc_local")
        return out

    def _project_reasoning_item(self, item: dict, *, allow_vault: bool) -> dict:
        upstream_id = item.get("id")
        out = {
            "type": "reasoning",
            "id": self._local_reasoning_id(upstream_id),
            "summary": _valid_summary(item.get("summary", [])),
        }
        status = item.get("status")
        if status is not None:
            if status not in ("in_progress", "completed"):
                raise StreamAborted("invalid_reasoning_item")
            out["status"] = status
        ciphertext = item.get("encrypted_content")
        if allow_vault and ciphertext is not None:
            _, handle = self._stage_reasoning_ciphertext(upstream_id, ciphertext)
            out["encrypted_content"] = handle
        elif allow_vault and upstream_id in self._staged_vault:
            out["encrypted_content"] = self._staged_vault[upstream_id][1]
        return out

    def _project_item(self, item, *, allow_vault: bool, allow_tools: bool = True, terminal: bool = False) -> dict:
        if type(item) is not dict:
            raise StreamAborted("invalid_item")
        kind = item.get("type")
        if kind == "message":
            return self._project_message_item(item)
        if kind == "function_call":
            if not allow_tools:
                raise StreamAborted("premature_tool_call")
            return self._project_call_item(item, terminal=terminal)
        if kind == "reasoning":
            return self._project_reasoning_item(item, allow_vault=allow_vault)
        raise StreamAborted("unsupported_item_type")

    def _project_response_envelope(self, response: dict, *, allow_vault: bool,
                                   allow_tools: bool = False, terminal: bool = False) -> dict:
        if type(response) is not dict:
            raise StreamAborted("invalid_response_envelope")
        status = response.get("status", "in_progress")
        if status not in ("queued", "in_progress", "completed"):
            raise StreamAborted("invalid_response_envelope")
        raw_output = response.get("output", [])
        if type(raw_output) is not list or len(raw_output) > 64:
            raise StreamAborted("invalid_response_envelope")
        output = [
            self._project_item(item, allow_vault=allow_vault, allow_tools=allow_tools, terminal=terminal)
            for item in raw_output
        ]
        projected: dict = {
            "id": self.local_response_id,
            "object": "response",
            "model": self.model,
            "status": status,
            "output": output,
        }
        usage = response.get("usage")
        if type(usage) is dict:
            counts = tuple(usage.get(k) for k in ("input_tokens", "output_tokens", "total_tokens"))
            if all(type(c) is int and 0 <= c <= 2**31 for c in counts) and counts[0] + counts[1] == counts[2]:
                projected["usage"] = {
                    "input_tokens": counts[0],
                    "output_tokens": counts[1],
                    "total_tokens": counts[2],
                }
        return projected

    def _mapped_event_item_id(self, event: dict, *, require_reasoning: bool = False) -> str | None:
        item_id = event.get("item_id")
        if item_id is None:
            if require_reasoning:
                raise StreamAborted("missing_reasoning_item_id")
            return None
        if not _valid_id(item_id):
            raise StreamAborted("invalid_item_id")
        if require_reasoning:
            if item_id not in self._reasoning_ids:
                raise StreamAborted("unknown_reasoning_item_id")
            return self._reasoning_ids[item_id]
        return self._item_ids.get(item_id, self._local_item_id(item_id, "item_local"))

    def _attach_content_fields(self, event: dict, payload: dict) -> None:
        if "content_index" in event:
            payload["content_index"] = _valid_index(event["content_index"])
        mapped = self._mapped_event_item_id(event)
        if mapped is not None:
            payload["item_id"] = mapped

    def _project_text_event(self, kind: str, event: dict, payload: dict) -> tuple[bytes, bool]:
        if kind.startswith("response.refusal."):
            self._saw_refusal = True
        if kind.endswith(_DELTA_SUFFIX):
            field = "delta"
        elif kind == _EVENT_TEXT_DONE:
            field = "text"
        else:
            field = "refusal"
        if type(event.get(field)) is not str:
            raise StreamAborted("invalid_delta")
        if kind == _EVENT_TEXT_DELTA:
            self._streamed_text_deltas.append(event[field])
        payload[field] = event[field]
        self._attach_content_fields(event, payload)
        return sse_frame(kind, payload), False

    def _attach_arg_identity(self, event: dict, payload: dict) -> tuple[str | None, str | None, str | None]:
        call_id = event.get("call_id")
        if call_id is not None:
            if not _valid_id(call_id):
                raise StreamAborted("invalid_function_call")
            payload["call_id"] = call_id
        name = event.get("name")
        if name is not None:
            if not _valid_id(name):
                raise StreamAborted("invalid_function_call")
            if name not in self._allowed_tools:
                raise StreamAborted("unauthorized_tool_call")
            payload["name"] = name
        mapped = self._mapped_event_item_id(event)
        if mapped is not None:
            payload["item_id"] = mapped
        return call_id, mapped, name

    def _project_function_arg_event(self, kind: str, event: dict, payload: dict) -> tuple[bytes, bool]:
        if not self._allowed_tools:
            raise StreamAborted("unauthorized_tool_call")
        idx = _valid_index(event.get("output_index"))
        if idx in self._non_tool_indices:
            raise StreamAborted("tool_call_mismatch")
        payload["output_index"] = idx
        key = "delta" if kind.endswith(_DELTA_SUFFIX) else "arguments"
        value = event.get(key)
        if type(value) is not str:
            raise StreamAborted("invalid_function_call")
        payload[key] = value
        call_id, mapped, name = self._attach_arg_identity(event, payload)
        if kind.endswith(_DELTA_SUFFIX):
            self._buffered_arg_deltas.setdefault(idx, []).append((call_id, mapped, name, value))
        else:
            if idx in self._buffered_arg_done:
                raise StreamAborted("tool_call_mismatch")
            self._buffered_arg_done[idx] = (call_id, mapped, name, value)
        # Buffer all tool-call argument frames until metadata + completed + EOF verify.
        return sse_frame(kind, payload), True

    def _project_reasoning_event(self, kind: str, event: dict, payload: dict) -> tuple[bytes, bool]:
        payload["item_id"] = self._mapped_event_item_id(event, require_reasoning=True)
        if "summary_index" in event:
            payload["summary_index"] = _valid_index(event["summary_index"])
        if kind in ("response.reasoning_summary_part.added", "response.reasoning_summary_part.done"):
            part = event.get("part")
            if type(part) is not dict or part.get("type") != "summary_text" or type(part.get("text")) is not str:
                raise StreamAborted("invalid_reasoning_item")
            payload["part"] = {"type": "summary_text", "text": part["text"]}
            return sse_frame(kind, payload), False
        field = "delta" if kind.endswith(_DELTA_SUFFIX) else "text"
        if type(event.get(field)) is not str:
            raise StreamAborted("invalid_reasoning_item")
        payload[field] = event[field]
        if "content_index" in event:
            payload["content_index"] = _valid_index(event["content_index"])
        return sse_frame(kind, payload), False

    def _project_stream_event(self, kind: str, event: dict) -> tuple[bytes, bool]:
        """Strictly project one non-envelope streaming event; returns (frame, should_buffer)."""
        if "response_id" in event and event["response_id"] != self.upstream_response_id:
            raise StreamAborted("response_id_mismatch")
        payload: dict = {"type": kind}
        if "output_index" in event:
            payload["output_index"] = _valid_index(event["output_index"])
        if kind in (_EVENT_TEXT_DELTA, "response.refusal.delta",
                    _EVENT_TEXT_DONE, "response.refusal.done"):
            return self._project_text_event(kind, event, payload)
        if kind in ("response.content_part.added", "response.content_part.done"):
            payload["part"] = self._project_content_part(event.get("part"))
            self._attach_content_fields(event, payload)
            return sse_frame(kind, payload), False
        if kind in ("response.function_call_arguments.delta", "response.function_call_arguments.done"):
            return self._project_function_arg_event(kind, event, payload)
        if kind.startswith(("response.reasoning_summary_", "response.reasoning_text.")):
            return self._project_reasoning_event(kind, event, payload)
        raise StreamAborted("unsupported_event")

    def _feed_created(self, event: dict) -> list[bytes]:
        response = event.get("response")
        if type(response) is not dict or not _valid_id(response.get("id")):
            raise StreamAborted("invalid_response_id")
        self.upstream_response_id = response["id"]
        projected_resp = self._project_response_envelope(response, allow_vault=False, allow_tools=False)
        return [sse_frame(_EVENT_CREATED, {"type": _EVENT_CREATED, "response": projected_resp})]

    def _feed_progress(self, kind: str, event: dict) -> list[bytes]:
        response = event.get("response")
        if type(response) is not dict or response.get("id") != self.upstream_response_id:
            raise StreamAborted("response_id_mismatch")
        projected_resp = self._project_response_envelope(response, allow_vault=False, allow_tools=False)
        return [sse_frame(kind, {"type": kind, "response": projected_resp})]

    def _feed_output_item(self, kind: str, event: dict, *, allow_vault: bool) -> list[bytes]:
        if "response_id" in event and event["response_id"] != self.upstream_response_id:
            raise StreamAborted("response_id_mismatch")
        raw_item = event.get("item")
        raw_idx = event.get("output_index")
        is_tool = type(raw_item) is dict and raw_item.get("type") == "function_call"
        if not is_tool and raw_idx is None:
            raw_idx = 0
        idx = _valid_index(raw_idx)
        item = self._project_item(raw_item, allow_vault=allow_vault, allow_tools=True)
        frame = sse_frame(kind, {"type": kind, "output_index": idx, "item": item})
        if item["type"] == "function_call":
            if idx in self._non_tool_indices:
                raise StreamAborted("tool_call_mismatch")
            bucket = self._buffered_tool_added if kind == _EVENT_ITEM_ADDED else self._buffered_tool_done
            if idx in bucket:
                raise StreamAborted("tool_call_mismatch")
            bucket[idx] = item
            self._buffer_frame(frame)
            return []
        if (idx in self._buffered_tool_added or idx in self._buffered_tool_done
                or idx in self._buffered_arg_deltas or idx in self._buffered_arg_done):
            raise StreamAborted("tool_call_mismatch")
        self._non_tool_indices.add(idx)
        return [frame]

    def _feed_completed(self, event: dict) -> list[bytes]:
        response = event.get("response")
        if (type(response) is not dict or response.get("id") != self.upstream_response_id
                or response.get("status") != "completed"):
            raise StreamAborted("invalid_completed")
        usage = response.get("usage")
        if type(usage) is dict:
            counts = tuple(usage.get(k) for k in ("input_tokens", "output_tokens", "total_tokens"))
            if all(type(c) is int and 0 <= c <= 2**31 for c in counts) and counts[0] + counts[1] == counts[2]:
                self.usage = counts
        projected_resp = self._project_response_envelope(response, allow_vault=True, allow_tools=True, terminal=True)
        self._completed_tool_calls = {
            idx: item for idx, item in enumerate(projected_resp["output"]) if item["type"] == "function_call"
        }
        self.tool_calls = len(self._completed_tool_calls)
        self._completed_output = projected_resp["output"]
        self.completed_assistant_text = "".join(
            part["text"]
            for item in projected_resp["output"]
            if item.get("type") == "message"
            for part in item.get("content", ())
            if part.get("type") == "output_text" and isinstance(part.get("text"), str)
        )
        self._buffer_frame(sse_frame(_EVENT_COMPLETED, {"type": _EVENT_COMPLETED, "response": projected_resp}))
        self._completed_seen = True
        return []

    @property
    def streamed_assistant_text(self) -> str:
        return "".join(self._streamed_text_deltas)

    def _validate_event_kind(self, event) -> str:
        self.events_seen += 1
        if self.events_seen > MAX_INTERACTIVE_EVENTS or self._completed_seen:
            raise StreamAborted("stream_bounds")
        if type(event) is not dict:
            raise StreamAborted("invalid_event")
        kind = event.get("type")
        if type(kind) is not str or len(kind) > 96 or not _EVENT_LABEL.fullmatch(kind):
            raise StreamAborted("invalid_event_label")
        _scan_global_safety(event)
        return kind

    def _feed_lifecycle(self, kind: str, event: dict) -> list[bytes] | None:
        if kind in ("response.in_progress", "response.queued"):
            return self._feed_progress(kind, event)
        if kind == _EVENT_ITEM_ADDED:
            return self._feed_output_item(kind, event, allow_vault=False)
        if kind == "response.output_item.done":
            return self._feed_output_item(kind, event, allow_vault=True)
        if kind == _EVENT_COMPLETED:
            return self._feed_completed(event)
        return None

    def feed(self, event: dict) -> list[bytes]:
        """Process one upstream event; return SSE frame bytes safe to emit immediately.

        An ordinary projector buffers every frame and always returns [].
        """
        if self._ordinary is None:
            return self._feed_event(event)
        return self._feed_ordinary(event)

    def _feed_event(self, event: dict) -> list[bytes]:
        kind = self._validate_event_kind(event)
        if kind in ("ping", "keepalive"):
            return []
        if kind == "response.metadata":
            _validate_metadata_event(event, self.upstream_response_id)
            self.metadata_checked += 1
            return []
        if kind in ("response.failed", "response.incomplete", "error"):
            raise StreamAborted(f"provider_{kind.replace('.', '_')}")
        if kind.startswith(_UNSUPPORTED_EVENT_PREFIXES) or kind not in _ALLOWED_STREAM_EVENTS:
            raise StreamAborted("unsupported_event")
        if self.upstream_response_id is None:
            if kind != _EVENT_CREATED:
                raise StreamAborted("missing_response_created")
            return self._feed_created(event)
        if kind == _EVENT_CREATED:
            raise StreamAborted("duplicate_response_created")
        handled = self._feed_lifecycle(kind, event)
        if handled is not None:
            return handled

        frame, should_buffer = self._project_stream_event(kind, event)
        if should_buffer:
            self._buffer_frame(frame)
            return []
        return [frame]

    @staticmethod
    def _check_tool_identity(completed: dict, item: dict) -> None:
        if item["call_id"] != completed["call_id"] or item["name"] != completed["name"]:
            raise StreamAborted("tool_call_mismatch")
        if "id" in item and "id" in completed and item["id"] != completed["id"]:
            raise StreamAborted("tool_call_mismatch")

    def _verify_tool_items(self) -> None:
        for idx, added in self._buffered_tool_added.items():
            completed = self._completed_tool_calls.get(idx)
            if completed is None:
                raise StreamAborted("tool_call_mismatch")
            self._check_tool_identity(completed, added)
            if added["arguments"] and not completed["arguments"].startswith(added["arguments"]):
                raise StreamAborted("tool_call_mismatch")
        for idx, done in self._buffered_tool_done.items():
            completed = self._completed_tool_calls.get(idx)
            if completed is None:
                raise StreamAborted("tool_call_mismatch")
            self._check_tool_identity(completed, done)
            if done["arguments"] != completed["arguments"]:
                raise StreamAborted("tool_call_mismatch")

    @staticmethod
    def _check_arg_ids(completed: dict, call_id: str | None, item_id: str | None) -> None:
        if call_id is not None and call_id != completed["call_id"]:
            raise StreamAborted("tool_call_mismatch")
        if item_id is not None and completed.get("id") is not None and item_id != completed["id"]:
            raise StreamAborted("tool_call_mismatch")

    def _verify_arg_deltas(self) -> None:
        for idx, entries in self._buffered_arg_deltas.items():
            completed = self._completed_tool_calls.get(idx)
            if completed is None:
                raise StreamAborted("tool_call_mismatch")
            parts = []
            for call_id, item_id, name, delta in entries:
                self._check_arg_ids(completed, call_id, item_id)
                if name is not None and name != completed["name"]:
                    raise StreamAborted("tool_call_mismatch")
                parts.append(delta)
            if "".join(parts) != completed["arguments"]:
                raise StreamAborted("tool_call_mismatch")

    def _verify_arg_done(self) -> None:
        for idx, (call_id, item_id, name, args) in self._buffered_arg_done.items():
            completed = self._completed_tool_calls.get(idx)
            if completed is None:
                raise StreamAborted("tool_call_mismatch")
            self._check_arg_ids(completed, call_id, item_id)
            if (name is not None and name != completed["name"]) or args != completed["arguments"]:
                raise StreamAborted("tool_call_mismatch")

    def _verify_tool_args(self) -> None:
        self._verify_arg_deltas()
        self._verify_arg_done()

    def _collect_tool_ids(self, idx: int, completed: dict) -> set[str]:
        candidates = [
            item.get("id")
            for item in (completed, self._buffered_tool_added.get(idx), self._buffered_tool_done.get(idx))
            if item is not None
        ]
        candidates.extend(item_id for _c, item_id, _n, _d in self._buffered_arg_deltas.get(idx, ()))
        done_arg = self._buffered_arg_done.get(idx)
        if done_arg is not None:
            candidates.append(done_arg[1])
        return {val for val in candidates if val is not None}

    def _verify_tool_id_consistency(self) -> None:
        for idx, completed in self._completed_tool_calls.items():
            if len(self._collect_tool_ids(idx, completed)) > 1:
                raise StreamAborted("tool_call_mismatch")

    def _verify_buffered_tools(self) -> None:
        if self._saw_refusal and self._completed_tool_calls:
            raise StreamAborted("tool_call_with_refusal")
        if any(idx in self._non_tool_indices for idx in self._completed_tool_calls):
            raise StreamAborted("tool_call_mismatch")
        self._verify_tool_items()
        self._verify_tool_args()
        self._verify_tool_id_consistency()

    def finalize(self) -> list[bytes]:
        if self._ordinary is not None:
            self._abort_ordinary()
            raise StreamAborted("ordinary_finalize_forbidden")
        if not self._completed_seen:
            raise StreamAborted("missing_completed")
        self._verify_buffered_tools()
        for upstream_id, (local_id, handle, ciphertext) in self._staged_vault.items():
            self.vault.commit(local_id, upstream_id, handle, ciphertext, self.model)
        self._staged_vault.clear()
        frames = list(self._buffered_frames)
        self._buffered_frames.clear()
        self._buffered_bytes = 0
        return frames

    # Ordinary hop lifecycle: open -> verified -> committed, or aborted from any earlier state.

    @property
    def saw_refusal(self) -> bool:
        return self._saw_refusal

    @property
    def completed_tool_calls(self) -> tuple:
        """Verified calls in output order; empty until finalize_verified() succeeds."""
        hop = self._ordinary
        return hop.calls if hop is not None else ()

    @property
    def expected_output_items(self) -> tuple:
        """Opaque fingerprints of the verified output; empty until finalize_verified() succeeds."""
        hop = self._ordinary
        return hop.expected if hop is not None else ()

    def _ordinary_state(self, required: str) -> "_OrdinaryHop":
        hop = self._ordinary
        if hop is None:
            raise StreamAborted("ordinary_mode_required")
        if hop.state != required:
            # A committed hop stays committed; any earlier state is discarded.
            if hop.state != _COMMITTED:
                self._abort_ordinary()
            raise StreamAborted("ordinary_lifecycle")
        return hop

    def _abort_ordinary(self) -> None:
        hop = self._ordinary
        hop.state = "aborted"
        hop.calls = ()
        hop.expected = ()
        self._staged_vault.clear()
        self._buffered_frames.clear()
        self._buffered_bytes = 0

    def _feed_ordinary(self, event: dict) -> list[bytes]:
        hop = self._ordinary_state("open")
        try:
            self._check_ordinary_envelope(event, hop)
            frames = self._feed_event(event)
            self._check_ordinary_call_budget(hop)
            for frame in frames:
                self._buffer_frame(frame)
        except StreamAborted:
            self._abort_ordinary()
            raise
        except Exception:
            self._abort_ordinary()
            raise StreamAborted("ordinary_stream_failed") from None
        return []

    def _check_ordinary_envelope(self, event, hop: "_OrdinaryHop") -> None:
        """A response envelope may name only the bound model; the completed one must name it."""
        response = event.get("response") if type(event) is dict else None
        if type(response) is not dict:
            return
        if "model" in response and response["model"] != self.model:
            raise StreamAborted(_MODEL_MISMATCH)
        if event.get("type") == _EVENT_COMPLETED:
            hop.upstream_model = response.get("model")

    def _check_ordinary_call_budget(self, hop: "_OrdinaryHop") -> None:
        indices = (self._buffered_tool_added.keys() | self._buffered_tool_done.keys()
                   | self._buffered_arg_deltas.keys() | self._buffered_arg_done.keys()
                   | self._completed_tool_calls.keys())
        if len(indices) > hop.max_tool_calls:
            raise StreamAborted(hop.limit_code)

    def finalize_verified(self) -> tuple[bytes, ...]:
        """Verify the whole buffered response; return its frames without touching the vault."""
        hop = self._ordinary_state("open")
        try:
            if not self._completed_seen:
                raise StreamAborted("missing_completed")
            self._verify_buffered_tools()
            calls = self._verified_ordinary_calls(hop)
            expected = self._expected_items()
        except StreamAborted:
            self._abort_ordinary()
            raise
        except Exception:
            self._abort_ordinary()
            raise StreamAborted("ordinary_verification_failed") from None
        hop.calls, hop.expected, hop.state = calls, expected, "verified"
        frames = tuple(self._buffered_frames)
        self._buffered_frames.clear()
        self._buffered_bytes = 0
        return frames

    def _verified_ordinary_calls(self, hop: "_OrdinaryHop") -> tuple:
        if self._saw_refusal:
            raise StreamAborted("ordinary_refusal")
        # response.created already set a str ID; a completed response must carry the same one.
        if not _ORDINARY_RESPONSE_ID_RE.fullmatch(self.upstream_response_id):
            raise StreamAborted("invalid_response_id")
        if hop.upstream_model != self.model:
            raise StreamAborted(_MODEL_MISMATCH)
        if self.usage is None:
            raise StreamAborted("missing_usage")
        if self.usage[0] < 1 or self.usage[1] < 1:
            raise StreamAborted("nonpositive_usage")
        # The per-event budget check already counted every completed call.
        calls = [self._completed_tool_calls[idx] for idx in sorted(self._completed_tool_calls)]
        call_ids = [call["call_id"] for call in calls]
        if len(set(call_ids)) != len(call_ids):
            raise StreamAborted("duplicate_tool_call_id")
        if hop.forbidden_call_ids.intersection(call_ids):
            raise StreamAborted("tool_call_id_reused")
        for call in calls:
            if len(call["arguments"].encode("utf-8")) > hop.max_arguments_bytes:
                raise StreamAborted("tool_arguments_too_large")
            if len(_wire_json(call["arguments"])) > MAX_ORDINARY_TOOL_ARGUMENTS_WIRE_BYTES:
                raise StreamAborted("tool_arguments_wire_too_large")
        return tuple(EmittedToolCall(call["call_id"], call["name"], call["arguments"]) for call in calls)

    def _expected_items(self) -> tuple:
        upstream_of = {local: upstream for upstream, local in self._reasoning_ids.items()}
        return tuple(self._expected_item(item, upstream_of) for item in self._completed_output)

    def _expected_item(self, item: dict, upstream_of: dict) -> "ExpectedOutputItem":
        if item["type"] != "reasoning":
            return ExpectedOutputItem(item["type"], _canonical_item_digest(_normalized_item(item)), False)
        upstream_id = upstream_of[item["id"]]
        staged = self._staged_vault.get(upstream_id)
        if staged is None:
            # Not vaulted: the worker cannot replay it, so it may be omitted.
            digest = _canonical_item_digest({"type": "reasoning", "id": upstream_id, "summary": item["summary"],
                                             "encrypted_content_sha256": None})
            return ExpectedOutputItem("reasoning", digest, True)
        normalized = _normalized_item({"type": "reasoning", "id": upstream_id, "summary": item["summary"],
                                       "encrypted_content": staged[2]})
        return ExpectedOutputItem("reasoning", _canonical_item_digest(normalized), False)

    def commit_vault(self) -> None:
        """After settlement only: commit this hop's staged reasoning handles once."""
        hop = self._ordinary_state("verified")
        entries = [(local_id, upstream_id, handle, ciphertext)
                   for upstream_id, (local_id, handle, ciphertext) in self._staged_vault.items()]
        try:
            self.vault._commit_ordinary((hop.vault_base, hop.vault_revision), hop.allocated, entries, self.model)
        except StreamAborted:
            self._abort_ordinary()
            raise
        hop.state = _COMMITTED
        self._staged_vault.clear()

    def discard(self) -> None:
        """Drop an unsettled hop: no frame, call or handle from it can be used afterwards."""
        hop = self._ordinary
        if hop is None:
            raise StreamAborted("ordinary_mode_required")
        if hop.state == _COMMITTED:
            raise StreamAborted("ordinary_lifecycle")
        self._abort_ordinary()


class _OrdinaryHop:
    """Per-hop limits and lifecycle for an ordinary projector."""

    __slots__ = ("max_tool_calls", "limit_code", "max_arguments_bytes", "forbidden_call_ids",
                 "vault_base", "vault_revision", "allocated", "state", "calls", "expected", "upstream_model")

    def __init__(self, policy: "OrdinaryToolPolicy", transcript: "OrdinaryTranscriptState", vault: ReasoningVault):
        final_hop = transcript.hop_index >= policy.max_hops_per_turn
        self.max_tool_calls = 0 if final_hop else min(
            policy.max_tool_calls_per_hop, policy.max_tool_calls_per_turn - transcript.total_calls_in_turn)
        self.limit_code = _HOP_LIMIT if final_hop else _CALL_LIMIT
        self.max_arguments_bytes = policy.max_tool_arguments_bytes
        self.forbidden_call_ids = transcript.settled_call_ids | {call.call_id for call in transcript.pending_calls}
        self.vault_base = vault._counter
        self.vault_revision = vault._revision
        self.allocated = 0
        self.state = "open"
        self.calls: tuple = ()
        self.expected: tuple = ()
        self.upstream_model = None


def _check_ordinary_projector_inputs(parsed_request, local_response_id, vault, tool_policy, transcript) -> None:
    try:
        _need(type(parsed_request) is ParsedOrdinaryRequest and type(vault) is ReasoningVault
              and type(tool_policy) is OrdinaryToolPolicy and type(transcript) is OrdinaryTranscriptState
              and type(parsed_request.tool_projection) is FrozenToolProjection and _valid_id(local_response_id),
              "projector inputs")
        tool_policy.__post_init__()
        transcript.__post_init__()
        projection = parsed_request.tool_projection
        projection.__post_init__()
        _need((projection.generation_id, projection.model, projection.turn_id, projection.hop_index)
              == (transcript.generation_id, tool_policy.model, transcript.turn_id, transcript.hop_index)
              and transcript.model == tool_policy.model == parsed_request.model
              and projection.allowed_tools <= tool_policy.permitted_tools, "projector binding")
    except ValueError:
        raise StreamAborted("ordinary_binding_mismatch") from None


def format_models_response(models: tuple[str, ...]) -> bytes:
    payload = {
        "object": "list",
        "data": [{"id": slug, "object": "model", "owned_by": "openai"} for slug in models],
    }
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Cache-Control: no-store\r\n"
        b"Connection: close\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )


def format_error_response(status: int, code: str, message: str) -> bytes:
    reasons = {
        400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
        404: "Not Found", 429: "Too Many Requests", 502: "Bad Gateway", 503: "Service Unavailable",
    }
    reason = reasons.get(status, "Error")
    body = json.dumps(
        {"error": {"type": "broker_error", "code": code, "message": message}},
        separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return (
        f"HTTP/1.1 {status} {reason}\r\n".encode("ascii")
        + b"Content-Type: application/json\r\n"
        + b"Cache-Control: no-store\r\n"
        + b"Connection: close\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )


def sse_response_headers() -> bytes:
    return (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/event-stream\r\n"
        b"Cache-Control: no-store\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Connection: close\r\n\r\n"
    )
