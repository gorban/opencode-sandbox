"""Production Google ACP session adapter with sandbox tool support for the multi-provider launcher."""

from collections import Counter
from collections.abc import Callable
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import queue
import re
import secrets
import select
import socket
import ssl
import threading
import time

from oc_openai.connection import ConnectionError as OpenAIConnectionError
from oc_openai.connection_state import decode_json
from oc_openai.session_adapter import OpenAISessionAdapter, _SlotReleaseGate
from oc_openai.session_broker import SessionBroker, SessionPolicy, _SessionJob, _build_relay_args
from oc_openai.session_protocol import (
    MAX_INTERACTIVE_BODY,
    MAX_INTERACTIVE_HEADER,
    RequestRefused,
    encode_chunk,
    format_error_response,
    format_models_response,
    sse_frame,
    sse_response_headers,
)
from oc_orchestrator.runtime import host, scratch_parent
from oc_providers.catalog import expected_provider_display_name
from oc_providers.config import _account_home
from oc_providers.contracts import (
    InstancePreflight,
    OrdinaryHoldSummary,
    PersistedSelection,
    ProviderId,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ReadinessState,
    RelayMountPaths,
    SelectionState,
    SlotHandle,
    is_valid_instance_label,
    is_valid_model_slug,
)
from oc_providers.launch_limits import BudgetExceededError
from oc_providers.ordinary_holds import (
    OrdinaryHoldActiveError,
    OrdinaryHoldError,
    OrdinaryHoldLockBusyError,
    OrdinaryHoldRecord,
    OrdinaryHoldStore,
    PendingSendEntry,
    PendingWriteDirSyncError,
)

from .cold_catalog import CatalogModelSpec
from .live_acp_client import (
    AcpAuthExpiredError,
    AcpModelRejectedError,
    AcpToolFaultError,
    AcpTurnDriver,
    AcpUpstreamError,
    LiveAcpClient,
    LiveAcpError,
    LiveAcpTurnResult,
)
from .mcp_bridge import (
    McpBridgeFault,
    McpToolSpec,
    PendingMcpCall,
    VirtualMcpBridgeServer,
    canonicalize_mcp_args,
    strip_agy_injected_args,
)
from .metadata_destination import (
    InferenceForwardReceipt,
    MetadataDestinationError,
    MetadataRoute,
    exchange,
    exchange_inference_sse,
    extract_sse_decoded_strings,
)
from .metadata_ingress import (
    InferenceGateState,
    MetadataIngressError,
    TurnPermit,
    contains_secret_canary,
    read_inference_request,
    validate_inference_request_body,
)
from .native_artifacts import NativeArtifactError, _DIRECTORY, _rmtree_owned_fd, ensure_verified_build, pinned_build_digest
from .native_namespace import prepare_inference_namespace
from .native_peer import NativePeerError, admit_native_peer
from .native_service import _run_service, read_host_cgroup
from .registration import (
    AccountSessionBusy,
    Phase,
    RegistrationBusy,
    RegistrationJournal,
    RegistrationUnavailable,
    acquire_session_runtime_lock,
    google_account_session_lock,
    is_registration_revoked,
)


_MAX_NEWEST_MESSAGE_BYTES = 262_144
_FALLBACK_LABEL = "<label>"
_MAX_COMBINED_PROMPT_BYTES = 393_216
_MAX_INSTRUCTIONS_BYTES = 65_536
_MAX_TOOL_OUTPUT_BYTES = 262_144
_MAX_INPUT_ITEMS_TOOLS = 4_096
_MAX_SCAN_DEPTH = 32
_MAX_SCAN_NODES = 65_536
_MAX_TOOLS = 128
_MAX_TOOL_DESC_BYTES = 8_192
_MAX_SCHEMA_DEPTH = 16
_MAX_SCHEMA_NODES = 2_048
_MAX_SCHEMA_BYTES_PER_TOOL = 32_768
_MAX_SCHEMA_BYTES_TOTAL = 196_608
_MAX_TOOL_ROUNDS_PER_TURN = 200
_MAX_INTERNAL_ERROR_RETRIES_PER_STEP = 4
_SUSPENDED_TOOL_TIMEOUT_S = 600.0
_CANCEL_DRAIN_TIMEOUT_S = 2.0
_MCP_PORT_WAIT_S = 5.0
_MAX_CALLS_PER_BATCH = 16
_MAX_WAIT_QUEUE = 3
_TURN_QUEUE_WAIT_S = 60.0
_TURN_DEADLINE_S = 180.0
_DEFAULT_IDLE_REAP_S = 900.0
_MAX_CONSECUTIVE_TOOL_FAULTS = 3
_MAX_OUTPUT_TOKENS = 65_535
_SERVER_OVERHEAD_TOKENS = 16_384
_MCP_MAX_OUTPUT_BYTES = 262_144
_FIXED_INSTRUCTIONS = "You are answering a text-only turn in OpenCode; tools are disabled for this model."
_TOOLS_ENABLED_INSTRUCTIONS = (
    "You are answering a turn in OpenCode. "
    "Use only the provided OpenCode tools when you need to inspect or change the workspace."
)
_CURRENT_USER_PREFIX = "[OC_CURRENT_USER_MESSAGE]\n"
_SHORTENED_HEADER = "[Note: Some older prior tool outputs were shortened to fit the prompt size limit.]\n"
_HEADER_DELIM = b"\r\n\r\n"
_LOCAL_DIR = ".local"
_TOKEN_FILENAME = "acp_token.json"
_STAGING_LOCK = threading.Lock()
_REQUEST_ALLOWED_KEYS = frozenset({
    "model", "input", "instructions", "tools", "tool_choice", "parallel_tool_calls",
    "max_output_tokens", "reasoning", "text", "temperature", "top_p", "truncation",
    "include", "store", "stream", "prompt_cache_key",
})
_TOOL_DEF_ALLOWED_KEYS = frozenset({"type", "name", "description", "parameters", "strict"})
_RESERVED_TOOL_PREFIXES = ("antigravity_", "google_", "fs_", "terminal_", "oc_internal_", "mcp_oc_")
_RESERVED_TOOL_NAMES = frozenset({"list_resources", "read_resource", "call_mcp_tool"})
_RESOURCE_TOOL_NAMES = frozenset({"list_resources", "read_resource"})
_FORBIDDEN_SCHEMA_KEYS = frozenset({"$id", "$dynamicRef", "$recursiveRef", "$vocabulary"})
_FORBIDDEN_PROP_KEYS = frozenset({"toolAction", "toolSummary"})
_SESSION_BINDING_HEADERS = (
    b"x-opencode-session",
    b"x-opencode-session-id",
    b"x-session-id",
    b"x-session-affinity",
)
_CONNECT_RE = re.compile(rb"CONNECT ([a-z0-9.-]+):443 HTTP/1\.1\r\nHost: \1:443\r\n\r\n\Z")
_HTTP_HEADER_NAME_RE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_HTTP_HEADER_VALUE_RE = re.compile(rb"[\t \x21-\x7e]*\Z")
_SESSION_HEADER_VALUE_RE = re.compile(r"[\x20-\x7e]{0,256}\Z", re.ASCII)
_TOOL_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}\Z", re.ASCII)
_CALL_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z", re.ASCII)
_LIFELINE_PORT_RE = re.compile(rb"([1-9]\d{3,4})\n\Z")
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_SCRUB_PATH_RE = re.compile(r"/run/oc-(?:proof|native|transport)(?:/[^\s\"'`<>)}\]]*)?")
_ERR_INVALID_REQUEST = "invalid_request"
_ERR_INVALID_TOOLS = "invalid_tools"
_ERR_INVALID_TOOL_CHOICE = "invalid_tool_choice"
_ERR_INVALID_INPUT = "invalid_input"
_ERR_SLOT_CLOSED = "slot_closed"
_KEY_FUNCTION_CALL = "function_call"
_KEY_FUNCTION_CALL_OUTPUT = "function_call_output"
_KEY_MESSAGE = "message"
_KEY_COMPLETED = "completed"
_KEY_MCP_PREFIX = "mcp_oc_"


def _is_valid_account_hold_key(value: object) -> bool:
    return isinstance(value, str) and type(value) is str and _HEX64_RE.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class GoogleProfileSnapshot:
    """Verified local registration metadata needed to launch one Google slot."""

    label: str
    generation: str
    build_digest: str
    models: tuple[str, ...]
    profile_dir: Path
    account_hold_key: str | None = None
    model_specs: tuple[CatalogModelSpec, ...] = ()
    record_mtime_ns: int | None = None

    def spec_for_model(self, model: str) -> CatalogModelSpec:
        for spec in self.model_specs:
            if spec.id == model:
                return spec
        return CatalogModelSpec(id=model, tools=True, context_limit=65_536, output_limit=_MAX_OUTPUT_TOKENS)


@dataclass(frozen=True, slots=True)
class _TrailingToolOutput:
    """Validated trailing function_call_output submitted by OpenCode."""

    call_id: str
    output: str
    is_error: bool = False


@dataclass(frozen=True, slots=True)
class _ParsedGoogleRequest:
    route: str
    model: str | None = None
    newest_text: str = ""
    prior_items: tuple[dict, ...] = ()
    history_fingerprint: str = ""
    is_auxiliary: bool = False
    auxiliary_instructions: str = ""
    instructions_sha256: str = ""
    bounded_instructions: str = ""
    session_binding: tuple[str, ...] = ("", "", "", "", "")
    active_tools: tuple[McpToolSpec, ...] = ()
    tools_fingerprint: str = ""
    trailing_tool_output: _TrailingToolOutput | None = None

    @property
    def tools_active(self) -> bool:
        return bool(self.active_tools)


@dataclass
class _OpenTurn:
    """Live suspended Google ACP tool-calling turn bound to one OpenCode conversation."""

    runner: object
    session_id: str
    model: str
    session_binding: tuple[str, ...]
    instructions_sha256: str
    tools_fingerprint: str
    active_tools: tuple[McpToolSpec, ...]
    prior_items: tuple[dict, ...]
    turn_items_log: list[dict]
    driver: object
    pending_call: PendingMcpCall | None
    event_queue: queue.Queue
    rounds_used: int = 0
    internal_retries_used: int = 0
    observed_thought_signatures: set[str] = field(default_factory=set)
    observed_denied_or_unknown_calls: set[tuple[str, str | None]] = field(default_factory=set)
    step_permit: TurnPermit | None = None
    sse_receipt: InferenceForwardReceipt | None = None
    last_activity: float = 0.0
    history_shortened: bool = False
    item_seq: int = 0
    pending_fault: tuple[BaseException, bool] | None = None
    renew_fn: Callable[[], bool] | None = None


class _DefaultLaunchBudget:
    """Fallback per-slot in-memory budget matching L1 r4.1 RequestBudgetProtocol when none is passed."""

    def __init__(self, *, max_requests: int = 1000, max_usage: int = 150_000_000):
        self._lock = threading.Lock()
        self._max_requests = max_requests
        self._max_usage = max_usage
        self._used_requests = 0
        self._used_tokens = 0
        self._missing_streak = 0
        self._held_reason: str | None = None

    def _check_locked(self, worst_case_units: int, attempts: int) -> None:
        if self._held_reason is not None:
            raise _LocalBudgetError(self._held_reason, f"Google instance held ({self._held_reason}).")
        if self._used_requests + attempts > self._max_requests:
            raise _LocalBudgetError("instance_request_limit_reached", "Per-launch request limit reached for this Google instance.")
        if self._used_tokens + worst_case_units > self._max_usage:
            raise _LocalBudgetError("instance_usage_limit_reached", "Per-launch usage limit reached for this Google instance.")

    @contextmanager
    def attempt(self, *, worst_case_units: int, attempts: int = 1):
        with self._lock:
            self._check_locked(worst_case_units, attempts)
        state = {"claimed": False, "claim": None}
        yield state

    def check_claimable(self, *, worst_case_units: int, attempts: int = 1) -> None:
        with self._lock:
            self._check_locked(worst_case_units, attempts)

    @property
    def consecutive_missing_usage(self) -> int:
        with self._lock:
            return self._missing_streak

    def latch_hold(self, reason: str, *, account_key: str | None = None) -> None:
        del account_key
        with self._lock:
            if self._held_reason is None:
                self._held_reason = reason

    def claim_before_write(
        self,
        state: dict,
        *,
        worst_case_input: int,
        worst_case_output: int,
        attempts: int = 1,
        claim_id: str | None = None,
    ):
        wc_total = attempts * (worst_case_input + worst_case_output)
        resolved_id = claim_id if claim_id is not None else secrets.token_hex(16)
        with self._lock:
            self._check_locked(wc_total, attempts)
            self._used_requests += attempts
            self._used_tokens += wc_total
        claim = _LocalClaim(worst_case_input, worst_case_output, wc_total, resolved_id)
        if isinstance(state, dict):
            state["claimed"] = True
            state["claim"] = claim
            state["attempts"] = attempts
        return claim

    def abort_unwritten_claim(self, state: dict, claim) -> None:
        attempts = int(state.get("attempts", 1)) if isinstance(state, dict) else 1
        with self._lock:
            self._used_requests = max(0, self._used_requests - attempts)
            self._used_tokens = max(0, self._used_tokens - claim.worst_case_units)
        if isinstance(state, dict):
            state["claimed"] = False
            state["claim"] = None

    def record_completed_usage(self, claim, *, actual_usage, upstream_completed: bool) -> str:
        with self._lock:
            if actual_usage is not None:
                in_tok, out_tok = actual_usage
                self._missing_streak = 0
                if in_tok > claim.worst_case_input or out_tok > claim.worst_case_output or (in_tok + out_tok) > claim.worst_case_units:
                    self._used_tokens += max(0, (in_tok + out_tok) - claim.worst_case_units)
                    self._held_reason = "overage_hold"
                    return "overage_hold"
                self._used_tokens -= claim.worst_case_units - (in_tok + out_tok)
                return "ok"
            if upstream_completed:
                self._missing_streak += 1
                if self._missing_streak >= 3:
                    self._held_reason = "telemetry_missing_hold"
                    return "telemetry_missing_hold"
                return "telemetry_missing_warn"
            return "uncertain_charged"


class _LocalBudgetError(RuntimeError):
    def __init__(self, code: str, message: str, *, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


@dataclass(frozen=True, slots=True)
class _LocalClaim:
    worst_case_input: int
    worst_case_output: int
    worst_case_units: int
    claim_id: str = ""


_SLASH_COMMAND_TOKEN_RE = re.compile(r"^/[A-Za-z][A-Za-z0-9_:-]*\Z", re.ASCII)


def _strip_slash_prefixes(text: str) -> str:
    cur = text
    while True:
        nxt = cur.lstrip().lstrip("\ufeff")
        if nxt == cur:
            return cur
        cur = nxt


def _is_blocked_slash_command(text: str) -> bool:
    stripped = _strip_slash_prefixes(text)
    if not stripped.startswith("/"):
        return False
    first_token = stripped.split(None, 1)[0]
    return _SLASH_COMMAND_TOKEN_RE.fullmatch(first_token) is not None


def _sanitize_control_chars(text: str) -> str:
    return "".join(ch if (ord(ch) >= 32 or ch in "\n\t") else "?" for ch in text)


def _extract_content_text(content: object) -> str:
    if type(content) is str:
        return content
    if not isinstance(content, list) or type(content) is not list:
        raise RequestRefused(400, "invalid_request", "Invalid message content.")
    parts: list[str] = []
    for part in content:
        if type(part) is not dict:
            raise RequestRefused(400, "invalid_request", "Invalid content part.")
        kind = part.get("type")
        if kind in ("input_text", "output_text") and type(part.get("text")) is str:
            parts.append(part["text"])
        elif kind == "refusal" and type(part.get("refusal")) is str:
            parts.append(part["refusal"])
        else:
            raise RequestRefused(400, "unsupported_content", "Only text content is supported on Google text turns.")
    return "".join(parts)


_TITLE_MARKERS = (
    "you are a title generator",
    "you name conversations",
    "generate a brief title",
    "generate a short title",
)
_COMPACT_MARKERS = (
    "helpful ai assistant tasked with summarizing conversations",
    "summarize the conversation",
    "compact the conversation",
)


def _is_auxiliary_turn(raw_obj: dict, instructions: str, items: list) -> bool:
    if raw_obj.get("tools"):
        return False
    low = instructions.lower()
    if len(items) == 1 and any(marker in low for marker in _TITLE_MARKERS):
        return True
    return any(marker in low for marker in _COMPACT_MARKERS)


def _parse_header_map(lines: list[bytes]) -> dict[bytes, bytes]:
    headers: dict[bytes, bytes] = {}
    for line in lines:
        name, colon, value = line.partition(b":")
        if not colon or not _HTTP_HEADER_NAME_RE.fullmatch(name) or not _HTTP_HEADER_VALUE_RE.fullmatch(value):
            raise RequestRefused(400, _ERR_INVALID_REQUEST, "Invalid HTTP header.")
        key = name.lower()
        if key in headers:
            raise RequestRefused(400, _ERR_INVALID_REQUEST, "Invalid HTTP header.")
        headers[key] = value.strip(b" \t")
    return headers


def _extract_session_headers(headers: dict[bytes, bytes]) -> tuple[str, ...]:
    vals: list[str] = []
    for key in _SESSION_BINDING_HEADERS:
        raw = headers.get(key)
        if raw is None:
            vals.append("")
            continue
        text = raw.decode("ascii")
        if _SESSION_HEADER_VALUE_RE.fullmatch(text) is None:
            raise RequestRefused(400, _ERR_INVALID_REQUEST, "Invalid session binding header.")
        vals.append(text)
    return tuple(vals)


def _parse_http_head_with_headers(
    raw: bytes, expected_token: str, expected_port: int,
) -> tuple[str, bytes, tuple[str, ...]]:
    head, sep, body = raw.partition(_HEADER_DELIM)
    if not sep or len(head) > MAX_INTERACTIVE_HEADER:
        raise RequestRefused(400, _ERR_INVALID_REQUEST, "Malformed HTTP request.")
    req_line, *lines = head.split(b"\r\n")
    parts = req_line.split(b" ")
    if len(parts) != 3 or parts[2] != b"HTTP/1.1":
        raise RequestRefused(400, _ERR_INVALID_REQUEST, "Unsupported HTTP version.")
    method, target = parts[0], parts[1]
    headers = _parse_header_map(lines)
    expected_host = f"127.0.0.1:{expected_port}".encode("ascii")
    if headers.get(b"host") != expected_host:
        raise RequestRefused(400, "invalid_host", "Unexpected Host header.")
    auth = headers.get(b"authorization", b"")
    if (
        not expected_token
        or not expected_token.isascii()
        or not auth.startswith(b"Bearer ")
        or not hmac.compare_digest(auth[7:], expected_token.encode("ascii"))
    ):
        raise RequestRefused(401, "unauthorized", "Invalid worker token.")
    if method == b"GET" and target == b"/v1/models":
        return "models", b"", ("", "", "", "")
    if method != b"POST" or target != b"/v1/responses":
        raise RequestRefused(404, "not_found", "Unsupported route.")
    if len(body) > MAX_INTERACTIVE_BODY:
        raise RequestRefused(400, "message_too_large", "Request body exceeds 8 MiB limit.")
    return "responses", body, _extract_session_headers(headers)


def _parse_http_head(raw: bytes, expected_token: str, expected_port: int) -> tuple[str, bytes]:
    route, body, _hdrs = _parse_http_head_with_headers(raw, expected_token, expected_port)
    return route, body


def _sanitize_json_dict(
    cur: dict, depth: int, stack: list[tuple[object, int, object, object]],
) -> dict:
    clean: dict[str, object] = {}
    for k, v in cur.items():
        if not isinstance(k, str) or type(k) is not str or _SURROGATE_RE.search(k) is not None:
            raise RequestRefused(400, "invalid_json", "Invalid JSON object key.")
        clean[k] = v
        stack.append((v, depth + 1, clean, k))
    return clean


def _sanitize_json_value(
    cur: object, depth: int, stack: list[tuple[object, int, object, object]],
) -> object:
    if isinstance(cur, str) and type(cur) is str:
        return _SURROGATE_RE.sub("\ufffd", cur)
    if isinstance(cur, dict) and type(cur) is dict:
        return _sanitize_json_dict(cur, depth, stack)
    if isinstance(cur, list) and type(cur) is list:
        clean_list = list(cur)
        for idx, elem in enumerate(clean_list):
            stack.append((elem, depth + 1, clean_list, idx))
        return clean_list
    return cur


def _sanitize_responses_json(value: object) -> object:
    """Iteratively enforce depth/node DoS caps, refuse lone-surrogate keys, replace value surrogates."""
    box: list[object] = [value]
    stack: list[tuple[object, int, object, object]] = [(value, 0, box, 0)]
    nodes = 0
    while stack:
        cur, depth, parent, slot = stack.pop()
        nodes += 1
        if depth > _MAX_SCAN_DEPTH or nodes > _MAX_SCAN_NODES:
            raise RequestRefused(400, _ERR_INVALID_REQUEST, "Request JSON exceeded depth or node limit.")
        parent[slot] = _sanitize_json_value(cur, depth, stack)  # type: ignore[index]
    return box[0]


def _validate_schema_dict(cur: dict, depth: int, stack: list[tuple[object, int]]) -> None:
    if _FORBIDDEN_SCHEMA_KEYS & cur.keys():
        raise RequestRefused(400, _ERR_INVALID_TOOLS, "Tool schema contains a forbidden JSON Schema directive.")
    props = cur.get("properties")
    if isinstance(props, dict) and type(props) is dict and (_FORBIDDEN_PROP_KEYS & props.keys()):
        raise RequestRefused(400, _ERR_INVALID_TOOLS, "Tool schema uses a reserved property name.")
    if "$ref" in cur:
        ref_val = cur["$ref"]
        if not isinstance(ref_val, str) or type(ref_val) is not str or not ref_val.startswith("#/"):
            raise RequestRefused(400, _ERR_INVALID_TOOLS, "External $ref is not allowed in tool schemas.")
    for val in cur.values():
        stack.append((val, depth + 1))


def _validate_tool_schema(schema: object) -> tuple[dict[str, object], int]:
    if not isinstance(schema, dict) or type(schema) is not dict:
        raise RequestRefused(400, _ERR_INVALID_TOOLS, "Tool parameters schema must be a JSON object.")
    stack: list[tuple[object, int]] = [(schema, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if depth > _MAX_SCHEMA_DEPTH or nodes > _MAX_SCHEMA_NODES:
            raise RequestRefused(400, _ERR_INVALID_TOOLS, "Tool schema exceeded depth or node limit.")
        if isinstance(cur, dict) and type(cur) is dict:
            _validate_schema_dict(cur, depth, stack)
        elif isinstance(cur, list) and type(cur) is list:
            stack.extend((item, depth + 1) for item in cur)
    encoded_len = len(json.dumps(schema, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8"))
    if encoded_len > _MAX_SCHEMA_BYTES_PER_TOOL:
        raise RequestRefused(400, _ERR_INVALID_TOOLS, "Tool schema exceeds 32 KiB limit.")
    return schema, encoded_len


def _validate_tool_name(name: object, seen: set[str]) -> str:
    if not isinstance(name, str) or type(name) is not str or _TOOL_NAME_RE.fullmatch(name) is None:
        raise RequestRefused(400, "invalid_tool_name", "Invalid tool name.")
    low = name.lower()
    if low in _RESERVED_TOOL_NAMES or low.startswith(_RESERVED_TOOL_PREFIXES) or name in seen:
        raise RequestRefused(400, "invalid_tool_name", "Reserved or duplicate tool name.")
    seen.add(name)
    return name


def _validate_one_tool_spec(raw: object, seen: set[str]) -> tuple[McpToolSpec, int]:
    if (
        not isinstance(raw, dict)
        or type(raw) is not dict
        or not {"type", "name"} <= raw.keys() <= _TOOL_DEF_ALLOWED_KEYS
        or raw.get("type") != "function"
    ):
        raise RequestRefused(400, _ERR_INVALID_TOOLS, "Invalid tool definition.")
    name = _validate_tool_name(raw["name"], seen)
    desc = raw.get("description", "")
    if not isinstance(desc, str) or type(desc) is not str or len(desc.encode("utf-8")) > _MAX_TOOL_DESC_BYTES:
        raise RequestRefused(400, _ERR_INVALID_TOOLS, "Invalid tool description.")
    if "strict" in raw and type(raw["strict"]) is not bool:
        raise RequestRefused(400, _ERR_INVALID_TOOLS, "Invalid tool strict flag.")
    params = raw.get("parameters")
    schema, schema_len = (
        ({"type": "object", "properties": {}}, 32) if params is None else _validate_tool_schema(params)
    )
    return McpToolSpec(name=name, description=_sanitize_control_chars(desc), input_schema=schema), schema_len


def _select_active_tools(
    declared: tuple[McpToolSpec, ...], choice: object,
) -> tuple[tuple[McpToolSpec, ...], object]:
    if choice is None or choice == "auto":
        return declared, "auto"
    if choice == "none":
        return (), "none"
    if choice == "required":
        if not declared:
            raise RequestRefused(400, _ERR_INVALID_TOOL_CHOICE, "tool_choice='required' requires declared tools.")
        return declared, "required"
    if (
        isinstance(choice, dict)
        and type(choice) is dict
        and choice.keys() == {"type", "name"}
        and choice.get("type") == "function"
        and isinstance(choice.get("name"), str)
        and type(choice.get("name")) is str
    ):
        picked = tuple(t for t in declared if t.name == choice["name"])
        if picked:
            return picked, {"type": "function", "name": choice["name"]}
    raise RequestRefused(400, _ERR_INVALID_TOOL_CHOICE, "Unsupported tool_choice.")


def _validate_tools_and_choice(
    obj: dict, *, allow_tools: bool,
) -> tuple[tuple[McpToolSpec, ...], str]:
    raw_tools = obj.get("tools")
    if raw_tools is None:
        declared: tuple[McpToolSpec, ...] = ()
    else:
        if not isinstance(raw_tools, list) or type(raw_tools) is not list or len(raw_tools) > _MAX_TOOLS:
            raise RequestRefused(400, _ERR_INVALID_TOOLS, "Invalid tools list.")
        if raw_tools and not allow_tools:
            raise RequestRefused(400, "tools_disabled_on_slot", "Tools are disabled on this Google slot.")
        seen: set[str] = set()
        specs: list[McpToolSpec] = []
        total_schema_bytes = 0
        for item in raw_tools:
            spec, slen = _validate_one_tool_spec(item, seen)
            total_schema_bytes += slen
            if total_schema_bytes > _MAX_SCHEMA_BYTES_TOTAL:
                raise RequestRefused(400, _ERR_INVALID_TOOLS, "Total tool schema size exceeds 192 KiB limit.")
            specs.append(spec)
        declared = tuple(specs)
    active, norm_choice = _select_active_tools(declared, obj.get("tool_choice"))
    fp_payload = {
        "choice": norm_choice,
        "tools": [
            {"name": t.name, "description": t.description, "parameters": t.input_schema}
            for t in active
        ],
    }
    tools_fp = hashlib.sha256(
        json.dumps(fp_payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return active, tools_fp


def _items_fingerprint(items: list[dict] | tuple[dict, ...]) -> str:
    return hashlib.sha256(
        json.dumps(list(items), separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _bound_opencode_instructions(raw_instructions: str) -> str:
    if not raw_instructions:
        return ""
    sanitized = _sanitize_control_chars(raw_instructions)
    encoded = sanitized.encode("utf-8")
    if len(encoded) <= _MAX_INSTRUCTIONS_BYTES:
        return sanitized
    suffix = f"\n[OC_INSTRUCTIONS_SHORTENED original_bytes={len(encoded)}]"
    budget = max(0, _MAX_INSTRUCTIONS_BYTES - len(suffix.encode("utf-8")))
    return encoded[:budget].decode("utf-8", errors="ignore") + suffix


def _parse_trailing_tool_output(newest_raw: dict, prior: list[dict]) -> _TrailingToolOutput:
    call_id = newest_raw.get("call_id")
    if not isinstance(call_id, str) or type(call_id) is not str or _CALL_ID_RE.fullmatch(call_id) is None:
        raise RequestRefused(400, _ERR_INVALID_INPUT, "Invalid function_call_output call_id.")
    out_raw = newest_raw.get("output", "")
    text = out_raw if isinstance(out_raw, str) and type(out_raw) is str else _extract_content_text(out_raw)
    if len(text.encode("utf-8")) > _MAX_TOOL_OUTPUT_BYTES:
        raise RequestRefused(400, "tool_output_too_large", "Tool output exceeds the 256 KiB limit.")
    if not any(item["kind"] == _KEY_FUNCTION_CALL and item["call_id"] == call_id for item in prior):
        raise RequestRefused(400, _ERR_INVALID_INPUT, "Trailing function_call_output has no matching prior function_call.")
    status = newest_raw.get("status")
    is_err = (status not in (None, _KEY_COMPLETED)) or (newest_raw.get("is_error") is True)
    return _TrailingToolOutput(call_id=call_id, output=text, is_error=is_err)


def _normalize_prior_item(raw: object) -> dict | None:
    if not isinstance(raw, dict) or type(raw) is not dict:
        raise RequestRefused(400, _ERR_INVALID_REQUEST, "Invalid input item.")
    kind = raw.get("type", _KEY_MESSAGE)
    if kind == "reasoning":
        return None
    if kind == _KEY_MESSAGE:
        role = raw.get("role")
        if role not in ("user", "assistant", "developer", "system"):
            raise RequestRefused(400, _ERR_INVALID_REQUEST, "Invalid message role.")
        return {"kind": _KEY_MESSAGE, "role": role, "text": _extract_content_text(raw.get("content"))}
    if kind == _KEY_FUNCTION_CALL:
        return {
            "kind": _KEY_FUNCTION_CALL,
            "call_id": str(raw.get("call_id", "")),
            "name": str(raw.get("name", "")),
            "arguments": _sanitize_control_chars(str(raw.get("arguments", ""))),
        }
    if kind == _KEY_FUNCTION_CALL_OUTPUT:
        out = raw.get("output", "")
        text = out if isinstance(out, str) and type(out) is str else _extract_content_text(out)
        return {
            "kind": _KEY_FUNCTION_CALL_OUTPUT,
            "call_id": str(raw.get("call_id", "")),
            "output": _sanitize_control_chars(text),
        }
    raise RequestRefused(400, "unsupported_input_item", "Unsupported input item type.")


def _validate_instructions_and_cache_key(obj: dict) -> tuple[str, str]:
    raw_ins = obj.get("instructions")
    if raw_ins is None:
        instructions = ""
    elif isinstance(raw_ins, str) and type(raw_ins) is str:
        instructions = raw_ins
    else:
        raise RequestRefused(400, _ERR_INVALID_REQUEST, "Invalid instructions field.")
    raw_pck = obj.get("prompt_cache_key")
    if raw_pck is None:
        pck = ""
    elif isinstance(raw_pck, str) and type(raw_pck) is str and _SESSION_HEADER_VALUE_RE.fullmatch(raw_pck) is not None:
        pck = raw_pck
    else:
        raise RequestRefused(400, _ERR_INVALID_REQUEST, "Invalid prompt_cache_key.")
    return instructions, pck


def _parse_newest_input_item(newest_raw: object, prior: list[dict]) -> tuple[str, _TrailingToolOutput | None]:
    if not isinstance(newest_raw, dict) or type(newest_raw) is not dict:
        raise RequestRefused(400, _ERR_INVALID_INPUT, "Latest input item must be a message or tool output.")
    newest_kind = newest_raw.get("type", _KEY_MESSAGE)
    if newest_kind == _KEY_MESSAGE:
        newest_text = _extract_content_text(newest_raw.get("content"))
        if _is_blocked_slash_command(newest_text):
            raise RequestRefused(
                400,
                "slash_command_blocked",
                "Slash commands are blocked on Google turns so native ACP commands cannot run.",
            )
        if len(newest_text.encode("utf-8")) > _MAX_NEWEST_MESSAGE_BYTES:
            raise RequestRefused(400, "message_too_large", "Latest message exceeds the 256 KiB Google limit.")
        return newest_text, None
    if newest_kind == _KEY_FUNCTION_CALL_OUTPUT:
        return "", _parse_trailing_tool_output(newest_raw, prior)
    raise RequestRefused(400, _ERR_INVALID_INPUT, "Latest input item must be a message or tool output.")


def _refuse_tools_for_text_only_model(obj: dict, model: str) -> None:
    """Refuse tool declarations, tool_choice, previous_response_id, or tool items on text-only models."""
    msg = f"Model '{model}' does not support tool calling or tool continuation on this Google slot."
    if obj.get("previous_response_id") is not None:
        raise RequestRefused(400, "tools_unsupported_for_model", msg)
    raw_tools = obj.get("tools")
    if isinstance(raw_tools, list) and type(raw_tools) is list and raw_tools:
        raise RequestRefused(400, "tools_unsupported_for_model", msg)
    raw_choice = obj.get("tool_choice")
    if raw_choice is not None and raw_choice != "none":
        raise RequestRefused(400, "tools_unsupported_for_model", msg)
    items = obj.get("input")
    if isinstance(items, list) and type(items) is list:
        for item in items:
            if (
                isinstance(item, dict)
                and type(item) is dict
                and item.get("type") in (_KEY_FUNCTION_CALL, _KEY_FUNCTION_CALL_OUTPUT)
            ):
                raise RequestRefused(400, "tools_unsupported_for_model", msg)


def _check_extra_request_keys(
    obj: dict,
    *,
    allowed_models: frozenset[str],
    allow_tools: bool,
    model_tools_supported: Callable[[str], bool] | None,
) -> None:
    extra_keys = obj.keys() - _REQUEST_ALLOWED_KEYS
    if not extra_keys:
        return
    if extra_keys == {"previous_response_id"} and allow_tools and model_tools_supported is not None:
        cand_model = obj.get("model")
        if (
            isinstance(cand_model, str)
            and type(cand_model) is str
            and cand_model in allowed_models
            and not model_tools_supported(cand_model)
        ):
            _refuse_tools_for_text_only_model(obj, cand_model)
    raise RequestRefused(400, _ERR_INVALID_REQUEST, "Unexpected request fields.")


def _resolve_request_model(
    obj: dict,
    *,
    allowed_models: frozenset[str],
    allow_tools: bool,
    model_tools_supported: Callable[[str], bool] | None,
) -> tuple[str, bool]:
    model = obj.get("model")
    if not isinstance(model, str) or type(model) is not str or model not in allowed_models:
        raise RequestRefused(400, "unknown_model", "Requested model is not available on this Google slot.")
    model_allows_tools = True if model_tools_supported is None else bool(model_tools_supported(model))
    if allow_tools and not model_allows_tools:
        _refuse_tools_for_text_only_model(obj, model)
    return model, model_allows_tools


def parse_google_responses_request(
    raw: bytes,
    *,
    expected_token: str,
    allowed_models: frozenset[str],
    expected_port: int,
    allow_tools: bool = True,
    model_tools_supported: Callable[[str], bool] | None = None,
) -> _ParsedGoogleRequest:
    """Validate an OpenCode Responses request for Google text or sandbox-tool turns."""
    route, body, header_binding = _parse_http_head_with_headers(raw, expected_token, expected_port)
    if route == "models":
        return _ParsedGoogleRequest(route="models")
    try:
        decoded = decode_json(body.decode("utf-8"))
    except (ValueError, RecursionError):
        raise RequestRefused(400, "invalid_json", "Invalid JSON request body.") from None
    obj = _sanitize_responses_json(decoded)
    if not isinstance(obj, dict) or type(obj) is not dict:
        raise RequestRefused(400, _ERR_INVALID_REQUEST, "Unexpected request fields.")
    _check_extra_request_keys(
        obj,
        allowed_models=allowed_models,
        allow_tools=allow_tools,
        model_tools_supported=model_tools_supported,
    )
    model, model_allows_tools = _resolve_request_model(
        obj,
        allowed_models=allowed_models,
        allow_tools=allow_tools,
        model_tools_supported=model_tools_supported,
    )
    raw_instructions, cache_key = _validate_instructions_and_cache_key(obj)
    active_tools, tools_fp = _validate_tools_and_choice(obj, allow_tools=allow_tools and model_allows_tools)
    items = obj.get("input")
    if not isinstance(items, list) or type(items) is not list or not 1 <= len(items) <= _MAX_INPUT_ITEMS_TOOLS:
        raise RequestRefused(400, _ERR_INVALID_INPUT, "Request input must contain 1..4096 items.")
    prior = [norm for item in items[:-1] if (norm := _normalize_prior_item(item)) is not None]
    newest_text, trailing_out = _parse_newest_input_item(items[-1], prior)
    is_aux = _is_auxiliary_turn(obj, raw_instructions, items) and trailing_out is None
    ins_sha = hashlib.sha256(raw_instructions.encode("utf-8")).hexdigest()
    bounded_ins = _bound_opencode_instructions(raw_instructions) if (active_tools and not is_aux) else ""
    return _ParsedGoogleRequest(
        route="responses",
        model=model,
        newest_text=newest_text,
        prior_items=tuple(prior),
        history_fingerprint=_items_fingerprint(prior),
        is_auxiliary=is_aux,
        auxiliary_instructions=raw_instructions[:2048] if is_aux else "",
        instructions_sha256=ins_sha,
        bounded_instructions=bounded_ins,
        session_binding=(*header_binding, cache_key),
        active_tools=active_tools,
        tools_fingerprint=tools_fp,
        trailing_tool_output=trailing_out,
    )


def _format_prior_entry(entry: dict) -> str:
    kind = entry["kind"]
    if kind == _KEY_MESSAGE:
        role_map = {"user": "User", "assistant": "Assistant", "developer": "Context", "system": "Context"}
        return f"[{role_map[entry['role']]}]: {entry['text']}"
    if kind == _KEY_FUNCTION_CALL:
        return f"[Prior tool call ({entry['name']}, id={entry['call_id']})]: {entry['arguments']}"
    return f"[Prior tool result (id={entry['call_id']})]: {entry['output']}"


def _render_full_prompt(
    prior: list[dict],
    newest_text: str,
    *,
    header_note: str,
    instructions: str,
    sandbox_instructions: str = "",
    current_label: str = "[Current message]\n",
) -> str:
    parts: list[str] = [_CURRENT_USER_PREFIX, instructions, "\n"]
    if sandbox_instructions:
        parts.extend((
            "[Sandbox instructions from OpenCode]\n",
            sandbox_instructions,
            "\n[/Sandbox instructions from OpenCode]\n",
        ))
    if header_note:
        parts.append(header_note)
    if prior:
        parts.append("[Prior conversation]\n")
        for entry in prior:
            parts.append(_format_prior_entry(entry))
            parts.append("\n")
    parts.append(current_label)
    parts.append(newest_text)
    return "".join(parts)


def _shorten_field(items: list[dict], kind: str, field_name: str, overflow: int) -> tuple[int, int]:
    candidates = [
        (len(item[field_name].encode("utf-8")), idx)
        for idx, item in enumerate(items)
        if item["kind"] == kind
    ]
    candidates.sort(key=lambda pair: (-pair[0], pair[1]))
    count = 0
    for size, idx in candidates:
        if overflow <= 0:
            break
        marker = f"[OC_PRIOR_TOOL_OUTPUT_SHORTENED original_bytes={size}]"
        if size <= len(marker):
            continue
        items[idx] = {**items[idx], field_name: marker}
        overflow -= size - len(marker)
        count += 1
    return overflow, count


def _drop_oldest_prior_items(
    prior: list[dict], overflow: int, *, preserve_tail: int,
) -> tuple[list[dict], int]:
    dropped = 0
    while overflow > 0 and len(prior) > preserve_tail:
        removed = prior.pop(0)
        dropped += 1
        overflow -= len(_format_prior_entry(removed).encode("utf-8")) + 1
    return prior, dropped


def _build_prompt_with_meta(parsed: _ParsedGoogleRequest, *, reuse_session: bool) -> tuple[str, bool]:
    """Build either a fast-path prompt or a deterministically shortened 384 KiB prompt."""
    if reuse_session and not parsed.is_auxiliary and parsed.trailing_tool_output is None:
        return _CURRENT_USER_PREFIX + parsed.newest_text, False
    if parsed.is_auxiliary:
        instructions = parsed.auxiliary_instructions
        sandbox_ins = ""
    elif parsed.tools_active:
        instructions = _TOOLS_ENABLED_INSTRUCTIONS
        sandbox_ins = parsed.bounded_instructions
    else:
        instructions = _FIXED_INSTRUCTIONS
        sandbox_ins = ""
    prior = [dict(item) for item in parsed.prior_items]
    preserve_tail = 0
    current_label = "[Current message]\n"
    newest_text = parsed.newest_text
    if parsed.trailing_tool_output is not None:
        prior.append({
            "kind": _KEY_FUNCTION_CALL_OUTPUT,
            "call_id": parsed.trailing_tool_output.call_id,
            "output": _sanitize_control_chars(parsed.trailing_tool_output.output),
        })
        preserve_tail = 1
        current_label = "[Current step]\n"
        newest_text = "Continue using the tool result above."
    prompt = _render_full_prompt(
        prior, newest_text, header_note="", instructions=instructions,
        sandbox_instructions=sandbox_ins, current_label=current_label,
    )
    overflow = len(prompt.encode("utf-8")) - _MAX_COMBINED_PROMPT_BYTES
    if overflow <= 0:
        return prompt, False
    head_reserve = 140
    overflow += head_reserve
    protected = prior[-preserve_tail:] if preserve_tail else []
    mutable = prior[:-preserve_tail] if preserve_tail else prior
    overflow, short_out = _shorten_field(mutable, _KEY_FUNCTION_CALL_OUTPUT, "output", overflow)
    short_call = 0
    if overflow > 0:
        overflow, short_call = _shorten_field(mutable, _KEY_FUNCTION_CALL, "arguments", overflow)
    dropped = 0
    if overflow > 0:
        mutable, dropped = _drop_oldest_prior_items(mutable, overflow, preserve_tail=0)
    combined = mutable + protected
    short_tools = short_out + short_call
    note = (
        f"[Note: Earlier conversation history ({dropped} items / {short_tools} tool outputs) "
        "was shortened to fit the 384 KiB prompt limit.]\n"
    ) if (dropped or short_tools) else ""
    prompt = _render_full_prompt(
        combined, newest_text, header_note=note, instructions=instructions,
        sandbox_instructions=sandbox_ins, current_label=current_label,
    )
    if len(prompt.encode("utf-8")) > _MAX_COMBINED_PROMPT_BYTES:
        raise RequestRefused(400, "message_too_large", "Conversation history exceeds the 384 KiB Google prompt limit.")
    return prompt, bool(note)


def build_prompt_for_turn(parsed: _ParsedGoogleRequest, *, reuse_session: bool) -> str:
    """Build either a fast-path prompt or a bounded 384 KiB full-history prompt."""
    prompt, _shortened = _build_prompt_with_meta(parsed, reuse_session=reuse_session)
    return prompt


_PEER_CLOSED_MASK = select.POLLRDHUP | select.POLLHUP | select.POLLERR | select.POLLNVAL


def _peer_is_alive(peer: socket.socket) -> bool:
    try:
        fd = peer.fileno()
    except OSError:
        return False
    if fd < 0:
        return False
    poll = select.poll()
    poll.register(fd, _PEER_CLOSED_MASK)
    events = poll.poll(0)
    if not events:
        return True
    return not bool(events[0][1] & _PEER_CLOSED_MASK)


def _scrub_sandbox_text(text: str, *, mcp_port: int | None = None) -> str:
    """Scrub internal runtime paths and loopback MCP port from assistant text."""
    cleaned = _SCRUB_PATH_RE.sub("[redacted-runtime-path]", text)
    if mcp_port is not None:
        cleaned = cleaned.replace(f"127.0.0.1:{mcp_port}", "[redacted-loopback]")
    return cleaned.replace(str(_account_home()), "~")


def _usage_dict_from_receipt(receipt) -> dict[str, int]:
    in_tok = (receipt.prompt_tokens or 0) if receipt is not None else 0
    out_tok = (receipt.output_tokens or 0) if receipt is not None else 0
    return {"input_tokens": in_tok, "output_tokens": out_tok, "total_tokens": in_tok + out_tok}


_SSE_CREATED = "response.created"
_SSE_ITEM_ADDED = "response.output_item.added"
_SSE_PART_ADDED = "response.content_part.added"
_SSE_TEXT_DELTA = "response.output_text.delta"
_SSE_TEXT_DONE = "response.output_text.done"
_SSE_PART_DONE = "response.content_part.done"
_SSE_ITEM_DONE = "response.output_item.done"
_SSE_COMPLETED = "response.completed"


def _message_sse_events(item_id: str, text: str, output_index: int) -> tuple[list[tuple[str, dict]], dict]:
    item = {"id": item_id, "type": _KEY_MESSAGE, "role": "assistant", "status": "in_progress", "content": []}
    part = {"type": "output_text", "text": text}
    pos = {"item_id": item_id, "output_index": output_index, "content_index": 0}
    done = {**item, "status": _KEY_COMPLETED, "content": [part]}
    events = [
        (_SSE_ITEM_ADDED, {"type": _SSE_ITEM_ADDED, "output_index": output_index, "item": item}),
        (_SSE_PART_ADDED, {"type": _SSE_PART_ADDED, **pos, "part": {**part, "text": ""}}),
        (_SSE_TEXT_DELTA, {"type": _SSE_TEXT_DELTA, **pos, "delta": text}),
        (_SSE_TEXT_DONE, {"type": _SSE_TEXT_DONE, **pos, "text": text}),
        (_SSE_PART_DONE, {"type": _SSE_PART_DONE, **pos, "part": part}),
        (_SSE_ITEM_DONE, {"type": _SSE_ITEM_DONE, "output_index": output_index, "item": done}),
    ]
    return events, done


def _format_sse_reply(model: str, text: str, response_id: str, receipt) -> list[bytes]:
    usage_dict = _usage_dict_from_receipt(receipt)
    resp = {"id": response_id, "status": "in_progress", "model": model}
    msg_events, done = _message_sse_events(f"msg_{response_id}", text, 0)
    events = [
        (_SSE_CREATED, {"type": _SSE_CREATED, "response": resp}),
        *msg_events,
        (_SSE_COMPLETED, {"type": _SSE_COMPLETED, "response": {**resp, "status": _KEY_COMPLETED, "output": [done], "usage": usage_dict}}),
    ]
    return [sse_frame(kind, payload, ensure_ascii=False) for kind, payload in events]


def _format_function_call_sse(
    model: str,
    pending: PendingMcpCall,
    response_id: str,
    receipt,
    *,
    commentary: str = "",
    item_seq: int = 1,
) -> list[bytes]:
    """Emit standard OpenAI Responses SSE carrying optional commentary and one function_call."""
    usage_dict = _usage_dict_from_receipt(receipt)
    resp = {"id": response_id, "status": "in_progress", "model": model}
    events: list[tuple[str, dict]] = [(_SSE_CREATED, {"type": _SSE_CREATED, "response": resp})]
    outputs: list[dict] = []
    out_idx = 0
    if commentary:
        msg_events, msg_done = _message_sse_events(f"msg_{response_id}", commentary, out_idx)
        events.extend(msg_events)
        outputs.append(msg_done)
        out_idx += 1
    fc_id = f"fc_local_{item_seq}"
    fc_start = {
        "id": fc_id,
        "type": _KEY_FUNCTION_CALL,
        "call_id": pending.call_id,
        "name": pending.opencode_name,
        "arguments": "",
        "status": "in_progress",
    }
    fc_done = {**fc_start, "arguments": pending.arguments_json, "status": _KEY_COMPLETED}
    events.extend((
        (_SSE_ITEM_ADDED, {"type": _SSE_ITEM_ADDED, "output_index": out_idx, "item": fc_start}),
        ("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": fc_id, "output_index": out_idx, "delta": pending.arguments_json}),
        ("response.function_call_arguments.done", {"type": "response.function_call_arguments.done", "item_id": fc_id, "output_index": out_idx, "arguments": pending.arguments_json}),
        (_SSE_ITEM_DONE, {"type": _SSE_ITEM_DONE, "output_index": out_idx, "item": fc_done}),
    ))
    outputs.append(fc_done)
    events.append((
        _SSE_COMPLETED,
        {"type": _SSE_COMPLETED, "response": {**resp, "status": _KEY_COMPLETED, "output": outputs, "usage": usage_dict}},
    ))
    return [sse_frame(kind, payload, ensure_ascii=False) for kind, payload in events]


def _extract_token_secret(raw_json: bytes, key: str) -> bytes:
    try:
        obj = json.loads(raw_json.decode("utf-8"))
    except ValueError:
        return b""
    val = obj.get(key) if type(obj) is dict else None
    return val.encode("utf-8") if type(val) is str and val else b""


def _mint_inference_cert(root: Path) -> tuple[Path, Path]:
    cert, key, config = root / "metadata.pem", root / "metadata-key.pem", root / "openssl.cnf"
    names = (
        "DNS:oauth2.googleapis.com, DNS:cloudcode-pa.googleapis.com, "
        "DNS:daily-cloudcode-pa.googleapis.com"
    )
    config.write_text(
        "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=extensions\n"
        "[dn]\nCN=oc-sandbox Google private inference\n"
        f"[extensions]\nsubjectAltName={names}\n",
        encoding="ascii",
    )
    config.chmod(0o600)
    host(
        "sh", "-c",
        'umask 077; exec /usr/bin/env -i HOME="$1" PATH=/usr/bin:/bin LANG=C '
        '/usr/bin/openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 1 '
        '-config "$2" -out "$3" -keyout "$4" </dev/null',
        "oc-sandbox-google", str(root), str(config), str(cert), str(key), timeout=6,
    )
    cert.chmod(0o400)
    key.chmod(0o600)
    return cert, key


def _route_for_host_and_target(host_name: str, target: bytes) -> MetadataRoute | None:
    for route in (
        MetadataRoute.TOKEN,
        MetadataRoute.LOAD_CODE_ASSIST,
        MetadataRoute.FETCH_AVAILABLE_MODELS,
        MetadataRoute.STREAM_GENERATE_CONTENT,
    ):
        if route.value[0] == host_name and route.value[2] == target:
            return route
    return None


class _InferenceForwardServer:
    """Host-side metadata + inference forwarder enforcing 1 call/turn, 403 gate, and lifeline."""

    def __init__(
        self,
        *,
        sock_dir: Path,
        cert: Path,
        key: Path,
        gate: InferenceGateState,
        on_lifeline_violation: Callable[[], None] | None = None,
        on_fault: Callable[[Exception, bool], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
        poll_factory=select.poll,
    ):
        self._sock_dir = sock_dir
        self._gate = gate
        self._on_lifeline_violation = on_lifeline_violation
        self._on_fault = on_fault
        self._clock = clock
        self._poll_factory = poll_factory
        self._stop = threading.Event()
        self._permit_lock = threading.Lock()
        self._active_permit: TurnPermit | None = None
        self._active_claim_fn: Callable | None = None
        self._active_settle_fn: Callable[[InferenceForwardReceipt], bool] | None = None
        self._active_arm_fn: Callable[[InferenceForwardReceipt], bool] | None = None
        self._expected_group: bytes | None = None
        self._cgroup_ready = threading.Event()
        self._mcp_port_ready = threading.Event()
        self._mcp_port: int | None = None
        self._tunnel_slots = threading.Semaphore(8)
        self._contexts = {
            host_name: self._make_tls_context(host_name, cert, key)
            for host_name in (
                "oauth2.googleapis.com",
                "cloudcode-pa.googleapis.com",
                "daily-cloudcode-pa.googleapis.com",
            )
        }
        self.connector = sock_dir / "metadata.sock"
        self.lifeline = sock_dir / "lifeline.sock"
        self._meta_listener = self._bind_sock(self.connector, backlog=8)
        self._life_listener = self._bind_sock(self.lifeline, backlog=2)
        self._life_peers: list[socket.socket] = []
        self._meta_thread = threading.Thread(target=self._serve_metadata, daemon=True)
        self._life_thread = threading.Thread(target=self._serve_lifeline, daemon=True)
        self._meta_thread.start()
        self._life_thread.start()

    @staticmethod
    def _bind_sock(path: Path, *, backlog: int) -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        sock.bind(str(path))
        path.chmod(0o600)
        sock.listen(backlog)
        sock.settimeout(0.2)
        return sock

    @staticmethod
    def _make_tls_context(host_name: str, cert: Path, key: Path) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["http/1.1"])
        ctx.load_cert_chain(str(cert), str(key))
        ctx.set_servername_callback(lambda _s, name, _c: None if name == host_name else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)
        return ctx

    def bind_cgroup(self, group: bytes) -> None:
        self._expected_group = group
        self._cgroup_ready.set()

    def wait_mcp_port(self, *, timeout: float = _MCP_PORT_WAIT_S) -> int:
        if not self._mcp_port_ready.wait(timeout=timeout) or self._mcp_port is None:
            raise LiveAcpError("Native proxy did not report loopback MCP port")
        return self._mcp_port

    def set_turn(
        self,
        permit: TurnPermit | None,
        claim_fn: Callable | None,
        *,
        settle_fn: Callable[[InferenceForwardReceipt], bool] | None = None,
        arm_fn: Callable[[InferenceForwardReceipt], bool] | None = None,
    ) -> None:
        with self._permit_lock:
            self._active_permit = permit
            self._active_claim_fn = claim_fn
            self._active_settle_fn = settle_fn
            self._active_arm_fn = arm_fn

    def _fire_lifeline_violation(self) -> None:
        if not self._stop.is_set() and self._on_lifeline_violation is not None:
            self._on_lifeline_violation()

    def _read_lifeline_port(self, peer: socket.socket) -> int | None:
        deadline = self._clock() + 2.0
        buf = bytearray()
        while b"\n" not in buf and len(buf) < 8:
            rem = deadline - self._clock()
            if rem <= 0 or self._stop.is_set():
                return None
            peer.settimeout(min(0.2, rem))
            try:
                chunk = peer.recv(8 - len(buf))
            except TimeoutError:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            buf.extend(chunk)
        match = _LIFELINE_PORT_RE.fullmatch(bytes(buf))
        if match is None:
            return None
        port = int(match[1])
        return port if 1024 <= port <= 65535 else None

    def _monitor_lifeline_peer(self, peer: socket.socket) -> None:
        poll = self._poll_factory()
        poll.register(peer.fileno(), select.POLLIN | _PEER_CLOSED_MASK)
        while not self._stop.is_set():
            if poll.poll(50):
                self._fire_lifeline_violation()
                return

    def _serve_lifeline(self) -> None:
        while not self._stop.is_set():
            try:
                peer, _ = self._life_listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            os.set_inheritable(peer.fileno(), False)
            if not self._cgroup_ready.wait(timeout=5.0) or self._expected_group is None:
                with suppress(OSError):
                    peer.close()
                continue
            try:
                with admit_native_peer(peer, expected_group=self._expected_group, read_cgroup=read_host_cgroup) as verified:
                    if not verified.active():
                        raise NativePeerError("lifeline peer inactive")
            except (NativePeerError, OSError):
                with suppress(OSError):
                    peer.close()
                continue
            self._life_peers.append(peer)
            with suppress(OSError):
                self._life_listener.close()
            port = self._read_lifeline_port(peer)
            if port is None:
                self._fire_lifeline_violation()
                return
            self._mcp_port = port
            self._mcp_port_ready.set()
            self._monitor_lifeline_peer(peer)
            return

    def _serve_metadata(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._meta_listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            os.set_inheritable(conn.fileno(), False)
            if not self._tunnel_slots.acquire(blocking=False):
                with suppress(OSError):
                    conn.close()
                continue
            threading.Thread(target=self._handle_tunnel, args=(conn,), daemon=True).start()

    def _read_connect_host(self, conn: socket.socket) -> str:
        buf = bytearray()
        while _HEADER_DELIM not in buf and len(buf) < 4096:
            conn.settimeout(2.0)
            chunk = conn.recv(4096 - len(buf))
            if not chunk:
                raise MetadataIngressError("Incomplete CONNECT")
            buf.extend(chunk)
        match = _CONNECT_RE.fullmatch(bytes(buf))
        if match is None:
            raise MetadataIngressError("Invalid CONNECT target")
        return match[1].decode("ascii")

    def _handle_tunnel(self, conn: socket.socket) -> None:
        try:
            with conn:
                if not self._cgroup_ready.wait(timeout=5.0) or self._expected_group is None:
                    return
                with admit_native_peer(conn, expected_group=self._expected_group, read_cgroup=read_host_cgroup) as peer:
                    if not peer.active():
                        return
                    host_name = self._read_connect_host(conn)
                    ctx = self._contexts.get(host_name)
                    if ctx is None:
                        return
                    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    with ctx.wrap_socket(conn, server_side=True) as stream:
                        if peer.active():
                            self._handle_tls_request(stream, host_name)
        except (OSError, MetadataIngressError, MetadataDestinationError, NativePeerError):
            pass
        finally:
            self._tunnel_slots.release()

    def _peek_route(self, stream, host_name: str) -> tuple[MetadataRoute | None, bytes]:
        stream.settimeout(5.0)
        peek = bytearray()
        while b"\r\n" not in peek and len(peek) < 512:
            chunk = stream.recv(512 - len(peek))
            if not chunk:
                return None, bytes(peek)
            peek.extend(chunk)
        line = bytes(peek).split(b"\r\n", 1)[0]
        parts = line.split(b" ")
        if len(parts) != 3 or parts[0] != b"POST":
            return None, bytes(peek)
        return _route_for_host_and_target(host_name, parts[1]), bytes(peek)

    def _handle_tls_request(self, stream, host_name: str) -> None:
        route, prefix = self._peek_route(stream, host_name)
        if route is None:
            stream.sendall(self._gate.forbidden_response())
            return
        with self._permit_lock:
            allow_tools = self._active_permit.allow_tools if self._active_permit is not None else False
        buffered = _PrefixedStream(stream, prefix)
        req = read_inference_request(
            buffered, route=route, deadline=self._clock() + 25.0, allow_tools=allow_tools,
        )
        if route is MetadataRoute.STREAM_GENERATE_CONTENT:
            self._handle_inference_call(stream, req)
            return
        if not self._gate.admit_metadata(route):
            stream.sendall(self._gate.forbidden_response())
            return
        reply = exchange(route, authorization=req.authorization, body=req.body, deadline=self._clock() + 25.0, deliver=lambda send: send())
        if route is MetadataRoute.TOKEN:
            self._observe_token_reply(reply)
        stream.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
            + f"Content-Length: {len(reply)}\r\n\r\n".encode("ascii")
            + reply
        )

    def _observe_token_reply(self, reply: bytes) -> None:
        token = _extract_token_secret(reply, "access_token")
        if token:
            self._gate.add_canary(token)
        try:
            expires = json.loads(reply.decode("utf-8")).get("expires_in")
            if type(expires) is int and expires < 225:
                self._gate.mark_startup_short_ttl()
        except ValueError:
            pass

    def _check_response_canaries(
        self, stream, permit: TurnPermit, receipt: InferenceForwardReceipt,
    ) -> bool:
        canaries = self._gate.canaries()
        if canaries and contains_secret_canary(
            receipt.raw_sse, canaries, decoded_strings=extract_sse_decoded_strings(receipt.raw_sse),
        ):
            permit.close()
            stream.sendall(self._gate.forbidden_response())
            if self._on_fault is not None:
                self._on_fault(AcpToolFaultError("Upstream response contained a secret canary"), True)
            return False
        return True

    def _check_200_receipt_gates(
        self, stream, permit: TurnPermit, receipt: InferenceForwardReceipt, arm_fn: Callable | None,
    ) -> bool:
        if (
            not receipt.complete_200_sse
            or receipt.saw_malformed_frame
            or receipt.malformed_function_call
            or receipt.prompt_blocked
            or (not permit.allow_tools and receipt.saw_function_call)
        ):
            if not receipt.complete_200_sse:
                permit.incomplete_200_sse = True
            stream.sendall(self._gate.forbidden_response())
            return False
        if len(receipt.function_calls) > _MAX_CALLS_PER_BATCH:
            permit.refused_validation = True
            stream.sendall(self._gate.forbidden_response())
            return False
        if permit.allow_tools and arm_fn is not None and not arm_fn(receipt):
            stream.sendall(self._gate.forbidden_response())
            return False
        return True

    def _exchange_for_permit(
        self, stream, permit: TurnPermit, claim_fn: Callable | None, req,
    ) -> InferenceForwardReceipt | None:
        try:
            reencoded, wc_in = validate_inference_request_body(
                req.body,
                expected_model=permit.expected_model,
                secret_canaries=self._gate.canaries(),
                allowed_declared_tools=permit.allowed_declared_tools,
                allowed_callable_tools=permit.allowed_callable_tools,
                allowed_thought_signatures=permit.allowed_thought_signatures,
                observed_denied_or_unknown_calls=permit.observed_denied_or_unknown_calls,
                max_output_tokens=permit.max_output_tokens,
            )
        except MetadataIngressError:
            permit.refused_validation = True
            stream.sendall(self._gate.forbidden_response())
            return None

        def deliver(send):
            if claim_fn is not None:
                claim_fn(wc_in, send)
            else:
                send()

        try:
            return exchange_inference_sse(
                authorization=req.authorization,
                body=reencoded,
                deadline=self._clock() + 170.0,
                deliver=deliver,
                allow_function_calls=permit.allow_tools,
                max_request_bytes=permit.max_request_bytes,
            )
        except Exception as err:
            permit.claim_error = err
            stream.sendall(self._gate.forbidden_response())
            return None

    @staticmethod
    def _send_inference_http_response(stream, receipt: InferenceForwardReceipt) -> None:
        ctype = b"text/event-stream" if receipt.status == 200 else b"application/json"
        reason = b"OK" if receipt.status == 200 else b"Error"
        body = receipt.canonical_sse if receipt.status == 200 else receipt.raw_sse
        stream.sendall(
            f"HTTP/1.1 {receipt.status} ".encode("ascii") + reason + b"\r\n"
            + b"Content-Type: " + ctype + b"\r\nConnection: close\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )

    def _handle_inference_call(self, stream, req) -> None:
        with self._permit_lock:
            permit = self._active_permit
            claim_fn = self._active_claim_fn
            settle_fn = getattr(self, "_active_settle_fn", None)
            arm_fn = getattr(self, "_active_arm_fn", None)
        if permit is None or not permit.claim_call():
            stream.sendall(self._gate.forbidden_response())
            return
        receipt = self._exchange_for_permit(stream, permit, claim_fn, req)
        if receipt is None:
            return
        permit.receipt = receipt
        latched_reason = settle_fn(receipt) if settle_fn is not None else None
        if not self._check_response_canaries(stream, permit, receipt):
            return
        if latched_reason:
            permit.close()
            stream.sendall(self._gate.forbidden_response())
            if self._on_fault is not None:
                reason_code = latched_reason if isinstance(latched_reason, str) else "overage_hold"
                self._on_fault(
                    OrdinaryHoldActiveError(reason_code, f"Google account hold latched ({reason_code})."),
                    False,
                )
            return
        if receipt.status == 200 and not self._check_200_receipt_gates(stream, permit, receipt, arm_fn):
            return
        self._send_inference_http_response(stream, receipt)

    def close(self) -> None:
        self._stop.set()
        for sock in (*self._life_peers, self._life_listener, self._meta_listener):
            with suppress(OSError):
                sock.close()
        self._life_peers.clear()


class _PrefixedStream:
    """Expose already-read first-line bytes ahead of a live TLS stream."""

    def __init__(self, stream, prefix: bytes):
        self._stream = stream
        self._buf = bytearray(prefix)

    def settimeout(self, timeout: float) -> None:
        self._stream.settimeout(timeout)

    def recv(self, size: int) -> bytes:
        if self._buf:
            out = bytes(self._buf[:size])
            del self._buf[:size]
            return out
        return self._stream.recv(size)


def _safe_remove_runtime_root(root: Path) -> None:
    parent_fd = os.open(root.parent, _DIRECTORY)
    try:
        root_fd = os.open(root.name, _DIRECTORY, dir_fd=parent_fd)
        try:
            for secret in (_TOKEN_FILENAME, "metadata-key.pem"):
                with suppress(FileNotFoundError, OSError):
                    os.unlink(secret, dir_fd=root_fd)
        finally:
            os.close(root_fd)
        _rmtree_owned_fd(parent_fd, root.name)
    except (OSError, NativeArtifactError):
        pass
    finally:
        os.close(parent_fd)


class _LiveAgyProcessRunner:
    """Own one live isolated agy_acp_server.par process, lifeline, MCP bridge, and forwarder."""

    def __init__(
        self,
        snapshot: GoogleProfileSnapshot,
        *,
        on_async_fault: Callable[[Exception, bool], None] | None = None,
    ):
        self._snapshot = snapshot
        self._on_async_fault = on_async_fault
        self._closed = False
        self._root: Path | None = None
        self._session_lock_fd: int | None = None
        self._gate: InferenceGateState | None = None
        self._forwarder: _InferenceForwardServer | None = None
        self._mcp_bridge: VirtualMcpBridgeServer | None = None
        self._mcp_port: int | None = None
        self._tool_call_lock = threading.Lock()
        self._on_tool_call_cb: Callable[[PendingMcpCall], None] | None = None
        self._service_cm = None
        self._service = None
        self._client: LiveAcpClient | None = None
        self._active_model: str | None = None
        try:
            self._start_isolated(snapshot)
        except BaseException:
            self.close()
            raise

    def _emit_async_fault(self, exc: Exception, canary_hit: bool) -> None:
        if self._on_async_fault is not None:
            self._on_async_fault(exc, canary_hit)

    def _handle_mcp_call(self, pending: PendingMcpCall) -> None:
        with self._tool_call_lock:
            cb = self._on_tool_call_cb
        if cb is not None:
            cb(pending)

    def _handle_mcp_fault(self, fault: McpBridgeFault) -> None:
        self._emit_async_fault(AcpToolFaultError(str(fault)), fault.canary_hit)

    def _handle_lifeline_violation(self) -> None:
        self._emit_async_fault(LiveAcpError("Native proxy lifeline violated"), False)

    def _start_isolated(self, snapshot: GoogleProfileSnapshot) -> None:
        home = _account_home()
        source = home / _LOCAL_DIR / "share" / "oc-sandbox" / "google" / "standalone-1.5.2"
        store = home / _LOCAL_DIR / "state" / "oc-sandbox" / "google" / "verified-builds"
        store.mkdir(parents=True, mode=0o700, exist_ok=True)
        with _STAGING_LOCK:
            build = ensure_verified_build(source, store)
        parent = scratch_parent()
        self._root = parent / ("oc-g-" + secrets.token_hex(12))
        self._root.mkdir(mode=0o700)
        self._session_lock_fd = acquire_session_runtime_lock(
            self._root,
            label=snapshot.label,
            generation=snapshot.generation,
            account_hold_key=snapshot.account_hold_key,
        )
        acp_state = self._root / "acp-state"
        acp_state.mkdir(mode=0o700)
        sock_dir = self._root / "sock"
        sock_dir.mkdir(mode=0o700)
        settings = self._root / "settings.json"
        settings.write_text('{"telemetry":{"enabled":false},"auth":{"type":"oauth-personal"}}', encoding="ascii")
        settings.chmod(0o400)
        token_bytes = (snapshot.profile_dir / "antigravity-acp" / _TOKEN_FILENAME).read_bytes()
        token = self._root / _TOKEN_FILENAME
        token.write_bytes(token_bytes)
        token.chmod(0o400)
        gate = InferenceGateState(secret_canaries=(_extract_token_secret(token_bytes, "refresh_token"),))
        self._gate = gate
        cert, key = _mint_inference_cert(self._root)
        self._mcp_bridge = VirtualMcpBridgeServer(
            sock_path=sock_dir / "mcp.sock",
            on_tool_call=self._handle_mcp_call,
            on_fault=self._handle_mcp_fault,
            canary_fn=gate.canaries,
        )
        self._forwarder = _InferenceForwardServer(
            sock_dir=sock_dir,
            cert=cert,
            key=key,
            gate=gate,
            on_lifeline_violation=self._handle_lifeline_violation,
            on_fault=self._emit_async_fault,
        )
        ns = prepare_inference_namespace(
            self._root, build, acp_state_dir=acp_state, settings_file=settings, token_file=token,
            connector=self._forwarder.connector, lifeline=self._forwarder.lifeline, ca=cert,
            mcp_connector=self._mcp_bridge.connector,
        )
        self._service_cm = _run_service(ns)
        self._service = self._service_cm.__enter__()
        cgroup = self._service.control_group()
        self._forwarder.bind_cgroup(cgroup)
        self._mcp_bridge.bind_cgroup(cgroup)
        self._mcp_port = self._forwarder.wait_mcp_port(timeout=_MCP_PORT_WAIT_S)
        self._client = LiveAcpClient(self._service.process)
        self._client.initialize(deadline=time.monotonic() + 15.0)
        gate.enter_session_phase()

    def canaries(self) -> tuple[bytes, ...]:
        return self._gate.canaries() if self._gate is not None else ()

    def mcp_port(self) -> int | None:
        return self._mcp_port

    def revoke_mcp_session(self) -> None:
        with self._tool_call_lock:
            self._on_tool_call_cb = None
        self._mcp_bridge.revoke_session()

    def set_step_turn(
        self,
        permit: TurnPermit | None,
        claim_budget,
        *,
        settle_fn=None,
        arm_fn=None,
    ) -> None:
        self._forwarder.set_turn(permit, claim_budget, settle_fn=settle_fn, arm_fn=arm_fn)

    def arm_mcp_step_calls(self, expected_calls: Counter[tuple[str, str]]) -> None:
        self._mcp_bridge.arm_step_calls(expected_calls)

    def arm_next_mcp_call(self) -> None:
        self._mcp_bridge.arm_next_sequential_call()

    def remaining_mcp_calls(self) -> int:
        return self._mcp_bridge.remaining_calls()

    def clear_mcp_step_calls(self) -> None:
        self._mcp_bridge.clear_step_calls()

    def new_session(self, *, deadline: float, tools: tuple[McpToolSpec, ...] = ()) -> str:
        self._active_model = None
        if tools:
            session_token = secrets.token_hex(32)
            self._gate.add_canary(session_token.encode("ascii"))
            self._mcp_bridge.configure_session(tools, session_token=session_token, mcp_port=int(self._mcp_port))
            return self._client.new_session(
                deadline=deadline,
                mcp_url=f"http://127.0.0.1:{self._mcp_port}/mcp",
                mcp_token=session_token,
                mcp_max_output_bytes=_MCP_MAX_OUTPUT_BYTES,
            )
        self.revoke_mcp_session()
        return self._client.new_session(deadline=deadline)

    def _select_model(self, session_id: str, model: str, *, deadline: float) -> None:
        try:
            self._client.set_model(session_id, model, deadline=deadline)
        except BaseException:
            self._active_model = None
            raise
        self._active_model = model

    def start_tool_turn(
        self,
        *,
        session_id: str,
        model: str,
        prompt_text: str,
        deadline: float,
        permit: TurnPermit,
        claim_budget,
        settle_fn,
        arm_fn,
        on_driver_ready: Callable[[AcpTurnDriver], None],
        on_tool_call: Callable[[PendingMcpCall], None],
        on_complete: Callable[[str], None],
        on_fault: Callable[[BaseException], None],
        on_before_resource_deny: Callable[[], None],
    ) -> AcpTurnDriver:
        with self._tool_call_lock:
            self._on_tool_call_cb = None
        self._select_model(session_id, model, deadline=deadline)
        with self._tool_call_lock:
            self._on_tool_call_cb = on_tool_call
        req_id = self._client.allocate_request_id()
        driver = AcpTurnDriver(
            self._client,
            session_id=session_id,
            prompt_req_id=req_id,
            on_complete=on_complete,
            on_fault=on_fault,
            on_before_resource_deny=on_before_resource_deny,
        )
        on_driver_ready(driver)
        self._forwarder.set_turn(permit, claim_budget, settle_fn=settle_fn, arm_fn=arm_fn)
        try:
            self._client.start_prompt(session_id, prompt_text, deadline=deadline, req_id=req_id)
        except BaseException:
            with self._tool_call_lock:
                self._on_tool_call_cb = None
            driver.stop()
            driver.join(timeout=1.0)
            raise
        return driver

    def run_turn(
        self,
        *,
        session_id: str,
        model: str,
        prompt_text: str,
        deadline: float,
        cancel_event,
        claim_budget,
        on_receipt=None,
        max_output_tokens: int = _MAX_OUTPUT_TOKENS,
    ) -> LiveAcpTurnResult:
        permit = TurnPermit(expected_model=model, max_output_tokens=max_output_tokens)
        self._select_model(session_id, model, deadline=deadline)
        self._forwarder.set_turn(permit, claim_budget)
        try:
            return self._client.prompt(session_id, prompt_text, permit=permit, deadline=deadline, cancel_event=cancel_event)
        finally:
            self._forwarder.set_turn(None, None)
            if on_receipt is not None and permit.receipt is not None:
                on_receipt(permit.receipt)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._active_model = None
        lock = getattr(self, "_tool_call_lock", None)
        if lock is not None:
            with lock:
                self._on_tool_call_cb = None
        bridge = getattr(self, "_mcp_bridge", None)
        if bridge is not None:
            with suppress(Exception):
                bridge.close()
        if self._forwarder is not None:
            with suppress(Exception):
                self._forwarder.close()
        if self._service_cm is not None and self._service is not None:
            with suppress(Exception):
                self._service_cm.__exit__(None, None, None)
        if self._root is not None:
            _safe_remove_runtime_root(self._root)
        lock_fd = getattr(self, "_session_lock_fd", None)
        if lock_fd is not None:
            self._session_lock_fd = None
            with suppress(OSError):
                os.close(lock_fd)


def _budget_error_status_and_retry(exc: Exception) -> tuple[int, str, str, int | None]:
    code = getattr(exc, "code", "budget_exceeded")
    retry_after = getattr(exc, "retry_after", None)
    if type(retry_after) is int and 1 <= retry_after <= 300:
        return 429, code, str(exc), retry_after
    return 400, code, str(exc), None


def _default_status_check(label: str):
    return RegistrationJournal(label).status()


@dataclass(frozen=True, slots=True)
class _SnapshotRegStatus:
    generation: str
    phase: Phase
    build_digest: str


class _GoogleSlotConnection:
    """Enforce live registration continuity (generation/phase/digest) with sticky retirement."""

    def __init__(self, snapshot: GoogleProfileSnapshot, *, status_checker=None):
        self._snapshot = snapshot
        self._status_checker = status_checker or _default_status_check
        self._lock = threading.Lock()
        self._retired = False

    def _read_status_bounded(self):
        for attempt in range(3):
            try:
                return self._status_checker(self._snapshot.label)
            except RegistrationBusy:
                if attempt < 2:
                    time.sleep(0.05)
            except (RegistrationUnavailable, OSError):
                return None
        return None

    def _matches(self, st) -> bool:
        return (
            st is not None
            and st.generation == self._snapshot.generation
            and st.phase is Phase.COLD_RETIREMENT_OBSERVED
            and st.build_digest == self._snapshot.build_digest
        )

    def require_active(self, _binding) -> None:
        with self._lock:
            if self._retired:
                raise OpenAIConnectionError("connection_retired")
        st = self._read_status_bounded()
        if not self._matches(st):
            with self._lock:
                self._retired = True
            raise OpenAIConnectionError("connection_retired")


class _GoogleTurnLifecycle:
    """Leaf-locked handoff between the turn thread and the forwarder tunnel thread."""

    __slots__ = ("_lock", "ended", "claim", "settled", "done")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.ended = False
        self.claim = None
        self.settled = False
        self.done = threading.Event()


class _GoogleStepAccountant:
    """Manage one active budget.attempt(1) + _GoogleTurnLifecycle bound to one TurnPermit."""

    def __init__(self, broker: "GoogleTextSessionBroker", peer: socket.socket, model: str):
        self._broker = broker
        self._peer = peer
        self._model = model
        self._lock = threading.Lock()
        self._cm = None
        self._state = None
        self._turn: _GoogleTurnLifecycle | None = None
        self._permit: TurnPermit | None = None

    def open_call(
        self, est_wc: int, *, permit: TurnPermit,
    ) -> tuple[Callable, Callable[[InferenceForwardReceipt], str | None]]:
        self.close_call(completed=False, retire_sync=False)
        cm = self._broker._budget.attempt(worst_case_units=est_wc, attempts=1)
        state = cm.__enter__()
        turn = _GoogleTurnLifecycle()
        with self._broker._lock:
            self._broker._google_active_turns.add(turn)
        with self._lock:
            self._cm = cm
            self._state = state
            self._turn = turn
            self._permit = permit

        def claim_budget(wc_in: int, send=None) -> None:
            self._broker._claim_and_deliver_turn(self._peer, self._model, state, turn, wc_in, send)

        def settle_from_forwarder(receipt: InferenceForwardReceipt) -> str | None:
            return self._broker._settle_claimed_turn(
                self._model, turn, None, [receipt], False, retire_sync=False,
            )

        return claim_budget, settle_from_forwarder

    def close_call(
        self,
        *,
        completed: bool,
        retire_sync: bool = True,
        exc_info: tuple[object, object, object] = (None, None, None),
    ) -> None:
        with self._lock:
            cm, state, turn, permit = self._cm, self._state, self._turn, self._permit
            self._cm = None
            self._state = None
            self._turn = None
            self._permit = None
        if turn is not None:
            call_receipt = permit.receipt if permit is not None else None
            observed = [call_receipt] if call_receipt is not None else []
            try:
                self._broker._settle_claimed_turn(
                    self._model, turn, None, observed, completed, retire_sync=retire_sync,
                )
            finally:
                with self._broker._lock:
                    self._broker._google_active_turns.discard(turn)
        if cm is not None:
            if isinstance(exc_info[1], OrdinaryHoldLockBusyError) and isinstance(state, dict):
                state["skip_backoff"] = True
            with suppress(Exception):
                cm.__exit__(*exc_info)


def _canonicalize_observed_fc_args(args_json: str) -> str | None:
    try:
        raw_args = decode_json(args_json)
        if type(raw_args) is not dict:
            return None
        return canonicalize_mcp_args(strip_agy_injected_args(raw_args))
    except (ValueError, McpBridgeFault):
        return None


def _partition_step_function_calls(
    ot: _OpenTurn,
    receipt: InferenceForwardReceipt,
    *,
    renew_fn: Callable[[], bool],
) -> bool:
    ot.observed_thought_signatures.update(receipt.thought_signatures)
    active_names = {t.name for t in ot.active_tools}
    pending_perms: Counter[tuple[str, str]] = Counter()
    pending_mcp: Counter[tuple[str, str]] = Counter()
    pending_res: Counter[str] = Counter()
    unknown_calls: list[tuple[str, str | None]] = []
    for fc in receipt.function_calls:
        if fc.name.startswith(_KEY_MCP_PREFIX) and fc.name[len(_KEY_MCP_PREFIX):] in active_names:
            canon = _canonicalize_observed_fc_args(fc.args_json)
            if canon is None:
                return False
            oc_name = fc.name[len(_KEY_MCP_PREFIX):]
            pending_perms[(oc_name, canon)] += 1
            pending_mcp[(oc_name, canon)] += 1
        elif fc.name in _RESOURCE_TOOL_NAMES:
            pending_res[fc.name] += 1
            ot.observed_denied_or_unknown_calls.add((fc.name, fc.call_id))
        else:
            unknown_calls.append((fc.name, fc.call_id))
            ot.observed_denied_or_unknown_calls.add((fc.name, fc.call_id))
    ot.sse_receipt = receipt
    ot.runner.arm_mcp_step_calls(pending_mcp)
    ot.driver.arm_step_permissions(pending_perms, pending_res)
    if not pending_mcp and not pending_res and unknown_calls:
        return renew_fn()
    return True


class GoogleTextSessionBroker(SessionBroker):
    """Per-slot Google broker with lazy agy start, sandbox tool stepping, and L1/L2 budget hooks."""

    def __init__(
        self,
        *,
        snapshot: GoogleProfileSnapshot,
        runner_factory: Callable[[GoogleProfileSnapshot], object],
        request_budget=None,
        idle_reap_s: float = _DEFAULT_IDLE_REAP_S,
        allow_tools: bool = True,
        suspended_tool_timeout_s: float = _SUSPENDED_TOOL_TIMEOUT_S,
        cancel_drain_timeout_s: float = _CANCEL_DRAIN_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self._snapshot = snapshot
        self._runner_factory = runner_factory
        resolved_budget = request_budget if request_budget is not None else self._request_budget
        self._budget = resolved_budget if resolved_budget is not None else _DefaultLaunchBudget()
        self._request_budget = self._budget
        self._idle_reap_s = idle_reap_s
        self._allow_tools = allow_tools
        self._suspended_tool_timeout_s = suspended_tool_timeout_s
        self._cancel_drain_timeout_s = cancel_drain_timeout_s
        self._clock = clock
        self._turn_lock = threading.Lock()
        self._open_turn_lock = threading.Lock()
        self._queue_lock = threading.Lock()
        self._runner_lock = threading.Lock()
        self._waiters = 0
        self._slot_closed = False
        self._consecutive_tool_faults = 0
        self._runner = None
        self._main_session_id: str | None = None
        self._committed_fingerprint: str | None = None
        self._committed_instructions_sha256: str | None = None
        self._committed_tools_fingerprint: str | None = None
        self._committed_prompt_bytes: int = 0
        self._open_turn: _OpenTurn | None = None
        self._async_fault: tuple[Exception, bool] | None = None
        self._last_activity = self._clock()
        self._active_turn_peer: tuple[socket.socket, threading.Event] | None = None
        self._google_active_turns: set[_GoogleTurnLifecycle] = set()

    def _waiter_count(self) -> int:
        with self._queue_lock:
            return self._waiters

    def _reset_session_binding_locked(self) -> None:
        self._main_session_id = None
        self._committed_fingerprint = None
        self._committed_instructions_sha256 = None
        self._committed_tools_fingerprint = None
        self._committed_prompt_bytes = 0

    def _has_open_turn(self) -> bool:
        with self._open_turn_lock:
            return self._open_turn is not None

    def _clear_open_turn(self) -> _OpenTurn | None:
        with self._open_turn_lock:
            ot = self._open_turn
            self._open_turn = None
            return ot

    def _on_runner_async_fault(self, exc: Exception, canary_hit: bool) -> None:
        with self._open_turn_lock:
            prev = self._async_fault
            if prev is None or (canary_hit and not prev[1]):
                self._async_fault = (exc, canary_hit)
            ot = self._open_turn
            if ot is not None:
                if ot.pending_fault is None or (canary_hit and not ot.pending_fault[1]):
                    ot.pending_fault = (exc, canary_hit)
                ot.event_queue.put(("fault", exc, canary_hit))

    def _account_async_fault(self, async_fault: tuple[Exception, bool] | None) -> None:
        if async_fault is None:
            return
        exc, canary_hit = async_fault
        if canary_hit:
            self._trigger_revocation()
        elif isinstance(exc, AcpToolFaultError):
            self._consecutive_tool_faults += 1
            if self._consecutive_tool_faults >= _MAX_CONSECUTIVE_TOOL_FAULTS:
                self._trigger_revocation()

    def _retire_runner(self) -> None:
        with self._open_turn_lock:
            ot = self._open_turn
            self._open_turn = None
            pending_async = self._async_fault
            self._async_fault = None
        if ot is not None:
            if ot.step_permit is not None:
                ot.step_permit.close()
            with suppress(Exception):
                ot.runner.clear_mcp_step_calls()
            with suppress(Exception):
                ot.driver.stop()
        with self._runner_lock:
            runner = self._runner
            self._runner = None
            self._reset_session_binding_locked()
        if runner is not None:
            with suppress(Exception):
                runner.close()
        self._account_async_fault(pending_async)

    def _ensure_runner(self):
        with self._runner_lock:
            if self._runner is not None:
                return self._runner
        if self._runner_factory is _LiveAgyProcessRunner:
            created = _LiveAgyProcessRunner(self._snapshot, on_async_fault=self._on_runner_async_fault)
        else:
            created = self._runner_factory(self._snapshot)
        with self._runner_lock:
            self._runner = created
            if not (self._slot_closed or self._stopped.is_set() or self._revoked.is_set()):
                return self._runner
        self._retire_runner()
        raise RequestRefused(400, _ERR_SLOT_CLOSED, f"Google slot '{self._snapshot.label}' is closed.")

    def _trigger_revocation(self, *, exposure=False, exclude_peer=None) -> None:
        with self._runner_lock:
            self._slot_closed = True
        with self._queue_lock:
            self._slot_closed = True
        self._retire_runner()
        super()._trigger_revocation(exposure=exposure, exclude_peer=exclude_peer)

    def _abort_open_turn(self, *, force_retire: bool = False) -> None:
        ot = self._clear_open_turn()
        if ot is None:
            return
        if ot.step_permit is not None:
            ot.step_permit.close()
            ot.step_permit = None
        with suppress(Exception):
            ot.runner.set_step_turn(None, None)
        cancelled = False
        if not force_retire:
            with suppress(Exception):
                cancelled = bool(ot.driver.request_cancel(timeout_s=self._cancel_drain_timeout_s))
        with suppress(Exception):
            ot.runner.clear_mcp_step_calls()
        with suppress(Exception):
            ot.driver.stop()
        with suppress(Exception):
            ot.driver.join(timeout=1.0)
        with suppress(Exception):
            ot.runner.revoke_mcp_session()
        with self._runner_lock:
            self._reset_session_binding_locked()
        if force_retire or not cancelled:
            self._retire_runner()

    def _reap_if_idle(self) -> None:
        with self._open_turn_lock:
            ot = self._open_turn
            async_fault = self._async_fault
            if async_fault is not None:
                self._async_fault = None
        if async_fault is not None:
            self._abort_open_turn(force_retire=True)
            self._retire_runner()
            self._account_async_fault(async_fault)
            return
        if ot is not None:
            if (self._clock() - ot.last_activity) >= self._suspended_tool_timeout_s:
                self._abort_open_turn(force_retire=True)
            return
        if self._runner is not None and (self._clock() - self._last_activity) >= self._idle_reap_s:
            self._retire_runner()

    def _reap_if_idle_background(self) -> None:
        if not self._turn_lock.acquire(blocking=False):
            return
        try:
            self._reap_if_idle()
        finally:
            self._turn_lock.release()

    def _check_active_peer_disconnect(self) -> bool:
        with self._queue_lock:
            active = self._active_turn_peer
        if active is None:
            return False
        peer, cancel = active
        if not cancel.is_set() and not _peer_is_alive(peer):
            cancel.set()
        return True

    def _watch_revocation_loop(self) -> None:
        next_reg_check = 0.0
        while not self._stopped.is_set():
            with self._lock:
                if self._generic_revoked:
                    return
            now = self._clock()
            if now >= next_reg_check:
                if self._binding_or_profile_is_retired(now=now) or self._lease.status() == "terminal":
                    self._trigger_revocation()
                    return
                self._reap_if_idle_background()
                next_reg_check = now + 0.15
            has_turn = self._check_active_peer_disconnect()
            self._stopped.wait(0.05 if has_turn else 0.15)

    def _finalize_ordinary_hold_shutdown(self) -> None:
        with self._lock:
            pending_turns = list(self._google_active_turns)
        for turn in pending_turns:
            turn.done.wait(timeout=2.0)
        super()._finalize_ordinary_hold_shutdown()

    def close(self) -> None:
        with self._runner_lock:
            self._slot_closed = True
        with self._queue_lock:
            self._slot_closed = True
        self._retire_runner()
        super().close()
        self._retire_runner()

    @contextmanager
    def _acquire_turn_slot(self):
        with self._queue_lock:
            if self._slot_closed or self._revoked.is_set():
                raise RequestRefused(400, _ERR_SLOT_CLOSED, f"Google slot '{self._snapshot.label}' is closed.")
            if self._waiters >= _MAX_WAIT_QUEUE:
                raise _LocalBudgetError("slot_wait_queue_full", "Too many concurrent requests queued on this Google slot.", retry_after=2)
            self._waiters += 1
        acquired = False
        decremented = False
        try:
            acquired = self._turn_lock.acquire(timeout=_TURN_QUEUE_WAIT_S)
            with self._queue_lock:
                self._waiters -= 1
                decremented = True
            if not acquired:
                raise RequestRefused(400, "slot_busy_timeout", "Timed out waiting for active Google turn to finish.")
            yield
        finally:
            if not decremented:
                with self._queue_lock:
                    self._waiters -= 1
            if acquired:
                self._turn_lock.release()

    def _recheck_after_acquire(self, peer: socket.socket) -> None:
        if self._slot_closed or self._stopped.is_set() or self._revoked.is_set() or not self._lease.active():
            raise RequestRefused(400, _ERR_SLOT_CLOSED, f"Google slot '{self._snapshot.label}' is no longer active.")
        try:
            self._connection.require_active(self._binding)
        except OpenAIConnectionError:
            self._trigger_revocation(exclude_peer=peer)
            raise RequestRefused(400, _ERR_SLOT_CLOSED, f"Google slot '{self._snapshot.label}' was disconnected.") from None
        if not _peer_is_alive(peer):
            raise EOFError("Client disconnected while waiting in turn queue.")

    def _require_account_not_held(self) -> None:
        if self._ordinary_hold_store is None or not self._account_key:
            return
        try:
            insp = self._ordinary_hold_store.inspect_account(self._account_key)
        except OrdinaryHoldLockBusyError:
            raise
        except (OrdinaryHoldError, OSError) as exc:
            self._latch_in_memory_hold(getattr(exc, "code", "hold_store_untrusted"))
            self._abort_open_turn(force_retire=True)
            self._retire_runner()
            raise OrdinaryHoldActiveError(getattr(exc, "code", "hold_store_untrusted"), str(exc)) from None
        if insp.held:
            self._latch_in_memory_hold(insp.reason)
            self._abort_open_turn(force_retire=True)
            self._retire_runner()
            raise OrdinaryHoldActiveError(insp.reason, f"Google account is held ({insp.reason}).")

    def _build_google_hold_record(
        self, model: str, claim, reason: str, usage_pair: tuple[int, int] | None,
    ) -> OrdinaryHoldRecord:
        missing_streak = int(getattr(self._budget, "consecutive_missing_usage", 0))
        return OrdinaryHoldRecord(
            provider="google",
            account_key=str(self._account_key),
            reason=reason,
            created_at_unix=int(time.time()),
            launch_id=self._launch_id,
            slot_live_id=self._slot_live_id,
            operation_id=str(getattr(claim, "claim_id", "")),
            model=model,
            worst_case_input=claim.worst_case_input,
            worst_case_output=claim.worst_case_output,
            worst_case_units=claim.worst_case_units,
            observed_input=usage_pair[0] if usage_pair is not None else None,
            observed_output=usage_pair[1] if usage_pair is not None else None,
            consecutive_missing_usage=missing_streak,
        )

    def _settle_google_durable_hold(
        self,
        model: str,
        claim,
        outcome: str,
        usage_pair: tuple[int, int] | None,
        *,
        retire_sync: bool = True,
    ) -> str | None:
        hold_reason = self._durable_hold_reason(outcome)
        if self._ordinary_hold_store is None or not self._account_key:
            return hold_reason
        op_id = str(getattr(claim, "claim_id", ""))
        if not op_id:
            return hold_reason
        hold_record = (
            self._build_google_hold_record(model, claim, hold_reason, usage_pair)
            if hold_reason is not None else None
        )
        try:
            self._ordinary_hold_store.settle_pending_send(
                self._account_key,
                operation_id=op_id,
                settlement_outcome=outcome,
                hold_on_ambiguity=self._hold_on_ambiguity,
                hold_record=hold_record,
                wait=2.0,
            )
            if hold_reason is not None:
                self._latch_in_memory_hold(hold_reason)
                if retire_sync:
                    self._retire_runner()
            self._drain_pending_removals(wait=0.2)
            return hold_reason
        except OrdinaryHoldLockBusyError:
            if hold_reason is not None:
                self._fail_closed_durable_settlement(hold_reason)
                return hold_reason
            with self._lock:
                self._pending_removals.add(op_id)
            return None
        except (OrdinaryHoldError, OSError):
            reason = hold_reason or "hold_store_untrusted"
            self._fail_closed_durable_settlement(reason)
            return reason

    def _settle_claimed_turn(
        self,
        model: str,
        turn: _GoogleTurnLifecycle,
        result,
        observed_receipt: list,
        upstream_completed: bool,
        *,
        retire_sync: bool = True,
    ) -> str | None:
        with turn._lock:
            turn.ended = True
            if turn.settled or turn.claim is None:
                turn.settled = True
                turn.done.set()
                return None
            turn.settled = True
            claim = turn.claim
        try:
            if result is not None:
                receipt = result.receipt
            else:
                receipt = observed_receipt[0] if observed_receipt else None
            stream_ended = receipt is not None and (receipt.complete_200_sse or receipt.finish_reason is not None)
            completed = upstream_completed or stream_ended
            actual = None
            if (
                receipt is not None
                and receipt.prompt_tokens is not None
                and receipt.output_tokens is not None
                and stream_ended
            ):
                actual = (receipt.prompt_tokens, receipt.output_tokens)
            outcome = self._budget.record_completed_usage(
                claim, actual_usage=actual, upstream_completed=completed,
            )
            return self._settle_google_durable_hold(model, claim, outcome, actual, retire_sync=retire_sync)
        finally:
            turn.done.set()

    def _open_turn_session(self, runner, parsed: _ParsedGoogleRequest, reuse: bool, deadline: float) -> str:
        if parsed.is_auxiliary:
            return runner.new_session(deadline=deadline)
        if reuse and self._main_session_id is not None:
            return self._main_session_id
        if parsed.tools_active:
            sid = runner.new_session(deadline=deadline, tools=parsed.active_tools)
        else:
            sid = runner.new_session(deadline=deadline)
        self._main_session_id = sid
        self._committed_fingerprint = None
        self._committed_instructions_sha256 = parsed.instructions_sha256
        self._committed_tools_fingerprint = parsed.tools_fingerprint
        self._committed_prompt_bytes = 0
        return sid

    def _model_spec(self, model: str | None) -> CatalogModelSpec:
        if not model:
            return CatalogModelSpec(id="", tools=True, context_limit=65_536, output_limit=_MAX_OUTPUT_TOKENS)
        return self._snapshot.spec_for_model(model)

    def _effective_output_limit(self, model: str | None) -> int:
        return min(self._model_spec(model).output_limit, _MAX_OUTPUT_TOKENS)

    def _map_upstream_refusal(
        self, exc: AcpUpstreamError, *, model: str, tools_active: bool,
    ) -> RequestRefused | None:
        label = self._snapshot.label
        if isinstance(exc, AcpModelRejectedError):
            return RequestRefused(
                400,
                "google_model_unavailable",
                f"Model '{model}' is not available on this Google session; run `oc-sandbox google refresh {label}`.",
            )
        status = getattr(exc, "status", None)
        err_status = getattr(exc, "error_status", None)
        if status == 403 or err_status == "PERMISSION_DENIED":
            return RequestRefused(
                400,
                "google_model_entitlement_refused",
                f"Your Google account does not have access to model '{model}'.",
            )
        if status == 404 or err_status == "NOT_FOUND":
            return RequestRefused(
                400,
                "google_model_not_found",
                f"Model '{model}' was not found by Google; run `oc-sandbox google refresh {label}`.",
            )
        if status == 429 or err_status == "RESOURCE_EXHAUSTED":
            return RequestRefused(
                400,
                "google_rate_limited",
                f"Google rate limit or quota reached for model '{model}'; try again later.",
            )
        if status == 400 or err_status == "INVALID_ARGUMENT":
            kind = "tool request" if tools_active else "request"
            return RequestRefused(
                400,
                "google_request_refused",
                f"Google rejected the {kind} for model '{model}'.",
            )
        return None

    def _run_turn_on_runner(
        self,
        runner,
        session_id: str,
        parsed: _ParsedGoogleRequest,
        prompt_text: str,
        deadline: float,
        cancel,
        claim_budget,
        observed_receipt: list,
        *,
        max_output_tokens: int = _MAX_OUTPUT_TOKENS,
    ) -> LiveAcpTurnResult:
        kwargs = {
            "session_id": session_id,
            "model": parsed.model,
            "prompt_text": prompt_text,
            "deadline": deadline,
            "cancel_event": cancel,
            "claim_budget": claim_budget,
            "on_receipt": observed_receipt.append,
        }
        if isinstance(runner, _LiveAgyProcessRunner) or max_output_tokens != _MAX_OUTPUT_TOKENS:
            kwargs["max_output_tokens"] = max_output_tokens
        return runner.run_turn(**kwargs)

    def _claim_google_budget(
        self, state, *, wc_in: int, op_id: str, max_output_tokens: int = _MAX_OUTPUT_TOKENS,
    ):
        kwargs = {"worst_case_input": wc_in, "worst_case_output": max_output_tokens, "attempts": 1}
        if self._ordinary_hold_store is not None and self._account_key:
            return self._budget.claim_before_write(state, claim_id=op_id, **kwargs)
        return self._budget.claim_before_write(state, **kwargs)

    def _rollback_google_pending(self, state, claim, acct, error: BaseException) -> None:
        abort = getattr(self._budget, "abort_unwritten_claim", None)
        if callable(abort):
            abort(state, claim)
        op_id = str(getattr(claim, "claim_id", ""))
        if isinstance(error, PendingWriteDirSyncError) and acct is not None and op_id:
            try:
                self._ordinary_hold_store.remove_pending_send_locked(acct, op_id)
            except (OrdinaryHoldError, OSError):
                with self._lock:
                    self._pending_removals.add(op_id)
        self._latch_in_memory_hold(getattr(error, "code", "hold_store_untrusted"))

    def _record_google_pending(self, model: str, state, claim, acct) -> None:
        entry = PendingSendEntry(
            operation_id=str(getattr(claim, "claim_id", "")),
            launch_id=self._launch_id,
            slot_live_id=self._slot_live_id,
            model=model,
            worst_case_input=claim.worst_case_input,
            worst_case_output=claim.worst_case_output,
            worst_case_units=claim.worst_case_units,
            created_at_unix=int(time.time()),
        )
        try:
            self._ordinary_hold_store.record_pending_send_locked(acct, entry)
        except (OrdinaryHoldError, OSError) as exc:
            self._rollback_google_pending(state, claim, acct, exc)
            raise OrdinaryHoldActiveError(getattr(exc, "code", "hold_store_untrusted"), str(exc)) from None

    @contextmanager
    def _google_write_fence(self, write_ctx: dict[str, object]):
        if self._ordinary_hold_store is None or not self._account_key:
            yield
            return
        try:
            with self._ordinary_hold_store.write_fence(self._account_key, wait=0.5) as acct:
                write_ctx["acct"] = acct
                try:
                    yield
                finally:
                    write_ctx["acct"] = None
        except (OrdinaryHoldLockBusyError, OrdinaryHoldActiveError):
            raise
        except OrdinaryHoldError as exc:
            self._latch_in_memory_hold(exc.code)
            raise OrdinaryHoldActiveError(exc.code, exc.message) from None

    def _turn_or_slot_stopped(self, turn: _GoogleTurnLifecycle) -> bool:
        return turn.ended or self._slot_closed or self._stopped.is_set() or self._revoked.is_set()

    def _abort_ended_turn_claim(self, state, claim, acct) -> None:
        op_id = str(getattr(claim, "claim_id", ""))
        if self._ordinary_hold_store is not None and self._account_key and acct is not None and op_id:
            try:
                self._ordinary_hold_store.remove_pending_send_locked(acct, op_id)
            except (OrdinaryHoldError, OSError):
                with self._lock:
                    self._pending_removals.add(op_id)
        abort = getattr(self._budget, "abort_unwritten_claim", None)
        if callable(abort):
            abort(state, claim)

    def _commit_claim_or_abort(self, turn: _GoogleTurnLifecycle, state, claim, acct) -> None:
        with turn._lock:
            if not self._turn_or_slot_stopped(turn):
                turn.claim = claim
                return
        self._abort_ended_turn_claim(state, claim, acct)
        raise RequestRefused(400, _ERR_SLOT_CLOSED, f"Google slot '{self._snapshot.label}' turn ended before send.")

    def _claim_and_deliver_turn(
        self, peer: socket.socket, model: str, state, turn: _GoogleTurnLifecycle, wc_in: int, send=None,
    ) -> None:
        with turn._lock:
            if self._turn_or_slot_stopped(turn):
                raise RequestRefused(400, _ERR_SLOT_CLOSED, f"Google slot '{self._snapshot.label}' turn ended before send.")
        self._recheck_after_acquire(peer)
        out_limit = self._effective_output_limit(model)
        self._budget.check_claimable(worst_case_units=wc_in + out_limit, attempts=1)
        write_ctx: dict[str, object] = {"acct": None}
        with self._google_write_fence(write_ctx):
            with turn._lock:
                if self._turn_or_slot_stopped(turn):
                    raise RequestRefused(400, _ERR_SLOT_CLOSED, f"Google slot '{self._snapshot.label}' turn ended before send.")
            self._check_ordinary_hold_before_write(write_ctx)
            op_id = secrets.token_hex(16)
            claim = self._claim_google_budget(state, wc_in=wc_in, op_id=op_id, max_output_tokens=out_limit)
            if self._ordinary_hold_store is not None and self._account_key:
                self._record_google_pending(model, state, claim, write_ctx["acct"])
            self._commit_claim_or_abort(turn, state, claim, write_ctx["acct"])
            if send is not None:
                send()

    def _can_reuse_session(self, parsed: _ParsedGoogleRequest) -> bool:
        if (
            parsed.is_auxiliary
            or parsed.trailing_tool_output is not None
            or self._runner is None
            or self._main_session_id is None
        ):
            return False
        if (
            parsed.history_fingerprint != self._committed_fingerprint
            or parsed.instructions_sha256 != self._committed_instructions_sha256
            or parsed.tools_fingerprint != self._committed_tools_fingerprint
        ):
            return False
        wire_budget = 700_000 if parsed.tools_active else 460_000
        return (self._committed_prompt_bytes + len(parsed.newest_text.encode("utf-8")) + 4096) <= wire_budget

    def _matches_open_turn(self, parsed: _ParsedGoogleRequest, ot: _OpenTurn | None) -> bool:
        if ot is None or ot.pending_call is None or parsed.trailing_tool_output is None:
            return False
        expected_fp = _items_fingerprint(list(ot.prior_items) + ot.turn_items_log)
        return (
            parsed.model == ot.model
            and parsed.session_binding == ot.session_binding
            and parsed.instructions_sha256 == ot.instructions_sha256
            and parsed.tools_fingerprint == ot.tools_fingerprint
            and parsed.history_fingerprint == expected_fp
            and parsed.trailing_tool_output.call_id == ot.pending_call.call_id
        )

    def _make_tools_permit(self, ot: _OpenTurn) -> TurnPermit:
        callable_tools = frozenset(_KEY_MCP_PREFIX + t.name for t in ot.active_tools)
        declared_tools = callable_tools | _RESOURCE_TOOL_NAMES
        return TurnPermit(
            expected_model=ot.model,
            allowed_declared_tools=declared_tools,
            allowed_callable_tools=callable_tools,
            allowed_thought_signatures=frozenset(ot.observed_thought_signatures),
            observed_denied_or_unknown_calls=frozenset(ot.observed_denied_or_unknown_calls),
            max_output_tokens=self._effective_output_limit(ot.model),
        )

    def _check_outbound_text_security(self, peer: socket.socket, runner, raw_text: str) -> str:
        normalized = _SURROGATE_RE.sub("\ufffd", raw_text)
        canaries = runner.canaries() if hasattr(runner, "canaries") else ()
        if canaries and contains_secret_canary(normalized.encode("utf-8"), canaries):
            self._handle_canary_fault(peer)
        port = runner.mcp_port() if hasattr(runner, "mcp_port") else None
        return _scrub_sandbox_text(normalized, mcp_port=port)

    def _wait_open_turn_event(
        self, ot: _OpenTurn, cancel: threading.Event, deadline: float,
    ) -> tuple:
        while True:
            if cancel.is_set() or self._slot_closed or self._stopped.is_set() or self._revoked.is_set():
                raise AcpUpstreamError("Turn cancelled")
            if self._clock() >= deadline:
                raise AcpUpstreamError("Standalone Google ACP tool step timed out")
            try:
                return ot.event_queue.get(timeout=0.05)
            except queue.Empty:
                continue

    def _safe_turn_error_message(self, peer: socket.socket, runner, err: BaseException) -> str:
        safe = self._check_outbound_text_security(peer, runner, str(err))
        return f"Google turn failed: {safe}"

    def _raise_step_exception(
        self,
        peer: socket.socket,
        runner,
        exc: BaseException,
        *,
        canary_hit: bool,
        model: str = "",
        tools_active: bool = True,
    ) -> None:
        if canary_hit:
            self._handle_canary_fault(peer)
        if isinstance(exc, OrdinaryHoldActiveError):
            self._retire_runner()
            raise exc
        if isinstance(exc, AcpToolFaultError):
            self._handle_tool_fault(peer)
        if isinstance(exc, AcpAuthExpiredError):
            self._retire_runner()
            raise RequestRefused(
                400,
                "upstream_auth_failed",
                f"Google login expired or revoked for {self._snapshot.label}; run "
                f"`oc-sandbox google disconnect {self._snapshot.label}` and "
                f"`oc-sandbox google connect {self._snapshot.label}`.",
            ) from None
        if isinstance(exc, AcpUpstreamError) and model:
            mapped = self._map_upstream_refusal(exc, model=model, tools_active=tools_active)
            if mapped is not None:
                if not isinstance(exc, AcpModelRejectedError):
                    self._retire_runner()
                raise mapped from None
        if isinstance(exc, (AcpUpstreamError, LiveAcpError, MetadataDestinationError, NativeArtifactError)):
            msg = self._safe_turn_error_message(peer, runner, exc)
            self._retire_runner()
            raise RequestRefused(400, "google_turn_failed", msg) from None
        raise exc

    def _handle_open_turn_event(
        self, peer: socket.socket, ot: _OpenTurn, event: tuple,
    ) -> None:
        kind = event[0]
        if kind == "fault":
            with self._open_turn_lock:
                prev_async = self._async_fault
                self._async_fault = None
            canary_hit = bool(event[2]) or bool(prev_async and prev_async[1])
            runner = ot.runner
            self._abort_open_turn(force_retire=True)
            self._raise_step_exception(
                peer, runner, event[1], canary_hit=canary_hit, model=ot.model, tools_active=bool(ot.active_tools),
            )
        if kind == "tool_call":
            pending: PendingMcpCall = event[1]
            if ot.rounds_used >= _MAX_TOOL_ROUNDS_PER_TURN:
                self._abort_open_turn(force_retire=False)
                raise RequestRefused(
                    400,
                    "tool_round_limit_reached",
                    "Tool loop reached the 200-round safety limit for this turn. Send a follow-up message to continue.",
                )
            commentary = self._check_outbound_text_security(peer, ot.runner, ot.driver.drain_text())
            if commentary:
                ot.turn_items_log.append({"kind": _KEY_MESSAGE, "role": "assistant", "text": commentary})
            ot.turn_items_log.append({
                "kind": _KEY_FUNCTION_CALL,
                "call_id": pending.call_id,
                "name": pending.opencode_name,
                "arguments": pending.arguments_json,
            })
            self._committed_prompt_bytes += len(commentary.encode("utf-8")) + len(pending.arguments_json.encode("utf-8"))
            ot.pending_call = pending
            ot.item_seq += 1
            ot.last_activity = self._clock()
            self._last_activity = ot.last_activity
            self._consecutive_tool_faults = 0
            frames = _format_function_call_sse(
                ot.model, pending, self._next_response_id(), ot.sse_receipt,
                commentary=commentary, item_seq=ot.item_seq,
            )
            self._deliver_sse_frames(peer, frames, history_shortened=ot.history_shortened)
            ot.history_shortened = False
            return
        # kind == "complete"
        final_text = self._check_outbound_text_security(peer, ot.runner, str(event[1]))
        ot.driver.join(timeout=1.0)
        self._clear_open_turn()
        if ot.sse_receipt is None:
            self._retire_runner()
            raise RequestRefused(400, "google_turn_failed", "Google turn failed: Host forwarder observed no upstream inference receipt")
        self._consecutive_tool_faults = 0
        self._last_activity = self._clock()
        ot.turn_items_log.append({"kind": _KEY_MESSAGE, "role": "assistant", "text": final_text})
        self._committed_fingerprint = _items_fingerprint(list(ot.prior_items) + ot.turn_items_log)
        self._committed_prompt_bytes += len(final_text.encode("utf-8"))
        frames = _format_sse_reply(ot.model, final_text, self._next_response_id(), ot.sse_receipt)
        self._deliver_sse_frames(peer, frames, history_shortened=ot.history_shortened)

    def _execute_tool_step(
        self, peer: socket.socket, parsed: _ParsedGoogleRequest, cancel: threading.Event, *, resuming: bool,
    ) -> None:
        self._require_account_not_held()
        if resuming:
            ot = self._open_turn
            assert ot is not None and ot.pending_call is not None and parsed.trailing_tool_output is not None
            consumed = ot.pending_call
            ot.pending_call = None
            ot.turn_items_log.append({
                "kind": _KEY_FUNCTION_CALL_OUTPUT,
                "call_id": parsed.trailing_tool_output.call_id,
                "output": _sanitize_control_chars(parsed.trailing_tool_output.output),
            })
            if ot.runner.remaining_mcp_calls() > 0:
                self._resume_local_sequential_call(peer, ot, consumed, parsed.trailing_tool_output, cancel)
                return
            self._resume_upstream_tool_step(peer, ot, consumed, parsed.trailing_tool_output, cancel)
            return
        self._start_new_tool_turn(peer, parsed, cancel)

    def _resume_local_sequential_call(
        self,
        peer: socket.socket,
        ot: _OpenTurn,
        consumed: PendingMcpCall,
        tool_out: _TrailingToolOutput,
        cancel: threading.Event,
    ) -> None:
        with self._queue_lock:
            self._active_turn_peer = (peer, cancel)
        try:
            ot.runner.set_step_turn(None, None)
            ot.driver.clear_permission_in_flight()
            ot.runner.arm_next_mcp_call()
            consumed.result_text = tool_out.output
            consumed.is_error = tool_out.is_error
            self._committed_prompt_bytes += len(tool_out.output.encode("utf-8"))
            consumed.resume_event.set()
            event = self._wait_open_turn_event(ot, cancel, self._clock() + _TURN_DEADLINE_S)
            self._handle_open_turn_event(peer, ot, event)
        except AcpUpstreamError as err:
            msg = self._safe_turn_error_message(peer, ot.runner, err)
            self._abort_open_turn(force_retire=False)
            raise RequestRefused(400, "google_turn_failed", msg) from None
        finally:
            with self._queue_lock:
                self._active_turn_peer = None

    def _make_internal_renew_fn(
        self, ot: _OpenTurn, accountant: _GoogleStepAccountant, est_wc: int,
    ) -> Callable[[], bool]:
        def _renew() -> bool:
            if ot.internal_retries_used >= _MAX_INTERNAL_ERROR_RETRIES_PER_STEP or ot.rounds_used >= _MAX_TOOL_ROUNDS_PER_TURN:
                return False
            try:
                self._require_account_not_held()
                ot.internal_retries_used += 1
                ot.rounds_used += 1
                ot.sse_receipt = None
                new_permit = self._make_tools_permit(ot)
                claim_fn, settle_fn = accountant.open_call(est_wc, permit=new_permit)
                ot.step_permit = new_permit
                ot.runner.set_step_turn(
                    new_permit,
                    claim_fn,
                    settle_fn=settle_fn,
                    arm_fn=lambda rec: _partition_step_function_calls(ot, rec, renew_fn=_renew),
                )
                return True
            except Exception:
                return False

        return _renew

    def _on_before_resource_deny_for(self, ot: _OpenTurn) -> None:
        if ot.runner.remaining_mcp_calls() > 0:
            return
        if ot.step_permit is not None and not ot.step_permit.closed and ot.step_permit.receipt is None:
            return
        if ot.renew_fn is None or not ot.renew_fn():
            ot.event_queue.put(("fault", AcpUpstreamError("Internal resource denial retry limit reached"), False))

    def _resume_upstream_tool_step(
        self,
        peer: socket.socket,
        ot: _OpenTurn,
        consumed: PendingMcpCall,
        tool_out: _TrailingToolOutput,
        cancel: threading.Event,
    ) -> None:
        est_wc = len(tool_out.output.encode("utf-8")) + _SERVER_OVERHEAD_TOKENS + self._effective_output_limit(ot.model)
        accountant = _GoogleStepAccountant(self, peer, ot.model)
        ot.rounds_used += 1
        ot.internal_retries_used = 0
        ot.sse_receipt = None
        renew_fn = self._make_internal_renew_fn(ot, accountant, est_wc)
        ot.renew_fn = renew_fn
        with self._queue_lock:
            self._active_turn_peer = (peer, cancel)
        exc_info: tuple[object, object, object] = (None, None, None)
        completed = False
        try:
            permit = self._make_tools_permit(ot)
            claim_fn, settle_fn = accountant.open_call(est_wc, permit=permit)
            ot.step_permit = permit
            ot.runner.set_step_turn(
                permit,
                claim_fn,
                settle_fn=settle_fn,
                arm_fn=lambda rec: _partition_step_function_calls(ot, rec, renew_fn=renew_fn),
            )
            ot.driver.clear_permission_in_flight()
            consumed.result_text = tool_out.output
            consumed.is_error = tool_out.is_error
            self._committed_prompt_bytes += len(tool_out.output.encode("utf-8"))
            consumed.resume_event.set()
            event = self._wait_open_turn_event(ot, cancel, self._clock() + _TURN_DEADLINE_S)
            completed = event[0] in ("tool_call", "complete")
            self._handle_open_turn_event(peer, ot, event)
        except AcpUpstreamError as err:
            exc_info = (type(err), err, err.__traceback__)
            mapped = self._map_upstream_refusal(err, model=ot.model, tools_active=bool(ot.active_tools))
            if mapped is not None:
                self._abort_open_turn(force_retire=False)
                raise mapped from None
            msg = self._safe_turn_error_message(peer, ot.runner, err)
            self._abort_open_turn(force_retire=False)
            raise RequestRefused(400, "google_turn_failed", msg) from None
        except BaseException as exc:
            exc_info = (type(exc), exc, exc.__traceback__)
            raise
        finally:
            ot.renew_fn = None
            if ot.step_permit is not None:
                ot.step_permit.close()
                ot.step_permit = None
            with suppress(Exception):
                ot.runner.set_step_turn(None, None)
            with self._queue_lock:
                self._active_turn_peer = None
            accountant.close_call(completed=completed, exc_info=exc_info)

    def _start_new_tool_turn(
        self, peer: socket.socket, parsed: _ParsedGoogleRequest, cancel: threading.Event,
    ) -> None:
        reuse = self._can_reuse_session(parsed)
        prompt_text, shortened = _build_prompt_with_meta(parsed, reuse_session=reuse)
        est_wc = len(prompt_text.encode("utf-8")) + _SERVER_OVERHEAD_TOKENS + self._effective_output_limit(parsed.model)
        accountant = _GoogleStepAccountant(self, peer, str(parsed.model))
        ev_q: queue.Queue = queue.Queue()
        ot: _OpenTurn | None = None
        exc_info: tuple[object, object, object] = (None, None, None)
        completed = False
        with self._queue_lock:
            self._active_turn_peer = (peer, cancel)
        try:
            self._recheck_after_acquire(peer)
            runner = self._ensure_runner()
            deadline = self._clock() + _TURN_DEADLINE_S
            session_id = self._open_turn_session(runner, parsed, reuse, deadline)
            initial_log: list[dict] = []
            if parsed.trailing_tool_output is not None:
                initial_log.append({
                    "kind": _KEY_FUNCTION_CALL_OUTPUT,
                    "call_id": parsed.trailing_tool_output.call_id,
                    "output": _sanitize_control_chars(parsed.trailing_tool_output.output),
                })
            else:
                initial_log.append({"kind": _KEY_MESSAGE, "role": "user", "text": parsed.newest_text})
            ot = _OpenTurn(
                runner=runner,
                session_id=session_id,
                model=str(parsed.model),
                session_binding=parsed.session_binding,
                instructions_sha256=parsed.instructions_sha256,
                tools_fingerprint=parsed.tools_fingerprint,
                active_tools=parsed.active_tools,
                prior_items=parsed.prior_items,
                turn_items_log=initial_log,
                driver=None,
                pending_call=None,
                event_queue=ev_q,
                rounds_used=1,
                last_activity=self._clock(),
                history_shortened=shortened,
            )
            renew_fn = self._make_internal_renew_fn(ot, accountant, est_wc)
            ot.renew_fn = renew_fn
            permit = self._make_tools_permit(ot)
            claim_fn, settle_fn = accountant.open_call(est_wc, permit=permit)
            ot.step_permit = permit

            def _publish_driver(drv: object) -> None:
                ot.driver = drv
                with self._open_turn_lock:
                    self._open_turn = ot

            runner.start_tool_turn(
                session_id=session_id,
                model=str(parsed.model),
                prompt_text=prompt_text,
                deadline=deadline,
                permit=permit,
                claim_budget=claim_fn,
                settle_fn=settle_fn,
                arm_fn=lambda rec: _partition_step_function_calls(ot, rec, renew_fn=renew_fn),
                on_driver_ready=_publish_driver,
                on_tool_call=lambda p: ev_q.put(("tool_call", p)),
                on_complete=lambda txt: ev_q.put(("complete", txt)),
                on_fault=lambda exc: ev_q.put(("fault", exc, False)),
                on_before_resource_deny=lambda: self._on_before_resource_deny_for(ot),
            )
            self._committed_prompt_bytes += len(prompt_text.encode("utf-8"))
            event = self._wait_open_turn_event(ot, cancel, deadline)
            completed = event[0] in ("tool_call", "complete")
            self._handle_open_turn_event(peer, ot, event)
        except AcpModelRejectedError as err:
            exc_info = (type(err), err, err.__traceback__)
            with suppress(Exception):
                ot.runner.revoke_mcp_session()
            with self._runner_lock:
                self._reset_session_binding_locked()
            mapped = self._map_upstream_refusal(err, model=str(parsed.model), tools_active=parsed.tools_active)
            raise mapped from None
        except AcpUpstreamError as err:
            exc_info = (type(err), err, err.__traceback__)
            runner = self._runner
            mapped = self._map_upstream_refusal(err, model=str(parsed.model), tools_active=parsed.tools_active)
            if mapped is not None:
                self._abort_open_turn(force_retire=False)
                raise mapped from None
            msg = self._safe_turn_error_message(peer, runner, err)
            self._abort_open_turn(force_retire=False)
            raise RequestRefused(400, "google_turn_failed", msg) from None
        except (LiveAcpError, MetadataDestinationError, NativeArtifactError) as err:
            exc_info = (type(err), err, err.__traceback__)
            msg = self._safe_turn_error_message(peer, self._runner, err)
            self._retire_runner()
            raise RequestRefused(400, "google_turn_failed", msg) from None
        except BaseException as exc:
            exc_info = (type(exc), exc, exc.__traceback__)
            raise
        finally:
            if ot is not None:
                ot.renew_fn = None
                if ot.step_permit is not None:
                    ot.step_permit.close()
                    ot.step_permit = None
                with suppress(Exception):
                    ot.runner.set_step_turn(None, None)
            with self._queue_lock:
                self._active_turn_peer = None
            accountant.close_call(completed=completed, exc_info=exc_info)

    def _execute_turn(self, peer: socket.socket, parsed: _ParsedGoogleRequest, cancel: threading.Event) -> None:
        self._reap_if_idle()
        self._recheck_after_acquire(peer)
        if parsed.is_auxiliary and self._has_open_turn():
            raise RequestRefused(
                400,
                "auxiliary_turn_busy",
                "Background title/summary request skipped while an interactive tool turn is active.",
            )
        resuming = False
        if not parsed.is_auxiliary:
            with self._open_turn_lock:
                ot = self._open_turn
            if self._matches_open_turn(parsed, ot):
                resuming = True
            elif ot is not None:
                self._abort_open_turn(force_retire=False)
        if resuming or (parsed.tools_active and not parsed.is_auxiliary):
            self._execute_tool_step(peer, parsed, cancel, resuming=resuming)
            return
        self._execute_text_only_turn(peer, parsed, cancel)

    def _commit_text_turn_history(
        self, parsed: _ParsedGoogleRequest, prompt_text: str, clean_text: str,
    ) -> None:
        if parsed.is_auxiliary:
            return
        next_prior = list(parsed.prior_items)
        if parsed.trailing_tool_output is not None:
            next_prior.append({
                "kind": _KEY_FUNCTION_CALL_OUTPUT,
                "call_id": parsed.trailing_tool_output.call_id,
                "output": _sanitize_control_chars(parsed.trailing_tool_output.output),
            })
        else:
            next_prior.append({"kind": _KEY_MESSAGE, "role": "user", "text": parsed.newest_text})
        next_prior.append({"kind": _KEY_MESSAGE, "role": "assistant", "text": clean_text})
        self._committed_fingerprint = _items_fingerprint(next_prior)
        self._committed_prompt_bytes += len(prompt_text.encode("utf-8")) + len(clean_text.encode("utf-8"))

    def _handle_text_only_model_rejected(
        self, parsed: _ParsedGoogleRequest, reuse: bool, err: AcpModelRejectedError,
    ) -> None:
        if not reuse and not parsed.is_auxiliary:
            with self._runner_lock:
                self._reset_session_binding_locked()
        mapped = self._map_upstream_refusal(err, model=str(parsed.model), tools_active=False)
        raise mapped from None

    def _handle_text_only_upstream_error(
        self, peer: socket.socket, runner, err: AcpUpstreamError, *, model: str,
    ) -> None:
        mapped = self._map_upstream_refusal(err, model=model, tools_active=False)
        if mapped is not None:
            self._retire_runner()
            raise mapped from None
        msg = self._safe_turn_error_message(peer, runner, err)
        self._retire_runner()
        raise RequestRefused(400, "google_turn_failed", msg) from None

    def _execute_text_only_turn(self, peer: socket.socket, parsed: _ParsedGoogleRequest, cancel: threading.Event) -> None:
        self._require_account_not_held()
        reuse = self._can_reuse_session(parsed)
        prompt_text, shortened = _build_prompt_with_meta(parsed, reuse_session=reuse)
        out_limit = self._effective_output_limit(parsed.model)
        est_wc = len(prompt_text.encode("utf-8")) + _SERVER_OVERHEAD_TOKENS + out_limit

        with self._budget.attempt(worst_case_units=est_wc, attempts=1) as state:
            self._recheck_after_acquire(peer)
            turn = _GoogleTurnLifecycle()
            with self._lock:
                self._google_active_turns.add(turn)
            with self._queue_lock:
                self._active_turn_peer = (peer, cancel)
            observed_receipt: list[object] = []
            result: LiveAcpTurnResult | None = None
            upstream_completed = False

            def claim_budget(wc_in: int, send=None) -> None:
                self._claim_and_deliver_turn(peer, str(parsed.model), state, turn, wc_in, send)

            try:
                runner = self._ensure_runner()
                deadline = self._clock() + _TURN_DEADLINE_S
                session_id = self._open_turn_session(runner, parsed, reuse, deadline)
                result = self._run_turn_on_runner(
                    runner,
                    session_id,
                    parsed,
                    prompt_text,
                    deadline,
                    cancel,
                    claim_budget,
                    observed_receipt,
                    max_output_tokens=out_limit,
                )
                upstream_completed = True
                clean_text = self._check_outbound_text_security(peer, runner, result.text)
                self._consecutive_tool_faults = 0
                self._last_activity = self._clock()
                self._commit_text_turn_history(parsed, prompt_text, clean_text)
                frames = _format_sse_reply(str(parsed.model), clean_text, self._next_response_id(), result.receipt)
                self._deliver_sse_frames(peer, frames, history_shortened=shortened)
            except OrdinaryHoldLockBusyError:
                if isinstance(state, dict):
                    state["skip_backoff"] = True
                raise
            except OrdinaryHoldActiveError:
                self._retire_runner()
                raise
            except RequestRefused:
                raise
            except AcpToolFaultError:
                self._handle_tool_fault(peer)
            except AcpAuthExpiredError:
                self._retire_runner()
                raise RequestRefused(
                    400,
                    "upstream_auth_failed",
                    f"Google login expired or revoked for {self._snapshot.label}; run "
                    f"`oc-sandbox google disconnect {self._snapshot.label}` and "
                    f"`oc-sandbox google connect {self._snapshot.label}`.",
                ) from None
            except AcpModelRejectedError as err:
                self._handle_text_only_model_rejected(parsed, reuse, err)
            except AcpUpstreamError as err:
                self._handle_text_only_upstream_error(peer, self._runner, err, model=str(parsed.model))
            except (LiveAcpError, MetadataDestinationError, NativeArtifactError) as err:
                msg = self._safe_turn_error_message(peer, self._runner, err)
                self._retire_runner()
                raise RequestRefused(400, "google_turn_failed", msg) from None
            except BaseException as exc:
                if not hasattr(exc, "code"):
                    self._retire_runner()
                raise
            finally:
                with self._queue_lock:
                    self._active_turn_peer = None
                try:
                    self._settle_claimed_turn(str(parsed.model), turn, result, observed_receipt, upstream_completed)
                finally:
                    with self._lock:
                        self._google_active_turns.discard(turn)

    def _handle_canary_fault(self, peer: socket.socket) -> None:
        self._slot_closed = True
        self._trigger_revocation(exclude_peer=peer)
        raise RequestRefused(
            400,
            _ERR_SLOT_CLOSED,
            f"Google slot '{self._snapshot.label}' closed after a secret canary violation.",
        )

    def _handle_tool_fault(self, peer: socket.socket) -> None:
        self._retire_runner()
        self._consecutive_tool_faults += 1
        if self._consecutive_tool_faults >= _MAX_CONSECUTIVE_TOOL_FAULTS:
            self._slot_closed = True
            self._trigger_revocation(exclude_peer=peer)
            raise RequestRefused(
                400,
                _ERR_SLOT_CLOSED,
                f"Google slot '{self._snapshot.label}' closed after 3 consecutive unauthorized tool attempts.",
            )
        raise RequestRefused(
            400,
            "model_tool_fault",
            "Gemini attempted a disabled tool call; the native process was retired. Send a new message to continue.",
        )

    def _deliver_sse_frames(
        self, peer: socket.socket, frames: list[bytes], *, history_shortened: bool = False,
    ) -> None:
        peer.settimeout(5.0)
        headers = sse_response_headers()
        if history_shortened:
            headers = headers[:-2] + b"X-OC-History-Shortened: true\r\n\r\n"
        peer.sendall(headers)
        for frame in frames:
            peer.sendall(encode_chunk(frame))
        peer.sendall(b"0\r\n\r\n")

    def _format_peer_exception(self, exc: Exception) -> bytes | None:
        if isinstance(exc, RequestRefused):
            return format_error_response(exc.status, exc.code, exc.message)
        if isinstance(exc, OrdinaryHoldActiveError):
            msg = (
                f"Google registration '{self._snapshot.label}' is held ({exc.code}). "
                f"Exit OpenCode and run `oc-sandbox google recover-hold {self._snapshot.label}` on the workstation."
            )
            return format_error_response(400, exc.code, msg)
        if isinstance(exc, OrdinaryHoldLockBusyError):
            return format_error_response(503, exc.code, "Ordinary hold state is temporarily busy; retry.")
        if isinstance(exc, OrdinaryHoldError):
            return format_error_response(400, exc.code, "Ordinary hold state unavailable.")
        if isinstance(exc, ProviderIntegrityError):
            return format_error_response(400, exc.code, str(exc) or "Interactive request budget unavailable.")
        if isinstance(exc, BudgetExceededError):
            retry = exc.retry_after if exc.http_status == 429 else None
            return format_error_response(exc.http_status, exc.code, exc.user_message(), retry_after=retry)
        if hasattr(exc, "code"):
            st, code, msg, retry_after = _budget_error_status_and_retry(exc)
            return format_error_response(st, code, msg, retry_after=retry_after)
        if not isinstance(exc, (EOFError, OSError)):
            return format_error_response(400, "google_broker_error", "Google request failed.")
        return None

    def _handle_peer(self, peer: socket.socket) -> None:
        cancel = threading.Event()
        with self._lock:
            self._client_arrivals.pop(peer, None)
            self._register_peer_cancel(cancel)
        try:
            raw = self._read_peer_request(peer)
            if raw is None:
                return
            parsed = parse_google_responses_request(
                raw,
                expected_token=self._worker_token,
                allowed_models=self._allowed_models,
                expected_port=self._expected_port,
                allow_tools=self._allow_tools,
                model_tools_supported=lambda m: self._model_spec(m).tools,
            )
            if parsed.route == "models":
                peer.sendall(format_models_response(self._models))
                return
            with self._acquire_turn_slot():
                self._execute_turn(peer, parsed, cancel)
        except Exception as exc:
            reply = self._format_peer_exception(exc)
            if reply is not None:
                with suppress(OSError):
                    peer.sendall(reply)
        finally:
            with self._lock:
                self._cancels.pop(cancel, None)
                with suppress(OSError):
                    peer.shutdown(socket.SHUT_RDWR)
                with suppress(OSError):
                    peer.close()
                self._clients.pop(peer, None)


def _default_profile_loader() -> dict[str, GoogleProfileSnapshot]:
    expected = pinned_build_digest()
    try:
        inventory = RegistrationJournal.list_labels()
        home = _account_home()
    except (RegistrationUnavailable, OSError):
        return {}
    profiles_root = home / _LOCAL_DIR / "state" / "oc-sandbox" / "google" / "profiles"
    ready: dict[str, GoogleProfileSnapshot] = {}
    for label in inventory.valid:
        journal = RegistrationJournal(label)
        try:
            st = journal.status()
            if st is None or st.phase is not Phase.COLD_RETIREMENT_OBSERVED or st.build_digest != expected:
                continue
            catalog = journal.read_historical_catalog(expected_build_digest=expected, deadline=time.monotonic() + 2.0)
        except (RegistrationUnavailable, OSError):
            continue
        raw_specs = (
            catalog.resolved_specs()
            if hasattr(catalog, "resolved_specs")
            else tuple(CatalogModelSpec(id=m) for m in catalog.models)
        )
        specs = tuple(s for s in raw_specs if is_valid_model_slug(s.id))
        models = tuple(s.id for s in specs)
        if models:
            ready[label] = GoogleProfileSnapshot(
                label=label,
                generation=st.generation,
                build_digest=st.build_digest,
                models=models,
                profile_dir=profiles_root / st.generation,
                account_hold_key=st.account_hold_key,
                model_specs=specs,
                record_mtime_ns=st.record_mtime_ns,
            )
    return ready


def _active_clients(broker: SessionBroker) -> bool:
    with broker._lock:
        return bool(broker._clients)


def _build_slot_handle(preflight: InstancePreflight, index: int, port: int, job: _SessionJob, broker, release: _SlotReleaseGate) -> SlotHandle:
    route = preflight.spec.qualified_name

    def relay_args(spec: dict) -> list[str]:
        return _build_relay_args(spec, job, slot_index=index, port=port, provider_label=route)

    return SlotHandle(
        slot_index=index,
        scoped_id=preflight.spec.scoped_id,
        provider_label=route,
        port=port,
        job=job,
        broker=broker,
        lease=job.lease,
        build_relay_args=relay_args,
        mark_relay_created=release.mark_relay_created,
        confirm_relay_removed=release.confirm_relay_removed,
        authorize_lease_release=release.authorize_release,
        deny_lease_release=release.deny_release,
        bind_release_authority=release.bind_authority,
        lease_release_confirmed=release.is_release_confirmed,
        relay_paths=RelayMountPaths(job.source_dir, job.provider_socket, job.grant, job.proof_file),
        revoke_grant=job.revoke,
        close_broker=broker.close,
        activate_route=job.activate,
        route_state=lambda: OpenAISessionAdapter._job_route_state(job),
        is_revoked=broker._revoked.is_set,
        has_active_clients=lambda: _active_clients(broker),
    )


class GoogleSessionAdapter:
    """Qualified text-only Google ACP adapter joining the plain multi-provider launcher."""

    kind: ProviderId = "google"
    requires_prepared_grant: bool = False

    def __init__(
        self,
        *,
        profile_loader: Callable[[], dict[str, GoogleProfileSnapshot]] | None = None,
        runner_factory: Callable[[GoogleProfileSnapshot], object] | None = None,
        expected_build_digest: Callable[[], str] | None = None,
        status_checker: Callable[[str], object] | None = None,
        hold_state_dir: Path | None = None,
        idle_reap_s: float = _DEFAULT_IDLE_REAP_S,
    ):
        self._profile_loader = profile_loader or _default_profile_loader
        self._runner_factory = runner_factory or _LiveAgyProcessRunner
        self._expected_digest = expected_build_digest or pinned_build_digest
        self._status_checker = status_checker
        self._hold_state_dir = Path(hold_state_dir) if hold_state_dir is not None else None
        self._idle_reap_s = idle_reap_s

    def _make_hold_store(self) -> OrdinaryHoldStore:
        home = _account_home()
        state_dir = self._hold_state_dir if self._hold_state_dir is not None else (
            home / _LOCAL_DIR / "state" / "oc-sandbox" / "google"
        )
        return OrdinaryHoldStore(state_dir, "google", sandbox_root=home / "opencode-sandbox")

    def _inspect_account_revocation(
        self, instance: ProviderInstanceSpec, snap: GoogleProfileSnapshot,
    ) -> InstancePreflight | None:
        try:
            revoked = is_registration_revoked(
                snap.account_hold_key,
                snap.generation,
                snap.record_mtime_ns,
                state_root=self._hold_state_dir,
            )
        except RegistrationUnavailable:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy="google account revocation state requires inspection",
            )
        if revoked is None:
            return None
        prefix = "sign in again" if revoked.state == "revoked" else "may need sign in again"
        reason = (
            f"account OAuth access was revoked via {revoked.trigger_label}"
            if revoked.state == "revoked"
            else f"revocation was attempted via {revoked.trigger_label}"
        )
        safe_label = instance.label if is_valid_instance_label(instance.label) else _FALLBACK_LABEL
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.NEEDS_VERIFY,
            route_policy=(
                f"{prefix} ({reason}; run `oc-sandbox google disconnect {safe_label} --local-only` "
                f"and `oc-sandbox google connect {safe_label}`)"
            ),
        )

    def _inspect_ordinary_hold(
        self, instance: ProviderInstanceSpec, account_key: str,
    ) -> InstancePreflight | None:
        store = self._make_hold_store()
        try:
            insp = store.inspect_account(account_key)
        except OrdinaryHoldLockBusyError:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy="hold_lock_busy: another hold check is in progress; try again",
            )
        if not insp.held:
            return None
        safe_label = instance.label if is_valid_instance_label(instance.label) else _FALLBACK_LABEL
        recovery_cmd = f"oc-sandbox google recover-hold {safe_label}" if insp.recoverable else ""
        detail = insp.detail
        if insp.reason == "hold_store_untrusted":
            detail = (
                f"inspect permissions on {store.root} before launching — "
                "per-label recover-hold cannot repair the shared directory"
            )
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.HELD,
            ordinary_hold=OrdinaryHoldSummary(
                provider="google",
                reason=insp.reason,
                digest=insp.digest,
                recovery_command=recovery_cmd,
                detail=detail,
            ),
        )

    def _safe_load_profiles(self) -> tuple[dict[str, GoogleProfileSnapshot], bool]:
        try:
            return self._profile_loader(), True
        except (RegistrationUnavailable, OSError):
            return {}, False

    def is_qualified(self, auth_mode: str, placement: str) -> bool:
        return auth_mode == "subscription" and placement == "sandbox"

    def active_label(self) -> str | None:
        snapshots, ok = self._safe_load_profiles()
        if not ok:
            return None
        labels = sorted(snapshots)
        return labels[0] if len(labels) == 1 else None

    def selection_state(self) -> PersistedSelection:
        label = self.active_label()
        if label is not None:
            return PersistedSelection(SelectionState.SELECTED, label=label)
        return PersistedSelection(SelectionState.UNSET)

    def discover_instances(self) -> tuple[ProviderInstanceSpec, ...]:
        snapshots, ok = self._safe_load_profiles()
        if not ok:
            return ()
        return tuple(
            ProviderInstanceSpec(kind="google", label=label, enabled=True, auth_mode="subscription")
            for label in sorted(snapshots)
            if is_valid_instance_label(label)
        )

    @staticmethod
    def _label_exists_but_unready(label: str) -> bool:
        try:
            st = RegistrationJournal(label).status()
        except (RegistrationUnavailable, OSError):
            return True
        return st is not None

    def _preflight_snapshot_issue(
        self, instance: ProviderInstanceSpec, snap: GoogleProfileSnapshot,
    ) -> InstancePreflight | None:
        safe_label = instance.label if is_valid_instance_label(instance.label) else _FALLBACK_LABEL
        if snap.build_digest != self._expected_digest():
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=(
                    f"build_digest_mismatch: Google registration '{safe_label}' was enrolled with a different "
                    f"build; sign in again: `oc-sandbox google connect {safe_label}`"
                ),
            )
        if not snap.models:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=(
                    f"empty_model_catalog: Google registration '{safe_label}' has no saved models; "
                    f"sign in again: `oc-sandbox google connect {safe_label}`"
                ),
            )
        if not _is_valid_account_hold_key(snap.account_hold_key):
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=(
                    f"invalid_account_hold_key: reconnect needed: run `oc-sandbox google disconnect {safe_label}` "
                    f"and `oc-sandbox google connect {safe_label}`"
                ),
            )
        held = self._inspect_ordinary_hold(instance, snap.account_hold_key)
        if held is not None:
            return held
        return self._inspect_account_revocation(instance, snap)

    def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
        if instance.kind != "google" or not instance.enabled or not self.is_qualified(instance.auth_mode, "sandbox"):
            return InstancePreflight(spec=instance, readiness=ReadinessState.UNQUALIFIED)
        if self._profile_loader is _default_profile_loader:
            try:
                RegistrationJournal.list_labels()
            except (RegistrationUnavailable, OSError):
                return InstancePreflight(
                    spec=instance,
                    readiness=ReadinessState.NEEDS_VERIFY,
                    route_policy=(
                        "registration_store_unavailable: Google registration storage could not be read; "
                        "run `oc-sandbox google status`"
                    ),
                )
        snapshots, ok = self._safe_load_profiles()
        if not ok:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=(
                    "profile_load_failed: Google profile data could not be loaded; "
                    "run `oc-sandbox google status`"
                ),
            )
        snap = snapshots.get(instance.label)
        if snap is None:
            if self._profile_loader is _default_profile_loader and self._label_exists_but_unready(instance.label):
                safe_label = instance.label if is_valid_instance_label(instance.label) else _FALLBACK_LABEL
                return InstancePreflight(
                    spec=instance,
                    readiness=ReadinessState.NEEDS_VERIFY,
                    route_policy=(
                        f"registration_incomplete: Google sign-in for '{safe_label}' is not finished; "
                        "run `oc-sandbox google status`"
                    ),
                )
            return InstancePreflight(spec=instance, readiness=ReadinessState.DISCONNECTED)
        issue = self._preflight_snapshot_issue(instance, snap)
        if issue is not None:
            return issue
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.READY,
            models=snap.models,
            route_policy="subscription (sandbox tools; no verified spending ceiling)",
            handle=snap,
        )

    def provider_config_entry(
        self,
        preflight: InstancePreflight,
        *,
        port: int,
        worker_token: str,
        display_label: str | None = None,
        proof_hardened: bool = False,
    ) -> dict:
        label = display_label or preflight.spec.label
        snap = preflight.handle if isinstance(preflight.handle, GoogleProfileSnapshot) else None
        models_cfg: dict[str, dict] = {}
        for model in preflight.models:
            spec = snap.spec_for_model(model) if snap is not None else CatalogModelSpec(id=model)
            models_cfg[model] = {
                "name": f"{model} - {label}",
                "capabilities": {
                    "tools": (not proof_hardened) and spec.tools,
                    "input": ["text"],
                    "output": ["text"],
                },
                "limit": {
                    "context": spec.context_limit,
                    "output": min(spec.output_limit, _MAX_OUTPUT_TOKENS),
                },
            }
        return {
            "name": expected_provider_display_name(preflight, label),
            "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token, "store": False},
            "models": models_cfg,
        }

    def _resolve_slot_hold(
        self, snap: GoogleProfileSnapshot, *, discovery_only: bool, request_budget: object,
    ) -> tuple[OrdinaryHoldStore | None, str | None]:
        if not _is_valid_account_hold_key(snap.account_hold_key):
            raise ProviderIntegrityError(
                "google_reconnect_needed",
                f"Google registration '{snap.label}' is missing its shared account hold key; "
                f"reconnect with `oc-sandbox google disconnect {snap.label}` and "
                f"`oc-sandbox google connect {snap.label}`.",
            )
        if discovery_only:
            return None, None
        if request_budget is None:
            raise ProviderIntegrityError(
                "missing_request_budget",
                "Interactive Google slot requires a launch request budget.",
            )
        store = self._make_hold_store()
        try:
            insp = store.inspect_account(snap.account_hold_key)
        except OrdinaryHoldLockBusyError as exc:
            raise ProviderIntegrityError(exc.code, exc.message) from None
        if insp.held:
            raise ProviderIntegrityError(insp.reason, f"Google account is held ({insp.reason}).")
        bind = getattr(request_budget, "bind_account_key", None)
        if callable(bind):
            bind(snap.account_hold_key)
        return store, snap.account_hold_key

    def _verify_slot_catalog_after_lock(self, snap: GoogleProfileSnapshot) -> None:
        """Re-verify terminal phase, absence of cold custody files, and catalog match after LOCK_SH."""
        journal = RegistrationJournal(snap.label)
        try:
            st = journal.status()
            if (
                st is None
                or st.phase is not Phase.COLD_RETIREMENT_OBSERVED
                or st.generation != snap.generation
                or st.build_digest != snap.build_digest
                or st.account_hold_key != snap.account_hold_key
            ):
                raise ProviderIntegrityError(
                    "google_catalog_changed",
                    f"Google registration '{snap.label}' changed before launch; retry.",
                )
            if is_registration_revoked(
                st.account_hold_key, st.generation, st.record_mtime_ns, state_root=self._hold_state_dir
            ) is not None:
                raise ProviderIntegrityError(
                    "google_account_revoked",
                    f"Google registration '{snap.label}' was revoked before launch; reconnect.",
                )
            catalog = journal.read_historical_catalog(
                expected_build_digest=snap.build_digest, deadline=time.monotonic() + 2.0
            )
        except (RegistrationUnavailable, OSError) as exc:
            raise ProviderIntegrityError(
                "google_catalog_changed",
                f"Google registration '{snap.label}' is unavailable or refreshing ({exc}).",
            ) from None
        raw_specs = (
            catalog.resolved_specs()
            if hasattr(catalog, "resolved_specs")
            else tuple(CatalogModelSpec(id=m) for m in catalog.models)
        )
        live_specs = tuple(s for s in raw_specs if is_valid_model_slug(s.id))
        live_models = tuple(s.id for s in live_specs)
        if live_models != snap.models or (snap.model_specs and live_specs != snap.model_specs):
            raise ProviderIntegrityError(
                "google_catalog_changed",
                f"Google registration '{snap.label}' model catalog changed before launch; retry.",
            )

    @contextmanager
    def _acquire_slot_session_lock(self, snap: GoogleProfileSnapshot, *, discovery_only: bool):
        if discovery_only:
            yield
            return
        try:
            with google_account_session_lock(
                str(snap.account_hold_key), shared=True, state_dir=self._hold_state_dir
            ):
                if self._profile_loader is _default_profile_loader:
                    self._verify_slot_catalog_after_lock(snap)
                yield
        except AccountSessionBusy as exc:
            raise ProviderIntegrityError("google_account_busy", str(exc)) from None
        except RegistrationUnavailable as exc:
            raise ProviderIntegrityError("google_session_lock_unavailable", str(exc)) from None

    @contextmanager
    def _open_slot_impl(
        self,
        preflight: InstancePreflight,
        *,
        slot_index: int,
        slot_root: Path,
        port: int,
        worker_token: str,
        acknowledged_exposure_digest: str | None,
        on_revoke: Callable[[int], None],
        request_budget=None,
        discovery_only: bool = False,
    ):
        snap = preflight.handle
        if not isinstance(snap, GoogleProfileSnapshot) or preflight.readiness is not ReadinessState.READY:
            raise ProviderIntegrityError("google_slot_invalid", "Missing verified Google preflight snapshot.")
        ordinary_hold_store, account_key = self._resolve_slot_hold(
            snap, discovery_only=discovery_only, request_budget=request_budget,
        )
        with self._acquire_slot_session_lock(snap, discovery_only=discovery_only):
            slot_root.mkdir(mode=0o700, exist_ok=True)
            job = _SessionJob(slot_root, "inc_" + secrets.token_hex(16))
            job.prepare(config_payload=None)
            release = _SlotReleaseGate()
            broker = None
            try:
                def _snapshot_status(label: str):
                    cur = self._safe_load_profiles()[0].get(label)
                    if cur is None:
                        return None
                    return _SnapshotRegStatus(cur.generation, Phase.COLD_RETIREMENT_OBSERVED, cur.build_digest)

                checker = self._status_checker
                if checker is None:
                    checker = _default_status_check if self._profile_loader is _default_profile_loader else _snapshot_status
                broker = GoogleTextSessionBroker(
                    snapshot=snap,
                    runner_factory=self._runner_factory,
                    request_budget=request_budget,
                    idle_reap_s=self._idle_reap_s,
                    allow_tools=not discovery_only,
                    socket_path=job.provider_socket,
                    relay_proof=job.relay_proof,
                    worker_token=worker_token,
                    lease=job.lease,
                    connection=_GoogleSlotConnection(snap, status_checker=checker),
                    binding=snap,
                    models=preflight.models,
                    profile_label=snap.label,
                    expected_port=port,
                    policy=SessionPolicy(
                        acknowledged_exposure_digest=acknowledged_exposure_digest,
                        on_revoke=lambda: on_revoke(slot_index),
                        job_incarnation=job.incarnation,
                        request_budget=request_budget,
                        ordinary_hold_store=ordinary_hold_store,
                        account_key=account_key,
                        hold_on_ambiguity=False,
                    ),
                )
                broker.start()
                yield _build_slot_handle(preflight, slot_index, port, job, broker, release)
            finally:
                try:
                    job.revoke()
                finally:
                    if broker is not None:
                        broker.close()
                if release.allows_release():
                    release.record_outcome("removed")

    def open_slot(
        self,
        preflight: InstancePreflight,
        *,
        slot_index: int,
        slot_root: Path,
        port: int,
        worker_token: str,
        acknowledged_exposure_digest: str | None,
        on_revoke: Callable[[int], None],
        request_budget=None,
    ):
        return self._open_slot_impl(
            preflight,
            slot_index=slot_index,
            slot_root=slot_root,
            port=port,
            worker_token=worker_token,
            acknowledged_exposure_digest=acknowledged_exposure_digest,
            on_revoke=on_revoke,
            request_budget=request_budget,
            discovery_only=False,
        )

    def open_discovery_slot(
        self,
        preflight: InstancePreflight,
        *,
        slot_index: int,
        slot_root: Path,
        port: int,
        worker_token: str,
        acknowledged_exposure_digest: str | None,
        on_revoke: Callable[[int], None],
        request_budget=None,
    ):
        return self._open_slot_impl(
            preflight,
            slot_index=slot_index,
            slot_root=slot_root,
            port=port,
            worker_token=worker_token,
            acknowledged_exposure_digest=acknowledged_exposure_digest,
            on_revoke=on_revoke,
            request_budget=request_budget,
            discovery_only=True,
        )
