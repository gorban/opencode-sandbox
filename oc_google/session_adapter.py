"""Production Google ACP text-only session adapter for the multi-provider sandbox launcher."""

from collections.abc import Callable
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import ssl
import stat
import threading
import time

from oc_openai.connection import ConnectionError as OpenAIConnectionError
from oc_openai.connection_state import decode_json
from oc_openai.session_adapter import OpenAISessionAdapter, _SlotReleaseGate
from oc_openai.session_broker import SessionBroker, SessionPolicy, _SessionJob, _build_relay_args
from oc_openai.session_protocol import (
    MAX_INPUT_ITEMS,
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

from .live_acp_client import (
    AcpAuthExpiredError,
    AcpToolFaultError,
    LiveAcpClient,
    LiveAcpError,
    LiveAcpTurnResult,
)
from .metadata_destination import MetadataDestinationError, MetadataRoute, exchange, exchange_inference_sse
from .metadata_ingress import (
    InferenceGateState,
    MetadataIngressError,
    TurnPermit,
    read_inference_request,
    validate_inference_request_body,
)
from .native_artifacts import NativeArtifactError, _DIRECTORY, _rmtree_owned_fd, ensure_verified_build, pinned_build_digest
from .native_namespace import prepare_inference_namespace
from .native_peer import NativePeerError, admit_native_peer
from .native_service import _run_service, read_host_cgroup
from .registration import Phase, RegistrationBusy, RegistrationJournal, RegistrationUnavailable


_MAX_NEWEST_MESSAGE_BYTES = 65_536
_MAX_COMBINED_PROMPT_BYTES = 393_216
_MAX_WAIT_QUEUE = 3
_TURN_QUEUE_WAIT_S = 60.0
_TURN_DEADLINE_S = 180.0
_DEFAULT_IDLE_REAP_S = 900.0
_MAX_CONSECUTIVE_TOOL_FAULTS = 3
_MAX_OUTPUT_TOKENS = 65_535
_SERVER_OVERHEAD_TOKENS = 16_384
_FIXED_INSTRUCTIONS = "You are answering a text-only turn in OpenCode; tools are disabled for this model."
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
_CONNECT_RE = re.compile(rb"CONNECT ([a-z0-9.-]+):443 HTTP/1\.1\r\nHost: \1:443\r\n\r\n\Z")
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


def _is_valid_account_hold_key(value: object) -> bool:
    return type(value) is str and _HEX64_RE.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class GoogleProfileSnapshot:
    """Verified local registration metadata needed to launch one Google text slot."""

    label: str
    generation: str
    build_digest: str
    models: tuple[str, ...]
    profile_dir: Path
    account_hold_key: str | None = None


@dataclass(frozen=True, slots=True)
class _ParsedGoogleRequest:
    route: str
    model: str | None = None
    newest_text: str = ""
    prior_items: tuple[dict, ...] = ()
    history_fingerprint: str = ""
    is_auxiliary: bool = False
    auxiliary_instructions: str = ""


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


def _strip_slash_prefixes(text: str) -> str:
    cur = text
    while True:
        nxt = cur.lstrip().lstrip("\ufeff")
        if nxt == cur:
            return cur
        cur = nxt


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
        key = name.strip().lower()
        if not colon or key in headers:
            raise RequestRefused(400, "invalid_request", "Invalid HTTP header.")
        headers[key] = value.strip()
    return headers


def _parse_http_head(raw: bytes, expected_token: str, expected_port: int) -> tuple[str, bytes]:
    head, sep, body = raw.partition(_HEADER_DELIM)
    if not sep or len(head) > MAX_INTERACTIVE_HEADER:
        raise RequestRefused(400, "invalid_request", "Malformed HTTP request.")
    req_line, *lines = head.split(b"\r\n")
    parts = req_line.split(b" ")
    if len(parts) != 3 or parts[2] != b"HTTP/1.1":
        raise RequestRefused(400, "invalid_request", "Unsupported HTTP version.")
    method, target = parts[0], parts[1]
    headers = _parse_header_map(lines)
    expected_host = f"127.0.0.1:{expected_port}".encode("ascii")
    if headers.get(b"host") != expected_host:
        raise RequestRefused(400, "invalid_host", "Unexpected Host header.")
    auth = headers.get(b"authorization", b"")
    if not auth.startswith(b"Bearer ") or not hmac.compare_digest(auth[7:].decode("ascii", "ignore"), expected_token):
        raise RequestRefused(401, "unauthorized", "Invalid worker token.")
    if method == b"GET" and target == b"/v1/models":
        return "models", b""
    if method != b"POST" or target != b"/v1/responses":
        raise RequestRefused(404, "not_found", "Unsupported route.")
    if len(body) > MAX_INTERACTIVE_BODY:
        raise RequestRefused(400, "message_too_large", "Request body exceeds 4 MiB limit.")
    return "responses", body


def _normalize_prior_item(raw: object) -> dict | None:
    if not isinstance(raw, dict) or type(raw) is not dict:
        raise RequestRefused(400, "invalid_request", "Invalid input item.")
    kind = raw.get("type", "message")
    if kind == "reasoning":
        return None
    if kind == "message":
        role = raw.get("role")
        if role not in ("user", "assistant", "developer", "system"):
            raise RequestRefused(400, "invalid_request", "Invalid message role.")
        return {"kind": "message", "role": role, "text": _extract_content_text(raw.get("content"))}
    if kind == "function_call":
        return {
            "kind": "function_call",
            "call_id": str(raw.get("call_id", "")),
            "name": str(raw.get("name", "")),
            "arguments": _sanitize_control_chars(str(raw.get("arguments", ""))),
        }
    if kind == "function_call_output":
        out = raw.get("output", "")
        text = out if type(out) is str else _extract_content_text(out)
        return {
            "kind": "function_call_output",
            "call_id": str(raw.get("call_id", "")),
            "output": _sanitize_control_chars(text),
        }
    raise RequestRefused(400, "unsupported_input_item", "Unsupported input item type.")


def parse_google_responses_request(
    raw: bytes,
    *,
    expected_token: str,
    allowed_models: frozenset[str],
    expected_port: int,
) -> _ParsedGoogleRequest:
    """Validate an OpenCode v2.3.0 Responses request for Google text-only turns."""
    route, body = _parse_http_head(raw, expected_token, expected_port)
    if route == "models":
        return _ParsedGoogleRequest(route="models")
    try:
        obj = decode_json(body.decode("utf-8"))
    except (ValueError, RecursionError):
        raise RequestRefused(400, "invalid_json", "Invalid JSON request body.") from None
    if type(obj) is not dict or not obj.keys() <= _REQUEST_ALLOWED_KEYS:
        raise RequestRefused(400, "invalid_request", "Unexpected request fields.")
    model = obj.get("model")
    if type(model) is not str or model not in allowed_models:
        raise RequestRefused(400, "unknown_model", "Requested model is not available on this Google slot.")
    items = obj.get("input")
    if type(items) is not list or not 1 <= len(items) <= MAX_INPUT_ITEMS:
        raise RequestRefused(400, "invalid_input", "Request input must contain 1..512 items.")
    newest_raw = items[-1]
    if type(newest_raw) is not dict or newest_raw.get("type", "message") != "message":
        raise RequestRefused(400, "invalid_input", "Latest input item must be a message.")
    newest_text = _extract_content_text(newest_raw.get("content"))
    if _strip_slash_prefixes(newest_text).startswith("/"):
        raise RequestRefused(
            400,
            "slash_command_blocked",
            "Slash commands are blocked on Google text turns so native ACP commands cannot run.",
        )
    if len(newest_text.encode("utf-8")) > _MAX_NEWEST_MESSAGE_BYTES:
        raise RequestRefused(400, "message_too_large", "Latest message exceeds the 64 KiB Google text limit.")
    prior = [norm for item in items[:-1] if (norm := _normalize_prior_item(item)) is not None]
    fingerprint = hashlib.sha256(
        json.dumps(prior, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    raw_instructions = obj.get("instructions") if type(obj.get("instructions")) is str else ""
    is_aux = _is_auxiliary_turn(obj, raw_instructions, items)
    return _ParsedGoogleRequest(
        route="responses",
        model=model,
        newest_text=newest_text,
        prior_items=tuple(prior),
        history_fingerprint=fingerprint,
        is_auxiliary=is_aux,
        auxiliary_instructions=raw_instructions[:2048] if is_aux else "",
    )


def _format_prior_entry(entry: dict) -> str:
    kind = entry["kind"]
    if kind == "message":
        role_map = {"user": "User", "assistant": "Assistant", "developer": "Context", "system": "Context"}
        return f"[{role_map[entry['role']]}]: {entry['text']}"
    if kind == "function_call":
        return f"[Prior tool call ({entry['name']}, id={entry['call_id']})]: {entry['arguments']}"
    return f"[Prior tool result (id={entry['call_id']})]: {entry['output']}"


def _render_full_prompt(prior: list[dict], newest_text: str, *, header_note: str, instructions: str) -> str:
    parts: list[str] = [_CURRENT_USER_PREFIX, instructions, "\n"]
    if header_note:
        parts.append(header_note)
    if prior:
        parts.append("[Prior conversation]\n")
        for entry in prior:
            parts.append(_format_prior_entry(entry))
            parts.append("\n")
    parts.append("[Current message]\n")
    parts.append(newest_text)
    return "".join(parts)


def _shorten_field(items: list[dict], kind: str, field_name: str, overflow: int) -> tuple[int, bool]:
    candidates = [
        (len(item[field_name].encode("utf-8")), idx)
        for idx, item in enumerate(items)
        if item["kind"] == kind
    ]
    candidates.sort(key=lambda pair: (-pair[0], pair[1]))
    shortened = False
    for size, idx in candidates:
        if overflow <= 0:
            break
        marker = f"[OC_PRIOR_TOOL_OUTPUT_SHORTENED original_bytes={size}]"
        if size <= len(marker):
            continue
        items[idx] = {**items[idx], field_name: marker}
        overflow -= size - len(marker)
        shortened = True
    return overflow, shortened


def build_prompt_for_turn(parsed: _ParsedGoogleRequest, *, reuse_session: bool) -> str:
    """Build either a fast-path prompt or a bounded 384 KiB full-history prompt."""
    if reuse_session and not parsed.is_auxiliary:
        return _CURRENT_USER_PREFIX + parsed.newest_text
    instructions = parsed.auxiliary_instructions if parsed.is_auxiliary else _FIXED_INSTRUCTIONS
    prior = [dict(item) for item in parsed.prior_items]
    prompt = _render_full_prompt(prior, parsed.newest_text, header_note="", instructions=instructions)
    overflow = len(prompt.encode("utf-8")) - _MAX_COMBINED_PROMPT_BYTES
    if overflow <= 0:
        return prompt
    overflow += len(_SHORTENED_HEADER.encode("utf-8"))
    overflow, shortened_out = _shorten_field(prior, "function_call_output", "output", overflow)
    shortened_call = False
    if overflow > 0:
        overflow, shortened_call = _shorten_field(prior, "function_call", "arguments", overflow)
    note = _SHORTENED_HEADER if (shortened_out or shortened_call) else ""
    prompt = _render_full_prompt(prior, parsed.newest_text, header_note=note, instructions=instructions)
    if len(prompt.encode("utf-8")) > _MAX_COMBINED_PROMPT_BYTES:
        raise RequestRefused(400, "message_too_large", "Conversation history exceeds the 384 KiB Google prompt limit.")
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


def _format_sse_reply(model: str, text: str, response_id: str, receipt) -> list[bytes]:
    usage_dict = {
        "input_tokens": receipt.prompt_tokens or 0,
        "output_tokens": receipt.output_tokens or 0,
        "total_tokens": (receipt.prompt_tokens or 0) + (receipt.output_tokens or 0),
    }
    resp = {"id": response_id, "status": "in_progress", "model": model}
    item_id = f"msg_{response_id}"
    item = {"id": item_id, "type": "message", "role": "assistant", "status": "in_progress", "content": []}
    part = {"type": "output_text", "text": text}
    pos = {"item_id": item_id, "output_index": 0, "content_index": 0}
    done = {**item, "status": "completed", "content": [part]}
    events = (
        ("response.created", {"type": "response.created", "response": resp}),
        ("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": item}),
        ("response.content_part.added", {"type": "response.content_part.added", **pos, "part": {**part, "text": ""}}),
        ("response.output_text.delta", {"type": "response.output_text.delta", **pos, "delta": text}),
        ("response.output_text.done", {"type": "response.output_text.done", **pos, "text": text}),
        ("response.content_part.done", {"type": "response.content_part.done", **pos, "part": part}),
        ("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": done}),
        ("response.completed", {"type": "response.completed", "response": {**resp, "status": "completed", "output": [done], "usage": usage_dict}}),
    )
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

    def __init__(self, *, sock_dir: Path, cert: Path, key: Path, gate: InferenceGateState):
        self._sock_dir = sock_dir
        self._gate = gate
        self._stop = threading.Event()
        self._permit_lock = threading.Lock()
        self._active_permit: TurnPermit | None = None
        self._active_claim_fn: Callable[[int], None] | None = None
        self._expected_group: bytes | None = None
        self._cgroup_ready = threading.Event()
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

    def set_turn(self, permit: TurnPermit | None, claim_fn: Callable[[int], None] | None) -> None:
        with self._permit_lock:
            self._active_permit = permit
            self._active_claim_fn = claim_fn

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
        buffered = _PrefixedStream(stream, prefix)
        req = read_inference_request(buffered, route=route, deadline=time.monotonic() + 25.0)
        if route is MetadataRoute.STREAM_GENERATE_CONTENT:
            self._handle_inference_call(stream, req)
            return
        if not self._gate.admit_metadata(route):
            stream.sendall(self._gate.forbidden_response())
            return
        reply = exchange(route, authorization=req.authorization, body=req.body, deadline=time.monotonic() + 25.0, deliver=lambda send: send())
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

    def _handle_inference_call(self, stream, req) -> None:
        with self._permit_lock:
            permit = self._active_permit
            claim_fn = self._active_claim_fn
        if permit is None or not permit.claim_call():
            stream.sendall(self._gate.forbidden_response())
            return
        try:
            reencoded, wc_in = validate_inference_request_body(
                req.body, expected_model=permit.expected_model, secret_canaries=self._gate.canaries(),
            )
        except MetadataIngressError:
            permit.refused_validation = True
            stream.sendall(self._gate.forbidden_response())
            return

        def deliver(send):
            if claim_fn is not None:
                claim_fn(wc_in, send)
            else:
                send()

        try:
            receipt = exchange_inference_sse(
                authorization=req.authorization, body=reencoded, deadline=time.monotonic() + 170.0, deliver=deliver,
            )
        except Exception as err:
            permit.claim_error = err
            stream.sendall(self._gate.forbidden_response())
            return
        permit.receipt = receipt
        if receipt.saw_function_call or receipt.saw_malformed_frame or (receipt.status == 200 and not receipt.complete_200_sse):
            stream.sendall(self._gate.forbidden_response())
            return
        ctype = b"text/event-stream" if receipt.status == 200 else b"application/json"
        reason = b"OK" if receipt.status == 200 else b"Error"
        body = receipt.canonical_sse if receipt.status == 200 else receipt.raw_sse
        stream.sendall(
            f"HTTP/1.1 {receipt.status} ".encode("ascii") + reason + b"\r\n"
            + b"Content-Type: " + ctype + b"\r\nConnection: close\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )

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
    """Own one live isolated agy_acp_server.par process, lifeline, and host forwarder."""

    def __init__(self, snapshot: GoogleProfileSnapshot):
        self._snapshot = snapshot
        self._closed = False
        self._root: Path | None = None
        self._forwarder: _InferenceForwardServer | None = None
        self._service_cm = None
        self._service = None
        self._client: LiveAcpClient | None = None
        try:
            self._start_isolated(snapshot)
        except BaseException:
            self.close()
            raise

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
        cert, key = _mint_inference_cert(self._root)
        self._forwarder = _InferenceForwardServer(sock_dir=sock_dir, cert=cert, key=key, gate=gate)
        ns = prepare_inference_namespace(
            self._root, build, acp_state_dir=acp_state, settings_file=settings, token_file=token,
            connector=self._forwarder.connector, lifeline=self._forwarder.lifeline, ca=cert,
        )
        self._service_cm = _run_service(ns)
        self._service = self._service_cm.__enter__()
        self._forwarder.bind_cgroup(self._service.control_group())
        self._client = LiveAcpClient(self._service.process)
        self._client.initialize(deadline=time.monotonic() + 15.0)
        gate.enter_session_phase()

    def new_session(self, *, deadline: float) -> str:
        return self._client.new_session(deadline=deadline)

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
    ) -> LiveAcpTurnResult:
        permit = TurnPermit(expected_model=model)
        self._client.set_model(session_id, model, deadline=deadline)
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
        if self._forwarder is not None:
            with suppress(Exception):
                self._forwarder.close()
        if self._service_cm is not None and self._service is not None:
            with suppress(Exception):
                self._service_cm.__exit__(None, None, None)
        if self._root is not None:
            _safe_remove_runtime_root(self._root)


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


class GoogleTextSessionBroker(SessionBroker):
    """Per-slot Google text broker with lazy agy start, bounded queue, and L1 budget hooks."""

    def __init__(
        self,
        *,
        snapshot: GoogleProfileSnapshot,
        runner_factory: Callable[[GoogleProfileSnapshot], object],
        request_budget=None,
        idle_reap_s: float = _DEFAULT_IDLE_REAP_S,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self._snapshot = snapshot
        self._runner_factory = runner_factory
        resolved_budget = request_budget if request_budget is not None else self._request_budget
        self._budget = resolved_budget if resolved_budget is not None else _DefaultLaunchBudget()
        self._request_budget = self._budget
        self._idle_reap_s = idle_reap_s
        self._turn_lock = threading.Lock()
        self._queue_lock = threading.Lock()
        self._runner_lock = threading.Lock()
        self._waiters = 0
        self._slot_closed = False
        self._consecutive_tool_faults = 0
        self._runner = None
        self._main_session_id: str | None = None
        self._committed_fingerprint: str | None = None
        self._last_activity = time.monotonic()
        self._active_turn_peer: tuple[socket.socket, threading.Event] | None = None
        self._google_active_turns: set[_GoogleTurnLifecycle] = set()

    def _waiter_count(self) -> int:
        with self._queue_lock:
            return self._waiters

    def _retire_runner(self) -> None:
        with self._runner_lock:
            runner = self._runner
            self._runner = None
            self._main_session_id = None
            self._committed_fingerprint = None
        if runner is not None:
            with suppress(Exception):
                runner.close()

    def _ensure_runner(self):
        with self._runner_lock:
            if self._runner is not None:
                return self._runner
        created = self._runner_factory(self._snapshot)
        with self._runner_lock:
            self._runner = created
            if not (self._slot_closed or self._stopped.is_set() or self._revoked.is_set()):
                return self._runner
        self._retire_runner()
        raise RequestRefused(400, "slot_closed", f"Google slot '{self._snapshot.label}' is closed.")

    def _trigger_revocation(self, *, exposure=False, exclude_peer=None) -> None:
        with self._runner_lock:
            self._slot_closed = True
        with self._queue_lock:
            self._slot_closed = True
        self._retire_runner()
        super()._trigger_revocation(exposure=exposure, exclude_peer=exclude_peer)

    def _reap_if_idle(self) -> None:
        if self._runner is not None and (time.monotonic() - self._last_activity) >= self._idle_reap_s:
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

    def _watch_revocation(self) -> None:
        next_reg_check = 0.0
        while not self._stopped.is_set():
            with self._lock:
                if self._generic_revoked:
                    return
            now = time.monotonic()
            if now >= next_reg_check:
                if self._binding_or_profile_is_retired() or self._lease.status() == "terminal":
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
                raise RequestRefused(400, "slot_closed", f"Google slot '{self._snapshot.label}' is closed.")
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
            raise RequestRefused(400, "slot_closed", f"Google slot '{self._snapshot.label}' is no longer active.")
        try:
            self._connection.require_active(self._binding)
        except OpenAIConnectionError:
            self._trigger_revocation(exclude_peer=peer)
            raise RequestRefused(400, "slot_closed", f"Google slot '{self._snapshot.label}' was disconnected.") from None
        if not _peer_is_alive(peer):
            raise EOFError("Client disconnected while waiting in turn queue.")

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
        self, model: str, claim, outcome: str, usage_pair: tuple[int, int] | None,
    ) -> None:
        if self._ordinary_hold_store is None or not self._account_key:
            return
        op_id = str(getattr(claim, "claim_id", ""))
        if not op_id:
            return
        hold_reason = self._durable_hold_reason(outcome)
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
                self._retire_runner()
            self._drain_pending_removals(wait=0.2)
        except OrdinaryHoldLockBusyError:
            if hold_reason is not None:
                self._fail_closed_durable_settlement(hold_reason)
            else:
                with self._lock:
                    self._pending_removals.add(op_id)
        except (OrdinaryHoldError, OSError):
            self._fail_closed_durable_settlement(hold_reason or "hold_store_untrusted")

    def _settle_claimed_turn(
        self, model: str, turn: _GoogleTurnLifecycle, result, observed_receipt: list, upstream_completed: bool,
    ) -> None:
        with turn._lock:
            turn.ended = True
            if turn.settled or turn.claim is None:
                turn.settled = True
                turn.done.set()
                return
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
            self._settle_google_durable_hold(model, claim, outcome, actual)
        finally:
            turn.done.set()

    def _open_turn_session(self, runner, parsed: _ParsedGoogleRequest, reuse: bool, deadline: float) -> str:
        if parsed.is_auxiliary:
            return runner.new_session(deadline=deadline)
        if reuse and self._main_session_id is not None:
            return self._main_session_id
        sid = runner.new_session(deadline=deadline)
        self._main_session_id = sid
        return sid

    def _run_turn_on_runner(self, runner, session_id: str, parsed: _ParsedGoogleRequest, prompt_text: str,
                            deadline: float, cancel, claim_budget, observed_receipt: list) -> LiveAcpTurnResult:
        return runner.run_turn(
            session_id=session_id,
            model=parsed.model,
            prompt_text=prompt_text,
            deadline=deadline,
            cancel_event=cancel,
            claim_budget=claim_budget,
            on_receipt=observed_receipt.append,
        )

    def _claim_google_budget(self, state, *, wc_in: int, op_id: str):
        kwargs = {"worst_case_input": wc_in, "worst_case_output": _MAX_OUTPUT_TOKENS, "attempts": 1}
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
        except OrdinaryHoldLockBusyError:
            raise
        except OrdinaryHoldActiveError:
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
        raise RequestRefused(400, "slot_closed", f"Google slot '{self._snapshot.label}' turn ended before send.")

    def _claim_and_deliver_turn(
        self, peer: socket.socket, model: str, state, turn: _GoogleTurnLifecycle, wc_in: int, send=None,
    ) -> None:
        with turn._lock:
            if self._turn_or_slot_stopped(turn):
                raise RequestRefused(400, "slot_closed", f"Google slot '{self._snapshot.label}' turn ended before send.")
        self._recheck_after_acquire(peer)
        self._budget.check_claimable(worst_case_units=wc_in + _MAX_OUTPUT_TOKENS, attempts=1)
        write_ctx: dict[str, object] = {"acct": None}
        with self._google_write_fence(write_ctx):
            with turn._lock:
                if self._turn_or_slot_stopped(turn):
                    raise RequestRefused(400, "slot_closed", f"Google slot '{self._snapshot.label}' turn ended before send.")
            self._check_ordinary_hold_before_write(write_ctx)
            op_id = secrets.token_hex(16)
            claim = self._claim_google_budget(state, wc_in=wc_in, op_id=op_id)
            if self._ordinary_hold_store is not None and self._account_key:
                self._record_google_pending(model, state, claim, write_ctx["acct"])
            self._commit_claim_or_abort(turn, state, claim, write_ctx["acct"])
            if send is not None:
                send()

    def _execute_turn(self, peer: socket.socket, parsed: _ParsedGoogleRequest, cancel: threading.Event) -> None:
        self._recheck_after_acquire(peer)
        self._reap_if_idle()
        reuse = (
            not parsed.is_auxiliary
            and self._runner is not None
            and self._main_session_id is not None
            and parsed.history_fingerprint == self._committed_fingerprint
        )
        prompt_text = build_prompt_for_turn(parsed, reuse_session=reuse)
        est_wc = len(prompt_text.encode("utf-8")) + _SERVER_OVERHEAD_TOKENS + _MAX_OUTPUT_TOKENS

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
                deadline = time.monotonic() + _TURN_DEADLINE_S
                session_id = self._open_turn_session(runner, parsed, reuse, deadline)
                result = self._run_turn_on_runner(
                    runner, session_id, parsed, prompt_text, deadline, cancel, claim_budget, observed_receipt,
                )
                upstream_completed = True
                self._consecutive_tool_faults = 0
                self._last_activity = time.monotonic()
                if not parsed.is_auxiliary:
                    next_prior = list(parsed.prior_items) + [
                        {"kind": "message", "role": "user", "text": parsed.newest_text},
                        {"kind": "message", "role": "assistant", "text": result.text},
                    ]
                    self._committed_fingerprint = hashlib.sha256(
                        json.dumps(next_prior, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
                    ).hexdigest()
                self._deliver_sse_reply(peer, parsed.model, result)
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
            except (LiveAcpError, MetadataDestinationError, NativeArtifactError) as err:
                self._retire_runner()
                raise RequestRefused(400, "google_turn_failed", f"Google turn failed: {err}") from None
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

    def _handle_tool_fault(self, peer: socket.socket) -> None:
        self._retire_runner()
        self._consecutive_tool_faults += 1
        if self._consecutive_tool_faults >= _MAX_CONSECUTIVE_TOOL_FAULTS:
            self._slot_closed = True
            self._trigger_revocation(exclude_peer=peer)
            raise RequestRefused(
                400,
                "slot_closed",
                f"Google slot '{self._snapshot.label}' closed after 3 consecutive unauthorized tool attempts.",
            )
        raise RequestRefused(
            400,
            "model_tool_fault",
            "Gemini attempted a disabled tool call; the native process was retired. Send a new message to continue.",
        )

    def _deliver_sse_reply(self, peer: socket.socket, model: str, result: LiveAcpTurnResult) -> None:
        peer.settimeout(5.0)
        frames = _format_sse_reply(model, result.text, self._next_response_id(), result.receipt)
        peer.sendall(sse_response_headers())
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
            return format_error_response(400, "google_broker_error", "Google text request failed.")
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
        models = tuple(m for m in catalog.models if is_valid_model_slug(m))
        if models:
            ready[label] = GoogleProfileSnapshot(
                label=label,
                generation=st.generation,
                build_digest=st.build_digest,
                models=models,
                profile_dir=profiles_root / st.generation,
                account_hold_key=st.account_hold_key,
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

    def _inspect_ordinary_hold(
        self, instance: ProviderInstanceSpec, account_key: str,
    ) -> InstancePreflight | None:
        store = self._make_hold_store()
        try:
            insp = store.inspect_account(account_key)
        except OrdinaryHoldLockBusyError:
            return InstancePreflight(spec=instance, readiness=ReadinessState.NEEDS_VERIFY)
        if not insp.held:
            return None
        recovery_cmd = f"oc-sandbox google recover-hold {instance.label}" if insp.recoverable else ""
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

    def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
        if instance.kind != "google" or not instance.enabled or not self.is_qualified(instance.auth_mode, "sandbox"):
            return InstancePreflight(spec=instance, readiness=ReadinessState.UNQUALIFIED)
        if self._profile_loader is _default_profile_loader:
            try:
                RegistrationJournal.list_labels()
            except (RegistrationUnavailable, OSError):
                return InstancePreflight(spec=instance, readiness=ReadinessState.NEEDS_VERIFY)
        snapshots, ok = self._safe_load_profiles()
        if not ok:
            return InstancePreflight(spec=instance, readiness=ReadinessState.NEEDS_VERIFY)
        snap = snapshots.get(instance.label)
        if snap is None:
            return InstancePreflight(spec=instance, readiness=ReadinessState.DISCONNECTED)
        if snap.build_digest != self._expected_digest() or not snap.models:
            return InstancePreflight(spec=instance, readiness=ReadinessState.NEEDS_VERIFY)
        if not _is_valid_account_hold_key(snap.account_hold_key):
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=(
                    f"reconnect needed: run `oc-sandbox google disconnect {instance.label}` "
                    f"and `oc-sandbox google connect {instance.label}`"
                ),
            )
        held = self._inspect_ordinary_hold(instance, snap.account_hold_key)
        if held is not None:
            return held
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.READY,
            models=snap.models,
            route_policy="subscription text-only (all-at-once reply; no tools)",
            handle=snap,
        )

    def provider_config_entry(
        self,
        preflight: InstancePreflight,
        *,
        port: int,
        worker_token: str,
        display_label: str | None = None,
    ) -> dict:
        label = display_label or preflight.spec.label
        return {
            "name": expected_provider_display_name(preflight, label),
            "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token, "store": False},
            "models": {
                model: {
                    "name": f"{model} - {label}",
                    "capabilities": {"tools": False, "input": ["text"], "output": ["text"]},
                    "limit": {"context": 65536, "output": _MAX_OUTPUT_TOKENS},
                }
                for model in preflight.models
            },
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
