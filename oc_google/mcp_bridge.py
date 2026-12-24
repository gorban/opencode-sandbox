"""Non-executing host-side virtual MCP bridge for Google ACP sandbox tools."""

from collections import Counter
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import threading
import time

from oc_orchestrator.protocol import bad_constant, unique

from .metadata_ingress import MetadataIngressError, _validate_json_tree, contains_secret_canary
from .native_peer import NativePeerError, admit_native_peer
from .native_service import read_host_cgroup


MCP_SERVER_NAME = "oc"
MAX_MCP_HEADER_BYTES = 8_192
MAX_MCP_BODY_BYTES = 262_144
MAX_MCP_ARG_BYTES = 131_072
MAX_MCP_ARG_DEPTH = 32
MAX_MCP_ARG_NODES = 8_192
MAX_MCP_RESULT_BYTES = 48_000
_MAX_CONCURRENT_CONNS = 8
_HEADER_DELIM = b"\r\n\r\n"
_HEADER_NAME_RE = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_HEADER_VALUE_RE = re.compile(rb"[\t \x21-\x7e]*\Z")
_TOKEN_ASCII_RE = re.compile(rb"[\x21-\x7e]+\Z")
_CONTENT_LENGTH_RE = re.compile(rb"(?:0|[1-9]\d{0,5})\Z")
_HTTP_FRAME_DEADLINE_S = 5.0
_MAX_PROTO_VER_LEN = 64
_JSON_CTYPE_RE = re.compile(rb"application/json(?:[ \t]*;[ \t]*charset=utf-8)?\Z", re.IGNORECASE)
_WELL_KNOWN_PROBES = frozenset({
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-protected-resource",
})
_ALLOWED_NOTIFICATIONS = frozenset({"notifications/initialized", "notifications/cancelled"})
_ALLOWED_TOOL_CALL_PARAM_KEYS = frozenset({"name", "arguments", "_meta"})
_AGY_INJECTED_ARG_KEYS = frozenset({"toolAction", "toolSummary"})
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ERR_INVALID_ARGS = "Invalid MCP tool call arguments"
_ERR_INVALID_HTTP = "Invalid MCP HTTP request"
_HTTP_CLOSE_EMPTY_404 = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_HTTP_CLOSE_EMPTY_405 = b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_HTTP_CLOSE_EMPTY_200 = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_HTTP_CLOSE_EMPTY_202 = b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
_HTTP_CLOSE_EMPTY_403 = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


class McpBridgeFault(RuntimeError):
    """Security or protocol violation observed on the private host MCP bridge."""

    def __init__(self, message: str, *, canary_hit: bool = False):
        super().__init__(message)
        self.canary_hit = canary_hit


@dataclass(frozen=True, slots=True)
class McpToolSpec:
    """One validated OpenCode sandbox tool exposed over the virtual MCP server."""

    name: str
    description: str
    input_schema: dict[str, object]


@dataclass
class PendingMcpCall:
    """One suspended MCP tools/call waiting for OpenCode sandbox execution."""

    call_id: str
    opencode_name: str
    arguments_json: str
    resume_event: threading.Event = field(default_factory=threading.Event)
    result_text: str | None = None
    is_error: bool = False
    cancelled: bool = False


def strip_agy_injected_args(args: dict[str, object]) -> dict[str, object]:
    """Strip only agy's auto-injected toolAction/toolSummary fields for correlation."""
    return {k: v for k, v in args.items() if k not in _AGY_INJECTED_ARG_KEYS}


def canonicalize_mcp_args(args: object) -> str:
    """Validate and canonically re-serialize an MCP tool arguments dict."""
    if not isinstance(args, dict) or type(args) is not dict:
        raise McpBridgeFault(_ERR_INVALID_ARGS)
    if _AGY_INJECTED_ARG_KEYS & args.keys():
        raise McpBridgeFault(_ERR_INVALID_ARGS)
    try:
        _validate_json_tree(
            args,
            max_depth=MAX_MCP_ARG_DEPTH,
            max_nodes=MAX_MCP_ARG_NODES,
            error_msg=_ERR_INVALID_ARGS,
        )
    except MetadataIngressError:
        raise McpBridgeFault(_ERR_INVALID_ARGS) from None
    encoded = json.dumps(args, separators=(",", ":"), sort_keys=True, ensure_ascii=False, allow_nan=False)
    try:
        raw_len = len(encoded.encode("utf-8"))
    except UnicodeEncodeError:
        raise McpBridgeFault(_ERR_INVALID_ARGS) from None
    if raw_len > MAX_MCP_ARG_BYTES:
        raise McpBridgeFault(_ERR_INVALID_ARGS)
    return encoded


def bound_mcp_result_text(raw_text: str, *, max_bytes: int = MAX_MCP_RESULT_BYTES) -> str:
    """Bound MCP tool output cleanly on a UTF-8 boundary so it never spills to brain/ files."""
    normalized = _SURROGATE_RE.sub("\ufffd", raw_text)
    encoded = normalized.encode("utf-8")
    if len(encoded) <= max_bytes:
        return normalized
    suffix = f"\n[OC_TOOL_OUTPUT_SHORTENED original_bytes={len(encoded)}]"
    suffix_bytes = suffix.encode("utf-8")
    budget = max(0, max_bytes - len(suffix_bytes))
    trimmed = encoded[:budget].decode("utf-8", errors="ignore")
    return trimmed + suffix


def _parse_http_headers(lines: list[bytes]) -> dict[bytes, bytes]:
    headers: dict[bytes, bytes] = {}
    for line in lines:
        name, colon, value = line.partition(b":")
        if not colon or not _HEADER_NAME_RE.fullmatch(name) or not _HEADER_VALUE_RE.fullmatch(value):
            raise McpBridgeFault(_ERR_INVALID_HTTP)
        key = name.lower()
        if key in headers:
            raise McpBridgeFault(_ERR_INVALID_HTTP)
        headers[key] = value.strip(b" \t")
    if b"transfer-encoding" in headers:
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    return headers


def _check_bearer(headers: dict[bytes, bytes], expected_token: str) -> None:
    auth = headers.get(b"authorization", b"")
    if not expected_token or not expected_token.isascii() or not auth.startswith(b"Bearer "):
        raise McpBridgeFault("Missing MCP bearer authorization")
    if not hmac.compare_digest(auth[7:], expected_token.encode("ascii")):
        raise McpBridgeFault("Invalid MCP bearer authorization")


def _require_bodyless(headers: dict[bytes, bytes], body: bytes) -> None:
    raw_len = headers.get(b"content-length")
    if (raw_len is not None and raw_len != b"0") or body:
        raise McpBridgeFault(_ERR_INVALID_HTTP)


def parse_mcp_http_request(
    raw_head: bytes,
    body: bytes,
    *,
    expected_port: int,
    expected_token: str,
) -> tuple[str, str, bytes]:
    """Validate one strict HTTP/1.1 request on the private host MCP bridge."""
    if len(raw_head) > MAX_MCP_HEADER_BYTES:
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    req_line, *lines = raw_head.split(b"\r\n")
    parts = req_line.split(b" ")
    if (
        len(parts) != 3
        or parts[2] != b"HTTP/1.1"
        or not _TOKEN_ASCII_RE.fullmatch(parts[0])
        or not _TOKEN_ASCII_RE.fullmatch(parts[1])
    ):
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    method = parts[0].decode("ascii")
    path = parts[1].decode("ascii")
    headers = _parse_http_headers(lines)
    if headers.get(b"host") != f"127.0.0.1:{expected_port}".encode("ascii"):
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    if method == "GET" and path in _WELL_KNOWN_PROBES:
        _require_bodyless(headers, body)
        return "well_known_404", path, b""
    _check_bearer(headers, expected_token)
    if method == "GET" and path == "/mcp":
        _require_bodyless(headers, body)
        return "get_405", path, b""
    if method == "DELETE" and path == "/mcp":
        _require_bodyless(headers, body)
        return "delete_200", path, b""
    if method != "POST" or path != "/mcp":
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    raw_len = headers.get(b"content-length", b"")
    if (
        not _JSON_CTYPE_RE.fullmatch(headers.get(b"content-type", b""))
        or not _CONTENT_LENGTH_RE.fullmatch(raw_len)
        or not 0 < int(raw_len) <= MAX_MCP_BODY_BYTES
        or len(body) != int(raw_len)
    ):
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    return "post_mcp", path, body


def _json_http_response(payload: dict[str, object], *, session_id: str) -> bytes:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    head = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        f"Mcp-Session-Id: {session_id}\r\n"
        f"Content-Length: {len(raw)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    return head + raw


def _recv_before_deadline(conn: socket.socket, size: int, deadline: float, clock: Callable[[], float]) -> bytes:
    remaining = deadline - clock()
    if remaining <= 0:
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    conn.settimeout(remaining)
    chunk = conn.recv(size)
    if not chunk:
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    return chunk


def _read_http_frame(
    conn: socket.socket, *, clock: Callable[[], float] = time.monotonic,
) -> tuple[bytes, bytes]:
    deadline = clock() + _HTTP_FRAME_DEADLINE_S
    buf = bytearray()
    while _HEADER_DELIM not in buf:
        if len(buf) >= MAX_MCP_HEADER_BYTES + len(_HEADER_DELIM):
            raise McpBridgeFault(_ERR_INVALID_HTTP)
        buf.extend(_recv_before_deadline(conn, 4096, deadline, clock))
    head, _, rest = bytes(buf).partition(_HEADER_DELIM)
    if len(head) > MAX_MCP_HEADER_BYTES:
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    _, *lines = head.split(b"\r\n")
    headers = _parse_http_headers(lines)
    raw_len = headers.get(b"content-length")
    expected_len = 0
    if raw_len is not None:
        if not _CONTENT_LENGTH_RE.fullmatch(raw_len) or int(raw_len) > MAX_MCP_BODY_BYTES:
            raise McpBridgeFault(_ERR_INVALID_HTTP)
        expected_len = int(raw_len)
    body = bytearray(rest)
    if len(body) > expected_len:
        raise McpBridgeFault(_ERR_INVALID_HTTP)
    while len(body) < expected_len:
        body.extend(_recv_before_deadline(conn, min(16384, expected_len - len(body)), deadline, clock))
    return head, bytes(body)


def _decode_rpc_object(body: bytes) -> dict[str, object]:
    try:
        parsed = json.loads(body.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)
    except (ValueError, RecursionError):
        raise McpBridgeFault("Malformed MCP JSON-RPC payload") from None
    if not isinstance(parsed, dict) or type(parsed) is not dict or parsed.get("jsonrpc") != "2.0":
        raise McpBridgeFault("Invalid MCP JSON-RPC envelope")
    return parsed


class VirtualMcpBridgeServer:
    """Host-side Unix-socket Streamable HTTP MCP server that never executes tools on the host."""

    def __init__(
        self,
        *,
        sock_path: Path,
        on_tool_call: Callable[[PendingMcpCall], None],
        on_fault: Callable[[McpBridgeFault], None],
        canary_fn: Callable[[], tuple[bytes, ...]] = lambda: (),
        peer_admitter=admit_native_peer,
        read_cgroup=read_host_cgroup,
    ):
        self.connector = sock_path
        self._on_tool_call = on_tool_call
        self._on_fault = on_fault
        self._canary_fn = canary_fn
        self._peer_admitter = peer_admitter
        self._read_cgroup = read_cgroup
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._cgroup_ready = threading.Event()
        self._expected_group: bytes | None = None
        self._conn_slots = threading.Semaphore(_MAX_CONCURRENT_CONNS)
        self._session_id = "oc-mcp-" + secrets.token_hex(8)
        self._session_token = ""
        self._mcp_port = 0
        self._tools: tuple[McpToolSpec, ...] = ()
        self._pending_calls: Counter[tuple[str, str]] = Counter()
        self._accepting_next_call = False
        self._in_flight_call: PendingMcpCall | None = None
        self._listener = self._bind_sock(sock_path)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @staticmethod
    def _bind_sock(path: Path) -> socket.socket:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        sock.bind(str(path))
        path.chmod(0o600)
        sock.listen(16)
        sock.settimeout(0.2)
        return sock

    def bind_cgroup(self, group: bytes) -> None:
        self._expected_group = group
        self._cgroup_ready.set()

    def configure_session(self, tools: tuple[McpToolSpec, ...], *, session_token: str, mcp_port: int) -> None:
        with self._lock:
            self._tools = tuple(tools)
            self._session_token = session_token
            self._mcp_port = mcp_port
            self._session_id = "oc-mcp-" + secrets.token_hex(8)
            self._pending_calls.clear()
            self._accepting_next_call = False
            self._cancel_in_flight_locked()

    def arm_step_calls(self, expected_calls: Counter[tuple[str, str]]) -> None:
        with self._lock:
            self._pending_calls = Counter(expected_calls)
            self._accepting_next_call = bool(self._pending_calls)

    def arm_next_sequential_call(self) -> None:
        with self._lock:
            if self._pending_calls and self._in_flight_call is None:
                self._accepting_next_call = True

    def remaining_calls(self) -> int:
        with self._lock:
            return sum(self._pending_calls.values())

    def clear_step_calls(self) -> None:
        with self._lock:
            self._pending_calls.clear()
            self._accepting_next_call = False
            self._cancel_in_flight_locked()

    def revoke_session(self) -> None:
        with self._lock:
            self._session_token = ""
            self._tools = ()
            self._pending_calls.clear()
            self._accepting_next_call = False
            self._cancel_in_flight_locked()

    def _cancel_in_flight_locked(self) -> None:
        active = self._in_flight_call
        if active is not None:
            active.cancelled = True
            active.resume_event.set()
            self._in_flight_call = None

    def close(self) -> None:
        self._stop.set()
        self.revoke_session()
        with suppress(OSError):
            self._listener.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            os.set_inheritable(conn.fileno(), False)
            if not self._conn_slots.acquire(blocking=False):
                with suppress(OSError):
                    conn.close()
                continue
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _serve_admitted_conn(self, conn: socket.socket) -> None:
        try:
            self._serve_one_http(conn)
        except McpBridgeFault as fault:
            with suppress(OSError):
                conn.sendall(_HTTP_CLOSE_EMPTY_403)
            self._on_fault(fault)

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            with conn:
                if not self._cgroup_ready.wait(timeout=5.0) or self._expected_group is None:
                    return
                with self._peer_admitter(
                    conn, expected_group=self._expected_group, read_cgroup=self._read_cgroup,
                ) as peer:
                    if peer.active():
                        self._serve_admitted_conn(conn)
        except (NativePeerError, OSError):
            return
        finally:
            self._conn_slots.release()

    def _serve_one_http(self, conn: socket.socket) -> None:
        head, body = _read_http_frame(conn)
        with self._lock:
            expected_port = self._mcp_port
            expected_token = self._session_token
            session_id = self._session_id
        action, _path, payload = parse_mcp_http_request(
            head, body, expected_port=expected_port, expected_token=expected_token,
        )
        static = {
            "well_known_404": _HTTP_CLOSE_EMPTY_404,
            "get_405": _HTTP_CLOSE_EMPTY_405,
            "delete_200": _HTTP_CLOSE_EMPTY_200,
        }.get(action)
        if static is not None:
            conn.sendall(static)
            return
        response_bytes = self._dispatch_rpc(_decode_rpc_object(payload), session_id=session_id)
        if response_bytes is not None:
            conn.sendall(response_bytes)

    def _initialize_result(self, msg: dict[str, object]) -> dict[str, object]:
        params = msg.get("params")
        proto = params.get("protocolVersion") if isinstance(params, dict) and type(params) is dict else None
        valid_proto = (
            isinstance(proto, str)
            and type(proto) is str
            and 1 <= len(proto) <= _MAX_PROTO_VER_LEN
            and all(33 <= ord(ch) <= 126 for ch in proto)
        )
        ver = proto if valid_proto else "2025-03-26"
        return {
            "protocolVersion": ver,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": MCP_SERVER_NAME, "version": "1.0.0"},
        }

    def _tools_list_result(self) -> dict[str, object]:
        with self._lock:
            tool_entries = [
                {"name": t.name, "description": t.description, "inputSchema": t.input_schema}
                for t in self._tools
            ]
        return {"tools": tool_entries}

    @staticmethod
    def _valid_rpc_id(rpc_id: object) -> bool:
        if type(rpc_id) is int:
            return True
        return isinstance(rpc_id, str) and type(rpc_id) is str and _SURROGATE_RE.search(rpc_id) is None

    def _dispatch_rpc(self, msg: dict[str, object], *, session_id: str) -> bytes | None:
        method = msg.get("method")
        if not isinstance(method, str) or type(method) is not str:
            raise McpBridgeFault("Missing MCP JSON-RPC method")
        rpc_id = msg.get("id")
        if rpc_id is None:
            if method in _ALLOWED_NOTIFICATIONS:
                return _HTTP_CLOSE_EMPTY_202
            raise McpBridgeFault(f"Unexpected MCP notification: {method}")
        if not self._valid_rpc_id(rpc_id):
            raise McpBridgeFault("Invalid MCP JSON-RPC id")
        if method == "server/discover":
            return _json_http_response(
                {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": "Method not found"}},
                session_id=session_id,
            )
        if method == "initialize":
            return _json_http_response(
                {"jsonrpc": "2.0", "id": rpc_id, "result": self._initialize_result(msg)},
                session_id=session_id,
            )
        if method == "ping":
            return _json_http_response({"jsonrpc": "2.0", "id": rpc_id, "result": {}}, session_id=session_id)
        if method == "tools/list":
            return _json_http_response(
                {"jsonrpc": "2.0", "id": rpc_id, "result": self._tools_list_result()},
                session_id=session_id,
            )
        if method == "tools/call":
            return self._handle_tool_call(rpc_id, msg.get("params"), session_id=session_id)
        raise McpBridgeFault(f"Disallowed MCP method: {method}")

    def _admit_tool_call(self, params: object) -> PendingMcpCall:
        if (
            not isinstance(params, dict)
            or type(params) is not dict
            or not {"name"} <= params.keys() <= _ALLOWED_TOOL_CALL_PARAM_KEYS
        ):
            raise McpBridgeFault("Invalid MCP tools/call params")
        name = params["name"]
        if not isinstance(name, str) or type(name) is not str or not name:
            raise McpBridgeFault("Invalid MCP tool name")
        raw_args = params.get("arguments", {})
        canonical_args = canonicalize_mcp_args(raw_args)
        if contains_secret_canary(canonical_args.encode("utf-8"), self._canary_fn()):
            raise McpBridgeFault("MCP tool arguments contained a secret canary", canary_hit=True)
        with self._lock:
            if not self._accepting_next_call or self._in_flight_call is not None:
                raise McpBridgeFault("Concurrent or unarmed MCP tools/call refused")
            key = (name, canonical_args)
            if self._pending_calls[key] <= 0:
                raise McpBridgeFault("Unmatched or surplus MCP tools/call refused")
            self._pending_calls[key] -= 1
            if self._pending_calls[key] == 0:
                del self._pending_calls[key]
            pending = PendingMcpCall(
                call_id="oc_gcall_" + secrets.token_hex(12),
                opencode_name=name,
                arguments_json=canonical_args,
            )
            self._in_flight_call = pending
            self._accepting_next_call = False
        return pending

    def _handle_tool_call(self, rpc_id: object, params: object, *, session_id: str) -> bytes | None:
        pending = self._admit_tool_call(params)
        try:
            self._on_tool_call(pending)
            while not pending.resume_event.wait(0.2):
                if self._stop.is_set():
                    return None
        finally:
            with self._lock:
                if self._in_flight_call is pending:
                    self._in_flight_call = None
        if pending.cancelled or self._stop.is_set():
            return None
        normalized = _SURROGATE_RE.sub("\ufffd", pending.result_text or "")
        if contains_secret_canary(normalized.encode("utf-8"), self._canary_fn()):
            raise McpBridgeFault("MCP tool result contained a secret canary", canary_hit=True)
        bounded = bound_mcp_result_text(normalized)
        return _json_http_response(
            {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "content": [{"type": "text", "text": bounded}],
                    "isError": bool(pending.is_error),
                },
            },
            session_id=session_id,
        )
