"""Live NDJSON ACP client for text-only Gemini inference with forwarder-receipt authority."""

from collections import Counter
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
import json
import os
import re
import select
import threading
import time

from oc_orchestrator.protocol import bad_constant, unique

from .mcp_bridge import MCP_SERVER_NAME, McpBridgeFault, canonicalize_mcp_args
from .metadata_destination import InferenceForwardReceipt, _remaining, describe_sse_receipt_error
from .metadata_ingress import TurnPermit


_WORKSPACE = "/run/oc-proof/empty"
_FRAME_LIMIT = 4 * 1024 * 1024
_MAX_ANSWER_BYTES = 4 * 1024 * 1024
_SESSION_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,256}\Z", re.ASCII)
_CURRENT_USER_PREFIX = "[OC_CURRENT_USER_MESSAGE]\n"
_TOOL_UPDATE_KINDS = frozenset({"tool_call", "tool_call_update"})
_IGNORED_UPDATES = frozenset({"usage_update", "available_commands_update", "agent_thought_chunk", "plan"})
_RESOURCE_TOOL_NAMES = frozenset({"list_resources", "read_resource"})
_DEFAULT_MCP_MAX_OUTPUT_BYTES = 262_144
_OPTION_KIND_ALLOW_ONCE = "allow_once"
_OPTION_KIND_REJECT_ONCE = "reject_once"
_KEY_SESSION_ID = "sessionId"
_KEY_STOP_REASON = "stopReason"
_KEY_TOOL_CALL = "toolCall"
_KEY_OPTION_ID = "optionId"
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


class LiveAcpError(RuntimeError):
    """Base failure for a live standalone Google ACP dialogue."""


class AcpToolFaultError(LiveAcpError):
    """The model or native binary attempted an unauthorized tool/permission/extra call."""


class AcpAuthExpiredError(LiveAcpError):
    """Upstream rejected the Google token with HTTP 401."""


class AcpUpstreamError(LiveAcpError):
    """Upstream inference failed, timed out, or lacked a verified 200 SSE receipt."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        error_status: str | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.error_status = error_status


class AcpModelRejectedError(AcpUpstreamError):
    """Native ACP cleanly rejected the requested model without breaking framing."""


@dataclass(frozen=True, slots=True)
class LiveAcpTurnResult:
    """Verified assistant reply backed by the host forwarder's 200 SSE receipt."""

    text: str
    receipt: InferenceForwardReceipt


def _parse_acp_frame(raw: bytes) -> dict:
    if not raw or b"\r" in raw or raw.startswith(b"\xef\xbb\xbf"):
        raise LiveAcpError("Invalid standalone Google ACP frame ending")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)
    except (ValueError, RecursionError):
        raise LiveAcpError("Malformed standalone Google ACP JSON frame") from None
    if type(obj) is not dict or obj.get("jsonrpc") != "2.0":
        raise LiveAcpError("Unexpected standalone Google ACP envelope")
    return obj


def _is_forbidden_native_method(method: object) -> bool:
    if not isinstance(method, str) or type(method) is not str:
        return False
    return method.startswith(("fs/", "terminal/"))


def _is_forbidden_method(method: object) -> bool:
    return method == "session/request_permission" or _is_forbidden_native_method(method)


def _valid_permission_req_id(req_id: object) -> bool:
    if type(req_id) is int:
        return True
    return isinstance(req_id, str) and type(req_id) is str and bool(req_id) and _SURROGATE_RE.search(req_id) is None


def find_permission_option_id(options: object, *, kind: str) -> str | None:
    """Find the exact optionId matching kind ('allow_once' or 'reject_once'); never falls back."""
    if not isinstance(options, list) or type(options) is not list:
        return None
    for opt in options:
        if (
            isinstance(opt, dict)
            and type(opt) is dict
            and opt.get("kind") == kind
            and isinstance(opt.get(_KEY_OPTION_ID), str)
            and type(opt.get(_KEY_OPTION_ID)) is str
            and opt[_KEY_OPTION_ID]
            and _SURROGATE_RE.search(opt[_KEY_OPTION_ID]) is None
        ):
            return opt[_KEY_OPTION_ID]
    return None


def _extract_resource_tool_name(tool_call: dict) -> str | None:
    title = tool_call.get("title")
    if isinstance(title, str) and type(title) is str:
        for res_name in _RESOURCE_TOOL_NAMES:
            if res_name in title:
                return res_name
    return None


def _consume_counter_key(counter: Counter, key) -> None:
    counter[key] -= 1
    if counter[key] == 0:
        del counter[key]


def _match_permission_args(
    tool_call: dict, tool_name: str, pending_permissions: Counter[tuple[str, str]],
) -> tuple[str, str] | None:
    if "rawInput" not in tool_call or tool_call["rawInput"] is None:
        key = (tool_name, "{}")
        return key if pending_permissions[key] > 0 else None
    raw_input = tool_call["rawInput"]
    if not isinstance(raw_input, dict) or type(raw_input) is not dict:
        raise AcpToolFaultError("Malformed MCP permission rawInput")
    raw_args = raw_input.get("arguments", {})
    try:
        canonical_args = canonicalize_mcp_args(raw_args)
    except McpBridgeFault:
        raise AcpToolFaultError("Malformed MCP permission rawInput arguments") from None
    key = (tool_name, canonical_args)
    return key if pending_permissions[key] > 0 else None


def _match_oc_mcp_permission(tool_call: dict, pending_permissions: Counter[tuple[str, str]]) -> tuple[str, str] | None:
    meta = tool_call.get("_meta")
    if not isinstance(meta, dict) or type(meta) is not dict or meta.get("is_mcp_tool_call") is not True:
        return None
    mcp = meta.get("mcp")
    if not isinstance(mcp, dict) or type(mcp) is not dict or mcp.get("server") != MCP_SERVER_NAME:
        return None
    tool_name = mcp.get("tool")
    if not isinstance(tool_name, str) or type(tool_name) is not str or not tool_name:
        return None
    return _match_permission_args(tool_call, tool_name, pending_permissions)


def evaluate_permission_request(
    frame: dict,
    *,
    session_id: str,
    pending_permissions: Counter[tuple[str, str]],
    pending_resource_denials: Counter[str],
    permission_in_flight: bool,
) -> tuple[str, str]:
    """Evaluate one session/request_permission frame against single-use step multisets.

    Returns ('allow_once', option_id) for a matched oc MCP call, or
    ('reject_resource', option_id) for an inert list_resources/read_resource call.
    Raises AcpToolFaultError for any unauthorized, forged, surplus, or concurrent request.
    """
    if permission_in_flight:
        raise AcpToolFaultError("Concurrent native ACP permission request refused")
    if not _valid_permission_req_id(frame.get("id")):
        raise AcpToolFaultError("Invalid JSON-RPC id in native ACP permission request")
    params = frame.get("params")
    if not isinstance(params, dict) or type(params) is not dict or params.get(_KEY_SESSION_ID) != session_id:
        raise AcpToolFaultError("Mismatched session in native ACP permission request")
    tool_call = params.get(_KEY_TOOL_CALL)
    if not isinstance(tool_call, dict) or type(tool_call) is not dict:
        raise AcpToolFaultError("Malformed toolCall in native ACP permission request")
    options = params.get("options")
    matched = _match_oc_mcp_permission(tool_call, pending_permissions)
    if matched is not None:
        allow_id = find_permission_option_id(options, kind=_OPTION_KIND_ALLOW_ONCE)
        if allow_id is None:
            raise AcpToolFaultError("Missing allow_once option in native ACP permission request")
        _consume_counter_key(pending_permissions, matched)
        return _OPTION_KIND_ALLOW_ONCE, allow_id
    res_name = _extract_resource_tool_name(tool_call)
    if res_name is not None and pending_resource_denials[res_name] > 0:
        reject_id = find_permission_option_id(options, kind=_OPTION_KIND_REJECT_ONCE)
        if reject_id is None:
            raise AcpToolFaultError("Missing reject_once option for resource tool denial")
        _consume_counter_key(pending_resource_denials, res_name)
        return "reject_resource", reject_id
    raise AcpToolFaultError("Unauthorized native ACP permission request")


def _extract_chunk_or_fault(frame: dict, session_id: str, *, allow_tool_updates: bool = False) -> str:
    method = frame.get("method")
    if _is_forbidden_method(method):
        raise AcpToolFaultError(f"Forbidden native ACP method: {method}")
    if method != "session/update":
        return ""
    params = frame.get("params")
    if type(params) is not dict or params.get(_KEY_SESSION_ID) != session_id:
        return ""
    update = params.get("update")
    if type(update) is not dict:
        return ""
    kind = update.get("sessionUpdate")
    if kind in _TOOL_UPDATE_KINDS or "toolCallId" in update:
        if allow_tool_updates:
            return ""
        raise AcpToolFaultError("Native ACP emitted a tool_call update")
    if kind in _IGNORED_UPDATES:
        return ""
    if kind == "agent_message_chunk":
        content = update.get("content")
        if type(content) is dict and content.get("type") == "text" and type(content.get("text")) is str:
            return content["text"]
    return ""


def _config_option_matches(result: object, model: str) -> bool:
    if not isinstance(result, dict) or type(result) is not dict:
        return False
    if result.get("currentValue") == model:
        return True
    options = result.get("configOptions")
    if type(options) is not list:
        return False
    return any(
        type(opt) is dict and opt.get("id") == "model" and opt.get("currentValue") == model
        for opt in options
    )


def _verify_turn_receipt(permit: TurnPermit) -> InferenceForwardReceipt:
    if permit.claim_error is not None:
        raise permit.claim_error
    receipt = permit.receipt
    if receipt is None:
        if permit.refused_validation:
            raise AcpUpstreamError("Host forwarder rejected inference request validation")
        if permit.refused_extra_call:
            raise AcpToolFaultError("Host forwarder refused an extra inference call")
        raise AcpUpstreamError("Host forwarder observed no upstream inference receipt")
    if receipt.malformed_function_call:
        raise AcpUpstreamError("Upstream response contained a malformed functionCall part")
    if receipt.saw_function_call:
        raise AcpToolFaultError("Upstream response contained a functionCall part")
    if receipt.saw_malformed_frame or receipt.prompt_blocked:
        raise AcpUpstreamError(describe_sse_receipt_error(receipt))
    if receipt.status == 401:
        raise AcpAuthExpiredError("Google upstream returned HTTP 401")
    if receipt.status != 200:
        raise AcpUpstreamError(
            f"Google upstream returned HTTP {receipt.status}",
            status=receipt.status,
            error_status=receipt.upstream_error_status,
        )
    if permit.refused_extra_call:
        raise AcpToolFaultError("Host forwarder refused an extra inference call after 200")
    if not receipt.complete_200_sse:
        raise AcpUpstreamError(describe_sse_receipt_error(receipt))
    return receipt


class LiveAcpClient:
    """Monotonic JSON-RPC 2.0 NDJSON client over a live agy_acp_server.par process."""

    def __init__(self, process):
        self._process = process
        self._input = process.stdin.fileno()
        self._output = process.stdout.fileno()
        os.set_blocking(self._input, False)
        os.set_blocking(self._output, False)
        self._next_id = 0
        self._buffer = bytearray()

    def _allocate_id(self) -> int:
        self._next_id += 1
        return self._next_id

    def _wait_fd(self, fd: int, event: int, deadline: float, cancel_event=None) -> None:
        poll = select.poll()
        poll.register(fd, event | select.POLLHUP | select.POLLERR)
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise AcpUpstreamError("Turn cancelled")
            remaining = _remaining(deadline)
            ready = poll.poll(max(1, int(1000 * min(0.1, remaining))))
            if not ready:
                continue
            mask = ready[0][1]
            if mask & event:
                return
            if mask & (select.POLLHUP | select.POLLERR | select.POLLNVAL):
                raise LiveAcpError("Standalone Google ACP pipe closed")

    def _write_all(self, packet: bytes, deadline: float, cancel_event=None) -> None:
        view = memoryview(packet)
        written = 0
        while written < len(packet):
            self._wait_fd(self._input, select.POLLOUT, deadline, cancel_event)
            try:
                count = os.write(self._input, view[written:])
            except BlockingIOError:
                continue
            except OSError:
                raise LiveAcpError("Failed to write standalone Google ACP request") from None
            if count <= 0:
                raise LiveAcpError("Standalone Google ACP stdin closed")
            written += count

    def allocate_request_id(self) -> int:
        return self._allocate_id()

    def _send_request(
        self, method: str, params: dict, deadline: float, cancel_event=None, *, req_id: int | None = None,
    ) -> int:
        rid = self._allocate_id() if req_id is None else req_id
        payload = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        packet = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8") + b"\n"
        self._write_all(packet, deadline, cancel_event)
        return rid

    def _read_frame(self, deadline: float, cancel_event=None) -> dict:
        while b"\n" not in self._buffer:
            self._wait_fd(self._output, select.POLLIN, deadline, cancel_event)
            try:
                chunk = os.read(self._output, min(16384, _FRAME_LIMIT - len(self._buffer) + 1))
            except BlockingIOError:
                continue
            except OSError:
                raise LiveAcpError("Failed to read standalone Google ACP reply") from None
            if not chunk:
                raise LiveAcpError("Standalone Google ACP closed stdout unexpectedly")
            self._buffer.extend(chunk)
            if len(self._buffer) > _FRAME_LIMIT:
                raise LiveAcpError("Standalone Google ACP frame exceeded size bound")
        raw, _, self._buffer = self._buffer.partition(b"\n")
        return _parse_acp_frame(bytes(raw))

    def _read_reply(self, req_id: int, deadline: float, cancel_event=None) -> dict:
        while True:
            frame = self._read_frame(deadline, cancel_event)
            if "method" in frame:
                if _is_forbidden_method(frame.get("method")):
                    raise AcpToolFaultError(f"Forbidden native ACP method: {frame.get('method')}")
                continue
            if type(frame.get("id")) is int and frame.get("id") == req_id:
                return frame
            raise LiveAcpError("Unexpected standalone Google ACP response id")

    def initialize(self, *, deadline: float) -> None:
        req_id = self._send_request("initialize", {"protocolVersion": 1, "clientCapabilities": {}}, deadline)
        result = self._read_reply(req_id, deadline).get("result")
        if type(result) is not dict or result.get("protocolVersion") != 1:
            raise LiveAcpError("Unexpected standalone Google ACP protocolVersion")
        info, methods = result.get("agentInfo"), result.get("authMethods")
        if (
            type(info) is not dict
            or info.get("version") != "1.5.2"
            or type(methods) is not list
            or sum(type(m) is dict and m.get("id") == "oauth-personal" for m in methods) != 1
        ):
            raise LiveAcpError("Unexpected standalone Google ACP identity")

    def _send_notification(self, method: str, params: dict, deadline: float, cancel_event=None) -> None:
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        packet = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8") + b"\n"
        self._write_all(packet, deadline, cancel_event)

    def _send_result(self, req_id: object, result: dict, deadline: float, cancel_event=None) -> None:
        payload = {"jsonrpc": "2.0", "id": req_id, "result": result}
        packet = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8") + b"\n"
        self._write_all(packet, deadline, cancel_event)

    def new_session(
        self,
        *,
        deadline: float,
        mcp_url: str | None = None,
        mcp_token: str | None = None,
        mcp_max_output_bytes: int = _DEFAULT_MCP_MAX_OUTPUT_BYTES,
    ) -> str:
        if mcp_url is None:
            params = {"cwd": _WORKSPACE, "mcpServers": [], "_meta": {"antigravity": {"enabledTools": []}}}
        else:
            if not isinstance(mcp_token, str) or type(mcp_token) is not str or not mcp_token:
                raise LiveAcpError("MCP session requires a non-empty per-session bearer token")
            params = {
                "cwd": _WORKSPACE,
                "mcpServers": [
                    {
                        "name": MCP_SERVER_NAME,
                        "type": "http",
                        "url": mcp_url,
                        "headers": [{"name": "Authorization", "value": f"Bearer {mcp_token}"}],
                    }
                ],
                "_meta": {
                    "antigravity": {
                        "enabledTools": [],
                        "eagerMcpServers": [MCP_SERVER_NAME],
                        "mcpMaxOutputBytes": mcp_max_output_bytes,
                    }
                },
            }
        req_id = self._send_request("session/new", params, deadline)
        result = self._read_reply(req_id, deadline).get("result")
        sid = result.get(_KEY_SESSION_ID) if type(result) is dict else None
        if type(sid) is not str or _SESSION_ID_RE.fullmatch(sid) is None:
            raise LiveAcpError("Standalone Google ACP did not return a valid sessionId")
        return sid

    def send_cancel(self, session_id: str, *, deadline: float) -> None:
        self._send_notification("session/cancel", {_KEY_SESSION_ID: session_id}, deadline)

    def start_prompt(
        self, session_id: str, prompt_text: str, *, deadline: float, cancel_event=None, req_id: int | None = None,
    ) -> int:
        safe_text = _SURROGATE_RE.sub("\ufffd", prompt_text)
        prefixed = safe_text if safe_text.startswith(_CURRENT_USER_PREFIX) else _CURRENT_USER_PREFIX + safe_text
        params = {_KEY_SESSION_ID: session_id, "prompt": [{"type": "text", "text": prefixed}]}
        return self._send_request("session/prompt", params, deadline, cancel_event, req_id=req_id)

    def set_model(self, session_id: str, model: str, *, deadline: float) -> None:
        params = {"sessionId": session_id, "configId": "model", "value": model}
        req_id = self._send_request("session/set_config_option", params, deadline)
        reply = self._read_reply(req_id, deadline)
        if "error" in reply and "result" not in reply:
            err = reply["error"]
            if type(err) is dict and type(err.get("code")) is int:
                raise AcpModelRejectedError("Standalone Google ACP rejected requested model")
            raise LiveAcpError("Malformed standalone Google ACP error frame")
        result = reply.get("result")
        if not _config_option_matches(result, model):
            raise AcpModelRejectedError("Standalone Google ACP did not confirm requested model")

    def _append_chunk(self, chunks: list[str], total_bytes: int, delta: str) -> int:
        if not delta:
            return total_bytes
        updated = total_bytes + len(delta.encode("utf-8"))
        if updated > _MAX_ANSWER_BYTES:
            raise AcpUpstreamError("Standalone Google ACP reply exceeded byte limit")
        chunks.append(delta)
        return updated

    def prompt(
        self,
        session_id: str,
        prompt_text: str,
        *,
        permit: TurnPermit,
        deadline: float,
        cancel_event=None,
    ) -> LiveAcpTurnResult:
        safe_text = _SURROGATE_RE.sub("\ufffd", prompt_text)
        prefixed = safe_text if safe_text.startswith(_CURRENT_USER_PREFIX) else _CURRENT_USER_PREFIX + safe_text
        params = {"sessionId": session_id, "prompt": [{"type": "text", "text": prefixed}]}
        req_id = self._send_request("session/prompt", params, deadline, cancel_event)
        chunks: list[str] = []
        total_bytes = 0
        while True:
            frame = self._read_frame(deadline, cancel_event)
            if "method" in frame:
                total_bytes = self._append_chunk(chunks, total_bytes, _extract_chunk_or_fault(frame, session_id))
                continue
            if type(frame.get("id")) is not int or frame.get("id") != req_id:
                raise LiveAcpError("Unexpected standalone Google ACP prompt response id")
            receipt = _verify_turn_receipt(permit)
            result = frame.get("result")
            if type(result) is not dict or result.get(_KEY_STOP_REASON) != "end_turn":
                raise AcpUpstreamError("Standalone Google ACP prompt did not finish cleanly")
            return LiveAcpTurnResult(text="".join(chunks), receipt=receipt)


class AcpTurnDriver:
    """Single-owner background pipe stepper for one live tools-enabled session/prompt."""

    def __init__(
        self,
        client: LiveAcpClient,
        *,
        session_id: str,
        prompt_req_id: int,
        on_complete: Callable[[str], None],
        on_fault: Callable[[BaseException], None],
        on_before_resource_deny: Callable[[], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
        poll_factory=select.poll,
    ):
        self._client = client
        self._session_id = session_id
        self._prompt_req_id = prompt_req_id
        self._on_complete = on_complete
        self._on_fault = on_fault
        self._on_before_resource_deny = on_before_resource_deny
        self._clock = clock
        self._poll_factory = poll_factory
        self._lock = threading.Lock()
        self._pending_permissions: Counter[tuple[str, str]] = Counter()
        self._pending_resource_denials: Counter[str] = Counter()
        self._permission_in_flight = False
        self._chunks: list[str] = []
        self._total_bytes = 0
        self._cancel_requested = threading.Event()
        self._cancel_done = threading.Event()
        self._cancelled_cleanly = False
        self._stop = threading.Event()
        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_r, False)
        os.set_blocking(self._wake_w, False)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def arm_step_permissions(
        self,
        mcp_permissions: Counter[tuple[str, str]],
        resource_denials: Counter[str],
    ) -> None:
        with self._lock:
            self._pending_permissions = Counter(mcp_permissions)
            self._pending_resource_denials = Counter(resource_denials)
            self._permission_in_flight = False

    def clear_permission_in_flight(self) -> None:
        with self._lock:
            self._permission_in_flight = False

    def drain_text(self) -> str:
        with self._lock:
            text = "".join(self._chunks)
            self._chunks.clear()
            return text

    def _wake(self) -> None:
        with suppress(OSError):
            os.write(self._wake_w, b"w")

    def request_cancel(self, *, timeout_s: float = 2.0) -> bool:
        """Send session/cancel while MCP call stays suspended and wait for stopReason=='cancelled'."""
        self._cancel_requested.set()
        self._wake()
        self._cancel_done.wait(timeout=timeout_s)
        if not self._cancel_done.is_set():
            self.stop()
            return False
        self._thread.join(timeout=max(0.1, timeout_s))
        return self._cancelled_cleanly and not self._thread.is_alive()

    def stop(self) -> None:
        self._stop.set()
        self._wake()

    def join(self, timeout: float = 2.0) -> None:
        self._thread.join(timeout=timeout)

    def _drain_wake_pipe(self) -> None:
        with suppress(OSError):
            os.read(self._wake_r, 64)

    def _read_next_frame_nonblocking(self) -> dict | None:
        if b"\n" not in self._client._buffer:
            try:
                chunk = os.read(self._client._output, min(16384, _FRAME_LIMIT - len(self._client._buffer) + 1))
            except BlockingIOError:
                return None
            except OSError:
                raise LiveAcpError("Failed to read standalone Google ACP reply") from None
            if not chunk:
                raise LiveAcpError("Standalone Google ACP closed stdout unexpectedly")
            self._client._buffer.extend(chunk)
            if len(self._client._buffer) > _FRAME_LIMIT:
                raise LiveAcpError("Standalone Google ACP frame exceeded size bound")
        if b"\n" not in self._client._buffer:
            return None
        raw, _, self._client._buffer = self._client._buffer.partition(b"\n")
        return _parse_acp_frame(bytes(raw))

    def _reply_permission_option(self, req_id: object, option_id: str) -> None:
        self._client._send_result(
            req_id,
            {"outcome": {"outcome": "selected", _KEY_OPTION_ID: option_id}},
            deadline=self._clock() + 5.0,
        )

    def _send_fault_reject(self, frame: dict, req_id: object) -> None:
        params = frame.get("params")
        options = params.get("options") if isinstance(params, dict) and type(params) is dict else None
        reject_id = find_permission_option_id(options, kind=_OPTION_KIND_REJECT_ONCE)
        if reject_id is not None and _valid_permission_req_id(req_id):
            with suppress(LiveAcpError, OSError, UnicodeEncodeError):
                self._reply_permission_option(req_id, reject_id)

    def _handle_permission_frame(self, frame: dict) -> None:
        req_id = frame.get("id")
        with self._lock:
            try:
                decision, option_id = evaluate_permission_request(
                    frame,
                    session_id=self._session_id,
                    pending_permissions=self._pending_permissions,
                    pending_resource_denials=self._pending_resource_denials,
                    permission_in_flight=self._permission_in_flight,
                )
            except AcpToolFaultError:
                self._send_fault_reject(frame, req_id)
                raise
            if decision == _OPTION_KIND_ALLOW_ONCE:
                self._permission_in_flight = True
        if decision == "reject_resource" and self._on_before_resource_deny is not None:
            self._on_before_resource_deny()
        self._reply_permission_option(req_id, option_id)

    def _handle_prompt_reply(self, frame: dict, *, cancelling: bool) -> bool:
        if type(frame.get("id")) is not int or frame.get("id") != self._prompt_req_id:
            raise LiveAcpError("Unexpected standalone Google ACP prompt response id")
        result = frame.get("result")
        stop_reason = result.get(_KEY_STOP_REASON) if isinstance(result, dict) and type(result) is dict else None
        if cancelling:
            self._cancelled_cleanly = stop_reason == "cancelled"
            self._cancel_done.set()
            return True
        if stop_reason != "end_turn":
            raise AcpUpstreamError("Standalone Google ACP prompt did not finish cleanly")
        self._on_complete(self.drain_text())
        return True

    def _handle_frame(self, frame: dict, *, cancelling: bool) -> bool:
        if "method" not in frame:
            return self._handle_prompt_reply(frame, cancelling=cancelling)
        method = frame.get("method")
        if _is_forbidden_native_method(method):
            raise AcpToolFaultError(f"Forbidden native ACP method: {method}")
        if cancelling:
            return False
        if method == "session/request_permission":
            self._handle_permission_frame(frame)
            return False
        delta = _extract_chunk_or_fault(frame, self._session_id, allow_tool_updates=True)
        if delta:
            with self._lock:
                self._total_bytes = self._client._append_chunk(self._chunks, self._total_bytes, delta)
        return False

    def _read_and_handle(self, *, cancelling: bool) -> bool:
        frame = self._read_next_frame_nonblocking()
        return frame is not None and self._handle_frame(frame, cancelling=cancelling)

    def _process_poll_events(self, events: list[tuple[int, int]], *, cancelling: bool) -> bool:
        for fd, mask in events:
            if fd == self._wake_r:
                self._drain_wake_pipe()
            elif mask & select.POLLIN:
                if self._read_and_handle(cancelling=cancelling):
                    return True
            elif mask & (select.POLLHUP | select.POLLERR | select.POLLNVAL):
                raise LiveAcpError("Standalone Google ACP pipe closed")
        return False

    def _maybe_send_cancel(self, cancel_sent: bool) -> bool:
        if self._cancel_requested.is_set() and not cancel_sent:
            self._client.send_cancel(self._session_id, deadline=self._clock() + 2.0)
            return True
        return cancel_sent

    def _run(self) -> None:
        poll = self._poll_factory()
        poll.register(self._client._output, select.POLLIN | select.POLLHUP | select.POLLERR)
        poll.register(self._wake_r, select.POLLIN)
        cancel_sent = False
        try:
            while not self._stop.is_set():
                cancel_sent = self._maybe_send_cancel(cancel_sent)
                if b"\n" in self._client._buffer:
                    if self._read_and_handle(cancelling=cancel_sent):
                        return
                    continue
                if self._process_poll_events(poll.poll(50), cancelling=cancel_sent):
                    return
        except Exception as exc:
            if isinstance(exc, AcpToolFaultError):
                self._cancel_done.set()
                self._on_fault(exc)
            elif cancel_sent or self._cancel_requested.is_set():
                self._cancel_done.set()
            else:
                self._on_fault(exc)
        finally:
            with suppress(OSError):
                os.close(self._wake_r)
            with suppress(OSError):
                os.close(self._wake_w)
