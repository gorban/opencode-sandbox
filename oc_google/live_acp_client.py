"""Live NDJSON ACP client for text-only Gemini inference with forwarder-receipt authority."""

from dataclasses import dataclass
import json
import os
import re
import select
import time

from oc_orchestrator.protocol import bad_constant, unique

from .metadata_destination import InferenceForwardReceipt, _remaining
from .metadata_ingress import TurnPermit


_WORKSPACE = "/run/oc-proof/empty"
_FRAME_LIMIT = 4 * 1024 * 1024
_MAX_ANSWER_BYTES = 4 * 1024 * 1024
_SESSION_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,256}\Z", re.ASCII)
_CURRENT_USER_PREFIX = "[OC_CURRENT_USER_MESSAGE]\n"
_TOOL_UPDATE_KINDS = frozenset({"tool_call", "tool_call_update"})
_IGNORED_UPDATES = frozenset({"usage_update", "available_commands_update", "agent_thought_chunk", "plan"})


class LiveAcpError(RuntimeError):
    """Base failure for a live standalone Google ACP dialogue."""


class AcpToolFaultError(LiveAcpError):
    """The model or native binary attempted an unauthorized tool/permission/extra call."""


class AcpAuthExpiredError(LiveAcpError):
    """Upstream rejected the Google token with HTTP 401."""


class AcpUpstreamError(LiveAcpError):
    """Upstream inference failed, timed out, or lacked a verified 200 SSE receipt."""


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


def _is_forbidden_method(method: object) -> bool:
    if not isinstance(method, str) or type(method) is not str:
        return False
    return method == "session/request_permission" or method.startswith(("fs/", "terminal/"))


def _extract_chunk_or_fault(frame: dict, session_id: str) -> str:
    method = frame.get("method")
    if _is_forbidden_method(method):
        raise AcpToolFaultError(f"Forbidden native ACP method: {method}")
    if method != "session/update":
        return ""
    params = frame.get("params")
    if type(params) is not dict or params.get("sessionId") != session_id:
        return ""
    update = params.get("update")
    if type(update) is not dict:
        return ""
    kind = update.get("sessionUpdate")
    if kind in _TOOL_UPDATE_KINDS or "toolCallId" in update:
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
    if receipt.saw_function_call:
        raise AcpToolFaultError("Upstream response contained a functionCall part")
    if receipt.saw_malformed_frame:
        raise AcpUpstreamError("Upstream response contained a malformed SSE frame")
    if receipt.status == 401:
        raise AcpAuthExpiredError("Google upstream returned HTTP 401")
    if receipt.status != 200:
        raise AcpUpstreamError(f"Google upstream returned HTTP {receipt.status}")
    if permit.refused_extra_call:
        raise AcpToolFaultError("Host forwarder refused an extra inference call after 200")
    if not receipt.complete_200_sse:
        raise AcpUpstreamError("Google upstream returned incomplete 200 SSE stream")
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

    def _send_request(self, method: str, params: dict, deadline: float, cancel_event=None) -> int:
        req_id = self._allocate_id()
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        packet = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8") + b"\n"
        self._write_all(packet, deadline, cancel_event)
        return req_id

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
            if frame.get("id") == req_id:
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

    def new_session(self, *, deadline: float) -> str:
        params = {"cwd": _WORKSPACE, "mcpServers": [], "_meta": {"antigravity": {"enabledTools": []}}}
        req_id = self._send_request("session/new", params, deadline)
        result = self._read_reply(req_id, deadline).get("result")
        sid = result.get("sessionId") if type(result) is dict else None
        if type(sid) is not str or _SESSION_ID_RE.fullmatch(sid) is None:
            raise LiveAcpError("Standalone Google ACP did not return a valid sessionId")
        return sid

    def set_model(self, session_id: str, model: str, *, deadline: float) -> None:
        params = {"sessionId": session_id, "configId": "model", "value": model}
        req_id = self._send_request("session/set_config_option", params, deadline)
        result = self._read_reply(req_id, deadline).get("result")
        if not _config_option_matches(result, model):
            raise LiveAcpError("Standalone Google ACP did not confirm requested model")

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
        prefixed = prompt_text if prompt_text.startswith(_CURRENT_USER_PREFIX) else _CURRENT_USER_PREFIX + prompt_text
        params = {"sessionId": session_id, "prompt": [{"type": "text", "text": prefixed}]}
        req_id = self._send_request("session/prompt", params, deadline, cancel_event)
        chunks: list[str] = []
        total_bytes = 0
        while True:
            frame = self._read_frame(deadline, cancel_event)
            if "method" in frame:
                total_bytes = self._append_chunk(chunks, total_bytes, _extract_chunk_or_fault(frame, session_id))
                continue
            if frame.get("id") != req_id:
                raise LiveAcpError("Unexpected standalone Google ACP prompt response id")
            receipt = _verify_turn_receipt(permit)
            result = frame.get("result")
            if type(result) is not dict or result.get("stopReason") != "end_turn":
                raise AcpUpstreamError("Standalone Google ACP prompt did not finish cleanly")
            return LiveAcpTurnResult(text="".join(chunks), receipt=receipt)
