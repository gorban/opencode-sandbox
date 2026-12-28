"""Reply correlation, init-predicate gating, cancelled tombstones, keepalive & 2-strike policy for T2c."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import NoReturn

from .t2c_launch import T2cRefusal
from .t2c_protocol import (
    MAX_ERROR_TEXT_BYTES,
    validate_hook_callback_response,
    validate_jsonrpc_error_or_result,
)


DEFAULT_ENTRY_DEADLINE_S = 120.0
DEFAULT_TOOL_CALL_TIMEOUT_S = 7080.0
LATE_REPLY_GRACE_S = 5.0
MAX_CANCELLED_TOMBSTONES = 64
MAX_EXPIRED_LONG_IDS = 128
MAX_OUTSTANDING_SANDBOX_REQUESTS = 64
MAX_SANDBOX_STRIKES_PER_JOB = 2
LATE_CANCELLED_REPLY_IS_VIOLATION = False

_DIR_S2H = "sandbox_to_holder"
_DIR_H2S = "holder_to_sandbox"
_TYPE_CTRL_RESP = "control_response"
_TYPE_CTRL_CANCEL = "control_cancel_request"
_TYPE_KEEP_ALIVE = "keep_alive"
_SUB_SUCCESS = "success"
_SUB_ERROR = "error"
_SUB_MCP_MSG = "mcp_message"
_SUB_HOOK_CB = "hook_callback"
_SUB_CAN_USE_TOOL = "can_use_tool"
_KEY_TYPE = "type"
_KEY_SUBTYPE = "subtype"
_KEY_REQUEST_ID = "request_id"
_KEY_RESPONSE = "response"
_KEY_MCP_RESP = "mcp_response"
_KEY_ERROR = "error"
_KEY_NOTIF_INIT = "notifications/initialized"
_KEY_NOTIF_CANCEL = "notifications/cancelled"
_KEY_TOOLS_LIST = "tools/list"
_KEY_TOOLS_CALL = "tools/call"


@dataclass(frozen=True, slots=True)
class PendingRequest:
    """One outstanding holder->sandbox request awaiting a single correlated reply."""

    request_id: str
    kind: str
    deadline: float
    jsonrpc_id: int | str | None = None
    mcp_method: str | None = None
    callback_id: str | None = None
    hook_event: str | None = None
    tool_use_id: str | None = None


@dataclass(frozen=True, slots=True)
class CancelledTombstone:
    """Bounded single-use record for a recently cancelled tool/hook request (Item 4b)."""

    request_id: str
    expected_kind: str
    cancelled_at: float
    original_deadline: float


@dataclass(frozen=True, slots=True)
class CorrelatedReply:
    """Result of correlating one sandbox `control_response`."""

    action: str
    canonical_frame: dict[str, object] | None
    triggers_upstream: bool
    discovered_tools: frozenset[str] | None = None
    receipt_code: str = ""
    answers_tool: bool = False


def _refuse(code: str, *, subtype: str = "", field: str = "") -> NoReturn:
    raise T2cRefusal(
        code,
        direction=_DIR_S2H,
        message_type=_TYPE_CTRL_RESP,
        subtype=subtype,
        field=field,
        refusal_class="sandbox",
    )


def _handle_cancelled_reply(
    tombstone: CancelledTombstone,
    *,
    now: float,
    reply_kind: str,
) -> CorrelatedReply:
    """Single policy gate for a late reply to a recently cancelled entry (Item 4b)."""
    if LATE_CANCELLED_REPLY_IS_VIOLATION:
        _refuse("late_cancelled_reply", subtype=tombstone.expected_kind, field=_KEY_REQUEST_ID)
    grace_limit = min(tombstone.original_deadline, tombstone.cancelled_at + LATE_REPLY_GRACE_S)
    if now > grace_limit:
        _refuse("late_reply_past_grace", subtype=tombstone.expected_kind, field=_KEY_REQUEST_ID)
    if reply_kind not in (tombstone.expected_kind, _SUB_ERROR):
        _refuse("mismatched_cancelled_reply_kind", subtype=tombstone.expected_kind, field=_KEY_RESPONSE)
    return CorrelatedReply(
        action="drop_late_cancelled",
        canonical_frame=None,
        triggers_upstream=False,
        receipt_code="late_cancelled_reply_dropped",
    )


class ReplyCorrelator:
    """Tracks outstanding holder->sandbox requests, init-predicate state, and cancelled tombstones."""

    def __init__(
        self,
        *,
        entry_timeout_s: float = DEFAULT_ENTRY_DEADLINE_S,
        tool_entry_timeout_s: float = DEFAULT_TOOL_CALL_TIMEOUT_S,
    ) -> None:
        self._entry_timeout_s = entry_timeout_s
        self._tool_entry_timeout_s = tool_entry_timeout_s
        self._active: dict[str, PendingRequest] = {}
        self._consumed: set[str] = set()
        self._tombstones: dict[str, CancelledTombstone] = {}
        self._interrupt_cancelled_tool_rpc_ids: dict[tuple[type, int | str], float] = {}
        self._expired_long: dict[str, float] = {}
        self._sandbox_requests: dict[str, str] = {}
        self._init_predicate_passed = False
        self._notif_initialized_sent = False
        self._frozen_tools: frozenset[str] | None = None

    @property
    def init_predicate_passed(self) -> bool:
        return self._init_predicate_passed

    @property
    def frozen_tools(self) -> frozenset[str] | None:
        return self._frozen_tools

    def has_active_tools_call(self, *, now: float) -> bool:
        """Return True iff an uncancelled `tools/call` is currently parked awaiting sandbox reply (M1c Path B)."""
        self._evict_expired(now)
        return any(e.kind == _SUB_MCP_MSG and e.mcp_method == _KEY_TOOLS_CALL for e in self._active.values())

    def open_tool_or_hook_requests(self, *, now: float) -> frozenset[str]:
        self._evict_expired(now)
        return frozenset(
            rid for rid, pending in self._active.items()
            if pending.kind == _SUB_HOOK_CB or (pending.kind == _SUB_MCP_MSG and pending.mcp_method == _KEY_TOOLS_CALL)
        )

    def unanswered_tool_or_hook_requests(self, *, now: float) -> frozenset[str]:
        return self.open_tool_or_hook_requests(now=now) | frozenset(self._expired_long)

    def reset_for_new_process(self) -> None:
        """Clear all active entries and tombstones on process exit so stale IDs are rejected."""
        self._active.clear()
        self._consumed.clear()
        self._tombstones.clear()
        self._interrupt_cancelled_tool_rpc_ids.clear()
        self._expired_long.clear()
        self._sandbox_requests.clear()
        self._init_predicate_passed = False
        self._notif_initialized_sent = False
        self._frozen_tools = None

    def mark_init_predicate_passed(self, *, tools: frozenset[str], manifest_tools: frozenset[str] | None) -> None:
        """Freeze tool list once `system/init` predicate passes; verify consistency with initialize manifest."""
        if manifest_tools is not None and tools != manifest_tools:
            raise T2cRefusal(
                "manifest_tools_list_mismatch",
                direction=_DIR_H2S,
                message_type="system",
                subtype="init",
                field="tools",
                refusal_class="upstream",
            )
        self._frozen_tools = tools
        self._init_predicate_passed = True

    def register_sandbox_request(self, request_id: str, subtype: str) -> None:
        """Record an outstanding sandbox->holder control_request (set_model, interrupt, etc.)."""
        if request_id in self._sandbox_requests:
            _refuse("duplicate_sandbox_request_id", subtype=subtype, field=_KEY_REQUEST_ID)
        if len(self._sandbox_requests) >= MAX_OUTSTANDING_SANDBOX_REQUESTS:
            _refuse("too_many_sandbox_requests", subtype=subtype, field=_KEY_REQUEST_ID)
        self._sandbox_requests[request_id] = subtype

    def consume_sandbox_request(self, request_id: str) -> str:
        """Match and consume a holder->sandbox control_response for a sandbox control_request."""
        subtype = self._sandbox_requests.pop(request_id, None)
        if subtype is None:
            raise T2cRefusal(
                "unsolicited_holder_control_response",
                direction=_DIR_H2S,
                message_type=_TYPE_CTRL_RESP,
                field=_KEY_REQUEST_ID,
                refusal_class="upstream",
            )
        return subtype

    def register_holder_mcp_request(
        self,
        *,
        request_id: str,
        method: str,
        jsonrpc_id: int | str | None,
        now: float,
    ) -> bool:
        """Register holder->sandbox `mcp_message`. Returns True if forwarded, refuses invalid post-init calls."""
        self._evict_expired(now)
        if method == _KEY_TOOLS_LIST and self._init_predicate_passed:
            raise T2cRefusal(
                "post_init_tools_list_refused",
                direction=_DIR_H2S,
                message_type="control_request",
                subtype=method,
                refusal_class="upstream",
            )
        if method == _KEY_NOTIF_INIT:
            if self._notif_initialized_sent:
                raise T2cRefusal(
                    "duplicate_notifications_initialized",
                    direction=_DIR_H2S,
                    message_type="control_request",
                    subtype=method,
                    refusal_class="upstream",
                )
            self._notif_initialized_sent = True
            self._store_active(PendingRequest(
                request_id=request_id,
                kind=_KEY_NOTIF_INIT,
                deadline=now + self._entry_timeout_s,
                mcp_method=method,
            ))
            return True
        if method == _KEY_NOTIF_CANCEL:
            if type(jsonrpc_id) is bool:
                raise T2cRefusal(
                    "invalid_jsonrpc_id_type",
                    direction=_DIR_H2S,
                    message_type="control_request",
                    subtype=method,
                    refusal_class="upstream",
                )
            self._cancel_tools_call_by_jsonrpc_id(jsonrpc_id, now=now)
            self._store_active(PendingRequest(
                request_id=request_id,
                kind=_KEY_NOTIF_CANCEL,
                deadline=now + self._entry_timeout_s,
                mcp_method=method,
            ))
            return True
        if jsonrpc_id is None or type(jsonrpc_id) is bool or type(jsonrpc_id) not in (int, str):
            raise T2cRefusal(
                "missing_jsonrpc_id",
                direction=_DIR_H2S,
                message_type="control_request",
                subtype=method,
                refusal_class="upstream",
            )
        if method == _KEY_TOOLS_CALL:
            self._interrupt_cancelled_tool_rpc_ids.pop((type(jsonrpc_id), jsonrpc_id), None)
        timeout_s = self._tool_entry_timeout_s if method == _KEY_TOOLS_CALL else self._entry_timeout_s
        self._store_active(PendingRequest(
            request_id=request_id,
            kind=_SUB_MCP_MSG,
            deadline=now + timeout_s,
            jsonrpc_id=jsonrpc_id,
            mcp_method=method,
        ))
        return True

    def register_holder_hook_callback(
        self,
        *,
        request_id: str,
        callback_id: str,
        hook_event: str,
        tool_use_id: str,
        now: float,
    ) -> None:
        """Register an outstanding holder->sandbox `hook_callback`."""
        self._evict_expired(now)
        self._store_active(PendingRequest(
            request_id=request_id,
            kind=_SUB_HOOK_CB,
            deadline=now + self._entry_timeout_s,
            callback_id=callback_id,
            hook_event=hook_event,
            tool_use_id=tool_use_id,
        ))

    def _store_active(self, entry: PendingRequest) -> None:
        if (
            entry.request_id in self._active
            or entry.request_id in self._consumed
            or entry.request_id in self._tombstones
            or entry.request_id in self._expired_long
        ):
            raise T2cRefusal(
                "duplicate_holder_request_id",
                direction=_DIR_H2S,
                message_type="control_request",
                field=_KEY_REQUEST_ID,
                refusal_class="upstream",
            )
        self._active[entry.request_id] = entry

    def cancel_request(self, request_id: str, *, now: float) -> None:
        """Move an active outstanding tool/hook entry into bounded cancelled_tombstones (Item 4b)."""
        self._evict_expired(now)
        entry = self._active.get(request_id)
        if entry is None or entry.kind in (_KEY_NOTIF_INIT, _KEY_NOTIF_CANCEL):
            raise T2cRefusal(
                "cancel_unknown_request",
                direction=_DIR_S2H,
                message_type=_TYPE_CTRL_CANCEL,
                field=_KEY_REQUEST_ID,
                refusal_class="sandbox",
            )
        self._active.pop(request_id)
        self._record_tombstone(entry, now=now)

    def cancel_holder_request(self, request_id: str, *, now: float) -> bool:
        """Move an active holder->sandbox request into tombstones; return False on benign unknown/finished race."""
        self._evict_expired(now)
        entry = self._active.get(request_id)
        if entry is None:
            return False
        self._active.pop(request_id)
        self._record_tombstone(entry, now=now)
        return True

    def cancel_all_in_flight(self, *, now: float) -> None:
        """Move all active tool/hook entries into tombstones when `interrupt` cancels an in-flight turn."""
        self._evict_expired(now)
        cancelled = [entry for entry in self._active.values() if entry.kind in (_SUB_MCP_MSG, _SUB_HOOK_CB)]
        for entry in cancelled:
            self._active.pop(entry.request_id)
            self._record_tombstone(entry, now=now)
            if entry.kind == _SUB_MCP_MSG and entry.mcp_method == _KEY_TOOLS_CALL and entry.jsonrpc_id is not None:
                self._record_interrupt_cancelled_tool_rpc_id(entry.jsonrpc_id, expiry=min(entry.deadline, now + LATE_REPLY_GRACE_S))

    def _record_interrupt_cancelled_tool_rpc_id(self, jsonrpc_id: int | str, *, expiry: float) -> None:
        key = (type(jsonrpc_id), jsonrpc_id)
        if key not in self._interrupt_cancelled_tool_rpc_ids and len(self._interrupt_cancelled_tool_rpc_ids) >= MAX_CANCELLED_TOMBSTONES:
            oldest_key = min(self._interrupt_cancelled_tool_rpc_ids, key=self._interrupt_cancelled_tool_rpc_ids.__getitem__)
            self._interrupt_cancelled_tool_rpc_ids.pop(oldest_key)
        self._interrupt_cancelled_tool_rpc_ids[key] = expiry

    def _cancel_tools_call_by_jsonrpc_id(self, target_id: int | str | None, *, now: float) -> None:
        matches = (
            entry for entry in self._active.values()
            if entry.kind == _SUB_MCP_MSG
            and entry.mcp_method == _KEY_TOOLS_CALL
            and type(entry.jsonrpc_id) is type(target_id)
            and entry.jsonrpc_id == target_id
        )
        found = next(matches, None)
        if found is not None:
            self._active.pop(found.request_id)
            self._record_tombstone(found, now=now)
            return
        if target_id is not None and self._interrupt_cancelled_tool_rpc_ids.pop((type(target_id), target_id), None) is not None:
            return
        raise T2cRefusal(
            "cancel_unmatched_tools_call",
            direction=_DIR_H2S,
            message_type="control_request",
            subtype=_KEY_NOTIF_CANCEL,
            refusal_class="upstream",
        )

    def _record_tombstone(self, entry: PendingRequest, *, now: float) -> None:
        if len(self._tombstones) >= MAX_CANCELLED_TOMBSTONES:
            oldest_key = min(self._tombstones, key=lambda k: self._tombstones[k].cancelled_at)
            self._tombstones.pop(oldest_key)
        expected_kind = _SUB_MCP_MSG if entry.kind in (_KEY_NOTIF_INIT, _KEY_NOTIF_CANCEL) else entry.kind
        self._tombstones[entry.request_id] = CancelledTombstone(
            request_id=entry.request_id,
            expected_kind=expected_kind,
            cancelled_at=now,
            original_deadline=entry.deadline,
        )

    def _evict_expired(self, now: float) -> None:
        for rpc_key in [k for k, exp in self._interrupt_cancelled_tool_rpc_ids.items() if now > exp]:
            self._interrupt_cancelled_tool_rpc_ids.pop(rpc_key)
        for req_id in [k for k, v in self._active.items() if now > v.deadline]:
            entry = self._active.pop(req_id)
            if entry.kind == _SUB_MCP_MSG and entry.mcp_method == _KEY_TOOLS_CALL:
                if len(self._expired_long) >= MAX_EXPIRED_LONG_IDS:
                    oldest_key = min(self._expired_long, key=self._expired_long.__getitem__)
                    self._expired_long.pop(oldest_key)
                self._expired_long[req_id] = entry.deadline

    def correlate_sandbox_response(self, frame: Mapping[str, object], *, now: float) -> CorrelatedReply:
        """Correlate, validate, and atomically consume one sandbox `control_response`."""
        self._evict_expired(now)
        if set(frame) != {_KEY_TYPE, _KEY_RESPONSE} or frame[_KEY_TYPE] != _TYPE_CTRL_RESP:
            _refuse("invalid_control_response_envelope")
        resp = frame[_KEY_RESPONSE]
        if type(resp) is not dict:
            _refuse("invalid_control_response_body")
        sub = resp.get(_KEY_SUBTYPE)
        req_id = resp.get(_KEY_REQUEST_ID)
        if type(req_id) is not str or sub not in (_SUB_SUCCESS, _SUB_ERROR):
            _refuse("invalid_control_response_header", field=_KEY_REQUEST_ID)
        if _is_can_use_tool_payload(resp):
            _refuse("can_use_tool_reply_refused", subtype=_SUB_CAN_USE_TOOL)
        if req_id in self._consumed:
            _refuse("duplicate_control_response", field=_KEY_REQUEST_ID)
        tombstone = self._tombstones.pop(req_id, None)
        if tombstone is not None:
            self._consumed.add(req_id)
            reply_kind = _validate_and_classify_tombstone_reply(resp)
            return _handle_cancelled_reply(tombstone, now=now, reply_kind=reply_kind)
        if req_id in self._expired_long:
            self._expired_long.pop(req_id)
            self._consumed.add(req_id)
            return CorrelatedReply(
                action="expired_tool_reply",
                canonical_frame=None,
                triggers_upstream=False,
                receipt_code="tool_call_expired",
            )
        entry = self._active.pop(req_id, None)
        if entry is None:
            _refuse("unsolicited_or_expired_response", field=_KEY_REQUEST_ID)
        self._consumed.add(req_id)
        if sub == _SUB_ERROR:
            return self._correlate_error_variant(entry, resp)
        return self._correlate_success_variant(entry, resp)

    def _correlate_error_variant(self, entry: PendingRequest, resp: Mapping[str, object]) -> CorrelatedReply:
        if entry.kind in (_KEY_NOTIF_INIT, _KEY_NOTIF_CANCEL):
            _refuse("error_reply_to_notification", subtype=entry.kind)
        if set(resp) != {_KEY_SUBTYPE, _KEY_REQUEST_ID, _KEY_ERROR}:
            _refuse("unexpected_error_response_keys", subtype=entry.kind)
        err_text = resp[_KEY_ERROR]
        if type(err_text) is not str or len(err_text.encode("utf-8")) > MAX_ERROR_TEXT_BYTES:
            _refuse("invalid_control_error_text", subtype=entry.kind, field=_KEY_ERROR)
        canonical = {
            _KEY_TYPE: _TYPE_CTRL_RESP,
            _KEY_RESPONSE: {_KEY_SUBTYPE: _SUB_ERROR, _KEY_REQUEST_ID: entry.request_id, _KEY_ERROR: err_text},
        }
        answers_tool = entry.kind == _SUB_MCP_MSG and entry.mcp_method == _KEY_TOOLS_CALL
        triggers = answers_tool or (
            entry.kind == _SUB_HOOK_CB and entry.hook_event in ("PreToolUse", "PostToolUse")
        )
        return CorrelatedReply("forward", canonical, triggers_upstream=triggers, answers_tool=answers_tool)

    def _correlate_success_variant(self, entry: PendingRequest, resp: Mapping[str, object]) -> CorrelatedReply:
        if set(resp) != {_KEY_SUBTYPE, _KEY_REQUEST_ID, _KEY_RESPONSE} or type(resp[_KEY_RESPONSE]) is not dict:
            _refuse("unexpected_success_response_keys", subtype=entry.kind)
        body = resp[_KEY_RESPONSE]
        if entry.kind in (_KEY_NOTIF_INIT, _KEY_NOTIF_CANCEL):
            mcp_ack = body.get(_KEY_MCP_RESP)
            if (
                set(body) != {_KEY_MCP_RESP}
                or type(mcp_ack) is not dict
                or set(mcp_ack) != {"jsonrpc", "result", "id"}
                or mcp_ack["jsonrpc"] != "2.0"
                or mcp_ack["result"] != {}
                or type(mcp_ack["id"]) is not int
                or mcp_ack["id"] != 0
            ):
                _refuse("invalid_notif_initialized_ack", subtype=entry.kind)
            return CorrelatedReply("forward", {_KEY_TYPE: _TYPE_CTRL_RESP, _KEY_RESPONSE: dict(resp)}, triggers_upstream=False)
        if entry.kind == _SUB_MCP_MSG:
            if set(body) != {_KEY_MCP_RESP}:
                _refuse("invalid_mcp_response_wrapper", subtype=entry.mcp_method or "")
            clean_mcp, tools = validate_jsonrpc_error_or_result(
                body[_KEY_MCP_RESP],
                expected_id=entry.jsonrpc_id,
                method=entry.mcp_method or "",
            )
            canonical = {
                _KEY_TYPE: _TYPE_CTRL_RESP,
                _KEY_RESPONSE: {
                    _KEY_SUBTYPE: _SUB_SUCCESS,
                    _KEY_REQUEST_ID: entry.request_id,
                    _KEY_RESPONSE: {_KEY_MCP_RESP: clean_mcp},
                },
            }
            return CorrelatedReply(
                "forward",
                canonical,
                triggers_upstream=entry.mcp_method == _KEY_TOOLS_CALL,
                discovered_tools=tools,
                answers_tool=entry.mcp_method == _KEY_TOOLS_CALL,
            )
        clean_hook = validate_hook_callback_response(body, hook_event=entry.hook_event or "")
        canonical = {
            _KEY_TYPE: _TYPE_CTRL_RESP,
            _KEY_RESPONSE: {
                _KEY_SUBTYPE: _SUB_SUCCESS,
                _KEY_REQUEST_ID: entry.request_id,
                _KEY_RESPONSE: clean_hook,
            },
        }
        return CorrelatedReply("forward", canonical, triggers_upstream=entry.hook_event == "PostToolUse")


def _is_can_use_tool_payload(resp: Mapping[str, object]) -> bool:
    inner = resp.get(_KEY_RESPONSE)
    if type(inner) is not dict:
        return False
    return bool(set(inner) & {"behavior", "updatedPermissions", "updatedInput", "permissionDecision"})


def _validate_tombstone_mcp_envelope(inner: Mapping[str, object]) -> None:
    mcp = inner[_KEY_MCP_RESP]
    if set(inner) != {_KEY_MCP_RESP} or type(mcp) is not dict or mcp.get("jsonrpc") != "2.0":
        _refuse("malformed_tombstone_mcp_reply", subtype=_SUB_MCP_MSG)
    has_res, has_err = "result" in mcp, _KEY_ERROR in mcp
    if type(mcp.get("id")) not in (int, str) or has_res == has_err or set(mcp) != {"jsonrpc", "id", "result" if has_res else _KEY_ERROR}:
        _refuse("malformed_tombstone_mcp_reply", subtype=_SUB_MCP_MSG)


def _validate_and_classify_tombstone_reply(resp: Mapping[str, object]) -> str:
    if resp.get(_KEY_SUBTYPE) == _SUB_ERROR:
        err = resp.get(_KEY_ERROR)
        if set(resp) != {_KEY_SUBTYPE, _KEY_REQUEST_ID, _KEY_ERROR} or type(err) is not str or len(err.encode("utf-8")) > MAX_ERROR_TEXT_BYTES:
            _refuse("malformed_tombstone_error_reply", subtype=_SUB_ERROR)
        return _SUB_ERROR
    if set(resp) != {_KEY_SUBTYPE, _KEY_REQUEST_ID, _KEY_RESPONSE} or type(resp[_KEY_RESPONSE]) is not dict:
        _refuse("malformed_tombstone_reply", subtype=_SUB_SUCCESS)
    inner = resp[_KEY_RESPONSE]
    if _KEY_MCP_RESP in inner:
        _validate_tombstone_mcp_envelope(inner)
        return _SUB_MCP_MSG
    if not inner or (set(inner) == {"hookSpecificOutput"} and type(inner["hookSpecificOutput"]) is dict):
        return _SUB_HOOK_CB
    _refuse("malformed_tombstone_hook_reply", subtype=_SUB_HOOK_CB)


class KeepAliveTracker:
    """Enforces `keep_alive` rate bound (empty payload, at most 1 per second, deterministic clock)."""

    def __init__(self, *, min_interval_s: float = 1.0) -> None:
        self._min_interval_s = min_interval_s
        self._last_seen: float | None = None

    def check(self, frame: Mapping[str, object], *, now: float) -> dict[str, str]:
        if set(frame) != {_KEY_TYPE} or frame[_KEY_TYPE] != _TYPE_KEEP_ALIVE:
            raise T2cRefusal("invalid_keep_alive", direction=_DIR_S2H, message_type=_TYPE_KEEP_ALIVE)
        if self._last_seen is not None and (now - self._last_seen) < self._min_interval_s:
            raise T2cRefusal("keep_alive_rate_exceeded", direction=_DIR_S2H, message_type=_TYPE_KEEP_ALIVE)
        self._last_seen = now
        return {_KEY_TYPE: _TYPE_KEEP_ALIVE}


class JobStrikeTracker:
    """Tracks sandbox-originated violations (2-strike route retirement) vs upstream/compaction refusals."""

    def __init__(self, *, max_strikes: int = MAX_SANDBOX_STRIKES_PER_JOB) -> None:
        self._max_strikes = max_strikes
        self._strikes = 0
        self._retired = False

    @property
    def strikes(self) -> int:
        return self._strikes

    @property
    def route_retired(self) -> bool:
        return self._retired

    def record_refusal(self, refusal: T2cRefusal) -> bool:
        """Record a refusal and return True iff the job's Claude route is now retired."""
        if refusal.refusal_class == "sandbox":
            self._strikes += 1
            if self._strikes >= self._max_strikes:
                self._retired = True
        return self._retired
