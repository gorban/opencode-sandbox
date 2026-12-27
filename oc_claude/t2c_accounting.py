"""Per-model-call accounting, OrdinaryHoldStore integration, durable 5h/7d reserved ledger, and spawn caps."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time

from oc_providers import ordinary_holds
from oc_providers.launch_limits import BudgetClaim, InstanceRequestBudget
from oc_providers.ordinary_holds import (
    OrdinaryHoldActiveError,
    OrdinaryHoldError,
    OrdinaryHoldLockBusyError,
    OrdinaryHoldRecord,
    OrdinaryHoldStore,
    PendingSendEntry,
)

from .t2c_launch import DEFAULT_RESERVED_OUTPUT_TOKENS, REFUSAL_NORMAL_STOP, T2cRefusal, resolve_effective_output_tokens


MAX_CALLS_PER_DISPATCH = 100
MAX_CALLS_PER_JOB = 1_000
MAX_LIVE_SPAWNS = 1
MAX_SPAWN_QUEUE_WAITERS = 8
MAX_SPAWN_QUEUE_WAIT_S = 30.0
MAX_SPAWNS_PER_HOUR = 240
MAX_SPAWNS_PER_JOB = 1_000
ROLLING_5H_WINDOW_S = 5 * 3600
ROLLING_7D_WINDOW_S = 7 * 86400
LEDGER_BUCKET_S = 60
DEFAULT_5H_TOKEN_CAP = 150_000_000
DEFAULT_7D_TOKEN_CAP = 1_000_000_000
CLAUDE_STEP_CALLS = 2
MAX_FREE_CLAUDE_REQUESTS = 32
_CALL_MESSAGE_ID = re.compile(r"[A-Za-z0-9_-]{1,256}\Z", re.ASCII)
_PARTIAL_STREAM_VIEW = re.compile(
    rb'^\s*\{\s*"type"\s*:\s*"stream_event"\s*,\s*"event"\s*:\s*\{\s*"type"\s*:\s*'
    rb'"(?:message_delta|message_stop|content_block_start|content_block_delta|content_block_stop)"'
)
_USAGE_TOKEN_KEYS = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")
# Native refusal statuses with no observed start are assumed to have used no tokens.
# Claude Code can report 529 for an overloaded_error on an HTTP 200 stream.
_NO_USAGE_STATUSES = frozenset((400, 401, 402, 403, 404, 413, 429, 529))
_NATIVE_STATUS_FIELDS = ("api_error_status", "http_status", "status_code", "http_status_code", "error_status", "status")
_SYNTHETIC_MODEL = "<synthetic>"
MAX_SETTLEMENT_CLOCK_BACKSTEP_S = 5
CANCEL_GRACE_DEADLINE_S = 10.0

MID_TOOL_ROUND_LIMIT_MESSAGE = (
    "Claude usage limit reached before the next model step; all tool calls and replies "
    "completed so far remain saved in this conversation (start a new launch or adjust limits in providers.toml)."
)
CLAUDE_BUSY_OTHER_CONVERSATION_MESSAGE = (
    "Claude is busy with another answer; only one can run at a time, including subagents. "
    "If you stopped at a permission question, send a message in that conversation or wait up to 5 minutes."
)

_DIR_HOST = "host"
_MSG_ACCT = "accounting"
_REFUSAL_LIMIT = "limit"
_REFUSAL_UPSTREAM = "upstream"
_LEDGER_FILENAME = "rolling-ledger.json"
_ORIGINS_FILENAME = "rolling-origins.json"
_LEDGER_LOCK_NAME = "rolling-ledger.lock"
_MAX_LEDGER_BYTES = 1 * 1024 * 1024
_READ_CHUNK = 65_536


def format_hold_message(label: str, reason: str, *, finding_kind: str | None = None) -> str:
    """Return the one-sentence actionable message for a durable Claude hold."""
    detail = f"{reason}: {finding_kind}" if finding_kind else reason
    return (
        f"Claude instance '{label}' is held ({detail}); "
        f"run `oc-sandbox claude recover-hold {label}` after verifying account usage."
    )


def _require_bounded_int(name: str, value: object, minimum: int, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return value


def _is_finite_positive_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


def resolve_claude_max_live_spawns(request_budget: object) -> int:
    """Return effective per-profile live spawn cap clamped to MAX_LIVE_SPAWNS."""
    if request_budget is None:
        return MAX_LIVE_SPAWNS
    raw = getattr(request_budget, "max_concurrent", None)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        return MAX_LIVE_SPAWNS
    return min(MAX_LIVE_SPAWNS, raw)


def format_spawn_busy_message(
    code: str,
    *,
    max_live: int = MAX_LIVE_SPAWNS,
    max_waiters: int = MAX_SPAWN_QUEUE_WAITERS,
    max_wait_s: float = MAX_SPAWN_QUEUE_WAIT_S,
) -> str:
    """Return a clear one-sentence non-strike busy/rate-cap message."""
    del max_wait_s
    if code in ("claude_profile_busy", "spawn_queue_timeout"):
        return CLAUDE_BUSY_OTHER_CONVERSATION_MESSAGE
    if code == "spawn_queue_full":
        return (
            f"Claude spawn queue is full ({max_live} live, {max_waiters} waiting); "
            "wait for an active turn to finish and retry."
        )
    if code == "spawn_aborted":
        return "Claude launch is closing or revoked; start a fresh `oc-sandbox` launch to resume."
    return "Claude spawn rate limit reached for this hour or launch; retry later or start a new launch."


def _strict_nonneg_int(val: object) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return None


def _native_usage(frame: Mapping[str, object]) -> dict | None:
    usage = frame.get("usage")
    if type(usage) is not dict:
        msg = frame.get("message")
        usage = msg.get("usage") if type(msg) is dict else None
    return usage if type(usage) is dict else None


def extract_claude_usage_pair(frame: Mapping[str, object]) -> tuple[int, int] | None:
    """Extract (total_input_tokens, output_tokens) from a result/assistant/stream frame usage dict."""
    usage = _native_usage(frame)
    if usage is None:
        return None
    inp = _native_input_tokens(usage)
    out = _strict_nonneg_int(usage.get("output_tokens"))
    if inp is None or out is None:
        return None
    return inp, out


def _native_input_tokens(usage: Mapping[str, object]) -> int | None:
    inp = _strict_nonneg_int(usage.get("input_tokens"))
    cache_create = _strict_nonneg_int(usage.get("cache_creation_input_tokens", 0))
    cache_read = _strict_nonneg_int(usage.get("cache_read_input_tokens", 0))
    if inp is None or cache_create is None or cache_read is None:
        return None
    return inp + cache_create + cache_read


def native_claude_http_status(frame: Mapping[str, object]) -> int | None:
    statuses = {
        value for key in _NATIVE_STATUS_FIELDS
        if type(value := frame.get(key)) is int and 400 <= value <= 599
    }
    return next(iter(statuses)) if len(statuses) == 1 else None


def native_claude_refusal_is_free(frame: Mapping[str, object]) -> bool:
    return native_claude_http_status(frame) in _NO_USAGE_STATUSES


@dataclass(frozen=True, slots=True)
class ClaudeStepUsage:
    """Completed calls and the count of incomplete calls observed in one claim."""

    completed: tuple[tuple[int, int], ...]
    incomplete: int
    incomplete_inputs: tuple[int | None, ...] = ()
    zero_usage_attempts: int = 0
    observed_record_count: int = 0
    wire_counted: bool = False
    incomplete_ids: tuple[str, ...] = ()
    interrupted_input_index: int | None = None

    def total(self) -> tuple[int, int] | None:
        if not self.completed:
            return None
        return sum(pair[0] for pair in self.completed), sum(pair[1] for pair in self.completed)


@dataclass(slots=True)
class ClaudeLifetimeUsage:
    """Native counters and paid attempts already settled in this holder process."""

    finished_before_claim: int = 0
    refused: int = 0
    booked_paid: int = 0
    booked_refused: int = 0
    wire_at_progress: int | None = 0
    steps_without_wire_settlement: int = 0
    highest_wire_count: int = 0
    counter_inconsistent: bool = False

    def unexplained(self, wire_count: int | None, observed: ClaudeStepUsage) -> int | None:
        if wire_count is None or self.counter_inconsistent:
            return None
        known = self.finished_before_claim + len(observed.completed) + self.refused
        if wire_count < known or wire_count < self.highest_wire_count:
            self.counter_inconsistent = True
            return None
        self.highest_wire_count = wire_count
        return max(0, wire_count - known - self.booked_paid)

    def observe_progress(self, wire_count: int | None) -> None:
        self.wire_at_progress = wire_count

    def observe_retry(self, wire_count: int | None, *, refused: bool) -> None:
        self.observe_progress(wire_count)
        self.refused += int(refused)

    def observe_terminal_refusal(self, wire_count: int | None, observed: ClaudeStepUsage) -> None:
        known = self.finished_before_claim + len(observed.completed) + self.booked_paid + self.refused
        if (
            wire_count is not None and self.wire_at_progress is not None and wire_count > self.wire_at_progress
            and wire_count > known + len(observed.incomplete_inputs)
        ):
            self.refused += 1

    def settlement(
        self, observed: ClaudeStepUsage, *, paid: int, interrupted_id: str | None = None,
    ) -> ClaudeStepUsage:
        interrupted_index = observed.incomplete_ids.index(interrupted_id) if interrupted_id in observed.incomplete_ids else None
        return ClaudeStepUsage(
            completed=observed.completed,
            incomplete=max(paid, len(observed.incomplete_inputs)),
            incomplete_inputs=observed.incomplete_inputs,
            zero_usage_attempts=self.refused - self.booked_refused,
            observed_record_count=observed.observed_record_count,
            wire_counted=True,
            incomplete_ids=observed.incomplete_ids,
            interrupted_input_index=interrupted_index,
        )

    def settle_claim(self, usage: ClaudeStepUsage) -> None:
        self.finished_before_claim += len(usage.completed)
        if usage.wire_counted:
            self.booked_paid += usage.incomplete
            self.booked_refused += usage.zero_usage_attempts
            self.steps_without_wire_settlement = 0
        elif usage.completed:
            self.steps_without_wire_settlement += 1


@dataclass(slots=True)
class _CallUsage:
    usage: tuple[int, int] | None = None
    stop_reason: str | None = None
    known_input: int | None = None

    @property
    def finished(self) -> bool:
        return self.stop_reason is not None

    def observe(self, usage: tuple[int, int] | None, *, stop_reason: object = None, input_tokens: int | None = None) -> None:
        if usage is not None:
            if self.usage is None:
                self.usage = usage
            else:
                self.usage = (max(self.usage[0], usage[0]), max(self.usage[1], usage[1]))
            input_tokens = usage[0]
        if input_tokens is not None:
            self.known_input = input_tokens if self.known_input is None else max(self.known_input, input_tokens)
        if usage is not None and isinstance(stop_reason, str) and self.stop_reason is None:
            self.stop_reason = stop_reason


class ClaudeStepUsageRecords:
    """Track native call usage by message ID through assistant and stream frames."""

    def __init__(self) -> None:
        self._current: dict[str | None, str] = {}
        self._calls: dict[str, _CallUsage] = {}
        self._prior_step_ids: set[str] = set()
        self._started_ids: set[str] = set()
        self._latest_attempt: dict[str | None, str] = {}
        self._cut_line_count = 0
        self._unseen_attempts = 0
        self._zero_usage_attempts = 0
        self._end_counted = False
        self._root_stream_ignored = False
        self._booked_inputs: dict[str, int] = {}
        self._booked_streams: dict[str | None, str] = {}
        self._anonymous_booked: dict[int, list[int]] = {}

    @property
    def has_calls(self) -> bool:
        return bool(self._calls)

    @property
    def has_unfinished_call(self) -> bool:
        return any(
            not self._calls[message_id].finished or self._calls[message_id].usage is None
            for message_id in self._latest_attempt.values()
        )

    @property
    def latest_message_id(self) -> str | None:
        return self._latest_attempt.get(None)

    @property
    def has_native_history(self) -> bool:
        return bool(self._calls or self._prior_step_ids or self._root_stream_ignored)

    @property
    def latest_stop_reason(self) -> str | None:
        message_id = self.latest_message_id
        call = self._calls.get(message_id) if message_id is not None else None
        return call.stop_reason if call is not None and call.finished and call.usage is not None else None

    @property
    def has_anonymous_bookings(self) -> bool:
        return bool(self._anonymous_booked)

    def remember_paid_claim(self, observed: ClaudeStepUsage, *, input_bound: int, wire: int | None) -> None:
        """Keep the input already charged for unfinished calls across claim renewal."""
        for message_id, known in zip(observed.incomplete_ids, observed.incomplete_inputs, strict=True):
            self._booked_inputs[message_id] = max(input_bound, known or 0)
        anonymous = observed.incomplete - len(observed.incomplete_ids)
        if wire is not None and anonymous > 0:
            self._anonymous_booked.setdefault(wire, []).extend([input_bound] * anonymous)

    def apply_booked_view(self, frame: Mapping[str, object], wire: int | None) -> tuple[bool, int]:
        """Match a late view by native ID or by an unchanged wire count at the booked boundary."""
        kind = frame.get("type")
        parent = frame.get("parent_tool_use_id")
        if parent is not None and type(parent) is not str:
            return False, 0
        message_id = None
        source = frame
        if kind == "assistant":
            message_id = self._message_id(frame.get("message"))
        elif kind == "stream_event" and isinstance(event := frame.get("event"), dict):
            source = event
            message_id = self._booked_message_for_stream(event, parent, wire)
        if message_id is None or message_id not in self._booked_inputs:
            return False, 0
        known = _native_input_tokens(_native_usage(source) or {})
        paid_input = self._booked_inputs[message_id]
        if known is None or known <= paid_input:
            return True, 0
        self._booked_inputs[message_id] = known
        return True, known - paid_input

    def _booked_message_for_stream(self, event: dict, parent: str | None, wire: int | None) -> str | None:
        kind = event.get("type")
        if kind == "message_stop":
            return self._booked_streams.pop(parent, None)
        if kind != "message_start":
            return self._booked_streams.get(parent)
        self._booked_streams.pop(parent, None)
        message = event.get("message")
        message_id = self._message_id(message)
        if message_id is None or self._is_synthetic(event):
            return None
        if message_id not in self._booked_inputs:
            anonymous = self._anonymous_booked.get(wire)
            if not anonymous or message_id in self._calls or message_id in self._prior_step_ids:
                return None
            self._booked_inputs[message_id] = anonymous.pop(0)
            self._prior_step_ids.add(message_id)
            if not anonymous:
                self._anonymous_booked.pop(wire, None)
        self._booked_streams[parent] = message_id
        return message_id

    def is_new_root_start(self, frame: Mapping[str, object]) -> bool:
        if frame.get("type") != "stream_event" or frame.get("parent_tool_use_id") is not None:
            return False
        event = frame.get("event")
        if not isinstance(event, dict) or event.get("type") != "message_start":
            return False
        message = event.get("message")
        message_id = self._message_id(message)
        return (
            isinstance(message, dict) and message.get("model") != _SYNTHETIC_MODEL and message_id is not None
            and message_id not in self._calls and message_id not in self._prior_step_ids
        )

    def is_current_root_stream(self, frame: Mapping[str, object]) -> bool:
        """Identify the stream before observing the event, which can close or replace it."""
        if frame.get("type") != "stream_event" or frame.get("parent_tool_use_id") is not None:
            return False
        event = frame.get("event")
        if not isinstance(event, dict):
            return False
        if event.get("type") == "message_start":
            return self.is_new_root_start(frame)
        active = self._current.get(None)
        if active is None:
            return not self.has_native_history
        return active == self.latest_message_id

    def is_current_root_assistant(self, frame: Mapping[str, object]) -> bool:
        """Identify the view after observing it, which can establish a new unstreamed call."""
        if frame.get("type") != "assistant" or frame.get("parent_tool_use_id") is not None or "error" in frame:
            return False
        message = frame.get("message")
        message_id = self._message_id(message)
        return (
            isinstance(message, dict) and message.get("model") != _SYNTHETIC_MODEL
            and message_id is not None and message_id == self.latest_message_id
        )

    @staticmethod
    def _fault(field: str) -> T2cRefusal:
        return T2cRefusal("invalid_claude_call_telemetry", direction=_DIR_HOST, field=field, refusal_class=_REFUSAL_UPSTREAM)

    @staticmethod
    def _message_id(message: object) -> str | None:
        value = message.get("id") if isinstance(message, dict) else None
        return value if type(value) is str and len(value) <= 256 and _CALL_MESSAGE_ID.fullmatch(value) else None

    def _call_usage(self, message_id: str) -> _CallUsage:
        if message_id not in self._calls and len(self._calls) >= 64:
            raise T2cRefusal("too_many_claude_usage_records", direction=_DIR_HOST, refusal_class=_REFUSAL_UPSTREAM)
        return self._calls.setdefault(message_id, _CallUsage())

    @staticmethod
    def _has_positive_usage(frame: Mapping[str, object]) -> bool:
        usage = _native_usage(frame) or {}
        return any((_strict_nonneg_int(usage.get(key)) or 0) > 0 for key in _USAGE_TOKEN_KEYS)

    def _is_synthetic(self, frame: Mapping[str, object]) -> bool:
        message = frame.get("message")
        if not isinstance(message, dict) or message.get("model") != _SYNTHETIC_MODEL:
            return False
        if self._has_positive_usage(frame):
            raise self._fault("synthetic_usage")
        return True

    def observe(self, frame: Mapping[str, object], *, claim_open: bool = True, draining: bool = False) -> None:
        kind = frame.get("type")
        if kind not in ("assistant", "stream_event"):
            return
        parent = frame.get("parent_tool_use_id")
        if parent is not None and type(parent) is not str:
            raise self._fault("parent_tool_use_id")
        if kind == "assistant":
            if not self._is_synthetic(frame) and claim_open:
                self._observe_assistant(frame)
            return
        event = frame.get("event")
        if type(event) is dict:
            self._observe_stream(event, parent, claim_open=claim_open, draining=draining)

    def _observe_assistant(self, frame: Mapping[str, object]) -> None:
        message = frame.get("message")
        use = extract_claude_usage_pair(frame)
        message_id = self._message_id(message)
        if message_id in self._prior_step_ids:
            return
        if "error" in frame:
            call = self._calls.get(message_id)
            if call is not None:
                if not call.finished:
                    call.observe(use, input_tokens=_native_input_tokens(_native_usage(frame) or {}))
            elif self._has_positive_usage(frame):
                raise self._fault("unattributed_error_usage")
            return
        if message_id is None:
            raise self._fault("message_id")
        already_seen = message_id in self._calls
        call = self._call_usage(message_id)
        call.observe(use, stop_reason=message.get("stop_reason"),
                     input_tokens=_native_input_tokens(_native_usage(frame) or {}))
        parent = frame.get("parent_tool_use_id")
        if not already_seen and parent not in self._current:
            self._latest_attempt[parent] = message_id

    def _observe_start(self, event: Mapping[str, object], parent: str | None, *, claim_open: bool, draining: bool) -> None:
        self._current.pop(parent, None)
        synthetic = self._is_synthetic(event)
        if parent is None:
            self._root_stream_ignored = synthetic
        if synthetic:
            return
        if not claim_open:
            raise self._fault("start_without_claim")
        message_id = self._message_id(event.get("message"))
        if message_id is None or message_id in self._prior_step_ids or message_id in self._started_ids:
            raise self._fault("message_id")
        earlier_id = self._latest_attempt.get(parent)
        call = self._call_usage(message_id)
        self._current[parent] = message_id
        self._latest_attempt[parent] = message_id
        self._started_ids.add(message_id)
        call.observe(extract_claude_usage_pair(event), input_tokens=_native_input_tokens(_native_usage(event) or {}))
        if not draining and earlier_id is not None and message_id != earlier_id and not self._calls[earlier_id].finished:
            raise T2cRefusal("claude_retry_limit", direction=_DIR_HOST, message_type="stream_event", refusal_class=_REFUSAL_LIMIT)

    def _observe_stream(self, event: Mapping[str, object], parent: str | None, *, claim_open: bool, draining: bool) -> None:
        kind = event.get("type")
        if kind == "message_start":
            self._observe_start(event, parent, claim_open=claim_open, draining=draining)
        elif kind == "message_delta":
            message_id = self._current.get(parent)
            if message_id is not None:
                self._observe_delta(self._calls[message_id], event)
        elif kind == "message_stop":
            self._current.pop(parent, None)

    @staticmethod
    def _observe_delta(call: _CallUsage, event: Mapping[str, object]) -> None:
        usage = event.get("usage")
        delta = event.get("delta")
        if not isinstance(usage, dict) or not isinstance(delta, dict):
            return
        output = _strict_nonneg_int(usage.get("output_tokens"))
        pair = extract_claude_usage_pair(event)
        if pair is None and call.known_input is not None and output is not None:
            pair = (call.known_input, output)
        call.observe(pair, stop_reason=delta.get("stop_reason"))

    def _observe_failed_attempt(self, parent: str | None, *, free: bool) -> bool:
        message_id = self._latest_attempt.pop(parent, None)
        self._current.pop(parent, None)
        if message_id is not None:
            call = self._calls[message_id]
            if not call.finished or call.usage is None:
                return True
        if free and self._zero_usage_attempts < MAX_FREE_CLAUDE_REQUESTS:
            self._zero_usage_attempts += 1
            return False
        self._unseen_attempts += 1
        return True

    def observe_retry(self, frame: Mapping[str, object], *, possible_send: bool, after_tool_wait: bool = False) -> bool:
        parent = frame.get("parent_tool_use_id")
        if parent is not None and type(parent) is not str:
            raise self._fault("parent_tool_use_id")
        free = native_claude_refusal_is_free(frame) or (not possible_send and (after_tool_wait or not self.has_calls))
        return self._observe_failed_attempt(parent, free=free)

    def observe_wire_retry(self, frame: Mapping[str, object]) -> bool:
        parent = frame.get("parent_tool_use_id")
        if parent is not None and type(parent) is not str:
            raise self._fault("parent_tool_use_id")
        attempt = self._latest_attempt.pop(parent, None)
        self._current.pop(parent, None)
        return attempt is not None and not self._calls[attempt].finished

    def observe_failed_end(
        self, frame: Mapping[str, object], *, possible_send: bool, force_paid: bool = False, after_tool_wait: bool = False,
    ) -> None:
        """Count the terminal attempt even when a zero-usage error came without a start or retry line."""
        if not self._end_counted:
            self._end_counted = True
            if not self._cut_line_count:
                no_send = not possible_send and (after_tool_wait or not self.has_calls)
                free = not force_paid and (native_claude_refusal_is_free(frame) or no_send)
                self._observe_failed_attempt(None, free=free)

    def snapshot(self) -> ClaudeStepUsage:
        complete = tuple(call.usage for call in self._calls.values() if call.finished and call.usage is not None)
        incomplete = tuple(
            (message_id, call.known_input)
            for message_id, call in self._calls.items() if not call.finished or call.usage is None
        )
        return ClaudeStepUsage(
            complete, len(incomplete) + self._cut_line_count + self._unseen_attempts,
            tuple(known for _, known in incomplete), self._zero_usage_attempts, len(self._calls),
            incomplete_ids=tuple(message_id for message_id, _ in incomplete),
        )

    def note_cut_line(self, raw: bytes) -> None:
        try:
            frame = json.loads(raw)
        except (ValueError, RecursionError):
            frame = None
        if type(frame) is dict:
            if frame.get("type") == "assistant" and self._message_id(frame.get("message")) in self._calls:
                return
            event = frame.get("event")
            parent = frame.get("parent_tool_use_id")
            if (frame.get("type") == "stream_event" and type(event) is dict and event.get("type") != "message_start"
                and (parent is None or type(parent) is str) and parent in self._current):
                return
        elif len(self._current) == 1 and _PARTIAL_STREAM_VIEW.match(raw):
            return
        self._cut_line_count += 1

    def consume(self) -> ClaudeStepUsage:
        usage = self.snapshot()
        self._prior_step_ids.update(self._calls)
        self._current.clear()
        self._calls.clear()
        self._started_ids.clear()
        self._latest_attempt.clear()
        self._cut_line_count = 0
        self._unseen_attempts = 0
        self._zero_usage_attempts = 0
        self._end_counted = False
        return usage


def compute_claude_call_reservation(
    *,
    context_window: int,
    requested_max_output: int | None = None,
    model_max_output: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
    reserved_cap: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
) -> tuple[int, int, int]:
    """Return (worst_case_input, worst_case_output, worst_case_units) using single-source output cap."""
    if type(context_window) is not int or context_window <= 0:
        raise T2cRefusal("invalid_context_window", direction=_DIR_HOST, message_type=_MSG_ACCT, field="context_window", refusal_class=_REFUSAL_UPSTREAM)
    w_out = resolve_effective_output_tokens(requested_max_output, model_max_output=model_max_output, reserved_cap=reserved_cap)
    return context_window, w_out, context_window + w_out


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(_READ_CHUNK, max_bytes - total + 1))
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > max_bytes:
            raise T2cRefusal("untrusted_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        chunks.append(chunk)


def _ensure_private_dir(path: Path, *, uid: int) -> None:
    if not isinstance(path, Path) or not path.is_absolute():
        raise T2cRefusal("untrusted_ledger_dir", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) & 0o077:
        raise T2cRefusal("untrusted_ledger_dir", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)


def _fsync_dir(path: Path) -> None:
    dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _atomic_write_json(directory: Path, filename: str, payload: Mapping[str, object]) -> None:
    tmp_name = f".{filename}.{secrets.token_hex(8)}.tmp"
    tmp_path = directory / tmp_name
    raw = (json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        _write_all_fd(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, directory / filename)
    _fsync_dir(directory)


def _coalesce_bucket(entries: list[list[int]], now: int, tokens: int) -> None:
    if tokens <= 0:
        return
    bucket = now - (now % LEDGER_BUCKET_S)
    for item in entries:
        if item[0] == bucket:
            item[1] += tokens
            return
    entries.append([bucket, tokens])


def _parse_reserved_map(raw_reserved: object) -> dict[str, list[int]]:
    if not isinstance(raw_reserved, dict):
        raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
    cleaned: dict[str, list[int]] = {}
    for cid, pair in raw_reserved.items():
        if (
            type(cid) is not str or not cid or type(pair) is not list or len(pair) != 2
            or _strict_nonneg_int(pair[0]) is None or _strict_nonneg_int(pair[1]) is None
        ):
            raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        cleaned[cid] = [pair[0], pair[1]]
    return cleaned


def _compute_room_again_ts(
    now: int, pruned: list[list[int]], reserved: Mapping[str, list[int]],
    *, window_s: int, deficit: int,
) -> int:
    events = sorted(
        [(ts, units) for ts, units in pruned if now - ts < window_s]
        + [(ts, units) for ts, units in reserved.values()],
        key=lambda p: p[0],
    )
    freed = 0
    for ts, units in events:
        freed += units
        if freed >= deficit:
            return ts + window_s
    return now + window_s


def _format_rolling_cap_detail(
    now: int, pruned: list[list[int]], reserved: Mapping[str, list[int]],
    *, window_label: str, window_s: int, used_total: int, cap: int, needed: int,
) -> str:
    deficit = (used_total + needed) - cap
    room_ts = _compute_room_again_ts(now, pruned, reserved, window_s=window_s, deficit=deficit)
    room_iso = datetime.fromtimestamp(room_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"{window_label} limit reached ({used_total}/{cap} tokens used; room again at {room_iso})"


class DurableRollingLedger:
    """Host-durable 5h and 7d Claude token ledger with durable per-call reservations and rollback fail-closed."""

    def __init__(
        self,
        account_dir: Path,
        *,
        cap_5h: int = DEFAULT_5H_TOKEN_CAP,
        cap_7d: int = DEFAULT_7D_TOKEN_CAP,
        wall_clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        if type(cap_5h) is not int or cap_5h <= 0 or type(cap_7d) is not int or cap_7d <= 0:
            raise T2cRefusal("invalid_rolling_cap", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        self._dir = account_dir
        self._cap_5h = cap_5h
        self._cap_7d = cap_7d
        self._wall_clock = wall_clock

    def _read_state_locked(self, uid: int) -> tuple[int, list[list[int]], dict[str, list[int]]]:
        path = self._dir / _LEDGER_FILENAME
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return 0, [], {}
        except OSError:
            raise T2cRefusal("untrusted_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM) from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > _MAX_LEDGER_BYTES:
                raise T2cRefusal("untrusted_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
            raw = _read_bounded_fd(fd, _MAX_LEDGER_BYTES)
        finally:
            os.close(fd)
        return self._parse_ledger_bytes(raw)

    def _parse_ledger_bytes(self, raw: bytes) -> tuple[int, list[list[int]], dict[str, list[int]]]:
        try:
            obj = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM) from None
        if not isinstance(obj, dict) or not ({"last_unix_ts", "entries"} <= set(obj) <= {"last_unix_ts", "entries", "reserved", "reconciled_orphans"}):
            raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        last_ts = _strict_nonneg_int(obj["last_unix_ts"])
        entries = obj["entries"]
        reconciled = _strict_nonneg_int(obj.get("reconciled_orphans", 0))
        if last_ts is None or type(entries) is not list or reconciled is None:
            raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        cleaned: list[list[int]] = []
        for item in entries:
            if type(item) is not list or len(item) != 2 or _strict_nonneg_int(item[0]) is None or _strict_nonneg_int(item[1]) is None:
                raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
            cleaned.append([item[0], item[1]])
        reserved = _parse_reserved_map(obj.get("reserved", {}))
        if any(ts > last_ts for ts, _units in reserved.values()):
            raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        return last_ts, cleaned, reserved

    def _run_locked(
        self,
        fn: Callable[[int, list[list[int]], dict[str, list[int]]], tuple[int, int]],
        *,
        allow_small_backstep: bool = False,
    ) -> tuple[int, int]:
        uid = os.getuid()
        _ensure_private_dir(self._dir, uid=uid)
        lock_path = self._dir / _LEDGER_LOCK_NAME
        try:
            lfd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError:
            raise T2cRefusal("untrusted_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM) from None
        try:
            linfo = os.fstat(lfd)
            if not stat.S_ISREG(linfo.st_mode) or linfo.st_uid != uid:
                raise T2cRefusal("untrusted_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
            fcntl.flock(lfd, fcntl.LOCK_EX)
            now = self._wall_clock()
            last_ts, entries, reserved = self._read_state_locked(uid)
            if now < last_ts:
                if allow_small_backstep and (last_ts - now) <= MAX_SETTLEMENT_CLOCK_BACKSTEP_S:
                    now = last_ts
                else:
                    raise T2cRefusal("clock_rollback_detected", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
            pruned = [e for e in entries if now - e[0] < ROLLING_7D_WINDOW_S]
            return fn(now, pruned, reserved)
        finally:
            fcntl.flock(lfd, fcntl.LOCK_UN)
            os.close(lfd)

    def _totals(self, now: int, pruned: list[list[int]], reserved: Mapping[str, list[int]]) -> tuple[int, int, int]:
        used_5h = sum(e[1] for e in pruned if now - e[0] < ROLLING_5H_WINDOW_S)
        used_7d = sum(e[1] for e in pruned)
        res_total = sum(v[1] for v in reserved.values())
        return used_5h, used_7d, res_total

    def _assert_headroom(
        self, now: int, pruned: list[list[int]], reserved: Mapping[str, list[int]], needed: int,
    ) -> tuple[int, int, int]:
        used_5h, used_7d, res_total = self._totals(now, pruned, reserved)
        if used_5h + res_total + needed > self._cap_5h:
            detail = _format_rolling_cap_detail(
                now, pruned, reserved, window_label="5-hour", window_s=ROLLING_5H_WINDOW_S,
                used_total=used_5h + res_total, cap=self._cap_5h, needed=needed,
            )
            raise T2cRefusal("rolling_5h_cap_reached", direction=_DIR_HOST, message_type=_MSG_ACCT, field=detail, refusal_class=_REFUSAL_LIMIT)
        if used_7d + res_total + needed > self._cap_7d:
            detail = _format_rolling_cap_detail(
                now, pruned, reserved, window_label="7-day", window_s=ROLLING_7D_WINDOW_S,
                used_total=used_7d + res_total, cap=self._cap_7d, needed=needed,
            )
            raise T2cRefusal("rolling_7d_cap_reached", direction=_DIR_HOST, message_type=_MSG_ACCT, field=detail, refusal_class=_REFUSAL_LIMIT)
        return used_5h, used_7d, res_total

    def _has_origins_file(self) -> bool:
        try:
            os.lstat(self._dir / _ORIGINS_FILENAME)
            return True
        except FileNotFoundError:
            return False

    @staticmethod
    def _parse_origin_entries(items: object, now: int) -> list[list[int]]:
        if not isinstance(items, list) or type(items) is not list:
            raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        cleaned: list[list[int]] = []
        for item in items:
            if type(item) is not list or len(item) != 2 or _strict_nonneg_int(item[0]) is None or _strict_nonneg_int(item[1]) is None:
                raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
            if now - item[0] < ROLLING_7D_WINDOW_S and item[1] > 0:
                cleaned.append([item[0], item[1]])
        return cleaned

    def _parse_origins_bytes(self, raw: bytes, now: int) -> dict[str, list[list[int]]]:
        try:
            obj = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM) from None
        if not isinstance(obj, dict):
            raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        out: dict[str, list[list[int]]] = {}
        for orig_id, items in obj.items():
            if type(orig_id) is not str or not orig_id:
                raise T2cRefusal("corrupt_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
            cleaned = self._parse_origin_entries(items, now)
            if cleaned:
                out[orig_id] = cleaned
        return out

    def _read_origins_locked(self, uid: int, now: int, fallback_pruned: list[list[int]]) -> dict[str, list[list[int]]]:
        path = self._dir / _ORIGINS_FILENAME
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return {self._dir.name: [list(e) for e in fallback_pruned if e[1] > 0]}
        except OSError:
            raise T2cRefusal("untrusted_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM) from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > _MAX_LEDGER_BYTES:
                raise T2cRefusal("untrusted_rolling_ledger", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
            raw = _read_bounded_fd(fd, _MAX_LEDGER_BYTES)
        finally:
            os.close(fd)
        return self._parse_origins_bytes(raw, now)

    def _write_origins_locked(self, origins: Mapping[str, list[list[int]]]) -> None:
        _atomic_write_json(self._dir, _ORIGINS_FILENAME, {k: v for k, v in origins.items() if v})

    def _record_origin_deltas_if_tracked(self, now: int, pruned: list[list[int]], additions: list[tuple[int, int]]) -> None:
        if not self._has_origins_file():
            return
        origins = self._read_origins_locked(os.getuid(), now, pruned)
        own = origins.setdefault(self._dir.name, [])
        for ts, tokens in additions:
            _coalesce_bucket(own, ts, tokens)
        self._write_origins_locked(origins)

    def _persist(self, now: int, pruned: list[list[int]], reserved: Mapping[str, list[int]]) -> None:
        _atomic_write_json(self._dir, _LEDGER_FILENAME, {"last_unix_ts": now, "entries": pruned, "reserved": dict(reserved)})

    def check_headroom(self, reserved_tokens: int) -> tuple[int, int]:
        """Verify 5h and 7d rolling headroom including active durable reservations."""
        if _strict_nonneg_int(reserved_tokens) is None:
            raise T2cRefusal("invalid_token_count", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)

        def _check(now: int, pruned: list[list[int]], reserved: dict[str, list[int]]) -> tuple[int, int]:
            used_5h, used_7d, res_total = self._assert_headroom(now, pruned, reserved, reserved_tokens)
            return used_5h + res_total, used_7d + res_total

        return self._run_locked(_check)

    def require_capacity(self, reserved_tokens: int) -> None:
        if reserved_tokens > self._cap_5h:
            raise T2cRefusal("rolling_5h_cap_reached", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)
        if reserved_tokens > self._cap_7d:
            raise T2cRefusal("rolling_7d_cap_reached", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)

    def reserve(
        self, claim_id: str, reserved_tokens: int, *, retrospective: bool = False,
        replacing: tuple[str, int] | None = None,
    ) -> tuple[int, int]:
        """Atomically check and persist a durable worst-case reservation before dispatch."""
        if type(claim_id) is not str or not claim_id or _strict_nonneg_int(reserved_tokens) is None:
            raise T2cRefusal("invalid_token_count", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)

        def _res(now: int, pruned: list[list[int]], reserved: dict[str, list[int]]) -> tuple[int, int]:
            replacement_cost = reserved_tokens
            if replacing is not None:
                old_id, charged_tokens = replacing
                old = reserved.get(old_id)
                if old is None:
                    raise T2cRefusal("missing_turn_reservation", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
                replacement_cost += charged_tokens - old[1]
            used_5h, used_7d, res_total = (
                self._totals(now, pruned, reserved) if retrospective else self._assert_headroom(now, pruned, reserved, replacement_cost)
            )
            reserved[claim_id] = [now, reserved_tokens]
            self._persist(now, pruned, reserved)
            return used_5h + res_total + reserved_tokens, used_7d + res_total + reserved_tokens

        return self._run_locked(_res)

    def release_reservation(self, claim_id: str) -> tuple[int, int]:
        """Release an unwritten reservation when pre-send claiming fails before writing stdin."""
        def _rel(now: int, pruned: list[list[int]], reserved: dict[str, list[int]]) -> tuple[int, int]:
            if claim_id in reserved:
                reserved.pop(claim_id)
                self._persist(now, pruned, reserved)
            used_5h, used_7d, res_total = self._totals(now, pruned, reserved)
            return used_5h + res_total, used_7d + res_total

        return self._run_locked(_rel)

    def settle_reservation(self, claim_id: str, charged_tokens: int) -> tuple[int, int]:
        """Convert one active reservation into settled coalesced bucket usage (clamps <=5s NTP backstep)."""
        if _strict_nonneg_int(charged_tokens) is None:
            raise T2cRefusal("invalid_token_count", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)

        def _settle(now: int, pruned: list[list[int]], reserved: dict[str, list[int]]) -> tuple[int, int]:
            reserved.pop(claim_id, None)
            _coalesce_bucket(pruned, now, charged_tokens)
            self._record_origin_deltas_if_tracked(now, pruned, [(now, charged_tokens)])
            self._persist(now, pruned, reserved)
            used_5h, used_7d, res_total = self._totals(now, pruned, reserved)
            return used_5h + res_total, used_7d + res_total

        return self._run_locked(_settle, allow_small_backstep=True)

    def has_reservations(self) -> bool:
        """Return True iff the durable ledger currently holds any unsettled reservations."""
        found = [False]

        def _probe(now: int, pruned: list[list[int]], reserved: dict[str, list[int]]) -> tuple[int, int]:
            found[0] = bool(reserved)
            used_5h, used_7d, res_total = self._totals(now, pruned, reserved)
            return used_5h + res_total, used_7d + res_total

        self._run_locked(_probe)
        return found[0]

    def clear_reservations(self) -> tuple[int, int]:
        """Convert unresolved reservations into settled worst-case usage at their ORIGINAL timestamps (one atomic write)."""
        def _clear(now: int, pruned: list[list[int]], reserved: dict[str, list[int]]) -> tuple[int, int]:
            if reserved:
                additions = [(orig_ts, units) for orig_ts, units in reserved.values()]
                for orig_ts, units in additions:
                    _coalesce_bucket(pruned, orig_ts, units)
                pruned = [e for e in pruned if now - e[0] < ROLLING_7D_WINDOW_S]
                self._record_origin_deltas_if_tracked(now, pruned, additions)
                count = len(reserved)
                reserved.clear()
                _atomic_write_json(
                    self._dir, _LEDGER_FILENAME,
                    {"last_unix_ts": now, "entries": pruned, "reserved": {}, "reconciled_orphans": count},
                )
            used_5h, used_7d, _ = self._totals(now, pruned, reserved)
            return used_5h, used_7d

        return self._run_locked(_clear)

    def export_origins_state(self) -> tuple[dict[str, list[list[int]]], dict[str, list[int]]]:
        """Return a snapshot of unexpired per-origin 7d buckets and active reservations under lock."""
        captured: list[tuple[dict[str, list[list[int]]], dict[str, list[int]]]] = []

        def _snap(now: int, pruned: list[list[int]], reserved: dict[str, list[int]]) -> tuple[int, int]:
            origins = self._read_origins_locked(os.getuid(), now, pruned)
            captured.append(({k: [list(e) for e in v] for k, v in origins.items()}, {k: list(v) for k, v in reserved.items()}))
            used_5h, used_7d, res_total = self._totals(now, pruned, reserved)
            return used_5h + res_total, used_7d + res_total

        self._run_locked(_snap, allow_small_backstep=True)
        return captured[0]

    @staticmethod
    def _merge_buckets(
        now: int, pruned: list[list[int]], src_entries: list[list[int]],
    ) -> list[list[int]]:
        buckets: dict[int, int] = {}
        for ts, units in pruned:
            buckets[ts] = buckets.get(ts, 0) + units
        src_buckets: dict[int, int] = {}
        for ts, units in src_entries:
            if now - ts < ROLLING_7D_WINDOW_S and units > 0:
                b_ts = min(ts, now)
                src_buckets[b_ts] = src_buckets.get(b_ts, 0) + units
        for b_ts, units in src_buckets.items():
            if units > buckets.get(b_ts, 0):
                buckets[b_ts] = units
        return [[b_ts, units] for b_ts, units in sorted(buckets.items())]

    @staticmethod
    def _sum_origin_buckets(origins: Mapping[str, list[list[int]]]) -> list[list[int]]:
        totals: dict[int, int] = {}
        for entries in origins.values():
            for ts, units in entries:
                totals[ts] = totals.get(ts, 0) + units
        return [[ts, units] for ts, units in sorted(totals.items())]

    def merge_from(self, source: "DurableRollingLedger") -> tuple[int, int]:
        """Carry over unexpired 5h/7d buckets and reservations via an exact per-origin G-Counter join.

        Distinct origin ledgers running in the same 1-minute bucket sum cleanly without losing usage,
        while repeated merges and round-trips (A -> B -> A) remain strictly idempotent.
        """
        if source._dir == self._dir:
            return self.check_headroom(0)
        src_origins, src_reserved = source.export_origins_state()
        if not any(src_origins.values()) and not src_reserved:
            return self.check_headroom(0)

        def _merge(now: int, pruned: list[list[int]], reserved: dict[str, list[int]]) -> tuple[int, int]:
            dst_origins = self._read_origins_locked(os.getuid(), now, pruned)
            for orig_id, orig_entries in src_origins.items():
                if orig_entries:
                    dst_origins[orig_id] = self._merge_buckets(now, dst_origins.get(orig_id, []), orig_entries)
            merged = self._sum_origin_buckets(dst_origins)
            for claim_id, (ts, units) in src_reserved.items():
                if claim_id not in reserved and units > 0:
                    reserved[claim_id] = [min(ts, now), units]
            self._write_origins_locked(dst_origins)
            self._persist(now, merged, reserved)
            used_5h, used_7d, res_total = self._totals(now, merged, reserved)
            return used_5h + res_total, used_7d + res_total

        return self._run_locked(_merge, allow_small_backstep=True)

    def record_tokens(self, tokens: int) -> tuple[int, int]:
        """Persist settled token usage to the durable rolling ledger and return (used_5h, used_7d)."""
        return self.settle_reservation("", tokens)


class SpawnRateLimiter:
    """Enforces per-profile live spawn cap (<=1 until concurrent refresh is proven), bounded queue, and rate caps."""

    def __init__(
        self,
        *,
        max_live: int = MAX_LIVE_SPAWNS,
        max_waiters: int = MAX_SPAWN_QUEUE_WAITERS,
        max_wait_s: float = MAX_SPAWN_QUEUE_WAIT_S,
        max_per_hour: int = MAX_SPAWNS_PER_HOUR,
        max_per_job: int = MAX_SPAWNS_PER_JOB,
        clock: Callable[[], float] = time.monotonic,
        is_aborted: Callable[[], bool] | None = None,
    ) -> None:
        self._max_live = _require_bounded_int("max_live", max_live, 0, MAX_LIVE_SPAWNS)
        self._max_waiters = _require_bounded_int("max_waiters", max_waiters, 0)
        if not _is_finite_positive_number(max_wait_s):
            raise ValueError("max_wait_s must be a finite positive number")
        self._max_wait_s = float(max_wait_s)
        self._max_per_hour = _require_bounded_int("max_per_hour", max_per_hour, 1)
        self._max_per_job = _require_bounded_int("max_per_job", max_per_job, 1)
        self._clock = clock
        self._is_aborted = is_aborted
        self._cond = threading.Condition()
        self._live = 0
        self._waiters = 0
        self._job_spawns = 0
        self._hour_timestamps: list[float] = []

    @property
    def max_live(self) -> int:
        return self._max_live

    @property
    def max_waiters(self) -> int:
        return self._max_waiters

    @property
    def max_wait_s(self) -> float:
        return self._max_wait_s

    def wake_waiters(self) -> None:
        """Wake all queued spawn waiters immediately on close, revoke, or admissions close."""
        with self._cond:
            self._cond.notify_all()

    def _check_rates_locked(self, now: float) -> None:
        cutoff = now - 3600.0
        self._hour_timestamps = [t for t in self._hour_timestamps if t > cutoff]
        if self._job_spawns >= self._max_per_job:
            raise T2cRefusal("spawn_job_cap_reached", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)
        if len(self._hour_timestamps) >= self._max_per_hour:
            raise T2cRefusal("spawn_hourly_cap_reached", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)

    def acquire(
        self,
        *,
        wait_fn: Callable[[float], None] | None = None,
        deadline_monotonic: float | None = None,
        is_aborted: Callable[[], bool] | None = None,
    ) -> None:
        """Acquire one live spawn slot, waiting in bounded queue if the live slot limit is busy."""
        with self._cond:
            deadline = self._clock() + self._max_wait_s if deadline_monotonic is None else deadline_monotonic
            self._wait_for_live_slot_locked(deadline, wait_fn=wait_fn, is_aborted=is_aborted)
            now = self._clock()
            self._check_rates_locked(now)
            self._live += 1
            self._job_spawns += 1
            self._hour_timestamps.append(now)

    def _check_aborted_locked(
        self, *, notify: bool = False, is_aborted: Callable[[], bool] | None = None,
    ) -> None:
        aborted = (self._is_aborted is not None and self._is_aborted()) or (
            is_aborted is not None and is_aborted()
        )
        if aborted:
            if notify:
                self._cond.notify_all()
            raise T2cRefusal("spawn_aborted", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)

    def _wait_for_live_slot_locked(
        self,
        deadline: float,
        *,
        wait_fn: Callable[[float], None] | None,
        is_aborted: Callable[[], bool] | None = None,
    ) -> None:
        if self._live < self._max_live:
            self._check_aborted_locked(is_aborted=is_aborted)
            return
        if self._waiters >= self._max_waiters:
            raise T2cRefusal("spawn_queue_full", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)
        self._waiters += 1
        try:
            while self._live >= self._max_live:
                self._check_aborted_locked(notify=True, is_aborted=is_aborted)
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise T2cRefusal("spawn_queue_timeout", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)
                if wait_fn is not None:
                    wait_fn(remaining)
                else:
                    self._cond.wait(timeout=min(0.05, remaining))
            self._check_aborted_locked(notify=True, is_aborted=is_aborted)
        finally:
            self._waiters -= 1

    def release(self) -> None:
        with self._cond:
            if self._live > 0:
                self._live -= 1
                self._cond.notify()


@dataclass(slots=True)
class ActiveCallClaim:
    """One active Claude user or tool-reply claim awaiting settlement."""

    claim: BudgetClaim
    model: str
    attempt_state: dict[str, object]


class SharedJobCallCounter:
    """Thread-safe launch-wide call counter shared across concurrent live Claude spawns."""

    def __init__(self, max_calls_per_job: int = MAX_CALLS_PER_JOB) -> None:
        self._max = max_calls_per_job
        self._count = 0
        self._lock = threading.Lock()

    def try_reserve_slot(self) -> bool:
        with self._lock:
            if self._count >= self._max:
                return False
            self._count += 1
            return True

    def release_slot(self) -> None:
        with self._lock:
            if self._count > 0:
                self._count -= 1


class ClaudeHoldStoreRefusal(T2cRefusal):
    """The account was stopped because its durable hold store could not be verified."""


class ClaudeCallAccountant:
    """Coordinates per-call LaunchBudgetCoordinator claims, OrdinaryHoldStore pending-send, and durable ledger."""

    def __init__(
        self,
        *,
        label: str,
        account_key: str,
        launch_id: str,
        slot_live_id: str,
        budget: InstanceRequestBudget,
        hold_store: OrdinaryHoldStore,
        rolling_ledger: DurableRollingLedger,
        max_calls_per_dispatch: int = MAX_CALLS_PER_DISPATCH,
        max_calls_per_job: int = MAX_CALLS_PER_JOB,
        job_call_counter: SharedJobCallCounter | None = None,
        calls_per_claim: int = 1,
        wall_clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self._label = label
        self._account_key = account_key
        self._launch_id = launch_id
        self._slot_live_id = slot_live_id
        self._budget = budget
        self._hold_store = hold_store
        self._ledger = rolling_ledger
        self._max_calls_per_dispatch = max_calls_per_dispatch
        self._max_calls_per_job = max_calls_per_job
        self._job_counter = job_call_counter or SharedJobCallCounter(max_calls_per_job)
        self._wall_clock = wall_clock
        self._calls_per_claim = calls_per_claim
        self._dispatch_calls = 0
        self._turn_settled_in = 0
        self._turn_settled_out = 0
        self._turn_earlier_out_headroom = 0
        self._active: ActiveCallClaim | None = None
        self._last_definitive: ActiveCallClaim | None = None

    def reset_dispatch_count(self) -> None:
        self._dispatch_calls = 0
        self._turn_settled_in = 0
        self._turn_settled_out = 0
        self._turn_earlier_out_headroom = 0

    def _abort_unwritten(self, attempt_state: dict[str, object], claim_id: str) -> None:
        if attempt_state.get("claim") is not None:
            self._budget.abort_unwritten_claim(attempt_state, attempt_state["claim"])
        self._ledger.release_reservation(claim_id)
        self._job_counter.release_slot()

    def recheck_active_call(self) -> None:
        active = self._active
        if active is None:
            raise T2cRefusal("missing_turn_reservation", direction=_DIR_HOST, refusal_class=_REFUSAL_UPSTREAM)
        try:
            with self._hold_store.write_fence(self._account_key, wait=0.5) as acct:
                self._hold_store.check_dispatch_allowed_locked(acct, own_slot_live_id=self._slot_live_id)
                self._budget.recheck_reserved_claim(active.claim)
                self._ledger.check_headroom(0)
        except (OrdinaryHoldActiveError, OrdinaryHoldLockBusyError) as exc:
            raise T2cRefusal(exc.code, direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=REFUSAL_NORMAL_STOP) from None
        except OrdinaryHoldError as exc:
            self._budget.latch_hold(exc.code, account_key=self._account_key)
            raise ClaudeHoldStoreRefusal(
                exc.code, direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM,
            ) from None
        except T2cRefusal:
            raise
        except Exception as exc:
            raise T2cRefusal("mid_dispatch_limit_reached", direction=_DIR_HOST, message_type=_MSG_ACCT,
                             field=type(exc).__name__, refusal_class=_REFUSAL_LIMIT) from None

    def charge_unconfirmed_retirement(self) -> None:
        if self._active is not None:
            self.settle_active_call(usage_pair=None, upstream_completed=False)
            return
        earlier, self._last_definitive = self._last_definitive, None
        if earlier is not None:
            claim = earlier.claim
            self.charge_unreserved_call(
                model=earlier.model, reserved_input=claim.worst_case_input,
                reserved_output=claim.worst_case_output, attempts=claim.reserved_attempts,
            )

    def charge_unreserved_call(self, *, model: str, reserved_input: int, reserved_output: int, attempts: int) -> None:
        self._last_definitive = None
        reason = "ambiguous_send_hold"
        units = reserved_input + reserved_output
        record = OrdinaryHoldRecord(
            provider="claude", account_key=self._account_key, reason=reason, created_at_unix=self._wall_clock(),
            launch_id=self._launch_id, slot_live_id=self._slot_live_id, operation_id=secrets.token_hex(16), model=model,
            worst_case_input=reserved_input, worst_case_output=reserved_output, worst_case_units=units,
            observed_input=reserved_input, observed_output=reserved_output, consecutive_missing_usage=0,
        )
        self._budget.record_retirement_charge(tokens=units, attempts=attempts)
        self._budget.latch_hold(reason, account_key=self._account_key)
        try:
            self._ledger.reserve(record.operation_id, units, retrospective=True)
        finally:
            self._hold_store.settle_pending_send(
                self._account_key, operation_id=record.operation_id, settlement_outcome="uncertain_charged",
                hold_on_ambiguity=True, hold_record=record,
            )
        self._ledger.settle_reservation(record.operation_id, units)

    def record_late_input_correction(self, extra_tokens: int) -> None:
        """Increase usage for one already-paid attempt without charging a second request."""
        self._budget.record_settled_output_correction(extra_tokens)
        self._ledger.record_tokens(extra_tokens)
        self._turn_settled_in += extra_tokens

    def record_unreserved_free_request(self) -> None:
        self._budget.record_unreserved_free_request()

    def claim_next_call(
        self,
        *,
        model: str,
        context_window: int,
        requested_max_output: int | None = None,
        model_max_output: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
        is_mid_dispatch: bool = False,
        completed_step: ClaudeStepUsage | None = None,
    ) -> ActiveCallClaim:
        """Debit both budgets and persist the reservation before writing stdin to Claude."""
        old = self._active
        if old is not None and completed_step is None:
            raise T2cRefusal("nested_active_call_claim", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        replacement = self._replacement_credit(old, completed_step)
        if self._dispatch_calls >= self._max_calls_per_dispatch or not self._job_counter.try_reserve_slot():
            code = "mid_dispatch_limit_reached" if is_mid_dispatch else "call_cap_reached"
            raise T2cRefusal(code, direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)
        try:
            w_in, w_out, w_units = compute_claude_call_reservation(
                context_window=context_window, requested_max_output=requested_max_output, model_max_output=model_max_output,
            )
        except BaseException:
            self._job_counter.release_slot()
            raise
        claim_id = secrets.token_hex(16)
        attempt_state: dict[str, object] = {}
        try:
            with self._hold_store.write_fence(self._account_key, wait=0.5) as acct:
                self._hold_store.check_dispatch_allowed_locked(acct, own_slot_live_id=self._slot_live_id)
                claim = self._budget.claim_before_write(
                    attempt_state, worst_case_input=w_in, worst_case_output=w_out, attempts=self._calls_per_claim,
                    claim_id=claim_id, replacing=replacement,
                )
                ledger_credit = (replacement[0].claim_id, replacement[1]) if replacement is not None else None
                self._ledger.reserve(claim_id, w_units * self._calls_per_claim, replacing=ledger_credit)
                entry = PendingSendEntry(
                    operation_id=claim.claim_id, launch_id=self._launch_id, slot_live_id=self._slot_live_id,
                    model=model, worst_case_input=claim.worst_case_input, worst_case_output=claim.worst_case_output,
                    worst_case_units=claim.worst_case_units, created_at_unix=self._wall_clock(),
                )
                self._hold_store.record_pending_send_locked(acct, entry)
        except T2cRefusal:
            self._abort_unwritten(attempt_state, claim_id)
            raise
        except (OrdinaryHoldActiveError, OrdinaryHoldLockBusyError) as exc:
            self._abort_unwritten(attempt_state, claim_id)
            raise T2cRefusal(exc.code, direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=REFUSAL_NORMAL_STOP) from None
        except OrdinaryHoldError as exc:
            self._budget.latch_hold(exc.code, account_key=self._account_key)
            self._abort_unwritten(attempt_state, claim_id)
            raise ClaudeHoldStoreRefusal(
                exc.code, direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM,
            ) from None
        except Exception as exc:
            self._abort_unwritten(attempt_state, claim_id)
            code = "mid_dispatch_limit_reached" if is_mid_dispatch else "launch_budget_refused"
            raise T2cRefusal(code, direction=_DIR_HOST, message_type=_MSG_ACCT, field=type(exc).__name__, refusal_class=_REFUSAL_LIMIT) from None
        self._dispatch_calls += 1
        active = ActiveCallClaim(claim=claim, model=model, attempt_state=attempt_state)
        self._activate_claim(active, completed_step)
        return active

    def _activate_claim(self, active: ActiveCallClaim, completed_step: ClaudeStepUsage | None) -> None:
        try:
            if completed_step is not None:
                settled = self.settle_mid_step(usage_pair=None, observed_step=completed_step)
                if settled != "ok":
                    raise T2cRefusal("mid_dispatch_limit_reached", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)
        finally:
            self._active = active

    def _replacement_credit(
        self, old: ActiveCallClaim | None, step: ClaudeStepUsage | None,
    ) -> tuple[BudgetClaim, int, int] | None:
        if step is None:
            return None
        if old is None or (step.incomplete and not step.wire_counted) or not step.completed:
            raise T2cRefusal("missing_turn_reservation", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        usage, calls = self._account_observed_calls(None, step)
        if usage is None or calls is None or calls > old.claim.reserved_attempts or sum(usage) > old.claim.worst_case_units:
            raise T2cRefusal("mid_dispatch_limit_reached", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)
        if usage[0] > old.claim.worst_case_input or usage[1] > old.claim.worst_case_output or self._wire_step_overage(step):
            raise T2cRefusal("mid_dispatch_limit_reached", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_LIMIT)
        return old.claim, sum(usage), calls + step.zero_usage_attempts

    def settle_mid_step(self, *, usage_pair: tuple[int, int] | None, observed_step: ClaudeStepUsage | None = None) -> str:
        """Settle a completed mid-dispatch model step and accumulate its totals for final turn reconciliation."""
        active = self._active
        usage_pair, observed_calls = self._account_observed_calls(usage_pair, observed_step)
        result = self.settle_active_call(
            usage_pair=usage_pair, upstream_completed=True, observed_calls=observed_calls,
            free_requests=observed_step.zero_usage_attempts if observed_step is not None else 0,
        )
        if active is not None and usage_pair is not None:
            self._turn_settled_in += usage_pair[0]
            self._turn_settled_out += usage_pair[1]
            if active.claim.reserved_attempts == 1:
                self._turn_earlier_out_headroom += max(0, active.claim.worst_case_output - usage_pair[1])
        return result

    def _account_observed_calls(
        self, fallback: tuple[int, int] | None, usage: ClaudeStepUsage | None, *, policy_stop: bool = False,
        user_interrupted: bool = False,
    ) -> tuple[tuple[int, int] | None, int | None]:
        if usage is None or self._active is None:
            return fallback, None
        claim = self._active.claim
        finished = len(usage.completed)
        incomplete = usage.incomplete
        if policy_stop:
            incomplete = max(1, incomplete, claim.reserved_attempts - finished)
        if not finished and not incomplete and not usage.zero_usage_attempts:
            return fallback, None
        actual_in, actual_out = usage.total() or (0, 0)
        input_bound = claim.worst_case_input // claim.reserved_attempts
        bound_in = actual_in + incomplete * input_bound
        for index, known in enumerate(usage.incomplete_inputs):
            if known is None:
                continue
            interrupted = user_interrupted and (not usage.wire_counted or index == usage.interrupted_input_index)
            bound_in += known - input_bound if interrupted else max(0, known - input_bound)
        bound_out = actual_out + incomplete * (claim.worst_case_output // claim.reserved_attempts)
        return (bound_in, bound_out), finished + incomplete

    def settle_policy_stop(self, usage: ClaudeStepUsage) -> str:
        """Use complete call records and reserve full usage for possibly incomplete sends."""
        pair, observed_calls = self._account_observed_calls(None, usage, policy_stop=True)
        return self.settle_active_call(usage_pair=pair, upstream_completed=True, observed_calls=observed_calls,
                                       free_requests=usage.zero_usage_attempts)

    def _wire_step_overage(self, usage: ClaudeStepUsage) -> bool:
        if not usage.wire_counted or self._active is None:
            return False
        claim = self._active.claim
        input_bound = claim.worst_case_input // claim.reserved_attempts
        output_bound = claim.worst_case_output // claim.reserved_attempts
        return any(known is not None and known > input_bound for known in usage.incomplete_inputs) or any(
            inp > input_bound or out > output_bound for inp, out in usage.completed
        )

    def settle_wire_usage(
        self, usage: ClaudeStepUsage, *, reported: tuple[int, int] | None, user_interrupted: bool = False,
    ) -> str:
        pair, observed_calls = self._account_observed_calls(None, usage, user_interrupted=user_interrupted)
        free = min(MAX_FREE_CLAUDE_REQUESTS, usage.zero_usage_attempts)
        outcome = self._settle_reported_failure(
            reported, pair, observed_calls, free, force_overage=self._wire_step_overage(usage),
        )
        # During stop and drain the child may already have emitted more refusals.
        for _ in range(free, usage.zero_usage_attempts):
            self._budget.record_unreserved_free_request()
        return outcome

    def _settle_missing_turn_usage(
        self,
        active: ActiveCallClaim,
        *,
        last_step_usage: tuple[int, int] | None,
        upstream_completed: bool,
        policy_stop: bool,
        free_requests: int,
    ) -> str:
        if not (policy_stop and upstream_completed):
            return self.settle_active_call(usage_pair=None, upstream_completed=upstream_completed, free_requests=free_requests)
        cons_in = (
            last_step_usage[0]
            if (last_step_usage is not None and last_step_usage[0] <= active.claim.worst_case_input)
            else active.claim.worst_case_input
        )
        return self.settle_active_call(
            usage_pair=(cons_in, active.claim.worst_case_output),
            upstream_completed=True,
            free_requests=free_requests,
        )

    def settle_turn_result(
        self,
        *,
        usage_pair: tuple[int, int] | None,
        last_step_usage: tuple[int, int] | None = None,
        observed_step: ClaudeStepUsage | None = None,
        upstream_completed: bool,
        policy_stop: bool = False,
        user_interrupted: bool = False,
        failed_attempts_accounted: bool = False,
        normal_success: bool = False,
    ) -> str:
        """Settle the final call of a turn safely for both cumulative and last-call-only result.usage shapes."""
        active = self._active
        if active is None:
            return "no_active_call"
        free_requests = observed_step.zero_usage_attempts if observed_step is not None else 0
        last_step_usage, observed_calls = self._account_observed_calls(
            last_step_usage, observed_step, user_interrupted=user_interrupted,
        )
        if not upstream_completed:
            known_usage = last_step_usage if usage_pair is None else self._remaining_turn_usage(usage_pair, last_step_usage)
            return self._settle_unconfirmed_turn(active.claim, known_usage, observed_calls, free_requests)
        if failed_attempts_accounted:
            return self._settle_reported_failure(usage_pair, last_step_usage, observed_calls, free_requests)
        no_record = not (observed_step and observed_step.observed_record_count)
        if normal_success and (no_record or usage_pair == (0, 0)):
            return self._settle_minimum_success(
                active.claim, usage_pair, last_step_usage, observed_calls, free_requests, no_record=no_record,
            )
        if usage_pair is None:
            if self._use_observed_usage_without_result(active.claim, observed_step, observed_calls, user_interrupted):
                return self.settle_active_call(
                    usage_pair=last_step_usage, upstream_completed=upstream_completed, observed_calls=observed_calls,
                    free_requests=free_requests,
                )
            return self._settle_missing_turn_usage(
                active, last_step_usage=last_step_usage, upstream_completed=upstream_completed, policy_stop=policy_stop,
                free_requests=free_requests,
            )
        return self._settle_reported_turn_usage(active.claim, usage_pair, last_step_usage, observed_calls, free_requests)

    @staticmethod
    def _use_observed_usage_without_result(
        claim: BudgetClaim, observed: ClaudeStepUsage | None, observed_calls: int | None, user_interrupted: bool,
    ) -> bool:
        return observed_calls is not None and (
            observed_calls > claim.reserved_attempts or user_interrupted or (observed is not None and observed.incomplete == 0)
        )

    def _settle_reported_failure(
        self, usage_pair: tuple[int, int] | None, last_step_usage: tuple[int, int] | None,
        observed_calls: int | None, free_requests: int, *, force_overage: bool = False,
    ) -> str:
        spent_in, spent_out = last_step_usage or (0, 0)
        if usage_pair is not None and any(usage_pair):
            actual_in, actual_out = self._remaining_turn_usage(usage_pair, last_step_usage)
            if (actual_in or actual_out) and not observed_calls:
                observed_calls = 1
                free_requests = max(0, free_requests - 1)
            spent_in, spent_out = max(spent_in, actual_in), max(spent_out, actual_out)
        return self.settle_active_call(
            usage_pair=(spent_in, spent_out), upstream_completed=True, observed_calls=observed_calls or 0,
            free_requests=free_requests, force_overage=force_overage,
        )

    def _settle_minimum_success(
        self, claim: BudgetClaim, result_usage: tuple[int, int] | None, usage: tuple[int, int] | None,
        observed_calls: int | None, free_requests: int, *, no_record: bool,
    ) -> str:
        single_in = claim.worst_case_input // claim.reserved_attempts
        single_out = claim.worst_case_output // claim.reserved_attempts
        known_in, known_out = usage or (0, 0)
        calls = observed_calls or 0
        if no_record:
            used_in, used_out = self._remaining_turn_usage(result_usage, usage) if result_usage is not None else (0, 0)
            known_in, known_out = max(known_in + single_in, used_in), max(known_out + single_out, used_out)
            calls += 1
        else:
            known_in, known_out = max(known_in, single_in), max(known_out, single_out)
        return self.settle_active_call(
            usage_pair=(known_in, known_out), upstream_completed=True, observed_calls=calls, free_requests=free_requests,
        )

    def _settle_reported_turn_usage(
        self, claim: BudgetClaim, usage_pair: tuple[int, int], last_step_usage: tuple[int, int] | None,
        observed_calls: int | None, free_requests: int,
    ) -> str:
        rem_in, rem_out = self._remaining_turn_usage(usage_pair, last_step_usage)
        extra_out = rem_out - claim.worst_case_output
        if (
            extra_out > 0
            and extra_out <= self._turn_earlier_out_headroom
            and rem_in <= claim.worst_case_input
        ):
            result = self.settle_active_call(
                usage_pair=(rem_in, claim.worst_case_output),
                upstream_completed=True,
                free_requests=free_requests,
            )
            self._budget.record_settled_output_correction(extra_out)
            self._ledger.record_tokens(extra_out)
            return result
        return self.settle_active_call(
            usage_pair=(rem_in, rem_out), upstream_completed=True,
            observed_calls=self._verified_attempt_count(claim, (rem_in, rem_out), observed_calls),
            free_requests=free_requests,
        )

    def _settle_unconfirmed_turn(
        self, claim: BudgetClaim, usage: tuple[int, int] | None, observed_calls: int | None, free_requests: int,
    ) -> str:
        known_in, known_out = usage or (0, 0)
        attempts = max(claim.reserved_attempts, observed_calls or 0)
        charged = (max(claim.worst_case_input, known_in), max(claim.worst_case_output, known_out))
        bounded_free = min(free_requests, MAX_FREE_CLAUDE_REQUESTS)
        if sum(charged) == claim.worst_case_units and attempts == claim.reserved_attempts:
            result = self.settle_active_call(usage_pair=None, upstream_completed=False, free_requests=bounded_free)
        else:
            result = self.settle_active_call(
                usage_pair=charged, upstream_completed=False, observed_calls=attempts, free_requests=bounded_free,
            )
        for _ in range(bounded_free, free_requests):
            self._budget.record_unreserved_free_request()
        return result

    def _remaining_turn_usage(
        self, usage_pair: tuple[int, int], last_step_usage: tuple[int, int] | None,
    ) -> tuple[int, int]:
        result_in, result_out = usage_pair
        if last_step_usage is not None and result_in == last_step_usage[0] and self._turn_settled_in > 0:
            return result_in, max(result_out, last_step_usage[1])
        remaining_in = max(0, result_in - self._turn_settled_in)
        remaining_out = max(0, result_out - self._turn_settled_out)
        if last_step_usage is not None:
            remaining_in = max(remaining_in, last_step_usage[0])
            remaining_out = max(remaining_out, last_step_usage[1])
        return remaining_in, remaining_out

    @staticmethod
    def _verified_attempt_count(
        claim: BudgetClaim, usage: tuple[int, int], observed_calls: int | None,
    ) -> int | None:
        if observed_calls is None or observed_calls >= claim.reserved_attempts:
            return observed_calls
        if (
            usage[0] > observed_calls * (claim.worst_case_input // claim.reserved_attempts)
            or usage[1] > observed_calls * (claim.worst_case_output // claim.reserved_attempts)
        ):
            return None
        return observed_calls

    def settle_active_call(
        self, *, usage_pair: tuple[int, int] | None, upstream_completed: bool, observed_calls: int | None = None,
        free_requests: int = 0, force_overage: bool = False,
    ) -> str:
        """Settle the single active call claim (normal completion, Item 4a Esc, or ambiguity hold)."""
        active = self._active
        if active is None:
            return "no_active_call"
        self._active = None
        self._last_definitive = active if upstream_completed else None
        claim = active.claim
        budget_result = self._budget.record_completed_usage(
            claim, actual_usage=usage_pair, upstream_completed=upstream_completed,
            observed_attempts=observed_calls, free_requests=free_requests,
        )
        result = "overage_hold" if force_overage else budget_result
        hold_reason: str | None = None
        if result in ("overage_hold", "telemetry_missing_hold"):
            hold_reason = result
        elif result == "uncertain_charged":
            hold_reason = "ambiguous_send_hold"
        charged_pair = usage_pair
        if budget_result == "overage_hold" and usage_pair is not None and sum(usage_pair) < claim.worst_case_units:
            charged_pair = (claim.worst_case_units - usage_pair[1], usage_pair[1])
        hold_record = self._build_hold_record(active, hold_reason, charged_pair) if hold_reason is not None else None
        if hold_reason is not None:
            self._budget.latch_hold(hold_reason, account_key=self._account_key)
        try:
            self._hold_store.settle_pending_send(
                self._account_key,
                operation_id=claim.claim_id,
                settlement_outcome=result,
                hold_on_ambiguity=True,
                hold_record=hold_record,
            )
        except OrdinaryHoldError as exc:
            self._budget.latch_hold(exc.code, account_key=self._account_key)
            raise T2cRefusal(exc.code, direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM) from None
        charged_tokens = sum(charged_pair) if charged_pair is not None else claim.worst_case_units
        self._ledger.settle_reservation(claim.claim_id, charged_tokens)
        return result

    def _build_hold_record(
        self, active: ActiveCallClaim, reason: str, usage_pair: tuple[int, int] | None,
    ) -> OrdinaryHoldRecord:
        claim = active.claim
        missing_streak = int(getattr(self._budget, "consecutive_missing_usage", 0))
        return OrdinaryHoldRecord(
            provider="claude",
            account_key=self._account_key,
            reason=reason,
            created_at_unix=self._wall_clock(),
            launch_id=self._launch_id,
            slot_live_id=self._slot_live_id,
            operation_id=claim.claim_id,
            model=active.model,
            worst_case_input=claim.worst_case_input,
            worst_case_output=claim.worst_case_output,
            worst_case_units=claim.worst_case_units,
            observed_input=usage_pair[0] if usage_pair is not None else None,
            observed_output=usage_pair[1] if usage_pair is not None else None,
            consecutive_missing_usage=missing_streak,
        )


def _is_exclusive_own_slot_locked(acct_fd: int, own_slot_live_id: str) -> bool:
    own_alive = False
    for _name, slot_id in ordinary_holds._list_live_locks(acct_fd):
        if not ordinary_holds._probe_live_lock_is_alive(acct_fd, slot_id):
            continue
        if slot_id == own_slot_live_id:
            own_alive = True
        else:
            return False
    return own_alive


def _has_no_hold_or_pending_locked(hold_store: OrdinaryHoldStore, acct, account_key: str) -> bool:
    if hold_store._read_hold_locked(acct.dir_fd, account_key) is not None:
        return False
    pending_loaded = hold_store._read_pending_locked(acct.dir_fd, account_key)
    return pending_loaded is None or not pending_loaded[0]


def reconcile_orphaned_reservations(
    hold_store: OrdinaryHoldStore,
    rolling_ledger: DurableRollingLedger,
    *,
    account_key: str,
    own_slot_live_id: str,
) -> bool:
    """At exclusive live-slot start with no pending sends or holds, convert leftover reservations at original timestamps."""
    with hold_store.write_fence(account_key, wait=0.5) as acct:
        if acct is None or not _is_exclusive_own_slot_locked(acct.dir_fd, own_slot_live_id):
            return False
        try:
            hold_store.check_dispatch_allowed_locked(acct, own_slot_live_id=own_slot_live_id)
        except OrdinaryHoldError:
            return False
        if not _has_no_hold_or_pending_locked(hold_store, acct, account_key):
            return False
        if not rolling_ledger.has_reservations():
            return False
        rolling_ledger.clear_reservations()
        return True


def _reconcile_reservations_under_recovery_fence(
    hold_store: OrdinaryHoldStore, rolling_ledger: DurableRollingLedger, *, account_key: str,
) -> None:
    with hold_store.write_fence(account_key, wait=0.5) as acct:
        if acct is None:
            raise T2cRefusal("hold_changed_during_recovery", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        try:
            ordinary_holds._verify_no_active_live_locks(acct.dir_fd)
        except OrdinaryHoldError as exc:
            raise T2cRefusal(exc.code, direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM) from None
        if not _has_no_hold_or_pending_locked(hold_store, acct, account_key):
            raise T2cRefusal("hold_changed_during_recovery", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
        rolling_ledger.clear_reservations()


def recover_hold_for_label(
    hold_store: OrdinaryHoldStore,
    *,
    account_key: str,
    label: str,
    rolling_ledger: DurableRollingLedger | None = None,
) -> str | None:
    """Execute attended `oc-sandbox claude recover-hold <label>` recovery and settle any leftover ledger reservations."""
    plan = hold_store.prepare_recovery(account_key, affected_labels=(label,))
    if plan is not None:
        result = hold_store.execute_recovery(plan)
        if rolling_ledger is not None:
            _reconcile_reservations_under_recovery_fence(hold_store, rolling_ledger, account_key=account_key)
        return result
    if rolling_ledger is None or not rolling_ledger.has_reservations():
        return None
    _reconcile_reservations_under_recovery_fence(hold_store, rolling_ledger, account_key=account_key)
    return "orphan_reservations_reconciled"
