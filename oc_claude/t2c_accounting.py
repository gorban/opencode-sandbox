"""Per-model-call accounting, OrdinaryHoldStore integration, durable 5h/7d reserved ledger, and spawn caps."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import secrets
import stat
import threading
import time

from oc_providers import ordinary_holds
from oc_providers.launch_limits import BudgetClaim, InstanceRequestBudget
from oc_providers.ordinary_holds import (
    OrdinaryHoldActiveError,
    OrdinaryHoldError,
    OrdinaryHoldRecord,
    OrdinaryHoldStore,
    PendingSendEntry,
)

from .t2c_launch import DEFAULT_RESERVED_OUTPUT_TOKENS, T2cRefusal, resolve_effective_output_tokens


DEFAULT_CONTEXT_WINDOW_TOKENS = 200_000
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
MAX_SETTLEMENT_CLOCK_BACKSTEP_S = 5
CANCEL_GRACE_DEADLINE_S = 10.0

MID_TOOL_ROUND_LIMIT_MESSAGE = (
    "Claude usage limit reached before the next model step; all tool calls and replies "
    "completed so far remain saved in this conversation (start a new launch or adjust limits in providers.toml)."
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
    if code == "claude_profile_busy":
        return (
            "Another Claude turn is currently active for this profile (only one turn, including nested "
            "Claude subagents, can run per profile at a time; concurrent sessions stay serialized at 1 "
            "until concurrent token-refresh safety is verified); retry once it finishes."
        )
    if code == "spawn_queue_full":
        return (
            f"Claude spawn queue is full ({max_live} live, {max_waiters} waiting); "
            "wait for an active turn to finish and retry."
        )
    if code == "spawn_queue_timeout":
        safe_wait = max_wait_s if _is_finite_positive_number(max_wait_s) else MAX_SPAWN_QUEUE_WAIT_S
        wait_label = f"{int(safe_wait)}s" if safe_wait == int(safe_wait) else f"{safe_wait:g}s"
        return (
            f"Timed out waiting for a free Claude slot ({wait_label}); only one Claude turn can run per "
            "profile at a time (including nested Claude subagents). Retry once the active turn completes."
        )
    if code == "spawn_aborted":
        return "Claude launch is closing or revoked; start a fresh `oc-sandbox` launch to resume."
    return "Claude spawn rate limit reached for this hour or launch; retry later or start a new launch."


def _strict_nonneg_int(val: object) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return None


def extract_claude_usage_pair(frame: Mapping[str, object]) -> tuple[int, int] | None:
    """Extract (total_input_tokens, output_tokens) from a result/assistant/stream frame usage dict."""
    usage = frame.get("usage")
    if type(usage) is not dict:
        msg = frame.get("message")
        usage = msg.get("usage") if type(msg) is dict else None
    if type(usage) is not dict:
        return None
    inp = _strict_nonneg_int(usage.get("input_tokens"))
    out = _strict_nonneg_int(usage.get("output_tokens"))
    if inp is None or out is None:
        return None
    cache_create = _strict_nonneg_int(usage.get("cache_creation_input_tokens", 0))
    cache_read = _strict_nonneg_int(usage.get("cache_read_input_tokens", 0))
    if cache_create is None or cache_read is None:
        return None
    return inp + cache_create + cache_read, out


def compute_claude_call_reservation(
    *,
    context_window: int = DEFAULT_CONTEXT_WINDOW_TOKENS,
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

    def reserve(self, claim_id: str, reserved_tokens: int) -> tuple[int, int]:
        """Atomically check and persist a durable worst-case reservation before dispatch."""
        if type(claim_id) is not str or not claim_id or _strict_nonneg_int(reserved_tokens) is None:
            raise T2cRefusal("invalid_token_count", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)

        def _res(now: int, pruned: list[list[int]], reserved: dict[str, list[int]]) -> tuple[int, int]:
            used_5h, used_7d, res_total = self._assert_headroom(now, pruned, reserved, reserved_tokens)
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
    """Single active in-flight model call claim (attempts=1) awaiting settlement."""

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
        self._dispatch_calls = 0
        self._turn_settled_in = 0
        self._turn_settled_out = 0
        self._turn_earlier_out_headroom = 0
        self._active: ActiveCallClaim | None = None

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

    def claim_next_call(
        self,
        *,
        model: str,
        context_window: int = DEFAULT_CONTEXT_WINDOW_TOKENS,
        requested_max_output: int | None = None,
        model_max_output: int = DEFAULT_RESERVED_OUTPUT_TOKENS,
        is_mid_dispatch: bool = False,
    ) -> ActiveCallClaim:
        """Reserve rolling ledger + claim attempts=1 + persist PendingSendEntry before writing stdin to `claude`."""
        if self._active is not None:
            raise T2cRefusal("nested_active_call_claim", direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM)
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
                    attempt_state, worst_case_input=w_in, worst_case_output=w_out, attempts=1,
                    claim_id=claim_id,
                )
                self._ledger.reserve(claim_id, w_units)
                entry = PendingSendEntry(
                    operation_id=claim.claim_id, launch_id=self._launch_id, slot_live_id=self._slot_live_id,
                    model=model, worst_case_input=w_in, worst_case_output=w_out,
                    worst_case_units=w_units, created_at_unix=self._wall_clock(),
                )
                self._hold_store.record_pending_send_locked(acct, entry)
        except T2cRefusal:
            self._abort_unwritten(attempt_state, claim_id)
            raise
        except OrdinaryHoldActiveError as exc:
            self._abort_unwritten(attempt_state, claim_id)
            raise T2cRefusal(exc.code, direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM) from None
        except OrdinaryHoldError as exc:
            self._budget.latch_hold(exc.code, account_key=self._account_key)
            self._abort_unwritten(attempt_state, claim_id)
            raise T2cRefusal(exc.code, direction=_DIR_HOST, message_type=_MSG_ACCT, refusal_class=_REFUSAL_UPSTREAM) from None
        except Exception as exc:
            self._abort_unwritten(attempt_state, claim_id)
            code = "mid_dispatch_limit_reached" if is_mid_dispatch else "launch_budget_refused"
            raise T2cRefusal(code, direction=_DIR_HOST, message_type=_MSG_ACCT, field=type(exc).__name__, refusal_class=_REFUSAL_LIMIT) from None
        self._dispatch_calls += 1
        self._active = ActiveCallClaim(claim=claim, model=model, attempt_state=attempt_state)
        return self._active

    def settle_mid_step(self, *, usage_pair: tuple[int, int] | None) -> str:
        """Settle a completed mid-dispatch model step and accumulate its totals for final turn reconciliation."""
        active = self._active
        result = self.settle_active_call(usage_pair=usage_pair, upstream_completed=True)
        if active is not None and usage_pair is not None:
            self._turn_settled_in += usage_pair[0]
            self._turn_settled_out += usage_pair[1]
            self._turn_earlier_out_headroom += max(0, active.claim.worst_case_output - usage_pair[1])
        return result

    def _settle_missing_turn_usage(
        self,
        active: ActiveCallClaim,
        *,
        last_step_usage: tuple[int, int] | None,
        upstream_completed: bool,
        policy_stop: bool,
    ) -> str:
        if not (policy_stop and upstream_completed):
            return self.settle_active_call(usage_pair=None, upstream_completed=upstream_completed)
        cons_in = (
            last_step_usage[0]
            if (last_step_usage is not None and last_step_usage[0] <= active.claim.worst_case_input)
            else active.claim.worst_case_input
        )
        return self.settle_active_call(
            usage_pair=(cons_in, active.claim.worst_case_output),
            upstream_completed=True,
        )

    def settle_turn_result(
        self,
        *,
        usage_pair: tuple[int, int] | None,
        last_step_usage: tuple[int, int] | None = None,
        upstream_completed: bool,
        policy_stop: bool = False,
    ) -> str:
        """Settle the final call of a turn safely for both cumulative and last-call-only result.usage shapes."""
        active = self._active
        if active is None:
            return "no_active_call"
        if usage_pair is None:
            return self._settle_missing_turn_usage(
                active, last_step_usage=last_step_usage, upstream_completed=upstream_completed, policy_stop=policy_stop,
            )
        if self._turn_settled_in == 0 and self._turn_settled_out == 0:
            eff = usage_pair
            if last_step_usage is not None:
                eff = (max(eff[0], last_step_usage[0]), max(eff[1], last_step_usage[1]))
            return self.settle_active_call(usage_pair=eff, upstream_completed=upstream_completed)
        res_in, res_out = usage_pair
        if (
            last_step_usage is not None
            and res_in == last_step_usage[0]
            and res_in < self._turn_settled_in + last_step_usage[0]
        ):
            rem_in, rem_out = res_in, max(res_out, last_step_usage[1])
        else:
            rem_in = max(0, res_in - self._turn_settled_in)
            rem_out = max(0, res_out - self._turn_settled_out)
            if last_step_usage is not None:
                rem_in = max(rem_in, last_step_usage[0])
                rem_out = max(rem_out, last_step_usage[1])
        extra_out = rem_out - active.claim.worst_case_output
        if (
            extra_out > 0
            and extra_out <= self._turn_earlier_out_headroom
            and rem_in <= active.claim.worst_case_input
        ):
            result = self.settle_active_call(
                usage_pair=(rem_in, active.claim.worst_case_output),
                upstream_completed=upstream_completed,
            )
            self._budget.record_settled_output_correction(extra_out)
            self._ledger.record_tokens(extra_out)
            return result
        return self.settle_active_call(usage_pair=(rem_in, rem_out), upstream_completed=upstream_completed)

    def settle_active_call(
        self, *, usage_pair: tuple[int, int] | None, upstream_completed: bool,
    ) -> str:
        """Settle the single active call claim (normal completion, Item 4a Esc, or ambiguity hold)."""
        active = self._active
        if active is None:
            return "no_active_call"
        self._active = None
        claim = active.claim
        result = self._budget.record_completed_usage(
            claim, actual_usage=usage_pair, upstream_completed=upstream_completed,
        )
        hold_reason: str | None = None
        if result in ("overage_hold", "telemetry_missing_hold"):
            hold_reason = result
        elif result == "uncertain_charged":
            hold_reason = "ambiguous_send_hold"
        hold_record = self._build_hold_record(active, hold_reason, usage_pair) if hold_reason is not None else None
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
        if hold_reason is not None:
            self._budget.latch_hold(hold_reason, account_key=self._account_key)
        charged_tokens = (usage_pair[0] + usage_pair[1]) if usage_pair is not None else claim.worst_case_units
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
