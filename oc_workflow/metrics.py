"""Host-authoritative metrics plane, narrowed Class A progress tracker, lazy WorkspaceProbe, and metrics_rollups."""

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import json
import sqlite3
import threading
import time
from typing import Any, Literal, Protocol

from oc_workflow.canonical import canonical_json_str
from oc_workflow.ports import ClockPort, FakeClock, SystemClock
from oc_workflow.store import WorkflowStore

BrokerErrorClass = Literal["rate_limit_429", "upstream_5xx", "transport_timeout"]
ClassAEventKind = Literal[
    "stage_advance",
    "human_gate_resolved",
    "pinned_test_fixed",
    "pinned_check_succeeded",
]

_RETENTION_1M_US = 24 * 3600 * 1_000_000
_RETENTION_LONG_US = 30 * 24 * 3600 * 1_000_000
_ROLLUP_RESOLUTIONS: tuple[int, ...] = (60, 300, 3600)
_BROKER_ERROR_WINDOW_US = 300 * 1_000_000
_MAX_FAILING_TOOL_KEYS_PER_LANE = 128


def _prune_error_window(timestamps: deque[int], now_mono_us: int) -> None:
    cutoff = now_mono_us - _BROKER_ERROR_WINDOW_US
    while timestamps and timestamps[0] <= cutoff:
        timestamps.popleft()


@dataclass(frozen=True, slots=True)
class TrustedLaneMetrics:
    lane_key: str
    sandbox_addr: str
    incarnation_id: str
    provider_route: str
    remote_worker: str
    captured_wall_us: int
    captured_boottime_us: int
    captured_monotonic_us: int
    boot_id: str
    stall_seconds: int
    stage_elapsed_monotonic_s: int
    last_transport_frame_age_s: int | None
    consecutive_broker_errors: int
    last_broker_error_class: BrokerErrorClass | None
    broker_status_429_5m: int
    broker_status_5xx_5m: int
    ttft_p95_ms: int | None
    sse_bytes_per_s: float
    quota_5h_pct: float | None
    quota_7d_pct: float | None
    max_repeated_failing_tool_count: int
    ping_pong_rounds: int
    cgroup_cpu_delta_ms_per_s: float | None
    cgroup_rss_bytes: int | None
    host_verified_progress_seq: int
    class_a_resets_this_stage: int
    workspace_tree_oid: str | None
    workspace_head_sha: str | None
    workspace_diff_files_changed: int | None
    human_input_lease_active: bool

    def to_canonical_metrics_dict(self) -> dict[str, Any]:
        """Host-allowlisted numeric/enum snapshot dict (zero untrusted strings)."""
        return {
            "broker_status_429_5m": self.broker_status_429_5m,
            "broker_status_5xx_5m": self.broker_status_5xx_5m,
            "captured_boottime_us": self.captured_boottime_us,
            "captured_monotonic_us": self.captured_monotonic_us,
            "captured_wall_us": self.captured_wall_us,
            "cgroup_cpu_delta_ms_per_s": self.cgroup_cpu_delta_ms_per_s,
            "cgroup_rss_bytes": self.cgroup_rss_bytes,
            "class_a_resets_this_stage": self.class_a_resets_this_stage,
            "consecutive_broker_errors": self.consecutive_broker_errors,
            "host_verified_progress_seq": self.host_verified_progress_seq,
            "human_input_lease_active": self.human_input_lease_active,
            "incarnation_id": self.incarnation_id,
            "lane_key": self.lane_key,
            "last_broker_error_class": self.last_broker_error_class,
            "last_transport_frame_age_s": self.last_transport_frame_age_s,
            "max_repeated_failing_tool_count": self.max_repeated_failing_tool_count,
            "ping_pong_rounds": self.ping_pong_rounds,
            "provider_route": self.provider_route,
            "quota_5h_pct": self.quota_5h_pct,
            "quota_7d_pct": self.quota_7d_pct,
            "remote_worker": self.remote_worker,
            "sse_bytes_per_s": self.sse_bytes_per_s,
            "stage_elapsed_monotonic_s": self.stage_elapsed_monotonic_s,
            "stall_seconds": self.stall_seconds,
            "ttft_p95_ms": self.ttft_p95_ms,
            "workspace_diff_files_changed": self.workspace_diff_files_changed,
            "workspace_head_sha": self.workspace_head_sha,
            "workspace_tree_oid": self.workspace_tree_oid,
        }

    def snapshot_sha256(self) -> str:
        return hashlib.sha256(
            canonical_json_str(self.to_canonical_metrics_dict()).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class UntrustedLaneClaim:
    lane_key: str
    claim_kind: str
    summary_text: str
    received_wall_us: int


@dataclass(frozen=True, slots=True)
class WorkspaceProbeSnapshot:
    ok: bool
    head_sha: str | None = None
    tree_oid: str | None = None
    diff_files_changed: int | None = None
    error_reason: str | None = None


class LazyWorkspaceProbePort(Protocol):
    def probe_workspace(self, lane_key: str, sandbox_addr: str) -> WorkspaceProbeSnapshot: ...


@dataclass
class _LaneRuntimeRecord:
    lane_key: str
    sandbox_addr: str
    incarnation_id: str
    provider_route: str
    remote_worker: str
    boot_id: str
    last_progress_monotonic_us: int
    stage_started_monotonic_us: int
    host_verified_progress_seq: int = 0
    class_a_resets_this_stage: int = 0
    counted_pinned_test_ids: set[str] = field(default_factory=set)
    counted_pinned_check_ids: set[str] = field(default_factory=set)
    last_transport_frame_monotonic_us: int | None = None
    consecutive_broker_errors: int = 0
    last_broker_error_class: BrokerErrorClass | None = None
    broker_429_timestamps: deque[int] = field(default_factory=deque)
    broker_5xx_timestamps: deque[int] = field(default_factory=deque)
    ttft_p95_ms: int | None = None
    sse_bytes_per_s: float = 0.0
    quota_5h_pct: float | None = None
    quota_7d_pct: float | None = None
    failing_tool_counts: dict[tuple[str, str], int] = field(default_factory=dict)
    ping_pong_rounds: int = 0
    cgroup_cpu_delta_ms_per_s: float | None = None
    cgroup_rss_bytes: int | None = None
    workspace_tree_oid: str | None = None
    workspace_head_sha: str | None = None
    workspace_diff_files_changed: int | None = None
    last_workspace_probe_monotonic_us: int | None = None


class SupervisionFakeClock(FakeClock):
    """FakeClock subclass adding sleep-excluded CLOCK_MONOTONIC for supervision tests."""

    def __init__(
        self,
        start_us: int = 1_760_000_000_000_000,
        *,
        start_boottime_us: int = 1_000_000_000,
        boot_id: str = "00000000-0000-4000-8000-000000000001",
    ) -> None:
        super().__init__(start_us, start_boottime_us=start_boottime_us, boot_id=boot_id)
        self._monotonic_us = start_boottime_us

    def monotonic_us(self) -> int:
        return self._monotonic_us

    def advance_us(self, delta_us: int) -> int:
        out = super().advance_us(delta_us)
        self._monotonic_us += delta_us
        return out

    def advance_boottime_us(self, delta_us: int) -> int:
        out = super().advance_boottime_us(delta_us)
        self._monotonic_us += delta_us
        return out

    def simulate_host_sleep_us(self, sleep_us: int) -> int:
        """Advance wall and CLOCK_BOOTTIME while pausing CLOCK_MONOTONIC (host suspend)."""
        if sleep_us < 0:
            raise ValueError("host sleep cannot be negative")
        self._now_us += sleep_us
        self._boottime_us += sleep_us
        return self._boottime_us

    def simulate_reboot(
        self,
        *,
        new_boot_id: str,
        reset_boottime_us: int = 0,
    ) -> None:
        super().simulate_reboot(new_boot_id=new_boot_id, reset_boottime_us=reset_boottime_us)
        self._monotonic_us = reset_boottime_us


def read_monotonic_us(clock: ClockPort) -> int:
    """Read sleep-excluded CLOCK_MONOTONIC for stall timers (leases always use CLOCK_BOOTTIME)."""
    fn = getattr(clock, "monotonic_us", None)
    if callable(fn):
        return int(fn())
    if isinstance(clock, SystemClock):
        return time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1_000
    return clock.boottime_us()


def _clock_monotonic_us(clock: ClockPort) -> int:
    return read_monotonic_us(clock)


class HostMetricsAggregator:
    """Hard-separated trusted_metrics vs untrusted_claims aggregator with SQLite persistence."""

    def __init__(
        self,
        *,
        store: WorkflowStore,
        clock: ClockPort,
        run_id: str,
        max_class_a_resets_without_stage_advance: int = 3,
        workspace_probe_min_interval_s: int = 300,
        pinned_test_ids: frozenset[str] = frozenset(),
        pinned_check_ids: frozenset[str] = frozenset(),
        workspace_probe: LazyWorkspaceProbePort | None = None,
    ) -> None:
        self._store = store
        self._clock = clock
        self._run_id = run_id
        self._max_class_a_resets = max_class_a_resets_without_stage_advance
        self._probe_min_interval_us = workspace_probe_min_interval_s * 1_000_000
        self._pinned_test_ids = pinned_test_ids
        self._pinned_check_ids = pinned_check_ids
        self._workspace_probe = workspace_probe
        self._lock = threading.Lock()
        self._lanes: dict[str, _LaneRuntimeRecord] = {}
        self._untrusted_claims: dict[str, list[UntrustedLaneClaim]] = {}
        self._in_flight_probes: set[str] = set()
        self._pending_rollups: dict[tuple[str, int, int], dict[str, float]] = {}
        self._pending_target_rollups: dict[tuple[str, str, str, int, int], dict[str, float]] = {}

    def register_lane(
        self,
        *,
        lane_key: str,
        sandbox_addr: str,
        incarnation_id: str,
        provider_route: str = "local:synthetic",
        remote_worker: str = "local",
    ) -> None:
        now_mono = _clock_monotonic_us(self._clock)
        now_wall = self._clock.wall_us()
        boot_id = self._clock.boot_id()
        restored = self._load_persisted_progress_state(lane_key, boot_id=boot_id)
        carried_seq = self._load_max_progress_seq(lane_key)
        with self._lock:
            if restored is not None and restored["incarnation_id"] == incarnation_id:
                rec = _LaneRuntimeRecord(
                    lane_key=lane_key,
                    sandbox_addr=sandbox_addr,
                    incarnation_id=incarnation_id,
                    provider_route=provider_route,
                    remote_worker=remote_worker,
                    boot_id=boot_id,
                    last_progress_monotonic_us=int(restored["last_progress_monotonic_us"]),
                    stage_started_monotonic_us=int(restored["stage_started_monotonic_us"]),
                    host_verified_progress_seq=max(
                        int(restored["host_verified_progress_seq"]), carried_seq
                    ),
                    class_a_resets_this_stage=int(restored["class_a_resets_this_stage"]),
                    counted_pinned_test_ids=set(json.loads(str(restored["counted_pinned_test_ids_json"]))),
                    counted_pinned_check_ids=set(json.loads(str(restored["counted_pinned_check_ids_json"]))),
                )
            else:
                rec = _LaneRuntimeRecord(
                    lane_key=lane_key,
                    sandbox_addr=sandbox_addr,
                    incarnation_id=incarnation_id,
                    provider_route=provider_route,
                    remote_worker=remote_worker,
                    boot_id=boot_id,
                    last_progress_monotonic_us=now_mono,
                    stage_started_monotonic_us=now_mono,
                    host_verified_progress_seq=carried_seq,
                )
            self._lanes[lane_key] = rec
        self._persist_lane_progress(rec, now_wall)

    def _load_max_progress_seq(self, lane_key: str) -> int:
        with self._store.read_conn() as conn:
            row = conn.execute(
                """
                SELECT COALESCE(MAX(host_verified_progress_seq), 0) AS max_seq
                  FROM supervision_lane_progress_state
                 WHERE run_id = ? AND lane_key = ?
                """,
                (self._run_id, lane_key),
            ).fetchone()
            return int(row["max_seq"])

    def _load_persisted_progress_state(
        self, lane_key: str, *, boot_id: str
    ) -> Mapping[str, Any] | None:
        with self._store.read_conn() as conn:
            row = conn.execute(
                """
                SELECT * FROM supervision_lane_progress_state
                 WHERE run_id = ? AND lane_key = ? AND boot_id = ?
                """,
                (self._run_id, lane_key, boot_id),
            ).fetchone()
            return dict(row) if row is not None else None

    def _persist_lane_progress(self, rec: _LaneRuntimeRecord, now_wall_us: int) -> None:
        with self._store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO supervision_lane_progress_state (
                    run_id, lane_key, incarnation_id, boot_id,
                    last_progress_monotonic_us, stage_started_monotonic_us,
                    host_verified_progress_seq, class_a_resets_this_stage,
                    counted_pinned_test_ids_json, counted_pinned_check_ids_json,
                    updated_at_us
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, lane_key) DO UPDATE SET
                    incarnation_id = excluded.incarnation_id,
                    boot_id = excluded.boot_id,
                    last_progress_monotonic_us = excluded.last_progress_monotonic_us,
                    stage_started_monotonic_us = excluded.stage_started_monotonic_us,
                    host_verified_progress_seq = excluded.host_verified_progress_seq,
                    class_a_resets_this_stage = excluded.class_a_resets_this_stage,
                    counted_pinned_test_ids_json = excluded.counted_pinned_test_ids_json,
                    counted_pinned_check_ids_json = excluded.counted_pinned_check_ids_json,
                    updated_at_us = excluded.updated_at_us
                """,
                (
                    self._run_id,
                    rec.lane_key,
                    rec.incarnation_id,
                    rec.boot_id,
                    rec.last_progress_monotonic_us,
                    rec.stage_started_monotonic_us,
                    rec.host_verified_progress_seq,
                    rec.class_a_resets_this_stage,
                    canonical_json_str(sorted(rec.counted_pinned_test_ids)),
                    canonical_json_str(sorted(rec.counted_pinned_check_ids)),
                    now_wall_us,
                ),
            )

    def record_untrusted_claim(self, lane_key: str, *, claim_kind: str, summary_text: str) -> None:
        """Isolated namespace: NEVER updates stall timers, Class A seq, or trusted metrics."""
        claim = UntrustedLaneClaim(
            lane_key=lane_key,
            claim_kind=claim_kind,
            summary_text=summary_text[:512],
            received_wall_us=self._clock.wall_us(),
        )
        with self._lock:
            bucket = self._untrusted_claims.setdefault(lane_key, [])
            bucket.append(claim)
            if len(bucket) > 32:
                del bucket[:-32]

    def get_untrusted_claims(self, lane_key: str) -> tuple[UntrustedLaneClaim, ...]:
        with self._lock:
            return tuple(self._untrusted_claims.get(lane_key, ()))

    def record_transport_frame(self, lane_key: str) -> None:
        """Class C transport activity only: NEVER resets last_progress_monotonic_us."""
        now_mono = _clock_monotonic_us(self._clock)
        with self._lock:
            rec = self._lanes.get(lane_key)
            if rec is not None:
                rec.last_transport_frame_monotonic_us = now_mono

    def _apply_broker_status_locked(
        self,
        rec: _LaneRuntimeRecord,
        *,
        status_code: int,
        error_class: BrokerErrorClass | None,
        now_mono_us: int,
    ) -> None:
        _prune_error_window(rec.broker_429_timestamps, now_mono_us)
        _prune_error_window(rec.broker_5xx_timestamps, now_mono_us)
        if status_code == 200 and error_class is None:
            rec.consecutive_broker_errors = 0
            rec.last_broker_error_class = None
            return
        rec.consecutive_broker_errors += 1
        resolved_cls: BrokerErrorClass = error_class or (
            "rate_limit_429" if status_code == 429 else "upstream_5xx"
        )
        rec.last_broker_error_class = resolved_cls
        if status_code == 429 or resolved_cls == "rate_limit_429":
            rec.broker_429_timestamps.append(now_mono_us)
        elif status_code >= 500 or resolved_cls == "upstream_5xx":
            rec.broker_5xx_timestamps.append(now_mono_us)

    def record_broker_result(
        self,
        lane_key: str,
        *,
        status_code: int,
        error_class: BrokerErrorClass | None = None,
        ttft_ms: int | None = None,
        sse_bytes_per_s: float | None = None,
        quota_5h_pct: float | None = None,
        quota_7d_pct: float | None = None,
    ) -> None:
        now_mono_us = _clock_monotonic_us(self._clock)
        with self._lock:
            rec = self._lanes.get(lane_key)
            if rec is None:
                return
            self._apply_broker_status_locked(
                rec, status_code=status_code, error_class=error_class, now_mono_us=now_mono_us
            )
            if ttft_ms is not None:
                rec.ttft_p95_ms = ttft_ms
            if sse_bytes_per_s is not None:
                rec.sse_bytes_per_s = sse_bytes_per_s
            if quota_5h_pct is not None:
                rec.quota_5h_pct = quota_5h_pct
            if quota_7d_pct is not None:
                rec.quota_7d_pct = quota_7d_pct

    def record_tool_call_outcome(
        self, lane_key: str, *, tool_name: str, args_sha256: str, succeeded: bool
    ) -> None:
        key = (tool_name, args_sha256)
        with self._lock:
            rec = self._lanes.get(lane_key)
            if rec is None:
                return
            if succeeded:
                rec.failing_tool_counts.pop(key, None)
            else:
                if (
                    key not in rec.failing_tool_counts
                    and len(rec.failing_tool_counts) >= _MAX_FAILING_TOOL_KEYS_PER_LANE
                ):
                    victim = min(rec.failing_tool_counts, key=rec.failing_tool_counts.__getitem__)
                    rec.failing_tool_counts.pop(victim, None)
                rec.failing_tool_counts[key] = rec.failing_tool_counts.get(key, 0) + 1

    def record_ping_pong_round(self, lane_key: str, *, count: int = 1) -> None:
        with self._lock:
            rec = self._lanes.get(lane_key)
            if rec is not None:
                rec.ping_pong_rounds += max(0, count)

    def record_cgroup_probe(
        self, lane_key: str, *, cpu_delta_ms_per_s: float | None, rss_bytes: int | None
    ) -> None:
        with self._lock:
            rec = self._lanes.get(lane_key)
            if rec is not None:
                rec.cgroup_cpu_delta_ms_per_s = cpu_delta_ms_per_s
                rec.cgroup_rss_bytes = rss_bytes

    def _record_substage_class_a_locked(
        self, rec: _LaneRuntimeRecord, *, kind: ClassAEventKind, pinned_id: str | None, now_mono: int
    ) -> bool:
        if rec.class_a_resets_this_stage >= self._max_class_a_resets or pinned_id is None:
            return False
        if kind == "pinned_test_fixed":
            allowed, counted = self._pinned_test_ids, rec.counted_pinned_test_ids
        elif kind == "pinned_check_succeeded":
            allowed, counted = self._pinned_check_ids, rec.counted_pinned_check_ids
        else:
            return False
        if pinned_id not in allowed or pinned_id in counted:
            return False
        counted.add(pinned_id)
        rec.host_verified_progress_seq += 1
        rec.class_a_resets_this_stage += 1
        rec.last_progress_monotonic_us = now_mono
        return True

    def record_class_a_progress(
        self,
        lane_key: str,
        *,
        kind: ClassAEventKind,
        pinned_id: str | None = None,
    ) -> bool:
        """Record strictly narrowed Class A progress. Returns True iff progress_seq advanced."""
        now_mono = _clock_monotonic_us(self._clock)
        now_wall = self._clock.wall_us()
        with self._lock:
            rec = self._lanes.get(lane_key)
            if rec is None:
                return False
            if kind in ("stage_advance", "human_gate_resolved"):
                rec.host_verified_progress_seq += 1
                rec.last_progress_monotonic_us = now_mono
                rec.stage_started_monotonic_us = now_mono
                rec.class_a_resets_this_stage = 0
                rec.counted_pinned_test_ids.clear()
                rec.counted_pinned_check_ids.clear()
                rec.ping_pong_rounds = 0
                rec.failing_tool_counts.clear()
            elif not self._record_substage_class_a_locked(
                rec, kind=kind, pinned_id=pinned_id, now_mono=now_mono
            ):
                return False
            updated = rec
        self._persist_lane_progress(updated, now_wall)
        return True

    def maybe_probe_workspace(
        self, lane_key: str, *, force: bool = False
    ) -> WorkspaceProbeSnapshot | None:
        """Lazy containerized WorkspaceProbe with per-lane concurrency=1 and failure fallback."""
        if self._workspace_probe is None:
            return None
        now_mono = _clock_monotonic_us(self._clock)
        with self._lock:
            rec = self._lanes.get(lane_key)
            if rec is None:
                return None
            if lane_key in self._in_flight_probes:
                return WorkspaceProbeSnapshot(ok=False, error_reason="probe_in_flight")
            if (
                not force
                and rec.last_workspace_probe_monotonic_us is not None
                and (now_mono - rec.last_workspace_probe_monotonic_us) < self._probe_min_interval_us
            ):
                return WorkspaceProbeSnapshot(
                    ok=True,
                    head_sha=rec.workspace_head_sha,
                    tree_oid=rec.workspace_tree_oid,
                    diff_files_changed=rec.workspace_diff_files_changed,
                )
            self._in_flight_probes.add(lane_key)
            sandbox_addr = rec.sandbox_addr
        try:
            res = self._workspace_probe.probe_workspace(lane_key, sandbox_addr)
        except Exception as exc:
            res = WorkspaceProbeSnapshot(ok=False, error_reason=str(exc))
        finally:
            with self._lock:
                self._in_flight_probes.discard(lane_key)
                rec2 = self._lanes.get(lane_key)
                if rec2 is not None and res.ok:
                    rec2.workspace_head_sha = res.head_sha
                    rec2.workspace_tree_oid = res.tree_oid
                    rec2.workspace_diff_files_changed = res.diff_files_changed
                    rec2.last_workspace_probe_monotonic_us = _clock_monotonic_us(self._clock)
        return res

    def capture_snapshot(
        self,
        lane_key: str,
        *,
        human_input_lease_active: bool,
    ) -> TrustedLaneMetrics:
        now_wall = self._clock.wall_us()
        now_boot = self._clock.boottime_us()
        now_mono = _clock_monotonic_us(self._clock)
        boot_id = self._clock.boot_id()
        with self._lock:
            rec = self._lanes[lane_key]
            _prune_error_window(rec.broker_429_timestamps, now_mono)
            _prune_error_window(rec.broker_5xx_timestamps, now_mono)
            stall_s = max(0, (now_mono - rec.last_progress_monotonic_us) // 1_000_000)
            stage_s = max(0, (now_mono - rec.stage_started_monotonic_us) // 1_000_000)
            frame_age = (
                None
                if rec.last_transport_frame_monotonic_us is None
                else max(0, (now_mono - rec.last_transport_frame_monotonic_us) // 1_000_000)
            )
            max_repeat = max(rec.failing_tool_counts.values(), default=0)
            return TrustedLaneMetrics(
                lane_key=rec.lane_key,
                sandbox_addr=rec.sandbox_addr,
                incarnation_id=rec.incarnation_id,
                provider_route=rec.provider_route,
                remote_worker=rec.remote_worker,
                captured_wall_us=now_wall,
                captured_boottime_us=now_boot,
                captured_monotonic_us=now_mono,
                boot_id=boot_id,
                stall_seconds=stall_s,
                stage_elapsed_monotonic_s=stage_s,
                last_transport_frame_age_s=frame_age,
                consecutive_broker_errors=rec.consecutive_broker_errors,
                last_broker_error_class=rec.last_broker_error_class,
                broker_status_429_5m=len(rec.broker_429_timestamps),
                broker_status_5xx_5m=len(rec.broker_5xx_timestamps),
                ttft_p95_ms=rec.ttft_p95_ms,
                sse_bytes_per_s=rec.sse_bytes_per_s,
                quota_5h_pct=rec.quota_5h_pct,
                quota_7d_pct=rec.quota_7d_pct,
                max_repeated_failing_tool_count=max_repeat,
                ping_pong_rounds=rec.ping_pong_rounds,
                cgroup_cpu_delta_ms_per_s=rec.cgroup_cpu_delta_ms_per_s,
                cgroup_rss_bytes=rec.cgroup_rss_bytes,
                host_verified_progress_seq=rec.host_verified_progress_seq,
                class_a_resets_this_stage=rec.class_a_resets_this_stage,
                workspace_tree_oid=rec.workspace_tree_oid,
                workspace_head_sha=rec.workspace_head_sha,
                workspace_diff_files_changed=rec.workspace_diff_files_changed,
                human_input_lease_active=human_input_lease_active,
            )

    def active_lane_keys(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._lanes.keys()))

    def lane_group_count(self, *, provider_route: str, remote_worker: str) -> int:
        with self._lock:
            return sum(
                1
                for rec in self._lanes.values()
                if rec.provider_route == provider_route and rec.remote_worker == remote_worker
            )

    def increment_rollup(self, lane_key: str, counter_name: str, delta: float = 1.0) -> None:
        now_wall = self._clock.wall_us()
        with self._lock:
            rec = self._lanes.get(lane_key)
            for res_s in _ROLLUP_RESOLUTIONS:
                bucket_us = (now_wall // (res_s * 1_000_000)) * (res_s * 1_000_000)
                key = (lane_key, res_s, bucket_us)
                counters = self._pending_rollups.setdefault(key, {})
                counters[counter_name] = counters.get(counter_name, 0.0) + delta
                if rec is not None:
                    tkey = (lane_key, rec.sandbox_addr, rec.incarnation_id, res_s, bucket_us)
                    tcounters = self._pending_target_rollups.setdefault(tkey, {})
                    tcounters[counter_name] = tcounters.get(counter_name, 0.0) + delta

    @staticmethod
    def _merge_counters_json(existing_json: str | None, deltas: Mapping[str, float]) -> str:
        merged: dict[str, float] = dict(json.loads(existing_json)) if existing_json is not None else {}
        for k, v in deltas.items():
            merged[k] = float(merged.get(k, 0.0)) + float(v)
        return canonical_json_str(merged)

    def _flush_target_rollups_in_tx(
        self,
        conn: sqlite3.Connection,
        target_batch: Mapping[tuple[str, str, str, int, int], dict[str, float]],
        now_wall: int,
    ) -> None:
        for (lane_key, sandbox_addr, incarnation_id, res_s, bucket_us), deltas in target_batch.items():
            row = conn.execute(
                """
                SELECT counters_json FROM metrics_rollups_by_target
                 WHERE run_id = ? AND lane_key = ? AND sandbox_addr = ?
                   AND incarnation_id = ? AND resolution_s = ? AND bucket_start_us = ?
                """,
                (self._run_id, lane_key, sandbox_addr, incarnation_id, res_s, bucket_us),
            ).fetchone()
            merged_json = self._merge_counters_json(
                str(row["counters_json"]) if row is not None else None, deltas
            )
            conn.execute(
                """
                INSERT INTO metrics_rollups_by_target (
                    run_id, lane_key, sandbox_addr, incarnation_id,
                    resolution_s, bucket_start_us, counters_json, updated_at_us
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(
                    run_id, lane_key, sandbox_addr, incarnation_id, resolution_s, bucket_start_us
                ) DO UPDATE SET
                    counters_json = excluded.counters_json,
                    updated_at_us = excluded.updated_at_us
                """,
                (
                    self._run_id,
                    lane_key,
                    sandbox_addr,
                    incarnation_id,
                    res_s,
                    bucket_us,
                    merged_json,
                    now_wall,
                ),
            )

    def flush_rollups(self) -> int:
        """Flush buffered rollup deltas to metrics_rollups and metrics_rollups_by_target and prune."""
        now_wall = self._clock.wall_us()
        with self._lock:
            if not self._pending_rollups:
                return 0
            batch = dict(self._pending_rollups)
            self._pending_rollups.clear()
            target_batch = dict(self._pending_target_rollups)
            self._pending_target_rollups.clear()
        written = 0
        with self._store.write_tx() as conn:
            for (lane_key, res_s, bucket_us), deltas in batch.items():
                row = conn.execute(
                    """
                    SELECT counters_json FROM metrics_rollups
                     WHERE run_id = ? AND lane_key = ? AND resolution_s = ? AND bucket_start_us = ?
                    """,
                    (self._run_id, lane_key, res_s, bucket_us),
                ).fetchone()
                merged_json = self._merge_counters_json(
                    str(row["counters_json"]) if row is not None else None, deltas
                )
                conn.execute(
                    """
                    INSERT INTO metrics_rollups (
                        run_id, lane_key, resolution_s, bucket_start_us, counters_json, updated_at_us
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(run_id, lane_key, resolution_s, bucket_start_us) DO UPDATE SET
                        counters_json = excluded.counters_json,
                        updated_at_us = excluded.updated_at_us
                    """,
                    (
                        self._run_id,
                        lane_key,
                        res_s,
                        bucket_us,
                        merged_json,
                        now_wall,
                    ),
                )
                written += 1
            self._flush_target_rollups_in_tx(conn, target_batch, now_wall)
            cutoff_1m = now_wall - _RETENTION_1M_US
            cutoff_long = now_wall - _RETENTION_LONG_US
            conn.execute(
                "DELETE FROM metrics_rollups WHERE run_id = ? AND resolution_s = 60 AND bucket_start_us < ?",
                (self._run_id, cutoff_1m),
            )
            conn.execute(
                "DELETE FROM metrics_rollups WHERE run_id = ? AND resolution_s IN (300, 3600) AND bucket_start_us < ?",
                (self._run_id, cutoff_long),
            )
            conn.execute(
                "DELETE FROM metrics_rollups_by_target WHERE run_id = ? AND resolution_s = 60 AND bucket_start_us < ?",
                (self._run_id, cutoff_1m),
            )
            conn.execute(
                "DELETE FROM metrics_rollups_by_target WHERE run_id = ? AND resolution_s IN (300, 3600) AND bucket_start_us < ?",
                (self._run_id, cutoff_long),
            )
        return written
