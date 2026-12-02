"""Per-lane coalesced throttler, bidirectional anti-starvation audit scheduler, sleep/wake & correlated-fault coalescer."""

from collections import deque
from dataclasses import dataclass
import math
import secrets
from typing import Literal

from oc_workflow.metrics import BrokerErrorClass
from oc_workflow.store import WorkflowStore
from oc_workflow.supervision_schema import CompiledSupervisionPlan

AuditStratum = Literal[
    "triggered_leading",
    "triggered_trailing",
    "uniform_scheduled",
    "near_threshold",
]
RunOrigin = Literal[
    "triggered_leading",
    "triggered_trailing",
    "scheduled_uniform",
    "scheduled_near_threshold",
]

_HOUR_US = 3600 * 1_000_000
_SLEEP_GAP_THRESHOLD_US = 15 * 1_000_000
_CORRELATED_FAULT_WINDOW_US = 60 * 1_000_000
_CORRELATED_RECOVERY_SILENCE_US = 300 * 1_000_000


@dataclass(frozen=True, slots=True)
class AuditInclusionMetrics:
    effective_interval_s: int
    nominal_inclusion_rate: float
    realized_inclusion_rate: float
    widened_slot_completion_rate: float


@dataclass
class _LaneThrottleRec:
    state: Literal["idle", "throttled"] = "idle"
    window_end_boottime_us: int = 0
    trailing_queued: bool = False
    suppressed_count: int = 0


def compute_fn_hat(fn_count: int, realized_inclusion_rate: float) -> float | None:
    """Inclusion-adjusted FN estimate; returns None when realized_inclusion_rate == 0.0."""
    if realized_inclusion_rate <= 0.0:
        return None
    return fn_count / realized_inclusion_rate


class CorrelatedFaultCoalescer:
    """Keyed strictly by (provider_route, remote_worker, error_class); suppresses only matching upstream faults."""

    def __init__(self) -> None:
        self._fault_events: dict[tuple[str, str, BrokerErrorClass], dict[str, int]] = {}
        self._active_groups: dict[tuple[str, str, BrokerErrorClass], int] = {}
        self._ok_streak: dict[tuple[str, str], list[str]] = {}

    def record_fault(
        self,
        *,
        lane_key: str,
        provider_route: str,
        remote_worker: str,
        error_class: BrokerErrorClass,
        n_active_in_group: int,
        now_monotonic_us: int,
    ) -> bool:
        """Record a matching broker fault; returns True when correlated fleet coalescing is active."""
        key = (provider_route, remote_worker, error_class)
        self._ok_streak.pop((provider_route, remote_worker), None)
        bucket = self._fault_events.setdefault(key, {})
        bucket[lane_key] = now_monotonic_us
        cutoff = now_monotonic_us - _CORRELATED_FAULT_WINDOW_US
        stale = [k for k, ts in bucket.items() if ts < cutoff]
        for k in stale:
            del bucket[k]
        threshold = max(2, math.ceil(0.5 * max(1, n_active_in_group)))
        if len(bucket) >= threshold:
            self._active_groups[key] = now_monotonic_us
        return self.is_group_coalesced(
            provider_route=provider_route,
            remote_worker=remote_worker,
            error_class=error_class,
            now_monotonic_us=now_monotonic_us,
        )

    def record_broker_ok(
        self,
        *,
        lane_key: str,
        provider_route: str,
        remote_worker: str,
    ) -> None:
        """Clear matching coalesced fault groups after >=2 consecutive 200 OK or 2 distinct lanes OK."""
        pair = (provider_route, remote_worker)
        streak = self._ok_streak.setdefault(pair, [])
        streak.append(lane_key)
        if len(streak) >= 2:
            to_clear = [k for k in self._active_groups if k[0] == provider_route and k[1] == remote_worker]
            for k in to_clear:
                self._active_groups.pop(k, None)
                self._fault_events.pop(k, None)
            self._ok_streak.pop(pair, None)

    def is_group_coalesced(
        self,
        *,
        provider_route: str,
        remote_worker: str,
        error_class: BrokerErrorClass,
        now_monotonic_us: int,
    ) -> bool:
        key = (provider_route, remote_worker, error_class)
        last_fault = self._active_groups.get(key)
        if last_fault is None:
            return False
        if (now_monotonic_us - last_fault) >= _CORRELATED_RECOVERY_SILENCE_US:
            self._active_groups.pop(key, None)
            self._fault_events.pop(key, None)
            return False
        return True

    def affected_lanes(
        self, *, provider_route: str, remote_worker: str, error_class: BrokerErrorClass
    ) -> tuple[str, ...]:
        return tuple(sorted(self._fault_events.get((provider_route, remote_worker, error_class), ())))


class CoalescedThrottler:
    """Leading+single-trailing per-lane throttler + non-starvable bidirectional audit scheduler."""

    def __init__(
        self,
        *,
        plan: CompiledSupervisionPlan,
        store: WorkflowStore,
        run_id: str,
        boot_id: str,
        now_wall_us: int | None = None,
        now_boottime_us: int | None = None,
    ) -> None:
        self._plan = plan
        self._store = store
        self._run_id = run_id
        self._boot_id = boot_id
        limits = plan.spec.limits
        bc = plan.spec.blind_check
        self._throttle_period_us = limits.throttle_period_s * 1_000_000
        self._wake_grace_us = limits.wake_grace_after_host_sleep_s * 1_000_000
        self._fleet_max_concurrent = limits.fleet_max_concurrent_checks
        self._fleet_audit_budget = limits.fleet_audit_checks_per_hour
        self._fleet_triggered_budget = limits.fleet_max_checks_per_hour - limits.fleet_audit_checks_per_hour
        self._scheduled_interval_s = bc.scheduled_audit_interval_s
        self._near_threshold_enabled = bc.near_threshold_enabled
        self._near_threshold_cap = (
            math.floor(bc.near_threshold_max_share * self._fleet_audit_budget)
            if bc.near_threshold_enabled
            else 0
        )
        self._uniform_floor = max(1, self._fleet_audit_budget - self._near_threshold_cap)
        self._near_threshold_cooldown_us = bc.near_threshold_lane_cooldown_s * 1_000_000

        self._lanes: dict[str, _LaneThrottleRec] = {}
        self._in_flight_checks = 0
        self._triggered_timestamps: deque[int] = deque()
        self._uniform_audit_timestamps: deque[int] = deque()
        self._near_threshold_timestamps: deque[int] = deque()
        self._widened_due_timestamps: deque[int] = deque()
        self._lane_first_seen_boot_us: dict[str, int] = {}
        self._lane_next_uniform_audit_us: dict[str, int] = {}
        self._lane_last_near_threshold_us: dict[str, int] = {}
        self._near_threshold_rr_cursor = 0
        self._prev_boot_us: int | None = None
        self._prev_mono_us: int | None = None
        self._wake_grace_until_boot_us = 0
        self.audit_cap_dropped_count = 0
        self._restore_state(now_wall_us=now_wall_us, now_boottime_us=now_boottime_us)

    def _restore_hourly_windows(
        self, conn: object, *, now_wall_us: int, now_boottime_us: int
    ) -> None:
        cal_rows = conn.execute(  # type: ignore[attr-defined]
            """
            SELECT lane_key, audit_stratum, created_at_us
              FROM supervision_calibration_log
             WHERE run_id = ? AND created_at_us > ?
             ORDER BY created_at_us ASC
            """,
            (self._run_id, now_wall_us - _HOUR_US),
        ).fetchall()
        for row in cal_rows:
            age_us = max(0, now_wall_us - int(row["created_at_us"]))
            ts_boot = max(0, now_boottime_us - age_us)
            stratum = str(row["audit_stratum"])
            if stratum in ("triggered_leading", "triggered_trailing"):
                self._triggered_timestamps.append(ts_boot)
            elif stratum == "uniform_scheduled":
                self._uniform_audit_timestamps.append(ts_boot)
                self._widened_due_timestamps.append(ts_boot)
            else:
                # audit_stratum has a CHECK that allows exactly these four values.
                self._near_threshold_timestamps.append(ts_boot)
                self._lane_last_near_threshold_us[str(row["lane_key"])] = ts_boot

    def _restore_state(
        self, *, now_wall_us: int | None = None, now_boottime_us: int | None = None
    ) -> None:
        with self._store.read_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM supervision_throttler_state WHERE run_id = ? AND boot_id = ?",
                (self._run_id, self._boot_id),
            ).fetchall()
            if now_wall_us is not None and now_boottime_us is not None:
                self._restore_hourly_windows(
                    conn, now_wall_us=now_wall_us, now_boottime_us=now_boottime_us
                )
        for row in rows:
            self._lanes[str(row["lane_key"])] = _LaneThrottleRec(
                state="throttled" if str(row["state"]) == "throttled" else "idle",
                window_end_boottime_us=int(row["window_end_boottime_us"]),
                trailing_queued=bool(int(row["trailing_queued"])),
                suppressed_count=int(row["suppressed_count"]),
            )

    def _persist_lane(self, lane_key: str, rec: _LaneThrottleRec, now_wall_us: int) -> None:
        with self._store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO supervision_throttler_state (
                    run_id, lane_key, state, window_end_boottime_us, boot_id,
                    trailing_queued, suppressed_count, updated_at_us
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, lane_key) DO UPDATE SET
                    state = excluded.state,
                    window_end_boottime_us = excluded.window_end_boottime_us,
                    boot_id = excluded.boot_id,
                    trailing_queued = excluded.trailing_queued,
                    suppressed_count = excluded.suppressed_count,
                    updated_at_us = excluded.updated_at_us
                """,
                (
                    self._run_id,
                    lane_key,
                    rec.state,
                    rec.window_end_boottime_us,
                    self._boot_id,
                    1 if rec.trailing_queued else 0,
                    rec.suppressed_count,
                    now_wall_us,
                ),
            )

    def _prune_hour(self, q: deque[int], now_boot_us: int) -> None:
        cutoff = now_boot_us - _HOUR_US
        while q and q[0] <= cutoff:
            q.popleft()

    def observe_clock(self, *, now_boottime_us: int, now_monotonic_us: int) -> bool:
        """Detect host sleep/wake gap; returns True while inside wake_grace_after_host_sleep_s."""
        if self._prev_boot_us is not None and self._prev_mono_us is not None:
            sleep_gap_us = (now_boottime_us - self._prev_boot_us) - (
                now_monotonic_us - self._prev_mono_us
            )
            if sleep_gap_us >= _SLEEP_GAP_THRESHOLD_US:
                self._wake_grace_until_boot_us = max(
                    self._wake_grace_until_boot_us, now_boottime_us + self._wake_grace_us
                )
        self._prev_boot_us = now_boottime_us
        self._prev_mono_us = now_monotonic_us
        return now_boottime_us < self._wake_grace_until_boot_us

    def in_wake_grace(self, now_boottime_us: int) -> bool:
        return now_boottime_us < self._wake_grace_until_boot_us

    def acquire_check_slot(self) -> bool:
        if self._in_flight_checks >= self._fleet_max_concurrent:
            return False
        self._in_flight_checks += 1
        return True

    def release_check_slot(self) -> None:
        if self._in_flight_checks > 0:
            self._in_flight_checks -= 1

    def submit_system1_alert(
        self,
        lane_key: str,
        *,
        now_boottime_us: int,
        now_wall_us: int,
    ) -> Literal["dispatch_leading", "coalesced", "cap_dropped"]:
        rec = self._lanes.setdefault(lane_key, _LaneThrottleRec())
        if rec.state == "throttled" and now_boottime_us < rec.window_end_boottime_us:
            rec.trailing_queued = True
            rec.suppressed_count += 1
            self._persist_lane(lane_key, rec, now_wall_us)
            return "coalesced"
        self._prune_hour(self._triggered_timestamps, now_boottime_us)
        if len(self._triggered_timestamps) >= self._fleet_triggered_budget:
            return "cap_dropped"
        if self._in_flight_checks >= self._fleet_max_concurrent:
            return "cap_dropped"
        self._triggered_timestamps.append(now_boottime_us)
        rec.state = "throttled"
        rec.window_end_boottime_us = now_boottime_us + self._throttle_period_us
        rec.trailing_queued = False
        rec.suppressed_count = 0
        self._persist_lane(lane_key, rec, now_wall_us)
        return "dispatch_leading"

    def poll_trailing_due(
        self,
        lane_key: str,
        *,
        now_boottime_us: int,
        now_wall_us: int,
    ) -> Literal["dispatch_trailing", "idle", "still_throttled", "cap_dropped"]:
        rec = self._lanes.get(lane_key)
        if rec is None or rec.state != "throttled":
            return "idle"
        if now_boottime_us < rec.window_end_boottime_us:
            return "still_throttled"
        if not rec.trailing_queued:
            rec.state = "idle"
            rec.window_end_boottime_us = 0
            rec.suppressed_count = 0
            self._persist_lane(lane_key, rec, now_wall_us)
            return "idle"
        self._prune_hour(self._triggered_timestamps, now_boottime_us)
        if (
            len(self._triggered_timestamps) >= self._fleet_triggered_budget
            or self._in_flight_checks >= self._fleet_max_concurrent
        ):
            return "cap_dropped"
        self._triggered_timestamps.append(now_boottime_us)
        rec.state = "throttled"
        rec.window_end_boottime_us = now_boottime_us + self._throttle_period_us
        rec.trailing_queued = False
        rec.suppressed_count = 0
        self._persist_lane(lane_key, rec, now_wall_us)
        return "dispatch_trailing"

    def lane_state(self, lane_key: str) -> Literal["idle", "throttled"]:
        rec = self._lanes.get(lane_key)
        return rec.state if rec is not None else "idle"

    def lane_trailing_queued(self, lane_key: str) -> bool:
        rec = self._lanes.get(lane_key)
        return rec.trailing_queued if rec is not None else False

    def effective_uniform_interval_s(self, n_active: int) -> int:
        n = max(1, n_active)
        min_for_floor = math.ceil((n * 3600) / self._uniform_floor)
        return max(self._scheduled_interval_s, min_for_floor)

    def ensure_lane_audit_schedule(
        self, lane_key: str, *, n_active: int, now_boottime_us: int, deterministic_phase_us: int | None = None
    ) -> None:
        if lane_key not in self._lane_first_seen_boot_us:
            self._lane_first_seen_boot_us[lane_key] = now_boottime_us
        if lane_key not in self._lane_next_uniform_audit_us:
            eff_us = self.effective_uniform_interval_s(n_active) * 1_000_000
            phase = (
                deterministic_phase_us
                if deterministic_phase_us is not None
                else secrets.randbelow(max(1, eff_us))
            )
            self._lane_next_uniform_audit_us[lane_key] = now_boottime_us + phase

    def due_uniform_audit_lanes(self, active_lanes: tuple[str, ...], *, now_boottime_us: int) -> list[str]:
        n = max(1, len(active_lanes))
        due: list[str] = []
        for lane in active_lanes:
            self.ensure_lane_audit_schedule(lane, n_active=n, now_boottime_us=now_boottime_us)
            if now_boottime_us >= self._lane_next_uniform_audit_us[lane]:
                due.append(lane)
        return due

    def claim_uniform_audit(
        self,
        lane_key: str,
        *,
        active_lanes: tuple[str, ...],
        now_boottime_us: int,
    ) -> AuditInclusionMetrics | None:
        """Attempt to claim a uniform_scheduled audit slot without altering lane THROTTLED state."""
        n = max(1, len(active_lanes))
        eff_s = self.effective_uniform_interval_s(n)
        eff_us = eff_s * 1_000_000
        self.ensure_lane_audit_schedule(lane_key, n_active=n, now_boottime_us=now_boottime_us)
        if now_boottime_us < self._lane_next_uniform_audit_us[lane_key]:
            return None
        self._prune_hour(self._uniform_audit_timestamps, now_boottime_us)
        self._prune_hour(self._near_threshold_timestamps, now_boottime_us)
        self._prune_hour(self._widened_due_timestamps, now_boottime_us)
        self._widened_due_timestamps.append(now_boottime_us)
        self._lane_next_uniform_audit_us[lane_key] = now_boottime_us + eff_us
        total_audit_used = len(self._uniform_audit_timestamps) + len(self._near_threshold_timestamps)
        if (
            total_audit_used >= self._fleet_audit_budget
            or self._in_flight_checks >= self._fleet_max_concurrent
        ):
            self.audit_cap_dropped_count += 1
            return None
        self._uniform_audit_timestamps.append(now_boottime_us)
        return self.inclusion_metrics(active_lanes=active_lanes, now_boottime_us=now_boottime_us)

    def claim_near_threshold_audit(
        self,
        eligible_lanes: tuple[str, ...],
        *,
        active_lanes: tuple[str, ...],
        now_boottime_us: int,
    ) -> tuple[str, AuditInclusionMetrics] | None:
        """Round-robin opportunistic near_threshold audit when zero uniform_scheduled lanes are due."""
        if not self._near_threshold_enabled or self._near_threshold_cap <= 0 or not eligible_lanes:
            return None
        if self.due_uniform_audit_lanes(active_lanes, now_boottime_us=now_boottime_us):
            return None
        self._prune_hour(self._uniform_audit_timestamps, now_boottime_us)
        self._prune_hour(self._near_threshold_timestamps, now_boottime_us)
        if len(self._near_threshold_timestamps) >= self._near_threshold_cap:
            return None
        if (
            len(self._uniform_audit_timestamps) + len(self._near_threshold_timestamps)
            >= self._fleet_audit_budget
            or self._in_flight_checks >= self._fleet_max_concurrent
        ):
            return None
        count = len(eligible_lanes)
        for offset in range(count):
            idx = (self._near_threshold_rr_cursor + offset) % count
            lane = eligible_lanes[idx]
            last_us = self._lane_last_near_threshold_us.get(lane)
            if last_us is not None and (now_boottime_us - last_us) < self._near_threshold_cooldown_us:
                continue
            self._near_threshold_rr_cursor = (idx + 1) % count
            self._lane_last_near_threshold_us[lane] = now_boottime_us
            self._near_threshold_timestamps.append(now_boottime_us)
            return lane, self.inclusion_metrics(active_lanes=active_lanes, now_boottime_us=now_boottime_us)
        return None

    def inclusion_metrics(
        self, *, active_lanes: tuple[str, ...], now_boottime_us: int
    ) -> AuditInclusionMetrics:
        n = max(1, len(active_lanes))
        eff_s = self.effective_uniform_interval_s(n)
        nominal_rate = min(1.0, self._scheduled_interval_s / eff_s)
        self._prune_hour(self._uniform_audit_timestamps, now_boottime_us)
        self._prune_hour(self._widened_due_timestamps, now_boottime_us)
        nominal_eligible = 0.0
        for lane in active_lanes:
            first_seen = self._lane_first_seen_boot_us.get(lane, now_boottime_us)
            active_s = min(3600.0, max(float(self._scheduled_interval_s), (now_boottime_us - first_seen) / 1_000_000.0))
            nominal_eligible += active_s / float(self._scheduled_interval_s)
        executed = len(self._uniform_audit_timestamps)
        realized = min(1.0, executed / max(1.0, nominal_eligible))
        widened_due = max(1, len(self._widened_due_timestamps))
        widened_completion = min(1.0, executed / float(widened_due))
        return AuditInclusionMetrics(
            effective_interval_s=eff_s,
            nominal_inclusion_rate=nominal_rate,
            realized_inclusion_rate=realized,
            widened_slot_completion_rate=widened_completion,
        )
