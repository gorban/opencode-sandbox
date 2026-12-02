"""Wave 2A throttler, bidirectional audit fairness, sleep/wake, and keyed correlated-fault tests."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from oc_workflow import (
    CoalescedThrottler,
    CorrelatedFaultCoalescer,
    FakeClock,
    HostMetricsAggregator,
    InMemoryWorkflowLeasePort,
    Principal,
    Role,
    SupervisionFakeClock,
    SystemClock,
    admit_supervision_run,
    compile_builtin_firstmate_supervisor,
    compute_fn_hat,
    open_workflow_store,
)
from oc_workflow import metrics as metrics_mod
from oc_workflow.metrics import WorkspaceProbeSnapshot

_HOUR_US = 3600 * 1_000_000


class TestSupervisionThrottlerAndFairness(unittest.TestCase):
    def _setup_store_and_plan(self, td: str) -> tuple[object, ...]:
        clock = SupervisionFakeClock()
        state_dir = Path(td) / "state"
        state_dir.mkdir(mode=0o700)
        store = open_workflow_store(state_dir, now_us=clock.wall_us())
        plan = compile_builtin_firstmate_supervisor()
        lease_port = InMemoryWorkflowLeasePort(daemon_incarnation="a" * 64)
        adm = admit_supervision_run(
            store=store,
            lease_port=lease_port,
            clock=clock,
            plan=plan,
            run_id="run_thr_1",
            instance_name="default",
            owner_principal="op1",
            owner_role="operator",
            requested_ttl_us=86_400_000_000,
        )
        return store, clock, plan, adm.run_id

    def test_leading_trailing_coalescing_persistence_and_reboot_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store, clock, plan, run_id = self._setup_store_and_plan(td)
            try:
                th = CoalescedThrottler(
                    plan=plan, store=store, run_id=run_id, boot_id=clock.boot_id()
                )
                # Leading edge dispatches immediately and transitions to throttled.
                self.assertEqual(
                    th.submit_system1_alert(
                        "lane_1", now_boottime_us=clock.boottime_us(), now_wall_us=clock.wall_us()
                    ),
                    "dispatch_leading",
                )
                self.assertEqual(th.lane_state("lane_1"), "throttled")
                self.assertFalse(th.lane_trailing_queued("lane_1"))

                # Multiple alerts inside throttle window coalesce into a single trailing_queued flag.
                clock.advance_us(10 * 1_000_000)
                self.assertEqual(
                    th.submit_system1_alert(
                        "lane_1", now_boottime_us=clock.boottime_us(), now_wall_us=clock.wall_us()
                    ),
                    "coalesced",
                )
                self.assertEqual(
                    th.submit_system1_alert(
                        "lane_1", now_boottime_us=clock.boottime_us(), now_wall_us=clock.wall_us()
                    ),
                    "coalesced",
                )
                self.assertTrue(th.lane_trailing_queued("lane_1"))

                # Same-boot restart restores throttled + trailing_queued state from SQLite.
                th2 = CoalescedThrottler(
                    plan=plan, store=store, run_id=run_id, boot_id=clock.boot_id()
                )
                self.assertEqual(th2.lane_state("lane_1"), "throttled")
                self.assertTrue(th2.lane_trailing_queued("lane_1"))
                self.assertEqual(
                    th2.poll_trailing_due(
                        "lane_1", now_boottime_us=clock.boottime_us(), now_wall_us=clock.wall_us()
                    ),
                    "still_throttled",
                )

                # Advance past throttle_period_s (300s): single trailing edge fires.
                clock.advance_us(300 * 1_000_000)
                self.assertEqual(
                    th2.poll_trailing_due(
                        "lane_1", now_boottime_us=clock.boottime_us(), now_wall_us=clock.wall_us()
                    ),
                    "dispatch_trailing",
                )
                self.assertFalse(th2.lane_trailing_queued("lane_1"))

                # Another 300s with no alerts -> returns cleanly to idle.
                clock.advance_us(300 * 1_000_000)
                self.assertEqual(
                    th2.poll_trailing_due(
                        "lane_1", now_boottime_us=clock.boottime_us(), now_wall_us=clock.wall_us()
                    ),
                    "idle",
                )
                self.assertEqual(th2.lane_state("lane_1"), "idle")

                # Host reboot (new boot_id) discards prior-boot throttler windows.
                th2.submit_system1_alert(
                    "lane_1", now_boottime_us=clock.boottime_us(), now_wall_us=clock.wall_us()
                )
                clock.simulate_reboot(new_boot_id="boot-next-2", reset_boottime_us=5_000_000)
                th_reboot = CoalescedThrottler(
                    plan=plan, store=store, run_id=run_id, boot_id=clock.boot_id()
                )
                self.assertEqual(th_reboot.lane_state("lane_1"), "idle")
            finally:
                store.close()

    def test_bidirectional_anti_starvation_throttled_eligibility_and_fn_hat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store, clock, plan, run_id = self._setup_store_and_plan(td)
            try:
                th = CoalescedThrottler(
                    plan=plan, store=store, run_id=run_id, boot_id=clock.boot_id()
                )
                # Default builtin: fleet_max=24, audit=6, triggered=18, near_threshold_cap=floor(0.25*6)=1, uniform_floor=5.
                # Exhaust all 18 triggered checks across 18 lanes.
                for idx in range(18):
                    res = th.submit_system1_alert(
                        f"lane_{idx}",
                        now_boottime_us=clock.boottime_us(),
                        now_wall_us=clock.wall_us(),
                    )
                    self.assertEqual(res, "dispatch_leading")
                # 19th triggered check is cap_dropped.
                self.assertEqual(
                    th.submit_system1_alert(
                        "lane_extra",
                        now_boottime_us=clock.boottime_us(),
                        now_wall_us=clock.wall_us(),
                    ),
                    "cap_dropped",
                )

                # THROTTLED lane_0 STILL receives its uniform_scheduled audit from the disjoint audit budget
                # without resetting its throttle window!
                active = ("lane_0", "lane_1")
                th.ensure_lane_audit_schedule(
                    "lane_0", n_active=2, now_boottime_us=clock.boottime_us(), deterministic_phase_us=0
                )
                th.ensure_lane_audit_schedule(
                    "lane_1", n_active=2, now_boottime_us=clock.boottime_us(), deterministic_phase_us=60_000_000
                )
                metrics_inc = th.claim_uniform_audit(
                    "lane_0", active_lanes=active, now_boottime_us=clock.boottime_us()
                )
                self.assertIsNotNone(metrics_inc)
                self.assertEqual(th.lane_state("lane_0"), "throttled")

                # Dynamic interval widens cleanly when N_active grows large (e.g. 50 lanes, floor=5 -> 36000s).
                self.assertEqual(th.effective_uniform_interval_s(50), 36_000)

                # Near-threshold yields whenever any uniform_scheduled lane is due; otherwise obeys cap (<=1/h) & cooldown.
                clock.advance_us(60 * 1_000_000)
                # lane_1 is now due for uniform_scheduled -> near_threshold must return None!
                self.assertIsNone(
                    th.claim_near_threshold_audit(
                        ("lane_0", "lane_1"), active_lanes=active, now_boottime_us=clock.boottime_us()
                    )
                )
                # Claim lane_1 uniform audit so zero uniform lanes are due.
                self.assertIsNotNone(
                    th.claim_uniform_audit(
                        "lane_1", active_lanes=active, now_boottime_us=clock.boottime_us()
                    )
                )
                # Now near_threshold claims 1 slot (sub-cap = floor(0.25 * 6) = 1).
                nt1 = th.claim_near_threshold_audit(
                    ("lane_0", "lane_1"), active_lanes=active, now_boottime_us=clock.boottime_us()
                )
                self.assertIsNotNone(nt1)
                # Second near_threshold in same hour is blocked by <=25% sub-cap!
                self.assertIsNone(
                    th.claim_near_threshold_audit(
                        ("lane_0", "lane_1"), active_lanes=active, now_boottime_us=clock.boottime_us()
                    )
                )

                # compute_fn_hat returns None on 0.0 realized inclusion rate (no ZeroDivisionError).
                self.assertIsNone(compute_fn_hat(3, 0.0))
                self.assertAlmostEqual(compute_fn_hat(2, 0.5) or 0.0, 4.0)
            finally:
                store.close()

    def test_host_sleep_excluded_from_monotonic_stall_and_triggers_wake_grace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store, clock, plan, run_id = self._setup_store_and_plan(td)
            try:
                th = CoalescedThrottler(
                    plan=plan, store=store, run_id=run_id, boot_id=clock.boot_id()
                )
                agg = HostMetricsAggregator(store=store, clock=clock, run_id=run_id)
                agg.register_lane(lane_key="lane_s", sandbox_addr="sb://s", incarnation_id="inc_s")

                # Baseline observation.
                self.assertFalse(
                    th.observe_clock(
                        now_boottime_us=clock.boottime_us(), now_monotonic_us=clock.monotonic_us()
                    )
                )
                clock.advance_us(60 * 1_000_000)
                # Simulate 2 hours of host sleep (wall + boottime advance, CLOCK_MONOTONIC pauses!).
                clock.simulate_host_sleep_us(7200 * 1_000_000)
                self.assertTrue(
                    th.observe_clock(
                        now_boottime_us=clock.boottime_us(), now_monotonic_us=clock.monotonic_us()
                    )
                )
                snap = agg.capture_snapshot("lane_s", human_input_lease_active=False)
                # stall_seconds remained 60s, NOT 7260s!
                self.assertEqual(snap.stall_seconds, 60)

                # Advance past wake_grace_after_host_sleep_s (120s).
                clock.advance_us(121 * 1_000_000)
                self.assertFalse(
                    th.observe_clock(
                        now_boottime_us=clock.boottime_us(), now_monotonic_us=clock.monotonic_us()
                    )
                )
            finally:
                store.close()

    def test_correlated_fault_coalescer_keying_and_recovery(self) -> None:
        coal = CorrelatedFaultCoalescer()
        t0 = 1_000_000_000
        # 4 lanes on (openai:gpt, worker-1); 1 lane fault does not trip coalescing (threshold=ceil(0.5*4)=2).
        self.assertFalse(
            coal.record_fault(
                lane_key="l1",
                provider_route="openai:gpt",
                remote_worker="worker-1",
                error_class="rate_limit_429",
                n_active_in_group=4,
                now_monotonic_us=t0,
            )
        )
        # 2nd lane on same tuple trips coalescing.
        self.assertTrue(
            coal.record_fault(
                lane_key="l2",
                provider_route="openai:gpt",
                remote_worker="worker-1",
                error_class="rate_limit_429",
                n_active_in_group=4,
                now_monotonic_us=t0 + 5_000_000,
            )
        )
        # Different error_class or different route/worker is NOT coalesced.
        self.assertFalse(
            coal.is_group_coalesced(
                provider_route="openai:gpt",
                remote_worker="worker-1",
                error_class="upstream_5xx",
                now_monotonic_us=t0 + 10_000_000,
            )
        )
        self.assertFalse(
            coal.is_group_coalesced(
                provider_route="anthropic:claude",
                remote_worker="worker-1",
                error_class="rate_limit_429",
                now_monotonic_us=t0 + 10_000_000,
            )
        )
        # 1 OK does not clear; 2nd OK clears immediately.
        coal.record_broker_ok(lane_key="l1", provider_route="openai:gpt", remote_worker="worker-1")
        self.assertTrue(
            coal.is_group_coalesced(
                provider_route="openai:gpt",
                remote_worker="worker-1",
                error_class="rate_limit_429",
                now_monotonic_us=t0 + 15_000_000,
            )
        )
        coal.record_broker_ok(lane_key="l2", provider_route="openai:gpt", remote_worker="worker-1")
        self.assertFalse(
            coal.is_group_coalesced(
                provider_route="openai:gpt",
                remote_worker="worker-1",
                error_class="rate_limit_429",
                now_monotonic_us=t0 + 16_000_000,
            )
        )
        # Silence recovery after 300s monotonic without new faults.
        coal.record_fault(
            lane_key="l1",
            provider_route="openai:gpt",
            remote_worker="worker-1",
            error_class="upstream_5xx",
            n_active_in_group=2,
            now_monotonic_us=t0 + 20_000_000,
        )
        self.assertTrue(
            coal.record_fault(
                lane_key="l2",
                provider_route="openai:gpt",
                remote_worker="worker-1",
                error_class="upstream_5xx",
                n_active_in_group=2,
                now_monotonic_us=t0 + 21_000_000,
            )
        )
        self.assertFalse(
            coal.is_group_coalesced(
                provider_route="openai:gpt",
                remote_worker="worker-1",
                error_class="upstream_5xx",
                now_monotonic_us=t0 + 322_000_000,
            )
        )



class _SupervisedRun:
    """A store with one admitted built-in supervision run, shared by the edge classes below."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.clock = SupervisionFakeClock()
        state_dir = Path(scratch.name) / "state"
        state_dir.mkdir(mode=0o700)
        self.store = open_workflow_store(state_dir, now_us=self.clock.wall_us())
        self.addCleanup(self.store.close)
        self.plan = compile_builtin_firstmate_supervisor()
        self.run_id = admit_supervision_run(
            store=self.store,
            lease_port=InMemoryWorkflowLeasePort(daemon_incarnation="a" * 64),
            clock=self.clock,
            plan=self.plan,
            run_id="run_edges",
            instance_name="default",
            owner_principal="op1",
            owner_role="operator",
            requested_ttl_us=86_400_000_000,
        ).run_id

    def boot(self) -> int:
        return self.clock.boottime_us()


def _calibration_row(conn, run_id: str, lane: str, stratum: str, created_at_us: int, n: int) -> None:
    origin = {"uniform_scheduled": "scheduled_uniform", "near_threshold": "scheduled_near_threshold"}.get(
        stratum, stratum)
    conn.execute(
        """
        INSERT INTO supervision_calibration_log (
            sample_id, run_id, workflow_id, lane_key, sandbox_addr, incarnation_id,
            snapshot_id, snapshot_sha256, run_origin, audit_stratum,
            nominal_inclusion_rate, realized_inclusion_rate, widened_slot_completion_rate,
            blind_verdict_kind, confusion_outcome, created_at_us
        ) VALUES (?, ?, 'wf', ?, 'sb://x', 'inc', 'snap', ?, ?, ?, 1.0, 1.0, 1.0, 'abstain',
                  'abstained_unscored', ?)
        """,
        (f"cal_{n}", run_id, lane, "0" * 64, origin, stratum, created_at_us),
    )


class ThrottlerEdgeTests(_SupervisedRun, unittest.TestCase):
    def throttler(self, plan=None, **kwargs) -> CoalescedThrottler:
        return CoalescedThrottler(plan=plan or self.plan, store=self.store, run_id=self.run_id,
                                  boot_id=self.clock.boot_id(), **kwargs)

    def fill_slots(self, th: CoalescedThrottler) -> None:
        while th.acquire_check_slot():
            pass

    def test_restart_restores_every_stratum_of_the_last_hour(self) -> None:
        wall = self.clock.wall_us()
        with self.store.write_tx() as conn:
            for n, (lane, stratum) in enumerate((("l1", "triggered_leading"), ("l2", "triggered_trailing"),
                                                 ("l3", "uniform_scheduled"), ("l4", "near_threshold"))):
                _calibration_row(conn, self.run_id, lane, stratum, wall - 60_000_000, n)
            _calibration_row(conn, self.run_id, "old", "triggered_leading", wall - 2 * _HOUR_US, 9)
        th = self.throttler(now_wall_us=wall, now_boottime_us=self.boot())
        self.assertEqual(len(th._triggered_timestamps), 2)
        self.assertEqual(len(th._uniform_audit_timestamps), 1)
        self.assertEqual(len(th._widened_due_timestamps), 1)
        self.assertEqual(len(th._near_threshold_timestamps), 1)
        self.assertEqual(th._lane_last_near_threshold_us, {"l4": self.boot() - 60_000_000})

    def test_triggered_checks_older_than_an_hour_leave_the_budget(self) -> None:
        th = self.throttler()
        for idx in range(18):
            self.assertEqual(th.submit_system1_alert(f"l{idx}", now_boottime_us=self.boot(),
                                                     now_wall_us=self.clock.wall_us()), "dispatch_leading")
        self.assertEqual(th.submit_system1_alert("late", now_boottime_us=self.boot(),
                                                 now_wall_us=self.clock.wall_us()), "cap_dropped")
        self.clock.advance_us(_HOUR_US)
        self.assertEqual(th.submit_system1_alert("late", now_boottime_us=self.boot(),
                                                 now_wall_us=self.clock.wall_us()), "dispatch_leading")
        self.assertEqual(len(th._triggered_timestamps), 1)

    def test_wake_grace_and_check_slots(self) -> None:
        th = self.throttler()
        self.assertFalse(th.in_wake_grace(self.boot()))
        th.observe_clock(now_boottime_us=self.boot(), now_monotonic_us=self.clock.monotonic_us())
        self.clock.simulate_host_sleep_us(60_000_000)
        th.observe_clock(now_boottime_us=self.boot(), now_monotonic_us=self.clock.monotonic_us())
        self.assertTrue(th.in_wake_grace(self.boot()))
        th.release_check_slot()
        self.assertEqual(th._in_flight_checks, 0)
        self.fill_slots(th)
        self.assertEqual(th._in_flight_checks, self.plan.spec.limits.fleet_max_concurrent_checks)
        self.assertFalse(th.acquire_check_slot())
        th.release_check_slot()
        self.assertEqual(th._in_flight_checks, self.plan.spec.limits.fleet_max_concurrent_checks - 1)

    def test_full_check_slots_drop_leading_and_trailing_edges(self) -> None:
        th = self.throttler()
        wall = self.clock.wall_us
        self.assertEqual(th.submit_system1_alert("l1", now_boottime_us=self.boot(), now_wall_us=wall()),
                         "dispatch_leading")
        self.assertEqual(th.submit_system1_alert("l1", now_boottime_us=self.boot(), now_wall_us=wall()),
                         "coalesced")
        self.fill_slots(th)
        self.assertEqual(th.submit_system1_alert("l2", now_boottime_us=self.boot(), now_wall_us=wall()),
                         "cap_dropped")
        self.clock.advance_us(self.plan.spec.limits.throttle_period_s * 1_000_000)
        self.assertEqual(th.poll_trailing_due("l1", now_boottime_us=self.boot(), now_wall_us=wall()),
                         "cap_dropped")
        self.assertTrue(th.lane_trailing_queued("l1"))

    def test_uniform_audit_waits_for_its_slot_and_counts_drops(self) -> None:
        th = self.throttler()
        active = ("l1",)
        th.ensure_lane_audit_schedule("l1", n_active=1, now_boottime_us=self.boot(),
                                      deterministic_phase_us=60_000_000)
        self.assertIsNone(th.claim_uniform_audit("l1", active_lanes=active, now_boottime_us=self.boot()))
        self.assertEqual(th.audit_cap_dropped_count, 0)
        self.clock.advance_us(60_000_000)
        self.fill_slots(th)
        self.assertIsNone(th.claim_uniform_audit("l1", active_lanes=active, now_boottime_us=self.boot()))
        self.assertEqual(th.audit_cap_dropped_count, 1)

    def test_near_threshold_audit_respects_slots_and_lane_cooldown(self) -> None:
        bc = self.plan.spec.blind_check
        plan = replace(self.plan, spec=replace(self.plan.spec,
                                               blind_check=replace(bc, near_threshold_max_share=1.0)))
        th = self.throttler(plan)
        self.fill_slots(th)
        self.assertIsNone(th.claim_near_threshold_audit(("a",), active_lanes=(), now_boottime_us=self.boot()))
        th.release_check_slot()
        claimed = th.claim_near_threshold_audit(("a", "b"), active_lanes=(), now_boottime_us=self.boot())
        self.assertEqual(claimed[0], "a")
        self.assertIsNone(th.claim_near_threshold_audit(("a",), active_lanes=(), now_boottime_us=self.boot()))
        claimed = th.claim_near_threshold_audit(("a", "b"), active_lanes=(), now_boottime_us=self.boot())
        self.assertEqual(claimed[0], "b")


class _Probe:
    def __init__(self, result) -> None:
        self.result = result
        self.calls = 0

    def probe_workspace(self, lane_key: str, sandbox_addr: str) -> WorkspaceProbeSnapshot:
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class MetricsEdgeTests(_SupervisedRun, unittest.TestCase):
    def aggregator(self, **kwargs) -> HostMetricsAggregator:
        agg = HostMetricsAggregator(store=self.store, clock=self.clock, run_id=self.run_id, **kwargs)
        agg.register_lane(lane_key="l1", sandbox_addr="sb://l1", incarnation_id="inc_1")
        return agg

    def snapshot(self, agg: HostMetricsAggregator):
        return agg.capture_snapshot("l1", human_input_lease_active=False)

    def test_fake_clock_boottime_moves_monotonic_and_refuses_negative_sleep(self) -> None:
        before = self.clock.monotonic_us()
        self.assertEqual(self.clock.advance_boottime_us(5), self.clock.boottime_us())
        self.assertEqual(self.clock.monotonic_us(), before + 5)
        with self.assertRaises(ValueError):
            self.clock.simulate_host_sleep_us(-1)

    def test_monotonic_reading_falls_back_by_clock_kind(self) -> None:
        self.assertGreater(metrics_mod.read_monotonic_us(SystemClock()), 0)
        plain = FakeClock(1_000, start_boottime_us=77)
        self.assertEqual(metrics_mod.read_monotonic_us(plain), 77)

    def test_untrusted_claims_keep_the_latest_32(self) -> None:
        agg = self.aggregator()
        for idx in range(40):
            agg.record_untrusted_claim("l1", claim_kind="note", summary_text=f"c{idx}")
        claims = agg.get_untrusted_claims("l1")
        self.assertEqual([c.summary_text for c in claims], [f"c{idx}" for idx in range(8, 40)])
        self.assertEqual(agg.get_untrusted_claims("other"), ())

    def test_unknown_lanes_are_ignored(self) -> None:
        agg = self.aggregator()
        agg.record_transport_frame("nope")
        agg.record_broker_result("nope", status_code=500)
        agg.record_tool_call_outcome("nope", tool_name="t", args_sha256="0", succeeded=False)
        agg.record_ping_pong_round("nope")
        agg.record_cgroup_probe("nope", cpu_delta_ms_per_s=1.0, rss_bytes=1)
        self.assertFalse(agg.record_class_a_progress("nope", kind="stage_advance"))
        self.assertIsNone(self.aggregator(workspace_probe=_Probe(None)).maybe_probe_workspace("nope"))

    def test_broker_results_record_every_optional_measure(self) -> None:
        agg = self.aggregator()
        agg.record_broker_result("l1", status_code=0, error_class="transport_timeout", ttft_ms=900,
                                 sse_bytes_per_s=12.5, quota_5h_pct=0.5, quota_7d_pct=0.25)
        agg.record_ping_pong_round("l1", count=2)
        agg.record_ping_pong_round("l1", count=-4)
        snap = self.snapshot(agg)
        self.assertEqual((snap.last_broker_error_class, snap.broker_status_429_5m, snap.broker_status_5xx_5m),
                         ("transport_timeout", 0, 0))
        self.assertEqual((snap.ttft_p95_ms, snap.sse_bytes_per_s, snap.quota_5h_pct, snap.quota_7d_pct),
                         (900, 12.5, 0.5, 0.25))
        self.assertEqual(snap.ping_pong_rounds, 2)

    def test_pinned_check_progress_counts_once_and_unknown_kinds_do_not(self) -> None:
        agg = self.aggregator(pinned_check_ids=frozenset({"chk"}))
        self.assertTrue(agg.record_class_a_progress("l1", kind="pinned_check_succeeded", pinned_id="chk"))
        self.assertFalse(agg.record_class_a_progress("l1", kind="pinned_check_succeeded", pinned_id="chk"))
        self.assertFalse(agg.record_class_a_progress("l1", kind="unknown_kind", pinned_id="chk"))
        self.assertEqual(self.snapshot(agg).host_verified_progress_seq, 1)

    def test_workspace_probe_failures_fall_back_and_recent_results_are_reused(self) -> None:
        probe = _Probe(OSError("probe container gone"))
        agg = self.aggregator(workspace_probe=probe)
        self.assertEqual(agg.maybe_probe_workspace("l1"),
                         WorkspaceProbeSnapshot(ok=False, error_reason="probe container gone"))
        self.assertIsNone(self.snapshot(agg).workspace_head_sha)
        probe.result = WorkspaceProbeSnapshot(ok=True, head_sha="h1", tree_oid="t1", diff_files_changed=2)
        self.assertEqual(agg.maybe_probe_workspace("l1"), probe.result)
        probe.result = WorkspaceProbeSnapshot(ok=True, head_sha="h2")
        self.assertEqual(agg.maybe_probe_workspace("l1"),
                         WorkspaceProbeSnapshot(ok=True, head_sha="h1", tree_oid="t1", diff_files_changed=2))
        self.assertEqual(probe.calls, 2)
        agg._in_flight_probes.add("l1")
        self.assertEqual(agg.maybe_probe_workspace("l1", force=True),
                         WorkspaceProbeSnapshot(ok=False, error_reason="probe_in_flight"))
        self.assertEqual(probe.calls, 2)


if __name__ == "__main__":
    unittest.main()
