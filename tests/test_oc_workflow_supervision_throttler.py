"""Wave 2A throttler, bidirectional audit fairness, sleep/wake, and keyed correlated-fault tests."""

import tempfile
import unittest
from pathlib import Path

from oc_workflow import (
    CoalescedThrottler,
    CorrelatedFaultCoalescer,
    HostMetricsAggregator,
    InMemoryWorkflowLeasePort,
    Principal,
    Role,
    SupervisionFakeClock,
    admit_supervision_run,
    compile_builtin_firstmate_supervisor,
    compute_fn_hat,
    open_workflow_store,
)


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


if __name__ == "__main__":
    unittest.main()
