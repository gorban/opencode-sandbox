"""Unit and adversarial tests for the Wave 1 event-sourced workflow statechart engine."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from oc_workflow.canonical import (
    canonical_json_str,
    compute_run_parameters_digest,
)
from oc_workflow.engine import (
    ERR_CONFIG_MUTATION_DEFERRED,
    ERR_LIVE_MIGRATION_DEFERRED,
    ERR_MAX_STEPS_PER_RUN_EXCEEDED,
    WorkflowEngine,
    config_propose_revision,
    migrate_workflow_run,
)
from oc_workflow.errors import (
    ERR_AWAKEABLE_EXPIRED,
    ERR_HUMAN_INPUT_LEASE_ACTIVE,
    ERR_LEASE_EXPIRED_REVOKE_REQUIRED,
    ERR_MAX_ACTIVE_RUNS_EXCEEDED,
    ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN,
    ERR_OPERATOR_RECONFIRM_REQUIRED,
    ERR_PLAN_DIGEST_MISMATCH,
    ERR_STALE_GRANT_GENERATION_OR_LEASE,
    ERR_STALE_SUPERVISOR_EPOCH,
    ERR_STORE_DEGRADED_HALT,
    ERR_UNSUPPORTED_ROLE,
    LeaseCheckUnavailableError,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStaleError,
    WorkflowStoreError,
)
from oc_workflow.plan import (
    CompiledWorkflowPlan,
    ModelCatalogEntry,
    SyntheticModelCatalog,
    compile_workflow_plan_wave1,
)
from oc_workflow.ports import (
    FakeClock,
    InMemoryWorkflowLeasePort,
    MAX_ACTIVE_WORKFLOW_RUNS,
    MAX_STEPS_PER_RUN,
    OperatorDisplayConfirmation,
    OperatorSession,
    Principal,
    Role,
)
from oc_workflow.schema import parse_and_validate_workflow_toml_wave1
from oc_workflow.staging import WorkflowStagingManager
from oc_workflow.store import (
    open_workflow_store,
    verify_audit_chain,
    verify_workflow_event_chain,
)

INCARNATION_A = "a" * 64
INCARNATION_B = "b" * 64
BASE_SHA = "1" * 40
EVIDENCE_SHA = "e" * 64
SKILL_BYTES = b"# Builtin PRD Delivery Pipeline Guide\nFollow Wave 1 rules.\n"
SKILL_BYTES_V2 = b"# Builtin PRD Delivery Pipeline Guide v2\nUpdated instructions.\n"


def _make_pipeline_toml(
    *,
    on_timeout: str = "fail",
    gate_ttl_s: int = 3600,
    max_spawns: int = 4,
    verify_max_iter: int = 1,
    gate_max_iter: int = 2,
) -> str:
    extra_states = ""
    if on_timeout == "cancel":
        extra_states = """
[[states]]
name = "cancelled"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_cancel"
effects = ["terminal_cancel"]
"""
        timeout_transition = """
[[transitions]]
src = "prd_human_review"
dst = "cancelled"
when = "gate_timeout_cancel"
"""
    elif on_timeout == "escalate":
        timeout_transition = """
[[transitions]]
src = "prd_human_review"
dst = "prd_human_review"
when = "gate_timeout_escalate"

[[transitions]]
src = "prd_human_review"
dst = "failed"
when = "gate_timeout_fail"
"""
    else:
        timeout_transition = """
[[transitions]]
src = "prd_human_review"
dst = "failed"
when = "gate_timeout_fail"
"""
    return f"""
schema_version = 1
kind = "workflow@1"
id = "builtin/prd-delivery-pipeline"
mode = "statechart"
description = "Wave 1 crew pipeline test spec."
autonomy = "nudge_bounded"
orchestrator_skill = "builtin/prd-delivery-pipeline-guide"
survives_restart = true

[scope]
target_selector = "launched_targets"
allow_remote_workers = false

[limits]
tick_interval_s = 15
max_open_inbox_items = 4
defer_nudge_during_human_lease = true
wake_grace_after_host_sleep_s = 120
max_decisions_calls_per_hour = 0
max_decisions_spend_usd = 0
max_blind_check_spend_usd = 0
fleet_max_concurrent_checks = 0
fleet_max_checks_per_hour = 0
fleet_audit_checks_per_hour = 0
max_nudges_per_target_per_hour = 0
max_total_nudges_per_run = 0

[[states]]
name = "implement_and_review"
shape = "ship_lane"
initial = true
terminal = false
effects = ["spawn_lane", "acquire_lane_lease"]
sandbox_profile = "builtin/dev-worker-synthetic"
route_kind = "synthetic"
implementor_route = "synthetic:local-crew-v1"
reviewer_route = "synthetic:local-crew-v1"
max_turns = 12
max_review_rounds = 2
max_spawns = {max_spawns}

[[states]]
name = "safe_run_verify"
shape = "deterministic"
initial = false
terminal = false
action = "safe_run_verify"
effects = ["run_safe_verify"]
verify_profile = "pytest_unit"
timeout_s = 120
memory_mb = 512
pids_limit = 128

[[states]]
name = "prd_human_review"
shape = "human_gate_async"
initial = false
terminal = false
effects = ["post_human_gate"]
ttl_s = {gate_ttl_s}
on_timeout = "{on_timeout}"
actions = ["approve", "request_changes", "reject"]
require_commit_pin = true

[[states]]
name = "completed"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_complete"
effects = ["terminal_complete"]

[[states]]
name = "rejected"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_reject"
effects = ["terminal_reject"]

[[states]]
name = "failed"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_fail"
effects = ["terminal_fail"]
{extra_states}
[[transitions]]
src = "implement_and_review"
dst = "safe_run_verify"
when = "lane_completed"

[[transitions]]
src = "implement_and_review"
dst = "failed"
when = "lane_error"

[[transitions]]
src = "implement_and_review"
dst = "failed"
when = "lane_turn_limit"

[[transitions]]
src = "implement_and_review"
dst = "failed"
when = "lane_spawn_limit"

[[transitions]]
src = "safe_run_verify"
dst = "prd_human_review"
when = "verify_passed"

[[transitions]]
src = "safe_run_verify"
dst = "implement_and_review"
when = "verify_failed"
max_iterations = {verify_max_iter}
on_exhausted_dst = "failed"

[[transitions]]
src = "safe_run_verify"
dst = "failed"
when = "verify_probe_error"

[[transitions]]
src = "prd_human_review"
dst = "completed"
when = "gate_approve"

[[transitions]]
src = "prd_human_review"
dst = "implement_and_review"
when = "gate_request_changes"
max_iterations = {gate_max_iter}
on_exhausted_dst = "failed"

[[transitions]]
src = "prd_human_review"
dst = "rejected"
when = "gate_reject"
{timeout_transition}
"""


class _FakeDegradedPort:
    def __init__(self, degraded: bool = False) -> None:
        self.hub_is_degraded = degraded


class _EngineTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._tmp.name)
        os.chmod(self.state_dir, 0o700)
        self.clock = FakeClock(1_760_000_000_000_000)
        self.store = open_workflow_store(self.state_dir, now_us=self.clock.wall_us())
        self.staging = WorkflowStagingManager(self.state_dir)
        self.lease_port = InMemoryWorkflowLeasePort(INCARNATION_A)
        self.degraded_port = _FakeDegradedPort(False)
        self.engine = WorkflowEngine(
            self.store,
            self.staging,
            self.lease_port,
            self.clock,
            daemon_incarnation=INCARNATION_A,
            degraded_port=self.degraded_port,
            boot_barrier_completed=True,
            supervisor_epoch=1,
        )
        self.operator = Principal(role=Role.OPERATOR, identifier="op-alice", session_id="sess-1")
        self.orchestrator = Principal(role=Role.ORCHESTRATOR, identifier="orch-1")
        self.job = Principal(role=Role.JOB, identifier="job-1")
        self.catalog = SyntheticModelCatalog(
            (
                ModelCatalogEntry(
                    route="synthetic:local-crew-v1",
                    route_kind="synthetic",
                    provider_id="synthetic",
                    model_id="local-crew-v1",
                    capabilities=frozenset({"ship_lane_implementor", "ship_lane_reviewer"}),
                    requires_credentials=False,
                    egress_allowed=False,
                    max_call_cost_microusd=0,
                ),
            )
        )
        self.plan = self._compile_plan()

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _compile_plan(
        self,
        *,
        on_timeout: str = "fail",
        gate_ttl_s: int = 3600,
        max_spawns: int = 4,
        verify_max_iter: int = 1,
        gate_max_iter: int = 2,
        skill_bytes: bytes = SKILL_BYTES,
    ) -> CompiledWorkflowPlan:
        toml_text = _make_pipeline_toml(
            on_timeout=on_timeout,
            gate_ttl_s=gate_ttl_s,
            max_spawns=max_spawns,
            verify_max_iter=verify_max_iter,
            gate_max_iter=gate_max_iter,
        )
        spec = parse_and_validate_workflow_toml_wave1(
            toml_text,
            workflow_id="builtin/prd-delivery-pipeline",
            is_builtin=True,
        )
        return compile_workflow_plan_wave1(
            spec,
            skill_bytes=skill_bytes,
            model_catalog=self.catalog,
        )

    def _make_params(self, instance_name: str = "crew-inst-1") -> dict[str, str]:
        return {
            "instance_name": instance_name,
            "repo_id": "oc-sandbox",
            "base_commit_sha": BASE_SHA,
            "task_title": "Implement Wave 1 engine",
            "task_brief_md": "Build and verify event-sourced statechart engine.",
        }

    def _make_confirmation(
        self,
        plan: CompiledWorkflowPlan,
        params: dict[str, str],
    ) -> OperatorDisplayConfirmation:
        limits_digest = hashlib.sha256(
            canonical_json_str(plan.limits_snapshot).encode("utf-8")
        ).hexdigest()
        return OperatorDisplayConfirmation(
            workflow_plan_digest=plan.workflow_plan_digest,
            spec_digest=plan.spec_digest,
            reachable_effects=plan.reachable_effects,
            route_kind=plan.route_kind,
            run_parameters_digest=compute_run_parameters_digest(params),
            limits_digest=limits_digest,
            confirmed_by=self.operator.identifier,
            confirmed_at_us=self.clock.wall_us(),
        )

    def _admit_default_run(
        self,
        *,
        instance_name: str = "crew-inst-1",
        plan: CompiledWorkflowPlan | None = None,
        skill_bytes: bytes = SKILL_BYTES,
        ttl_us: int = 3_600_000_000,
        inject_crash_after_phase1: bool = False,
    ) -> str:
        chosen_plan = plan or self.plan
        params = self._make_params(instance_name)
        conf = self._make_confirmation(chosen_plan, params)
        return self.engine.admit_run_operator_cli(
            self.operator,
            plan=chosen_plan,
            skill_bytes=skill_bytes,
            run_parameters=params,
            requested_ttl_us=ttl_us,
            display_confirmation=conf,
            inject_crash_after_phase1=inject_crash_after_phase1,
        )

    def _advance_to_human_gate(
        self,
        run_id: str,
        *,
        on_timeout: str = "fail",
        ttl_us: int = 3_600_000_000,
    ) -> tuple[str, str, str]:
        """Advance run implement_and_review -> safe_run_verify -> prd_human_review and open a gate."""
        d1 = self.engine.schedule_next_step(run_id=run_id)
        assert d1 is not None
        self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d1.step_id,
            lease_epoch=d1.lease_epoch,
            grant_generation=d1.grant_generation,
            outcome_code="lane_completed",
        )
        d2 = self.engine.schedule_next_step(run_id=run_id)
        assert d2 is not None
        tr2 = self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d2.step_id,
            lease_epoch=d2.lease_epoch,
            grant_generation=d2.grant_generation,
            outcome_code="verify_passed",
        )
        assert tr2.next_state_name == "prd_human_review"
        assert tr2.next_step_id is not None
        gate_step_id = tr2.next_step_id
        token_hash = hashlib.sha256(f"tok:{run_id}:{gate_step_id}".encode("utf-8")).hexdigest()
        item_id = f"inbox_{token_hash[:12]}"
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            lane = conn.execute(
                "SELECT lane_seq FROM workflow_lane_state WHERE run_id = ? AND lane_key = 'main'",
                (run_id,),
            ).fetchone()
            assert lane is not None
            lane_seq = int(lane["lane_seq"])
            conn.execute(
                """
                UPDATE workflow_steps
                   SET status = 'awaiting_gate', updated_at_us = ?
                 WHERE run_id = ? AND step_id = ? AND status = 'pending'
                """,
                (now_us, run_id, gate_step_id),
            )
            conn.execute(
                """
                INSERT INTO workflow_awakeables (
                    token_hash, run_id, lane_key, step_id, expected_lane_seq,
                    allowed_resolver_role, on_timeout, created_at_us, expires_at_us
                ) VALUES (?, ?, 'main', ?, ?, 'OPERATOR_ONLY', ?, ?, ?)
                """,
                (token_hash, run_id, gate_step_id, lane_seq, on_timeout, now_us, now_us + ttl_us),
            )
            conn.execute(
                """
                UPDATE workflow_lane_state
                   SET status = 'lane_paused',
                       awaiting_awakeable_ref = ?,
                       updated_at_us = ?
                 WHERE run_id = ? AND lane_key = 'main'
                """,
                (token_hash, now_us, run_id),
            )
            conn.execute(
                """
                INSERT INTO human_inbox_items (
                    item_id, content_digest, review_pin_v2_sha256, kind, severity,
                    priority_rank, owner_scope, source_kind, source_id, source_label,
                    lane_paused, awakeable_ref, status, workflow_run_id, lane_key,
                    step_id, title, summary_md, actions_json, expected_lane_seq,
                    spool_relpath, created_at_us, updated_at_us
                ) VALUES (
                    ?, ?, ?, 'human_gate_async', 'normal',
                    50, 'operator', 'host_workflow_engine', ?, 'built-in',
                    1, ?, 'open', ?, 'main',
                    ?, 'Review PRD Gate', 'Review diff', '["approve","request_changes","reject"]', ?,
                    'gates/item/manifest.json', ?, ?
                )
                """,
                (
                    item_id,
                    "c" * 64,
                    "d" * 64,
                    run_id,
                    token_hash,
                    run_id,
                    gate_step_id,
                    lane_seq,
                    now_us,
                    now_us,
                ),
            )
        return gate_step_id, token_hash, item_id


class TestDegradedBarrierAndFlowA(_EngineTestBase):
    def test_degraded_store_3_part_predicate_blocks_all_operations(self) -> None:
        # 1. Incomplete boot barrier
        self.engine.boot_barrier_completed = False
        self.assertTrue(self.engine.is_store_degraded())
        with self.assertRaises(WorkflowDegradedError) as ctx:
            self.engine.assert_store_not_degraded()
        self.assertEqual(ctx.exception.code, ERR_STORE_DEGRADED_HALT)
        with self.assertRaises(WorkflowDegradedError):
            self.engine.schedule_next_step()

        # Mark boot barrier completed -> healthy
        self.engine.mark_boot_barrier_completed(INCARNATION_B, 2)
        self.assertEqual(self.engine.daemon_incarnation, INCARNATION_B)
        self.assertEqual(self.engine.supervisor_epoch, 2)
        self.assertFalse(self.engine.is_store_degraded())

        # 2. hub_is_degraded = True
        self.degraded_port.hub_is_degraded = True
        self.assertTrue(self.engine.is_store_degraded())
        with self.assertRaises(WorkflowDegradedError):
            self.engine.handle_dashboard_workflow_start(
                self.operator,
                plan=self.plan,
                inputs=self._make_params(),
                requested_ttl_us=60_000_000,
            )
        self.degraded_port.hub_is_degraded = False

        # 3. .coord_degraded marker file on disk
        marker = self.state_dir / ".coord_degraded"
        marker.write_text("degraded", encoding="utf-8")
        self.assertTrue(self.engine.is_store_degraded())
        with self.assertRaises(WorkflowDegradedError):
            self._admit_default_run()
        marker.unlink()
        self.assertFalse(self.engine.is_store_degraded())

    def test_dashboard_workflow_start_is_strictly_proposal_only_t1_14(self) -> None:
        params = self._make_params("dash-inst-1")
        receipt = self.engine.handle_dashboard_workflow_start(
            self.operator,
            plan=self.plan,
            inputs=params,
            requested_ttl_us=1_800_000_000,
            displayed_workflow_plan_digest=self.plan.workflow_plan_digest,
        )
        self.assertTrue(receipt.request_id.startswith("wfprop_"))
        self.assertEqual(receipt.workflow_plan_digest, self.plan.workflow_plan_digest)
        self.assertEqual(len(self.lease_port.proposals), 1)
        # Strictly zero workflow_runs inserted!
        with self.store.read_conn() as conn:
            count = conn.execute("SELECT COUNT(*) FROM workflow_runs").fetchone()[0]
        self.assertEqual(count, 0)

        # Reject non-operator role
        with self.assertRaises(WorkflowAuthError) as ctx:
            self.engine.handle_dashboard_workflow_start(
                self.orchestrator,
                plan=self.plan,
                inputs=params,
                requested_ttl_us=1_800_000_000,
            )
        self.assertEqual(ctx.exception.code, ERR_UNSUPPORTED_ROLE)

        # Reject stale displayed plan digest
        with self.assertRaises(WorkflowPolicyError) as ctx2:
            self.engine.handle_dashboard_workflow_start(
                self.operator,
                plan=self.plan,
                inputs=params,
                requested_ttl_us=1_800_000_000,
                displayed_workflow_plan_digest="f" * 64,
            )
        self.assertEqual(ctx2.exception.code, ERR_PLAN_DIGEST_MISMATCH)

        # Reject extra/missing fields in 5-field run_parameters
        bad_params = dict(params)
        bad_params["extra_field"] = "nope"
        with self.assertRaises(WorkflowSchemaError):
            self.engine.handle_dashboard_workflow_start(
                self.operator,
                plan=self.plan,
                inputs=bad_params,
                requested_ttl_us=1_800_000_000,
            )

    def test_flow_a_3_phase_happy_path_and_updated_skill_snapshot_t1_10(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-happy")
        with self.store.read_conn() as conn:
            run = conn.execute(
                "SELECT * FROM workflow_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            lane = conn.execute(
                "SELECT * FROM workflow_lane_state WHERE run_id = ?", (run_id,)
            ).fetchone()
            step = conn.execute(
                "SELECT * FROM workflow_steps WHERE run_id = ?", (run_id,)
            ).fetchone()
            self.assertEqual(run["status"], "running")
            self.assertEqual(run["state_version"], 2)
            self.assertEqual(lane["lane_key"], "main")
            self.assertEqual(lane["current_state"], "implement_and_review")
            self.assertEqual(lane["active_step_id"], "main.s1")
            self.assertEqual(lane["lane_seq"], 1)
            self.assertEqual(step["step_id"], "main.s1")
            self.assertEqual(step["step_order"], 1)
            self.assertEqual(step["status"], "pending")
            verify_workflow_event_chain(conn, run_id=run_id)
            verify_audit_chain(conn)

        # Updated SKILL.md with same spec_digest creates a distinct snapshot row
        plan_v2 = self._compile_plan(skill_bytes=SKILL_BYTES_V2)
        self.assertEqual(plan_v2.spec_digest, self.plan.spec_digest)
        self.assertNotEqual(plan_v2.workflow_plan_digest, self.plan.workflow_plan_digest)
        run_id_2 = self._admit_default_run(
            instance_name="inst-happy-v2", plan=plan_v2, skill_bytes=SKILL_BYTES_V2
        )
        self.assertNotEqual(run_id, run_id_2)
        with self.store.read_conn() as conn:
            snaps = conn.execute("SELECT COUNT(*) FROM workflow_spec_snapshots").fetchone()[0]
        self.assertEqual(snaps, 2)

    def test_flow_a_phase1_crash_leaves_non_dispatchable_admitted_staging_t1_14(self) -> None:
        run_id = self._admit_default_run(
            instance_name="inst-crash", inject_crash_after_phase1=True
        )
        with self.store.read_conn() as conn:
            run = conn.execute(
                "SELECT status FROM workflow_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            lanes = conn.execute(
                "SELECT COUNT(*) FROM workflow_lane_state WHERE run_id = ?", (run_id,)
            ).fetchone()[0]
            steps = conn.execute(
                "SELECT COUNT(*) FROM workflow_steps WHERE run_id = ?", (run_id,)
            ).fetchone()[0]
        self.assertEqual(run["status"], "admitted_staging")
        self.assertEqual(lanes, 0)
        self.assertEqual(steps, 0)
        # Flow B scheduler MUST ignore admitted_staging
        self.assertIsNone(self.engine.schedule_next_step())
        self.assertIsNone(self.engine.schedule_next_step(run_id=run_id))

    def test_flow_a_phase2_failure_solo_vs_shared_refcount_cleanup_t1_15(self) -> None:
        # Solo run fails in Phase 2 when staging fails -> failed, lease released, files cleaned up
        orig_materialize = self.staging.materialize_and_verify

        def _fail_once(*args, **kwargs):
            raise WorkflowStoreError("INJECTED_STAGING_IO_ERR", "disk full")

        self.staging.materialize_and_verify = _fail_once  # type: ignore[method-assign]
        try:
            with self.assertRaises(WorkflowStoreError):
                self._admit_default_run(instance_name="inst-solo-fail")
        finally:
            self.staging.materialize_and_verify = orig_materialize  # type: ignore[method-assign]

        with self.store.read_conn() as conn:
            row = conn.execute(
                "SELECT run_id, status FROM workflow_runs WHERE instance_name = 'inst-solo-fail'"
            ).fetchone()
            ev = conn.execute(
                "SELECT event_type FROM workflow_event_log WHERE run_id = ? ORDER BY seq DESC LIMIT 1",
                (row["run_id"],),
            ).fetchone()
            aud = conn.execute(
                "SELECT action FROM audit_log WHERE target = ? ORDER BY id DESC LIMIT 1",
                (row["run_id"],),
            ).fetchone()
        self.assertEqual(row["status"], "failed")
        self.assertEqual(ev["event_type"], "run_staging_failed")
        self.assertEqual(aud["action"], "workflow.staging_failed")
        self.assertTrue(self.lease_port.get_grant(row["run_id"]).revoked)  # type: ignore[union-attr]

        # Shared digest: Run #1 succeeds and holds staged files; Run #2 fails in Phase 2 -> shared files preserved!
        run_1 = self._admit_default_run(instance_name="inst-shared-1")
        skill_path = self.staging.skills_root / f"wf-{self.plan.workflow_plan_digest}" / "SKILL.md"
        lock_path = self.staging.plans_root / f"{self.plan.workflow_plan_digest}.lock.json"
        self.assertTrue(skill_path.exists())
        self.assertTrue(lock_path.exists())

        self.staging.materialize_and_verify = _fail_once  # type: ignore[method-assign]
        try:
            with self.assertRaises(WorkflowStoreError):
                self._admit_default_run(instance_name="inst-shared-2")
        finally:
            self.staging.materialize_and_verify = orig_materialize  # type: ignore[method-assign]

        self.assertTrue(skill_path.exists())
        self.assertTrue(lock_path.exists())
        with self.store.read_conn() as conn:
            r1 = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_1,)).fetchone()
            r2 = conn.execute(
                "SELECT status FROM workflow_runs WHERE instance_name = 'inst-shared-2'"
            ).fetchone()
        self.assertEqual(r1["status"], "running")
        self.assertEqual(r2["status"], "failed")

    def test_flow_a_phase3_lease_expiry_and_degraded_halt_during_staging_t1_15(self) -> None:
        # Advance clock past TTL during Phase 2 so Phase 3 fails closed
        orig_materialize = self.staging.materialize_and_verify

        def _slow_materialize(*args, **kwargs):
            res = orig_materialize(*args, **kwargs)
            self.clock.advance_us(120_000_000)
            return res

        self.staging.materialize_and_verify = _slow_materialize  # type: ignore[method-assign]
        try:
            with self.assertRaises(WorkflowLeaseError):
                self._admit_default_run(instance_name="inst-exp-p3", ttl_us=60_000_000)
        finally:
            self.staging.materialize_and_verify = orig_materialize  # type: ignore[method-assign]

        with self.store.read_conn() as conn:
            row = conn.execute(
                "SELECT status FROM workflow_runs WHERE instance_name = 'inst-exp-p3'"
            ).fetchone()
        self.assertEqual(row["status"], "failed")

        # Degraded halt during Phase 2 leaves admitted_staging untouched
        def _degrade_during_p2(*args, **kwargs):
            self.degraded_port.hub_is_degraded = True
            return orig_materialize(*args, **kwargs)

        self.staging.materialize_and_verify = _degrade_during_p2  # type: ignore[method-assign]
        try:
            with self.assertRaises(WorkflowDegradedError):
                self._admit_default_run(instance_name="inst-deg-p2")
        finally:
            self.staging.materialize_and_verify = orig_materialize  # type: ignore[method-assign]
            self.degraded_port.hub_is_degraded = False

        with self.store.read_conn() as conn:
            row = conn.execute(
                "SELECT status FROM workflow_runs WHERE instance_name = 'inst-deg-p2'"
            ).fetchone()
        self.assertEqual(row["status"], "admitted_staging")

    def test_max_active_runs_16_cap_and_observe_only_allowlist_t1_6_t1_10(self) -> None:
        # Two-tier observe_only allowlist rejects ship_lane plan
        params = self._make_params("inst-obs")
        conf = self._make_confirmation(self.plan, params)
        with self.assertRaises(WorkflowPolicyError) as ctx:
            self.engine.admit_run_operator_cli(
                self.operator,
                plan=self.plan,
                skill_bytes=SKILL_BYTES,
                run_parameters=params,
                requested_ttl_us=3_600_000_000,
                display_confirmation=conf,
                autonomy="observe_only",
            )
        self.assertEqual(ctx.exception.code, ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN)

        # Admit 16 active runs cleanly
        for i in range(MAX_ACTIVE_WORKFLOW_RUNS):
            self._admit_default_run(instance_name=f"inst-cap-{i}")
        with self.store.read_conn() as conn:
            gen_before = conn.execute(
                "SELECT next_generation FROM workflow_generation_seq WHERE id = 1"
            ).fetchone()[0]

        # 17th active run fails closed BEFORE minting or incrementing generation_seq
        with self.assertRaises(WorkflowPolicyError) as cap_ctx:
            self._admit_default_run(instance_name="inst-cap-16")
        self.assertEqual(cap_ctx.exception.code, ERR_MAX_ACTIVE_RUNS_EXCEEDED)
        with self.store.read_conn() as conn:
            gen_after = conn.execute(
                "SELECT next_generation FROM workflow_generation_seq WHERE id = 1"
            ).fetchone()[0]
        self.assertEqual(gen_after, gen_before)


class TestFlowBAndFlowC(_EngineTestBase):
    def test_flow_b_ignores_paused_enforces_input_lease_and_lease_expiry(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-b1", ttl_us=60_000_000)

        # Paused run is ignored by scheduler
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["operator_paused"]',
                       paused_at_us = ?
                 WHERE run_id = ?
                """,
                (self.clock.wall_us(), run_id),
            )
        self.assertIsNone(self.engine.schedule_next_step(run_id=run_id))

        # Restore to running and bind target sandbox
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'running', pause_reasons_json = '[]', paused_at_us = NULL
                 WHERE run_id = ?
                """,
                (run_id,),
            )
            conn.execute(
                """
                UPDATE workflow_lane_state
                   SET target_addr = 'sandbox-1', target_incarnation_id = 'inc-1'
                 WHERE run_id = ? AND lane_key = 'main'
                """,
                (run_id,),
            )
            conn.execute(
                """
                INSERT INTO workflow_lane_leases (
                    sandbox_addr, incarnation_id, owner_workflow_run_id,
                    is_exclusive, grant_generation, acquired_at_us
                ) VALUES ('sandbox-1', 'inc-1', ?, 1, 1, ?)
                """,
                (run_id, self.clock.wall_us()),
            )

        # Active human InputLease defers dispatch fail-closed
        self.lease_port.set_human_input_lease("sandbox-1", "inc-1", True)
        with self.assertRaises(WorkflowLeaseError) as ctx:
            self.engine.schedule_next_step(run_id=run_id)
        self.assertEqual(ctx.exception.code, ERR_HUMAN_INPUT_LEASE_ACTIVE)

        # Unavailable InputLease check also fails closed
        self.lease_port.human_input_lease_unavailable = True
        with self.assertRaises(LeaseCheckUnavailableError):
            self.engine.schedule_next_step(run_id=run_id)
        self.lease_port.human_input_lease_unavailable = False

        # Release InputLease -> dispatch succeeds
        self.lease_port.set_human_input_lease("sandbox-1", "inc-1", False)
        dispatch = self.engine.schedule_next_step(run_id=run_id)
        assert dispatch is not None
        self.assertEqual(dispatch.step_id, "main.s1")
        self.assertEqual(dispatch.attempt_no, 1)

        # Active InputLease does NOT block settling an already-leased step (T1.9)
        self.lease_port.set_human_input_lease("sandbox-1", "inc-1", True)
        tr = self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=dispatch.step_id,
            lease_epoch=dispatch.lease_epoch,
            grant_generation=dispatch.grant_generation,
            outcome_code="lane_completed",
        )
        self.assertEqual(tr.next_state_name, "safe_run_verify")
        self.lease_port.set_human_input_lease("sandbox-1", "inc-1", False)

        # Expire lease -> schedule_next_step revokes run atomically and raises ERR_LEASE_EXPIRED_REVOKE_REQUIRED
        self.clock.advance_us(120_000_000)
        with self.assertRaises(WorkflowLeaseError) as exp_ctx:
            self.engine.schedule_next_step(run_id=run_id)
        self.assertEqual(exp_ctx.exception.code, ERR_LEASE_EXPIRED_REVOKE_REQUIRED)
        with self.store.read_conn() as conn:
            run = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_id,)).fetchone()
            leases = conn.execute(
                "SELECT COUNT(*) FROM workflow_lane_leases WHERE owner_workflow_run_id = ?", (run_id,)
            ).fetchone()[0]
        self.assertEqual(run["status"], "revoked")
        self.assertEqual(leases, 0)

    def test_back_edge_counts_on_exhausted_dst_and_max_spawns_t1_7(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-loop")
        # Round 1: implement_and_review (main.s1) -> safe_run_verify (main.s2) -> verify_failed -> implement_and_review (main.s3)
        d1 = self.engine.schedule_next_step(run_id=run_id)
        assert d1 is not None and d1.step_id == "main.s1"
        tr1 = self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d1.step_id,
            lease_epoch=d1.lease_epoch,
            grant_generation=d1.grant_generation,
            outcome_code="lane_completed",
        )
        self.assertEqual(tr1.next_step_id, "main.s2")

        d2 = self.engine.schedule_next_step(run_id=run_id)
        assert d2 is not None and d2.step_id == "main.s2"
        tr2 = self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d2.step_id,
            lease_epoch=d2.lease_epoch,
            grant_generation=d2.grant_generation,
            outcome_code="verify_failed",
        )
        self.assertFalse(tr2.terminal)
        self.assertEqual(tr2.next_state_name, "implement_and_review")
        self.assertEqual(tr2.next_step_id, "main.s3")

        with self.store.read_conn() as conn:
            lane = conn.execute(
                "SELECT iteration_counts_json, spawns_used FROM workflow_lane_state WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        counts = json.loads(lane["iteration_counts_json"])
        self.assertEqual(counts["safe_run_verify->verify_failed->implement_and_review"], 1)
        self.assertEqual(lane["spawns_used"], 1)

        # Round 2: implement_and_review (main.s3) -> safe_run_verify (main.s4) -> verify_failed (exhausted -> failed!)
        d3 = self.engine.schedule_next_step(run_id=run_id)
        assert d3 is not None and d3.step_id == "main.s3"
        self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d3.step_id,
            lease_epoch=d3.lease_epoch,
            grant_generation=d3.grant_generation,
            outcome_code="lane_completed",
        )
        d4 = self.engine.schedule_next_step(run_id=run_id)
        assert d4 is not None and d4.step_id == "main.s4"
        tr4 = self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d4.step_id,
            lease_epoch=d4.lease_epoch,
            grant_generation=d4.grant_generation,
            outcome_code="verify_failed",
        )
        self.assertTrue(tr4.terminal)
        self.assertEqual(tr4.next_state_name, "failed")
        self.assertEqual(tr4.run_status, "failed")
        self.assertIsNone(tr4.next_step_id)

    def test_max_steps_per_run_and_ship_lane_max_spawns_enforced(self) -> None:
        # Test ship_lane max_spawns cap
        run_id = self._admit_default_run(instance_name="inst-spawns")
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_lane_state SET spawns_used = 4 WHERE run_id = ? AND lane_key = 'main'",
                (run_id,),
            )
        self.assertIsNone(self.engine.schedule_next_step(run_id=run_id))
        with self.store.read_conn() as conn:
            run = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_id,)).fetchone()
        self.assertEqual(run["status"], "failed")

        # Test MAX_STEPS_PER_RUN (64) enforcement
        run_cap = self._admit_default_run(instance_name="inst-stepcap")
        d1 = self.engine.schedule_next_step(run_id=run_cap)
        assert d1 is not None
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            for idx in range(2, MAX_STEPS_PER_RUN + 1):
                conn.execute(
                    """
                    INSERT INTO workflow_steps (
                        run_id, step_id, lane_key, step_order, state_name, step_kind,
                        effects_json, side_effecting, max_attempts, status,
                        attempt_no, lease_epoch, grant_generation, updated_at_us
                    ) VALUES (?, ?, 'main', ?, 'safe_run_verify', 'execute', '["run_safe_verify"]',
                              0, 3, 'completed', 1, 1, 1, ?)
                    """,
                    (run_cap, f"main.s{idx}", idx, now_us),
                )
        with self.assertRaises(WorkflowPolicyError) as ctx:
            self.engine.apply_step_or_tool_result(
                run_id=run_cap,
                step_id=d1.step_id,
                lease_epoch=d1.lease_epoch,
                grant_generation=d1.grant_generation,
                outcome_code="lane_completed",
            )
        self.assertEqual(ctx.exception.code, ERR_MAX_STEPS_PER_RUN_EXCEEDED)

    def test_late_result_fence_rejects_stale_epoch_gen_and_post_lock_expiry_t1_9(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-fence", ttl_us=60_000_000)
        d1 = self.engine.schedule_next_step(run_id=run_id)
        assert d1 is not None
        with self.store.read_conn() as conn:
            seq_before = conn.execute("SELECT last_event_seq FROM supervisor_meta WHERE id = 1").fetchone()[0]

        # 1. Stale supervisor epoch
        with self.assertRaises(WorkflowStaleError) as e1:
            self.engine.apply_step_or_tool_result(
                run_id=run_id,
                step_id=d1.step_id,
                lease_epoch=d1.lease_epoch + 1,
                grant_generation=d1.grant_generation,
                outcome_code="lane_completed",
            )
        self.assertEqual(e1.exception.code, ERR_STALE_SUPERVISOR_EPOCH)

        # 2. Stale grant_generation
        with self.assertRaises(WorkflowStaleError) as e2:
            self.engine.apply_step_or_tool_result(
                run_id=run_id,
                step_id=d1.step_id,
                lease_epoch=d1.lease_epoch,
                grant_generation=d1.grant_generation + 99,
                outcome_code="lane_completed",
            )
        self.assertEqual(e2.exception.code, ERR_STALE_GRANT_GENERATION_OR_LEASE)

        # 3. Post-lock lease expiry
        self.clock.advance_us(120_000_000)
        with self.assertRaises(WorkflowStaleError) as e3:
            self.engine.apply_step_or_tool_result(
                run_id=run_id,
                step_id=d1.step_id,
                lease_epoch=d1.lease_epoch,
                grant_generation=d1.grant_generation,
                outcome_code="lane_completed",
            )
        self.assertEqual(e3.exception.code, ERR_STALE_GRANT_GENERATION_OR_LEASE)

        # Zero DB mutations occurred across all 3 rejections!
        with self.store.read_conn() as conn:
            seq_after = conn.execute("SELECT last_event_seq FROM supervisor_meta WHERE id = 1").fetchone()[0]
            step = conn.execute(
                "SELECT status FROM workflow_steps WHERE run_id = ? AND step_id = ?",
                (run_id, d1.step_id),
            ).fetchone()
        self.assertEqual(seq_after, seq_before)
        self.assertEqual(step["status"], "leased")

    def test_reconcile_step_operator_only_and_pause_reason_preservation(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-rec")
        d1 = self.engine.schedule_next_step(run_id=run_id)
        assert d1 is not None
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = ?",
                (run_id, d1.step_id),
            )
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["lease_reconfirm_required","needs_reconcile"]',
                       paused_at_us = ?
                 WHERE run_id = ?
                """,
                (now_us, run_id),
            )

        # Non-operator rejected
        with self.assertRaises(WorkflowAuthError) as ctx:
            self.engine.reconcile_step(
                self.orchestrator,
                run_id=run_id,
                step_id=d1.step_id,
                resolution_outcome="completed",
                evidence_digest=EVIDENCE_SHA,
            )
        self.assertEqual(ctx.exception.code, ERR_UNSUPPORTED_ROLE)

        # Operator reconciles -> clears needs_reconcile, keeps lease_reconfirm_required!
        self.engine.reconcile_step(
            self.operator,
            run_id=run_id,
            step_id=d1.step_id,
            resolution_outcome="completed",
            evidence_digest=EVIDENCE_SHA,
            note="verified via host receipt",
        )
        with self.store.read_conn() as conn:
            run = conn.execute(
                "SELECT status, pause_reasons_json, state_version FROM workflow_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            step = conn.execute(
                "SELECT status FROM workflow_steps WHERE run_id = ? AND step_id = ?",
                (run_id, d1.step_id),
            ).fetchone()
            rec = conn.execute(
                "SELECT resolution, evidence_digest FROM step_reconciliations WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            verify_workflow_event_chain(conn, run_id=run_id)
            verify_audit_chain(conn)
        self.assertEqual(step["status"], "completed")
        self.assertEqual(run["status"], "paused")
        self.assertEqual(json.loads(run["pause_reasons_json"]), ["lease_reconfirm_required"])
        self.assertEqual(rec["resolution"], "completed")
        self.assertEqual(rec["evidence_digest"], EVIDENCE_SHA)


class TestAwakeablesTimeoutsAndStop(_EngineTestBase):
    def test_consume_gate_in_tx_approve_request_changes_and_reject(self) -> None:
        # 1. Approve -> terminal completed
        run_ok = self._admit_default_run(instance_name="inst-gate-ok")
        step_id, tok, _ = self._advance_to_human_gate(run_ok)
        now_us = self.clock.wall_us()
        # Unconsumed awakeable must be rejected
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError):
                self.engine.consume_gate_in_tx(
                    conn,
                    run_id=run_ok,
                    lane_key="main",
                    step_id=step_id,
                    awakeable_token_hash=tok,
                    action_id="approve",
                    now_us=now_us,
                )
        # Consume awakeable (Section 3 inbox_resolve responsibility), then call consume_gate_in_tx
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_awakeables SET consumed_at_us = ? WHERE token_hash = ?",
                (now_us, tok),
            )
            tr = self.engine.consume_gate_in_tx(
                conn,
                run_id=run_ok,
                lane_key="main",
                step_id=step_id,
                awakeable_token_hash=tok,
                action_id="approve",
                now_us=now_us,
                receipt_digest="f" * 64,
            )
        self.assertTrue(tr.terminal)
        self.assertEqual(tr.run_status, "completed")
        self.assertEqual(tr.next_state_name, "completed")

        # 2. request_changes -> loops back to implement_and_review with new step_id
        run_rc = self._admit_default_run(instance_name="inst-gate-rc")
        step_rc, tok_rc, _ = self._advance_to_human_gate(run_rc)
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_awakeables SET consumed_at_us = ? WHERE token_hash = ?",
                (now_us, tok_rc),
            )
            tr_rc = self.engine.consume_gate_in_tx(
                conn,
                run_id=run_rc,
                lane_key="main",
                step_id=step_rc,
                awakeable_token_hash=tok_rc,
                action_id="request_changes",
                now_us=now_us,
            )
        self.assertFalse(tr_rc.terminal)
        self.assertEqual(tr_rc.next_state_name, "implement_and_review")
        self.assertEqual(tr_rc.next_step_id, "main.s4")

        # 3. reject -> terminal cancelled
        run_rej = self._admit_default_run(instance_name="inst-gate-rej")
        step_rej, tok_rej, _ = self._advance_to_human_gate(run_rej)
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_awakeables SET consumed_at_us = ? WHERE token_hash = ?",
                (now_us, tok_rej),
            )
            tr_rej = self.engine.consume_gate_in_tx(
                conn,
                run_id=run_rej,
                lane_key="main",
                step_id=step_rej,
                awakeable_token_hash=tok_rej,
                action_id="reject",
                now_us=now_us,
            )
        self.assertTrue(tr_rej.terminal)
        self.assertEqual(tr_rej.run_status, "cancelled")

    def test_check_gate_timeouts_fail_cancel_and_two_stage_escalate_t1_13(self) -> None:
        # 1. on_timeout = 'fail'
        run_fail = self._admit_default_run(instance_name="inst-to-fail", ttl_us=10_000_000_000)
        _, tok_fail, item_fail = self._advance_to_human_gate(
            run_fail, on_timeout="fail", ttl_us=100_000_000
        )
        self.clock.advance_us(150_000_000)
        processed = self.engine.check_gate_timeouts()
        self.assertEqual(processed, [tok_fail])
        with self.store.read_conn() as conn:
            r = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_fail,)).fetchone()
            it = conn.execute("SELECT status FROM human_inbox_items WHERE item_id = ?", (item_fail,)).fetchone()
        self.assertEqual(r["status"], "failed")
        self.assertEqual(it["status"], "expired")

        # 2. on_timeout = 'cancel'
        plan_cancel = self._compile_plan(on_timeout="cancel", gate_ttl_s=60)
        run_cancel = self._admit_default_run(
            instance_name="inst-to-cancel", plan=plan_cancel, ttl_us=10_000_000_000
        )
        _, tok_cancel, item_cancel = self._advance_to_human_gate(
            run_cancel, on_timeout="cancel", ttl_us=60_000_000
        )
        self.clock.advance_us(70_000_000)
        processed_c = self.engine.check_gate_timeouts()
        self.assertEqual(processed_c, [tok_cancel])
        with self.store.read_conn() as conn:
            r = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_cancel,)).fetchone()
            it = conn.execute("SELECT status FROM human_inbox_items WHERE item_id = ?", (item_cancel,)).fetchone()
        self.assertEqual(r["status"], "cancelled")
        self.assertEqual(it["status"], "expired")

        # 3. on_timeout = 'escalate' (two-stage hard expiry)
        plan_esc = self._compile_plan(on_timeout="escalate", gate_ttl_s=60)
        run_esc = self._admit_default_run(
            instance_name="inst-to-esc", plan=plan_esc, ttl_us=10_000_000_000
        )
        _, tok_esc, item_esc = self._advance_to_human_gate(
            run_esc, on_timeout="escalate", ttl_us=60_000_000
        )
        # First expiry -> escalates once, extends expires_at_us by ttl_us (60s), stays open & running
        self.clock.advance_us(65_000_000)
        esc_now = self.clock.wall_us()
        p1 = self.engine.check_gate_timeouts()
        self.assertEqual(p1, [tok_esc])
        with self.store.read_conn() as conn:
            aw = conn.execute(
                "SELECT escalated_at_us, expires_at_us, invalidated_at_us FROM workflow_awakeables WHERE token_hash = ?",
                (tok_esc,),
            ).fetchone()
            r = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_esc,)).fetchone()
            it = conn.execute("SELECT status FROM human_inbox_items WHERE item_id = ?", (item_esc,)).fetchone()
        self.assertEqual(aw["escalated_at_us"], esc_now)
        self.assertEqual(aw["expires_at_us"], esc_now + 60_000_000)
        self.assertIsNone(aw["invalidated_at_us"])
        self.assertEqual(r["status"], "running")
        self.assertEqual(it["status"], "open")

        # Second expiry -> hard-expires via supersede_gate_in_tx + gate_timeout_fail
        self.clock.advance_us(65_000_000)
        p2 = self.engine.check_gate_timeouts()
        self.assertEqual(p2, [tok_esc])
        with self.store.read_conn() as conn:
            aw2 = conn.execute(
                "SELECT invalidated_at_us, invalidated_reason FROM workflow_awakeables WHERE token_hash = ?",
                (tok_esc,),
            ).fetchone()
            r2 = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_esc,)).fetchone()
            it2 = conn.execute("SELECT status FROM human_inbox_items WHERE item_id = ?", (item_esc,)).fetchone()
            verify_workflow_event_chain(conn, run_id=run_esc)
            verify_audit_chain(conn)
        self.assertIsNotNone(aw2["invalidated_at_us"])
        self.assertEqual(aw2["invalidated_reason"], "escalation_ttl_expired")
        self.assertEqual(r2["status"], "failed")
        self.assertEqual(it2["status"], "expired")

    def test_stop_paused_run_supersedes_gates_and_preserves_uncertain_steps(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-stop")
        step_id, tok, item_id = self._advance_to_human_gate(run_id)
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            # Seed a prior uncertain_needs_reconcile step + lane lease + paused status
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = 'main.s1'",
                (run_id,),
            )
            conn.execute(
                """
                INSERT INTO workflow_lane_leases (
                    sandbox_addr, incarnation_id, owner_workflow_run_id,
                    is_exclusive, grant_generation, acquired_at_us
                ) VALUES ('sb-stop', 'inc-stop', ?, 1, 1, ?)
                """,
                (run_id, now_us),
            )
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["lease_reconfirm_required","needs_reconcile"]',
                       paused_at_us = ?
                 WHERE run_id = ?
                """,
                (now_us, run_id),
            )

        op_session = OperatorSession(session_id="sess-op-1", principal_id="op-alice")
        superseded = self.engine.stop_paused_run(op_session, run_id=run_id)
        self.assertEqual(superseded, [item_id])
        with self.store.read_conn() as conn:
            run = conn.execute("SELECT status, pause_reasons_json FROM workflow_runs WHERE run_id = ?", (run_id,)).fetchone()
            s1 = conn.execute("SELECT status FROM workflow_steps WHERE run_id = ? AND step_id = 'main.s1'", (run_id,)).fetchone()
            sg = conn.execute("SELECT status FROM workflow_steps WHERE run_id = ? AND step_id = ?", (run_id, step_id)).fetchone()
            aw = conn.execute("SELECT invalidated_at_us FROM workflow_awakeables WHERE token_hash = ?", (tok,)).fetchone()
            it = conn.execute("SELECT status FROM human_inbox_items WHERE item_id = ?", (item_id,)).fetchone()
            leases = conn.execute("SELECT COUNT(*) FROM workflow_lane_leases WHERE owner_workflow_run_id = ?", (run_id,)).fetchone()[0]
            verify_workflow_event_chain(conn, run_id=run_id)
            verify_audit_chain(conn)
        self.assertEqual(run["status"], "revoked")
        self.assertEqual(run["pause_reasons_json"], "[]")
        self.assertEqual(s1["status"], "uncertain_needs_reconcile")
        self.assertEqual(sg["status"], "cancelled")
        self.assertIsNotNone(aw["invalidated_at_us"])
        self.assertEqual(it["status"], "superseded")
        self.assertEqual(leases, 0)

    def test_wave1_fail_closed_stubs_t1_12(self) -> None:
        with self.assertRaises(WorkflowPolicyError) as c1:
            config_propose_revision(kind="workflow", workflow_id="builtin/prd-delivery-pipeline")
        self.assertEqual(c1.exception.code, ERR_CONFIG_MUTATION_DEFERRED)

        with self.assertRaises(WorkflowPolicyError) as c2:
            migrate_workflow_run("wfrun_123", "a" * 64)
        self.assertEqual(c2.exception.code, ERR_LIVE_MIGRATION_DEFERRED)


class TestAdversarialAuditRegressions(_EngineTestBase):
    def test_reconcile_sole_needs_reconcile_with_revoked_lease_stays_paused_p1_1(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-rec-rev")
        d1 = self.engine.schedule_next_step(run_id=run_id)
        assert d1 is not None
        # Revoke in-memory lease while DB lease_expires_at_us is still in the future
        self.lease_port.revoke_lease(self.operator, run_id, "revoked_before_reconcile")
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = ?",
                (run_id, d1.step_id),
            )
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["needs_reconcile"]',
                       paused_at_us = ?
                 WHERE run_id = ?
                """,
                (self.clock.wall_us(), run_id),
            )
        self.engine.reconcile_step(
            self.operator,
            run_id=run_id,
            step_id=d1.step_id,
            resolution_outcome="requeue_pending",
            evidence_digest=EVIDENCE_SHA,
            note="requeue after check",
        )
        with self.store.read_conn() as conn:
            run = conn.execute(
                "SELECT status, pause_reasons_json FROM workflow_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            step = conn.execute(
                "SELECT status, lease_epoch, grant_generation FROM workflow_steps WHERE run_id = ? AND step_id = ?",
                (run_id, d1.step_id),
            ).fetchone()
            idem = conn.execute(
                "SELECT outcome_status FROM step_idempotency_keys WHERE run_id = ? AND idempotency_key = ?",
                (run_id, d1.idempotency_key),
            ).fetchone()
        self.assertEqual(run["status"], "paused")
        self.assertEqual(json.loads(run["pause_reasons_json"]), ["lease_reconfirm_required"])
        self.assertEqual(step["status"], "pending")
        self.assertEqual(step["lease_epoch"], 0)
        self.assertEqual(step["grant_generation"], 0)
        self.assertEqual(idem["outcome_status"], "requeued_pending")

    def test_check_gate_timeouts_revokes_expired_lease_and_unsnoozes_escalation_p1_2_p2_8(self) -> None:
        # 1. Expired lease on running run with expired escalate awakeable -> revoked, NOT escalated
        plan_esc = self._compile_plan(on_timeout="escalate", gate_ttl_s=60)
        run_exp = self._admit_default_run(
            instance_name="inst-esc-exp", plan=plan_esc, ttl_us=50_000_000
        )
        _, tok_exp, _ = self._advance_to_human_gate(
            run_exp, on_timeout="escalate", ttl_us=60_000_000
        )
        self.clock.advance_us(70_000_000)
        self.engine.check_gate_timeouts()
        with self.store.read_conn() as conn:
            r = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_exp,)).fetchone()
            aw = conn.execute(
                "SELECT escalated_at_us, invalidated_reason FROM workflow_awakeables WHERE token_hash = ?",
                (tok_exp,),
            ).fetchone()
        self.assertEqual(r["status"], "revoked")
        self.assertIsNone(aw["escalated_at_us"])
        self.assertEqual(aw["invalidated_reason"], ERR_LEASE_EXPIRED_REVOKE_REQUIRED)

        # 2. Healthy escalation unsnoozes inbox item, bumps severity='high', item_revision, human_inbox_seq
        run_ok = self._admit_default_run(
            instance_name="inst-esc-snooze", plan=plan_esc, ttl_us=10_000_000_000
        )
        _, tok_ok, item_ok = self._advance_to_human_gate(
            run_ok, on_timeout="escalate", ttl_us=60_000_000
        )
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET snooze_until_us = ? WHERE item_id = ?",
                (self.clock.wall_us() + 999_000_000, item_ok),
            )
            seq_before = conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()[0]
        self.clock.advance_us(65_000_000)
        self.assertEqual(self.engine.check_gate_timeouts(), [tok_ok])
        with self.store.read_conn() as conn:
            it = conn.execute(
                "SELECT severity, snooze_until_us, item_revision, status FROM human_inbox_items WHERE item_id = ?",
                (item_ok,),
            ).fetchone()
            seq_after = conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()[0]
        self.assertEqual(it["status"], "open")
        self.assertEqual(it["severity"], "high")
        self.assertIsNone(it["snooze_until_us"])
        self.assertEqual(it["item_revision"], 2)
        self.assertEqual(seq_after, seq_before + 1)

    def test_autonomy_mismatch_display_confirmation_and_phase1_rollback_p1_4_p2_5_p2_6(self) -> None:
        params = self._make_params("inst-auth-1")
        conf = self._make_confirmation(self.plan, params)

        # P1-4: autonomy != plan.spec.autonomy rejected
        with self.assertRaises(WorkflowPolicyError) as ctx_aut:
            self.engine.admit_run_operator_cli(
                self.operator,
                plan=self.plan,
                skill_bytes=SKILL_BYTES,
                run_parameters=params,
                requested_ttl_us=3_600_000_000,
                display_confirmation=conf,
                autonomy="orchestrator_signal",
            )
        self.assertEqual(ctx_aut.exception.code, "AUTONOMY_PLAN_MISMATCH")

        # P2-6: bad limits_digest and wrong confirmed_by rejected
        bad_conf_limits = OperatorDisplayConfirmation(
            workflow_plan_digest=conf.workflow_plan_digest,
            spec_digest=conf.spec_digest,
            reachable_effects=conf.reachable_effects,
            route_kind=conf.route_kind,
            run_parameters_digest=conf.run_parameters_digest,
            limits_digest="0" * 64,
            confirmed_by=conf.confirmed_by,
            confirmed_at_us=conf.confirmed_at_us,
        )
        with self.assertRaises(WorkflowAuthError) as ctx_lim:
            self.engine.admit_run_operator_cli(
                self.operator,
                plan=self.plan,
                skill_bytes=SKILL_BYTES,
                run_parameters=params,
                requested_ttl_us=3_600_000_000,
                display_confirmation=bad_conf_limits,
            )
        self.assertEqual(ctx_lim.exception.code, ERR_OPERATOR_RECONFIRM_REQUIRED)

        bad_conf_actor = OperatorDisplayConfirmation(
            workflow_plan_digest=conf.workflow_plan_digest,
            spec_digest=conf.spec_digest,
            reachable_effects=conf.reachable_effects,
            route_kind=conf.route_kind,
            run_parameters_digest=conf.run_parameters_digest,
            limits_digest=conf.limits_digest,
            confirmed_by="op-mallory",
            confirmed_at_us=conf.confirmed_at_us,
        )
        with self.assertRaises(WorkflowAuthError) as ctx_act:
            self.engine.admit_run_operator_cli(
                self.operator,
                plan=self.plan,
                skill_bytes=SKILL_BYTES,
                run_parameters=params,
                requested_ttl_us=3_600_000_000,
                display_confirmation=bad_conf_actor,
            )
        self.assertEqual(ctx_act.exception.code, ERR_OPERATOR_RECONFIRM_REQUIRED)

        # P2-5: duplicate active instance_name rolls back Phase 1 AND revokes leaked grant
        self._admit_default_run(instance_name="inst-dup")
        revocations_before = len(self.lease_port.revocations)
        with self.assertRaises(WorkflowPolicyError) as ctx_dup:
            self._admit_default_run(instance_name="inst-dup")
        self.assertEqual(ctx_dup.exception.code, "RUN_ADMISSION_CONFLICT")
        self.assertEqual(len(self.lease_port.revocations), revocations_before + 1)
        self.assertEqual(self.lease_port.revocations[-1].reason, "PHASE1_ROLLBACK")

    def test_consume_gate_rejects_expired_and_undeclared_action_p2_7_and_p3_guards(self) -> None:
        # Gate with only approve + reject (no request_changes)
        toml_two_actions = _make_pipeline_toml().replace(
            'actions = ["approve", "request_changes", "reject"]',
            'actions = ["approve", "reject"]',
        ).replace(
            '[[transitions]]\nsrc = "prd_human_review"\ndst = "implement_and_review"\nwhen = "gate_request_changes"\nmax_iterations = 2\non_exhausted_dst = "failed"\n',
            "",
        )
        spec_two = parse_and_validate_workflow_toml_wave1(
            toml_two_actions,
            workflow_id="builtin/prd-delivery-pipeline",
            is_builtin=True,
        )
        plan_two = compile_workflow_plan_wave1(
            spec_two, skill_bytes=SKILL_BYTES, model_catalog=self.catalog
        )
        run_id = self._admit_default_run(instance_name="inst-g2", plan=plan_two)
        step_id, tok, _ = self._advance_to_human_gate(run_id, ttl_us=60_000_000)
        now_us = self.clock.wall_us()

        # Undeclared action_id rejected without mutating workflow_steps
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_awakeables SET consumed_at_us = ? WHERE token_hash = ?",
                (now_us, tok),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_act:
                self.engine.consume_gate_in_tx(
                    conn,
                    run_id=run_id,
                    lane_key="main",
                    step_id=step_id,
                    awakeable_token_hash=tok,
                    action_id="request_changes",
                    now_us=now_us,
                )
            self.assertEqual(ctx_act.exception.code, "GATE_ACTION_NOT_DECLARED")

        # Expired awakeable rejected with ERR_AWAKEABLE_EXPIRED
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_awakeables SET consumed_at_us = ? WHERE token_hash = ?",
                (now_us, tok),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_exp:
                self.engine.consume_gate_in_tx(
                    conn,
                    run_id=run_id,
                    lane_key="main",
                    step_id=step_id,
                    awakeable_token_hash=tok,
                    action_id="approve",
                    now_us=now_us + 120_000_000,
                )
            self.assertEqual(ctx_exp.exception.code, ERR_AWAKEABLE_EXPIRED)

        # P3: mark_boot_barrier_completed does not partially mutate on invalid epoch
        orig_inc = self.engine.daemon_incarnation
        with self.assertRaises(WorkflowSchemaError):
            self.engine.mark_boot_barrier_completed(INCARNATION_B, 0)
        self.assertEqual(self.engine.daemon_incarnation, orig_inc)

        # P3: bool lease_epoch rejected by require_strict_int
        with self.assertRaises(WorkflowSchemaError):
            self.engine.apply_step_or_tool_result(
                run_id=run_id,
                step_id=step_id,
                lease_epoch=True,  # type: ignore[arg-type]
                grant_generation=1,
                outcome_code="lane_completed",
            )

        # P3: revoke_run_in_tx enforces degraded barrier
        self.degraded_port.hub_is_degraded = True
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowDegradedError):
                self.engine.revoke_run_in_tx(
                    conn, run_id=run_id, actor_id="op-alice", reason="test", now_us=now_us
                )
        self.degraded_port.hub_is_degraded = False


if __name__ == "__main__":
    unittest.main()
