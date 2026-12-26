"""Unit and adversarial tests for the Wave 1 event-sourced workflow statechart engine."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from oc_workflow import engine as engine_mod
from oc_workflow import store as store_mod
from oc_workflow.builtin_pipeline import stage_successor_step_inputs_from_store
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
    ERR_SNAPSHOT_INTEGRITY_FAILED,
    ERR_STALE_GRANT_GENERATION_OR_LEASE,
    ERR_STALE_SUPERVISOR_EPOCH,
    ERR_STORE_DEGRADED_HALT,
    ERR_UNSUPPORTED_ROLE,
    LeaseCheckUnavailableError,
    MaterializationError,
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
    DEFAULT_WAKE_GRACE_US,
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
from oc_workflow.spool import VerifyEvidence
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
        self.operator = Principal(
            role=Role.OPERATOR,
            identifier="op-alice",
            session_id="sess-1",
            channel="local_cli_attended",
        )
        self.dashboard_operator = Principal(
            role=Role.OPERATOR,
            identifier="op-alice",
            session_id="sess-dash",
            channel="dashboard_http",
        )
        self.orchestrator = Principal(
            role=Role.ORCHESTRATOR,
            identifier="orch-1",
            channel="orchestrator_mcp",
        )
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
                    allowed_resolver_role, on_timeout, created_at_us, expires_at_us, item_id
                ) VALUES (?, ?, 'main', ?, ?, 'OPERATOR_ONLY', ?, ?, ?, ?)
                """,
                (
                    token_hash,
                    run_id,
                    gate_step_id,
                    lane_seq,
                    on_timeout,
                    now_us,
                    now_us + ttl_us,
                    item_id,
                ),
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
                    spool_relpath, created_at_us, updated_at_us, gate_kind, audience_role
                ) VALUES (
                    ?, ?, ?, 'human_gate_async', 'normal',
                    50, 'operator', 'host_workflow_engine', ?, 'built-in',
                    1, ?, 'open', ?, 'main',
                    ?, 'Review PRD Gate', 'Review diff', '["approve","request_changes","reject"]', ?,
                    'gates/item/manifest.json', ?, ?, 'code_review', 'operator_only'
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
        degraded_params = self._make_params()
        with self.assertRaises(WorkflowDegradedError):
            self.engine.handle_dashboard_workflow_start(
                self.dashboard_operator,
                plan=self.plan,
                inputs=degraded_params,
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
            self.dashboard_operator,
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
            count = conn.execute("SELECT COUNT(*) AS cnt FROM workflow_runs").fetchone()["cnt"]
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
                self.dashboard_operator,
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
                self.dashboard_operator,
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
            snaps = conn.execute("SELECT COUNT(*) AS cnt FROM workflow_spec_snapshots").fetchone()["cnt"]
        self.assertEqual(snaps, 2)

    def test_flow_a_phase1_crash_leaves_non_dispatchable_admitted_staging_t1_14(self) -> None:
        orig_materialize = self.staging.materialize_and_verify

        def _crash_after_phase1(*args, **kwargs):
            raise SystemExit("simulated process crash after phase 1")

        self.staging.materialize_and_verify = _crash_after_phase1  # type: ignore[method-assign]
        try:
            with self.assertRaises(SystemExit):
                self._admit_default_run(instance_name="inst-crash")
        finally:
            self.staging.materialize_and_verify = orig_materialize  # type: ignore[method-assign]

        with self.store.read_conn() as conn:
            run = conn.execute(
                "SELECT run_id, status FROM workflow_runs WHERE instance_name = 'inst-crash'"
            ).fetchone()
            run_id = str(run["run_id"])
            lanes = conn.execute(
                "SELECT COUNT(*) AS cnt FROM workflow_lane_state WHERE run_id = ?", (run_id,)
            ).fetchone()["cnt"]
            steps = conn.execute(
                "SELECT COUNT(*) AS cnt FROM workflow_steps WHERE run_id = ?", (run_id,)
            ).fetchone()["cnt"]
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
            ).fetchone()["next_generation"]

        # 17th active run fails closed BEFORE minting or incrementing generation_seq
        with self.assertRaises(WorkflowPolicyError) as cap_ctx:
            self._admit_default_run(instance_name="inst-cap-16")
        self.assertEqual(cap_ctx.exception.code, ERR_MAX_ACTIVE_RUNS_EXCEEDED)
        with self.store.read_conn() as conn:
            gen_after = conn.execute(
                "SELECT next_generation FROM workflow_generation_seq WHERE id = 1"
            ).fetchone()["next_generation"]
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
                "SELECT COUNT(*) AS cnt FROM workflow_lane_leases WHERE owner_workflow_run_id = ?", (run_id,)
            ).fetchone()["cnt"]
        self.assertEqual(run["status"], "revoked")
        self.assertEqual(leases, 0)

    def test_back_edge_counts_on_exhausted_dst_and_max_spawns_t1_7(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-loop")
        # Round 1: implement_and_review (main.s1) -> safe_run_verify (main.s2) -> verify_failed -> implement_and_review (main.s3)
        d1 = self.engine.schedule_next_step(run_id=run_id)
        self.assertIsNotNone(d1)
        assert d1 is not None
        self.assertEqual(d1.step_id, "main.s1")
        tr1 = self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d1.step_id,
            lease_epoch=d1.lease_epoch,
            grant_generation=d1.grant_generation,
            outcome_code="lane_completed",
        )
        self.assertEqual(tr1.next_step_id, "main.s2")

        d2 = self.engine.schedule_next_step(run_id=run_id)
        self.assertIsNotNone(d2)
        assert d2 is not None
        self.assertEqual(d2.step_id, "main.s2")
        with self.assertRaises(WorkflowSchemaError) as ctx_req:
            self.engine.apply_step_or_tool_result(
                run_id=run_id,
                step_id=d2.step_id,
                lease_epoch=d2.lease_epoch,
                grant_generation=d2.grant_generation,
                outcome_code="verify_failed",
            )
        self.assertEqual(ctx_req.exception.code, "VERIFY_EVIDENCE_REQUIRED")
        ev1 = VerifyEvidence(
            exit_code=1,
            passed=False,
            base_commit_sha=BASE_SHA,
            candidate_commit_sha="b" * 40,
            candidate_tree_oid="c" * 40,
            output_excerpt="round-1 pytest failure",
        )
        tr2 = self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d2.step_id,
            lease_epoch=d2.lease_epoch,
            grant_generation=d2.grant_generation,
            outcome_code="verify_failed",
            verify_evidence=ev1,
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

        # Round 2: normal dispatch MUST refuse to lease main.s3 until committed verify feedback is staged
        with self.assertRaises(MaterializationError) as ctx_unmat:
            self.engine.schedule_next_step(run_id=run_id)
        self.assertEqual(ctx_unmat.exception.code, "STEP_INPUTS_NOT_MATERIALIZED")
        self.assertIsNone(self.engine.schedule_next_step())

        staged_s3 = stage_successor_step_inputs_from_store(
            store=self.store,
            state_root=self.state_dir,
            run_id=run_id,
            lane_key="main",
            successor_step_id="main.s3",
        )
        self.assertIsNotNone(staged_s3.feedback_sha256)

        d3 = self.engine.schedule_next_step(run_id=run_id)
        self.assertIsNotNone(d3)
        assert d3 is not None
        self.assertEqual(d3.step_id, "main.s3")
        self.assertEqual(d3.input_spool_relpath, "inputs/main/main.s3")
        self.assertEqual(d3.task_brief_sha256, staged_s3.task_brief_sha256)
        self.assertEqual(d3.feedback_sha256, staged_s3.feedback_sha256)
        self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d3.step_id,
            lease_epoch=d3.lease_epoch,
            grant_generation=d3.grant_generation,
            outcome_code="lane_completed",
        )
        d4 = self.engine.schedule_next_step(run_id=run_id)
        self.assertIsNotNone(d4)
        assert d4 is not None
        self.assertEqual(d4.step_id, "main.s4")
        ev2 = VerifyEvidence(
            exit_code=2,
            passed=False,
            base_commit_sha=BASE_SHA,
            candidate_commit_sha="d" * 40,
            candidate_tree_oid="e" * 40,
            output_excerpt="round-2 pytest failure",
        )
        tr4 = self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d4.step_id,
            lease_epoch=d4.lease_epoch,
            grant_generation=d4.grant_generation,
            outcome_code="verify_failed",
            verify_evidence=ev2,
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

        # Test MAX_STEPS_PER_RUN (64) settles cleanly to failed without rolling back step completion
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
        tr_cap = self.engine.apply_step_or_tool_result(
            run_id=run_cap,
            step_id=d1.step_id,
            lease_epoch=d1.lease_epoch,
            grant_generation=d1.grant_generation,
            outcome_code="lane_completed",
        )
        self.assertTrue(tr_cap.terminal)
        self.assertEqual(tr_cap.run_status, "failed")
        self.assertEqual(tr_cap.next_state_name, "failed")
        self.assertIsNone(tr_cap.next_step_id)
        with self.store.read_conn() as conn:
            cap_run = conn.execute(
                "SELECT status FROM workflow_runs WHERE run_id = ?", (run_cap,)
            ).fetchone()
            cap_step = conn.execute(
                "SELECT status, failure_reason FROM workflow_steps WHERE run_id = ? AND step_id = ?",
                (run_cap, d1.step_id),
            ).fetchone()
        self.assertEqual(cap_run["status"], "failed")
        self.assertEqual(cap_step["status"], "completed")
        self.assertEqual(cap_step["failure_reason"], ERR_MAX_STEPS_PER_RUN_EXCEEDED)

    def test_late_result_fence_rejects_stale_epoch_gen_and_post_lock_expiry_t1_9(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-fence", ttl_us=60_000_000)
        d1 = self.engine.schedule_next_step(run_id=run_id)
        assert d1 is not None
        with self.store.read_conn() as conn:
            seq_before = conn.execute(
                "SELECT last_event_seq FROM supervisor_meta WHERE id = 1"
            ).fetchone()["last_event_seq"]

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
            seq_after = conn.execute(
                "SELECT last_event_seq FROM supervisor_meta WHERE id = 1"
            ).fetchone()["last_event_seq"]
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
                outcome_code="lane_completed",
            )
        self.assertEqual(ctx.exception.code, ERR_UNSUPPORTED_ROLE)

        # Operator reconciles completed -> advances statechart, clears needs_reconcile, keeps lease_reconfirm_required!
        self.engine.reconcile_step(
            self.operator,
            run_id=run_id,
            step_id=d1.step_id,
            resolution_outcome="completed",
            evidence_digest=EVIDENCE_SHA,
            outcome_code="lane_completed",
            note="verified via host receipt",
        )
        with self.store.read_conn() as conn:
            run = conn.execute(
                "SELECT status, pause_reasons_json, state_version FROM workflow_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            lane = conn.execute(
                "SELECT current_state, active_step_id, lane_seq FROM workflow_lane_state WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            step = conn.execute(
                "SELECT status, outcome_code, output_digest FROM workflow_steps WHERE run_id = ? AND step_id = ?",
                (run_id, d1.step_id),
            ).fetchone()
            next_step = conn.execute(
                "SELECT status, state_name FROM workflow_steps WHERE run_id = ? AND step_id = 'main.s2'",
                (run_id,),
            ).fetchone()
            rec = conn.execute(
                "SELECT resolution, evidence_digest FROM step_reconciliations WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            verify_workflow_event_chain(conn, run_id=run_id)
            verify_audit_chain(conn)
        self.assertEqual(step["status"], "completed")
        self.assertEqual(step["outcome_code"], "lane_completed")
        self.assertEqual(step["output_digest"], EVIDENCE_SHA)
        self.assertEqual(lane["current_state"], "safe_run_verify")
        self.assertEqual(lane["active_step_id"], "main.s2")
        self.assertEqual(lane["lane_seq"], 2)
        self.assertEqual(next_step["status"], "pending")
        self.assertEqual(next_step["state_name"], "safe_run_verify")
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
                    expected_gate_kind="code_review",
                    verified_snapshot_pin=True,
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
                expected_gate_kind="code_review",
                verified_snapshot_pin=True,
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
                expected_gate_kind="code_review",
                verified_snapshot_pin=False,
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
                expected_gate_kind="code_review",
                verified_snapshot_pin=False,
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
            leases = conn.execute(
                "SELECT COUNT(*) AS cnt FROM workflow_lane_leases WHERE owner_workflow_run_id = ?",
                (run_id,),
            ).fetchone()["cnt"]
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
            seq_before = conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()["last_seq"]
        self.clock.advance_us(65_000_000)
        self.assertEqual(self.engine.check_gate_timeouts(), [tok_ok])
        with self.store.read_conn() as conn:
            it = conn.execute(
                "SELECT severity, snooze_until_us, item_revision, status FROM human_inbox_items WHERE item_id = ?",
                (item_ok,),
            ).fetchone()
            seq_after = conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()["last_seq"]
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
                    expected_gate_kind="code_review",
                    verified_snapshot_pin=False,
                )
            self.assertEqual(ctx_act.exception.code, "INVALID_ACTION_FOR_REVISION")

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
                    expected_gate_kind="code_review",
                    verified_snapshot_pin=True,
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


class TestGate2Regressions(_EngineTestBase):
    def test_s2_channel_boundary_and_actor_identifier_validation(self) -> None:
        params = self._make_params("inst-s2")
        conf = self._make_confirmation(self.plan, params)

        # dashboard_http rejected on admit_run_operator_cli
        with self.assertRaises(WorkflowAuthError) as ctx_dash:
            self.engine.admit_run_operator_cli(
                self.dashboard_operator,
                plan=self.plan,
                skill_bytes=SKILL_BYTES,
                run_parameters=params,
                requested_ttl_us=3_600_000_000,
                display_confirmation=conf,
            )
        self.assertEqual(ctx_dash.exception.code, "UNSUPPORTED_CHANNEL")

        # orchestrator_mcp rejected on admit_run_operator_cli (even with OPERATOR role)
        mcp_op = Principal(
            role=Role.OPERATOR,
            identifier="op-alice",
            session_id="sess-mcp",
            channel="orchestrator_mcp",
        )
        with self.assertRaises(WorkflowAuthError) as ctx_mcp:
            self.engine.admit_run_operator_cli(
                mcp_op,
                plan=self.plan,
                skill_bytes=SKILL_BYTES,
                run_parameters=params,
                requested_ttl_us=3_600_000_000,
                display_confirmation=conf,
            )
        self.assertEqual(ctx_mcp.exception.code, "UNSUPPORTED_CHANNEL")

        # orchestrator_mcp rejected on handle_dashboard_workflow_start
        with self.assertRaises(WorkflowAuthError) as ctx_dash_mcp:
            self.engine.handle_dashboard_workflow_start(
                mcp_op,
                plan=self.plan,
                inputs=params,
                requested_ttl_us=3_600_000_000,
            )
        self.assertEqual(ctx_dash_mcp.exception.code, "UNSUPPORTED_CHANNEL")

        # Invalid actor.identifier rejected on both entry points
        bad_actor = Principal(
            role=Role.OPERATOR,
            identifier="bad/actor\nid",
            channel="local_cli_attended",
        )
        with self.assertRaises(WorkflowSchemaError):
            self.engine.admit_run_operator_cli(
                bad_actor,
                plan=self.plan,
                skill_bytes=SKILL_BYTES,
                run_parameters=params,
                requested_ttl_us=3_600_000_000,
                display_confirmation=conf,
            )
        with self.assertRaises(WorkflowSchemaError):
            self.engine.handle_dashboard_workflow_start(
                bad_actor,
                plan=self.plan,
                inputs=params,
                requested_ttl_us=3_600_000_000,
            )

    def test_s4_flow_b_rejects_missing_lane_lease_on_bound_target(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-s4")
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_lane_state
                   SET target_addr = 'sandbox-s4', target_incarnation_id = 'inc-s4'
                 WHERE run_id = ? AND lane_key = 'main'
                """,
                (run_id,),
            )
        with self.assertRaises(WorkflowStaleError) as ctx:
            self.engine.schedule_next_step(run_id=run_id)
        self.assertEqual(ctx.exception.code, ERR_STALE_GRANT_GENERATION_OR_LEASE)

    def test_g1_reconcile_completed_outcome_validation_and_terminal_settlement(self) -> None:
        # 1. completed requires declared outcome_code
        run_c = self._admit_default_run(instance_name="inst-g1-comp")
        d1 = self.engine.schedule_next_step(run_id=run_c)
        self.assertIsNotNone(d1)
        assert d1 is not None
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = ?",
                (run_c, d1.step_id),
            )
        with self.assertRaises(WorkflowSchemaError) as ctx_miss:
            self.engine.reconcile_step(
                self.operator,
                run_id=run_c,
                step_id=d1.step_id,
                resolution_outcome="completed",
                evidence_digest=EVIDENCE_SHA,
            )
        self.assertEqual(ctx_miss.exception.code, "INVALID_RECONCILE_OUTCOME_CODE")

        with self.assertRaises(WorkflowSchemaError) as ctx_bad:
            self.engine.reconcile_step(
                self.operator,
                run_id=run_c,
                step_id=d1.step_id,
                resolution_outcome="completed",
                evidence_digest=EVIDENCE_SHA,
                outcome_code="verify_passed",
            )
        self.assertEqual(ctx_bad.exception.code, "INVALID_RECONCILE_OUTCOME_CODE")

        # 2. failed_terminal terminates run, cancels timers, supersedes gates, releases lease
        run_f = self._admit_default_run(instance_name="inst-g1-fail")
        df = self.engine.schedule_next_step(run_id=run_f)
        self.assertIsNotNone(df)
        assert df is not None
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = ?",
                (run_f, df.step_id),
            )
            conn.execute(
                """
                INSERT INTO workflow_timers (
                    timer_id, run_id, lane_key, fire_at_monotonic_offset, fire_at_wall_us,
                    kind, payload_json, status, suspended_at_us, created_at_us
                ) VALUES ('tmr-g1-fail', ?, 'main', 1000, ?, 'tick', '{}', 'pending', NULL, ?)
                """,
                (run_f, now_us + 60_000_000, now_us),
            )
        self.engine.reconcile_step(
            self.operator,
            run_id=run_f,
            step_id=df.step_id,
            resolution_outcome="failed_terminal",
            evidence_digest=EVIDENCE_SHA,
            note="step failed permanently",
        )
        with self.store.read_conn() as conn:
            rf = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_f,)).fetchone()
            tf = conn.execute("SELECT status FROM workflow_timers WHERE timer_id = 'tmr-g1-fail'").fetchone()
        self.assertEqual(rf["status"], "failed")
        self.assertEqual(tf["status"], "cancelled")
        grant_f = self.lease_port.get_grant(run_f)
        self.assertIsNotNone(grant_f)
        assert grant_f is not None
        self.assertTrue(grant_f.revoked)

        # 3. cancelled terminates run cleanly as cancelled
        run_x = self._admit_default_run(instance_name="inst-g1-cancel")
        dx = self.engine.schedule_next_step(run_id=run_x)
        self.assertIsNotNone(dx)
        assert dx is not None
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = ?",
                (run_x, dx.step_id),
            )
        self.engine.reconcile_step(
            self.operator,
            run_id=run_x,
            step_id=dx.step_id,
            resolution_outcome="cancelled",
            evidence_digest=EVIDENCE_SHA,
            note="operator cancelled",
        )
        with self.store.read_conn() as conn:
            rx = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_x,)).fetchone()
            sx = conn.execute(
                "SELECT status FROM workflow_steps WHERE run_id = ? AND step_id = ?",
                (run_x, dx.step_id),
            ).fetchone()
        self.assertEqual(rx["status"], "cancelled")
        self.assertEqual(sx["status"], "cancelled")

    def test_g1_max_attempts_enforcement_and_sole_reconcile_timer_awakeable_restore(self) -> None:
        # 1. requeue_pending rejected when attempt_no >= max_attempts
        run_ma = self._admit_default_run(instance_name="inst-g1-ma")
        d1 = self.engine.schedule_next_step(run_id=run_ma)
        self.assertIsNotNone(d1)
        assert d1 is not None
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_steps
                   SET status = 'uncertain_needs_reconcile', attempt_no = max_attempts
                 WHERE run_id = ? AND step_id = ?
                """,
                (run_ma, d1.step_id),
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_rq:
            self.engine.reconcile_step(
                self.operator,
                run_id=run_ma,
                step_id=d1.step_id,
                resolution_outcome="requeue_pending",
                evidence_digest=EVIDENCE_SHA,
            )
        self.assertEqual(ctx_rq.exception.code, "REQUEUE_DISALLOWED")

        # 2. Flow B refuses pending step with attempt_no >= max_attempts and settles cleanly to failed
        run_fb = self._admit_default_run(instance_name="inst-g1-fbma")
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_steps
                   SET attempt_no = max_attempts
                 WHERE run_id = ? AND step_id = 'main.s1'
                """,
                (run_fb,),
            )
        self.assertIsNone(self.engine.schedule_next_step(run_id=run_fb))
        with self.store.read_conn() as conn:
            r_fb = conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?", (run_fb,)).fetchone()
            s_fb = conn.execute(
                "SELECT status, failure_reason FROM workflow_steps WHERE run_id = ? AND step_id = 'main.s1'",
                (run_fb,),
            ).fetchone()
        self.assertEqual(r_fb["status"], "failed")
        self.assertEqual(s_fb["status"], "failed_terminal")
        self.assertEqual(s_fb["failure_reason"], "MAX_ATTEMPTS_EXCEEDED")

        # 3. Sole needs_reconcile transitioning paused -> running restores awakeable TTL & suspended timers
        run_res = self._admit_default_run(instance_name="inst-g1-restore")
        dr = self.engine.schedule_next_step(run_id=run_res)
        self.assertIsNotNone(dr)
        assert dr is not None
        pause_us = self.clock.wall_us()
        tok_hash = hashlib.sha256(b"tok-g1-restore").hexdigest()
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = ?",
                (run_res, dr.step_id),
            )
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["needs_reconcile"]',
                       paused_at_us = ?
                 WHERE run_id = ?
                """,
                (pause_us, run_res),
            )
            conn.execute(
                """
                INSERT INTO workflow_awakeables (
                    token_hash, run_id, lane_key, step_id, expected_lane_seq,
                    allowed_resolver_role, on_timeout, created_at_us, expires_at_us,
                    paused_remaining_ttl_us, item_id
                ) VALUES (?, ?, 'main', ?, 1, 'OPERATOR_ONLY', 'fail', ?, ?, ?, 'gate_g1_susp')
                """,
                (tok_hash, run_res, dr.step_id, pause_us, pause_us + 10_000_000, 45_000_000),
            )
            conn.execute(
                """
                INSERT INTO human_inbox_items (
                    item_id, content_digest, review_pin_v2_sha256, kind, severity,
                    priority_rank, owner_scope, source_kind, source_id, source_label,
                    lane_paused, awakeable_ref, status, workflow_run_id, lane_key,
                    step_id, title, summary_md, actions_json, expected_lane_seq,
                    spool_relpath, created_at_us, updated_at_us, gate_kind, audience_role
                ) VALUES (
                    'gate_g1_susp', ?, ?, 'human_gate_async', 'normal',
                    50, 'operator', 'host_workflow_engine', ?, 'built-in',
                    1, ?, 'open', ?, 'main',
                    ?, 'Gate', 'Summary', '[]', 1,
                    'gates/gate_g1_susp', ?, ?, 'code_review', 'operator_only'
                )
                """,
                ("a" * 64, "b" * 64, run_res, tok_hash, run_res, dr.step_id, pause_us, pause_us),
            )
            conn.execute(
                """
                INSERT INTO workflow_timers (
                    timer_id, run_id, lane_key, fire_at_monotonic_offset, fire_at_wall_us,
                    kind, payload_json, status, suspended_at_us, created_at_us
                ) VALUES ('tmr-g1-susp', ?, 'main', 1000, ?, 'tick', '{}', 'suspended', ?, ?)
                """,
                (run_res, pause_us + 5_000_000, pause_us, pause_us),
            )
        self.clock.advance_us(20_000_000)
        resume_us = self.clock.wall_us()
        self.engine.reconcile_step(
            self.operator,
            run_id=run_res,
            step_id=dr.step_id,
            resolution_outcome="requeue_pending",
            evidence_digest=EVIDENCE_SHA,
        )
        with self.store.read_conn() as conn:
            r_res = conn.execute(
                "SELECT status, pause_reasons_json FROM workflow_runs WHERE run_id = ?", (run_res,)
            ).fetchone()
            aw_res = conn.execute(
                "SELECT expires_at_us, paused_remaining_ttl_us FROM workflow_awakeables WHERE token_hash = ?",
                (tok_hash,),
            ).fetchone()
            tmr_res = conn.execute(
                "SELECT status, suspended_at_us, fire_at_wall_us FROM workflow_timers WHERE timer_id = 'tmr-g1-susp'"
            ).fetchone()
        self.assertEqual(r_res["status"], "running")
        self.assertEqual(r_res["pause_reasons_json"], "[]")
        self.assertEqual(aw_res["expires_at_us"], resume_us + 45_000_000)
        self.assertIsNone(aw_res["paused_remaining_ttl_us"])
        self.assertEqual(tmr_res["status"], "pending")
        self.assertIsNone(tmr_res["suspended_at_us"])
        self.assertEqual(tmr_res["fire_at_wall_us"], resume_us + DEFAULT_WAKE_GRACE_US)

        # 4. Sole needs_reconcile with tampered snapshot stays paused with ["digest_mismatch"]
        plan_tamper = self._compile_plan(skill_bytes=SKILL_BYTES_V2)
        run_tamp = self._admit_default_run(
            instance_name="inst-g1-tamper", plan=plan_tamper, skill_bytes=SKILL_BYTES_V2
        )
        dt = self.engine.schedule_next_step(run_id=run_tamp)
        self.assertIsNotNone(dt)
        assert dt is not None
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = ?",
                (run_tamp, dt.step_id),
            )
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["needs_reconcile"]',
                       paused_at_us = ?
                 WHERE run_id = ?
                """,
                (self.clock.wall_us(), run_tamp),
            )
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = '{}' WHERE workflow_plan_digest = ?",
                (plan_tamper.workflow_plan_digest,),
            )
        self.engine.reconcile_step(
            self.operator,
            run_id=run_tamp,
            step_id=dt.step_id,
            resolution_outcome="requeue_pending",
            evidence_digest=EVIDENCE_SHA,
        )
        with self.store.read_conn() as conn:
            r_tamp = conn.execute(
                "SELECT status, pause_reasons_json FROM workflow_runs WHERE run_id = ?", (run_tamp,)
            ).fetchone()
        self.assertEqual(r_tamp["status"], "paused")
        self.assertEqual(json.loads(r_tamp["pause_reasons_json"]), ["digest_mismatch"])

    def test_g2_head_of_line_skip_when_run1_has_active_human_input_lease(self) -> None:
        run_1 = self._admit_default_run(instance_name="inst-hol-1")
        self.clock.advance_us(1_000_000)
        run_2 = self._admit_default_run(instance_name="inst-hol-2")
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_lane_state
                   SET target_addr = 'sandbox-hol-1', target_incarnation_id = 'inc-hol-1'
                 WHERE run_id = ? AND lane_key = 'main'
                """,
                (run_1,),
            )
            conn.execute(
                """
                INSERT INTO workflow_lane_leases (
                    sandbox_addr, incarnation_id, owner_workflow_run_id,
                    is_exclusive, grant_generation, acquired_at_us
                ) VALUES ('sandbox-hol-1', 'inc-hol-1', ?, 1, 1, ?)
                """,
                (run_1, now_us),
            )
        # Human input lease active on Run 1's target
        self.lease_port.set_human_input_lease("sandbox-hol-1", "inc-hol-1", True)

        # Explicit run_id=run_1 still raises ERR_HUMAN_INPUT_LEASE_ACTIVE
        with self.assertRaises(WorkflowLeaseError) as ctx:
            self.engine.schedule_next_step(run_id=run_1)
        self.assertEqual(ctx.exception.code, ERR_HUMAN_INPUT_LEASE_ACTIVE)

        # Unfiltered schedule_next_step(run_id=None) skips Run 1 and schedules Run 2!
        dispatch = self.engine.schedule_next_step()
        self.assertIsNotNone(dispatch)
        assert dispatch is not None
        self.assertEqual(dispatch.run_id, run_2)

        # LeaseCheckUnavailableError still fails closed immediately even when run_id=None
        self.lease_port.human_input_lease_unavailable = True
        with self.assertRaises(LeaseCheckUnavailableError):
            self.engine.schedule_next_step()
        self.lease_port.human_input_lease_unavailable = False

    def test_g3_revocation_and_terminal_settlement_cancel_workflow_timers(self) -> None:
        # 1. Terminal settlement cancels pending & suspended timers
        run_term = self._admit_default_run(instance_name="inst-g3-term")
        d1 = self.engine.schedule_next_step(run_id=run_term)
        self.assertIsNotNone(d1)
        assert d1 is not None
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_timers (
                    timer_id, run_id, lane_key, fire_at_monotonic_offset, fire_at_wall_us,
                    kind, payload_json, status, suspended_at_us, created_at_us
                ) VALUES
                    ('tmr-term-1', ?, 'main', 1000, ?, 'tick', '{}', 'pending', NULL, ?),
                    ('tmr-term-2', ?, 'main', 2000, ?, 'tick', '{}', 'suspended', ?, ?)
                """,
                (run_term, now_us + 10_000, now_us, run_term, now_us + 20_000, now_us, now_us),
            )
        tr = self.engine.apply_step_or_tool_result(
            run_id=run_term,
            step_id=d1.step_id,
            lease_epoch=d1.lease_epoch,
            grant_generation=d1.grant_generation,
            outcome_code="lane_error",
        )
        self.assertTrue(tr.terminal)
        with self.store.read_conn() as conn:
            rows = conn.execute(
                "SELECT status, suspended_at_us FROM workflow_timers WHERE run_id = ?", (run_term,)
            ).fetchall()
        self.assertEqual([r["status"] for r in rows], ["cancelled", "cancelled"])
        self.assertEqual([r["suspended_at_us"] for r in rows], [None, None])

        # 2. revoke_run_in_tx cancels timers via unified store.revoke_run_in_tx
        run_rev = self._admit_default_run(instance_name="inst-g3-rev")
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_timers (
                    timer_id, run_id, lane_key, fire_at_monotonic_offset, fire_at_wall_us,
                    kind, payload_json, status, suspended_at_us, created_at_us
                ) VALUES ('tmr-rev-1', ?, 'main', 1000, ?, 'tick', '{}', 'pending', NULL, ?)
                """,
                (run_rev, now_us + 10_000, now_us),
            )
            self.engine.revoke_run_in_tx(
                conn, run_id=run_rev, actor_id="op-alice", reason="manual_revoke", now_us=now_us
            )
        with self.store.read_conn() as conn:
            tmr = conn.execute(
                "SELECT status FROM workflow_timers WHERE timer_id = 'tmr-rev-1'"
            ).fetchone()
        self.assertEqual(tmr["status"], "cancelled")

    def test_g4_escalation_preserves_critical_and_tx_and_result_validation(self) -> None:
        # 1. Escalation preserves 'critical' severity
        plan_esc = self._compile_plan(on_timeout="escalate", gate_ttl_s=60)
        run_crit = self._admit_default_run(
            instance_name="inst-g4-crit", plan=plan_esc, ttl_us=10_000_000_000
        )
        _, tok_crit, item_crit = self._advance_to_human_gate(
            run_crit, on_timeout="escalate", ttl_us=60_000_000
        )
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET severity = 'critical' WHERE item_id = ?",
                (item_crit,),
            )
        self.clock.advance_us(65_000_000)
        self.assertEqual(self.engine.check_gate_timeouts(), [tok_crit])
        with self.store.read_conn() as conn:
            it = conn.execute(
                "SELECT severity FROM human_inbox_items WHERE item_id = ?", (item_crit,)
            ).fetchone()
        self.assertEqual(it["severity"], "critical")

        # 2. apply_step_or_tool_result rejects invalid outcome_code and BiDi failure_reason
        with self.assertRaises(WorkflowSchemaError) as ctx_oc:
            self.engine.apply_step_or_tool_result(
                run_id=run_crit,
                step_id="main.s1",
                lease_epoch=1,
                grant_generation=1,
                outcome_code="BAD-OUTCOME!",
            )
        self.assertEqual(ctx_oc.exception.code, "INVALID_OUTCOME_CODE")

        with self.assertRaises(WorkflowSchemaError) as ctx_fr:
            self.engine.apply_step_or_tool_result(
                run_id=run_crit,
                step_id="main.s1",
                lease_epoch=1,
                grant_generation=1,
                outcome_code="lane_completed",
                failure_reason="bad\u202ereason",
            )
        self.assertEqual(ctx_fr.exception.code, "FORBIDDEN_CONTROL_OR_BIDI")

        # 3. consume_gate_in_tx and revoke_run_in_tx fail outside a transaction
        now_us = self.clock.wall_us()
        with self.assertRaises(WorkflowStoreError) as ctx_cg:
            self.engine.consume_gate_in_tx(
                self.store.conn,
                run_id=run_crit,
                lane_key="main",
                step_id="main.s3",
                awakeable_token_hash=tok_crit,
                action_id="approve",
                now_us=now_us,
                expected_gate_kind="code_review",
                verified_snapshot_pin=True,
            )
        self.assertEqual(ctx_cg.exception.code, "TRANSACTION_REQUIRED")

        with self.assertRaises(WorkflowStoreError) as ctx_rv:
            self.engine.revoke_run_in_tx(
                self.store.conn,
                run_id=run_crit,
                actor_id="op-alice",
                reason="outside_tx",
                now_us=now_us,
            )
        self.assertEqual(ctx_rv.exception.code, "TRANSACTION_REQUIRED")

    def test_rev_p2_non_ascii_snapshot_parity_fails_with_store_error(self) -> None:
        self._admit_default_run(instance_name="inst-nonascii-1")
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_spec_snapshots
                   SET plan_json = '{"tamper":"café"}'
                 WHERE workflow_plan_digest = ?
                """,
                (self.plan.workflow_plan_digest,),
            )
        with self.assertRaises(WorkflowStoreError) as ctx_json:
            self._admit_default_run(instance_name="inst-nonascii-2")
        self.assertEqual(ctx_json.exception.code, ERR_SNAPSHOT_INTEGRITY_FAILED)

        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_spec_snapshots
                   SET spec_digest = ?
                 WHERE workflow_plan_digest = ?
                """,
                ("é" * 64, self.plan.workflow_plan_digest),
            )
        with self.assertRaises(WorkflowStoreError) as ctx_spec:
            self._admit_default_run(instance_name="inst-nonascii-3")
        self.assertEqual(ctx_spec.exception.code, ERR_SNAPSHOT_INTEGRITY_FAILED)

    def test_rev_p2_multi_lane_terminal_settlement_and_non_active_reconcile(self) -> None:
        # 1. Multi-lane terminal settlement cancels other lanes' leased steps & preserves uncertain steps
        run_ml = self._admit_default_run(instance_name="inst-ml-term")
        d1 = self.engine.schedule_next_step(run_id=run_ml)
        self.assertIsNotNone(d1)
        assert d1 is not None
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_lane_state (
                    run_id, lane_key, current_state, active_step_id, lane_seq,
                    spawns_used, iteration_counts_json, status, updated_at_us
                ) VALUES
                    (?, 'lane_b', 'safe_run_verify', 'lane_b.s1', 1, 0, '{}', 'active', ?),
                    (?, 'lane_c', 'implement_and_review', 'lane_c.s1', 1, 0, '{}', 'active', ?)
                """,
                (run_ml, now_us, run_ml, now_us),
            )
            conn.execute(
                """
                INSERT INTO workflow_steps (
                    run_id, step_id, lane_key, step_order, state_name, step_kind,
                    effects_json, side_effecting, max_attempts, status,
                    attempt_no, lease_epoch, grant_generation, updated_at_us
                ) VALUES
                    (?, 'lane_b.s1', 'lane_b', 1, 'safe_run_verify', 'execute', '["run_safe_verify"]',
                     0, 3, 'leased', 1, 1, 1, ?),
                    (?, 'lane_c.s1', 'lane_c', 1, 'implement_and_review', 'execute', '["spawn_lane"]',
                     1, 3, 'uncertain_needs_reconcile', 1, 1, 1, ?)
                """,
                (run_ml, now_us, run_ml, now_us),
            )
            conn.execute(
                """
                INSERT INTO workflow_lane_leases (
                    sandbox_addr, incarnation_id, owner_workflow_run_id,
                    is_exclusive, grant_generation, acquired_at_us
                ) VALUES ('sb-ml', 'inc-ml', ?, 1, 1, ?)
                """,
                (run_ml, now_us),
            )
        tr = self.engine.apply_step_or_tool_result(
            run_id=run_ml,
            step_id=d1.step_id,
            lease_epoch=d1.lease_epoch,
            grant_generation=d1.grant_generation,
            outcome_code="lane_error",
        )
        self.assertTrue(tr.terminal)
        with self.store.read_conn() as conn:
            lanes = conn.execute(
                "SELECT lane_key, status FROM workflow_lane_state WHERE run_id = ? ORDER BY lane_key",
                (run_ml,),
            ).fetchall()
            sb = conn.execute(
                "SELECT status FROM workflow_steps WHERE run_id = ? AND step_id = 'lane_b.s1'",
                (run_ml,),
            ).fetchone()
            sc = conn.execute(
                "SELECT status FROM workflow_steps WHERE run_id = ? AND step_id = 'lane_c.s1'",
                (run_ml,),
            ).fetchone()
            lease_cnt = conn.execute(
                "SELECT COUNT(*) AS cnt FROM workflow_lane_leases WHERE owner_workflow_run_id = ?",
                (run_ml,),
            ).fetchone()["cnt"]
        self.assertEqual([(r["lane_key"], r["status"]) for r in lanes], [("lane_b", "failed"), ("lane_c", "failed"), ("main", "failed")])
        self.assertEqual(sb["status"], "cancelled")
        self.assertEqual(sc["status"], "uncertain_needs_reconcile")
        self.assertEqual(lease_cnt, 0)

        # 2. Non-active step reconcile: requeue_pending rejected; completed does not clobber active step
        run_na = self._admit_default_run(instance_name="inst-nonactive-rec")
        dna1 = self.engine.schedule_next_step(run_id=run_na)
        self.assertIsNotNone(dna1)
        assert dna1 is not None
        self.engine.apply_step_or_tool_result(
            run_id=run_na,
            step_id=dna1.step_id,
            lease_epoch=dna1.lease_epoch,
            grant_generation=dna1.grant_generation,
            outcome_code="lane_completed",
        )
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = 'main.s1'",
                (run_na,),
            )
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["needs_reconcile"]',
                       paused_at_us = ?
                 WHERE run_id = ?
                """,
                (self.clock.wall_us(), run_na),
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_na:
            self.engine.reconcile_step(
                self.operator,
                run_id=run_na,
                step_id="main.s1",
                resolution_outcome="requeue_pending",
                evidence_digest=EVIDENCE_SHA,
            )
        self.assertEqual(ctx_na.exception.code, "REQUEUE_DISALLOWED")

        self.engine.reconcile_step(
            self.operator,
            run_id=run_na,
            step_id="main.s1",
            resolution_outcome="completed",
            evidence_digest=EVIDENCE_SHA,
            outcome_code="lane_completed",
        )
        with self.store.read_conn() as conn:
            lane_na = conn.execute(
                "SELECT current_state, active_step_id, lane_seq FROM workflow_lane_state WHERE run_id = ? AND lane_key = 'main'",
                (run_na,),
            ).fetchone()
            run_na_row = conn.execute(
                "SELECT status, pause_reasons_json FROM workflow_runs WHERE run_id = ?", (run_na,)
            ).fetchone()
        self.assertEqual(lane_na["current_state"], "safe_run_verify")
        self.assertEqual(lane_na["active_step_id"], "main.s2")
        self.assertEqual(lane_na["lane_seq"], 2)
        self.assertEqual(run_na_row["status"], "running")
        self.assertEqual(run_na_row["pause_reasons_json"], "[]")

    def test_rev_p3_reconcile_completed_unpause_restore_and_expired_run1_hol(self) -> None:
        # (a) reconcile_step(completed) on sole ["needs_reconcile"] advances statechart + unpauses + restores awakeables/timers
        run_rc = self._admit_default_run(instance_name="inst-rec-comp-unpause")
        d1 = self.engine.schedule_next_step(run_id=run_rc)
        self.assertIsNotNone(d1)
        assert d1 is not None
        pause_us = self.clock.wall_us()
        tok_hash = hashlib.sha256(b"tok-rec-comp-unpause").hexdigest()
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = ?",
                (run_rc, d1.step_id),
            )
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["needs_reconcile"]',
                       paused_at_us = ?
                 WHERE run_id = ?
                """,
                (pause_us, run_rc),
            )
            conn.execute(
                """
                INSERT INTO workflow_steps (
                    run_id, step_id, lane_key, step_order, state_name, step_kind,
                    effects_json, side_effecting, status, updated_at_us
                ) VALUES (?, 'main.s99', 'main', 99, 'prd_human_review', 'await_human_gate',
                          '["post_human_gate"]', 0, 'awaiting_gate', ?)
                """,
                (run_rc, pause_us),
            )
            conn.execute(
                """
                INSERT INTO workflow_awakeables (
                    token_hash, run_id, lane_key, step_id, expected_lane_seq,
                    allowed_resolver_role, on_timeout, created_at_us, expires_at_us,
                    paused_remaining_ttl_us, item_id
                ) VALUES (?, ?, 'main', 'main.s99', 99, 'OPERATOR_ONLY', 'fail', ?, ?, ?, 'gate_rec_comp')
                """,
                (tok_hash, run_rc, pause_us, pause_us + 10_000_000, 30_000_000),
            )
            conn.execute(
                """
                INSERT INTO human_inbox_items (
                    item_id, content_digest, review_pin_v2_sha256, kind, severity,
                    priority_rank, owner_scope, source_kind, source_id, source_label,
                    lane_paused, awakeable_ref, status, workflow_run_id, lane_key,
                    step_id, title, summary_md, actions_json, expected_lane_seq,
                    spool_relpath, created_at_us, updated_at_us, gate_kind, audience_role
                ) VALUES (
                    'gate_rec_comp', ?, ?, 'human_gate_async', 'normal',
                    50, 'operator', 'host_workflow_engine', ?, 'built-in',
                    1, ?, 'open', ?, 'main',
                    'main.s99', 'Gate', 'Summary', '[]', 99,
                    'gates/gate_rec_comp', ?, ?, 'code_review', 'operator_only'
                )
                """,
                ("a" * 64, "b" * 64, run_rc, tok_hash, run_rc, pause_us, pause_us),
            )
            conn.execute(
                """
                INSERT INTO workflow_timers (
                    timer_id, run_id, lane_key, fire_at_monotonic_offset, fire_at_wall_us,
                    kind, payload_json, status, suspended_at_us, created_at_us
                ) VALUES ('tmr-rec-comp', ?, 'main', 1000, ?, 'tick', '{}', 'suspended', ?, ?)
                """,
                (run_rc, pause_us + 1_000_000, pause_us, pause_us),
            )
        self.clock.advance_us(15_000_000)
        resume_us = self.clock.wall_us()
        self.engine.reconcile_step(
            self.operator,
            run_id=run_rc,
            step_id=d1.step_id,
            resolution_outcome="completed",
            evidence_digest=EVIDENCE_SHA,
            outcome_code="lane_completed",
        )
        with self.store.read_conn() as conn:
            rr = conn.execute(
                "SELECT status, pause_reasons_json FROM workflow_runs WHERE run_id = ?", (run_rc,)
            ).fetchone()
            lr = conn.execute(
                "SELECT current_state, active_step_id FROM workflow_lane_state WHERE run_id = ?", (run_rc,)
            ).fetchone()
            aw = conn.execute(
                "SELECT expires_at_us, paused_remaining_ttl_us FROM workflow_awakeables WHERE token_hash = ?",
                (tok_hash,),
            ).fetchone()
            tmr = conn.execute(
                "SELECT status, suspended_at_us, fire_at_wall_us FROM workflow_timers WHERE timer_id = 'tmr-rec-comp'"
            ).fetchone()
        self.assertEqual(rr["status"], "running")
        self.assertEqual(rr["pause_reasons_json"], "[]")
        self.assertEqual(lr["current_state"], "safe_run_verify")
        self.assertEqual(lr["active_step_id"], "main.s2")
        self.assertEqual(aw["expires_at_us"], resume_us + 30_000_000)
        self.assertIsNone(aw["paused_remaining_ttl_us"])
        self.assertEqual(tmr["status"], "pending")
        self.assertIsNone(tmr["suspended_at_us"])
        self.assertEqual(tmr["fire_at_wall_us"], resume_us + DEFAULT_WAKE_GRACE_US)

        # (b) schedule_next_step(run_id=None) revokes expired Run 1 cleanly and schedules Run 2 on next call
        # Clean up run_rc first so only run_exp1 and run_ok2 are pending
        with self.store.write_tx() as conn:
            self.engine.revoke_run_in_tx(
                conn, run_id=run_rc, actor_id="op-alice", reason="cleanup", now_us=self.clock.wall_us()
            )
        run_exp1 = self._admit_default_run(instance_name="inst-exp-hol1", ttl_us=30_000_000)
        self.clock.advance_us(10_000_000)
        run_ok2 = self._admit_default_run(instance_name="inst-exp-hol2", ttl_us=300_000_000)
        self.clock.advance_us(30_000_000)

        with self.assertRaises(WorkflowLeaseError) as ctx_exp:
            self.engine.schedule_next_step()
        self.assertEqual(ctx_exp.exception.code, ERR_LEASE_EXPIRED_REVOKE_REQUIRED)
        with self.store.read_conn() as conn:
            r1_row = conn.execute(
                "SELECT status FROM workflow_runs WHERE run_id = ?", (run_exp1,)
            ).fetchone()
        self.assertEqual(r1_row["status"], "revoked")

        d_ok2 = self.engine.schedule_next_step()
        self.assertIsNotNone(d_ok2)
        assert d_ok2 is not None
        self.assertEqual(d_ok2.run_id, run_ok2)


class TestEngineRefusalEdges(_EngineTestBase):
    """Refusals and races that the flow tests above do not reach."""

    def code(self, error_type, call, *args, **kwargs):
        with self.assertRaises(error_type) as raised:
            call(*args, **kwargs)
        return raised.exception.code

    def admit(self, actor=None, **changes):
        params = self._make_params(changes.pop("instance_name", "crew-edge"))
        values = {"plan": self.plan, "skill_bytes": SKILL_BYTES, "run_parameters": params,
                  "requested_ttl_us": 3_600_000_000, "display_confirmation": self._make_confirmation(self.plan, params)}
        values.update(changes)
        return self.engine.admit_run_operator_cli(actor or self.operator, **values)

    def test_admission_checks_role_autonomy_and_skill_before_any_write(self) -> None:
        self.assertEqual(self.code(WorkflowAuthError, self.admit, self.orchestrator), ERR_UNSUPPORTED_ROLE)
        self.assertEqual(self.code(WorkflowSchemaError, self.admit, autonomy="free"), "INVALID_AUTONOMY")
        self.assertEqual(self.code(WorkflowStoreError, self.admit, skill_bytes=b"other"),
                         "STAGED_SKILL_SHA256_MISMATCH")
        self.assertEqual(self.code(WorkflowAuthError, self.admit, display_confirmation=None),
                         ERR_OPERATOR_RECONFIRM_REQUIRED)
        with self.store.read_conn() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) AS cnt FROM workflow_runs").fetchone()["cnt"], 0)

    def staging_hook(self, during):
        original = self.staging.materialize_and_verify

        def hooked(*args, **kwargs):
            result = original(*args, **kwargs)
            during()
            return result

        self.staging.materialize_and_verify = hooked  # type: ignore[method-assign]
        self.addCleanup(setattr, self.staging, "materialize_and_verify", original)

    def test_promotion_refuses_a_run_that_left_staging_meanwhile(self) -> None:
        self.staging_hook(lambda: self.store.conn.execute(
            "UPDATE workflow_runs SET status = 'cancelled' WHERE status = 'admitted_staging'"))
        self.assertEqual(self.code(WorkflowStoreError, self.admit), "RUN_NOT_IN_ADMITTED_STAGING")
        with self.store.read_conn() as conn:
            run = conn.execute("SELECT run_id, status FROM workflow_runs").fetchone()
        self.assertEqual(run["status"], "cancelled")
        # The run was not in staging any more, so the failure path left its lease alone.
        self.assertFalse(self.lease_port.get_grant(run["run_id"]).revoked)  # type: ignore[union-attr]

    def test_promotion_refuses_when_the_compare_and_set_changes_nothing(self) -> None:
        self.staging_hook(lambda: self.store.conn.execute(
            "CREATE TEMP TRIGGER hold_staging BEFORE UPDATE OF status ON main.workflow_runs "
            "WHEN NEW.status = 'running' BEGIN SELECT RAISE(IGNORE); END"))
        try:
            self.assertEqual(self.code(WorkflowStoreError, self.admit), "PROMOTE_RUNNING_CAS_FAILED")
        finally:
            self.store.conn.execute("DROP TRIGGER IF EXISTS temp.hold_staging")

    def test_ship_lane_input_prechecks_decide_whether_a_step_may_lease(self) -> None:
        verify = self.engine._verify_ship_lane_inputs_for_lease_in_tx
        later = {"step_id": "s2", "step_order": 2}
        first = {"step_id": "s1", "step_order": 1}
        self.assertEqual(verify(None, run_id="r", lane_key="main", step=later, explicit_run_id=None, prechecks={}),
                         (False, None))
        with self.assertRaises(MaterializationError):
            verify(None, run_id="r", lane_key="main", step=later, explicit_run_id="r", prechecks={})
        failure = WorkflowStoreError("SPOOL_UNREADABLE", "no")
        with self.assertRaises(WorkflowStoreError):
            verify(None, run_id="r", lane_key="main", step=first, explicit_run_id=None,
                   prechecks={("r", "main", "s1"): (None, failure)})
        stamp = object()
        with mock.patch.object(engine_mod, "verify_step_inputs_unchanged_in_tx") as unchanged:
            self.assertEqual(verify("conn", run_id="r", lane_key="main", step=first, explicit_run_id=None,
                                    prechecks={("r", "main", "s1"): (stamp, None)}), (True, stamp))
        unchanged.assert_called_once_with("conn", stamp)

    def uncertain_step(self, instance_name, *, run_status="running", clear_idempotency=False):
        run_id = self._admit_default_run(instance_name=instance_name)
        dispatch = self.engine.schedule_next_step(run_id=run_id)
        assert dispatch is not None
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_steps SET status = 'uncertain_needs_reconcile' WHERE run_id = ? AND step_id = ?",
                         (run_id, dispatch.step_id))
            conn.execute("UPDATE workflow_runs SET status = ? WHERE run_id = ?", (run_status, run_id))
            if clear_idempotency:
                conn.execute("UPDATE workflow_steps SET idempotency_key = NULL WHERE run_id = ? AND step_id = ?",
                             (run_id, dispatch.step_id))
        return run_id, dispatch.step_id

    def reconcile(self, run_id, step_id, resolution, **extra):
        self.engine.reconcile_step(self.operator, run_id=run_id, step_id=step_id, resolution_outcome=resolution,
                                   evidence_digest=EVIDENCE_SHA, **extra)

    def step_status(self, run_id, step_id):
        with self.store.read_conn() as conn:
            return conn.execute("SELECT status FROM workflow_steps WHERE run_id = ? AND step_id = ?",
                                (run_id, step_id)).fetchone()["status"]

    def test_reconcile_refuses_unknown_resolutions_codes_steps_and_lanes(self) -> None:
        run_id, step_id = self.uncertain_step("inst-rec-refuse")
        self.assertEqual(self.code(WorkflowSchemaError, self.reconcile, run_id, step_id, "forget"),
                         "INVALID_RECONCILE_RESOLUTION")
        self.assertEqual(self.code(WorkflowSchemaError, self.reconcile, run_id, step_id, "completed",
                                   outcome_code="1-not-a-field"), "INVALID_RECONCILE_OUTCOME_CODE")
        self.assertEqual(self.code(WorkflowPolicyError, self.reconcile, run_id, "main.s9", "cancelled"),
                         "STEP_NOT_UNCERTAIN")
        conn = self.store.conn
        conn.execute("PRAGMA foreign_keys = OFF")
        try:
            conn.execute("UPDATE workflow_steps SET lane_key = 'ghost' WHERE run_id = ? AND step_id = ?",
                         (run_id, step_id))
        finally:
            conn.execute("PRAGMA foreign_keys = ON")
        self.assertEqual(self.code(WorkflowStoreError, self.reconcile, run_id, step_id, "cancelled"),
                         "LANE_NOT_FOUND")

    def test_reconciling_a_step_of_a_finished_run_records_it_without_moving_the_run(self) -> None:
        for resolution in ("completed", "cancelled"):
            run_id, step_id = self.uncertain_step(f"inst-rec-done-{resolution}", run_status="cancelled")
            self.reconcile(run_id, step_id, resolution, outcome_code="lane_completed")
            self.assertNotEqual(self.step_status(run_id, step_id), "uncertain_needs_reconcile")
        run_id, step_id = self.uncertain_step("inst-rec-done-requeue", run_status="cancelled")
        self.assertEqual(self.code(WorkflowPolicyError, self.reconcile, run_id, step_id, "requeue_pending"),
                         "REQUEUE_DISALLOWED")

    def test_reconciled_completion_may_settle_the_run_or_leave_it_running(self) -> None:
        run_id, step_id = self.uncertain_step("inst-rec-terminal")
        self.reconcile(run_id, step_id, "completed", outcome_code="lane_error")
        with self.store.read_conn() as conn:
            self.assertEqual(conn.execute("SELECT status FROM workflow_runs WHERE run_id = ?",
                                          (run_id,)).fetchone()["status"], "failed")
        # A step that never got an idempotency key is still reconciled; the run keeps going.
        run_id, step_id = self.uncertain_step("inst-rec-nokey", clear_idempotency=True)
        self.reconcile(run_id, step_id, "completed", outcome_code="lane_completed")
        self.assertEqual(self.step_status(run_id, step_id), "completed")

    def test_results_are_fenced_to_the_live_lease_step_and_lane(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-fence")
        dispatch = self.engine.schedule_next_step(run_id=run_id)
        assert dispatch is not None

        def apply(**changes):
            values = {"run_id": run_id, "step_id": dispatch.step_id, "lease_epoch": dispatch.lease_epoch,
                      "grant_generation": dispatch.grant_generation, "outcome_code": "lane_completed"}
            values.update(changes)
            return self.engine.apply_step_or_tool_result(**values)

        stale = ERR_STALE_GRANT_GENERATION_OR_LEASE
        self.assertEqual(self.code(WorkflowStaleError, apply, run_id="wfrun_absent"), stale)
        self.assertEqual(self.code(WorkflowStaleError, apply, step_id="main.s9"), stale)
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_lane_state SET active_step_id = 'main.s9' WHERE run_id = ?", (run_id,))
        self.assertEqual(self.code(WorkflowStaleError, apply), stale)
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_lane_state SET active_step_id = ? WHERE run_id = ?",
                         (dispatch.step_id, run_id))
            conn.execute("UPDATE workflow_steps SET idempotency_key = NULL WHERE run_id = ? AND step_id = ?",
                         (run_id, dispatch.step_id))
        # A leased step without an idempotency key still records its result.
        self.assertEqual(apply().next_state_name, "safe_run_verify")
        later = self.engine.schedule_next_step(run_id=run_id)
        assert later is not None
        self.lease_port.revoke_lease(self.operator, run_id, "operator stop")
        self.assertEqual(self.code(WorkflowStaleError, apply, step_id=later.step_id, outcome_code="verify_passed"),
                         stale)

    def test_gate_actions_must_match_the_stored_plan(self) -> None:
        verify = self.engine.verify_gate_plan_and_state_in_tx
        gate = {"name": "gate", "shape": "human_gate_async", "require_commit_pin": True,
                "actions": ["approve", "reject"]}
        body = {"states": [gate, {"name": "lane", "shape": "ship_lane"},
                           {"name": "rework", "shape": "ship_lane", "terminal": False}],
                "transitions": [{"src": "gate", "when": "gate_reject", "dst": "rework"}]}
        changed, invalid = engine_mod.ERR_TARGET_CHANGED, engine_mod.ERR_INVALID_ACTION_FOR_REVISION

        def call(state="gate", action="reject", kind="code_review", pin=True):
            with mock.patch.object(engine_mod, "_load_plan_body_in_tx", return_value=body):
                return verify(None, run={}, step={"state_name": state}, action_id=action, expected_gate_kind=kind,
                              verified_snapshot_pin=pin)

        for kwargs, error_type, code in (({"kind": "other"}, WorkflowPolicyError, changed),
                                         ({"pin": 1}, WorkflowPolicyError, changed),
                                         ({"state": "absent"}, WorkflowStoreError, ERR_SNAPSHOT_INTEGRITY_FAILED),
                                         ({"state": "lane"}, WorkflowPolicyError, changed),
                                         ({"action": "approve"}, WorkflowPolicyError, invalid),
                                         ({}, WorkflowPolicyError, invalid)):
            with self.subTest(**kwargs):
                self.assertEqual(self.code(error_type, call, **kwargs), code)

    def test_gate_consumption_refuses_an_unknown_action(self) -> None:
        conn = mock.Mock(in_transaction=True)
        self.assertEqual(self.code(WorkflowSchemaError, self.engine.consume_gate_in_tx, conn, run_id="r", lane_key="main", step_id="s",
                                   awakeable_token_hash="a" * 64, action_id="merge", now_us=1,
                                   expected_gate_kind="code_review", verified_snapshot_pin=True),
                         "INVALID_GATE_ACTION")

    def test_scheduling_skips_candidates_that_cannot_be_leased(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-sched")
        none_conn = mock.Mock()
        none_conn.execute.return_value = mock.Mock(fetchone=lambda: None)
        self.assertEqual(self.engine._try_schedule_single_candidate_in_tx(
            none_conn, candidate={"run_id": run_id, "lane_key": "main", "step_id": "main.s1"},
            explicit_run_id=None, decision_now_us=1, prechecks={}), (None, None))
        conn = self.store.conn
        conn.execute("CREATE TEMP TRIGGER hold_lease BEFORE UPDATE OF status ON main.workflow_steps "
                     "WHEN NEW.status = 'leased' BEGIN SELECT RAISE(IGNORE); END")
        try:
            self.assertIsNone(self.engine.schedule_next_step(run_id=run_id))
        finally:
            conn.execute("DROP TRIGGER IF EXISTS temp.hold_lease")
        with self.store.read_conn() as read:
            run = read.execute("SELECT * FROM workflow_runs WHERE run_id = ?", (run_id,)).fetchone()
            self.engine._verify_run_lease_in_tx(read, run, now_us=self.clock.wall_us(),
                                                boottime_us=self.clock.boottime_us(), boot_id=self.clock.boot_id())

    def test_a_lease_without_reviewer_feedback_records_only_the_task_inputs(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-nofeedback")
        stamp = mock.Mock(spool_relpath="steps/in.json", task_brief_sha256="b" * 64, feedback_sha256=None)
        with mock.patch.object(self.engine, "_verify_ship_lane_inputs_for_lease_in_tx", return_value=(True, stamp)), \
                mock.patch.object(engine_mod, "close_step_input_stamp"):
            dispatch = self.engine.schedule_next_step(run_id=run_id)
        assert dispatch is not None
        with self.store.read_conn() as conn:
            payload = json.loads(conn.execute(
                "SELECT payload_json FROM workflow_event_log WHERE event_type = 'step_leased' AND run_id = ?",
                (run_id,)).fetchone()["payload_json"])
        self.assertEqual(payload["task_brief_sha256"], "b" * 64)
        self.assertNotIn("feedback_sha256", payload)

    def test_prechecks_skip_unreadable_plans_and_close_stamps_on_failure(self) -> None:
        first = self._admit_default_run(instance_name="inst-pre-1")
        self._admit_default_run(instance_name="inst-pre-2")
        stamp = object()
        with mock.patch.object(engine_mod, "precheck_step_inputs_for_dispatch",
                               side_effect=[stamp, RuntimeError("probe crashed")]), \
                mock.patch.object(engine_mod, "close_step_input_stamp") as close:
            with self.assertRaises(RuntimeError):
                self.engine._precheck_schedule_candidates(run_id=None)
        close.assert_called_once_with(stamp)
        # A step whose state the stored plan does not declare is skipped, not prechecked.
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_steps SET state_name = 'ghost' WHERE run_id = ?", (first,))
        self.assertEqual(self.engine._precheck_schedule_candidates(run_id=first), {})

    def test_an_outcome_without_a_transition_fails_the_run(self) -> None:
        body = {"states": [], "transitions": []}
        with mock.patch.object(engine_mod, "_load_plan_body_in_tx", return_value=body), \
                mock.patch.object(self.engine, "_settle_terminal_run_in_tx", return_value="settled") as settle:
            result = self.engine._advance_statechart_in_tx(
                None, run={"run_id": "r"}, lane={"lane_key": "main", "iteration_counts_json": "{}"},
                completed_step_id="s", state_name="gate", outcome_code="unknown", now_us=1)
        self.assertEqual(result, "settled")
        self.assertEqual(settle.call_args.kwargs["terminal_status"], "failed")

    def test_timeouts_skip_awakeables_whose_run_lane_or_plan_moved_on(self) -> None:
        process = self.engine._process_expired_awakeable_in_tx
        aw = {"run_id": "r", "token_hash": "t", "lane_key": "main", "step_id": "s"}

        def rows(*answers):
            conn = mock.Mock()
            conn.execute.side_effect = [mock.Mock(fetchone=lambda value=value: value) for value in answers]
            return conn

        running = {"status": "running"}
        self.assertIsNone(process(rows(None), aw, now_us=1))
        with mock.patch.object(self.engine, "_is_run_lease_active_in_tx", return_value=True):
            self.assertIsNone(process(rows(running, None, None), aw, now_us=1))
            with mock.patch.object(engine_mod, "_awakeable_lane_step_matches", return_value=True), \
                    mock.patch.object(engine_mod, "_load_plan_body_in_tx",
                                      side_effect=WorkflowStoreError("SNAPSHOT_INTEGRITY_FAILED", "x")):
                self.assertIsNone(process(rows(running, {}, {}), aw, now_us=1))

    def test_timeout_writes_report_nothing_when_their_compare_and_set_misses(self) -> None:
        missed = mock.Mock()
        missed.execute.return_value = mock.Mock(rowcount=0)
        with mock.patch.object(engine_mod, "_load_plan_body_in_tx",
                               return_value={"states": [{"name": "gate", "ttl_s": 60}]}):
            self.assertFalse(self.engine._escalate_awakeable_in_tx(
                missed, run={}, aw={"token_hash": "t", "run_id": "r", "lane_key": "main", "step_id": "s"},
                step={"state_name": "gate"}, now_us=1))
        self.assertFalse(self.engine._expire_awakeable_in_tx(
            missed, run={"run_id": "r"}, lane={}, step={"step_id": "s"}, token_hash="t",
            outcome_code="gate_timeout_fail", step_status="failed_terminal", reason="gate_timeout", now_us=1))

    def test_escalation_without_a_changed_item_does_not_bump_the_inbox(self) -> None:
        item = {"item_id": "i", "item_revision": 1}

        def execute(sql, *_):
            if "UPDATE workflow_awakeables" in sql:
                return mock.Mock(rowcount=1)
            if "SELECT * FROM human_inbox_items" in sql:
                return mock.Mock(fetchall=lambda: [item])
            return mock.Mock(rowcount=0)

        conn = mock.Mock()
        conn.execute.side_effect = execute
        with mock.patch.object(engine_mod, "_load_plan_body_in_tx",
                               return_value={"states": [{"name": "gate", "ttl_s": 60}]}), \
                mock.patch.object(store_mod, "compute_repinned_v2_if_valid_in_tx", return_value="p" * 64), \
                mock.patch.object(engine_mod, "append_workflow_event_in_tx"), \
                mock.patch.object(engine_mod, "append_audit_log_in_tx"):
            self.assertTrue(self.engine._escalate_awakeable_in_tx(
                conn, run={}, aw={"token_hash": "t", "run_id": "r", "lane_key": "main", "step_id": "s"},
                step={"state_name": "gate"}, now_us=1))
        statements = [call.args[0] for call in conn.execute.call_args_list]
        self.assertFalse(any("human_inbox_seq" in sql for sql in statements))

    def test_the_timeout_sweep_lists_only_processed_awakeables(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-sweep")
        self._advance_to_human_gate(run_id, ttl_us=1_000)
        self.clock.advance_us(2_000)
        with mock.patch.object(self.engine, "_process_expired_awakeable_in_tx", return_value=None) as process:
            self.assertEqual(self.engine.check_gate_timeouts(), [])
        process.assert_called_once()

    def test_only_a_paused_run_can_be_stopped_this_way(self) -> None:
        run_id = self._admit_default_run(instance_name="inst-stop")
        session = OperatorSession(session_id="sess-1", principal_id=self.operator.identifier)
        self.assertEqual(self.code(WorkflowPolicyError, self.engine.stop_paused_run, session, run_id=run_id),
                         "RUN_NOT_PAUSED")

    def test_the_fence_needs_the_supervisor_row(self) -> None:
        class NoMeta:
            def execute(self, *_):
                return mock.Mock(fetchone=lambda: None)

        self.assertEqual(self.code(WorkflowStoreError, self.engine._verify_result_fence_in_tx, NoMeta(), run_id="r",
                                   step_id="s", lease_epoch=1, grant_generation=1, decision_now_us=1),
                         "SUPERVISOR_META_MISSING")

    def test_verify_evidence_is_checked_against_the_run_parameters(self) -> None:
        check = self.engine._check_verify_evidence_against_run
        evidence = mock.Mock(passed=True)
        self.assertEqual(self.code(WorkflowStoreError, check, run={"run_parameters_json": "{bad"},
                                   outcome_code="verify_passed", output_digest=None, verify_evidence=evidence),
                         "RUN_PARAMETERS_JSON_INVALID")
        run = {"run_parameters_json": json.dumps({"base_commit_sha": BASE_SHA})}
        for code, error_type in (("VERIFY_BASE_COMMIT_MISMATCH", WorkflowPolicyError),
                                 ("INVALID_VERIFY_EVIDENCE", WorkflowSchemaError)):
            failure = engine_mod.WorkspaceProbeError(code, "refused")
            with self.subTest(code=code), mock.patch.object(engine_mod, "canonicalize_verify_evidence",
                                                            side_effect=failure):
                self.assertEqual(self.code(error_type, check, run=run, outcome_code="verify_passed",
                                           output_digest=None, verify_evidence=evidence), code)

    def test_wake_grace_and_timer_restore_respect_year_9999_cap(self) -> None:
        max_us = 253_402_300_799_999_999
        with self.assertRaises(WorkflowSchemaError):
            WorkflowEngine(
                self.store,
                self.lease_port,
                self.staging,
                self.clock,
                daemon_incarnation=INCARNATION_A,
                wake_grace_us=max_us + 1,
            )
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowSchemaError):
                engine_mod._restore_paused_awakeables_and_timers_in_tx(
                    conn,
                    run_id="wfrun_no_such_run",
                    now_us=max_us - 10,
                    wake_grace_us=11,
                )


if __name__ == "__main__":
    unittest.main()
