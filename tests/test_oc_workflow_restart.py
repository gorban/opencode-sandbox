"""Section 4.4 regression test suite for Option A restart, batch cards, and fencing."""

import copy
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock

from oc_workflow import restart as restart_mod
from oc_workflow.canonical import (
    PLAN_DIGEST_DOMAIN,
    SPEC_DIGEST_DOMAIN,
    canonical_json_bytes,
    canonical_json_str,
    compute_run_parameters_digest,
    domain_sha256,
)
from oc_workflow.engine import WorkflowEngine
from oc_workflow.errors import (
    ERR_BATCH_CARD_ALREADY_CONSUMED,
    ERR_BATCH_CARD_EXPIRED,
    ERR_CARD_NOT_FOUND_OR_PRIOR_INCARNATION,
    ERR_CARD_SELECTION_MISMATCH,
    ERR_DEGRADED_HALT_RECOVERY_REQUIRED,
    ERR_LEASE_EXPIRED_REVOKE_REQUIRED,
    ERR_MAX_BATCH_CARD_RUNS_EXCEEDED,
    ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN,
    ERR_OPERATOR_RECONFIRM_REQUIRED,
    ERR_PLAN_DIGEST_CHANGED_AFTER_DISPLAY,
    ERR_RECONCILE_REQUIRED,
    ERR_STALE_GRANT_GENERATION_OR_LEASE,
    ERR_STALE_ITEM_REVISION,
    ERR_STALE_SUPERVISOR_EPOCH,
    ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY,
    ERR_UNSUPPORTED_ROLE,
    InboxResolveError,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStaleError,
    WorkflowStoreError,
)
from oc_workflow.inbox import (
    AnomalyPinAssertion,
    CodeReviewPinAssertion,
    GatePostRequest,
    HumanInboxService,
    InboxResolveCommand,
    InboxSession,
    compute_gate_dedupe_and_item_id,
)
from oc_workflow.plan import (
    ModelCatalogEntry,
    SyntheticModelCatalog,
    compile_workflow_plan_wave1,
)
from oc_workflow.spool import (
    ProbeSnapshotResult,
    VerifyEvidence,
    publish_gate_spool,
)
from oc_workflow.ports import (
    FakeClock,
    InMemoryWorkflowLeasePort,
    OperatorDisplayConfirmation,
    OperatorSession,
    Principal,
    Role,
    SEMANTICS_VERSION_WAVE1,
)
from oc_workflow.restart import (
    WorkflowRestartController,
    compute_remaining_limits_json,
    verify_callback_fence_in_tx,
)
from oc_workflow.schema import parse_and_validate_workflow_toml_wave1
from oc_workflow.staging import WorkflowStagingManager, write_revocation_tombstone
from oc_workflow.store import (
    WorkflowStore,
    allocate_generations_in_tx,
    append_workflow_event_in_tx,
    open_workflow_store,
    verify_audit_chain,
    verify_workflow_event_chain,
)

SHIP_PIPELINE_TOML = """
schema_version = 1
kind = "workflow@1"
id = "builtin/prd-delivery-pipeline"
mode = "statechart"
description = "Wave 1 ship_lane pipeline for restart tests."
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
max_spawns = 4

[[states]]
name = "prd_human_review"
shape = "human_gate_async"
initial = false
terminal = false
effects = ["post_human_gate"]
ttl_s = 86400
on_timeout = "fail"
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

[[transitions]]
src = "implement_and_review"
dst = "prd_human_review"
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
src = "prd_human_review"
dst = "completed"
when = "gate_approve"

[[transitions]]
src = "prd_human_review"
dst = "implement_and_review"
when = "gate_request_changes"
max_iterations = 2
on_exhausted_dst = "failed"

[[transitions]]
src = "prd_human_review"
dst = "rejected"
when = "gate_reject"

[[transitions]]
src = "prd_human_review"
dst = "failed"
when = "gate_timeout_fail"
"""

SKILL_BYTES = b"# Builtin Workflow Guide\nFollow the verified Wave 1 statechart.\n"


@dataclass
class _FakeDegradedPort:
    hub_is_degraded: bool = False


def _make_catalog() -> SyntheticModelCatalog:
    return SyntheticModelCatalog(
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


def _compile_ship_plan() -> tuple[dict[str, object], str, str, bytes]:
    spec = parse_and_validate_workflow_toml_wave1(
        SHIP_PIPELINE_TOML,
        workflow_id="builtin/prd-delivery-pipeline",
        is_builtin=True,
    )
    plan = compile_workflow_plan_wave1(
        spec,
        skill_bytes=SKILL_BYTES,
        model_catalog=_make_catalog(),
    )
    lock_dict = plan.to_lock_dict()
    return lock_dict, plan.spec_digest, plan.workflow_plan_digest, canonical_json_bytes(lock_dict)


def _make_observe_only_lock(
    *,
    workflow_id: str = "builtin/health-observer",
    reachable_effects: list[str] | None = None,
    limits: dict[str, object] | None = None,
) -> tuple[dict[str, object], str, str, bytes]:
    effects = reachable_effects or ["post_advisory_inbox", "read_metrics", "update_health_projection"]
    skill_sha = hashlib.sha256(SKILL_BYTES).hexdigest()
    spec_digest = domain_sha256(SPEC_DIGEST_DOMAIN, {"workflow_id": workflow_id, "effects": effects})
    limits_dict: dict[str, object] = {
        "defer_nudge_during_human_lease": True,
        "fleet_audit_checks_per_hour": 0,
        "fleet_max_checks_per_hour": 0,
        "fleet_max_concurrent_checks": 0,
        "max_blind_check_spend_microusd": 0,
        "max_decisions_calls_per_hour": 0,
        "max_decisions_spend_microusd": 0,
        "max_nudges_per_target_per_hour": 0,
        "max_open_inbox_items": 4,
        "max_total_nudges_per_run": 0,
        "min_nudge_interval_s": 0,
        "throttle_period_s": 60,
        "tick_interval_s": 15,
        "wake_grace_after_host_sleep_s": 120,
    }
    if limits:
        limits_dict.update(limits)
    plan_body: dict[str, object] = {
        "autonomy": "observe_only",
        "dashboard_default_surface": None,
        "excerpt_disclosure": "none",
        "lane_caps": {"max_review_rounds": 0, "max_spawns": 0, "max_turns": 0},
        "limits": limits_dict,
        "reachable_effects": sorted(effects),
        "resolved_routes": {},
        "route_kind": "synthetic",
        "scope": {
            "allow_remote_workers": False,
            "bound_targets": [],
            "target_selector": "launched_targets",
        },
        "semantics_version": SEMANTICS_VERSION_WAVE1,
        "skill_id": "builtin/health-observer-guide",
        "skill_namespace": "builtin",
        "skill_sha256": skill_sha,
        "skill_slug": "health-observer-guide",
        "spec_digest": spec_digest,
        "states": [],
        "transitions": [],
        "workflow_id": workflow_id,
    }
    plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    lock_dict: dict[str, object] = {
        "autonomy": "observe_only",
        "excerpt_disclosure": "none",
        "limits": copy.deepcopy(limits_dict),
        "plan_body": plan_body,
        "reachable_effects": sorted(effects),
        "resolved_routes": {},
        "route_kind": "synthetic",
        "semantics_version": SEMANTICS_VERSION_WAVE1,
        "skill_sha256": skill_sha,
        "source_provenance": "built-in",
        "spec_digest": spec_digest,
        "workflow_id": workflow_id,
        "workflow_plan_digest": plan_digest,
        "workflow_rev": 1,
    }
    return lock_dict, spec_digest, plan_digest, canonical_json_bytes(lock_dict)


class TestWorkflowRestartOptionA(unittest.TestCase):
    """All 12 mandatory Section 4.4 Option A restart & batch-card regression tests."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc_wf_restart_")
        self.state_dir = Path(self._tmp.name) / "state"
        self.state_dir.mkdir(mode=0o700)
        os.chmod(self.state_dir, 0o700)
        self.clock = FakeClock(start_us=1_760_000_000_000_000)
        self.store: WorkflowStore = open_workflow_store(
            self.state_dir, now_us=self.clock.wall_us()
        )
        self.staging = WorkflowStagingManager(self.state_dir)
        self.lease_port = InMemoryWorkflowLeasePort(secrets.token_hex(32))
        self.degraded = _FakeDegradedPort(hub_is_degraded=False)
        self.op_session = OperatorSession(session_id="sess_op_1", principal_id="operator-alice")
        self.op_principal = Principal(
            role=Role.OPERATOR, identifier="operator-alice", session_id="sess_op_1"
        )
        self.orch_principal = Principal(role=Role.ORCHESTRATOR, identifier="orch-lead")
        self.job_principal = Principal(role=Role.JOB, identifier="job-worker-1")
        self.ship_lock, self.ship_spec_digest, self.ship_plan_digest, self.ship_lock_bytes = (
            _compile_ship_plan()
        )
        self.obs_lock, self.obs_spec_digest, self.obs_plan_digest, self.obs_lock_bytes = (
            _make_observe_only_lock()
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _new_controller(self, *, wake_grace_us: int = 60_000_000) -> WorkflowRestartController:
        return WorkflowRestartController(
            store=self.store,
            staging=self.staging,
            lease_port=self.lease_port,
            clock=self.clock,
            degraded_port=self.degraded,
            wake_grace_us=wake_grace_us,
        )

    def _insert_snapshot(
        self,
        conn: sqlite3.Connection,
        *,
        lock_dict: dict[str, object],
        now_us: int,
    ) -> None:
        conn.execute(
            """
            INSERT OR IGNORE INTO workflow_spec_snapshots
                (workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                 semantics_version, route_kind, source_provenance, plan_json, created_at_us)
            VALUES (?, ?, ?, 1, ?, 'synthetic', 'built-in', ?, ?)
            """,
            (
                str(lock_dict["workflow_plan_digest"]),
                str(lock_dict["spec_digest"]),
                str(lock_dict["workflow_id"]),
                str(lock_dict["semantics_version"]),
                canonical_json_str(lock_dict),
                now_us,
            ),
        )

    def _seed_run(
        self,
        *,
        run_id: str,
        instance_name: str,
        lock_dict: dict[str, object] | None = None,
        status: str = "running",
        pause_reasons: list[str] | None = None,
        autonomy: str | None = None,
        survives_restart: int = 1,
        lease_ttl_us: int = 86_400_000_000,
        lease_caps: dict[str, object] | None = None,
        cumulative_usage: dict[str, object] | None = None,
        owner_role: str = "operator",
        owner_principal: str = "operator-alice",
        paused_at_us: int | None = None,
        with_lane: bool = True,
        with_lane_lease: bool = False,
    ) -> int:
        lock = lock_dict or self.ship_lock
        eff_autonomy = autonomy or str(lock["autonomy"])
        is_exclusive = 0 if eff_autonomy == "observe_only" else 1
        now_us = self.clock.wall_us()
        reasons = pause_reasons if pause_reasons is not None else []
        params = {
            "instance_name": instance_name,
            "repo_id": "oc-sandbox",
            "base_commit_sha": "a" * 40,
            "task_title": f"Task {run_id}",
            "task_brief_md": "Verify Option A restart invariants.",
        }
        params_digest = compute_run_parameters_digest(params)
        caps = lease_caps if lease_caps is not None else {
            "max_turns": 12,
            "max_review_rounds": 2,
            "max_spawns": 4,
            "max_decisions_spend_microusd": 0,
            "max_blind_check_spend_microusd": 0,
            "max_decisions_calls_per_hour": 0,
            "max_total_nudges_per_run": 0,
            "max_nudges_per_target_per_hour": 0,
        }
        usage = cumulative_usage if cumulative_usage is not None else {}

        with self.store.write_tx() as conn:
            self._insert_snapshot(conn, lock_dict=lock, now_us=now_us)
            gen = allocate_generations_in_tx(conn, count=1)[0]
            conn.execute(
                """
                INSERT INTO workflow_runs (
                    run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
                    mode, route_kind, semantics_version, status, pause_reasons_json,
                    autonomy, is_exclusive, state_version, state_json, run_parameters_json,
                    run_parameters_digest, lease_request_id, grant_generation, lease_expires_at_us,
                    effective_target_scope_json, lease_caps_json, cumulative_usage_json,
                    owner_principal, owner_role, started_by, started_by_role,
                    survives_restart, last_event_seq, last_tick_at_us, paused_at_us,
                    created_at_us, updated_at_us
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    'statechart', 'synthetic', ?, ?, ?,
                    ?, ?, 1, '{}', ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, 0, NULL, ?,
                    ?, ?
                )
                """,
                (
                    run_id,
                    str(lock["workflow_id"]),
                    str(lock["spec_digest"]),
                    str(lock["workflow_plan_digest"]),
                    instance_name,
                    SEMANTICS_VERSION_WAVE1,
                    status,
                    canonical_json_str(sorted(reasons)),
                    eff_autonomy,
                    is_exclusive,
                    canonical_json_str(params),
                    params_digest,
                    f"lr_{run_id}",
                    gen,
                    now_us + lease_ttl_us,
                    canonical_json_str(
                        {
                            "allow_remote_workers": False,
                            "bound_targets": [],
                            "target_selector": "launched_targets",
                        }
                    ),
                    canonical_json_str(caps),
                    canonical_json_str(usage),
                    owner_principal,
                    owner_role,
                    owner_principal,
                    owner_role,
                    survives_restart,
                    paused_at_us,
                    now_us,
                    now_us,
                ),
            )
            if with_lane:
                conn.execute(
                    """
                    INSERT INTO workflow_lane_state
                        (run_id, lane_key, current_state, active_step_id, lane_seq,
                         spawns_used, iteration_counts_json, status, updated_at_us)
                    VALUES (?, 'main', 'implement_and_review', 'step_1', 1, 0, '{}', 'active', ?)
                    """,
                    (run_id, now_us),
                )
            if with_lane_lease and is_exclusive == 1:
                conn.execute(
                    """
                    INSERT INTO workflow_lane_leases
                        (sandbox_addr, incarnation_id, owner_workflow_run_id,
                         is_exclusive, grant_generation, acquired_at_us)
                    VALUES (?, ?, ?, 1, ?, ?)
                    """,
                    (f"sbx://{instance_name}", f"inc_{run_id}", run_id, gen, now_us),
                )
            append_workflow_event_in_tx(
                conn,
                run_id=run_id,
                event_type="run_seeded",
                payload={"grant_generation": gen},
                now_us=now_us,
            )
        return gen

    def _seed_step(
        self,
        *,
        run_id: str,
        step_id: str = "step_1",
        step_kind: str = "execute",
        status: str = "leased",
        side_effecting: int = 1,
        lease_epoch: int = 1,
        grant_generation: int = 1,
        attempt_no: int = 1,
    ) -> None:
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_steps (
                    run_id, step_id, lane_key, step_order, state_name, step_kind,
                    effects_json, side_effecting, max_attempts, status, attempt_no,
                    lease_epoch, grant_generation, updated_at_us
                ) VALUES (?, ?, 'main', 1, 'implement_and_review', ?, '["spawn_lane"]', ?, 3, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    step_id,
                    step_kind,
                    side_effecting,
                    status,
                    attempt_no,
                    lease_epoch,
                    grant_generation,
                    now_us,
                ),
            )

    def _seed_gate_and_inbox(
        self,
        *,
        run_id: str,
        token_hash: str,
        ttl_us: int,
        paused_remaining_ttl_us: int | None = None,
    ) -> str:
        now_us = self.clock.wall_us()
        item_id = f"inbox_{run_id}"
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_steps (
                    run_id, step_id, lane_key, step_order, state_name, step_kind,
                    effects_json, side_effecting, max_attempts, status, attempt_no,
                    lease_epoch, grant_generation, updated_at_us
                ) VALUES (?, 'gate_1', 'main', 2, 'prd_human_review', 'await_human_gate',
                          '["post_human_gate"]', 0, 1, 'awaiting_gate', 0, 0, 0, ?)
                """,
                (run_id, now_us),
            )
            conn.execute(
                """
                INSERT INTO workflow_awakeables (
                    token_hash, run_id, lane_key, step_id, expected_lane_seq,
                    allowed_resolver_role, on_timeout, created_at_us, expires_at_us,
                    paused_remaining_ttl_us, item_id
                ) VALUES (?, ?, 'main', 'gate_1', 1, 'OPERATOR_ONLY', 'fail', ?, ?, ?, ?)
                """,
                (token_hash, run_id, now_us, now_us + ttl_us, paused_remaining_ttl_us, item_id),
            )
            conn.execute(
                """
                UPDATE workflow_lane_state
                   SET awaiting_awakeable_ref = ?, updated_at_us = ?
                 WHERE run_id = ? AND lane_key = 'main'
                """,
                (token_hash, now_us, run_id),
            )
            conn.execute(
                """
                INSERT INTO human_inbox_items (
                    item_id, item_revision, content_digest, review_pin_v2_sha256,
                    kind, severity, priority_rank, owner_scope, source_kind, source_id,
                    source_label, lane_paused, awakeable_ref, status, workflow_run_id,
                    lane_key, step_id, title, summary_md, evidence_json, actions_json,
                    expected_lane_seq, spool_relpath, created_at_us, updated_at_us,
                    gate_kind, audience_role
                ) VALUES (
                    ?, 1, ?, ?, 'human_gate_async', 'normal', 50, 'operator',
                    'host_workflow_engine', ?, 'built-in', 1, ?, 'open', ?,
                    'main', 'gate_1', 'Review PR', 'Please review.', '{}',
                    '["approve","request_changes","reject"]', 1, 'spool/review.md', ?, ?,
                    'code_review', 'operator_only'
                )
                """,
                (
                    item_id,
                    "c" * 64,
                    "d" * 64,
                    run_id,
                    token_hash,
                    run_id,
                    now_us,
                    now_us,
                ),
            )
        return item_id

    def _get_run(self, run_id: str) -> dict[str, Any]:
        row = self.store.conn.execute(
            "SELECT * FROM workflow_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        assert row is not None
        return row

    # ------------------------------------------------------------------
    # Test #1: Second-restart replay test
    # ------------------------------------------------------------------
    def test_01_second_restart_replay_rejected_with_zero_db_writes(self) -> None:
        self._seed_run(run_id="run_r1", instance_name="inst-1", with_lane_lease=True)

        ctrl1 = self._new_controller()
        boot1 = ctrl1.boot_workflow_engine()
        self.assertEqual(boot1.mode, "ready")
        self.assertEqual(boot1.paused_run_ids, ("run_r1",))
        card1 = ctrl1.build_resume_batch_card(self.op_session)
        self.assertEqual(len(card1.eligible_entries), 1)
        self.assertEqual(card1.eligible_entries[0].run_id, "run_r1")

        # Restart daemon WITHOUT approving card1
        ctrl2 = self._new_controller()
        boot2 = ctrl2.boot_workflow_engine()
        self.assertEqual(boot2.mode, "ready")
        self.assertNotEqual(boot1.daemon_incarnation, boot2.daemon_incarnation)
        card2 = ctrl2.build_resume_batch_card(self.op_session)
        self.assertEqual(card2.eligible_entries[0].run_id, "run_r1")

        before_version = int(self._get_run("run_r1")["state_version"])
        with self.assertRaises(WorkflowStaleError) as ctx:
            ctrl2.approve_resume_batch(
                self.op_session,
                card_id=card1.card_id,
                card_digest=card1.card_digest,
                selected_run_ids=["run_r1"],
            )
        self.assertEqual(ctx.exception.code, ERR_CARD_NOT_FOUND_OR_PRIOR_INCARNATION)
        self.assertEqual(self._get_run("run_r1")["status"], "paused")
        self.assertEqual(int(self._get_run("run_r1")["state_version"]), before_version)

        # Fresh card2 succeeds
        receipts = ctrl2.approve_resume_batch(
            self.op_session,
            card_id=card2.card_id,
            card_digest=card2.card_digest,
            selected_run_ids=["run_r1"],
        )
        self.assertEqual(len(receipts), 1)
        self.assertEqual(self._get_run("run_r1")["status"], "running")
        verify_audit_chain(self.store.conn)
        verify_workflow_event_chain(self.store.conn, "run_r1")

    # ------------------------------------------------------------------
    # Test #2: Double-approve & subset-tamper replay test
    # ------------------------------------------------------------------
    def test_02_double_approve_and_subset_tamper_rejected(self) -> None:
        self._seed_run(run_id="run_r1", instance_name="inst-1")
        self._seed_run(run_id="run_r2", instance_name="inst-2")

        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        card1 = ctrl.build_resume_batch_card(self.op_session)
        # Cache hit on repeated render does not burn generations
        card1_cached = ctrl.build_resume_batch_card(self.op_session)
        self.assertEqual(card1.card_id, card1_cached.card_id)

        # (b) Subset tamper without re-rendering fails closed
        with self.assertRaises(WorkflowPolicyError) as ctx_sub:
            ctrl.approve_resume_batch(
                self.op_session,
                card_id=card1.card_id,
                card_digest=card1.card_digest,
                selected_run_ids=["run_r1"],
            )
        self.assertEqual(ctx_sub.exception.code, ERR_CARD_SELECTION_MISMATCH)

        # Re-rendering a subset card for [run_r1] succeeds with its own digest
        subset_card = ctrl.build_resume_batch_card(self.op_session, include_run_ids=["run_r1"])
        self.assertEqual([e.run_id for e in subset_card.eligible_entries], ["run_r1"])
        self.assertEqual(
            [(x.run_id, x.exclusion_reasons) for x in subset_card.excluded_runs_with_reasons],
            [("run_r2", ("operator_unchecked",))],
        )
        receipts = ctrl.approve_resume_batch(
            self.op_session,
            card_id=subset_card.card_id,
            card_digest=subset_card.card_digest,
            selected_run_ids=["run_r1"],
        )
        self.assertEqual([r.run_id for r in receipts], ["run_r1"])

        # (a) Double-approve replay fails with BATCH_CARD_ALREADY_CONSUMED
        with self.assertRaises(WorkflowStaleError) as ctx_dup:
            ctrl.approve_resume_batch(
                self.op_session,
                card_id=subset_card.card_id,
                card_digest=subset_card.card_digest,
                selected_run_ids=["run_r1"],
            )
        self.assertEqual(ctx_dup.exception.code, ERR_BATCH_CARD_ALREADY_CONSUMED)

        row = self.store.conn.execute(
            "SELECT consumed_at_us FROM workflow_resume_batch_cards WHERE card_id = ?",
            (subset_card.card_id,),
        ).fetchone()
        self.assertIsNotNone(row["consumed_at_us"])

    # ------------------------------------------------------------------
    # Test #3: Post-display mutation test
    # ------------------------------------------------------------------
    def test_03_post_display_mutation_and_snapshot_tamper_roll_back_atomically(self) -> None:
        self._seed_run(run_id="run_r1", instance_name="inst-1")
        self._seed_run(run_id="run_r2", instance_name="inst-2")

        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        card1 = ctrl.build_resume_batch_card(self.op_session)

        # Mutate R1 via stop_paused_run (bumps state_version & revokes R1)
        ctrl.stop_paused_run(self.op_session, run_id="run_r1")
        with self.assertRaises(WorkflowStaleError) as ctx:
            ctrl.approve_resume_batch(
                self.op_session,
                card_id=card1.card_id,
                card_digest=card1.card_digest,
                selected_run_ids=["run_r1", "run_r2"],
            )
        self.assertEqual(ctx.exception.code, ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY)
        # Entire batch rolled back: R2 remains paused and card1 unconsumed
        self.assertEqual(self._get_run("run_r2")["status"], "paused")
        card_row = self.store.conn.execute(
            "SELECT consumed_at_us FROM workflow_resume_batch_cards WHERE card_id = ?",
            (card1.card_id,),
        ).fetchone()
        self.assertIsNone(card_row["consumed_at_us"])

        # Now render card2 for R2, then tamper snapshot plan_json before approval
        card2 = ctrl.build_resume_batch_card(self.op_session)
        with self.store.write_tx() as conn:
            tampered = copy.deepcopy(self.ship_lock)
            tampered["route_kind"] = "live"
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = ? WHERE workflow_plan_digest = ?",
                (canonical_json_str(tampered), self.ship_plan_digest),
            )
        with self.assertRaises(WorkflowStaleError) as ctx_snap:
            ctrl.approve_resume_batch(
                self.op_session,
                card_id=card2.card_id,
                card_digest=card2.card_digest,
                selected_run_ids=["run_r2"],
            )
        self.assertEqual(ctx_snap.exception.code, ERR_PLAN_DIGEST_CHANGED_AFTER_DISPLAY)
        self.assertEqual(self._get_run("run_r2")["status"], "paused")

    # ------------------------------------------------------------------
    # Test #4: .coord_degraded & unclean .coord_session_active gate-first + recovery handoff
    # ------------------------------------------------------------------
    def test_04_degraded_and_unclean_session_gate_first_and_post_recovery_handoff(self) -> None:
        self._seed_run(run_id="run_obs", instance_name="inst-obs", lock_dict=self.obs_lock)
        gen_ship = self._seed_run(run_id="run_ship", instance_name="inst-ship", with_lane_lease=True)
        self._seed_step(
            run_id="run_ship",
            step_id="step_1",
            status="leased",
            side_effecting=1,
            lease_epoch=1,
            grant_generation=gen_ship,
        )

        # (a) .coord_degraded blocks boot completely (ZERO DB mutations, ZERO $0 auto-resume)
        degraded_marker = self.state_dir / ".coord_degraded"
        degraded_marker.write_text("degraded\n", encoding="utf-8")

        ctrl = self._new_controller()
        boot_halt = ctrl.boot_workflow_engine()
        self.assertEqual(boot_halt.mode, "degraded_halt")
        self.assertFalse(ctrl.boot_barrier_completed)
        self.assertTrue(ctrl.is_store_degraded())
        self.assertEqual(self._get_run("run_obs")["grant_generation"], 1)
        step_status = self.store.conn.execute(
            "SELECT status FROM workflow_steps WHERE run_id = 'run_ship' AND step_id = 'step_1'"
        ).fetchone()["status"]
        self.assertEqual(step_status, "leased")

        with self.assertRaises(WorkflowDegradedError) as ctx_deg:
            ctrl.build_resume_batch_card(self.op_session)
        self.assertEqual(ctx_deg.exception.code, ERR_DEGRADED_HALT_RECOVERY_REQUIRED)

        # (b) Unclean .coord_session_active ALSO blocks complete_post_recovery_boot
        degraded_marker.unlink()
        session_marker = self.state_dir / ".coord_session_active"
        session_marker.write_text("unclean\n", encoding="utf-8")

        with self.assertRaises(WorkflowDegradedError) as ctx_sess:
            ctrl.complete_post_recovery_boot()
        self.assertEqual(ctx_sess.exception.code, ERR_DEGRADED_HALT_RECOVERY_REQUIRED)

        # After recovery clears both markers, complete_post_recovery_boot runs Steps 2-6 atomically
        session_marker.unlink()
        boot_ok = ctrl.complete_post_recovery_boot()
        self.assertEqual(boot_ok.mode, "ready")
        self.assertTrue(ctrl.boot_barrier_completed)
        self.assertFalse(ctrl.is_store_degraded())
        self.assertEqual(boot_ok.auto_resumed_run_ids, ("run_obs",))
        self.assertEqual(boot_ok.paused_run_ids, ("run_ship",))
        self.assertEqual(boot_ok.fenced_step_keys, (("run_ship", "step_1"),))
        self.assertEqual(self._get_run("run_obs")["status"], "running")
        self.assertGreater(int(self._get_run("run_obs")["grant_generation"]), 1)
        self.assertEqual(self._get_run("run_ship")["status"], "paused")
        self.assertEqual(
            json.loads(self._get_run("run_ship")["pause_reasons_json"]),
            ["lease_reconfirm_required", "needs_reconcile"],
        )
        fenced_status = self.store.conn.execute(
            "SELECT status FROM workflow_steps WHERE run_id = 'run_ship' AND step_id = 'step_1'"
        ).fetchone()["status"]
        self.assertEqual(fenced_status, "uncertain_needs_reconcile")

    # ------------------------------------------------------------------
    # Test #5: Crash-after-approval re-pause test
    # ------------------------------------------------------------------
    def test_05_crash_after_approval_repauses_on_reboot(self) -> None:
        self._seed_run(run_id="run_r1", instance_name="inst-1", with_lane_lease=True)

        ctrl1 = self._new_controller()
        boot1 = ctrl1.boot_workflow_engine()
        card1 = ctrl1.build_resume_batch_card(self.op_session)
        receipts = ctrl1.approve_resume_batch(
            self.op_session,
            card_id=card1.card_id,
            card_digest=card1.card_digest,
            selected_run_ids=["run_r1"],
        )
        self.assertEqual(self._get_run("run_r1")["status"], "running")
        approved_gen = receipts[0].grant_generation

        # Inject crash BEFORE first tick dispatches -> reboot
        ctrl2 = self._new_controller()
        boot2 = ctrl2.boot_workflow_engine()
        self.assertEqual(boot2.mode, "ready")
        self.assertNotEqual(boot1.daemon_incarnation, boot2.daemon_incarnation)
        self.assertEqual(boot2.paused_run_ids, ("run_r1",))
        self.assertEqual(self._get_run("run_r1")["status"], "paused")
        self.assertEqual(
            json.loads(self._get_run("run_r1")["pause_reasons_json"]),
            ["lease_reconfirm_required"],
        )
        self.assertEqual(int(self._get_run("run_r1")["grant_generation"]), approved_gen)

    # ------------------------------------------------------------------
    # Test #6: Old grant_generation late-result fence
    # ------------------------------------------------------------------
    def test_06_old_grant_generation_late_result_fenced(self) -> None:
        gen1 = self._seed_run(run_id="run_r1", instance_name="inst-1", with_lane_lease=True)
        self._seed_step(
            run_id="run_r1",
            step_id="step_1",
            status="leased",
            side_effecting=0,
            lease_epoch=1,
            grant_generation=gen1,
        )

        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        card = ctrl.build_resume_batch_card(self.op_session)
        receipts = ctrl.approve_resume_batch(
            self.op_session,
            card_id=card.card_id,
            card_digest=card.card_digest,
            selected_run_ids=["run_r1"],
        )
        gen2 = receipts[0].grant_generation
        self.assertGreater(gen2, gen1)
        lane_gen = self.store.conn.execute(
            "SELECT grant_generation FROM workflow_lane_leases WHERE owner_workflow_run_id = 'run_r1'"
        ).fetchone()["grant_generation"]
        self.assertEqual(int(lane_gen), gen2)

        # Re-lease step_1 under new epoch and gen2
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_steps
                   SET status = 'leased', lease_epoch = ?, grant_generation = ?
                 WHERE run_id = 'run_r1' AND step_id = 'step_1'
                """,
                (boot.supervisor_epoch, gen2),
            )

        # (a) Old epoch rejected with STALE_SUPERVISOR_EPOCH
        with self.assertRaises(WorkflowStaleError) as ctx_ep:
            ctrl.apply_step_callback_fence(
                run_id="run_r1",
                step_id="step_1",
                lease_epoch=1,
                grant_generation=gen1,
            )
        self.assertEqual(ctx_ep.exception.code, ERR_STALE_SUPERVISOR_EPOCH)

        # (b) Spoofed current epoch with old grant_generation rejected
        with self.assertRaises(WorkflowStaleError) as ctx_gen:
            ctrl.apply_step_callback_fence(
                run_id="run_r1",
                step_id="step_1",
                lease_epoch=boot.supervisor_epoch,
                grant_generation=gen1,
            )
        self.assertEqual(ctx_gen.exception.code, ERR_STALE_GRANT_GENERATION_OR_LEASE)

        # (c) Current epoch + current grant_generation passes
        ok = ctrl.apply_step_callback_fence(
            run_id="run_r1",
            step_id="step_1",
            lease_epoch=boot.supervisor_epoch,
            grant_generation=gen2,
        )
        self.assertEqual(ok.grant_generation, gen2)

    # ------------------------------------------------------------------
    # Test #7: Durable monotonic grant_generation & cumulative budgets across 3 restarts
    # ------------------------------------------------------------------
    def test_07_monotonic_generations_and_cumulative_budgets_across_three_restarts(self) -> None:
        caps = {
            "max_turns": 12,
            "max_review_rounds": 2,
            "max_spawns": 4,
            "max_total_nudges_per_run": 10,
            "max_decisions_spend_microusd": 500_000,
            "max_blind_check_spend_microusd": 0,
            "max_decisions_calls_per_hour": 0,
            "max_nudges_per_target_per_hour": 0,
        }
        usage = {
            "nudges_used": 3,
            "decisions_spend_microusd": 200_000,
            "decisions_reserved_microusd": 100_000,
        }
        gen0 = self._seed_run(
            run_id="run_r1",
            instance_name="inst-1",
            lease_caps=caps,
            cumulative_usage=usage,
        )
        observed_gens = [gen0]
        expected_rem = compute_remaining_limits_json(
            canonical_json_str(caps), canonical_json_str(usage)
        )

        for restart_idx in range(3):
            ctrl = self._new_controller()
            ctrl.boot_workflow_engine()
            if restart_idx == 1:
                # Interleave an unapproved subset render + a new run admission
                ctrl.build_resume_batch_card(self.op_session, fresh_lease_ttl_us=3_600_000_000)
                gen_r2 = self._seed_run(run_id="run_r2", instance_name="inst-2")
                observed_gens.append(gen_r2)
            card = ctrl.build_resume_batch_card(self.op_session)
            r1_entry = next(e for e in card.eligible_entries if e.run_id == "run_r1")
            self.assertEqual(r1_entry.remaining_limits_json, expected_rem)
            receipts = ctrl.approve_resume_batch(
                self.op_session,
                card_id=card.card_id,
                card_digest=card.card_digest,
                selected_run_ids=[e.run_id for e in card.eligible_entries],
            )
            r1_receipt = next(r for r in receipts if r.run_id == "run_r1")
            observed_gens.append(r1_receipt.grant_generation)
            # Cumulative usage never resets across restarts
            self.assertEqual(json.loads(self._get_run("run_r1")["cumulative_usage_json"]), usage)

        self.assertEqual(observed_gens, sorted(observed_gens))
        self.assertEqual(len(set(observed_gens)), len(observed_gens))

    # ------------------------------------------------------------------
    # Test #8: workflow_resume role allowlist, -o fail-closed & operator_paused clearing
    # ------------------------------------------------------------------
    def test_08_workflow_resume_role_allowlist_and_operator_paused_clearing(self) -> None:
        self._seed_run(
            run_id="run_o1",
            instance_name="inst-o1",
            owner_role="orchestrator",
            owner_principal="orch-lead",
        )
        gen_o2 = self._seed_run(
            run_id="run_o2",
            instance_name="inst-o2",
            owner_role="orchestrator",
            owner_principal="orch-lead",
        )
        self._seed_step(
            run_id="run_o2",
            step_id="step_1",
            status="leased",
            side_effecting=1,
            lease_epoch=1,
            grant_generation=gen_o2,
        )

        # Seed run_op paused with operator_paused BEFORE restart
        self._seed_run(
            run_id="run_op",
            instance_name="inst-op",
            status="paused",
            pause_reasons=["operator_paused"],
            paused_at_us=self.clock.wall_us(),
        )

        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()

        # (a) -o fails closed on lease_reconfirm_required and needs_reconcile
        with self.assertRaises(WorkflowPolicyError) as ctx_o1:
            ctrl.workflow_resume(self.orch_principal, run_id="run_o1")
        self.assertEqual(ctx_o1.exception.code, ERR_OPERATOR_RECONFIRM_REQUIRED)

        with self.assertRaises(WorkflowPolicyError) as ctx_o2:
            ctrl.workflow_resume(self.orch_principal, run_id="run_o2")
        self.assertEqual(ctx_o2.exception.code, ERR_RECONCILE_REQUIRED)

        # (b) Role.JOB fails closed with UNSUPPORTED_ROLE
        with self.assertRaises(WorkflowAuthError) as ctx_job:
            ctrl.workflow_resume(self.job_principal, run_id="run_o1")
        self.assertEqual(ctx_job.exception.code, ERR_UNSUPPORTED_ROLE)

        # (c) run_op has ["lease_reconfirm_required", "operator_paused"] -> excluded from batch
        card_before = ctrl.build_resume_batch_card(self.op_session)
        excl_map = {x.run_id: x.exclusion_reasons for x in card_before.excluded_runs_with_reasons}
        self.assertEqual(excl_map["run_op"], ("operator_paused",))

        # Operator clears ONLY operator_paused -> stays paused with ["lease_reconfirm_required"]
        res = ctrl.workflow_resume(self.op_principal, run_id="run_op")
        self.assertEqual(res.status, "paused")
        self.assertEqual(res.remaining_reasons, ("lease_reconfirm_required",))

        # Now run_op is eligible for fresh batch card without deadlock
        card_after = ctrl.build_resume_batch_card(self.op_session, include_run_ids=["run_op"])
        self.assertEqual([e.run_id for e in card_after.eligible_entries], ["run_op"])
        receipts = ctrl.approve_resume_batch(
            self.op_session,
            card_id=card_after.card_id,
            card_digest=card_after.card_digest,
            selected_run_ids=["run_op"],
        )
        self.assertEqual([r.run_id for r in receipts], ["run_op"])
        self.assertEqual(self._get_run("run_op")["status"], "running")

    # ------------------------------------------------------------------
    # Test #9: observe_only effect allowlist & Wave 1 $0 boot guard
    # ------------------------------------------------------------------
    def test_09_observe_only_allowlist_and_zero_dollar_boot_guard(self) -> None:
        # (a) Admission rejects observe_only plan with ship_lane effect
        bad_obs_toml = SHIP_PIPELINE_TOML.replace(
            'autonomy = "nudge_bounded"', 'autonomy = "observe_only"'
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_adm:
            parse_and_validate_workflow_toml_wave1(
                bad_obs_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx_adm.exception.code, ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN)

        # (b) Pre-seeded metered observe_only DB row fails Wave 1 $0 guard -> pauses Option A
        metered_lock, _, _, _ = _make_observe_only_lock(
            workflow_id="builtin/metered-observer",
            limits={"max_decisions_spend_usd": 0.50},
        )
        self._seed_run(
            run_id="run_obs_metered",
            instance_name="inst-obs-metered",
            lock_dict=metered_lock,
            lease_caps={
                "max_decisions_spend_usd": 0.50,
                "max_decisions_spend_microusd": 500_000,
            },
        )

        # (c) $0 observe_only with excerpt_disclosure="none" auto-resumes with fresh generation
        gen_zero = self._seed_run(
            run_id="run_obs_zero",
            instance_name="inst-obs-zero",
            lock_dict=self.obs_lock,
        )

        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.assertEqual(boot.auto_resumed_run_ids, ("run_obs_zero",))
        self.assertIn("run_obs_metered", boot.paused_run_ids)
        self.assertEqual(self._get_run("run_obs_zero")["status"], "running")
        self.assertGreater(int(self._get_run("run_obs_zero")["grant_generation"]), gen_zero)
        self.assertEqual(self._get_run("run_obs_metered")["status"], "paused")
        self.assertEqual(
            json.loads(self._get_run("run_obs_metered")["pause_reasons_json"]),
            ["lease_reconfirm_required"],
        )

    # ------------------------------------------------------------------
    # Test #10: Lease expiry, survives_restart=0, paused vs host-off awakeable TTL & timer coalescing
    # ------------------------------------------------------------------
    def test_10_lease_expiry_survives_restart_awakeable_ttl_and_timer_coalescing(self) -> None:
        # (a) R_exp expired before boot; R_exp_later expires while paused
        self._seed_run(
            run_id="run_exp",
            instance_name="inst-exp",
            lease_ttl_us=1_000_000,
            with_lane_lease=True,
        )
        self._seed_step(
            run_id="run_exp",
            step_id="step_uncertain",
            status="uncertain_needs_reconcile",
            side_effecting=1,
        )
        self._seed_gate_and_inbox(
            run_id="run_exp", token_hash="1" * 64, ttl_us=3_600_000_000
        )

        self._seed_run(
            run_id="run_exp_later",
            instance_name="inst-exp-later",
            lease_ttl_us=50_000_000_000,
            with_lane_lease=True,
        )

        # (b) survives_restart = 0
        self._seed_run(
            run_id="run_norestart",
            instance_name="inst-norestart",
            survives_restart=0,
            with_lane_lease=True,
        )

        # (c1) Already-paused run with open awakeable (3_600_000_000 us remaining)
        self._seed_run(
            run_id="run_gate_paused",
            instance_name="inst-gate-paused",
            status="paused",
            pause_reasons=["lease_reconfirm_required"],
            paused_at_us=self.clock.wall_us(),
            lease_ttl_us=200_000_000_000,
        )
        self._seed_gate_and_inbox(
            run_id="run_gate_paused",
            token_hash="2" * 64,
            ttl_us=3_600_000_000,
            paused_remaining_ttl_us=3_600_000_000,
        )

        # (c2) Running run with open awakeable when host powered off overnight (+28_800s)
        self._seed_run(
            run_id="run_gate_hostoff",
            instance_name="inst-gate-hostoff",
            status="running",
            paused_at_us=None,
            lease_ttl_us=200_000_000_000,
        )
        self._seed_gate_and_inbox(
            run_id="run_gate_hostoff",
            token_hash="3" * 64,
            ttl_us=3_600_000_000,
            paused_remaining_ttl_us=None,
        )

        # (d) Overdue periodic timer
        self._seed_run(
            run_id="run_timer",
            instance_name="inst-timer",
            lease_ttl_us=200_000_000_000,
        )
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_timers
                    (timer_id, run_id, lane_key, fire_at_monotonic_offset,
                     fire_at_wall_us, kind, payload_json, status, created_at_us)
                VALUES ('tmr_1', 'run_timer', 'main', 10, ?, 'tick', '{}', 'pending', ?)
                """,
                (self.clock.wall_us() + 1_000_000, self.clock.wall_us()),
            )

        # Simulate overnight host-off (+28_800s)
        self.clock.advance_us(28_800_000_000)

        ctrl1 = self._new_controller(wake_grace_us=120_000_000)
        boot1 = ctrl1.boot_workflow_engine()
        self.assertIn("run_exp", boot1.revoked_run_ids)
        self.assertIn("run_norestart", boot1.revoked_run_ids)

        # Verify run_exp revocation superseded inbox/awakeable & preserved uncertain step
        self.assertEqual(self._get_run("run_exp")["status"], "revoked")
        uncertain_row = self.store.conn.execute(
            "SELECT status FROM workflow_steps WHERE run_id = 'run_exp' AND step_id = 'step_uncertain'"
        ).fetchone()
        self.assertEqual(uncertain_row["status"], "uncertain_needs_reconcile")
        inbox_row = self.store.conn.execute(
            "SELECT status FROM human_inbox_items WHERE workflow_run_id = 'run_exp'"
        ).fetchone()
        self.assertEqual(inbox_row["status"], "superseded")
        lease_cnt = self.store.conn.execute(
            "SELECT COUNT(*) AS cnt FROM workflow_lane_leases WHERE owner_workflow_run_id IN ('run_exp', 'run_norestart')"
        ).fetchone()["cnt"]
        self.assertEqual(int(lease_cnt), 0)

        # Restart #2 overnight while paused: paused_remaining_ttl_us preserved verbatim for run_gate_paused
        self.clock.advance_us(28_800_000_000)
        ctrl2 = self._new_controller(wake_grace_us=120_000_000)
        ctrl2.boot_workflow_engine()

        # Sweeper revokes run_exp_later (its 50_000s lease expired at 57_600s)
        swept = ctrl2.sweep_expired_paused_runs()
        self.assertEqual(swept, ())  # already revoked at boot2!
        self.assertEqual(self._get_run("run_exp_later")["status"], "revoked")

        # Verify awakeable TTL snapshots before resume
        aw_paused = self.store.conn.execute(
            "SELECT paused_remaining_ttl_us FROM workflow_awakeables WHERE run_id = 'run_gate_paused'"
        ).fetchone()
        self.assertEqual(int(aw_paused["paused_remaining_ttl_us"]), 3_600_000_000)
        aw_hostoff = self.store.conn.execute(
            "SELECT paused_remaining_ttl_us FROM workflow_awakeables WHERE run_id = 'run_gate_hostoff'"
        ).fetchone()
        self.assertEqual(int(aw_hostoff["paused_remaining_ttl_us"]), 0)

        # Approve batch card -> restore awakeable deadlines & coalesce overdue timer
        card = ctrl2.build_resume_batch_card(self.op_session)
        resume_now_us = self.clock.wall_us()
        ctrl2.approve_resume_batch(
            self.op_session,
            card_id=card.card_id,
            card_digest=card.card_digest,
            selected_run_ids=[e.run_id for e in card.eligible_entries],
        )
        aw_paused_after = self.store.conn.execute(
            "SELECT expires_at_us, paused_remaining_ttl_us FROM workflow_awakeables WHERE run_id = 'run_gate_paused'"
        ).fetchone()
        self.assertEqual(int(aw_paused_after["expires_at_us"]), resume_now_us + 3_600_000_000)
        self.assertIsNone(aw_paused_after["paused_remaining_ttl_us"])

        aw_hostoff_after = self.store.conn.execute(
            "SELECT expires_at_us, paused_remaining_ttl_us FROM workflow_awakeables WHERE run_id = 'run_gate_hostoff'"
        ).fetchone()
        self.assertLessEqual(int(aw_hostoff_after["expires_at_us"]), resume_now_us)
        self.assertIsNone(aw_hostoff_after["paused_remaining_ttl_us"])

        tmr_after = self.store.conn.execute(
            "SELECT status, fire_at_wall_us FROM workflow_timers WHERE timer_id = 'tmr_1'"
        ).fetchone()
        self.assertEqual(tmr_after["status"], "pending")
        self.assertGreaterEqual(int(tmr_after["fire_at_wall_us"]), resume_now_us + 120_000_000)

    # ------------------------------------------------------------------
    # Test #11: Post-lock fresh trusted clock deadline enforcement under SQLite write-lock stall
    # ------------------------------------------------------------------
    def _hold_write_lock_and_advance_clock(self, advance_us: int) -> threading.Thread:
        lock_acquired = threading.Event()

        def _worker() -> None:
            blocker = sqlite3.connect(str(self.store.db_path), isolation_level=None)
            try:
                blocker.execute("PRAGMA busy_timeout = 5000")
                blocker.execute("BEGIN IMMEDIATE")
                lock_acquired.set()
                time.sleep(0.08)
                self.clock.advance_us(advance_us)
                blocker.execute("ROLLBACK")
            finally:
                blocker.close()

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        self.assertTrue(lock_acquired.wait(timeout=2.0))
        return thread

    def test_11_post_lock_fresh_clock_enforcement_under_write_lock_stall(self) -> None:
        # (a) approve_resume_batch stalls past card_expires_at_us
        self._seed_run(run_id="run_a", instance_name="inst-a", lease_ttl_us=100_000_000_000)
        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        card_a = ctrl.build_resume_batch_card(self.op_session)
        t_a = self._hold_write_lock_and_advance_clock(ctrl.card_ttl_us + 1_000_000)
        try:
            with self.assertRaises(WorkflowStaleError) as ctx_a:
                ctrl.approve_resume_batch(
                    self.op_session,
                    card_id=card_a.card_id,
                    card_digest=card_a.card_digest,
                    selected_run_ids=["run_a"],
                )
            self.assertEqual(ctx_a.exception.code, ERR_BATCH_CARD_EXPIRED)
        finally:
            t_a.join(timeout=2.0)
        row_a = self.store.conn.execute(
            "SELECT consumed_at_us FROM workflow_resume_batch_cards WHERE card_id = ?",
            (card_a.card_id,),
        ).fetchone()
        self.assertIsNone(row_a["consumed_at_us"])
        self.assertEqual(self._get_run("run_a")["status"], "paused")

        # (b1) approve_resume_batch multi-run batch stalls past run_b1.lease_expires_at_us
        #      -> only expired run_b1 is revoked; non-expired run_b1_keep stays paused!
        self._seed_run(
            run_id="run_b1",
            instance_name="inst-b1",
            status="paused",
            pause_reasons=["lease_reconfirm_required"],
            paused_at_us=self.clock.wall_us(),
            lease_ttl_us=10_000_000,
        )
        self._seed_run(
            run_id="run_b1_keep",
            instance_name="inst-b1-keep",
            status="paused",
            pause_reasons=["lease_reconfirm_required"],
            paused_at_us=self.clock.wall_us(),
            lease_ttl_us=100_000_000_000,
        )
        card_b1 = ctrl.build_resume_batch_card(
            self.op_session, include_run_ids=["run_b1", "run_b1_keep"]
        )
        t_b1 = self._hold_write_lock_and_advance_clock(20_000_000)
        try:
            with self.assertRaises(WorkflowLeaseError) as ctx_b1:
                ctrl.approve_resume_batch(
                    self.op_session,
                    card_id=card_b1.card_id,
                    card_digest=card_b1.card_digest,
                    selected_run_ids=["run_b1", "run_b1_keep"],
                )
            self.assertEqual(ctx_b1.exception.code, ERR_LEASE_EXPIRED_REVOKE_REQUIRED)
        finally:
            t_b1.join(timeout=2.0)
        self.assertEqual(self._get_run("run_b1")["status"], "revoked")
        self.assertEqual(self._get_run("run_b1_keep")["status"], "paused")
        row_b1 = self.store.conn.execute(
            "SELECT consumed_at_us FROM workflow_resume_batch_cards WHERE card_id = ?",
            (card_b1.card_id,),
        ).fetchone()
        self.assertIsNone(row_b1["consumed_at_us"])

        # (b2) workflow_resume stalls past run.lease_expires_at_us -> separate revocation committed
        self._seed_run(
            run_id="run_b2",
            instance_name="inst-b2",
            status="paused",
            pause_reasons=["operator_paused"],
            paused_at_us=self.clock.wall_us(),
            lease_ttl_us=10_000_000,
        )
        t_b2 = self._hold_write_lock_and_advance_clock(20_000_000)
        try:
            with self.assertRaises(WorkflowLeaseError) as ctx_b2:
                ctrl.workflow_resume(self.op_principal, run_id="run_b2")
            self.assertEqual(ctx_b2.exception.code, ERR_LEASE_EXPIRED_REVOKE_REQUIRED)
        finally:
            t_b2.join(timeout=2.0)
        self.assertEqual(self._get_run("run_b2")["status"], "revoked")

        # (c) apply_step_callback_fence stalls past run.lease_expires_at_us
        gen_c = self._seed_run(
            run_id="run_c",
            instance_name="inst-c",
            status="running",
            lease_ttl_us=10_000_000,
        )
        self._seed_step(
            run_id="run_c",
            step_id="step_c",
            status="leased",
            side_effecting=1,
            lease_epoch=ctrl.supervisor_epoch,
            grant_generation=gen_c,
        )
        t_c = self._hold_write_lock_and_advance_clock(20_000_000)
        try:
            with self.assertRaises(WorkflowStaleError) as ctx_c:
                ctrl.apply_step_callback_fence(
                    run_id="run_c",
                    step_id="step_c",
                    lease_epoch=ctrl.supervisor_epoch,
                    grant_generation=gen_c,
                )
            self.assertEqual(ctx_c.exception.code, ERR_STALE_GRANT_GENERATION_OR_LEASE)
        finally:
            t_c.join(timeout=2.0)

    # ------------------------------------------------------------------
    # Test #12: admitted_staging boot crash cleanup (solo & shared-digest) & 16-run batch cap
    # ------------------------------------------------------------------
    def test_12_admitted_staging_crash_cleanup_and_16_run_batch_cap(self) -> None:
        skill_sha = hashlib.sha256(SKILL_BYTES).hexdigest()

        # (a) Solo digest: admitted_staging crash with partial SKILL.md + .tmp.<16-hex>
        solo_lock, _, solo_digest, _ = _make_observe_only_lock(workflow_id="builtin/solo-staging")
        self._seed_run(
            run_id="run_solo_stg",
            instance_name="inst-solo",
            lock_dict=solo_lock,
            status="admitted_staging",
            with_lane=False,
        )
        for d in (self.staging.staging_root, self.staging.skills_root, self.staging.plans_root):
            d.mkdir(exist_ok=True, mode=0o700)
            os.chmod(d, 0o700)
        solo_skill_dir = self.staging.skills_root / f"wf-{solo_digest}"
        solo_skill_dir.mkdir(mode=0o700)
        os.chmod(solo_skill_dir, 0o700)
        (solo_skill_dir / "SKILL.md").write_bytes(SKILL_BYTES)
        os.chmod(solo_skill_dir / "SKILL.md", 0o400)
        solo_tmp = solo_skill_dir / ".tmp.0123456789abcdef"
        solo_tmp.write_bytes(b"partial")

        # (b) Shared digest: live run_shared_live shares ship_plan_digest with crashed run_shared_stg
        self.staging.materialize_and_verify(
            self.ship_plan_digest,
            skill_bytes=SKILL_BYTES,
            expected_skill_sha256=skill_sha,
            lock_json_bytes=self.ship_lock_bytes,
        )
        shared_tmp = self.staging.plans_root / f".{self.ship_plan_digest}.lock.json.tmp.fedcba9876543210"
        shared_tmp.write_bytes(b"partial-lock")
        self._seed_run(run_id="run_shared_live", instance_name="inst-shared-live")
        self._seed_run(
            run_id="run_shared_stg",
            instance_name="inst-shared-stg",
            status="admitted_staging",
            with_lane=False,
        )

        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.assertEqual(set(boot.failed_staging_run_ids), {"run_solo_stg", "run_shared_stg"})
        self.assertEqual(self._get_run("run_solo_stg")["status"], "failed")
        self.assertEqual(self._get_run("run_shared_stg")["status"], "failed")
        self.assertFalse(solo_tmp.exists())
        self.assertFalse(solo_skill_dir.exists())
        self.assertFalse(shared_tmp.exists())
        # Shared digest artifacts preserved for live run_shared_live
        self.assertTrue((self.staging.skills_root / f"wf-{self.ship_plan_digest}" / "SKILL.md").exists())
        self.assertTrue((self.staging.plans_root / f"{self.ship_plan_digest}.lock.json").exists())

        # Failed staging runs never appear on batch card
        card_initial = ctrl.build_resume_batch_card(self.op_session)
        self.assertEqual([e.run_id for e in card_initial.eligible_entries], ["run_shared_live"])
        self.assertEqual(card_initial.excluded_runs_with_reasons, ())

        # (c) 17 paused eligible runs -> full build_resume_batch_card fails closed,
        #     while subset card (<= 16) and stop_paused_run recover without deadlock
        for idx in range(16):
            self._seed_run(
                run_id=f"run_cap_{idx:02d}",
                instance_name=f"inst-cap-{idx:02d}",
                status="paused",
                pause_reasons=["lease_reconfirm_required"],
                paused_at_us=self.clock.wall_us(),
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_cap:
            ctrl.build_resume_batch_card(self.op_session)
        self.assertEqual(ctx_cap.exception.code, ERR_MAX_BATCH_CARD_RUNS_EXCEEDED)

        # Subset card with <= 16 succeeds without deadlock
        subset_ids = [f"run_cap_{idx:02d}" for idx in range(16)]
        subset_card = ctrl.build_resume_batch_card(self.op_session, include_run_ids=subset_ids)
        self.assertEqual(len(subset_card.eligible_entries), 16)

        # Stopping 1 paused run brings total down to 16 -> full card succeeds
        ctrl.stop_paused_run(self.op_session, run_id="run_shared_live")
        full_card = ctrl.build_resume_batch_card(self.op_session)
        self.assertEqual(len(full_card.eligible_entries), 16)
        verify_audit_chain(self.store.conn)

    # ------------------------------------------------------------------
    # Additional edge-case coverage: sole operator_paused resume, sweeper, tampered snapshot
    # ------------------------------------------------------------------
    def test_13_sole_operator_pause_resume_sweeper_and_tampered_boot_snapshot(self) -> None:
        # $0 observe_only with operator_paused stays paused without adding lease_reconfirm_required
        gen_obs = self._seed_run(
            run_id="run_obs_paused",
            instance_name="inst-obs-paused",
            lock_dict=self.obs_lock,
            status="paused",
            pause_reasons=["operator_paused"],
            paused_at_us=self.clock.wall_us(),
        )
        self._seed_gate_and_inbox(
            run_id="run_obs_paused",
            token_hash="4" * 64,
            ttl_us=1_800_000_000,
            paused_remaining_ttl_us=1_800_000_000,
        )

        # Run that will expire AFTER boot while paused (sweeper coverage)
        self._seed_run(
            run_id="run_sweep_me",
            instance_name="inst-sweep-me",
            lease_ttl_us=5_000_000,
        )

        # Run whose snapshot is tampered before boot -> pauses with digest_mismatch (no boot-loop)
        tamper_lock, _, tamper_digest, _ = _make_observe_only_lock(workflow_id="builtin/tampered")
        self._seed_run(
            run_id="run_tampered",
            instance_name="inst-tampered",
            lock_dict=tamper_lock,
        )
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = '{}' WHERE workflow_plan_digest = ?",
                (tamper_digest,),
            )

        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.assertEqual(boot.mode, "ready")
        self.assertEqual(
            json.loads(self._get_run("run_obs_paused")["pause_reasons_json"]),
            ["operator_paused"],
        )
        self.assertEqual(
            json.loads(self._get_run("run_tampered")["pause_reasons_json"]),
            ["digest_mismatch"],
        )

        # Operator resumes sole operator_paused run -> running with fresh generation & restored TTL
        self.clock.advance_us(10_000_000)
        resume_now_us = self.clock.wall_us()
        res = ctrl.workflow_resume(self.op_principal, run_id="run_obs_paused")
        self.assertEqual(res.status, "running")
        self.assertEqual(res.remaining_reasons, ())
        self.assertGreater(res.grant_generation, gen_obs)
        aw = self.store.conn.execute(
            "SELECT expires_at_us, paused_remaining_ttl_us FROM workflow_awakeables WHERE run_id = 'run_obs_paused'"
        ).fetchone()
        self.assertEqual(int(aw["expires_at_us"]), resume_now_us + 1_800_000_000)
        self.assertIsNone(aw["paused_remaining_ttl_us"])

        # Sweeper revokes run_sweep_me whose 5s lease expired after boot
        swept = ctrl.sweep_expired_paused_runs()
        self.assertEqual(swept, ("run_sweep_me",))
        self.assertEqual(self._get_run("run_sweep_me")["status"], "revoked")
        verify_audit_chain(self.store.conn)

    # ------------------------------------------------------------------
    # Review regression tests: observe_only exclusive lease violation, fail-closed $0 caps,
    # engine.py nested caps parity, strict include_run_ids, pre-existing uncertain step
    # ------------------------------------------------------------------
    def test_14_observe_only_exclusive_lease_violation_and_zero_dollar_caps_hardening(self) -> None:
        # (a) observe_only with an exclusive lane lease row (seeded with foreign_keys=OFF)
        gen_viol = self._seed_run(
            run_id="run_obs_excl",
            instance_name="inst-obs-excl",
            lock_dict=self.obs_lock,
        )
        self.store.conn.execute("PRAGMA foreign_keys = OFF")
        try:
            with self.store.write_tx() as conn:
                conn.execute(
                    """
                    INSERT INTO workflow_lane_leases
                        (sandbox_addr, incarnation_id, owner_workflow_run_id,
                         is_exclusive, grant_generation, acquired_at_us)
                    VALUES ('sbx://inst-obs-excl', 'inc_excl', 'run_obs_excl', 1, ?, ?)
                    """,
                    (gen_viol, self.clock.wall_us()),
                )
        finally:
            self.store.conn.execute("PRAGMA foreign_keys = ON")

        # (b) Empty lease_caps_json="{}" MUST fail closed (pause, never auto-resume)
        self._seed_run(
            run_id="run_obs_empty_caps",
            instance_name="inst-obs-empty",
            lock_dict=self.obs_lock,
            lease_caps={},
        )

        # (c) engine.py-nested nonzero spend cap MUST fail closed (pause, never auto-resume)
        self._seed_run(
            run_id="run_obs_nested_metered",
            instance_name="inst-obs-nested-metered",
            lock_dict=self.obs_lock,
            lease_caps={
                "lane_caps": {"max_turns": 0, "max_review_rounds": 0, "max_spawns": 0},
                "decisions_caps": {"max_spend_microusd": 100},
                "blind_check_caps": {"max_spend_microusd": 0},
                "nudge_caps": {"max_total": 0},
            },
        )

        # (d) engine.py-nested all-zero caps MUST auto-resume cleanly
        self._seed_run(
            run_id="run_obs_nested_zero",
            instance_name="inst-obs-nested-zero",
            lock_dict=self.obs_lock,
            lease_caps={
                "lane_caps": {"max_turns": 0, "max_review_rounds": 0, "max_spawns": 0},
                "decisions_caps": {"max_spend_microusd": 0},
                "blind_check_caps": {"max_spend_microusd": 0},
                "nudge_caps": {"max_total": 0},
            },
        )

        # (e) engine.py-nested ship_lane caps preserved on lease_port & compute_remaining_limits_json
        nested_ship_caps = {
            "lane_caps": {"max_turns": 12, "max_review_rounds": 2, "max_spawns": 4},
            "decisions_caps": {"max_spend_microusd": 0},
            "blind_check_caps": {"max_spend_microusd": 0},
            "nudge_caps": {"max_total": 5},
        }
        self._seed_run(
            run_id="run_ship_nested",
            instance_name="inst-ship-nested",
            lease_caps=nested_ship_caps,
            cumulative_usage={"nudges_used": 2, "turns_used": 4},
        )

        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.assertEqual(boot.mode, "ready")
        self.assertEqual(boot.auto_resumed_run_ids, ("run_obs_nested_zero",))

        # (a) Exclusive lease violation paused with digest_mismatch, lease released, audited
        self.assertEqual(self._get_run("run_obs_excl")["status"], "paused")
        self.assertEqual(
            json.loads(self._get_run("run_obs_excl")["pause_reasons_json"]),
            ["digest_mismatch"],
        )
        rem_leases = self.store.conn.execute(
            "SELECT COUNT(*) AS cnt FROM workflow_lane_leases WHERE owner_workflow_run_id = 'run_obs_excl'"
        ).fetchone()["cnt"]
        self.assertEqual(int(rem_leases), 0)
        audit_row = self.store.conn.execute(
            "SELECT action, outcome FROM audit_log WHERE target = 'run_obs_excl' AND action = 'observe_only_exclusive_lease_violation'"
        ).fetchone()
        self.assertIsNotNone(audit_row)

        # (b) & (c) paused with lease_reconfirm_required
        self.assertEqual(self._get_run("run_obs_empty_caps")["status"], "paused")
        self.assertEqual(self._get_run("run_obs_nested_metered")["status"], "paused")

        # (e) Approve nested ship_lane run and verify LaneCaps + remaining_limits_json
        card = ctrl.build_resume_batch_card(self.op_session, include_run_ids=["run_ship_nested"])
        rem = json.loads(card.eligible_entries[0].remaining_limits_json)["remaining"]
        self.assertEqual(rem["max_turns"], 8)
        self.assertEqual(rem["max_total_nudges_per_run"], 3)
        ctrl.approve_resume_batch(
            self.op_session,
            card_id=card.card_id,
            card_digest=card.card_digest,
            selected_run_ids=["run_ship_nested"],
        )
        grant = self.lease_port.get_grant("run_ship_nested")
        assert grant is not None
        self.assertEqual(grant.lane_caps.max_turns, 12)
        self.assertEqual(grant.lane_caps.max_review_rounds, 2)
        self.assertEqual(grant.lane_caps.max_spawns, 4)
        verify_audit_chain(self.store.conn)

    def test_15_strict_include_run_ids_preexisting_uncertain_step_and_boundary_hardening(self) -> None:
        self._seed_run(run_id="run_ok", instance_name="inst-ok")
        self._seed_run(
            run_id="run_op_paused",
            instance_name="inst-op-paused",
            status="paused",
            pause_reasons=["operator_paused"],
            paused_at_us=self.clock.wall_us(),
        )
        # Pre-existing uncertain_needs_reconcile step on run_unc whose pause_reasons_json lacks needs_reconcile
        self._seed_run(
            run_id="run_unc",
            instance_name="inst-unc",
            status="paused",
            pause_reasons=["operator_paused"],
            paused_at_us=self.clock.wall_us(),
        )
        self._seed_step(
            run_id="run_unc",
            step_id="step_unc",
            status="uncertain_needs_reconcile",
            side_effecting=1,
        )

        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()

        # Boot enforced needs_reconcile for pre-existing uncertain step
        self.assertIn("needs_reconcile", json.loads(self._get_run("run_unc")["pause_reasons_json"]))

        # include_run_ids rejects bare str, empty list, duplicates, unknown, and excluded runs
        for bad_include in ("run_ok", [], ["run_ok", "run_ok"], ["run_unknown"], ["run_op_paused"]):
            with self.assertRaises(WorkflowPolicyError) as ctx:
                ctrl.build_resume_batch_card(self.op_session, include_run_ids=bad_include)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, ERR_CARD_SELECTION_MISMATCH)

        # fresh_lease_ttl_us int64 overflow fails closed
        with self.assertRaises(WorkflowSchemaError):
            ctrl.build_resume_batch_card(
                self.op_session,
                include_run_ids=["run_ok"],
                fresh_lease_ttl_us=(1 << 63) - 1,
            )

        # selected_run_ids rejects bare str and non-str elements without TypeError
        card = ctrl.build_resume_batch_card(self.op_session, include_run_ids=["run_ok"])
        for bad_sel in ("run_ok", [123]):
            with self.assertRaises(WorkflowPolicyError) as ctx_sel:
                ctrl.approve_resume_batch(
                    self.op_session,
                    card_id=card.card_id,
                    card_digest=card.card_digest,
                    selected_run_ids=bad_sel,  # type: ignore[arg-type]
                )
            self.assertEqual(ctx_sel.exception.code, ERR_CARD_SELECTION_MISMATCH)

        # Even if pause_reasons_json were stripped to ["operator_paused"], workflow_resume refuses while uncertain step exists
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET pause_reasons_json = '[\"operator_paused\"]' WHERE run_id = 'run_unc'"
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_unc:
            ctrl.workflow_resume(self.op_principal, run_id="run_unc")
        self.assertEqual(ctx_unc.exception.code, ERR_RECONCILE_REQUIRED)

    def test_16_end_to_end_engine_admit_crash_reconcile_batch_resume_complete(self) -> None:
        """Full cross-module lifecycle: WorkflowEngine Flow A/B -> crash -> Boot -> reconcile -> Batch Resume -> Flow C."""
        spec = parse_and_validate_workflow_toml_wave1(
            SHIP_PIPELINE_TOML,
            workflow_id="builtin/prd-delivery-pipeline",
            is_builtin=True,
        )
        ship_plan = compile_workflow_plan_wave1(
            spec,
            skill_bytes=SKILL_BYTES,
            model_catalog=_make_catalog(),
        )
        boot1 = self._new_controller().boot_workflow_engine()
        engine1 = WorkflowEngine(
            store=self.store,
            staging=self.staging,
            lease_port=self.lease_port,
            clock=self.clock,
            daemon_incarnation=boot1.daemon_incarnation or "",
        )
        engine1.mark_boot_barrier_completed(boot1.daemon_incarnation or "", boot1.supervisor_epoch)
        params = {
            "instance_name": "crew-e2e-01",
            "repo_id": "oc-sandbox",
            "base_commit_sha": "1" * 40,
            "task_title": "End-to-end crash recovery",
            "task_brief_md": "Admit, lease, crash, reconcile, batch-resume, advance to human gate.",
        }
        cli_op = Principal(
            role=Role.OPERATOR,
            identifier="operator-alice",
            session_id="sess_op_1",
            channel="local_cli_attended",
        )
        conf = OperatorDisplayConfirmation(
            workflow_plan_digest=ship_plan.workflow_plan_digest,
            spec_digest=ship_plan.spec_digest,
            reachable_effects=ship_plan.reachable_effects,
            route_kind="synthetic",
            run_parameters_digest=compute_run_parameters_digest(params),
            limits_digest=hashlib.sha256(
                canonical_json_str(ship_plan.limits_snapshot).encode("utf-8")
            ).hexdigest(),
            confirmed_by=cli_op.identifier,
            confirmed_at_us=self.clock.wall_us(),
        )
        run_id = engine1.admit_run_operator_cli(
            cli_op,
            plan=ship_plan,
            skill_bytes=SKILL_BYTES,
            run_parameters=params,
            requested_ttl_us=3_600_000_000,
            display_confirmation=conf,
        )
        step1 = engine1.schedule_next_step(run_id=run_id)
        self.assertIsNotNone(step1)
        assert step1 is not None
        self.assertEqual(step1.step_id, "main.s1")

        # Simulate daemon crash and reboot
        ctrl2 = WorkflowRestartController(
            store=self.store,
            staging=self.staging,
            lease_port=self.lease_port,
            clock=self.clock,
            degraded_port=self.degraded,
        )
        boot2 = ctrl2.boot_workflow_engine()
        self.assertEqual(boot2.mode, "ready")
        self.assertNotEqual(boot2.daemon_incarnation, boot1.daemon_incarnation)

        # Old callback from gen 1 is fenced; operator reconciles uncertain step via engine2
        engine2 = WorkflowEngine(
            store=self.store,
            staging=self.staging,
            lease_port=self.lease_port,
            clock=self.clock,
            daemon_incarnation=boot2.daemon_incarnation or "",
        )
        engine2.mark_boot_barrier_completed(boot2.daemon_incarnation or "", boot2.supervisor_epoch)
        with self.assertRaises(WorkflowStaleError) as stale_ctx:
            engine2.apply_step_or_tool_result(
                run_id=run_id,
                step_id=step1.step_id,
                lease_epoch=step1.lease_epoch,
                grant_generation=step1.grant_generation,
                outcome_code="lane_completed",
            )
        self.assertEqual(stale_ctx.exception.code, ERR_STALE_SUPERVISOR_EPOCH)

        engine2.reconcile_step(
            self.op_principal,
            run_id=run_id,
            step_id=step1.step_id,
            resolution_outcome="requeue_pending",
            evidence_digest="b" * 64,
        )

        # Option A batch approval resumes the reconciled run on a fresh generation
        card = ctrl2.build_resume_batch_card(self.op_session)
        self.assertEqual([e.run_id for e in card.eligible_entries], [run_id])
        receipts = ctrl2.approve_resume_batch(
            self.op_session,
            card_id=card.card_id,
            card_digest=card.card_digest,
            selected_run_ids=[run_id],
        )
        self.assertEqual(len(receipts), 1)
        self.assertGreater(receipts[0].grant_generation, step1.grant_generation)

        # Engine2 dispatches and advances to prd_human_review; audit & event chains verify cleanly
        step2 = engine2.schedule_next_step(run_id=run_id)
        self.assertIsNotNone(step2)
        assert step2 is not None
        self.assertEqual(step2.grant_generation, receipts[0].grant_generation)
        res = engine2.apply_step_or_tool_result(
            run_id=run_id,
            step_id=step2.step_id,
            lease_epoch=step2.lease_epoch,
            grant_generation=step2.grant_generation,
            outcome_code="lane_completed",
        )
        self.assertEqual(res.next_state_name, "prd_human_review")
        self.assertEqual(res.run_status, "running")
        with self.store.read_conn() as conn:
            self.assertGreaterEqual(verify_audit_chain(conn), 6)
            ev_seq, _ = verify_workflow_event_chain(conn, run_id)
            self.assertGreaterEqual(ev_seq, 6)

    # ------------------------------------------------------------------
    # Gate 2 regression tests: S1, S5, G3, G4
    # ------------------------------------------------------------------
    def test_17_s1_workflow_resume_never_resurrects_revoked_lease_and_preserves_generation(
        self,
    ) -> None:
        self._seed_run(run_id="run_s1", instance_name="inst-s1", with_lane_lease=True)

        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        card = ctrl.build_resume_batch_card(self.op_session)
        receipts = ctrl.approve_resume_batch(
            self.op_session,
            card_id=card.card_id,
            card_digest=card.card_digest,
            selected_run_ids=["run_s1"],
        )
        active_gen = receipts[0].grant_generation
        grant_before = self.lease_port.get_grant("run_s1")
        self.assertIsNotNone(grant_before)
        assert grant_before is not None
        self.assertFalse(grant_before.revoked)

        # (a) Valid same-incarnation pause -> workflow_resume preserves grant_generation cleanly
        ctrl.pause_run(self.op_session, run_id="run_s1")
        resumed = ctrl.workflow_resume(self.op_principal, run_id="run_s1")
        self.assertEqual(resumed.status, "running")
        self.assertEqual(resumed.remaining_reasons, ())
        self.assertEqual(resumed.grant_generation, active_gen)
        self.assertEqual(int(self._get_run("run_s1")["grant_generation"]), active_gen)
        grant_after_valid = self.lease_port.get_grant("run_s1")
        self.assertIsNotNone(grant_after_valid)
        assert grant_after_valid is not None
        self.assertEqual(grant_after_valid.lease_request_id, grant_before.lease_request_id)
        self.assertEqual(grant_after_valid.grant_generation, active_gen)

        # (b) Pause -> revoke lease -> workflow_resume MUST fail closed & revoke run (never resurrect)
        ctrl.pause_run(self.op_session, run_id="run_s1")
        self.lease_port.revoke_lease(self.op_principal, "run_s1", "operator_emergency_revoke")
        with self.assertRaises(WorkflowLeaseError) as ctx:
            ctrl.workflow_resume(self.op_principal, run_id="run_s1")
        self.assertEqual(ctx.exception.code, "LEASE_REVOKED_OR_MISSING")
        self.assertEqual(self._get_run("run_s1")["status"], "revoked")
        self.assertEqual(int(self._get_run("run_s1")["grant_generation"]), active_gen)
        grant_after_revoke = self.lease_port.get_grant("run_s1")
        self.assertIsNotNone(grant_after_revoke)
        assert grant_after_revoke is not None
        self.assertTrue(grant_after_revoke.revoked)

        # (c) verify_callback_fence_in_tx requires an active SQLite transaction
        fence_now_us = self.clock.wall_us()
        with self.assertRaises(WorkflowStoreError) as ctx_tx:
            verify_callback_fence_in_tx(
                self.store.conn,
                run_id="run_s1",
                step_id="step_1",
                lease_epoch=ctrl.supervisor_epoch,
                grant_generation=active_gen,
                current_epoch=ctrl.supervisor_epoch,
                decision_now_us=fence_now_us,
            )
        self.assertEqual(ctx_tx.exception.code, "TRANSACTION_REQUIRED")
        verify_audit_chain(self.store.conn)
        verify_workflow_event_chain(self.store.conn, "run_s1")

    def test_18_s5_persisted_dirty_shutdown_blocks_boot_until_recovery_handoff(self) -> None:
        gen_obs = self._seed_run(run_id="run_obs", instance_name="inst-obs", lock_dict=self.obs_lock)
        self._seed_run(run_id="run_ship", instance_name="inst-ship", with_lane_lease=True)

        # Set persisted dirty_shutdown = 1 with NO on-disk marker files
        with self.store.write_tx() as conn:
            conn.execute("UPDATE supervisor_meta SET dirty_shutdown = 1 WHERE id = 1")
        meta_before = self.store.conn.execute(
            "SELECT current_epoch, dirty_shutdown FROM supervisor_meta WHERE id = 1"
        ).fetchone()
        self.assertEqual(int(meta_before["dirty_shutdown"]), 1)
        epoch_before = int(meta_before["current_epoch"])

        ctrl = self._new_controller()
        boot_halt = ctrl.boot_workflow_engine()
        self.assertEqual(boot_halt.mode, "degraded_halt")
        self.assertFalse(ctrl.boot_barrier_completed)
        self.assertTrue(ctrl.is_store_degraded())
        # Zero DB mutations and zero $0 auto-resume
        meta_during = self.store.conn.execute(
            "SELECT current_epoch, dirty_shutdown FROM supervisor_meta WHERE id = 1"
        ).fetchone()
        self.assertEqual(int(meta_during["dirty_shutdown"]), 1)
        self.assertEqual(int(meta_during["current_epoch"]), epoch_before)
        self.assertEqual(int(self._get_run("run_obs")["grant_generation"]), gen_obs)
        self.assertEqual(self._get_run("run_ship")["status"], "running")

        # Explicit recovery handoff clears dirty_shutdown = 0 and completes Boot Steps 2-6
        boot_ok = ctrl.complete_post_recovery_boot()
        self.assertEqual(boot_ok.mode, "ready")
        self.assertTrue(ctrl.boot_barrier_completed)
        self.assertFalse(ctrl.is_store_degraded())
        self.assertEqual(boot_ok.auto_resumed_run_ids, ("run_obs",))
        self.assertEqual(boot_ok.paused_run_ids, ("run_ship",))
        meta_after = self.store.conn.execute(
            "SELECT current_epoch, dirty_shutdown FROM supervisor_meta WHERE id = 1"
        ).fetchone()
        self.assertEqual(int(meta_after["dirty_shutdown"]), 0)
        self.assertEqual(int(meta_after["current_epoch"]), epoch_before + 1)
        verify_audit_chain(self.store.conn)

    def test_19_g3_shared_revocation_cancels_leased_steps_timers_preserves_terminal_lanes_and_audits(
        self,
    ) -> None:
        now_us = self.clock.wall_us()
        # Run 1: revoked via stop_paused_run
        gen1 = self._seed_run(
            run_id="run_g3_stop",
            instance_name="inst-g3-stop",
            status="running",
            with_lane=True,
            with_lane_lease=True,
        )
        # Run 2: revoked via sweep_expired_paused_runs
        gen2 = self._seed_run(
            run_id="run_g3_sweep",
            instance_name="inst-g3-sweep",
            status="paused",
            pause_reasons=["operator_paused"],
            paused_at_us=now_us,
            lease_ttl_us=5_000_000,
            with_lane=True,
            with_lane_lease=True,
        )

        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        card = ctrl.build_resume_batch_card(self.op_session, include_run_ids=["run_g3_stop"])
        ctrl.approve_resume_batch(
            self.op_session,
            card_id=card.card_id,
            card_digest=card.card_digest,
            selected_run_ids=["run_g3_stop"],
        )

        # Seed a completed lane, leased/pending/uncertain steps, and pending/suspended timers on run_g3_stop
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_lane_state
                    (run_id, lane_key, current_state, active_step_id, lane_seq,
                     spawns_used, iteration_counts_json, status, updated_at_us)
                VALUES ('run_g3_stop', 'done_lane', 'completed', 'step_done', 2, 1, '{}', 'completed', ?)
                """,
                (now_us,),
            )
            conn.execute(
                """
                INSERT INTO workflow_timers
                    (timer_id, run_id, lane_key, fire_at_monotonic_offset,
                     fire_at_wall_us, kind, payload_json, status, created_at_us)
                VALUES ('tmr_g3_pend', 'run_g3_stop', 'main', 10, ?, 'tick', '{}', 'pending', ?),
                       ('tmr_g3_susp', 'run_g3_stop', 'main', 20, ?, 'tick', '{}', 'suspended', ?)
                """,
                (now_us + 10_000_000, now_us, now_us + 20_000_000, now_us),
            )
        self._seed_step(
            run_id="run_g3_stop",
            step_id="step_leased",
            status="leased",
            side_effecting=0,
            lease_epoch=boot.supervisor_epoch,
            grant_generation=gen1,
        )
        self._seed_step(
            run_id="run_g3_stop",
            step_id="step_pending",
            status="pending",
            side_effecting=0,
            lease_epoch=0,
            grant_generation=0,
        )
        self._seed_step(
            run_id="run_g3_stop",
            step_id="step_uncertain",
            status="uncertain_needs_reconcile",
            side_effecting=1,
            lease_epoch=1,
            grant_generation=gen1,
        )

        ctrl.pause_run(self.op_session, run_id="run_g3_stop")
        ctrl.stop_paused_run(self.op_session, run_id="run_g3_stop", reason="operator_g3_stop")

        steps_stop = {
            str(r["step_id"]): str(r["status"])
            for r in self.store.conn.execute(
                "SELECT step_id, status FROM workflow_steps WHERE run_id = 'run_g3_stop'"
            ).fetchall()
        }
        self.assertEqual(steps_stop["step_leased"], "cancelled")
        self.assertEqual(steps_stop["step_pending"], "cancelled")
        self.assertEqual(steps_stop["step_uncertain"], "uncertain_needs_reconcile")

        lanes_stop = {
            str(r["lane_key"]): str(r["status"])
            for r in self.store.conn.execute(
                "SELECT lane_key, status FROM workflow_lane_state WHERE run_id = 'run_g3_stop'"
            ).fetchall()
        }
        self.assertEqual(lanes_stop["main"], "revoked")
        self.assertEqual(lanes_stop["done_lane"], "completed")

        timers_stop = {
            str(r["timer_id"]): str(r["status"])
            for r in self.store.conn.execute(
                "SELECT timer_id, status FROM workflow_timers WHERE run_id = 'run_g3_stop'"
            ).fetchall()
        }
        self.assertEqual(timers_stop["tmr_g3_pend"], "cancelled")
        self.assertEqual(timers_stop["tmr_g3_susp"], "cancelled")

        audit_stop = self.store.conn.execute(
            "SELECT action, actor, outcome FROM audit_log WHERE target = 'run_g3_stop' AND action = 'workflow.revoked'"
        ).fetchone()
        self.assertIsNotNone(audit_stop)
        assert audit_stop is not None
        self.assertEqual(audit_stop["actor"], self.op_session.principal_id)

        # Also verify sweep_expired_paused_runs uses shared store.revoke_run_in_tx
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_lane_state
                    (run_id, lane_key, current_state, active_step_id, lane_seq,
                     spawns_used, iteration_counts_json, status, updated_at_us)
                VALUES ('run_g3_sweep', 'done_lane', 'completed', 'step_done', 2, 1, '{}', 'completed', ?)
                """,
                (now_us,),
            )
            conn.execute(
                """
                INSERT INTO workflow_timers
                    (timer_id, run_id, lane_key, fire_at_monotonic_offset,
                     fire_at_wall_us, kind, payload_json, status, created_at_us)
                VALUES ('tmr_g3_sw', 'run_g3_sweep', 'main', 10, ?, 'tick', '{}', 'suspended', ?)
                """,
                (now_us + 10_000_000, now_us),
            )
        self._seed_step(
            run_id="run_g3_sweep",
            step_id="step_sw_leased",
            status="leased",
            side_effecting=0,
            lease_epoch=boot.supervisor_epoch,
            grant_generation=gen2,
        )
        self.clock.advance_us(10_000_000)
        swept = ctrl.sweep_expired_paused_runs()
        self.assertEqual(swept, ("run_g3_sweep",))

        sw_step = self.store.conn.execute(
            "SELECT status FROM workflow_steps WHERE run_id = 'run_g3_sweep' AND step_id = 'step_sw_leased'"
        ).fetchone()
        self.assertEqual(sw_step["status"], "cancelled")
        sw_done_lane = self.store.conn.execute(
            "SELECT status FROM workflow_lane_state WHERE run_id = 'run_g3_sweep' AND lane_key = 'done_lane'"
        ).fetchone()
        self.assertEqual(sw_done_lane["status"], "completed")
        sw_timer = self.store.conn.execute(
            "SELECT status FROM workflow_timers WHERE timer_id = 'tmr_g3_sw'"
        ).fetchone()
        self.assertEqual(sw_timer["status"], "cancelled")
        audit_sw = self.store.conn.execute(
            "SELECT action FROM audit_log WHERE target = 'run_g3_sweep' AND action = 'workflow.revoked'"
        ).fetchone()
        self.assertIsNotNone(audit_sw)
        verify_audit_chain(self.store.conn)

    def test_20_g4_resumed_grant_spec_parity_and_boot_chain_verification_fail_closed(self) -> None:
        nested_caps = {
            "lane_caps": {"max_turns": 10, "max_review_rounds": 3, "max_spawns": 5},
            "decisions_caps": {"max_spend_microusd": 250_000},
            "blind_check_caps": {"max_spend_microusd": 125_000},
            "nudge_caps": {"max_total": 7},
        }
        self._seed_run(
            run_id="run_g4",
            instance_name="inst-g4",
            lease_caps=nested_caps,
        )
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_runs
                   SET effective_target_scope_json = ?
                 WHERE run_id = 'run_g4'
                """,
                (
                    canonical_json_str(
                        {
                            "allow_remote_workers": True,
                            "bound_targets": ["sbx://remote-1"],
                            "target_selector": "bound_targets",
                        }
                    ),
                ),
            )

        ctrl1 = self._new_controller()
        boot1 = ctrl1.boot_workflow_engine()
        self.assertEqual(boot1.mode, "ready")
        card = ctrl1.build_resume_batch_card(self.op_session)
        ctrl1.approve_resume_batch(
            self.op_session,
            card_id=card.card_id,
            card_digest=card.card_digest,
            selected_run_ids=["run_g4"],
        )
        grant = self.lease_port.get_grant("run_g4")
        self.assertIsNotNone(grant)
        assert grant is not None
        self.assertEqual(json.loads(grant.decisions_caps_json), {"max_spend_microusd": 250_000})
        self.assertEqual(json.loads(grant.blind_check_caps_json), {"max_spend_microusd": 125_000})
        self.assertEqual(json.loads(grant.nudge_caps_json), {"max_total": 7})
        self.assertTrue(grant.effective_target_scope.allow_remote_workers)
        self.assertEqual(grant.effective_target_scope.target_selector, "bound_targets")
        self.assertEqual(grant.effective_target_scope.bound_targets, ("sbx://remote-1",))

        # (a) Tampered audit_log causes boot to fail closed (degraded_halt)
        orig_audit = self.store.conn.execute(
            "SELECT id, detail_json FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert orig_audit is not None
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE audit_log SET detail_json = '{\"tampered\":true}' WHERE id = ?",
                (int(orig_audit["id"]),),
            )
        ctrl_bad_audit = self._new_controller()
        with self.assertRaises(WorkflowDegradedError) as ctx_audit:
            ctrl_bad_audit.boot_workflow_engine()
        self.assertEqual(ctx_audit.exception.code, ERR_DEGRADED_HALT_RECOVERY_REQUIRED)
        self.assertEqual(ctrl_bad_audit.boot_mode, "degraded_halt")
        self.assertFalse(ctrl_bad_audit.boot_barrier_completed)

        # Restore audit_log and tamper workflow_event_log -> boot fails closed (degraded_halt)
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE audit_log SET detail_json = ? WHERE id = ?",
                (str(orig_audit["detail_json"]), int(orig_audit["id"])),
            )
            conn.execute(
                "UPDATE workflow_event_log SET payload_json = '{\"tampered\":true}' WHERE seq = 1"
            )
        ctrl_bad_event = self._new_controller()
        with self.assertRaises(WorkflowDegradedError) as ctx_ev:
            ctrl_bad_event.boot_workflow_engine()
        self.assertEqual(ctx_ev.exception.code, ERR_DEGRADED_HALT_RECOVERY_REQUIRED)
        self.assertEqual(ctrl_bad_event.boot_mode, "degraded_halt")
        self.assertFalse(ctrl_bad_event.boot_barrier_completed)

    def test_21_s1_zero_dollar_observe_only_resume_revocation_and_lease_port_sync(self) -> None:
        # (a) Boot auto-resumes $0 observe_only -> same-incarnation pause -> resume preserves gen
        #     and stays synchronized with lease_port.verify_active_lease
        self._seed_run(
            run_id="run_obs_same",
            instance_name="inst-obs-same",
            lock_dict=self.obs_lock,
        )
        # (b) Pre-restart operator_paused $0 observe_only -> post-restart workflow_resume records
        #     the fresh grant in lease_port so verify_active_lease succeeds
        gen_obs_post = self._seed_run(
            run_id="run_obs_post",
            instance_name="inst-obs-post",
            lock_dict=self.obs_lock,
            status="paused",
            pause_reasons=["operator_paused"],
            paused_at_us=self.clock.wall_us(),
        )

        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.assertEqual(boot.mode, "ready")
        self.assertEqual(boot.auto_resumed_run_ids, ("run_obs_same",))

        auto_gen = int(self._get_run("run_obs_same")["grant_generation"])
        grant_auto = self.lease_port.get_grant("run_obs_same")
        self.assertIsNotNone(grant_auto)
        assert grant_auto is not None
        self.assertEqual(grant_auto.grant_generation, auto_gen)

        # Same-incarnation pause -> resume preserves auto_gen and passes verify_active_lease
        ctrl.pause_run(self.op_session, run_id="run_obs_same")
        res_same = ctrl.workflow_resume(self.op_principal, run_id="run_obs_same")
        self.assertEqual(res_same.status, "running")
        self.assertEqual(res_same.grant_generation, auto_gen)
        run_same = self._get_run("run_obs_same")
        self.assertEqual(int(run_same["grant_generation"]), auto_gen)
        verified_same = self.lease_port.verify_active_lease(
            self.store.conn,
            run_id="run_obs_same",
            grant_generation=auto_gen,
            expected_plan_digest=str(run_same["workflow_plan_digest"]),
            expected_spec_digest=str(run_same["spec_digest"]),
            expected_route_kind=str(run_same["route_kind"]),
            expected_semantics_version=str(run_same["semantics_version"]),
            expected_instance_name=str(run_same["instance_name"]),
            expected_run_parameters_digest=str(run_same["run_parameters_digest"]),
            now_us=self.clock.wall_us(),
        )
        self.assertEqual(verified_same.grant_generation, auto_gen)

        # Revoked $0 observe_only lease MUST fail closed & revoke run on workflow_resume
        ctrl.pause_run(self.op_session, run_id="run_obs_same")
        self.lease_port.revoke_lease(self.op_principal, "run_obs_same", "obs_revoke_test")
        with self.assertRaises(WorkflowLeaseError) as ctx_rev:
            ctrl.workflow_resume(self.op_principal, run_id="run_obs_same")
        self.assertEqual(ctx_rev.exception.code, "LEASE_REVOKED_OR_MISSING")
        self.assertEqual(self._get_run("run_obs_same")["status"], "revoked")
        grant_after_rev = self.lease_port.get_grant("run_obs_same")
        self.assertIsNotNone(grant_after_rev)
        assert grant_after_rev is not None
        self.assertTrue(grant_after_rev.revoked)

        # Post-restart deferred $0 observe_only unpause allocates fresh gen AND records grant in lease_port
        self.assertIsNone(self.lease_port.get_grant("run_obs_post"))
        res_post = ctrl.workflow_resume(self.op_principal, run_id="run_obs_post")
        self.assertEqual(res_post.status, "running")
        self.assertGreater(res_post.grant_generation, gen_obs_post)
        grant_post = self.lease_port.get_grant("run_obs_post")
        self.assertIsNotNone(grant_post)
        assert grant_post is not None
        self.assertEqual(grant_post.grant_generation, res_post.grant_generation)
        run_post = self._get_run("run_obs_post")
        verified_post = self.lease_port.verify_active_lease(
            self.store.conn,
            run_id="run_obs_post",
            grant_generation=res_post.grant_generation,
            expected_plan_digest=str(run_post["workflow_plan_digest"]),
            expected_spec_digest=str(run_post["spec_digest"]),
            expected_route_kind=str(run_post["route_kind"]),
            expected_semantics_version=str(run_post["semantics_version"]),
            expected_instance_name=str(run_post["instance_name"]),
            expected_run_parameters_digest=str(run_post["run_parameters_digest"]),
            now_us=self.clock.wall_us(),
        )
        self.assertEqual(verified_post.grant_generation, res_post.grant_generation)
        verify_audit_chain(self.store.conn)

    def test_22_r2_non_ascii_digests_fail_closed_without_type_error(self) -> None:
        """R2-1 regression: non-ASCII digests in inputs or tampered DB rows fail closed, never TypeError."""
        non_ascii_64 = "\u00e9" * 64
        gen_ok = self._seed_run(run_id="run_ascii_ok", instance_name="inst-ascii-ok", status="running")
        self._seed_run(run_id="run_ascii_bad", instance_name="inst-ascii-bad", status="running")

        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.assertEqual(boot.mode, "ready")

        # 1. Non-ASCII card_digest on approve_resume_batch -> WorkflowStaleError (not TypeError)
        card = ctrl.build_resume_batch_card(self.op_session, include_run_ids=["run_ascii_ok"])
        with self.assertRaises(WorkflowStaleError) as ctx_card:
            ctrl.approve_resume_batch(
                self.op_session,
                card_id=card.card_id,
                card_digest=non_ascii_64,
                selected_run_ids=["run_ascii_ok"],
            )
        self.assertEqual(ctx_card.exception.code, "CARD_DIGEST_MISMATCH")

        # Approve run_ascii_ok so we can test apply_step_callback_fence with non-ASCII expected digests
        receipts = ctrl.approve_resume_batch(
            self.op_session,
            card_id=card.card_id,
            card_digest=card.card_digest,
            selected_run_ids=["run_ascii_ok"],
        )
        resumed_gen = receipts[0].grant_generation
        self.assertGreater(resumed_gen, gen_ok)
        self._seed_step(
            run_id="run_ascii_ok",
            step_id="step_ascii",
            status="leased",
            side_effecting=0,
            lease_epoch=boot.supervisor_epoch,
            grant_generation=resumed_gen,
        )

        # 2. Non-ASCII expected_spec_digest and expected_plan_digest on callback fence -> WorkflowStaleError
        with self.assertRaises(WorkflowStaleError) as ctx_spec:
            ctrl.apply_step_callback_fence(
                run_id="run_ascii_ok",
                step_id="step_ascii",
                lease_epoch=boot.supervisor_epoch,
                grant_generation=resumed_gen,
                expected_spec_digest=non_ascii_64,
            )
        self.assertEqual(ctx_spec.exception.code, ERR_STALE_GRANT_GENERATION_OR_LEASE)

        with self.assertRaises(WorkflowStaleError) as ctx_plan:
            ctrl.apply_step_callback_fence(
                run_id="run_ascii_ok",
                step_id="step_ascii",
                lease_epoch=boot.supervisor_epoch,
                grant_generation=resumed_gen,
                expected_plan_digest=non_ascii_64,
            )
        self.assertEqual(ctx_plan.exception.code, ERR_STALE_GRANT_GENERATION_OR_LEASE)

        # 3. Tampered 64-char non-ASCII workflow_runs.spec_digest: build_resume_batch_card does NOT crash
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET spec_digest = ? WHERE run_id = 'run_ascii_bad'",
                (non_ascii_64,),
            )
        card_after = ctrl.build_resume_batch_card(self.op_session)
        self.assertEqual(card_after.eligible_entries, ())
        excl_map = {x.run_id: x.exclusion_reasons for x in card_after.excluded_runs_with_reasons}
        self.assertIn("digest_mismatch", excl_map["run_ascii_bad"])

        # 4. Tampered 64-char non-ASCII workflow_runs.spec_digest: boot_workflow_engine does NOT crash
        ctrl2 = self._new_controller()
        boot2 = ctrl2.boot_workflow_engine()
        self.assertEqual(boot2.mode, "ready")
        bad_run = self._get_run("run_ascii_bad")
        self.assertEqual(bad_run["status"], "paused")
        self.assertIn("digest_mismatch", json.loads(str(bad_run["pause_reasons_json"])))
        # Healthy sibling run_ascii_ok still gets paused cleanly for batch approval
        card2 = ctrl2.build_resume_batch_card(self.op_session)
        self.assertEqual([e.run_id for e in card2.eligible_entries], ["run_ascii_ok"])


class _PortWithoutIncarnationSetter(InMemoryWorkflowLeasePort):
    set_daemon_incarnation = None  # type: ignore[assignment]


class TestRestartRefusalEdges(unittest.TestCase):
    """Refusals and boot edges that the scenario tests above do not reach."""

    setUp = TestWorkflowRestartOptionA.setUp
    tearDown = TestWorkflowRestartOptionA.tearDown
    _new_controller = TestWorkflowRestartOptionA._new_controller
    _insert_snapshot = TestWorkflowRestartOptionA._insert_snapshot
    _seed_run = TestWorkflowRestartOptionA._seed_run
    _seed_step = TestWorkflowRestartOptionA._seed_step
    _get_run = TestWorkflowRestartOptionA._get_run

    def code(self, error_type: type, call: Any, *args: Any, **kwargs: Any) -> str:
        with self.assertRaises(error_type) as raised:
            call(*args, **kwargs)
        return raised.exception.code

    def step_status(self, run_id: str, step_id: str = "step_1") -> str:
        row = self.store.conn.execute("SELECT status FROM workflow_steps WHERE run_id = ? AND step_id = ?",
                                      (run_id, step_id)).fetchone()
        return str(row["status"])

    def test_boot_fails_pure_steps_that_used_every_attempt(self) -> None:
        for run_id, attempt, keyed in (("run_done_key", 3, True), ("run_done", 3, False), ("run_retry", 1, True)):
            self._seed_run(run_id=run_id, instance_name=run_id.replace("_", "-"))
            self._seed_step(run_id=run_id, side_effecting=0, attempt_no=attempt)
            if keyed:
                with self.store.write_tx() as conn:
                    conn.execute("UPDATE workflow_steps SET idempotency_key = ? WHERE run_id = ?",
                                 (f"idem_{run_id}", run_id))
        self._new_controller().boot_workflow_engine()
        self.assertEqual(self.step_status("run_done_key"), "failed_terminal")
        self.assertEqual(self.step_status("run_done"), "failed_terminal")
        self.assertEqual(self.step_status("run_retry"), "pending")

    def test_boot_survives_tombstone_cleanup_failure_and_ports_without_a_setter(self) -> None:
        self._seed_run(run_id="run_revoked", instance_name="inst-rev")
        write_revocation_tombstone(self.state_dir, run_id="run_revoked", revoked_by="operator-alice",
                                   reason="stop", revoked_at_us=self.clock.wall_us())
        self.lease_port = _PortWithoutIncarnationSetter(secrets.token_hex(32))
        with mock.patch.object(restart_mod, "unlink_revocation_tombstones", side_effect=OSError("busy")):
            result = self._new_controller().boot_workflow_engine()
        self.assertEqual(result.mode, "ready")
        self.assertNotEqual(self._get_run("run_revoked")["status"], "running")

    def test_boot_refuses_a_store_without_its_supervisor_row(self) -> None:
        # The journal check needs the row, so the epoch bump is the step that finds it missing.
        self.store.conn.execute("CREATE TEMP TRIGGER hide_meta BEFORE UPDATE ON main.supervisor_meta "
                                "BEGIN SELECT RAISE(IGNORE); END")
        try:
            self.assertEqual(self.code(WorkflowStoreError, self._new_controller().boot_workflow_engine),
                             "SUPERVISOR_META_MISSING")
        finally:
            self.store.conn.execute("DROP TRIGGER IF EXISTS temp.hide_meta")

    def test_boot_fails_staging_runs_once_per_plan(self) -> None:
        for run_id in ("run_stage_a", "run_stage_b"):
            self._seed_run(run_id=run_id, instance_name=run_id.replace("_", "-"), status="admitted_staging",
                           with_lane=False)
        self._new_controller().boot_workflow_engine()
        self.assertEqual({self._get_run(r)["status"] for r in ("run_stage_a", "run_stage_b")}, {"failed"})

    def test_operator_actions_need_the_right_run_state(self) -> None:
        self._seed_run(run_id="run_failed", instance_name="inst-failed", status="failed")
        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        self.assertEqual(self.code(WorkflowPolicyError, ctrl.complete_post_recovery_boot),
                         "BOOT_BARRIER_ALREADY_COMPLETED")
        self.assertEqual(self.code(WorkflowPolicyError, ctrl.pause_run, self.op_session, run_id="run_failed"),
                         "RUN_NOT_PAUSABLE")
        self.assertEqual(self.code(WorkflowPolicyError, ctrl.stop_paused_run, self.op_session, run_id="run_failed"),
                         "RUN_NOT_PAUSED")
        self.assertEqual(self.code(WorkflowPolicyError, ctrl.build_resume_batch_card, self.op_session,
                                   include_run_ids=[f"run_{n}" for n in range(17)]),
                         ERR_MAX_BATCH_CARD_RUNS_EXCEEDED)

    def booted_card(self, *run_ids: str) -> tuple[WorkflowRestartController, Any]:
        for run_id in run_ids:
            self._seed_run(run_id=run_id, instance_name=run_id.replace("_", "-"))
        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        return ctrl, ctrl.build_resume_batch_card(self.op_session)

    def approve(self, ctrl: WorkflowRestartController, card: Any, session: Any = None) -> Any:
        return ctrl.approve_resume_batch(session or self.op_session, card_id=card.card_id,
                                         card_digest=card.card_digest,
                                         selected_run_ids=[e.run_id for e in card.eligible_entries])

    def test_cached_cards_are_reused_only_while_still_valid(self) -> None:
        ctrl, card = self.booted_card("run_cache")
        key, card_id = next(iter(ctrl._card_cache_index.items()))
        rec = ctrl._live_cards[card_id]
        lookup = ctrl._lookup_cached_card
        now = self.clock.wall_us()
        self.assertIs(lookup(key, mint_now_us=now), card)
        for changes, kwargs in (({"consumed_at_us": 1}, {}),
                                ({"card": replace(card, daemon_incarnation="0" * 64)}, {}),
                                ({}, {"mint_now_us": card.card_expires_at_us}),
                                ({"card_boot_id": "boot-a"}, {"current_boot_id": "boot-b"}),
                                ({"card_boottime_expires_at_us": 5}, {"mint_boot_after_us": 5})):
            with self.subTest(changes=changes, kwargs=kwargs):
                ctrl._live_cards[card_id] = replace(rec, **changes)
                self.assertIsNone(lookup(key, **{"mint_now_us": now, **kwargs}))
        ctrl._live_cards.pop(card_id)
        self.assertIsNone(lookup(key, mint_now_us=now))

    def test_approval_rechecks_the_card_against_the_live_daemon_and_clock(self) -> None:
        ctrl, card = self.booted_card("run_pre")
        rec = ctrl._live_cards[card.card_id]
        other_session = OperatorSession(session_id="sess_other", principal_id="operator-alice")
        self.assertEqual(self.code(WorkflowAuthError, self.approve, ctrl, card, other_session),
                         "OPERATOR_SESSION_MISMATCH")
        for changes, code in (({"card": replace(card, daemon_incarnation="0" * 64)},
                               restart_mod.ERR_DAEMON_INCARNATION_MISMATCH),
                              ({"card_boot_id": "other-boot"}, ERR_BATCH_CARD_EXPIRED),
                              ({"card_boottime_expires_at_us": 0}, ERR_BATCH_CARD_EXPIRED)):
            with self.subTest(code=code, changes=sorted(changes)):
                ctrl._live_cards[card.card_id] = replace(rec, **changes)
                self.assertEqual(self.code(WorkflowStaleError, self.approve, ctrl, card), code)
        ctrl._live_cards[card.card_id] = rec
        real_bracket = restart_mod.read_clock_bracket
        for later in ((0, 0, 0, "other-boot"), (0, 0, 1 << 62, None)):
            calls = iter([None, later])

            def bracket(clock: Any, later_sample: Any = None) -> Any:
                sample = next(calls)
                live = real_bracket(clock)
                if sample is None:
                    return live
                return (live[0], live[1], max(live[2], sample[2]), sample[3] or live[3])

            with self.subTest(later=later), mock.patch.object(restart_mod, "read_clock_bracket", bracket):
                ctrl._live_cards[card.card_id] = replace(rec, card_boottime_expires_at_us=1 << 61,
                                                         card_boot_id=self.clock.boot_id())
                self.assertEqual(self.code(WorkflowStaleError, self.approve, ctrl, card), ERR_BATCH_CARD_EXPIRED)
        ctrl._live_cards[card.card_id] = rec
        self.clock.advance_us(card.card_expires_at_us)
        self.assertEqual(self.code(WorkflowStaleError, self.approve, ctrl, card), ERR_BATCH_CARD_EXPIRED)

    def _dispatch_row(self, run_id: str, dispatch_id: str, status: str) -> None:
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO supervision_dispatch_log (
                    dispatch_id, run_id, lane_key, call_kind, route_id, reasoning_effort, status,
                    reservation_id, reserved_microusd, actual_cost_microusd, settlement_status,
                    boot_id, created_at_us, updated_at_us
                ) VALUES (?, ?, 'l1', 'system1', 'decisions:haiku', 'low', ?, NULL, 5000, NULL,
                          'pending', ?, ?, ?)
                """,
                (dispatch_id, run_id, status, self.clock.boot_id(), now_us, now_us),
            )

    def test_uncertain_supervision_dispatches_hold_runs_apart_without_a_quota_ledger(self) -> None:
        self._seed_run(run_id="run_o", instance_name="inst-o", owner_role="orchestrator",
                       owner_principal="orch-lead")
        self._seed_run(run_id="run_r", instance_name="inst-r")
        self._dispatch_row("run_o", "d_flight", "in_flight")
        self._dispatch_row("run_r", "d_reserving", "reserving")
        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        row = self.store.conn.execute(
            "SELECT status, settlement_status FROM supervision_dispatch_log WHERE dispatch_id = 'd_reserving'"
        ).fetchone()
        self.assertEqual((row["status"], row["settlement_status"]), ("rejected_quota", "released"))
        card = ctrl.build_resume_batch_card(self.op_session)
        held = {x.run_id: x.exclusion_reasons for x in card.excluded_runs_with_reasons}
        self.assertIn(restart_mod._REASON_SUPERVISION_DISPATCH_RECONCILE, held["run_o"])
        self.assertEqual(self.code(WorkflowPolicyError, ctrl.workflow_resume, self.orch_principal,
                                   run_id="run_o"), restart_mod.ERR_SUPERVISION_DISPATCH_RECONCILE)

    def test_a_paused_run_whose_reasons_parse_empty_is_held_apart(self) -> None:
        # The table CHECK compares text, so a damaged store can hold an empty array in another spelling.
        for spelling in ("[ ]", "[\n]", " []"):
            with self.subTest(spelling=spelling):
                self.tearDown()
                self.setUp()
                self._seed_run(run_id="run_r1", instance_name="inst-r1")
                ctrl = self._new_controller()
                ctrl.boot_workflow_engine()
                with self.store.write_tx() as conn:
                    conn.execute("UPDATE workflow_runs SET pause_reasons_json = ? WHERE run_id = 'run_r1'",
                                 (spelling,))
                card = ctrl.build_resume_batch_card(self.op_session)
                self.assertEqual([(x.run_id, x.exclusion_reasons) for x in card.excluded_runs_with_reasons],
                                 [("run_r1", ("not_reconfirm_paused",))])
                self.assertEqual(card.eligible_entries, ())

    def test_held_apart_runs_must_keep_their_reasons(self) -> None:
        self._seed_run(run_id="run_keep", instance_name="run-keep")
        self._seed_run(run_id="run_apart", instance_name="run-apart")
        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        ctrl.pause_run(self.op_session, run_id="run_apart")
        card = ctrl.build_resume_batch_card(self.op_session)
        self.assertEqual([x.run_id for x in card.excluded_runs_with_reasons], ["run_apart"])
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_runs SET pause_reasons_json = ? WHERE run_id = 'run_apart'",
                         (json.dumps(["lease_reconfirm_required", "needs_reconcile", "operator_paused"]),))
        self.assertEqual(self.code(WorkflowStaleError, self.approve, ctrl, card), restart_mod.ERR_CARD_SUPERSEDED)

    def test_minting_and_effects_need_an_incarnation_and_a_sound_snapshot(self) -> None:
        ctrl = self._new_controller()
        with self.store.write_tx() as conn:
            self.assertEqual(self.code(WorkflowStoreError, ctrl._mint_and_store_batch_card_in_tx, conn,
                                       operator_session=self.op_session, eligible_specs=[], excluded=(),
                                       mint_now_us=1, mint_boot_before_us=1, current_boot_id="b"),
                             restart_mod.ERR_DAEMON_INCARNATION_MISMATCH)
            self.assertEqual(ctrl._extract_reachable_effects_in_tx(conn, {"workflow_plan_digest": "f" * 64}), ())
            with mock.patch.object(restart_mod, "_verify_run_snapshot_in_tx", return_value={"reachable_effects": 1}):
                self.assertEqual(ctrl._extract_reachable_effects_in_tx(conn, {}), ())

    def test_batch_entries_are_revalidated_inside_the_approval(self) -> None:
        ctrl, card = self.booted_card("run_entry")
        entry = card.eligible_entries[0]
        now, boot = self.clock.wall_us(), self.clock.boottime_us()
        changed = ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY

        def validate(conn: Any, high_water: int = 1 << 40, **changes: Any) -> Any:
            return ctrl._validate_batch_entry_in_tx(conn, entry=replace(entry, **changes), seq_high_water=high_water,
                                                    decision_now_us=now, resume_boot_before_us=boot,
                                                    resume_boot_after_us=boot, pinned_entry_boottime_exp=None)

        with self.store.write_tx() as conn:
            self.assertEqual(self.code(WorkflowStaleError, validate, conn, spec_digest="0" * 64),
                             ERR_PLAN_DIGEST_CHANGED_AFTER_DISPLAY)
            from oc_workflow.ports import EffectiveTargetScope
            self.assertEqual(self.code(WorkflowStaleError, validate, conn,
                                       target_scope=EffectiveTargetScope("bound_targets", ("x",))), changed)
            self.assertEqual(self.code(WorkflowStaleError, validate, conn, remaining_limits_json="{}"), changed)
            self.assertEqual(self.code(WorkflowStaleError, validate, conn, state_version=entry.state_version + 9),
                             changed)
            self.assertEqual(self.code(WorkflowStaleError, validate, conn, high_water=0),
                             ERR_STALE_GRANT_GENERATION_OR_LEASE)
            conn.execute("UPDATE workflow_runs SET pause_reasons_json = ? WHERE run_id = 'run_entry'",
                         (json.dumps(["lease_reconfirm_required", "operator_paused"]),))
            self.assertEqual(self.code(WorkflowStaleError, validate, conn), changed)
            conn.execute("ROLLBACK")
            conn.execute("BEGIN IMMEDIATE")
            self.assertEqual(self.code(WorkflowStaleError, ctrl._consume_batch_card_row_in_tx, conn,
                                       replace(card, card_id="card_absent"), self.op_session.session_id,
                                       decision_now_us=now), ERR_BATCH_CARD_ALREADY_CONSUMED)
        clamp = ctrl._compute_clamped_resume_boottime
        for kwargs in ({"fresh_lease_expires_at_us": 1, "pinned_entry_boottime_exp": None},
                       {"fresh_lease_expires_at_us": now + 10, "pinned_entry_boottime_exp": boot}):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(self.code(WorkflowStaleError, clamp, run_id="r", decision_now_us=now,
                                           resume_boot_before_us=boot, resume_boot_after_us=boot, **kwargs),
                                 "FRESH_LEASE_ALREADY_EXPIRED")
        self.assertEqual(clamp(run_id="r", fresh_lease_expires_at_us=now + 10, decision_now_us=now,
                               resume_boot_before_us=boot, resume_boot_after_us=boot,
                               pinned_entry_boottime_exp=None), boot + 10)
        missing_seq = mock.Mock()
        missing_seq.execute.return_value = mock.Mock(fetchone=lambda: None)
        self.assertEqual(self.code(WorkflowStoreError, ctrl._apply_batch_entries_in_tx, missing_seq, card=card,
                                   operator_session=self.op_session, decision_now_us=now, resume_boot_before_us=boot,
                                   resume_boot_after_us=boot, current_boot_id="b", entries_boottime_exp={}),
                         "GENERATION_SEQ_MISSING")

    def test_a_concurrent_state_change_stops_the_resume(self) -> None:
        ctrl, card = self.booted_card("run_race")
        conn = self.store.conn
        conn.execute("CREATE TEMP TRIGGER hold_resume BEFORE UPDATE OF status ON main.workflow_runs "
                     "WHEN NEW.status = 'running' BEGIN SELECT RAISE(IGNORE); END")
        try:
            self.assertEqual(self.code(WorkflowStaleError, self.approve, ctrl, card),
                             ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY)
        finally:
            conn.execute("DROP TRIGGER IF EXISTS temp.hold_resume")

    def test_resume_authority_and_lease_errors(self) -> None:
        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        self.assertEqual(self.code(WorkflowSchemaError, ctrl.workflow_resume, self.op_principal, run_id="run_absent"),
                         "UNKNOWN_RUN")
        orch = self.orch_principal
        owned = {"owner_role": "orchestrator", "owner_principal": orch.identifier}
        check = ctrl._check_orchestrator_resume_authority
        self.assertEqual(self.code(WorkflowAuthError, check, orch, {**owned, "owner_principal": "x"}, set()),
                         "FORBIDDEN_NOT_OWNER")
        self.assertEqual(self.code(WorkflowPolicyError, check, orch, owned, {"digest_mismatch"}),
                         restart_mod.ERR_SNAPSHOT_INTEGRITY_FAILED)
        self.assertEqual(self.code(WorkflowAuthError, check, orch, owned, {"operator_paused"}),
                         ERR_OPERATOR_RECONFIRM_REQUIRED)
        self.assertEqual(self.code(WorkflowPolicyError, check, orch, owned, set()), "RUN_NOT_OPERATOR_PAUSED")
        authority = ctrl._check_workflow_resume_authority
        self.assertEqual(self.code(WorkflowPolicyError, authority, self.op_principal,
                                   {"pause_reasons_json": '["digest_mismatch"]', "status": "paused"}),
                         restart_mod.ERR_SNAPSHOT_INTEGRITY_FAILED)
        self.assertEqual(self.code(WorkflowPolicyError, authority, self.op_principal,
                                   {"pause_reasons_json": "[]", "status": "running"}), "RUN_NOT_OPERATOR_PAUSED")
        self.assertEqual(self.code(WorkflowLeaseError, ctrl._handle_resume_lease_error, "run_absent",
                                   WorkflowLeaseError("LEASE_EXPIRED", "x")), ERR_LEASE_EXPIRED_REVOKE_REQUIRED)
        ctrl._commit_expired_revocations(["run_absent"], reason="test")

    def test_a_resume_without_an_outcome_fails_closed(self) -> None:
        self._seed_run(run_id="run_out", instance_name="run-out")
        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        ctrl.pause_run(self.op_session, run_id="run_out")
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_runs SET pause_reasons_json = '[\"operator_paused\"]' WHERE run_id = 'run_out'")
        with mock.patch.object(ctrl, "_execute_operator_resume_in_tx", return_value=(None, None)):
            self.assertEqual(self.code(WorkflowStoreError, ctrl.workflow_resume, self.op_principal, run_id="run_out"),
                             "RESUME_OUTCOME_MISSING")
        with self.store.write_tx() as conn, mock.patch.object(restart_mod, "_verify_run_snapshot_in_tx",
                                                             return_value=None):
            self.assertEqual(self.code(WorkflowPolicyError, ctrl._execute_operator_resume_in_tx, conn,
                                       actor=self.op_principal, run={"run_id": "run_out", "state_version": 1},
                                       reasons={"operator_paused"}, decision_now_us=1),
                             restart_mod.ERR_SNAPSHOT_INTEGRITY_FAILED)

    def test_zero_dollar_resumes_check_the_in_memory_grant(self) -> None:
        ctrl = self._new_controller()
        ctrl.boot_workflow_engine()
        run = {"run_id": "run_z", "grant_generation": 3}
        resolve = ctrl._resolve_resume_generation_in_tx
        with mock.patch.object(ctrl, "_verify_run_active_lease_in_tx") as verify:
            ctrl.lease_port = mock.Mock(spec=[])
            self.assertEqual(resolve(None, run=run, is_zero_dollar=True, decision_now_us=10), (3, False))
            verify.assert_called_once()
        expired = mock.Mock(revoked=False, expires_at_us=5, boottime_expires_at_us=None)
        ctrl.lease_port = mock.Mock(get_grant=mock.Mock(return_value=expired))
        self.assertEqual(self.code(WorkflowLeaseError, resolve, None, run=run, is_zero_dollar=True,
                                   decision_now_us=10), "LEASE_EXPIRED")
        foreign = mock.Mock(revoked=False, expires_at_us=50, boottime_expires_at_us=None,
                            daemon_incarnation="0" * 64)
        ctrl.lease_port = mock.Mock(get_grant=mock.Mock(return_value=foreign))
        with self.store.write_tx() as conn:
            generation, fresh = resolve(conn, run=run, is_zero_dollar=True, decision_now_us=10)
        self.assertTrue(fresh)
        self.assertGreater(generation, 0)

    def test_wave3a_reconcile_interrupted_replay_grants_on_boot_and_direct(self) -> None:
        from oc_workflow.restart import reconcile_interrupted_replay_grants

        self._seed_run(run_id="run_w3", instance_name="run-w3")
        now_us = self.clock.wall_us()
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO calibration_replay_candidates (
                    candidate_spec_digest, candidate_rubric_digest, workflow_id,
                    compiled_candidate_json, created_by, created_at_us
                ) VALUES (?, ?, 'user/w3-sup', '{}', 'operator:alice', ?)
                """,
                ("a" * 64, "b" * 64, now_us),
            )
            for gid, inc, status, exp_ms in (
                ("crg_prior_active_1", "0" * 64, "active", (now_us // 1_000) + 60_000),
                ("crg_prior_exec_002", "0" * 64, "executing", (now_us // 1_000) + 60_000),
                ("crg_curr_live_0003", "1" * 64, "active", (now_us // 1_000) + 60_000),
            ):
                conn.execute(
                    """
                    INSERT INTO calibration_replay_grants (
                        grant_id, controller_request_id, grant_generation, daemon_incarnation,
                        requesting_principal, owner_role, run_id, workflow_id,
                        active_spec_digest, active_rubric_digest,
                        candidate_spec_digest, candidate_rubric_digest,
                        sample_set_digest, approved_sample_ids_json,
                        approved_decisions_route, approved_model_effort, route_kind,
                        excerpt_disclosure_json, max_replay_samples, max_replay_calls,
                        max_replay_spend_microusd, expires_at_ms, expires_at_boot_us,
                        status, created_at_us
                    ) VALUES (
                        ?, ?, 1, ?,
                        'operator:alice', 'operator', 'run_w3', 'user/w3-sup',
                        ?, ?, ?, ?,
                        ?, '["s1"]',
                        'decisions:local-rules-v1', 'none', 'synthetic',
                        '{}', 1, 1,
                        0, ?, ?, ?, ?
                    )
                    """,
                    (
                        gid,
                        f"req_{gid}",
                        inc,
                        "c" * 64,
                        "d" * 64,
                        "a" * 64,
                        "b" * 64,
                        "e" * 64,
                        exp_ms,
                        self.clock.boottime_us() + 60_000_000,
                        status,
                        now_us,
                    ),
                )
            conn.execute(
                """
                INSERT INTO calibration_replay_calls (
                    call_id, grant_id, sample_id, call_phase, route_id, reasoning_effort,
                    reservation_id, reserved_microusd, settled_microusd, status,
                    candidate_verdict_kind, candidate_label, candidate_class,
                    candidate_confusion_outcome, created_at_us
                ) VALUES (
                    'crc_inflight_1', 'crg_prior_exec_002', 's1', 'primary',
                    'decisions:local-rules-v1', 'none', NULL, 0, 0, 'in_flight',
                    NULL, NULL, NULL, NULL, ?
                )
                """,
                (now_us,),
            )

        res = reconcile_interrupted_replay_grants(
            self.store,
            current_daemon_incarnation="1" * 64,
            now_wall_us=now_us,
        )
        self.assertEqual(res["expired_grant_ids"], ["crg_prior_active_1"])
        self.assertEqual(res["revoked_executing_grant_ids"], ["crg_prior_exec_002"])
        self.assertEqual(res["uncertain_call_ids"], ["crc_inflight_1"])
        with self.store.read_conn() as conn:
            statuses = {
                r["grant_id"]: r["status"]
                for r in conn.execute("SELECT grant_id, status FROM calibration_replay_grants").fetchall()
            }
            call_status = conn.execute(
                "SELECT status FROM calibration_replay_calls WHERE call_id = 'crc_inflight_1'"
            ).fetchone()["status"]
        self.assertEqual(statuses["crg_prior_active_1"], "expired")
        self.assertEqual(statuses["crg_prior_exec_002"], "revoked")
        self.assertEqual(statuses["crg_curr_live_0003"], "active")
        self.assertEqual(call_status, "uncertain")

        # Also test executing grant with zero in_flight calls (false branch of uncertain_call_ids)
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE calibration_replay_grants SET status = 'executing' WHERE grant_id = 'crg_curr_live_0003'"
            )
        res2 = reconcile_interrupted_replay_grants(
            self.store,
            current_daemon_incarnation="2" * 64,
            now_wall_us=now_us + 1000,
        )
        self.assertEqual(res2["revoked_executing_grant_ids"], ["crg_curr_live_0003"])
        self.assertEqual(res2["uncertain_call_ids"], [])


_DL_INCARNATION = "a" * 64


class TestAwakeableDeadlineRevisionOnAllResumePaths(unittest.TestCase):
    """Verify every resume path bumps item_revision, repins v2 pin, advances human_inbox_seq,
    and refuses stale pre-pause decisions with STALE_ITEM_REVISION."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_root = Path(self._tmp.name) / "state"
        self.state_root.mkdir(mode=0o700)
        os.chmod(self.state_root, 0o700)
        self.clock = FakeClock(start_us=1_760_000_000_000_000)
        self.store = open_workflow_store(self.state_root, now_us=self.clock.wall_us())
        self.staging = WorkflowStagingManager(self.state_root)
        self.lease_port = InMemoryWorkflowLeasePort(_DL_INCARNATION)
        self.degraded = _FakeDegradedPort(hub_is_degraded=False)
        self.engine = WorkflowEngine(
            self.store,
            self.staging,
            self.lease_port,
            self.clock,
            daemon_incarnation=_DL_INCARNATION,
            degraded_port=self.degraded,
            boot_barrier_completed=True,
            supervisor_epoch=1,
        )
        self.inbox = HumanInboxService(
            store=self.store,
            engine=self.engine,
            clock=self.clock,
            state_root=self.state_root,
            daemon_incarnation=_DL_INCARNATION,
            session_validator=lambda _actor, _session: True,
        )
        self.catalog = SyntheticModelCatalog(
            entries=(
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
        self.plan = compile_workflow_plan_wave1(
            parse_and_validate_workflow_toml_wave1(
                SHIP_PIPELINE_TOML,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            ),
            skill_bytes=SKILL_BYTES,
            model_catalog=self.catalog,
        )
        self.op_cli = Principal(
            role=Role.OPERATOR,
            identifier="op-alice",
            session_id="sess-cli-dl",
            channel="local_cli_attended",
        )
        self.op_dash = Principal(
            role=Role.OPERATOR,
            identifier="op-alice",
            session_id="sess-dash-dl",
            channel="dashboard_http",
        )
        self.op_session = OperatorSession(
            session_id="sess-dash-dl",
            principal_id="op-alice",
        )
        self.inbox_session = InboxSession(
            session_id="sess-dash-dl",
            principal_id="op-alice",
            daemon_incarnation=_DL_INCARNATION,
            session_generation=1,
            session_audit_id="audit-sess-dl-1",
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def _new_controller(self) -> WorkflowRestartController:
        return WorkflowRestartController(
            store=self.store,
            staging=self.staging,
            lease_port=self.lease_port,
            clock=self.clock,
            degraded_port=self.degraded,
        )

    def _human_inbox_seq(self) -> int:
        with self.store.read_conn() as conn:
            return int(
                conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()["last_seq"]
            )

    def _build_code_review_pins(self, run_id: str, item_id: str) -> CodeReviewPinAssertion:
        item = self.inbox.get_item(self.op_dash, owner_scope=f"run:{run_id}", item_id=item_id)
        return CodeReviewPinAssertion(
            displayed_item_revision=int(item["item_revision"]),
            displayed_content_digest=str(item["content_digest"]),
            expected_lane_seq=int(item["expected_lane_seq"]),
            expected_repo_id=str(item["expected_repo_id"]),
            expected_base_commit_sha=str(item["expected_base_commit_sha"]),
            expected_commit_sha=str(item["expected_commit_sha"]),
            expected_tree_oid=str(item["expected_tree_oid"]),
            expected_artifact_digest=str(item["expected_artifact_digest"]),
            review_pin_v2_sha256=str(item["review_pin_v2_sha256"]),
        )

    def _start_run_with_open_code_review_gate(
        self, *, instance_name: str, gate_ttl_us: int = 3_600_000_000
    ) -> tuple[str, str, str, CodeReviewPinAssertion]:
        inputs = {
            "instance_name": instance_name,
            "repo_id": "oc-sandbox",
            "base_commit_sha": "1" * 40,
            "task_title": "Verify deadline revision",
            "task_brief_md": "Check item_revision bump on resume.",
        }
        params_digest = compute_run_parameters_digest(inputs)
        limits_digest = hashlib.sha256(
            json.dumps(
                self.plan.limits_snapshot,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
        conf = OperatorDisplayConfirmation(
            workflow_plan_digest=self.plan.workflow_plan_digest,
            spec_digest=self.plan.spec_digest,
            reachable_effects=self.plan.reachable_effects,
            route_kind="synthetic",
            run_parameters_digest=params_digest,
            limits_digest=limits_digest,
            confirmed_by=self.op_cli.identifier,
            confirmed_at_us=self.clock.wall_us(),
        )
        run_id = self.engine.admit_run_operator_cli(
            self.op_cli,
            plan=self.plan,
            skill_bytes=SKILL_BYTES,
            run_parameters=inputs,
            requested_ttl_us=100_000_000_000,
            display_confirmation=conf,
        )
        step1 = self.engine.schedule_next_step(run_id=run_id)
        assert step1 is not None
        self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=step1.step_id,
            lease_epoch=step1.lease_epoch,
            grant_generation=step1.grant_generation,
            outcome_code="lane_completed",
            output_digest="a" * 64,
        )
        with self.store.read_conn() as conn:
            lane = conn.execute(
                "SELECT active_step_id, lane_seq FROM workflow_lane_state WHERE run_id = ? AND lane_key = 'main'",
                (run_id,),
            ).fetchone()
        step_id = str(lane["active_step_id"])
        lane_seq = int(lane["lane_seq"])
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_lane_state SET target_addr = ?, target_incarnation_id = ? "
                "WHERE run_id = ? AND lane_key = 'main'",
                (instance_name, "inc_dl_01", run_id),
            )
        dedupe_key, item_id = compute_gate_dedupe_and_item_id(run_id, "main", step_id, lane_seq)
        spool = publish_gate_spool(
            state_root=self.state_root,
            run_id=run_id,
            item_id=item_id,
            repo_id="oc-sandbox",
            probe_result=ProbeSnapshotResult(
                base_commit_sha="1" * 40,
                commit_sha="2" * 40,
                tree_oid="3" * 40,
                diff_bytes=b"diff --git a/x.py b/x.py\n+x = 1\n",
            ),
            verify_evidence=VerifyEvidence(
                exit_code=0,
                passed=True,
                base_commit_sha="1" * 40,
                candidate_commit_sha="2" * 40,
                candidate_tree_oid="3" * 40,
                output_excerpt="ok",
            ),
        )
        posted = self.inbox.post_gate(
            GatePostRequest(
                run_id=run_id,
                lane_key="main",
                step_id=step_id,
                expected_lane_seq=lane_seq,
                item_id=item_id,
                title="Review change",
                summary_md="Verify passed.",
                evidence={"verify_passed": True},
                actions=("approve", "request_changes", "reject"),
                spool=spool,
                gate_ttl_us=gate_ttl_us,
                dedupe_key=dedupe_key,
            )
        )
        pins_before = self._build_code_review_pins(run_id, posted.item_id)
        self.assertEqual(pins_before.displayed_item_revision, 1)
        return run_id, posted.item_id, posted.awakeable_ref, pins_before

    def _assert_resumed_gate_bumped_and_rejects_stale_rev(
        self,
        *,
        run_id: str,
        item_id: str,
        token_hash: str,
        pins_before: CodeReviewPinAssertion,
        seq_before: int,
        expected_expires_at_us: int,
        resolve_after: bool = True,
    ) -> None:
        with self.store.read_conn() as conn:
            aw = conn.execute(
                "SELECT expires_at_us, paused_remaining_ttl_us FROM workflow_awakeables WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        self.assertEqual(int(aw["expires_at_us"]), expected_expires_at_us)
        self.assertIsNone(aw["paused_remaining_ttl_us"])
        self.assertGreater(self._human_inbox_seq(), seq_before)

        item_after = self.inbox.get_item(self.op_dash, owner_scope=f"run:{run_id}", item_id=item_id)
        self.assertEqual(item_after["pin_state"], "normal")
        self.assertEqual(int(item_after["item_revision"]), 2)
        self.assertNotEqual(item_after["review_pin_v2_sha256"], pins_before.review_pin_v2_sha256)

        stale_cmd = InboxResolveCommand(
            item_id=item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins_before,
        )
        with self.assertRaises(InboxResolveError) as ctx:
            self.inbox.resolve_item(self.op_dash, self.inbox_session, stale_cmd)
        self.assertEqual(ctx.exception.code, ERR_STALE_ITEM_REVISION)

        if resolve_after:
            fresh_pins = self._build_code_review_pins(run_id, item_id)
            fresh_cmd = InboxResolveCommand(
                item_id=item_id,
                owner_scope=f"run:{run_id}",
                action_id="reject",
                pins=fresh_pins,
            )
            receipt = self.inbox.resolve_item(self.op_dash, self.inbox_session, fresh_cmd)
            self.assertEqual(receipt.item_id, item_id)
            self.assertEqual(receipt.action_id, "reject")

    def test_caller1_reconcile_unpause_bumps_revision_repins_and_rejects_stale_decision(self) -> None:
        run_id, item_id, tok, pins_before = self._start_run_with_open_code_review_gate(
            instance_name="inst-dl-c1"
        )
        pause_us = self.clock.wall_us()
        rem_ttl_us = 2_400_000_000
        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["needs_reconcile"]',
                       paused_at_us = ?,
                       state_version = state_version + 1,
                       updated_at_us = ?
                 WHERE run_id = ?
                """,
                (pause_us, pause_us, run_id),
            )
            conn.execute(
                "UPDATE workflow_awakeables SET paused_remaining_ttl_us = ? WHERE token_hash = ?",
                (rem_ttl_us, tok),
            )
            conn.execute(
                """
                INSERT INTO workflow_lane_state (
                    run_id, lane_key, current_state, active_step_id, lane_seq,
                    spawns_used, iteration_counts_json, status, target_addr,
                    target_incarnation_id, updated_at_us
                ) VALUES (?, 'aux', 'implement_and_review', 'aux.s1', 1,
                          0, '{}', 'active', 'inst-dl-c1', 'inc_dl_01', ?)
                """,
                (run_id, pause_us),
            )
            conn.execute(
                """
                INSERT INTO workflow_steps (
                    run_id, step_id, lane_key, step_order, state_name, step_kind,
                    effects_json, side_effecting, status, updated_at_us
                ) VALUES (?, 'aux.s1', 'aux', 1, 'implement_and_review', 'execute',
                          '["spawn_lane"]', 1, 'uncertain_needs_reconcile', ?)
                """,
                (run_id, pause_us),
            )

        seq_before = self._human_inbox_seq()
        self.clock.advance_us(15_000_000)
        resume_us = self.clock.wall_us()
        self.engine.reconcile_step(
            self.op_cli,
            run_id=run_id,
            step_id="aux.s1",
            resolution_outcome="completed",
            evidence_digest="e" * 64,
            outcome_code="lane_completed",
        )
        self._assert_resumed_gate_bumped_and_rejects_stale_rev(
            run_id=run_id,
            item_id=item_id,
            token_hash=tok,
            pins_before=pins_before,
            seq_before=seq_before,
            expected_expires_at_us=resume_us + rem_ttl_us,
        )

    def test_caller2_boot_auto_resume_bumps_revision_repins_and_rejects_stale_decision(self) -> None:
        obs_lock, obs_spec_digest, obs_plan_digest, _ = _make_observe_only_lock(
            workflow_id="builtin/obs-dl-auto"
        )
        run_id = "wfrun_obs_dl_c2"
        now_us = self.clock.wall_us()
        rem_ttl_us = 1_500_000_000
        dedupe_key, item_id = compute_gate_dedupe_and_item_id(run_id, "main", "main.s1", 1)
        spool = publish_gate_spool(
            state_root=self.state_root,
            run_id=run_id,
            item_id=item_id,
            repo_id="oc-sandbox",
            probe_result=ProbeSnapshotResult(
                base_commit_sha="1" * 40,
                commit_sha="2" * 40,
                tree_oid="3" * 40,
                diff_bytes=b"diff --git a/o.py b/o.py\n+o = 1\n",
            ),
            verify_evidence=VerifyEvidence(
                exit_code=0,
                passed=True,
                base_commit_sha="1" * 40,
                candidate_commit_sha="2" * 40,
                candidate_tree_oid="3" * 40,
                output_excerpt="ok",
            ),
        )
        params = {
            "instance_name": "inst-obs-c2",
            "repo_id": "oc-sandbox",
            "base_commit_sha": "1" * 40,
            "task_title": "Observe auto-resume",
            "task_brief_md": "Verify deadline revision on boot auto-resume.",
        }
        caps = {
            "max_turns": 12,
            "max_review_rounds": 2,
            "max_spawns": 4,
            "max_decisions_spend_microusd": 0,
            "max_blind_check_spend_microusd": 0,
            "max_decisions_calls_per_hour": 0,
            "max_total_nudges_per_run": 0,
            "max_nudges_per_target_per_hour": 0,
        }
        with self.store.write_tx() as conn:
            gen = allocate_generations_in_tx(conn, count=1)[0]
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, ?, 1, ?, 'synthetic', 'built-in', ?, ?)
                """,
                (
                    obs_plan_digest,
                    obs_spec_digest,
                    str(obs_lock["workflow_id"]),
                    str(obs_lock["semantics_version"]),
                    canonical_json_str(obs_lock),
                    now_us,
                ),
            )
            conn.execute(
                """
                INSERT INTO workflow_runs (
                    run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
                    mode, route_kind, semantics_version, status, pause_reasons_json,
                    autonomy, is_exclusive, state_version, state_json, run_parameters_json,
                    run_parameters_digest, lease_request_id, grant_generation, lease_expires_at_us,
                    effective_target_scope_json, lease_caps_json, cumulative_usage_json,
                    owner_principal, owner_role, started_by, started_by_role,
                    survives_restart, last_event_seq, last_tick_at_us, paused_at_us,
                    created_at_us, updated_at_us
                ) VALUES (
                    ?, ?, ?, ?, 'inst-obs-c2',
                    'statechart', 'synthetic', ?, 'running', '[]',
                    'observe_only', 0, 1, '{}', ?,
                    ?, 'lr_obs_c2', ?, ?,
                    ?, ?, '{}',
                    'op-alice', 'operator', 'op-alice', 'operator',
                    1, 0, NULL, NULL,
                    ?, ?
                )
                """,
                (
                    run_id,
                    str(obs_lock["workflow_id"]),
                    obs_spec_digest,
                    obs_plan_digest,
                    SEMANTICS_VERSION_WAVE1,
                    canonical_json_str(params),
                    compute_run_parameters_digest(params),
                    gen,
                    now_us + 100_000_000_000,
                    canonical_json_str(
                        {
                            "allow_remote_workers": False,
                            "bound_targets": [],
                            "target_selector": "launched_targets",
                        }
                    ),
                    canonical_json_str(caps),
                    now_us,
                    now_us,
                ),
            )
            conn.execute(
                """
                INSERT INTO workflow_lane_state (
                    run_id, lane_key, current_state, active_step_id, lane_seq,
                    spawns_used, iteration_counts_json, status,
                    target_addr, target_incarnation_id, updated_at_us
                ) VALUES (?, 'main', 'observe', 'main.s1', 1,
                          0, '{}', 'active', 'inst-obs-c2', 'inc_obs_02', ?)
                """,
                (run_id, now_us),
            )
            conn.execute(
                """
                INSERT INTO workflow_steps (
                    run_id, step_id, lane_key, step_order, state_name, step_kind,
                    effects_json, side_effecting, status, updated_at_us
                ) VALUES (?, 'main.s1', 'main', 1, 'observe', 'await_human_gate',
                          '["post_human_gate"]', 0, 'awaiting_gate', ?)
                """,
                (run_id, now_us),
            )

        posted = self.inbox.post_gate(
            GatePostRequest(
                run_id=run_id,
                lane_key="main",
                step_id="main.s1",
                expected_lane_seq=1,
                item_id=item_id,
                title="Auto-resume gate",
                summary_md="Verify passed.",
                evidence={"verify_passed": True},
                actions=("approve", "request_changes", "reject"),
                spool=spool,
                gate_ttl_us=rem_ttl_us,
                dedupe_key=dedupe_key,
            )
        )
        tok = posted.awakeable_ref
        pins_before = self._build_code_review_pins(run_id, item_id)
        self.assertEqual(pins_before.displayed_item_revision, 1)

        with self.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'paused',
                       pause_reasons_json = '["lease_reconfirm_required"]',
                       paused_at_us = ?,
                       updated_at_us = ?
                 WHERE run_id = ?
                """,
                (now_us, now_us, run_id),
            )
            conn.execute(
                "UPDATE workflow_awakeables SET paused_remaining_ttl_us = ? WHERE token_hash = ?",
                (rem_ttl_us, tok),
            )

        seq_before = self._human_inbox_seq()
        self.clock.advance_us(25_000_000)
        boot_now_us = self.clock.wall_us()
        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.assertIn(run_id, boot.auto_resumed_run_ids)
        self._assert_resumed_gate_bumped_and_rejects_stale_rev(
            run_id=run_id,
            item_id=item_id,
            token_hash=tok,
            pins_before=pins_before,
            seq_before=seq_before,
            expected_expires_at_us=boot_now_us + rem_ttl_us,
            resolve_after=False,
        )

    def test_caller3_batch_resume_bumps_revision_repins_and_rejects_stale_decision(self) -> None:
        gate_ttl_us = 3_600_000_000
        run_id, item_id, tok, pins_before = self._start_run_with_open_code_review_gate(
            instance_name="inst-dl-c3", gate_ttl_us=gate_ttl_us
        )
        # Simulate daemon restart -> pauses run and snapshots paused_remaining_ttl_us
        self.clock.advance_us(60_000_000)
        rem_ttl_us = gate_ttl_us - 60_000_000
        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.assertIn(run_id, boot.paused_run_ids)

        seq_before = self._human_inbox_seq()
        self.clock.advance_us(120_000_000)
        card = ctrl.build_resume_batch_card(self.op_session)
        resume_now_us = self.clock.wall_us()
        ctrl.approve_resume_batch(
            self.op_session,
            card_id=card.card_id,
            card_digest=card.card_digest,
            selected_run_ids=[run_id],
        )
        self._assert_resumed_gate_bumped_and_rejects_stale_rev(
            run_id=run_id,
            item_id=item_id,
            token_hash=tok,
            pins_before=pins_before,
            seq_before=seq_before,
            expected_expires_at_us=resume_now_us + rem_ttl_us,
        )

    def test_caller4_operator_workflow_resume_bumps_revision_repins_and_rejects_stale_decision(self) -> None:
        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.engine.supervisor_epoch = boot.supervisor_epoch
        gate_ttl_us = 3_600_000_000
        run_id, item_id, tok, pins_before = self._start_run_with_open_code_review_gate(
            instance_name="inst-dl-c4", gate_ttl_us=gate_ttl_us
        )
        self.clock.advance_us(30_000_000)
        rem_ttl_us = gate_ttl_us - 30_000_000
        ctrl.pause_run(self.op_session, run_id=run_id)

        seq_before = self._human_inbox_seq()
        self.clock.advance_us(90_000_000)
        resume_now_us = self.clock.wall_us()
        res = ctrl.workflow_resume(self.op_cli, run_id=run_id)
        self.assertEqual(res.status, "running")
        self._assert_resumed_gate_bumped_and_rejects_stale_rev(
            run_id=run_id,
            item_id=item_id,
            token_hash=tok,
            pins_before=pins_before,
            seq_before=seq_before,
            expected_expires_at_us=resume_now_us + rem_ttl_us,
        )

    def test_pre_tampered_code_review_row_bumps_revision_without_laundering_anomaly(self) -> None:
        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.engine.supervisor_epoch = boot.supervisor_epoch
        gate_ttl_us = 3_600_000_000
        run_id, item_id, tok, pins_before = self._start_run_with_open_code_review_gate(
            instance_name="inst-dl-tamper", gate_ttl_us=gate_ttl_us
        )
        tampered_pin = "0" * 64
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                (tampered_pin, item_id),
            )
        item_pre = self.inbox.get_item(self.op_dash, owner_scope=f"run:{run_id}", item_id=item_id)
        self.assertEqual(item_pre["pin_state"], "anomaly")
        self.assertEqual(int(item_pre["item_revision"]), 1)

        self.clock.advance_us(30_000_000)
        rem_ttl_us = gate_ttl_us - 30_000_000
        ctrl.pause_run(self.op_session, run_id=run_id)

        seq_before = self._human_inbox_seq()
        self.clock.advance_us(45_000_000)
        resume_now_us = self.clock.wall_us()
        ctrl.workflow_resume(self.op_cli, run_id=run_id)

        with self.store.read_conn() as conn:
            aw = conn.execute(
                "SELECT expires_at_us, paused_remaining_ttl_us FROM workflow_awakeables WHERE token_hash = ?",
                (tok,),
            ).fetchone()
            row = conn.execute(
                "SELECT item_revision, review_pin_v2_sha256 FROM human_inbox_items WHERE item_id = ?",
                (item_id,),
            ).fetchone()
        self.assertEqual(int(aw["expires_at_us"]), resume_now_us + rem_ttl_us)
        self.assertIsNone(aw["paused_remaining_ttl_us"])
        self.assertEqual(int(row["item_revision"]), 2)
        self.assertEqual(str(row["review_pin_v2_sha256"]), tampered_pin)
        self.assertGreater(self._human_inbox_seq(), seq_before)

        item_post = self.inbox.get_item(self.op_dash, owner_scope=f"run:{run_id}", item_id=item_id)
        self.assertEqual(item_post["pin_state"], "anomaly")
        self.assertEqual(int(item_post["item_revision"]), 2)

        stale_anomaly_pins = AnomalyPinAssertion(
            displayed_item_revision=1,
            displayed_content_digest=pins_before.displayed_content_digest,
        )
        stale_cmd = InboxResolveCommand(
            item_id=item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=stale_anomaly_pins,
        )
        with self.assertRaises(InboxResolveError) as ctx:
            self.inbox.resolve_item(self.op_dash, self.inbox_session, stale_cmd)
        self.assertEqual(ctx.exception.code, ERR_STALE_ITEM_REVISION)

    def test_batch_card_ttl_sums_and_older_db_lease_past_year_9999_fail_closed(self) -> None:
        from oc_workflow.restart import _MAX_SQLITE_INT64

        MAX_HOST_TIME_US = 253_402_300_799_999_999
        HOST_TIME_US_LIMIT_LABEL = "9999-12-31T23:59:59.999999Z"

        with self.assertRaises(WorkflowSchemaError) as ctx_init:
            WorkflowRestartController(
                store=self.store,
                staging=self.staging,
                lease_port=self.lease_port,
                clock=self.clock,
                card_ttl_us=MAX_HOST_TIME_US + 1,
            )
        self.assertEqual(ctx_init.exception.code, "INT_OUT_OF_RANGE")
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_init.exception.detail)

        ctrl = self._new_controller()
        boot = ctrl.boot_workflow_engine()
        self.engine.supervisor_epoch = boot.supervisor_epoch
        run_id, _, _, _ = self._start_run_with_open_code_review_gate(instance_name="inst-cap-restart")
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET status = 'paused', pause_reasons_json = '[\"lease_reconfirm_required\"]' WHERE run_id = ?",
                (run_id,),
            )

        # Direct fresh_lease_ttl_us > MAX_HOST_TIME_US
        with self.assertRaises(WorkflowSchemaError) as ctx_fttl:
            ctrl.build_resume_batch_card(
                self.op_session, include_run_ids=[run_id], fresh_lease_ttl_us=MAX_HOST_TIME_US + 1
            )
        self.assertEqual(ctx_fttl.exception.code, "INT_OUT_OF_RANGE")
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_fttl.exception.detail)

        # Sum overflow: mint_now_us + fresh_lease_ttl_us == MAX_HOST_TIME_US + 1
        now_us = self.clock.wall_us()
        with self.assertRaises(WorkflowSchemaError) as ctx_fsum:
            ctrl.build_resume_batch_card(
                self.op_session,
                include_run_ids=[run_id],
                fresh_lease_ttl_us=MAX_HOST_TIME_US - now_us + 1,
            )
        self.assertEqual(ctx_fsum.exception.code, "INT_OUT_OF_RANGE")
        self.assertIn("fresh_lease_expires_at_us", ctx_fsum.exception.detail)
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_fsum.exception.detail)

        # Exact boundary mint_now_us + fresh_lease_ttl_us == MAX_HOST_TIME_US succeeds
        card_ok = ctrl.build_resume_batch_card(
            self.op_session,
            include_run_ids=[run_id],
            fresh_lease_ttl_us=MAX_HOST_TIME_US - now_us,
        )
        self.assertEqual(card_ok.eligible_entries[0].fresh_lease_expires_at_us, MAX_HOST_TIME_US)

        # Older-DB workflow_runs row with lease_expires_at_us > MAX_HOST_TIME_US fails closed on fresh_lease_ttl_us=None
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET lease_expires_at_us = ? WHERE run_id = ?",
                (MAX_HOST_TIME_US + 1, run_id),
            )
        with self.assertRaises(WorkflowSchemaError) as ctx_old:
            ctrl.build_resume_batch_card(
                self.op_session, include_run_ids=[run_id], fresh_lease_ttl_us=None
            )
        self.assertEqual(ctx_old.exception.code, "INT_OUT_OF_RANGE")
        self.assertIn("fresh_lease_expires_at_us", ctx_old.exception.detail)
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_old.exception.detail)

        # Restore valid lease_expires_at_us; test card_expires_at_us sum overflow and boottime int64 overflow
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET lease_expires_at_us = ? WHERE run_id = ?",
                (MAX_HOST_TIME_US, run_id),
            )
        ctrl_big_card = WorkflowRestartController(
            store=self.store,
            staging=self.staging,
            lease_port=self.lease_port,
            clock=self.clock,
            card_ttl_us=MAX_HOST_TIME_US - now_us + 1,
        )
        ctrl_big_card.boot_workflow_engine()
        with self.assertRaises(WorkflowSchemaError) as ctx_csum:
            ctrl_big_card.build_resume_batch_card(self.op_session, include_run_ids=[run_id])
        self.assertEqual(ctx_csum.exception.code, "INT_OUT_OF_RANGE")
        self.assertIn("card_expires_at_us", ctx_csum.exception.detail)
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_csum.exception.detail)

        # Boottime int64 overflow guards on both fresh_boot_exp and card_boottime_expires_at_us
        saved_boot = self.clock._boottime_us
        try:
            self.clock._boottime_us = _MAX_SQLITE_INT64 - 10
            with self.store.write_tx() as conn:
                conn.execute(
                    "UPDATE workflow_runs SET lease_boottime_expires_at_us = ? WHERE run_id = ?",
                    (_MAX_SQLITE_INT64, run_id),
                )
            with self.assertRaises(WorkflowSchemaError) as ctx_bfresh:
                ctrl.build_resume_batch_card(
                    self.op_session, include_run_ids=[run_id], fresh_lease_ttl_us=100
                )
            self.assertEqual(ctx_bfresh.exception.code, "INT_OUT_OF_RANGE")
            with self.assertRaises(WorkflowSchemaError) as ctx_bcard:
                ctrl.build_resume_batch_card(
                    self.op_session, include_run_ids=[run_id], fresh_lease_ttl_us=None
                )
            self.assertEqual(ctx_bcard.exception.code, "INT_OUT_OF_RANGE")
        finally:
            self.clock._boottime_us = saved_boot

    def test_p1_boot_pauses_late_lease_keeps_sibling_alive_and_workflow_resume_refuses_precommit(self) -> None:
        from oc_workflow.errors import ERR_OPERATOR_RECONFIRM_REQUIRED
        from oc_workflow.restart import (
            _reschedule_timers_after_resume_in_tx,
            _suspend_and_coalesce_timers_in_tx,
        )

        MAX_HOST_TIME_US = 253_402_300_799_999_999
        HOST_TIME_US_LIMIT_LABEL = "9999-12-31T23:59:59.999999Z"

        # P3: wake_grace_us cap on __init__ and now_us + wake_grace_us timer sum caps
        with self.assertRaises(WorkflowSchemaError) as ctx_wg:
            WorkflowRestartController(
                store=self.store,
                staging=self.staging,
                lease_port=self.lease_port,
                clock=self.clock,
                wake_grace_us=MAX_HOST_TIME_US + 1,
            )
        self.assertEqual(ctx_wg.exception.code, "INT_OUT_OF_RANGE")
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_wg.exception.detail)
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowSchemaError) as ctx_s:
                _suspend_and_coalesce_timers_in_tx(
                    conn, run_id="r", now_us=MAX_HOST_TIME_US - 10, wake_grace_us=11
                )
            self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_s.exception.detail)
            with self.assertRaises(WorkflowSchemaError) as ctx_r:
                _reschedule_timers_after_resume_in_tx(
                    conn, run_id="r", resume_now_us=MAX_HOST_TIME_US - 10, wake_grace_us=11
                )
            self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_r.exception.detail)

        # Build zero-dollar observe_only runs eligible for auto-resume:
        # run_bad gets older-DB lease_expires_at_us = MAX_HOST_TIME_US + 1; run_ok stays valid;
        # run_created_bad is paused with created_at_us = MAX_HOST_TIME_US + 1.
        obs_lock, obs_spec_digest, obs_plan_digest, _ = _make_observe_only_lock(
            workflow_id="builtin/zero-observe-cap"
        )
        now_us = self.clock.wall_us()
        caps_json = canonical_json_str(
            {
                "max_turns": 12,
                "max_review_rounds": 2,
                "max_spawns": 4,
                "max_decisions_spend_microusd": 0,
                "max_blind_check_spend_microusd": 0,
                "max_decisions_calls_per_hour": 0,
                "max_total_nudges_per_run": 0,
                "max_nudges_per_target_per_hour": 0,
            }
        )
        scope_json = canonical_json_str(
            {
                "allow_remote_workers": False,
                "bound_targets": [],
                "target_selector": "launched_targets",
            }
        )
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, ?, 1, ?, 'synthetic', 'built-in', ?, ?)
                """,
                (
                    obs_plan_digest,
                    obs_spec_digest,
                    str(obs_lock["workflow_id"]),
                    str(obs_lock["semantics_version"]),
                    canonical_json_str(obs_lock),
                    now_us,
                ),
            )

        def _seed_zero(
            run_id: str,
            inst: str,
            *,
            status: str = "running",
            pause_reasons_json: str = "[]",
            lease_expires_at_us: int | None = None,
            created_at_us: int | None = None,
        ) -> str:
            params = {
                "instance_name": inst,
                "repo_id": "oc-sandbox",
                "base_commit_sha": "1" * 40,
                "task_title": "Zero dollar cap check",
                "task_brief_md": "Verify P1 boot isolation.",
            }
            with self.store.write_tx() as conn:
                gen = allocate_generations_in_tx(conn, count=1)[0]
                conn.execute(
                    """
                    INSERT INTO workflow_runs (
                        run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
                        mode, route_kind, semantics_version, status, pause_reasons_json,
                        autonomy, is_exclusive, state_version, state_json, run_parameters_json,
                        run_parameters_digest, lease_request_id, grant_generation, lease_expires_at_us,
                        effective_target_scope_json, lease_caps_json, cumulative_usage_json,
                        owner_principal, owner_role, started_by, started_by_role,
                        survives_restart, last_event_seq, last_tick_at_us, paused_at_us,
                        created_at_us, updated_at_us
                    ) VALUES (
                        ?, ?, ?, ?, ?,
                        'statechart', 'synthetic', ?, ?, ?,
                        'observe_only', 0, 1, '{}', ?,
                        ?, ?, ?, ?,
                        ?, ?, '{}',
                        ?, 'operator', ?, 'operator',
                        1, 0, NULL, NULL,
                        ?, ?
                    )
                    """,
                    (
                        run_id,
                        str(obs_lock["workflow_id"]),
                        obs_spec_digest,
                        obs_plan_digest,
                        inst,
                        SEMANTICS_VERSION_WAVE1,
                        status,
                        pause_reasons_json,
                        canonical_json_str(params),
                        compute_run_parameters_digest(params),
                        f"lr_{run_id}",
                        gen,
                        lease_expires_at_us if lease_expires_at_us is not None else now_us + 100_000_000_000,
                        scope_json,
                        caps_json,
                        self.op_cli.identifier,
                        self.op_cli.identifier,
                        created_at_us if created_at_us is not None else now_us,
                        now_us,
                    ),
                )
            return run_id

        run_bad = _seed_zero("wfrun_p1_bad", "inst-p1-bad", lease_expires_at_us=MAX_HOST_TIME_US + 1)
        run_ok = _seed_zero("wfrun_p1_ok", "inst-p1-ok")

        # Boot 1: succeeds cleanly without crash; run_bad paused with lease_reconfirm_required (NOT revoked),
        # valid sibling run_ok auto-resumed with live grant!
        ctrl1 = self._new_controller()
        boot1 = ctrl1.boot_workflow_engine()
        self.assertTrue(ctrl1.boot_barrier_completed)
        self.assertEqual(ctrl1.boot_mode, "ready")
        self.assertIn(run_ok, boot1.auto_resumed_run_ids)
        self.assertIn(run_bad, boot1.paused_run_ids)
        self.assertNotIn(run_bad, boot1.revoked_run_ids)
        self.assertIsNotNone(self.lease_port.get_grant(run_ok))
        with self.store.read_conn() as conn:
            r_bad = conn.execute(
                "SELECT status, pause_reasons_json, grant_generation FROM workflow_runs WHERE run_id = ?",
                (run_bad,),
            ).fetchone()
        self.assertEqual(str(r_bad["status"]), "paused")
        self.assertIn("lease_reconfirm_required", json.loads(str(r_bad["pause_reasons_json"])))

        # Boot 2: second restart also succeeds cleanly (no crash loop!) and keeps run_ok alive.
        ctrl2 = self._new_controller()
        boot2 = ctrl2.boot_workflow_engine()
        self.assertTrue(ctrl2.boot_barrier_completed)
        self.assertIn(run_ok, boot2.auto_resumed_run_ids)
        self.assertIn(run_bad, boot2.paused_run_ids)
        self.assertIsNotNone(self.lease_port.get_grant(run_ok))

        # P2-1: run with created_at_us > MAX_HOST_TIME_US is excluded from batch card with readable reason
        run_created_bad = _seed_zero(
            "wfrun_p2_crbad",
            "inst-p2-crbad",
            status="paused",
            pause_reasons_json='["lease_reconfirm_required"]',
            created_at_us=MAX_HOST_TIME_US + 1,
        )
        card = ctrl2.build_resume_batch_card(
            self.op_session, fresh_lease_ttl_us=3_600_000_000
        )
        self.assertEqual([e.run_id for e in card.eligible_entries], [run_bad])
        excl_by_id = {x.run_id: x.exclusion_reasons for x in card.excluded_runs_with_reasons}
        self.assertIn("created_at_out_of_range", excl_by_id[run_created_bad])

        # P1 workflow_resume: older-DB operator_paused run with late lease_expires_at_us refuses BEFORE commit!
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET status = 'paused', pause_reasons_json = '[\"operator_paused\"]' WHERE run_id = ?",
                (run_bad,),
            )
            gen_before = int(
                conn.execute("SELECT grant_generation FROM workflow_runs WHERE run_id = ?", (run_bad,)).fetchone()["grant_generation"]
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_wr:
            ctrl2.workflow_resume(self.op_cli, run_id=run_bad)
        self.assertEqual(ctx_wr.exception.code, ERR_OPERATOR_RECONFIRM_REQUIRED)
        self.assertIn("lease_reconfirm_required", ctx_wr.exception.detail)
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_wr.exception.detail)
        with self.store.read_conn() as conn:
            after = conn.execute(
                "SELECT status, grant_generation FROM workflow_runs WHERE run_id = ?", (run_bad,)
            ).fetchone()
        self.assertEqual(str(after["status"]), "paused")
        self.assertEqual(int(after["grant_generation"]), gen_before)


if __name__ == "__main__":
    unittest.main()
