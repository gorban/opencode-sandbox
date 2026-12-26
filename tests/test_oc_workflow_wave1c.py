"""Comprehensive Wave 1C tests: §3.6 rulings 6.1-6.8, migration, schema selector, GC, and wire adapter."""

from collections.abc import Mapping
import copy
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import sqlite3
import tempfile
from typing import Any
import unittest
from unittest import mock

import oc_workflow.inbox as inbox_mod
import oc_workflow.store as store_mod
from oc_workflow.builtin_pipeline import (
    build_wave1_synthetic_catalog,
    compile_builtin_prd_delivery_pipeline,
)
from oc_workflow.canonical import (
    ANOMALY_LEAF_DIGEST_DOMAIN,
    PLAN_DIGEST_DOMAIN,
    REPO_ID_RE,
    canonical_json_str,
    compute_content_digest,
    compute_review_pin_v2_sha256,
    compute_run_parameters_digest,
    domain_sha256,
    map_allowed_resolver_role,
    validate_run_parameters_wave1,
)
from oc_workflow.dashboard_adapter import (
    DashboardWireAdapter,
    DashboardWireError,
    ERR_CAPACITY_EXCEEDED,
    ERR_DIGEST_MISMATCH,
    ERR_FRAME_INVALID,
    ERR_OP_DISABLED,
    ERR_START_ALREADY_PENDING,
    ERR_START_INPUTS_INVALID,
    derive_start_run_id,
    map_error_to_wire_code,
    resume_batch_card_to_wire,
    validate_start_inputs_wire,
)
from oc_workflow.engine import WorkflowEngine
from oc_workflow.errors import (
    ERR_AWAKEABLE_EXPIRED,
    ERR_CARD_SUPERSEDED,
    ERR_GATE_MISSING_NON_APPROVING_ACTION,
    ERR_INTERNAL,
    ERR_INVALID_ACTION_FOR_REVISION,
    ERR_RUN_PAUSED,
    ERR_SNAPSHOT_INTEGRITY_FAILED,
    ERR_STALE_ITEM_REVISION,
    ERR_STEP_SUPERSEDED,
    ERR_TARGET_CHANGED,
    ERR_UNAUTHORIZED,
    GatePostError,
    InboxResolveError,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStaleError,
    WorkflowStoreError,
)
from oc_workflow.inbox import (
    AnomalyPinAssertion,
    CodeReviewPinAssertion,
    DecisionPinAssertion,
    GatePostRequest,
    HumanInboxService,
    InboxResolveCommand,
    InboxSession,
    classify_pin_state,
    compute_gate_dedupe_and_item_id,
    principal_holds_audience,
)
from oc_workflow.plan import CompiledWorkflowPlan, compile_workflow_plan_wave1
from oc_workflow.ports import (
    FakeClock,
    InMemoryWorkflowLeasePort,
    OperatorDisplayConfirmation,
    OperatorSession,
    Principal,
    Role,
)
from oc_workflow.restart import WorkflowRestartController
from oc_workflow.schema import parse_and_validate_workflow_toml_wave1
from oc_workflow.spool import (
    ProbeSnapshotResult,
    VerifyEvidence,
    cleanup_orphan_gate_spools,
    publish_gate_spool,
)
from oc_workflow.staging import WorkflowStagingManager
from oc_workflow.errors import WorkflowStoreError as _StoreError
from oc_workflow.store import (
    detect_inbox_schema_mode,
    migrate_wave1b_to_wave1c,
    open_workflow_store,
    supersede_gate_in_tx,
    verify_sqlite_schema_hygiene,
)

BASE_SHA = "a" * 40
COMMIT_SHA = "b" * 40
TREE_OID = "c" * 40
INC_A = "1" * 64
INC_B = "2" * 64
REPO_ID = "oc-sandbox"

DECISION_WORKFLOW_TOML = """
schema_version = 1
kind = "workflow@1"
id = "builtin/decision-test"
mode = "statechart"
description = "Wave 1C decision gate test workflow"
autonomy = "nudge_bounded"
orchestrator_skill = "builtin/prd-delivery-pipeline-guide"
survives_restart = true

[scope]
allow_remote_workers = false
target_selector = "bound_targets"
bound_targets = ["inst-dec-ok"]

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
name = "decide"
shape = "human_gate_async"
initial = true
terminal = false
ttl_s = 3600
on_timeout = "cancel"
actions = ["approve", "reject"]
require_commit_pin = false
effects = ["post_human_gate"]

[[states]]
name = "done"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_complete"
effects = ["terminal_complete"]

[[states]]
name = "cancelled"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_cancel"
effects = ["terminal_cancel"]

[[states]]
name = "rejected"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_reject"
effects = ["terminal_reject"]

[[transitions]]
src = "decide"
dst = "done"
when = "gate_approve"

[[transitions]]
src = "decide"
dst = "rejected"
when = "gate_reject"

[[transitions]]
src = "decide"
dst = "cancelled"
when = "gate_timeout_cancel"
"""


def _make_params(instance_name: str = "inst-w1c", repo_id: str = REPO_ID) -> dict[str, str]:
    return {
        "instance_name": instance_name,
        "repo_id": repo_id,
        "base_commit_sha": BASE_SHA,
        "task_title": "Wave 1C test task",
        "task_brief_md": "Verify Wave 1C rulings 6.1-6.8.",
    }


def _snapshot_core_tables(conn: sqlite3.Connection) -> dict[str, list[tuple[Any, ...]]]:
    tables = (
        "workflow_runs",
        "workflow_lane_state",
        "workflow_steps",
        "human_inbox_items",
        "workflow_awakeables",
        "workflow_event_log",
    )
    snap: dict[str, list[tuple[Any, ...]]] = {}
    for tbl in tables:
        rows = conn.execute(f"SELECT * FROM {tbl}").fetchall()
        snap[tbl] = [tuple(r.values()) for r in rows]
    receipt_rows = conn.execute(
        "SELECT id, actor, action, target, outcome, detail_json, prev_hash, entry_hash "
        "FROM audit_log WHERE action != 'inbox_resolve_rejected' ORDER BY id ASC"
    ).fetchall()
    snap["audit_log_non_reject"] = [tuple(r.values()) for r in receipt_rows]
    return snap


class _Wave1CHarness:
    """Self-contained Wave 1C test harness with store, engine, inbox, restart, and adapter."""

    def __init__(self, tmp_dir: str, *, schema_mode: str = "wave1c") -> None:
        self.root = Path(tmp_dir)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.clock = FakeClock()
        self.store = open_workflow_store(
            self.state_dir, schema_mode=schema_mode, now_us=self.clock.wall_us()  # type: ignore[arg-type]
        )
        self.staging = WorkflowStagingManager(self.state_dir)
        self.lease_port = InMemoryWorkflowLeasePort(INC_A)
        self.engine = WorkflowEngine(
            self.store,
            self.staging,
            self.lease_port,
            self.clock,
            daemon_incarnation=INC_A,
            boot_barrier_completed=True,
        )
        self.inbox = HumanInboxService(
            store=self.store,
            engine=self.engine,
            clock=self.clock,
            state_root=self.state_dir,
            daemon_incarnation=INC_A,
        )
        self.restart = WorkflowRestartController(
            store=self.store,
            staging=self.staging,
            lease_port=self.lease_port,
            clock=self.clock,
            degraded_port=None,
        )
        self.plan = compile_builtin_prd_delivery_pipeline()
        self.skill_bytes = self.plan.skill_bytes
        self.adapter = DashboardWireAdapter(
            store=self.store,
            engine=self.engine,
            inbox=self.inbox,
            restart=self.restart,
            plans={self.plan.workflow_id: self.plan},
        )
        self.operator_cli = Principal(
            identifier="op-cli-1",
            role=Role.OPERATOR,
            channel="local_cli_attended",
            session_id="sess-cli-1",
        )
        self.operator_dash = Principal(
            identifier="op-dash-1",
            role=Role.OPERATOR,
            channel="dashboard_http",
            session_id="sess-dash-1",
        )
        self.orchestrator = Principal(
            identifier="orch-1",
            role=Role.ORCHESTRATOR,
            channel="orchestrator_uds",
            session_id="sess-orch-1",
        )
        self.session = InboxSession(
            session_id="sess-dash-1",
            principal_id="op-dash-1",
            daemon_incarnation=INC_A,
            session_generation=1,
            session_audit_id="audit-sess-1",
        )
        self.op_session = OperatorSession(
            principal_id="op-dash-1",
            session_id="sess-dash-1",
            role=Role.OPERATOR,
        )

    def close(self) -> None:
        self.store.close()

    def _display_conf(self, plan: CompiledWorkflowPlan, params: Mapping[str, str]) -> OperatorDisplayConfirmation:
        return OperatorDisplayConfirmation(
            workflow_plan_digest=plan.workflow_plan_digest,
            spec_digest=plan.spec_digest,
            reachable_effects=plan.reachable_effects,
            route_kind=plan.route_kind,
            limits_digest=hashlib.sha256(
                canonical_json_str(plan.limits_snapshot).encode("utf-8")
            ).hexdigest(),
            run_parameters_digest=compute_run_parameters_digest(params),
            confirmed_by=self.operator_cli.identifier,
            confirmed_at_us=self.clock.wall_us(),
        )

    def start_run_at_gate(
        self,
        *,
        instance_name: str = "inst-w1c",
        allowed_resolver_role: str = "OPERATOR_ONLY",
        owner_scope: str | None = None,
    ) -> tuple[str, str, int, Any, Any]:
        params = _make_params(instance_name=instance_name)
        run_id = self.engine.admit_run_operator_cli(
            self.operator_cli,
            plan=self.plan,
            skill_bytes=self.skill_bytes,
            run_parameters=params,
            requested_ttl_us=3_600_000_000,
            display_confirmation=self._display_conf(self.plan, params),
        )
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
        assert tr2.next_step_id is not None
        gate_step_id = tr2.next_step_id
        with self.store.read_conn() as conn:
            lane_row = conn.execute(
                "SELECT lane_seq FROM workflow_lane_state WHERE run_id = ? AND lane_key = 'main'",
                (run_id,),
            ).fetchone()
            assert lane_row is not None
            lane_seq = int(lane_row["lane_seq"])
        dedupe, item_id = compute_gate_dedupe_and_item_id(run_id, "main", gate_step_id, lane_seq)
        diff_bytes = b"diff --git a/x.py b/x.py\n+ok\n"
        spool = publish_gate_spool(
            state_root=self.state_dir,
            run_id=run_id,
            item_id=item_id,
            repo_id=REPO_ID,
            probe_result=ProbeSnapshotResult(
                base_commit_sha=BASE_SHA,
                commit_sha=COMMIT_SHA,
                tree_oid=TREE_OID,
                diff_bytes=diff_bytes,
            ),
            verify_evidence=VerifyEvidence(
                exit_code=0,
                passed=True,
                base_commit_sha=BASE_SHA,
                candidate_commit_sha=COMMIT_SHA,
                candidate_tree_oid=TREE_OID,
                output_excerpt="ok",
            ),
        )
        posted = self.inbox.post_gate(
            GatePostRequest(
                run_id=run_id,
                lane_key="main",
                step_id=gate_step_id,
                expected_lane_seq=lane_seq,
                item_id=item_id,
                title="Review PR changes",
                summary_md="Verify diff carefully.",
                evidence={"summary": "verify passed"},
                actions=("approve", "request_changes", "reject"),
                spool=spool,
                gate_ttl_us=3_600_000_000,
                owner_scope=owner_scope or f"run:{run_id}",
                dedupe_key=dedupe,
                allowed_resolver_role=allowed_resolver_role,  # type: ignore[arg-type]
            )
        )
        return run_id, gate_step_id, lane_seq, spool, posted

    def build_normal_pins(self, run_id: str, item_id: str) -> CodeReviewPinAssertion:
        view = self.inbox.get_item(
            self.operator_dash, owner_scope=f"run:{run_id}", item_id=item_id
        )
        return CodeReviewPinAssertion(
            displayed_item_revision=int(view["item_revision"]),
            displayed_content_digest=str(view["content_digest"]),
            expected_lane_seq=int(view["expected_lane_seq"]),
            expected_repo_id=str(view["expected_repo_id"]),
            expected_base_commit_sha=str(view["expected_base_commit_sha"]),
            expected_commit_sha=str(view["expected_commit_sha"]),
            expected_tree_oid=str(view["expected_tree_oid"]),
            expected_artifact_digest=str(view["expected_artifact_digest"]),
            review_pin_v2_sha256=str(view["review_pin_v2_sha256"]),
        )


class TestWave1CRulingsAndMigration(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.h = _Wave1CHarness(self._td.name)

    def tearDown(self) -> None:
        self.h.close()
        self._td.cleanup()

    def test_ruling_6_1_resolver_role_mapping_and_audience_authority(self) -> None:
        self.assertEqual(map_allowed_resolver_role("OPERATOR_ONLY"), "operator_only")
        self.assertEqual(map_allowed_resolver_role("HOST_INTERNAL"), "host_internal")
        for bad in (None, "", "operator_only", "ORCHESTRATOR_SUBTREE", "UNKNOWN", 123):
            self.assertIsNone(map_allowed_resolver_role(bad))
        self.assertTrue(principal_holds_audience(self.h.operator_dash, "operator_only"))
        self.assertTrue(principal_holds_audience(self.h.operator_cli, "operator_only"))
        self.assertFalse(principal_holds_audience(self.h.operator_dash, "host_internal"))
        self.assertFalse(principal_holds_audience(self.h.orchestrator, "operator_only"))
        self.assertFalse(principal_holds_audience(self.h.operator_dash, None))

        # HOST_INTERNAL gate refused UNAUTHORIZED in get_item and resolve_item
        run_id, _, lane_seq, spool, posted = self.h.start_run_at_gate(
            instance_name="inst-host-int", allowed_resolver_role="HOST_INTERNAL"
        )
        with self.assertRaises(InboxResolveError) as ctx_get:
            self.h.inbox.get_item(
                self.h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
            )
        self.assertEqual(ctx_get.exception.code, ERR_UNAUTHORIZED)
        with self.assertRaises(InboxResolveError) as ctx_res:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id=posted.item_id,
                    owner_scope=f"run:{run_id}",
                    action_id="reject",
                    pins=CodeReviewPinAssertion(
                        displayed_item_revision=1,
                        displayed_content_digest=posted.content_digest,
                        expected_lane_seq=lane_seq,
                        expected_repo_id=REPO_ID,
                        expected_base_commit_sha=BASE_SHA,
                        expected_commit_sha=COMMIT_SHA,
                        expected_tree_oid=TREE_OID,
                        expected_artifact_digest=spool.artifact_digest,
                        review_pin_v2_sha256=posted.review_pin_v2_sha256,
                    ),
                ),
            )
        self.assertEqual(ctx_res.exception.code, ERR_UNAUTHORIZED)

    def test_ruling_6_2_triggers_and_zero_read_authorizer_before_authority_and_shape(self) -> None:
        run_id, _, _, _, posted = self.h.start_run_at_gate(instance_name="inst-r62")
        # Immutability triggers on gate_kind, audience_role, and workflow_awakeables.item_id
        with self.assertRaises(sqlite3.IntegrityError):
            self.h.store.conn.execute(
                "UPDATE human_inbox_items SET gate_kind = 'decision' WHERE item_id = ?",
                (posted.item_id,),
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.h.store.conn.execute(
                "UPDATE human_inbox_items SET audience_role = 'host_internal' WHERE item_id = ?",
                (posted.item_id,),
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.h.store.conn.execute(
                "UPDATE workflow_awakeables SET item_id = NULL WHERE token_hash = ?",
                (posted.awakeable_ref,),
            )

        # SQLite set_authorizer: zero workflow_runs and zero actions_json reads on shape mismatch & closed exit!
        reads: list[tuple[str, str]] = []

        def _auth(action: int, arg1: Any, arg2: Any, _db: Any, _trig: Any) -> int:
            if action == sqlite3.SQLITE_READ:
                reads.append((str(arg1), str(arg2)))
            return sqlite3.SQLITE_OK

        self.h.store.conn.set_authorizer(_auth)
        try:
            # 1. Decision-shaped frame against code_review row -> TARGET_CHANGED with zero workflow_runs/actions_json reads
            reads.clear()
            with self.assertRaises(InboxResolveError) as ctx_shape:
                self.h.inbox.resolve_item(
                    self.h.operator_dash,
                    self.h.session,
                    InboxResolveCommand(
                        item_id=posted.item_id,
                        owner_scope=f"run:{run_id}",
                        action_id="approve",
                        pins=DecisionPinAssertion(
                            displayed_item_revision=1,
                            displayed_content_digest=posted.content_digest,
                            expected_lane_seq=3,
                        ),
                    ),
                )
            self.assertEqual(ctx_shape.exception.code, ERR_TARGET_CHANGED)
            self.assertFalse(any(t == "workflow_runs" for t, _ in reads))
            self.assertFalse(any(t == "workflow_awakeables" for t, _ in reads))
            self.assertFalse(any(c == "actions_json" for _, c in reads))

            # 2. Closed item (superseded) -> STEP_SUPERSEDED with zero workflow_runs/actions_json reads
            with self.h.store.write_tx() as conn:
                supersede_gate_in_tx(
                    conn,
                    run_id=run_id,
                    awakeable_ref=posted.awakeable_ref,
                    new_status="superseded",
                    reason="test_sup",
                    now_us=self.h.clock.wall_us(),
                )
            reads.clear()
            with self.assertRaises(InboxResolveError) as ctx_sup:
                self.h.inbox.resolve_item(
                    self.h.operator_dash,
                    self.h.session,
                    InboxResolveCommand(
                        item_id=posted.item_id,
                        owner_scope=f"run:{run_id}",
                        action_id="reject",
                        pins=AnomalyPinAssertion(
                            displayed_item_revision=2,
                            displayed_content_digest="0" * 64,
                        ),
                    ),
                )
            self.assertEqual(ctx_sup.exception.code, ERR_STEP_SUPERSEDED)
            self.assertFalse(any(t == "workflow_runs" for t, _ in reads))
            self.assertFalse(any(c == "actions_json" for _, c in reads))

            # 3. Closed-leaf projection (inbox.get and inbox.list) reads zero workflow_runs and zero actions_json!
            reads.clear()
            closed_view = self.h.inbox.get_item(
                self.h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
            )
            self.assertEqual(closed_view["pin_state"], "closed")
            self.assertFalse(closed_view["pin_anomaly"])
            self.assertFalse(closed_view["pin_verified"])
            self.assertEqual(closed_view["actions"], [])
            self.assertNotIn("expected_repo_id", closed_view)
            self.assertFalse(any(t == "workflow_runs" for t, _ in reads))
            self.assertFalse(any(c == "actions_json" for _, c in reads))

            reads.clear()
            listed = self.h.inbox.list_items(
                self.h.operator_dash, owner_scope=f"run:{run_id}"
            )
            self.assertEqual(len(listed.items), 1)
            self.assertEqual(listed.items[0]["pin_state"], "closed")
            self.assertFalse(any(c == "actions_json" for _, c in reads))
        finally:
            self.h.store.conn.set_authorizer(None)

    def test_ruling_6_3_actions_only_tamper_negative_control_and_anomaly_digest(self) -> None:
        run_id, _, _, _, posted = self.h.start_run_at_gate(instance_name="inst-r63")
        normal_pins = self.h.build_normal_pins(run_id, posted.item_id)

        # Mutate ONLY actions_json (attacker removes reject or adds bogus action)
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET actions_json = '[]' WHERE item_id = ?",
                (posted.item_id,),
            )

        view = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
        )
        self.assertEqual(view["pin_state"], "anomaly")
        self.assertEqual(view["anomaly_reason"], "review_pin_mismatch")
        self.assertEqual(view["actions"], [{"action_id": "reject", "kind": "reject", "label": None}])
        # Projected anomaly digest MUST differ from stored content_digest!
        self.assertNotEqual(view["content_digest"], posted.content_digest)

        # Normal-tagged click -> TARGET_CHANGED (tag mismatch)
        with self.assertRaises(InboxResolveError) as ctx_norm:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id=posted.item_id,
                    owner_scope=f"run:{run_id}",
                    action_id="approve",
                    pins=normal_pins,
                ),
            )
        self.assertEqual(ctx_norm.exception.code, ERR_TARGET_CHANGED)

        # Anomaly-tagged approve/request_changes -> INVALID_ACTION_FOR_REVISION
        anom_pins = AnomalyPinAssertion(
            displayed_item_revision=1,
            displayed_content_digest=str(view["content_digest"]),
        )
        for forbidden in ("approve", "mark_reviewed", "request_changes"):
            with self.assertRaises(InboxResolveError) as ctx_forb:
                self.h.inbox.resolve_item(
                    self.h.operator_dash,
                    self.h.session,
                    InboxResolveCommand(
                        item_id=posted.item_id,
                        owner_scope=f"run:{run_id}",
                        action_id=forbidden,
                        pins=anom_pins,
                    ),
                )
            self.assertEqual(ctx_forb.exception.code, ERR_INVALID_ACTION_FOR_REVISION)

        # Stale projected anomaly digest -> STALE_ITEM_REVISION
        with self.assertRaises(InboxResolveError) as ctx_stale:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id=posted.item_id,
                    owner_scope=f"run:{run_id}",
                    action_id="reject",
                    pins=AnomalyPinAssertion(
                        displayed_item_revision=1,
                        displayed_content_digest=posted.content_digest,
                    ),
                ),
            )
        self.assertEqual(ctx_stale.exception.code, ERR_STALE_ITEM_REVISION)

        # Anomaly-tagged reject with projected anomaly digest -> succeeds & settles 'cancelled'
        res = self.h.inbox.resolve_item(
            self.h.operator_dash,
            self.h.session,
            InboxResolveCommand(
                item_id=posted.item_id,
                owner_scope=f"run:{run_id}",
                action_id="reject",
                pins=anom_pins,
            ),
        )
        self.assertEqual(res.transition.run_status, "cancelled")

        # Second click with a new key after anomaly reject -> STALE_ITEM_REVISION
        with self.assertRaises(InboxResolveError) as ctx_second:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id=posted.item_id,
                    owner_scope=f"run:{run_id}",
                    action_id="reject",
                    pins=anom_pins,
                ),
            )
        self.assertEqual(ctx_second.exception.code, ERR_STALE_ITEM_REVISION)

    def test_ruling_6_5_replacement_identity_and_advisory_squatting_test(self) -> None:
        # replacement_seq == 0 matches exact Wave 1B dedupe/item_id; > 0 produces distinct id
        d0, id0 = compute_gate_dedupe_and_item_id("run1", "main", "main.s3", 3)
        d0_explicit, id0_explicit = compute_gate_dedupe_and_item_id(
            "run1", "main", "main.s3", 3, replacement_seq=0
        )
        d1, id1 = compute_gate_dedupe_and_item_id("run1", "main", "main.s3", 3, replacement_seq=1)
        self.assertEqual((d0, id0), (d0_explicit, id0_explicit))
        self.assertNotEqual(d0, d1)
        self.assertNotEqual(id0, id1)

        # Squatting test (extends V10): open & resolved advisories/escalations naming the exact
        # (workflow_run_id, lane_key, step_id) MUST NOT block post_gate, nor does host gate block them!
        params = _make_params(instance_name="inst-squat")
        run_id = self.h.engine.admit_run_operator_cli(
            self.h.operator_cli,
            plan=self.h.plan,
            skill_bytes=self.h.skill_bytes,
            run_parameters=params,
            requested_ttl_us=3_600_000_000,
            display_confirmation=self.h._display_conf(self.h.plan, params),
        )
        d1_step = self.h.engine.schedule_next_step(run_id=run_id)
        assert d1_step is not None
        self.h.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d1_step.step_id,
            lease_epoch=d1_step.lease_epoch,
            grant_generation=d1_step.grant_generation,
            outcome_code="lane_completed",
        )
        d2_step = self.h.engine.schedule_next_step(run_id=run_id)
        assert d2_step is not None
        tr2 = self.h.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=d2_step.step_id,
            lease_epoch=d2_step.lease_epoch,
            grant_generation=d2_step.grant_generation,
            outcome_code="verify_passed",
        )
        assert tr2.next_step_id is not None
        gate_step_id = tr2.next_step_id
        now_us = self.h.clock.wall_us()

        # Seed open & resolved orchestrator_advisory and supervision_escalation at gate_step_id
        with self.h.store.write_tx() as conn:
            for idx, (src_kind, kind, st) in enumerate(
                [
                    ("orchestrator_advisory", "advisory", "open"),
                    ("orchestrator_advisory", "advisory", "resolved"),
                    ("supervision_escalation", "stuck_lane_escalation", "open"),
                    ("supervision_escalation", "stuck_lane_escalation", "resolved"),
                ]
            ):
                conn.execute(
                    """
                    INSERT INTO human_inbox_items (
                        item_id, content_digest, review_pin_v2_sha256, kind, severity,
                        priority_rank, owner_scope, source_kind, source_id, source_label,
                        lane_paused, awakeable_ref, status, workflow_run_id, lane_key, step_id,
                        title, summary_md, actions_json, created_at_us, updated_at_us,
                        gate_kind, audience_role, replacement_seq, supersedes_item_id
                    ) VALUES (?, ?, '', ?, 'normal', 40, ?, ?, 'orch', 'proposed-by-o',
                              0, NULL, ?, ?, 'main', ?, 'Note', 'Body', '[]', ?, ?,
                              NULL, NULL, 0, NULL)
                    """,
                    (
                        f"adv_{idx}",
                        "a" * 64,
                        kind,
                        f"run:{run_id}",
                        src_kind,
                        st,
                        run_id,
                        gate_step_id,
                        now_us,
                        now_us,
                    ),
                )

        # Now post_gate MUST succeed cleanly at that exact step!
        dedupe, item_id = compute_gate_dedupe_and_item_id(run_id, "main", gate_step_id, 3)
        spool = publish_gate_spool(
            state_root=self.h.state_dir,
            run_id=run_id,
            item_id=item_id,
            repo_id=REPO_ID,
            probe_result=ProbeSnapshotResult(
                base_commit_sha=BASE_SHA,
                commit_sha=COMMIT_SHA,
                tree_oid=TREE_OID,
                diff_bytes=b"diff --git a/a b/a\n+1\n",
            ),
            verify_evidence=VerifyEvidence(
                exit_code=0,
                passed=True,
                base_commit_sha=BASE_SHA,
                candidate_commit_sha=COMMIT_SHA,
                candidate_tree_oid=TREE_OID,
                output_excerpt="ok",
            ),
        )
        posted = self.h.inbox.post_gate(
            GatePostRequest(
                run_id=run_id,
                lane_key="main",
                step_id=gate_step_id,
                expected_lane_seq=3,
                item_id=item_id,
                title="Gate",
                summary_md="Summary",
                evidence={},
                actions=("approve", "request_changes", "reject"),
                spool=spool,
                gate_ttl_us=3_600_000_000,
                owner_scope=f"run:{run_id}",
                dedupe_key=dedupe,
            )
        )
        self.assertEqual(posted.item_id, item_id)

        # Posting another advisory while host gate is open ALSO succeeds
        with self.h.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO human_inbox_items (
                    item_id, content_digest, review_pin_v2_sha256, kind, severity,
                    priority_rank, owner_scope, source_kind, source_id, source_label,
                    lane_paused, awakeable_ref, status, workflow_run_id, lane_key, step_id,
                    title, summary_md, actions_json, created_at_us, updated_at_us,
                    gate_kind, audience_role, replacement_seq, supersedes_item_id
                ) VALUES ('adv_after', ?, '', 'advisory', 'normal', 40, ?, 'orchestrator_advisory',
                          'orch', 'proposed-by-o', 0, NULL, 'open', ?, 'main', ?, 'After',
                          'Body', '[]', ?, ?, NULL, NULL, 0, NULL)
                """,
                ("a" * 64, f"run:{run_id}", run_id, gate_step_id, now_us, now_us),
            )

    def test_ruling_6_6_compiler_requires_reject_and_terminal_reject(self) -> None:
        base_toml = """
schema_version = 1
kind = "workflow@1"
id = "builtin/r66-test"
mode = "statechart"
description = "r66"
autonomy = "nudge_bounded"
orchestrator_skill = "builtin/prd-delivery-pipeline-guide"
survives_restart = true
[scope]
allow_remote_workers = false
target_selector = "bound_targets"
bound_targets = ["inst-dec-ok"]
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
name = "review"
shape = "human_gate_async"
initial = true
terminal = false
ttl_s = 3600
on_timeout = "fail"
actions = ["approve", "request_changes"]
require_commit_pin = true
effects = ["post_human_gate"]
[[states]]
name = "done"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_complete"
effects = ["terminal_complete"]
[[states]]
name = "failed"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_fail"
effects = ["terminal_fail"]
[[transitions]]
src = "review"
dst = "done"
when = "gate_approve"
[[transitions]]
src = "review"
dst = "review"
when = "gate_request_changes"
max_iterations = 1
on_exhausted_dst = "failed"
[[transitions]]
src = "review"
dst = "failed"
when = "gate_timeout_fail"
"""
        with self.assertRaises(WorkflowSchemaError) as ctx1:
            parse_and_validate_workflow_toml_wave1(base_toml, workflow_id="builtin/r66-test", is_builtin=True)
        self.assertEqual(ctx1.exception.code, ERR_GATE_MISSING_NON_APPROVING_ACTION)

        # Adding reject pointing to terminal_fail (not terminal_reject) is ALSO refused!
        bad_dst = base_toml.replace(
            'actions = ["approve", "request_changes"]',
            'actions = ["approve", "request_changes", "reject"]',
        ) + '\n[[transitions]]\nsrc = "review"\ndst = "failed"\nwhen = "gate_reject"\n'
        with self.assertRaises(WorkflowSchemaError) as ctx2:
            parse_and_validate_workflow_toml_wave1(bad_dst, workflow_id="builtin/r66-test", is_builtin=True)
        self.assertEqual(ctx2.exception.code, ERR_GATE_MISSING_NON_APPROVING_ACTION)

    def test_ruling_6_7_origin_mismatch_swap_with_foreign_keys_on(self) -> None:
        run_a, _, _, _, posted_a = self.h.start_run_at_gate(instance_name="inst-swap-a")
        run_b, _, _, _, posted_b = self.h.start_run_at_gate(instance_name="inst-swap-b")

        # Swap A->b and B->a using temporary consumed awakeable c with PRAGMA foreign_keys = ON!
        tok_c = "9" * 64
        now_us = self.h.clock.wall_us()
        with self.h.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_awakeables (
                    token_hash, run_id, lane_key, step_id, expected_lane_seq,
                    allowed_resolver_role, on_timeout, created_at_us, expires_at_us,
                    consumed_at_us, item_id
                ) VALUES (?, ?, 'main', 'main.s3', 3, 'OPERATOR_ONLY', 'fail', ?, ?, 1, NULL)
                """,
                (tok_c, run_a, now_us, now_us + 3_600_000_000),
            )
            conn.execute(
                "UPDATE human_inbox_items SET awakeable_ref = ? WHERE item_id = ?",
                (tok_c, posted_a.item_id),
            )
            conn.execute(
                "UPDATE human_inbox_items SET awakeable_ref = ? WHERE item_id = ?",
                (posted_a.awakeable_ref, posted_b.item_id),
            )
            conn.execute(
                "UPDATE human_inbox_items SET awakeable_ref = ? WHERE item_id = ?",
                (posted_b.awakeable_ref, posted_a.item_id),
            )
            conn.execute("DELETE FROM workflow_awakeables WHERE token_hash = ?", (tok_c,))
            fk_rows = conn.execute("PRAGMA foreign_key_check").fetchall()
            self.assertEqual(fk_rows, [])

        # Also corrupt A into anomaly so we test anomaly reject reaching row 1 origin binding!
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                ("0" * 64, posted_a.item_id),
            )
        view_a = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{run_a}", item_id=posted_a.item_id
        )
        before = _snapshot_core_tables(self.h.store.conn)
        with self.assertRaises(InboxResolveError) as ctx:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id=posted_a.item_id,
                    owner_scope=f"run:{run_a}",
                    action_id="reject",
                    pins=AnomalyPinAssertion(
                        displayed_item_revision=1,
                        displayed_content_digest=str(view_a["content_digest"]),
                    ),
                ),
            )
        self.assertEqual(ctx.exception.code, ERR_UNAUTHORIZED)
        after = _snapshot_core_tables(self.h.store.conn)
        self.assertEqual(before, after)

    def test_ruling_6_7_ten_row_atomic_refusal_matrix_and_row7_per_field(self) -> None:
        def _make_anomaly_gate(inst: str) -> tuple[str, Any, AnomalyPinAssertion]:
            run_id, _, _, _, posted = self.h.start_run_at_gate(instance_name=inst)
            with self.h.store.write_tx() as conn:
                conn.execute(
                    "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                    ("0" * 64, posted.item_id),
                )
            view = self.h.inbox.get_item(
                self.h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
            )
            return (
                run_id,
                posted,
                AnomalyPinAssertion(
                    displayed_item_revision=1,
                    displayed_content_digest=str(view["content_digest"]),
                ),
            )

        def _assert_refused_zero_mutation(
            run_id: str, posted: Any, pins: AnomalyPinAssertion, expected_code: str
        ) -> None:
            before = _snapshot_core_tables(self.h.store.conn)
            with self.assertRaises(InboxResolveError) as ctx:
                self.h.inbox.resolve_item(
                    self.h.operator_dash,
                    self.h.session,
                    InboxResolveCommand(
                        item_id=posted.item_id,
                        owner_scope=f"run:{run_id}",
                        action_id="reject",
                        pins=pins,
                    ),
                )
            self.assertEqual(ctx.exception.code, expected_code)
            self.assertEqual(before, _snapshot_core_tables(self.h.store.conn))

        # Row 1 (with damaged snapshot too -> UNAUTHORIZED wins over snapshot integrity!)
        r1, p1, _ = _make_anomaly_gate("inst-row1")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_awakeables SET allowed_resolver_role = 'HOST_INTERNAL' WHERE token_hash = ?",
                (p1.awakeable_ref,),
            )
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = '{}' WHERE workflow_plan_digest = ?",
                (self.h.plan.workflow_plan_digest,),
            )
        # Re-read view after damaging snapshot so click-binding passes and reaches Section 2 Row 1!
        v1 = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{r1}", item_id=p1.item_id
        )
        a1 = AnomalyPinAssertion(
            displayed_item_revision=1,
            displayed_content_digest=str(v1["content_digest"]),
        )
        _assert_refused_zero_mutation(r1, p1, a1, ERR_UNAUTHORIZED)
        # Restore snapshot for subsequent rows
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = ? WHERE workflow_plan_digest = ?",
                (canonical_json_str(self.h.plan.to_lock_dict()), self.h.plan.workflow_plan_digest),
            )

        # Row 2: awakeable already consumed -> actions=[], resolve refuses STEP_SUPERSEDED
        r2, p2, _ = _make_anomaly_gate("inst-row2")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_awakeables SET consumed_at_us = 1 WHERE token_hash = ?",
                (p2.awakeable_ref,),
            )
        v2 = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{r2}", item_id=p2.item_id
        )
        self.assertEqual(v2["actions"], [])
        a2 = AnomalyPinAssertion(
            displayed_item_revision=1,
            displayed_content_digest=str(v2["content_digest"]),
        )
        _assert_refused_zero_mutation(r2, p2, a2, ERR_STEP_SUPERSEDED)

        # Row 3: awakeable expired -> AWAKEABLE_EXPIRED
        r3, p3, a3 = _make_anomaly_gate("inst-row3")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_awakeables SET expires_at_us = 1 WHERE token_hash = ?",
                (p3.awakeable_ref,),
            )
        _assert_refused_zero_mutation(r3, p3, a3, ERR_AWAKEABLE_EXPIRED)

        # Row 5: run paused -> RUN_PAUSED
        r5, p5, a5 = _make_anomaly_gate("inst-row5")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET status = 'paused', pause_reasons_json = '[\"operator_paused\"]' WHERE run_id = ?",
                (r5,),
            )
        _assert_refused_zero_mutation(r5, p5, a5, ERR_RUN_PAUSED)

        # Row 6: run already terminal -> STEP_SUPERSEDED
        r6, p6, a6 = _make_anomaly_gate("inst-row6")
        with self.h.store.write_tx() as conn:
            conn.execute("UPDATE workflow_runs SET status = 'completed' WHERE run_id = ?", (r6,))
        _assert_refused_zero_mutation(r6, p6, a6, ERR_STEP_SUPERSEDED)

        # Row 7: one case per bound lease field!
        r7, p7, a7 = _make_anomaly_gate("inst-row7")
        orig_grant = self.h.lease_port.get_grant(r7)
        assert orig_grant is not None
        for mut_name, mut_grant in (
            ("expired", replace(orig_grant, expires_at_us=1)),
            ("grant_generation", replace(orig_grant, grant_generation=orig_grant.grant_generation + 99)),
            ("workflow_plan_digest", replace(orig_grant, workflow_plan_digest="f" * 64)),
            ("spec_digest", replace(orig_grant, spec_digest="e" * 64)),
            ("route_kind", replace(orig_grant, route_kind="live")),
            ("semantics_version", replace(orig_grant, semantics_version="wave99")),
            ("instance_name", replace(orig_grant, instance_name="other-inst")),
            ("run_parameters_digest", replace(orig_grant, run_parameters_digest="d" * 64)),
        ):
            self.h.lease_port._grants[r7] = mut_grant
            try:
                _assert_refused_zero_mutation(r7, p7, a7, ERR_STEP_SUPERSEDED)
            finally:
                self.h.lease_port._grants[r7] = orig_grant

        # Row 8: step_kind mutated away from await_human_gate -> STEP_SUPERSEDED
        r8, p8, a8 = _make_anomaly_gate("inst-row8")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET step_kind = 'execute', status = 'pending' "
                "WHERE run_id = ? AND step_id = 'main.s3'",
                (r8,),
            )
        _assert_refused_zero_mutation(r8, p8, a8, ERR_STEP_SUPERSEDED)

        # Row 9: damaged plan snapshot -> SNAPSHOT_INTEGRITY_FAILED (wire: INTERNAL)
        r9, p9, a9 = _make_anomaly_gate("inst-row9")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = '{}' WHERE workflow_plan_digest = ?",
                (self.h.plan.workflow_plan_digest,),
            )
        # Re-read view because damaged snapshot makes anomaly actions=[] (digest changes)
        v9 = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{r9}", item_id=p9.item_id
        )
        self.assertEqual(v9["actions"], [])
        expected_recovery_line = (
            "No dashboard action is available. A gate timeout ends this wait "
            "only while the run is running and its plan can be loaded. "
            "Revoking a run by hand is not available yet."
        )
        self.assertEqual(v9["recovery_line"], expected_recovery_line)
        self.assertNotIn("attended CLI", str(v9["recovery_line"]))
        a9_noplan = AnomalyPinAssertion(
            displayed_item_revision=1,
            displayed_content_digest=str(v9["content_digest"]),
        )
        _assert_refused_zero_mutation(r9, p9, a9_noplan, ERR_SNAPSHOT_INTEGRITY_FAILED)
        self.assertEqual(map_error_to_wire_code(ERR_SNAPSHOT_INTEGRITY_FAILED), ERR_INTERNAL)

    def test_ruling_6_8_corrupted_gate_kind_downgrade_and_decision_gate_lifecycle(self) -> None:
        # 1. Corrupted gate_kind='decision' on a code_review row with pins -> unprojectable/UNAUTHORIZED
        run_id, _, lane_seq, _, posted = self.h.start_run_at_gate(instance_name="inst-r68-corrupt")
        orig_trig_row = self.h.store.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_human_inbox_items_immutable_gate_kind'"
        ).fetchone()
        assert orig_trig_row is not None
        orig_trig_sql = str(orig_trig_row["sql"])
        self.h.store.conn.execute("PRAGMA ignore_check_constraints = ON")
        self.h.store.conn.execute("DROP TRIGGER trg_human_inbox_items_immutable_gate_kind")
        try:
            with self.h.store.write_tx() as conn:
                conn.execute(
                    "UPDATE human_inbox_items SET gate_kind = 'decision' WHERE item_id = ?",
                    (posted.item_id,),
                )
        finally:
            self.h.store.conn.execute("PRAGMA ignore_check_constraints = OFF")
            self.h.store.conn.execute(orig_trig_sql)
        with self.assertRaises(InboxResolveError) as ctx_g:
            self.h.inbox.get_item(
                self.h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
            )
        self.assertEqual(ctx_g.exception.code, ERR_UNAUTHORIZED)
        listed = self.h.inbox.list_items(self.h.operator_dash, owner_scope=f"run:{run_id}")
        self.assertEqual(len(listed.items), 0)
        self.assertEqual(listed.inbox_unprojectable, 1)

        with self.assertRaises(InboxResolveError) as ctx_res:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id=posted.item_id,
                    owner_scope=f"run:{run_id}",
                    action_id="approve",
                    pins=DecisionPinAssertion(
                        displayed_item_revision=1,
                        displayed_content_digest=posted.content_digest,
                        expected_lane_seq=lane_seq,
                    ),
                ),
            )
        self.assertEqual(ctx_res.exception.code, ERR_UNAUTHORIZED)

        # 2. Clear all 7 pin columns too -> passes layer 2, caught at apply by plan-derived gate_kind (TARGET_CHANGED)!
        with self.h.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE human_inbox_items
                   SET expected_repo_id = NULL,
                       expected_base_commit_sha = NULL,
                       expected_commit_sha = NULL,
                       expected_tree_oid = NULL,
                       expected_artifact_digest = NULL,
                       diff_digest = NULL,
                       spool_relpath = NULL
                 WHERE item_id = ?
                """,
                (posted.item_id,),
            )
        with self.assertRaises(InboxResolveError) as ctx_plan:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id=posted.item_id,
                    owner_scope=f"run:{run_id}",
                    action_id="approve",
                    pins=DecisionPinAssertion(
                        displayed_item_revision=1,
                        displayed_content_digest=posted.content_digest,
                        expected_lane_seq=lane_seq,
                    ),
                ),
            )
        self.assertEqual(ctx_plan.exception.code, ERR_TARGET_CHANGED)

        # 3. Genuine Wave 1C decision gate (require_commit_pin=false): post_gate + resolve ok!
        dec_spec = parse_and_validate_workflow_toml_wave1(
            DECISION_WORKFLOW_TOML, workflow_id="builtin/decision-test", is_builtin=True
        )
        dec_plan = compile_workflow_plan_wave1(
            dec_spec,
            skill_bytes=self.h.skill_bytes,
            model_catalog=build_wave1_synthetic_catalog(),
        )
        params = _make_params(instance_name="inst-dec-ok")
        dec_run_id = self.h.engine.admit_run_operator_cli(
            self.h.operator_cli,
            plan=dec_plan,
            skill_bytes=self.h.skill_bytes,
            run_parameters=params,
            requested_ttl_us=3_600_000_000,
            display_confirmation=self.h._display_conf(dec_plan, params),
        )
        dedupe, item_id = compute_gate_dedupe_and_item_id(dec_run_id, "main", "main.s1", 1)
        posted_dec = self.h.inbox.post_gate(
            GatePostRequest(
                run_id=dec_run_id,
                lane_key="main",
                step_id="main.s1",
                expected_lane_seq=1,
                item_id=item_id,
                title="Proceed with deployment?",
                summary_md="No commit pin required.",
                evidence={},
                actions=("approve", "reject"),
                spool=None,
                gate_ttl_us=3_600_000_000,
                owner_scope=f"run:{dec_run_id}",
                dedupe_key=dedupe,
                gate_kind="decision",
            )
        )
        dec_res = self.h.inbox.resolve_item(
            self.h.operator_dash,
            self.h.session,
            InboxResolveCommand(
                item_id=posted_dec.item_id,
                owner_scope=f"run:{dec_run_id}",
                action_id="approve",
                pins=DecisionPinAssertion(
                    displayed_item_revision=1,
                    displayed_content_digest=posted_dec.content_digest,
                    expected_lane_seq=1,
                ),
            ),
        )
        self.assertEqual(dec_res.transition.run_status, "completed")
        self.assertIsNone(dec_res.snapshot_pin)

    def test_wave1b_to_wave1c_migration_origin_swap_and_unverified_terminal_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h1b = _Wave1CHarness(td, schema_mode="wave1b")
            try:
                self.assertEqual(detect_inbox_schema_mode(h1b.store.conn), "wave1b")
                r_a, _, _, _, p_a = h1b.start_run_at_gate(instance_name="inst-mig-a")
                r_b, _, _, _, p_b = h1b.start_run_at_gate(instance_name="inst-mig-b")

                # Interim Wave 1B mode refuses anomaly reject UNAUTHORIZED
                with h1b.store.write_tx() as conn:
                    conn.execute(
                        "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                        ("0" * 64, p_a.item_id),
                    )
                v_a = h1b.inbox.get_item(
                    h1b.operator_dash, owner_scope=f"run:{r_a}", item_id=p_a.item_id
                )
                with self.assertRaises(InboxResolveError) as ctx_interim:
                    h1b.inbox.resolve_item(
                        h1b.operator_dash,
                        h1b.session,
                        InboxResolveCommand(
                            item_id=p_a.item_id,
                            owner_scope=f"run:{r_a}",
                            action_id="reject",
                            pins=AnomalyPinAssertion(
                                displayed_item_revision=1,
                                displayed_content_digest=str(v_a["content_digest"]),
                            ),
                        ),
                    )
                self.assertEqual(ctx_interim.exception.code, ERR_UNAUTHORIZED)
                # Restore p_a pin
                with h1b.store.write_tx() as conn:
                    conn.execute(
                        "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                        (p_a.review_pin_v2_sha256, p_a.item_id),
                    )

                # Swap open awakeable_ref between A and B -> migration MUST refuse and name both runs,
                # leaving PRAGMA foreign_keys == 1!
                tok_c = "8" * 64
                now_us = h1b.clock.wall_us()
                with h1b.store.write_tx() as conn:
                    conn.execute(
                        """
                        INSERT INTO workflow_awakeables (
                            token_hash, run_id, lane_key, step_id, expected_lane_seq,
                            allowed_resolver_role, on_timeout, created_at_us, expires_at_us, consumed_at_us
                        ) VALUES (?, ?, 'main', 'main.s3', 3, 'OPERATOR_ONLY', 'fail', ?, ?, 1)
                        """,
                        (tok_c, r_a, now_us, now_us + 3_600_000_000),
                    )
                    conn.execute(
                        "UPDATE human_inbox_items SET awakeable_ref = ? WHERE item_id = ?",
                        (tok_c, p_a.item_id),
                    )
                    conn.execute(
                        "UPDATE human_inbox_items SET awakeable_ref = ? WHERE item_id = ?",
                        (p_a.awakeable_ref, p_b.item_id),
                    )
                    conn.execute(
                        "UPDATE human_inbox_items SET awakeable_ref = ? WHERE item_id = ?",
                        (p_b.awakeable_ref, p_a.item_id),
                    )
                    conn.execute("DELETE FROM workflow_awakeables WHERE token_hash = ?", (tok_c,))

                with self.assertRaises(WorkflowStoreError) as ctx_mig_fail:
                    migrate_wave1b_to_wave1c(h1b.store.conn)
                self.assertEqual(ctx_mig_fail.exception.code, "MIGRATION_UNVERIFIED_OPEN_AWAKEABLE")
                self.assertIn(r_a, ctx_mig_fail.exception.detail)
                self.assertIn(r_b, ctx_mig_fail.exception.detail)
                fk_after_fail = h1b.store.conn.execute("PRAGMA foreign_keys").fetchone()
                self.assertEqual(next(iter(fk_after_fail.values())), 1)

                # Consume both swapped awakeables -> migration succeeds with item_id=NULL and
                # fail-closed audience_role='host_internal' (NEVER granting operator_only from unverified association!)
                with h1b.store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_awakeables SET consumed_at_us = ? WHERE token_hash IN (?, ?)",
                        (now_us, p_a.awakeable_ref, p_b.awakeable_ref),
                    )
                    conn.execute(
                        "UPDATE human_inbox_items SET status = 'resolved' WHERE item_id IN (?, ?)",
                        (p_a.item_id, p_b.item_id),
                    )
                res = migrate_wave1b_to_wave1c(h1b.store.conn)
                self.assertTrue(res.migrated)
                self.assertEqual(res.awakeables_unverified_terminal, 2)
                self.assertEqual(detect_inbox_schema_mode(h1b.store.conn), "wave1c")
                verify_sqlite_schema_hygiene(h1b.store.conn)
                fk_after_ok = h1b.store.conn.execute("PRAGMA foreign_keys").fetchone()
                self.assertEqual(next(iter(fk_after_ok.values())), 1)
                self.assertEqual(h1b.store.conn.execute("PRAGMA foreign_key_check").fetchall(), [])

                for item_id in (p_a.item_id, p_b.item_id):
                    row = h1b.store.conn.execute(
                        "SELECT audience_role FROM human_inbox_items WHERE item_id = ?", (item_id,)
                    ).fetchone()
                    self.assertEqual(row["audience_role"], "host_internal")
                for tok in (p_a.awakeable_ref, p_b.awakeable_ref):
                    aw = h1b.store.conn.execute(
                        "SELECT item_id FROM workflow_awakeables WHERE token_hash = ?", (tok,)
                    ).fetchone()
                    self.assertIsNone(aw["item_id"])
            finally:
                h1b.close()

    def test_schema_selector_rejects_extra_index_trigger_or_comment_tamper(self) -> None:
        self.assertEqual(detect_inbox_schema_mode(self.h.store.conn), "wave1c")
        # Extra index on human_inbox_items -> invalid -> INTERNAL
        self.h.store.conn.execute(
            "CREATE INDEX idx_extra_rogue ON human_inbox_items (created_at_us)"
        )
        self.assertEqual(detect_inbox_schema_mode(self.h.store.conn), "invalid")
        with self.assertRaises(InboxResolveError) as ctx_int:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id="gate_missing",
                    owner_scope="run:none",
                    action_id="reject",
                    pins=AnomalyPinAssertion(
                        displayed_item_revision=1, displayed_content_digest="0" * 64
                    ),
                ),
            )
        self.assertEqual(ctx_int.exception.code, ERR_INTERNAL)

    def test_repin_on_revision_bump_never_launders_preexisting_tamper(self) -> None:
        # 1. Valid code_review row: supersede bumps revision 1->2 and re-pins review_pin_v2_sha256
        r1, _, _, _, p1 = self.h.start_run_at_gate(instance_name="inst-repin-ok")
        with self.h.store.write_tx() as conn:
            supersede_gate_in_tx(
                conn,
                run_id=r1,
                awakeable_ref=p1.awakeable_ref,
                new_status="superseded",
                reason="test_repin",
                now_us=self.h.clock.wall_us(),
            )
            row1 = conn.execute(
                "SELECT item_revision, review_pin_v2_sha256 FROM human_inbox_items WHERE item_id = ?",
                (p1.item_id,),
            ).fetchone()
        self.assertEqual(int(row1["item_revision"]), 2)
        self.assertNotEqual(str(row1["review_pin_v2_sha256"]), p1.review_pin_v2_sha256)

        # 2. Tampered row: supersede bumps revision 1->2 but leaves tampered review_pin_v2_sha256 UNCHANGED!
        r2, _, _, _, p2 = self.h.start_run_at_gate(instance_name="inst-repin-tamper")
        corrupt_pin = "f" * 64
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                (corrupt_pin, p2.item_id),
            )
            supersede_gate_in_tx(
                conn,
                run_id=r2,
                awakeable_ref=p2.awakeable_ref,
                new_status="superseded",
                reason="test_no_launder",
                now_us=self.h.clock.wall_us(),
            )
            row2 = conn.execute(
                "SELECT item_revision, review_pin_v2_sha256 FROM human_inbox_items WHERE item_id = ?",
                (p2.item_id,),
            ).fetchone()
        self.assertEqual(int(row2["item_revision"]), 2)
        self.assertEqual(str(row2["review_pin_v2_sha256"]), corrupt_pin)

    def test_prdn_repo_id_lowercase_and_held_apart_reread_and_orphan_spool_gc(self) -> None:
        # 1. prdn-repo-id-lowercase
        self.assertIsNone(REPO_ID_RE.fullmatch("Oc-Sandbox"))
        upper_params = _make_params(repo_id="Oc-Sandbox")
        with self.assertRaises(WorkflowSchemaError):
            validate_run_parameters_wave1(upper_params)
        # Stored uppercase repo_id classifies as malformed_pin_input
        r_uc, _, _, _, p_uc = self.h.start_run_at_gate(instance_name="inst-upper-repo")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET expected_repo_id = 'Oc-Sandbox' WHERE item_id = ?",
                (p_uc.item_id,),
            )
            row = conn.execute(
                "SELECT * FROM human_inbox_items WHERE item_id = ?", (p_uc.item_id,)
            ).fetchone()
            cls = classify_pin_state(conn, row)
        self.assertEqual(cls.pin_state, "anomaly")
        self.assertEqual(cls.anomaly_reason, "malformed_pin_input")
        # Mark r_uc terminal so part 2 tests only r_elig + r_held
        with self.h.store.write_tx() as conn:
            conn.execute("UPDATE workflow_runs SET status = 'failed' WHERE run_id = ?", (r_uc,))

        # 2. Resume card reachable_effects + instance_name + held-apart CARD_SUPERSEDED re-read
        # Plus boot-exclusive orphan gate-spool GC!
        r_elig, _, _, _, _ = self.h.start_run_at_gate(instance_name="inst-res-elig")
        r_held, _, _, _, _ = self.h.start_run_at_gate(instance_name="inst-res-held")

        orphan_tmp = self.h.state_dir / "inbox-spool" / r_elig / "gates" / ".tmp-abcdef1234567890"
        orphan_tmp.mkdir(parents=True, mode=0o700)
        (orphan_tmp / "leftover").write_bytes(b"junk")
        orphan_run_dir = self.h.state_dir / "inbox-spool" / "wfrun_dead0000"
        orphan_run_dir.mkdir(mode=0o700)
        os.chmod(orphan_run_dir, 0o700)
        orphan_gates_dir = orphan_run_dir / "gates"
        orphan_gates_dir.mkdir(mode=0o700)
        os.chmod(orphan_gates_dir, 0o700)
        orphan_run_gate = orphan_gates_dir / "gate_000000000000000000000000"
        orphan_run_gate.mkdir(mode=0o700)
        (orphan_run_gate / "manifest.json").write_bytes(b"{}")
        os.chmod(orphan_run_gate, 0o500)

        boot_res = self.h.restart.boot_workflow_engine()
        self.assertEqual(boot_res.mode, "ready")
        self.assertFalse(orphan_tmp.exists())
        self.assertFalse(orphan_run_gate.exists())
        self.assertIn("wfrun_dead0000", boot_res.spool_cleanup_report.removed_orphan_runs)
        # Live open gate spool for r_elig MUST still exist!
        self.assertTrue((self.h.state_dir / "inbox-spool" / r_elig / "gates").exists())

        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET pause_reasons_json = '[\"lease_reconfirm_required\", \"operator_paused\"]' "
                "WHERE run_id = ?",
                (r_held,),
            )
        card = self.h.restart.build_resume_batch_card(self.h.op_session)
        self.assertEqual(len(card.eligible_entries), 1)
        self.assertEqual(card.eligible_entries[0].instance_name, "inst-res-elig")
        self.assertEqual(
            set(card.eligible_entries[0].reachable_effects),
            set(self.h.plan.reachable_effects),
        )
        wire_card = resume_batch_card_to_wire(card)
        self.assertEqual(wire_card["eligible_entries"][0]["instance_name"], "inst-res-elig")
        self.assertEqual(len(card.excluded_runs_with_reasons), 1)
        self.assertEqual(card.excluded_runs_with_reasons[0].run_id, r_held)

        # Mutate held-apart run's state_version -> approve_resume_batch MUST refuse CARD_SUPERSEDED!
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET state_version = state_version + 1 WHERE run_id = ?",
                (r_held,),
            )
        with self.assertRaises(WorkflowStaleError) as ctx_held:
            self.h.restart.approve_resume_batch(
                self.h.op_session,
                card_id=card.card_id,
                card_digest=card.card_digest,
                selected_run_ids=[r_elig],
            )
        self.assertEqual(ctx_held.exception.code, ERR_CARD_SUPERSEDED)

    def test_dashboard_wire_adapter_workflow_start_and_inbox_resolve_in_tx(self) -> None:
        # 1. START_INPUTS_INVALID with field/reason for uppercase repo_id
        bad_repo_inputs = _make_params(instance_name="inst-wire-1", repo_id="Bad-Repo")
        with self.assertRaises(DashboardWireError) as ctx_uc:
            self.h.adapter.workflow_start(
                self.h.operator_dash,
                workflow_id=self.h.plan.workflow_id,
                expected_workflow_plan_digest=self.h.plan.workflow_plan_digest,
                inputs=bad_repo_inputs,
                op_id="op_start_1",
            )
        self.assertEqual(ctx_uc.exception.code, ERR_START_INPUTS_INVALID)
        self.assertEqual(ctx_uc.exception.field, "repo_id")
        self.assertEqual(ctx_uc.exception.to_wire_dict()["field"], "repo_id")

        # 2. user/ workflow -> OP_DISABLED; stale digest -> DIGEST_MISMATCH
        wire2_inputs = _make_params(instance_name="inst-wire-2")
        with self.assertRaises(DashboardWireError) as ctx_user:
            self.h.adapter.workflow_start(
                self.h.operator_dash,
                workflow_id="user/custom",
                expected_workflow_plan_digest=self.h.plan.workflow_plan_digest,
                inputs=wire2_inputs,
                op_id="op_start_2",
            )
        self.assertEqual(ctx_user.exception.code, ERR_OP_DISABLED)

        with self.assertRaises(DashboardWireError) as ctx_dig:
            self.h.adapter.workflow_start(
                self.h.operator_dash,
                workflow_id=self.h.plan.workflow_id,
                expected_workflow_plan_digest="0" * 64,
                inputs=wire2_inputs,
                op_id="op_start_2",
            )
        self.assertEqual(ctx_dig.exception.code, ERR_DIGEST_MISMATCH)

        # 3. Valid start -> proposes without inserting any workflow_runs row; different brief on same instance -> START_ALREADY_PENDING
        out = self.h.adapter.workflow_start(
            self.h.operator_dash,
            workflow_id=self.h.plan.workflow_id,
            expected_workflow_plan_digest=self.h.plan.workflow_plan_digest,
            inputs=_make_params(instance_name="inst-wire-ok"),
            op_id="op_start_ok",
        )
        req_id = out["data"]["request_id"]
        self.assertEqual(
            out["data"]["invalidates"], [{"key": req_id, "topic": "approvals"}]
        )
        run_id_derived = derive_start_run_id("op_start_ok")
        with self.h.store.read_conn() as conn:
            self.assertIsNone(
                conn.execute("SELECT 1 FROM workflow_runs WHERE run_id = ?", (run_id_derived,)).fetchone()
            )
        dup_inputs = {**_make_params(instance_name="inst-wire-ok"), "task_brief_md": "Different brief"}
        with self.assertRaises(DashboardWireError) as ctx_dup:
            self.h.adapter.workflow_start(
                self.h.operator_dash,
                workflow_id=self.h.plan.workflow_id,
                expected_workflow_plan_digest=self.h.plan.workflow_plan_digest,
                inputs=dup_inputs,
                op_id="op_start_dup",
            )
        self.assertEqual(ctx_dup.exception.code, ERR_START_ALREADY_PENDING)

        # 4. Wire inbox_resolve executes on_commit_in_tx inside the same SQLite transaction
        run_id, _, lane_seq, spool, posted = self.h.start_run_at_gate(instance_name="inst-wire-res")
        pins = self.h.build_normal_pins(run_id, posted.item_id)
        committed_hooks: list[tuple[bool, str]] = []

        def _hook(conn: sqlite3.Connection, res: Any) -> None:
            committed_hooks.append((conn.in_transaction, res.item_id))

        wire_res = self.h.adapter.inbox_resolve(
            self.h.operator_dash,
            self.h.session,
            {
                "action_id": "reject",
                "displayed_content_digest": pins.displayed_content_digest,
                "displayed_item_revision": pins.displayed_item_revision,
                "expected_artifact_digest": pins.expected_artifact_digest,
                "expected_base_commit_sha": pins.expected_base_commit_sha,
                "expected_commit_sha": pins.expected_commit_sha,
                "expected_lane_seq": lane_seq,
                "expected_repo_id": pins.expected_repo_id,
                "expected_tree_oid": pins.expected_tree_oid,
                "gate_kind": "code_review",
                "item_id": posted.item_id,
                "owner_scope": f"run:{run_id}",
                "pin_state": "normal",
                "review_pin_v2_sha256": pins.review_pin_v2_sha256,
            },
            on_commit_in_tx=_hook,
        )
        self.assertEqual(wire_res["action_id"], "reject")
        self.assertEqual(
            wire_res["invalidates"], [{"key": posted.item_id, "topic": "human_inbox"}]
        )
        self.assertEqual(committed_hooks, [(True, posted.item_id)])

    def test_ruling_6_7_row4_missing_run_and_row10_pre66_plan_and_normal_matrix(self) -> None:
        # 1. Row 4: missing run_row beats Row 9 (damaged snapshot) -> STEP_SUPERSEDED with 0 mutation
        r4, _, _, _, p4 = self.h.start_run_at_gate(instance_name="inst-row4")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                ("0" * 64, p4.item_id),
            )
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = '{}' WHERE workflow_plan_digest = ?",
                (self.h.plan.workflow_plan_digest,),
            )
        # Delete workflow_runs row BEFORE get_item so anomaly_reason='run_not_found' digest matches
        self.h.store.conn.execute("PRAGMA foreign_keys = OFF")
        try:
            with self.h.store.write_tx() as conn:
                conn.execute("DELETE FROM workflow_runs WHERE run_id = ?", (r4,))
        finally:
            self.h.store.conn.execute("PRAGMA foreign_keys = ON")
        v4 = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{r4}", item_id=p4.item_id
        )
        self.assertEqual(v4["actions"], [])
        self.assertEqual(v4["anomaly_reason"], "workflow_run_missing")
        before4 = _snapshot_core_tables(self.h.store.conn)
        with self.assertRaises(InboxResolveError) as ctx4:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id=p4.item_id,
                    owner_scope=f"run:{r4}",
                    action_id="reject",
                    pins=AnomalyPinAssertion(
                        displayed_item_revision=1,
                        displayed_content_digest=str(v4["content_digest"]),
                    ),
                ),
            )
        self.assertEqual(ctx4.exception.code, ERR_STEP_SUPERSEDED)
        self.assertEqual(before4, _snapshot_core_tables(self.h.store.conn))
        # Restore snapshot for subsequent checks
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = ? WHERE workflow_plan_digest = ?",
                (canonical_json_str(self.h.plan.to_lock_dict()), self.h.plan.workflow_plan_digest),
            )

        # 2. Row 10: pre-6.6 plan snapshot lacking reject on the gate -> actions=[], resolve refuses INVALID_ACTION_FOR_REVISION
        r10, _, _, _, p10 = self.h.start_run_at_gate(instance_name="inst-row10")
        lock_copy = copy.deepcopy(self.h.plan.to_lock_dict())
        for st in lock_copy["plan_body"]["states"]:
            if st["name"] == "prd_human_review":
                st["actions"] = ["approve", "request_changes"]
        lock_copy["plan_body"]["transitions"] = [
            tr
            for tr in lock_copy["plan_body"]["transitions"]
            if not (tr["src"] == "prd_human_review" and tr["when"] == "gate_reject")
        ]
        new_plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, lock_copy["plan_body"])
        lock_copy["workflow_plan_digest"] = new_plan_digest
        new_plan_json = canonical_json_str(lock_copy)
        with self.h.store.write_tx() as conn:
            orig_snap = conn.execute(
                "SELECT * FROM workflow_spec_snapshots WHERE workflow_plan_digest = ?",
                (self.h.plan.workflow_plan_digest,),
            ).fetchone()
            assert orig_snap is not None
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance,
                    plan_json, created_at_us
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    new_plan_digest,
                    self.h.plan.spec_digest,
                    self.h.plan.workflow_id,
                    orig_snap["workflow_rev"],
                    self.h.plan.semantics_version,
                    self.h.plan.route_kind,
                    orig_snap["source_provenance"],
                    new_plan_json,
                    self.h.clock.wall_us(),
                ),
            )
            conn.execute(
                "UPDATE workflow_runs SET workflow_plan_digest = ? WHERE run_id = ?",
                (new_plan_digest, r10),
            )
            conn.execute(
                "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                ("0" * 64, p10.item_id),
            )
        grant10 = self.h.lease_port.get_grant(r10)
        assert grant10 is not None
        self.h.lease_port._grants[r10] = replace(grant10, workflow_plan_digest=new_plan_digest)
        v10 = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{r10}", item_id=p10.item_id
        )
        self.assertEqual(v10["actions"], [])
        before10 = _snapshot_core_tables(self.h.store.conn)
        with self.assertRaises(InboxResolveError) as ctx10:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                self.h.session,
                InboxResolveCommand(
                    item_id=p10.item_id,
                    owner_scope=f"run:{r10}",
                    action_id="reject",
                    pins=AnomalyPinAssertion(
                        displayed_item_revision=1,
                        displayed_content_digest=str(v10["content_digest"]),
                    ),
                ),
            )
        self.assertEqual(ctx10.exception.code, ERR_INVALID_ACTION_FOR_REVISION)
        self.assertEqual(before10, _snapshot_core_tables(self.h.store.conn))

        # 3. Normal-path matrix across approve / request_changes / reject (rows 1, 2, 3, 5)
        for action_id in ("approve", "request_changes", "reject"):
            rn, _, _, _, pn = self.h.start_run_at_gate(
                instance_name=f"inst-norm-{action_id.replace('_', '-')}"
            )
            pins_n = self.h.build_normal_pins(rn, pn.item_id)
            with self.h.store.write_tx() as conn:
                conn.execute(
                    "UPDATE workflow_runs SET status = 'paused', pause_reasons_json = '[\"operator_paused\"]' "
                    "WHERE run_id = ?",
                    (rn,),
                )
            with self.assertRaises(InboxResolveError) as ctx_p:
                self.h.inbox.resolve_item(
                    self.h.operator_dash,
                    self.h.session,
                    InboxResolveCommand(
                        item_id=pn.item_id,
                        owner_scope=f"run:{rn}",
                        action_id=action_id,
                        pins=pins_n,
                    ),
                )
            self.assertEqual(ctx_p.exception.code, ERR_RUN_PAUSED)

    def test_interim_wave1b_normal_path_awakeable_auth_and_order_before_paused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            h1b = _Wave1CHarness(td, schema_mode="wave1b")
            try:
                # 1. HOST_INTERNAL awakeable + paused run -> Row 1 UNAUTHORIZED wins over RUN_PAUSED with 0 spool hash
                r1, _, _, _, p1 = h1b.start_run_at_gate(instance_name="inst-1b-host")
                pins1 = h1b.build_normal_pins(r1, p1.item_id)
                with h1b.store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_awakeables SET allowed_resolver_role = 'HOST_INTERNAL' WHERE token_hash = ?",
                        (p1.awakeable_ref,),
                    )
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'paused', pause_reasons_json = '[\"operator_paused\"]' "
                        "WHERE run_id = ?",
                        (r1,),
                    )
                spool_calls: list[str] = []
                orig_hash = h1b.inbox._hash_spool_outside_mutex
                try:
                    def _spy(*args: Any, **kwargs: Any) -> Any:
                        spool_calls.append("hashed")
                        return orig_hash(*args, **kwargs)

                    h1b.inbox._hash_spool_outside_mutex = _spy  # type: ignore[method-assign]
                    with self.assertRaises(InboxResolveError) as ctx1:
                        h1b.inbox.resolve_item(
                            h1b.operator_dash,
                            h1b.session,
                            InboxResolveCommand(
                                item_id=p1.item_id,
                                owner_scope=f"run:{r1}",
                                action_id="approve",
                                pins=pins1,
                            ),
                        )
                    self.assertEqual(ctx1.exception.code, ERR_UNAUTHORIZED)
                    self.assertEqual(spool_calls, [])
                finally:
                    h1b.inbox._hash_spool_outside_mutex = orig_hash  # type: ignore[method-assign]

                # 2. Missing awakeable on Wave 1B normal path -> UNAUTHORIZED
                r2, _, _, _, p2 = h1b.start_run_at_gate(instance_name="inst-1b-miss")
                pins2 = h1b.build_normal_pins(r2, p2.item_id)
                h1b.store.conn.execute("PRAGMA foreign_keys = OFF")
                try:
                    with h1b.store.write_tx() as conn:
                        conn.execute(
                            "DELETE FROM workflow_awakeables WHERE token_hash = ?",
                            (p2.awakeable_ref,),
                        )
                finally:
                    h1b.store.conn.execute("PRAGMA foreign_keys = ON")
                with self.assertRaises(InboxResolveError) as ctx2:
                    h1b.inbox.resolve_item(
                        h1b.operator_dash,
                        h1b.session,
                        InboxResolveCommand(
                            item_id=p2.item_id,
                            owner_scope=f"run:{r2}",
                            action_id="approve",
                            pins=pins2,
                        ),
                    )
                self.assertEqual(ctx2.exception.code, ERR_UNAUTHORIZED)
            finally:
                h1b.close()

    def test_repin_on_resolve_and_escalate_keeps_v2_pin_valid(self) -> None:
        # 1. Resolve bumps item_revision -> 2 and keeps review_pin_v2_sha256 valid for rev 2
        r1, _, _, sp1, p1 = self.h.start_run_at_gate(instance_name="inst-repin-res")
        pins1 = self.h.build_normal_pins(r1, p1.item_id)
        old_pin1 = pins1.review_pin_v2_sha256
        self.h.inbox.read_artifact_page(
            self.h.operator_dash,
            self.h.session,
            owner_scope=f"run:{r1}",
            item_id=p1.item_id,
            blob_sha256=sp1.diff_digest,
            cursor=0,
        )
        self.h.inbox.resolve_item(
            self.h.operator_dash,
            self.h.session,
            InboxResolveCommand(
                item_id=p1.item_id,
                owner_scope=f"run:{r1}",
                action_id="approve",
                pins=pins1,
            ),
        )
        with self.h.store.read_conn() as conn:
            row1 = conn.execute(
                "SELECT * FROM human_inbox_items WHERE item_id = ?", (p1.item_id,)
            ).fetchone()
            assert row1 is not None
            self.assertEqual(int(row1["item_revision"]), 2)
            self.assertNotEqual(str(row1["review_pin_v2_sha256"]), old_pin1)
            self.assertEqual(classify_pin_state(conn, row1).pin_state, "normal")

        # 2. Timeout escalate bumps item_revision -> 2 and re-pins cleanly
        r2, _, _, _, p2 = self.h.start_run_at_gate(instance_name="inst-repin-esc")
        old_pin2 = self.h.build_normal_pins(r2, p2.item_id).review_pin_v2_sha256
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_awakeables SET expires_at_us = ? WHERE token_hash = ?",
                (self.h.clock.wall_us() - 1, p2.awakeable_ref),
            )
        self.h.clock.advance_us(10)
        with self.h.store.write_tx() as conn:
            run_row = conn.execute("SELECT * FROM workflow_runs WHERE run_id = ?", (r2,)).fetchone()
            awk_row = conn.execute(
                "SELECT * FROM workflow_awakeables WHERE token_hash = ?", (p2.awakeable_ref,)
            ).fetchone()
            step_row = conn.execute(
                "SELECT * FROM workflow_steps WHERE run_id = ? AND step_id = ?",
                (r2, str(awk_row["step_id"])),
            ).fetchone()
            assert run_row is not None
            assert awk_row is not None
            assert step_row is not None
            self.h.engine._escalate_awakeable_in_tx(
                conn,
                run=run_row,
                aw=awk_row,
                step=step_row,
                now_us=self.h.clock.wall_us(),
            )
        with self.h.store.read_conn() as conn:
            row2 = conn.execute(
                "SELECT * FROM human_inbox_items WHERE item_id = ?", (p2.item_id,)
            ).fetchone()
            assert row2 is not None
            self.assertEqual(int(row2["item_revision"]), 2)
            self.assertNotEqual(str(row2["review_pin_v2_sha256"]), old_pin2)
            self.assertEqual(classify_pin_state(conn, row2).pin_state, "normal")


class TestWave1CReviewRegressions(unittest.TestCase):
    """Gate 4 regression tests for PR #215 review findings (must fail on 9d15bca, pass on fix)."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.h = _Wave1CHarness(self._td.name)

    def tearDown(self) -> None:
        self.h.close()
        self._td.cleanup()

    def test_p1_1_read_artifact_page_enforces_audience_schema_gate_kind_and_pin_state(self) -> None:
        # 1. HOST_INTERNAL gate denied UNAUTHORIZED for both valid & wrong blob_sha256 with 0 actions_json read
        r_hi, _, _, sp_hi, p_hi = self.h.start_run_at_gate(
            instance_name="inst-art-hi", allowed_resolver_role="HOST_INTERNAL"
        )
        for digest_arg in (sp_hi.diff_digest, "0" * 64):
            reads: list[tuple[str, str]] = []

            def _auth(action: int, arg1: str | None, arg2: str | None, _db: str | None, _t: str | None) -> int:
                if action == sqlite3.SQLITE_READ and arg1 is not None:
                    reads.append((arg1, arg2 or ""))
                return sqlite3.SQLITE_OK

            self.h.store.conn.set_authorizer(_auth)
            try:
                with self.assertRaises(InboxResolveError) as ctx:
                    self.h.inbox.read_artifact_page(
                        self.h.operator_dash,
                        self.h.session,
                        owner_scope=f"run:{r_hi}",
                        item_id=p_hi.item_id,
                        blob_sha256=digest_arg,
                        cursor=0,
                    )
                self.assertEqual(ctx.exception.code, ERR_UNAUTHORIZED)
                self.assertFalse(any(col == "actions_json" for _, col in reads))
            finally:
                self.h.store.conn.set_authorizer(None)

        # 2. Tampered audience_role=NULL gate denied UNAUTHORIZED
        r_null, _, _, sp_null, p_null = self.h.start_run_at_gate(instance_name="inst-art-null")
        orig_trig = str(
            self.h.store.conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='trg_human_inbox_items_immutable_audience_role'"
            ).fetchone()["sql"]
        )
        self.h.store.conn.execute("PRAGMA ignore_check_constraints = ON")
        self.h.store.conn.execute("DROP TRIGGER trg_human_inbox_items_immutable_audience_role")
        try:
            with self.h.store.write_tx() as conn:
                conn.execute(
                    "UPDATE human_inbox_items SET audience_role = NULL WHERE item_id = ?",
                    (p_null.item_id,),
                )
        finally:
            self.h.store.conn.execute("PRAGMA ignore_check_constraints = OFF")
            self.h.store.conn.execute(orig_trig)
        with self.assertRaises(InboxResolveError) as ctx_n:
            self.h.inbox.read_artifact_page(
                self.h.operator_dash,
                self.h.session,
                owner_scope=f"run:{r_null}",
                item_id=p_null.item_id,
                blob_sha256=sp_null.diff_digest,
                cursor=0,
            )
        self.assertEqual(ctx_n.exception.code, ERR_UNAUTHORIZED)

        # 3. Anomaly pin_state refuses read_artifact_page with TARGET_CHANGED before spool read
        r_an, _, _, sp_an, p_an = self.h.start_run_at_gate(instance_name="inst-art-anom")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                ("0" * 64, p_an.item_id),
            )
        with self.assertRaises(InboxResolveError) as ctx_a:
            self.h.inbox.read_artifact_page(
                self.h.operator_dash,
                self.h.session,
                owner_scope=f"run:{r_an}",
                item_id=p_an.item_id,
                blob_sha256=sp_an.diff_digest,
                cursor=0,
            )
        self.assertEqual(ctx_a.exception.code, ERR_TARGET_CHANGED)

        # 4. Invalid schema refuses read_artifact_page with INTERNAL
        self.h.store.conn.execute("CREATE INDEX idx_evil_art ON human_inbox_items(status)")
        with self.assertRaises(InboxResolveError) as ctx_i:
            self.h.inbox.read_artifact_page(
                self.h.operator_dash,
                self.h.session,
                owner_scope=f"run:{r_an}",
                item_id=p_an.item_id,
                blob_sha256=sp_an.diff_digest,
                cursor=0,
            )
        self.assertEqual(ctx_i.exception.code, ERR_INTERNAL)

    def test_p2_1_and_p2_2_list_items_sql_audience_filter_and_null_audience_fail_closed(self) -> None:
        shared_scope = "global:shared-list-test"
        _, _, _, _, p_op = self.h.start_run_at_gate(
            instance_name="inst-list-op",
            allowed_resolver_role="OPERATOR_ONLY",
            owner_scope=shared_scope,
        )
        _, _, _, _, p_hi1 = self.h.start_run_at_gate(
            instance_name="inst-list-hi1",
            allowed_resolver_role="HOST_INTERNAL",
            owner_scope=shared_scope,
        )
        _, _, _, _, p_hi2 = self.h.start_run_at_gate(
            instance_name="inst-list-hi2",
            allowed_resolver_role="HOST_INTERNAL",
            owner_scope=shared_scope,
        )
        with self.h.store.write_tx() as conn:
            conn.execute("UPDATE human_inbox_items SET priority_rank = 80 WHERE item_id = ?", (p_op.item_id,))
            conn.execute("UPDATE human_inbox_items SET priority_rank = 70 WHERE item_id = ?", (p_hi1.item_id,))
            conn.execute("UPDATE human_inbox_items SET priority_rank = 60 WHERE item_id = ?", (p_hi2.item_id,))

        # P2-1: limit=1 and limit=2 must NOT leak host_internal in has_more or next_cursor!
        res1 = self.h.inbox.list_items(self.h.operator_dash, owner_scope=shared_scope, limit=1)
        self.assertEqual([it["item_id"] for it in res1.items], [p_op.item_id])
        self.assertFalse(res1.has_more)
        self.assertIsNone(res1.next_cursor)

        res2 = self.h.inbox.list_items(self.h.operator_dash, owner_scope=shared_scope, limit=2)
        self.assertEqual([it["item_id"] for it in res2.items], [p_op.item_id])
        self.assertFalse(res2.has_more)
        self.assertIsNone(res2.next_cursor)

        # P2-2: tampered gate row with audience_role=NULL fails closed on get_item AND list_items!
        orig_trig = str(
            self.h.store.conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='trg_human_inbox_items_immutable_audience_role'"
            ).fetchone()["sql"]
        )
        self.h.store.conn.execute("PRAGMA ignore_check_constraints = ON")
        self.h.store.conn.execute("DROP TRIGGER trg_human_inbox_items_immutable_audience_role")
        try:
            with self.h.store.write_tx() as conn:
                conn.execute(
                    "UPDATE human_inbox_items SET audience_role = NULL WHERE item_id = ?",
                    (p_op.item_id,),
                )
        finally:
            self.h.store.conn.execute("PRAGMA ignore_check_constraints = OFF")
            self.h.store.conn.execute(orig_trig)

        with self.assertRaises(InboxResolveError) as ctx_g:
            self.h.inbox.get_item(self.h.operator_dash, owner_scope=shared_scope, item_id=p_op.item_id)
        self.assertEqual(ctx_g.exception.code, ERR_UNAUTHORIZED)
        res_null = self.h.inbox.list_items(self.h.operator_dash, owner_scope=shared_scope, limit=10)
        self.assertEqual(res_null.items, ())

    def test_p2_3_verify_gate_plan_requires_pin_proof_and_covers_mark_reviewed(self) -> None:
        r1, step_id, _, _, _ = self.h.start_run_at_gate(instance_name="inst-p23")
        with self.h.store.read_conn() as conn:
            run_row = conn.execute("SELECT * FROM workflow_runs WHERE run_id = ?", (r1,)).fetchone()
            step_row = conn.execute(
                "SELECT * FROM workflow_steps WHERE run_id = ? AND step_id = ?", (r1, step_id)
            ).fetchone()
            assert run_row is not None
            assert step_row is not None
            # Omitting required args -> TypeError
            with self.assertRaises(TypeError):
                self.h.engine.verify_gate_plan_and_state_in_tx(  # type: ignore[call-arg]
                    conn, run=run_row, step=step_row, action_id="approve"
                )
            # verified_snapshot_pin=False on approve and mark_reviewed -> TARGET_CHANGED
            for act in ("approve", "mark_reviewed"):
                with self.assertRaises(WorkflowPolicyError) as ctx:
                    self.h.engine.verify_gate_plan_and_state_in_tx(
                        conn,
                        run=run_row,
                        step=step_row,
                        action_id=act,
                        expected_gate_kind="code_review",
                        verified_snapshot_pin=False,
                    )
                self.assertEqual(ctx.exception.code, ERR_TARGET_CHANGED)

    def test_p2_4_derive_anomaly_actions_uses_origin_bound_awakeable(self) -> None:
        # 1. Tampering item.step_id to main.s77 still projects reject (from aw.step_id) and reject settles run!
        r1, _, _, _, p1 = self.h.start_run_at_gate(instance_name="inst-p24-step")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET step_id = 'main.s77' WHERE item_id = ?",
                (p1.item_id,),
            )
        v1 = self.h.inbox.get_item(self.h.operator_dash, owner_scope=f"run:{r1}", item_id=p1.item_id)
        self.assertEqual(v1["pin_state"], "anomaly")
        self.assertEqual(v1["actions"], [{"action_id": "reject", "kind": "reject", "label": None}])
        res = self.h.inbox.resolve_item(
            self.h.operator_dash,
            self.h.session,
            InboxResolveCommand(
                item_id=p1.item_id,
                owner_scope=f"run:{r1}",
                action_id="reject",
                pins=AnomalyPinAssertion(
                    displayed_item_revision=1,
                    displayed_content_digest=str(v1["content_digest"]),
                ),
            ),
        )
        self.assertEqual(res.transition.run_status, "cancelled")

        # 2. Invalidating the awakeable on an anomaly item projects actions=[]
        r2, _, _, _, p2 = self.h.start_run_at_gate(instance_name="inst-p24-inv")
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                ("0" * 64, p2.item_id),
            )
            conn.execute(
                "UPDATE workflow_awakeables SET invalidated_at_us = 1 WHERE token_hash = ?",
                (p2.awakeable_ref,),
            )
        v2 = self.h.inbox.get_item(self.h.operator_dash, owner_scope=f"run:{r2}", item_id=p2.item_id)
        self.assertEqual(v2["actions"], [])

        # 3. Wave 1B interim schema anomaly item projects actions=[]
        with tempfile.TemporaryDirectory() as td1b:
            h1b = _Wave1CHarness(td1b, schema_mode="wave1b")
            try:
                r1b, _, _, _, p1b = h1b.start_run_at_gate(instance_name="inst-p24-1b")
                with h1b.store.write_tx() as conn:
                    conn.execute(
                        "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                        ("0" * 64, p1b.item_id),
                    )
                v1b = h1b.inbox.get_item(
                    h1b.operator_dash, owner_scope=f"run:{r1b}", item_id=p1b.item_id
                )
                self.assertEqual(v1b["pin_state"], "anomaly")
                self.assertEqual(v1b["actions"], [])
            finally:
                h1b.close()

    def test_p2_5_open_workflow_store_refuses_invalid_schema_without_repairing(self) -> None:
        # 1. Dropped trigger & index must NOT be silently recreated on reopen
        with tempfile.TemporaryDirectory() as td1:
            sdir = Path(td1) / "state"
            sdir.mkdir(mode=0o700)
            os.chmod(sdir, 0o700)
            st = open_workflow_store(sdir, schema_mode="wave1c", now_us=1_000)
            st.conn.execute("DROP TRIGGER trg_human_inbox_items_immutable_gate_kind")
            st.conn.execute("DROP INDEX idx_human_inbox_step_open")
            st.close()
            with self.assertRaises(WorkflowStoreError):
                open_workflow_store(sdir, schema_mode="wave1c", now_us=2_000)

        # 2. Extra column on human_inbox_items must refuse reopen
        with tempfile.TemporaryDirectory() as td2:
            sdir2 = Path(td2) / "state"
            sdir2.mkdir(mode=0o700)
            os.chmod(sdir2, 0o700)
            st2 = open_workflow_store(sdir2, schema_mode="wave1c", now_us=1_000)
            st2.conn.execute("ALTER TABLE human_inbox_items ADD COLUMN extra_evil TEXT")
            st2.close()
            with self.assertRaises(WorkflowStoreError):
                open_workflow_store(sdir2, schema_mode="wave1c", now_us=2_000)

    def test_p2_6_section1_checks_click_digest_before_run_paused(self) -> None:
        r1, _, _, _, p1 = self.h.start_run_at_gate(instance_name="inst-p26")
        pins = self.h.build_normal_pins(r1, p1.item_id)
        bad_pins = replace(pins, displayed_content_digest="0" * 64)
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET status = 'paused', pause_reasons_json = '[\"operator_paused\"]' WHERE run_id = ?",
                (r1,),
            )
        spool_calls: list[str] = []
        orig_hash = self.h.inbox._hash_spool_outside_mutex
        try:
            def _spy(*args: Any, **kwargs: Any) -> Any:
                spool_calls.append("hashed")
                return orig_hash(*args, **kwargs)

            self.h.inbox._hash_spool_outside_mutex = _spy  # type: ignore[method-assign]
            with self.assertRaises(InboxResolveError) as ctx:
                self.h.inbox.resolve_item(
                    self.h.operator_dash,
                    self.h.session,
                    InboxResolveCommand(
                        item_id=p1.item_id,
                        owner_scope=f"run:{r1}",
                        action_id="approve",
                        pins=bad_pins,
                    ),
                )
            self.assertEqual(ctx.exception.code, ERR_STALE_ITEM_REVISION)
            self.assertEqual(spool_calls, [])
        finally:
            self.h.inbox._hash_spool_outside_mutex = orig_hash  # type: ignore[method-assign]

    def test_v16_start_inputs_g16_sanitise_blank_and_closed_reasons(self) -> None:
        # 1. All G16 invisible & separator chars rejected as forbidden_char in both title & brief
        g16_forbidden = (
            "\u200b", "\u2060", "\ufeff", "\u00ad", "\u2028", "\u2029",
            "\u3164", "\U000e0041", "\ufe00", "\u202e", "\u0007", "\r",
        )
        for ch in g16_forbidden:
            for fld in ("task_title", "task_brief_md"):
                inp = {**_make_params(), fld: f"ship{ch}it"}
                with self.assertRaises(DashboardWireError) as ctx:
                    validate_start_inputs_wire(inp)
                self.assertEqual(ctx.exception.code, ERR_START_INPUTS_INVALID)
                self.assertEqual(ctx.exception.field, fld)
                self.assertEqual(ctx.exception.reason, "forbidden_char")

        # 2. Contextual joiners + closed 8-base FE0F+200D + LF/TAB in brief MUST PASS,
        #    while misplaced / chained joiners MUST FAIL with forbidden_char.
        valid_title = "می\u200cخواهم \U0001f468\u200d\U0001f469\u200d\U0001f467 \u26a0\ufe0f \U0001f3f3\ufe0f\u200d\U0001f308"
        valid_brief = "line1\t\u2764\ufe0f\n\U0001f469\u200d\u2764\ufe0f\u200d\U0001f468 line2"
        ok = validate_start_inputs_wire(
            {
                **_make_params(),
                "task_title": valid_title,
                "task_brief_md": valid_brief,
            }
        )
        self.assertEqual(ok["task_title"], valid_title)
        self.assertEqual(ok["task_brief_md"], valid_brief)
        for bad_joiner in (
            "ok\u200c\u200d\ufe0e\ufe0ftitle",
            "a\u200db",
            "a\ufe0fb",
            "\u26a0\ufe0f\u200d\U0001f308",
            "\U0001f3f3\ufe0f\u200da",
            "ship\U000e0100it",
            "ship\u2800it",
        ):
            for fld in ("task_title", "task_brief_md"):
                with self.assertRaises(DashboardWireError) as ctx_j:
                    validate_start_inputs_wire({**_make_params(), fld: bad_joiner})
                self.assertEqual(ctx_j.exception.code, ERR_START_INPUTS_INVALID)
                self.assertEqual(ctx_j.exception.field, fld)
                self.assertEqual(ctx_j.exception.reason, "forbidden_char")

        # 3. Closed blank list (NBSP, ideographic space) -> START_INPUTS_INVALID reason=blank
        for blank_val in ("\u00a0" * 5, "\u3000" * 3, "   "):
            blank_inp = {**_make_params(), "task_title": blank_val}
            with self.assertRaises(DashboardWireError) as ctx_b:
                validate_start_inputs_wire(blank_inp)
            self.assertEqual(ctx_b.exception.code, ERR_START_INPUTS_INVALID)
            self.assertEqual(ctx_b.exception.field, "task_title")
            self.assertEqual(ctx_b.exception.reason, "blank")

        # 4. Multi-byte too_long (<= maxLength code points, > max_bytes) -> START_INPUTS_INVALID too_long
        too_long_inp = {**_make_params(), "task_title": "\u00e9" * 101}  # 202 bytes, 101 cp
        with self.assertRaises(DashboardWireError) as ctx_tl:
            validate_start_inputs_wire(too_long_inp)
        self.assertEqual(ctx_tl.exception.code, ERR_START_INPUTS_INVALID)
        self.assertEqual(ctx_tl.exception.field, "task_title")
        self.assertEqual(ctx_tl.exception.reason, "too_long")

        # 5. Pattern failure -> START_INPUTS_INVALID reason=pattern
        bad_pat_inp = {**_make_params(), "instance_name": "a_b"}
        with self.assertRaises(DashboardWireError) as ctx_pat:
            validate_start_inputs_wire(bad_pat_inp)
        self.assertEqual(ctx_pat.exception.code, ERR_START_INPUTS_INVALID)
        self.assertEqual(ctx_pat.exception.field, "instance_name")
        self.assertEqual(ctx_pat.exception.reason, "pattern")

        # 6. Non-string & over-maxLength -> FRAME_INVALID
        non_str_inp = {**_make_params(), "task_title": 123}
        with self.assertRaises(DashboardWireError) as ctx_ns:
            validate_start_inputs_wire(non_str_inp)
        self.assertEqual(ctx_ns.exception.code, ERR_FRAME_INVALID)
        over_ml_inp = {**_make_params(), "task_title": "a" * 201}
        with self.assertRaises(DashboardWireError) as ctx_ml:
            validate_start_inputs_wire(over_ml_inp)
        self.assertEqual(ctx_ml.exception.code, ERR_FRAME_INVALID)

    def test_p3_1_wire_error_closed_extra_keys_op_id_and_oversized_action_id(self) -> None:
        # 1. Closed wire error (no message key): unknown vs host_internal are byte-identical
        r_hi, _, _, _, p_hi = self.h.start_run_at_gate(
            instance_name="inst-wire-hi", allowed_resolver_role="HOST_INTERNAL"
        )
        wire_dicts = []
        for target_id in ("missing_item_999", p_hi.item_id):
            with self.assertRaises(DashboardWireError) as ctx:
                self.h.adapter.inbox_resolve(
                    self.h.operator_dash,
                    self.h.session,
                    {
                        "action_id": "reject",
                        "displayed_content_digest": "0" * 64,
                        "displayed_item_revision": 1,
                        "gate_kind": "code_review",
                        "item_id": target_id,
                        "owner_scope": f"run:{r_hi}",
                        "pin_state": "anomaly",
                    },
                )
            d = ctx.exception.to_wire_dict()
            self.assertEqual(d, {"code": ERR_UNAUTHORIZED})
            self.assertNotIn("message", d)
            wire_dicts.append(d)
        self.assertEqual(wire_dicts[0], wire_dicts[1])

        # 2. Bad op_id raises DashboardWireError(FRAME_INVALID), not raw WorkflowSchemaError
        bad_op_inputs = _make_params(instance_name="inst-bad-op")
        with self.assertRaises(DashboardWireError) as ctx_op:
            self.h.adapter.workflow_start(
                self.h.operator_dash,
                workflow_id=self.h.plan.workflow_id,
                expected_workflow_plan_digest=self.h.plan.workflow_plan_digest,
                inputs=bad_op_inputs,
                op_id="../bad-op",
            )
        self.assertEqual(ctx_op.exception.code, ERR_FRAME_INVALID)

        # 3. Extra cross-branch pin keys on decision/anomaly -> FRAME_INVALID
        for bad_frame in (
            {
                "action_id": "reject",
                "displayed_content_digest": "0" * 64,
                "displayed_item_revision": 1,
                "expected_lane_seq": 1,
                "gate_kind": "code_review",
                "item_id": p_hi.item_id,
                "owner_scope": f"run:{r_hi}",
                "pin_state": "anomaly",
            },
            {
                "action_id": "approve",
                "displayed_content_digest": "0" * 64,
                "displayed_item_revision": 1,
                "expected_commit_sha": "a" * 40,
                "expected_lane_seq": 1,
                "gate_kind": "decision",
                "item_id": p_hi.item_id,
                "owner_scope": f"run:{r_hi}",
            },
        ):
            with self.assertRaises(DashboardWireError) as ctx_ex:
                self.h.adapter.inbox_resolve(self.h.operator_dash, self.h.session, bad_frame)
            self.assertEqual(ctx_ex.exception.code, ERR_FRAME_INVALID)

        # 4. Oversized action_id (200k bytes) rejected FRAME_INVALID with zero audit_log growth
        before_audit = int(
            self.h.store.conn.execute("SELECT COUNT(*) AS cnt FROM audit_log").fetchone()["cnt"]
        )
        with self.assertRaises(DashboardWireError) as ctx_big:
            self.h.adapter.inbox_resolve(
                self.h.operator_dash,
                self.h.session,
                {
                    "action_id": "a" * 200_000,
                    "displayed_content_digest": "0" * 64,
                    "displayed_item_revision": 1,
                    "gate_kind": "code_review",
                    "item_id": p_hi.item_id,
                    "owner_scope": f"run:{r_hi}",
                    "pin_state": "anomaly",
                },
            )
        self.assertEqual(ctx_big.exception.code, ERR_FRAME_INVALID)
        after_audit = int(
            self.h.store.conn.execute("SELECT COUNT(*) AS cnt FROM audit_log").fetchone()["cnt"]
        )
        self.assertEqual(before_audit, after_audit)

    def test_p3_2_p3_3_spool_failed_removals_replacement_lineage_and_settle_proposal(self) -> None:
        # 1. P3-2 & Comment 3: nested dir inside .tmp-* and orphan gate dir -> reported in failed_removals, not removed, no half-unlink!
        r_sp, _, _, _, _ = self.h.start_run_at_gate(instance_name="inst-sp-fail")
        bad_tmp = self.h.state_dir / "inbox-spool" / r_sp / "gates" / ".tmp-nested12345678"
        bad_tmp.mkdir(mode=0o700)
        (bad_tmp / "subdir").mkdir(mode=0o700)

        orphan_run = self.h.state_dir / "inbox-spool" / "wfrun_half0000"
        orphan_run.mkdir(mode=0o700)
        os.chmod(orphan_run, 0o700)
        orphan_gates = orphan_run / "gates"
        orphan_gates.mkdir(mode=0o700)
        os.chmod(orphan_gates, 0o700)
        orphan_gate = orphan_gates / "gate_half00000000000000000000"
        orphan_gate.mkdir(mode=0o700)
        (orphan_gate / "manifest.json").write_bytes(b"{}")
        (orphan_gate / "unexpected_sub").mkdir(mode=0o700)
        os.chmod(orphan_gate, 0o500)

        report = cleanup_orphan_gate_spools(
            self.h.state_dir,
            live_run_ids=frozenset({r_sp}),
            open_gate_item_ids=frozenset(),
        )
        self.assertEqual(report.removed_tmp_dirs, ())
        self.assertIn(f"{r_sp}/.tmp-nested12345678", report.failed_removals)
        self.assertIn("wfrun_half0000/gate_half00000000000000000000", report.failed_removals)
        # manifest.json was NOT half-unlinked!
        os.chmod(orphan_gate, 0o700)
        self.assertTrue((orphan_gate / "manifest.json").exists())

        # 2. P3-3: replacement posting after supersede works & validates lineage
        r_rep, step_rep, seq_rep, _, p_old = self.h.start_run_at_gate(instance_name="inst-rep-ok")
        with self.h.store.write_tx() as conn:
            supersede_gate_in_tx(
                conn,
                run_id=r_rep,
                awakeable_ref=p_old.awakeable_ref,
                new_status="superseded",
                reason="audience_change",
                now_us=self.h.clock.wall_us(),
            )
        ded_rep, id_rep = compute_gate_dedupe_and_item_id(
            r_rep, "main", step_rep, seq_rep, replacement_seq=1
        )
        sp_rep = publish_gate_spool(
            state_root=self.h.state_dir,
            run_id=r_rep,
            item_id=id_rep,
            repo_id=REPO_ID,
            probe_result=ProbeSnapshotResult(
                base_commit_sha=BASE_SHA,
                commit_sha=COMMIT_SHA,
                tree_oid=TREE_OID,
                diff_bytes=b"diff --git a/x b/x\n+rep\n",
            ),
            verify_evidence=VerifyEvidence(
                exit_code=0,
                passed=True,
                base_commit_sha=BASE_SHA,
                candidate_commit_sha=COMMIT_SHA,
                candidate_tree_oid=TREE_OID,
                output_excerpt="ok",
            ),
        )
        # Wrong replacement_seq (2 instead of 1) refused!
        with self.assertRaises(GatePostError):
            self.h.inbox.post_gate(
                GatePostRequest(
                    run_id=r_rep,
                    lane_key="main",
                    step_id=step_rep,
                    expected_lane_seq=seq_rep,
                    item_id=id_rep,
                    title="Replacement gate",
                    summary_md="Body",
                    evidence={},
                    actions=("approve", "request_changes", "reject"),
                    spool=sp_rep,
                    gate_ttl_us=3_600_000_000,
                    owner_scope=f"run:{r_rep}",
                    dedupe_key=ded_rep,
                    replacement_seq=2,
                    supersedes_item_id=p_old.item_id,
                )
            )
        # Valid replacement_seq=1 succeeds even though lane_state stayed lane_paused with NULL awaiting_awakeable_ref!
        p_new = self.h.inbox.post_gate(
            GatePostRequest(
                run_id=r_rep,
                lane_key="main",
                step_id=step_rep,
                expected_lane_seq=seq_rep,
                item_id=id_rep,
                title="Replacement gate",
                summary_md="Body",
                evidence={},
                actions=("approve", "request_changes", "reject"),
                spool=sp_rep,
                gate_ttl_us=3_600_000_000,
                owner_scope=f"run:{r_rep}",
                dedupe_key=ded_rep,
                replacement_seq=1,
                supersedes_item_id=p_old.item_id,
            )
        )
        self.assertEqual(p_new.item_id, id_rep)

        # 3. Comment 2: .start-again (new op_id, same fields) -> START_ALREADY_PENDING; settle_proposal frees it
        settle_inputs = _make_params(instance_name="inst-settle-1")
        out1 = self.h.adapter.workflow_start(
            self.h.operator_dash,
            workflow_id=self.h.plan.workflow_id,
            expected_workflow_plan_digest=self.h.plan.workflow_plan_digest,
            inputs=settle_inputs,
            op_id="op_settle_a",
        )
        with self.assertRaises(DashboardWireError) as ctx_again:
            self.h.adapter.workflow_start(
                self.h.operator_dash,
                workflow_id=self.h.plan.workflow_id,
                expected_workflow_plan_digest=self.h.plan.workflow_plan_digest,
                inputs=settle_inputs,
                op_id="op_settle_b",
            )
        self.assertEqual(ctx_again.exception.code, ERR_START_ALREADY_PENDING)
        self.h.lease_port.settle_proposal(out1["data"]["request_id"])
        out2 = self.h.adapter.workflow_start(
            self.h.operator_dash,
            workflow_id=self.h.plan.workflow_id,
            expected_workflow_plan_digest=self.h.plan.workflow_plan_digest,
            inputs=settle_inputs,
            op_id="op_settle_b",
        )
        self.assertNotEqual(out2["data"]["request_id"], out1["data"]["request_id"])

        # 4. P2-7: docs/prds/prd_n3.md references PR #215 rather than a local branch name
        prd_text = (Path(__file__).resolve().parent.parent / "docs/prds/prd_n3.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("implemented in PR #215", prd_text)
        self.assertNotIn("implemented on branch", prd_text)

    def test_p2_1_wave1b_null_awakeable_gate_fails_closed_and_p3_1_hardening(self) -> None:
        # 1. Wave 1B tampered HOST_INTERNAL gate with awakeable_ref=NULL fails closed on get/list/artifact!
        with tempfile.TemporaryDirectory() as td1b:
            h1b = _Wave1CHarness(td1b, schema_mode="wave1b")
            try:
                r_hi, _, _, sp_hi, p_hi = h1b.start_run_at_gate(
                    instance_name="inst-1b-null-aw",
                    allowed_resolver_role="HOST_INTERNAL",
                )
                h1b.store.conn.execute("PRAGMA ignore_check_constraints = ON")
                try:
                    with h1b.store.write_tx() as conn:
                        conn.execute(
                            "UPDATE human_inbox_items SET awakeable_ref = NULL WHERE item_id = ?",
                            (p_hi.item_id,),
                        )
                finally:
                    h1b.store.conn.execute("PRAGMA ignore_check_constraints = OFF")

                with self.assertRaises(InboxResolveError) as ctx_g:
                    h1b.inbox.get_item(
                        h1b.operator_dash, owner_scope=f"run:{r_hi}", item_id=p_hi.item_id
                    )
                self.assertEqual(ctx_g.exception.code, ERR_UNAUTHORIZED)

                listed = h1b.inbox.list_items(
                    h1b.operator_dash, owner_scope=f"run:{r_hi}", limit=10
                )
                self.assertEqual(listed.items, ())
                self.assertFalse(listed.has_more)
                self.assertIsNone(listed.next_cursor)

                with self.assertRaises(InboxResolveError) as ctx_a:
                    h1b.inbox.read_artifact_page(
                        h1b.operator_dash,
                        h1b.session,
                        owner_scope=f"run:{r_hi}",
                        item_id=p_hi.item_id,
                        blob_sha256=sp_hi.diff_digest,
                        cursor=0,
                    )
                self.assertEqual(ctx_a.exception.code, ERR_UNAUTHORIZED)
            finally:
                h1b.close()

        # 2. P3-1a: mixed run_id=None and run_id='wfrun_...' proposals on same instance_name -> START_ALREADY_PENDING
        mix_inputs = _make_params(instance_name="inst-mix-runid")
        self.h.engine.handle_dashboard_workflow_start(
            self.h.operator_dash,
            plan=self.h.plan,
            inputs=mix_inputs,
            requested_ttl_us=3_600_000_000,
            displayed_workflow_plan_digest=self.h.plan.workflow_plan_digest,
            run_id=None,
        )
        with self.assertRaises(DashboardWireError) as ctx_mix:
            self.h.adapter.workflow_start(
                self.h.operator_dash,
                workflow_id=self.h.plan.workflow_id,
                expected_workflow_plan_digest=self.h.plan.workflow_plan_digest,
                inputs=mix_inputs,
                op_id="op_mix_1",
            )
        self.assertEqual(ctx_mix.exception.code, ERR_START_ALREADY_PENDING)

        # 3. P3-1b: _record_artifact_page_under_mutex never reads actions_json
        r_ok, _, _, sp_ok, p_ok = self.h.start_run_at_gate(instance_name="inst-art-narrow")
        live_item = self.h.inbox._load_open_item_for_artifact(
            actor=self.h.operator_dash,
            owner_scope=f"run:{r_ok}",
            item_id=p_ok.item_id,
            blob_sha256=sp_ok.diff_digest,
            expected_revision=1,
        )
        reads: list[tuple[str, str]] = []

        def _auth(action: int, arg1: str | None, arg2: str | None, _db: str | None, _t: str | None) -> int:
            if action == sqlite3.SQLITE_READ and arg1 is not None:
                reads.append((arg1, arg2 or ""))
            return sqlite3.SQLITE_OK

        self.h.store.conn.set_authorizer(_auth)
        try:
            self.h.inbox._record_artifact_page_under_mutex(
                actor=self.h.operator_dash,
                session=self.h.session,
                item=live_item,
                page_index=0,
                total_pages=1,
            )
        finally:
            self.h.store.conn.set_authorizer(None)
        self.assertFalse(any(col == "actions_json" for _, col in reads))


class _ForeignKeysStayOff:
    """A connection whose foreign_keys pragma reads back as off, as if the restore failed."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    @property
    def in_transaction(self) -> bool:
        return self._conn.in_transaction

    def execute(self, sql: str, *args: Any) -> Any:
        if sql == "PRAGMA foreign_keys":
            return self._conn.execute("SELECT 0 AS foreign_keys")
        return self._conn.execute(sql, *args)


class _CommitEndsInRollback(_ForeignKeysStayOff):
    """A connection whose COMMIT fails after SQLite has already rolled the transaction back."""

    def execute(self, sql: str, *args: Any) -> Any:
        if sql == "COMMIT":
            self._conn.execute("ROLLBACK")
            raise sqlite3.OperationalError("database or disk is full")
        return self._conn.execute(sql, *args)


class TestWave1BMigrationEdges(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.harness = _Wave1CHarness(self.tmp.name, schema_mode="wave1b")
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.harness.close)

    def refused(self, code: str, call: Any, *args: Any) -> None:
        with self.assertRaises(_StoreError) as raised:
            call(*args)
        self.assertEqual(raised.exception.code, code)

    def test_an_untampered_gate_keeps_its_verified_origin_and_audience(self) -> None:
        _, _, _, _, posted = self.harness.start_run_at_gate(instance_name="inst-mig-ok")
        conn = self.harness.store.conn
        now_us = self.harness.clock.wall_us()
        with self.harness.store.write_tx() as tx:
            tx.execute(
                """
                INSERT INTO human_inbox_items (
                    item_id, content_digest, review_pin_v2_sha256, kind, severity, owner_scope,
                    source_kind, source_id, source_label, status, title, summary_md, actions_json,
                    created_at_us, updated_at_us
                ) VALUES ('advisory-1', ?, ?, 'advisory', 'low', 'operator', 'orchestrator_advisory',
                          'o', 'built-in', 'open', 'Advice', 'Text', '[]', ?, ?)
                """,
                ("c" * 64, "d" * 64, now_us, now_us),
            )
        result = migrate_wave1b_to_wave1c(conn)
        self.assertEqual(result.inbox_items_migrated, 2)
        advisory = conn.execute("SELECT audience_role FROM human_inbox_items WHERE item_id = 'advisory-1'").fetchone()
        self.assertIsNone(advisory["audience_role"])
        self.assertEqual((result.awakeables_verified_origin, result.awakeables_unverified_terminal), (1, 0))
        awakeable = conn.execute("SELECT item_id FROM workflow_awakeables WHERE token_hash = ?",
                                 (posted.awakeable_ref,)).fetchone()
        self.assertEqual(awakeable["item_id"], posted.item_id)
        item = conn.execute("SELECT audience_role FROM human_inbox_items WHERE item_id = ?",
                            (posted.item_id,)).fetchone()
        self.assertEqual(item["audience_role"], map_allowed_resolver_role("OPERATOR_ONLY"))
        self.assertFalse(migrate_wave1b_to_wave1c(conn).migrated)

    def test_an_unknown_resolver_role_stops_the_migration_without_changes(self) -> None:
        self.harness.start_run_at_gate(instance_name="inst-mig-role")
        conn = self.harness.store.conn
        with mock.patch.object(store_mod, "map_allowed_resolver_role", return_value=None):
            self.refused("MIGRATION_UNKNOWN_RESOLVER_ROLE", migrate_wave1b_to_wave1c, conn)
        self.assertEqual(detect_inbox_schema_mode(conn), "wave1b")

    def test_an_orphaned_awakeable_fails_the_foreign_key_check(self) -> None:
        run_id, _, _, _, _ = self.harness.start_run_at_gate(instance_name="inst-mig-fk")
        conn = self.harness.store.conn
        now_us = self.harness.clock.wall_us()
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            """
            INSERT INTO workflow_awakeables (
                token_hash, run_id, lane_key, step_id, expected_lane_seq,
                allowed_resolver_role, on_timeout, created_at_us, expires_at_us, consumed_at_us
            ) VALUES (?, ?, 'ghost', 'ghost.s1', 1, 'OPERATOR_ONLY', 'fail', ?, ?, ?)
            """,
            ("9" * 64, run_id, now_us, now_us + 1, now_us),
        )
        conn.execute("PRAGMA foreign_keys = ON")
        self.refused("MIGRATION_FOREIGN_KEY_CHECK_FAILED", migrate_wave1b_to_wave1c, conn)
        self.assertEqual(detect_inbox_schema_mode(conn), "wave1b")

    def test_a_failed_commit_leaves_the_store_as_it_was(self) -> None:
        self.harness.start_run_at_gate(instance_name="inst-mig-commit")
        conn = self.harness.store.conn
        with self.assertRaises(sqlite3.OperationalError):
            store_mod._execute_wave1b_to_wave1c_rebuild(_CommitEndsInRollback(conn))
        self.assertEqual(detect_inbox_schema_mode(conn), "wave1b")
        self.assertEqual(next(iter(conn.execute("PRAGMA foreign_keys").fetchone().values())), 1)

    def test_foreign_keys_that_stay_off_after_the_rebuild_are_refused(self) -> None:
        conn = self.harness.store.conn
        self.refused("UNSAFE_SQLITE_PRAGMA", store_mod._execute_wave1b_to_wave1c_rebuild, _ForeignKeysStayOff(conn))

    def test_migration_refuses_an_open_transaction_or_an_unknown_schema(self) -> None:
        conn = self.harness.store.conn
        conn.execute("BEGIN")
        try:
            self.refused("MIGRATION_IN_TRANSACTION", migrate_wave1b_to_wave1c, conn)
            self.refused("MIGRATION_IN_TRANSACTION", store_mod._execute_wave1b_to_wave1c_rebuild, conn)
        finally:
            conn.execute("ROLLBACK")
        with mock.patch.object(store_mod, "detect_inbox_schema_mode", return_value="invalid"):
            self.refused("UNSAFE_SQLITE_SCHEMA", migrate_wave1b_to_wave1c, conn)

    def test_reopening_with_auto_migrate_upgrades_the_store(self) -> None:
        self.harness.store.close()
        reopened = open_workflow_store(self.harness.state_dir, auto_migrate=True, init_supervisor_meta=False,
                                       now_us=self.harness.clock.wall_us())
        try:
            self.assertEqual(detect_inbox_schema_mode(reopened.conn), "wave1c")
        finally:
            reopened.close()


class TestHostTimeYear9999CapDashboardWire(unittest.TestCase):
    """Host wire serializers fail closed with ERR_INTERNAL on year-10000 timestamps."""

    def test_resume_card_and_receipt_wire_serializers_refuse_past_year_9999(self) -> None:
        from dataclasses import replace
        from oc_workflow.ports import (
            EffectiveTargetScope,
            WorkflowResumeBatchCard,
            WorkflowResumeBatchEntry,
        )
        from oc_workflow.restart import ResumedRunReceipt

        MAX_HOST_TIME_US = 253_402_300_799_999_999
        HOST_TIME_US_LIMIT_LABEL = "9999-12-31T23:59:59.999999Z"

        entry = WorkflowResumeBatchEntry(
            run_id="wfrun_wire_1",
            workflow_id="builtin/test",
            spec_digest="a" * 64,
            workflow_plan_digest="b" * 64,
            semantics_version="wave1-statechart-v1",
            route_kind="synthetic",
            instance_name="inst-wire-1",
            autonomy="observe_only",
            started_by_role="operator",
            state_version=1,
            last_event_seq=1,
            head_hash="c" * 64,
            reserved_grant_generation=1,
            target_scope=EffectiveTargetScope("launched_targets", (), False),
            allowed_orchestrator_signals=(),
            reachable_effects=(),
            remaining_limits_json="{}",
            fresh_lease_expires_at_us=MAX_HOST_TIME_US,
        )
        card_ok = WorkflowResumeBatchCard(
            card_id="wfbatch_" + "1" * 32,
            daemon_incarnation="d" * 64,
            operator_session_id="sess_1",
            card_expires_at_us=MAX_HOST_TIME_US,
            eligible_entries=(entry,),
            excluded_runs_with_reasons=(),
            card_digest="e" * 64,
        )
        wired = resume_batch_card_to_wire(card_ok)
        self.assertEqual(wired["card_expires_at_us"], MAX_HOST_TIME_US)

        with self.assertRaises(DashboardWireError) as ctx_c:
            resume_batch_card_to_wire(replace(card_ok, card_expires_at_us=MAX_HOST_TIME_US + 1))
        self.assertEqual(ctx_c.exception.code, ERR_INTERNAL)
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_c.exception.detail)

        with self.assertRaises(DashboardWireError) as ctx_e:
            resume_batch_card_to_wire(
                replace(
                    card_ok,
                    eligible_entries=(replace(entry, fresh_lease_expires_at_us=MAX_HOST_TIME_US + 1),),
                )
            )
        self.assertEqual(ctx_e.exception.code, ERR_INTERNAL)
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_e.exception.detail)

        with tempfile.TemporaryDirectory() as td:
            h = _Wave1CHarness(td)
            try:
                bad_receipt = ResumedRunReceipt(
                    card_id="wfbatch_" + "1" * 32,
                    run_id="wfrun_wire_1",
                    grant_generation=2,
                    lease_expires_at_us=MAX_HOST_TIME_US + 1,
                    resumed_at_us=1_000,
                    state_version=2,
                )
                with mock.patch.object(h.restart, "approve_resume_batch", return_value=[bad_receipt]):
                    with self.assertRaises(DashboardWireError) as ctx_r:
                        h.adapter.approve_resume_batch_wire(h.op_session)
                self.assertEqual(ctx_r.exception.code, ERR_INTERNAL)
                self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_r.exception.detail)
            finally:
                h.close()


if __name__ == "__main__":
    unittest.main()
