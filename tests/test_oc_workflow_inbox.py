"""Unit, adversarial, and E2E tests for oc_workflow.inbox (Wave 1B Tier-B Human Inbox)."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from oc_workflow import inbox as inbox_mod
from oc_workflow.canonical import compute_run_parameters_digest
from oc_workflow.engine import WorkflowEngine
from oc_workflow.errors import (
    ERR_AWAKEABLE_EXPIRED,
    ERR_CONTENT_TOO_LARGE_NO_ACTIONS,
    ERR_CONTENT_TOO_LARGE_NO_APPROVE,
    ERR_EMPTY_DIFF_NO_CHANGES,
    ERR_EVIDENCE_NOT_VIEWED,
    ERR_RUN_PAUSED,
    ERR_STALE_ITEM_REVISION,
    ERR_STEP_SUPERSEDED,
    ERR_STORE_DEGRADED_HALT,
    ERR_TARGET_CHANGED,
    ERR_UNAUTHORIZED,
    GatePostError,
    InboxResolveError,
    WorkflowDegradedError,
    WorkflowSchemaError,
    WorkspaceProbeError,
)
from oc_workflow.inbox import (
    AnomalyPinAssertion,
    CodeReviewPinAssertion,
    ERR_CURSOR_SNAPSHOT_CHANGED,
    ERR_INVALID_ACTION_FOR_REVISION,
    ERR_INVALID_NOTE,
    ERR_SESSION_FENCED,
    EvidenceCoverageLedger,
    GatePostRequest,
    HumanInboxService,
    InboxResolveCommand,
    InboxSession,
    REDACTED_MARKER,
    _RejectedAuditLimiter,
    compute_content_digest,
    compute_gate_dedupe_and_item_id,
    compute_review_pin_v2_sha256,
    db_status_to_wire,
    wire_status_to_db,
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
    OperatorDisplayConfirmation,
    Principal,
    Role,
)
from oc_workflow.schema import parse_and_validate_workflow_toml_wave1
from oc_workflow.spool import (
    EVIDENCE_PAGE_BYTES,
    MAX_DASHBOARD_ARTIFACT_BYTES,
    MAX_PROBE_DIFF_BYTES,
    MAX_RESOLUTION_NOTE_BYTES,
    ProbeSnapshotResult,
    SpoolPinRecord,
    VerifyEvidence,
    partition_utf8_pages,
    publish_gate_spool,
)
from oc_workflow.staging import WorkflowStagingManager
from oc_workflow.store import (
    WorkflowStore,
    open_workflow_store,
    verify_audit_chain,
    verify_workflow_event_chain,
)

INCARNATION_A = "a" * 64
INCARNATION_B = "b" * 64
BASE_SHA = "1" * 40
COMMIT_SHA = "2" * 40
TREE_OID = "3" * 40
SKILL_BYTES = b"# Builtin PRD Delivery Pipeline Guide\nFollow Wave 1 rules.\n"
_UTF8 = "utf-8"
_OPERATOR_ID = "op-alice"
_REPO_ID = "oc-sandbox"
_WORKFLOW_ID = "builtin/prd-delivery-pipeline"
_SESS_DASH = "sess-dash-1"
_SQL_COUNT_RECEIPTS = "SELECT COUNT(*) AS cnt FROM audit_log WHERE action = 'HumanDecisionReceipt'"

_PIPELINE_TOML = """
schema_version = 1
kind = "workflow@1"
id = "builtin/prd-delivery-pipeline"
mode = "statechart"
description = "Wave 1 crew pipeline inbox test spec."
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
name = "verify_changes"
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
ttl_s = 3600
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
dst = "verify_changes"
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
src = "verify_changes"
dst = "prd_human_review"
when = "verify_passed"

[[transitions]]
src = "verify_changes"
dst = "implement_and_review"
when = "verify_failed"
max_iterations = 1
on_exhausted_dst = "failed"

[[transitions]]
src = "verify_changes"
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


class _FakeDegradedPort:
    def __init__(self, degraded: bool = False) -> None:
        self.hub_is_degraded = degraded


def _make_17_page_under_256k_diff() -> bytes:
    """Build a <= 256 KiB UTF-8 diff whose 3-byte codepoint step-backs yield 17 pages."""
    parts: list[bytes] = [b"a" * (EVIDENCE_PAGE_BYTES - 1)]
    for _ in range(16):
        parts.append("€".encode(_UTF8) + b"a" * (EVIDENCE_PAGE_BYTES - 4))
    return b"".join(parts)[:262_131]


def _open_fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


class _InboxHarness:
    """Self-contained Wave 1B host harness wiring WorkflowStore, WorkflowEngine, spool, and inbox."""

    def __init__(self, tmp_path: Path) -> None:
        self.state_root = tmp_path / "state"
        self.state_root.mkdir(mode=0o700)
        self.clock = FakeClock(start_us=1_760_000_000_000_000)
        self.store: WorkflowStore = open_workflow_store(self.state_root, now_us=self.clock.wall_us())
        self.staging = WorkflowStagingManager(self.state_root)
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
        self.session_validator_fn = None
        self.inbox = HumanInboxService(
            store=self.store,
            engine=self.engine,
            clock=self.clock,
            state_root=self.state_root,
            daemon_incarnation=INCARNATION_A,
            session_validator=self._validate_session,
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
        self.plan: CompiledWorkflowPlan = compile_workflow_plan_wave1(
            parse_and_validate_workflow_toml_wave1(
                _PIPELINE_TOML,
                workflow_id=_WORKFLOW_ID,
                is_builtin=True,
            ),
            skill_bytes=SKILL_BYTES,
            model_catalog=self.catalog,
        )
        self.operator_cli = Principal(
            role=Role.OPERATOR,
            identifier=_OPERATOR_ID,
            session_id="sess-cli-1",
            channel="local_cli_attended",
        )
        self.operator_dash = Principal(
            role=Role.OPERATOR,
            identifier=_OPERATOR_ID,
            session_id=_SESS_DASH,
            channel="dashboard_http",
        )
        self.session = InboxSession(
            session_id=_SESS_DASH,
            principal_id=_OPERATOR_ID,
            daemon_incarnation=INCARNATION_A,
            session_generation=1,
            session_audit_id="audit-sess-1",
        )

    def _validate_session(self, actor: Principal, session: InboxSession) -> bool:
        if self.session_validator_fn is not None:
            return self.session_validator_fn(actor, session)
        return True

    def close(self) -> None:
        self.store.close()

    def start_run_at_human_gate(
        self,
        *,
        instance_name: str = "crew-ship-01",
        repo_id: str = _REPO_ID,
        diff_bytes: bytes = b"diff --git a/app.py b/app.py\n+print('hello')\n",
        actions: tuple[str, ...] = ("approve", "request_changes", "reject"),
        gate_ttl_us: int = 3_600_000_000,
    ) -> tuple[str, str, SpoolPinRecord, object]:
        inputs = {
            "instance_name": instance_name,
            "repo_id": repo_id,
            "base_commit_sha": BASE_SHA,
            "task_title": "Ship Wave 1B inbox",
            "task_brief_md": "Implement Tier-B Human Inbox.",
        }
        params_digest = compute_run_parameters_digest(inputs)
        limits_digest = hashlib.sha256(
            json.dumps(
                self.plan.limits_snapshot,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode(_UTF8)
        ).hexdigest()
        conf = OperatorDisplayConfirmation(
            workflow_plan_digest=self.plan.workflow_plan_digest,
            spec_digest=self.plan.spec_digest,
            reachable_effects=self.plan.reachable_effects,
            route_kind="synthetic",
            run_parameters_digest=params_digest,
            limits_digest=limits_digest,
            confirmed_by=self.operator_cli.identifier,
            confirmed_at_us=self.clock.wall_us(),
        )
        run_id = self.engine.admit_run_operator_cli(
            self.operator_cli,
            plan=self.plan,
            skill_bytes=SKILL_BYTES,
            run_parameters=inputs,
            requested_ttl_us=7_200_000_000,
            display_confirmation=conf,
        )
        step1 = self.engine.schedule_next_step(run_id=run_id)
        self.assert_not_none(step1)
        self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=step1.step_id,
            lease_epoch=step1.lease_epoch,
            grant_generation=step1.grant_generation,
            outcome_code="lane_completed",
            output_digest="a" * 64,
        )
        step2 = self.engine.schedule_next_step(run_id=run_id)
        self.assert_not_none(step2)
        self.engine.apply_step_or_tool_result(
            run_id=run_id,
            step_id=step2.step_id,
            lease_epoch=step2.lease_epoch,
            grant_generation=step2.grant_generation,
            outcome_code="verify_passed",
            output_digest="b" * 64,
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
                (instance_name, "inc_01", run_id),
            )
        dedupe_key, item_id = compute_gate_dedupe_and_item_id(run_id, "main", step_id, lane_seq)
        spool = publish_gate_spool(
            state_root=self.state_root,
            run_id=run_id,
            item_id=item_id,
            repo_id=repo_id,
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
                output_excerpt="10 passed",
            ),
        )
        req = GatePostRequest(
            run_id=run_id,
            lane_key="main",
            step_id=step_id,
            expected_lane_seq=lane_seq,
            item_id=item_id,
            title="Review PR changes",
            summary_md="All unit tests passed.",
            evidence={"verify_passed": True},
            actions=actions,
            spool=spool,
            gate_ttl_us=gate_ttl_us,
            dedupe_key=dedupe_key,
        )
        posted = self.inbox.post_gate(req)
        return run_id, step_id, spool, posted

    def assert_not_none(self, value: object) -> None:
        if value is None:
            raise AssertionError("Expected non-None value")

    def build_pins(self, run_id: str, item_id: str) -> CodeReviewPinAssertion:
        item = self.inbox.get_item(
            self.operator_dash, owner_scope=f"run:{run_id}", item_id=item_id
        )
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


class TestInboxCanonicalAndLedger(unittest.TestCase):
    def test_review_pin_v2_includes_run_and_target_and_forbids_workflow_seq_alias(self) -> None:
        base_payload = {
            "run_id": "wfrun_01",
            "lane_key": "main",
            "step_id": "step_3",
            "spec_digest": "e" * 64,
            "workflow_plan_digest": "f" * 64,
            "item_id": "gate_" + "a" * 24,
            "item_revision": 1,
            "content_digest": "b" * 64,
            "expected_lane_seq": 3,
            "expected_repo_id": _REPO_ID,
            "expected_base_commit_sha": BASE_SHA,
            "expected_commit_sha": COMMIT_SHA,
            "expected_tree_oid": TREE_OID,
            "diff_digest": "c" * 64,
            "expected_artifact_digest": "d" * 64,
            "total_pages": 2,
            "target_addr": "crew-ship-01",
            "target_incarnation_id": "inc_01",
            "actions": ["approve", "request_changes", "reject"],
        }
        pin1 = compute_review_pin_v2_sha256(base_payload)
        self.assertEqual(len(pin1), 64)
        for field, mutated in (
            ("target_addr", "crew-ship-02"),
            ("target_incarnation_id", "inc_02"),
            ("run_id", "wfrun_02"),
            ("lane_key", "lane_b"),
            ("step_id", "step_4"),
            ("spec_digest", "1" * 64),
            ("workflow_plan_digest", "2" * 64),
        ):
            self.assertNotEqual(pin1, compute_review_pin_v2_sha256({**base_payload, field: mutated}))

        aliased = {**base_payload, "expected_workflow_seq": 3}
        with self.assertRaises(WorkflowSchemaError) as ctx:
            compute_review_pin_v2_sha256(aliased)
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_PIN_ALIAS")

    def test_status_mapping_bijection(self) -> None:
        self.assertEqual(db_status_to_wire("open"), "pending")
        self.assertEqual(db_status_to_wire("resolved"), "resolved")
        self.assertEqual(db_status_to_wire("superseded"), "superseded")
        self.assertEqual(db_status_to_wire("expired"), "expired")
        self.assertEqual(db_status_to_wire("auto_resolved"), "resolved")
        self.assertEqual(wire_status_to_db("pending"), "open")
        self.assertEqual(wire_status_to_db("open"), "open")
        with self.assertRaises(WorkflowSchemaError) as ctx_db:
            db_status_to_wire("unknown")
        self.assertEqual(ctx_db.exception.code, "INVALID_INBOX_STATUS")
        with self.assertRaises(WorkflowSchemaError) as ctx_wire:
            wire_status_to_db("unknown")
        self.assertEqual(ctx_wire.exception.code, "INVALID_INBOX_STATUS")

    def test_evidence_coverage_ledger_operations_and_evictions(self) -> None:
        ledger = EvidenceCoverageLedger()
        item_id = "gate_" + "1" * 24
        digest = "f" * 64
        ledger.record_page(
            session_id="s1",
            session_generation=1,
            item_id=item_id,
            item_revision=1,
            artifact_digest=digest,
            page_index=0,
            total_pages=2,
        )
        self.assertFalse(
            ledger.has_full_coverage(
                session_id="s1",
                session_generation=1,
                item_id=item_id,
                item_revision=1,
                artifact_digest=digest,
                total_pages=2,
            )
        )
        self.assertEqual(
            ledger.viewed_pages(
                session_id="s1",
                session_generation=1,
                item_id=item_id,
                item_revision=1,
                artifact_digest=digest,
            ),
            frozenset({0}),
        )
        ledger.record_page(
            session_id="s1",
            session_generation=1,
            item_id=item_id,
            item_revision=1,
            artifact_digest=digest,
            page_index=1,
            total_pages=2,
        )
        self.assertTrue(
            ledger.has_full_coverage(
                session_id="s1",
                session_generation=1,
                item_id=item_id,
                item_revision=1,
                artifact_digest=digest,
                total_pages=2,
            )
        )
        with self.assertRaises(WorkflowSchemaError) as ctx_tp:
            ledger.record_page(
                session_id="s1",
                session_generation=1,
                item_id=item_id,
                item_revision=1,
                artifact_digest=digest,
                page_index=0,
                total_pages=3,
            )
        self.assertEqual(ctx_tp.exception.code, "EVIDENCE_TOTAL_PAGES_MISMATCH")
        ledger.evict_session("s1", session_generation=1)
        self.assertFalse(
            ledger.has_full_coverage(
                session_id="s1",
                session_generation=1,
                item_id=item_id,
                item_revision=1,
                artifact_digest=digest,
                total_pages=2,
            )
        )
        ledger.record_page(
            session_id="s2",
            session_generation=1,
            item_id=item_id,
            item_revision=1,
            artifact_digest=digest,
            page_index=0,
            total_pages=1,
        )
        ledger.evict_item(item_id)
        self.assertEqual(
            ledger.viewed_pages(
                session_id="s2",
                session_generation=1,
                item_id=item_id,
                item_revision=1,
                artifact_digest=digest,
            ),
            frozenset(),
        )
        ledger.record_page(
            session_id="s3",
            session_generation=1,
            item_id=item_id,
            item_revision=1,
            artifact_digest=digest,
            page_index=0,
            total_pages=1,
        )
        ledger.evict_all()
        self.assertFalse(
            ledger.has_full_coverage(
                session_id="s3",
                session_generation=1,
                item_id=item_id,
                item_revision=1,
                artifact_digest=digest,
                total_pages=1,
            )
        )


class TestHumanInboxService(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.h = _InboxHarness(Path(self._tmpdir.name))

    def tearDown(self) -> None:
        self.h.close()
        self._tmpdir.cleanup()

    def test_post_gate_replay_and_list_get_and_unauthorized_oracle(self) -> None:
        run_id, step_id, spool, posted = self.h.start_run_at_human_gate()
        self.assertFalse(posted.idempotent_replay)
        self.assertEqual(posted.invalidated_item_ids, (posted.item_id,))
        self.assertEqual(posted.actions, ("approve", "request_changes", "reject"))

        with self.h.store.read_conn() as conn:
            lane = conn.execute(
                "SELECT lane_seq FROM workflow_lane_state WHERE run_id = ? AND lane_key = 'main'",
                (run_id,),
            ).fetchone()
        dedupe_key, _ = compute_gate_dedupe_and_item_id(run_id, "main", step_id, int(lane["lane_seq"]))
        replay_req = GatePostRequest(
            run_id=run_id,
            lane_key="main",
            step_id=step_id,
            expected_lane_seq=int(lane["lane_seq"]),
            item_id=posted.item_id,
            title="Review PR changes",
            summary_md="All unit tests passed.",
            evidence={"verify_passed": True},
            actions=("approve", "request_changes", "reject"),
            spool=spool,
            gate_ttl_us=3_600_000_000,
            dedupe_key=dedupe_key,
        )
        replay = self.h.inbox.post_gate(replay_req)
        self.assertTrue(replay.idempotent_replay)
        self.assertEqual(replay.invalidated_item_ids, ())

        listed = self.h.inbox.list_items(
            self.h.operator_dash, owner_scope=f"run:{run_id}", status_filter="pending"
        )
        self.assertEqual(len(listed.items), 1)
        self.assertEqual(listed.items[0]["status"], "pending")
        self.assertEqual(listed.items[0]["item_id"], posted.item_id)
        self.assertTrue(listed.items[0]["pin_verified"])
        self.assertGreaterEqual(listed.snapshot_seq, 1)

        # Missing item, wrong owner_scope, and non-ASCII owner_scope all return UNAUTHORIZED
        for bad_scope, bad_id in (
            (f"run:{run_id}", "gate_" + "0" * 24),
            ("run:other_run", posted.item_id),
            ("run:café-non-ascii", posted.item_id),
        ):
            with self.assertRaises(InboxResolveError) as ctx:
                self.h.inbox.get_item(self.h.operator_dash, owner_scope=bad_scope, item_id=bad_id)
            self.assertEqual(ctx.exception.code, ERR_UNAUTHORIZED)

        pins = self.h.build_pins(run_id, posted.item_id)
        missing_cmd = InboxResolveCommand(
            item_id="gate_" + "0" * 24,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
        )
        with self.assertRaises(InboxResolveError) as ctx_res:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, missing_cmd)
        self.assertEqual(ctx_res.exception.code, ERR_UNAUTHORIZED)

    def test_post_gate_validation_and_17_page_utf8_boundary(self) -> None:
        run_id, step_id, spool, _ = self.h.start_run_at_human_gate()
        # 1. Empty diff rejected before DB write
        empty_spool = SpoolPinRecord(
            spool_relpath=spool.spool_relpath,
            repo_id=spool.repo_id,
            base_commit_sha=spool.base_commit_sha,
            commit_sha=spool.commit_sha,
            tree_oid=spool.tree_oid,
            diff_digest=spool.diff_digest,
            diff_size_bytes=0,
            total_pages=0,
            artifact_digest=spool.artifact_digest,
            verify_evidence_digest=spool.verify_evidence_digest,
            diff_too_large_for_dashboard=False,
        )
        empty_req = GatePostRequest(
            run_id=run_id,
            lane_key="main",
            step_id=step_id,
            expected_lane_seq=3,
            item_id="gate_" + "9" * 24,
            title="Empty",
            summary_md="Empty",
            evidence={},
            actions=("approve", "reject"),
            spool=empty_spool,
            gate_ttl_us=1000,
        )
        with self.assertRaises(GatePostError) as ctx_empty:
            self.h.inbox.post_gate(empty_req)
        self.assertEqual(ctx_empty.exception.code, ERR_EMPTY_DIFF_NO_CHANGES)

        # 2. P2-5: pin_anomaly smuggling, duplicate actions, invalid item_id, mismatched flag, > 4 MiB
        bad_cases: list[tuple[GatePostRequest, str]] = [
            (
                GatePostRequest(
                    run_id=run_id,
                    lane_key="main",
                    step_id=step_id,
                    expected_lane_seq=3,
                    item_id="gate_" + "7" * 24,
                    title="Smuggle",
                    summary_md="Smuggle",
                    evidence={"pin_anomaly": True},
                    actions=("approve", "reject"),
                    spool=spool,
                    gate_ttl_us=1000,
                ),
                "INVALID_GATE_EVIDENCE",
            ),
            (
                GatePostRequest(
                    run_id=run_id,
                    lane_key="main",
                    step_id=step_id,
                    expected_lane_seq=3,
                    item_id="gate_" + "7" * 24,
                    title="Dup",
                    summary_md="Dup",
                    evidence={},
                    actions=("reject", "reject"),
                    spool=spool,
                    gate_ttl_us=1000,
                ),
                "INVALID_GATE_ACTIONS",
            ),
            (
                GatePostRequest(
                    run_id=run_id,
                    lane_key="main",
                    step_id=step_id,
                    expected_lane_seq=3,
                    item_id="not_a_gate_id",
                    title="Bad id",
                    summary_md="Bad id",
                    evidence={},
                    actions=("reject",),
                    spool=spool,
                    gate_ttl_us=1000,
                ),
                "INVALID_GATE_ITEM_ID",
            ),
            (
                GatePostRequest(
                    run_id=run_id,
                    lane_key="main",
                    step_id=step_id,
                    expected_lane_seq=3,
                    item_id="gate_" + "7" * 24,
                    title="Bad flag",
                    summary_md="Bad flag",
                    evidence={},
                    actions=("reject",),
                    spool=SpoolPinRecord(
                        spool_relpath=spool.spool_relpath,
                        repo_id=spool.repo_id,
                        base_commit_sha=spool.base_commit_sha,
                        commit_sha=spool.commit_sha,
                        tree_oid=spool.tree_oid,
                        diff_digest=spool.diff_digest,
                        diff_size_bytes=spool.diff_size_bytes,
                        total_pages=spool.total_pages,
                        artifact_digest=spool.artifact_digest,
                        verify_evidence_digest=spool.verify_evidence_digest,
                        diff_too_large_for_dashboard=True,
                    ),
                    gate_ttl_us=1000,
                ),
                "SPOOL_DASHBOARD_SIZE_FLAG_MISMATCH",
            ),
            (
                GatePostRequest(
                    run_id=run_id,
                    lane_key="main",
                    step_id=step_id,
                    expected_lane_seq=3,
                    item_id="gate_" + "7" * 24,
                    title="Too huge",
                    summary_md="Too huge",
                    evidence={},
                    actions=("reject",),
                    spool=SpoolPinRecord(
                        spool_relpath=spool.spool_relpath,
                        repo_id=spool.repo_id,
                        base_commit_sha=spool.base_commit_sha,
                        commit_sha=spool.commit_sha,
                        tree_oid=spool.tree_oid,
                        diff_digest=spool.diff_digest,
                        diff_size_bytes=MAX_PROBE_DIFF_BYTES + 1,
                        total_pages=300,
                        artifact_digest=spool.artifact_digest,
                        verify_evidence_digest=spool.verify_evidence_digest,
                        diff_too_large_for_dashboard=True,
                    ),
                    gate_ttl_us=1000,
                ),
                "PROBE_DIFF_TOO_LARGE",
            ),
        ]
        for bad_req, expected_code in bad_cases:
            with self.assertRaises(GatePostError) as ctx_bad:
                self.h.inbox.post_gate(bad_req)
            self.assertEqual(ctx_bad.exception.code, expected_code)

        # 3. Approve-only on oversized diff fails closed with CONTENT_TOO_LARGE_NO_ACTIONS
        oversized_spool = SpoolPinRecord(
            spool_relpath=spool.spool_relpath,
            repo_id=spool.repo_id,
            base_commit_sha=spool.base_commit_sha,
            commit_sha=spool.commit_sha,
            tree_oid=spool.tree_oid,
            diff_digest=spool.diff_digest,
            diff_size_bytes=MAX_DASHBOARD_ARTIFACT_BYTES + 1,
            total_pages=17,
            artifact_digest=spool.artifact_digest,
            verify_evidence_digest=spool.verify_evidence_digest,
            diff_too_large_for_dashboard=True,
        )
        no_act_req = GatePostRequest(
            run_id=run_id,
            lane_key="main",
            step_id=step_id,
            expected_lane_seq=3,
            item_id="gate_" + "8" * 24,
            title="Too large",
            summary_md="Too large",
            evidence={},
            actions=("approve",),
            spool=oversized_spool,
            gate_ttl_us=1000,
        )
        with self.assertRaises(GatePostError) as ctx_no_act:
            self.h.inbox.post_gate(no_act_req)
        self.assertEqual(ctx_no_act.exception.code, ERR_CONTENT_TOO_LARGE_NO_ACTIONS)

        # 4. 17-page 262,131-byte UTF-8 boundary diff (<= 256 KiB bytes, > 16 pages!)
        diff_17 = _make_17_page_under_256k_diff()
        self.assertEqual(len(diff_17), 262_131)
        self.assertLessEqual(len(diff_17), MAX_DASHBOARD_ARTIFACT_BYTES)
        self.assertEqual(len(partition_utf8_pages(diff_17, EVIDENCE_PAGE_BYTES)), 17)

        run_id2, _, spool2, posted2 = self.h.start_run_at_human_gate(
            instance_name="crew-ship-17p", diff_bytes=diff_17
        )
        self.assertTrue(posted2.content_too_large)
        self.assertEqual(posted2.total_pages, 17)
        self.assertEqual(posted2.actions, ("request_changes", "reject"))

        with self.assertRaises(InboxResolveError) as ctx_art:
            self.h.inbox.read_artifact_page(
                self.h.operator_dash,
                self.h.session,
                owner_scope=f"run:{run_id2}",
                item_id=posted2.item_id,
                blob_sha256=spool2.diff_digest,
                cursor=0,
                item_revision=1,
            )
        self.assertEqual(ctx_art.exception.code, ERR_CONTENT_TOO_LARGE_NO_APPROVE)
        self.assertEqual(
            self.h.inbox.ledger.viewed_pages(
                session_id=self.h.session.session_id,
                session_generation=self.h.session.session_generation,
                item_id=posted2.item_id,
                item_revision=1,
                artifact_digest=spool2.artifact_digest,
            ),
            frozenset(),
        )

        pins2 = self.h.build_pins(run_id2, posted2.item_id)
        app_cmd = InboxResolveCommand(
            item_id=posted2.item_id,
            owner_scope=f"run:{run_id2}",
            action_id="approve",
            pins=pins2,
        )
        with self.assertRaises(InboxResolveError) as ctx_app:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, app_cmd)
        self.assertEqual(ctx_app.exception.code, ERR_CONTENT_TOO_LARGE_NO_APPROVE)

        rej_cmd = InboxResolveCommand(
            item_id=posted2.item_id,
            owner_scope=f"run:{run_id2}",
            action_id="reject",
            pins=pins2,
            note="Diff too large for dashboard review.",
        )
        res_rej = self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(res_rej.action_id, "reject")
        self.assertEqual(res_rej.transition.run_status, "cancelled")

    def test_utf8_paging_item_revision_and_evidence_coverage_e2e_approve(self) -> None:
        diff = b"x" * (EVIDENCE_PAGE_BYTES - 1) + "€".encode(_UTF8) + b"y" * 24_000
        run_id, _, spool, posted = self.h.start_run_at_human_gate(diff_bytes=diff)
        self.assertEqual(posted.total_pages, 3)

        with self.assertRaises(InboxResolveError) as ctx_rev:
            self.h.inbox.read_artifact_page(
                self.h.operator_dash,
                self.h.session,
                owner_scope=f"run:{run_id}",
                item_id=posted.item_id,
                blob_sha256=spool.diff_digest,
                cursor=0,
                item_revision=99,
            )
        self.assertEqual(ctx_rev.exception.code, ERR_STALE_ITEM_REVISION)

        p0 = self.h.inbox.read_artifact_page(
            self.h.operator_dash,
            self.h.session,
            owner_scope=f"run:{run_id}",
            item_id=posted.item_id,
            blob_sha256=spool.diff_digest,
            cursor=0,
            item_revision=1,
        )
        p1 = self.h.inbox.read_artifact_page(
            self.h.operator_dash,
            self.h.session,
            owner_scope=f"run:{run_id}",
            item_id=posted.item_id,
            blob_sha256=spool.diff_digest,
            cursor=1,
            item_revision=1,
        )
        pins = self.h.build_pins(run_id, posted.item_id)
        approve_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="approve",
            pins=pins,
        )
        with self.assertRaises(InboxResolveError) as ctx_ev:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, approve_cmd)
        self.assertEqual(ctx_ev.exception.code, ERR_EVIDENCE_NOT_VIEWED)

        p2 = self.h.inbox.read_artifact_page(
            self.h.operator_dash,
            self.h.session,
            owner_scope=f"run:{run_id}",
            item_id=posted.item_id,
            blob_sha256=spool.diff_digest,
            cursor=2,
            item_revision=1,
        )
        self.assertIsNone(p2.next_cursor)
        self.assertFalse(p2.has_more)
        self.assertEqual(p0.page_bytes + p1.page_bytes + p2.page_bytes, diff)
        self.assertNotIn("\ufffd", p0.page_text)
        self.assertNotIn("\ufffd", p1.page_text)

        # Mutex-guarded retire_session permanently fences retired generation & evicts coverage
        self.h.inbox.retire_session(self.h.session.session_id, self.h.session.session_generation)
        mr_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="mark_reviewed",
            pins=pins,
            note="Looks great!",
        )
        with self.assertRaises(InboxResolveError) as ctx_fenced:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, mr_cmd)
        self.assertEqual(ctx_fenced.exception.code, ERR_SESSION_FENCED)

        # Newly issued live generation (session_generation + 1) requires fresh coverage then succeeds
        next_session = InboxSession(
            session_id=self.h.session.session_id,
            principal_id=self.h.session.principal_id,
            daemon_incarnation=self.h.session.daemon_incarnation,
            session_generation=self.h.session.session_generation + 1,
            session_audit_id="audit-sess-2",
        )
        with self.assertRaises(InboxResolveError) as ctx_ev2:
            self.h.inbox.resolve_item(self.h.operator_dash, next_session, mr_cmd)
        self.assertEqual(ctx_ev2.exception.code, ERR_EVIDENCE_NOT_VIEWED)

        for idx in range(3):
            self.h.inbox.read_artifact_page(
                self.h.operator_dash,
                next_session,
                owner_scope=f"run:{run_id}",
                item_id=posted.item_id,
                blob_sha256=spool.diff_digest,
                cursor=idx,
                item_revision=1,
            )
        res = self.h.inbox.resolve_item(self.h.operator_dash, next_session, mr_cmd)
        self.assertEqual(res.action_id, "approve")
        self.assertEqual(res.new_item_revision, 2)
        self.assertEqual(res.invalidated_item_ids, (posted.item_id,))
        self.assertEqual(res.transition.run_status, "completed")
        self.assertIsNotNone(res.snapshot_pin)
        self.assertEqual(res.receipt.verified_review_pin_v2_sha256, pins.review_pin_v2_sha256)
        self.assertEqual(
            self.h.inbox.ledger.viewed_pages(
                session_id=next_session.session_id,
                session_generation=next_session.session_generation,
                item_id=posted.item_id,
                item_revision=1,
                artifact_digest=spool.artifact_digest,
            ),
            frozenset(),
        )
        with self.assertRaises(InboxResolveError) as ctx_dup:
            self.h.inbox.resolve_item(self.h.operator_dash, next_session, approve_cmd)
        self.assertEqual(ctx_dup.exception.code, ERR_STALE_ITEM_REVISION)
        with self.h.store.read_conn() as conn:
            verify_audit_chain(conn)
            verify_workflow_event_chain(conn)

    def test_v1_session_fenced_cross_session_and_rate_limited_audit(self) -> None:
        run_id, _, _, posted = self.h.start_run_at_human_gate()
        pins = self.h.build_pins(run_id, posted.item_id)
        stale_session = InboxSession(
            session_id=_SESS_DASH,
            principal_id=_OPERATOR_ID,
            daemon_incarnation=INCARNATION_B,
            session_generation=1,
            session_audit_id="audit-stale",
        )
        secret_note = "top-secret-operator-note-never-logged"
        rej_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
            note=secret_note,
        )
        for _ in range(12):
            with self.assertRaises(InboxResolveError) as ctx:
                self.h.inbox.resolve_item(self.h.operator_dash, stale_session, rej_cmd)
            self.assertEqual(ctx.exception.code, ERR_SESSION_FENCED)

        with self.h.store.read_conn() as conn:
            rows = conn.execute(
                "SELECT detail_json FROM audit_log WHERE action = 'inbox_resolve_rejected'"
            ).fetchall()
        self.assertEqual(len(rows), 8)
        for row in rows:
            self.assertNotIn(secret_note, str(row["detail_json"]))
            self.assertNotIn(INCARNATION_B, str(row["detail_json"]))

        # P2-2: cross-session borrowing (actor.session_id != session.session_id) & bad fields -> SESSION_FENCED
        for bad_sess in (
            InboxSession(
                session_id="sess-other",
                principal_id=_OPERATOR_ID,
                daemon_incarnation=INCARNATION_A,
                session_generation=1,
            ),
            InboxSession(
                session_id="",
                principal_id=_OPERATOR_ID,
                daemon_incarnation=INCARNATION_A,
                session_generation=1,
            ),
            InboxSession(
                session_id=_SESS_DASH,
                principal_id=_OPERATOR_ID,
                daemon_incarnation=INCARNATION_A,
                session_generation=-1,
            ),
        ):
            with self.assertRaises(InboxResolveError) as ctx_sess:
                self.h.inbox.resolve_item(self.h.operator_dash, bad_sess, rej_cmd)
            self.assertEqual(ctx_sess.exception.code, ERR_SESSION_FENCED)

        def _boom(_actor: Principal, _sess: InboxSession) -> bool:
            raise RuntimeError("validator_down")

        self.h.session_validator_fn = _boom
        with self.assertRaises(InboxResolveError) as ctx_boom:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_boom.exception.code, ERR_SESSION_FENCED)

    def test_v2_v3_v4_v5_v6_rejections_and_expired_gate_status(self) -> None:
        run_id, _, _, posted = self.h.start_run_at_human_gate()
        pins = self.h.build_pins(run_id, posted.item_id)
        rej_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
        )

        # V4: INVALID_ACTION_FOR_REVISION
        ack_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="ack",
            pins=pins,
        )
        with self.assertRaises(InboxResolveError) as ctx_v4:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, ack_cmd)
        self.assertEqual(ctx_v4.exception.code, ERR_INVALID_ACTION_FOR_REVISION)

        # V2: RUN_PAUSED
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET status = 'paused', pause_reasons_json = '[\"operator_paused\"]' "
                "WHERE run_id = ?",
                (run_id,),
            )
        with self.assertRaises(InboxResolveError) as ctx_v2:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_v2.exception.code, ERR_RUN_PAUSED)
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET status = 'running', pause_reasons_json = '[]' WHERE run_id = ?",
                (run_id,),
            )

        # V3: SQL tamper of title without updating content_digest -> anomaly -> normal tag fails TARGET_CHANGED (ruling 6.3)
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET title = 'Tampered title' WHERE item_id = ?",
                (posted.item_id,),
            )
        with self.assertRaises(InboxResolveError) as ctx_v3:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_v3.exception.code, ERR_TARGET_CHANGED)
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET title = 'Review PR changes' WHERE item_id = ?",
                (posted.item_id,),
            )

        # V6 / V16 & P3-1: post-lock expiry AND check_gate_timeouts() terminal run -> AWAKEABLE_EXPIRED
        self.h.clock.advance_us(3_600_000_001)
        with self.assertRaises(InboxResolveError) as ctx_v6:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_v6.exception.code, ERR_AWAKEABLE_EXPIRED)

        expired_tokens = self.h.engine.check_gate_timeouts()
        self.assertEqual(len(expired_tokens), 1)
        with self.assertRaises(InboxResolveError) as ctx_exp_term:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_exp_term.exception.code, ERR_AWAKEABLE_EXPIRED)

        # V5: supersede_gate -> STEP_SUPERSEDED + ledger eviction
        run_id2, _, _, posted2 = self.h.start_run_at_human_gate(instance_name="crew-ship-sup")
        pins2 = self.h.build_pins(run_id2, posted2.item_id)
        self.h.inbox.ledger.record_page(
            session_id=self.h.session.session_id,
            session_generation=self.h.session.session_generation,
            item_id=posted2.item_id,
            item_revision=1,
            artifact_digest=pins2.expected_artifact_digest,
            page_index=0,
            total_pages=1,
        )
        affected = self.h.inbox.supersede_gate(run_id=run_id2, reason="operator_cancel")
        self.assertEqual(affected, (posted2.item_id,))
        self.assertEqual(
            self.h.inbox.ledger.viewed_pages(
                session_id=self.h.session.session_id,
                session_generation=self.h.session.session_generation,
                item_id=posted2.item_id,
                item_revision=1,
                artifact_digest=pins2.expected_artifact_digest,
            ),
            frozenset(),
        )
        sup_cmd = InboxResolveCommand(
            item_id=posted2.item_id,
            owner_scope=f"run:{run_id2}",
            action_id="reject",
            pins=pins2,
        )
        with self.assertRaises(InboxResolveError) as ctx_v5:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, sup_cmd)
        self.assertEqual(ctx_v5.exception.code, ERR_STEP_SUPERSEDED)

    def test_v7_spool_tamper_pin_mismatch_ctime_toctou_and_fd_leak(self) -> None:
        run_id, _, _, posted = self.h.start_run_at_human_gate()
        pins = self.h.build_pins(run_id, posted.item_id)
        rej_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
        )

        # 1. Pin mismatch on expected_commit_sha
        bad_pins = CodeReviewPinAssertion(
            displayed_item_revision=pins.displayed_item_revision,
            displayed_content_digest=pins.displayed_content_digest,
            expected_lane_seq=pins.expected_lane_seq,
            expected_repo_id=pins.expected_repo_id,
            expected_base_commit_sha=pins.expected_base_commit_sha,
            expected_commit_sha="f" * 40,
            expected_tree_oid=pins.expected_tree_oid,
            expected_artifact_digest=pins.expected_artifact_digest,
            review_pin_v2_sha256=pins.review_pin_v2_sha256,
        )
        bad_pin_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=bad_pins,
        )
        with self.assertRaises(InboxResolveError) as ctx_pin:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, bad_pin_cmd)
        self.assertEqual(ctx_pin.exception.code, ERR_TARGET_CHANGED)

        # 2. Extra file in gate spool -> TARGET_CHANGED
        gate_dir = self.h.state_root / "inbox-spool" / run_id / "gates" / posted.item_id
        os.chmod(gate_dir, 0o700)
        extra_file = gate_dir / "smuggled.txt"
        extra_file.write_bytes(b"evil")
        os.chmod(gate_dir, 0o500)
        with self.assertRaises(InboxResolveError) as ctx_extra:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_extra.exception.code, ERR_TARGET_CHANGED)

        # 3. 1-byte mutation of base_diff.patch -> TARGET_CHANGED
        os.chmod(gate_dir, 0o700)
        extra_file.unlink()
        diff_path = gate_dir / "base_diff.patch"
        orig_diff = diff_path.read_bytes()
        os.chmod(diff_path, 0o600)
        diff_path.write_bytes(orig_diff[:-1] + b"Z")
        os.chmod(diff_path, 0o400)
        os.chmod(gate_dir, 0o500)
        with self.assertRaises(InboxResolveError) as ctx_byte:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_byte.exception.code, ERR_TARGET_CHANGED)

        # 4. Mode swap to 0o644 -> TARGET_CHANGED
        os.chmod(gate_dir, 0o700)
        os.chmod(diff_path, 0o600)
        diff_path.write_bytes(orig_diff)
        os.chmod(diff_path, 0o644)
        os.chmod(gate_dir, 0o500)
        with self.assertRaises(InboxResolveError) as ctx_mode:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_mode.exception.code, ERR_TARGET_CHANGED)

        # 5. ctime TOCTOU between precheck and BEGIN IMMEDIATE -> TARGET_CHANGED
        os.chmod(gate_dir, 0o700)
        os.chmod(diff_path, 0o400)
        os.chmod(gate_dir, 0o500)
        orig_precheck = self.h.inbox._hash_spool_outside_mutex

        def _toctou_precheck(run_id_arg: str | None, item_id_arg: str):
            pre = orig_precheck(run_id_arg, item_id_arg)
            os.chmod(gate_dir, 0o700)
            os.chmod(diff_path, 0o600)
            os.chmod(diff_path, 0o400)
            os.chmod(gate_dir, 0o500)
            return pre

        self.h.inbox._hash_spool_outside_mutex = _toctou_precheck  # type: ignore[method-assign]
        with self.assertRaises(InboxResolveError) as ctx_toctou:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_toctou.exception.code, ERR_TARGET_CHANGED)
        self.h.inbox._hash_spool_outside_mutex = orig_precheck  # type: ignore[method-assign]

        # 6. P1-2: FD-leak regression tests on open_gate_spool_fds & compute_spool_artifact_digest errors
        fd_before = _open_fd_count()
        with mock.patch(
            "oc_workflow.inbox.compute_spool_artifact_digest",
            side_effect=OSError("injected_stat_error"),
        ):
            with self.assertRaises(OSError):
                self.h.inbox._hash_spool_outside_mutex(run_id, posted.item_id)
        self.assertEqual(_open_fd_count(), fd_before)

        with mock.patch(
            "oc_workflow.inbox.compute_spool_artifact_digest",
            side_effect=WorkspaceProbeError("SPOOL_TAMPER", "injected"),
        ):
            pre = self.h.inbox._hash_spool_outside_mutex(run_id, posted.item_id)
        self.assertIsNotNone(pre)
        self.assertEqual(pre.error_code, "SPOOL_TAMPER")
        self.assertEqual(_open_fd_count(), fd_before)

        with mock.patch(
            "oc_workflow.inbox.open_gate_spool_fds",
            side_effect=WorkspaceProbeError("SPOOL_OPEN_FAIL", "injected"),
        ):
            pre2 = self.h.inbox._hash_spool_outside_mutex(run_id, posted.item_id)
        self.assertIsNotNone(pre2)
        self.assertEqual(pre2.error_code, "SPOOL_OPEN_FAIL")
        self.assertEqual(_open_fd_count(), fd_before)

    def test_pin_anomaly_non_approving_records_observed_pins_and_skips_spool(self) -> None:
        run_id, _, spool, posted = self.h.start_run_at_human_gate()
        corrupt_pin = "corrupt-non-hex-pin"
        bad_hex = "not-hex"
        # Corrupt review_pin_v2_sha256 to a non-64-hex string (P2-3) AND remove spool files!
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET review_pin_v2_sha256 = ? WHERE item_id = ?",
                (corrupt_pin, posted.item_id),
            )
        gate_dir = self.h.state_root / "inbox-spool" / run_id / "gates" / posted.item_id
        os.chmod(gate_dir, 0o700)
        for child in gate_dir.iterdir():
            os.chmod(child, 0o600)
            child.unlink()
        gate_dir.rmdir()

        item_view = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
        )
        self.assertTrue(item_view["pin_anomaly"])
        self.assertFalse(item_view["review_ready"])
        self.assertEqual(item_view["pin_state"], "anomaly")
        # Wave 1C (ruling 6.3): anomaly leaf omits all pins and pin inputs
        self.assertNotIn("expected_repo_id", item_view)
        self.assertNotIn("review_pin_v2_sha256", item_view)

        # Normal-tagged frame on an anomaly row fails at tag match with TARGET_CHANGED
        approve_pins = CodeReviewPinAssertion(
            displayed_item_revision=1,
            displayed_content_digest=str(item_view["content_digest"]),
            expected_lane_seq=int(posted.item_revision),
            expected_repo_id=_REPO_ID,
            expected_base_commit_sha=BASE_SHA,
            expected_commit_sha=COMMIT_SHA,
            expected_tree_oid=TREE_OID,
            expected_artifact_digest=spool.artifact_digest,
            review_pin_v2_sha256=corrupt_pin,
        )
        approve_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="approve",
            pins=approve_pins,
        )
        with self.assertRaises(InboxResolveError) as ctx_app:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, approve_cmd)
        self.assertEqual(ctx_app.exception.code, ERR_TARGET_CHANGED)

        # Anomaly-tagged non-reject actions are refused INVALID_ACTION_FOR_REVISION (ruling 6.4)
        anom_pins = AnomalyPinAssertion(
            displayed_item_revision=1,
            displayed_content_digest=str(item_view["content_digest"]),
        )
        for bad_act in ("approve", "mark_reviewed", "request_changes"):
            with self.assertRaises(InboxResolveError) as ctx_bad_act:
                self.h.inbox.resolve_item(
                    self.h.operator_dash,
                    self.h.session,
                    InboxResolveCommand(
                        item_id=posted.item_id,
                        owner_scope=f"run:{run_id}",
                        action_id=bad_act,
                        pins=anom_pins,
                    ),
                )
            self.assertEqual(ctx_bad_act.exception.code, ERR_INVALID_ACTION_FOR_REVISION)

        # Anomaly-tagged reject succeeds, recording live row observed_* pins & settling 'cancelled'
        rec_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=anom_pins,
            note="Recovering pin_anomaly gate",
        )
        res = self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rec_cmd)
        self.assertIsNone(res.snapshot_pin)
        self.assertTrue(res.receipt.pin_anomaly_recovery)
        self.assertIsNone(res.receipt.verified_review_pin_v2_sha256)
        self.assertIsNone(res.receipt.verified_pins)
        self.assertIsNotNone(res.receipt.observed_pins)
        self.assertEqual(res.receipt.observed_pins["observed_repo_id"], _REPO_ID)
        self.assertEqual(res.receipt.observed_pins["observed_commit_sha"], COMMIT_SHA)
        self.assertEqual(res.receipt.observed_pins["observed_artifact_digest"], spool.artifact_digest)
        self.assertEqual(
            res.receipt.observed_pins["observed_review_pin_v2_sha256"], corrupt_pin
        )
        self.assertEqual(res.transition.run_status, "cancelled")

    def test_v12_note_bounds_surrogate_bidi_nul_and_channel_role_denial(self) -> None:
        run_id, _, _, posted = self.h.start_run_at_human_gate()
        pins = self.h.build_pins(run_id, posted.item_id)
        rej_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
        )

        # P1-1: host_internal, agent_bridge, orchestrator_mcp, and Role.JOB all denied with UNAUTHORIZED
        denied_actors = (
            Principal(role=Role.OPERATOR, identifier=_OPERATOR_ID, channel="host_internal"),
            Principal(role=Role.OPERATOR, identifier=_OPERATOR_ID, channel="orchestrator_mcp"),
            Principal(role=Role.OPERATOR, identifier=_OPERATOR_ID, channel="agent_bridge"),  # type: ignore[arg-type]
            Principal(role=Role.ORCHESTRATOR, identifier="orch-1", channel="orchestrator_mcp"),
            Principal(role=Role.JOB, identifier="job-1", channel="dashboard_http"),
        )
        for bad_actor in denied_actors:
            with self.assertRaises(InboxResolveError) as ctx_auth:
                self.h.inbox.resolve_item(bad_actor, self.h.session, rej_cmd)
            self.assertEqual(ctx_auth.exception.code, ERR_UNAUTHORIZED)

        # P2-4: 2049-byte note, BiDi, NUL, and lone surrogate all fail closed with ERR_INVALID_NOTE
        for bad_note in (
            "a" * (MAX_RESOLUTION_NOTE_BYTES + 1),
            "hello\u202eworld",
            "hello\x00world",
            "lone\ud800surrogate",
        ):
            bad_note_cmd = InboxResolveCommand(
                item_id=posted.item_id,
                owner_scope=f"run:{run_id}",
                action_id="request_changes",
                pins=pins,
                note=bad_note,
            )
            with self.assertRaises(InboxResolveError) as ctx_note:
                self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, bad_note_cmd)
            self.assertEqual(ctx_note.exception.code, ERR_INVALID_NOTE)

        exact_note_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="request_changes",
            pins=pins,
            note="b" * MAX_RESOLUTION_NOTE_BYTES,
        )
        res = self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, exact_note_cmd)
        self.assertEqual(res.action_id, "request_changes")
        self.assertEqual(res.transition.next_state_name, "implement_and_review")

    def test_v14_store_degraded_halt_blocks_all_writes_and_ledger(self) -> None:
        run_id, _, spool, posted = self.h.start_run_at_human_gate()
        pins = self.h.build_pins(run_id, posted.item_id)
        rej_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
        )
        with self.h.store.read_conn() as conn:
            audit_before = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM audit_log").fetchone()["cnt"]
            )

        self.h.degraded_port.hub_is_degraded = True
        with self.assertRaises(WorkflowDegradedError) as ctx_art:
            self.h.inbox.read_artifact_page(
                self.h.operator_dash,
                self.h.session,
                owner_scope=f"run:{run_id}",
                item_id=posted.item_id,
                blob_sha256=spool.diff_digest,
                cursor=0,
            )
        self.assertEqual(ctx_art.exception.code, ERR_STORE_DEGRADED_HALT)

        with self.assertRaises(WorkflowDegradedError) as ctx_res:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_res.exception.code, ERR_STORE_DEGRADED_HALT)

        self.h.degraded_port.hub_is_degraded = False
        orig_read_spool = self.h.inbox._read_verified_spool_for_artifact

        def _degrade_after_spool(item, blob_sha256):
            stamp = orig_read_spool(item, blob_sha256)
            self.h.degraded_port.hub_is_degraded = True
            return stamp

        self.h.inbox._read_verified_spool_for_artifact = _degrade_after_spool  # type: ignore[method-assign]
        with self.assertRaises(WorkflowDegradedError) as ctx_mid:
            self.h.inbox.read_artifact_page(
                self.h.operator_dash,
                self.h.session,
                owner_scope=f"run:{run_id}",
                item_id=posted.item_id,
                blob_sha256=spool.diff_digest,
                cursor=0,
            )
        self.assertEqual(ctx_mid.exception.code, ERR_STORE_DEGRADED_HALT)
        self.assertEqual(
            self.h.inbox.ledger.viewed_pages(
                session_id=self.h.session.session_id,
                session_generation=self.h.session.session_generation,
                item_id=posted.item_id,
                item_revision=1,
                artifact_digest=spool.artifact_digest,
            ),
            frozenset(),
        )
        with self.h.store.read_conn() as conn:
            audit_after = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM audit_log").fetchone()["cnt"]
            )
        self.assertEqual(audit_before, audit_after)

    def test_stage1_stage2_redaction_evidence_keys_and_cross_page_boundary(self) -> None:
        # Build a 2-page diff where a synthetic token straddles byte 16383..16384
        boundary_secret = "ghp_0123456789abcdef0123456789abcdef"
        pad_len = EVIDENCE_PAGE_BYTES - 10
        diff = (
            b"a" * pad_len
            + boundary_secret.encode(_UTF8)
            + "\n\x9b31mred\x1b]0;evil\x07\u202e\u200b".encode(_UTF8)
            + b"https://alice:s3cr3tpass@example.test/repo\n"
            + b"-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEKEYDATA\n-----END RSA PRIVATE KEY-----\n"
            + b"z" * 400
        )
        run_id, _, spool, posted = self.h.start_run_at_human_gate(diff_bytes=diff)
        self.assertEqual(posted.total_pages, 2)

        # Inject Stage-1 control/C1/BiDi/ZW + Stage-2 synthetic credentials into DB fields
        # and recompute content_digest + review_pin_v2_sha256 so pin_verified stays True.
        raw_title = "PR \x9b31m\u202e\u200bBearer tok_abcdef123456 sk-test1234567890"
        raw_summary = (
            "Check \x1b[32mgreen\x1b[0m \x1b]0;title\x07 "
            "ghu_abcdef12345678 ghs_12345678abcdef "
            "AKIA1234567890AB ASIA1234567890CD AIzaSyFakeKey12345678 "
            "api_key=fixture_secret_999"
        )
        with self.h.store.write_tx() as conn:
            row = conn.execute(
                """
                SELECT i.*, r.workflow_plan_digest, s.spec_digest
                  FROM human_inbox_items i
                  JOIN workflow_runs r ON r.run_id = i.workflow_run_id
                  JOIN workflow_spec_snapshots s
                    ON s.workflow_plan_digest = r.workflow_plan_digest
                 WHERE i.item_id = ?
                """,
                (posted.item_id,),
            ).fetchone()
            ev = json.loads(str(row["evidence_json"]))
            ev["authorization"] = "Basic dXNlcjpwYXNz"
            ev["token_ghp_0123456789abcdef"] = "val1"
            ev["authorization: Bearer key_secret_12345"] = "val2"
            ev["secret=key_embedded_val"] = "val3"
            ev["nested"] = {
                "client_secret": "nested_super_secret",
                "note": "ok \u202e token=inline_secret_value",
                "safe_count": 3,
            }
            ev_json = json.dumps(ev, sort_keys=True, separators=(",", ":"))
            new_content_digest = compute_content_digest(
                raw_title, raw_summary, ev_json, str(row["actions_json"])
            )
            action_ids = [a["action_id"] for a in json.loads(str(row["actions_json"]))]
            new_pin_v2 = compute_review_pin_v2_sha256(
                {
                    "actions": action_ids,
                    "content_digest": new_content_digest,
                    "diff_digest": row["diff_digest"],
                    "expected_artifact_digest": row["expected_artifact_digest"],
                    "expected_base_commit_sha": row["expected_base_commit_sha"],
                    "expected_commit_sha": row["expected_commit_sha"],
                    "expected_lane_seq": row["expected_lane_seq"],
                    "expected_repo_id": row["expected_repo_id"],
                    "expected_tree_oid": row["expected_tree_oid"],
                    "item_id": row["item_id"],
                    "item_revision": row["item_revision"],
                    "lane_key": row["lane_key"],
                    "run_id": row["workflow_run_id"],
                    "spec_digest": row["spec_digest"],
                    "step_id": row["step_id"],
                    "target_addr": row["target_addr"],
                    "target_incarnation_id": row["target_incarnation_id"],
                    "total_pages": ev["total_pages"],
                    "workflow_plan_digest": row["workflow_plan_digest"],
                }
            )
            conn.execute(
                """
                UPDATE human_inbox_items
                   SET title = ?, summary_md = ?, evidence_json = ?,
                       content_digest = ?, review_pin_v2_sha256 = ?
                 WHERE item_id = ?
                """,
                (raw_title, raw_summary, ev_json, new_content_digest, new_pin_v2, posted.item_id),
            )

        projected = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
        )
        # Open pre-upgrade rows with forbidden control/BiDi/invisible chars classify as anomaly
        # (reject-only, approve stripped) while preserving stored SQLite content_digest and scrubbing display fields.
        self.assertFalse(projected["pin_verified"])
        self.assertEqual(projected["pin_state"], "anomaly")
        self.assertEqual(projected["anomaly_reason"], "malformed_pin_input")
        self.assertFalse(projected["review_ready"])
        self.assertEqual([a["action_id"] for a in projected["actions"]], ["reject"])
        with self.h.store.read_conn() as conn:
            stored_row = conn.execute(
                "SELECT content_digest FROM human_inbox_items WHERE item_id = ?",
                (posted.item_id,),
            ).fetchone()
        self.assertEqual(stored_row["content_digest"], new_content_digest)
        for forbidden in (
            "\x9b",
            "\x1b",
            "\u202e",
            "\u200b",
            "tok_abcdef123456",
            "sk-test1234567890",
            "ghu_abcdef12345678",
            "ghs_12345678abcdef",
            "AKIA1234567890AB",
            "ASIA1234567890CD",
            "AIzaSyFakeKey12345678",
            "fixture_secret_999",
        ):
            self.assertNotIn(forbidden, projected["title"])
            self.assertNotIn(forbidden, projected["summary_md"])
        self.assertIn(REDACTED_MARKER, projected["title"])
        self.assertIn(REDACTED_MARKER, projected["summary_md"])

        # Evidence sanitization and Stage-2 redaction on a valid (clean Unicode) open row:
        clean_title = "PR Bearer tok_abcdef123456 sk-test1234567890"
        clean_summary = (
            "Check green ghu_abcdef12345678 ghs_12345678abcdef "
            "AKIA1234567890AB ASIA1234567890CD AIzaSyFakeKey12345678 "
            "api_key=fixture_secret_999"
        )
        ev["nested"]["note"] = "ok token=inline_secret_value"
        clean_ev_json = json.dumps(ev, sort_keys=True, separators=(",", ":"))
        clean_content_digest = compute_content_digest(
            clean_title, clean_summary, clean_ev_json, str(row["actions_json"])
        )
        clean_pin_v2 = compute_review_pin_v2_sha256(
            {
                "actions": action_ids,
                "content_digest": clean_content_digest,
                "diff_digest": row["diff_digest"],
                "expected_artifact_digest": row["expected_artifact_digest"],
                "expected_base_commit_sha": row["expected_base_commit_sha"],
                "expected_commit_sha": row["expected_commit_sha"],
                "expected_lane_seq": row["expected_lane_seq"],
                "expected_repo_id": row["expected_repo_id"],
                "expected_tree_oid": row["expected_tree_oid"],
                "item_id": row["item_id"],
                "item_revision": row["item_revision"],
                "lane_key": row["lane_key"],
                "run_id": row["workflow_run_id"],
                "spec_digest": row["spec_digest"],
                "step_id": row["step_id"],
                "target_addr": row["target_addr"],
                "target_incarnation_id": row["target_incarnation_id"],
                "total_pages": ev["total_pages"],
                "workflow_plan_digest": row["workflow_plan_digest"],
            }
        )
        with self.h.store.write_tx() as conn:
            conn.execute(
                """
                UPDATE human_inbox_items
                   SET title = ?, summary_md = ?, evidence_json = ?,
                       content_digest = ?, review_pin_v2_sha256 = ?
                 WHERE item_id = ?
                """,
                (clean_title, clean_summary, clean_ev_json, clean_content_digest, clean_pin_v2, posted.item_id),
            )
        projected = self.h.inbox.get_item(
            self.h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
        )
        self.assertTrue(projected["pin_verified"])
        self.assertEqual(projected["content_digest"], clean_content_digest)
        self.assertEqual(projected["evidence"]["authorization"], REDACTED_MARKER)
        self.assertEqual(projected["evidence"]["nested"]["client_secret"], REDACTED_MARKER)
        self.assertNotIn("inline_secret_value", projected["evidence"]["nested"]["note"])
        self.assertEqual(projected["evidence"]["nested"]["safe_count"], 3)
        ev_serialized = json.dumps(projected["evidence"])
        # Direct Stage-1 + Stage-2 check on evidence sanitization with BiDi/invisible chars.
        scrubbed_ev = inbox_mod._sanitize_evidence_value(
            {"note": "ok \u202e\U000e0100 token=inline_secret_value"}
        )
        self.assertNotIn("\u202e", scrubbed_ev["note"])
        self.assertNotIn("\U000e0100", scrubbed_ev["note"])
        self.assertNotIn("inline_secret_value", scrubbed_ev["note"])
        for leaked_key_secret in (
            "ghp_0123456789abcdef",
            "key_secret_12345",
            "key_embedded_val",
            "val1",
            "val2",
            "val3",
        ):
            self.assertNotIn(leaked_key_secret, ev_serialized)

        # Read both artifact pages: boundary-straddling secret must be redacted on BOTH pages
        p0 = self.h.inbox.read_artifact_page(
            self.h.operator_dash,
            self.h.session,
            owner_scope=f"run:{run_id}",
            item_id=posted.item_id,
            blob_sha256=spool.diff_digest,
            cursor=0,
            item_revision=1,
        )
        p1 = self.h.inbox.read_artifact_page(
            self.h.operator_dash,
            self.h.session,
            owner_scope=f"run:{run_id}",
            item_id=posted.item_id,
            blob_sha256=spool.diff_digest,
            cursor=1,
            item_revision=1,
        )
        self.assertEqual(p0.page_bytes + p1.page_bytes, diff)
        self.assertEqual(p0.artifact_digest, spool.artifact_digest)
        self.assertEqual(p1.artifact_digest, spool.artifact_digest)
        for leak in (
            "ghp_012345",
            "6789abcdef0123456789abcdef",
            "s3cr3tpass",
            "MIIFAKEKEYDATA",
            "\x9b",
            "\x1b",
            "\u202e",
            "\u200b",
        ):
            self.assertNotIn(leak, p0.page_text)
            self.assertNotIn(leak, p1.page_text)
        self.assertIn(REDACTED_MARKER, p0.page_text)
        self.assertIn(REDACTED_MARKER, p1.page_text)

        # Raw artifact_digest & EvidenceCoverageLedger binding still allow approve!
        pins = self.h.build_pins(run_id, posted.item_id)
        approve_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="approve",
            pins=pins,
        )
        res = self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, approve_cmd)
        self.assertEqual(res.action_id, "approve")

    def test_live_lane_state_target_and_pin_drift_rejected(self) -> None:
        run_id, _, _, posted = self.h.start_run_at_human_gate()
        pins = self.h.build_pins(run_id, posted.item_id)
        rej_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
        )
        with self.h.store.read_conn() as conn:
            orig_lane = dict(
                conn.execute(
                    """
                    SELECT target_addr, target_incarnation_id, pinned_commit_sha
                      FROM workflow_lane_state
                     WHERE run_id = ? AND lane_key = 'main'
                    """,
                    (run_id,),
                ).fetchone()
            )

        mutations = (
            ("target_addr", "sbx://drifted-target"),
            ("target_incarnation_id", "f" * 64),
            ("pinned_commit_sha", "9" * 40),
        )
        for col, mutated_val in mutations:
            with self.h.store.write_tx() as conn:
                conn.execute(
                    f"UPDATE workflow_lane_state SET {col} = ? WHERE run_id = ? AND lane_key = 'main'",
                    (mutated_val, run_id),
                )
            with self.assertRaises(InboxResolveError) as ctx_drift:
                self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
            self.assertEqual(ctx_drift.exception.code, ERR_TARGET_CHANGED)
            with self.h.store.write_tx() as conn:
                conn.execute(
                    f"UPDATE workflow_lane_state SET {col} = ? WHERE run_id = ? AND lane_key = 'main'",
                    (orig_lane[col], run_id),
                )

        with self.h.store.read_conn() as conn:
            receipts = conn.execute(_SQL_COUNT_RECEIPTS).fetchone()
        self.assertEqual(int(receipts["cnt"]), 0)

    def test_retired_and_superseded_session_generations_permanently_fenced(self) -> None:
        run_id, _, spool, posted = self.h.start_run_at_human_gate()
        pins = self.h.build_pins(run_id, posted.item_id)
        rej_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
        )

        # Retire generation 1 permanently
        self.h.inbox.retire_session(self.h.session.session_id, 1)
        with self.assertRaises(InboxResolveError) as ctx_art:
            self.h.inbox.read_artifact_page(
                self.h.operator_dash,
                self.h.session,
                owner_scope=f"run:{run_id}",
                item_id=posted.item_id,
                blob_sha256=spool.diff_digest,
                cursor=0,
            )
        self.assertEqual(ctx_art.exception.code, ERR_SESSION_FENCED)
        with self.assertRaises(InboxResolveError) as ctx_res:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_res.exception.code, ERR_SESSION_FENCED)
        self.assertEqual(
            self.h.inbox.ledger.viewed_pages(
                session_id=self.h.session.session_id,
                session_generation=1,
                item_id=posted.item_id,
                item_revision=1,
                artifact_digest=spool.artifact_digest,
            ),
            frozenset(),
        )

        # Generation 3 activates -> older generation 2 is superseded and fenced
        gen3 = InboxSession(
            session_id=self.h.session.session_id,
            principal_id=_OPERATOR_ID,
            daemon_incarnation=INCARNATION_A,
            session_generation=3,
            session_audit_id="audit-gen3",
        )
        gen2 = InboxSession(
            session_id=self.h.session.session_id,
            principal_id=_OPERATOR_ID,
            daemon_incarnation=INCARNATION_A,
            session_generation=2,
            session_audit_id="audit-gen2",
        )
        self.h.inbox.read_artifact_page(
            self.h.operator_dash,
            gen3,
            owner_scope=f"run:{run_id}",
            item_id=posted.item_id,
            blob_sha256=spool.diff_digest,
            cursor=0,
        )
        with self.assertRaises(InboxResolveError) as ctx_sup:
            self.h.inbox.resolve_item(self.h.operator_dash, gen2, rej_cmd)
        self.assertEqual(ctx_sup.exception.code, ERR_SESSION_FENCED)

        # Full session retirement (session_generation=None) fences even future generations
        self.h.inbox.retire_session(self.h.session.session_id, None)
        gen99 = InboxSession(
            session_id=self.h.session.session_id,
            principal_id=_OPERATOR_ID,
            daemon_incarnation=INCARNATION_A,
            session_generation=99,
            session_audit_id="audit-gen99",
        )
        with self.assertRaises(InboxResolveError) as ctx_full:
            self.h.inbox.resolve_item(self.h.operator_dash, gen99, rej_cmd)
        self.assertEqual(ctx_full.exception.code, ERR_SESSION_FENCED)

        with self.h.store.read_conn() as conn:
            receipts = conn.execute(_SQL_COUNT_RECEIPTS).fetchone()
            awk = conn.execute(
                "SELECT consumed_at_us FROM workflow_awakeables WHERE token_hash = ?",
                (posted.awakeable_ref,),
            ).fetchone()
        self.assertEqual(int(receipts["cnt"]), 0)
        self.assertIsNone(awk["consumed_at_us"])

    def test_canonical_spool_relpath_enforced_in_post_gate_and_resolve(self) -> None:
        run_id, step_id, spool, posted = self.h.start_run_at_human_gate()
        # 1. post_gate rejects non-canonical spool_relpath
        bad_relpath_spool = SpoolPinRecord(
            spool_relpath="gates/evil_other_item",
            repo_id=spool.repo_id,
            base_commit_sha=spool.base_commit_sha,
            commit_sha=spool.commit_sha,
            tree_oid=spool.tree_oid,
            diff_digest=spool.diff_digest,
            diff_size_bytes=spool.diff_size_bytes,
            total_pages=spool.total_pages,
            artifact_digest=spool.artifact_digest,
            verify_evidence_digest=spool.verify_evidence_digest,
            diff_too_large_for_dashboard=False,
        )
        bad_req = GatePostRequest(
            run_id=run_id,
            lane_key="main",
            step_id=step_id,
            expected_lane_seq=3,
            item_id="gate_" + "c" * 24,
            title="Bad relpath",
            summary_md="Bad relpath",
            evidence={},
            actions=("reject",),
            spool=bad_relpath_spool,
            gate_ttl_us=1000,
        )
        with self.assertRaises(GatePostError) as ctx_post:
            self.h.inbox.post_gate(bad_req)
        self.assertEqual(ctx_post.exception.code, "SPOOL_RELPATH_MISMATCH")

        # 2. resolve_item rejects tampered item/lane spool_relpath even when canonical spool verifies
        pins = self.h.build_pins(run_id, posted.item_id)
        rej_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
        )
        canonical_rel = f"gates/{posted.item_id}"
        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET spool_relpath = ? WHERE item_id = ?",
                ("gates/tampered", posted.item_id),
            )
            conn.execute(
                "UPDATE workflow_lane_state SET spool_relpath = ? WHERE run_id = ? AND lane_key = 'main'",
                ("gates/tampered", run_id),
            )
        with self.assertRaises(InboxResolveError) as ctx_rel:
            self.h.inbox.resolve_item(self.h.operator_dash, self.h.session, rej_cmd)
        self.assertEqual(ctx_rel.exception.code, ERR_TARGET_CHANGED)

        with self.h.store.write_tx() as conn:
            conn.execute(
                "UPDATE human_inbox_items SET spool_relpath = ? WHERE item_id = ?",
                (canonical_rel, posted.item_id),
            )
            conn.execute(
                "UPDATE workflow_lane_state SET spool_relpath = ? WHERE run_id = ? AND lane_key = 'main'",
                (canonical_rel, run_id),
            )
            receipts = conn.execute(_SQL_COUNT_RECEIPTS).fetchone()
        self.assertEqual(int(receipts["cnt"]), 0)

    def test_list_items_keyset_pagination_and_snapshot_seq_fence(self) -> None:
        shared_scope = "team:ops"
        run_ids: list[str] = []
        for idx, prio in enumerate((90, 90, 70, 50, 50)):
            run_id, _, _, posted = self.h.start_run_at_human_gate(
                instance_name=f"crew-page-{idx}",
            )
            run_ids.append(run_id)
            with self.h.store.write_tx() as conn:
                conn.execute(
                    "UPDATE human_inbox_items SET owner_scope = ?, priority_rank = ? "
                    "WHERE item_id = ?",
                    (shared_scope, prio, posted.item_id),
                )

        # Walk pages of size 2 using keyset cursor + expected_inbox_seq
        p1 = self.h.inbox.list_items(self.h.operator_dash, owner_scope=shared_scope, limit=2)
        self.assertTrue(p1.has_more)
        self.assertIsNotNone(p1.next_cursor)
        self.assertEqual(len(p1.items), 2)

        p2 = self.h.inbox.list_items(
            self.h.operator_dash,
            owner_scope=shared_scope,
            limit=2,
            cursor=p1.next_cursor,
            expected_inbox_seq=p1.snapshot_seq,
        )
        self.assertTrue(p2.has_more)
        self.assertIsNotNone(p2.next_cursor)
        self.assertEqual(len(p2.items), 2)

        p3 = self.h.inbox.list_items(
            self.h.operator_dash,
            owner_scope=shared_scope,
            limit=2,
            cursor=p2.next_cursor,
            expected_inbox_seq=p1.snapshot_seq,
        )
        self.assertFalse(p3.has_more)
        self.assertIsNone(p3.next_cursor)
        self.assertEqual(len(p3.items), 1)

        all_ids = [item["item_id"] for page in (p1, p2, p3) for item in page.items]
        self.assertEqual(len(all_ids), 5)
        self.assertEqual(len(set(all_ids)), 5)
        full = self.h.inbox.list_items(self.h.operator_dash, owner_scope=shared_scope, limit=50)
        self.assertEqual(all_ids, [item["item_id"] for item in full.items])

        # Mutating human_inbox_seq rejects continuation with CURSOR_SNAPSHOT_CHANGED
        with self.h.store.write_tx() as conn:
            conn.execute("UPDATE human_inbox_seq SET last_seq = last_seq + 1 WHERE id = 1")
        with self.assertRaises(InboxResolveError) as ctx_seq:
            self.h.inbox.list_items(
                self.h.operator_dash,
                owner_scope=shared_scope,
                limit=2,
                cursor=p1.next_cursor,
                expected_inbox_seq=p1.snapshot_seq,
            )
        self.assertEqual(ctx_seq.exception.code, ERR_CURSOR_SNAPSHOT_CHANGED)

        with self.assertRaises(WorkflowSchemaError):
            self.h.inbox.list_items(
                self.h.operator_dash,
                owner_scope=shared_scope,
                limit=2,
                cursor="bad_cursor",  # type: ignore[arg-type]
            )

    def test_rejected_audit_limiter_bounds_and_defensive_guards(self) -> None:
        # 1. Per-session cap (64) and global key cap (1024)
        limiter = _RejectedAuditLimiter()
        allowed_for_sess = sum(
            1 for i in range(80) if limiter.allow(("sess-cap", f"item_{i}", "ERR"), 1_000_000)
        )
        self.assertEqual(allowed_for_sess, 64)

        limiter2 = _RejectedAuditLimiter()
        allowed_global = sum(
            1 for i in range(1100) if limiter2.allow((f"sess_{i}", f"item_{i}", "ERR"), 1_000_000)
        )
        self.assertEqual(allowed_global, 1024)

        # 2. Non-InboxSession passed to resolve_item fails closed without AttributeError
        run_id, _, _, posted = self.h.start_run_at_human_gate()
        pins = self.h.build_pins(run_id, posted.item_id)
        rej_cmd = InboxResolveCommand(
            item_id=posted.item_id,
            owner_scope=f"run:{run_id}",
            action_id="reject",
            pins=pins,
        )
        with self.assertRaises(InboxResolveError) as ctx_bad_sess:
            self.h.inbox.resolve_item(
                self.h.operator_dash,
                "not-a-session",  # type: ignore[arg-type]
                rej_cmd,
            )
        self.assertEqual(ctx_bad_sess.exception.code, ERR_SESSION_FENCED)


class TestInboxServiceEdges(unittest.TestCase):
    """Session bookkeeping and gate-posting refusals that the flow tests above do not reach."""

    setUp = TestHumanInboxService.setUp
    tearDown = TestHumanInboxService.tearDown

    def post_error(self, code: str, call: object, *args: object, **kwargs: object) -> None:
        with self.assertRaises(GatePostError) as raised:
            call(*args, **kwargs)  # type: ignore[operator]
        self.assertEqual(raised.exception.code, code)

    def test_sessions_follow_the_daemon_incarnation_and_validator(self) -> None:
        service = self.h.inbox
        self.assertEqual(service.daemon_incarnation, INCARNATION_A)
        service.evict_session_coverage(self.h.session.session_id)
        actor = self.h.operator_dash
        self.assertFalse(service._check_session_active(actor, replace_session(self.h.session, active=False)))
        self.assertFalse(service._check_session_active(actor, replace_session(self.h.session, principal_id="op-x")))
        self.h.session_validator_fn = mock.Mock(side_effect=RuntimeError("validator down"))
        self.assertFalse(service._check_session_active(actor, self.h.session))
        service.set_daemon_incarnation("e" * 64)
        self.assertEqual(service.daemon_incarnation, "e" * 64)

    def test_gate_posting_needs_a_transaction_running_run_and_lane_position(self) -> None:
        run_id, step_id, spool, posted = self.h.start_run_at_human_gate()
        request = GatePostRequest(run_id=run_id, lane_key="main", step_id=step_id, expected_lane_seq=99,
                                  item_id=posted.item_id, title="T", summary_md="S", evidence={},
                                  actions=("approve", "reject"), spool=spool, gate_ttl_us=1)
        post = self.h.inbox.post_gate_in_tx
        now = self.h.clock.wall_us()
        self.post_error("TRANSACTION_REQUIRED", post, self.h.store.conn, request, now_us=now)
        with self.h.store.write_tx() as conn:
            self.post_error("LANE_POSITION_MISMATCH", post, conn, request, now_us=now,
                            boottime_us=self.h.clock.boottime_us(), boot_id=self.h.clock.boot_id())
            self.post_error("RUN_NOT_RUNNING_OR_LEASE_EXPIRED", post, conn,
                            replace_request(request, run_id="wfrun_absent"), now_us=now)
        lane_seq = int(self.h.store.conn.execute(
            "SELECT lane_seq FROM workflow_lane_state WHERE run_id = ?", (run_id,)).fetchone()["lane_seq"])
        replay = replace_request(request, expected_lane_seq=lane_seq, dedupe_key=None)
        with self.h.store.write_tx() as conn:
            self.assertEqual(post(conn, replay, now_us=now).item_id, posted.item_id)
            conn.execute("UPDATE workflow_lane_state SET status = 'active', awaiting_awakeable_ref = NULL "
                         "WHERE run_id = ?", (run_id,))
            self.post_error("REPLAY_STATE_OR_DIGEST_DRIFT", post, conn, replay, now_us=now)
            conn.execute("ROLLBACK")
            conn.execute("BEGIN IMMEDIATE")

    def test_fresh_gates_check_lineage_lane_schema_and_open_cap(self) -> None:
        service = self.h.inbox
        lineage = HumanInboxService._validate_replacement_lineage_in_tx
        req = GatePostRequest(run_id="r", lane_key="main", step_id="main.s3", expected_lane_seq=1,
                              item_id="gate_" + "1" * 24, title="T", summary_md="S", evidence={},
                              actions=("approve",), spool=None, gate_ttl_us=1, replacement_seq=1)
        conn = mock.Mock()
        conn.execute.return_value = mock.Mock(fetchone=lambda: None)
        self.post_error("INVALID_REPLACEMENT_LINEAGE", lineage, conn, req=req, schema_mode="wave1c")
        prior = {"workflow_run_id": "r", "lane_key": "main", "step_id": "main.s3",
                 "source_kind": "host_workflow_engine", "status": "superseded", "replacement_seq": 5}
        conn.execute.return_value = mock.Mock(fetchone=lambda: prior)
        self.post_error("INVALID_REPLACEMENT_LINEAGE", lineage, conn,
                        req=replace_request(req, supersedes_item_id="gate_" + "0" * 24), schema_mode="wave1c")
        self.post_error("INVALID_REPLACEMENT_LINEAGE", lineage, conn, req=replace_request(req, supersedes_item_id=None),
                        schema_mode="wave1b")
        fresh = service._check_fresh_gate_preconditions_in_tx
        run = {"lease_caps_json": '{"max_open_inbox_items": 0}'}
        active = {"status": "active", "awaiting_awakeable_ref": None}
        first = replace_request(req, replacement_seq=0)
        self.post_error("LANE_NOT_ACTIVE", fresh, conn, req=first, run=run, lane={**active, "status": "lane_paused"})
        with mock.patch.object(inbox_mod, "detect_inbox_schema_mode", return_value="invalid"):
            self.post_error(inbox_mod.ERR_INTERNAL, fresh, conn, req=first, run=run, lane=active)
        conn.execute.return_value = mock.Mock(fetchone=lambda: {"cnt": 0})
        with mock.patch.object(inbox_mod, "detect_inbox_schema_mode", return_value="wave1c"):
            self.post_error("MAX_OPEN_INBOX_ITEMS_EXCEEDED", fresh, conn, req=first, run=run, lane=active)
        missed = mock.Mock()
        missed.execute.return_value = mock.Mock(rowcount=0)
        update = HumanInboxService._update_lane_and_step_for_gate_in_tx
        self.post_error("LANE_TRANSITION_CONFLICT", update, missed, req=first, token_hash="t", now_us=1)
        stepless = mock.Mock()
        stepless.execute.side_effect = [mock.Mock(rowcount=1), mock.Mock(rowcount=0)]
        self.post_error("STEP_TRANSITION_CONFLICT", update, stepless, req=first, token_hash="t", now_us=1)


    def test_replacement_lineage_needs_a_prior_gate_and_validators_must_say_yes(self) -> None:
        lineage = HumanInboxService._validate_replacement_lineage_in_tx
        req = GatePostRequest(run_id="r", lane_key="main", step_id="main.s3", expected_lane_seq=1,
                              item_id="gate_" + "1" * 24, title="T", summary_md="S", evidence={},
                              actions=("approve",), spool=None, gate_ttl_us=1, replacement_seq=1,
                              supersedes_item_id="gate_" + "0" * 24)
        conn = mock.Mock()
        conn.execute.return_value = mock.Mock(fetchone=lambda: None)
        self.post_error("INVALID_REPLACEMENT_LINEAGE", lineage, conn, req=req, schema_mode="wave1b")
        self.h.session_validator_fn = lambda _actor, _session: False
        self.assertFalse(self.h.inbox._check_session_active(self.h.operator_dash, self.h.session))

    def resolve_error(self, code: str, call: object, *args: object, **kwargs: object) -> None:
        with self.assertRaises(InboxResolveError) as raised:
            call(*args, **kwargs)  # type: ignore[operator]
        self.assertEqual(raised.exception.code, code)

    def test_list_and_get_need_an_owner_scope_and_a_valid_schema(self) -> None:
        run_id, _, _, posted = self.h.start_run_at_human_gate()
        actor, scope = self.h.operator_dash, f"run:{run_id}"
        service = self.h.inbox
        self.resolve_error(ERR_UNAUTHORIZED, service.list_items, actor, owner_scope=" ")
        self.resolve_error(ERR_UNAUTHORIZED, service.get_item, actor, owner_scope=" ", item_id=posted.item_id)
        with mock.patch.object(inbox_mod, "detect_inbox_schema_mode", return_value="invalid"):
            self.resolve_error(inbox_mod.ERR_INTERNAL, service.list_items, actor, owner_scope=scope)
            self.resolve_error(inbox_mod.ERR_INTERNAL, service.get_item, actor, owner_scope=scope,
                               item_id=posted.item_id)
        with mock.patch.object(inbox_mod, "_row_is_authorized_for_actor", return_value=False):
            self.assertEqual(tuple(service.list_items(actor, owner_scope=scope).items), ())

    def test_artifact_reads_refuse_items_that_are_not_open_code_reviews(self) -> None:
        run_id, _, spool, posted = self.h.start_run_at_human_gate()
        service = self.h.inbox
        load = service._load_open_item_for_artifact
        args = {"actor": self.h.operator_dash, "owner_scope": f"run:{run_id}", "item_id": posted.item_id,
                "blob_sha256": spool.diff_digest, "expected_revision": None}
        self.resolve_error(ERR_UNAUTHORIZED, load, **{**args, "owner_scope": "run:other"})
        with mock.patch.object(inbox_mod, "_derive_row_gate_kind", return_value="decision"):
            self.resolve_error(ERR_UNAUTHORIZED, load, **args)
        self.resolve_error(ERR_TARGET_CHANGED, load, **{**args, "blob_sha256": "0" * 64})
        for status, code in (("superseded", ERR_STEP_SUPERSEDED), ("expired", ERR_AWAKEABLE_EXPIRED),
                             ("resolved", ERR_STALE_ITEM_REVISION)):
            row = {"owner_scope": f"run:{run_id}", "status": status, "gate_kind": "code_review"}
            with self.subTest(status=status), \
                    mock.patch.object(inbox_mod, "read_item_step_one", return_value=row), \
                    mock.patch.object(inbox_mod, "_row_is_authorized_for_actor", return_value=True):
                self.resolve_error(code, load, **args)
        item = service._load_open_item_for_artifact(**args)
        spool_read = service._read_verified_spool_for_artifact
        self.resolve_error(ERR_TARGET_CHANGED, spool_read, {**item, "workflow_run_id": None}, spool.diff_digest)
        self.resolve_error(ERR_TARGET_CHANGED, spool_read, item, "0" * 64)
        with mock.patch.object(inbox_mod, "compute_spool_artifact_digest",
                               side_effect=WorkspaceProbeError("SPOOL_BAD_DIR_META")):
            self.resolve_error(ERR_TARGET_CHANGED, spool_read, item, spool.diff_digest)
        record = service._record_artifact_page_under_mutex
        page = {"actor": self.h.operator_dash, "session": self.h.session, "page_index": 0, "total_pages": 1}
        self.resolve_error(ERR_STALE_ITEM_REVISION, record, item={**item, "item_revision": 9}, **page)
        with mock.patch.object(service, "_check_session_active", return_value=False):
            self.resolve_error(ERR_SESSION_FENCED, record, item=item, **page)

    def test_artifact_pages_must_match_the_recorded_page_count_and_bounds(self) -> None:
        service = self.h.inbox
        read = service.read_artifact_page
        args = {"owner_scope": "run:r", "item_id": "gate_" + "3" * 24, "blob_sha256": "a" * 64}
        for diff, recorded, cursor, error_type, code in (
                (b"x", 2, 0, InboxResolveError, ERR_TARGET_CHANGED),
                (b"x" * (MAX_DASHBOARD_ARTIFACT_BYTES + 1), 17, 0, InboxResolveError,
                 inbox_mod.ERR_CONTENT_TOO_LARGE_NO_APPROVE),
                (b"x", 1, 5, WorkflowSchemaError, "INVALID_PAGE_CURSOR")):
            item = {"evidence_json": json.dumps({"total_pages": recorded})}
            stamp = mock.Mock(diff_bytes=diff, artifact_digest="d" * 64)
            with self.subTest(code=code), \
                    mock.patch.object(service, "_load_open_item_for_artifact", return_value=item), \
                    mock.patch.object(service, "_read_verified_spool_for_artifact", return_value=stamp), \
                    self.assertRaises(error_type) as raised:
                read(self.h.operator_dash, self.h.session, cursor=cursor, **args)
            self.assertEqual(raised.exception.code, code)

    def reject_command(self) -> tuple[str, InboxResolveCommand]:
        run_id, _, _, posted = self.h.start_run_at_human_gate()
        pins = self.h.build_pins(run_id, posted.item_id)
        return run_id, InboxResolveCommand(item_id=posted.item_id, owner_scope=f"run:{run_id}",
                                           action_id="reject", pins=pins)

    def test_resolution_races_and_fences_are_refused(self) -> None:
        _, cmd = self.reject_command()
        service, actor, session = self.h.inbox, self.h.operator_dash, self.h.session
        self.resolve_error(ERR_UNAUTHORIZED, service.resolve_item, None, session, cmd)
        conn = self.h.store.conn
        for trigger, code in (
                ("CREATE TEMP TRIGGER hold_aw BEFORE UPDATE ON main.workflow_awakeables "
                 "BEGIN SELECT RAISE(IGNORE); END", ERR_STEP_SUPERSEDED),
                ("CREATE TEMP TRIGGER hold_item BEFORE UPDATE OF status ON main.human_inbox_items "
                 "WHEN NEW.status = 'resolved' BEGIN SELECT RAISE(IGNORE); END", ERR_STALE_ITEM_REVISION)):
            conn.execute(trigger)
            try:
                with self.subTest(code=code):
                    self.resolve_error(code, service.resolve_item, actor, session, cmd)
            finally:
                conn.execute("DROP TRIGGER IF EXISTS temp.hold_aw")
                conn.execute("DROP TRIGGER IF EXISTS temp.hold_item")
        with mock.patch.object(service, "_check_session_active", side_effect=[True, False]):
            self.resolve_error(ERR_SESSION_FENCED, service.resolve_item, actor, session, cmd)
        with mock.patch.object(service, "_section1_precheck_under_mutex", return_value=(False, None, 1)), \
                mock.patch.object(service, "_resolve_item_in_tx", return_value=None):
            self.resolve_error("RESOLVE_INTERNAL_ERROR", service.resolve_item, actor, session, cmd)
        with self.h.store.write_tx() as tx, mock.patch.object(service, "_check_session_active", return_value=False), \
                self.assertRaises(inbox_mod._ResolveReject):
            service._resolve_item_in_tx(tx, actor=actor, session=session, cmd=cmd, note_clean=None, note_digest=None,
                                        precheck=None, decision_now_us=1)

    def test_stored_open_code_review_with_forbidden_unicode_becomes_reject_only_anomaly(self) -> None:
        # Pre-upgrade open code_review rows containing newly forbidden Unicode (e.g. U+E0100, U+2800,
        # misplaced joiners) in title, summary_md, evidence_json keys/values, or actions_json keys/values
        # must downgrade to anomaly (reject-only) without mutating stored content_digest/item_revision,
        # while closed rows remain readable with intact content_digest.
        cases = (
            ("title", "PR \U000e0100 review", None, None, None),
            ("summary_md", None, "Check \u2800 diff", None, None),
            ("evidence_key", None, None, ("bad\U000e0100key", "ok"), None),
            ("evidence_val", None, None, ("note", "bad \U0001f3f3\ufe0f\u200da tail"), None),
            ("actions_key", None, None, None, ("bad\ufdd0meta", "x")),
            ("actions_val", None, None, None, ("label", "Approve\U000e0100")),
        )
        for label, bad_title, bad_summary, bad_ev, bad_act in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                h = _InboxHarness(Path(td))
                try:
                    run_id, _, _, posted = h.start_run_at_human_gate()
                    with h.store.write_tx() as conn:
                        row = conn.execute(
                            """
                            SELECT i.*, r.workflow_plan_digest, s.spec_digest
                              FROM human_inbox_items i
                              JOIN workflow_runs r ON r.run_id = i.workflow_run_id
                              JOIN workflow_spec_snapshots s
                                ON s.workflow_plan_digest = r.workflow_plan_digest
                             WHERE i.item_id = ?
                            """,
                            (posted.item_id,),
                        ).fetchone()
                        title = bad_title if bad_title is not None else str(row["title"])
                        summary = bad_summary if bad_summary is not None else str(row["summary_md"])
                        ev = json.loads(str(row["evidence_json"]))
                        if bad_ev is not None:
                            ev[bad_ev[0]] = bad_ev[1]
                        ev_json = json.dumps(ev, sort_keys=True, separators=(",", ":"))
                        actions = json.loads(str(row["actions_json"]))
                        if bad_act is not None:
                            actions[0][bad_act[0]] = bad_act[1]
                        act_json = json.dumps(actions, sort_keys=True, separators=(",", ":"))
                        new_content = compute_content_digest(title, summary, ev_json, act_json)
                        action_ids = [a["action_id"] for a in actions]
                        new_pin_v2 = compute_review_pin_v2_sha256(
                            {
                                "actions": action_ids,
                                "content_digest": new_content,
                                "diff_digest": row["diff_digest"],
                                "expected_artifact_digest": row["expected_artifact_digest"],
                                "expected_base_commit_sha": row["expected_base_commit_sha"],
                                "expected_commit_sha": row["expected_commit_sha"],
                                "expected_lane_seq": row["expected_lane_seq"],
                                "expected_repo_id": row["expected_repo_id"],
                                "expected_tree_oid": row["expected_tree_oid"],
                                "item_id": row["item_id"],
                                "item_revision": row["item_revision"],
                                "lane_key": row["lane_key"],
                                "run_id": row["workflow_run_id"],
                                "spec_digest": row["spec_digest"],
                                "step_id": row["step_id"],
                                "target_addr": row["target_addr"],
                                "target_incarnation_id": row["target_incarnation_id"],
                                "total_pages": ev["total_pages"],
                                "workflow_plan_digest": row["workflow_plan_digest"],
                            }
                        )
                        conn.execute(
                            """
                            UPDATE human_inbox_items
                               SET title = ?, summary_md = ?, evidence_json = ?, actions_json = ?,
                                   content_digest = ?, review_pin_v2_sha256 = ?
                             WHERE item_id = ?
                            """,
                            (title, summary, ev_json, act_json, new_content, new_pin_v2, posted.item_id),
                        )

                    projected = h.inbox.get_item(
                        h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
                    )
                    self.assertEqual(projected["pin_state"], "anomaly")
                    self.assertEqual(projected["anomaly_reason"], "malformed_pin_input")
                    self.assertFalse(projected["review_ready"])
                    self.assertFalse(projected["pin_verified"])
                    self.assertEqual([a["action_id"] for a in projected["actions"]], ["reject"])
                    self.assertEqual(projected["item_revision"], 1)
                    with h.store.read_conn() as conn:
                        stored = conn.execute(
                            "SELECT content_digest, item_revision FROM human_inbox_items WHERE item_id = ?",
                            (posted.item_id,),
                        ).fetchone()
                    self.assertEqual(stored["content_digest"], new_content)
                    self.assertEqual(stored["item_revision"], 1)

                    # Approve is refused; reject via AnomalyPinAssertion succeeds and keeps stored content_digest intact.
                    anomaly_pins = AnomalyPinAssertion(
                        displayed_item_revision=1,
                        displayed_content_digest=projected["content_digest"],
                        pin_state="anomaly",
                    )
                    with self.assertRaises(InboxResolveError) as exc_app:
                        h.inbox.resolve_item(
                            h.operator_dash,
                            h.session,
                            InboxResolveCommand(
                                item_id=posted.item_id,
                                owner_scope=f"run:{run_id}",
                                action_id="approve",
                                pins=anomaly_pins,
                            ),
                        )
                    self.assertEqual(exc_app.exception.code, ERR_INVALID_ACTION_FOR_REVISION)

                    h.inbox.resolve_item(
                        h.operator_dash,
                        h.session,
                        InboxResolveCommand(
                            item_id=posted.item_id,
                            owner_scope=f"run:{run_id}",
                            action_id="reject",
                            pins=anomaly_pins,
                        ),
                    )
                    closed = h.inbox.get_item(
                        h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted.item_id
                    )
                    self.assertEqual(closed["db_status"], "resolved")
                    self.assertEqual(closed["content_digest"], new_content)
                finally:
                    h.close()

    def test_rejected_audits_and_spool_hashing_fail_quiet(self) -> None:
        service = self.h.inbox
        self.assertEqual(service._hash_spool_outside_mutex(None, "gate_" + "4" * 24).error_code, "SPOOL_MISSING")
        _, cmd = self.reject_command()
        with mock.patch.object(self.h.engine, "is_store_degraded", side_effect=[False, True]):
            self.assertIsNone(service._record_rejected_audit(
                actor=self.h.operator_dash, session=self.h.session, cmd=cmd, note_digest=None,
                reason_code=ERR_TARGET_CHANGED, detail_code="x", now_us=1))


class TestHostTimeYear9999CapInbox(unittest.TestCase):
    """Year-9999 cap on inbox gate posts, sums, older DB rows, and paused awakeable restore."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.h = _InboxHarness(Path(self._tmp.name))

    def tearDown(self) -> None:
        self.h.close()
        self._tmp.cleanup()

    def test_post_gate_caps_now_ttl_and_sum_at_year_9999(self) -> None:
        MAX_HOST_TIME_US = 253_402_300_799_999_999
        HOST_TIME_US_LIMIT_LABEL = "9999-12-31T23:59:59.999999Z"

        base_req = GatePostRequest(
            run_id="wfrun_cap_post",
            lane_key="main",
            step_id="main.s1",
            expected_lane_seq=1,
            item_id="gate_" + "a" * 24,
            title="Decision",
            summary_md="Check deadline cap",
            evidence={},
            actions=("approve", "reject"),
            spool=None,
            gate_ttl_us=1_000,
            gate_kind="decision",
        )
        for bad_now, bad_ttl, expected_label in (
            (MAX_HOST_TIME_US + 1, 1_000, "now_us"),
            (1_000, MAX_HOST_TIME_US + 1, "gate_ttl_us"),
            (MAX_HOST_TIME_US - 1_000, 1_001, "expires_at_us"),
        ):
            with self.subTest(label=expected_label):
                with self.assertRaises(WorkflowSchemaError) as ctx:
                    inbox_mod._validate_gate_post_meta(
                        replace_request(base_req, gate_ttl_us=bad_ttl), bad_now
                    )
                self.assertEqual(ctx.exception.code, "INT_OUT_OF_RANGE")
                self.assertIn(expected_label, ctx.exception.detail)
                self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx.exception.detail)

        # Exact boundary now_us + gate_ttl_us == MAX_HOST_TIME_US is accepted
        inbox_mod._validate_gate_post_meta(
            replace_request(base_req, gate_ttl_us=1_000), MAX_HOST_TIME_US - 1_000
        )
        # Missing awakeable_ref on a human_gate_async row does not trigger out-of-range time check
        with self.h.store.read_conn() as conn:
            self.assertIsNone(
                inbox_mod._inbox_row_out_of_range_time_field(
                    conn,
                    {
                        "kind": "human_gate_async",
                        "created_at_us": 1,
                        "updated_at_us": 1,
                        "snooze_until_us": None,
                        "awakeable_ref": None,
                    },
                )
            )

    def test_older_database_inbox_and_awakeable_rows_past_year_9999_fail_closed(self) -> None:
        from oc_workflow.store import restore_paused_awakeables_in_tx

        MAX_HOST_TIME_US = 253_402_300_799_999_999
        HOST_TIME_US_LIMIT_LABEL = "9999-12-31T23:59:59.999999Z"

        for field_case in ("awakeable.expires_at_us", "snooze_until_us", "created_at_us", "updated_at_us"):
            with self.subTest(field=field_case), tempfile.TemporaryDirectory() as td:
                h = _InboxHarness(Path(td))
                try:
                    run_id, _, _, posted_bad = h.start_run_at_human_gate(instance_name="inst-old-bad")
                    # Post a valid sibling item in the same owner_scope to prove list_items is not bricked
                    sibling_id = "gate_" + "7" * 24
                    with h.store.write_tx() as conn:
                        conn.execute(
                            """
                            INSERT INTO human_inbox_items (
                                item_id, item_revision, kind, severity, priority_rank, status,
                                owner_scope, source_kind, source_id, source_label, lane_paused,
                                title, summary_md, evidence_json, actions_json, content_digest,
                                review_pin_v2_sha256, created_at_us, updated_at_us
                            ) VALUES (?, 1, 'advisory', 'low', 90, 'open',
                                      ?, 'orchestrator_advisory', ?, 'built-in', 0,
                                      'Sibling', 'Still readable', '{}', '[]', ?, '', ?, ?)
                            """,
                            (
                                sibling_id, f"run:{run_id}", run_id, "e" * 64,
                                h.clock.wall_us(), h.clock.wall_us(),
                            ),
                        )
                    # Capture valid pins BEFORE corrupting the older DB row
                    pins = h.build_pins(run_id, posted_bad.item_id)
                    # Simulate a pre-cap DB row exceeding year 9999
                    with h.store.write_tx() as conn:
                        if field_case == "awakeable.expires_at_us":
                            conn.execute(
                                "UPDATE workflow_awakeables SET expires_at_us = ? WHERE token_hash = ?",
                                (MAX_HOST_TIME_US + 1, posted_bad.awakeable_ref),
                            )
                        else:
                            conn.execute(
                                f"UPDATE human_inbox_items SET {field_case} = ? WHERE item_id = ?",
                                (MAX_HOST_TIME_US + 1, posted_bad.item_id),
                            )

                    # list_items keeps the valid sibling item, reports inbox_unprojectable == 1,
                    # and logs item_id + workflow_run_id once across repeated list_items calls.
                    with self.assertLogs("oc_workflow.inbox", level="WARNING") as log_ctx:
                        listed = h.inbox.list_items(h.operator_dash, owner_scope=f"run:{run_id}")
                        listed2 = h.inbox.list_items(h.operator_dash, owner_scope=f"run:{run_id}")
                    self.assertEqual([it["item_id"] for it in listed.items], [sibling_id])
                    self.assertEqual(listed.inbox_unprojectable, 1)
                    self.assertEqual(listed2.inbox_unprojectable, 1)
                    self.assertEqual(len(log_ctx.output), 1)
                    self.assertIn(f"item_id={posted_bad.item_id}", log_ctx.output[0])
                    self.assertIn(f"workflow_run_id={run_id}", log_ctx.output[0])

                    # get_item fails closed with ERR_INTERNAL and clear year-9999 message
                    with self.assertRaises(InboxResolveError) as ctx_get:
                        h.inbox.get_item(
                            h.operator_dash, owner_scope=f"run:{run_id}", item_id=posted_bad.item_id
                        )
                    self.assertEqual(ctx_get.exception.code, inbox_mod.ERR_INTERNAL)
                    self.assertIn(field_case, ctx_get.exception.detail)
                    self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_get.exception.detail)

                    # resolve_item refuses ALL four out-of-range fields with ERR_INTERNAL + clear message
                    res_cmd = InboxResolveCommand(
                        item_id=posted_bad.item_id,
                        owner_scope=f"run:{run_id}",
                        action_id="reject",
                        pins=pins,
                    )
                    with self.assertRaises(InboxResolveError) as ctx_res:
                        h.inbox.resolve_item(h.operator_dash, h.session, res_cmd)
                    self.assertEqual(ctx_res.exception.code, inbox_mod.ERR_INTERNAL)
                    self.assertIn(field_case, ctx_res.exception.detail)
                    self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_res.exception.detail)

                    # Direct _resolve_item_in_tx also fails closed before any transaction write
                    with h.store.write_tx() as tx:
                        with self.assertRaises(inbox_mod._ResolveReject) as ctx_tx:
                            h.inbox._resolve_item_in_tx(
                                tx,
                                actor=h.operator_dash,
                                session=h.session,
                                cmd=res_cmd,
                                note_clean=None,
                                note_digest=None,
                                precheck=None,
                                decision_now_us=h.clock.wall_us(),
                            )
                        self.assertEqual(ctx_tx.exception.reason_code, inbox_mod.ERR_INTERNAL)
                        self.assertIn(field_case, ctx_tx.exception.detail_code)

                    # resolve_item refuses bad host clock (decision_now_us > year 9999) before any DB write
                    if field_case == "awakeable.expires_at_us":
                        saved_clk = h.clock._now_us
                        try:
                            h.clock._now_us = MAX_HOST_TIME_US + 1
                            with self.assertRaises(WorkflowSchemaError) as ctx_clk:
                                h.inbox.resolve_item(h.operator_dash, h.session, res_cmd)
                            self.assertEqual(ctx_clk.exception.code, "INT_OUT_OF_RANGE")
                            self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_clk.exception.detail)
                        finally:
                            h.clock._now_us = saved_clk

                        # Paused awakeable restore sum overflow (now_us + paused_remaining_ttl_us > year 9999)
                        with h.store.write_tx() as conn:
                            conn.execute(
                                "UPDATE workflow_awakeables SET expires_at_us = ?, paused_remaining_ttl_us = ? WHERE token_hash = ?",
                                (h.clock.wall_us() + 1000, MAX_HOST_TIME_US, posted_bad.awakeable_ref),
                            )
                        with self.assertRaises(WorkflowSchemaError) as ctx_rest:
                            with h.store.write_tx() as conn:
                                restore_paused_awakeables_in_tx(
                                    conn, run_id=run_id, now_us=h.clock.wall_us()
                                )
                        self.assertEqual(ctx_rest.exception.code, "INT_OUT_OF_RANGE")
                        self.assertIn("new_expires_at_us", ctx_rest.exception.detail)
                        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_rest.exception.detail)
                finally:
                    h.close()


def replace_session(session: InboxSession, **changes: object) -> InboxSession:
    from dataclasses import replace

    return replace(session, **changes)


def replace_request(request: GatePostRequest, **changes: object) -> GatePostRequest:
    from dataclasses import replace

    return replace(request, **changes)


if __name__ == "__main__":
    unittest.main()
