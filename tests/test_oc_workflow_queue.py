"""Tests for oc_workflow.queue: closed worker registry, concurrency caps, and fail-closed blockers."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from oc_workflow.canonical import canonical_json_str, compute_run_parameters_digest
from oc_workflow.errors import (
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowPolicyError,
    WorkflowSchemaError,
)
from oc_workflow.ports import EffectiveTargetScope, Principal, Role
from oc_workflow.queue import (
    DEFAULT_QUEUE_PRIORITY,
    MAX_ACTIVE_WORKFLOW_RUNS,
    MAX_BLOCKERS_PER_ENTRY,
    MAX_ORCHESTRATOR_QUEUED_RUNS,
    MAX_QUEUED_WORKFLOW_RUNS,
    WorkflowBlocker,
    WorkflowQueueService,
    assert_instance_not_blocked_in_tx,
    assert_worker_capacity_in_tx,
    release_worker_reservation_in_tx,
    reserve_worker_capacity_in_tx,
    validate_blocker,
)
from oc_workflow.store import open_workflow_store, revoke_run_in_tx


def _op(pid: str = "op-1") -> Principal:
    return Principal(
        role=Role.OPERATOR,
        identifier=pid,
        session_id="sess_1",
        channel="local_cli_attended",
    )


def _orch(pid: str = "orch-1") -> Principal:
    return Principal(
        role=Role.ORCHESTRATOR,
        identifier=pid,
        session_id="sess_o",
        channel="orchestrator_mcp",
    )


def _params(instance: str = "inst-1") -> dict[str, str]:
    return {
        "base_commit_sha": "1" * 40,
        "instance_name": instance,
        "repo_id": "demo-repo",
        "task_brief_md": "Deliver feature",
        "task_title": "Feature",
    }


def _insert_dummy_run_in_tx(
    conn,
    *,
    run_id: str,
    instance_name: str,
    status: str = "running",
    autonomy: str = "nudge_bounded",
) -> None:
    plan_digest = "a" * 64
    spec_digest = "b" * 64
    conn.execute(
        """
        INSERT OR IGNORE INTO workflow_spec_snapshots (
            workflow_plan_digest, spec_digest, workflow_id,
            workflow_rev, semantics_version, route_kind,
            source_provenance, plan_json, created_at_us
        ) VALUES (?, ?, 'builtin/prd-delivery-pipeline-v2', 1, 'wave2-statechart-v1',
                  'synthetic', 'built-in', '{}', 1)
        """,
        (plan_digest, spec_digest),
    )
    params = _params(instance_name)
    conn.execute(
        """
        INSERT INTO workflow_runs (
            run_id, workflow_id, spec_digest, workflow_plan_digest,
            instance_name, mode, route_kind, semantics_version,
            status, pause_reasons_json, autonomy, is_exclusive,
            state_version, state_json, run_parameters_json, run_parameters_digest,
            lease_request_id, grant_generation, lease_expires_at_us,
            lease_boot_id, lease_boottime_expires_at_us,
            effective_target_scope_json, lease_caps_json, cumulative_usage_json,
            owner_principal, owner_role, started_by, started_by_role,
            survives_restart, last_event_seq, last_tick_at_us, paused_at_us,
            created_at_us, updated_at_us
        ) VALUES (?, 'builtin/prd-delivery-pipeline-v2', ?, ?, ?, 'statechart', 'synthetic',
                  'wave2-statechart-v1', ?, ?, ?, ?, 1, '{}', ?, ?, NULL, 1, 9999999,
                  'boot1', 9999999, '{}', '{}', '{}', 'op-1', 'operator', 'op-1', 'operator',
                  1, 0, NULL, NULL, 1, 1)
        """,
        (
            run_id,
            spec_digest,
            plan_digest,
            instance_name,
            status,
            '["operator_paused"]' if status == "paused" else "[]",
            autonomy,
            0 if autonomy == "observe_only" else 1,
            canonical_json_str(params),
            compute_run_parameters_digest(params),
        ),
    )


class TestWorkflowQueue(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="oc-wf-queue-")
        self.state_dir = Path(self._td.name) / "state"
        self.state_dir.mkdir(mode=0o700)
        self.store = open_workflow_store(self.state_dir, now_us=100)
        self.queue = WorkflowQueueService(self.store)
        self.plan_digest = "a" * 64
        self.spec_digest = "b" * 64
        self.local_scope = EffectiveTargetScope(
            target_selector="launched_targets", bound_targets=(), allow_remote_workers=False
        )

    def tearDown(self) -> None:
        self.store.close()
        self._td.cleanup()

    def test_default_workstation_limit_and_operator_only_worker_registration(self) -> None:
        ws = self.queue.get_worker_concurrency_limit("workstation")
        self.assertIsNotNone(ws)
        assert ws is not None
        self.assertEqual((ws.max_concurrent_runs, ws.max_concurrent_lanes, ws.max_supervision_runs), (2, 4, 4))
        self.assertIsNone(self.queue.get_worker_concurrency_limit("gpu-box-1"))

        with self.assertRaises(WorkflowAuthError):
            self.queue.set_worker_concurrency_limit(
                _orch(), worker_target="gpu-box-1", max_concurrent_runs=2, max_concurrent_lanes=4
            )
        lim = self.queue.set_worker_concurrency_limit(
            _op(),
            worker_target="gpu-box-1",
            max_concurrent_runs=3,
            max_concurrent_lanes=6,
            max_supervision_runs=2,
            now_us=200,
        )
        self.assertEqual(lim.worker_target, "gpu-box-1")
        self.assertEqual(self.queue.get_worker_concurrency_limit("gpu-box-1"), lim)

        # Updating existing row hits ON CONFLICT path
        lim2 = self.queue.set_worker_concurrency_limit(
            _op(), worker_target="gpu-box-1", max_concurrent_runs=1, max_concurrent_lanes=2, now_us=250
        )
        self.assertEqual(lim2.max_concurrent_runs, 1)

    def test_enqueue_sybil_scope_priority_duplicate_and_degraded_guards(self) -> None:
        # Unregistered worker_target fails closed (Sybil prevention)
        remote_scope = EffectiveTargetScope(
            target_selector="launched_targets", bound_targets=(), allow_remote_workers=True
        )
        with self.assertRaises(WorkflowPolicyError) as ctx:
            self.queue.enqueue(
                _orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("inst-sybil"),
                target_scope=remote_scope,
                worker_target="unregistered-w1",
            )
        self.assertEqual(ctx.exception.code, "UNKNOWN_WORKER_TARGET")

        # Remote worker with allow_remote_workers=False fails closed
        self.queue.set_worker_concurrency_limit(
            _op(), worker_target="gpu-box-1", max_concurrent_runs=2, max_concurrent_lanes=4
        )
        with self.assertRaises(WorkflowPolicyError) as ctx2:
            self.queue.enqueue(
                _op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("inst-rem"),
                target_scope=self.local_scope,
                worker_target="gpu-box-1",
            )
        self.assertEqual(ctx2.exception.code, "REMOTE_WORKER_FORBIDDEN")

        # bound_targets worker mismatch fails closed
        bad_bound_scope = EffectiveTargetScope(
            target_selector="bound_targets",
            bound_targets=("gpu-box-1 / lane-a",),
            allow_remote_workers=True,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx3:
            self.queue.enqueue(
                _op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("inst-bm"),
                target_scope=bad_bound_scope,
                worker_target="workstation",
            )
        self.assertEqual(ctx3.exception.code, "WORKER_SCOPE_MISMATCH")

        # Matching bound_targets succeeds
        good_bound = self.queue.enqueue(
            _op(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_params("inst-bound-ok"),
            target_scope=bad_bound_scope,
            worker_target="gpu-box-1",
            priority=500,
        )
        self.assertTrue(good_bound.can_approve_and_start)
        self.assertEqual(good_bound.task_inputs_provenance, "operator_input")

        # Orchestrator priority > 100 rejected
        with self.assertRaises(WorkflowPolicyError) as ctx4:
            self.queue.enqueue(
                _orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("inst-o-prio"),
                target_scope=self.local_scope,
                priority=DEFAULT_QUEUE_PRIORITY + 1,
            )
        self.assertEqual(ctx4.exception.code, "ORCHESTRATOR_PRIORITY_FORBIDDEN")

        # Unsupported role rejected
        job_actor = Principal(
            role=Role.JOB, identifier="job-1", session_id="s", channel="host_internal"
        )
        with self.assertRaises(WorkflowAuthError):
            self.queue.enqueue(
                job_actor,
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("inst-host"),
                target_scope=self.local_scope,
            )

        # Duplicate active instance fails closed
        with self.assertRaises(WorkflowPolicyError) as ctx5:
            self.queue.enqueue(
                _op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("inst-bound-ok"),
                target_scope=self.local_scope,
            )
        self.assertEqual(ctx5.exception.code, "QUEUE_INSTANCE_DUPLICATE")

        # .coord_degraded halts queue mutations
        (self.state_dir / ".coord_degraded").write_text("degraded", encoding="utf-8")
        with self.assertRaises(WorkflowDegradedError):
            self.queue.enqueue(
                _op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("inst-deg"),
                target_scope=self.local_scope,
            )

    def test_blocker_lifecycle_ownership_external_ref_and_direct_start_fence(self) -> None:
        # Blocker validation error branches
        for bad_blocker in (
            WorkflowBlocker("b1", "manual", "ok", "op-1", "invalid"),  # type: ignore[arg-type]
            WorkflowBlocker("b1", "bad", "ok", "op-1", "operator"),  # type: ignore[arg-type]
            WorkflowBlocker("b1", "manual", "ok", "op-1", "operator", external_system="bad"),  # type: ignore[arg-type]
            WorkflowBlocker("b1", "external_ref", "ok", "op-1", "operator", external_system="none"),
            WorkflowBlocker("b1", "manual", "ok", "op-1", "operator", external_system="jira"),
            WorkflowBlocker("b1", "manual", "ok", "op-1", "operator", external_key=123),  # type: ignore[arg-type]
            WorkflowBlocker("b1", "manual", "ok", "op-1", "operator", external_key="x" * 129),
            WorkflowBlocker("b1", "manual", "   ", "op-1", "operator"),
            WorkflowBlocker("b1", "manual", "x" * 257, "op-1", "operator"),
        ):
            with self.assertRaises(WorkflowSchemaError):
                validate_blocker(bad_blocker)

        # Initial blockers duplicate and max limit
        dup = [
            WorkflowBlocker("b1", "manual", "a", "orch-1", "orchestrator"),
            WorkflowBlocker("b1", "manual", "b", "orch-1", "orchestrator"),
        ]
        with self.assertRaises(WorkflowSchemaError):
            self.queue.enqueue(
                _orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("inst-dup-b"),
                target_scope=self.local_scope,
                blockers=dup,
            )
        too_many = [
            WorkflowBlocker(f"b{i}", "manual", "x", "orch-1", "orchestrator")
            for i in range(MAX_BLOCKERS_PER_ENTRY + 1)
        ]
        with self.assertRaises(WorkflowSchemaError):
            self.queue.enqueue(
                _orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("inst-many-b"),
                target_scope=self.local_scope,
                blockers=too_many,
            )

        # Enqueue by orchestrator with external_ref Jira blocker
        entry = self.queue.enqueue(
            _orch("orch-1"),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_params("inst-blocked"),
            target_scope=self.local_scope,
            blockers=(
                WorkflowBlocker(
                    blocker_id="jira_1",
                    source="external_ref",
                    external_system="jira",
                    external_key="PROJ-123",
                    summary="Waiting on upstream API ticket",
                    created_by="orch-1",
                    created_by_role="orchestrator",
                ),
            ),
            queue_id="q_blocked_1",
            now_us=10,
        )
        self.assertEqual(entry.status, "blocked")
        self.assertFalse(entry.can_approve_and_start)
        self.assertEqual(entry.task_inputs_provenance, "worker_derived")
        self.assertEqual(self.queue.get_entry("q_blocked_1"), entry)
        self.assertIsNone(self.queue.get_entry("q_nonexistent"))
        self.assertEqual(len(self.queue.list_entries()), 1)
        self.assertEqual(len(self.queue.list_entries(worker_target="workstation")), 1)

        # Direct start fence fails closed while blocked
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as fctx:
                assert_instance_not_blocked_in_tx(conn, "inst-blocked")
            self.assertEqual(fctx.exception.code, "WORKFLOW_QUEUE_ENTRY_BLOCKED")

        # Promotion fails closed while blocked
        with self.assertRaises(WorkflowPolicyError) as pctx:
            self.queue.promote_entry_for_run(
                _op(),
                queue_id="q_blocked_1",
                approved_workflow_plan_digest=self.plan_digest,
                run_id="run_b1",
                incoming_reserved_lanes=2,
            )
        self.assertEqual(pctx.exception.code, "WORKFLOW_QUEUE_ENTRY_BLOCKED")

        # Orchestrator cannot resolve external_ref blocker
        with self.assertRaises(WorkflowAuthError) as rctx:
            self.queue.resolve_blocker(_orch("orch-1"), queue_id="q_blocked_1", blocker_id="jira_1")
        self.assertEqual(rctx.exception.code, "FORBIDDEN_BLOCKER_RESOLVER")

        # Different orchestrator cannot mutate entry
        with self.assertRaises(WorkflowAuthError) as octx:
            self.queue.add_blocker(
                _orch("orch-2"),
                queue_id="q_blocked_1",
                blocker_id="b_other",
                source="manual",
                summary="Nope",
            )
        self.assertEqual(octx.exception.code, "FORBIDDEN_NOT_OWNER")

        # Operator adds an operator blocker; orchestrator cannot resolve it either
        entry2 = self.queue.add_blocker(
            _op(),
            queue_id="q_blocked_1",
            blocker_id="op_hold",
            source="manual",
            summary="Human freeze",
            now_us=20,
        )
        self.assertEqual(len(entry2.unresolved_blockers), 2)
        with self.assertRaises(WorkflowAuthError) as rctx2:
            self.queue.resolve_blocker(_orch("orch-1"), queue_id="q_blocked_1", blocker_id="op_hold")
        self.assertEqual(rctx2.exception.code, "FORBIDDEN_BLOCKER_RESOLVER")

        # Duplicate blocker_id and missing blocker_id errors
        with self.assertRaises(WorkflowSchemaError):
            self.queue.add_blocker(
                _op(), queue_id="q_blocked_1", blocker_id="op_hold", source="manual", summary="dup"
            )
        with self.assertRaises(WorkflowPolicyError):
            self.queue.resolve_blocker(_op(), queue_id="q_blocked_1", blocker_id="missing_b")
        with self.assertRaises(WorkflowPolicyError):
            self.queue.resolve_blocker(_op(), queue_id="missing_q", blocker_id="op_hold")

        # Orchestrator adds and resolves its own manual blocker -> still blocked by operator + jira
        self.queue.add_blocker(
            _orch("orch-1"),
            queue_id="q_blocked_1",
            blocker_id="orch_self",
            source="manual",
            summary="Waiting on local check",
            now_us=25,
        )
        mid = self.queue.resolve_blocker(
            _orch("orch-1"), queue_id="q_blocked_1", blocker_id="orch_self", now_us=30
        )
        self.assertEqual(mid.status, "blocked")
        self.assertFalse(mid.can_approve_and_start)

        # Operator resolves remaining two -> transitions blocked -> queued (never auto-starts)
        mid2 = self.queue.resolve_blocker(_op(), queue_id="q_blocked_1", blocker_id="op_hold", now_us=35)
        self.assertEqual(mid2.status, "blocked")
        ready = self.queue.resolve_blocker(_op(), queue_id="q_blocked_1", blocker_id="jira_1", now_us=40)
        self.assertEqual(ready.status, "queued")
        self.assertTrue(ready.can_approve_and_start)

        # Direct start fence now passes
        with self.store.write_tx() as conn:
            assert_instance_not_blocked_in_tx(conn, "inst-blocked")

        # Stale plan digest refuses promotion
        with self.assertRaises(WorkflowPolicyError) as sctx:
            self.queue.promote_entry_for_run(
                _op(),
                queue_id="q_blocked_1",
                approved_workflow_plan_digest="f" * 64,
                run_id="run_b1",
                incoming_reserved_lanes=2,
            )
        self.assertEqual(sctx.exception.code, "STALE_QUEUE_PLAN_DIGEST")

        # Valid promotion dispatches and preserves worker_derived task_inputs_provenance
        dispatched = self.queue.promote_entry_for_run(
            _op(),
            queue_id="q_blocked_1",
            approved_workflow_plan_digest=self.plan_digest,
            run_id="run_b1",
            incoming_reserved_lanes=2,
            now_us=50,
        )
        self.assertEqual(dispatched.status, "dispatched")
        self.assertEqual(dispatched.dispatched_run_id, "run_b1")
        self.assertEqual(dispatched.task_inputs_provenance, "worker_derived")
        self.assertFalse(dispatched.can_approve_and_start)

        # Terminal entry is no longer mutable
        with self.assertRaises(WorkflowPolicyError) as mctx:
            self.queue.cancel(_op(), queue_id="q_blocked_1")
        self.assertEqual(mctx.exception.code, "QUEUE_ENTRY_NOT_MUTABLE")
        with self.assertRaises(WorkflowPolicyError):
            self.queue.promote_entry_for_run(
                _op(),
                queue_id="missing_q",
                approved_workflow_plan_digest=self.plan_digest,
                run_id="run_x",
                incoming_reserved_lanes=1,
            )

    def test_max_blockers_via_add_blocker_and_cancel_and_claim_priority(self) -> None:
        e1 = self.queue.enqueue(
            _op(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_params("inst-low"),
            target_scope=self.local_scope,
            priority=50,
            queue_id="q_low",
            now_us=1,
        )
        e2 = self.queue.enqueue(
            _op(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_params("inst-high"),
            target_scope=self.local_scope,
            priority=200,
            queue_id="q_high",
            now_us=2,
        )
        self.assertTrue(e1.can_approve_and_start and e2.can_approve_and_start)

        # Claim picks highest priority first
        claimed = self.queue.claim_next_dispatchable(
            _op(),
            worker_target="workstation",
            approved_workflow_plan_digest=self.plan_digest,
            run_id="run_high",
            incoming_reserved_lanes=1,
            now_us=10,
        )
        self.assertIsNotNone(claimed)
        assert claimed is not None
        self.assertEqual(claimed.queue_id, "q_high")

        # Fill blockers up to MAX_BLOCKERS_PER_ENTRY then overflow
        for i in range(MAX_BLOCKERS_PER_ENTRY):
            self.queue.add_blocker(
                _op(), queue_id="q_low", blocker_id=f"blk_{i}", source="manual", summary="hold"
            )
        with self.assertRaises(WorkflowSchemaError):
            self.queue.add_blocker(
                _op(), queue_id="q_low", blocker_id="blk_over", source="manual", summary="overflow"
            )
        cancelled = self.queue.cancel(_op(), queue_id="q_low", now_us=20)
        self.assertEqual(cancelled.status, "cancelled")

        # Empty queue returns None
        self.assertIsNone(
            self.queue.claim_next_dispatchable(
                _op(),
                worker_target="workstation",
                approved_workflow_plan_digest=self.plan_digest,
                run_id="run_none",
                incoming_reserved_lanes=1,
            )
        )

    def test_concurrency_single_formula_supervision_separation_and_terminal_cleanup(self) -> None:
        # Fill workstation delivery capacity (default 2 runs / 4 lanes)
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as uctx:
                assert_worker_capacity_in_tx(
                    conn, worker_target="unknown-worker", incoming_reserved_lanes=1
                )
            self.assertEqual(uctx.exception.code, "UNKNOWN_WORKER_TARGET")

            _insert_dummy_run_in_tx(conn, run_id="r_del_1", instance_name="d1", status="running")
            reserve_worker_capacity_in_tx(
                conn, run_id="r_del_1", worker_target="workstation", reserved_lanes=2, created_at_us=1
            )
            _insert_dummy_run_in_tx(conn, run_id="r_del_2", instance_name="d2", status="paused")
            reserve_worker_capacity_in_tx(
                conn, run_id="r_del_2", worker_target="workstation", reserved_lanes=2, created_at_us=2
            )

            # 3rd delivery run blocked by max_concurrent_runs & max_concurrent_lanes
            with self.assertRaises(WorkflowPolicyError) as cctx:
                assert_worker_capacity_in_tx(
                    conn, worker_target="workstation", incoming_reserved_lanes=1
                )
            self.assertEqual(cctx.exception.code, "WORKER_CONCURRENCY_LIMIT_REACHED")

            # Observe-only supervision run (reserved_lanes=0) STILL fits (never starved by delivery runs!)
            for idx in range(4):
                sid = f"r_sup_{idx}"
                _insert_dummy_run_in_tx(
                    conn, run_id=sid, instance_name=f"sup-{idx}", status="running", autonomy="observe_only"
                )
                reserve_worker_capacity_in_tx(
                    conn, run_id=sid, worker_target="workstation", reserved_lanes=0, created_at_us=10 + idx
                )
            # 5th supervision run hits max_supervision_runs (4)
            with self.assertRaises(WorkflowPolicyError) as sctx:
                assert_worker_capacity_in_tx(
                    conn, worker_target="workstation", incoming_reserved_lanes=0
                )
            self.assertEqual(sctx.exception.code, "WORKER_CONCURRENCY_LIMIT_REACHED")

            # Revoking r_del_1 releases its worker reservation atomically via store.revoke_run_in_tx
            revoke_run_in_tx(
                conn, run_id="r_del_1", actor_id="op-1", reason="test_revoke", now_us=50
            )
            # Explicit release on r_del_2 (e.g., cancelled/completed/failed)
            self.assertEqual(release_worker_reservation_in_tx(conn, run_id="r_del_2"), 1)
            assert_worker_capacity_in_tx(conn, worker_target="workstation", incoming_reserved_lanes=4)

    def test_global_active_run_cap_and_queue_capacity_caps(self) -> None:
        # Orchestrator capped at MAX_ORCHESTRATOR_QUEUED_RUNS (64) while operator still has 64 slots
        for i in range(MAX_ORCHESTRATOR_QUEUED_RUNS):
            self.queue.enqueue(
                _orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params(f"o-{i}"),
                target_scope=self.local_scope,
                queue_id=f"qo_{i}",
            )
        with self.assertRaises(WorkflowPolicyError) as octx:
            self.queue.enqueue(
                _orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("o-overflow"),
                target_scope=self.local_scope,
            )
        self.assertEqual(octx.exception.code, "QUEUE_CAPACITY_EXCEEDED")

        # Operator fills remaining 64 slots up to MAX_QUEUED_WORKFLOW_RUNS (128)
        for i in range(MAX_QUEUED_WORKFLOW_RUNS - MAX_ORCHESTRATOR_QUEUED_RUNS):
            self.queue.enqueue(
                _op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params(f"p-{i}"),
                target_scope=self.local_scope,
                queue_id=f"qp_{i}",
            )
        with self.assertRaises(WorkflowPolicyError) as tctx:
            self.queue.enqueue(
                _op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_params("p-overflow"),
                target_scope=self.local_scope,
            )
        self.assertEqual(tctx.exception.code, "QUEUE_CAPACITY_EXCEEDED")

        # Global MAX_ACTIVE_WORKFLOW_RUNS (16) ceiling
        with self.store.write_tx() as conn:
            for i in range(MAX_ACTIVE_WORKFLOW_RUNS):
                _insert_dummy_run_in_tx(conn, run_id=f"g_{i}", instance_name=f"g-{i}")
            with self.assertRaises(WorkflowPolicyError) as gctx:
                assert_worker_capacity_in_tx(
                    conn, worker_target="workstation", incoming_reserved_lanes=1
                )
            self.assertEqual(gctx.exception.code, "WORKER_CONCURRENCY_LIMIT_REACHED")


if __name__ == "__main__":
    unittest.main()
