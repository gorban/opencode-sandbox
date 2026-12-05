"""Tests for Wave 2D durable quota ledger, Option B route picks, and boot reconciliation."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from oc_workflow.errors import (
    ERR_DUPLICATE_ROUTE_PICK,
    ERR_FORBIDDEN_NOT_OWNER,
    ERR_FORBIDDEN_ROUTE_SELECTOR_ROLE,
    ERR_ORCHESTRATOR_PICK_NOT_ENABLED,
    ERR_QUOTA_LEDGER_NOT_RECONCILED,
    ERR_QUOTA_RELEASE_CONFLICT,
    ERR_QUOTA_SETTLE_CONFLICT,
    ERR_REASONING_EFFORT_EXCEEDS_CAP,
    ERR_ROUTE_NOT_IN_POOL,
    ERR_ROUTE_PICK_LIMIT_EXCEEDED,
    ERR_ROUTE_QUOTA_EXHAUSTED,
    ERR_ROUTE_SLOT_MISMATCH,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowQuotaConflictError,
    WorkflowSchemaError,
    WorkflowStaleError,
)
from oc_workflow.ports import (
    BootQuotaReconcileReport,
    EffectiveTargetScope,
    FakeClock,
    InMemoryWorkflowLeasePort,
    LaneCaps,
    OperatorDisplayConfirmation,
    Principal,
    ReservationFence,
    Role,
    RunRoutePickAuthorizerPort,
    TransactionalQuotaLedgerPort,
)
from oc_workflow.queue import (
    WorkflowBlocker,
    WorkflowQueueService,
    requeue_staging_failed_entry_in_tx,
)
from oc_workflow.quota_ledger import (
    EVENT_QUOTA_RELEASE_DEFERRED,
    EVENT_QUOTA_SETTLE_DEFERRED,
    EVENT_QUOTA_TERMINAL_CONFLICT,
    EVENT_ROUTE_PICK_RECORDED,
    MAX_OPEN_ROUTE_PICKS_PER_RUN,
    STATUS_DISPATCHED_INFLIGHT,
    STATUS_PENDING_RELEASE,
    STATUS_PENDING_RESERVE,
    STATUS_PENDING_SETTLE,
    STATUS_RELEASED,
    STATUS_RESERVED_UNSTARTED,
    STATUS_RETAINED_UNCERTAIN,
    STATUS_SETTLED,
    ExternalReservationRecord,
    RoutePickPolicyEnvelope,
    RoutePickTarget,
    RouteReservationSpec,
    SqliteQuotaLedger,
    compensate_external_reservations_non_lossy,
    compute_quota_idem_key,
    compute_signed_lease_spend_ceiling,
    dispose_fail_fast_sibling_reservations_in_tx,
    dispose_run_reservations_on_terminal_in_tx,
    execute_external_three_step_reserve,
    insert_route_reservation_in_tx,
    mark_reservation_dispatched_in_tx,
    resolve_admitted_max_route_spend_microusd,
    submit_orchestrator_route_pick,
    validate_route_slot_id,
)
from oc_workflow.restart import (
    WorkflowRestartController,
    reconcile_route_reservations_on_boot,
)
from oc_workflow.staging import WorkflowStagingManager
from oc_workflow.store import (
    WORKFLOW_STRICT_TABLES,
    WorkflowStore,
    open_workflow_store,
)
from oc_workflow.canonical import PLAN_DIGEST_DOMAIN, domain_sha256
from oc_workflow.statechart_v2 import STATECHART_ROUTE_POOLS_DIGEST_DOMAIN
from oc_workflow.supervision_policy import QuotaReservation

_NOW_US = 1_775_000_000_000_000
_SHA_SPEC = "b" * 64
_SHA_PARAMS = "c" * 64
_ROUTE_A = "openai:gpt-5.4"
_ROUTE_B = "anthropic:claude-opus-4-6"
_DAEMON_INC = "e" * 64
_FENCE = ReservationFence(
    supervisor_epoch=1,
    step_id="step-1",
    attempt_no=1,
    lease_epoch=0,
    lane_key="lane-1",
    slot_id="stage:implement",
    reasoning_effort="low",
    spawn_seq=0,
)


def _make_signed_wave2_plan_snapshot(route_pools: dict[str, object]) -> tuple[str, str, str]:
    pools_digest = domain_sha256(STATECHART_ROUTE_POOLS_DIGEST_DOMAIN, route_pools)
    plan_body = {
        "route_pools_digest": pools_digest,
        "semantics_version": "wave2-statechart-v1",
        "workflow_id": "wf-test",
    }
    plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    plan_json = json.dumps(
        {
            "plan_body": plan_body,
            "route_pools": route_pools,
            "route_pools_digest": pools_digest,
        }
    )
    return plan_digest, pools_digest, plan_json


def _default_test_route_pools() -> dict[str, object]:
    entries = [
        {
            "max_reasoning_effort": "high",
            "priority": 0,
            "reasoning_effort": "low",
            "route_id": _ROUTE_A,
        },
        {
            "max_reasoning_effort": "high",
            "priority": 1,
            "reasoning_effort": "low",
            "route_id": _ROUTE_B,
        },
    ]
    return {
        "implement": {
            "branch_id": None,
            "entries": entries,
            "selection_policy": "host_auto_fallback",
            "slot_id": "implement",
            "stage_id": "implement",
            "subagent_id": None,
        },
        "implement:b1": {
            "branch_id": "b1",
            "entries": entries,
            "selection_policy": "host_auto_fallback",
            "slot_id": "implement:b1",
            "stage_id": "implement",
            "subagent_id": None,
        },
        "implement:b2": {
            "branch_id": "b2",
            "entries": entries,
            "selection_policy": "host_auto_fallback",
            "slot_id": "implement:b2",
            "stage_id": "implement",
            "subagent_id": None,
        },
        "implement:b3": {
            "branch_id": "b3",
            "entries": entries,
            "selection_policy": "host_auto_fallback",
            "slot_id": "implement:b3",
            "stage_id": "implement",
            "subagent_id": None,
        },
        "implement:subagent:search": {
            "branch_id": None,
            "entries": entries,
            "selection_policy": "host_auto_fallback",
            "slot_id": "implement:subagent:search",
            "stage_id": "implement",
            "subagent_id": "search",
        },
    }


_SHA_PLAN, _SHA_POOLS, _DEFAULT_TEST_PLAN_JSON = _make_signed_wave2_plan_snapshot(
    _default_test_route_pools()
)


def _default_test_plan_json() -> str:
    return _DEFAULT_TEST_PLAN_JSON


def _seed_run(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    status: str = "running",
    owner_principal: str = "orch-alpha",
    owner_role: str = "orchestrator",
    lease_caps_json: str = "{}",
    max_route_spend_microusd: int | None = 10_000,
    effective_target_scope_json: str | None = None,
    grant_generation: int = 1,
    now_us: int = _NOW_US,
) -> None:
    scope_json = effective_target_scope_json or json.dumps(
        {
            "allow_remote_workers": False,
            "bound_targets": ["worker-a"],
            "target_selector": "worker-a",
        }
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO workflow_spec_snapshots (
            workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
            semantics_version, route_kind, source_provenance, plan_json, created_at_us
        ) VALUES (?, ?, 'wf-test', 1, 'wave2-statechart-v2', 'synthetic', 'built-in', ?, ?)
        """,
        (_SHA_PLAN, _SHA_SPEC, _default_test_plan_json(), now_us),
    )
    pause_json = '["restart_recovery"]' if status == "paused" else "[]"
    conn.execute(
        """
        INSERT INTO workflow_runs (
            run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
            mode, route_kind, semantics_version, status, pause_reasons_json,
            autonomy, is_exclusive, state_version, state_json, run_parameters_json,
            run_parameters_digest, lease_request_id, grant_generation, lease_expires_at_us,
            effective_target_scope_json, lease_caps_json, max_route_spend_microusd,
            cumulative_usage_json,
            owner_principal, owner_role, started_by, started_by_role, survives_restart,
            last_event_seq, created_at_us, updated_at_us
        ) VALUES (
            ?, 'wf-test', ?, ?, ?,
            'statechart', 'synthetic', 'wave2-statechart-v2', ?, ?,
            'observe_only', 0, 1, '{}', '{}',
            ?, ?, ?, ?,
            ?, ?, ?,
            '{}',
            ?, ?, ?, ?, 1,
            0, ?, ?
        )
        """,
        (
            run_id,
            _SHA_SPEC,
            _SHA_PLAN,
            f"inst-{run_id}",
            status,
            pause_json,
            _SHA_PARAMS,
            f"lr_{run_id}",
            grant_generation,
            now_us + 60_000_000,
            scope_json,
            lease_caps_json,
            max_route_spend_microusd,
            owner_principal,
            owner_role,
            owner_principal,
            owner_role,
            now_us,
            now_us,
        ),
    )


def _seed_step(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    lane_key: str = "lane-1",
    step_id: str = "step-1",
    state_name: str = "implement",
    status: str = "pending",
    attempt_no: int = 0,
    lease_epoch: int = 0,
    now_us: int = _NOW_US,
) -> None:
    conn.execute(
        """
        INSERT OR IGNORE INTO workflow_lane_state (
            run_id, lane_key, current_state, active_step_id, lane_seq,
            spawns_used, iteration_counts_json, status, updated_at_us
        ) VALUES (?, ?, ?, ?, 1, 0, '{}', 'active', ?)
        """,
        (run_id, lane_key, state_name, step_id, now_us),
    )
    conn.execute(
        """
        INSERT INTO workflow_steps (
            run_id, step_id, lane_key, step_order, state_name, step_kind,
            effects_json, side_effecting, status, attempt_no, lease_epoch, updated_at_us
        ) VALUES (?, ?, ?, 1, ?, 'execute', '[]', 0, ?, ?, ?, ?)
        """,
        (run_id, step_id, lane_key, state_name, status, attempt_no, lease_epoch, now_us),
    )


class _FakeLeasePort:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[dict[str, object]] = []

    def verify_active_lease(self, conn: sqlite3.Connection, **kwargs: object) -> None:
        self.calls.append(kwargs)
        if self.fail:
            raise WorkflowPolicyError("LEASE_REVOKED", "lease revoked")


class _FakeSubtreeAuthorizer:
    def __init__(self, *, allowed: bool) -> None:
        self.allowed = allowed
        self.calls: list[tuple[str, str, EffectiveTargetScope]] = []

    def is_authorized_for_run(
        self, *, actor: Principal, run_id: str, target_scope: EffectiveTargetScope
    ) -> bool:
        self.calls.append((actor.identifier, run_id, target_scope))
        return self.allowed


class _FakeExternalQuotaLedger:
    """External non-SQLite QuotaLedgerPort test double."""

    def __init__(self, store: WorkflowStore | None = None) -> None:
        self.store = store
        self.reserve_responses: dict[str, QuotaReservation | Exception] = {}
        self.release_errors: dict[str, Exception] = {}
        self.settle_errors: dict[str, Exception] = {}
        self.reserve_calls: list[tuple[str, str, int]] = []
        self.release_calls: list[str] = []
        self.settle_calls: list[tuple[str, int]] = []
        self.saw_unlocked_db_during_remote = True

    def _check_db_unlocked(self) -> None:
        if self.store is None:
            return
        probe = sqlite3.connect(str(self.store.db_path), timeout=0.05, isolation_level=None)
        try:
            probe.execute("BEGIN IMMEDIATE")
            probe.execute("ROLLBACK")
        except sqlite3.OperationalError:
            self.saw_unlocked_db_during_remote = False
        finally:
            probe.close()

    def has_headroom(self, route_id: str, needed_microusd: int) -> bool:
        return True

    def reserve(
        self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
    ) -> QuotaReservation:
        self._check_db_unlocked()
        self.reserve_calls.append((idempotency_key, route_id, max_cost_microusd))
        outcome = self.reserve_responses.get(idempotency_key)
        if isinstance(outcome, Exception):
            raise outcome
        if isinstance(outcome, QuotaReservation):
            return outcome
        return QuotaReservation(
            admitted=True,
            reservation_id=f"ext_{idempotency_key[:12]}",
            reserved_microusd=max_cost_microusd,
        )

    def settle(self, reservation_id: str, *, actual_cost_microusd: int) -> None:
        self._check_db_unlocked()
        self.settle_calls.append((reservation_id, actual_cost_microusd))
        err = self.settle_errors.get(reservation_id)
        if err is not None:
            raise err

    def release(self, reservation_id: str) -> None:
        self._check_db_unlocked()
        self.release_calls.append(reservation_id)
        err = self.release_errors.get(reservation_id)
        if err is not None:
            raise err


class Wave2DStoreMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state_dir = Path(self._tmp.name) / "state"
        self.state_dir.mkdir(mode=0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_existing_db_migrates_wave2d_tables_without_triggers(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                conn.execute("DROP TABLE workflow_route_picks")
                conn.execute("DROP TABLE workflow_route_reservations")
                conn.execute("DROP TABLE workflow_quota_budgets")
        with open_workflow_store(self.state_dir, now_us=_NOW_US + 1) as store:
            with store.read_conn() as conn:
                tables = {
                    r["name"]
                    for r in conn.execute(
                        "SELECT name FROM main.sqlite_schema WHERE type = 'table'"
                    ).fetchall()
                }
                for name in (
                    "workflow_route_picks",
                    "workflow_route_reservations",
                    "workflow_quota_budgets",
                ):
                    self.assertIn(name, tables)
                    self.assertIn(name, WORKFLOW_STRICT_TABLES)
                triggers = conn.execute(
                    "SELECT name FROM main.sqlite_schema WHERE type = 'trigger' "
                    "AND tbl_name IN ("
                    "'workflow_route_picks', 'workflow_route_reservations', 'workflow_quota_budgets'"
                    ")"
                ).fetchall()
                self.assertEqual(triggers, [])


class SqliteQuotaLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state_dir = Path(self._tmp.name) / "state"
        self.state_dir.mkdir(mode=0o700)
        self.clock = FakeClock(start_us=_NOW_US)
        self.store = open_workflow_store(self.state_dir, now_us=_NOW_US)
        self.addCleanup(self.store.close)
        with self.store.write_tx() as conn:
            _seed_run(conn, run_id="run-1")
            _seed_step(conn, run_id="run-1")
        self.ledger = SqliteQuotaLedger(self.store, clock=self.clock)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_protocol_compliance_and_boot_barrier(self) -> None:
        self.assertIsInstance(self.ledger, TransactionalQuotaLedgerPort)
        self.assertFalse(self.ledger.boot_reconciled)
        # S-P2-3: has_headroom fails closed while not boot_reconciled
        self.assertFalse(self.ledger.has_headroom(_ROUTE_A, 1))
        invalid_flag: object = 1
        with self.assertRaises(WorkflowSchemaError):
            self.ledger.mark_boot_reconciled(invalid_flag)
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as ctx:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-1",
                    route_id=_ROUTE_A,
                    max_cost_microusd=100,
                    idempotency_key="idem-barrier-1",
                    fence=_FENCE,
                )
            self.assertEqual(ctx.exception.code, ERR_QUOTA_LEDGER_NOT_RECONCILED)
        with self.assertRaises(WorkflowPolicyError) as ctx2:
            self.ledger.reserve(
                idempotency_key="idem-barrier-2",
                route_id=_ROUTE_A,
                max_cost_microusd=100,
            )
        self.assertEqual(ctx2.exception.code, ERR_QUOTA_LEDGER_NOT_RECONCILED)

    def test_budget_limits_headroom_and_dual_scope_ceilings(self) -> None:
        self.ledger.mark_boot_reconciled(True)
        # Missing route budget fails closed on has_headroom AND reserve_in_tx
        self.assertFalse(self.ledger.has_headroom(_ROUTE_A, 500))
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as ctx_mrb:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-1",
                    route_id=_ROUTE_A,
                    max_cost_microusd=100,
                    idempotency_key="idem-no-route-budget",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_mrb.exception.code, "MISSING_ROUTE_BUDGET")
            for bad_scope in ("invalid:scope", "route:", "run:"):
                with self.assertRaises(WorkflowSchemaError):
                    self.ledger.set_budget_limit_in_tx(
                        conn, budget_scope=bad_scope, limit_microusd=100, now_us=_NOW_US
                    )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=1000, now_us=_NOW_US
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_B}", limit_microusd=1000, now_us=_NOW_US
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope="run:run-1", limit_microusd=1200, now_us=_NOW_US
            )
        self.assertTrue(self.ledger.has_headroom(_ROUTE_A, 1000))
        self.assertFalse(self.ledger.has_headroom(_ROUTE_A, 1001))

        idem1 = compute_quota_idem_key(
            run_id="run-1",
            step_id="step-1",
            slot_id="stage:implement",
            branch_id=None,
            subagent_id=None,
            spawn_seq=0,
            dispatch_nonce="nonce-1",
            route_id=_ROUTE_A,
        )
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as ctx_unk:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-missing",
                    route_id=_ROUTE_A,
                    max_cost_microusd=100,
                    idempotency_key="idem-missing",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_unk.exception.code, "UNKNOWN_WORKFLOW_RUN")

            r1 = self.ledger.reserve_in_tx(
                conn,
                run_id="run-1",
                route_id=_ROUTE_A,
                max_cost_microusd=700,
                idempotency_key=idem1,
                fence=_FENCE,
            )
            self.assertTrue(r1.admitted)
            assert r1.reservation_id is not None
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key=idem1,
                    reservation_id=r1.reservation_id,
                    run_id="run-1",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=700,
                    status=STATUS_RESERVED_UNSTARTED,
                ),
                now_us=_NOW_US,
            )
            # Idempotent replay returns same reservation_id
            r1_dup = self.ledger.reserve_in_tx(
                conn,
                run_id="run-1",
                route_id=_ROUTE_A,
                max_cost_microusd=700,
                idempotency_key=idem1,
                fence=_FENCE,
            )
            self.assertEqual(r1_dup.reservation_id, r1.reservation_id)
            # Mismatched route_id on existing idempotency key fails closed
            with self.assertRaises(WorkflowPolicyError) as ctx_mm:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-1",
                    route_id=_ROUTE_B,
                    max_cost_microusd=100,
                    idempotency_key=idem1,
                    fence=_FENCE,
                )
            self.assertEqual(ctx_mm.exception.code, "QUOTA_IDEM_KEY_MISMATCH")

            # Route ceiling exceeded (700 + 400 > 1000) -> refused with zero mutation
            r_route_over = self.ledger.reserve_in_tx(
                conn,
                run_id="run-1",
                route_id=_ROUTE_A,
                max_cost_microusd=400,
                idempotency_key="idem-route-over",
                fence=_FENCE,
            )
            self.assertFalse(r_route_over.admitted)
            self.assertEqual(r_route_over.reason, "route_budget_exhausted")

            # Run ceiling exceeded across different route (700 + 600 > 1200) -> refused
            r_run_over = self.ledger.reserve_in_tx(
                conn,
                run_id="run-1",
                route_id=_ROUTE_B,
                max_cost_microusd=600,
                idempotency_key="idem-run-over",
                fence=_FENCE,
            )
            self.assertFalse(r_run_over.admitted)
            self.assertEqual(r_run_over.reason, "run_budget_exhausted")

    def test_lease_caps_fallback_ceiling_and_invalid_caps_json(self) -> None:
        self.ledger.mark_boot_reconciled(True)
        with self.store.write_tx() as conn:
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=10_000, now_us=_NOW_US
            )
            _seed_run(
                conn,
                run_id="run-caps",
                lease_caps_json=json.dumps({"max_route_spend_microusd": 500}),
                max_route_spend_microusd=500,
            )
            _seed_step(conn, run_id="run-caps")
            _seed_run(
                conn,
                run_id="run-corrupt-caps",
                lease_caps_json="{not-json",
                max_route_spend_microusd=None,
            )
            _seed_step(conn, run_id="run-corrupt-caps")
            _seed_run(
                conn,
                run_id="run-list-caps",
                lease_caps_json="[]",
                max_route_spend_microusd=None,
            )
            _seed_step(conn, run_id="run-list-caps")
            _seed_run(
                conn,
                run_id="run-bad-caps",
                lease_caps_json='{"max_route_spend_microusd": true}',
                max_route_spend_microusd=None,
            )
            _seed_step(conn, run_id="run-bad-caps")
            _seed_run(
                conn,
                run_id="run-no-cap",
                lease_caps_json="{}",
                max_route_spend_microusd=None,
            )
            _seed_step(conn, run_id="run-no-cap")
            _seed_run(
                conn,
                run_id="run-mismatch-cap",
                lease_caps_json=json.dumps({"max_route_spend_microusd": 400}),
                max_route_spend_microusd=500,
            )
            _seed_step(conn, run_id="run-mismatch-cap")
            r_over = self.ledger.reserve_in_tx(
                conn,
                run_id="run-caps",
                route_id=_ROUTE_A,
                max_cost_microusd=600,
                idempotency_key="idem-caps-over",
                fence=_FENCE,
            )
            self.assertFalse(r_over.admitted)
            self.assertEqual(r_over.reason, "run_budget_exhausted")
            # S-P2-3: higher workflow_quota_budgets row MUST NOT loosen lease_cap
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope="run:run-caps", limit_microusd=5000, now_us=_NOW_US
            )
            r_still_over = self.ledger.reserve_in_tx(
                conn,
                run_id="run-caps",
                route_id=_ROUTE_A,
                max_cost_microusd=501,
                idempotency_key="idem-caps-min",
                fence=_FENCE,
            )
            self.assertFalse(r_still_over.admitted)
            self.assertEqual(r_still_over.reason, "run_budget_exhausted")
            # P1: missing, corrupt, non-dict, non-strict-int, and mismatched run caps ALL fail closed
            for bad_run_id, expected_code in (
                ("run-no-cap", "MISSING_RUN_SPEND_CAP"),
                ("run-corrupt-caps", "CORRUPT_LEASE_CAPS_JSON"),
                ("run-list-caps", "CORRUPT_LEASE_CAPS_JSON"),
                ("run-bad-caps", "INVALID_RUN_SPEND_CAP"),
                ("run-mismatch-cap", "RUN_SPEND_CAP_MISMATCH"),
            ):
                with self.assertRaises(WorkflowPolicyError) as ctx_bad:
                    self.ledger.reserve_in_tx(
                        conn,
                        run_id=bad_run_id,
                        route_id=_ROUTE_A,
                        max_cost_microusd=10,
                        idempotency_key=f"idem-{bad_run_id}",
                        fence=_FENCE,
                    )
                self.assertEqual(ctx_bad.exception.code, expected_code)
            # Also verify _resolve_immutable_run_cap rejects non-int column value if bypassed
            from oc_workflow.quota_ledger import _resolve_immutable_run_cap

            with self.assertRaises(WorkflowPolicyError) as ctx_col_bad:
                _resolve_immutable_run_cap(
                    {"max_route_spend_microusd": -5, "lease_caps_json": "{}"}
                )
            self.assertEqual(ctx_col_bad.exception.code, "INVALID_RUN_SPEND_CAP")

    def test_settle_release_idempotency_conflicts_and_standalone_wrappers(self) -> None:
        self.ledger.mark_boot_reconciled(True)
        no_clock_ledger = SqliteQuotaLedger(self.store, clock=None)
        no_clock_ledger.mark_boot_reconciled(True)
        with self.store.write_tx() as conn:
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=1000, now_us=_NOW_US
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope="run:run-1", limit_microusd=1000, now_us=_NOW_US
            )
            r1 = self.ledger.reserve_in_tx(
                conn, run_id="run-1", route_id=_ROUTE_A, max_cost_microusd=400, idempotency_key="k1",
                fence=_FENCE,
            )
            r2 = self.ledger.reserve_in_tx(
                conn, run_id="run-1", route_id=_ROUTE_A, max_cost_microusd=300, idempotency_key="k2",
                fence=_FENCE,
            )
            assert r1.reservation_id is not None and r2.reservation_id is not None
            for k, rid, amt in (("k1", r1.reservation_id, 400), ("k2", r2.reservation_id, 300)):
                insert_route_reservation_in_tx(
                    conn,
                    RouteReservationSpec(
                        quota_idem_key=k,
                        reservation_id=rid,
                        run_id="run-1",
                        lane_key="lane-1",
                        step_id="step-1",
                        attempt_no=1,
                        slot_id="stage:implement",
                        route_id=_ROUTE_A,
                        reasoning_effort="medium",
                        reserved_microusd=amt,
                        status=STATUS_RESERVED_UNSTARTED,
                    ),
                    now_us=_NOW_US,
                )
            # P2: settling reserved_unstarted BEFORE mark_reservation_dispatched_in_tx MUST fail closed
            with self.assertRaises(WorkflowQuotaConflictError) as ctx_su:
                self.ledger.settle_in_tx(
                    conn, r1.reservation_id, actual_cost_microusd=250, now_us=_NOW_US
                )
            self.assertEqual(ctx_su.exception.code, ERR_QUOTA_SETTLE_CONFLICT)
            mark_reservation_dispatched_in_tx(conn, quota_idem_key="k1", now_us=_NOW_US)
            with self.assertRaises(WorkflowPolicyError):
                self.ledger.settle_in_tx(
                    conn, "res_unknown", actual_cost_microusd=10, now_us=_NOW_US
                )
            with self.assertRaises(WorkflowPolicyError):
                self.ledger.release_in_tx(conn, "res_unknown", now_us=_NOW_US)

        # Standalone settle & idempotent replay
        self.ledger.settle(r1.reservation_id, actual_cost_microusd=250)
        self.ledger.settle(r1.reservation_id, actual_cost_microusd=250)
        # Conflicting cost on settled raises WorkflowQuotaConflictError
        with self.assertRaises(WorkflowQuotaConflictError) as ctx_sc:
            self.ledger.settle(r1.reservation_id, actual_cost_microusd=260)
        self.assertEqual(ctx_sc.exception.code, ERR_QUOTA_SETTLE_CONFLICT)
        # Release on already-settled raises WorkflowQuotaConflictError
        with self.assertRaises(WorkflowQuotaConflictError) as ctx_rc:
            self.ledger.release(r1.reservation_id)
        self.assertEqual(ctx_rc.exception.code, ERR_QUOTA_RELEASE_CONFLICT)

        # Standalone release (with clock=None path) & idempotent replay
        no_clock_ledger.release(r2.reservation_id)
        no_clock_ledger.release(r2.reservation_id)
        # Settle on already-released raises WorkflowQuotaConflictError
        with self.assertRaises(WorkflowQuotaConflictError) as ctx_sr:
            self.ledger.settle(r2.reservation_id, actual_cost_microusd=10)
        self.assertEqual(ctx_sr.exception.code, ERR_QUOTA_SETTLE_CONFLICT)

        # Standalone reserve() replays ONLY reserved_unstarted, conflicts on settled/released,
        # and refuses unpersisted calls (S-P2-2)
        with self.store.write_tx() as conn:
            r3 = self.ledger.reserve_in_tx(
                conn, run_id="run-1", route_id=_ROUTE_A, max_cost_microusd=100, idempotency_key="k3",
                fence=_FENCE,
            )
            assert r3.reservation_id is not None
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="k3",
                    reservation_id=r3.reservation_id,
                    run_id="run-1",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="medium",
                    reserved_microusd=100,
                    status=STATUS_RESERVED_UNSTARTED,
                ),
                now_us=_NOW_US,
            )
        replayed = self.ledger.reserve(
            idempotency_key="k3", route_id=_ROUTE_A, max_cost_microusd=100
        )
        self.assertTrue(replayed.admitted)
        self.assertEqual(replayed.reservation_id, r3.reservation_id)
        with self.assertRaises(WorkflowQuotaConflictError) as ctx_mm_res:
            self.ledger.reserve(idempotency_key="k3", route_id=_ROUTE_A, max_cost_microusd=101)
        self.assertEqual(ctx_mm_res.exception.code, "QUOTA_IDEM_KEY_MISMATCH")
        # S-P2-2: replaying already-settled k1 via reserve() fails closed with conflict
        with self.assertRaises(WorkflowQuotaConflictError) as ctx_set_rep:
            self.ledger.reserve(idempotency_key="k1", route_id=_ROUTE_A, max_cost_microusd=400)
        self.assertEqual(ctx_set_rep.exception.code, "QUOTA_IDEM_KEY_TERMINAL_OR_ACTIVE")
        with self.assertRaises(WorkflowPolicyError) as ctx_tx_req:
            self.ledger.reserve(
                idempotency_key="standalone-unpersisted",
                route_id=_ROUTE_A,
                max_cost_microusd=100,
            )
        self.assertEqual(ctx_tx_req.exception.code, "TRANSACTIONAL_RESERVE_REQUIRED")

    def test_p1_1_run_cap_settled_spend_and_p1_2_pending_reserve_and_p1_3_release_guards(self) -> None:
        self.ledger.mark_boot_reconciled(True)
        with self.store.write_tx() as conn:
            # P1-1: run without workflow_quota_budgets row uses lease_caps_json + durable settled sum
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=1000, now_us=_NOW_US
            )
            _seed_run(
                conn,
                run_id="run-p1-1",
                lease_caps_json=json.dumps({"max_route_spend_microusd": 100}),
                max_route_spend_microusd=None,
            )
            _seed_step(conn, run_id="run-p1-1")
            r_first = self.ledger.reserve_in_tx(
                conn,
                run_id="run-p1-1",
                route_id=_ROUTE_A,
                max_cost_microusd=60,
                idempotency_key="p1-1-k1",
                fence=_FENCE,
            )
            self.assertTrue(r_first.admitted)
            assert r_first.reservation_id is not None
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="p1-1-k1",
                    reservation_id=r_first.reservation_id,
                    run_id="run-p1-1",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=60,
                    status=STATUS_RESERVED_UNSTARTED,
                ),
                now_us=_NOW_US,
            )
            mark_reservation_dispatched_in_tx(conn, quota_idem_key="p1-1-k1", now_us=_NOW_US + 1)
            self.ledger.settle_in_tx(
                conn, r_first.reservation_id, actual_cost_microusd=60, now_us=_NOW_US + 1
            )
            # Now 60 settled; requesting 50 more MUST be refused (60 + 50 > 100)
            r_second = self.ledger.reserve_in_tx(
                conn,
                run_id="run-p1-1",
                route_id=_ROUTE_A,
                max_cost_microusd=50,
                idempotency_key="p1-1-k2",
                fence=_FENCE,
            )
            self.assertFalse(r_second.admitted)
            self.assertEqual(r_second.reason, "run_budget_exhausted")
            # Adding budget rows AFTER settlement preserves prior settled_microusd = 60
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=100, now_us=_NOW_US + 2
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope="run:run-p1-1", limit_microusd=100, now_us=_NOW_US + 2
            )
            b_row = conn.execute(
                "SELECT settled_microusd FROM workflow_quota_budgets WHERE budget_scope = 'run:run-p1-1'"
            ).fetchone()
            self.assertEqual(int(b_row["settled_microusd"]), 60)

            # P1-2: pre-inserted pending_reserve row does not self-double-count, and mismatch raises
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="p1-2-pending",
                    reservation_id=None,
                    run_id="run-p1-1",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=40,
                    status=STATUS_PENDING_RESERVE,
                ),
                now_us=_NOW_US + 3,
            )
            r_pend = self.ledger.reserve_in_tx(
                conn,
                run_id="run-p1-1",
                route_id=_ROUTE_A,
                max_cost_microusd=40,
                idempotency_key="p1-2-pending",
                fence=_FENCE,
            )
            self.assertTrue(r_pend.admitted)
            with self.assertRaises(WorkflowPolicyError) as ctx_pmm:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-p1-1",
                    route_id=_ROUTE_A,
                    max_cost_microusd=41,
                    idempotency_key="p1-2-pending",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_pmm.exception.code, "QUOTA_IDEM_KEY_MISMATCH")

            # P1-3: release_in_tx refuses dispatched_inflight, retained_uncertain, pending_settle
            for key, rid, status in (
                ("p1-3-inf", "res-p1-3-inf", STATUS_DISPATCHED_INFLIGHT),
                ("p1-3-ret", "res-p1-3-ret", STATUS_RETAINED_UNCERTAIN),
            ):
                insert_route_reservation_in_tx(
                    conn,
                    RouteReservationSpec(
                        quota_idem_key=key,
                        reservation_id=rid,
                        run_id="run-p1-1",
                        lane_key="lane-1",
                        step_id="step-1",
                        attempt_no=1,
                        slot_id="stage:implement",
                        route_id=_ROUTE_A,
                        reasoning_effort="low",
                        reserved_microusd=10,
                        status=status,
                    ),
                    now_us=_NOW_US + 4,
                )
                with self.assertRaises(WorkflowQuotaConflictError) as ctx_rel:
                    self.ledger.release_in_tx(conn, rid, now_us=_NOW_US + 5)
                self.assertEqual(ctx_rel.exception.code, ERR_QUOTA_RELEASE_CONFLICT)

            # S-P2-2: reserve_in_tx fails closed on all non-replayable statuses (including NULL reservation_id)
            for idx_st, (key, rid, status, set_ps) in enumerate(
                (
                    ("s-p2-2-ret-null", None, STATUS_RETAINED_UNCERTAIN, False),
                    ("s-p2-2-rel-null", None, STATUS_RELEASED, False),
                    ("s-p2-2-prel", "res-sp22-prel", STATUS_PENDING_RELEASE, False),
                    ("s-p2-2-inf", "res-sp22-inf", STATUS_DISPATCHED_INFLIGHT, False),
                    ("s-p2-2-pset", "res-sp22-pset", STATUS_DISPATCHED_INFLIGHT, True),
                )
            ):
                insert_route_reservation_in_tx(
                    conn,
                    RouteReservationSpec(
                        quota_idem_key=key,
                        reservation_id=rid,
                        run_id="run-p1-1",
                        lane_key="lane-1",
                        step_id="step-1",
                        attempt_no=1,
                        slot_id="stage:implement",
                        route_id=_ROUTE_A,
                        reasoning_effort="low",
                        reserved_microusd=5,
                        status=status,
                    ),
                    now_us=_NOW_US + 10 + idx_st,
                )
                if set_ps:
                    conn.execute(
                        "UPDATE workflow_route_reservations "
                        "SET status = 'pending_settle', actual_cost_microusd = 5 "
                        "WHERE quota_idem_key = ?",
                        (key,),
                    )
                with self.assertRaises(WorkflowQuotaConflictError) as ctx_st:
                    self.ledger.reserve_in_tx(
                        conn,
                        run_id="run-p1-1",
                        route_id=_ROUTE_A,
                        max_cost_microusd=5,
                        idempotency_key=key,
                        fence=_FENCE,
                    )
                self.assertEqual(ctx_st.exception.code, "QUOTA_IDEM_KEY_TERMINAL_OR_ACTIVE")
            # S-P3-1: settle_in_tx rejects pending_release
            with self.assertRaises(WorkflowQuotaConflictError) as ctx_set_pr:
                self.ledger.settle_in_tx(
                    conn, "res-sp22-prel", actual_cost_microusd=5, now_us=_NOW_US + 20
                )
            self.assertEqual(ctx_set_pr.exception.code, ERR_QUOTA_SETTLE_CONFLICT)

            # P1-3: SQLite CHECK constraint forbids pending_settle with NULL actual_cost_microusd
            bad_ps = RouteReservationSpec(
                quota_idem_key="p1-3-null-ps",
                reservation_id="res-p1-3-null-ps",
                run_id="run-p1-1",
                lane_key="lane-1",
                step_id="step-1",
                attempt_no=1,
                slot_id="stage:implement",
                route_id=_ROUTE_A,
                reasoning_effort="low",
                reserved_microusd=10,
                status=STATUS_PENDING_SETTLE,
            )
            with self.assertRaises(sqlite3.IntegrityError):
                insert_route_reservation_in_tx(conn, bad_ps, now_us=_NOW_US + 6)
        # S-P2-2: standalone reserve() on existing pending_reserve row fails closed with TRANSACTIONAL_RESERVE_REQUIRED
        with self.assertRaises(WorkflowPolicyError) as ctx_pend_res:
            self.ledger.reserve(
                idempotency_key="p1-2-pending", route_id=_ROUTE_A, max_cost_microusd=40
            )
        self.assertEqual(ctx_pend_res.exception.code, "TRANSACTIONAL_RESERVE_REQUIRED")

    def test_active_run_lease_epoch_and_step_fencing_local_and_external(self) -> None:
        self.ledger.mark_boot_reconciled(True)
        no_clock_ledger = SqliteQuotaLedger(self.store, clock=None)
        no_clock_ledger.mark_boot_reconciled(True)
        with self.store.write_tx() as conn:
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=5000, now_us=_NOW_US
            )
            conn.execute("UPDATE supervisor_meta SET current_epoch = 5 WHERE id = 1")
            _seed_run(conn, run_id="run-paused-f", status="paused")
            _seed_step(conn, run_id="run-paused-f")
            _seed_run(conn, run_id="run-exp-f", status="running")
            _seed_step(conn, run_id="run-exp-f")
            conn.execute(
                "UPDATE workflow_runs SET lease_expires_at_us = ? WHERE run_id = 'run-exp-f'",
                (_NOW_US - 1,),
            )
            _seed_run(conn, run_id="run-rev-f", status="running")
            _seed_step(conn, run_id="run-rev-f")
            conn.execute(
                "INSERT INTO workflow_lease_revocations (run_id, revoked_by, reason, revoked_at_us) "
                "VALUES ('run-rev-f', 'op-alice', 'revoked', ?)",
                (_NOW_US,),
            )
            _seed_run(conn, run_id="run-step-done", status="running")
            _seed_step(conn, run_id="run-step-done", status="completed")

            # Local reserve_in_tx fails closed on paused, expired, revoked, stale epoch, ineligible step
            with self.assertRaises(WorkflowPolicyError) as ctx_p:
                self.ledger.reserve_in_tx(
                    conn, run_id="run-paused-f", route_id=_ROUTE_A, max_cost_microusd=10, idempotency_key="f-p",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_p.exception.code, "RUN_NOT_RUNNING")
            with self.assertRaises(WorkflowLeaseError) as ctx_e:
                self.ledger.reserve_in_tx(
                    conn, run_id="run-exp-f", route_id=_ROUTE_A, max_cost_microusd=10, idempotency_key="f-e",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_e.exception.code, "LEASE_EXPIRED")
            with self.assertRaises(WorkflowLeaseError) as ctx_r:
                self.ledger.reserve_in_tx(
                    conn, run_id="run-rev-f", route_id=_ROUTE_A, max_cost_microusd=10, idempotency_key="f-r",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_r.exception.code, "LEASE_REVOKED")
            stale_ep_fence = ReservationFence(
                supervisor_epoch=4,
                step_id="step-1",
                attempt_no=1,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="stage:implement",
                reasoning_effort="low",
                spawn_seq=0,
            )
            with self.assertRaises(WorkflowStaleError):
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-1",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="f-ep",
                    fence=stale_ep_fence,
                )
            done_step_fence = ReservationFence(
                supervisor_epoch=5,
                step_id="step-1",
                attempt_no=1,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="stage:implement",
                reasoning_effort="low",
                spawn_seq=0,
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_st:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-step-done",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="f-st",
                    fence=done_step_fence,
                )
            self.assertEqual(ctx_st.exception.code, "STEP_NOT_ELIGIBLE_FOR_RESERVATION")
            # Default clock=None uses SystemClock() and rejects expired lease_expires_at_us=100
            _seed_run(conn, run_id="run-1970-exp", status="running")
            conn.execute(
                "UPDATE workflow_runs SET lease_expires_at_us = 100 WHERE run_id = 'run-1970-exp'"
            )
            with self.assertRaises(WorkflowLeaseError) as ctx_def_exp:
                no_clock_ledger.reserve_in_tx(
                    conn,
                    run_id="run-1970-exp",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="f-def-clock-exp",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_def_exp.exception.code, "LEASE_EXPIRED")
            # Happy path with valid clock, epoch, and step succeeds
            r_ok = self.ledger.reserve_in_tx(
                conn,
                run_id="run-1",
                route_id=_ROUTE_A,
                max_cost_microusd=10,
                idempotency_key="f-ok-clock",
                fence=ReservationFence(
                    supervisor_epoch=5,
                    step_id="step-1",
                    attempt_no=1,
                    lease_epoch=0,
                    lane_key="lane-1",
                    slot_id="stage:implement",
                    reasoning_effort="low",
                    spawn_seq=0,
                ),
            )
            self.assertTrue(r_ok.admitted)

        # External 3-step Tx 1 fence blocks BEFORE any remote reserve() call (paused & lane mismatch)
        ext = _FakeExternalQuotaLedger(self.store)
        tx1_wrong_lane = RouteReservationSpec(
            quota_idem_key="ext-tx1-wrong-lane",
            run_id="run-1",
            lane_key="lane-wrong",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=10,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_wl:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((tx1_wrong_lane,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=5,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_wl.exception.code, "STEP_NOT_ELIGIBLE_FOR_RESERVATION")
        self.assertEqual(ext.reserve_calls, [])
        tx1_paused = RouteReservationSpec(
            quota_idem_key="ext-tx1-paused",
            run_id="run-paused-f",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=10,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_t1:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((tx1_paused,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=5,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_t1.exception.code, "RUN_NOT_RUNNING")
        self.assertEqual(ext.reserve_calls, [])

        # External 3-step Tx 2 fence rejects mid-flight revocation and compensates cleanly!
        class _RevokingDuringReserveLedger(_FakeExternalQuotaLedger):
            def reserve(
                self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
            ) -> QuotaReservation:
                res = super().reserve(
                    idempotency_key=idempotency_key,
                    route_id=route_id,
                    max_cost_microusd=max_cost_microusd,
                )
                assert self.store is not None
                with self.store.write_tx() as c:
                    c.execute(
                        "INSERT INTO workflow_lease_revocations "
                        "(run_id, revoked_by, reason, revoked_at_us) "
                        "VALUES ('run-1', 'op-alice', 'mid-flight', ?)",
                        (_NOW_US,),
                    )
                return res

        rev_ext = _RevokingDuringReserveLedger(self.store)
        tx2_spec = RouteReservationSpec(
            quota_idem_key="ext-tx2-revoked",
            run_id="run-1",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=10,
        )
        with self.assertRaises(WorkflowLeaseError) as ctx_t2:
            execute_external_three_step_reserve(
                self.store,
                rev_ext,
                branch_candidate_intents=((tx2_spec,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=5,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_t2.exception.code, "LEASE_REVOKED")
        self.assertEqual(rev_ext.release_calls, ["ext_ext-tx2-revo"])


class OrchestratorRoutePickTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state_dir = Path(self._tmp.name) / "state"
        self.state_dir.mkdir(mode=0o700)
        self.clock = FakeClock(start_us=_NOW_US)
        self.store = open_workflow_store(self.state_dir, now_us=_NOW_US)
        self.addCleanup(self.store.close)
        self.lease_port = _FakeLeasePort()
        self.orch_actor = Principal(
            role=Role.ORCHESTRATOR, identifier="orch-alpha", channel="orchestrator_mcp"
        )
        self.policy = RoutePickPolicyEnvelope(
            workflow_plan_digest=_SHA_PLAN,
            route_pools_digest=_SHA_POOLS,
            selection_policy="orchestrator_pick_from_pool",
            default_efforts_by_route={_ROUTE_A: "medium", _ROUTE_B: "low"},
            max_efforts_by_route={_ROUTE_A: "high", _ROUTE_B: "medium"},
            catalog_supported_efforts_by_route={
                _ROUTE_A: frozenset({"low", "medium", "high"}),
                _ROUTE_B: frozenset({"low", "medium"}),
            },
            max_subagent_spawns=2,
        )
        with self.store.write_tx() as conn:
            conn.execute(
                "INSERT INTO workflow_daemon_sessions (daemon_incarnation, status, started_at_us) "
                "VALUES (?, 'active', ?)",
                (_DAEMON_INC, _NOW_US),
            )
            _seed_run(conn, run_id="run-orch", owner_principal="orch-alpha", owner_role="orchestrator")
            _seed_step(conn, run_id="run-orch", status="pending", attempt_no=0)
            _seed_run(conn, run_id="run-op", owner_principal="op-alice", owner_role="operator")
            _seed_step(conn, run_id="run-op", status="pending", attempt_no=0)
            _seed_run(conn, run_id="run-paused", status="paused", owner_principal="orch-alpha")

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_role_channel_and_ownership_refusals(self) -> None:
        target = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            candidate_route_id=_ROUTE_A,
        )
        for bad_actor in (
            Principal(role=Role.JOB, identifier="job-1", channel="orchestrator_mcp"),
            Principal(role=Role.OPERATOR, identifier="op-alice", channel="local_cli_attended"),
            Principal(role=Role.ORCHESTRATOR, identifier="orch-alpha", channel="dashboard_http"),
        ):
            with self.assertRaises(WorkflowAuthError) as ctx:
                submit_orchestrator_route_pick(
                    self.store,
                    self.lease_port,
                    self.clock,
                    bad_actor,
                    target=target,
                    policy=self.policy,
                    daemon_incarnation=_DAEMON_INC,
                )
            self.assertEqual(ctx.exception.code, ERR_FORBIDDEN_ROUTE_SELECTOR_ROLE)

        other_orch = Principal(
            role=Role.ORCHESTRATOR, identifier="orch-beta", channel="orchestrator_mcp"
        )
        with self.assertRaises(WorkflowAuthError) as ctx_owner:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                other_orch,
                target=target,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_owner.exception.code, ERR_FORBIDDEN_NOT_OWNER)

        op_target = RoutePickTarget(
            run_id="run-op",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            candidate_route_id=_ROUTE_A,
        )
        # Operator-owned without authorizer or denied -> refused
        for authz in (None, _FakeSubtreeAuthorizer(allowed=False)):
            with self.assertRaises(WorkflowAuthError) as ctx_op:
                submit_orchestrator_route_pick(
                    self.store,
                    self.lease_port,
                    self.clock,
                    self.orch_actor,
                    target=op_target,
                    policy=self.policy,
                    daemon_incarnation=_DAEMON_INC,
                    subtree_authorizer=authz,
                )
            self.assertEqual(ctx_op.exception.code, ERR_FORBIDDEN_NOT_OWNER)
        # Operator-owned with explicit subtree authorization -> admitted
        allow_authz = _FakeSubtreeAuthorizer(allowed=True)
        pick = submit_orchestrator_route_pick(
            self.store,
            self.lease_port,
            self.clock,
            self.orch_actor,
            target=op_target,
            policy=self.policy,
            daemon_incarnation=_DAEMON_INC,
            subtree_authorizer=allow_authz,
        )
        self.assertEqual(pick.picked_by, "orch-alpha")
        self.assertEqual(pick.candidate_reasoning_effort, "medium")
        self.assertEqual(len(allow_authz.calls), 1)

    def test_policy_pool_effort_step_fence_duplicate_and_cap(self) -> None:
        base_target = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            candidate_route_id=_ROUTE_A,
            candidate_reasoning_effort="high",
        )
        # Policy not enabled
        disabled_policy = RoutePickPolicyEnvelope(
            workflow_plan_digest=_SHA_PLAN,
            route_pools_digest=_SHA_POOLS,
            selection_policy="host_auto_fallback",
            default_efforts_by_route={_ROUTE_A: "medium"},
            max_efforts_by_route={_ROUTE_A: "high"},
            catalog_supported_efforts_by_route={_ROUTE_A: frozenset({"medium", "high"})},
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_pol:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=disabled_policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_pol.exception.code, ERR_ORCHESTRATOR_PICK_NOT_ENABLED)

        # Out-of-pool candidate
        t_pool = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            candidate_route_id="google:gemini-2.5-pro",
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_pool:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_pool,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_pool.exception.code, ERR_ROUTE_NOT_IN_POOL)

        # Over-cap effort
        t_eff = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            candidate_route_id=_ROUTE_B,
            candidate_reasoning_effort="high",
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_eff:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_eff,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_eff.exception.code, ERR_REASONING_EFFORT_EXCEEDS_CAP)

        # Non-running run
        t_paused = RoutePickTarget(
            run_id="run-paused",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            candidate_route_id=_ROUTE_A,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_nr:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_paused,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_nr.exception.code, "RUN_NOT_RUNNING")

        # Step mismatch & wrong attempt_no
        t_sm = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="wrong_stage",
            slot_id="stage:wrong_stage",
            attempt_no=1,
            candidate_route_id=_ROUTE_A,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_sm:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_sm,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_sm.exception.code, "ROUTE_PICK_STEP_MISMATCH")
        t_att = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=2,
            candidate_route_id=_ROUTE_A,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_att:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_att,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_att.exception.code, "ROUTE_PICK_STEP_STATE_INVALID")

        # Valid stage pick + first-pick-wins duplicate refusal
        recorded = submit_orchestrator_route_pick(
            self.store,
            self.lease_port,
            self.clock,
            self.orch_actor,
            target=base_target,
            policy=self.policy,
            daemon_incarnation=_DAEMON_INC,
        )
        self.assertEqual(recorded.picked_at_us, _NOW_US)
        with self.assertRaises(WorkflowPolicyError) as ctx_dup:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_dup.exception.code, ERR_DUPLICATE_ROUTE_PICK)

        # Subagent spawn_seq >= 1 requires leased step + current attempt + bounded spawn_seq
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'leased', attempt_no = 1 "
                "WHERE run_id = 'run-orch' AND step_id = 'step-1'"
            )
        t_sub_over = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="subagent:implement:helper",
            attempt_no=1,
            spawn_seq=3,
            candidate_route_id=_ROUTE_A,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_sub:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_sub_over,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_sub.exception.code, "ROUTE_PICK_SUBAGENT_STATE_INVALID")
        sub_pick = submit_orchestrator_route_pick(
            self.store,
            self.lease_port,
            self.clock,
            self.orch_actor,
            target=RoutePickTarget(
                run_id="run-orch",
                lane_key="lane-1",
                step_id="step-1",
                stage_id="implement",
                slot_id="subagent:implement:helper",
                attempt_no=1,
                spawn_seq=1,
                candidate_route_id=_ROUTE_B,
            ),
            policy=self.policy,
            daemon_incarnation=_DAEMON_INC,
        )
        self.assertEqual(sub_pick.spawn_seq, 1)

        # Verify events and refusal audit entries were logged
        with self.store.read_conn() as conn:
            evs = conn.execute(
                "SELECT event_type FROM workflow_event_log WHERE event_type = ?",
                (EVENT_ROUTE_PICK_RECORDED,),
            ).fetchall()
            self.assertEqual(len(evs), 2)
            refusals = conn.execute(
                "SELECT action FROM audit_log WHERE action = 'workflow.route_pick_refused'"
            ).fetchall()
            self.assertGreaterEqual(len(refusals), 5)

        # MAX_OPEN_ROUTE_PICKS_PER_RUN cap
        with self.store.write_tx() as conn:
            for idx in range(2, MAX_OPEN_ROUTE_PICKS_PER_RUN):
                conn.execute(
                    """
                    INSERT INTO workflow_route_picks (
                        run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq,
                        stage_id, daemon_incarnation, grant_generation,
                        workflow_plan_digest, route_pools_digest,
                        candidate_route_id, candidate_reasoning_effort,
                        picked_by, picked_at_us
                    ) VALUES (?, 'lane-1', 'step-1', 1, ?, 1, 'implement', ?, 1, ?, ?, ?, 'low', 'orch-alpha', ?)
                    """,
                    (
                        "run-orch",
                        f"subagent:implement:s{idx}",
                        _DAEMON_INC,
                        _SHA_PLAN,
                        _SHA_POOLS,
                        _ROUTE_A,
                        _NOW_US,
                    ),
                )
        t_cap = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="subagent:implement:overflow",
            attempt_no=1,
            spawn_seq=2,
            candidate_route_id=_ROUTE_A,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_cap:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_cap,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_cap.exception.code, ERR_ROUTE_PICK_LIMIT_EXCEEDED)

    def test_p1_5_trust_boundaries_degraded_semantics_slots_lease_revocation_and_snapshot(self) -> None:
        self.assertIsInstance(_FakeSubtreeAuthorizer(allowed=True), RunRoutePickAuthorizerPort)
        base_target = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            candidate_route_id=_ROUTE_A,
        )
        # Slot validation: malformed, control/bidi, wrong stage
        for bad_slot in ("", "evil\r\n\u202eslot", "branch:onlytwo", "unknown:implement"):
            with self.assertRaises(WorkflowSchemaError):
                validate_route_slot_id(bad_slot)
        t_wrong_stage = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:other_stage",
            attempt_no=1,
            candidate_route_id=_ROUTE_A,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_slot:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_wrong_stage,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_slot.exception.code, ERR_ROUTE_SLOT_MISMATCH)

        # Legacy semantics_version rejected
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET semantics_version = 'wave1-statechart-v1' WHERE run_id = 'run-orch'"
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_sem:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_sem.exception.code, "UNSUPPORTED_SEMANTICS_VERSION")

        # Restore semantics, test expired lease
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET semantics_version = 'wave2-statechart-v2', "
                "lease_expires_at_us = ? WHERE run_id = 'run-orch'",
                (_NOW_US - 1,),
            )
        with self.assertRaises(WorkflowLeaseError) as ctx_exp:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_exp.exception.code, "LEASE_EXPIRED")

        # Restore lease expiry, test workflow_lease_revocations
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_runs SET lease_expires_at_us = ? WHERE run_id = 'run-orch'",
                (_NOW_US + 60_000_000,),
            )
            conn.execute(
                "INSERT INTO workflow_lease_revocations (run_id, revoked_by, reason, revoked_at_us) "
                "VALUES ('run-orch', 'op-alice', 'revoked', ?)",
                (_NOW_US,),
            )
        with self.assertRaises(WorkflowLeaseError) as ctx_rev:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_rev.exception.code, "LEASE_REVOKED")

        # Clear revocation, test inactive daemon session
        with self.store.write_tx() as conn:
            conn.execute("DELETE FROM workflow_lease_revocations WHERE run_id = 'run-orch'")
            conn.execute(
                "UPDATE workflow_daemon_sessions SET status = 'clean_shutdown' WHERE daemon_incarnation = ?",
                (_DAEMON_INC,),
            )
        with self.assertRaises(WorkflowLeaseError) as ctx_sess:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_sess.exception.code, "DAEMON_SESSION_NOT_ACTIVE")

        # Reactivate session, test route_pools_digest mismatch against workflow_spec_snapshots
        wrong_rpd_policy = RoutePickPolicyEnvelope(
            workflow_plan_digest=_SHA_PLAN,
            route_pools_digest="f" * 64,
            selection_policy="orchestrator_pick_from_pool",
            default_efforts_by_route={_ROUTE_A: "medium"},
            max_efforts_by_route={_ROUTE_A: "high"},
            catalog_supported_efforts_by_route={_ROUTE_A: frozenset({"medium", "high"})},
        )
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_daemon_sessions SET status = 'active' WHERE daemon_incarnation = ?",
                (_DAEMON_INC,),
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_rpd:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=wrong_rpd_policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_rpd.exception.code, "ROUTE_POOLS_DIGEST_MISMATCH")

        # R2 P1-2: plan_json omitting route_pools_digest MUST fail closed
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = '{}' WHERE workflow_plan_digest = ?",
                (_SHA_PLAN,),
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_omit_rpd:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_omit_rpd.exception.code, "MISSING_RUN_PLAN_SNAPSHOT")

        # R2 P1-2: policy.workflow_plan_digest mismatch against workflow_runs rejected directly
        unknown_plan_policy = RoutePickPolicyEnvelope(
            workflow_plan_digest="9" * 64,
            route_pools_digest=_SHA_POOLS,
            selection_policy="orchestrator_pick_from_pool",
            default_efforts_by_route={_ROUTE_A: "medium"},
            max_efforts_by_route={_ROUTE_A: "high"},
            catalog_supported_efforts_by_route={_ROUTE_A: frozenset({"medium", "high"})},
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_unk_snap:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=unknown_plan_policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_unk_snap.exception.code, "WORKFLOW_PLAN_DIGEST_MISMATCH")

        # S-P2-4: empty effort "" and missing max_efforts_by_route fail closed (no silent fallback)
        t_empty_eff = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            candidate_route_id=_ROUTE_A,
            candidate_reasoning_effort="",
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_empty_eff:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_empty_eff,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_empty_eff.exception.code, ERR_REASONING_EFFORT_EXCEEDS_CAP)
        missing_max_policy = RoutePickPolicyEnvelope(
            workflow_plan_digest=_SHA_PLAN,
            route_pools_digest=_SHA_POOLS,
            selection_policy="orchestrator_pick_from_pool",
            default_efforts_by_route={_ROUTE_A: "medium"},
            max_efforts_by_route={},
            catalog_supported_efforts_by_route={_ROUTE_A: frozenset({"medium"})},
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_miss_max:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=missing_max_policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_miss_max.exception.code, ERR_REASONING_EFFORT_EXCEEDS_CAP)

        # Restore snapshot plan_json before testing spawn_seq/slot_id fencing (S-P2-4)
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = ? WHERE workflow_plan_digest = ?",
                (_default_test_plan_json(), _SHA_PLAN),
            )
        # S-P2-4: spawn_seq=0 with subagent: slot and spawn_seq>=1 with stage: slot both fail closed
        t_seq0_sub = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="subagent:implement:wrong",
            attempt_no=1,
            spawn_seq=0,
            candidate_route_id=_ROUTE_A,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_seq0_sub:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_seq0_sub,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_seq0_sub.exception.code, ERR_ROUTE_SLOT_MISMATCH)
        t_seq1_stage = RoutePickTarget(
            run_id="run-orch",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            spawn_seq=1,
            candidate_route_id=_ROUTE_A,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_seq1_stage:
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=t_seq1_stage,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_seq1_stage.exception.code, ERR_ROUTE_SLOT_MISMATCH)

        # S-P2-4: auth refusal with malformed actor/target sanitizes audit_log labels cleanly
        bad_actor_ctrl = Principal(
            role=Role.JOB, identifier="evil\r\nactor", channel="orchestrator_mcp"
        )
        t_bad_run = RoutePickTarget(
            run_id="",
            lane_key="lane-1",
            step_id="step-1",
            stage_id="implement",
            slot_id="stage:implement",
            attempt_no=1,
            candidate_route_id=_ROUTE_A,
        )
        with self.assertRaises(WorkflowAuthError):
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                bad_actor_ctrl,
                target=t_bad_run,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )
        with self.store.read_conn() as conn:
            san_row = conn.execute(
                "SELECT actor, target FROM audit_log "
                "WHERE action = 'workflow.route_pick_refused' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            self.assertEqual(san_row["actor"], "unknown")
            self.assertEqual(san_row["target"], "unknown/step-1")

        # .coord_degraded marker halts route pick
        (self.state_dir / ".coord_degraded").write_text("degraded", encoding="utf-8")
        with self.assertRaises(WorkflowDegradedError):
            submit_orchestrator_route_pick(
                self.store,
                self.lease_port,
                self.clock,
                self.orch_actor,
                target=base_target,
                policy=self.policy,
                daemon_incarnation=_DAEMON_INC,
            )


class ReservationLifecycleAndExternalThreeStepTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state_dir = Path(self._tmp.name) / "state"
        self.state_dir.mkdir(mode=0o700)
        self.clock = FakeClock(start_us=_NOW_US)
        self.store = open_workflow_store(self.state_dir, now_us=_NOW_US)
        self.addCleanup(self.store.close)
        self.ledger = SqliteQuotaLedger(self.store, clock=self.clock)
        self.ledger.mark_boot_reconciled(True)
        with self.store.write_tx() as conn:
            _seed_run(conn, run_id="run-disp")
            _seed_step(conn, run_id="run-disp")
            self.ledger.set_budget_limit_in_tx(conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=10_000, now_us=_NOW_US)
            self.ledger.set_budget_limit_in_tx(conn, budget_scope=f"route:{_ROUTE_B}", limit_microusd=10_000, now_us=_NOW_US)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_mark_dispatched_and_fail_fast_sibling_disposition(self) -> None:
        with self.store.write_tx() as conn:
            for key, rid, status in (
                ("k-unstarted", "res-unstarted", STATUS_RESERVED_UNSTARTED),
                ("k-inflight-measured", "res-measured", STATUS_RESERVED_UNSTARTED),
                ("k-inflight-unmeasured", "res-unmeasured", STATUS_RESERVED_UNSTARTED),
            ):
                insert_route_reservation_in_tx(
                    conn,
                    RouteReservationSpec(
                        quota_idem_key=key,
                        reservation_id=rid,
                        run_id="run-disp",
                        lane_key="lane-1",
                        step_id="step-1",
                        attempt_no=1,
                        slot_id="stage:implement",
                        route_id=_ROUTE_A,
                        reasoning_effort="medium",
                        reserved_microusd=100,
                        status=status,
                    ),
                    now_us=_NOW_US,
                )
            mark_reservation_dispatched_in_tx(conn, quota_idem_key="k-inflight-measured", now_us=_NOW_US + 1)
            mark_reservation_dispatched_in_tx(conn, quota_idem_key="k-inflight-unmeasured", now_us=_NOW_US + 1)
            with self.assertRaises(WorkflowPolicyError) as ctx_nd:
                mark_reservation_dispatched_in_tx(
                    conn, quota_idem_key="k-inflight-measured", now_us=_NOW_US + 2
                )
            self.assertEqual(ctx_nd.exception.code, "RESERVATION_NOT_UNSTARTED")

            # Transactional fail_fast disposition: release ONLY unstarted, settle measured, retain unmeasured
            summary = dispose_fail_fast_sibling_reservations_in_tx(
                conn,
                run_id="run-disp",
                lane_key="lane-1",
                step_id="step-1",
                measured_costs={"res-measured": 42},
                quota_ledger=self.ledger,
                now_us=_NOW_US + 5,
            )
            self.assertEqual(summary.released_count, 1)
            self.assertEqual(summary.settled_count, 1)
            self.assertEqual(summary.retained_uncertain_count, 1)
            statuses = {
                r["quota_idem_key"]: r["status"]
                for r in conn.execute(
                    "SELECT quota_idem_key, status FROM workflow_route_reservations"
                ).fetchall()
            }
            self.assertEqual(statuses["k-unstarted"], STATUS_RELEASED)
            self.assertEqual(statuses["k-inflight-measured"], STATUS_SETTLED)
            # R2 P2-1: boolean measured_costs in external path MUST fail closed
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="k-bool-cost",
                    reservation_id="res-bool-cost",
                    run_id="run-disp",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=100,
                    status=STATUS_DISPATCHED_INFLIGHT,
                ),
                now_us=_NOW_US + 6,
            )
            bad_costs: dict[str, int] = {"res-bool-cost": True}
            with self.assertRaises(WorkflowSchemaError):
                dispose_fail_fast_sibling_reservations_in_tx(
                    conn,
                    run_id="run-disp",
                    lane_key="lane-1",
                    step_id="step-1",
                    measured_costs=bad_costs,
                    quota_ledger=None,
                    now_us=_NOW_US + 7,
                )

    def test_terminal_disposition_all_four_statuses_and_external_modes(self) -> None:
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowSchemaError):
                dispose_run_reservations_on_terminal_in_tx(
                    conn, run_id="run-disp", terminal_status="running", now_us=_NOW_US
                )

        for idx, term_status in enumerate(("completed", "failed", "cancelled", "revoked")):
            run_id = f"run-term-{idx}"
            with self.store.write_tx() as conn:
                _seed_run(conn, run_id=run_id)
                _seed_step(conn, run_id=run_id)
                # Insert one open pick to verify invalidation
                conn.execute(
                    """
                    INSERT INTO workflow_route_picks (
                        run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq,
                        stage_id, daemon_incarnation, grant_generation,
                        workflow_plan_digest, route_pools_digest,
                        candidate_route_id, candidate_reasoning_effort,
                        picked_by, picked_at_us
                    ) VALUES (?, 'lane-1', 'step-1', 1, 'stage:implement', 0, 'implement', ?, 1, ?, ?, ?, 'low', 'orch-alpha', ?)
                    """,
                    (run_id, _DAEMON_INC, _SHA_PLAN, _SHA_POOLS, _ROUTE_A, _NOW_US),
                )
                for key, rid, status in (
                    (f"pr-{idx}", None, STATUS_PENDING_RESERVE),
                    (f"ru-{idx}", f"res-ru-{idx}", STATUS_RESERVED_UNSTARTED),
                    (f"di-m-{idx}", f"res-dim-{idx}", STATUS_DISPATCHED_INFLIGHT),
                    (f"prel-{idx}", f"res-prel-{idx}", STATUS_PENDING_RELEASE),
                    (f"pset-{idx}", f"res-pset-{idx}", STATUS_DISPATCHED_INFLIGHT),
                    (f"ret-{idx}", f"res-ret-{idx}", STATUS_RETAINED_UNCERTAIN),
                ):
                    insert_route_reservation_in_tx(
                        conn,
                        RouteReservationSpec(
                            quota_idem_key=key,
                            reservation_id=rid,
                            run_id=run_id,
                            lane_key="lane-1",
                            step_id="step-1",
                            attempt_no=1,
                            slot_id="stage:implement",
                            route_id=_ROUTE_A,
                            reasoning_effort="low",
                            reserved_microusd=50,
                            status=status,
                        ),
                        now_us=_NOW_US,
                    )
                conn.execute(
                    "UPDATE workflow_route_reservations "
                    "SET status = 'pending_settle', actual_cost_microusd = 30 "
                    "WHERE quota_idem_key = ?",
                    (f"pset-{idx}",),
                )
                # External path (quota_ledger=None) marks unstarted->pending_release & measured->pending_settle
                summary = dispose_run_reservations_on_terminal_in_tx(
                    conn,
                    run_id=run_id,
                    terminal_status=term_status,
                    measured_costs={f"di-m-{idx}": 25},
                    quota_ledger=None,
                    now_us=_NOW_US + 10,
                )
                self.assertEqual(summary.pending_reserve_keys, (f"pr-{idx}",))
                self.assertEqual(set(summary.pending_release_keys), {f"ru-{idx}", f"prel-{idx}"})
                self.assertEqual(set(summary.pending_settle_keys), {f"di-m-{idx}", f"pset-{idx}"})
                self.assertEqual(summary.retained_uncertain_count, 1)
                pick_row = conn.execute(
                    "SELECT invalidated_reason FROM workflow_route_picks WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                self.assertEqual(pick_row["invalidated_reason"], f"run_{term_status}")

    def test_external_three_step_success_fallback_and_unused_retirement(self) -> None:
        ext = _FakeExternalQuotaLedger(self.store)
        c1 = RouteReservationSpec(
            quota_idem_key="ext-c1",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=100,
        )
        c2 = RouteReservationSpec(
            quota_idem_key="ext-c2",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=100,
        )
        c3 = RouteReservationSpec(
            quota_idem_key="ext-c3",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=100,
        )
        # c1 refused -> c2 admitted -> c3 retired unused in Tx 2
        ext.reserve_responses["ext-c1"] = QuotaReservation(admitted=False, reason="exhausted")

        finalized = execute_external_three_step_reserve(
            self.store,
            ext,
            branch_candidate_intents=((c1, c2, c3),),
            finalize_in_tx=lambda conn, recs: recs,
            clock=self.clock,
            expected_supervisor_epoch=1,
            expected_lease_epoch=0,
        )
        self.assertTrue(ext.saw_unlocked_db_during_remote)
        self.assertEqual(len(finalized), 1)
        self.assertEqual(finalized[0].quota_idem_key, "ext-c2")
        with self.store.read_conn() as conn:
            rows = {
                r["quota_idem_key"]: (r["status"], r["reservation_id"])
                for r in conn.execute(
                    "SELECT quota_idem_key, status, reservation_id FROM workflow_route_reservations"
                ).fetchall()
            }
        self.assertEqual(rows["ext-c1"], (STATUS_RELEASED, None))
        self.assertEqual(rows["ext-c2"][0], STATUS_RESERVED_UNSTARTED)
        self.assertEqual(rows["ext-c3"], (STATUS_RELEASED, None))

    def test_external_three_step_failure_compensation_and_r8_conflict_rules(self) -> None:
        ext = _FakeExternalQuotaLedger(self.store)
        b1 = RouteReservationSpec(
            quota_idem_key="fan-b1",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="branch:implement:b1",
            branch_id="b1",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=100,
        )
        b2 = RouteReservationSpec(
            quota_idem_key="fan-b2",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="branch:implement:b2",
            branch_id="b2",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=100,
        )
        b3 = RouteReservationSpec(
            quota_idem_key="fan-b3",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="branch:implement:b3",
            branch_id="b3",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=100,
        )
        # b2 exhausts -> raises ERR_ROUTE_QUOTA_EXHAUSTED -> compensates b1 and retires b3
        ext.reserve_responses["fan-b2"] = QuotaReservation(admitted=False, reason="exhausted")
        with self.assertRaises(WorkflowPolicyError) as ctx_exh:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((b1,), (b2,), (b3,)),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_exh.exception.code, ERR_ROUTE_QUOTA_EXHAUSTED)
        with self.store.read_conn() as conn:
            statuses = {
                r["quota_idem_key"]: r["status"]
                for r in conn.execute(
                    "SELECT quota_idem_key, status FROM workflow_route_reservations"
                ).fetchall()
            }
        self.assertEqual(statuses["fan-b1"], STATUS_RELEASED)
        self.assertEqual(statuses["fan-b2"], STATUS_RELEASED)
        self.assertEqual(statuses["fan-b3"], STATUS_RELEASED)

        # Direct compensation test covering transient release error, conflict error,
        # and all 4 in_flight_intent recovery outcomes (admitted->released, refused->released,
        # transient->stays pending_reserve, conflict->retained_uncertain).
        ext2 = _FakeExternalQuotaLedger(self.store)
        with self.store.write_tx() as conn:
            for key, rid, status in (
                ("acq-trans", "res-trans", STATUS_RESERVED_UNSTARTED),
                ("acq-conf", "res-conf", STATUS_RESERVED_UNSTARTED),
                ("inf-admit", None, STATUS_PENDING_RESERVE),
                ("inf-refuse", None, STATUS_PENDING_RESERVE),
                ("inf-trans", None, STATUS_PENDING_RESERVE),
                ("inf-conf", None, STATUS_PENDING_RESERVE),
            ):
                insert_route_reservation_in_tx(
                    conn,
                    RouteReservationSpec(
                        quota_idem_key=key,
                        reservation_id=rid,
                        run_id="run-disp",
                        lane_key="lane-1",
                        step_id="step-1",
                        attempt_no=1,
                        slot_id="stage:implement",
                        route_id=_ROUTE_A,
                        reasoning_effort="low",
                        reserved_microusd=10,
                        status=status,
                    ),
                    now_us=_NOW_US,
                )
        ext2.release_errors["res-trans"] = TimeoutError("rpc timeout")
        ext2.release_errors["res-conf"] = WorkflowQuotaConflictError(
            ERR_QUOTA_RELEASE_CONFLICT, "already settled"
        )
        ext2.reserve_responses["inf-refuse"] = QuotaReservation(admitted=False, reason="no_cap")
        ext2.reserve_responses["inf-trans"] = TimeoutError("network blip")
        ext2.reserve_responses["inf-conf"] = WorkflowQuotaConflictError(
            ERR_QUOTA_RELEASE_CONFLICT, "terminal conflict"
        )

        def _spec(k: str) -> RouteReservationSpec:
            return RouteReservationSpec(
                quota_idem_key=k,
                run_id="run-disp",
                lane_key="lane-1",
                step_id="step-1",
                attempt_no=1,
                slot_id="stage:implement",
                route_id=_ROUTE_A,
                reasoning_effort="low",
                reserved_microusd=10,
            )

        compensate_external_reservations_non_lossy(
            self.store,
            ext2,
            external_acquired=(
                ExternalReservationRecord("acq-trans", "res-trans", "run-disp", "lane-1", "step-1", _ROUTE_A, 10),
                ExternalReservationRecord("acq-conf", "res-conf", "run-disp", "lane-1", "step-1", _ROUTE_A, 10),
            ),
            pending_intents=(),
            in_flight_intent=(
                _spec("inf-admit"),
                _spec("inf-refuse"),
                _spec("inf-trans"),
                _spec("inf-conf"),
            ),
            now_us=_NOW_US + 20,
        )
        with self.store.read_conn() as conn:
            st_map = {
                r["quota_idem_key"]: r["status"]
                for r in conn.execute(
                    "SELECT quota_idem_key, status FROM workflow_route_reservations "
                    "WHERE quota_idem_key LIKE 'acq-%' OR quota_idem_key LIKE 'inf-%'"
                ).fetchall()
            }
            ev_types = [
                r["event_type"]
                for r in conn.execute("SELECT event_type FROM workflow_event_log").fetchall()
            ]
        self.assertEqual(st_map["acq-trans"], STATUS_PENDING_RELEASE)
        self.assertEqual(st_map["acq-conf"], STATUS_RETAINED_UNCERTAIN)
        self.assertEqual(st_map["inf-admit"], STATUS_RELEASED)
        self.assertEqual(st_map["inf-refuse"], STATUS_RELEASED)
        self.assertEqual(st_map["inf-trans"], STATUS_PENDING_RESERVE)
        self.assertEqual(st_map["inf-conf"], STATUS_RETAINED_UNCERTAIN)
        self.assertIn(EVENT_QUOTA_RELEASE_DEFERRED, ev_types)
        self.assertIn(EVENT_QUOTA_TERMINAL_CONFLICT, ev_types)

        # Also exercise compensate_external_reservations_non_lossy when external_acquired is empty
        compensate_external_reservations_non_lossy(
            self.store,
            ext2,
            external_acquired=(),
            pending_intents=(),
            in_flight_intent=(),
            now_us=_NOW_US + 21,
        )

    def test_p1_4_journaling_failure_compensation_malformed_id_and_p2_2_validation(self) -> None:
        # P2-2: validate compute_quota_idem_key, insert_route_reservation_in_tx, execute_external_three_step_reserve
        key_ok = compute_quota_idem_key(
            run_id="run-disp",
            step_id="step-1",
            slot_id="subagent:implement:sub1",
            branch_id="b1",
            subagent_id="sub1",
            spawn_seq=1,
            dispatch_nonce="nonce-p2",
            route_id=_ROUTE_A,
        )
        self.assertEqual(len(key_ok), 64)
        bad_effort_spec = RouteReservationSpec(
            quota_idem_key="p2-bad-eff",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="subagent:implement:sub1",
            subagent_id="sub1",
            route_id=_ROUTE_A,
            reasoning_effort="ultra",
            reserved_microusd=10,
        )
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowSchemaError):
                insert_route_reservation_in_tx(conn, bad_effort_spec, now_us=_NOW_US)

        ext = _FakeExternalQuotaLedger(self.store)
        with self.assertRaises(WorkflowSchemaError):
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=(),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        bad_init_spec = RouteReservationSpec(
            quota_idem_key="p2-bad-init",
            reservation_id="res-already",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=10,
            status=STATUS_RESERVED_UNSTARTED,
        )
        with self.assertRaises(WorkflowSchemaError):
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((bad_init_spec,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )

        # P1-4(b): malformed (admitted=True, reservation_id=None) fences to retained_uncertain
        malformed_spec = RouteReservationSpec(
            quota_idem_key="p1-4-malformed",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=50,
        )
        ext.reserve_responses["p1-4-malformed"] = QuotaReservation(
            admitted=True, reservation_id=None, reserved_microusd=50
        )
        with self.assertRaises(WorkflowQuotaConflictError):
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((malformed_spec,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        with self.store.read_conn() as conn:
            row_mal = conn.execute(
                "SELECT status FROM workflow_route_reservations WHERE quota_idem_key = 'p1-4-malformed'"
            ).fetchone()
            self.assertEqual(row_mal["status"], STATUS_RETAINED_UNCERTAIN)

        # P1-4(b) inside _recover_inflight_intent_external
        mal_inf_spec = RouteReservationSpec(
            quota_idem_key="p1-4-inf-mal",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=50,
        )
        with self.store.write_tx() as conn:
            insert_route_reservation_in_tx(conn, mal_inf_spec, now_us=_NOW_US)
        # R2 P1-1: non-opaque reservation_id (with whitespace/newline) fenced to retained_uncertain
        ext.reserve_responses["p1-4-inf-mal"] = QuotaReservation(
            admitted=True, reservation_id="bad id\n", reserved_microusd=50
        )
        compensate_external_reservations_non_lossy(
            self.store,
            ext,
            external_acquired=(),
            pending_intents=(),
            in_flight_intent=(mal_inf_spec,),
            now_us=_NOW_US + 1,
        )
        with self.store.read_conn() as conn:
            row_inf_mal = conn.execute(
                "SELECT status FROM workflow_route_reservations WHERE quota_idem_key = 'p1-4-inf-mal'"
            ).fetchone()
            self.assertEqual(row_inf_mal["status"], STATUS_RETAINED_UNCERTAIN)

        # R2 P1-1: _recover_inflight_intent_external refuses to clobber already-settled row
        settled_inf_spec = RouteReservationSpec(
            quota_idem_key="r2-settled-inf",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=50,
        )
        with self.store.write_tx() as conn:
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="r2-settled-inf",
                    reservation_id="res-already-set",
                    run_id="run-disp",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=50,
                    status=STATUS_DISPATCHED_INFLIGHT,
                ),
                now_us=_NOW_US,
            )
            conn.execute(
                "UPDATE workflow_route_reservations "
                "SET status = 'settled', actual_cost_microusd = 50 "
                "WHERE quota_idem_key = 'r2-settled-inf'"
            )
        ext.reserve_responses["r2-settled-inf"] = QuotaReservation(
            admitted=True, reservation_id="ext_r2_settled", reserved_microusd=50
        )
        rel_before = len(ext.release_calls)
        compensate_external_reservations_non_lossy(
            self.store,
            ext,
            external_acquired=(),
            pending_intents=(),
            in_flight_intent=(settled_inf_spec,),
            now_us=_NOW_US + 1,
        )
        self.assertEqual(len(ext.release_calls), rel_before)

        # R2 P1-1: concurrent transition to settled before Step 2 journaling MUST NOT clobber settled
        class _SettlingExternalLedger(_FakeExternalQuotaLedger):
            def reserve(
                self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
            ) -> QuotaReservation:
                res = super().reserve(
                    idempotency_key=idempotency_key,
                    route_id=route_id,
                    max_cost_microusd=max_cost_microusd,
                )
                assert self.store is not None
                with self.store.write_tx() as c:
                    c.execute(
                        "UPDATE workflow_route_reservations "
                        "SET status = 'settled', reservation_id = ?, actual_cost_microusd = 40 "
                        "WHERE quota_idem_key = ?",
                        (res.reservation_id, idempotency_key),
                    )
                return res

        set_ext = _SettlingExternalLedger(self.store)
        jfail_spec = RouteReservationSpec(
            quota_idem_key="p1-4-journal-fail",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=50,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_jm:
            execute_external_three_step_reserve(
                self.store,
                set_ext,
                branch_candidate_intents=((jfail_spec,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_jm.exception.code, "RESERVATION_JOURNAL_MISMATCH")
        self.assertEqual(set_ext.release_calls, [])
        with self.store.read_conn() as conn:
            st_set = conn.execute(
                "SELECT status FROM workflow_route_reservations WHERE quota_idem_key = 'p1-4-journal-fail'"
            ).fetchone()
            self.assertEqual(st_set["status"], STATUS_SETTLED)

        # P1-4(a): when row stays pending_reserve and finalize_in_tx fails, compensation releases it
        rel_ext = _FakeExternalQuotaLedger(self.store)
        fin_fail_spec = RouteReservationSpec(
            quota_idem_key="p1-4-fin-fail",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=50,
        )

        def _boom(conn: sqlite3.Connection, recs: tuple[ExternalReservationRecord, ...]) -> None:
            raise RuntimeError("finalize crash")

        with self.assertRaises(RuntimeError):
            execute_external_three_step_reserve(
                self.store,
                rel_ext,
                branch_candidate_intents=((fin_fail_spec,),),
                finalize_in_tx=_boom,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        # S-P3-2: duplicate external reservation_id fenced to retained_uncertain in 3-step,
        # in-flight recovery, and compensation without aborting
        with self.store.write_tx() as conn:
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="dup-holder",
                    reservation_id="res-dup-shared",
                    run_id="run-disp",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=10,
                    status=STATUS_RESERVED_UNSTARTED,
                ),
                now_us=_NOW_US + 4,
            )
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="dup-inf",
                    reservation_id=None,
                    run_id="run-disp",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=10,
                    status=STATUS_PENDING_RESERVE,
                ),
                now_us=_NOW_US + 4,
            )
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="dup-comp",
                    reservation_id=None,
                    run_id="run-disp",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=10,
                    status=STATUS_PENDING_RESERVE,
                ),
                now_us=_NOW_US + 4,
            )
        dup_ext = _FakeExternalQuotaLedger(self.store)
        dup_ext.reserve_responses["dup-3step"] = QuotaReservation(
            admitted=True, reservation_id="res-dup-shared", reserved_microusd=10
        )
        dup_ext.reserve_responses["dup-inf"] = QuotaReservation(
            admitted=True, reservation_id="res-dup-shared", reserved_microusd=10
        )
        dup_3step_spec = RouteReservationSpec(
            quota_idem_key="dup-3step",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=10,
        )
        with self.assertRaises(WorkflowQuotaConflictError) as ctx_dup3:
            execute_external_three_step_reserve(
                self.store,
                dup_ext,
                branch_candidate_intents=((dup_3step_spec,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_dup3.exception.code, "DUPLICATE_EXTERNAL_RESERVATION_ID")
        dup_inf_spec = RouteReservationSpec(
            quota_idem_key="dup-inf",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=10,
        )
        compensate_external_reservations_non_lossy(
            self.store,
            dup_ext,
            external_acquired=(
                ExternalReservationRecord(
                    "dup-comp", "res-dup-shared", "run-disp", "lane-1", "step-1", _ROUTE_A, 10
                ),
            ),
            pending_intents=(),
            in_flight_intent=(dup_inf_spec,),
            now_us=_NOW_US + 6,
        )
        # S-P3-2: _fence_terminal_conflict_in_tx skips audit when row is already released
        with self.store.write_tx() as conn:
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="already-rel-conf",
                    reservation_id="res-already-rel-conf",
                    run_id="run-disp",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=10,
                    status=STATUS_RELEASED,
                ),
                now_us=_NOW_US + 7,
            )
        dup_ext.release_errors["res-already-rel-conf"] = WorkflowQuotaConflictError(
            ERR_QUOTA_RELEASE_CONFLICT, "conflict"
        )
        from oc_workflow.quota_ledger import _attempt_external_release

        _attempt_external_release(
            self.store,
            dup_ext,
            quota_idem_key="already-rel-conf",
            reservation_id="res-already-rel-conf",
            run_id="run-disp",
            lane_key="lane-1",
            step_id="step-1",
            now_us=_NOW_US + 8,
        )
        with self.store.read_conn() as conn:
            dup_sts = {
                r["quota_idem_key"]: r["status"]
                for r in conn.execute(
                    "SELECT quota_idem_key, status FROM workflow_route_reservations "
                    "WHERE quota_idem_key IN ('dup-3step', 'dup-inf', 'dup-comp', 'already-rel-conf')"
                ).fetchall()
            }
        self.assertEqual(dup_sts["dup-3step"], STATUS_RETAINED_UNCERTAIN)
        self.assertEqual(dup_sts["dup-inf"], STATUS_RETAINED_UNCERTAIN)
        self.assertEqual(dup_sts["dup-comp"], STATUS_RETAINED_UNCERTAIN)
        self.assertEqual(dup_sts["already-rel-conf"], STATUS_RELEASED)

        self.assertEqual(rel_ext.release_calls, ["ext_p1-4-fin-fai"])


class BootReconciliationAndStagingRequeueTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state_dir = Path(self._tmp.name) / "state"
        self.state_dir.mkdir(mode=0o700)
        self.clock = FakeClock(start_us=_NOW_US)
        self.store = open_workflow_store(self.state_dir, now_us=_NOW_US)
        self.addCleanup(self.store.close)
        with self.store.write_tx() as conn:
            _seed_run(conn, run_id="run-boot")
            _seed_step(conn, run_id="run-boot")
            conn.execute("UPDATE supervisor_meta SET current_epoch = 3 WHERE id = 1")

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_boot_reconcile_path_a_sqlite_and_stale_epoch(self) -> None:
        ledger = SqliteQuotaLedger(self.store, clock=self.clock)
        with self.store.write_tx() as conn:
            for key, rid, status, actual in (
                ("ba-pr", None, STATUS_PENDING_RESERVE, None),
                ("ba-ru", "res-ba-ru", STATUS_RESERVED_UNSTARTED, None),
                ("ba-prel", "res-ba-prel", STATUS_PENDING_RELEASE, None),
                ("ba-di", "res-ba-di", STATUS_DISPATCHED_INFLIGHT, None),
                ("ba-pset", "res-ba-pset", STATUS_PENDING_SETTLE, 77),
            ):
                insert_route_reservation_in_tx(
                    conn,
                    RouteReservationSpec(
                        quota_idem_key=key,
                        reservation_id=rid,
                        run_id="run-boot",
                        lane_key="lane-1",
                        step_id="step-1",
                        attempt_no=1,
                        slot_id="stage:implement",
                        route_id=_ROUTE_A,
                        reasoning_effort="low",
                        reserved_microusd=100,
                        status=STATUS_DISPATCHED_INFLIGHT if actual is not None else status,
                    ),
                    now_us=_NOW_US,
                )
                if actual is not None:
                    conn.execute(
                        "UPDATE workflow_route_reservations "
                        "SET status = 'pending_settle', actual_cost_microusd = ? "
                        "WHERE quota_idem_key = ?",
                        (actual, key),
                    )
        # Stale epoch rejected before lifting barrier
        with self.assertRaises(WorkflowStaleError):
            reconcile_route_reservations_on_boot(
                self.store, ledger, supervisor_epoch=2, now_us=_NOW_US + 1
            )
        self.assertFalse(ledger.boot_reconciled)

        # S-P2-3: under-reported workflow_quota_budgets.settled_microusd is reconciled on boot
        with self.store.write_tx() as conn:
            ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=1000, now_us=_NOW_US
            )
            ledger.set_budget_limit_in_tx(
                conn, budget_scope="run:run-boot", limit_microusd=1000, now_us=_NOW_US
            )
            conn.execute(
                "UPDATE workflow_quota_budgets SET settled_microusd = 0 "
                "WHERE budget_scope IN (?, 'run:run-boot')",
                (f"route:{_ROUTE_A}",),
            )
            conn.execute(
                "INSERT INTO workflow_route_reservations ("
                "quota_idem_key, reservation_id, run_id, lane_key, step_id, attempt_no, "
                "slot_id, spawn_seq, route_id, reasoning_effort, reserved_microusd, "
                "status, actual_cost_microusd, created_at_us"
                ") VALUES ("
                "'ba-pre-settled', 'res-ba-pre-set', 'run-boot', 'lane-1', 'step-1', 1, "
                "'stage:implement', 0, ?, 'low', 100, 'settled', 123, ?"
                ")",
                (_ROUTE_A, _NOW_US),
            )

        report = reconcile_route_reservations_on_boot(
            self.store, ledger, supervisor_epoch=3, now_us=_NOW_US + 2
        )
        self.assertIsInstance(report, BootQuotaReconcileReport)
        self.assertTrue(report.barrier_lifted)
        self.assertTrue(ledger.boot_reconciled)
        self.assertEqual(report.settled_count, 1)
        self.assertEqual(report.released_count, 3)
        self.assertEqual(report.retained_uncertain_count, 1)
        self.assertEqual(report.remaining_pending_reserve_count, 0)
        with self.store.read_conn() as conn:
            b_totals = {
                r["budget_scope"]: int(r["settled_microusd"])
                for r in conn.execute(
                    "SELECT budget_scope, settled_microusd FROM workflow_quota_budgets"
                ).fetchall()
            }
        self.assertEqual(b_totals[f"route:{_ROUTE_A}"], 200)
        self.assertEqual(b_totals["run:run-boot"], 200)
        # Second boot reconcile is idempotent when budgets are already reconciled
        report2 = reconcile_route_reservations_on_boot(
            self.store, ledger, supervisor_epoch=3, now_us=_NOW_US + 3
        )
        self.assertTrue(report2.barrier_lifted)
        self.assertEqual(report2.settled_count, 0)

    def test_boot_reconcile_path_b_external_lock_free_and_barrier_rules(self) -> None:
        ext = _FakeExternalQuotaLedger(self.store)
        with self.store.write_tx() as conn:
            for key, rid, status, actual in (
                ("pb-pr-admit", None, STATUS_PENDING_RESERVE, None),
                ("pb-pr-refuse", None, STATUS_PENDING_RESERVE, None),
                ("pb-pr-trans", None, STATUS_PENDING_RESERVE, None),
                ("pb-pr-conf", None, STATUS_PENDING_RESERVE, None),
                ("pb-di", "res-pb-di", STATUS_DISPATCHED_INFLIGHT, None),
                ("pb-rel-ok", "res-pb-rel-ok", STATUS_RESERVED_UNSTARTED, None),
                ("pb-rel-trans", "res-pb-rel-trans", STATUS_PENDING_RELEASE, None),
                ("pb-rel-conf", "res-pb-rel-conf", STATUS_PENDING_RELEASE, None),
                ("pb-set-ok", "res-pb-set-ok", STATUS_PENDING_SETTLE, 55),
                ("pb-set-trans", "res-pb-set-trans", STATUS_PENDING_SETTLE, 66),
                ("pb-set-conf", "res-pb-set-conf", STATUS_PENDING_SETTLE, 77),
            ):
                insert_route_reservation_in_tx(
                    conn,
                    RouteReservationSpec(
                        quota_idem_key=key,
                        reservation_id=rid,
                        run_id="run-boot",
                        lane_key="lane-1",
                        step_id="step-1",
                        attempt_no=1,
                        slot_id="stage:implement",
                        route_id=_ROUTE_A,
                        reasoning_effort="low",
                        reserved_microusd=100,
                        status=STATUS_DISPATCHED_INFLIGHT if actual is not None else status,
                    ),
                    now_us=_NOW_US,
                )
                if actual is not None:
                    conn.execute(
                        "UPDATE workflow_route_reservations "
                        "SET status = 'pending_settle', actual_cost_microusd = ? "
                        "WHERE quota_idem_key = ?",
                        (actual, key),
                    )
        ext.reserve_responses["pb-pr-refuse"] = QuotaReservation(admitted=False, reason="none")
        ext.reserve_responses["pb-pr-trans"] = TimeoutError("transient reserve")
        ext.reserve_responses["pb-pr-conf"] = WorkflowQuotaConflictError(
            ERR_QUOTA_RELEASE_CONFLICT, "conflict"
        )
        ext.release_errors["res-pb-rel-trans"] = TimeoutError("transient release")
        ext.release_errors["res-pb-rel-conf"] = WorkflowQuotaConflictError(
            ERR_QUOTA_RELEASE_CONFLICT, "already settled"
        )
        ext.settle_errors["res-pb-set-trans"] = TimeoutError("transient settle")
        ext.settle_errors["res-pb-set-conf"] = WorkflowQuotaConflictError(
            ERR_QUOTA_SETTLE_CONFLICT, "already released"
        )

        # First pass: pb-pr-trans stays pending_reserve -> barrier_lifted MUST be False
        rep1 = reconcile_route_reservations_on_boot(
            self.store, ext, supervisor_epoch=3, now_us=_NOW_US + 10
        )
        self.assertTrue(ext.saw_unlocked_db_during_remote)
        self.assertFalse(rep1.barrier_lifted)
        self.assertEqual(rep1.remaining_pending_reserve_count, 1)
        self.assertEqual(rep1.settled_count, 1)
        self.assertEqual(rep1.deferred_release_count, 1)
        self.assertEqual(rep1.deferred_settle_count, 1)
        self.assertEqual(rep1.retained_uncertain_count, 4)

        # Verify deferred settle event was logged
        with self.store.read_conn() as conn:
            evs = {
                r["event_type"]
                for r in conn.execute("SELECT event_type FROM workflow_event_log").fetchall()
            }
            self.assertIn(EVENT_QUOTA_SETTLE_DEFERRED, evs)

        # Second pass with stale epoch -> P1-7 raises WorkflowStaleError BEFORE any RPC!
        ext.reserve_responses["pb-pr-trans"] = QuotaReservation(
            admitted=True, reservation_id="res-pb-pr-trans", reserved_microusd=100
        )
        calls_before = len(ext.reserve_calls)
        with self.assertRaises(WorkflowStaleError):
            reconcile_route_reservations_on_boot(
                self.store, ext, supervisor_epoch=2, now_us=_NOW_US + 20
            )
        self.assertEqual(len(ext.reserve_calls), calls_before)

        # P1-4(b) in Path B: malformed (admitted=True, reservation_id=None) -> retained_uncertain
        with self.store.write_tx() as conn:
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="pb-pr-malformed",
                    reservation_id=None,
                    run_id="run-boot",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=100,
                    status=STATUS_PENDING_RESERVE,
                ),
                now_us=_NOW_US + 21,
            )
        ext.reserve_responses["pb-pr-malformed"] = QuotaReservation(
            admitted=True, reservation_id=None, reserved_microusd=100
        )

        # S-P2-1: transient release error on reserved_unstarted transitions to pending_release
        # (NOT left in reserved_unstarted), and S-P3-2 duplicate external reservation_id is fenced
        with self.store.write_tx() as conn:
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="pb-ru-trans",
                    reservation_id="res-pb-ru-trans",
                    run_id="run-boot",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=100,
                    status=STATUS_RESERVED_UNSTARTED,
                ),
                now_us=_NOW_US + 22,
            )
            insert_route_reservation_in_tx(
                conn,
                RouteReservationSpec(
                    quota_idem_key="pb-pr-dup",
                    reservation_id=None,
                    run_id="run-boot",
                    lane_key="lane-1",
                    step_id="step-1",
                    attempt_no=1,
                    slot_id="stage:implement",
                    route_id=_ROUTE_A,
                    reasoning_effort="low",
                    reserved_microusd=100,
                    status=STATUS_PENDING_RESERVE,
                ),
                now_us=_NOW_US + 23,
            )
        ext.release_errors["res-pb-ru-trans"] = TimeoutError("transient ru release")
        ext.reserve_responses["pb-pr-dup"] = QuotaReservation(
            admitted=True, reservation_id="res-pb-ru-trans", reserved_microusd=100
        )

        # Third pass with live epoch -> pb-pr-trans drains, pb-pr-malformed & pb-pr-dup retained,
        # and pb-ru-trans moves durably to pending_release -> barrier lifts!
        rep2 = reconcile_route_reservations_on_boot(
            self.store, ext, supervisor_epoch=3, now_us=_NOW_US + 30
        )
        self.assertTrue(rep2.barrier_lifted)
        self.assertEqual(rep2.remaining_pending_reserve_count, 0)
        self.assertEqual(rep2.retained_uncertain_count, 2)
        with self.store.read_conn() as conn:
            ru_st = conn.execute(
                "SELECT status FROM workflow_route_reservations WHERE quota_idem_key = 'pb-ru-trans'"
            ).fetchone()
            self.assertEqual(ru_st["status"], STATUS_PENDING_RELEASE)
            dup_st = conn.execute(
                "SELECT status FROM workflow_route_reservations WHERE quota_idem_key = 'pb-pr-dup'"
            ).fetchone()
            self.assertEqual(dup_st["status"], STATUS_RETAINED_UNCERTAIN)

        # P1-7 & S-P2-1 mid-flight epoch bump during RPC -> all fenced updates return False, barrier stays closed
        class _EpochBumpingLedger(_FakeExternalQuotaLedger):
            def reserve(
                self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
            ) -> QuotaReservation:
                assert self.store is not None
                with self.store.write_tx() as c:
                    c.execute("UPDATE supervisor_meta SET current_epoch = 4 WHERE id = 1")
                return super().reserve(
                    idempotency_key=idempotency_key,
                    route_id=route_id,
                    max_cost_microusd=max_cost_microusd,
                )

        bump_ext = _EpochBumpingLedger(self.store)
        bump_ext.reserve_responses["pb-bump-refuse"] = QuotaReservation(admitted=False, reason="no")
        bump_ext.release_errors["res-bump-rel-def"] = TimeoutError("deferred")
        bump_ext.release_errors["res-bump-rel-conf"] = WorkflowQuotaConflictError(
            ERR_QUOTA_RELEASE_CONFLICT, "conflict"
        )
        bump_ext.settle_errors["res-bump-set-def"] = TimeoutError("deferred")
        with self.store.write_tx() as conn:
            conn.execute("DELETE FROM workflow_route_reservations")
            for idx_b, (key, rid, status, actual) in enumerate(
                (
                    ("pb-bump-admit", None, STATUS_PENDING_RESERVE, None),
                    ("pb-bump-refuse", None, STATUS_PENDING_RESERVE, None),
                    ("pb-bump-ru", "res-bump-ru", STATUS_RESERVED_UNSTARTED, None),
                    ("pb-bump-di", "res-bump-di", STATUS_DISPATCHED_INFLIGHT, None),
                    ("pb-bump-rel-ok", "res-bump-rel-ok", STATUS_PENDING_RELEASE, None),
                    ("pb-bump-rel-def", "res-bump-rel-def", STATUS_PENDING_RELEASE, None),
                    ("pb-bump-rel-conf", "res-bump-rel-conf", STATUS_PENDING_RELEASE, None),
                    ("pb-bump-set-ok", "res-bump-set-ok", STATUS_PENDING_SETTLE, 10),
                    ("pb-bump-set-def", "res-bump-set-def", STATUS_PENDING_SETTLE, 20),
                )
            ):
                insert_route_reservation_in_tx(
                    conn,
                    RouteReservationSpec(
                        quota_idem_key=key,
                        reservation_id=rid,
                        run_id="run-boot",
                        lane_key="lane-1",
                        step_id="step-1",
                        attempt_no=1,
                        slot_id="stage:implement",
                        route_id=_ROUTE_A,
                        reasoning_effort="low",
                        reserved_microusd=100,
                        status=STATUS_DISPATCHED_INFLIGHT if actual is not None else status,
                    ),
                    now_us=_NOW_US + 35 + idx_b,
                )
                if actual is not None:
                    conn.execute(
                        "UPDATE workflow_route_reservations "
                        "SET status = 'pending_settle', actual_cost_microusd = ? "
                        "WHERE quota_idem_key = ?",
                        (actual, key),
                    )
        rep_bump = reconcile_route_reservations_on_boot(
            self.store, bump_ext, supervisor_epoch=3, now_us=_NOW_US + 50
        )
        self.assertFalse(rep_bump.barrier_lifted)
        self.assertEqual(rep_bump.released_count, 0)
        self.assertEqual(rep_bump.settled_count, 0)
        self.assertEqual(rep_bump.retained_uncertain_count, 0)
        self.assertEqual(rep_bump.deferred_release_count, 0)
        self.assertEqual(rep_bump.deferred_settle_count, 0)
        self.assertEqual(rep_bump.remaining_pending_reserve_count, 2)

    def test_p1_3_boot_reconcilers_fail_closed_on_null_pending_settle_cost(self) -> None:
        # Simulate a legacy pre-CHECK workflow_route_reservations row with pending_settle + NULL cost
        with self.store.write_tx() as conn:
            conn.execute("PRAGMA ignore_check_constraints = ON")
            conn.execute(
                """
                INSERT INTO workflow_route_reservations (
                    quota_idem_key, reservation_id, run_id, lane_key, step_id,
                    attempt_no, slot_id, spawn_seq, route_id, reasoning_effort,
                    reserved_microusd, status, actual_cost_microusd, created_at_us
                ) VALUES (
                    'null-ps-a', 'res-null-a', 'run-boot', 'lane-1', 'step-1',
                    1, 'stage:implement', 0, ?, 'low', 90, 'pending_settle', NULL, ?
                )
                """,
                (_ROUTE_A, _NOW_US),
            )
            conn.execute("PRAGMA ignore_check_constraints = OFF")
        ledger = SqliteQuotaLedger(self.store, clock=self.clock)
        rep_a = reconcile_route_reservations_on_boot(
            self.store, ledger, supervisor_epoch=3, now_us=_NOW_US + 1
        )
        self.assertEqual(rep_a.settled_count, 0)
        self.assertEqual(rep_a.retained_uncertain_count, 1)

        with self.store.write_tx() as conn:
            conn.execute("PRAGMA ignore_check_constraints = ON")
            conn.execute(
                """
                INSERT INTO workflow_route_reservations (
                    quota_idem_key, reservation_id, run_id, lane_key, step_id,
                    attempt_no, slot_id, spawn_seq, route_id, reasoning_effort,
                    reserved_microusd, status, actual_cost_microusd, created_at_us
                ) VALUES (
                    'null-ps-b', 'res-null-b', 'run-boot', 'lane-1', 'step-1',
                    1, 'stage:implement', 0, ?, 'low', 90, 'pending_settle', NULL, ?
                )
                """,
                (_ROUTE_A, _NOW_US),
            )
            conn.execute("PRAGMA ignore_check_constraints = OFF")
        ext = _FakeExternalQuotaLedger(self.store)
        rep_b = reconcile_route_reservations_on_boot(
            self.store, ext, supervisor_epoch=3, now_us=_NOW_US + 2
        )
        self.assertEqual(rep_b.settled_count, 0)
        self.assertEqual(rep_b.retained_uncertain_count, 1)
        self.assertEqual(ext.settle_calls, [])

    def test_requeue_staging_failed_entry_direct_and_boot_wiring(self) -> None:
        op = Principal(role=Role.OPERATOR, identifier="op-alice", channel="local_cli_attended")
        qsvc = WorkflowQueueService(self.store, clock=lambda: _NOW_US)
        qsvc.set_worker_concurrency_limit(
            op, worker_target="worker-a", max_concurrent_runs=2, max_concurrent_lanes=4
        )
        scope = EffectiveTargetScope(
            target_selector="worker-a",
            bound_targets=("worker-a",),
            allow_remote_workers=True,
        )
        params = {
            "base_commit_sha": "1" * 40,
            "instance_name": "inst-queue-1",
            "repo_id": "repo-1",
            "task_brief_md": "brief",
            "task_title": "title",
        }
        e_clean = qsvc.enqueue(
            op,
            workflow_id="builtin/wf-q1",
            workflow_plan_digest=_SHA_PLAN,
            spec_digest=_SHA_SPEC,
            run_parameters=params,
            target_scope=scope,
            worker_target="worker-a",
        )
        e_blocked = qsvc.enqueue(
            op,
            workflow_id="builtin/wf-q2",
            workflow_plan_digest=_SHA_PLAN,
            spec_digest=_SHA_SPEC,
            run_parameters={**params, "instance_name": "inst-queue-2"},
            target_scope=scope,
            worker_target="worker-a",
            blockers=(
                WorkflowBlocker(
                    blocker_id="blk-1",
                    source="manual",
                    summary="waiting on dependency",
                    created_by="op-alice",
                    created_by_role="operator",
                ),
            ),
        )
        with self.store.write_tx() as conn:
            # P1-6: invalid reason rejected
            with self.assertRaises(WorkflowSchemaError):
                requeue_staging_failed_entry_in_tx(
                    conn, run_id="run-unlinked", reason="   ", now_us=_NOW_US
                )
            # No linked entry -> None
            self.assertIsNone(
                requeue_staging_failed_entry_in_tx(
                    conn, run_id="run-unlinked", reason="boot", now_us=_NOW_US
                )
            )
            # P1-6: live running run with steps CANNOT be staging-requeued
            conn.execute(
                "UPDATE workflow_run_queue SET status = 'dispatched', dispatched_run_id = 'run-boot' "
                "WHERE queue_id = ?",
                (e_blocked.queue_id,),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_left:
                requeue_staging_failed_entry_in_tx(
                    conn, run_id="run-boot", reason="staging_fail", now_us=_NOW_US + 1
                )
            self.assertEqual(ctx_left.exception.code, "RUN_LEFT_ADMITTED_STAGING")

            # Seed an admitted_staging run (zero steps/lanes) for e_blocked to test blocked restore
            _seed_run(conn, run_id="run-blk", status="admitted_staging")
            conn.execute(
                "UPDATE workflow_run_queue SET status = 'dispatched', dispatched_run_id = 'run-blk' "
                "WHERE queue_id = ?",
                (e_blocked.queue_id,),
            )
            re_blk = requeue_staging_failed_entry_in_tx(
                conn, run_id="run-blk", reason="staging_fail", now_us=_NOW_US + 5
            )
            assert re_blk is not None
            self.assertEqual(re_blk.status, "blocked")
            self.assertIsNone(re_blk.dispatched_run_id)

            # Seed an admitted_staging run linked to e_clean and boot WorkflowRestartController
            _seed_run(conn, run_id="run-staging-crash", status="admitted_staging")
            conn.execute(
                "UPDATE workflow_run_queue SET status = 'dispatched', dispatched_run_id = 'run-staging-crash' "
                "WHERE queue_id = ?",
                (e_clean.queue_id,),
            )

        ctrl = WorkflowRestartController(
            store=self.store,
            staging=WorkflowStagingManager(self.state_dir),
            lease_port=InMemoryWorkflowLeasePort(_DAEMON_INC),
            clock=self.clock,
        )
        boot_res = ctrl.boot_workflow_engine()
        self.assertIn("run-staging-crash", boot_res.failed_staging_run_ids)
        with self.store.read_conn() as conn:
            q_row = conn.execute(
                "SELECT status, dispatched_run_id FROM workflow_run_queue WHERE queue_id = ?",
                (e_clean.queue_id,),
            ).fetchone()
            self.assertEqual(q_row["status"], "queued")
            self.assertIsNone(q_row["dispatched_run_id"])


class Wave2DR3ExternalCeilingsFencesAndProductionAdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state_dir = Path(self._tmp.name) / "state"
        self.state_dir.mkdir(mode=0o700)
        self.clock = FakeClock(start_us=_NOW_US)
        self.store = open_workflow_store(self.state_dir, now_us=_NOW_US)
        self.addCleanup(self.store.close)
        self.ledger = SqliteQuotaLedger(self.store, clock=self.clock)
        self.ledger.mark_boot_reconciled(True)
        with self.store.write_tx() as conn:
            _seed_run(conn, run_id="run-r3", max_route_spend_microusd=200)
            _seed_step(conn, run_id="run-r3", attempt_no=0)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_p2_1_external_tx1_and_tx2_ceilings_and_p2_2_mandatory_fences_and_clock(self) -> None:
        ext = _FakeExternalQuotaLedger(self.store)
        spec_a = RouteReservationSpec(
            quota_idem_key="r3-a1",
            run_id="run-r3",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=120,
        )
        # P2-2: invalid clock & invalid ReservationFence fail closed
        bad_clock: object = None
        with self.assertRaises(WorkflowSchemaError) as ctx_clk:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((spec_a,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=bad_clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_clk.exception.code, "INVALID_CLOCK_PORT")

        with self.store.write_tx() as conn:
            bad_fence: object = "not-a-fence"
            with self.assertRaises(WorkflowSchemaError) as ctx_bf:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r3",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="r3-bf",
                    fence=bad_fence,
                )
            self.assertEqual(ctx_bf.exception.code, "INVALID_RESERVATION_FENCE")
            # Wrong attempt_no & wrong lease_epoch fail closed locally
            wrong_attempt = ReservationFence(
                supervisor_epoch=1,
                step_id="step-1",
                attempt_no=2,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="stage:implement",
                reasoning_effort="low",
                spawn_seq=0,
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_wa:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r3",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="r3-wa",
                    fence=wrong_attempt,
                )
            self.assertEqual(ctx_wa.exception.code, "STEP_NOT_ELIGIBLE_FOR_RESERVATION")
            wrong_le = ReservationFence(
                supervisor_epoch=1,
                step_id="step-1",
                attempt_no=1,
                lease_epoch=9,
                lane_key="lane-1",
                slot_id="stage:implement",
                reasoning_effort="low",
                spawn_seq=0,
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_wle:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r3",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="r3-wle",
                    fence=wrong_le,
                )
            self.assertEqual(ctx_wle.exception.code, "STEP_NOT_ELIGIBLE_FOR_RESERVATION")

        # P2-2: wrong lease_epoch in external Tx 1 fails closed with 0 external calls
        with self.assertRaises(WorkflowPolicyError) as ctx_ext_le:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((spec_a,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=7,
            )
        self.assertEqual(ctx_ext_le.exception.code, "STEP_NOT_ELIGIBLE_FOR_RESERVATION")
        self.assertEqual(ext.reserve_calls, [])

        # P2-1: missing route budget fails closed in Tx 1 with 0 external calls
        with self.assertRaises(WorkflowPolicyError) as ctx_mrb:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((spec_a,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_mrb.exception.code, "MISSING_ROUTE_BUDGET")
        self.assertEqual(ext.reserve_calls, [])

        # Seed route budgets: _ROUTE_A limit 100 (too small for 120), _ROUTE_B limit 1000
        with self.store.write_tx() as conn:
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=100, now_us=_NOW_US
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_B}", limit_microusd=1000, now_us=_NOW_US
            )

        # P2-1: route ceiling exceeded across all candidates fails closed in Tx 1 (0 external calls)
        with self.assertRaises(WorkflowPolicyError) as ctx_rexh:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((spec_a,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_rexh.exception.code, ERR_ROUTE_QUOTA_EXHAUSTED)
        self.assertEqual(ext.reserve_calls, [])

        # P2-1: locally-exhausted primary candidate (routeA cap=100 < 120) is filtered in Tx 1,
        # so external reserve() is NEVER called on routeA and fallback to routeB succeeds cleanly!
        spec_b_fb = RouteReservationSpec(
            quota_idem_key="r3-fb-b",
            run_id="run-r3",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=50,
        )
        fb_res = execute_external_three_step_reserve(
            self.store,
            ext,
            branch_candidate_intents=((spec_a, spec_b_fb),),
            finalize_in_tx=lambda conn, recs: recs,
            clock=self.clock,
            expected_supervisor_epoch=1,
            expected_lease_epoch=0,
        )
        self.assertEqual(len(fb_res), 1)
        self.assertEqual(fb_res[0].route_id, _ROUTE_B)
        self.assertEqual(ext.reserve_calls, [("r3-fb-b", _ROUTE_B, 50)])
        with self.store.write_tx() as conn:
            conn.execute("DELETE FROM workflow_route_reservations WHERE quota_idem_key = 'r3-fb-b'")
        ext.reserve_calls.clear()

        # P2-2: leased step (attempt_no=1, lease_epoch=1) accepts fence.attempt_no=1 and rejects fence.attempt_no=2
        with self.store.write_tx() as conn:
            _seed_run(conn, run_id="run-r3-leased", max_route_spend_microusd=500)
            _seed_step(conn, run_id="run-r3-leased", status="leased", attempt_no=1, lease_epoch=1)
            leased_ok = self.ledger.reserve_in_tx(
                conn,
                run_id="run-r3-leased",
                route_id=_ROUTE_B,
                max_cost_microusd=10,
                idempotency_key="r3-leased-ok",
                fence=ReservationFence(
                    supervisor_epoch=1,
                    step_id="step-1",
                    attempt_no=1,
                    lease_epoch=1,
                    lane_key="lane-1",
                    slot_id="stage:implement",
                    reasoning_effort="low",
                    spawn_seq=0,
                ),
            )
            self.assertTrue(leased_ok.admitted)
            bad_leased_fence = ReservationFence(
                supervisor_epoch=1,
                step_id="step-1",
                attempt_no=2,
                lease_epoch=1,
                lane_key="lane-1",
                slot_id="stage:implement",
                reasoning_effort="low",
                spawn_seq=0,
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_wl_att:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r3-leased",
                    route_id=_ROUTE_B,
                    max_cost_microusd=10,
                    idempotency_key="r3-leased-bad",
                    fence=bad_leased_fence,
                )
            self.assertEqual(ctx_wl_att.exception.code, "STEP_NOT_ELIGIBLE_FOR_RESERVATION")

        # P2-1: multi-branch run cap exceeded (120 + 120 > 200) fails closed in Tx 1 (0 external calls)
        spec_b1 = RouteReservationSpec(
            quota_idem_key="r3-b1",
            run_id="run-r3",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="branch:implement:b1",
            branch_id="b1",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=120,
        )
        spec_b2 = RouteReservationSpec(
            quota_idem_key="r3-b2",
            run_id="run-r3",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="branch:implement:b2",
            branch_id="b2",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=120,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_run_exh:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((spec_b1,), (spec_b2,)),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_run_exh.exception.code, ERR_ROUTE_QUOTA_EXHAUSTED)
        self.assertEqual(ext.reserve_calls, [])

        # P2-1: concurrent spend between Tx 1 and Tx 2 triggers Tx 2 exhaustion + non-lossy compensation
        class _ConcurrentSpendLedger(_FakeExternalQuotaLedger):
            def reserve(
                self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
            ) -> QuotaReservation:
                res = super().reserve(
                    idempotency_key=idempotency_key,
                    route_id=route_id,
                    max_cost_microusd=max_cost_microusd,
                )
                assert self.store is not None
                with self.store.write_tx() as c:
                    insert_route_reservation_in_tx(
                        c,
                        RouteReservationSpec(
                            quota_idem_key="r3-concurrent-spend",
                            reservation_id="res-r3-concurrent",
                            run_id="run-r3",
                            lane_key="lane-1",
                            step_id="step-1",
                            attempt_no=1,
                            slot_id="stage:implement",
                            route_id=_ROUTE_B,
                            reasoning_effort="low",
                            reserved_microusd=150,
                            status=STATUS_RESERVED_UNSTARTED,
                        ),
                        now_us=_NOW_US + 1,
                    )
                return res

        conc_ext = _ConcurrentSpendLedger(self.store)
        spec_tx2 = RouteReservationSpec(
            quota_idem_key="r3-tx2-exh",
            run_id="run-r3",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=120,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_tx2:
            execute_external_three_step_reserve(
                self.store,
                conc_ext,
                branch_candidate_intents=((spec_tx2,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_tx2.exception.code, ERR_ROUTE_QUOTA_EXHAUSTED)
        self.assertEqual(conc_ext.release_calls, ["ext_r3-tx2-exh"])

    def test_p2_3_production_admission_paths_persist_max_route_spend_microusd(self) -> None:
        from oc_workflow.builtin_pipeline import (
            BUILTIN_PRD_DELIVERY_PIPELINE_GUIDE_MD,
            BUILTIN_PRD_DELIVERY_PIPELINE_V2_TOML,
            compile_builtin_prd_delivery_pipeline,
            compile_builtin_prd_delivery_pipeline_v2,
        )
        from oc_workflow.builtin_supervisor import compile_builtin_firstmate_supervisor
        from oc_workflow.controller_adapter import (
            Wave2AdmissionOptions,
            make_wave2_statechart_admit_fn,
        )
        from oc_workflow.engine import WorkflowEngine, _insert_admitted_run_in_tx
        from oc_workflow.ports import LaneCaps, WorkflowRunLeaseGrant
        from oc_workflow.queue import WorkflowQueueService
        from oc_workflow.statechart_v2 import (
            InMemoryStageRouteCatalog,
            StageRouteCatalogEntry,
            build_wave2c_offline_catalog,
            compile_wave2_statechart_plan,
        )
        from oc_workflow.supervisor import _persist_supervision_run_in_tx, admit_supervision_run

        # Unit coverage of compute_signed_lease_spend_ceiling & resolve_admitted_max_route_spend_microusd
        self.assertEqual(
            compute_signed_lease_spend_ceiling(
                route_kind="synthetic",
                autonomy="nudge_bounded",
                lease_caps={"decisions_caps": {"max_spend_microusd": 500}},
                plan_worst_case_spend_microusd=900,
            ),
            0,
        )
        self.assertEqual(
            compute_signed_lease_spend_ceiling(
                route_kind="live",
                autonomy="observe_only",
                lease_caps={},
                plan_worst_case_spend_microusd=900,
            ),
            0,
        )
        self.assertEqual(
            compute_signed_lease_spend_ceiling(
                route_kind="live",
                autonomy="nudge_bounded",
                lease_caps={"decisions_caps": {"max_spend_microusd": 250}},
                plan_worst_case_spend_microusd=900,
            ),
            900,
        )
        self.assertEqual(
            compute_signed_lease_spend_ceiling(
                route_kind="live",
                autonomy="nudge_bounded",
                lease_caps={"decisions_caps": {"max_spend_microusd": 250}},
            ),
            250,
        )
        with self.assertRaises(WorkflowSchemaError):
            compute_signed_lease_spend_ceiling(
                route_kind="live",
                autonomy="nudge_bounded",
                lease_caps={"decisions_caps": {"max_spend_microusd": True}},
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_bad_rk:
            compute_signed_lease_spend_ceiling(
                route_kind="bogus",
                autonomy="nudge_bounded",
                lease_caps={},
            )
        self.assertEqual(ctx_bad_rk.exception.code, "INVALID_LEASE_ENVELOPE")
        with self.assertRaises(WorkflowPolicyError) as ctx_bad_aut:
            compute_signed_lease_spend_ceiling(
                route_kind="live",
                autonomy="unrestricted",
                lease_caps={},
            )
        self.assertEqual(ctx_bad_aut.exception.code, "INVALID_LEASE_ENVELOPE")
        self.assertEqual(
            resolve_admitted_max_route_spend_microusd(
                explicit_cap=None,
                lease_caps={"max_route_spend_microusd": 420},
                approved_ceiling=500,
            ),
            420,
        )
        self.assertEqual(
            resolve_admitted_max_route_spend_microusd(
                explicit_cap=420,
                lease_caps={"max_route_spend_microusd": 420},
                approved_ceiling=500,
            ),
            420,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_mm:
            resolve_admitted_max_route_spend_microusd(
                explicit_cap=450,
                lease_caps={"max_route_spend_microusd": 420},
                approved_ceiling=500,
            )
        self.assertEqual(ctx_mm.exception.code, "RUN_SPEND_CAP_MISMATCH")
        with self.assertRaises(WorkflowPolicyError) as ctx_over_exp:
            resolve_admitted_max_route_spend_microusd(
                explicit_cap=501,
                lease_caps={},
                approved_ceiling=500,
            )
        self.assertEqual(ctx_over_exp.exception.code, "RUN_SPEND_CAP_EXCEEDS_LEASE")
        with self.assertRaises(WorkflowPolicyError) as ctx_over_ex:
            resolve_admitted_max_route_spend_microusd(
                explicit_cap=None,
                lease_caps={"max_route_spend_microusd": 501},
                approved_ceiling=500,
            )
        self.assertEqual(ctx_over_ex.exception.code, "RUN_SPEND_CAP_EXCEEDS_LEASE")
        self.assertEqual(
            resolve_admitted_max_route_spend_microusd(
                explicit_cap=None, lease_caps={}, approved_ceiling=0
            ),
            0,
        )

        op = Principal(role=Role.OPERATOR, identifier="op-alice", channel="local_cli_attended")
        lease_port = InMemoryWorkflowLeasePort(_DAEMON_INC)
        staging = WorkflowStagingManager(self.state_dir)
        with self.store.write_tx() as conn:
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=10_000, now_us=_NOW_US
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope="route:synthetic:local-crew-v1", limit_microusd=10_000, now_us=_NOW_US
            )
            conn.execute(
                "INSERT OR IGNORE INTO workflow_daemon_sessions "
                "(daemon_incarnation, status, started_at_us) VALUES (?, 'active', ?)",
                (_DAEMON_INC, _NOW_US),
            )

        # 1. WorkflowEngine.admit_run_operator_cli -> synthetic $0 plan rejects non-zero explicit_cap
        wf_plan = compile_builtin_prd_delivery_pipeline()
        engine = WorkflowEngine(
            store=self.store,
            staging=staging,
            lease_port=lease_port,
            clock=self.clock,
            daemon_incarnation=_DAEMON_INC,
            boot_barrier_completed=True,
        )
        import hashlib
        from oc_workflow.canonical import canonical_json_str, compute_run_parameters_digest

        eng_params = {
            "base_commit_sha": "1" * 40,
            "instance_name": "inst-eng-r3",
            "repo_id": "repo-1",
            "task_brief_md": "brief",
            "task_title": "title",
        }
        limits_digest = hashlib.sha256(
            canonical_json_str(wf_plan.limits_snapshot).encode("utf-8")
        ).hexdigest()
        disp = OperatorDisplayConfirmation(
            workflow_plan_digest=wf_plan.workflow_plan_digest,
            spec_digest=wf_plan.spec_digest,
            reachable_effects=wf_plan.reachable_effects,
            route_kind=wf_plan.route_kind,
            run_parameters_digest=compute_run_parameters_digest(eng_params),
            limits_digest=limits_digest,
            confirmed_by=op.identifier,
            confirmed_at_us=_NOW_US,
        )
        skill_bytes = BUILTIN_PRD_DELIVERY_PIPELINE_GUIDE_MD.encode("utf-8")
        with self.assertRaises(WorkflowPolicyError) as ctx_syn_eng:
            engine.admit_run_operator_cli(
                op,
                plan=wf_plan,
                skill_bytes=skill_bytes,
                run_parameters=eng_params,
                requested_ttl_us=60_000_000,
                display_confirmation=disp,
                autonomy=wf_plan.spec.autonomy,
                max_route_spend_microusd=500,
            )
        self.assertEqual(ctx_syn_eng.exception.code, "RUN_SPEND_CAP_EXCEEDS_LEASE")

        eng_syn_run_id = engine.admit_run_operator_cli(
            op,
            plan=wf_plan,
            skill_bytes=BUILTIN_PRD_DELIVERY_PIPELINE_GUIDE_MD.encode("utf-8"),
            run_parameters=eng_params,
            requested_ttl_us=60_000_000,
            display_confirmation=disp,
            autonomy=wf_plan.spec.autonomy,
        )
        with self.store.read_conn() as conn:
            row_syn = conn.execute(
                "SELECT max_route_spend_microusd, lease_caps_json FROM workflow_runs WHERE run_id = ?",
                (eng_syn_run_id,),
            ).fetchone()
            self.assertEqual(int(row_syn["max_route_spend_microusd"]), 0)
            self.assertEqual(json.loads(str(row_syn["lease_caps_json"]))["max_route_spend_microusd"], 0)

        # Metered live Wave 1 grant (decisions=600): rejects 601, tightens to 500 and enforces it
        live_params = {**eng_params, "instance_name": "inst-eng-live-r4"}
        live_grant = WorkflowRunLeaseGrant(
            run_id="run-eng-live-r4",
            workflow_id=wf_plan.workflow_id,
            spec_digest=wf_plan.spec_digest,
            workflow_plan_digest=wf_plan.workflow_plan_digest,
            route_kind="live",
            semantics_version=wf_plan.semantics_version,
            instance_name="inst-eng-live-r4",
            run_parameters_digest=compute_run_parameters_digest(live_params),
            lease_request_id="lr-eng-live-r4",
            grant_generation=99,
            daemon_incarnation=_DAEMON_INC,
            issued_at_us=_NOW_US,
            expires_at_us=_NOW_US + 60_000_000,
            owner_principal=op.identifier,
            owner_role="operator",
            autonomy="nudge_bounded",
            effective_target_scope=wf_plan.effective_scope,
            allowed_orchestrator_signals=frozenset(),
            lane_caps=LaneCaps(max_turns=10, max_review_rounds=2, max_spawns=1),
            nudge_caps_json="{}",
            decisions_caps_json=json.dumps({"max_spend_microusd": 600}),
            blind_check_caps_json=json.dumps({"max_spend_microusd": 0}),
            revoked=False,
            boottime_expires_at_us=1_060_000_000,
            boot_id=self.clock.boot_id(),
        )
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as ctx_live_over:
                _insert_admitted_run_in_tx(
                    conn,
                    plan=wf_plan,
                    grant=live_grant,
                    actor=op,
                    params=live_params,
                    params_digest=live_grant.run_parameters_digest,
                    autonomy="nudge_bounded",
                    survives_restart=True,
                    now_us=_NOW_US,
                    max_route_spend_microusd=601,
                )
            self.assertEqual(ctx_live_over.exception.code, "RUN_SPEND_CAP_EXCEEDS_LEASE")
            _insert_admitted_run_in_tx(
                conn,
                plan=wf_plan,
                grant=live_grant,
                actor=op,
                params=live_params,
                params_digest=live_grant.run_parameters_digest,
                autonomy="nudge_bounded",
                survives_restart=True,
                now_us=_NOW_US,
                max_route_spend_microusd=500,
            )
            conn.execute(
                "UPDATE workflow_runs SET status = 'running' WHERE run_id = ?",
                (live_grant.run_id,),
            )
            _seed_step(
                conn, run_id=live_grant.run_id, state_name="implement_and_review", attempt_no=0
            )
            row_eng = conn.execute(
                "SELECT max_route_spend_microusd, lease_caps_json FROM workflow_runs WHERE run_id = ?",
                (live_grant.run_id,),
            ).fetchone()
            self.assertEqual(int(row_eng["max_route_spend_microusd"]), 500)
            self.assertEqual(json.loads(str(row_eng["lease_caps_json"]))["max_route_spend_microusd"], 500)
            # Reserve 400 succeeds on fresh pending step (attempt_no=0 -> fence.attempt_no=1), 501 refused
            fence_eng = ReservationFence(
                supervisor_epoch=1,
                step_id="step-1",
                attempt_no=1,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="stage:implement_and_review",
                reasoning_effort="low",
                spawn_seq=0,
            )
            r_eng_ok = self.ledger.reserve_in_tx(
                conn,
                run_id=live_grant.run_id,
                route_id="synthetic:local-crew-v1",
                max_cost_microusd=400,
                idempotency_key="eng-ok",
                fence=fence_eng,
            )
            self.assertTrue(r_eng_ok.admitted)
            r_eng_over = self.ledger.reserve_in_tx(
                conn,
                run_id=live_grant.run_id,
                route_id="synthetic:local-crew-v1",
                max_cost_microusd=501,
                idempotency_key="eng-over",
                fence=fence_eng,
            )
            self.assertFalse(r_eng_over.admitted)
            self.assertEqual(r_eng_over.reason, "run_budget_exhausted")

        # 2. controller_adapter.make_wave2_statechart_admit_fn -> synthetic rejects non-zero; live tightens to 300
        qsvc = WorkflowQueueService(self.store, clock=lambda: _NOW_US)
        qsvc.set_worker_concurrency_limit(
            op, worker_target="workstation", max_concurrent_runs=4, max_concurrent_lanes=8
        )
        w2_syn_plan = compile_builtin_prd_delivery_pipeline_v2()
        ca_params = {
            "base_commit_sha": "2" * 40,
            "instance_name": "inst-ca-r3",
            "repo_id": "repo-1",
            "task_brief_md": "brief",
            "task_title": "title",
        }
        syn_admit_fn = make_wave2_statechart_admit_fn(
            self.store,
            actor=op,
            plan=w2_syn_plan,
            inputs=ca_params,
            autonomy=w2_syn_plan.autonomy,
            task_inputs_provenance="operator_input",
            daemon_incarnation=_DAEMON_INC,
            options=Wave2AdmissionOptions(max_route_spend_microusd=300),
        )
        ca_syn_req = w2_syn_plan.build_lease_request(
            run_id="run-ca-syn-r4",
            instance_name="inst-ca-r3",
            owner_principal=op.identifier,
            owner_role="operator",
            inputs=ca_params,
            run_parameters_digest=compute_run_parameters_digest(ca_params),
            task_inputs_provenance="operator_input",
        )
        boot_id = self.clock.boot_id()
        with self.assertRaises(WorkflowPolicyError) as ctx_ca_syn:
            syn_admit_fn(
                request_id="lr-ca-syn-r4",
                req=ca_syn_req,
                issued_at_us=_NOW_US,
                grant_expires_at_us=_NOW_US + 60_000_000,
                grant_boottime_expires_at_us=1_060_000_000,
                boot_id=boot_id,
            )
        self.assertEqual(ctx_ca_syn.exception.code, "RUN_SPEND_CAP_EXCEEDS_LEASE")

        base_cat = build_wave2c_offline_catalog()
        scout_base = base_cat.get_route("synthetic:scout-v2")
        assert scout_base is not None
        live_cat = InMemoryStageRouteCatalog(
            list(base_cat._entries.values())
            + [
                StageRouteCatalogEntry(
                    route_id=_ROUTE_A,
                    capability=scout_base.capability,
                    egress_kind="live_upstream",
                    provider_egress_tier="external",
                    supported_reasoning_efforts=scout_base.supported_reasoning_efforts,
                    estimated_unit_cost_microusd=100,
                )
            ]
        )
        w2_live_plan = compile_wave2_statechart_plan(
            BUILTIN_PRD_DELIVERY_PIPELINE_V2_TOML.replace(
                'route_id = "synthetic:scout-v2"', f'route_id = "{_ROUTE_A}"'
            ),
            catalog=live_cat,
        )
        self.assertEqual(w2_live_plan.route_kind, "live")
        self.assertGreater(w2_live_plan.worst_case_spend_microusd, 300)
        # Missing route in catalog / drifted catalog digest both fail closed at admission
        with self.assertRaises(WorkflowPolicyError) as ctx_miss_cat:
            make_wave2_statechart_admit_fn(
                self.store,
                actor=op,
                plan=w2_live_plan,
                inputs=ca_params,
                autonomy=w2_live_plan.autonomy,
                task_inputs_provenance="operator_input",
                daemon_incarnation=_DAEMON_INC,
            )
        self.assertEqual(ctx_miss_cat.exception.code, "ROUTE_POOLS_DIGEST_MISMATCH")
        drifted_cat = InMemoryStageRouteCatalog(
            list(base_cat._entries.values())
            + [
                StageRouteCatalogEntry(
                    route_id=_ROUTE_A,
                    capability=scout_base.capability,
                    egress_kind="live_upstream",
                    provider_egress_tier="external",
                    supported_reasoning_efforts=scout_base.supported_reasoning_efforts,
                    estimated_unit_cost_microusd=999,
                )
            ]
        )
        drifted_opts = Wave2AdmissionOptions(route_catalog=drifted_cat)
        with self.assertRaises(WorkflowPolicyError) as ctx_drift_cat:
            make_wave2_statechart_admit_fn(
                self.store,
                actor=op,
                plan=w2_live_plan,
                inputs=ca_params,
                autonomy=w2_live_plan.autonomy,
                task_inputs_provenance="operator_input",
                daemon_incarnation=_DAEMON_INC,
                options=drifted_opts,
            )
        self.assertEqual(ctx_drift_cat.exception.code, "ROUTE_POOLS_DIGEST_MISMATCH")

        ca_live_req = w2_live_plan.build_lease_request(
            run_id="run-ca-r3",
            instance_name="inst-ca-r3",
            owner_principal=op.identifier,
            owner_role="operator",
            inputs=ca_params,
            run_parameters_digest=compute_run_parameters_digest(ca_params),
            task_inputs_provenance="operator_input",
        )
        over_admit_fn = make_wave2_statechart_admit_fn(
            self.store,
            actor=op,
            plan=w2_live_plan,
            inputs=ca_params,
            autonomy=w2_live_plan.autonomy,
            task_inputs_provenance="operator_input",
            daemon_incarnation=_DAEMON_INC,
            options=Wave2AdmissionOptions(
                max_route_spend_microusd=w2_live_plan.worst_case_spend_microusd + 1,
                route_catalog=live_cat,
            ),
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_ca_over_ceil:
            over_admit_fn(
                request_id="lr-ca-over-r4",
                req=ca_live_req,
                issued_at_us=_NOW_US,
                grant_expires_at_us=_NOW_US + 60_000_000,
                grant_boottime_expires_at_us=1_060_000_000,
                boot_id=boot_id,
            )
        self.assertEqual(ctx_ca_over_ceil.exception.code, "RUN_SPEND_CAP_EXCEEDS_LEASE")

        admit_fn = make_wave2_statechart_admit_fn(
            self.store,
            actor=op,
            plan=w2_live_plan,
            inputs=ca_params,
            autonomy=w2_live_plan.autonomy,
            task_inputs_provenance="operator_input",
            daemon_incarnation=_DAEMON_INC,
            options=Wave2AdmissionOptions(
                max_route_spend_microusd=300,
                route_catalog=live_cat,
            ),
        )
        ca_grant = admit_fn(
            request_id="lr-ca-r3",
            req=ca_live_req,
            issued_at_us=_NOW_US,
            grant_expires_at_us=_NOW_US + 60_000_000,
            grant_boottime_expires_at_us=1_060_000_000,
            boot_id=self.clock.boot_id(),
        )
        with self.store.write_tx() as conn:
            row_ca = conn.execute(
                "SELECT max_route_spend_microusd, lease_caps_json FROM workflow_runs WHERE run_id = ?",
                (ca_grant.run_id,),
            ).fetchone()
            self.assertEqual(int(row_ca["max_route_spend_microusd"]), 300)
            self.assertEqual(json.loads(str(row_ca["lease_caps_json"]))["max_route_spend_microusd"], 300)
            # Mark run running and verify execute_external_three_step_reserve enforces the persisted 300 cap
            conn.execute("UPDATE workflow_runs SET status = 'running' WHERE run_id = ?", (ca_grant.run_id,))
            _seed_step(conn, run_id=ca_grant.run_id, state_name="scout", attempt_no=0)
        ext_ca = _FakeExternalQuotaLedger(self.store)
        ca_ok = RouteReservationSpec(
            quota_idem_key="ca-ext-ok",
            run_id=ca_grant.run_id,
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:scout",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=200,
        )
        res_ca = execute_external_three_step_reserve(
            self.store,
            ext_ca,
            branch_candidate_intents=((ca_ok,),),
            finalize_in_tx=lambda conn, recs: recs,
            clock=self.clock,
            expected_supervisor_epoch=1,
            expected_lease_epoch=0,
        )
        self.assertEqual(len(res_ca), 1)
        ca_over = RouteReservationSpec(
            quota_idem_key="ca-ext-over",
            run_id=ca_grant.run_id,
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:scout",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=150,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_ca_over:
            execute_external_three_step_reserve(
                self.store,
                ext_ca,
                branch_candidate_intents=((ca_over,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_ca_over.exception.code, ERR_ROUTE_QUOTA_EXHAUSTED)

        # 3. supervisor.admit_supervision_run -> persists 0 in both column & lease_caps_json; >0 rejected
        sup_plan = compile_builtin_firstmate_supervisor()
        sup_res = admit_supervision_run(
            store=self.store,
            lease_port=lease_port,
            clock=self.clock,
            plan=sup_plan,
            run_id="run-sup-r3",
            instance_name="inst-sup-r3",
            owner_principal=op.identifier,
            owner_role="operator",
            requested_ttl_us=60_000_000,
        )
        with self.store.write_tx() as conn:
            row_sup = conn.execute(
                "SELECT max_route_spend_microusd, lease_caps_json FROM workflow_runs WHERE run_id = ?",
                (sup_res.run_id,),
            ).fetchone()
            self.assertEqual(int(row_sup["max_route_spend_microusd"]), 0)
            self.assertEqual(json.loads(str(row_sup["lease_caps_json"]))["max_route_spend_microusd"], 0)
            with self.assertRaises(WorkflowPolicyError) as ctx_sup_over:
                _persist_supervision_run_in_tx(
                    conn,
                    plan=sup_plan,
                    grant=sup_res.grant,
                    lease_caps={},
                    scope=sup_res.grant.effective_target_scope,
                    started_by=op.identifier,
                    started_by_role="operator",
                    now_wall_us=_NOW_US,
                    max_route_spend_microusd=1,
                )
            self.assertEqual(ctx_sup_over.exception.code, "RUN_SPEND_CAP_EXCEEDS_LEASE")

    def test_r4_tx1_run_cap_filtering_mixed_run_clock_comp_and_step_fence(self) -> None:
        from oc_workflow.errors import LeaseCheckUnavailableError

        with self.store.write_tx() as conn:
            _seed_run(conn, run_id="run-r4-a", max_route_spend_microusd=100)
            _seed_step(conn, run_id="run-r4-a", step_id="step-1", attempt_no=0, lease_epoch=0)
            _seed_run(conn, run_id="run-r4-b", max_route_spend_microusd=500)
            _seed_step(conn, run_id="run-r4-b", step_id="step-1", attempt_no=0, lease_epoch=0)
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=10_000, now_us=_NOW_US
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_B}", limit_microusd=10_000, now_us=_NOW_US
            )

        # S-P2-2(a): multi-run_id candidate group refused in Tx 1 with 0 external calls
        ext = _FakeExternalQuotaLedger(self.store)
        mix_a = RouteReservationSpec(
            quota_idem_key="r4-mix-a",
            run_id="run-r4-a",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=50,
        )
        mix_b = RouteReservationSpec(
            quota_idem_key="r4-mix-b",
            run_id="run-r4-b",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=50,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_mix:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((mix_a, mix_b),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_mix.exception.code, "MIXED_RUN_CANDIDATE_GROUP")
        self.assertEqual(ext.reserve_calls, [])

        # S-P2-2(b): run-cap unaffordable primary (200 > 100) skipped in Tx 1; affordable secondary (50) succeeds
        unaffordable_a = RouteReservationSpec(
            quota_idem_key="r4-runfb-a",
            run_id="run-r4-a",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=200,
        )
        affordable_b = RouteReservationSpec(
            quota_idem_key="r4-runfb-b",
            run_id="run-r4-a",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=50,
        )
        fb_res = execute_external_three_step_reserve(
            self.store,
            ext,
            branch_candidate_intents=((unaffordable_a, affordable_b),),
            finalize_in_tx=lambda conn, recs: recs,
            clock=self.clock,
            expected_supervisor_epoch=1,
            expected_lease_epoch=0,
        )
        self.assertEqual(len(fb_res), 1)
        self.assertEqual(fb_res[0].route_id, _ROUTE_B)
        self.assertEqual(ext.reserve_calls, [("r4-runfb-b", _ROUTE_B, 50)])

        # S-P2-2(c): LeaseCheckUnavailableError at Tx 2 still runs compensation using wall_tx1
        class _FailAfterTx1Clock(FakeClock):
            def __init__(self, inner: FakeClock) -> None:
                super().__init__(start_us=inner.wall_us(), boot_id=inner.boot_id())
                self._bracket_calls = 0

            def read_bracket_us(self) -> tuple[int, int, int]:
                self._bracket_calls += 1
                if self._bracket_calls > 1:
                    raise LeaseCheckUnavailableError("CLOCK_UNAVAILABLE", "simulated clock fault")
                return super().read_bracket_us()

        ext_comp = _FakeExternalQuotaLedger(self.store)
        comp_spec = RouteReservationSpec(
            quota_idem_key="r4-comp-clk",
            run_id="run-r4-b",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=60,
        )
        failing_clock = _FailAfterTx1Clock(self.clock)
        with self.assertRaises(LeaseCheckUnavailableError):
            execute_external_three_step_reserve(
                self.store,
                ext_comp,
                branch_candidate_intents=((comp_spec,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=failing_clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(len(ext_comp.release_calls), 1)
        with self.store.read_conn() as conn:
            row_comp = conn.execute(
                "SELECT status, settled_at_us FROM workflow_route_reservations WHERE quota_idem_key = ?",
                ("r4-comp-clk",),
            ).fetchone()
            self.assertEqual(str(row_comp["status"]), STATUS_RELEASED)
            self.assertEqual(int(row_comp["settled_at_us"]), _NOW_US)

        # S-P3-1: leased step with lease_epoch != supervisor_epoch rejected; pending attempt > max_attempts rejected
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_steps SET status = 'leased', attempt_no = 1, lease_epoch = 0 "
                "WHERE run_id = 'run-r4-b' AND step_id = 'step-1'"
            )
            leased_ep_fence = ReservationFence(
                supervisor_epoch=1,
                step_id="step-1",
                attempt_no=1,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="stage:implement",
                reasoning_effort="low",
                spawn_seq=0,
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_leased_ep:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r4-b",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="r4-leased-ep-mismatch",
                    fence=leased_ep_fence,
                )
            self.assertEqual(ctx_leased_ep.exception.code, "STEP_NOT_ELIGIBLE_FOR_RESERVATION")

            conn.execute(
                "UPDATE workflow_steps SET status = 'pending', attempt_no = 3, max_attempts = 3, lease_epoch = 0 "
                "WHERE run_id = 'run-r4-b' AND step_id = 'step-1'"
            )
            max_att_fence = ReservationFence(
                supervisor_epoch=1,
                step_id="step-1",
                attempt_no=4,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="stage:implement",
                reasoning_effort="low",
                spawn_seq=0,
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_max_att:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r4-b",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="r4-pending-max-attempts",
                    fence=max_att_fence,
                )
            self.assertEqual(ctx_max_att.exception.code, "STEP_NOT_ELIGIBLE_FOR_RESERVATION")

    def test_r4_route_reservation_bound_to_persisted_plan_pool_and_picks(self) -> None:
        unapproved_route = "openai:gpt-5.4-unapproved"
        restricted_pools: dict[str, object] = {
            "implement": {
                "branch_id": None,
                "entries": [
                    {
                        "max_reasoning_effort": "low",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    }
                ],
                "selection_policy": "host_auto_fallback",
                "slot_id": "implement",
                "stage_id": "implement",
                "subagent_id": None,
            },
            "implement:b1": {
                "branch_id": "b1",
                "entries": [
                    {
                        "max_reasoning_effort": "medium",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    }
                ],
                "selection_policy": "host_auto_fallback",
                "slot_id": "implement:b1",
                "stage_id": "implement",
                "subagent_id": None,
            },
            "implement:subagent:search": {
                "branch_id": None,
                "entries": [
                    {
                        "max_reasoning_effort": "low",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    }
                ],
                "selection_policy": "host_auto_fallback",
                "slot_id": "implement:subagent:search",
                "stage_id": "implement",
                "subagent_id": "search",
            },
            "stage:canonical": {
                "branch_id": None,
                "entries": [
                    {
                        "max_reasoning_effort": "low",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    }
                ],
                "selection_policy": "host_auto_fallback",
                "slot_id": "stage:canonical",
                "stage_id": "canonical",
                "subagent_id": None,
            },
        }
        r_plan_digest, _, r_plan_json = _make_signed_wave2_plan_snapshot(restricted_pools)
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, 'wf-test', 1, 'wave2-statechart-v1', 'synthetic', 'built-in', ?, ?)
                """,
                (r_plan_digest, _SHA_SPEC, r_plan_json, _NOW_US),
            )
            _seed_run(conn, run_id="run-pool-bind", max_route_spend_microusd=10_000)
            conn.execute(
                "UPDATE workflow_runs SET workflow_plan_digest = ? WHERE run_id = 'run-pool-bind'",
                (r_plan_digest,),
            )
            _seed_step(conn, run_id="run-pool-bind", step_id="step-1", attempt_no=0, lease_epoch=0)
            for rid in (_ROUTE_A, _ROUTE_B, unapproved_route):
                self.ledger.set_budget_limit_in_tx(
                    conn, budget_scope=f"route:{rid}", limit_microusd=10_000, now_us=_NOW_US
                )

        # 1. Local reserve_in_tx: invalid effort, unapproved route, over-cap/non-default effort, wrong slot
        bad_eff_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="stage:implement",
            reasoning_effort="ultra",
            spawn_seq=0,
        )
        high_eff_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="stage:implement",
            reasoning_effort="high",
            spawn_seq=0,
        )
        non_default_host_auto_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="branch:implement:b1",
            reasoning_effort="medium",
            spawn_seq=0,
        )
        wrong_stage_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="stage:other",
            reasoning_effort="low",
            spawn_seq=0,
        )
        missing_branch_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="branch:implement:missing",
            reasoning_effort="low",
            spawn_seq=0,
        )
        subagent_ok_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="subagent:implement:search",
            reasoning_effort="low",
            spawn_seq=1,
        )
        branch_ok_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="branch:implement:b1",
            reasoning_effort="low",
            spawn_seq=0,
        )
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowSchemaError):
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-bad-eff",
                    fence=bad_eff_fence,
                )
            with self.assertRaises(WorkflowPolicyError) as ctx_unapp:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=unapproved_route,
                    max_cost_microusd=10,
                    idempotency_key="pb-unapp",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_unapp.exception.code, ERR_ROUTE_NOT_IN_POOL)
            with self.assertRaises(WorkflowPolicyError) as ctx_over_eff:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-over-eff",
                    fence=high_eff_fence,
                )
            self.assertEqual(ctx_over_eff.exception.code, ERR_REASONING_EFFORT_EXCEEDS_CAP)
            # host_auto_fallback rejects non-default effort (medium != low) even when <= max (medium)
            with self.assertRaises(WorkflowPolicyError) as ctx_non_def:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-non-def",
                    fence=non_default_host_auto_fence,
                )
            self.assertEqual(ctx_non_def.exception.code, ERR_REASONING_EFFORT_EXCEEDS_CAP)
            with self.assertRaises(WorkflowPolicyError) as ctx_wstage:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-wstage",
                    fence=wrong_stage_fence,
                )
            self.assertEqual(ctx_wstage.exception.code, ERR_ROUTE_SLOT_MISMATCH)
            with self.assertRaises(WorkflowPolicyError) as ctx_mbranch:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-mbranch",
                    fence=missing_branch_fence,
                )
            self.assertEqual(ctx_mbranch.exception.code, ERR_ROUTE_SLOT_MISMATCH)
            # Valid branch & subagent pool reservations succeed at default effort
            self.assertTrue(
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-branch-ok",
                    fence=branch_ok_fence,
                ).admitted
            )
            self.assertTrue(
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-sub-ok",
                    fence=subagent_ok_fence,
                ).admitted
            )
            _seed_step(
                conn,
                run_id="run-pool-bind",
                step_id="step-canon",
                state_name="canonical",
                attempt_no=0,
            )
            canon_fence = ReservationFence(
                supervisor_epoch=1,
                step_id="step-canon",
                attempt_no=1,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="stage:canonical",
                reasoning_effort="low",
                spawn_seq=0,
            )
            self.assertTrue(
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-canon-ok",
                    fence=canon_fence,
                ).admitted
            )

        # 2. External Tx 1 rejects unapproved route with 0 external calls
        ext = _FakeExternalQuotaLedger(self.store)
        ext_unapp = RouteReservationSpec(
            quota_idem_key="ext-pb-unapp",
            run_id="run-pool-bind",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=unapproved_route,
            reasoning_effort="low",
            reserved_microusd=10,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_ext_unapp:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((ext_unapp,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_ext_unapp.exception.code, ERR_ROUTE_NOT_IN_POOL)
        self.assertEqual(ext.reserve_calls, [])

        # 3. External Tx 2 re-verifies plan pool and compensates when snapshot is tampered after Tx 1
        class _TamperOnReserveLedger(_FakeExternalQuotaLedger):
            def reserve(
                self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
            ) -> QuotaReservation:
                res = super().reserve(
                    idempotency_key=idempotency_key,
                    route_id=route_id,
                    max_cost_microusd=max_cost_microusd,
                )
                assert self.store is not None
                with self.store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_spec_snapshots SET plan_json = '{}' WHERE workflow_plan_digest = ?",
                        (r_plan_digest,),
                    )
                return res

        ext_tamper = _TamperOnReserveLedger(self.store)
        ext_ok_spec = RouteReservationSpec(
            quota_idem_key="ext-pb-tx2-tamper",
            run_id="run-pool-bind",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="low",
            reserved_microusd=10,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_tx2_tamp:
            execute_external_three_step_reserve(
                self.store,
                ext_tamper,
                branch_candidate_intents=((ext_ok_spec,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_tx2_tamp.exception.code, "MISSING_RUN_PLAN_SNAPSHOT")
        self.assertEqual(len(ext_tamper.release_calls), 1)

        # 4. Corrupt/tampered snapshots, non-canonical payloads, bad pool metadata, and Wave 1 tamper
        tampered_body = {"route_pools_digest": _SHA_POOLS, "tampered": True}
        valid_body_only = json.loads(r_plan_json)["plan_body"]
        non_canon_body = {"plan_body": {"bad_float": float("nan")}}
        w1_body = {
            "resolved_routes": {
                "implement:implementor": {
                    "state_name": "implement",
                    "role": "implementor",
                    "route": _ROUTE_B,
                }
            },
            "workflow_id": "wf-w1",
        }
        w1_digest = domain_sha256(PLAN_DIGEST_DOMAIN, w1_body)
        bad_snaps = [
            "not-json",
            "[]",
            json.dumps({"plan_body": "not-dict"}),
            json.dumps({"plan_body": tampered_body, "route_pools": restricted_pools}),
            json.dumps({"plan_body": valid_body_only}),
            json.dumps({"plan_body": valid_body_only, "route_pools": "bad"}),
            json.dumps({"plan_body": valid_body_only, "route_pools": {"implement": {"tampered": True}}}),
        ]
        with self.store.write_tx() as conn:
            for bad_json in bad_snaps:
                conn.execute(
                    "UPDATE workflow_spec_snapshots SET plan_json = ? WHERE workflow_plan_digest = ?",
                    (bad_json, r_plan_digest),
                )
                with self.assertRaises(WorkflowPolicyError) as ctx_bad_snap:
                    self.ledger.reserve_in_tx(
                        conn,
                        run_id="run-pool-bind",
                        route_id=_ROUTE_A,
                        max_cost_microusd=10,
                        idempotency_key="pb-bad-snap",
                        fence=_FENCE,
                    )
                self.assertEqual(ctx_bad_snap.exception.code, "MISSING_RUN_PLAN_SNAPSHOT")
            # Non-canonical NaN in plan_body fails closed
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = ? WHERE workflow_plan_digest = ?",
                (json.dumps(non_canon_body, allow_nan=True), r_plan_digest),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_nan:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-nan",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_nan.exception.code, "MISSING_RUN_PLAN_SNAPSHOT")
            # Non-str route_pools_digest in a signed plan_body fails closed (_ct_utf8_eq non-str guard)
            non_str_body = {"route_pools_digest": 12345, "workflow_id": "wf-nonstr"}
            ns_d = domain_sha256(PLAN_DIGEST_DOMAIN, non_str_body)
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, 'wf-nonstr', 1, 'wave2-statechart-v1', 'synthetic', 'built-in', ?, ?)
                """,
                (
                    ns_d,
                    _SHA_SPEC,
                    json.dumps({"plan_body": non_str_body, "route_pools": restricted_pools}),
                    _NOW_US,
                ),
            )
            conn.execute(
                "UPDATE workflow_runs SET workflow_plan_digest = ? WHERE run_id = 'run-pool-bind'",
                (ns_d,),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_ns:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-ns",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_ns.exception.code, "MISSING_RUN_PLAN_SNAPSHOT")

            # Non-list entries & unsupported selection_policy inside a signed pool both fail closed
            bad_entries_pools = {
                "implement": {
                    "branch_id": None,
                    "entries": "bad",
                    "selection_policy": "host_auto_fallback",
                    "slot_id": "implement",
                    "stage_id": "implement",
                    "subagent_id": None,
                }
            }
            be_d, _, be_j = _make_signed_wave2_plan_snapshot(bad_entries_pools)
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, 'wf-test', 1, 'wave2-statechart-v1', 'synthetic', 'built-in', ?, ?)
                """,
                (be_d, _SHA_SPEC, be_j, _NOW_US),
            )
            conn.execute(
                "UPDATE workflow_runs SET workflow_plan_digest = ? WHERE run_id = 'run-pool-bind'",
                (be_d,),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_be:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-be",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_be.exception.code, "MISSING_RUN_PLAN_SNAPSHOT")

            bad_pol_pools = {
                "implement": {
                    "branch_id": None,
                    "entries": [],
                    "selection_policy": "unknown_policy",
                    "slot_id": "implement",
                    "stage_id": "implement",
                    "subagent_id": None,
                }
            }
            bp_d, _, bp_j = _make_signed_wave2_plan_snapshot(bad_pol_pools)
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, 'wf-test', 1, 'wave2-statechart-v1', 'synthetic', 'built-in', ?, ?)
                """,
                (bp_d, _SHA_SPEC, bp_j, _NOW_US),
            )
            conn.execute(
                "UPDATE workflow_runs SET workflow_plan_digest = ? WHERE run_id = 'run-pool-bind'",
                (bp_d,),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_bp:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-bp",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_bp.exception.code, ERR_ROUTE_NOT_IN_POOL)

            # Wave 1 resolved_routes tamper vs signed plan_body & route mismatch
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, 'wf-w1', 1, 'wave1-v1', 'live', 'built-in', ?, ?)
                """,
                (
                    w1_digest,
                    _SHA_SPEC,
                    json.dumps({"plan_body": w1_body, "resolved_routes": {}}),
                    _NOW_US,
                ),
            )
            conn.execute(
                "UPDATE workflow_runs SET workflow_plan_digest = ? WHERE run_id = 'run-pool-bind'",
                (w1_digest,),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_w1_tamp:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_B,
                    max_cost_microusd=10,
                    idempotency_key="pb-w1-tamp",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_w1_tamp.exception.code, "MISSING_RUN_PLAN_SNAPSHOT")
            conn.execute(
                "UPDATE workflow_spec_snapshots SET plan_json = ? WHERE workflow_plan_digest = ?",
                (
                    json.dumps({"plan_body": w1_body, "resolved_routes": w1_body["resolved_routes"]}),
                    w1_digest,
                ),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_w1_mm:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-w1-mm",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_w1_mm.exception.code, ERR_ROUTE_NOT_IN_POOL)

        # Missing snapshot row (detached FK check outside tx)
        raw_conn = sqlite3.connect(str(self.store.db_path), isolation_level=None)
        try:
            raw_conn.execute("PRAGMA foreign_keys = OFF")
            raw_conn.execute(
                "DELETE FROM workflow_spec_snapshots WHERE workflow_plan_digest = ?",
                (w1_digest,),
            )
        finally:
            raw_conn.close()
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as ctx_no_snap:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-pool-bind",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="pb-no-snap",
                    fence=_FENCE,
                )
            self.assertEqual(ctx_no_snap.exception.code, "MISSING_RUN_PLAN_SNAPSHOT")

    def test_r5_pick_fallback_scoping_slot_disambiguation_and_tx1_run_reason(self) -> None:
        # S-P2-1: orchestrator_pick_from_pool with fallback & scoped effort overrides
        orch_pools: dict[str, object] = {
            "implement": {
                "branch_id": None,
                "entries": [
                    {
                        "max_reasoning_effort": "high",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    },
                    {
                        "max_reasoning_effort": "high",
                        "priority": 1,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_B,
                    },
                ],
                "selection_policy": "orchestrator_pick_from_pool",
                "slot_id": "implement",
                "stage_id": "implement",
                "subagent_id": None,
            },
            # S-P2-2: stage pool with illegal branch_id metadata & ambiguous multi-branch subagent pools
            "badstage": {
                "branch_id": "b1",
                "entries": [
                    {
                        "max_reasoning_effort": "low",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    }
                ],
                "selection_policy": "host_auto_fallback",
                "slot_id": "badstage",
                "stage_id": "badstage",
                "subagent_id": None,
            },
            "implement:b1:subagent:dup": {
                "branch_id": "b1",
                "entries": [
                    {
                        "max_reasoning_effort": "low",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    }
                ],
                "selection_policy": "host_auto_fallback",
                "slot_id": "implement:b1:subagent:dup",
                "stage_id": "implement",
                "subagent_id": "dup",
            },
            "implement:b2:subagent:dup": {
                "branch_id": "b2",
                "entries": [
                    {
                        "max_reasoning_effort": "low",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    }
                ],
                "selection_policy": "host_auto_fallback",
                "slot_id": "implement:b2:subagent:dup",
                "stage_id": "implement",
                "subagent_id": "dup",
            },
        }
        orch_plan_d, orch_pools_d, orch_plan_j = _make_signed_wave2_plan_snapshot(orch_pools)
        with self.store.write_tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO workflow_daemon_sessions "
                "(daemon_incarnation, status, started_at_us) VALUES (?, 'active', ?)",
                (_DAEMON_INC, _NOW_US),
            )
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, 'wf-orch-r5', 1, 'wave2-statechart-v1', 'live', 'built-in', ?, ?)
                """,
                (orch_plan_d, _SHA_SPEC, orch_plan_j, _NOW_US),
            )
            _seed_run(conn, run_id="run-r5-orch", max_route_spend_microusd=100)
            conn.execute(
                "UPDATE workflow_runs SET workflow_plan_digest = ? WHERE run_id = 'run-r5-orch'",
                (orch_plan_d,),
            )
            _seed_step(conn, run_id="run-r5-orch", step_id="step-1", attempt_no=0)
            _seed_step(
                conn,
                run_id="run-r5-orch",
                step_id="step-bad",
                state_name="badstage",
                attempt_no=0,
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=10, now_us=_NOW_US
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_B}", limit_microusd=10_000, now_us=_NOW_US
            )
            # Record an active orchestrator pick for _ROUTE_A at high effort
            conn.execute(
                """
                INSERT INTO workflow_route_picks (
                    run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, stage_id,
                    daemon_incarnation, grant_generation, workflow_plan_digest, route_pools_digest,
                    candidate_route_id, candidate_reasoning_effort, picked_by, picked_at_us
                ) VALUES ('run-r5-orch', 'lane-1', 'step-1', 1, 'stage:implement', 0, 'implement',
                          ?, 1, ?, ?, ?, 'high', 'orch-alpha', ?)
                """,
                (_DAEMON_INC, orch_plan_d, orch_pools_d, _ROUTE_A, _NOW_US),
            )

        # 1. Path A (local) fallback to _ROUTE_B at default effort ('low') SUCCEEDS despite active pick for _ROUTE_A
        with self.store.write_tx() as conn:
            fb_local = self.ledger.reserve_in_tx(
                conn,
                run_id="run-r5-orch",
                route_id=_ROUTE_B,
                max_cost_microusd=20,
                idempotency_key="r5-fb-local",
                fence=_FENCE,
            )
            self.assertTrue(fb_local.admitted)

            # 2. Effort override (_ROUTE_A at 'high') succeeds with matching active scoped pick
            high_fence = ReservationFence(
                supervisor_epoch=1,
                step_id="step-1",
                attempt_no=1,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="stage:implement",
                reasoning_effort="high",
                spawn_seq=0,
            )
            ov_ok = self.ledger.reserve_in_tx(
                conn,
                run_id="run-r5-orch",
                route_id=_ROUTE_A,
                max_cost_microusd=5,
                idempotency_key="r5-ov-ok",
                fence=high_fence,
            )
            self.assertTrue(ov_ok.admitted)

            # Effort override for _ROUTE_B at 'high' (no pick for _ROUTE_B@high) FAILS closed
            with self.assertRaises(WorkflowPolicyError) as ctx_no_pick:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r5-orch",
                    route_id=_ROUTE_B,
                    max_cost_microusd=10,
                    idempotency_key="r5-ov-no-pick",
                    fence=high_fence,
                )
            self.assertEqual(ctx_no_pick.exception.code, ERR_ROUTE_NOT_IN_POOL)

            # Consumed pick rejects effort override
            conn.execute(
                "UPDATE workflow_route_picks SET consumed_at_us = ? WHERE run_id = 'run-r5-orch'",
                (_NOW_US,),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_cons:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r5-orch",
                    route_id=_ROUTE_A,
                    max_cost_microusd=5,
                    idempotency_key="r5-ov-cons",
                    fence=high_fence,
                )
            self.assertEqual(ctx_cons.exception.code, ERR_ROUTE_NOT_IN_POOL)

            # Inactive daemon session rejects effort override
            conn.execute(
                "UPDATE workflow_route_picks SET consumed_at_us = NULL WHERE run_id = 'run-r5-orch'"
            )
            conn.execute(
                "UPDATE workflow_daemon_sessions SET status = 'clean_shutdown' WHERE daemon_incarnation = ?",
                (_DAEMON_INC,),
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_dead_d:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r5-orch",
                    route_id=_ROUTE_A,
                    max_cost_microusd=5,
                    idempotency_key="r5-ov-dead-d",
                    fence=high_fence,
                )
            self.assertEqual(ctx_dead_d.exception.code, ERR_ROUTE_NOT_IN_POOL)
            conn.execute(
                "UPDATE workflow_daemon_sessions SET status = 'active' WHERE daemon_incarnation = ?",
                (_DAEMON_INC,),
            )

            # Wrong grant_generation rejects effort override
            conn.execute(
                "UPDATE workflow_route_picks SET grant_generation = 99 WHERE run_id = 'run-r5-orch'"
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_bad_gen:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r5-orch",
                    route_id=_ROUTE_A,
                    max_cost_microusd=5,
                    idempotency_key="r5-ov-bad-gen",
                    fence=high_fence,
                )
            self.assertEqual(ctx_bad_gen.exception.code, ERR_ROUTE_NOT_IN_POOL)
            conn.execute(
                "UPDATE workflow_route_picks SET grant_generation = 1 WHERE run_id = 'run-r5-orch'"
            )

            # S-P2-2: stage: slot with branch_id != None AND ambiguous multi-branch subagent: pool fail closed
            bad_stage_fence = ReservationFence(
                supervisor_epoch=1,
                step_id="step-bad",
                attempt_no=1,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="stage:badstage",
                reasoning_effort="low",
                spawn_seq=0,
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_bad_sm:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r5-orch",
                    route_id=_ROUTE_A,
                    max_cost_microusd=5,
                    idempotency_key="r5-bad-sm",
                    fence=bad_stage_fence,
                )
            self.assertEqual(ctx_bad_sm.exception.code, ERR_ROUTE_SLOT_MISMATCH)

            ambig_sub_fence = ReservationFence(
                supervisor_epoch=1,
                step_id="step-1",
                attempt_no=1,
                lease_epoch=0,
                lane_key="lane-1",
                slot_id="subagent:implement:dup",
                reasoning_effort="low",
                spawn_seq=1,
            )
            with self.assertRaises(WorkflowPolicyError) as ctx_ambig:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r5-orch",
                    route_id=_ROUTE_A,
                    max_cost_microusd=5,
                    idempotency_key="r5-ambig-sub",
                    fence=ambig_sub_fence,
                )
            self.assertEqual(ctx_ambig.exception.code, ERR_ROUTE_SLOT_MISMATCH)

        # 3. Path B (external): exhausted picked _ROUTE_A (50 > 10) falls back to _ROUTE_B@low cleanly
        ext_fb = _FakeExternalQuotaLedger(self.store)
        spec_picked_exh = RouteReservationSpec(
            quota_idem_key="r5-ext-a-exh",
            run_id="run-r5-orch",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_A,
            reasoning_effort="high",
            reserved_microusd=50,
        )
        spec_fb_b = RouteReservationSpec(
            quota_idem_key="r5-ext-b-fb",
            run_id="run-r5-orch",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=30,
        )
        fb_ext_res = execute_external_three_step_reserve(
            self.store,
            ext_fb,
            branch_candidate_intents=((spec_picked_exh, spec_fb_b),),
            finalize_in_tx=lambda conn, recs: recs,
            clock=self.clock,
            expected_supervisor_epoch=1,
            expected_lease_epoch=0,
        )
        self.assertEqual(len(fb_ext_res), 1)
        self.assertEqual(fb_ext_res[0].route_id, _ROUTE_B)
        self.assertEqual(ext_fb.reserve_calls, [("r5-ext-b-fb", _ROUTE_B, 30)])

        # 4. G-P3-1: Tx 1 reports run_budget_exhausted when route has headroom (10_000) but run cap (100) is exceeded
        spec_run_exh = RouteReservationSpec(
            quota_idem_key="r5-ext-run-exh",
            run_id="run-r5-orch",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="stage:implement",
            route_id=_ROUTE_B,
            reasoning_effort="low",
            reserved_microusd=500,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_run_reason:
            execute_external_three_step_reserve(
                self.store,
                ext_fb,
                branch_candidate_intents=((spec_run_exh,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_run_reason.exception.code, ERR_ROUTE_QUOTA_EXHAUSTED)
        self.assertIn("run_budget_exhausted", str(ctx_run_reason.exception))

    def test_r6_spawn_seq_custody_and_supported_efforts(self) -> None:
        r6_pools: dict[str, object] = {
            "implement:subagent:review": {
                "branch_id": None,
                "entries": [
                    {
                        "max_reasoning_effort": "high",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                        "supported_reasoning_efforts": ["low", "high"],
                    },
                    {
                        "max_reasoning_effort": "high",
                        "priority": 1,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_B,
                        "supported_reasoning_efforts": ["low"],
                    },
                ],
                "selection_policy": "orchestrator_pick_from_pool",
                "slot_id": "implement:subagent:review",
                "stage_id": "implement",
                "subagent_id": "review",
            },
            "implement": {
                "branch_id": None,
                "entries": [
                    {
                        "max_reasoning_effort": "high",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                        "supported_reasoning_efforts": ["low", "high"],
                    }
                ],
                "selection_policy": "orchestrator_pick_from_pool",
                "slot_id": "implement",
                "stage_id": "implement",
                "subagent_id": None,
            },
        }
        r6_plan_d, r6_pools_d, r6_plan_j = _make_signed_wave2_plan_snapshot(r6_pools)
        with self.store.write_tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO workflow_daemon_sessions "
                "(daemon_incarnation, status, started_at_us) VALUES (?, 'active', ?)",
                (_DAEMON_INC, _NOW_US),
            )
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, 'wf-r6', 1, 'wave2-statechart-v1', 'live', 'built-in', ?, ?)
                """,
                (r6_plan_d, _SHA_SPEC, r6_plan_j, _NOW_US),
            )
            _seed_run(conn, run_id="run-r6", max_route_spend_microusd=10_000)
            conn.execute(
                "UPDATE workflow_runs SET workflow_plan_digest = ? WHERE run_id = 'run-r6'",
                (r6_plan_d,),
            )
            _seed_step(conn, run_id="run-r6", step_id="step-1", attempt_no=0)
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=10_000, now_us=_NOW_US
            )
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_B}", limit_microusd=10_000, now_us=_NOW_US
            )
            # Active effort-override pick for subagent:implement:review ONLY for spawn_seq=1
            conn.execute(
                """
                INSERT INTO workflow_route_picks (
                    run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, stage_id,
                    daemon_incarnation, grant_generation, workflow_plan_digest, route_pools_digest,
                    candidate_route_id, candidate_reasoning_effort, picked_by, picked_at_us
                ) VALUES ('run-r6', 'lane-1', 'step-1', 1, 'subagent:implement:review', 1, 'implement',
                          ?, 1, ?, ?, ?, 'high', 'orch-alpha', ?)
                """,
                (_DAEMON_INC, r6_plan_d, r6_pools_d, _ROUTE_A, _NOW_US),
            )

        # 1. Local reserve_in_tx: slot prefix vs spawn_seq parity, spawn_seq=1 succeeds, spawn_seq=2 fails closed
        bad_stage_seq = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="stage:implement",
            reasoning_effort="low",
            spawn_seq=1,
        )
        bad_sub_seq0 = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="subagent:implement:review",
            reasoning_effort="high",
            spawn_seq=0,
        )
        sub_seq1_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="subagent:implement:review",
            reasoning_effort="high",
            spawn_seq=1,
        )
        sub_seq2_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="subagent:implement:review",
            reasoning_effort="high",
            spawn_seq=2,
        )
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as ctx_st_seq:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r6",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="r6-bad-st-seq",
                    fence=bad_stage_seq,
                )
            self.assertEqual(ctx_st_seq.exception.code, ERR_ROUTE_SLOT_MISMATCH)
            with self.assertRaises(WorkflowPolicyError) as ctx_sub_seq0:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r6",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="r6-bad-sub-seq0",
                    fence=bad_sub_seq0,
                )
            self.assertEqual(ctx_sub_seq0.exception.code, ERR_ROUTE_SLOT_MISMATCH)
            # spawn_seq=1 matches active pick -> succeeds
            self.assertTrue(
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r6",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="r6-loc-seq1",
                    fence=sub_seq1_fence,
                ).admitted
            )
            # spawn_seq=2 has NO pick -> fails closed
            with self.assertRaises(WorkflowPolicyError) as ctx_loc_seq2:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r6",
                    route_id=_ROUTE_A,
                    max_cost_microusd=10,
                    idempotency_key="r6-loc-seq2",
                    fence=sub_seq2_fence,
                )
            self.assertEqual(ctx_loc_seq2.exception.code, ERR_ROUTE_NOT_IN_POOL)
            # S-P3-1: unsupported reasoning_effort ('high' not in ['low']) rejected even though <= max ('high')
            with self.assertRaises(WorkflowPolicyError) as ctx_unsupp:
                self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r6",
                    route_id=_ROUTE_B,
                    max_cost_microusd=10,
                    idempotency_key="r6-unsupp-eff",
                    fence=sub_seq1_fence,
                )
            self.assertEqual(ctx_unsupp.exception.code, ERR_REASONING_EFFORT_EXCEEDS_CAP)

        # 2. External execute_external_three_step_reserve: Tx 1 allows spawn_seq=1, rejects spawn_seq=2 (0 RPCs)
        ext = _FakeExternalQuotaLedger(self.store)
        ext_seq1 = RouteReservationSpec(
            quota_idem_key="r6-ext-seq1",
            run_id="run-r6",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="subagent:implement:review",
            subagent_id="review",
            spawn_seq=1,
            route_id=_ROUTE_A,
            reasoning_effort="high",
            reserved_microusd=15,
        )
        ext_seq2 = RouteReservationSpec(
            quota_idem_key="r6-ext-seq2",
            run_id="run-r6",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="subagent:implement:review",
            subagent_id="review",
            spawn_seq=2,
            route_id=_ROUTE_A,
            reasoning_effort="high",
            reserved_microusd=15,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_ext_seq2:
            execute_external_three_step_reserve(
                self.store,
                ext,
                branch_candidate_intents=((ext_seq2,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_ext_seq2.exception.code, ERR_ROUTE_NOT_IN_POOL)
        self.assertEqual(ext.reserve_calls, [])

        res_ext1 = execute_external_three_step_reserve(
            self.store,
            ext,
            branch_candidate_intents=((ext_seq1,),),
            finalize_in_tx=lambda conn, recs: recs,
            clock=self.clock,
            expected_supervisor_epoch=1,
            expected_lease_epoch=0,
        )
        self.assertEqual(len(res_ext1), 1)

        # 3. External Tx 2 re-verifies spawn_seq on active pick and compensates if pick shifts to spawn_seq=2
        class _ShiftPickSeqOnReserveLedger(_FakeExternalQuotaLedger):
            def reserve(
                self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
            ) -> QuotaReservation:
                res = super().reserve(
                    idempotency_key=idempotency_key,
                    route_id=route_id,
                    max_cost_microusd=max_cost_microusd,
                )
                assert self.store is not None
                with self.store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_route_picks SET spawn_seq = 2 "
                        "WHERE run_id = 'run-r6' AND spawn_seq = 1"
                    )
                return res

        ext_tx2_shift = _ShiftPickSeqOnReserveLedger(self.store)
        ext_seq1_tx2 = RouteReservationSpec(
            quota_idem_key="r6-ext-seq1-tx2",
            run_id="run-r6",
            lane_key="lane-1",
            step_id="step-1",
            attempt_no=1,
            slot_id="subagent:implement:review",
            subagent_id="review",
            spawn_seq=1,
            route_id=_ROUTE_A,
            reasoning_effort="high",
            reserved_microusd=15,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_tx2_shift:
            execute_external_three_step_reserve(
                self.store,
                ext_tx2_shift,
                branch_candidate_intents=((ext_seq1_tx2,),),
                finalize_in_tx=lambda conn, recs: recs,
                clock=self.clock,
                expected_supervisor_epoch=1,
                expected_lease_epoch=0,
            )
        self.assertEqual(ctx_tx2_shift.exception.code, ERR_ROUTE_NOT_IN_POOL)
        self.assertEqual(len(ext_tx2_shift.release_calls), 1)

    def test_r7_idempotent_reserve_and_pending_exclusion_identity_binding(self) -> None:
        r7_pools: dict[str, object] = {
            "implement": {
                "branch_id": None,
                "entries": [
                    {
                        "max_reasoning_effort": "high",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    }
                ],
                "selection_policy": "orchestrator_pick_from_pool",
                "slot_id": "implement",
                "stage_id": "implement",
                "subagent_id": None,
            },
            "implement:subagent:review": {
                "branch_id": None,
                "entries": [
                    {
                        "max_reasoning_effort": "high",
                        "priority": 0,
                        "reasoning_effort": "low",
                        "route_id": _ROUTE_A,
                    }
                ],
                "selection_policy": "orchestrator_pick_from_pool",
                "slot_id": "implement:subagent:review",
                "stage_id": "implement",
                "subagent_id": "review",
            },
        }
        r7_plan_d, r7_pools_d, r7_plan_j = _make_signed_wave2_plan_snapshot(r7_pools)
        with self.store.write_tx() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO workflow_daemon_sessions "
                "(daemon_incarnation, status, started_at_us) VALUES (?, 'active', ?)",
                (_DAEMON_INC, _NOW_US),
            )
            conn.execute(
                """
                INSERT INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                    semantics_version, route_kind, source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, 'wf-r7', 1, 'wave2-statechart-v1', 'live', 'built-in', ?, ?)
                """,
                (r7_plan_d, _SHA_SPEC, r7_plan_j, _NOW_US),
            )
            _seed_run(conn, run_id="run-r7", max_route_spend_microusd=100)
            conn.execute(
                "UPDATE workflow_runs SET workflow_plan_digest = ? WHERE run_id = 'run-r7'",
                (r7_plan_d,),
            )
            # Steps for cross-lane, cross-step, cross-attempt, slot_id, reasoning_effort, spawn_seq
            _seed_step(conn, run_id="run-r7", lane_key="lane-1", step_id="step-1", attempt_no=0)
            _seed_step(conn, run_id="run-r7", lane_key="lane-2", step_id="step-2", attempt_no=0)
            _seed_step(conn, run_id="run-r7", lane_key="lane-1", step_id="step-3", attempt_no=1)
            self.ledger.set_budget_limit_in_tx(
                conn, budget_scope=f"route:{_ROUTE_A}", limit_microusd=100, now_us=_NOW_US
            )
            # Record active effort-override pick for subagent:implement:review@high (spawn_seq=1)
            conn.execute(
                """
                INSERT INTO workflow_route_picks (
                    run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, stage_id,
                    daemon_incarnation, grant_generation, workflow_plan_digest, route_pools_digest,
                    candidate_route_id, candidate_reasoning_effort, picked_by, picked_at_us
                ) VALUES ('run-r7', 'lane-1', 'step-1', 1, 'subagent:implement:review', 1, 'implement',
                          ?, 1, ?, ?, ?, 'high', 'orch-alpha', ?)
                """,
                (_DAEMON_INC, r7_plan_d, r7_pools_d, _ROUTE_A, _NOW_US),
            )

        base_fence = ReservationFence(
            supervisor_epoch=1,
            step_id="step-1",
            attempt_no=1,
            lease_epoch=0,
            lane_key="lane-1",
            slot_id="subagent:implement:review",
            reasoning_effort="low",
            spawn_seq=1,
        )
        mismatched_fences = [
            # cross-lane (+ step on lane-2)
            (
                "lane",
                ReservationFence(
                    supervisor_epoch=1,
                    step_id="step-2",
                    attempt_no=1,
                    lease_epoch=0,
                    lane_key="lane-2",
                    slot_id="subagent:implement:review",
                    reasoning_effort="low",
                    spawn_seq=1,
                ),
            ),
            # cross-step (same lane-1, different step-3 with attempt_no=2 -> also cross-attempt)
            (
                "step_and_attempt",
                ReservationFence(
                    supervisor_epoch=1,
                    step_id="step-3",
                    attempt_no=2,
                    lease_epoch=0,
                    lane_key="lane-1",
                    slot_id="subagent:implement:review",
                    reasoning_effort="low",
                    spawn_seq=1,
                ),
            ),
            # slot_id mismatch (stage:implement with spawn_seq=0)
            (
                "slot_id",
                ReservationFence(
                    supervisor_epoch=1,
                    step_id="step-1",
                    attempt_no=1,
                    lease_epoch=0,
                    lane_key="lane-1",
                    slot_id="stage:implement",
                    reasoning_effort="low",
                    spawn_seq=0,
                ),
            ),
            # reasoning_effort mismatch (high vs low, authorized by pick)
            (
                "reasoning_effort",
                ReservationFence(
                    supervisor_epoch=1,
                    step_id="step-1",
                    attempt_no=1,
                    lease_epoch=0,
                    lane_key="lane-1",
                    slot_id="subagent:implement:review",
                    reasoning_effort="high",
                    spawn_seq=1,
                ),
            ),
            # spawn_seq mismatch (2 vs 1)
            (
                "spawn_seq",
                ReservationFence(
                    supervisor_epoch=1,
                    step_id="step-1",
                    attempt_no=1,
                    lease_epoch=0,
                    lane_key="lane-1",
                    slot_id="subagent:implement:review",
                    reasoning_effort="low",
                    spawn_seq=2,
                ),
            ),
        ]

        # Test BOTH pending_reserve (ceiling-exclusion) AND reserved_unstarted (idempotent replay)
        for status, res_id, idem_key in (
            (STATUS_PENDING_RESERVE, None, "r7-pending-idem"),
            (STATUS_RESERVED_UNSTARTED, "res_r7_existing_01", "r7-reserved-idem"),
        ):
            with self.store.write_tx() as conn:
                conn.execute("DELETE FROM workflow_route_reservations WHERE run_id = 'run-r7'")
                insert_route_reservation_in_tx(
                    conn,
                    RouteReservationSpec(
                        quota_idem_key=idem_key,
                        reservation_id=res_id,
                        run_id="run-r7",
                        lane_key="lane-1",
                        step_id="step-1",
                        attempt_no=1,
                        slot_id="subagent:implement:review",
                        subagent_id="review",
                        spawn_seq=1,
                        route_id=_ROUTE_A,
                        reasoning_effort="low",
                        reserved_microusd=100,
                        status=status,
                    ),
                    now_us=_NOW_US,
                )
                # Exact identity succeeds (excluding pending_reserve from ceiling or replaying reserved_unstarted)
                exact_res = self.ledger.reserve_in_tx(
                    conn,
                    run_id="run-r7",
                    route_id=_ROUTE_A,
                    max_cost_microusd=100,
                    idempotency_key=idem_key,
                    fence=base_fence,
                )
                self.assertTrue(exact_res.admitted)
                if res_id is not None:
                    self.assertEqual(exact_res.reservation_id, res_id)

                # Every single mismatched identity dimension fails closed with WorkflowQuotaConflictError
                for label, bad_fence in mismatched_fences:
                    with self.assertRaises(WorkflowQuotaConflictError, msg=f"{status}:{label}") as ctx:
                        self.ledger.reserve_in_tx(
                            conn,
                            run_id="run-r7",
                            route_id=_ROUTE_A,
                            max_cost_microusd=100,
                            idempotency_key=idem_key,
                            fence=bad_fence,
                        )
                    self.assertEqual(ctx.exception.code, "QUOTA_IDEM_KEY_MISMATCH")

                # Pure cross-step (same lane_key='lane-1', same attempt_no=1, different step_id='step-4')
                _seed_step(conn, run_id="run-r7", lane_key="lane-1", step_id="step-4", attempt_no=0)
                step_only_fence = ReservationFence(
                    supervisor_epoch=1,
                    step_id="step-4",
                    attempt_no=1,
                    lease_epoch=0,
                    lane_key="lane-1",
                    slot_id="subagent:implement:review",
                    reasoning_effort="low",
                    spawn_seq=1,
                )
                with self.assertRaises(WorkflowQuotaConflictError) as ctx_step:
                    self.ledger.reserve_in_tx(
                        conn,
                        run_id="run-r7",
                        route_id=_ROUTE_A,
                        max_cost_microusd=100,
                        idempotency_key=idem_key,
                        fence=step_only_fence,
                    )
                self.assertEqual(ctx_step.exception.code, "QUOTA_IDEM_KEY_MISMATCH")
                conn.execute("DELETE FROM workflow_steps WHERE run_id = 'run-r7' AND step_id = 'step-4'")

                # Pure cross-attempt (same lane_key='lane-1', same step_id='step-1', attempt_no=2 vs 1)
                conn.execute(
                    "UPDATE workflow_steps SET attempt_no = 1 WHERE run_id = 'run-r7' AND step_id = 'step-1'"
                )
                attempt_only_fence = ReservationFence(
                    supervisor_epoch=1,
                    step_id="step-1",
                    attempt_no=2,
                    lease_epoch=0,
                    lane_key="lane-1",
                    slot_id="subagent:implement:review",
                    reasoning_effort="low",
                    spawn_seq=1,
                )
                with self.assertRaises(WorkflowQuotaConflictError) as ctx_att:
                    self.ledger.reserve_in_tx(
                        conn,
                        run_id="run-r7",
                        route_id=_ROUTE_A,
                        max_cost_microusd=100,
                        idempotency_key=idem_key,
                        fence=attempt_only_fence,
                    )
                self.assertEqual(ctx_att.exception.code, "QUOTA_IDEM_KEY_MISMATCH")
                conn.execute(
                    "UPDATE workflow_steps SET attempt_no = 0 WHERE run_id = 'run-r7' AND step_id = 'step-1'"
                )


if __name__ == "__main__":
    unittest.main()
