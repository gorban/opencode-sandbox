"""Unit, contract-parity, TOCTOU, and adversarial security tests for PRD N3 surfaces & target rollups."""

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from typing import Any

from oc_workflow.dashboard_adapter import (
    DashboardWireAdapter,
    DashboardWireError,
    ERR_FRAME_INVALID,
    ERR_INTERNAL,
    ERR_OP_DISABLED,
    map_error_to_wire_code,
)
from oc_workflow.engine import WorkflowEngine
from oc_workflow.errors import (
    ERR_MCP_CANARY_BLOCKED,
    ERR_MCP_PROJECT_FORBIDDEN,
    ERR_MCP_RECORD_FORBIDDEN,
    ERR_ORCHESTRATOR_OVERLAYS_DISABLED,
    ERR_PROJECT_OVERLAYS_DISABLED,
    ERR_STORE_DEGRADED_HALT,
    ERR_SURFACE_CAS_CONFLICT,
    ERR_SURFACE_CAS_PARTIAL_PAIR,
    ERR_SURFACE_CAPACITY_EXCEEDED,
    ERR_SURFACE_DIGEST_MISMATCH,
    ERR_SURFACE_FORBIDDEN_CHIP_KIND,
    ERR_SURFACE_FORBIDDEN_CONTENT,
    ERR_SURFACE_FORBIDDEN_KEY,
    ERR_SURFACE_IMMUTABLE_OWNER,
    ERR_SURFACE_INTEGRITY_FAILED,
    ERR_SURFACE_NOT_FOUND,
    ERR_SURFACE_NOT_OWNER,
    ERR_SURFACE_PAYLOAD_TOO_COMPLEX,
    ERR_SURFACE_PAYLOAD_TOO_DEEP,
    ERR_SURFACE_PAYLOAD_TOO_LARGE,
    ERR_SURFACE_REVISION_CONFLICT,
    ERR_SURFACE_TARGET_FORBIDDEN,
    ERR_SURFACE_UNKNOWN_KEY,
    ERR_UNAUTHORIZED,
    ERR_WORKFLOW_LEASE_EXPIRED,
    ERR_WORKFLOW_RUN_NOT_ACTIVE,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStaleError,
)
from oc_workflow.inbox import HumanInboxService
from oc_workflow.metrics import HostMetricsAggregator, SupervisionFakeClock
from oc_workflow.ports import (
    EffectiveTargetScope,
    FakeClock,
    LaneCaps,
    OrchestratorTarget,
    Principal,
    Role,
    WorkflowRunLeaseGrant,
)
from oc_workflow.store import (
    WorkflowStore,
    detect_inbox_schema_mode,
    open_workflow_store,
    verify_sqlite_schema_hygiene,
)
from oc_workflow.supervision_policy import SimpleOverlapCanaryScanner
from oc_workflow.surfaces import (
    CURSOR_RE,
    ERR_CURSOR_INVALID,
    MAX_PROJECT_OVERLAYS_PER_PROJECT,
    MAX_WORKFLOW_DEFAULT_SURFACES_PER_RUN,
    MAX_WORKFLOW_OVERLAYS_PER_RUN,
    McpCallerContext,
    OWNER_ORCHESTRATOR_OVERLAY,
    OWNER_WORKFLOW_DEFAULT,
    SCOPE_PROJECT,
    SCOPE_WORKFLOW_RUN,
    SOURCE_BUILTIN,
    SOURCE_OPERATOR,
    SOURCE_ORCHESTRATOR,
    SqliteSurfaceTargetResolver,
    SurfacePolicyConfig,
    SurfaceService,
    WITHHELD_REASONS,
    _OverlayWriteSpec,
    _decode_surface_cursor,
    _encode_surface_cursor,
    _parse_verified_enums,
    _row_to_verified_record,
    _target_in_live_subtree,
    _validate_spec_obj,
    _verify_row_pairing_invariants,
    build_surface_service,
    compute_surface_content_digest,
    compute_surface_uid,
    make_withheld_wire,
    map_lane_state_for_wire,
    map_run_status_for_wire,
    validate_surface_state,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_CONTRACT_SCHEMA_DIR = _REPO_ROOT / "apps" / "dashboard" / "src" / "lib" / "contract" / "schema"

_PLAN_DIGEST = "a" * 64
_SPEC_DIGEST = "b" * 64
_PARAMS_DIGEST = "c" * 64
_DAEMON_INC = "d" * 64


class _StubTargetResolver:
    def __init__(
        self,
        *,
        allowed_lanes: set[tuple[str, str, str]] | None = None,
        allowed_chips: set[tuple[str, str, str, str]] | None = None,
    ) -> None:
        self.allowed_lanes = allowed_lanes if allowed_lanes is not None else set()
        self.allowed_chips = allowed_chips if allowed_chips is not None else set()

    def is_lane_authorized_for_scope(
        self,
        *,
        scope_kind: str,
        scope_id: str,
        lane_ref: str,
        live_subtree_targets: frozenset[tuple[str, str]],
    ) -> bool:
        return bool(live_subtree_targets) and (scope_kind, scope_id, lane_ref) in self.allowed_lanes

    def is_chip_target_authorized_for_scope(
        self,
        *,
        scope_kind: str,
        scope_id: str,
        chip_kind: str,
        target_id: str,
        live_subtree_targets: frozenset[tuple[str, str]],
    ) -> bool:
        return bool(live_subtree_targets) and (
            scope_kind,
            scope_id,
            chip_kind,
            target_id,
        ) in self.allowed_chips


class _StubLeasePort:
    def __init__(
        self,
        *,
        active: bool = True,
        orchestrator_target: OrchestratorTarget | None = None,
    ) -> None:
        self.active = active
        self.orchestrator_target = orchestrator_target

    def verify_active_lease(self, txn: sqlite3.Connection, **kwargs: Any) -> WorkflowRunLeaseGrant:
        del txn
        if not self.active:
            raise WorkflowLeaseError("LEASE_EXPIRED", "Lease expired or revoked")
        return WorkflowRunLeaseGrant(
            lease_request_id="req_1",
            run_id=str(kwargs["run_id"]),
            workflow_id="builtin/prd-delivery-pipeline",
            spec_digest=str(kwargs["expected_spec_digest"]),
            workflow_plan_digest=str(kwargs["expected_plan_digest"]),
            semantics_version=str(kwargs["expected_semantics_version"]),
            route_kind="synthetic",
            instance_name=str(kwargs["expected_instance_name"]),
            run_parameters_digest=str(kwargs["expected_run_parameters_digest"]),
            grant_generation=int(kwargs["grant_generation"]),
            daemon_incarnation=_DAEMON_INC,
            owner_principal="orch-1",
            owner_role="orchestrator",
            autonomy="observe_only",
            effective_target_scope=EffectiveTargetScope(target_selector="launched_targets"),
            allowed_orchestrator_signals=frozenset(),
            lane_caps=LaneCaps(max_turns=10, max_review_rounds=2, max_spawns=4),
            nudge_caps_json="{}",
            decisions_caps_json="{}",
            blind_check_caps_json="{}",
            issued_at_us=1_000,
            expires_at_us=9_999_999_999_999_999,
            orchestrator_target=self.orchestrator_target,
        )


def _seed_workflow_run(
    store: WorkflowStore,
    *,
    run_id: str = "run_1",
    instance_name: str = "inst-1",
    status: str = "running",
    owner_role: str = "orchestrator",
    owner_principal: str = "orch-1",
) -> None:
    pause_json = '["operator_paused"]' if status == "paused" else "[]"
    with store.write_tx() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO workflow_spec_snapshots (
                workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                semantics_version, route_kind, source_provenance, plan_json, created_at_us
            ) VALUES (?, ?, 'builtin/prd-delivery-pipeline', 1,
                      'wave1-statechart-v1', 'synthetic', 'built-in', '{}', 1000)
            """,
            (_PLAN_DIGEST, _SPEC_DIGEST),
        )
        conn.execute(
            """
            INSERT INTO workflow_runs (
                run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
                mode, route_kind, semantics_version, status, pause_reasons_json,
                autonomy, is_exclusive, state_version, state_json, run_parameters_json,
                run_parameters_digest, lease_request_id, grant_generation,
                lease_expires_at_us, effective_target_scope_json, lease_caps_json,
                cumulative_usage_json, owner_principal, owner_role, started_by,
                started_by_role, survives_restart, last_event_seq, created_at_us, updated_at_us
            ) VALUES (?, 'builtin/prd-delivery-pipeline', ?, ?, ?,
                      'statechart', 'synthetic', 'wave1-statechart-v1', ?, ?,
                      'observe_only', 0, 1, '{}', '{}',
                      ?, NULL, 1, 9999999999999999, '{}', '{}',
                      '{}', ?, ?, ?, ?, 0, 0, 1000, 1000)
            """,
            (
                run_id,
                _SPEC_DIGEST,
                _PLAN_DIGEST,
                instance_name,
                status,
                pause_json,
                _PARAMS_DIGEST,
                owner_principal,
                owner_role,
                owner_principal,
                owner_role,
            ),
        )


def _make_caller(
    *,
    identifier: str = "orch-1",
    role: Role = Role.ORCHESTRATOR,
    channel: str = "orchestrator_mcp",
    coord_role: str = "orchestrator",
    projects: frozenset[str] = frozenset({"proj-1"}),
    targets: frozenset[tuple[str, str]] = frozenset({("sb-1", "inc-1")}),
) -> McpCallerContext:
    return McpCallerContext(
        principal=Principal(role=role, identifier=identifier, channel=channel),
        coord_role=coord_role,
        orchestrator_addr="orch-main",
        orchestrator_incarnation_id="orch-inc-1",
        daemon_incarnation=_DAEMON_INC,
        authorized_project_ids=projects,
        live_subtree_targets=targets,
    )


def _all_eight_component_states(*, is_default: bool) -> dict[str, dict[str, Any]]:
    status_val = "running" if is_default else "On track"
    lane_state = "ok" if is_default else "Building"
    chip_kind = "workflow_signal" if is_default else "open_thread"
    return {
        "status_card": {"status": status_val, "detail": "All checks green"},
        "metric_kpi": {"label": "Checks passed", "value": 12, "of": 14},
        "kv_table": {"rows": [{"key": "Branch", "value": "feat-surfaces"}]},
        "lane_health_matrix": {"lanes": [{"lane_ref": "lane-1", "state": lane_state}]},
        "timeline_log": {"events": [{"at": 1_760_000_000_123, "text": "Stage started"}]},
        "checklist_progress": {"items": [{"text": "Schema validated", "done": True}]},
        "sparkline_series": {"label": "Latency ms", "values": [10, 20, 15, 30]},
        "action_chips": {"chips": [{"chip_kind": chip_kind, "target_id": "thread-1"}]},
    }


class TestStoreMigrationAndRollups(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_fresh_store_creates_n3_tables_with_zero_new_triggers(self) -> None:
        store = open_workflow_store(self.db_dir, now_us=1000)
        self.addCleanup(store.close)
        with store.read_conn() as conn:
            verify_sqlite_schema_hygiene(conn)
            self.assertEqual(detect_inbox_schema_mode(conn), "wave1c")
            seq = conn.execute("SELECT last_seq FROM dashboard_surface_seq WHERE id = 1").fetchone()
            self.assertEqual(int(seq["last_seq"]), 0)
            triggers = [
                str(r["name"])
                for r in conn.execute(
                    "SELECT name FROM main.sqlite_master WHERE type = 'trigger'"
                ).fetchall()
            ]
            for name in triggers:
                self.assertNotIn("surface", name)
                self.assertNotIn("rollup", name)
                self.assertNotIn("note", name)

    def test_migrated_store_adds_n3_tables_and_seeds_seq(self) -> None:
        first = open_workflow_store(self.db_dir, now_us=1000)
        first.close()
        raw = sqlite3.connect(self.db_dir / "registry.sqlite")
        raw.execute("PRAGMA foreign_keys = OFF")
        for tbl in (
            "dashboard_surfaces",
            "dashboard_surface_seq",
            "metrics_rollups_by_target",
            "human_inbox_notes",
        ):
            raw.execute(f"DROP TABLE {tbl}")
        raw.commit()
        raw.close()

        reopened = open_workflow_store(self.db_dir, now_us=2000)
        self.addCleanup(reopened.close)
        with reopened.read_conn() as conn:
            verify_sqlite_schema_hygiene(conn)
            self.assertEqual(detect_inbox_schema_mode(conn), "wave1c")
            seq = conn.execute("SELECT last_seq FROM dashboard_surface_seq WHERE id = 1").fetchone()
            self.assertEqual(int(seq["last_seq"]), 0)

    def test_metrics_rollups_by_target_isolates_mid_bucket_rotation_and_prunes(self) -> None:
        store = open_workflow_store(self.db_dir, now_us=1000)
        self.addCleanup(store.close)
        _seed_workflow_run(store, run_id="run_1")
        clock = SupervisionFakeClock(start_us=1_760_000_000_000_000)
        agg = HostMetricsAggregator(store=store, clock=clock, run_id="run_1")
        self.assertEqual(agg.flush_rollups(), 0)

        # Unregistered lane increments metrics_rollups but NEVER attributes to metrics_rollups_by_target
        agg.increment_rollup("ghost-lane", "calls", 1.0)

        # Register inc-1 and increment inside bucket
        agg.register_lane(lane_key="lane-1", sandbox_addr="sb-1", incarnation_id="inc-1")
        agg.increment_rollup("lane-1", "calls", 2.0)

        # Rotate same lane_key mid-bucket to (sb-2, inc-2) and increment again before flush
        agg.register_lane(lane_key="lane-1", sandbox_addr="sb-2", incarnation_id="inc-2")
        agg.increment_rollup("lane-1", "calls", 5.0)
        self.assertGreater(agg.flush_rollups(), 0)

        # Second flush merges into existing rows cleanly
        agg.increment_rollup("lane-1", "calls", 3.0)
        self.assertGreater(agg.flush_rollups(), 0)

        with store.read_conn() as conn:
            rows = conn.execute(
                """
                SELECT lane_key, sandbox_addr, incarnation_id, counters_json
                  FROM metrics_rollups_by_target
                 WHERE run_id = 'run_1' AND resolution_s = 300
                 ORDER BY sandbox_addr ASC
                """
            ).fetchall()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["sandbox_addr"], "sb-1")
            self.assertEqual(rows[0]["incarnation_id"], "inc-1")
            self.assertEqual(json.loads(rows[0]["counters_json"])["calls"], 2.0)
            self.assertEqual(rows[1]["sandbox_addr"], "sb-2")
            self.assertEqual(rows[1]["incarnation_id"], "inc-2")
            self.assertEqual(json.loads(rows[1]["counters_json"])["calls"], 8.0)

        # Advance 31 days and flush again -> prunes old buckets from BOTH tables without FK error
        clock.advance_us(31 * 86_400 * 1_000_000)
        agg.increment_rollup("lane-1", "calls", 1.0)
        agg.flush_rollups()
        with store.read_conn() as conn:
            cnt_old = conn.execute(
                "SELECT COUNT(*) AS c FROM metrics_rollups_by_target WHERE sandbox_addr = 'sb-1'"
            ).fetchone()
            self.assertEqual(int(cnt_old["c"]), 0)


class TestSurfaceServiceAndContractParity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_dir = Path(self._tmp.name)
        self.store = open_workflow_store(self.db_dir, now_us=1000)
        self.addCleanup(self.store.close)
        _seed_workflow_run(self.store, run_id="run_1")
        self.clock = FakeClock(start_us=1_760_000_000_000_000)
        self.resolver = _StubTargetResolver(
            allowed_lanes={
                (SCOPE_WORKFLOW_RUN, "run_1", "lane-1"),
                (SCOPE_PROJECT, "proj-1", "lane-1"),
            },
            allowed_chips={
                (SCOPE_WORKFLOW_RUN, "run_1", "open_thread", "thread-1"),
                (SCOPE_PROJECT, "proj-1", "open_thread", "thread-1"),
            },
        )
        self.lease_port = _StubLeasePort(active=True)
        self.degraded = False
        self.service = SurfaceService(
            self.store,
            clock=self.clock,
            target_resolver=self.resolver,
            lease_port=self.lease_port,
            policy=SurfacePolicyConfig(
                orchestrator_overlays_enabled=True,
                orchestrator_project_overlays_enabled=True,
            ),
            degraded_checker=lambda: self.degraded,
            canary_scanner=SimpleOverlapCanaryScanner(["CANARY_SECRET_TOKEN"]),
        )
        self.operator = Principal(role=Role.OPERATOR, identifier="op-1", channel="dashboard_http")
        self.caller = _make_caller()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_contract_schema_parity_all_eight_kinds_and_dp05(self) -> None:
        surface_schema = json.loads((_CONTRACT_SCHEMA_DIR / "surface.schema.json").read_text("utf-8"))
        queries_schema = json.loads((_CONTRACT_SCHEMA_DIR / "queries.schema.json").read_text("utf-8"))
        common_schema = json.loads((_CONTRACT_SCHEMA_DIR / "common.schema.json").read_text("utf-8"))

        # Verify our constants match common.schema.json bounds verbatim
        self.assertEqual(common_schema["$defs"]["authored_name_r"]["properties"]["text"]["maxLength"], 120)
        self.assertEqual(common_schema["$defs"]["authored_name_r"]["properties"]["text"]["x-oc-max-bytes"], 480)
        self.assertEqual(common_schema["$defs"]["authored_title_r"]["properties"]["text"]["maxLength"], 200)
        self.assertEqual(common_schema["$defs"]["authored_title_r"]["properties"]["text"]["x-oc-max-bytes"], 800)
        self.assertEqual(set(common_schema["$defs"]["withheld_reason"]["enum"]), WITHHELD_REASONS)

        # Insert all 8 workflow_default surfaces + all 8 orchestrator_overlay surfaces
        with self.store.write_tx() as conn:
            for idx, (kind, state) in enumerate(_all_eight_component_states(is_default=True).items()):
                self.service.upsert_workflow_default_in_tx(
                    conn,
                    workflow_run_id="run_1",
                    surface_id=f"def-{kind}",
                    source_label=SOURCE_BUILTIN if idx % 2 == 0 else SOURCE_OPERATOR,
                    component_kind=kind,
                    title=f"Default {kind}",
                    priority=900 - idx,
                    spec={"schema_version": "oc-ui@1", "metric_ids": ["workflow.run_status"], "columns": ["status"]},
                    state=state,
                    now_us=self.clock.wall_us(),
                )
        for idx, (kind, state) in enumerate(_all_eight_component_states(is_default=False).items()):
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id=f"ov-{kind}",
                component_kind=kind,
                title=f"Overlay {kind}",
                priority=400 - idx,
                state=state,
            )

        # Traverse all 16 pages via DP-05 DashboardWireAdapter.run_surfaces_page
        dummy: Any = object()
        adapter = DashboardWireAdapter(store=self.store, engine=dummy, inbox=dummy, surfaces=self.service)

        seen_ids: list[str] = []
        cursor: str | None = None
        dp05_allowed_keys = set(queries_schema["$defs"]["data_run_surfaces"]["properties"].keys())
        while True:
            wire_page = adapter.run_surfaces_page(self.operator, run_id="run_1", cursor=cursor)
            self.assertTrue(set(wire_page.keys()).issubset(dp05_allowed_keys))
            self.assertEqual(wire_page["run_id"], "run_1")
            self.assertEqual(wire_page["surface_count"], 16)
            surf = wire_page["surface"]
            def_name = f"surface_{surf['owner_kind']}_{surf['kind']}"
            schema_def = surface_schema["$defs"][def_name]
            self.assertEqual(set(surf.keys()), set(schema_def["required"]))
            self.assertEqual(surf["title"]["truncated"], False)
            seen_ids.append(surf["surface_id"])
            cursor = wire_page.get("next_cursor")
            if cursor is None:
                break
            self.assertIsNotNone(CURSOR_RE.fullmatch(cursor))

        self.assertEqual(len(seen_ids), 16)
        self.assertTrue(seen_ids[0].startswith("def-"))
        self.assertTrue(seen_ids[-1].startswith("ov-"))

    def test_strict_dual_cas_matrix_on_upsert_patch_delete(self) -> None:
        # 1. Partial CAS pair on create rejected
        with self.assertRaises(WorkflowSchemaError) as ctx:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                component_kind="status_card",
                title="Progress",
                priority=100,
                state={"status": "Running", "detail": "Step 1"},
                expected_revision=1,
                expected_content_digest=None,
            )
        self.assertEqual(ctx.exception.code, ERR_SURFACE_CAS_PARTIAL_PAIR)

        # 2. Create with non-null expectation rejected
        with self.assertRaises(WorkflowStaleError) as ctx2:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                component_kind="status_card",
                title="Progress",
                priority=100,
                state={"status": "Running", "detail": "Step 1"},
                expected_revision=1,
                expected_content_digest="0" * 64,
            )
        self.assertEqual(ctx2.exception.code, ERR_SURFACE_CAS_CONFLICT)

        # 3. Create with (None, None) succeeds
        created = self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-1",
            component_kind="status_card",
            title="Progress",
            priority=100,
            state={"status": "Running", "detail": "Step 1"},
        )
        self.assertEqual(created.surface_revision, 1)

        # 4. Existing-row upsert with (None, None) rejected
        with self.assertRaises(WorkflowStaleError) as ctx3:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                component_kind="status_card",
                title="Progress 2",
                priority=100,
                state={"status": "Running", "detail": "Step 2"},
            )
        self.assertEqual(ctx3.exception.code, ERR_SURFACE_CAS_CONFLICT)

        # 5. Stale revision rejected
        with self.assertRaises(WorkflowStaleError) as ctx4:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                component_kind="status_card",
                title="Progress 2",
                priority=100,
                state={"status": "Running", "detail": "Step 2"},
                expected_revision=99,
                expected_content_digest=created.content_digest,
            )
        self.assertEqual(ctx4.exception.code, ERR_SURFACE_REVISION_CONFLICT)

        # 6. Stale digest rejected
        with self.assertRaises(WorkflowStaleError) as ctx5:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                component_kind="status_card",
                title="Progress 2",
                priority=100,
                state={"status": "Running", "detail": "Step 2"},
                expected_revision=1,
                expected_content_digest="f" * 64,
            )
        self.assertEqual(ctx5.exception.code, ERR_SURFACE_DIGEST_MISMATCH)

        # 7. Exact dual-CAS no-op preserves revision
        noop = self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-1",
            component_kind="status_card",
            title="Progress",
            priority=100,
            state={"status": "Running", "detail": "Step 1"},
            expected_revision=1,
            expected_content_digest=created.content_digest,
        )
        self.assertEqual(noop.surface_revision, 1)

        # 8. Exact dual-CAS update increments revision
        updated = self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-1",
            component_kind="status_card",
            title="Progress 2",
            priority=120,
            state={"status": "Running", "detail": "Step 2"},
            expected_revision=1,
            expected_content_digest=created.content_digest,
        )
        self.assertEqual(updated.surface_revision, 2)

        # 9. Patch with missing CAS rejected; exact dual-CAS patch succeeds (both partial & full)
        missing_cas: Any = None
        with self.assertRaises(WorkflowSchemaError) as ctx6:
            self.service.patch_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                expected_revision=missing_cas,
                expected_content_digest=missing_cas,
                title="Nope",
            )
        self.assertEqual(ctx6.exception.code, ERR_SURFACE_CAS_PARTIAL_PAIR)

        patched = self.service.patch_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-1",
            expected_revision=2,
            expected_content_digest=updated.content_digest,
            title="Progress 3",
            priority=150,
            state={"status": "Done", "detail": "Step 3"},
        )
        self.assertEqual(patched.surface_revision, 3)

        # Patch keeping existing fields (None args) is a no-op preserving revision
        patched_noop = self.service.patch_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-1",
            expected_revision=3,
            expected_content_digest=patched.content_digest,
        )
        self.assertEqual(patched_noop.surface_revision, 3)

        # 10. Delete with exact dual-CAS succeeds; deleting again returns SURFACE_NOT_FOUND
        deleted = self.service.delete_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-1",
            expected_revision=3,
            expected_content_digest=patched.content_digest,
        )
        self.assertTrue(deleted["deleted"])
        with self.assertRaises(WorkflowPolicyError) as ctx7:
            self.service.delete_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                expected_revision=3,
                expected_content_digest=patched.content_digest,
            )
        self.assertEqual(ctx7.exception.code, ERR_SURFACE_NOT_FOUND)
        with self.assertRaises(WorkflowPolicyError) as ctx8:
            self.service.patch_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                expected_revision=3,
                expected_content_digest=patched.content_digest,
                title="Ghost",
            )
        self.assertEqual(ctx8.exception.code, ERR_SURFACE_NOT_FOUND)

    def test_default_deny_policies_and_project_overlay_caps_and_cleanup(self) -> None:
        default_svc = SurfaceService(
            self.store,
            clock=self.clock,
            target_resolver=self.resolver,
            lease_port=self.lease_port,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx:
            default_svc.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                component_kind="status_card",
                title="Blocked",
                priority=10,
                state={"status": "Ok", "detail": "Blocked"},
            )
        self.assertEqual(ctx.exception.code, ERR_ORCHESTRATOR_OVERLAYS_DISABLED)

        # Project overlays disabled returns empty page on wire and fails closed on write
        run_only_svc = SurfaceService(
            self.store,
            clock=self.clock,
            target_resolver=self.resolver,
            lease_port=self.lease_port,
            policy=SurfacePolicyConfig(orchestrator_overlays_enabled=True, orchestrator_project_overlays_enabled=False),
        )
        with self.assertRaises(WorkflowPolicyError) as ctx2:
            run_only_svc.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_PROJECT,
                workflow_run_id=None,
                project_id="proj-1",
                surface_id="p-1",
                component_kind="status_card",
                title="Project",
                priority=10,
                state={"status": "Ok", "detail": "Project"},
            )
        self.assertEqual(ctx2.exception.code, ERR_PROJECT_OVERLAYS_DISABLED)
        empty_proj = run_only_svc.page_project_surfaces_for_wire(self.operator, project_id="proj-1")
        self.assertEqual(empty_proj.surface_count, 0)
        self.assertIsNone(empty_proj.surface)

        # Enabled project overlays enforce strict max 4 cap
        for i in range(MAX_PROJECT_OVERLAYS_PER_PROJECT):
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_PROJECT,
                workflow_run_id=None,
                project_id="proj-1",
                surface_id=f"p-{i}",
                component_kind="status_card",
                title=f"Proj {i}",
                priority=10 + i,
                state={"status": "Ok", "detail": "Detail"},
            )
        with self.assertRaises(WorkflowPolicyError) as ctx3:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_PROJECT,
                workflow_run_id=None,
                project_id="proj-1",
                surface_id="p-overflow",
                component_kind="status_card",
                title="Overflow",
                priority=10,
                state={"status": "Ok", "detail": "Detail"},
            )
        self.assertEqual(ctx3.exception.code, ERR_SURFACE_CAPACITY_EXCEEDED)

        # Project page works via adapter
        dummy: Any = object()
        adapter = DashboardWireAdapter(store=self.store, engine=dummy, inbox=dummy, surfaces=self.service)
        proj_page = adapter.project_surfaces_page(self.operator, project_id="proj-1")
        self.assertEqual(proj_page["project_id"], "proj-1")
        self.assertEqual(proj_page["surface_count"], 4)

        # Non-operator cannot cleanup; operator cleans up all 4, then 0 on repeat
        with self.assertRaises(WorkflowAuthError) as ctx4:
            self.service.cleanup_stopped_project_overlays("proj-1", actor=self.caller.principal)
        self.assertEqual(ctx4.exception.code, ERR_UNAUTHORIZED)
        self.assertEqual(self.service.cleanup_stopped_project_overlays("proj-1", actor=self.operator), 4)
        self.assertEqual(self.service.cleanup_stopped_project_overlays("proj-1", actor=self.operator), 0)

        # Run overlay max 8 cap
        for i in range(MAX_WORKFLOW_OVERLAYS_PER_RUN):
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id=f"r-{i}",
                component_kind="status_card",
                title=f"Run {i}",
                priority=10,
                state={"status": "Ok", "detail": "Detail"},
            )
        with self.assertRaises(WorkflowPolicyError) as ctx5:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="r-overflow",
                component_kind="status_card",
                title="Overflow",
                priority=10,
                state={"status": "Ok", "detail": "Detail"},
            )
        self.assertEqual(ctx5.exception.code, ERR_SURFACE_CAPACITY_EXCEEDED)

    def test_hostile_payloads_canary_and_target_authorization(self) -> None:
        # Prototype pollution, HTML/XML, entities, URI schemes, protocol-relative, Markdown, framing tags
        hostile_strings = [
            "<script>alert(1)</script>",
            "<object data=x>",
            "&#60;img&#62;",
            "javascript:alert(1)",
            "javascript :alert(1)",
            "https://evil.invalid/track.png",
            "blob:null/123",
            "//evil.invalid/x",
            "![img](x)",
            "[click](y)",
            "<oc-untrusted-data nonce=1>",
            "</oc-untrusted-data>",
        ]
        for bad in hostile_strings:
            with self.assertRaises(WorkflowSchemaError) as ctx:
                validate_surface_state(
                    "status_card",
                    {"status": "Ok", "detail": bad},
                    owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
                )
            self.assertEqual(ctx.exception.code, ERR_SURFACE_FORBIDDEN_CONTENT)

        # Prototype pollution key
        with self.assertRaises(WorkflowSchemaError) as ctx_p:
            validate_surface_state(
                "status_card",
                {"__proto__": "x", "status": "Ok", "detail": "Hi"},
                owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            )
        self.assertEqual(ctx_p.exception.code, ERR_SURFACE_FORBIDDEN_KEY)

        # Non-string key, deep JSON, >512 nodes, >32 KiB state, unknown component, non-mapping state
        non_str_key: Any = {1: "a"}
        with self.assertRaises(WorkflowSchemaError) as ctx_k:
            validate_surface_state("status_card", non_str_key, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
        self.assertEqual(ctx_k.exception.code, ERR_SURFACE_UNKNOWN_KEY)
        deep: Any = "x"
        for _ in range(8):
            deep = [deep]
        with self.assertRaises(WorkflowSchemaError) as ctx_d:
            validate_surface_state("status_card", {"status": deep, "detail": "a"}, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
        self.assertEqual(ctx_d.exception.code, ERR_SURFACE_PAYLOAD_TOO_DEEP)
        with self.assertRaises(WorkflowSchemaError) as ctx_n:
            validate_surface_state(
                "sparkline_series",
                {"label": "x", "values": [1] * 600},
                owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            )
        self.assertEqual(ctx_n.exception.code, ERR_SURFACE_PAYLOAD_TOO_COMPLEX)
        validate_surface_state(
            "timeline_log",
            {"events": [{"at": i, "text": "a" * 300} for i in range(64)]},
            owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
        )
        with self.assertRaises(WorkflowSchemaError) as ctx_big:
            validate_surface_state(
                "timeline_log",
                {"events": [{"at": i, "text": "\U0001f600" * 300} for i in range(64)]},
                owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            )
        self.assertEqual(ctx_big.exception.code, ERR_SURFACE_PAYLOAD_TOO_LARGE)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("nonexistent", {}, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("status_card", "not-a-dict", owner_kind=OWNER_ORCHESTRATOR_OVERLAY)

        # Forbidden chip kinds on overlay (mutating chips denied)
        with self.assertRaises(WorkflowSchemaError) as ctx_chip:
            validate_surface_state(
                "action_chips",
                {"chips": [{"chip_kind": "workflow_signal", "target_id": "run_1"}]},
                owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            )
        self.assertEqual(ctx_chip.exception.code, ERR_SURFACE_FORBIDDEN_CHIP_KIND)

        # Write-time canary block across overlay text fields
        with self.assertRaises(WorkflowPolicyError) as ctx_c:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-canary",
                component_kind="status_card",
                title="Safe title",
                priority=10,
                state={"status": "Ok", "detail": "Leaked CANARY_SECRET_TOKEN here"},
            )
        self.assertEqual(ctx_c.exception.code, ERR_MCP_CANARY_BLOCKED)

        # Read-time canary withholding projects Withheld(reason_code="self_check_failed")
        with self.store.write_tx() as conn:
            self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-canary",
                source_label=SOURCE_BUILTIN,
                component_kind="status_card",
                title="Contains CANARY_SECRET_TOKEN",
                priority=500,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"status": "running", "detail": "Fine"},
                now_us=self.clock.wall_us(),
            )
        page = self.service.page_run_surfaces_for_wire(self.operator, run_id="run_1")
        assert page.surface is not None
        self.assertEqual(page.surface["title"], {"placeholder": "WITHHELD", "reason_code": "self_check_failed"})

        # Out-of-scope lane_ref and action_chips target_id fail with uniform SURFACE_TARGET_FORBIDDEN
        with self.assertRaises(WorkflowAuthError) as ctx_l:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-lane",
                component_kind="lane_health_matrix",
                title="Lanes",
                priority=10,
                state={"lanes": [{"lane_ref": "other-lane", "state": "Ok"}]},
            )
        self.assertEqual(ctx_l.exception.code, ERR_SURFACE_TARGET_FORBIDDEN)
        with self.assertRaises(WorkflowAuthError) as ctx_ch:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-chip",
                component_kind="action_chips",
                title="Nav",
                priority=10,
                state={"chips": [{"chip_kind": "open_thread", "target_id": "other-thread"}]},
            )
        self.assertEqual(ctx_ch.exception.code, ERR_SURFACE_TARGET_FORBIDDEN)

        # Read-time target omission when target leaves SubtreeBudget
        self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-lane-ok",
            component_kind="lane_health_matrix",
            title="Lanes",
            priority=50,
            state={"lanes": [{"lane_ref": "lane-1", "state": "Ok"}]},
        )
        self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-chip-ok",
            component_kind="action_chips",
            title="Nav",
            priority=40,
            state={"chips": [{"chip_kind": "open_thread", "target_id": "thread-1"}]},
        )
        self.resolver.allowed_lanes.clear()
        self.resolver.allowed_chips.clear()
        p1 = self.service.page_run_surfaces_for_wire(
            self.operator, run_id="run_1", live_subtree_targets=frozenset({("sb-1", "inc-1")})
        )
        p2 = self.service.page_run_surfaces_for_wire(
            self.operator, run_id="run_1", cursor=p1.next_cursor, live_subtree_targets=frozenset({("sb-1", "inc-1")})
        )
        p3 = self.service.page_run_surfaces_for_wire(
            self.operator, run_id="run_1", cursor=p2.next_cursor, live_subtree_targets=frozenset({("sb-1", "inc-1")})
        )
        assert p2.surface is not None and p3.surface is not None
        self.assertEqual(p2.surface["lanes"], [])
        self.assertEqual(p3.surface["chips"], [])

    def test_auth_lifecycle_tampering_and_edge_branches(self) -> None:
        # Degraded store halts writes
        self.degraded = True
        with self.assertRaises(WorkflowDegradedError) as ctx_deg:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                component_kind="status_card",
                title="Title",
                priority=10,
                state={"status": "Ok", "detail": "Detail"},
            )
        self.assertEqual(ctx_deg.exception.code, ERR_STORE_DEGRADED_HALT)
        self.degraded = False

        # Wrong caller role / channel / unauthorized project / missing run / paused run / expired lease
        with self.assertRaises(WorkflowAuthError) as ctx_r:
            self.service.upsert_orchestrator_overlay(
                _make_caller(role=Role.JOB),
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-1",
                component_kind="status_card",
                title="Title",
                priority=10,
                state={"status": "Ok", "detail": "Detail"},
            )
        self.assertEqual(ctx_r.exception.code, ERR_UNAUTHORIZED)
        with self.assertRaises(WorkflowAuthError) as ctx_proj:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_PROJECT,
                workflow_run_id=None,
                project_id="proj-other",
                surface_id="ov-1",
                component_kind="status_card",
                title="Title",
                priority=10,
                state={"status": "Ok", "detail": "Detail"},
            )
        self.assertEqual(ctx_proj.exception.code, ERR_MCP_PROJECT_FORBIDDEN)
        with self.assertRaises(WorkflowAuthError) as ctx_miss:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_missing",
                project_id=None,
                surface_id="ov-1",
                component_kind="status_card",
                title="Title",
                priority=10,
                state={"status": "Ok", "detail": "Detail"},
            )
        self.assertEqual(ctx_miss.exception.code, ERR_MCP_RECORD_FORBIDDEN)

        # Operator-owned run requires matching orchestrator_target in live lease
        _seed_workflow_run(
            self.store,
            run_id="run_op",
            instance_name="inst-op",
            owner_role="operator",
            owner_principal="op-1",
        )
        with self.assertRaises(WorkflowAuthError) as ctx_ot:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_op",
                project_id=None,
                surface_id="ov-op",
                component_kind="status_card",
                title="Title",
                priority=10,
                state={"status": "Ok", "detail": "Detail"},
            )
        self.assertEqual(ctx_ot.exception.code, ERR_MCP_RECORD_FORBIDDEN)

        # Matching orchestrator_target on operator-owned running workflow succeeds
        self.lease_port.orchestrator_target = OrchestratorTarget("orch-main", "orch-inc-1")
        rec_op = self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_op",
            project_id=None,
            surface_id="ov-op",
            component_kind="status_card",
            title="Bound",
            priority=10,
            state={"status": "Ok", "detail": "Bound"},
        )
        self.assertEqual(rec_op.surface_revision, 1)

        # Another orchestrator principal cannot mutate rec_op
        other_orch = _make_caller(identifier="orch-2")
        with self.assertRaises(WorkflowAuthError) as ctx_own:
            self.service.delete_orchestrator_overlay(
                other_orch,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_op",
                project_id=None,
                surface_id="ov-op",
                expected_revision=1,
                expected_content_digest=rec_op.content_digest,
            )
        self.assertEqual(ctx_own.exception.code, ERR_SURFACE_NOT_OWNER)

        # Paused run fails with WORKFLOW_RUN_NOT_ACTIVE
        _seed_workflow_run(self.store, run_id="run_paused", instance_name="inst-p", status="paused")
        with self.assertRaises(WorkflowPolicyError) as ctx_p:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_paused",
                project_id=None,
                surface_id="ov-p",
                component_kind="status_card",
                title="Paused",
                priority=10,
                state={"status": "Ok", "detail": "Paused"},
            )
        self.assertEqual(ctx_p.exception.code, ERR_WORKFLOW_RUN_NOT_ACTIVE)

        # Expired lease or missing lease_port fails with WORKFLOW_LEASE_EXPIRED
        self.lease_port.active = False
        with self.assertRaises(WorkflowPolicyError) as ctx_exp:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-exp",
                component_kind="status_card",
                title="Exp",
                priority=10,
                state={"status": "Ok", "detail": "Exp"},
            )
        self.assertEqual(ctx_exp.exception.code, ERR_WORKFLOW_LEASE_EXPIRED)
        no_lease_svc = SurfaceService(
            self.store,
            clock=self.clock,
            target_resolver=self.resolver,
            policy=SurfacePolicyConfig(orchestrator_overlays_enabled=True),
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_nl:
            no_lease_svc.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-nl",
                component_kind="status_card",
                title="NL",
                priority=10,
                state={"status": "Ok", "detail": "NL"},
            )
        self.assertEqual(ctx_nl.exception.code, ERR_WORKFLOW_LEASE_EXPIRED)
        self.lease_port.active = True

        # Tampered SQLite row (digest mismatch & invalid JSON) omitted & counted in surfaces_unprojectable
        with self.store.write_tx() as conn:
            r1 = self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-tamper-1",
                source_label=SOURCE_BUILTIN,
                component_kind="status_card",
                title="Legit",
                priority=100,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"status": "running", "detail": "Legit"},
                now_us=1000,
            )
            # Idempotent repeat preserves revision
            r1_same = self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-tamper-1",
                source_label=SOURCE_BUILTIN,
                component_kind="status_card",
                title="Legit",
                priority=100,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"status": "running", "detail": "Legit"},
                now_us=2000,
            )
            self.assertEqual(r1_same.surface_revision, 1)
            # Update changes revision
            r1_upd = self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-tamper-1",
                source_label=SOURCE_BUILTIN,
                component_kind="status_card",
                title="Legit 2",
                priority=100,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"status": "running", "detail": "Legit 2"},
                now_us=3000,
            )
            self.assertEqual(r1_upd.surface_revision, 2)
            r2 = self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-tamper-2",
                source_label=SOURCE_BUILTIN,
                component_kind="status_card",
                title="Corrupt",
                priority=90,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"status": "running", "detail": "Corrupt"},
                now_us=1000,
            )
            # Tamper digest on r1 and JSON on r2
            conn.execute("UPDATE dashboard_surfaces SET title = 'Tampered' WHERE surface_uid = ?", (r1.surface_uid,))
            conn.execute("UPDATE dashboard_surfaces SET state_json = '{bad' WHERE surface_uid = ?", (r2.surface_uid,))

        page = self.service.page_run_surfaces_for_wire(self.operator, run_id="run_1")
        self.assertEqual(page.surface_count, 0)
        self.assertIsNone(page.surface)
        self.assertEqual(page.surfaces_unprojectable, 2)

        # Tampered owner_kind triggers SURFACE_IMMUTABLE_OWNER on overlay mutation
        uid_imm = compute_surface_uid(
            scope_kind=SCOPE_WORKFLOW_RUN,
            scope_id="run_1",
            owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            surface_id="ov-imm",
        )
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO dashboard_surfaces (
                    surface_uid, scope_kind, workflow_run_id, project_id, surface_id,
                    owner_kind, owner_principal, source_label, component_kind, title,
                    priority, surface_revision, content_digest, spec_json, state_json,
                    surface_seq, created_at_us, updated_at_us
                ) VALUES (?, 'workflow_run', 'run_1', NULL, 'ov-imm', 'workflow_default',
                          'system:workflow_engine', 'builtin', 'status_card', 'Immutable',
                          100, 1, ?, '{}', '{}', 99, 1000, 1000)
                """,
                (uid_imm, "e" * 64),
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_imm:
            self.service.delete_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-imm",
                expected_revision=1,
                expected_content_digest="e" * 64,
            )
        self.assertEqual(ctx_imm.exception.code, ERR_SURFACE_IMMUTABLE_OWNER)

    def test_helpers_validation_caps_and_adapter_errors(self) -> None:
        # Helpers & mappers
        self.assertEqual(map_run_status_for_wire("admitted_staging"), "running")
        self.assertEqual(map_run_status_for_wire("paused"), "paused")
        with self.assertRaises(WorkflowSchemaError):
            map_run_status_for_wire("bogus")

        self.assertEqual(
            map_lane_state_for_wire(
                human_input_lease_active=True,
                awaiting_human_gate=False,
                stall_seconds=0,
                consecutive_broker_errors=0,
            ),
            "waiting",
        )
        self.assertEqual(
            map_lane_state_for_wire(
                human_input_lease_active=False,
                awaiting_human_gate=False,
                stall_seconds=400,
                consecutive_broker_errors=0,
            ),
            "stalled",
        )
        self.assertEqual(
            map_lane_state_for_wire(
                human_input_lease_active=False,
                awaiting_human_gate=False,
                stall_seconds=0,
                consecutive_broker_errors=0,
            ),
            "ok",
        )
        self.assertEqual(make_withheld_wire("too_large")["reason_code"], "too_large")
        with self.assertRaises(WorkflowSchemaError):
            make_withheld_wire("bad_reason")

        # Spec & component validator edge cases
        with self.assertRaises(WorkflowSchemaError):
            _validate_spec_obj({"schema_version": "wrong"}, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
        with self.assertRaises(WorkflowSchemaError):
            _validate_spec_obj(
                {"schema_version": "wrong", "metric_ids": [], "columns": []},
                owner_kind=OWNER_WORKFLOW_DEFAULT,
            )
        with self.assertRaises(WorkflowSchemaError):
            _validate_spec_obj(
                {"schema_version": "oc-ui@1", "metric_ids": "not-list", "columns": []},
                owner_kind=OWNER_WORKFLOW_DEFAULT,
            )
        with self.assertRaises(WorkflowSchemaError):
            _validate_spec_obj(
                {"schema_version": "oc-ui@1", "metric_ids": ["bad.metric"], "columns": []},
                owner_kind=OWNER_WORKFLOW_DEFAULT,
            )
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("status_card", {"status": "bad", "detail": "x"}, owner_kind=OWNER_WORKFLOW_DEFAULT)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("kv_table", {"rows": "bad"}, owner_kind=OWNER_WORKFLOW_DEFAULT)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("lane_health_matrix", {"lanes": "bad"}, owner_kind=OWNER_WORKFLOW_DEFAULT)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state(
                "lane_health_matrix",
                {"lanes": [{"lane_ref": "bad ref!", "state": "ok"}]},
                owner_kind=OWNER_WORKFLOW_DEFAULT,
            )
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state(
                "lane_health_matrix",
                {"lanes": [{"lane_ref": "lane-1", "state": "invalid"}]},
                owner_kind=OWNER_WORKFLOW_DEFAULT,
            )
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("timeline_log", {"events": "bad"}, owner_kind=OWNER_WORKFLOW_DEFAULT)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("checklist_progress", {"items": "bad"}, owner_kind=OWNER_WORKFLOW_DEFAULT)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("sparkline_series", {"label": "x", "values": "bad"}, owner_kind=OWNER_WORKFLOW_DEFAULT)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("action_chips", {"chips": "bad"}, owner_kind=OWNER_WORKFLOW_DEFAULT)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("status_card", {"status": "   ", "detail": "x"}, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("status_card", {"status": "a" * 121, "detail": "x"}, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
        with self.assertRaises(WorkflowSchemaError):
            validate_surface_state("kv_table", {"rows": ["not-obj"]}, owner_kind=OWNER_WORKFLOW_DEFAULT)

        # Scope & cursor errors + unknown key
        with self.assertRaises(WorkflowSchemaError) as ctx_extra:
            validate_surface_state(
                "status_card",
                {"status": "Ok", "detail": "x", "extra": 1},
                owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            )
        self.assertEqual(ctx_extra.exception.code, ERR_SURFACE_UNKNOWN_KEY)
        for bad_cur in ("!", "AAAA", "e30"):
            with self.assertRaises(WorkflowSchemaError):
                _decode_surface_cursor(bad_cur)
        with self.assertRaises(WorkflowSchemaError):
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id=None,
                project_id=None,
                surface_id="s1",
                component_kind="status_card",
                title="T",
                priority=1,
                state={"status": "Ok", "detail": "D"},
            )
        with self.assertRaises(WorkflowSchemaError):
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_PROJECT,
                workflow_run_id="run_1",
                project_id="proj-1",
                surface_id="s1",
                component_kind="status_card",
                title="T",
                priority=1,
                state={"status": "Ok", "detail": "D"},
            )
        bad_scope: Any = "bad_scope"
        with self.assertRaises(WorkflowSchemaError):
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=bad_scope,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="s1",
                component_kind="status_card",
                title="T",
                priority=1,
                state={"status": "Ok", "detail": "D"},
            )
        with self.assertRaises(WorkflowSchemaError):
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="bad id!",
                component_kind="status_card",
                title="T",
                priority=1,
                state={"status": "Ok", "detail": "D"},
            )

        # workflow_default source_label & max 16 cap
        bad_source: Any = SOURCE_ORCHESTRATOR
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowSchemaError):
                self.service.upsert_workflow_default_in_tx(
                    conn,
                    workflow_run_id="run_1",
                    surface_id="bad-src",
                    source_label=bad_source,
                    component_kind="status_card",
                    title="T",
                    priority=10,
                    spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                    state={"status": "running", "detail": "D"},
                    now_us=1000,
                )
            for i in range(MAX_WORKFLOW_DEFAULT_SURFACES_PER_RUN):
                self.service.upsert_workflow_default_in_tx(
                    conn,
                    workflow_run_id="run_1",
                    surface_id=f"d-{i}",
                    source_label=SOURCE_BUILTIN,
                    component_kind="status_card",
                    title=f"D {i}",
                    priority=10,
                    spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                    state={"status": "running", "detail": "D"},
                    now_us=1000,
                )
            with self.assertRaises(WorkflowPolicyError) as ctx_cap:
                self.service.upsert_workflow_default_in_tx(
                    conn,
                    workflow_run_id="run_1",
                    surface_id="d-overflow",
                    source_label=SOURCE_BUILTIN,
                    component_kind="status_card",
                    title="Overflow",
                    priority=10,
                    spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                    state={"status": "running", "detail": "D"},
                    now_us=1000,
                )
            self.assertEqual(ctx_cap.exception.code, ERR_SURFACE_CAPACITY_EXCEEDED)

        # Non-operator read rejected; wire error mapping; unconfigured adapter fails closed
        with self.assertRaises(WorkflowAuthError):
            self.service.page_run_surfaces_for_wire(self.caller.principal, run_id="run_1")
        with self.assertRaises(WorkflowAuthError):
            self.service.page_project_surfaces_for_wire(self.caller.principal, project_id="proj-1")

        self.assertEqual(map_error_to_wire_code(ERR_SURFACE_INTEGRITY_FAILED), ERR_INTERNAL)
        self.assertEqual(map_error_to_wire_code(ERR_ORCHESTRATOR_OVERLAYS_DISABLED), ERR_OP_DISABLED)
        self.assertEqual(map_error_to_wire_code(ERR_PROJECT_OVERLAYS_DISABLED), ERR_OP_DISABLED)

        dummy: Any = object()
        unconfigured = DashboardWireAdapter(store=self.store, engine=dummy, inbox=dummy)
        with self.assertRaises(DashboardWireError) as ctx_u1:
            unconfigured.run_surfaces_page(self.operator, run_id="run_1")
        self.assertEqual(ctx_u1.exception.code, ERR_INTERNAL)
        with self.assertRaises(DashboardWireError) as ctx_u2:
            unconfigured.project_surfaces_page(self.operator, project_id="proj-1")
        self.assertEqual(ctx_u2.exception.code, ERR_INTERNAL)

        configured = DashboardWireAdapter(store=self.store, engine=dummy, inbox=dummy, surfaces=self.service)
        empty_wire = configured.run_surfaces_page(self.operator, run_id="run_empty")
        self.assertEqual(empty_wire, {"run_id": "run_empty", "surface_count": 0})
        with self.assertRaises(DashboardWireError) as ctx_e1:
            configured.run_surfaces_page(self.caller.principal, run_id="run_1")
        self.assertEqual(ctx_e1.exception.code, ERR_UNAUTHORIZED)
        with self.assertRaises(DashboardWireError) as ctx_e2:
            configured.project_surfaces_page(self.caller.principal, project_id="proj-1")
        self.assertEqual(ctx_e2.exception.code, ERR_UNAUTHORIZED)

    def test_security_regressions_p1_s1_through_p2_g1(self) -> None:
        # P1-S1: tampered state_json MUST fail closed with ERR_SURFACE_INTEGRITY_FAILED on patch (never re-signed)
        ov = self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-tamper",
            component_kind="status_card",
            title="Clean",
            priority=10,
            state={"status": "Ok", "detail": "Clean"},
        )
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE dashboard_surfaces SET state_json = ? WHERE surface_uid = ?",
                ('{"status":"Ok","detail":"<script>x</script>"}', ov.surface_uid),
            )
        with self.assertRaises(WorkflowPolicyError) as ctx_s1:
            self.service.patch_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-tamper",
                expected_revision=1,
                expected_content_digest=ov.content_digest,
                title="Re-sign attempt",
            )
        self.assertEqual(ctx_s1.exception.code, ERR_SURFACE_INTEGRITY_FAILED)
        bad_enum_row: Any = {
            "scope_kind": "bad",
            "owner_kind": OWNER_WORKFLOW_DEFAULT,
            "source_label": SOURCE_BUILTIN,
        }
        with self.assertRaises(WorkflowPolicyError) as ctx_enum:
            _parse_verified_enums(bad_enum_row)
        self.assertEqual(ctx_enum.exception.code, ERR_SURFACE_INTEGRITY_FAILED)

        # P1-S2: unauthorized caller gets ERR_UNAUTHORIZED / ERR_MCP_PROJECT_FORBIDDEN BEFORE canary or target oracle
        with self.assertRaises(WorkflowAuthError) as ctx_s2a:
            self.service.upsert_orchestrator_overlay(
                _make_caller(role=Role.JOB),
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-oracle",
                component_kind="action_chips",
                title="CANARY_SECRET_TOKEN",
                priority=10,
                state={"chips": [{"chip_kind": "open_thread", "target_id": "nonexistent-thread"}]},
            )
        self.assertEqual(ctx_s2a.exception.code, ERR_UNAUTHORIZED)
        with self.assertRaises(WorkflowAuthError) as ctx_s2b:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_PROJECT,
                workflow_run_id=None,
                project_id="proj-unauth",
                surface_id="ov-oracle2",
                component_kind="lane_health_matrix",
                title="CANARY_SECRET_TOKEN",
                priority=10,
                state={"lanes": [{"lane_ref": "nonexistent-lane", "state": "Ok"}]},
            )
        self.assertEqual(ctx_s2b.exception.code, ERR_MCP_PROJECT_FORBIDDEN)

        # P1-S3: non-owner probing an expired-lease run gets uniform ERR_MCP_RECORD_FORBIDDEN (no lease oracle)
        _seed_workflow_run(
            self.store,
            run_id="run_other_exp",
            instance_name="inst-other-exp",
            owner_role="operator",
            owner_principal="op-1",
        )
        self.lease_port.active = False
        with self.assertRaises(WorkflowAuthError) as ctx_s3:
            self.service.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_other_exp",
                project_id=None,
                surface_id="ov-probe",
                component_kind="status_card",
                title="Probe",
                priority=10,
                state={"status": "Ok", "detail": "Probe"},
            )
        self.assertEqual(ctx_s3.exception.code, ERR_MCP_RECORD_FORBIDDEN)
        self.lease_port.active = True

        # P1-S4: wrong operator channel refused; non-canonical cursor rejected with CURSOR_INVALID
        bad_op = Principal(role=Role.OPERATOR, identifier="op-1", channel="orchestrator_mcp")
        with self.assertRaises(WorkflowAuthError) as ctx_s4a:
            self.service.page_run_surfaces_for_wire(bad_op, run_id="run_1")
        self.assertEqual(ctx_s4a.exception.code, ERR_UNAUTHORIZED)
        with self.assertRaises(WorkflowAuthError) as ctx_s4b:
            self.service.page_project_surfaces_for_wire(bad_op, project_id="proj-1")
        self.assertEqual(ctx_s4b.exception.code, ERR_UNAUTHORIZED)
        with self.assertRaises(WorkflowAuthError) as ctx_s4c:
            self.service.cleanup_stopped_project_overlays("proj-1", actor=bad_op)
        self.assertEqual(ctx_s4c.exception.code, ERR_UNAUTHORIZED)

        valid_cur = _encode_surface_cursor(0, 100, "surf-1")
        with self.assertRaises(WorkflowSchemaError) as ctx_cur:
            _decode_surface_cursor(f".{valid_cur}")
        self.assertEqual(ctx_cur.exception.code, ERR_CURSOR_INVALID)

        # P2-S5: canary hit on patch + upsert + read projection emits durable audit_log entries;
        #        concurrent-create IntegrityError maps to ERR_SURFACE_CAS_CONFLICT
        ov2 = self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-canary-patch",
            component_kind="status_card",
            title="Clean",
            priority=10,
            state={"status": "Ok", "detail": "Clean"},
        )
        with self.assertRaises(WorkflowPolicyError) as ctx_cp:
            self.service.patch_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_WORKFLOW_RUN,
                workflow_run_id="run_1",
                project_id=None,
                surface_id="ov-canary-patch",
                expected_revision=1,
                expected_content_digest=ov2.content_digest,
                title="Leaked CANARY_SECRET_TOKEN",
            )
        self.assertEqual(ctx_cp.exception.code, ERR_MCP_CANARY_BLOCKED)
        with self.store.read_conn() as conn:
            audits = conn.execute(
                "SELECT action, outcome FROM audit_log WHERE action = 'surface_canary_blocked'"
            ).fetchall()
            self.assertGreaterEqual(len(audits), 1)
            self.assertEqual(audits[-1]["outcome"], "blocked")

        # Concurrent-create IntegrityError -> ERR_SURFACE_CAS_CONFLICT
        dup_spec = _OverlayWriteSpec(
            uid=ov2.surface_uid,
            scope_kind=SCOPE_WORKFLOW_RUN,
            scope_id="run_1",
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-canary-patch",
            component_kind="status_card",
            title="Dup",
            priority=10,
            spec={"schema_version": "oc-ui@1"},
            state={"status": "Ok", "detail": "Dup"},
            digest=ov2.content_digest,
            now_us=2000,
        )
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowStaleError) as ctx_dup:
                self.service._insert_overlay_in_tx(conn, self.caller, dup_spec, exp_rev=None)
            self.assertEqual(ctx_dup.exception.code, ERR_SURFACE_CAS_CONFLICT)

        # P2-G1: envelope.schema.json#/$defs/error_code wire parity for malformed cursor & invalid IDs
        envelope_schema = json.loads((_CONTRACT_SCHEMA_DIR / "envelope.schema.json").read_text("utf-8"))
        valid_wire_errors = set(envelope_schema["$defs"]["error_code"]["enum"])
        dummy: Any = object()
        adapter = DashboardWireAdapter(store=self.store, engine=dummy, inbox=dummy, surfaces=self.service)
        with self.assertRaises(DashboardWireError) as ctx_g1a:
            adapter.run_surfaces_page(self.operator, run_id="run_1", cursor="bad!cur")
        self.assertEqual(ctx_g1a.exception.code, ERR_CURSOR_INVALID)
        self.assertIn(ctx_g1a.exception.code, valid_wire_errors)
        with self.assertRaises(DashboardWireError) as ctx_g1b:
            adapter.run_surfaces_page(self.operator, run_id="bad id!")
        self.assertEqual(ctx_g1b.exception.code, ERR_FRAME_INVALID)
        self.assertIn(ctx_g1b.exception.code, valid_wire_errors)
        with self.assertRaises(DashboardWireError) as ctx_g1c:
            adapter.project_surfaces_page(self.operator, project_id="bad id!")
        self.assertEqual(ctx_g1c.exception.code, ERR_FRAME_INVALID)
        self.assertIn(ctx_g1c.exception.code, valid_wire_errors)

        # SurfaceService without canary_scanner configured still upserts cleanly
        no_scanner_svc = SurfaceService(
            self.store,
            clock=self.clock,
            target_resolver=self.resolver,
            lease_port=self.lease_port,
            policy=SurfacePolicyConfig(orchestrator_overlays_enabled=True),
        )
        rec_no_scan = no_scanner_svc.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-no-scan",
            component_kind="status_card",
            title="Plain",
            priority=10,
            state={"status": "Ok", "detail": "Plain"},
        )
        self.assertEqual(rec_no_scan.surface_revision, 1)

    def test_external_r2_regressions_s_p2_1_g_p2_1_s_p3_1(self) -> None:
        # S-P2-1 (a): run_surfaces_page(..., live_subtree_targets=None) without live_targets_provider
        # MUST fail closed by omitting overlay lane_health_matrix & action_chips entries,
        # while workflow_default projections remain intact.
        with self.store.write_tx() as conn:
            self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-lanes",
                source_label=SOURCE_BUILTIN,
                component_kind="lane_health_matrix",
                title="Default Lanes",
                priority=900,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"lanes": [{"lane_ref": "lane-1", "state": "ok"}]},
                now_us=1000,
            )
            self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-chips",
                source_label=SOURCE_BUILTIN,
                component_kind="action_chips",
                title="Default Chips",
                priority=890,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"chips": [{"chip_kind": "workflow_signal", "target_id": "run_1"}]},
                now_us=1000,
            )
        self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-lanes-fc",
            component_kind="lane_health_matrix",
            title="Overlay Lanes",
            priority=200,
            state={"lanes": [{"lane_ref": "lane-1", "state": "Building"}]},
        )
        self.service.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="ov-chips-fc",
            component_kind="action_chips",
            title="Overlay Chips",
            priority=190,
            state={"chips": [{"chip_kind": "open_thread", "target_id": "thread-1"}]},
        )
        dummy: Any = object()
        adapter_no_prov = DashboardWireAdapter(store=self.store, engine=dummy, inbox=dummy, surfaces=self.service)
        by_id_fc: dict[str, dict[str, Any]] = {}
        cur: str | None = None
        while True:
            pg = adapter_no_prov.run_surfaces_page(self.operator, run_id="run_1", cursor=cur)
            by_id_fc[pg["surface"]["surface_id"]] = pg["surface"]
            cur = pg.get("next_cursor")
            if cur is None:
                break
        self.assertEqual(len(by_id_fc["def-lanes"]["lanes"]), 1)
        self.assertEqual(len(by_id_fc["def-chips"]["chips"]), 1)
        self.assertEqual(by_id_fc["ov-lanes-fc"]["lanes"], [])
        self.assertEqual(by_id_fc["ov-chips-fc"]["chips"], [])

        # S-P2-1 (b): live_targets_provider returning authorized targets projects authorized overlay entries
        provider_svc = SurfaceService(
            self.store,
            clock=self.clock,
            target_resolver=self.resolver,
            lease_port=self.lease_port,
            policy=SurfacePolicyConfig(orchestrator_overlays_enabled=True),
            live_targets_provider=lambda _sk, _sid: frozenset({("sb-1", "inc-1")}),
        )
        adapter_prov = DashboardWireAdapter(store=self.store, engine=dummy, inbox=dummy, surfaces=provider_svc)
        by_id_prov: dict[str, dict[str, Any]] = {}
        cur = None
        while True:
            pg = adapter_prov.run_surfaces_page(self.operator, run_id="run_1", cursor=cur)
            by_id_prov[pg["surface"]["surface_id"]] = pg["surface"]
            cur = pg.get("next_cursor")
            if cur is None:
                break
        self.assertEqual(len(by_id_prov["ov-lanes-fc"]["lanes"]), 1)
        self.assertEqual(len(by_id_prov["ov-chips-fc"]["chips"]), 1)

        # S-P2-1 (c): explicit live_subtree_targets overrides provider and filters revoked targets
        by_id_override: dict[str, dict[str, Any]] = {}
        cur = None
        while True:
            pg = adapter_prov.run_surfaces_page(
                self.operator, run_id="run_1", cursor=cur, live_subtree_targets=frozenset()
            )
            by_id_override[pg["surface"]["surface_id"]] = pg["surface"]
            cur = pg.get("next_cursor")
            if cur is None:
                break
        self.assertEqual(by_id_override["ov-lanes-fc"]["lanes"], [])
        self.assertEqual(by_id_override["ov-chips-fc"]["chips"], [])

        # G-P2-1: source_label persisted on workflow_default UPDATE (SOURCE_BUILTIN -> SOURCE_OPERATOR)
        # + subsequent read & update succeed; invalid now_us rejected
        with self.store.write_tx() as conn:
            self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-src-flip",
                source_label=SOURCE_BUILTIN,
                component_kind="status_card",
                title="Built-in card",
                priority=500,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"status": "running", "detail": "Initial"},
                now_us=1000,
            )
            flipped = self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-src-flip",
                source_label=SOURCE_OPERATOR,
                component_kind="status_card",
                title="Operator card",
                priority=500,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"status": "running", "detail": "Updated"},
                now_us=2000,
            )
            self.assertEqual(flipped.source_label, SOURCE_OPERATOR)
            self.assertEqual(flipped.surface_revision, 2)
            # Subsequent update verifies stored row via _row_to_verified_record cleanly
            flipped2 = self.service.upsert_workflow_default_in_tx(
                conn,
                workflow_run_id="run_1",
                surface_id="def-src-flip",
                source_label=SOURCE_OPERATOR,
                component_kind="status_card",
                title="Operator card 2",
                priority=500,
                spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                state={"status": "running", "detail": "Updated 2"},
                now_us=3000,
            )
            self.assertEqual(flipped2.surface_revision, 3)
            with self.assertRaises(WorkflowSchemaError):
                self.service.upsert_workflow_default_in_tx(
                    conn,
                    workflow_run_id="run_1",
                    surface_id="def-src-flip",
                    source_label=SOURCE_OPERATOR,
                    component_kind="status_card",
                    title="Bad ts",
                    priority=500,
                    spec={"schema_version": "oc-ui@1", "metric_ids": [], "columns": []},
                    state={"status": "running", "detail": "Bad"},
                    now_us=-1,
                )

        # S-P3-1: defense-in-depth pairing, uid mismatch, pre-json.loads byte cap, spec byte cap, missing seq row
        with self.assertRaises(WorkflowPolicyError) as ctx_p1:
            _verify_row_pairing_invariants(
                scope_kind=SCOPE_WORKFLOW_RUN,
                owner_kind=OWNER_WORKFLOW_DEFAULT,
                source_label=SOURCE_BUILTIN,
                wf_run_id=None,
                proj_id="p1",
            )
        self.assertEqual(ctx_p1.exception.code, ERR_SURFACE_INTEGRITY_FAILED)
        with self.assertRaises(WorkflowPolicyError) as ctx_p2:
            _verify_row_pairing_invariants(
                scope_kind=SCOPE_PROJECT,
                owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
                source_label=SOURCE_ORCHESTRATOR,
                wf_run_id="r1",
                proj_id=None,
            )
        self.assertEqual(ctx_p2.exception.code, ERR_SURFACE_INTEGRITY_FAILED)
        with self.assertRaises(WorkflowPolicyError) as ctx_p3:
            _verify_row_pairing_invariants(
                scope_kind=SCOPE_PROJECT,
                owner_kind=OWNER_WORKFLOW_DEFAULT,
                source_label=SOURCE_BUILTIN,
                wf_run_id=None,
                proj_id="p1",
            )
        self.assertEqual(ctx_p3.exception.code, ERR_SURFACE_INTEGRITY_FAILED)
        with self.assertRaises(WorkflowPolicyError) as ctx_p4:
            _verify_row_pairing_invariants(
                scope_kind=SCOPE_WORKFLOW_RUN,
                owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
                source_label=SOURCE_BUILTIN,
                wf_run_id="r1",
                proj_id=None,
            )
        self.assertEqual(ctx_p4.exception.code, ERR_SURFACE_INTEGRITY_FAILED)

        # Oversized spec_obj in _validate_spec_obj
        with self.assertRaises(WorkflowSchemaError) as ctx_spec_big:
            _validate_spec_obj({"schema_version": "oc-ui@1", "pad": "x" * 9000}, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
        self.assertEqual(ctx_spec_big.exception.code, ERR_SURFACE_PAYLOAD_TOO_LARGE)

        # Pre-json.loads byte cap & surface_uid mismatch in _row_to_verified_record
        bad_bytes_row: Any = {
            "scope_kind": SCOPE_WORKFLOW_RUN,
            "owner_kind": OWNER_WORKFLOW_DEFAULT,
            "source_label": SOURCE_BUILTIN,
            "workflow_run_id": "run_1",
            "project_id": None,
            "surface_uid": "surf_bad",
            "surface_id": "s1",
            "component_kind": "status_card",
            "title": "T",
            "priority": 10,
            "spec_json": "x" * 9000,
            "state_json": "{}",
            "content_digest": "0" * 64,
        }
        with self.assertRaises(WorkflowPolicyError) as ctx_bb:
            _row_to_verified_record(bad_bytes_row)
        self.assertEqual(ctx_bb.exception.code, ERR_SURFACE_INTEGRITY_FAILED)

        bad_uid_row: Any = {
            "scope_kind": SCOPE_WORKFLOW_RUN,
            "owner_kind": OWNER_WORKFLOW_DEFAULT,
            "source_label": SOURCE_BUILTIN,
            "workflow_run_id": "run_1",
            "project_id": None,
            "surface_uid": "surf_" + "0" * 32,
            "surface_id": "s1",
            "owner_principal": "system:workflow_engine",
            "component_kind": "status_card",
            "title": "T",
            "priority": 10,
            "spec_json": '{"schema_version":"oc-ui@1","metric_ids":[],"columns":[]}',
            "state_json": '{"status":"running","detail":"D"}',
            "content_digest": "0" * 64,
        }
        with self.assertRaises(WorkflowPolicyError) as ctx_uid:
            _row_to_verified_record(bad_uid_row)
        self.assertEqual(ctx_uid.exception.code, ERR_SURFACE_INTEGRITY_FAILED)

        # Missing dashboard_surface_seq row 1 fails closed with ERR_SURFACE_INTEGRITY_FAILED
        with self.store.write_tx() as conn:
            conn.execute("DELETE FROM dashboard_surface_seq WHERE id = 1")
            with self.assertRaises(WorkflowPolicyError) as ctx_seq:
                self.service._next_surface_seq_in_tx(conn)
            self.assertEqual(ctx_seq.exception.code, ERR_SURFACE_INTEGRITY_FAILED)

    def test_production_sqlite_resolver_and_corrupted_identity_isolation(self) -> None:
        _seed_workflow_run(self.store, run_id="run_2", instance_name="inst-2")
        # Seed workflow_lane_state + human_inbox_items (run-scoped, cross-run, project-scoped, half-target)
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_lane_state (
                    run_id, lane_key, current_state, active_step_id, lane_seq, spawns_used,
                    iteration_counts_json, status, target_addr, target_incarnation_id, updated_at_us
                ) VALUES ('run_1', 'lane-live', 'impl', 'impl.s1', 1, 1, '{}', 'active', 'sb-1', 'inc-1', 1000)
                """
            )
            conn.execute(
                """
                INSERT INTO workflow_lane_state (
                    run_id, lane_key, current_state, active_step_id, lane_seq, spawns_used,
                    iteration_counts_json, status, target_addr, target_incarnation_id, updated_at_us
                ) VALUES ('run_1', 'lane-stale', 'impl', 'impl.s2', 1, 1, '{}', 'active', 'sb-1', 'inc-old', 1000)
                """
            )
            conn.execute(
                """
                INSERT INTO workflow_lane_state (
                    run_id, lane_key, current_state, active_step_id, lane_seq, spawns_used,
                    iteration_counts_json, status, target_addr, target_incarnation_id, updated_at_us
                ) VALUES ('run_1', 'lane-revoked', 'impl', 'impl.s3', 1, 1, '{}', 'completed', 'sb-1', 'inc-1', 1000)
                """
            )
            conn.execute(
                """
                INSERT INTO workflow_lane_state (
                    run_id, lane_key, current_state, active_step_id, lane_seq, spawns_used,
                    iteration_counts_json, status, target_addr, target_incarnation_id, updated_at_us
                ) VALUES ('run_1', 'lane-null-tgt', 'impl', 'impl.s4', 1, 1, '{}', 'active', NULL, NULL, 1000)
                """
            )
            for item_id, owner_scope, wf_run_id, t_addr, t_inc in (
                ("item-run1-lane", "run:run_1", "run_1", "sb-1", "inc-1"),
                ("item-run1-notgt", "run:run_1", "run_1", None, None),
                ("item-run1-half", "run:run_1", "run_1", "sb-1", None),
                ("item-run1-bad-scope", "project:other", "run_1", "sb-1", "inc-1"),
                ("item-run1-null-wfid", "run:run_1", None, "sb-1", "inc-1"),
                ("item-run2-other", "run:run_2", "run_2", "sb-1", "inc-1"),
                ("item-proj1", "project:proj-1", None, "sb-1", "inc-1"),
                ("item-proj2", "project:proj-2", None, "sb-1", "inc-1"),
            ):
                conn.execute(
                    """
                    INSERT INTO human_inbox_items (
                        item_id, item_revision, content_digest, review_pin_v2_sha256,
                        kind, severity, priority_rank, owner_scope, source_kind, source_id,
                        source_label, lane_paused, awakeable_ref, status, workflow_run_id,
                        target_addr, target_incarnation_id, title, summary_md, evidence_json,
                        actions_json, created_at_us, updated_at_us, gate_kind, audience_role
                    ) VALUES (?, 1, ?, ?, 'advisory', 'normal', 50, ?, 'orchestrator_advisory',
                              'orch-1', 'proposed-by-o', 0, NULL, 'open', ?, ?, ?, 'Title',
                              'Summary', '{}', '["ack"]', 1000, 1000, 'decision', 'operator_only')
                    """,
                    (item_id, "a" * 64, "b" * 64, owner_scope, wf_run_id, t_addr, t_inc),
                )

        reg_map: dict[tuple[str, str, str, str], tuple[str, str]] = {
            (SCOPE_WORKFLOW_RUN, "run_1", "open_thread", "th-live"): ("sb-1", "inc-1"),
            (SCOPE_WORKFLOW_RUN, "run_1", "open_thread", "th-stale"): ("sb-1", "inc-old"),
            (SCOPE_WORKFLOW_RUN, "run_1", "open_thread", "th-out"): ("sb-other", "inc-9"),
            # Deliberately populate workflow_run lane_ref entries in target_registry to prove
            # workflow_lane_state is authoritative and target_registry cannot resurrect revoked/missing lanes
            (SCOPE_WORKFLOW_RUN, "run_1", "lane_ref", "lane-revoked"): ("sb-1", "inc-1"),
            (SCOPE_WORKFLOW_RUN, "run_1", "lane_ref", "lane-null-tgt"): ("sb-1", "inc-1"),
            (SCOPE_WORKFLOW_RUN, "run_1", "lane_ref", "lane-live"): ("sb-1", "inc-1"),
            (SCOPE_PROJECT, "proj-1", "lane_ref", "proj-lane-1"): ("sb-1", "inc-1"),
        }
        live_targets = frozenset({("sb-1", "inc-1")})
        prod_svc = build_surface_service(
            self.store,
            clock=self.clock,
            lease_port=self.lease_port,
            target_registry=lambda sk, sid, tk, tid: reg_map.get((sk, sid, tk, tid)),
            live_targets_provider=lambda _sk, _sid: live_targets,
            policy=SurfacePolicyConfig(
                orchestrator_overlays_enabled=True,
                orchestrator_project_overlays_enabled=True,
            ),
        )

        # Authorized lane_ref + chips succeed via production resolver
        prod_svc.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="prod-lanes",
            component_kind="lane_health_matrix",
            title="Live Lanes",
            priority=100,
            state={"lanes": [{"lane_ref": "lane-live", "state": "Active"}]},
        )
        prod_svc.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id="run_1",
            project_id=None,
            surface_id="prod-chips",
            component_kind="action_chips",
            title="Live Chips",
            priority=90,
            state={
                "chips": [
                    {"chip_kind": "open_thread", "target_id": "th-live"},
                    {"chip_kind": "open_inbox_item", "target_id": "item-run1-lane"},
                    {"chip_kind": "open_inbox_item", "target_id": "item-run1-notgt"},
                ]
            },
        )
        prod_svc.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_PROJECT,
            workflow_run_id=None,
            project_id="proj-1",
            surface_id="prod-proj-lanes",
            component_kind="lane_health_matrix",
            title="Proj Lanes",
            priority=80,
            state={"lanes": [{"lane_ref": "proj-lane-1", "state": "Active"}]},
        )
        prod_svc.upsert_orchestrator_overlay(
            self.caller,
            scope_kind=SCOPE_PROJECT,
            workflow_run_id=None,
            project_id="proj-1",
            surface_id="prod-proj-chips",
            component_kind="action_chips",
            title="Proj Chips",
            priority=70,
            state={"chips": [{"chip_kind": "open_inbox_item", "target_id": "item-proj1"}]},
        )

        # Stale incarnation, revoked/null-target lanes (even when present in target_registry),
        # out-of-subtree, cross-run/cross-project/mismatched-owner-scope/missing/half-target inbox IDOR all fail closed
        for bad_state_kind, bad_state in (
            ("lane_health_matrix", {"lanes": [{"lane_ref": "lane-stale", "state": "Stale"}]}),
            ("lane_health_matrix", {"lanes": [{"lane_ref": "lane-revoked", "state": "Revoked"}]}),
            ("lane_health_matrix", {"lanes": [{"lane_ref": "lane-null-tgt", "state": "Null"}]}),
            ("lane_health_matrix", {"lanes": [{"lane_ref": "lane-missing", "state": "Missing"}]}),
            ("action_chips", {"chips": [{"chip_kind": "open_thread", "target_id": "th-stale"}]}),
            ("action_chips", {"chips": [{"chip_kind": "open_thread", "target_id": "th-out"}]}),
            ("action_chips", {"chips": [{"chip_kind": "open_inbox_item", "target_id": "item-run1-bad-scope"}]}),
            ("action_chips", {"chips": [{"chip_kind": "open_inbox_item", "target_id": "item-run1-null-wfid"}]}),
            ("action_chips", {"chips": [{"chip_kind": "open_inbox_item", "target_id": "item-run2-other"}]}),
            ("action_chips", {"chips": [{"chip_kind": "open_inbox_item", "target_id": "item-missing"}]}),
            ("action_chips", {"chips": [{"chip_kind": "open_inbox_item", "target_id": "item-run1-half"}]}),
        ):
            with self.assertRaises(WorkflowAuthError) as ctx_bad:
                prod_svc.upsert_orchestrator_overlay(
                    self.caller,
                    scope_kind=SCOPE_WORKFLOW_RUN,
                    workflow_run_id="run_1",
                    project_id=None,
                    surface_id="bad-ov",
                    component_kind=bad_state_kind,
                    title="Bad",
                    priority=10,
                    state=bad_state,
                )
            self.assertEqual(ctx_bad.exception.code, ERR_SURFACE_TARGET_FORBIDDEN)

        with self.assertRaises(WorkflowAuthError) as ctx_proj_idor:
            prod_svc.upsert_orchestrator_overlay(
                self.caller,
                scope_kind=SCOPE_PROJECT,
                workflow_run_id=None,
                project_id="proj-1",
                surface_id="bad-proj-idor",
                component_kind="action_chips",
                title="Cross proj",
                priority=10,
                state={"chips": [{"chip_kind": "open_inbox_item", "target_id": "item-proj2"}]},
            )
        self.assertEqual(ctx_proj_idor.exception.code, ERR_SURFACE_TARGET_FORBIDDEN)

        # Resolver without target_registry fails closed on open_thread & project lanes; invalid incarnation_id returns False
        no_reg = SqliteSurfaceTargetResolver(self.store)
        self.assertFalse(
            no_reg.is_chip_target_authorized_for_scope(
                scope_kind=SCOPE_WORKFLOW_RUN,
                scope_id="run_1",
                chip_kind="open_thread",
                target_id="th-live",
                live_subtree_targets=live_targets,
            )
        )
        self.assertFalse(
            no_reg.is_lane_authorized_for_scope(
                scope_kind=SCOPE_PROJECT,
                scope_id="proj-1",
                lane_ref="proj-lane-1",
                live_subtree_targets=live_targets,
            )
        )
        self.assertFalse(_target_in_live_subtree(("sb-1", "bad inc!"), live_targets))

        # Read-time rotation: passing rotated incarnation omits stale lane/chip entries cleanly
        dummy: Any = object()
        adapter = DashboardWireAdapter(store=self.store, engine=dummy, inbox=dummy, surfaces=prod_svc)
        rotated = frozenset({("sb-1", "inc-2")})
        p_l = adapter.run_surfaces_page(self.operator, run_id="run_1", live_subtree_targets=rotated)
        p_c = adapter.run_surfaces_page(
            self.operator, run_id="run_1", cursor=p_l["next_cursor"], live_subtree_targets=rotated
        )
        self.assertEqual(p_l["surface"]["lanes"], [])
        self.assertEqual(len(p_c["surface"]["chips"]), 1)  # only run-level item-run1-notgt remains

        # Read-time revocation: completing lane-live or mutating item-run1-lane owner_scope omits them even with live_targets
        with self.store.write_tx() as conn:
            conn.execute(
                "UPDATE workflow_lane_state SET status = 'completed' WHERE run_id = 'run_1' AND lane_key = 'lane-live'"
            )
            conn.execute("UPDATE human_inbox_items SET owner_scope = 'project:other' WHERE item_id = 'item-run1-lane'")
        p_l2 = adapter.run_surfaces_page(self.operator, run_id="run_1", live_subtree_targets=live_targets)
        p_c2 = adapter.run_surfaces_page(
            self.operator, run_id="run_1", cursor=p_l2["next_cursor"], live_subtree_targets=live_targets
        )
        self.assertEqual(p_l2["surface"]["lanes"], [])
        self.assertEqual(
            [c["target_id"] for c in p_c2["surface"]["chips"]],
            ["th-live", "item-run1-notgt"],
        )

        # Write-boundary principal grammar: invalid caller.principal.identifier rejected BEFORE any write
        for bad_ident in ("bad principal\n", "orch-\u00e9", "", "a" * 129):
            bad_caller = _make_caller(identifier=bad_ident)
            with self.assertRaises(WorkflowAuthError) as ctx_bad_id:
                prod_svc.upsert_orchestrator_overlay(
                    bad_caller,
                    scope_kind=SCOPE_WORKFLOW_RUN,
                    workflow_run_id="run_1",
                    project_id=None,
                    surface_id="bad-caller-ov",
                    component_kind="status_card",
                    title="Bad Caller",
                    priority=10,
                    state={"status": "Ok", "detail": "D"},
                )
            self.assertEqual(ctx_bad_id.exception.code, ERR_UNAUTHORIZED)
        with self.store.read_conn() as conn:
            bad_row = conn.execute(
                "SELECT 1 FROM dashboard_surfaces WHERE surface_id = 'bad-caller-ov'"
            ).fetchone()
        self.assertIsNone(bad_row)

        # Corrupted stored identity rows (non-ASCII surface_uid plus non-ASCII/spaces/ctrl/empty/over-length
        # owner_principal WITH independently valid content_digest) MUST be isolated cleanly
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO dashboard_surfaces (
                    surface_uid, scope_kind, workflow_run_id, project_id, surface_id,
                    owner_kind, owner_principal, source_label, component_kind, title,
                    priority, surface_revision, content_digest, spec_json, state_json,
                    surface_seq, created_at_us, updated_at_us
                ) VALUES ('surf_nonascii_\u00e9', 'workflow_run', 'run_1', NULL, 'bad-uid-row',
                          'orchestrator_overlay', 'orch-1', 'orchestrator', 'status_card', 'Bad',
                          450, 1, ?, '{"schema_version":"oc-ui@1"}', '{"status":"Ok","detail":"D"}',
                          500, 1000, 1000)
                """,
                ("a" * 64,),
            )
            for idx, (sid, bad_principal) in enumerate(
                (
                    ("bad-owner-nonascii", "orch-\u00e9"),
                    ("bad-owner-spaces", "bad principal with spaces"),
                    ("bad-owner-ctrl", "op\nctrl"),
                    ("bad-owner-empty", ""),
                    ("bad-owner-long", "a" * 129),
                ),
                start=1,
            ):
                prio = 440 - idx
                valid_digest = compute_surface_content_digest(
                    scope_kind=SCOPE_WORKFLOW_RUN,
                    workflow_run_id="run_1",
                    project_id=None,
                    surface_id=sid,
                    owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
                    source_label=SOURCE_ORCHESTRATOR,
                    component_kind="status_card",
                    title="Bad",
                    priority=prio,
                    spec_obj={"schema_version": "oc-ui@1"},
                    state_obj={"status": "Ok", "detail": "D"},
                )
                conn.execute(
                    """
                    INSERT INTO dashboard_surfaces (
                        surface_uid, scope_kind, workflow_run_id, project_id, surface_id,
                        owner_kind, owner_principal, source_label, component_kind, title,
                        priority, surface_revision, content_digest, spec_json, state_json,
                        surface_seq, created_at_us, updated_at_us
                    ) VALUES (?, 'workflow_run', 'run_1', NULL, ?,
                              'orchestrator_overlay', ?, 'orchestrator', 'status_card', 'Bad',
                              ?, 1, ?, '{"schema_version":"oc-ui@1"}', '{"detail":"D","status":"Ok"}',
                              ?, 1000, 1000)
                    """,
                    (
                        compute_surface_uid(
                            scope_kind=SCOPE_WORKFLOW_RUN,
                            scope_id="run_1",
                            owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
                            surface_id=sid,
                        ),
                        sid,
                        bad_principal,
                        prio,
                        valid_digest,
                        500 + idx,
                    ),
                )
        page_isolated = prod_svc.page_run_surfaces_for_wire(self.operator, run_id="run_1")
        self.assertEqual(page_isolated.surface_count, 2)
        self.assertEqual(page_isolated.surfaces_unprojectable, 6)
        assert page_isolated.surface is not None
        self.assertEqual(page_isolated.surface["surface_id"], "prod-lanes")


if __name__ == "__main__":
    unittest.main()
