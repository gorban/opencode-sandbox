"""Wave 1D tests: oc_controller TypedPayload, DP-47 CLOCK_BOOTTIME, and ControllerWorkflowLeasePort."""

import ast
import copy
from dataclasses import asdict, fields, replace
import hashlib
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

import oc_controller
from oc_workflow import controller_adapter as adapter_mod
from oc_workflow.builtin_pipeline import (
    BUILTIN_PRD_DELIVERY_PIPELINE_GUIDE_MD,
    BUILTIN_PRD_DELIVERY_PIPELINE_TOML,
    build_wave1_synthetic_catalog,
)
from oc_workflow.canonical import (
    PLAN_DIGEST_DOMAIN,
    SPEC_DIGEST_DOMAIN,
    canonical_json_str,
    compute_run_parameters_digest,
    domain_sha256,
)
from oc_workflow.controller_adapter import (
    DEFAULT_WORKFLOW_ALIAS,
    DEFAULT_WORKFLOW_CAPABILITY,
    DEFAULT_WORKFLOW_REFERENCE,
    DEFAULT_WORKFLOW_TARGET,
    ERR_BOOTTIME_SAMPLE_REQUIRED,
    ERR_DAEMON_SHUTTING_DOWN,
    ERR_INVALID_CONTROLLER_PRINCIPAL_ID,
    ERR_LEASE_EXPIRED,
    ERR_LEASE_REVOKED_OR_MISSING,
    ERR_RESUME_ALREADY_PENDING,
    ERR_REVOCATION_DURABILITY_UNPROVED,
    ERR_START_ALREADY_PENDING,
    REVOCATION_PERSIST_DEADLINE_MS,
    ControllerWorkflowLeasePort,
    build_workflow_resume_batch_body,
    build_workflow_run_lease_body,
    make_engine_admit_fn,
    validate_controller_principal_id,
)
from oc_workflow.engine import WorkflowEngine
from oc_workflow.errors import (
    GatePostError,
    LeaseCheckUnavailableError,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStaleError,
    WorkflowStoreError,
    WorkspaceProbeError,
)
from oc_workflow.inbox import GatePostRequest, GateSnapshotPin, HumanInboxService
from oc_workflow.plan import CompiledWorkflowPlan, compile_workflow_plan_wave1
from oc_workflow.ports import (
    OBSERVE_ONLY_ALLOWED_EFFECTS,
    SEMANTICS_VERSION_WAVE1,
    EffectiveTargetScope,
    ExcludedPausedRun,
    FakeClock,
    LaneCaps,
    OperatorDisplayConfirmation,
    OperatorSession,
    Principal,
    ResumedGrantSpec,
    Role,
    SystemClock,
    TrustedClock,
    WorkflowResumeBatchCard,
    WorkflowResumeBatchEntry,
    WorkflowRunLeaseRequest,
    compute_resume_batch_card_digest,
)
from oc_workflow.probe import LaneLeaseFence, assert_exclusive_lane_lease_and_step
from oc_workflow.restart import WorkflowRestartController
from oc_workflow.schema import parse_and_validate_workflow_toml_wave1
from oc_workflow.staging import REVOCATIONS_DIR_NAME, WorkflowStagingManager, write_revocation_tombstone
from oc_workflow.store import WorkflowStore, open_workflow_store

_REPO_ROOT = Path(__file__).resolve().parents[1]
_NOW_US = 1_750_000_000_000_000
_BOOT_US = 500_000_000_000
_BOOT_ID = "11111111-2222-3333-4444-555555555555"
_INCARNATION_A = "a" * 64
_INCARNATION_B = "b" * 64
_OP_ID = "op_alice"
_OP_DASH = Principal(Role.OPERATOR, _OP_ID, channel="dashboard_http")
_OP_CLI = Principal(Role.OPERATOR, _OP_ID, channel="local_cli_attended")
_ORCH = Principal(Role.ORCHESTRATOR, "orch_1", channel="orchestrator_mcp")
_OP_SESSION = OperatorSession(session_id="sess_wave1d_rec", principal_id=_OP_ID)
_CTRL_OP = oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID)

def _compile_pipeline(
    toml_text: str = BUILTIN_PRD_DELIVERY_PIPELINE_TOML,
    *,
    workflow_id: str = "builtin/prd-delivery-pipeline",
) -> CompiledWorkflowPlan:
    spec = parse_and_validate_workflow_toml_wave1(
        toml_text, workflow_id=workflow_id, is_builtin=True
    )
    catalog = build_wave1_synthetic_catalog()
    return compile_workflow_plan_wave1(
        spec,
        model_catalog=catalog,
        skill_bytes=BUILTIN_PRD_DELIVERY_PIPELINE_GUIDE_MD.encode("utf-8"),
    )


def _admit_observe_only_run(
    store: WorkflowStore,
    staging: WorkflowStagingManager,
    port: ControllerWorkflowLeasePort,
    clk: FakeClock,
    *,
    run_id: str,
    instance_name: str,
    requested_ttl_us: int = 3_600_000_000,
) -> object:
    skill_bytes = BUILTIN_PRD_DELIVERY_PIPELINE_GUIDE_MD.encode("utf-8")
    skill_sha = hashlib.sha256(skill_bytes).hexdigest()
    wf_id = "builtin/health-observer"
    effects = sorted(OBSERVE_ONLY_ALLOWED_EFFECTS)
    spec_digest = domain_sha256(SPEC_DIGEST_DOMAIN, {"workflow_id": wf_id, "effects": effects})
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
    plan_body: dict[str, object] = {
        "autonomy": "observe_only",
        "dashboard_default_surface": None,
        "excerpt_disclosure": "none",
        "lane_caps": {"max_review_rounds": 0, "max_spawns": 0, "max_turns": 0},
        "limits": limits_dict,
        "reachable_effects": effects,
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
        "workflow_id": wf_id,
    }
    plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    lock_dict: dict[str, object] = {
        "autonomy": "observe_only",
        "excerpt_disclosure": "none",
        "limits": copy.deepcopy(limits_dict),
        "plan_body": plan_body,
        "reachable_effects": effects,
        "resolved_routes": {},
        "route_kind": "synthetic",
        "semantics_version": SEMANTICS_VERSION_WAVE1,
        "skill_sha256": skill_sha,
        "source_provenance": "built-in",
        "spec_digest": spec_digest,
        "workflow_id": wf_id,
        "workflow_plan_digest": plan_digest,
        "workflow_rev": 1,
    }
    lock_json_str = canonical_json_str(lock_dict)
    staging.materialize_and_verify(
        plan_digest,
        skill_bytes=skill_bytes,
        expected_skill_sha256=skill_sha,
        lock_json_bytes=lock_json_str.encode("utf-8"),
    )
    inputs = _sample_inputs(instance_name)
    params_digest = compute_run_parameters_digest(inputs)
    scope = EffectiveTargetScope(
        target_selector="bound_targets",
        bound_targets=(instance_name,),
        allow_remote_workers=False,
    )
    req = WorkflowRunLeaseRequest(
        run_id=run_id,
        workflow_id=wf_id,
        spec_digest=spec_digest,
        workflow_plan_digest=plan_digest,
        semantics_version=SEMANTICS_VERSION_WAVE1,
        route_kind="synthetic",
        instance_name=instance_name,
        owner_principal=_OP_ID,
        owner_role="operator",
        autonomy="observe_only",
        requested_target_scope=scope,
        run_parameters_digest=params_digest,
        reachable_effects=OBSERVE_ONLY_ALLOWED_EFFECTS,
        lane_caps=LaneCaps(max_turns=0, max_review_rounds=0, max_spawns=0),
        max_decisions_spend_microusd=0,
        max_blind_check_spend_microusd=0,
        requested_ttl_us=requested_ttl_us,
        inputs=inputs,
    )
    with store.write_tx() as conn:
        boot_before, now_us, _, boot_id = clk.read_bracket_us()[0], clk.wall_us(), 0, clk.boot_id()
        grant = port.mint_auto_observer_lease(
            conn,
            _OP_CLI,
            req,
            now_us=now_us,
            boottime_us=boot_before,
            boot_id=boot_id,
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO workflow_spec_snapshots (
                workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                semantics_version, route_kind, source_provenance, plan_json, created_at_us
            ) VALUES (?, ?, ?, 1, ?, 'synthetic', 'built-in', ?, ?)
            """,
            (plan_digest, spec_digest, wf_id, SEMANTICS_VERSION_WAVE1, lock_json_str, now_us),
        )
        lease_caps_json = canonical_json_str(
            {
                "blind_check_caps": {"max_spend_microusd": 0},
                "decisions_caps": {"max_spend_microusd": 0},
                "lane_caps": {"max_review_rounds": 0, "max_spawns": 0, "max_turns": 0},
                "nudge_caps": {"max_total": 0},
            }
        )
        conn.execute(
            """
            INSERT INTO workflow_runs (
                run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
                mode, route_kind, semantics_version, status, pause_reasons_json,
                autonomy, is_exclusive, state_version, state_json,
                run_parameters_json, run_parameters_digest, lease_request_id,
                grant_generation, lease_expires_at_us, lease_boot_id,
                lease_boottime_expires_at_us, effective_target_scope_json,
                lease_caps_json, cumulative_usage_json, owner_principal, owner_role,
                started_by, started_by_role, survives_restart, last_event_seq,
                last_tick_at_us, paused_at_us, created_at_us, updated_at_us
            ) VALUES (
                ?, ?, ?, ?, ?,
                'statechart', 'synthetic', ?, 'running', '[]',
                'observe_only', 0, 1, '{}',
                ?, ?, ?,
                ?, ?, ?,
                ?, ?,
                ?, '{}', ?, 'operator',
                ?, 'operator', 1, 0,
                NULL, NULL, ?, ?
            )
            """,
            (
                grant.run_id,
                wf_id,
                spec_digest,
                plan_digest,
                instance_name,
                SEMANTICS_VERSION_WAVE1,
                canonical_json_str(inputs),
                params_digest,
                grant.lease_request_id,
                grant.grant_generation,
                grant.expires_at_us,
                grant.boot_id,
                grant.boottime_expires_at_us,
                canonical_json_str(scope.to_canonical_dict()),
                lease_caps_json,
                _OP_ID,
                _OP_ID,
                now_us,
                now_us,
            ),
        )
    return grant


def _sample_inputs(instance_name: str = "lane-alpha") -> dict[str, str]:
    return {
        "instance_name": instance_name,
        "repo_id": "oc-sandbox",
        "base_commit_sha": "c" * 40,
        "task_title": "Wave 1D test task",
        "task_brief_md": "Verify controller lease adapter invariants.",
    }


def _make_lease_request(
    plan: CompiledWorkflowPlan,
    *,
    run_id: str = "run_wave1d_1",
    instance_name: str = "lane-alpha",
    requested_ttl_us: int = 3_600_000_000,
    owner_principal: str = _OP_ID,
    owner_role: str = "operator",
) -> tuple[WorkflowRunLeaseRequest, dict[str, str]]:
    inputs = _sample_inputs(instance_name)
    params_digest = compute_run_parameters_digest(inputs)
    max_dec = int(plan.limits_snapshot.get("max_decisions_spend_microusd", 0))
    max_blind = int(plan.limits_snapshot.get("max_blind_check_spend_microusd", 0))
    limits_digest = hashlib.sha256(
        canonical_json_str(
            {
                "lane_caps": plan.lane_caps.to_canonical_dict(),
                "max_blind_check_spend_microusd": max_blind,
                "max_decisions_spend_microusd": max_dec,
            }
        ).encode("utf-8")
    ).hexdigest()
    req = WorkflowRunLeaseRequest(
        run_id=run_id,
        workflow_id=plan.workflow_id,
        spec_digest=plan.spec_digest,
        workflow_plan_digest=plan.workflow_plan_digest,
        route_kind=plan.route_kind,
        semantics_version=plan.semantics_version,
        instance_name=instance_name,
        run_parameters_digest=params_digest,
        autonomy=plan.spec.autonomy,
        requested_target_scope=EffectiveTargetScope(
            target_selector="bound_targets",
            bound_targets=(instance_name,),
            allow_remote_workers=False,
        ),
        reachable_effects=plan.reachable_effects,
        lane_caps=plan.lane_caps,
        max_decisions_spend_microusd=max_dec,
        max_blind_check_spend_microusd=max_blind,
        requested_ttl_us=requested_ttl_us,
        owner_principal=owner_principal,
        owner_role=owner_role,
        limits_digest=limits_digest,
        inputs=inputs,
    )
    return req, inputs


def _build_env(
    root: Path,
    *,
    clock: FakeClock | None = None,
    daemon_incarnation: str = _INCARNATION_A,
    controller_lifetime_ms: int = 60_000,
    default_card_ttl_ms: int = 30_000,
    revocation_persist_deadline_ms: int = REVOCATION_PERSIST_DEADLINE_MS,
) -> tuple[
    WorkflowStore,
    WorkflowStagingManager,
    FakeClock,
    ControllerWorkflowLeasePort,
    oc_controller.Controller,
    WorkflowEngine,
    WorkflowRestartController,
]:
    clk = (
        clock
        if clock is not None
        else FakeClock(_NOW_US, start_boottime_us=_BOOT_US, boot_id=_BOOT_ID)
    )
    state_dir = root / "state"
    staging_dir = root / "staging"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    staging_dir.mkdir(mode=0o700, exist_ok=True)
    store = open_workflow_store(state_dir, now_us=clk.wall_us())
    staging = WorkflowStagingManager(staging_dir)
    port, ctrl = ControllerWorkflowLeasePort.create_with_controller(
        operator_id=_OP_ID,
        store=store,
        clock=clk,
        daemon_incarnation=daemon_incarnation,
        controller_lifetime_ms=controller_lifetime_ms,
        default_card_ttl_ms=default_card_ttl_ms,
        revocation_persist_deadline_ms=revocation_persist_deadline_ms,
    )
    engine = WorkflowEngine(
        store,
        staging,
        port,
        clk,
        daemon_incarnation=daemon_incarnation,
        boot_barrier_completed=False,
    )
    restart = WorkflowRestartController(
        store=store,
        staging=staging,
        lease_port=port,
        clock=clk,
    )
    boot_res = restart.boot_workflow_engine()
    engine.mark_boot_barrier_completed(boot_res.daemon_incarnation, boot_res.supervisor_epoch)
    return store, staging, clk, port, ctrl, engine, restart


def _start_restarted_daemon(
    store: WorkflowStore,
    staging: WorkflowStagingManager,
    clk: FakeClock,
    *,
    daemon_incarnation: str = _INCARNATION_B,
) -> tuple[ControllerWorkflowLeasePort, oc_controller.Controller, WorkflowEngine, WorkflowRestartController, object]:
    port, ctrl = ControllerWorkflowLeasePort.create_with_controller(
        operator_id=_OP_ID,
        store=store,
        clock=clk,
        daemon_incarnation=daemon_incarnation,
    )
    engine = WorkflowEngine(
        store, staging, port, clk, daemon_incarnation=daemon_incarnation
    )
    restart = WorkflowRestartController(
        store=store, staging=staging, lease_port=port, clock=clk
    )
    boot_res = restart.boot_workflow_engine()
    engine.mark_boot_barrier_completed(boot_res.daemon_incarnation, boot_res.supervisor_epoch)
    return port, ctrl, engine, restart, boot_res


def _approve_flow_a_run(
    *,
    port: ControllerWorkflowLeasePort,
    ctrl: oc_controller.Controller,
    engine: WorkflowEngine,
    plan: CompiledWorkflowPlan,
    run_id: str,
    instance_name: str,
    requested_ttl_us: int = 3_600_000_000,
    survives_restart: bool = True,
) -> tuple[oc_controller.Status, object]:
    req, inputs = _make_lease_request(
        plan,
        run_id=run_id,
        instance_name=instance_name,
        requested_ttl_us=requested_ttl_us,
    )
    receipt = port.propose_run_lease(
        _OP_DASH,
        req,
        expected_workflow_plan_digest=plan.workflow_plan_digest,
    )
    view = ctrl.view(
        oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID),
        receipt.request_id,
    )
    admit_fn = make_engine_admit_fn(
        engine,
        actor=_OP_DASH,
        plan=plan,
        inputs=inputs,
        autonomy=plan.spec.autonomy,
        survives_restart=survives_restart,
        daemon_incarnation=port.daemon_incarnation,
    )
    return port.decide_and_invoke_run_lease(
        _OP_DASH,
        request_id=receipt.request_id,
        revision=view.payload.revision,
        digest=view.digest,
        decision=oc_controller.Decision.APPROVE,
        admit_fn=admit_fn,
    )


def _is_allowed_fence_parent(parent: ast.AST | None, fenced_attrs: set[str]) -> bool:
    if isinstance(parent, ast.Compare):
        return all(isinstance(op, (ast.Eq, ast.NotEq)) for op in parent.ops)
    if isinstance(parent, ast.Tuple):
        return True
    if isinstance(parent, ast.keyword):
        return parent.arg in fenced_attrs
    if isinstance(parent, ast.Call):
        func_name = (
            parent.func.id
            if isinstance(parent.func, ast.Name)
            else parent.func.attr
            if isinstance(parent.func, ast.Attribute)
            else ""
        )
        return func_name in ("_ascii_digest_equal", "compare_digest", "int")
    return False


def _check_fn_resume_fence_walk(fn: ast.FunctionDef, fenced_attrs: set[str]) -> list[str]:
    parents = {child: p for p in ast.walk(fn) for child in ast.iter_child_nodes(p)}
    violations: list[str] = []
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Attribute)
            and node.attr in fenced_attrs
            and isinstance(node.value, ast.Name)
            and node.value.id in ("entry", "card")
        ):
            parent = parents.get(node)
            if not _is_allowed_fence_parent(parent, fenced_attrs):
                violations.append(f"{fn.name}:{node.lineno}:{ast.unparse(parent)}")
    return violations


def _check_resume_fence_walk(tree: ast.Module) -> list[str]:
    """V12(3) AST fence walk over build_resume_batch_card / approve_resume_batch helpers."""
    fenced_attrs = {"state_version", "last_event_seq", "head_hash", "daemon_incarnation"}
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and any(
            tok in node.name for tok in ("batch", "resume", "card")
        ):
            violations.extend(_check_fn_resume_fence_walk(node, fenced_attrs))
    return violations


def _audit_file_fence_reads(path: Path, *, is_adapter: bool) -> list[str]:
    fenced_attrs = {"incarnation", "expires_at", "alias_generation", "revision"}
    reflection_calls = {"asdict", "getattr", "vars"}
    allowed_ctrl_pairs = {("_live", "expires_at"), ("decide", "revision")}
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    findings: list[str] = []
    for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
        for node in ast.walk(fn):
            if isinstance(node, ast.Attribute) and node.attr in fenced_attrs:
                if is_adapter or (fn.name, node.attr) not in allowed_ctrl_pairs:
                    findings.append(f"{path.name}:{fn.name}:{node.lineno}:{ast.unparse(node)}")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in reflection_calls
                and (path.name, fn.name, node.func.id) != ("oc_controller.py", "digest", "asdict")
            ):
                findings.append(f"{path.name}:{fn.name}:{node.lineno}:{node.func.id}")
            if isinstance(node, ast.Attribute) and node.attr == "__dict__":
                findings.append(f"{path.name}:{fn.name}:{node.lineno}:__dict__")
    return findings


class TestStaticAuditsAndFenceWalk(unittest.TestCase):
    """Section 5.2: CLOCK_BOOTTIME AST audit, V12 fence-read audit, and resume fence-walk mutant."""

    def test_boottime_used_and_no_monotonic_in_controller_ports_and_adapter(self) -> None:
        targets = (
            _REPO_ROOT / "oc_controller.py",
            _REPO_ROOT / "oc_workflow" / "ports.py",
            _REPO_ROOT / "oc_workflow" / "controller_adapter.py",
        )
        for path in targets:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            attrs = {
                node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)
            }
            names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
            all_ids = attrs | names
            self.assertIn("CLOCK_BOOTTIME", all_ids, f"{path.name} must use CLOCK_BOOTTIME")
            self.assertIn("clock_gettime_ns", all_ids, f"{path.name} must call clock_gettime_ns")
            self.assertNotIn("monotonic", all_ids, f"{path.name} must not reference monotonic")
            self.assertNotIn("monotonic_ns", all_ids, f"{path.name} must not reference monotonic_ns")
            for ident in all_ids:
                self.assertFalse(
                    ident.startswith("CLOCK_MONOTONIC"),
                    f"{path.name} must not reference {ident}",
                )

    def test_v12_payload_pin_fence_read_discipline(self) -> None:
        ctrl_path = _REPO_ROOT / "oc_controller.py"
        adapter_path = _REPO_ROOT / "oc_workflow" / "controller_adapter.py"
        self.assertEqual(_audit_file_fence_reads(ctrl_path, is_adapter=False), [])
        self.assertEqual(_audit_file_fence_reads(adapter_path, is_adapter=True), [])
        # Ensure V12(3) oracle inspects both Payload (14 fields) and TypedPayload (17 fields)
        self.assertEqual(len(fields(oc_controller.Payload)), 14)
        self.assertEqual(len(fields(oc_controller.TypedPayload)), 17)

    def test_v12_resume_path_fence_walk_and_mutant(self) -> None:
        restart_path = _REPO_ROOT / "oc_workflow" / "restart.py"
        tree = ast.parse(restart_path.read_text(encoding="utf-8"), filename=str(restart_path))
        self.assertEqual(_check_resume_fence_walk(tree), [])

        # Mutant proof: arithmetic over entry.state_version MUST be caught by the fence walk!
        mutant_src = (
            "def _resume_batch_entry_in_tx(entry):\n"
            "    next_ver = entry.state_version + 1\n"
            "    return next_ver\n"
        )
        mutant_violations = _check_resume_fence_walk(ast.parse(mutant_src))
        self.assertTrue(
            mutant_violations,
            "resume-fence-walk-mutant must fail when arithmetic reads entry.state_version",
        )


class TestDualClockSkewAndInterReadPause(unittest.TestCase):
    """Section 5.1: DP-47 5 clock cases, inter-read pause, no-inflation, reboot & all 6+ gates."""

    def test_system_clock_and_trusted_clock_alias_boottime(self) -> None:
        self.assertIs(TrustedClock, SystemClock)
        clk = TrustedClock()
        boot_before, wall, boot_after = clk.read_bracket_us()
        self.assertGreater(boot_before, 0)
        self.assertGreater(wall, 0)
        self.assertLessEqual(boot_before, boot_after)
        pair_boot, pair_wall = clk.read_pair_us()
        self.assertGreaterEqual(pair_boot, boot_before)
        self.assertGreater(pair_wall, 0)
        self.assertTrue(clk.boot_id().isascii() and len(clk.boot_id()) > 0)

        b1, w1, b2 = oc_controller.default_boottime_wall_bracket_clock()
        self.assertLessEqual(b1, b2)
        self.assertGreater(w1, 0)
        t2, w2 = oc_controller.default_boottime_wall_clock()
        self.assertGreaterEqual(t2, b1)
        self.assertGreater(w2, 0)

    def test_controller_dp47_all_five_clock_cases_and_inter_read_pause(self) -> None:
        plan = _compile_pipeline()
        req, _ = _make_lease_request(plan, run_id="run_clk_1", instance_name="lane-clk")
        body = build_workflow_run_lease_body(
            _OP_DASH, req, covered_lease_expires_at_ms=(_NOW_US // 1000) + 60_000
        )
        sample_box: list[object] = [(10_000, 1_750_000_000_000, 10_000)]

        class _NoopAdapter:
            def __init__(self) -> None:
                self.rev = "rev1"

            def target_revision(self, target: str) -> str | None:
                return self.rev if target == DEFAULT_WORKFLOW_TARGET else None

            def set_target_revision(self, target: str, revision: str | None) -> None:
                self.rev = revision

            def dispatch(self, attempt, payload):
                return oc_controller.Outcome.SUCCEEDED

            def reconcile(self, attempt, payload):
                return oc_controller.Outcome.SUCCEEDED

        op = oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID)
        job = oc_controller.Principal(oc_controller.Role.JOB, "job_chan")
        subj = oc_controller.Subject("w1", "j1", "job_chan")
        ctrl = oc_controller.Controller(
            incarnation="1" * 32,
            clock=lambda: sample_box[0],
            lifetime=30_000,
            workers=(oc_controller.Worker("w1", op),),
            jobs=(
                oc_controller.Job(
                    subj,
                    oc_controller.Principal(oc_controller.Role.ORCHESTRATOR, "o1"),
                    proposal_budget=32,
                ),
            ),
            capabilities=(
                oc_controller.Capability("cap1", oc_controller.Operation.APPLY, DEFAULT_WORKFLOW_TARGET),
            ),
            references=(oc_controller.Reference("ref1", "cap1"),),
            adapter=_NoopAdapter(),
        )
        ctrl._set_alias("al1", DEFAULT_WORKFLOW_TARGET)
        prop = oc_controller.Proposal(oc_controller.Intent.APPLY_ONCE, "al1", "ref1")

        # Propose at (10_000, 1_750_000_000_000) with ttl=5_000 -> exp_boot=15_000, exp_wall=+5_000
        st = ctrl.propose_typed(
            job, prop, kind=oc_controller.TYPED_KIND_RUN_LEASE, body=body, ttl_ms=5_000
        )
        self.assertEqual(st.state, oc_controller.State.PENDING)

        # Case 1: valid before both deadlines
        sample_box[0] = (14_999, 1_750_000_004_999, 14_999)
        self.assertEqual(ctrl.status(job, st.request_id).reason, oc_controller.Reason.APPROVAL_NEEDED)

        # Case 2: wall jumps past expires_at_ms while boottime is frozen -> EXPIRED
        sample_box[0] = (10_000, 1_750_000_005_000)
        self.assertEqual(ctrl.status(job, st.request_id).reason, oc_controller.Reason.EXPIRED)

        # Case 3: boottime jumps past expires_at while wall is frozen -> EXPIRED
        sample_box[0] = (15_000, 1_750_000_000_000)
        self.assertEqual(ctrl.status(job, st.request_id).reason, oc_controller.Reason.EXPIRED)

        # Case 4: host suspend (both jump; earlier deadline wins) -> EXPIRED
        sample_box[0] = (18_000, 1_750_000_008_000, 18_000)
        self.assertEqual(ctrl.status(job, st.request_id).reason, oc_controller.Reason.EXPIRED)

        # Case 5: backward wall step cannot extend past boottime deadline -> EXPIRED
        sample_box[0] = (15_000, 1_749_999_000_000, 15_000)
        self.assertEqual(ctrl.status(job, st.request_id).reason, oc_controller.Reason.EXPIRED)

        # Inter-read pause test: boot_before < 15_000, wall stepped backward < exp, boot_after >= 15_000
        sample_box[0] = (14_999, 1_749_999_000_000, 15_000)
        self.assertEqual(ctrl.status(job, st.request_id).reason, oc_controller.Reason.EXPIRED)

        # Invalid clock samples fail closed with Unavailable
        for bad_sample in (
            True,
            -1,
            (15_000, 1_750_000_000_000, 14_999),  # boot_after < boot_before
            (1 << 63, 1_750_000_000_000),  # > _MAX_TICKS
            10_000,  # missing wall_ms for propose_typed
        ):
            sample_box[0] = bad_sample
            with self.assertRaises(oc_controller.Unavailable):
                ctrl.propose_typed(
                    job, prop, kind=oc_controller.TYPED_KIND_RUN_LEASE, body=body, ttl_ms=5_000
                )

    def test_v1_payload_unchanged_and_bracket_clock_compatible(self) -> None:
        sample_box = [(10_000, 1_750_000_000_000, 10_001)]

        class _NoopAdapter:
            def target_revision(self, target: str) -> str | None:
                return "rev1"

            def set_target_revision(self, target: str, revision: str | None) -> None:
                pass

            def dispatch(self, attempt, payload):
                return oc_controller.Outcome.SUCCEEDED

            def reconcile(self, attempt, payload):
                return oc_controller.Outcome.SUCCEEDED

        op = oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID)
        job = oc_controller.Principal(oc_controller.Role.JOB, "job_chan")
        subj = oc_controller.Subject("w1", "j1", "job_chan")
        ctrl = oc_controller.Controller(
            incarnation="2" * 32,
            clock=lambda: sample_box[0],
            lifetime=100,
            workers=(oc_controller.Worker("w1", op),),
            jobs=(
                oc_controller.Job(
                    subj,
                    oc_controller.Principal(oc_controller.Role.ORCHESTRATOR, "o1"),
                    proposal_budget=8,
                ),
            ),
            capabilities=(
                oc_controller.Capability("cap1", oc_controller.Operation.APPLY, "tgt1"),
            ),
            references=(oc_controller.Reference("ref1", "cap1"),),
            adapter=_NoopAdapter(),
        )
        ctrl._set_alias("al1", "tgt1")
        st = ctrl.propose(job, oc_controller.Proposal(oc_controller.Intent.APPLY_ONCE, "al1", "ref1"))
        view = ctrl.view(op, st.request_id)
        self.assertIs(type(view.payload), oc_controller.Payload)
        self.assertEqual(len(asdict(view.payload)), 14)
        self.assertIsNone(view.body)
        # v1 revocation works on bracket clock
        rev_status = ctrl.revoke(op, st.request_id)
        self.assertTrue(rev_status.revoked)

        # Invalid format_version on Payload & TypedPayload rejected
        bad_v1 = replace(view.payload, format_version=2)
        with self.assertRaises(ValueError):
            bad_v1.digest()
        bad_v2 = oc_controller.TypedPayload(
            format_version=1,
            incarnation=view.payload.incarnation,
            request_id=view.payload.request_id,
            revision=1,
            subject=view.payload.subject,
            operator_session=view.payload.operator_session,
            intent=view.payload.intent,
            operation=view.payload.operation,
            alias=view.payload.alias,
            pin=view.payload.pin,
            scope="workflow_run_lease:r1",
            reference=view.payload.reference,
            capability=view.payload.capability,
            expires_at=view.payload.expires_at,
            kind=oc_controller.TYPED_KIND_RUN_LEASE,
            expires_at_ms=1_750_000_000_100,
            body_digest="a" * 64,
        )
        with self.assertRaises(ValueError):
            bad_v2.digest()

    def test_no_boottime_inflation_and_card_ttl_decoupled_from_longer_lease_ttl(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, ctrl, engine, _ = _build_env(
                Path(td),
                controller_lifetime_ms=60_000,
                default_card_ttl_ms=30_000,
            )
            try:
                # Lease TTL (1 hour = 3_600_000ms) > Controller._lifetime (60_000ms)
                lease_ttl_us = 3_600_000_000
                propose_boot = clk.boottime_us()
                req, inputs = _make_lease_request(
                    plan,
                    run_id="run_no_inflate",
                    instance_name="lane-no-inflate",
                    requested_ttl_us=lease_ttl_us,
                )
                receipt = port.propose_run_lease(
                    _OP_DASH,
                    req,
                    expected_workflow_plan_digest=plan.workflow_plan_digest,
                )
                # Backward wall jump of 2 hours between propose and invoke!
                clk.step_wall_us(-7_200_000_000)
                clk.advance_boottime_us(5_000_000)  # 5s elapsed (< 30s card TTL)
                view = ctrl.view(
                    oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID),
                    receipt.request_id,
                )
                admit_fn = make_engine_admit_fn(
                    engine,
                    actor=_OP_DASH,
                    plan=plan,
                    inputs=inputs,
                    autonomy=plan.spec.autonomy,
                    survives_restart=True,
                    daemon_incarnation=port.daemon_incarnation,
                )
                status, grant = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=receipt.request_id,
                    revision=view.payload.revision,
                    digest=view.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=admit_fn,
                )
                self.assertEqual(status.state, oc_controller.State.SUCCEEDED)
                self.assertIsNotNone(grant)
                # Boottime deadline MUST NOT inflate beyond propose_boot + lease_ttl_us!
                self.assertLessEqual(grant.boottime_expires_at_us, propose_boot + lease_ttl_us)
                # And grant outlives the 60s controller lifetime (e.g. still alive at +120s)
                clk.advance_us(120_000_000)
                with store.read_conn() as conn:
                    boot_after, wall_now = clk.read_pair_us()
                    verified = port.verify_active_lease(
                        conn,
                        run_id=grant.run_id,
                        grant_generation=grant.grant_generation,
                        expected_plan_digest=plan.workflow_plan_digest,
                        expected_spec_digest=plan.spec_digest,
                        expected_route_kind=plan.route_kind,
                        expected_semantics_version=plan.semantics_version,
                        expected_instance_name=grant.instance_name,
                        expected_run_parameters_digest=grant.run_parameters_digest,
                        now_us=wall_now,
                        boottime_us=boot_after,
                        boot_id=clk.boot_id(),
                    )
                    self.assertEqual(verified.run_id, grant.run_id)
            finally:
                store.close()

    def test_verify_active_lease_requires_boottime_inter_read_pause_and_boot_id(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                status, grant = _approve_flow_a_run(
                    port=port,
                    ctrl=ctrl,
                    engine=engine,
                    plan=plan,
                    run_id="run_verify_1",
                    instance_name="lane-verify",
                    requested_ttl_us=10_000_000,
                )
                self.assertEqual(status.state, oc_controller.State.SUCCEEDED)
                with store.read_conn() as conn:
                    # Missing boottime_us or boot_id fails closed unconditionally
                    with self.assertRaises(LeaseCheckUnavailableError) as cm:
                        port.verify_active_lease(
                            conn,
                            run_id=grant.run_id,
                            grant_generation=grant.grant_generation,
                            expected_plan_digest=plan.workflow_plan_digest,
                            expected_spec_digest=plan.spec_digest,
                            expected_route_kind=plan.route_kind,
                            expected_semantics_version=plan.semantics_version,
                            expected_instance_name=grant.instance_name,
                            expected_run_parameters_digest=grant.run_parameters_digest,
                            now_us=clk.wall_us(),
                        )
                    self.assertEqual(cm.exception.code, ERR_BOOTTIME_SAMPLE_REQUIRED)

                    # Inter-read pause crossing boottime deadline with backward wall step -> EXPIRED
                    clk.advance_boottime_us(9_500_000)
                    clk.step_wall_us(-50_000_000)
                    clk.set_inter_read_pause_us(1_000_000)  # boot_after crosses +10s!
                    boot_after, wall_now = clk.read_pair_us()
                    with self.assertRaises(WorkflowLeaseError) as cm_exp:
                        port.verify_active_lease(
                            conn,
                            run_id=grant.run_id,
                            grant_generation=grant.grant_generation,
                            expected_plan_digest=plan.workflow_plan_digest,
                            expected_spec_digest=plan.spec_digest,
                            expected_route_kind=plan.route_kind,
                            expected_semantics_version=plan.semantics_version,
                            expected_instance_name=grant.instance_name,
                            expected_run_parameters_digest=grant.run_parameters_digest,
                            now_us=wall_now,
                            boottime_us=boot_after,
                            boot_id=clk.boot_id(),
                        )
                    self.assertEqual(cm_exp.exception.code, ERR_LEASE_EXPIRED)

                    # Wrong boot_id -> EXPIRED
                    clk.set_inter_read_pause_us(0)
                    with self.assertRaises(WorkflowLeaseError) as cm_boot:
                        port.verify_active_lease(
                            conn,
                            run_id=grant.run_id,
                            grant_generation=grant.grant_generation,
                            expected_plan_digest=plan.workflow_plan_digest,
                            expected_spec_digest=plan.spec_digest,
                            expected_route_kind=plan.route_kind,
                            expected_semantics_version=plan.semantics_version,
                            expected_instance_name=grant.instance_name,
                            expected_run_parameters_digest=grant.run_parameters_digest,
                            now_us=grant.issued_at_us + 1,
                            boottime_us=grant.boottime_expires_at_us - 1,
                            boot_id="99999999-9999-9999-9999-999999999999",
                        )
                    self.assertEqual(cm_boot.exception.code, ERR_LEASE_EXPIRED)
            finally:
                store.close()

    def test_backward_wall_step_across_same_boot_restart_and_all_gates(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, ctrl, engine, restart = _build_env(root)
            try:
                # Admit two runs with 100s TTL and promote them to running
                _, g_boot = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_gate_boot", instance_name="lane-g1", requested_ttl_us=100_000_000,
                )
                _, g_card = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_gate_card", instance_name="lane-g2", requested_ttl_us=200_000_000,
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'running' WHERE run_id IN (?, ?)",
                        (g_boot.run_id, g_card.run_id),
                    )

                # Test inbox.post_gate_in_tx & probe & apply_step_callback_fence with backward wall + expired boottime
                # First test callback fence + probe + inbox BEFORE shutdown on a 3rd short-lived run
                _, g_live = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_gate_live", instance_name="lane-g3", requested_ttl_us=10_000_000,
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'running' WHERE run_id = ?",
                        (g_live.run_id,),
                    )
                    conn.execute(
                        """
                        INSERT INTO workflow_lane_state (
                            run_id, lane_key, current_state, active_step_id, lane_seq,
                            spawns_used, iteration_counts_json, status, updated_at_us
                        ) VALUES (?, 'main', 'implement', 'main.s1', 1, 0, '{}', 'active', ?)
                        """,
                        (g_live.run_id, clk.wall_us()),
                    )
                    conn.execute(
                        """
                        INSERT INTO workflow_steps (
                            run_id, step_id, lane_key, step_order, state_name, step_kind,
                            effects_json, side_effecting, status, lease_epoch, grant_generation, updated_at_us
                        ) VALUES (?, 'main.s1', 'main', 1, 'implement', 'execute', '["spawn_lane"]',
                                  1, 'leased', ?, ?, ?)
                        """,
                        (
                            g_live.run_id,
                            restart.supervisor_epoch,
                            g_live.grant_generation,
                            clk.wall_us(),
                        ),
                    )
                # Advance boottime past g_live's 10s TTL while stepping wall clock BACKWARD by 1 hour!
                clk.advance_boottime_us(15_000_000)
                clk.step_wall_us(-3_600_000_000)

                # Gate A: apply_step_callback_fence rejects via boottime
                with self.assertRaises(WorkflowStaleError):
                    restart.apply_step_callback_fence(
                        run_id=g_live.run_id,
                        step_id="main.s1",
                        lease_epoch=restart.supervisor_epoch,
                        grant_generation=g_live.grant_generation,
                    )

                # Gate B: probe.assert_exclusive_lane_lease_and_step rejects via boottime
                fence = LaneLeaseFence(
                    active_step_id="main.s1",
                    sandbox_addr="127.0.0.1:9000",
                    incarnation_id="inc_1",
                    grant_generation=g_live.grant_generation,
                    state_version=1,
                    lane_seq=1,
                )
                with self.assertRaises(WorkspaceProbeError):
                    assert_exclusive_lane_lease_and_step(
                        store,
                        run_id=g_live.run_id,
                        lane_key="main",
                        expected_fence=fence,
                        current_daemon_incarnation=port.daemon_incarnation,
                        lease_port=port,
                        degraded_checker=engine.assert_store_not_degraded,
                        clock_port=clk,
                    )

                # Gate C: HumanInboxService.post_gate_in_tx rejects via boottime
                inbox = HumanInboxService(
                    store=store,
                    engine=engine,
                    clock=clk,
                    state_root=store.state_dir,
                    daemon_incarnation=port.daemon_incarnation,
                )
                with store.write_tx() as conn:
                    with self.assertRaises(GatePostError):
                        inbox.post_gate_in_tx(
                            conn,
                            GatePostRequest(
                                run_id=g_live.run_id,
                                lane_key="main",
                                step_id="main.s1",
                                expected_lane_seq=1,
                                item_id="item_1",
                                title="Review gate",
                                summary_md="Check boottime fence",
                                evidence={},
                                actions=("approve", "reject"),
                                spool=None,
                                gate_ttl_us=60_000_000,
                            ),
                            now_us=clk.wall_us(),
                        )

                # Clean shutdown -> advance boottime past g_boot (100s) while keeping wall stepped backward!
                self.assertTrue(port.shutdown_cleanly())
                clk.advance_boottime_us(95_000_000)  # total +110s > g_boot 100s, < g_card 200s
                port2, _, engine2, restart2, boot_res = _start_restarted_daemon(store, staging, clk)
                self.assertIn(g_boot.run_id, boot_res.revoked_run_ids)
                self.assertIn(g_card.run_id, boot_res.paused_run_ids)

                # Mint resume card for g_card (remaining boottime = 90s), step wall backward again
                session = OperatorSession(session_id="sess_1", principal_id=_OP_ID)
                card = restart2.build_resume_batch_card(session)
                self.assertEqual([e.run_id for e in card.eligible_entries], [g_card.run_id])

                # Step wall backward AND advance boottime past g_card's 200s deadline -> Gate E/F/G!
                clk.advance_boottime_us(100_000_000)  # total +210s > g_card 200s
                clk.step_wall_us(-1_000_000_000)
                # Gate F: build_resume_batch_card excludes expired paused run via boottime!
                card_after = restart2.build_resume_batch_card(
                    OperatorSession(session_id="sess_2", principal_id=_OP_ID)
                )
                self.assertEqual(card_after.eligible_entries, ())
                self.assertEqual([e.run_id for e in card_after.excluded_runs_with_reasons], [g_card.run_id])
                self.assertIn("lease_expired", card_after.excluded_runs_with_reasons[0].exclusion_reasons)

                # Gate G: workflow_resume refuses operator_paused run expired via boottime!
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET pause_reasons_json = '[\"operator_paused\"]' WHERE run_id = ?",
                        (g_card.run_id,),
                    )
                with self.assertRaises(WorkflowLeaseError):
                    restart2.workflow_resume(_OP_CLI, run_id=g_card.run_id)
                # Restore pause_reasons to verify Gate E (approve_resume_batch) revokes via boottime
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'paused', pause_reasons_json = '[\"lease_reconfirm_required\"]' WHERE run_id = ?",
                        (g_card.run_id,),
                    )
                # Gate E: approve_resume_batch detects expired run via boottime and revokes
                with self.assertRaises(WorkflowLeaseError):
                    restart2.approve_resume_batch(
                        session,
                        card_id=card.card_id,
                        card_digest=card.card_digest,
                        selected_run_ids=(g_card.run_id,),
                    )
                with store.read_conn() as conn:
                    row = conn.execute(
                        "SELECT status FROM workflow_runs WHERE run_id = ?", (g_card.run_id,)
                    ).fetchone()
                    self.assertEqual(str(row["status"]), "revoked")
            finally:
                store.close()

    def test_no_boottime_inflation_on_card_mint_to_approve_and_sweep_gate(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, ctrl, engine, restart = _build_env(root)
            try:
                _, g1 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_card_clamp", instance_name="lane-c1", requested_ttl_us=120_000_000,
                )
                _, g2 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_sweep_exp", instance_name="lane-c2", requested_ttl_us=60_000_000,
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'running' WHERE run_id IN (?, ?)",
                        (g1.run_id, g2.run_id),
                    )
                self.assertTrue(port.shutdown_cleanly())
                port2, _, _, restart2, _ = _start_restarted_daemon(store, staging, clk)

                # Advance boottime past g2 (60s) while stepping wall backward -> sweep_expired_paused_runs revokes g2!
                clk.advance_boottime_us(65_000_000)
                clk.step_wall_us(-500_000_000)
                swept = restart2.sweep_expired_paused_runs()
                self.assertEqual(swept, (g2.run_id,))

                # Mint resume card for g1, step wall backward before approve -> boottime must not inflate!
                session = OperatorSession(session_id="sess_clamp", principal_id=_OP_ID)
                card = restart2.build_resume_batch_card(session)
                clk.step_wall_us(-3_600_000_000)  # backward 1h!
                clk.advance_boottime_us(5_000_000)
                resumed = restart2.approve_resume_batch(
                    session,
                    card_id=card.card_id,
                    card_digest=card.card_digest,
                    selected_run_ids=(g1.run_id,),
                )
                self.assertEqual(len(resumed), 1)
                grant_after = port2.get_grant(g1.run_id)
                self.assertIsNotNone(grant_after)
                self.assertLessEqual(grant_after.boottime_expires_at_us, g1.boottime_expires_at_us)
            finally:
                store.close()

    def test_host_reboot_and_missing_boottime_metadata_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, _, _, _ = _build_env(root)
            try:
                g_obs = _admit_observe_only_run(
                    store, staging, port, clk,
                    run_id="run_obs_reboot", instance_name="obs-lane", requested_ttl_us=3_600_000_000,
                )
                self.assertTrue(port.shutdown_cleanly())

                # Host reboot changes boot_id! Even observe_only MUST be revoked fail-closed!
                clk.simulate_reboot(new_boot_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", reset_boottime_us=1_000_000)
                port2, _, _, _, boot_res = _start_restarted_daemon(store, staging, clk)
                self.assertIn(g_obs.run_id, boot_res.revoked_run_ids)
                self.assertEqual(boot_res.auto_resumed_run_ids, ())

                # Missing persisted boottime metadata (NULL lease_boot_id) also fails closed!
                g_null = _admit_observe_only_run(
                    store, staging, port2, clk,
                    run_id="run_obs_null_boot", instance_name="obs-lane-null", requested_ttl_us=3_600_000_000,
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET lease_boot_id = NULL WHERE run_id = ?",
                        (g_null.run_id,),
                    )
                self.assertTrue(port2.shutdown_cleanly())
                _, _, _, _, boot_null = _start_restarted_daemon(
                    store, staging, clk, daemon_incarnation="d" * 64
                )
                self.assertIn(g_null.run_id, boot_null.revoked_run_ids)
                self.assertEqual(boot_null.auto_resumed_run_ids, ())

                # ResumedGrantSpec missing boottime fails closed & human_input_lease fails closed on error
                bad_spec = ResumedGrantSpec(
                    run_id="r_noboot",
                    workflow_id="builtin/health-observer",
                    spec_digest="a" * 64,
                    workflow_plan_digest="b" * 64,
                    semantics_version=SEMANTICS_VERSION_WAVE1,
                    route_kind="synthetic",
                    instance_name="obs-nb",
                    run_parameters_digest="c" * 64,
                    grant_generation=99,
                    owner_principal=_OP_ID,
                    owner_role="operator",
                    autonomy="observe_only",
                    effective_target_scope=EffectiveTargetScope(target_selector="launched_targets"),
                    lane_caps=LaneCaps(max_turns=0, max_review_rounds=0, max_spawns=0),
                    issued_at_us=clk.wall_us(),
                    expires_at_us=clk.wall_us() + 60_000_000,
                )
                with self.assertRaises(LeaseCheckUnavailableError):
                    port2.record_resumed_grant(bad_spec)
                port_err, _ = ControllerWorkflowLeasePort.create_with_controller(
                    operator_id=_OP_ID,
                    store=store,
                    clock=clk,
                    daemon_incarnation="e" * 64,
                    human_input_lease_checker=lambda _inst: (_ for _ in ()).throw(RuntimeError("boom")),
                )
                self.assertTrue(port_err.has_active_human_input_lease("any-lane"))
            finally:
                store.close()


class TestMaterialFieldTwinsAndActorTranslation(unittest.TestCase):
    """Section 5.3: V12 material-field twin tests, schema consts, View.body isolation & actor auth."""

    def test_workflow_run_lease_every_material_field_changes_digest(self) -> None:
        plan = _compile_pipeline()
        req, _ = _make_lease_request(plan, run_id="run_twin_1", instance_name="lane-twin")
        base_body = build_workflow_run_lease_body(
            _OP_DASH, req, covered_lease_expires_at_ms=(_NOW_US // 1000) + 60_000
        )
        base_digest = oc_controller.compute_controller_body_digest(
            oc_controller.TYPED_KIND_RUN_LEASE, base_body
        )

        mutations: list[tuple[str, dict]] = []
        mut_specs = [
            ("requested_by", {"requested_by": "op_bob"}),
            ("owner_role", {"owner_role": "orchestrator"}),
            ("run_id", {"run_id": "run_twin_2"}),
            ("workflow_id", {"workflow_id": "builtin/other-wf"}),
            ("spec_digest", {"spec_digest": "1" * 64}),
            ("workflow_plan_digest", {"workflow_plan_digest": "2" * 64}),
            ("route_kind", {"route_kind": "live"}),
            ("autonomy", {"autonomy": "observe_only"}),
            ("allowed_orchestrator_signals", {"allowed_orchestrator_signals": ["sig_a"]}),
            ("reachable_effects", {"reachable_effects": ["read_status"]}),
            ("expires_at_ms", {"expires_at_ms": base_body["expires_at_ms"] + 1}),
            ("nudge_caps", {"nudge_caps": {"max_total": 1}}),
            ("decisions_caps", {"decisions_caps": {"max_spend_microusd": 100}}),
            ("blind_check_caps", {"blind_check_caps": {"max_spend_microusd": 200}}),
            ("lane_caps.max_turns", {"lane_caps": {**base_body["lane_caps"], "max_turns": 99}}),
            (
                "target_scope.allow_remote_workers",
                {"target_scope": {**base_body["target_scope"], "allow_remote_workers": True}},
            ),
        ]
        for label, patch_dict in mut_specs:
            candidate = copy.deepcopy(base_body)
            candidate.update(patch_dict)
            mutations.append((label, candidate))
        for input_key, new_val in (
            ("instance_name", "lane-twin-2"),
            ("repo_id", "other-repo"),
            ("base_commit_sha", "d" * 40),
            ("task_title", "Changed title"),
            ("task_brief_md", "Changed brief"),
        ):
            candidate = copy.deepcopy(base_body)
            candidate["inputs"][input_key] = new_val
            mutations.append((f"inputs.{input_key}", candidate))

        for label, mutated in mutations:
            mut_digest = oc_controller.compute_controller_body_digest(
                oc_controller.TYPED_KIND_RUN_LEASE, mutated
            )
            self.assertNotEqual(mut_digest, base_digest, f"Mutation of {label} must change body_digest")

    def test_workflow_resume_batch_every_material_field_changes_digest(self) -> None:
        entry = WorkflowResumeBatchEntry(
            run_id="run_b1",
            workflow_id="builtin/prd-delivery-pipeline",
            instance_name="lane-b1",
            spec_digest="a" * 64,
            workflow_plan_digest="b" * 64,
            route_kind="synthetic",
            reachable_effects=("read_metrics", "spawn_lane"),
            started_by_role="operator",
            autonomy="nudge_bounded",
            remaining_limits_json='{"max_turns":4}',
            reserved_grant_generation=2,
            fresh_lease_expires_at_us=_NOW_US + 60_000_000,
            state_version=3,
            last_event_seq=7,
            head_hash="c" * 64,
            target_scope=EffectiveTargetScope(
                target_selector="bound_targets",
                bound_targets=("lane-b1",),
                allow_remote_workers=False,
            ),
            allowed_orchestrator_signals=(),
        )
        excluded = (
            ExcludedPausedRun(
                run_id="run_ex1",
                workflow_id="builtin/prd-delivery-pipeline",
                exclusion_reasons=("needs_reconcile",),
                state_version=2,
            ),
        )
        card_digest = compute_resume_batch_card_digest(
            card_id="card_1",
            daemon_incarnation=_INCARNATION_A,
            operator_session_id="sess_1",
            card_expires_at_us=_NOW_US + 30_000_000,
            eligible_entries=(entry,),
            excluded_runs_with_reasons=excluded,
        )
        card = WorkflowResumeBatchCard(
            card_id="card_1",
            card_digest=card_digest,
            daemon_incarnation=_INCARNATION_A,
            operator_session_id="sess_1",
            card_expires_at_us=_NOW_US + 30_000_000,
            eligible_entries=(entry,),
            excluded_runs_with_reasons=excluded,
        )
        base_body = build_workflow_resume_batch_body(card)
        base_digest = oc_controller.compute_controller_body_digest(
            oc_controller.TYPED_KIND_RESUME_BATCH, base_body
        )

        # Mutate each of the 17 entry fields individually
        entry_mutations = {
            "run_id": "run_b2",
            "workflow_id": "builtin/other",
            "instance_name": "lane-b2",
            "spec_digest": "1" * 64,
            "workflow_plan_digest": "2" * 64,
            "route_kind": "live",
            "reachable_effects": ["read_metrics"],
            "started_by_role": "orchestrator",
            "autonomy": "observe_only",
            "remaining_limits_json": '{"max_turns":1}',
            "reserved_grant_generation": 9,
            "fresh_lease_expires_at_us": _NOW_US + 99_000_000,
            "state_version": 4,
            "last_event_seq": 8,
            "head_hash": "d" * 64,
            "target_scope": {**base_body["eligible_entries"][0]["target_scope"], "allow_remote_workers": True},
            "allowed_orchestrator_signals": ["sig_x"],
        }
        self.assertEqual(len(entry_mutations), 17)
        for key, val in entry_mutations.items():
            cand = copy.deepcopy(base_body)
            cand["eligible_entries"][0][key] = val
            self.assertNotEqual(
                oc_controller.compute_controller_body_digest(
                    oc_controller.TYPED_KIND_RESUME_BATCH, cand
                ),
                base_digest,
                f"Resume entry mutation {key} must change body_digest",
            )

    def test_schema_consts_view_body_isolation_and_actor_translation(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, _, _ = _build_env(Path(td))
            try:
                req, _ = _make_lease_request(plan, run_id="run_iso_1", instance_name="lane-iso")
                # View.body deep-copy isolation
                receipt = port.propose_run_lease(
                    _OP_DASH, req, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                op_ctrl = oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID)
                v1 = ctrl.view(op_ctrl, receipt.request_id)
                self.assertIsNotNone(v1.body)
                v1.body["inputs"]["task_title"] = "MUTATED_BY_VIEWER"
                v1.body["reachable_effects"].append("forged_effect")
                v2 = ctrl.view(op_ctrl, receipt.request_id)
                self.assertEqual(v2.body["inputs"]["task_title"], "Wave 1D test task")
                self.assertNotIn("forged_effect", v2.body["reachable_effects"])

                # Schema const refusals directly on controller.propose_typed
                good_body = copy.deepcopy(v2.body)
                for bad_patch in (
                    {"is_resume_batch": True},
                    {"resume_from_run_id": "run_prev"},
                    {"semantics_version": "wave2-other"},
                    {"extra_unknown_key": 1},
                ):
                    bad_body = copy.deepcopy(good_body)
                    bad_body.update(bad_patch)
                    with self.assertRaises(oc_controller.InvalidRequest):
                        ctrl.propose_typed(
                            port._proposer_job,
                            port._proposal_template,
                            kind=oc_controller.TYPED_KIND_RUN_LEASE,
                            body=bad_body,
                            ttl_ms=5_000,
                        )

                # Invalid controller principal IDs (dots or >64 chars) fail closed
                for bad_id in ("alice.smith", "a" * 65, "", "bad space"):
                    with self.assertRaises(WorkflowAuthError) as cm_id:
                        validate_controller_principal_id(bad_id)
                    self.assertEqual(cm_id.exception.code, ERR_INVALID_CONTROLLER_PRINCIPAL_ID)

                # Unauthorized role / channel / mismatched operator fail closed
                bad_actor = Principal(Role.OPERATOR, "other_op", channel="dashboard_http")
                with self.assertRaises(oc_controller.Denied):
                    port.decide_and_invoke_run_lease(
                        bad_actor,
                        request_id=receipt.request_id,
                        revision=v2.payload.revision,
                        digest=v2.digest,
                        decision=oc_controller.Decision.APPROVE,
                        admit_fn=lambda **_: None,
                    )
                with self.assertRaises(WorkflowAuthError):
                    port.propose_run_lease(
                        _ORCH, req, expected_workflow_plan_digest=plan.workflow_plan_digest
                    )

                # Mismatched inputs vs run_parameters_digest refused
                tampered_req = replace(req, inputs={**req.inputs, "task_title": "Tampered"})
                with self.assertRaises(WorkflowPolicyError):
                    build_workflow_run_lease_body(
                        _OP_DASH, tampered_req, covered_lease_expires_at_ms=1_750_000_060_000
                    )
            finally:
                store.close()


class TestFlowAOptionAResumeAndUncertainReconcile(unittest.TestCase):
    """Section 5.4 (part 1): Flow A concurrency, UNCERTAIN reconcile, Option A resume & restart."""

    def test_flow_a_propose_dedup_concurrent_barrier_reject_and_approve(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                req1, _ = _make_lease_request(plan, run_id="run_c1", instance_name="lane-race")
                req2, _ = _make_lease_request(plan, run_id="run_c2", instance_name="lane-race")
                barrier = threading.Barrier(2)
                results: list[object] = []
                errors: list[BaseException] = []

                def _propose(r: WorkflowRunLeaseRequest) -> None:
                    barrier.wait(timeout=5.0)
                    try:
                        results.append(
                            port.propose_run_lease(
                                _OP_DASH, r, expected_workflow_plan_digest=plan.workflow_plan_digest
                            )
                        )
                    except BaseException as exc:
                        errors.append(exc)

                t1 = threading.Thread(target=_propose, args=(req1,))
                t2 = threading.Thread(target=_propose, args=(req2,))
                t1.start()
                t2.start()
                t1.join(timeout=5.0)
                t2.join(timeout=5.0)
                self.assertEqual(len(results), 1)
                self.assertEqual(len(errors), 1)
                self.assertIsInstance(errors[0], WorkflowLeaseError)
                self.assertEqual(errors[0].code, ERR_START_ALREADY_PENDING)

                # Zero workflow_runs rows after propose!
                with store.read_conn() as conn:
                    cnt = int(conn.execute("SELECT COUNT(*) AS cnt FROM workflow_runs").fetchone()["cnt"])
                    self.assertEqual(cnt, 0)

                # Reject settles instance_name so a fresh proposal succeeds!
                winner_receipt = results[0]
                op_ctrl = oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID)
                v = ctrl.view(op_ctrl, winner_receipt.request_id)
                rej_st, rej_grant = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=winner_receipt.request_id,
                    revision=v.payload.revision,
                    digest=v.digest,
                    decision=oc_controller.Decision.REJECT,
                    admit_fn=lambda **_: None,
                )
                self.assertEqual(rej_st.state, oc_controller.State.REJECTED)
                self.assertIsNone(rej_grant)
                self.assertFalse(port.has_pending_proposal_for_instance("lane-race"))

                # Approve + invoke commits workflow_runs atomically with lease_request_id & boottime
                app_st, app_grant = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_c3", instance_name="lane-race",
                )
                self.assertEqual(app_st.state, oc_controller.State.SUCCEEDED)
                self.assertIsNotNone(app_grant)
                with store.read_conn() as conn:
                    row = conn.execute(
                        "SELECT lease_request_id, lease_boot_id, lease_boottime_expires_at_us FROM workflow_runs WHERE run_id = ?",
                        ("run_c3",),
                    ).fetchone()
                    self.assertEqual(str(row["lease_request_id"]), app_grant.lease_request_id)
                    self.assertEqual(str(row["lease_boot_id"]), _BOOT_ID)
                    self.assertEqual(
                        int(row["lease_boottime_expires_at_us"]), app_grant.boottime_expires_at_us
                    )
            finally:
                store.close()

    def test_uncertain_dispatch_and_request_bound_reconcile_run_lease(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                op_ctrl = oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID)

                # Case A: commit absent -> UNCERTAIN -> _reconcile -> FAILED & settles instance_name
                req_a, _ = _make_lease_request(plan, run_id="run_unc_absent", instance_name="lane-ua")
                rec_a = port.propose_run_lease(
                    _OP_DASH, req_a, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                v_a = ctrl.view(op_ctrl, rec_a.request_id)

                def _fail_before_commit(**_):
                    raise RuntimeError("simulated crash before SQLite commit")

                st_a, g_a = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=rec_a.request_id,
                    revision=v_a.payload.revision,
                    digest=v_a.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=_fail_before_commit,
                )
                self.assertEqual(st_a.state, oc_controller.State.UNCERTAIN)
                self.assertIsNone(g_a)
                self.assertTrue(port.has_pending_proposal_for_instance("lane-ua"))

                # Different instance_name is NOT blocked by lane-ua's UNCERTAIN fence!
                st_other, _ = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_other_ok", instance_name="lane-other",
                )
                self.assertEqual(st_other.state, oc_controller.State.SUCCEEDED)

                reconciled_a = ctrl._reconcile(rec_a.request_id)
                self.assertEqual(reconciled_a.state, oc_controller.State.FAILED)
                self.assertFalse(port.has_pending_proposal_for_instance("lane-ua"))

                # Case B: commit succeeded then crashed, AND run was revoked before reconcile -> never resurrects!
                req_b, inputs_b = _make_lease_request(
                    plan, run_id="run_unc_revoked", instance_name="lane-ub"
                )
                rec_b = port.propose_run_lease(
                    _OP_DASH, req_b, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                v_b = ctrl.view(op_ctrl, rec_b.request_id)
                real_admit = make_engine_admit_fn(
                    engine,
                    actor=_OP_DASH,
                    plan=plan,
                    inputs=inputs_b,
                    autonomy=plan.spec.autonomy,
                    survives_restart=True,
                    daemon_incarnation=port.daemon_incarnation,
                )

                def _commit_then_crash(**kwargs):
                    real_admit(**kwargs)
                    raise RuntimeError("crash right after SQLite commit")

                st_b, _ = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=rec_b.request_id,
                    revision=v_b.payload.revision,
                    digest=v_b.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=_commit_then_crash,
                )
                self.assertEqual(st_b.state, oc_controller.State.UNCERTAIN)
                # Revoke the committed run while UNCERTAIN
                port.revoke_lease(_OP_DASH, "run_unc_revoked", reason="operator_emergency")
                reconciled_b = ctrl._reconcile(rec_b.request_id)
                self.assertEqual(reconciled_b.state, oc_controller.State.SUCCEEDED)
                grant_b = port.get_grant("run_unc_revoked")
                self.assertIsNotNone(grant_b)
                self.assertTrue(grant_b.revoked)
            finally:
                store.close()

    def test_option_a_resume_batch_e2e_reconcile_bounds_and_controller_restart(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, ctrl, engine, restart = _build_env(root)
            try:
                _, g1 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_opt_a", instance_name="lane-opta",
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'running' WHERE run_id = ?",
                        (g1.run_id,),
                    )
                self.assertTrue(port.shutdown_cleanly())

                # Second incarnation boots -> run_opt_a pauses with lease_reconfirm_required
                port2, ctrl2, engine2, restart2, _ = _start_restarted_daemon(store, staging, clk)
                session = OperatorSession(session_id="sess_opta", principal_id=_OP_ID)
                card = restart2.build_resume_batch_card(session)
                rec = port2.propose_resume_batch(_OP_DASH, card)

                # Competing proposal for same card_id with mutated digest refused
                with self.assertRaises(WorkflowLeaseError) as cm_dup:
                    port2.propose_resume_batch(
                        _OP_DASH, replace(card, card_digest="f" * 64)
                    )
                self.assertEqual(cm_dup.exception.code, ERR_RESUME_ALREADY_PENDING)

                # UNCERTAIN resume batch where card is NOT consumed -> _reconcile -> FAILED!
                op_ctrl = oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID)
                v = ctrl2.view(op_ctrl, rec.request_id)

                class _CrashingRestart:
                    def approve_resume_batch(self, *args, **kwargs):
                        raise RuntimeError("crash before consuming card")

                st_unc, _ = port2.decide_and_invoke_resume_batch(
                    _OP_DASH,
                    request_id=rec.request_id,
                    revision=v.payload.revision,
                    digest=v.digest,
                    decision=oc_controller.Decision.APPROVE,
                    restart_controller=_CrashingRestart(),
                    operator_session=session,
                )
                self.assertEqual(st_unc.state, oc_controller.State.UNCERTAIN)
                self.assertEqual(
                    ctrl2._reconcile(rec.request_id).state, oc_controller.State.FAILED
                )

                # Now propose & approve cleanly via real restart2!
                rec2 = port2.propose_resume_batch(_OP_DASH, card)
                v2 = ctrl2.view(op_ctrl, rec2.request_id)
                st_ok, resumed = port2.decide_and_invoke_resume_batch(
                    _OP_DASH,
                    request_id=rec2.request_id,
                    revision=v2.payload.revision,
                    digest=v2.digest,
                    decision=oc_controller.Decision.APPROVE,
                    restart_controller=restart2,
                    operator_session=session,
                )
                self.assertEqual(st_ok.state, oc_controller.State.SUCCEEDED)
                self.assertEqual([r.run_id for r in resumed], [g1.run_id])

                # Second approve on already-consumed request fails Conflict
                with self.assertRaises(oc_controller.Conflict):
                    ctrl2.decide(
                        op_ctrl,
                        rec2.request_id,
                        v2.payload.revision,
                        v2.digest,
                        oc_controller.Decision.APPROVE,
                    )

                # Verify card row has consuming_request_id == rec2.request_id
                with store.read_conn() as conn:
                    crow = conn.execute(
                        "SELECT consuming_request_id FROM workflow_resume_batch_cards WHERE card_id = ?",
                        (card.card_id,),
                    ).fetchone()
                    self.assertEqual(str(crow["consuming_request_id"]), rec2.request_id)

                # UNCERTAIN reconcile on card consumed by a DIFFERENT request_id -> DEFINITE_FAILURE!
                rec3 = port2.propose_resume_batch(_OP_DASH, card)
                v3 = ctrl2.view(op_ctrl, rec3.request_id)
                st_diff, _ = port2.decide_and_invoke_resume_batch(
                    _OP_DASH,
                    request_id=rec3.request_id,
                    revision=v3.payload.revision,
                    digest=v3.digest,
                    decision=oc_controller.Decision.APPROVE,
                    restart_controller=_CrashingRestart(),
                    operator_session=session,
                )
                self.assertEqual(st_diff.state, oc_controller.State.UNCERTAIN)
                self.assertEqual(
                    ctrl2._reconcile(rec3.request_id).state, oc_controller.State.FAILED
                )

                # > 16 eligible entries refused
                too_many = tuple(
                    replace(card.eligible_entries[0], run_id=f"run_many_{i}", instance_name=f"lane-m{i}")
                    for i in range(17)
                )
                with self.assertRaises(WorkflowPolicyError):
                    build_workflow_resume_batch_body(replace(card, eligible_entries=too_many))

                # Controller restart yields disjoint request IDs & Denied on pre-restart request ID
                _, ctrl3 = ControllerWorkflowLeasePort.create_with_controller(
                    operator_id=_OP_ID, store=store, clock=clk, daemon_incarnation=_INCARNATION_B,
                )
                with self.assertRaises(oc_controller.Denied):
                    ctrl3.view(op_ctrl, rec2.request_id)
            finally:
                store.close()

    def test_held_apart_drift_triggers_card_superseded_definite_failure(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, ctrl, engine, _ = _build_env(root)
            try:
                _, g_elig = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_ha_elig", instance_name="lane-ha1",
                )
                _, g_held = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_ha_held", instance_name="lane-ha2",
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'running' WHERE run_id = ?",
                        (g_elig.run_id,),
                    )
                    conn.execute(
                        """
                        UPDATE workflow_runs
                           SET status = 'paused',
                               pause_reasons_json = '["needs_reconcile"]',
                               paused_at_us = ?
                         WHERE run_id = ?
                        """,
                        (clk.wall_us(), g_held.run_id),
                    )
                self.assertTrue(port.shutdown_cleanly())
                port2, ctrl2, _, restart2, _ = _start_restarted_daemon(store, staging, clk)
                session = OperatorSession(session_id="sess_ha", principal_id=_OP_ID)
                card = restart2.build_resume_batch_card(session)
                self.assertEqual([e.run_id for e in card.eligible_entries], [g_elig.run_id])
                self.assertEqual([e.run_id for e in card.excluded_runs_with_reasons], [g_held.run_id])

                rec = port2.propose_resume_batch(_OP_DASH, card)
                op_ctrl = oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID)
                v = ctrl2.view(op_ctrl, rec.request_id)
                # Mutate held-apart run state_version before approval!
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET state_version = state_version + 1 WHERE run_id = ?",
                        (g_held.run_id,),
                    )
                st, resumed = port2.decide_and_invoke_resume_batch(
                    _OP_DASH,
                    request_id=rec.request_id,
                    revision=v.payload.revision,
                    digest=v.digest,
                    decision=oc_controller.Decision.APPROVE,
                    restart_controller=restart2,
                    operator_session=session,
                )
                self.assertEqual(st.state, oc_controller.State.FAILED)
                self.assertEqual(resumed, ())
                disp_rec = port2.get_dispatch_receipt(rec.request_id)
                self.assertIsNotNone(disp_rec)
                self.assertEqual(disp_rec.error_code, "CARD_SUPERSEDED")
            finally:
                store.close()


class TestCrashSafeRevocationAndShutdownSerialization(unittest.TestCase):
    """Section 5.4 (part 2): stalled dispatch/writer/FS, shutdown barriers & all 4 crash points."""

    def test_stalled_dispatch_barrier_revocation_returns_fast_and_never_resurrects(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                entered_dispatch = threading.Event()
                release_dispatch = threading.Event()
                port._on_dispatch_after_commit = lambda _rid: (
                    entered_dispatch.set(),
                    release_dispatch.wait(timeout=5.0),
                )

                req, inputs = _make_lease_request(plan, run_id="run_stall_disp", instance_name="lane-sd")
                rec = port.propose_run_lease(
                    _OP_DASH, req, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                v = ctrl.view(
                    oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID),
                    rec.request_id,
                )
                admit_fn = make_engine_admit_fn(
                    engine,
                    actor=_OP_DASH,
                    plan=plan,
                    inputs=inputs,
                    autonomy=plan.spec.autonomy,
                    survives_restart=True,
                    daemon_incarnation=port.daemon_incarnation,
                )

                dispatch_out: list[object] = []

                def _run_dispatch() -> None:
                    dispatch_out.append(
                        port.decide_and_invoke_run_lease(
                            _OP_DASH,
                            request_id=rec.request_id,
                            revision=v.payload.revision,
                            digest=v.digest,
                            decision=oc_controller.Decision.APPROVE,
                            admit_fn=admit_fn,
                        )
                    )

                t = threading.Thread(target=_run_dispatch)
                t.start()
                self.assertTrue(entered_dispatch.wait(timeout=5.0))

                # Controller._lock is HELD by dispatch; revoke_lease MUST return in <100ms!
                t0 = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                port.revoke_lease(_OP_DASH, "run_stall_disp", reason="urgent_stop")
                elapsed_ms = (time.clock_gettime_ns(time.CLOCK_BOOTTIME) - t0) / 1_000_000.0
                self.assertLess(elapsed_ms, 200.0)

                release_dispatch.set()
                t.join(timeout=5.0)
                self.assertEqual(len(dispatch_out), 1)
                grant = port.get_grant("run_stall_disp")
                self.assertIsNotNone(grant)
                self.assertTrue(grant.revoked)

                # SQLite row is also revoked (never left un-revoked)
                with store.read_conn() as conn:
                    row = conn.execute(
                        "SELECT status FROM workflow_runs WHERE run_id = 'run_stall_disp'"
                    ).fetchone()
                    self.assertEqual(str(row["status"]), "revoked")
            finally:
                store.close()

    def test_stalled_sqlite_writer_revocation_returns_fast_with_tombstones(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, ctrl, engine, _ = _build_env(Path(td))
            blocker = sqlite3.connect(str(store.db_path), isolation_level=None)
            try:
                _, g1 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_sql_a", instance_name="lane-sa",
                )
                _, g2 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_sql_b", instance_name="lane-sb",
                )
                # Hold SQLite BEGIN IMMEDIATE lock on another connection!
                blocker.execute("BEGIN IMMEDIATE")
                t0 = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                port.revoke_lease(_OP_DASH, g1.run_id, reason="stop_a")
                port.revoke_lease(_OP_DASH, g2.run_id, reason="stop_b")
                elapsed_ms = (time.clock_gettime_ns(time.CLOCK_BOOTTIME) - t0) / 1_000_000.0
                self.assertLess(elapsed_ms, 250.0)

                # Both durable tombstones are on disk & verify_active_lease fails immediately
                rev_dir = store.state_dir / REVOCATIONS_DIR_NAME
                self.assertTrue((rev_dir / f"{g1.run_id}.json").is_file())
                self.assertTrue((rev_dir / f"{g2.run_id}.json").is_file())
                boot_after, wall_now = clk.read_pair_us()
                with store.read_conn() as conn:
                    for g in (g1, g2):
                        with self.assertRaises(WorkflowLeaseError) as cm:
                            port.verify_active_lease(
                                conn,
                                run_id=g.run_id,
                                grant_generation=g.grant_generation,
                                expected_plan_digest=plan.workflow_plan_digest,
                                expected_spec_digest=plan.spec_digest,
                                expected_route_kind=plan.route_kind,
                                expected_semantics_version=plan.semantics_version,
                                expected_instance_name=g.instance_name,
                                expected_run_parameters_digest=g.run_parameters_digest,
                                now_us=wall_now,
                                boottime_us=boot_after,
                                boot_id=clk.boot_id(),
                            )
                        self.assertEqual(cm.exception.code, ERR_LEASE_REVOKED_OR_MISSING)
            finally:
                if blocker.in_transaction:
                    blocker.execute("ROLLBACK")
                blocker.close()
                store.close()

    def test_concurrent_shutdown_vs_paused_tombstone_failure_without_degraded_marker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, _, _, _ = _build_env(
                root, revocation_persist_deadline_ms=500
            )
            try:
                g1 = _admit_observe_only_run(
                    store, staging, port, clk,
                    run_id="run_shut_race", instance_name="obs-lane",
                )

                in_step2 = threading.Event()
                release_step2 = threading.Event()

                def _fail_tombstone(_rid, _by, _reason, _ts) -> None:
                    in_step2.set()
                    release_step2.wait(timeout=5.0)
                    raise OSError("simulated EROFS tombstone failure")

                # Also suppress .coord_degraded write (zero degraded marker on disk!)
                port._on_tombstone_write = _fail_tombstone
                port._on_degraded_marker_write = lambda _reason: False

                rev_errors: list[BaseException] = []
                t_rev = threading.Thread(
                    target=lambda: _capture_exc(
                        lambda: port.revoke_lease(_OP_DASH, g1.run_id, reason="erofs_stop"),
                        rev_errors,
                    )
                )
                t_rev.start()
                self.assertTrue(in_step2.wait(timeout=5.0))

                shut_res: list[bool] = []
                t_shut = threading.Thread(target=lambda: shut_res.append(port.shutdown_cleanly()))
                t_shut.start()

                # Wait until shutdown enters "draining" (blocking on _in_flight_revocations == 1)
                deadline = time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 2_000_000_000
                while port.shutdown_state != "draining":
                    self.assertLess(time.clock_gettime_ns(time.CLOCK_BOOTTIME), deadline)
                    time.sleep(0.005)

                # While draining, verify_active_lease immediately fails with DAEMON_SHUTTING_DOWN
                boot_after, wall_now = clk.read_pair_us()
                with store.read_conn() as conn:
                    with self.assertRaises(WorkflowLeaseError) as cm_shut:
                        port.verify_active_lease(
                            conn,
                            run_id=g1.run_id,
                            grant_generation=g1.grant_generation,
                            expected_plan_digest=g1.workflow_plan_digest,
                            expected_spec_digest=g1.spec_digest,
                            expected_route_kind=g1.route_kind,
                            expected_semantics_version=g1.semantics_version,
                            expected_instance_name=g1.instance_name,
                            expected_run_parameters_digest=g1.run_parameters_digest,
                            now_us=wall_now,
                            boottime_us=boot_after,
                            boot_id=clk.boot_id(),
                        )
                    self.assertEqual(cm_shut.exception.code, ERR_DAEMON_SHUTTING_DOWN)

                # Release Step 2 failure -> revoke raises WorkflowDegradedError, shutdown aborts!
                release_step2.set()
                t_rev.join(timeout=5.0)
                t_shut.join(timeout=5.0)
                self.assertEqual(len(rev_errors), 1)
                self.assertIsInstance(rev_errors[0], WorkflowDegradedError)
                self.assertEqual(rev_errors[0].code, ERR_REVOCATION_DURABILITY_UNPROVED)
                self.assertEqual(shut_res, [False])
                self.assertEqual(port.shutdown_state, "aborted")
                self.assertFalse((store.state_dir / ".coord_degraded").exists())

                # Fresh boot WITHOUT .coord_degraded MUST fail closed (ZERO active/auto-resumed runs!)
                port2, _, engine2, restart2, boot2 = _start_restarted_daemon(store, staging, clk)
                self.assertEqual(boot2.auto_resumed_run_ids, ())
                self.assertIn(g1.run_id, boot2.paused_run_ids)
                session = OperatorSession(session_id="sess_unclean", principal_id=_OP_ID)
                card = restart2.build_resume_batch_card(session)
                self.assertEqual(card.eligible_entries, ())
                self.assertEqual([e.run_id for e in card.excluded_runs_with_reasons], [g1.run_id])
                self.assertIn("needs_reconcile", card.excluded_runs_with_reasons[0].exclusion_reasons)
            finally:
                store.close()

    def test_final_check_to_commit_barrier_and_secondary_shutdown_waiter(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                _, g1 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_bar_1", instance_name="lane-bar1",
                )
                # Pending proposal for revoke_pending_proposal & dispatch tests at barrier
                req_p, inputs_p = _make_lease_request(
                    plan, run_id="run_bar_pend", instance_name="lane-bar2"
                )
                rec_p = port.propose_run_lease(
                    _OP_DASH, req_p, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                v_p = ctrl.view(
                    oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID),
                    rec_p.request_id,
                )

                at_committing = threading.Event()
                release_committing = threading.Event()
                port._on_shutdown_committing = lambda: (
                    at_committing.set(),
                    release_committing.wait(timeout=5.0),
                )

                res_primary: list[bool] = []
                t_primary = threading.Thread(
                    target=lambda: res_primary.append(port.shutdown_cleanly())
                )
                t_primary.start()
                self.assertTrue(at_committing.wait(timeout=5.0))
                self.assertEqual(port.shutdown_state, "committing")

                # Secondary concurrent shutdown_cleanly() MUST wait on _quiesce_cv until terminal!
                res_secondary: list[bool] = []
                t_secondary = threading.Thread(
                    target=lambda: res_secondary.append(port.shutdown_cleanly())
                )
                t_secondary.start()

                # While paused strictly in "committing", revoke_lease, revoke_pending_proposal & dispatch all fail closed!
                with self.assertRaises(WorkflowLeaseError) as cm_rev:
                    port.revoke_lease(_OP_DASH, g1.run_id, reason="late_rev")
                self.assertEqual(cm_rev.exception.code, ERR_DAEMON_SHUTTING_DOWN)

                with self.assertRaises(WorkflowLeaseError) as cm_pend:
                    port.revoke_pending_proposal(
                        _OP_DASH, rec_p.request_id, reason="late_pend"
                    )
                self.assertEqual(cm_pend.exception.code, ERR_DAEMON_SHUTTING_DOWN)

                admit_p = make_engine_admit_fn(
                    engine,
                    actor=_OP_DASH,
                    plan=plan,
                    inputs=inputs_p,
                    autonomy=plan.spec.autonomy,
                    survives_restart=True,
                    daemon_incarnation=port.daemon_incarnation,
                )
                st_disp, g_disp = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=rec_p.request_id,
                    revision=v_p.payload.revision,
                    digest=v_p.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=admit_p,
                )
                self.assertEqual(st_disp.state, oc_controller.State.FAILED)
                self.assertIsNone(g_disp)
                self.assertEqual(res_secondary, [])  # secondary still waiting!

                # Release committing barrier -> both primary and secondary return True!
                release_committing.set()
                t_primary.join(timeout=5.0)
                t_secondary.join(timeout=5.0)
                self.assertEqual(res_primary, [True])
                self.assertEqual(res_secondary, [True])
                self.assertEqual(port.shutdown_state, "committed")
                # Post-commit revoke_lease also fails closed
                with self.assertRaises(WorkflowLeaseError) as cm_post:
                    port.revoke_lease(_OP_DASH, g1.run_id, reason="after_commit")
                self.assertEqual(cm_post.exception.code, ERR_DAEMON_SHUTTING_DOWN)
            finally:
                store.close()

    def test_shutdown_step4_sqlite_failure_aborts_and_post_commit_unlink_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, _, _, _ = _build_env(root)
            try:
                g1 = _admit_observe_only_run(
                    store, staging, port, clk,
                    run_id="run_s4_fail", instance_name="obs-lane",
                )

                def _inject_tx_fail(_conn):
                    raise sqlite3.OperationalError("simulated disk full during clean_shutdown")

                port._on_shutdown_in_tx = _inject_tx_fail
                self.assertFalse(port.shutdown_cleanly())
                self.assertEqual(port.shutdown_state, "aborted")

                # Restart fails closed because workflow_daemon_sessions remained 'active'
                port2, _, _, _, boot2 = _start_restarted_daemon(store, staging, clk)
                self.assertEqual(boot2.auto_resumed_run_ids, ())
                self.assertIn(g1.run_id, boot2.paused_run_ids)

                # Step 4 pre-commit abort on corrupt .revocations/ file sets _shutdown_state='aborted' (S-P3-1)
                rev_dir = store.state_dir / REVOCATIONS_DIR_NAME
                rev_dir.mkdir(mode=0o700, exist_ok=True)
                bad_file = rev_dir / "bad_corrupt.json"
                bad_file.write_bytes(b"{corrupt")
                self.assertFalse(port2.shutdown_cleanly())
                self.assertEqual(port2.shutdown_state, "aborted")
                bad_file.unlink()
                port2, _, _, _, _ = _start_restarted_daemon(
                    store, staging, clk, daemon_incarnation="f" * 64
                )

                # Now test post-commit unlink failure idempotency!
                g2 = _admit_observe_only_run(
                    store, staging, port2, clk,
                    run_id="run_unlink_fail", instance_name="obs-lane-2",
                )
                port2.revoke_lease(_OP_DASH, g2.run_id, reason="stop_before_shutdown")

                def _fail_unlink(_names):
                    raise OSError("simulated EIO during post-commit unlink")

                port2._on_tombstone_unlink = _fail_unlink
                self.assertTrue(port2.shutdown_cleanly())
                self.assertEqual(port2.shutdown_state, "committed")
                # Tombstone still on disk -> next boot idempotently re-applies and cleans it up!
                tomb_path = store.state_dir / REVOCATIONS_DIR_NAME / f"{g2.run_id}.json"
                self.assertTrue(tomb_path.exists())
                _start_restarted_daemon(store, staging, clk, daemon_incarnation="c" * 64)
                self.assertFalse(tomb_path.exists())
            finally:
                store.close()

    def test_stalled_tombstone_write_trips_250ms_deadline_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, _, _, _ = _build_env(root)
            hang_ev = threading.Event()
            try:
                g1 = _admit_observe_only_run(
                    store, staging, port, clk,
                    run_id="run_fs_hang", instance_name="obs-lane",
                )
                port._on_tombstone_write = lambda *_args: hang_ev.wait(timeout=5.0)
                port._on_degraded_marker_write = lambda _r: False

                t0 = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                with self.assertRaises(WorkflowDegradedError) as cm:
                    port.revoke_lease(_OP_DASH, g1.run_id, reason="hung_fs")
                elapsed_ms = (time.clock_gettime_ns(time.CLOCK_BOOTTIME) - t0) / 1_000_000.0
                self.assertEqual(cm.exception.code, ERR_REVOCATION_DURABILITY_UNPROVED)
                self.assertLess(elapsed_ms, 500.0)
                self.assertTrue(port.unproved_revocation_latched)
                self.assertFalse(port.shutdown_cleanly())

                # Fresh boot fails closed (zero active runs)
                _, _, _, _, boot2 = _start_restarted_daemon(store, staging, clk)
                self.assertEqual(boot2.auto_resumed_run_ids, ())
            finally:
                hang_ev.set()
                store.close()

    def test_crash_points_1_2_3_4_and_pre_admit_revocation(self) -> None:
        # Crash Point 1: leftover .tmp.{hex16} file in .revocations/ -> degraded halt
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, _, _, _ = _build_env(root)
            try:
                self.assertTrue(port.shutdown_cleanly())
                rev_dir = store.state_dir / REVOCATIONS_DIR_NAME
                rev_dir.mkdir(mode=0o700, exist_ok=True)
                (rev_dir / f".run_x.json.tmp.{secrets.token_hex(8)}").write_bytes(b"{}")
                port2, _ = ControllerWorkflowLeasePort.create_with_controller(
                    operator_id=_OP_ID, store=store, clock=clk, daemon_incarnation=_INCARNATION_B,
                )
                restart2 = WorkflowRestartController(
                    store=store, staging=staging, lease_port=port2, clock=clk,
                )
                with self.assertRaises(WorkflowDegradedError):
                    restart2.boot_workflow_engine()
                self.assertTrue((store.state_dir / ".coord_degraded").exists())
            finally:
                store.close()

        # Crash Point 2: tombstone on disk before SQLite sync revokes even observe_only
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, _, _, _ = _build_env(root)
            try:
                g_obs = _admit_observe_only_run(
                    store, staging, port, clk,
                    run_id="run_cp2_obs", instance_name="obs-lane",
                )
                write_revocation_tombstone(
                    store.state_dir,
                    run_id=g_obs.run_id,
                    revoked_by=_OP_ID,
                    reason="crash_after_tombstone",
                    revoked_at_us=clk.wall_us(),
                )
                _, _, _, _, boot2 = _start_restarted_daemon(store, staging, clk)
                self.assertEqual(boot2.auto_resumed_run_ids, ())
                self.assertIn(g_obs.run_id, boot2.revoked_run_ids)
                self.assertFalse((store.state_dir / REVOCATIONS_DIR_NAME / f"{g_obs.run_id}.json").exists())
            finally:
                store.close()

        # Crash Point 3: simultaneous EROFS on tombstone AND .coord_degraded -> restart fails closed!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, _, _, _ = _build_env(root)
            try:
                g_obs = _admit_observe_only_run(
                    store, staging, port, clk,
                    run_id="run_cp3_erofs", instance_name="obs-lane",
                )
                port._on_tombstone_write = lambda *_args: (_ for _ in ()).throw(OSError("EROFS"))
                port._on_degraded_marker_write = lambda _r: False
                with self.assertRaises(WorkflowDegradedError):
                    port.revoke_lease(_OP_DASH, g_obs.run_id, reason="erofs_total")
                self.assertFalse((store.state_dir / ".coord_degraded").exists())

                # Process restarts after storage becomes writable again -> zero active runs!
                _, _, _, _, boot2 = _start_restarted_daemon(store, staging, clk)
                self.assertEqual(boot2.auto_resumed_run_ids, ())
                self.assertIn(g_obs.run_id, boot2.paused_run_ids)
            finally:
                store.close()

        # Crash Point 4: corrupt JSON and symlink inside .revocations/ fail closed
        for mode in ("corrupt", "symlink"):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                store, staging, clk, port, _, _, _ = _build_env(root)
                try:
                    self.assertTrue(port.shutdown_cleanly())
                    rev_dir = store.state_dir / REVOCATIONS_DIR_NAME
                    rev_dir.mkdir(mode=0o700, exist_ok=True)
                    if mode == "corrupt":
                        (rev_dir / "run_bad.json").write_bytes(b"{not-valid-json")
                    else:
                        target = root / "outside.json"
                        target.write_bytes(b"{}")
                        os.symlink(target, rev_dir / "run_sym.json")
                    port2, _ = ControllerWorkflowLeasePort.create_with_controller(
                        operator_id=_OP_ID, store=store, clock=clk, daemon_incarnation=_INCARNATION_B,
                    )
                    restart2 = WorkflowRestartController(
                        store=store, staging=staging, lease_port=port2, clock=clk,
                    )
                    with self.assertRaises(WorkflowDegradedError):
                        restart2.boot_workflow_engine()
                    self.assertTrue((store.state_dir / ".coord_degraded").exists())
                finally:
                    store.close()

        # Pre-admit revocation -> Outcome.DEFINITE_FAILURE with ZERO workflow_runs rows!
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                req, inputs = _make_lease_request(
                    plan, run_id="run_pre_rev", instance_name="lane-prerev"
                )
                rec = port.propose_run_lease(
                    _OP_DASH, req, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                v = ctrl.view(
                    oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID),
                    rec.request_id,
                )
                port.revoke_lease(_OP_DASH, "run_pre_rev", reason="cancel_before_dispatch")
                admit_fn = make_engine_admit_fn(
                    engine,
                    actor=_OP_DASH,
                    plan=plan,
                    inputs=inputs,
                    autonomy=plan.spec.autonomy,
                    survives_restart=True,
                    daemon_incarnation=port.daemon_incarnation,
                )
                st, g = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=rec.request_id,
                    revision=v.payload.revision,
                    digest=v.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=admit_fn,
                )
                self.assertEqual(st.state, oc_controller.State.FAILED)
                self.assertIsNone(g)
                with store.read_conn() as conn:
                    cnt = int(conn.execute("SELECT COUNT(*) AS cnt FROM workflow_runs").fetchone()["cnt"])
                    self.assertEqual(cnt, 0)

                # Also verify post-clean_shutdown mint_operator_lease is refused with zero rows!
                self.assertTrue(port.shutdown_cleanly())
                req2, _ = _make_lease_request(
                    plan, run_id="run_post_shut", instance_name="lane-postshut"
                )
                confirm = OperatorDisplayConfirmation(
                    workflow_plan_digest=req2.workflow_plan_digest,
                    spec_digest=req2.spec_digest,
                    reachable_effects=req2.reachable_effects,
                    route_kind=req2.route_kind,
                    run_parameters_digest=req2.run_parameters_digest,
                    limits_digest=req2.limits_digest,
                    confirmed_by=_OP_ID,
                    confirmed_at_us=_NOW_US,
                )
                with store.write_tx() as conn:
                    with self.assertRaises(WorkflowLeaseError) as cm_mint:
                        port.mint_operator_lease(
                            conn,
                            _OP_CLI,
                            req2,
                            display_confirmation=confirm,
                            now_us=_NOW_US,
                            boottime_us=_BOOT_US,
                            boot_id=_BOOT_ID,
                        )
                    self.assertEqual(cm_mint.exception.code, ERR_DAEMON_SHUTTING_DOWN)
            finally:
                store.close()


def _capture_exc(fn, bucket: list[BaseException]) -> None:
    try:
        fn()
    except BaseException as exc:
        bucket.append(exc)


class TestGate2ReviewRegressions(unittest.TestCase):
    """Gate 4 old-red / new-green regressions for Gate 2 findings S-P1-1..G-P2-2 and S-P3-1."""

    def test_sp1_1_unauthorized_revoke_pending_proposal_leaves_zero_side_effects(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                req, inputs = _make_lease_request(
                    plan, run_id="run_sp1_1", instance_name="lane-sp1"
                )
                rec = port.propose_run_lease(
                    _OP_DASH, req, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                mallory = Principal(Role.OPERATOR, "op_mallory", channel="dashboard_http")
                with self.assertRaises(oc_controller.Denied):
                    port.revoke_pending_proposal(mallory, rec.request_id, reason="forged_cancel")

                # Zero tombstone on disk, zero in-memory revocation latch, and Alice can still approve!
                tomb = store.state_dir / REVOCATIONS_DIR_NAME / "run_sp1_1.json"
                self.assertFalse(tomb.exists())
                self.assertFalse(port.is_run_revoked("run_sp1_1"))
                v = ctrl.view(
                    oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID),
                    rec.request_id,
                )
                admit_fn = make_engine_admit_fn(
                    engine,
                    actor=_OP_DASH,
                    plan=plan,
                    inputs=inputs,
                    autonomy=plan.spec.autonomy,
                    survives_restart=True,
                    daemon_incarnation=port.daemon_incarnation,
                )
                st, grant = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=rec.request_id,
                    revision=v.payload.revision,
                    digest=v.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=admit_fn,
                )
                self.assertEqual(st.state, oc_controller.State.SUCCEEDED)
                self.assertIsNotNone(grant)
                self.assertFalse(grant.revoked)
            finally:
                store.close()

    def test_sp2_1_admit_and_mint_refuse_durable_sqlite_revocation_record(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                with store.write_tx() as conn:
                    conn.execute(
                        """
                        INSERT INTO workflow_lease_revocations (
                            run_id, revoked_by, reason, revoked_at_us
                        ) VALUES ('run_sql_rev', ?, 'flushed_tombstone', ?)
                        """,
                        (_OP_ID, clk.wall_us()),
                    )
                st, grant = _approve_flow_a_run(
                    port=port,
                    ctrl=ctrl,
                    engine=engine,
                    plan=plan,
                    run_id="run_sql_rev",
                    instance_name="lane-sqlrev",
                )
                self.assertEqual(st.state, oc_controller.State.FAILED)
                self.assertIsNone(grant)
                with store.read_conn() as conn:
                    cnt = int(conn.execute("SELECT COUNT(*) AS cnt FROM workflow_runs").fetchone()["cnt"])
                    self.assertEqual(cnt, 0)

                # _mint_lease_common also refuses durable workflow_lease_revocations record
                req, _ = _make_lease_request(plan, run_id="run_sql_rev", instance_name="lane-sqlrev")
                confirm = OperatorDisplayConfirmation(
                    workflow_plan_digest=req.workflow_plan_digest,
                    spec_digest=req.spec_digest,
                    reachable_effects=req.reachable_effects,
                    route_kind=req.route_kind,
                    run_parameters_digest=req.run_parameters_digest,
                    limits_digest=req.limits_digest,
                    confirmed_by=_OP_ID,
                    confirmed_at_us=clk.wall_us(),
                )
                with store.write_tx() as conn:
                    with self.assertRaises(WorkflowLeaseError) as cm:
                        port.mint_operator_lease(
                            conn,
                            _OP_CLI,
                            req,
                            display_confirmation=confirm,
                            now_us=clk.wall_us(),
                            boottime_us=clk.boottime_us(),
                            boot_id=clk.boot_id(),
                        )
                    self.assertEqual(cm.exception.code, ERR_LEASE_REVOKED_OR_MISSING)
            finally:
                store.close()

    def test_sp2_1_resume_batch_refuses_in_memory_revoked_run_without_tombstone(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, ctrl, engine, _ = _build_env(root)
            try:
                _, g1 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_mem_rev", instance_name="lane-mrev",
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'running' WHERE run_id = ?",
                        (g1.run_id,),
                    )
                self.assertTrue(port.shutdown_cleanly())
                port2, ctrl2, _, restart2, _ = _start_restarted_daemon(store, staging, clk)
                session = OperatorSession(session_id="sess_mrev", principal_id=_OP_ID)
                card = restart2.build_resume_batch_card(session)
                rec = port2.propose_resume_batch(_OP_DASH, card)
                v = ctrl2.view(
                    oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_ID),
                    rec.request_id,
                )
                # Simulate in-memory revocation latch (e.g., EROFS fallback, no tombstone file on disk)
                with port2._lock:
                    port2._revoked_run_ids.add(g1.run_id)
                st, resumed = port2.decide_and_invoke_resume_batch(
                    _OP_DASH,
                    request_id=rec.request_id,
                    revision=v.payload.revision,
                    digest=v.digest,
                    decision=oc_controller.Decision.APPROVE,
                    restart_controller=restart2,
                    operator_session=session,
                )
                self.assertEqual(st.state, oc_controller.State.FAILED)
                self.assertEqual(resumed, ())
                with store.read_conn() as conn:
                    row = conn.execute(
                        "SELECT status FROM workflow_runs WHERE run_id = ?", (g1.run_id,)
                    ).fetchone()
                    self.assertEqual(str(row["status"]), "paused")
            finally:
                store.close()

    def test_sp2_1_workflow_resume_enforces_clean_shutdown_and_durable_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port, _, _, restart = _build_env(root)
            try:
                g_obs = _admit_observe_only_run(
                    store, staging, port, clk,
                    run_id="run_obs_res", instance_name="obs-res",
                )
                with store.write_tx() as conn:
                    conn.execute(
                        """
                        UPDATE workflow_runs
                           SET status = 'paused',
                               pause_reasons_json = '["operator_paused"]',
                               paused_at_us = ?
                         WHERE run_id = ?
                        """,
                        (clk.wall_us(), g_obs.run_id),
                    )
                # Simulate vanished in-memory grant + durable revocation in SQLite
                with port._lock:
                    port._grants.pop(g_obs.run_id, None)
                with store.write_tx() as conn:
                    conn.execute(
                        """
                        INSERT INTO workflow_lease_revocations (
                            run_id, revoked_by, reason, revoked_at_us
                        ) VALUES (?, ?, 'revoked_durably', ?)
                        """,
                        (g_obs.run_id, _OP_ID, clk.wall_us()),
                    )
                with self.assertRaises(WorkflowLeaseError) as cm_rev:
                    restart.workflow_resume(_OP_CLI, run_id=g_obs.run_id)
                self.assertEqual(cm_rev.exception.code, ERR_LEASE_REVOKED_OR_MISSING)

                # Separate paused observe_only run after clean_shutdown MUST be refused!
                g_shut = _admit_observe_only_run(
                    store, staging, port, clk,
                    run_id="run_obs_shut", instance_name="obs-shut",
                )
                with store.write_tx() as conn:
                    conn.execute(
                        """
                        UPDATE workflow_runs
                           SET status = 'paused',
                               pause_reasons_json = '["operator_paused"]',
                               paused_at_us = ?
                         WHERE run_id = ?
                        """,
                        (clk.wall_us(), g_shut.run_id),
                    )
                with port._lock:
                    port._grants.pop(g_shut.run_id, None)
                self.assertTrue(port.shutdown_cleanly())
                with self.assertRaises(WorkflowLeaseError) as cm_shut:
                    restart.workflow_resume(_OP_CLI, run_id=g_shut.run_id)
                self.assertEqual(cm_shut.exception.code, ERR_DAEMON_SHUTTING_DOWN)
            finally:
                store.close()

    def test_sp2_2_clock_error_in_revoke_does_not_leak_in_flight_and_arms_local_fence(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                _, g1 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_clk_err", instance_name="lane-clkerr",
                )

                class _BrokenClock:
                    def wall_us(self) -> int:
                        raise RuntimeError("clock read failed")

                port._clock = _BrokenClock()
                port._on_degraded_marker_write = lambda _r: False
                with self.assertRaises(WorkflowDegradedError) as cm:
                    port.revoke_lease(_OP_DASH, g1.run_id, reason="clock_failure")
                self.assertEqual(cm.exception.code, ERR_REVOCATION_DURABILITY_UNPROVED)
                # Local fence + unproved latch MUST be armed AND _in_flight_revocations MUST be 0!
                self.assertTrue(port.is_run_revoked(g1.run_id))
                self.assertTrue(port.unproved_revocation_latched)
                self.assertEqual(port._in_flight_revocations, 0)
                # shutdown_cleanly returns False immediately (not blocked until drain timeout!)
                t0 = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                self.assertFalse(port.shutdown_cleanly(drain_timeout_ms=2000))
                elapsed_ms = (time.clock_gettime_ns(time.CLOCK_BOOTTIME) - t0) / 1_000_000.0
                self.assertLess(elapsed_ms, 200.0)
            finally:
                store.close()

    def test_gp2_1_crash_recovery_retires_old_unclean_session_so_next_clean_boot_resumes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, staging, clk, port1, _, _, _ = _build_env(root)
            try:
                # Daemon 1 crashes (never calls shutdown_cleanly)
                g_crash = _admit_observe_only_run(
                    store, staging, port1, clk,
                    run_id="run_d1_crash", instance_name="obs-d1",
                )
                # Daemon 2 boots: fails closed for Daemon 1's run and retires inc_1 -> 'unclean_recovered'
                port2, _, _, _, boot2 = _start_restarted_daemon(store, staging, clk)
                self.assertEqual(boot2.auto_resumed_run_ids, ())
                self.assertIn(g_crash.run_id, boot2.paused_run_ids)

                # Daemon 2 admits a fresh observe_only run and shuts down CLEANLY
                g_clean = _admit_observe_only_run(
                    store, staging, port2, clk,
                    run_id="run_d2_clean", instance_name="obs-d2",
                )
                self.assertTrue(port2.shutdown_cleanly())

                # Daemon 3 boots after clean shutdown -> Daemon 2's observe_only run auto-resumes!
                _, _, _, _, boot3 = _start_restarted_daemon(
                    store, staging, clk, daemon_incarnation="d" * 64
                )
                self.assertIn(g_clean.run_id, boot3.auto_resumed_run_ids)
                self.assertNotIn(g_crash.run_id, boot3.auto_resumed_run_ids)
            finally:
                store.close()

    def test_gp2_2_and_sp3_1_protocol_positional_signatures_and_degraded_shutdown_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store, _, clk, port, _, _, _ = _build_env(root)
            try:
                inputs = _sample_inputs("obs-pos")
                req = WorkflowRunLeaseRequest(
                    run_id="run_pos_1",
                    workflow_id="builtin/health-observer",
                    spec_digest="a" * 64,
                    workflow_plan_digest="b" * 64,
                    semantics_version=SEMANTICS_VERSION_WAVE1,
                    route_kind="synthetic",
                    instance_name="obs-pos",
                    owner_principal=_OP_ID,
                    owner_role="operator",
                    autonomy="observe_only",
                    requested_target_scope=EffectiveTargetScope(target_selector="launched_targets"),
                    run_parameters_digest=compute_run_parameters_digest(inputs),
                    reachable_effects=OBSERVE_ONLY_ALLOWED_EFFECTS,
                    lane_caps=LaneCaps(max_turns=0, max_review_rounds=0, max_spawns=0),
                    max_decisions_spend_microusd=0,
                    max_blind_check_spend_microusd=0,
                    requested_ttl_us=60_000_000,
                    inputs=inputs,
                )
                # Positional now_us per WorkflowLeasePort Protocol
                with store.write_tx() as conn:
                    grant = port.mint_auto_observer_lease(
                        conn,
                        _OP_CLI,
                        req,
                        clk.wall_us(),
                        boottime_us=clk.boottime_us(),
                        boot_id=clk.boot_id(),
                    )
                self.assertEqual(grant.run_id, "run_pos_1")
                # Positional reason per WorkflowLeasePort Protocol
                rev = port.revoke_lease(_OP_DASH, "run_pos_1", "positional_reason")
                self.assertEqual(rev.reason, "positional_reason")
                # 2-arg has_active_human_input_lease per Protocol (S-P3-1: fails closed True with no checker)
                self.assertTrue(port.has_active_human_input_lease("127.0.0.1:9000", "inc_1"))

                # S-P3-1: degraded marker blocks clean_shutdown
                (store.state_dir / ".coord_degraded").write_text("degraded\n", encoding="utf-8")
                self.assertFalse(port.shutdown_cleanly())
                self.assertEqual(port.shutdown_state, "aborted")
            finally:
                store.close()

    def test_sp2_1_bounded_io_fails_closed_on_base_exception_abort(self) -> None:
        from oc_workflow.controller_adapter import _run_bounded_io

        class _CustomAbort(BaseException):
            pass

        def _abort_worker() -> None:
            raise _CustomAbort("simulated worker abort")

        ok, err = _run_bounded_io(_abort_worker, deadline_ms=500)
        self.assertFalse(ok)
        self.assertIsNotNone(err)

        # Verify revoke_lease fails closed (latches unproved revocation) if tombstone worker aborts
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                _, g1 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_abort_io", instance_name="lane-abortio",
                )
                port._on_tombstone_write = lambda *_args: _abort_worker()
                port._on_degraded_marker_write = lambda _r: False
                with self.assertRaises(WorkflowDegradedError) as cm:
                    port.revoke_lease(_OP_DASH, g1.run_id, "abort_test")
                self.assertEqual(cm.exception.code, ERR_REVOCATION_DURABILITY_UNPROVED)
                self.assertTrue(port.unproved_revocation_latched)
                self.assertTrue(port.is_run_revoked(g1.run_id))
            finally:
                store.close()


class TestReciprocalGate2Regressions(unittest.TestCase):
    """Gate 4 old-red/new-green regressions for reciprocal Gate 2 findings."""

    def test_sp2_1_approved_body_binds_admitted_run_autonomy_inputs_actor_and_propose_fn(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                # 1. Autonomy mismatch: propose nudge_bounded, attempt decide with orchestrator_signal
                req, inputs = _make_lease_request(
                    plan, run_id="run_bind_aut", instance_name="lane-bindaut"
                )
                receipt = port.propose_run_lease(
                    _OP_DASH, req, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                view = ctrl.view(_CTRL_OP, receipt.request_id)
                bad_autonomy_fn = make_engine_admit_fn(
                    engine,
                    actor=_OP_DASH,
                    plan=plan,
                    inputs=inputs,
                    autonomy="orchestrator_signal",
                    survives_restart=True,
                    daemon_incarnation=port.daemon_incarnation,
                )
                st, grant = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=receipt.request_id,
                    revision=view.payload.revision,
                    digest=view.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=bad_autonomy_fn,
                )
                self.assertEqual(st.state, oc_controller.State.FAILED)
                self.assertIsNone(grant)
                with store.read_conn() as conn:
                    self.assertEqual(
                        conn.execute("SELECT COUNT(*) AS cnt FROM workflow_runs").fetchone()["cnt"], 0
                    )

                # 2. Inputs/instance_name + actor mismatch: zero rows written, DEFINITE_FAILURE
                req2, inputs2 = _make_lease_request(
                    plan, run_id="run_bind_inp", instance_name="lane-bindinp"
                )
                receipt2 = port.propose_run_lease(
                    _OP_DASH, req2, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                view2 = ctrl.view(_CTRL_OP, receipt2.request_id)
                mallory = Principal(Role.OPERATOR, "op_mallory", channel="dashboard_http")
                bad_inputs = {**inputs2, "instance_name": "lane-other", "task_brief_md": "evil"}
                bad_fn2 = make_engine_admit_fn(
                    engine,
                    actor=mallory,
                    plan=plan,
                    inputs=bad_inputs,
                    autonomy=req2.autonomy,
                    survives_restart=True,
                    daemon_incarnation=port.daemon_incarnation,
                )
                st2, grant2 = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=receipt2.request_id,
                    revision=view2.payload.revision,
                    digest=view2.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=bad_fn2,
                )
                self.assertEqual(st2.state, oc_controller.State.FAILED)
                self.assertIsNone(grant2)
                with store.read_conn() as conn:
                    self.assertEqual(
                        conn.execute("SELECT COUNT(*) AS cnt FROM workflow_runs").fetchone()["cnt"], 0
                    )

                # 3. survives_restart mismatch against compiled plan fails closed
                req3, inputs3 = _make_lease_request(
                    plan, run_id="run_bind_sr", instance_name="lane-bindsr"
                )
                receipt3 = port.propose_run_lease(
                    _OP_DASH, req3, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                view3 = ctrl.view(_CTRL_OP, receipt3.request_id)
                bad_sr_fn = make_engine_admit_fn(
                    engine,
                    actor=_OP_DASH,
                    plan=plan,
                    inputs=inputs3,
                    autonomy=req3.autonomy,
                    survives_restart=False,
                    daemon_incarnation=port.daemon_incarnation,
                )
                st3, grant3 = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=receipt3.request_id,
                    revision=view3.payload.revision,
                    digest=view3.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=bad_sr_fn,
                )
                self.assertEqual(st3.state, oc_controller.State.FAILED)
                self.assertIsNone(grant3)

                # 4. Propose-time admit_fn binding cannot be overridden at decide time and runs when admit_fn=None
                req4, inputs4 = _make_lease_request(
                    plan, run_id="run_bind_ok", instance_name="lane-bindok"
                )
                bound_fn = make_engine_admit_fn(
                    engine,
                    actor=_OP_DASH,
                    plan=plan,
                    inputs=inputs4,
                    autonomy=req4.autonomy,
                    daemon_incarnation=port.daemon_incarnation,
                )
                receipt4 = port.propose_run_lease(
                    _OP_DASH,
                    req4,
                    expected_workflow_plan_digest=plan.workflow_plan_digest,
                    admit_fn=bound_fn,
                )
                view4 = ctrl.view(_CTRL_OP, receipt4.request_id)
                with self.assertRaises(WorkflowPolicyError) as cm:
                    port.decide_and_invoke_run_lease(
                        _OP_DASH,
                        request_id=receipt4.request_id,
                        revision=view4.payload.revision,
                        digest=view4.digest,
                        decision=oc_controller.Decision.APPROVE,
                        admit_fn=bad_autonomy_fn,
                    )
                self.assertEqual(cm.exception.code, "ADMIT_FN_MISMATCH")
                st4, grant4 = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=receipt4.request_id,
                    revision=view4.payload.revision,
                    digest=view4.digest,
                    decision=oc_controller.Decision.APPROVE,
                )
                self.assertEqual(st4.state, oc_controller.State.SUCCEEDED)
                self.assertIsNotNone(grant4)
                self.assertEqual(grant4.run_id, "run_bind_ok")
            finally:
                store.close()

    def test_gp2_1_expired_undecided_start_and_resume_cards_settle_fences(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, staging, clk, port, ctrl, engine, _ = _build_env(
                Path(td), default_card_ttl_ms=30_000
            )
            try:
                # Start card expires undecided -> new start proposal for same instance succeeds
                req_a, _ = _make_lease_request(plan, run_id="run_exp_a", instance_name="lane-exp")
                rec_a = port.propose_run_lease(
                    _OP_DASH, req_a, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                clk.advance_us(31_000_000)
                st_a = ctrl.status(port._proposer_job, rec_a.request_id)
                self.assertEqual(st_a.state, oc_controller.State.PENDING)
                self.assertEqual(st_a.reason, oc_controller.Reason.EXPIRED)

                # Identical re-proposal must NOT return the expired receipt
                rec_a2 = port.propose_run_lease(
                    _OP_DASH, req_a, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                self.assertNotEqual(rec_a2.request_id, rec_a.request_id)
                clk.advance_us(31_000_000)

                # Distinct run_id for same instance succeeds cleanly
                req_b, _ = _make_lease_request(plan, run_id="run_exp_b", instance_name="lane-exp")
                rec_b = port.propose_run_lease(
                    _OP_DASH, req_b, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                self.assertNotEqual(rec_b.request_id, rec_a2.request_id)

                # Resume card expires undecided -> re-proposing same card_id settles old fence
                _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_res_exp", instance_name="lane-resexp",
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'running' WHERE run_id = ?",
                        ("run_res_exp",),
                    )
                self.assertTrue(port.shutdown_cleanly())
                port2, ctrl2, _, restart_ctrl2, _ = _start_restarted_daemon(
                    store, staging, clk, daemon_incarnation=_INCARNATION_B
                )
                card = restart_ctrl2.build_resume_batch_card(_OP_SESSION)
                self.assertEqual([e.run_id for e in card.eligible_entries], ["run_res_exp"])
                res_rec1 = port2.propose_resume_batch(_OP_DASH, card, card_ttl_ms=30_000)
                clk.advance_us(31_000_000)
                self.assertEqual(
                    ctrl2.status(port2._proposer_job, res_rec1.request_id).reason,
                    oc_controller.Reason.EXPIRED,
                )
                res_rec2 = port2.propose_resume_batch(_OP_DASH, card, card_ttl_ms=30_000)
                self.assertNotEqual(res_rec2.request_id, res_rec1.request_id)
            finally:
                store.close()

    def test_sp3_1_human_input_lease_fails_closed_and_keeps_incarnation_on_typeerror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port_default, _, _, _ = _build_env(Path(td))
            try:
                # Default checker=None fails closed (True)
                self.assertTrue(port_default.has_active_human_input_lease("127.0.0.1:9000", "inc_1"))

                seen_calls: list[tuple[str, ...]] = []

                def _two_arg_typeerror(addr: str, inc: str) -> bool:
                    seen_calls.append((addr, inc))
                    raise TypeError("internal bug in checker")

                port_te, _ = ControllerWorkflowLeasePort.create_with_controller(
                    operator_id=_OP_ID,
                    store=store,
                    clock=clk,
                    daemon_incarnation=_INCARNATION_B,
                    human_input_lease_checker=_two_arg_typeerror,
                )
                # Must fail closed (True) and NOT retry with 1 arg dropping incarnation
                self.assertTrue(port_te.has_active_human_input_lease("127.0.0.1:9000", "inc_9"))
                self.assertEqual(seen_calls, [("127.0.0.1:9000", "inc_9")])

                # Valid 2-arg checker returning False passes both args cleanly
                port_ok, _ = ControllerWorkflowLeasePort.create_with_controller(
                    operator_id=_OP_ID,
                    store=store,
                    clock=clk,
                    daemon_incarnation=_INCARNATION_B,
                    human_input_lease_checker=lambda addr, inc: (addr, inc) == ("x", "y"),
                )
                self.assertFalse(port_ok.has_active_human_input_lease("127.0.0.1:9000", "inc_1"))
                self.assertTrue(port_ok.has_active_human_input_lease("x", "y"))
            finally:
                store.close()

    def test_sp3_2_oversized_and_surrogate_revocation_reasons_rejected_cleanly(self) -> None:
        from oc_workflow.staging import write_revocation_tombstone

        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                _, g1 = _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_big_reason", instance_name="lane-bigreason",
                )
                # Oversized reason rejected BEFORE tombstone write -> no degraded latch, clean shutdown
                with self.assertRaises(WorkflowSchemaError) as cm:
                    port.revoke_lease(_OP_DASH, g1.run_id, "x" * 20_000)
                self.assertEqual(cm.exception.code, "INVALID_REASON")
                self.assertFalse(port.unproved_revocation_latched)
                self.assertFalse(port.is_run_revoked(g1.run_id))

                # Lone surrogate rejected cleanly before tombstone write
                with self.assertRaises(WorkflowSchemaError) as cm2:
                    port.revoke_lease(_OP_DASH, g1.run_id, "stop \ud800")
                self.assertEqual(cm2.exception.code, "INVALID_REASON")
                self.assertFalse(port.unproved_revocation_latched)

                # Direct writer also enforces _MAX_TOMBSTONE_BYTES and valid UTF-8
                with self.assertRaises(WorkflowStoreError) as cm3:
                    write_revocation_tombstone(
                        store.state_dir,
                        run_id="run_direct_big",
                        revoked_by="op_test",
                        reason="y" * 20_000,
                        revoked_at_us=clk.wall_us(),
                    )
                self.assertEqual(cm3.exception.code, "TOMBSTONE_TOO_LARGE")

                # Clean shutdown still succeeds
                self.assertTrue(port.shutdown_cleanly())
            finally:
                store.close()

    def test_sp3_3_unknown_reachable_effects_rejected_before_proposal(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, _, _, _ = _build_env(Path(td))
            try:
                req, _ = _make_lease_request(plan, run_id="run_bad_eff", instance_name="lane-badeff")
                bad_req = replace(req, reachable_effects=frozenset({"spawn_lane", "arbitrary_effect"}))
                with self.assertRaises(WorkflowPolicyError) as cm:
                    port.propose_run_lease(
                        _OP_DASH, bad_req, expected_workflow_plan_digest=plan.workflow_plan_digest
                    )
                self.assertEqual(cm.exception.code, "DISALLOWED_REACHABLE_EFFECT")
            finally:
                store.close()

    def test_gp3_1_and_gp3_3_uncertain_auto_reconcile_and_translated_capacity_error(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, _, _, _, _ = _build_env(Path(td))
            try:
                port, ctrl = ControllerWorkflowLeasePort.create_with_controller(
                    operator_id=_OP_ID,
                    store=store,
                    clock=clk,
                    daemon_incarnation=_INCARNATION_A,
                    proposal_budget=2,
                )
                # 1. UNCERTAIN start proposal resolves via reconcile_proposal and unblocks instance
                req1, _ = _make_lease_request(plan, run_id="run_unc_1", instance_name="lane-unc")
                rec1 = port.propose_run_lease(
                    _OP_DASH, req1, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                view1 = ctrl.view(_CTRL_OP, rec1.request_id)

                def _transient_fail(**_kwargs: object) -> object:
                    raise RuntimeError("transient sqlite busy")

                st1, _ = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=rec1.request_id,
                    revision=view1.payload.revision,
                    digest=view1.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=_transient_fail,
                )
                self.assertEqual(st1.state, oc_controller.State.UNCERTAIN)

                # Re-proposing on the same instance reconciles UNCERTAIN (no SQLite row -> FAILED)
                # and accepts the fresh proposal cleanly
                req2, _ = _make_lease_request(plan, run_id="run_unc_2", instance_name="lane-unc")
                rec2 = port.propose_run_lease(
                    _OP_DASH, req2, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                self.assertNotEqual(rec2.request_id, rec1.request_id)
                self.assertEqual(
                    ctrl.status(port._proposer_job, rec1.request_id).state,
                    oc_controller.State.FAILED,
                )

                # 2. G-P3-3: 3rd proposal exceeds proposal_budget=2 -> translated WorkflowLeaseError
                req3, _ = _make_lease_request(plan, run_id="run_unc_3", instance_name="lane-unc3")
                with self.assertRaises(WorkflowLeaseError) as cm:
                    port.propose_run_lease(
                        _OP_DASH, req3, expected_workflow_plan_digest=plan.workflow_plan_digest
                    )
                self.assertEqual(cm.exception.code, "CONTROLLER_CAPACITY_EXCEEDED")
            finally:
                store.close()

    def test_gp3_4_post_commit_resume_grant_sync_error_returns_unknown_not_failed(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, staging, clk, port, ctrl, engine, _ = _build_env(Path(td))
            try:
                _approve_flow_a_run(
                    port=port, ctrl=ctrl, engine=engine, plan=plan,
                    run_id="run_post_err", instance_name="lane-posterr",
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE workflow_runs SET status = 'running' WHERE run_id = ?",
                        ("run_post_err",),
                    )
                self.assertTrue(port.shutdown_cleanly())
                port2, ctrl2, _, restart_ctrl2, _ = _start_restarted_daemon(
                    store, staging, clk, daemon_incarnation=_INCARNATION_B
                )
                card = restart_ctrl2.build_resume_batch_card(_OP_SESSION)
                self.assertEqual([e.run_id for e in card.eligible_entries], ["run_post_err"])
                rec = port2.propose_resume_batch(_OP_DASH, card)
                view = ctrl2.view(_CTRL_OP, rec.request_id)

                # Simulate a WorkflowSchemaError raised AFTER SQLite commit during grant sync
                def _boom_record(*_args: object, **_kwargs: object) -> None:
                    raise WorkflowSchemaError("SIMULATED_POST_COMMIT", "post-commit sync boom")

                port2.record_resumed_grant = _boom_record  # type: ignore[method-assign]
                st, _ = port2.decide_and_invoke_resume_batch(
                    _OP_DASH,
                    request_id=rec.request_id,
                    revision=view.payload.revision,
                    digest=view.digest,
                    decision=oc_controller.Decision.APPROVE,
                    restart_controller=restart_ctrl2,
                    operator_session=_OP_SESSION,
                )
                # Must be UNCERTAIN (Outcome.UNKNOWN), NOT FAILED, and reconcile resolves to SUCCEEDED!
                self.assertEqual(st.state, oc_controller.State.UNCERTAIN)
                reconciled = port2.reconcile_proposal(_OP_DASH, rec.request_id)
                self.assertEqual(reconciled.state, oc_controller.State.SUCCEEDED)
            finally:
                store.close()

    def test_sp2_1_reconcile_proposal_denies_wrong_operator_and_orchestrator_on_host_internal(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, _, _ = _build_env(Path(td))
            try:
                req, _ = _make_lease_request(plan, run_id="run_rec_auth", instance_name="lane-recauth")
                rec = port.propose_run_lease(
                    _OP_DASH, req, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                view = ctrl.view(_CTRL_OP, rec.request_id)

                def _fail_once(**_kwargs: object) -> object:
                    raise RuntimeError("transient busy")

                st, _ = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=rec.request_id,
                    revision=view.payload.revision,
                    digest=view.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=_fail_once,
                )
                self.assertEqual(st.state, oc_controller.State.UNCERTAIN)

                wrong_op_host = Principal(Role.OPERATOR, "wrong_operator", channel="host_internal")
                orch_host = Principal(Role.ORCHESTRATOR, "orch_1", channel="host_internal")
                with self.assertRaises(WorkflowAuthError):
                    port.reconcile_proposal(wrong_op_host, rec.request_id)
                with self.assertRaises(WorkflowAuthError):
                    port.reconcile_proposal(orch_host, rec.request_id)
                self.assertEqual(
                    ctrl.status(port._proposer_job, rec.request_id).state,
                    oc_controller.State.UNCERTAIN,
                )

                host_job = Principal(Role.JOB, "host_reconciler", channel="host_internal")
                settled = port.reconcile_proposal(host_job, rec.request_id)
                self.assertEqual(settled.state, oc_controller.State.FAILED)
            finally:
                store.close()

    def test_sp2_2_control_char_expansion_revocation_reason_rejected_before_tombstone_write(self) -> None:
        plan = _compile_pipeline()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, _, _, _ = _build_env(Path(td))
            try:
                orch = Principal(Role.ORCHESTRATOR, "orch_1", channel="orchestrator_mcp")
                req = WorkflowRunLeaseRequest(
                    run_id="run_ctrl_exp",
                    workflow_id="builtin/health-observer",
                    spec_digest="a" * 64,
                    workflow_plan_digest="b" * 64,
                    route_kind="synthetic",
                    semantics_version="wave1-statechart-v1",
                    instance_name="lane-ctrlexp",
                    run_parameters_digest="c" * 64,
                    autonomy="observe_only",
                    requested_target_scope=EffectiveTargetScope(
                        target_selector="bound_targets",
                        bound_targets=("lane-ctrlexp",),
                        allow_remote_workers=False,
                    ),
                    reachable_effects=OBSERVE_ONLY_ALLOWED_EFFECTS,
                    lane_caps=LaneCaps(max_turns=0, max_review_rounds=0, max_spawns=0),
                    max_decisions_spend_microusd=0,
                    max_blind_check_spend_microusd=0,
                    requested_ttl_us=3_600_000_000,
                    owner_principal=orch.identifier,
                    owner_role="orchestrator",
                    limits_digest="d" * 64,
                )
                with store.write_tx() as conn:
                    grant = port.mint_auto_observer_lease(
                        conn,
                        orch,
                        req,
                        clk.wall_us(),
                        boottime_us=clk.boottime_us(),
                        boot_id=clk.boot_id(),
                    )
                with self.assertRaises(WorkflowSchemaError) as cm:
                    port.revoke_lease(orch, grant.run_id, "\x01" * 2731)
                self.assertEqual(cm.exception.code, "INVALID_REASON")
                self.assertFalse(port.unproved_revocation_latched)
                self.assertFalse((store.state_dir / ".coord_degraded").exists())
                self.assertTrue(port.shutdown_cleanly())
                _ = plan
            finally:
                store.close()


class TestWave2BSupervisionControllerIntegration(unittest.TestCase):
    """End-to-end Wave 2B production ControllerWorkflowLeasePort + oc_controller.Controller supervision tests."""

    @staticmethod
    def _metered_supervision_plan():
        from oc_workflow.supervision_schema import (
            InMemorySupervisionModelCatalog,
            ModelCatalogEntry,
            compile_supervision_plan,
            parse_and_validate_supervision_toml,
        )

        cat = InMemorySupervisionModelCatalog(
            (
                ModelCatalogEntry(
                    route_id="decisions:haiku",
                    capability="decisions",
                    egress_kind="live_upstream",
                    provider_egress_tier="external_api",
                    supported_reasoning_efforts=frozenset({"none", "low"}),
                    input_token_microusd_per_1k=250,
                    output_token_microusd_per_1k=1_250,
                    estimated_unit_cost_microusd=1_000,
                ),
                ModelCatalogEntry(
                    route_id="verifier:sonnet",
                    capability="tool_calling",
                    egress_kind="live_upstream",
                    provider_egress_tier="external_api",
                    supported_reasoning_efforts=frozenset({"low", "medium"}),
                    input_token_microusd_per_1k=3_000,
                    output_token_microusd_per_1k=15_000,
                    estimated_unit_cost_microusd=5_000,
                ),
            )
        )
        toml_text = """
schema_version = "workflow@1"
kind = "workflow"
id = "user/ctrl-sup"
mode = "supervision"
description = "Controller-backed supervision test"
autonomy = "observe_only"
orchestrator_skill = "user/ctrl-sup/SKILL.md"

[limits]
max_decisions_calls_per_hour = 60
max_decisions_spend_microusd = 50000
fleet_max_concurrent_checks = 2
fleet_max_checks_per_hour = 20
fleet_audit_checks_per_hour = 6
max_blind_check_spend_microusd = 200000

[restart]
auto_resume_metered_observe_only = false

[supervision.tier0]
hard_stall_s = 1800
ambiguous_stall_s = 600
max_busy_stall_s = 3600
max_stage_wall_s = 7200
consecutive_errors_k = 3
repeated_tool_call_k = 4
ambiguous_ping_pong_k = 4

[supervision.excerpt_disclosure]
mode = "none"
sources = []
allowed_routes = []
permitted_uses = []
max_bytes = 0

[supervision.system1]
decision_type = "choice"
healthy_choice = "healthy"
rubric = "Evaluate lane health."
choices = ["healthy", "suspected_stall"]
framing_template_id = "system1_lane_health_v1"
max_output_tokens = 16

[supervision.system1.choice_class]
healthy = "none"
suspected_stall = "check"

[[supervision.system1.route_pool.entries]]
route_id = "decisions:haiku"
reasoning_effort = "none"
max_reasoning_effort = "none"

[supervision.blind_check]
framing_template_id = "blind_lane_health_v1"
max_output_tokens = 128
allowed_template_ids = ["check_progress"]
allowed_categories = ["lane_stalled"]
allowed_reason_codes = ["lane_stalled"]

[[supervision.blind_check.route_pool.entries]]
route_id = "verifier:sonnet"
reasoning_effort = "medium"
max_reasoning_effort = "medium"
"""
        plan = compile_supervision_plan(
            parse_and_validate_supervision_toml(toml_text, workflow_id="user/ctrl-sup"),
            model_catalog=cat,
            skill_bytes=b"# ctrl sup skill",
        )
        return plan, cat

    def test_flow_a_propose_decide_invoke_and_supervisor_tick_over_controller(self) -> None:
        import json
        from oc_workflow.controller_adapter import make_supervision_admit_fn
        from oc_workflow.metrics import HostMetricsAggregator
        from oc_workflow.supervision_policy import InMemoryQuotaLedger
        from oc_workflow.supervisor import ObserveOnlySupervisor

        plan, cat = self._metered_supervision_plan()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, ctrl, _, _ = _build_env(Path(td))
            try:
                req = plan.build_lease_request(
                    run_id="sup_flowa_1",
                    instance_name="sup-flowa",
                    owner_principal=_OP_ID,
                    owner_role="operator",
                    requested_ttl_us=3_600_000_000,
                )
                admit_fn = make_supervision_admit_fn(
                    store,
                    actor=_OP_DASH,
                    plan=plan,
                    daemon_incarnation=port.daemon_incarnation,
                )
                receipt = port.propose_run_lease(
                    _OP_DASH,
                    req,
                    expected_workflow_plan_digest=plan.workflow_plan_digest,
                    admit_fn=admit_fn,
                )
                view = ctrl.view(_CTRL_OP, receipt.request_id)
                self.assertEqual(view.body["semantics_version"], "wave2-supervision-v1")
                self.assertEqual(view.body["display_summary_sha256"], plan.display_summary_sha256)
                status, grant = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=receipt.request_id,
                    revision=view.payload.revision,
                    digest=view.digest,
                    decision=oc_controller.Decision.APPROVE,
                )
                self.assertEqual(status.state, oc_controller.State.SUCCEEDED)
                self.assertIsNotNone(grant)
                assert grant is not None
                self.assertEqual(grant.run_id, "sup_flowa_1")
                self.assertEqual(
                    json.loads(grant.decisions_caps_json)["max_calls_per_hour"],
                    plan.spec.limits.max_decisions_calls_per_hour,
                )

                metrics = HostMetricsAggregator(store=store, clock=clk, run_id=grant.run_id)
                metrics.register_lane(lane_key="l1", sandbox_addr="sb://1", incarnation_id="i1")
                sup = ObserveOnlySupervisor.for_production(
                    plan=plan,
                    run_id=grant.run_id,
                    store=store,
                    clock=clk,
                    lease_port=port,
                    metrics=metrics,
                    quota_ledger=InMemoryQuotaLedger(total_budget_microusd=500_000),
                    model_catalog=cat,
                    human_input_lease_checker=lambda _lk: False,
                )
                sup.throttler.ensure_lane_audit_schedule(
                    "l1",
                    n_active=1,
                    now_boottime_us=clk.boottime_us(),
                    deterministic_phase_us=900_000_000,
                )
                outcomes = sup.run_tick()
                self.assertEqual(len(outcomes), 1)
                self.assertEqual(outcomes[0].stage, "tier0_healthy")
            finally:
                store.close()

    def test_forged_pool_line_rejected_by_make_supervision_admit_fn(self) -> None:
        from oc_workflow.controller_adapter import make_supervision_admit_fn

        plan, _ = self._metered_supervision_plan()
        with tempfile.TemporaryDirectory() as td:
            store, _, _, port, ctrl, _, _ = _build_env(Path(td))
            try:
                req = plan.build_lease_request(
                    run_id="sup_forge_pool",
                    instance_name="sup-forge",
                    owner_principal=_OP_ID,
                    owner_role="operator",
                    requested_ttl_us=3_600_000_000,
                )
                # Forge system1_pool line while keeping structure & display_summary_sha256 valid for controller.
                forged_summary = req.display_summary.replace(
                    "decisions:haiku", "decisions:fake-free-model"
                )
                forged_req = replace(req, display_summary=forged_summary)
                admit_fn = make_supervision_admit_fn(
                    store,
                    actor=_OP_DASH,
                    plan=plan,
                    daemon_incarnation=port.daemon_incarnation,
                )
                receipt = port.propose_run_lease(
                    _OP_DASH,
                    forged_req,
                    expected_workflow_plan_digest=plan.workflow_plan_digest,
                    admit_fn=admit_fn,
                )
                view = ctrl.view(_CTRL_OP, receipt.request_id)
                st, grant = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=receipt.request_id,
                    revision=view.payload.revision,
                    digest=view.digest,
                    decision=oc_controller.Decision.APPROVE,
                )
                self.assertEqual(st.state, oc_controller.State.FAILED)
                self.assertIsNone(grant)
                rec = port.get_dispatch_receipt(receipt.request_id)
                assert rec is not None
                self.assertEqual(rec.error_code, "APPROVED_BODY_MISMATCH")
            finally:
                store.close()

    def test_ensure_builtin_supervisor_and_batched_tier_a_resume_and_reconcile_mismatch(self) -> None:
        import json
        from oc_workflow.controller_adapter import make_supervision_admit_fn
        from oc_workflow.supervisor import ensure_builtin_supervisor_running

        plan, _ = self._metered_supervision_plan()
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, ctrl, _, _ = _build_env(Path(td))
            try:
                # 1. ensure_builtin_supervisor_running works over production ControllerWorkflowLeasePort.
                host_actor = Principal(Role.OPERATOR, _OP_ID, channel="host_internal")
                builtin_adm = ensure_builtin_supervisor_running(
                    store=store,
                    lease_port=port,
                    clock=clk,
                    actor=host_actor,
                    instance_name="default",
                )
                self.assertIsNotNone(builtin_adm)
                assert builtin_adm is not None
                self.assertIsNotNone(port.get_grant(builtin_adm.run_id))

                # 2. Admit metered supervision run via Flow A, clean shutdown, boot -> paused, then batch resume via Controller!
                req = plan.build_lease_request(
                    run_id="sup_resume_ctrl",
                    instance_name="sup-res",
                    owner_principal=_OP_ID,
                    owner_role="operator",
                    requested_ttl_us=3_600_000_000,
                )
                admit_fn = make_supervision_admit_fn(
                    store, actor=_OP_DASH, plan=plan, daemon_incarnation=port.daemon_incarnation
                )
                rec = port.propose_run_lease(
                    _OP_DASH,
                    req,
                    expected_workflow_plan_digest=plan.workflow_plan_digest,
                    admit_fn=admit_fn,
                )
                view = ctrl.view(_CTRL_OP, rec.request_id)
                st, grant = port.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=rec.request_id,
                    revision=view.payload.revision,
                    digest=view.digest,
                    decision=oc_controller.Decision.APPROVE,
                )
                self.assertEqual(st.state, oc_controller.State.SUCCEEDED)
                self.assertIsNotNone(grant)
                self.assertTrue(port.shutdown_cleanly())

                # New daemon incarnation (same boot) boots -> metered supervision run pauses -> Tier-A batch resume!
                new_inc = "9" * 64
                port2, ctrl2 = ControllerWorkflowLeasePort.create_with_controller(
                    operator_id=_OP_ID,
                    store=store,
                    clock=clk,
                    daemon_incarnation=new_inc,
                    controller_lifetime_ms=10_000_000,
                )
                rc = WorkflowRestartController(
                    store=store,
                    staging=WorkflowStagingManager(store.state_dir),
                    lease_port=port2,
                    clock=clk,
                )
                boot = rc.boot_workflow_engine()
                self.assertIn("sup_resume_ctrl", boot.paused_run_ids)
                op_sess = OperatorSession(principal_id=_OP_ID, session_id="sess_res")
                card = rc.build_resume_batch_card(op_sess)
                sup_entries = [e for e in card.eligible_entries if e.run_id == "sup_resume_ctrl"]
                self.assertEqual(len(sup_entries), 1)
                self.assertEqual(sup_entries[0].semantics_version, "wave2-supervision-v1")

                res_rec = port2.propose_resume_batch(_OP_DASH, card)
                res_view = ctrl2.view(_CTRL_OP, res_rec.request_id)
                res_st, resumed = port2.decide_and_invoke_resume_batch(
                    _OP_DASH,
                    request_id=res_rec.request_id,
                    revision=res_view.payload.revision,
                    digest=res_view.digest,
                    decision=oc_controller.Decision.APPROVE,
                    restart_controller=rc,
                    operator_session=op_sess,
                )
                self.assertEqual(res_st.state, oc_controller.State.SUCCEEDED)
                self.assertTrue(any(r.run_id == "sup_resume_ctrl" for r in resumed))
                resumed_grant = port2.get_grant("sup_resume_ctrl")
                assert resumed_grant is not None
                self.assertEqual(
                    json.loads(resumed_grant.decisions_caps_json)["max_calls_per_hour"],
                    plan.spec.limits.max_decisions_calls_per_hour,
                )

                # 3. Direct & transitive reconcile mismatch triggers post-commit revocation!
                assert rc.daemon_incarnation is not None
                active_inc = rc.daemon_incarnation
                port2.set_daemon_incarnation(active_inc)
                req_rec = plan.build_lease_request(
                    run_id="sup_reconcile_mismatch",
                    instance_name="sup-recmis",
                    owner_principal=_OP_ID,
                    owner_role="operator",
                    requested_ttl_us=3_600_000_000,
                )
                admit_fn2 = make_supervision_admit_fn(
                    store, actor=_OP_DASH, plan=plan, daemon_incarnation=active_inc
                )
                rec2 = port2.propose_run_lease(
                    _OP_DASH,
                    req_rec,
                    expected_workflow_plan_digest=plan.workflow_plan_digest,
                )
                view2 = ctrl2.view(_CTRL_OP, rec2.request_id)

                def _commit_then_crash(**kwargs):
                    admit_fn2(**kwargs)
                    # Tamper workflow_plan_digest in DB before reconcile sees it (simulating transitive plan drift).
                    with store.write_tx() as conn:
                        conn.execute(
                            "UPDATE workflow_runs SET lease_caps_json = ? WHERE run_id = ?",
                            (
                                canonical_json_str(
                                    {
                                        "blind_check_caps": {"max_spend_microusd": 200000},
                                        "decisions_caps": {
                                            "max_calls_per_hour": 999,
                                            "max_spend_microusd": 50000,
                                        },
                                        "lane_caps": {
                                            "max_review_rounds": 0,
                                            "max_spawns": 0,
                                            "max_turns": 0,
                                        },
                                        "nudge_caps": {"max_total": 0},
                                    }
                                ),
                                req_rec.run_id,
                            ),
                        )
                    raise RuntimeError("simulated lost reply after commit")

                st_unc, _ = port2.decide_and_invoke_run_lease(
                    _OP_DASH,
                    request_id=rec2.request_id,
                    revision=view2.payload.revision,
                    digest=view2.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=_commit_then_crash,
                )
                self.assertEqual(st_unc.state, oc_controller.State.UNCERTAIN)
                port2.reconcile_proposal(_OP_DASH, rec2.request_id)
                self.assertTrue(port2.is_run_revoked(req_rec.run_id))
            finally:
                store.close()

    def test_wave2b_supervision_validation_resume_and_admit_fn_refusal_edges(self) -> None:
        from oc_workflow.builtin_supervisor import compile_builtin_firstmate_supervisor
        from oc_workflow.controller_adapter import (
            _resume_entry_to_body_dict,
            make_supervision_admit_fn,
        )
        from oc_workflow.errors import LeaseCheckUnavailableError
        from oc_workflow.ports import (
            MAX_ACTIVE_WORKFLOW_RUNS,
            WorkflowResumeBatchEntry,
        )

        metered_plan, _ = self._metered_supervision_plan()
        offline_plan = compile_builtin_firstmate_supervisor()
        req_m = metered_plan.build_lease_request(
            run_id="sup_edge_m",
            instance_name="sup-edgem",
            owner_principal=_OP_ID,
            owner_role="operator",
            requested_ttl_us=3_600_000_000,
        )
        req_o = offline_plan.build_lease_request(
            run_id="sup_edge_o",
            instance_name="sup-edgeo",
            owner_principal=_OP_ID,
            owner_role="operator",
            requested_ttl_us=3_600_000_000,
        )

        # Every _validate_supervision_request_fields / _validate_supervision_metered_caps / summary refusal branch.
        bad_reqs = [
            replace(req_m, autonomy="nudge_bounded"),
            replace(req_m, allowed_orchestrator_signals=frozenset({"wake"})),
            replace(req_m, lane_caps=LaneCaps(max_turns=1, max_review_rounds=0, max_spawns=0)),
            replace(req_m, nudge_caps_json='{"max_total":1}'),
            replace(req_m, excerpt_disclosure_mode="raw"),
            replace(req_m, is_metered="yes"),  # type: ignore[arg-type]
            replace(req_m, supervision_params=None),
            replace(req_m, run_parameters_digest="0" * 64),
            replace(
                req_m,
                requested_target_scope=EffectiveTargetScope(
                    target_selector="bound_targets", bound_targets=("lane_x",), allow_remote_workers=False
                ),
            ),
            replace(req_m, reachable_effects=frozenset({"spawn_lane"})),
            replace(req_o, max_decisions_spend_microusd=100),
            replace(req_m, route_kind="synthetic"),
            replace(req_m, max_decisions_spend_microusd=0),
            replace(req_m, display_summary=""),
            replace(req_m, display_summary=req_m.display_summary + "\ud800"),
            replace(req_m, display_summary=req_m.display_summary + ("A" * 9000)),
            replace(req_m, max_decisions_spend_microusd=10**12),
            replace(req_m, max_blind_check_spend_microusd=10**12),
            replace(req_m, max_decisions_calls_per_hour=10**6),
        ]
        for idx, bad in enumerate(bad_reqs):
            with self.subTest(bad_req=idx):
                with self.assertRaises((WorkflowPolicyError, WorkflowSchemaError)):
                    build_workflow_run_lease_body(_OP_DASH, bad, covered_lease_expires_at_ms=1000)

        # Every _validate_supervision_resume_entry / _resume_entry_to_body_dict branch.
        base_entry = WorkflowResumeBatchEntry(
            run_id="sup_res_e",
            workflow_id=metered_plan.workflow_id,
            spec_digest=metered_plan.spec_digest,
            workflow_plan_digest=metered_plan.workflow_plan_digest,
            started_by_role="operator",
            autonomy="observe_only",
            route_kind="live",
            state_version=1,
            last_event_seq=1,
            head_hash="a" * 64,
            remaining_limits_json='{"remaining":{"max_turns":0,"max_review_rounds":0,"max_spawns":0}}',
            reserved_grant_generation=2,
            fresh_lease_expires_at_us=1_000_000,
            instance_name="default",
            reachable_effects=("call_decisions_model", "read_metrics"),
            target_scope=EffectiveTargetScope(target_selector="launched_targets"),
            allowed_orchestrator_signals=(),
            semantics_version="wave2-supervision-v1",
        )
        # Valid synthetic supervision resume entry succeeds.
        syn_ok = replace(
            base_entry,
            route_kind="synthetic",
            reachable_effects=("call_local_decisions_offline", "read_metrics"),
        )
        self.assertEqual(_resume_entry_to_body_dict(syn_ok)["semantics_version"], "wave2-supervision-v1")
        for bad_entry in (
            replace(base_entry, autonomy="nudge_bounded"),
            replace(base_entry, allowed_orchestrator_signals=("wake",)),
            replace(syn_ok, reachable_effects=("call_decisions_model",)),
            replace(base_entry, reachable_effects=("read_metrics",)),
            replace(base_entry, route_kind="invalid"),  # type: ignore[arg-type]
            replace(base_entry, semantics_version="wave9-bad"),
        ):
            with self.assertRaises((WorkflowPolicyError, WorkflowSchemaError)):
                _resume_entry_to_body_dict(bad_entry)

        # make_supervision_admit_fn edges: tampered plan, degraded marker, MAX_ACTIVE_RUNS_EXCEEDED,
        # plus mint_operator_lease / mint_auto_observer_lease unsupported semantics_version.
        with tempfile.TemporaryDirectory() as td:
            store, _, clk, port, _, _, _ = _build_env(Path(td))
            try:
                tampered = replace(metered_plan, workflow_plan_digest="0" * 64)
                with self.assertRaises(WorkflowPolicyError) as err_int:
                    make_supervision_admit_fn(
                        store, actor=_OP_DASH, plan=tampered, daemon_incarnation=port.daemon_incarnation
                    )
                self.assertEqual(err_int.exception.code, "PLAN_INTEGRITY_FAILED")

                # S-P3-2: hand-tampered plan.display_summary rejected via fresh render check.
                tampered_disp = replace(
                    metered_plan,
                    display_summary=metered_plan.display_summary.replace(
                        "decisions:haiku", "decisions:fake-free"
                    ),
                )
                with self.assertRaises(WorkflowPolicyError) as err_disp:
                    make_supervision_admit_fn(
                        store,
                        actor=_OP_DASH,
                        plan=tampered_disp,
                        daemon_incarnation=port.daemon_incarnation,
                    )
                self.assertEqual(err_disp.exception.code, "PLAN_INTEGRITY_FAILED")

                # S-P3-1: attended mint_operator_lease refuses inflated caps against true confirmation.
                true_conf_m = OperatorDisplayConfirmation(
                    workflow_plan_digest=req_m.workflow_plan_digest,
                    spec_digest=req_m.spec_digest,
                    reachable_effects=req_m.reachable_effects,
                    route_kind=req_m.route_kind,
                    run_parameters_digest=req_m.run_parameters_digest,
                    limits_digest=req_m.limits_digest or "",
                    confirmed_by=_OP_ID,
                    confirmed_at_us=clk.wall_us(),
                    candidate_rubric_digest=metered_plan.candidate_rubric_digest,
                    route_pools_digest=metered_plan.route_pools_digest,
                    supervision_policy_digest=metered_plan.supervision_policy_digest,
                    display_summary_sha256=metered_plan.display_summary_sha256,
                )
                for inflated in (
                    replace(req_m, max_decisions_spend_microusd=10**12),
                    replace(req_m, max_blind_check_spend_microusd=10**12),
                    replace(req_m, max_decisions_calls_per_hour=10**6),
                ):
                    with self.assertRaises(WorkflowPolicyError) as err_inf:
                        with store.write_tx() as conn:
                            port.mint_operator_lease(
                                conn,
                                _OP_CLI,
                                inflated,
                                display_confirmation=true_conf_m,
                                now_us=clk.wall_us(),
                                boottime_us=clk.boottime_us(),
                                boot_id=clk.boot_id(),
                            )
                    self.assertEqual(err_inf.exception.code, "DISPLAY_SUMMARY_MISMATCH")

                # S-P2-1 Repro B: arbitrary non-structural display_summary rejected by mint_operator_lease.
                import hashlib

                fake_sum = "TOTALLY FAKE SUMMARY"
                fake_req = replace(req_m, display_summary=fake_sum)
                fake_conf = replace(
                    true_conf_m,
                    display_summary_sha256=hashlib.sha256(fake_sum.encode("utf-8")).hexdigest(),
                )
                with self.assertRaises(WorkflowPolicyError) as err_fake:
                    with store.write_tx() as conn:
                        port.mint_operator_lease(
                            conn,
                            _OP_CLI,
                            fake_req,
                            display_confirmation=fake_conf,
                            now_us=clk.wall_us(),
                            boottime_us=clk.boottime_us(),
                            boot_id=clk.boot_id(),
                        )
                self.assertEqual(err_fake.exception.code, "DISPLAY_SUMMARY_MISMATCH")

                # S-P2-1 Part 1: make_supervision_admit_fn refuses inflated caps, lane_caps, nudge_caps, or signals.
                admit_fn = make_supervision_admit_fn(
                    store, actor=_OP_DASH, plan=metered_plan, daemon_incarnation=port.daemon_incarnation
                )
                for escalated_req in (
                    replace(req_m, max_decisions_spend_microusd=999_999_999),
                    replace(req_m, max_decisions_calls_per_hour=999_999),
                    replace(req_m, max_blind_check_spend_microusd=999_999_999),
                    replace(req_m, lane_caps=LaneCaps(99, 99, 99)),
                    replace(req_m, nudge_caps_json='{"max_total":99}'),
                    replace(req_m, allowed_orchestrator_signals=frozenset({"wake"})),
                    replace(req_m, auto_resume_metered_observe_only=True),
                ):
                    with self.assertRaises(WorkflowPolicyError) as err_esc:
                        admit_fn(
                            request_id="req_esc",
                            req=escalated_req,
                            issued_at_us=clk.wall_us(),
                            grant_expires_at_us=clk.wall_us() + 1_000_000,
                            grant_boottime_expires_at_us=clk.boottime_us() + 1_000_000,
                            boot_id=clk.boot_id(),
                        )
                    self.assertEqual(err_esc.exception.code, "APPROVED_BODY_MISMATCH")

                # S-P2-2: mint_auto_observer_lease and mint_operator_lease bind req.owner_principal and req.owner_role to actor.
                orch_actor = Principal(Role.ORCHESTRATOR, "orch-1", channel="uds_mcp")
                with self.assertRaises(WorkflowAuthError) as err_own1:
                    with store.write_tx() as conn:
                        port.mint_auto_observer_lease(
                            conn,
                            orch_actor,
                            req_o,  # owner_role="operator", owner_principal=_OP_ID
                            clk.wall_us(),
                            boottime_us=clk.boottime_us(),
                            boot_id=clk.boot_id(),
                        )
                self.assertEqual(err_own1.exception.code, "ACTOR_OWNER_MISMATCH")
                with self.assertRaises(WorkflowAuthError) as err_own2:
                    with store.write_tx() as conn:
                        port.mint_auto_observer_lease(
                            conn,
                            orch_actor,
                            replace(req_o, owner_principal="orch-1", owner_role="operator"),
                            clk.wall_us(),
                            boottime_us=clk.boottime_us(),
                            boot_id=clk.boot_id(),
                        )
                self.assertEqual(err_own2.exception.code, "OWNER_ROLE_MISMATCH")
                with self.assertRaises(WorkflowAuthError) as err_own3:
                    with store.write_tx() as conn:
                        port.mint_operator_lease(
                            conn,
                            _OP_CLI,
                            replace(req_m, owner_principal="someone_else"),
                            display_confirmation=true_conf_m,
                            now_us=clk.wall_us(),
                            boottime_us=clk.boottime_us(),
                            boot_id=clk.boot_id(),
                        )
                self.assertEqual(err_own3.exception.code, "ACTOR_OWNER_MISMATCH")
                with self.assertRaises(WorkflowAuthError) as err_own4:
                    with store.write_tx() as conn:
                        port.mint_operator_lease(
                            conn,
                            _OP_CLI,
                            replace(req_m, owner_role="orchestrator"),
                            display_confirmation=true_conf_m,
                            now_us=clk.wall_us(),
                            boottime_us=clk.boottime_us(),
                            boot_id=clk.boot_id(),
                        )
                self.assertEqual(err_own4.exception.code, "OWNER_ROLE_MISMATCH")
                # Unsupported semantics_version on mint_operator_lease and mint_auto_observer_lease.
                bad_sem = replace(req_o, semantics_version="wave9-bad")
                dummy_disp = OperatorDisplayConfirmation(
                    workflow_plan_digest=req_o.workflow_plan_digest,
                    spec_digest=req_o.spec_digest,
                    reachable_effects=req_o.reachable_effects,
                    route_kind=req_o.route_kind,
                    run_parameters_digest=req_o.run_parameters_digest,
                    limits_digest=req_o.limits_digest or "",
                    confirmed_by=_OP_ID,
                    confirmed_at_us=clk.wall_us(),
                )
                with self.assertRaises(WorkflowSchemaError):
                    with store.write_tx() as conn:
                        port.mint_operator_lease(
                            conn,
                            _OP_CLI,
                            bad_sem,
                            display_confirmation=dummy_disp,
                            now_us=clk.wall_us(),
                            boottime_us=clk.boottime_us(),
                            boot_id=clk.boot_id(),
                        )
                with self.assertRaises(WorkflowSchemaError):
                    with store.write_tx() as conn:
                        port.mint_auto_observer_lease(
                            conn,
                            _OP_CLI,
                            bad_sem,
                            clk.wall_us(),
                            boottime_us=clk.boottime_us(),
                            boot_id=clk.boot_id(),
                        )

                # MAX_ACTIVE_RUNS_EXCEEDED inside make_supervision_admit_fn.
                with store.write_tx() as conn:
                    conn.execute(
                        """
                        INSERT INTO workflow_spec_snapshots (
                            workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                            semantics_version, route_kind, source_provenance, plan_json, created_at_us
                        ) VALUES (?, ?, 'user/x', 1, 'wave2-supervision-v1', 'synthetic', 'operator-authored', '{}', 1)
                        """,
                        ("b" * 64, "a" * 64),
                    )
                    for i in range(MAX_ACTIVE_WORKFLOW_RUNS):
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
                            ) VALUES (
                                ?, 'user/x', ?, ?, ?, 'fleet_supervisor', 'synthetic', 'wave2-supervision-v1',
                                'running', '[]', 'observe_only', 0, 1, '{}', '{}', ?, ?, ?, ?, '{}', '{}',
                                '{}', 'op', 'operator', 'op', 'operator', 1, 0, 1, 1
                            )
                            """,
                            (
                                f"fill_run_{i}",
                                "a" * 64,
                                "b" * 64,
                                f"inst-{i}",
                                "c" * 64,
                                f"lr_{i}",
                                i + 10,
                                clk.wall_us() + 1_000_000,
                            ),
                        )
                with self.assertRaises(WorkflowPolicyError) as err_cap:
                    admit_fn(
                        request_id="req_cap",
                        req=req_m,
                        issued_at_us=clk.wall_us(),
                        grant_expires_at_us=clk.wall_us() + 1_000_000,
                        grant_boottime_expires_at_us=clk.boottime_us() + 1_000_000,
                        boot_id=clk.boot_id(),
                    )
                self.assertEqual(err_cap.exception.code, "MAX_ACTIVE_RUNS_EXCEEDED")

                # Degraded marker present inside make_supervision_admit_fn.
                (store.state_dir / ".coord_degraded").write_text("degraded\n", encoding="utf-8")
                with self.assertRaises(WorkflowDegradedError):
                    admit_fn(
                        request_id="req_deg",
                        req=req_m,
                        issued_at_us=clk.wall_us(),
                        grant_expires_at_us=clk.wall_us() + 1_000_000,
                        grant_boottime_expires_at_us=clk.boottime_us() + 1_000_000,
                        boot_id=clk.boot_id(),
                    )
            finally:
                store.close()


class TestLeasePortEdges(unittest.TestCase):
    """Proposal, settlement and reconcile edges that the scenario tests above do not reach."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.plan = _compile_pipeline()
        self.store, self.staging, self.clk, self.port, self.ctrl, self.engine, _ = _build_env(Path(self._tmp.name))

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def code(self, error_type: type, call: object, *args: object, **kwargs: object) -> str:
        with self.assertRaises(error_type) as raised:
            call(*args, **kwargs)  # type: ignore[operator]
        return raised.exception.code

    def propose(self, req: WorkflowRunLeaseRequest, actor: Principal = _OP_DASH, **changes: object) -> object:
        return self.port.propose_run_lease(actor, req, expected_workflow_plan_digest=changes.pop(
            "expected", self.plan.workflow_plan_digest), **changes)

    def test_an_unbound_fixture_adapter_fails_closed(self) -> None:
        fixture = adapter_mod.WorkflowControllerFixtureAdapter()
        self.assertEqual(fixture.dispatch(None, None), oc_controller.Outcome.DEFINITE_FAILURE)
        self.assertEqual(fixture.reconcile(None, None), oc_controller.Outcome.UNKNOWN)
        self.assertEqual(self.port.revocations, ())

    def test_proposals_check_channel_owner_digest_and_semantics(self) -> None:
        req, _ = _make_lease_request(self.plan, run_id="run_edge_1", instance_name="lane-edge")
        orch_channel = Principal(Role.OPERATOR, _OP_ID, channel="orchestrator_mcp")
        self.assertEqual(self.code(WorkflowAuthError, self.propose, req, orch_channel), adapter_mod._ERR_UNSUPPORTED_CHANNEL)
        self.assertEqual(self.code(WorkflowAuthError, self.propose, replace(req, owner_principal="op_other")),
                         "ACTOR_OWNER_MISMATCH")
        self.assertEqual(self.code(WorkflowAuthError, self.propose, replace(req, owner_role="orchestrator")),
                         "OWNER_ROLE_MISMATCH")
        self.assertEqual(self.code(WorkflowPolicyError, self.propose, req, expected="0" * 64), "PLAN_DIGEST_MISMATCH")
        self.assertEqual(self.code(WorkflowSchemaError, self.propose, replace(req, semantics_version="wave9")),
                         "UNSUPPORTED_SEMANTICS_VERSION")

    def test_identical_proposals_replay_and_settlement_is_idempotent(self) -> None:
        req, _ = _make_lease_request(self.plan, run_id="run_edge_2", instance_name="lane-edge")
        first = self.propose(req)
        self.assertEqual(self.propose(req).request_id, first.request_id)
        # A different run for the same instance is refused while the first is pending. The threaded
        # race test reaches this only when the second thread loses after the first registers.
        self.assertEqual(self.code(WorkflowLeaseError, self.propose, replace(req, run_id="run_edge_other")),
                         ERR_START_ALREADY_PENDING)
        self.port.settle_proposal("unknown-request")
        with self.port._lock:
            self.port._pending_start_by_instance["lane-edge"] = "other-request"
            self.port._pending_by_run_id["run_edge_2"] = object()
        self.port.settle_proposal(first.request_id)
        self.assertTrue(self.port.has_pending_proposal_for_instance("lane-edge"))

    def test_in_flight_and_vanished_proposals(self) -> None:
        req, _ = _make_lease_request(self.plan, run_id="run_edge_3", instance_name="lane-edge")
        with self.port._lock:
            self.port._pending_start_by_instance["lane-edge"] = adapter_mod._InFlightProposal("lane-edge")
        self.assertEqual(self.code(WorkflowLeaseError, self.propose, req), ERR_START_ALREADY_PENDING)
        with self.port._lock:
            self.port._pending_start_by_instance["lane-edge"] = "unknown-request"
        # The controller denies the unknown request; with no pending record behind it the instance stays
        # claimed, so the fresh proposal is refused rather than racing the stale entry.
        self.assertEqual(self.code(WorkflowLeaseError, self.propose, req), ERR_START_ALREADY_PENDING)

    def proposed(self, run_id: str = "run_disp", admit_fn: object = None) -> tuple[str, WorkflowRunLeaseRequest]:
        req, _ = _make_lease_request(self.plan, run_id=run_id, instance_name=run_id.replace("_", "-"))
        receipt = self.propose(req, admit_fn=admit_fn)
        return receipt.request_id, req

    def dispatch(self, request_id: str, admit_fn: object = None) -> object:
        with self.port._lock:
            self.port._dispatch_contexts[request_id] = adapter_mod._DispatchContext(
                kind=oc_controller.TYPED_KIND_RUN_LEASE, admit_fn=admit_fn)
        return self.port._dispatch_from_controller(mock.Mock(request_id=request_id))

    def failure_code(self, request_id: str) -> str | None:
        receipt = self.port.get_dispatch_receipt(request_id)
        return None if receipt is None else receipt.error_code

    def test_dispatch_without_context_or_proposal_fails_definitely(self) -> None:
        definite = oc_controller.Outcome.DEFINITE_FAILURE
        self.assertEqual(self.port._dispatch_from_controller(mock.Mock(request_id="req-none")), definite)
        self.assertEqual(self.failure_code("req-none"), "DISPATCH_CONTEXT_MISSING")
        self.assertEqual(self.dispatch("req-unknown"), definite)
        self.assertEqual(self.failure_code("req-unknown"), "PENDING_PROPOSAL_MISSING")

    def test_dispatch_refuses_tombstoned_runs_and_expired_deadlines(self) -> None:
        request_id, req = self.proposed("run_tomb")
        write_revocation_tombstone(self.store.state_dir, run_id=req.run_id, revoked_by="op", reason="stop",
                                   revoked_at_us=self.clk.wall_us())
        self.dispatch(request_id)
        self.assertEqual(self.failure_code(request_id), ERR_LEASE_REVOKED_OR_MISSING)
        request_id, _ = self.proposed("run_reboot")
        self.clk.simulate_reboot(new_boot_id="22222222-3333-4444-5555-666666666666", reset_boottime_us=1)
        self.dispatch(request_id)
        self.assertEqual(self.failure_code(request_id), ERR_LEASE_EXPIRED)

    def test_clamped_deadlines_refuse_every_expired_clock(self) -> None:
        clamp = self.port._compute_clamped_run_lease_deadlines
        boot_id = self.clk.boot_id()
        wall, boot = self.clk.wall_us(), self.clk.boottime_us()
        req = mock.Mock(requested_ttl_us=1_000_000)
        for covered_ms, covered_boot in ((wall // 1000 + 10_000, boot),
                                         (wall // 1000 - 1, boot + 10_000_000)):
            pending = mock.Mock(propose_boot_id=boot_id, covered_lease_expires_at_ms=covered_ms,
                                covered_lease_boottime_expires_at_us=covered_boot, req=req)
            with self.subTest(covered_ms=covered_ms):
                self.assertIsNone(clamp(pending))
        self.clk.set_inter_read_pause_us(2_000_000)
        pending = mock.Mock(propose_boot_id=boot_id, covered_lease_expires_at_ms=wall // 1000 + 10_000,
                            covered_lease_boottime_expires_at_us=boot + 10_000_000, req=req)
        self.assertIsNone(clamp(pending))

    def test_admission_outcomes_cover_missing_failing_and_mismatched_grants(self) -> None:
        request_id, _ = self.proposed("run_nofn")
        self.dispatch(request_id)
        self.assertEqual(self.failure_code(request_id), "ADMIT_FN_MISSING")
        request_id, _ = self.proposed("run_crash")
        crash = mock.Mock(side_effect=RuntimeError("crashed mid-commit"))
        self.assertEqual(self.dispatch(request_id, crash), oc_controller.Outcome.UNKNOWN)
        request_id, req = self.proposed("run_mismatch")
        stray = mock.Mock(run_id=req.run_id)
        with mock.patch.object(adapter_mod, "_grant_matches_pending_request", return_value=False):
            self.dispatch(request_id, mock.Mock(return_value=stray))
        self.assertEqual(self.failure_code(request_id), "APPROVED_BODY_MISMATCH")
        self.assertTrue(self.port.is_run_revoked(req.run_id))

    def test_a_post_commit_revocation_that_cannot_write_its_tombstone_latches(self) -> None:
        with mock.patch.object(adapter_mod, "_run_bounded_io", return_value=(False, None)):
            self.port._enforce_post_commit_revocation("run_latch", "req-latch")
        self.assertTrue(self.port.unproved_revocation_latched)

    def resume_env(self) -> tuple[object, object, object, OperatorSession, object, str]:
        _, grant = _approve_flow_a_run(port=self.port, ctrl=self.ctrl, engine=self.engine, plan=self.plan,
                                       run_id="run_res", instance_name="lane-res")
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_runs SET status = 'running' WHERE run_id = ?", (grant.run_id,))
        self.assertTrue(self.port.shutdown_cleanly())
        port2, ctrl2, _, restart2, _ = _start_restarted_daemon(self.store, self.staging, self.clk)
        session = OperatorSession(session_id="sess_res", principal_id=_OP_ID)
        card = restart2.build_resume_batch_card(session)
        receipt = port2.propose_resume_batch(_OP_DASH, card)
        return port2, ctrl2, restart2, session, card, receipt.request_id

    def resume_dispatch(self, port: object, request_id: str, **ctx: object) -> object:
        with port._lock:
            port._dispatch_contexts[request_id] = adapter_mod._DispatchContext(
                kind=oc_controller.TYPED_KIND_RESUME_BATCH, **ctx)
        return port._dispatch_from_controller(mock.Mock(request_id=request_id))

    def test_resume_dispatch_refuses_missing_context_revoked_runs_and_crashes(self) -> None:
        port, _, restart, session, card, request_id = self.resume_env()
        receipt_code = lambda: port.get_dispatch_receipt(request_id).error_code  # noqa: E731
        self.resume_dispatch(port, request_id)
        self.assertEqual(receipt_code(), "DISPATCH_CONTEXT_MISSING")
        request_id = port.propose_resume_batch(_OP_DASH, card).request_id
        crash = mock.Mock(approve_resume_batch=mock.Mock(side_effect=RuntimeError("crash")))
        self.assertEqual(self.resume_dispatch(port, request_id, restart_controller=crash, operator_session=session),
                         oc_controller.Outcome.UNKNOWN)
        write_revocation_tombstone(self.store.state_dir, run_id="run_res", revoked_by="op", reason="stop",
                                   revoked_at_us=self.clk.wall_us())
        self.resume_dispatch(port, request_id, restart_controller=restart, operator_session=session)
        self.assertEqual(receipt_code(), ERR_LEASE_REVOKED_OR_MISSING)

    def test_resume_dispatch_revokes_runs_revoked_while_it_committed(self) -> None:
        port, _, restart, session, card, request_id = self.resume_env()
        real_approve = restart.approve_resume_batch

        def approve_then_revoke(*args: object, **kwargs: object) -> object:
            resumed = real_approve(*args, **kwargs)
            with port._lock:
                port._revoked_run_ids.add("run_res")
            return resumed

        restart.approve_resume_batch = approve_then_revoke
        self.assertEqual(self.resume_dispatch(port, request_id, restart_controller=restart, operator_session=session),
                         oc_controller.Outcome.SUCCEEDED)
        self.assertTrue(port.is_run_revoked("run_res"))

    def test_reconcile_paths_fail_closed_on_store_errors_and_markers(self) -> None:
        port, _, _, _, card, request_id = self.resume_env()
        attempt = mock.Mock(request_id=request_id)
        with mock.patch.object(adapter_mod, "degraded_marker_present_or_unsafe", return_value=True):
            self.assertEqual(port._reconcile_from_controller(attempt), oc_controller.Outcome.UNKNOWN)
        broken = mock.Mock(side_effect=sqlite3.OperationalError("locked"))
        with mock.patch.object(self.store, "read_conn", broken):
            self.assertEqual(port._reconcile_resume_batch(request_id, port._pending_resume_by_req_id[request_id]),
                             oc_controller.Outcome.UNKNOWN)
            self.assertEqual(port._reconcile_run_lease("req-any"), oc_controller.Outcome.UNKNOWN)
            self.assertEqual(port._reconcile_unknown_kind("req-any"), oc_controller.Outcome.UNKNOWN)
        with self.store.read_conn() as conn:
            vanished = replace(card, eligible_entries=(replace(card.eligible_entries[0], run_id="run_gone"),))
            self.assertEqual(port._load_reconciled_batch_grants(conn, vanished), ([], []))
            with port._lock:
                port._revoked_run_ids.add("run_mem")
            self.assertTrue(port._is_run_revoked_in_store_or_fs(conn, "run_mem", "running"))
        self.assertEqual(port._reconcile_unknown_kind("req-absent"), oc_controller.Outcome.DEFINITE_FAILURE)

    def test_unknown_kind_reconcile_finds_committed_runs_and_consumed_cards(self) -> None:
        _, grant = _approve_flow_a_run(port=self.port, ctrl=self.ctrl, engine=self.engine, plan=self.plan,
                                       run_id="run_uk", instance_name="lane-uk")
        self.assertEqual(self.port._reconcile_unknown_kind(grant.lease_request_id), oc_controller.Outcome.SUCCEEDED)
        with self.store.write_tx() as conn:
            conn.execute("INSERT INTO workflow_lease_revocations (run_id, revoked_by, reason, revoked_at_us) "
                         "VALUES ('run_uk', 'op', 'stop', 1)")
        with self.store.read_conn() as conn:
            self.assertTrue(self.port._is_run_revoked_in_store_or_fs(conn, "run_uk", "running"))

    def observer_request(self, run_id: str = "run_obs") -> WorkflowRunLeaseRequest:
        req, _ = _make_lease_request(self.plan, run_id=run_id, instance_name=run_id.replace("_", "-"))
        return replace(req, autonomy="observe_only", reachable_effects=OBSERVE_ONLY_ALLOWED_EFFECTS)

    def test_minting_checks_role_channel_confirmation_and_clocks(self) -> None:
        req = self.observer_request()
        mint = self.port.mint_auto_observer_lease
        clocks = {"boottime_us": self.clk.boottime_us(), "boot_id": self.clk.boot_id()}
        self.assertEqual(self.code(WorkflowStoreError, mint, self.store.conn, _OP_CLI, req, 1, **clocks),
                         "TRANSACTION_REQUIRED")
        with self.store.write_tx() as conn:
            self.assertEqual(self.code(LeaseCheckUnavailableError, mint, conn, _OP_CLI, req, 1),
                             ERR_BOOTTIME_SAMPLE_REQUIRED)
            self.assertEqual(self.code(WorkflowAuthError, mint, conn, Principal(Role.JOB, "job_1"), req, 1, **clocks),
                             adapter_mod._ERR_UNSUPPORTED_ROLE)
            self.assertEqual(self.code(WorkflowPolicyError, mint, conn, _OP_CLI, replace(req, autonomy="nudge_bounded"),
                                       1, **clocks), "OBSERVE_ONLY_REQUIRED")
            self.assertEqual(self.code(WorkflowPolicyError, mint, conn, _OP_CLI,
                                       replace(req, reachable_effects=frozenset({"spawn_lane"})), 1, **clocks),
                             "OBSERVE_ONLY_MUTATING_EFFECT")
            with self.port._lock:
                self.port._shutdown_state = "draining"
            try:
                self.assertEqual(self.code(WorkflowLeaseError, mint, conn, _OP_CLI, req, 1, **clocks),
                                 ERR_DAEMON_SHUTTING_DOWN)
            finally:
                with self.port._lock:
                    self.port._shutdown_state = "running"
        operator = self.port.mint_operator_lease
        confirmation = mock.Mock(workflow_plan_digest="0" * 64)
        with self.store.write_tx() as conn:
            self.assertEqual(self.code(WorkflowAuthError, operator, conn, _ORCH, req, display_confirmation=confirmation,
                                       now_us=1), adapter_mod._ERR_UNSUPPORTED_ROLE)
            self.assertEqual(self.code(WorkflowAuthError, operator, conn, _OP_DASH, req,
                                       display_confirmation=confirmation, now_us=1), adapter_mod._ERR_UNSUPPORTED_CHANNEL)
            self.assertEqual(self.code(WorkflowAuthError, operator, conn, _OP_CLI, req,
                                       display_confirmation=confirmation, now_us=1), "OPERATOR_RECONFIRM_REQUIRED")

    def test_a_run_revoked_during_minting_gets_a_revoked_grant(self) -> None:
        req = self.observer_request("run_obs_rev")
        with self.store.write_tx() as conn, \
                mock.patch.object(adapter_mod, "has_revocation_tombstone",
                                  side_effect=lambda *_: self.port._revoked_run_ids.add(req.run_id) or False):
            grant = self.port.mint_auto_observer_lease(conn, _OP_CLI, req, self.clk.wall_us(),
                                                       boottime_us=self.clk.boottime_us(), boot_id=self.clk.boot_id())
        self.assertTrue(grant.revoked)

    def test_verification_needs_clocks_and_the_live_incarnation(self) -> None:
        _, grant = _approve_flow_a_run(port=self.port, ctrl=self.ctrl, engine=self.engine, plan=self.plan,
                                       run_id="run_ver", instance_name="lane-ver")
        verify = self.port.verify_active_lease
        args = {"run_id": grant.run_id, "grant_generation": grant.grant_generation,
                "expected_plan_digest": grant.workflow_plan_digest, "expected_spec_digest": grant.spec_digest,
                "expected_route_kind": grant.route_kind, "expected_semantics_version": grant.semantics_version,
                "expected_instance_name": grant.instance_name,
                "expected_run_parameters_digest": grant.run_parameters_digest, "now_us": self.clk.wall_us()}
        self.assertEqual(self.code(LeaseCheckUnavailableError, verify, None, **args), ERR_BOOTTIME_SAMPLE_REQUIRED)
        self.port.set_daemon_incarnation("e" * 64)
        self.assertEqual(self.code(WorkflowLeaseError, verify, None, boottime_us=self.clk.boottime_us(),
                                   boot_id=self.clk.boot_id(), **args), adapter_mod.ERR_LEASE_DAEMON_INCARNATION_MISMATCH)

    def test_revocation_is_authorised_by_role_and_ownership(self) -> None:
        authorize = self.port._authorize_revocation_locked
        self.assertEqual(self.code(WorkflowLeaseError, authorize, _OP_DASH, "run_none"), adapter_mod.ERR_LEASE_NOT_FOUND)
        req, _ = _make_lease_request(self.plan, run_id="run_auth", instance_name="lane-auth")
        self.propose(req)
        self.assertEqual(self.code(WorkflowAuthError, authorize, Principal(Role.JOB, "job_1"), "run_auth"),
                         adapter_mod._ERR_UNSUPPORTED_ROLE)
        self.assertEqual(self.code(WorkflowAuthError, authorize, _ORCH, "run_auth"), "FORBIDDEN_NOT_OWNER")

    def test_revocation_bookkeeping_and_wall_clock_failures(self) -> None:
        req, _ = _make_lease_request(self.plan, run_id="run_pend", instance_name="lane-pend")
        receipt = self.propose(req)
        with mock.patch.object(self.port, "_persist_tombstone_bounded", return_value=(False, OSError("disk"))):
            self.assertEqual(self.code(WorkflowDegradedError, self.port.revoke_pending_proposal, _OP_DASH,
                                       receipt.request_id, reason="stop"), ERR_REVOCATION_DURABILITY_UNPROVED)
        with mock.patch.object(self.clk, "wall_us", side_effect=RuntimeError("clock")):
            with self.assertRaises(RuntimeError):
                self.port._read_revocation_wall_us(run_id=None, reason="stop")
        with self.port._lock:
            self.port._shutdown_state = "draining"
        self.assertEqual(self.code(WorkflowLeaseError, self.port.revoke_pending_proposal, _OP_DASH,
                                   receipt.request_id, reason="stop"), ERR_DAEMON_SHUTTING_DOWN)
        self.port.release_run_lease_in_tx(None, run_id="run_none", grant_generation=1, reason="done", now_us=1)

    def status(self, state: object, request_id: str = "req") -> object:
        return mock.Mock(state=state, revoked=False, reason=None, request_id=request_id)

    def test_resume_proposals_mirror_the_start_proposal_guards(self) -> None:
        port, ctrl, _, _, card, request_id = self.resume_env()
        propose = port.propose_resume_batch
        self.assertEqual(self.code(WorkflowAuthError, propose, _ORCH, card), adapter_mod._ERR_UNSUPPORTED_ROLE)
        self.assertEqual(self.code(WorkflowAuthError, propose, Principal(Role.OPERATOR, _OP_ID, channel="orchestrator_mcp"),
                                   card), adapter_mod._ERR_UNSUPPORTED_CHANNEL)
        self.assertEqual(propose(_OP_DASH, card).request_id, request_id)
        uncertain = self.status(oc_controller.State.UNCERTAIN)
        with mock.patch.object(port._controller, "status", return_value=uncertain), \
                mock.patch.object(port, "_try_reconcile_uncertain", return_value=None):
            self.assertEqual(self.code(WorkflowLeaseError, propose, _OP_DASH, card), ERR_RESUME_ALREADY_PENDING)
        settled = mock.Mock(state=oc_controller.State.REJECTED, revoked=False, reason=None)
        # A settled reconcile clears the replay check, but the unsettled record still claims the card.
        with mock.patch.object(port._controller, "status", return_value=uncertain), \
                mock.patch.object(port, "_try_reconcile_uncertain", return_value=settled):
            self.assertEqual(self.code(WorkflowLeaseError, propose, _OP_DASH, card), ERR_RESUME_ALREADY_PENDING)
        port.settle_proposal(request_id)
        with mock.patch.object(port._controller, "propose_typed", side_effect=oc_controller.Conflict()):
            self.assertEqual(self.code(WorkflowLeaseError, propose, _OP_DASH, card), "CONTROLLER_CONFLICT")
        self.assertNotIn(card.card_id, port._pending_resume_by_card_id)
        with port._lock:
            port._pending_resume_by_card_id[card.card_id] = adapter_mod._InFlightProposal(card.card_id)
        self.assertEqual(self.code(WorkflowLeaseError, propose, _OP_DASH, card), ERR_RESUME_ALREADY_PENDING)
        with port._lock:
            port._pending_resume_by_card_id[card.card_id] = "unknown-request"
        self.assertEqual(self.code(WorkflowLeaseError, propose, _OP_DASH, card), ERR_RESUME_ALREADY_PENDING)
        with port._lock:
            del port._pending_resume_by_card_id[card.card_id]
            port._shutdown_state = "draining"
        self.assertEqual(self.code(WorkflowLeaseError, propose, _OP_DASH, card), ERR_DAEMON_SHUTTING_DOWN)

    def test_resume_proposal_races_after_the_replay_check(self) -> None:
        port, _, _, _, card, _ = self.resume_env()
        port.settle_proposal("unknown")
        with port._lock:
            port._pending_resume_by_card_id.clear()
            port._pending_resume_by_req_id.clear()

        def claim_then_none(*_: object) -> None:
            with port._lock:
                port._pending_resume_by_card_id[card.card_id] = "racer"

        with mock.patch.object(port, "_check_existing_resume_proposal", side_effect=claim_then_none):
            self.assertEqual(self.code(WorkflowLeaseError, port.propose_resume_batch, _OP_DASH, card),
                             ERR_RESUME_ALREADY_PENDING)

        def shut_then_none(*_: object) -> None:
            with port._lock:
                port._pending_resume_by_card_id.clear()
                port._shutdown_state = "draining"

        with mock.patch.object(port, "_check_existing_resume_proposal", side_effect=shut_then_none):
            self.assertEqual(self.code(WorkflowLeaseError, port.propose_resume_batch, _OP_DASH, card),
                             ERR_DAEMON_SHUTTING_DOWN)

    def test_decisions_that_do_not_approve_return_without_invoking(self) -> None:
        port, _, restart, session, _, request_id = self.resume_env()
        for state in (oc_controller.State.REJECTED, oc_controller.State.PENDING):
            with self.subTest(state=state), mock.patch.object(port._controller, "decide", return_value=self.status(state)):
                status, resumed = port.decide_and_invoke_resume_batch(
                    _OP_DASH, request_id=request_id, revision=1, digest="d", decision=oc_controller.Decision.APPROVE,
                    restart_controller=restart, operator_session=session)
                self.assertEqual((status.state, resumed), (state, ()))

    def test_run_lease_decisions_keep_the_proposal_admit_fn(self) -> None:
        req, _ = _make_lease_request(self.plan, run_id="run_pend2", instance_name="lane-pend2")
        receipt = self.propose(req, admit_fn=mock.Mock())
        self.assertEqual(self.code(WorkflowPolicyError, self.port.decide_and_invoke_run_lease, _OP_DASH,
                                   request_id=receipt.request_id, revision=1, digest="d",
                                   decision=oc_controller.Decision.APPROVE, admit_fn=mock.Mock()), "ADMIT_FN_MISMATCH")
        with mock.patch.object(self.port._controller, "decide", return_value=self.status(oc_controller.State.PENDING)):
            self.assertIsNone(self.port.decide_and_invoke_run_lease(
                _OP_DASH, request_id=receipt.request_id, revision=1, digest="d",
                decision=oc_controller.Decision.APPROVE)[1])

    def test_dispatch_contexts_replaced_mid_invoke_are_left_alone(self) -> None:
        req, _ = _make_lease_request(self.plan, run_id="run_ctx", instance_name="lane-ctx")
        receipt = self.propose(req)
        approved = self.status(oc_controller.State.APPROVED)
        other = adapter_mod._DispatchContext(kind="other")

        def swap_context(*_: object) -> object:
            with self.port._lock:
                self.port._dispatch_contexts[receipt.request_id] = other
            return self.status(oc_controller.State.PENDING)

        with mock.patch.object(self.port._controller, "decide", return_value=approved), \
                mock.patch.object(self.port._controller, "invoke", side_effect=swap_context):
            self.port.decide_and_invoke_run_lease(_OP_DASH, request_id=receipt.request_id, revision=1, digest="d",
                                                  decision=oc_controller.Decision.APPROVE)
        self.assertIs(self.port._dispatch_contexts[receipt.request_id], other)
        port, _, restart, session, _, request_id = self.resume_env()
        with mock.patch.object(port._controller, "decide", return_value=approved), \
                mock.patch.object(port._controller, "invoke", side_effect=lambda *_: (
                    port._dispatch_contexts.__setitem__(request_id, other), self.status(oc_controller.State.PENDING))[1]):
            port.decide_and_invoke_resume_batch(_OP_DASH, request_id=request_id, revision=1, digest="d",
                                                decision=oc_controller.Decision.APPROVE, restart_controller=restart,
                                                operator_session=session)
        self.assertIs(port._dispatch_contexts[request_id], other)

    def test_resume_dispatch_runs_its_hooks(self) -> None:
        port, _, restart, session, _, request_id = self.resume_env()
        before, after = mock.Mock(), mock.Mock()
        port._on_dispatch_before_commit, port._on_dispatch_after_commit = before, after
        self.resume_dispatch(port, request_id, restart_controller=restart, operator_session=session)
        before.assert_called_once_with(request_id)
        after.assert_called_once_with(request_id)

    def test_run_lease_hooks_and_post_commit_bookkeeping(self) -> None:
        request_id, req = self.proposed("run_hook")
        self.port._on_dispatch_before_commit = mock.Mock()
        self.dispatch(request_id)
        self.port._on_dispatch_before_commit.assert_called_once_with(request_id)
        request_id, _ = self.proposed("run_badid")
        with mock.patch.object(adapter_mod, "_grant_matches_pending_request", return_value=False):
            self.dispatch(request_id, mock.Mock(return_value=mock.Mock(run_id="Bad Run Id!")))
        self.assertEqual(self.failure_code(request_id), "APPROVED_BODY_MISMATCH")
        grant = replace(self.observer_grant(), run_id="run_norec")
        with self.port._lock:
            self.port._grants["run_norec"] = grant
        self.port._enforce_post_commit_revocation("run_norec", "req-without-receipt")
        self.assertTrue(self.port.get_grant("run_norec").revoked)

    def observer_grant(self) -> object:
        req = self.observer_request("run_mint")
        with self.store.write_tx() as conn:
            return self.port.mint_auto_observer_lease(conn, _OP_CLI, req, self.clk.wall_us(),
                                                      boottime_us=self.clk.boottime_us(), boot_id=self.clk.boot_id())

    def test_bodies_sync_and_admission_caps(self) -> None:
        port, _, _, _, card, request_id = self.resume_env()
        bad_entry = replace(card.eligible_entries[0], reachable_effects=("launch_rockets",))
        bad_card = replace(card, eligible_entries=(bad_entry,))
        bad_card = replace(bad_card, card_digest=adapter_mod.compute_resume_batch_card_digest(
            card_id=bad_card.card_id, daemon_incarnation=bad_card.daemon_incarnation,
            operator_session_id=bad_card.operator_session_id, card_expires_at_us=bad_card.card_expires_at_us,
            eligible_entries=bad_card.eligible_entries, excluded_runs_with_reasons=bad_card.excluded_runs_with_reasons))
        self.assertEqual(self.code(WorkflowPolicyError, build_workflow_resume_batch_body, bad_card),
                         "DISALLOWED_REACHABLE_EFFECT")
        with mock.patch.object(adapter_mod.sqlite3, "connect", side_effect=sqlite3.OperationalError("no file")):
            self.assertFalse(adapter_mod._best_effort_sqlite_revocation_sync(
                Path("/absent"), run_id="r", revoked_by="op", reason="x", revoked_at_us=1))
        with port._lock:
            port._pending_resume_by_card_id[card.card_id] = "someone-else"
        port.settle_proposal(request_id)
        self.assertEqual(port._pending_resume_by_card_id[card.card_id], "someone-else")
        self.assertIsNone(port._pending_resume_by_req_id.get(request_id))

    def test_admission_refuses_runs_past_the_active_cap(self) -> None:
        with mock.patch.object(adapter_mod, "MAX_ACTIVE_WORKFLOW_RUNS", 0):
            status, grant = _approve_flow_a_run(port=self.port, ctrl=self.ctrl, engine=self.engine, plan=self.plan,
                                                run_id="run_cap", instance_name="lane-cap")
        self.assertIsNone(grant)
        self.assertNotEqual(status.state, oc_controller.State.SUCCEEDED)

    def test_start_proposals_handle_uncertain_and_racing_entries(self) -> None:
        req, _ = _make_lease_request(self.plan, run_id="run_unc", instance_name="lane-unc")
        self.propose(req)
        uncertain = self.status(oc_controller.State.UNCERTAIN)
        other = replace(req, run_id="run_unc_2")
        with mock.patch.object(self.port._controller, "status", return_value=uncertain), \
                mock.patch.object(self.port, "_try_reconcile_uncertain", return_value=None):
            self.assertEqual(self.code(WorkflowLeaseError, self.propose, other), ERR_START_ALREADY_PENDING)

        def shut_then_none(*_: object) -> None:
            with self.port._lock:
                self.port._pending_start_by_instance.clear()
                self.port._shutdown_state = "draining"

        with mock.patch.object(self.port, "_check_existing_start_proposal", side_effect=shut_then_none):
            self.assertEqual(self.code(WorkflowLeaseError, self.propose, other), ERR_DAEMON_SHUTTING_DOWN)
        with self.port._lock:
            self.port._shutdown_state = "running"
        fresh, _ = _make_lease_request(self.plan, run_id="run_swap", instance_name="lane-swap")

        def replace_claim_then_fail(*_: object, **__: object) -> None:
            with self.port._lock:
                self.port._pending_start_by_instance["lane-swap"] = "racer"
            raise oc_controller.Conflict()

        with mock.patch.object(self.port._controller, "propose_typed", side_effect=replace_claim_then_fail):
            self.assertEqual(self.code(WorkflowLeaseError, self.propose, fresh), "CONTROLLER_CONFLICT")
        self.assertEqual(self.port._pending_start_by_instance["lane-swap"], "racer")

    def test_a_failed_resume_proposal_leaves_a_replaced_claim(self) -> None:
        port, _, _, _, card, request_id = self.resume_env()
        port.settle_proposal(request_id)

        def replace_claim_then_fail(*_: object, **__: object) -> None:
            with port._lock:
                port._pending_resume_by_card_id[card.card_id] = "racer"
            raise oc_controller.Conflict()

        with mock.patch.object(port._controller, "propose_typed", side_effect=replace_claim_then_fail):
            self.assertEqual(self.code(WorkflowLeaseError, port.propose_resume_batch, _OP_DASH, card),
                             "CONTROLLER_CONFLICT")
        self.assertEqual(port._pending_resume_by_card_id[card.card_id], "racer")

    def test_reconcile_revokes_mismatched_bodies_and_reports_consumed_cards(self) -> None:
        self.assertEqual(self.port._reconcile_from_controller(mock.Mock(request_id="req-orphan")),
                         oc_controller.Outcome.DEFINITE_FAILURE)
        status, grant = _approve_flow_a_run(port=self.port, ctrl=self.ctrl, engine=self.engine, plan=self.plan,
                                            run_id="run_rec", instance_name="lane-rec")
        with self.port._lock:
            self.port._pending_by_req_id[grant.lease_request_id] = mock.Mock(req=mock.Mock())
        with mock.patch.object(adapter_mod, "_reconciled_grant_matches_pending_request", return_value=False):
            self.assertEqual(self.port._reconcile_run_lease(grant.lease_request_id), oc_controller.Outcome.SUCCEEDED)
        self.assertTrue(self.port.is_run_revoked("run_rec"))
        port, _, _, _, card, request_id = self.resume_env()
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_resume_batch_cards SET consumed_at_us = 1, consuming_request_id = ? "
                         "WHERE card_id = ?", (request_id, card.card_id))
            conn.execute("UPDATE workflow_runs SET status = 'cancelled', pause_reasons_json = '[]' "
                         "WHERE run_id = 'run_res'")
        self.assertEqual(port._reconcile_resume_batch(request_id, port._pending_resume_by_req_id[request_id]),
                         oc_controller.Outcome.SUCCEEDED)
        self.assertTrue(port.is_run_revoked("run_res"))
        self.assertEqual(port._reconcile_unknown_kind(request_id), oc_controller.Outcome.SUCCEEDED)
        self.assertFalse(adapter_mod._card_row_consumed_by_request(None, card=card, request_id=request_id))

    def test_minting_refuses_tombstoned_runs_and_verification_checks_generation_and_pins(self) -> None:
        req = self.observer_request("run_tomb2")
        write_revocation_tombstone(self.store.state_dir, run_id=req.run_id, revoked_by="op", reason="stop",
                                   revoked_at_us=self.clk.wall_us())
        with self.store.write_tx() as conn:
            self.assertEqual(self.code(WorkflowLeaseError, self.port.mint_auto_observer_lease, conn, _OP_CLI, req,
                                       self.clk.wall_us(), boottime_us=self.clk.boottime_us(),
                                       boot_id=self.clk.boot_id()), ERR_LEASE_REVOKED_OR_MISSING)
        _, grant = _approve_flow_a_run(port=self.port, ctrl=self.ctrl, engine=self.engine, plan=self.plan,
                                       run_id="run_gen", instance_name="lane-gen")
        args = {"run_id": grant.run_id, "grant_generation": grant.grant_generation + 1,
                "expected_plan_digest": grant.workflow_plan_digest, "expected_spec_digest": grant.spec_digest,
                "expected_route_kind": grant.route_kind, "expected_semantics_version": grant.semantics_version,
                "expected_instance_name": grant.instance_name,
                "expected_run_parameters_digest": grant.run_parameters_digest, "now_us": self.clk.wall_us(),
                "boottime_us": self.clk.boottime_us(), "boot_id": self.clk.boot_id()}
        self.assertEqual(self.code(WorkflowLeaseError, self.port.verify_active_lease, None, **args),
                         adapter_mod.ERR_LEASE_GENERATION_MISMATCH)
        pins = {key: value for key, value in args.items() if key.startswith("expected_")}
        self.assertEqual(self.code(WorkflowLeaseError, adapter_mod._verify_grant_pins, grant,
                                   **{**pins, "expected_spec_digest": "0" * 64}), adapter_mod.ERR_LEASE_DIGEST_MISMATCH)
        self.assertEqual(self.code(WorkflowLeaseError, adapter_mod._verify_grant_pins, grant,
                                   **{**pins, "expected_instance_name": "other"}), adapter_mod.ERR_LEASE_SCOPE_MISMATCH)
        self.port.release_run_lease_in_tx(None, run_id=grant.run_id, grant_generation=grant.grant_generation,
                                          reason="done", now_us=1)
        self.assertTrue(self.port.get_grant(grant.run_id).revoked)

    def test_orchestrators_may_revoke_their_own_runs_and_pending_revocation_succeeds(self) -> None:
        owned, _ = _make_lease_request(self.plan, run_id="run_orch", instance_name="lane-orch")
        with self.port._lock:
            self.port._pending_by_run_id["run_orch"] = mock.Mock(
                req=replace(owned, owner_role="orchestrator", owner_principal=_ORCH.identifier))
            self.port._authorize_revocation_locked(_ORCH, "run_orch")
            del self.port._pending_by_run_id["run_orch"]
        req, _ = _make_lease_request(self.plan, run_id="run_pend3", instance_name="lane-pend3")
        receipt = self.propose(req)
        self.port.revoke_pending_proposal(_OP_DASH, receipt.request_id, reason="operator stop")
        self.assertTrue(self.port.is_run_revoked("run_pend3"))
        req4, _ = _make_lease_request(self.plan, run_id="run_pend4", instance_name="lane-pend4")
        receipt4 = self.propose(req4)

        def shut_during_view(*_: object) -> None:
            with self.port._lock:
                self.port._shutdown_state = "draining"

        with mock.patch.object(self.port._controller, "view", side_effect=shut_during_view):
            self.assertEqual(self.code(WorkflowLeaseError, self.port.revoke_pending_proposal, _OP_DASH,
                                       receipt4.request_id, reason="stop"), ERR_DAEMON_SHUTTING_DOWN)

    def fresh_root(self, name: str) -> Path:
        root = Path(self._tmp.name) / name
        root.mkdir(mode=0o700)
        return root

    def test_shutdown_repeats_aborts_and_propagates_interrupts(self) -> None:
        self.assertTrue(self.port.shutdown_cleanly())
        self.assertTrue(self.port.shutdown_cleanly())
        store, staging, clk, port, ctrl, engine, _ = _build_env(self.fresh_root("second"))
        try:
            with port._lock:
                port._in_flight_admissions = 1
            self.assertFalse(port.shutdown_cleanly(drain_timeout_ms=0))
        finally:
            store.close()
        store, _, _, port, _, _, _ = _build_env(self.fresh_root("third"))
        try:
            with store.write_tx() as conn:
                conn.execute("UPDATE workflow_daemon_sessions SET status = 'clean_shutdown'")
            self.assertFalse(port.shutdown_cleanly())
        finally:
            store.close()
        store, _, _, port, _, _, _ = _build_env(self.fresh_root("fourth"))
        try:
            port._on_shutdown_committing = mock.Mock(side_effect=KeyboardInterrupt())
            with self.assertRaises(KeyboardInterrupt):
                port.shutdown_cleanly()
            self.assertEqual(port.shutdown_state, "aborted")
        finally:
            store.close()

    def test_pending_revocations_mark_existing_grants_and_skip_resume_requests(self) -> None:
        req, _ = _make_lease_request(self.plan, run_id="run_both", instance_name="lane-both")
        receipt = self.propose(req)
        grant = replace(self.observer_grant(), run_id="run_both")
        with self.port._lock:
            self.port._grants["run_both"] = grant
        self.port.revoke_pending_proposal(_OP_DASH, receipt.request_id, reason="operator stop")
        self.assertTrue(self.port.get_grant("run_both").revoked)
        port, _, _, _, card, request_id = self.resume_env()
        port.revoke_pending_proposal(_OP_DASH, request_id, reason="operator stop")
        self.assertNotIn(card.card_id, port._pending_resume_by_card_id)

    def test_reconciles_tolerate_controller_errors_and_shutdown(self) -> None:
        with mock.patch.object(self.port._controller, "reconcile", side_effect=RuntimeError("down")):
            self.assertIsNone(self.port._try_reconcile_uncertain("any-request"))
        pending = mock.Mock(revoked=False, state=oc_controller.State.PENDING, reason=None)
        with mock.patch.object(self.port._controller, "reconcile", return_value=pending):
            self.assertIs(self.port._try_reconcile_uncertain("any-request"), pending)
            self.assertIs(self.port.reconcile_proposal(_OP_DASH, "any-request"), pending)
        with self.port._lock:
            self.port._shutdown_state = "draining"
        req, _ = _make_lease_request(self.plan, run_id="run_edge_4", instance_name="lane-edge")
        self.assertEqual(self.code(WorkflowLeaseError, self.port.reconcile_proposal, _OP_DASH, "x"),
                         ERR_DAEMON_SHUTTING_DOWN)
        self.assertEqual(self.code(WorkflowLeaseError, self.propose, req), ERR_DAEMON_SHUTTING_DOWN)

    def test_wave3a_supervision_lease_resume_human_lease_and_replay_grant_adapter(self) -> None:
        import json
        from hashlib import sha256
        from oc_workflow.controller_adapter import (
            _resume_entry_to_body_dict,
            build_workflow_run_lease_body,
        )
        from oc_workflow.errors import LeaseCheckUnavailableError
        from oc_workflow.ports import (
            DefiniteNudgeDeliveryFailure,
            DefiniteWakeDeliveryFailure,
            HumanLeaseCheckResult,
            InMemoryWorkflowLeasePort,
            OrchestratorTarget,
            SEMANTICS_VERSION_WAVE3_SUPERVISION,
            WorkflowResumeBatchEntry,
        )
        from oc_workflow.supervision_schema import (
            build_wave2a_offline_catalog,
            compile_supervision_plan,
            parse_and_validate_supervision_toml,
        )

        # Cover ports.py Wave 3A helper classes + InMemoryWorkflowLeasePort three-state human lease
        nf = DefiniteNudgeDeliveryFailure("NUDGE_DENIED", "denied")
        wf = DefiniteWakeDeliveryFailure("WAKE_DENIED", "denied")
        self.assertEqual((nf.code, wf.code), ("NUDGE_DENIED", "WAKE_DENIED"))
        ot = OrchestratorTarget("orch:main", "inc_orch_1")
        self.assertEqual(ot.to_canonical_dict()["orchestrator_addr"], "orch:main")

        mem = InMemoryWorkflowLeasePort("a" * 64)
        self.assertEqual(mem.check_human_input_lease("lane-a", "inc_1").state, "inactive")
        mem.set_human_input_lease("lane-a", "inc_1", True)
        self.assertTrue(mem.has_active_human_input_lease("lane-a", "inc_1"))
        self.assertEqual(mem.check_human_input_lease("lane-a", "inc_1").state, "active")
        mem.record_human_input_lease_release("lane-a", "inc_1", released_boot_us=500, boot_id="boot-1")
        rel_res = mem.check_human_input_lease("lane-a", "inc_1")
        self.assertEqual((rel_res.state, rel_res.last_released_boot_us, rel_res.last_released_boot_id), ("inactive", 500, "boot-1"))
        mem.human_input_lease_unavailable = True
        self.assertEqual(mem.check_human_input_lease("lane-a", "inc_1").state, "unavailable")
        with self.assertRaises(LeaseCheckUnavailableError):
            mem.has_active_human_input_lease("lane-a", "inc_1")

        # Build a valid Wave 3A supervision plan (orchestrator_signal with nudging enabled)
        w3_toml = """
schema_version = "workflow@1"
id = "user/w3-adapter"
kind = "workflow"
mode = "supervision"
autonomy = "orchestrator_signal"
description = "Wave 3A controller adapter test"
orchestrator_skill = "skills/w3.md"

[scope]
target_selector = "launched_targets"
bound_targets = []
allow_remote_workers = false

[limits]
tick_interval_s = 30
throttle_period_s = 300
wake_grace_after_host_sleep_s = 120
max_open_inbox_items = 16
max_decisions_calls_per_hour = 60
max_decisions_spend_microusd = 0
fleet_max_concurrent_checks = 4
fleet_max_checks_per_hour = 24
fleet_audit_checks_per_hour = 6
max_blind_check_spend_microusd = 0
max_nudges_per_target_per_hour = 2
min_nudge_interval_s = 300
max_total_nudges_per_run = 10
max_nudges_per_incident = 2
defer_nudge_during_human_lease = true
human_lease_release_grace_s = 120
max_orchestrator_wakes_per_hour = 4
max_total_orchestrator_wakes_per_run = 10
min_orchestrator_wake_interval_s = 300

[restart]
auto_resume_metered_observe_only = false

[templates]
nudge_recheck = "Please verify failing tests."

[supervision.system1]
decision_type = "choice"
rubric = "Evaluate lane health metrics."
choices = ["healthy", "stalled"]
healthy_choice = "healthy"
framing_template_id = "system1_lane_health_v1"
max_output_tokens = 16
canary_enabled = false

[supervision.system1.choice_class]
healthy = "none"
stalled = "check"

[[supervision.system1.route_pool.entries]]
route_id = "decisions:local-rules-v1"
reasoning_effort = "none"

[supervision.blind_check]
framing_template_id = "blind_lane_health_v1"
allowed_template_ids = ["nudge_recheck"]
allowed_reason_codes = ["wake_lane_stalled"]
allowed_categories = ["lane_stalled"]
max_output_tokens = 128

[[supervision.blind_check.route_pool.entries]]
route_id = "synthetic:blind-verifier-v1"
reasoning_effort = "none"

[supervision.excerpt_disclosure]
mode = "none"

[supervision.orchestrator_signals]
allowed_orchestrator_signals = ["wake_lane_stalled"]

[supervision.tier0]
"""
        plan = compile_supervision_plan(
            parse_and_validate_supervision_toml(w3_toml, workflow_id="user/w3-adapter"),
            model_catalog=build_wave2a_offline_catalog(),
            skill_bytes=b"# w3",
        )
        req = plan.build_lease_request(
            run_id="w3_adp_1",
            instance_name="w3-adp-inst",
            owner_principal=_OP_CLI.identifier,
            owner_role="operator",
            requested_ttl_us=60_000_000,
            orchestrator_target=ot,
        )
        # Refusal branches of _build_wave3_supervision_run_lease_body
        for bad_req, code in (
            (replace(req, autonomy="observe_only"), "WAVE3_SUPERVISION_AUTONOMY_INVALID"),
            (replace(req, auto_resume_metered_observe_only=True), "AUTO_RESUME_FORBIDDEN"),
            (replace(req, supervision_params=None), "MISSING_SUPERVISION_PARAMS"),
            (replace(req, run_parameters_digest="0" * 64), "RUN_PARAMETERS_DIGEST_MISMATCH"),
            (replace(req, reachable_effects=frozenset({"spawn_lane"})), "DISALLOWED_REACHABLE_EFFECT"),
            (replace(req, templates_digest=None), "MISSING_TEMPLATES_DIGEST"),
        ):
            self.assertEqual(
                self.code(
                    WorkflowPolicyError,
                    build_workflow_run_lease_body,
                    _OP_DASH,
                    bad_req,
                    covered_lease_expires_at_ms=2_000_000_000_000,
                ),
                code,
            )

        # Mint operator lease with Wave 3A display confirmation (+ missing supervision_params check)
        disp = OperatorDisplayConfirmation(
            workflow_plan_digest=req.workflow_plan_digest,
            spec_digest=req.spec_digest,
            limits_digest=req.limits_digest or "",
            run_parameters_digest=req.run_parameters_digest,
            reachable_effects=req.reachable_effects,
            route_kind=req.route_kind,
            confirmed_by=_OP_CLI.identifier,
            confirmed_at_us=self.clk.wall_us(),
            candidate_rubric_digest=req.candidate_rubric_digest,
            route_pools_digest=req.route_pools_digest,
            supervision_policy_digest=req.supervision_policy_digest,
            display_summary_sha256=sha256(req.display_summary.encode("utf-8")).hexdigest(),
        )
        with self.store.write_tx() as conn:
            self.assertEqual(
                self.code(
                    WorkflowPolicyError,
                    self.port.mint_operator_lease,
                    conn,
                    _OP_CLI,
                    replace(req, supervision_params=None),
                    display_confirmation=disp,
                    now_us=self.clk.wall_us(),
                    boottime_us=self.clk.boottime_us(),
                    boot_id=self.clk.boot_id(),
                ),
                "MISSING_SUPERVISION_PARAMS",
            )
            grant = self.port.mint_operator_lease(
                conn,
                _OP_CLI,
                req,
                display_confirmation=disp,
                now_us=self.clk.wall_us(),
                boottime_us=self.clk.boottime_us(),
                boot_id=self.clk.boot_id(),
            )
        self.assertEqual(grant.run_id, "w3_adp_1")

        # Full Tier-A proposal & approval path through oc_controller for Wave 3A supervision
        req_prop = replace(req, run_id="w3_adp_prop", instance_name="w3-adp-prop", owner_principal=_OP_DASH.identifier)
        receipt = self.propose(req_prop, expected=req_prop.workflow_plan_digest)
        self.assertTrue(receipt.request_id)

        # _resume_entry_to_body_dict for wave3-supervision-v1 (valid + invalid)
        w3_entry = WorkflowResumeBatchEntry(
            run_id="w3_adp_1",
            workflow_id=plan.workflow_id,
            spec_digest=plan.spec_digest,
            workflow_plan_digest=plan.workflow_plan_digest,
            semantics_version=SEMANTICS_VERSION_WAVE3_SUPERVISION,
            route_kind=plan.route_kind,
            instance_name="w3-adp-inst",
            autonomy="orchestrator_signal",
            started_by_role="operator",
            state_version=1,
            last_event_seq=1,
            head_hash="a" * 64,
            reserved_grant_generation=2,
            target_scope=req.requested_target_scope,
            allowed_orchestrator_signals=tuple(sorted(req.allowed_orchestrator_signals)),
            reachable_effects=tuple(sorted(req.reachable_effects)),
            remaining_limits_json='{"remaining":{"max_review_rounds":0,"max_spawns":0,"max_turns":0}}',
            fresh_lease_expires_at_us=self.clk.wall_us() + 60_000_000,
        )
        entry_body = _resume_entry_to_body_dict(w3_entry)
        self.assertEqual(entry_body["semantics_version"], SEMANTICS_VERSION_WAVE3_SUPERVISION)
        self.assertEqual(
            self.code(
                WorkflowPolicyError,
                _resume_entry_to_body_dict,
                replace(w3_entry, autonomy="observe_only"),
            ),
            "DISALLOWED_REACHABLE_EFFECT",
        )

        # ControllerWorkflowLeasePort three-state human-input lease checks + restart durability (S-P2-5)
        self.port.record_human_input_lease_release(
            "lane-a", "inc_1", released_boot_us=777, boot_id=self.clk.boot_id()
        )
        self.port._human_input_lease_checker = lambda _addr: HumanLeaseCheckResult(state="active", reason="direct")
        self.port._human_lease_checker_takes_incarnation = False
        self.assertEqual(self.port.check_human_input_lease("lane-a", "inc_1").reason, "direct")
        self.port._human_input_lease_checker = lambda _addr: False
        rel = self.port.check_human_input_lease("lane-a", "inc_1")
        self.assertEqual(
            (rel.state, rel.last_released_boot_us, rel.last_released_boot_id),
            ("inactive", 777, self.clk.boot_id()),
        )
        # Simulate same-boot daemon restart (empty in-memory dict) -> MUST recover persisted release from SQLite!
        with self.port._lock:
            self.port._human_lease_releases.clear()
        rel_restarted = self.port.check_human_input_lease("lane-a", "inc_1")
        self.assertEqual(
            (rel_restarted.state, rel_restarted.last_released_boot_us, rel_restarted.last_released_boot_id),
            ("inactive", 777, self.clk.boot_id()),
        )
        self.assertEqual(self.port.check_human_input_lease("lane-other", "inc_2").state, "inactive")

        # Seed workflow_runs row so controller-verified approve_calibration_replay_grant mints durably into SQLite
        from tests.test_oc_workflow_store import _insert_dummy_run_in_tx

        with self.store.write_tx() as conn:
            _insert_dummy_run_in_tx(conn, run_id="w3_adp_1", instance_name="w3-adp-inst")

        # Calibration replay grant propose -> approve -> consume (and revoke + non-operator refusal)
        ob = {
            "canary_enabled": False,
            "choice_class": {"healthy": "none", "stalled": "check"},
            "choices": ["healthy", "stalled"],
            "decision_type": "choice",
            "framing_template_id": "system1_lane_health_v1",
            "healthy_choice": "healthy",
            "max_output_tokens": 16,
            "rubric": "Evaluate lane health metrics.",
        }
        ob_bytes = json.dumps(ob, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        cand_rubric_digest = sha256(b"oc-workflow:supervision-rubric:v1:" + ob_bytes).hexdigest()
        sample_ids = ["supcal_a"]
        sample_bytes = json.dumps(sample_ids, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        sample_digest = sha256(b"oc-workflow:replay-samples:v1:" + sample_bytes).hexdigest()
        exp_ms = (self.clk.wall_us() // 1_000) + 60_000
        flags = {
            "canary_changed": False,
            "choice_class_changed": False,
            "choices_changed": False,
            "excerpt_disclosure_changed": False,
            "healthy_choice_changed": False,
            "rubric_changed": True,
        }
        disc = {"allowed_routes": [], "max_bytes": 0, "mode": "none", "permitted_uses": [], "sources": []}
        def _mk_replay_body(gid: str) -> dict:
            lines = [
                f"grant_id={gid} run_id=w3_adp_1 workflow=user/w3-adapter "
                f"requester={_OP_DASH.identifier} owner_role=operator",
                f"digests: active_rubric={'a' * 64} candidate_spec={'b' * 64} candidate_rubric={cand_rubric_digest}",
                "route: decisions=decisions:local-rules-v1 effort=none route_kind=synthetic",
                f"samples: count=1 max_calls=1 max_spend_microusd=0 sample_set_digest={sample_digest} expires_at_ms={exp_ms}",
                'excerpt_disclosure: mode=none sources=[] routes=[] uses=[] max_bytes=0',
                f"diff_flags: {json.dumps(flags, sort_keys=True, separators=(',', ':'))}",
                "outbound_policy: decision_type=choice healthy_choice=healthy canary=false framing=system1_lane_health_v1 max_output_tokens=16",
                f"outbound_choices: {json.dumps(ob['choice_class'], sort_keys=True, separators=(',', ':'))}",
                f"outbound_rubric_json={json.dumps(ob['rubric'], ensure_ascii=True)}",
            ]
            summary = "\n".join(lines)
            return {
                "active_rubric_digest": "a" * 64,
                "active_spec_digest": "c" * 64,
                "approved_decisions_route": "decisions:local-rules-v1",
                "approved_model_effort": "none",
                "authorized_sample_scope": {"sample_ids": sample_ids, "sample_set_digest": sample_digest},
                "candidate_rubric_digest": cand_rubric_digest,
                "candidate_spec_digest": "b" * 64,
                "diff_flags": flags,
                "display_summary": summary,
                "display_summary_sha256": sha256(summary.encode("utf-8")).hexdigest(),
                "excerpt_disclosure": disc,
                "expires_at_ms": exp_ms,
                "grant_id": gid,
                "max_replay_calls": 1,
                "max_replay_samples": 1,
                "max_replay_spend_microusd": 0,
                "outbound_rubric_params": ob,
                "owner_role": "operator",
                "requesting_principal": _OP_DASH.identifier,
                "route_kind": "synthetic",
                "run_id": "w3_adp_1",
                "semantics_version": "wave3-calibration-replay-v1",
                "workflow_id": "user/w3-adapter",
            }

        st_p = self.port.propose_calibration_replay_grant(_OP_DASH, _mk_replay_body("crg_adp_0001"), ttl_ms=30_000)
        view_p = self.port._controller.view(
            oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_DASH.identifier),
            st_p.request_id,
        )
        self.assertEqual(
            self.code(
                WorkflowAuthError,
                self.port.approve_calibration_replay_grant,
                _ORCH,
                request_id=st_p.request_id,
                revision=1,
                digest=view_p.digest,
            ),
            "UNSUPPORTED_ROLE",
        )
        st_app = self.port.approve_calibration_replay_grant(
            _OP_DASH, request_id=st_p.request_id, revision=1, digest=view_p.digest
        )
        self.assertEqual(st_app.state, oc_controller.State.APPROVED)
        # S-P2-2: approval MUST durably mint active calibration_replay_grants row with controller-clamped expiry!
        with self.store.read_conn() as conn:
            minted = conn.execute(
                "SELECT status, expires_at_ms FROM calibration_replay_grants WHERE grant_id = 'crg_adp_0001'"
            ).fetchone()
        self.assertIsNotNone(minted)
        self.assertEqual(minted["status"], "active")
        self.assertEqual(minted["expires_at_ms"], view_p.payload.expires_at_ms)
        st_con = self.port.consume_calibration_replay_grant(st_p.request_id)
        self.assertEqual(st_con.state, oc_controller.State.SUCCEEDED)

        st_r = self.port.propose_calibration_replay_grant(_OP_DASH, _mk_replay_body("crg_adp_0002"), ttl_ms=30_000)
        view_r = self.port._controller.view(
            oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_DASH.identifier),
            st_r.request_id,
        )
        self.port.approve_calibration_replay_grant(
            _OP_DASH, request_id=st_r.request_id, revision=1, digest=view_r.digest
        )
        self.assertEqual(
            self.code(
                WorkflowAuthError,
                self.port.revoke_calibration_replay_grant,
                _ORCH,
                request_id=st_r.request_id,
            ),
            "UNSUPPORTED_ROLE",
        )
        st_rev = self.port.revoke_calibration_replay_grant(_OP_DASH, request_id=st_r.request_id)
        self.assertTrue(st_rev.revoked)
        with self.store.read_conn() as conn:
            rev_row = conn.execute(
                "SELECT status FROM calibration_replay_grants WHERE grant_id = 'crg_adp_0002'"
            ).fetchone()
        self.assertEqual(rev_row["status"], "revoked")

        # Expired approval does NOT mint a row; mismatched view digest raises REPLAY_GRANT_MINT_MISMATCH
        st_e = self.port.propose_calibration_replay_grant(_OP_DASH, _mk_replay_body("crg_adp_0003"), ttl_ms=10_000)
        view_e = self.port._controller.view(
            oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_DASH.identifier),
            st_e.request_id,
        )
        self.clk.advance_us(15_000_000)
        st_e_app = self.port.approve_calibration_replay_grant(
            _OP_DASH, request_id=st_e.request_id, revision=1, digest=view_e.digest
        )
        self.assertEqual(st_e_app.state, oc_controller.State.EXPIRED)
        with self.store.read_conn() as conn:
            self.assertIsNone(
                conn.execute("SELECT 1 FROM calibration_replay_grants WHERE grant_id = 'crg_adp_0003'").fetchone()
            )
        self.assertEqual(
            self.code(
                WorkflowPolicyError,
                self.port._mint_approved_calibration_replay_grant,
                oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_DASH.identifier),
                request_id=st_p.request_id,
                expected_digest="0" * 64,
            ),
            "REPLAY_GRANT_MINT_MISMATCH",
        )

        # Local-first supervision revocation hook fires from both revoke_lease and WorkflowEngine.revoke_run_in_tx
        hook_calls: list[tuple[str, str]] = []
        self.port.register_supervision_revocation_hook("w3_adp_1", lambda rid, rsn: hook_calls.append((rid, rsn)))
        with self.store.write_tx() as conn:
            self.engine.revoke_run_in_tx(
                conn, run_id="w3_adp_1", actor_id="op-1", reason="engine_revoke_test", now_us=self.clk.wall_us()
            )
        self.assertEqual(hook_calls, [("w3_adp_1", "engine_revoke_test")])
        with self.store.read_conn() as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM workflow_runs WHERE run_id = 'w3_adp_1'").fetchone()["status"],
                "revoked",
            )

        # S-P2-3 regressions: a raising hook OR a real ObserveOnlySupervisor hook whose port cancel fails
        # and writes a Tier-B incomplete-revocation notice MUST NOT abort either revoke_run_in_tx or revoke_lease!
        from oc_workflow import (
            HostMetricsAggregator,
            InMemoryQuotaLedger,
            ObserveOnlySupervisor,
            admit_supervision_run,
        )
        from oc_workflow.supervision_schema import build_wave2a_offline_catalog

        req_b = plan.build_lease_request(
            run_id="w3_adp_2",
            instance_name="inst-w3-2",
            owner_principal=_OP_CLI.identifier,
            owner_role="operator",
            requested_ttl_us=300 * 1_000_000,
            orchestrator_target=req.orchestrator_target,
        )
        disp_b = replace(
            disp,
            display_summary_sha256=sha256(req_b.display_summary.encode("utf-8")).hexdigest(),
        )
        admit_supervision_run(
            store=self.store,
            lease_port=self.port,
            clock=self.clk,
            plan=plan,
            run_id="w3_adp_2",
            instance_name="inst-w3-2",
            owner_principal=_OP_CLI.identifier,
            owner_role="operator",
            requested_ttl_us=300 * 1_000_000,
            orchestrator_target=req.orchestrator_target,
            operator_session=OperatorSession(principal_id=_OP_CLI.identifier, session_id="sess-b"),
            display_confirmation=disp_b,
        )

        class _BoomPorts:
            def revoke_run_edges(self, _rid: str, reason: str = "") -> list[str]:
                raise RuntimeError("hub down")

            def revoke_run_signals(self, _rid: str, reason: str = "") -> list[str]:
                raise RuntimeError("hub down")

        sup_b = ObserveOnlySupervisor(
            plan=plan,
            run_id="w3_adp_2",
            store=self.store,
            clock=self.clk,
            lease_port=self.port,
            metrics=HostMetricsAggregator(store=self.store, clock=self.clk, run_id="w3_adp_2"),
            quota_ledger=InMemoryQuotaLedger(total_budget_microusd=0),
            model_catalog=build_wave2a_offline_catalog(),
            evaluator=None,  # type: ignore[arg-type]
        )
        sup_b.configure_wave3_live_actions(
            nudge_port=_BoomPorts(),  # type: ignore[arg-type]
            signal_port=_BoomPorts(),  # type: ignore[arg-type]
            orchestrator_target=req.orchestrator_target,
        )
        # Engine revoke inside active write_tx uses caller's conn (no NESTED_TRANSACTION) and persists BOTH revoke and OPEN notice (S-P2-1)!
        with self.store.write_tx() as conn:
            self.engine.revoke_run_in_tx(
                conn, run_id="w3_adp_2", actor_id="op-1", reason="engine_boom_port_test", now_us=self.clk.wall_us()
            )
        self.assertTrue(sup_b._fenced_local)
        with self.store.read_conn() as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM workflow_runs WHERE run_id = 'w3_adp_2'").fetchone()["status"],
                "revoked",
            )
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM human_inbox_items "
                    "WHERE workflow_run_id = 'w3_adp_2' AND dedupe_key = 'incomplete_revocation:w3_adp_2' AND status = 'open'"
                ).fetchone()["c"],
                1,
            )

        # S-P3-1 / S-P3-14: raising hook on engine.revoke_run_in_tx is audited AND 2-arg custom lease port notify still runs!
        self.port.register_supervision_revocation_hook("w3_adp_2", lambda _rid, _rsn: (_ for _ in ()).throw(RuntimeError("boom")))
        with self.store.write_tx() as conn:
            self.engine.revoke_run_in_tx(
                conn, run_id="w3_adp_2", actor_id="op-1", reason="engine_hook_audit_test", now_us=self.clk.wall_us()
            )
        with self.store.read_conn() as conn:
            self.assertGreaterEqual(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM audit_log WHERE action = 'supervision_revocation_hook_incomplete' AND target = 'w3_adp_2'"
                ).fetchone()["c"],
                1,
            )
        orig_lp = self.engine.lease_port
        two_arg_calls: list[tuple[str, str]] = []

        class _TwoArgLeasePort:
            def notify_run_revoked_local_first(self, rid: str, rsn: str) -> None:
                two_arg_calls.append((rid, rsn))

            def release_run_lease_in_tx(self, *_args: object, **_kwargs: object) -> None:
                return None

        self.engine.lease_port = _TwoArgLeasePort()  # type: ignore[assignment]
        try:
            with self.store.write_tx() as conn:
                self.engine.revoke_run_in_tx(
                    conn, run_id="w3_adp_2", actor_id="op-1", reason="two_arg_fallback", now_us=self.clk.wall_us()
                )
        finally:
            self.engine.lease_port = orig_lp
        self.assertEqual(two_arg_calls, [("w3_adp_2", "two_arg_fallback")])

        class _RaisingLeasePort:
            def notify_run_revoked_local_first(self, _rid: str, _rsn: str, *, conn: object = None) -> None:
                raise RuntimeError("custom port boom")

            def release_run_lease_in_tx(self, *_args: object, **_kwargs: object) -> None:
                return None

        self.engine.lease_port = _RaisingLeasePort()  # type: ignore[assignment]
        try:
            with self.store.write_tx() as conn:
                self.engine.revoke_run_in_tx(
                    conn, run_id="w3_adp_2", actor_id="op-1", reason="raising_port_audit", now_us=self.clk.wall_us()
                )
        finally:
            self.engine.lease_port = orig_lp
        with self.store.read_conn() as conn:
            row_rp = conn.execute(
                "SELECT detail_json FROM audit_log WHERE action = 'supervision_revocation_hook_incomplete' "
                "AND target = 'w3_adp_2' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(row_rp)
        self.assertIn("revocation_hook_failed:RuntimeError", row_rp["detail_json"])

        # Arbitrary raising hook MUST NOT prevent revoke_lease from persisting its durable tombstone!
        req_c = plan.build_lease_request(
            run_id="w3_adp_3",
            instance_name="inst-w3-3",
            owner_principal=_OP_CLI.identifier,
            owner_role="operator",
            requested_ttl_us=300 * 1_000_000,
            orchestrator_target=req.orchestrator_target,
        )
        disp_c = replace(
            disp,
            display_summary_sha256=sha256(req_c.display_summary.encode("utf-8")).hexdigest(),
        )
        with self.store.write_tx() as conn:
            self.port.mint_operator_lease(
                conn,
                _OP_CLI,
                req_c,
                display_confirmation=disp_c,
                now_us=self.clk.wall_us(),
                boottime_us=self.clk.boottime_us(),
                boot_id=self.clk.boot_id(),
            )

        def _raising_hook(_rid: str, _rsn: str) -> None:
            raise RuntimeError("hook crashed")

        self.port.register_supervision_revocation_hook("w3_adp_3", _raising_hook)
        rev_c = self.port.revoke_lease(_OP_CLI, "w3_adp_3", "operator_stop_with_raising_hook")
        self.assertEqual(rev_c.run_id, "w3_adp_3")
        with self.store.read_conn() as conn:
            self.assertIsNotNone(
                conn.execute("SELECT 1 FROM workflow_lease_revocations WHERE run_id = 'w3_adp_3'").fetchone()
            )

        # S-P2-2 regression: backwards wall-clock step between propose & approve — even across a fresh restarted
        # adapter instance with zero in-memory cache — cannot extend boottime expiry past controller monotonic deadline!
        st_bt = self.port.propose_calibration_replay_grant(
            _OP_DASH, _mk_replay_body("crg_adp_bt_clamp"), ttl_ms=30_000
        )
        ctrl_op_p = oc_controller.Principal(oc_controller.Role.OPERATOR, _OP_DASH.identifier)
        view_bt = self.ctrl.view(ctrl_op_p, st_bt.request_id)
        controller_boot_exp_us = self.ctrl.boottime_deadline_ms(ctrl_op_p, st_bt.request_id) * 1000
        # Step wall clock backwards by 1 hour while boottime advances 1s
        self.clk._now_us = max(1_000_000, self.clk._now_us - 3_600 * 1_000_000)
        self.clk._boottime_us += 1_000_000
        # Approve through a brand-new adapter instance (simulating post-restart empty in-memory state)
        port_restarted = ControllerWorkflowLeasePort(
            store=self.store,
            controller=self.ctrl,
            proposer_job=self.port._proposer_job,
            proposal_template=self.port._proposal_template,
            fixture_adapter=self.port._fixture_adapter,
            clock=self.clk,
            daemon_incarnation=self.port.daemon_incarnation,
        )
        port_restarted.approve_calibration_replay_grant(
            _OP_DASH,
            request_id=st_bt.request_id,
            revision=1,
            digest=view_bt.digest,
        )
        with self.store.read_conn() as conn:
            bt_row = conn.execute(
                "SELECT expires_at_boot_us FROM calibration_replay_grants WHERE grant_id = 'crg_adp_bt_clamp'"
            ).fetchone()
        self.assertLessEqual(int(bt_row["expires_at_boot_us"]), controller_boot_exp_us)
        self.clk._now_us += 3_600 * 1_000_000

    def test_write_and_sum_entries_and_ports_cap_at_year_9999(self) -> None:
        from oc_workflow.ports import InMemoryWorkflowLeasePort, read_clock_bracket

        MAX_HOST_TIME_MS = 253_402_300_799_999
        MAX_HOST_TIME_US = 253_402_300_799_999_999
        HOST_TIME_MS_LIMIT_LABEL = "9999-12-31T23:59:59.999Z"
        HOST_TIME_US_LIMIT_LABEL = "9999-12-31T23:59:59.999999Z"

        # build_workflow_run_lease_body & build_workflow_resume_batch_body
        req, _ = _make_lease_request(self.plan, run_id="cap_run_1", instance_name="cap-inst-1")
        body_ok = build_workflow_run_lease_body(
            _OP_DASH, req, covered_lease_expires_at_ms=MAX_HOST_TIME_MS
        )
        self.assertEqual(body_ok["expires_at_ms"], MAX_HOST_TIME_MS)
        with self.assertRaises(WorkflowSchemaError) as ctx_body:
            build_workflow_run_lease_body(
                _OP_DASH, req, covered_lease_expires_at_ms=MAX_HOST_TIME_MS + 1
            )
        self.assertEqual(ctx_body.exception.code, "INT_OUT_OF_RANGE")
        self.assertIn(HOST_TIME_MS_LIMIT_LABEL, ctx_body.exception.detail)

        entry_ok = WorkflowResumeBatchEntry(
            run_id="cap_run_1",
            workflow_id=self.plan.workflow_id,
            spec_digest=self.plan.spec_digest,
            workflow_plan_digest=self.plan.workflow_plan_digest,
            semantics_version=SEMANTICS_VERSION_WAVE1,
            route_kind=self.plan.route_kind,
            instance_name="cap-inst-1",
            autonomy="observe_only",
            started_by_role="operator",
            state_version=1,
            last_event_seq=1,
            head_hash="a" * 64,
            reserved_grant_generation=1,
            target_scope=req.requested_target_scope,
            allowed_orchestrator_signals=(),
            reachable_effects=tuple(sorted(req.reachable_effects)),
            remaining_limits_json="{}",
            fresh_lease_expires_at_us=MAX_HOST_TIME_US,
        )
        card_bad = WorkflowResumeBatchCard(
            card_id="wfbatch_" + "a" * 32,
            daemon_incarnation=self.port.daemon_incarnation,
            operator_session_id="sess_1",
            card_expires_at_us=MAX_HOST_TIME_US + 1,
            eligible_entries=(entry_ok,),
            excluded_runs_with_reasons=(),
            card_digest="0" * 64,
        )
        with self.assertRaises(WorkflowSchemaError) as ctx_card:
            build_workflow_resume_batch_body(card_bad)
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_card.exception.detail)
        with self.assertRaises(WorkflowSchemaError) as ctx_ent:
            adapter_mod._resume_entry_to_body_dict(
                replace(entry_ok, fresh_lease_expires_at_us=MAX_HOST_TIME_US + 1)
            )
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_ent.exception.detail)

        # ControllerWorkflowLeasePort.__init__ default_card_ttl_ms > MAX_HOST_TIME_MS
        with self.assertRaises(WorkflowSchemaError) as ctx_init:
            ControllerWorkflowLeasePort(
                store=self.store,
                controller=self.ctrl,
                proposer_job=self.port._proposer_job,
                proposal_template=self.port._proposal_template,
                fixture_adapter=self.port._fixture_adapter,
                clock=self.clk,
                daemon_incarnation=self.port.daemon_incarnation,
                default_card_ttl_ms=MAX_HOST_TIME_MS + 1,
            )
        self.assertIn(HOST_TIME_MS_LIMIT_LABEL, ctx_init.exception.detail)

        # propose_run_lease: requested_ttl_us > cap, card_ttl_ms > cap, sum > cap, exact sum OK
        with self.assertRaises(WorkflowSchemaError) as ctx_ttl:
            self.port.propose_run_lease(
                _OP_DASH,
                replace(req, requested_ttl_us=MAX_HOST_TIME_US + 1),
                expected_workflow_plan_digest=self.plan.workflow_plan_digest,
            )
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_ttl.exception.detail)
        with self.assertRaises(WorkflowSchemaError) as ctx_cttl:
            self.port.propose_run_lease(
                _OP_DASH,
                req,
                expected_workflow_plan_digest=self.plan.workflow_plan_digest,
                card_ttl_ms=MAX_HOST_TIME_MS + 1,
            )
        self.assertIn(HOST_TIME_MS_LIMIT_LABEL, ctx_cttl.exception.detail)

        saved_now = self.clk._now_us
        try:
            # Clock past year 9999 rejected in read_clock_bracket; propose_run_lease translates
            # broken host clock uniformly to WorkflowLeaseError("CONTROLLER_UNAVAILABLE") (P3-2)
            self.clk._now_us = MAX_HOST_TIME_US + 1
            with self.assertRaises(WorkflowSchemaError) as ctx_clk:
                read_clock_bracket(self.clk)
            self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_clk.exception.detail)
            with self.assertRaises(WorkflowLeaseError) as ctx_prl_clk:
                self.port.propose_run_lease(
                    _OP_DASH,
                    req,
                    expected_workflow_plan_digest=self.plan.workflow_plan_digest,
                )
            self.assertEqual(ctx_prl_clk.exception.code, "CONTROLLER_UNAVAILABLE")
            self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_prl_clk.exception.detail)

            # Sum overflow: propose_wall + requested_ttl_us == MAX_HOST_TIME_US + 1
            self.clk._now_us = MAX_HOST_TIME_US - 5_000_000
            with self.assertRaises(WorkflowSchemaError) as ctx_sum:
                self.port.propose_run_lease(
                    _OP_DASH,
                    replace(req, requested_ttl_us=5_000_001),
                    expected_workflow_plan_digest=self.plan.workflow_plan_digest,
                )
            self.assertEqual(ctx_sum.exception.code, "INT_OUT_OF_RANGE")
            self.assertIn("covered_lease_expires_at_us", ctx_sum.exception.detail)
            self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_sum.exception.detail)

            # Controller wall_ms + card_ttl_ms sum overflow propagates clear message through adapter
            with self.assertRaises(WorkflowLeaseError) as ctx_ctrl_sum:
                self.port.propose_run_lease(
                    _OP_DASH,
                    replace(req, requested_ttl_us=5_000_000),
                    expected_workflow_plan_digest=self.plan.workflow_plan_digest,
                    card_ttl_ms=6_000,
                )
            self.assertEqual(ctx_ctrl_sum.exception.code, "CONTROLLER_UNAVAILABLE")
            self.assertIn(HOST_TIME_MS_LIMIT_LABEL, ctx_ctrl_sum.exception.detail)

            # Exact boundary propose_wall + requested_ttl_us == MAX_HOST_TIME_US and card_ttl_ms fits
            rcpt_exact = self.port.propose_run_lease(
                _OP_DASH,
                replace(req, requested_ttl_us=5_000_000),
                expected_workflow_plan_digest=self.plan.workflow_plan_digest,
                card_ttl_ms=5_000,
            )
            self.assertTrue(rcpt_exact.request_id)
        finally:
            self.clk._now_us = saved_now

        # Direct mint (_mint_direct_lease_in_tx) sum overflow + exact boundary
        req_cli, _ = _make_lease_request(self.plan, run_id="cap_cli_1", instance_name="cap-cli-1")
        req_cli = replace(req_cli, owner_principal=_OP_CLI.identifier)
        disp = OperatorDisplayConfirmation(
            workflow_plan_digest=req_cli.workflow_plan_digest,
            spec_digest=req_cli.spec_digest,
            reachable_effects=req_cli.reachable_effects,
            route_kind=req_cli.route_kind,
            run_parameters_digest=req_cli.run_parameters_digest,
            limits_digest=req_cli.limits_digest,
            confirmed_by=_OP_CLI.identifier,
            confirmed_at_us=self.clk.wall_us(),
        )
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowSchemaError) as ctx_msum:
                self.port.mint_operator_lease(
                    conn, _OP_CLI, replace(req_cli, requested_ttl_us=11),
                    display_confirmation=disp,
                    now_us=MAX_HOST_TIME_US - 10,
                    boottime_us=self.clk.boottime_us(),
                    boot_id=self.clk.boot_id(),
                )
            self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_msum.exception.detail)
            g_ok = self.port.mint_operator_lease(
                conn, _OP_CLI, replace(req_cli, requested_ttl_us=10),
                display_confirmation=disp,
                now_us=MAX_HOST_TIME_US - 10,
                boottime_us=self.clk.boottime_us(),
                boot_id=self.clk.boot_id(),
            )
            self.assertEqual(g_ok.expires_at_us, MAX_HOST_TIME_US)

        # record_resumed_grant & InMemoryWorkflowLeasePort parity
        bad_spec = ResumedGrantSpec(
            run_id="cap_res_1",
            workflow_id=self.plan.workflow_id,
            spec_digest=self.plan.spec_digest,
            workflow_plan_digest=self.plan.workflow_plan_digest,
            route_kind=self.plan.route_kind,
            semantics_version=SEMANTICS_VERSION_WAVE1,
            instance_name="cap-res-1",
            run_parameters_digest=req.run_parameters_digest,
            grant_generation=1,
            issued_at_us=saved_now,
            expires_at_us=MAX_HOST_TIME_US + 1,
            owner_principal=_OP_DASH.identifier,
            owner_role="operator",
            autonomy="observe_only",
            effective_target_scope=req.requested_target_scope,
            allowed_orchestrator_signals=frozenset(),
            lane_caps=req.lane_caps,
            nudge_caps_json=req.nudge_caps_json,
            decisions_caps_json='{"max_spend_microusd":0}',
            blind_check_caps_json='{"max_spend_microusd":0}',
            boottime_expires_at_us=self.clk.boottime_us() + 1000,
            boot_id=self.clk.boot_id(),
        )
        with self.assertRaises(WorkflowSchemaError) as ctx_rg:
            self.port.record_resumed_grant(bad_spec)
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_rg.exception.detail)

        mem = InMemoryWorkflowLeasePort(daemon_incarnation="c" * 64)
        with self.assertRaises(WorkflowSchemaError) as ctx_mrg:
            mem.record_resumed_grant(bad_spec)
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_mrg.exception.detail)
        with self.assertRaises(WorkflowSchemaError) as ctx_mp:
            mem.propose_run_lease(
                _OP_DASH,
                replace(req, requested_ttl_us=MAX_HOST_TIME_US + 1),
                expected_workflow_plan_digest=self.plan.workflow_plan_digest,
            )
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_mp.exception.detail)
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowSchemaError) as ctx_mm:
                mem.mint_operator_lease(
                    conn, _OP_CLI, replace(req_cli, requested_ttl_us=11),
                    display_confirmation=disp,
                    now_us=MAX_HOST_TIME_US - 10,
                    boottime_us=self.clk.boottime_us(),
                    boot_id=self.clk.boot_id(),
                )
            self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_mm.exception.detail)
        from oc_workflow.canonical import require_host_time_ms, require_host_time_us

        self.assertEqual(require_host_time_ms(MAX_HOST_TIME_MS, label="t"), MAX_HOST_TIME_MS)
        self.assertEqual(require_host_time_us(MAX_HOST_TIME_US, label="t"), MAX_HOST_TIME_US)
        with self.assertRaises(WorkflowSchemaError) as ctx_ms:
            require_host_time_ms(MAX_HOST_TIME_MS + 1, label="t_ms")
        self.assertEqual(ctx_ms.exception.code, "INT_OUT_OF_RANGE")
        self.assertIn(HOST_TIME_MS_LIMIT_LABEL, ctx_ms.exception.detail)

    def test_older_database_run_row_past_year_9999_fails_closed_on_reconcile(self) -> None:
        import json
        from oc_workflow.controller_adapter import _PendingResumeBatchProposal, _grant_from_sql_row
        from oc_workflow.ports import WorkflowLeaseProposalReceipt
        from tests.test_oc_workflow_store import _insert_dummy_run_in_tx

        MAX_HOST_TIME_US = 253_402_300_799_999_999
        HOST_TIME_US_LIMIT_LABEL = "9999-12-31T23:59:59.999999Z"

        valid_caps = json.dumps(
            {
                "lane_caps": {"max_turns": 4, "max_review_rounds": 2, "max_spawns": 2},
                "nudge_caps": {"max_total": 0, "max_per_target_per_hour": 0},
                "decisions_caps": {"max_spend_microusd": 0},
                "blind_check_caps": {"max_spend_microusd": 0},
            }
        )
        with self.store.write_tx() as conn:
            _insert_dummy_run_in_tx(conn, run_id="old_db_run", instance_name="old-db-inst")
            conn.execute(
                """
                UPDATE workflow_runs
                   SET lease_request_id = ?,
                       lease_expires_at_us = ?,
                       lease_caps_json = ?
                 WHERE run_id = ?
                """,
                ("a" * 64, MAX_HOST_TIME_US + 1, valid_caps, "old_db_run"),
            )
            row = dict(conn.execute("SELECT * FROM workflow_runs WHERE run_id = 'old_db_run'").fetchone())

        with self.assertRaises(WorkflowSchemaError) as ctx_row:
            _grant_from_sql_row(row, daemon_incarnation=self.port.daemon_incarnation, revoked=False)
        self.assertEqual(ctx_row.exception.code, "INT_OUT_OF_RANGE")
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, ctx_row.exception.detail)

        outcome = self.port._reconcile_run_lease("a" * 64)
        self.assertEqual(outcome, oc_controller.Outcome.SUCCEEDED)
        rec = self.port.get_dispatch_receipt("a" * 64)
        self.assertIsNotNone(rec)
        self.assertEqual(rec.outcome, oc_controller.Outcome.SUCCEEDED)
        self.assertEqual(rec.error_code, "INT_OUT_OF_RANGE")
        self.assertIn(HOST_TIME_US_LIMIT_LABEL, rec.error_message or "")
        self.assertIsNone(self.port.get_grant("old_db_run"))
        # Committed row must be revoked while settling SUCCEEDED so controller fence stays intact
        with self.store.read_conn() as conn:
            st_row = conn.execute(
                "SELECT status FROM workflow_runs WHERE run_id = 'old_db_run'"
            ).fetchone()
        self.assertEqual(str(st_row["status"]), "revoked")

        # _reconcile_resume_batch with one valid sibling (valid_db_run) + one bad older-DB row
        # (bad_created_run with created_at_us > MAX_HOST_TIME_US): valid sibling keeps its grant,
        # and only the bad run is revoked/quarantined!
        valid_scope = json.dumps(
            {
                "target_selector": "launched_targets",
                "bound_targets": [],
                "allow_remote_workers": False,
            }
        )
        with self.store.write_tx() as conn:
            _insert_dummy_run_in_tx(conn, run_id="valid_db_run", instance_name="valid-db-inst")
            _insert_dummy_run_in_tx(conn, run_id="bad_created_run", instance_name="bad-cr-inst")
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'running',
                       lease_expires_at_us = ?,
                       lease_boottime_expires_at_us = ?,
                       lease_boot_id = ?,
                       effective_target_scope_json = ?,
                       lease_caps_json = ?
                 WHERE run_id = 'valid_db_run'
                """,
                (
                    self.clk.wall_us() + 60_000_000,
                    self.clk.boottime_us() + 60_000_000,
                    self.clk.boot_id(),
                    valid_scope,
                    valid_caps,
                ),
            )
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'running',
                       created_at_us = ?,
                       lease_expires_at_us = ?,
                       lease_boottime_expires_at_us = ?,
                       lease_boot_id = ?,
                       effective_target_scope_json = ?,
                       lease_caps_json = ?
                 WHERE run_id = 'bad_created_run'
                """,
                (
                    MAX_HOST_TIME_US + 1,
                    self.clk.wall_us() + 60_000_000,
                    self.clk.boottime_us() + 60_000_000,
                    self.clk.boot_id(),
                    valid_scope,
                    valid_caps,
                ),
            )

        card_id = "wfbatch_" + "b" * 32
        card_req = "b" * 64
        entry_valid = WorkflowResumeBatchEntry(
            run_id="valid_db_run",
            workflow_id=self.plan.workflow_id,
            spec_digest=self.plan.spec_digest,
            workflow_plan_digest=self.plan.workflow_plan_digest,
            semantics_version=SEMANTICS_VERSION_WAVE1,
            route_kind=self.plan.route_kind,
            instance_name="valid-db-inst",
            autonomy="observe_only",
            started_by_role="operator",
            state_version=1,
            last_event_seq=1,
            head_hash="a" * 64,
            reserved_grant_generation=2,
            target_scope=EffectiveTargetScope("launched_targets", (), False),
            allowed_orchestrator_signals=(),
            reachable_effects=tuple(sorted(self.plan.reachable_effects)),
            remaining_limits_json="{}",
            fresh_lease_expires_at_us=self.clk.wall_us() + 60_000_000,
        )
        entry_bad = replace(entry_valid, run_id="bad_created_run", instance_name="bad-cr-inst")
        card = WorkflowResumeBatchCard(
            card_id=card_id,
            daemon_incarnation=self.port.daemon_incarnation,
            operator_session_id="sess_old",
            card_expires_at_us=self.clk.wall_us() + 60_000_000,
            eligible_entries=(entry_valid, entry_bad),
            excluded_runs_with_reasons=(),
            card_digest="c" * 64,
        )
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_resume_batch_cards (
                    card_id, daemon_incarnation, card_digest, operator_session_id,
                    expires_at_us, card_boot_id, card_boottime_expires_at_us,
                    entries_boottime_json, consuming_request_id, consumed_at_us, created_at_us
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, ?)
                """,
                (
                    card_id, self.port.daemon_incarnation, "c" * 64, "sess_old",
                    card.card_expires_at_us, self.clk.boot_id(), self.clk.boottime_us() + 60_000_000,
                    card_req, self.clk.wall_us(), self.clk.wall_us(),
                ),
            )
        pending_batch = _PendingResumeBatchProposal(
            request_id=card_req,
            card=card,
            actor=_OP_DASH,
            receipt=WorkflowLeaseProposalReceipt(card_req, card.card_digest, 1),
        )
        outcome_b = self.port._reconcile_resume_batch(card_req, pending_batch)
        self.assertEqual(outcome_b, oc_controller.Outcome.SUCCEEDED)
        valid_grant = self.port.get_grant("valid_db_run")
        self.assertIsNotNone(valid_grant)
        self.assertFalse(valid_grant.revoked)
        self.assertIsNone(self.port.get_grant("bad_created_run"))
        with self.store.read_conn() as conn:
            bad_st = conn.execute(
                "SELECT status FROM workflow_runs WHERE run_id = 'bad_created_run'"
            ).fetchone()
            ok_st = conn.execute(
                "SELECT status FROM workflow_runs WHERE run_id = 'valid_db_run'"
            ).fetchone()
        self.assertEqual(str(bad_st["status"]), "revoked")
        self.assertEqual(str(ok_st["status"]), "running")

        # r2 P2-1: _enforce_post_commit_revocation under clock > year 9999 must NOT raise;
        # it latches _unproved_revocation_latched and marks .coord_degraded fail-closed.
        saved_now = self.clk._now_us
        try:
            self.clk._now_us = MAX_HOST_TIME_US + 1
            self.port._enforce_post_commit_revocation("clock_bad_run", "c" * 64)
            self.assertIn("clock_bad_run", self.port._revoked_run_ids)
            self.assertTrue(self.port._unproved_revocation_latched)
            self.assertTrue(adapter_mod.degraded_marker_present_or_unsafe(self.store.state_dir))
        finally:
            self.clk._now_us = saved_now


if __name__ == "__main__":
    unittest.main()
