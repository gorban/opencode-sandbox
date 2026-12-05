"""Wave 2A observe-only supervision runtime, two-stage Tier-0/System-1/blind-check loop, and admission helpers."""

from collections import deque
from collections.abc import Callable, Mapping
from contextlib import nullcontext, suppress
from dataclasses import dataclass
import hashlib
import json
import math
import secrets
import sqlite3
from typing import Any, Literal

from oc_workflow.builtin_supervisor import (
    BUILTIN_FIRSTMATE_SUPERVISOR_ID,
    compile_builtin_firstmate_supervisor,
)
from oc_workflow.canonical import (
    canonical_json_str,
    domain_sha256,
    require_strict_int,
    validate_opaque_id,
)
from oc_workflow.errors import (
    ERR_METERED_AUTO_ADMIT_FORBIDDEN,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowSchemaError,
)
from oc_workflow.metrics import HostMetricsAggregator, TrustedLaneMetrics, read_monotonic_us
from oc_workflow.ports import (
    ClockPort,
    EffectiveTargetScope,
    OperatorDisplayConfirmation,
    OperatorSession,
    OrchestratorSignalPort,
    OrchestratorSubtreeAuthorizerPort,
    OrchestratorTarget,
    OwnerRoleLiteral,
    Principal,
    Role,
    SEMANTICS_VERSION_WAVE2_SUPERVISION,
    WorkflowLeasePort,
    WorkflowNudgePort,
    WorkflowRunLeaseGrant,
    persisted_lease_expiry_reason,
    read_clock_bracket,
)
from oc_workflow.calibration import evaluate_and_emit_drift_alerts
from oc_workflow.staging import degraded_marker_present_or_unsafe
from oc_workflow.store import (
    WorkflowStore,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
)
from oc_workflow.supervision_actions import (
    evaluate_human_lease_with_grace,
    execute_bounded_nudge,
    OrchestratorWakeRuntime,
    execute_orchestrator_wake,
)
from oc_workflow.supervision_policy import (
    BlindCheckVerdict,
    BlindVerifierPort,
    DecisionsEvaluatorPort,
    LocalRulesV1Evaluator,
    OverlapCanaryScannerPort,
    QuotaLedgerPort,
    SimpleOverlapCanaryScanner,
    SupervisionCallContext,
    SyntheticBlindVerifier,
    System1Verdict,
    VerdictKind,
    commit_supervision_dispatch_settlement_in_tx,
    execute_blind_check_call,
    execute_decisions_call,
    retry_pending_settlements,
    run_has_lease_spend_headroom,
    score_confusion_outcome,
)
from oc_workflow.supervision_schema import (
    ActionClass,
    CompiledSupervisionPlan,
    ExcerptSource,
    ExcerptUse,
    ModelCatalogEntry,
    RoleRoutePool,
    RoutePoolEntry,
    SupervisionModelCatalogPort,
    build_wave2a_offline_catalog,
)
from oc_workflow.throttler import (
    AuditInclusionMetrics,
    AuditStratum,
    CoalescedThrottler,
    CorrelatedFaultCoalescer,
    RunOrigin,
)

INCIDENT_ID_DOMAIN = "oc-workflow:supervision-incident:v1:"
_CALIBRATION_PRUNE_AGE_US = 30 * 24 * 3600 * 1_000_000
_CALIBRATION_MAX_ROWS_PER_RUN = 20_000
_HOUR_US = 3600 * 1_000_000
_ACTION_RANK: Mapping[ActionClass, int] = {"none": 0, "check": 1, "escalate": 2}
_SEVERITY_RANK: Mapping[str, int] = {"low": 0, "normal": 1, "high": 2, "critical": 3}
_REASON_SUPERVISION_DISPATCH_RECONCILE = "supervision_dispatch_reconcile"
_REASON_QUOTA_EXHAUSTED = "quota_exhausted"
_LEDGER_ERROR_REASONS = frozenset({"quota_ledger_error", "quota_reservation_mismatch"})
_ACTOR_SUPERVISOR = "host:supervisor"
_DEGRADED_MARKER = ".coord_degraded"
_MSG_STORE_DEGRADED = "Store is degraded"
_ERR_DEGRADED_HALT = "DEGRADED_HALT_RECOVERY_REQUIRED"
_ERR_INVALID_SCOPE = "INVALID_SCOPE"


@dataclass(frozen=True, slots=True)
class AdmittedSupervisionRun:
    run_id: str
    grant: WorkflowRunLeaseGrant
    plan: CompiledSupervisionPlan


@dataclass(frozen=True, slots=True)
class SupervisionReconcileResult:
    run_id: str
    settled_dispatch_count: int
    total_settled_microusd: int
    remaining_pause_reasons: tuple[str, ...]
    status: str


@dataclass(frozen=True, slots=True)
class LaneTickOutcome:
    lane_key: str
    stage: str
    action: str
    tier0_reason: str | None = None
    system1_verdict: System1Verdict | None = None
    blind_verdict: BlindCheckVerdict | None = None
    inbox_item_id: str | None = None
    freshness_suppressed: bool = False


def compute_incident_id(
    *,
    run_id: str,
    lane_key: str,
    incarnation_id: str,
    host_verified_progress_seq: int,
) -> str:
    return domain_sha256(
        INCIDENT_ID_DOMAIN,
        {
            "host_verified_progress_seq": host_verified_progress_seq,
            "incarnation_id": incarnation_id,
            "lane_key": lane_key,
            "run_id": run_id,
        },
    )


def _clock_monotonic_us(clock: ClockPort) -> int:
    return read_monotonic_us(clock)


def _parse_run_target_scope(run_row: Mapping[str, Any]) -> EffectiveTargetScope:
    try:
        parsed = json.loads(str(run_row["effective_target_scope_json"]))
    except (TypeError, ValueError) as exc:
        raise WorkflowPolicyError(
            _ERR_INVALID_SCOPE, f"Corrupt effective_target_scope_json: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise WorkflowPolicyError(_ERR_INVALID_SCOPE, "effective_target_scope_json must be an object")
    selector = parsed.get("target_selector")
    if selector not in ("launched_targets", "bound_targets"):
        raise WorkflowPolicyError(_ERR_INVALID_SCOPE, f"Invalid target_selector: {selector!r}")
    bound_raw = parsed.get("bound_targets", [])
    if not isinstance(bound_raw, list) or any(type(x) is not str for x in bound_raw):
        raise WorkflowPolicyError(_ERR_INVALID_SCOPE, "bound_targets must be list[str]")
    allow_remote = parsed.get("allow_remote_workers", False)
    if type(allow_remote) is not bool:
        raise WorkflowPolicyError(_ERR_INVALID_SCOPE, "allow_remote_workers must be bool")
    return EffectiveTargetScope(
        target_selector=selector,
        bound_targets=tuple(bound_raw),
        allow_remote_workers=allow_remote,
    )


def _lane_in_target_scope(snap: TrustedLaneMetrics, scope: EffectiveTargetScope) -> bool:
    if not scope.allow_remote_workers and snap.remote_worker != "local":
        return False
    if scope.target_selector == "bound_targets" and snap.lane_key not in scope.bound_targets:
        return False
    return True


def _persist_supervision_run_in_tx(
    conn: Any,
    *,
    plan: CompiledSupervisionPlan,
    grant: WorkflowRunLeaseGrant,
    lease_caps: Mapping[str, Any],
    scope: EffectiveTargetScope,
    started_by: str,
    started_by_role: OwnerRoleLiteral,
    now_wall_us: int,
    max_route_spend_microusd: int | None = None,
) -> None:
    from oc_workflow.quota_ledger import (
        compute_signed_lease_spend_ceiling,
        resolve_admitted_max_route_spend_microusd,
    )

    persisted_caps = dict(lease_caps)
    signed_grant_caps = {
        "blind_check_caps": json.loads(grant.blind_check_caps_json),
        "decisions_caps": json.loads(grant.decisions_caps_json),
    }
    approved_ceiling = compute_signed_lease_spend_ceiling(
        route_kind=grant.route_kind,
        autonomy=grant.autonomy,
        lease_caps=signed_grant_caps,
    )
    resolved_route_spend = resolve_admitted_max_route_spend_microusd(
        explicit_cap=max_route_spend_microusd,
        lease_caps=persisted_caps,
        approved_ceiling=approved_ceiling,
    )
    persisted_caps["max_route_spend_microusd"] = resolved_route_spend
    lock_json = canonical_json_str(plan.to_lock_dict())
    provenance = "built-in" if plan.workflow_id.startswith("builtin/") else "operator-authored"
    conn.execute(
        """
        INSERT OR IGNORE INTO workflow_spec_snapshots (
            workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
            semantics_version, route_kind, source_provenance, plan_json, created_at_us
        ) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)
        """,
        (
            plan.workflow_plan_digest,
            plan.spec_digest,
            plan.workflow_id,
            plan.semantics_version,
            plan.route_kind,
            provenance,
            lock_json,
            now_wall_us,
        ),
    )
    conn.execute(
        """
        INSERT INTO workflow_runs (
            run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
            mode, route_kind, semantics_version, status, pause_reasons_json,
            autonomy, is_exclusive, state_version, state_json, run_parameters_json,
            run_parameters_digest, lease_request_id, grant_generation,
            lease_expires_at_us, lease_boot_id, lease_boottime_expires_at_us,
            effective_target_scope_json, lease_caps_json, max_route_spend_microusd,
            cumulative_usage_json,
            owner_principal, owner_role, started_by, started_by_role,
            survives_restart, last_event_seq, last_tick_at_us, paused_at_us,
            created_at_us, updated_at_us
        ) VALUES (
            ?, ?, ?, ?, ?,
            'fleet_supervisor', ?, ?, 'running', '[]',
            ?, ?, 1, '{}', '{}',
            ?, ?, ?,
            ?, ?, ?,
            ?, ?, ?,
            '{}',
            ?, ?, ?, ?,
            1, 0, NULL, NULL,
            ?, ?
        )
        """,
        (
            grant.run_id,
            plan.workflow_id,
            plan.spec_digest,
            plan.workflow_plan_digest,
            grant.instance_name,
            plan.route_kind,
            plan.semantics_version,
            plan.spec.autonomy,
            1 if plan.spec.autonomy != "observe_only" else 0,
            grant.run_parameters_digest,
            grant.lease_request_id,
            grant.grant_generation,
            grant.expires_at_us,
            grant.boot_id,
            grant.boottime_expires_at_us,
            canonical_json_str(scope.to_canonical_dict()),
            canonical_json_str(persisted_caps),
            resolved_route_spend,
            grant.owner_principal,
            grant.owner_role,
            started_by,
            started_by_role,
            now_wall_us,
            now_wall_us,
        ),
    )
    append_workflow_event_in_tx(
        conn,
        run_id=grant.run_id,
        event_type="supervision_run_admitted",
        payload={
            "grant_generation": grant.grant_generation,
            "is_metered": plan.is_metered,
            "workflow_id": plan.workflow_id,
        },
        now_us=now_wall_us,
    )
    append_audit_log_in_tx(
        conn,
        actor=grant.owner_principal,
        action="supervision_run_admitted",
        target=grant.run_id,
        outcome="running",
        detail={
            "is_metered": plan.is_metered,
            "route_kind": plan.route_kind,
            "workflow_id": plan.workflow_id,
        },
        now_us=now_wall_us,
    )


def admit_supervision_run(
    *,
    store: WorkflowStore,
    lease_port: WorkflowLeasePort,
    clock: ClockPort,
    plan: CompiledSupervisionPlan,
    run_id: str,
    instance_name: str,
    owner_principal: str,
    owner_role: OwnerRoleLiteral,
    requested_ttl_us: int,
    target_scope: EffectiveTargetScope | None = None,
    orchestrator_target: OrchestratorTarget | None = None,
    operator_session: OperatorSession | None = None,
    display_confirmation: OperatorDisplayConfirmation | None = None,
) -> AdmittedSupervisionRun:
    """Admit a Wave 2A/3A mode='supervision' run with strict $0 auto vs Tier-A lease enforcement."""
    if degraded_marker_present_or_unsafe(store.state_dir, _DEGRADED_MARKER):
        raise WorkflowDegradedError(_ERR_DEGRADED_HALT, _MSG_STORE_DEGRADED)
    validate_opaque_id(run_id, label="run_id")
    validate_opaque_id(instance_name, label="instance_name")
    validate_opaque_id(owner_principal, label="owner_principal")
    require_strict_int(requested_ttl_us, label="requested_ttl_us", min_value=1)
    scope = plan.spec.scope if target_scope is None else target_scope
    lease_req = plan.build_lease_request(
        run_id=run_id,
        instance_name=instance_name,
        owner_principal=owner_principal,
        owner_role=owner_role,
        requested_ttl_us=requested_ttl_us,
        target_scope=scope,
        orchestrator_target=orchestrator_target,
    )
    boot_before_us, now_wall_us, _, current_boot_id = read_clock_bracket(clock)
    requires_tier_a = (
        plan.spec.autonomy != "observe_only"
        or plan.is_metered
        or plan.spec.excerpt_disclosure.mode != "none"
    )
    if requires_tier_a and (operator_session is None or display_confirmation is None):
        raise WorkflowAuthError(
            ERR_METERED_AUTO_ADMIT_FORBIDDEN,
            "Metered or excerpt-disclosing supervision runs require explicit Tier-A operator approval",
        )
    actor_role = Role.OPERATOR if owner_role == "operator" else Role.ORCHESTRATOR
    actor = Principal(
        role=Role.OPERATOR if operator_session is not None else actor_role,
        identifier=(
            operator_session.principal_id if operator_session is not None else owner_principal
        ),
        channel="local_cli_attended" if operator_session is not None else "host_internal",
    )
    lease_caps: dict[str, Any] = {
        "blind_check_caps": {"max_spend_microusd": plan.spec.limits.max_blind_check_spend_microusd},
        "decisions_caps": {
            "max_calls_per_hour": plan.spec.limits.max_decisions_calls_per_hour,
            "max_spend_microusd": plan.spec.limits.max_decisions_spend_microusd,
        },
        "lane_caps": {"max_review_rounds": 0, "max_spawns": 0, "max_turns": 0},
        "nudge_caps": json.loads(lease_req.nudge_caps_json),
    }
    if plan.semantics_version == "wave3-supervision-v1":
        lease_caps["orchestrator_wake_caps"] = json.loads(lease_req.orchestrator_wake_caps_json)
    with store.write_tx() as conn:
        if operator_session is not None and display_confirmation is not None:
            operator_session.require_operator()
            grant = lease_port.mint_operator_lease(
                conn,
                actor,
                lease_req,
                display_confirmation=display_confirmation,
                now_us=now_wall_us,
                boottime_us=boot_before_us,
                boot_id=current_boot_id,
            )
            started_by: OwnerRoleLiteral = "operator"
        else:
            grant = lease_port.mint_auto_observer_lease(
                conn,
                actor,
                lease_req,
                now_wall_us,
                boottime_us=boot_before_us,
                boot_id=current_boot_id,
            )
            started_by = owner_role
        _persist_supervision_run_in_tx(
            conn,
            plan=plan,
            grant=grant,
            lease_caps=lease_caps,
            scope=scope,
            started_by=actor.identifier,
            started_by_role=started_by,
            now_wall_us=now_wall_us,
        )
    return AdmittedSupervisionRun(run_id=grant.run_id, grant=grant, plan=plan)


def ensure_builtin_supervisor_running(
    *,
    store: WorkflowStore,
    lease_port: WorkflowLeasePort,
    clock: ClockPort,
    actor: Principal,
    instance_name: str = "default",
    requested_ttl_us: int = 86_400 * 1_000_000,
    model_catalog: SupervisionModelCatalogPort | None = None,
) -> AdmittedSupervisionRun | None:
    """Ensure a $0 offline builtin/firstmate-supervisor run is active under current boot_id."""
    if not isinstance(actor, Principal) or actor.role not in (Role.OPERATOR, Role.ORCHESTRATOR):
        raise WorkflowAuthError("UNSUPPORTED_ROLE", "ensure_builtin_supervisor_running requires operator/orchestrator")
    validate_opaque_id(actor.identifier, label="actor.identifier")
    if degraded_marker_present_or_unsafe(store.state_dir, _DEGRADED_MARKER):
        return None
    _, now_wall_us, now_boot_us, current_boot_id = read_clock_bracket(clock)
    plan = compile_builtin_firstmate_supervisor(model_catalog)
    with store.read_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM workflow_runs
             WHERE workflow_id = ? AND status = 'running'
             ORDER BY created_at_us DESC
            """,
            (BUILTIN_FIRSTMATE_SUPERVISOR_ID,),
        ).fetchall()
    for row in rows:
        exp = persisted_lease_expiry_reason(
            row, wall_us=now_wall_us, boottime_us=now_boot_us, boot_id=current_boot_id, require_boottime=True
        )
        if exp is None:
            getter = getattr(lease_port, "get_grant", None)
            grant = getter(str(row["run_id"])) if callable(getter) else None
            if grant is not None and not grant.revoked:
                return AdmittedSupervisionRun(run_id=str(row["run_id"]), grant=grant, plan=plan)
    fresh_run_id = f"sup_builtin_{secrets.token_hex(8)}"
    owner_role: OwnerRoleLiteral = "operator" if actor.role == Role.OPERATOR else "orchestrator"
    return admit_supervision_run(
        store=store,
        lease_port=lease_port,
        clock=clock,
        plan=plan,
        run_id=fresh_run_id,
        instance_name=instance_name,
        owner_principal=actor.identifier,
        owner_role=owner_role,
        requested_ttl_us=requested_ttl_us,
    )


def reconcile_supervision_dispatch(
    *,
    store: WorkflowStore,
    operator_session: OperatorSession,
    run_id: str,
    quota_ledger: QuotaLedgerPort,
    clock: ClockPort,
) -> SupervisionReconcileResult:
    """Operator reconciliation for crash-abandoned uncertain dispatches and pending settlements."""
    operator_session.require_operator()
    if degraded_marker_present_or_unsafe(store.state_dir, _DEGRADED_MARKER):
        raise WorkflowDegradedError(_ERR_DEGRADED_HALT, _MSG_STORE_DEGRADED)
    validate_opaque_id(run_id, label="run_id")
    now_wall_us = clock.wall_us()

    # Repair any settled/settled_unknown_outcome rows whose ledger settlement is still pending (G-P3-2).
    retry_pending_settlements(
        store, run_id=run_id, quota_ledger=quota_ledger, now_wall_us=now_wall_us
    )

    with store.read_conn() as conn:
        uncertain_rows = conn.execute(
            """
            SELECT dispatch_id, call_kind, reservation_id, reserved_microusd
              FROM supervision_dispatch_log
             WHERE run_id = ? AND status = 'uncertain'
             ORDER BY created_at_us ASC
            """,
            (run_id,),
        ).fetchall()
    settled_ids: list[tuple[str, Literal["system1", "blind_check"], int]] = []
    for row in uncertain_rows:
        res_id = row["reservation_id"]
        amt = int(row["reserved_microusd"])
        if res_id is not None:
            quota_ledger.settle(str(res_id), actual_cost_microusd=amt)
        ck: Literal["system1", "blind_check"] = (
            "system1" if str(row["call_kind"]) == "system1" else "blind_check"
        )
        settled_ids.append((str(row["dispatch_id"]), ck, amt))

    with store.write_tx() as conn:
        run = conn.execute("SELECT * FROM workflow_runs WHERE run_id = ?", (run_id,)).fetchone()
        if run is None:
            raise WorkflowSchemaError("UNKNOWN_RUN", f"Unknown run_id {run_id!r}")
        for dispatch_id, ck, amt in settled_ids:
            commit_supervision_dispatch_settlement_in_tx(
                conn,
                dispatch_id=dispatch_id,
                run_id=run_id,
                call_kind=ck,
                final_status="settled_unknown_outcome",
                reserved_microusd=amt,
                billed_cost=amt,
                settlement_status="settled",
                now_wall_us=now_wall_us,
            )
        still_pending = conn.execute(
            """
            SELECT 1 FROM supervision_dispatch_log
             WHERE run_id = ?
               AND (status IN ('in_flight', 'uncertain') OR settlement_status = 'pending')
             LIMIT 1
            """,
            (run_id,),
        ).fetchone()
        reasons = json.loads(str(run["pause_reasons_json"]))
        run_status = str(run["status"])
        if still_pending is None:
            remaining = sorted(r for r in reasons if r != _REASON_SUPERVISION_DISPATCH_RECONCILE)
            if run_status == "paused" and not remaining:
                remaining = ["lease_reconfirm_required"]
        else:
            remaining = sorted(set(reasons))
        # Never bypass Option A resume path: keep paused runs paused until explicit batch/operator resume (S-P3-5).
        conn.execute(
            """
            UPDATE workflow_runs
               SET pause_reasons_json = ?,
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
            """,
            (canonical_json_str(remaining), now_wall_us, run_id),
        )
        total_settled = sum(amt for _, _, amt in settled_ids)
        append_workflow_event_in_tx(
            conn,
            run_id=run_id,
            event_type="supervision_dispatch_reconciled",
            payload={
                "operator_id": operator_session.principal_id,
                "remaining_reasons": remaining,
                "settled_count": len(settled_ids),
                "total_settled_microusd": total_settled,
            },
            now_us=now_wall_us,
        )
        append_audit_log_in_tx(
            conn,
            actor=operator_session.principal_id,
            action="supervision_dispatch_reconciled",
            target=run_id,
            outcome=run_status,
            detail={
                "remaining_pause_reasons": remaining,
                "settled_dispatch_count": len(settled_ids),
                "total_settled_microusd": total_settled,
            },
            now_us=now_wall_us,
        )
    return SupervisionReconcileResult(
        run_id=run_id,
        settled_dispatch_count=len(settled_ids),
        total_settled_microusd=sum(amt for _, _, amt in settled_ids),
        remaining_pause_reasons=tuple(remaining),
        status=run_status,
    )


class ObserveOnlySupervisor:
    """Host-side Wave 2A observe_only supervision tick engine."""

    def __init__(
        self,
        *,
        plan: CompiledSupervisionPlan,
        run_id: str,
        store: WorkflowStore,
        clock: ClockPort,
        lease_port: WorkflowLeasePort,
        metrics: HostMetricsAggregator,
        quota_ledger: QuotaLedgerPort,
        model_catalog: SupervisionModelCatalogPort | None = None,
        evaluator: DecisionsEvaluatorPort | None = None,
        verifier: BlindVerifierPort | None = None,
        canary_scanner: OverlapCanaryScannerPort | None = None,
        human_input_lease_checker: Callable[[str], bool] | None = None,
        lane_excerpt_provider: Callable[[str], tuple[str, ExcerptSource] | None] | None = None,
    ) -> None:
        self._plan = plan
        self._run_id = run_id
        self._store = store
        self._clock = clock
        self._lease_port = lease_port
        self._metrics = metrics
        self._quota_ledger = quota_ledger
        self._catalog = build_wave2a_offline_catalog() if model_catalog is None else model_catalog
        self._evaluator = LocalRulesV1Evaluator() if evaluator is None else evaluator
        self._verifier = SyntheticBlindVerifier() if verifier is None else verifier
        self._canary_scanner = SimpleOverlapCanaryScanner() if canary_scanner is None else canary_scanner
        self._human_lease_checker = (
            (lambda _lane: False) if human_input_lease_checker is None else human_input_lease_checker
        )
        self._excerpt_provider = lane_excerpt_provider
        self._nudge_port: WorkflowNudgePort | None = None
        self._signal_port: OrchestratorSignalPort | None = None
        self._subtree_authorizer: OrchestratorSubtreeAuthorizerPort | None = None
        self._orchestrator_target: OrchestratorTarget | None = None
        self._enable_drift_alerts = plan.spec.autonomy != "observe_only"
        self._fenced_local = False
        self._human_lease_suspend_start_boot_us: dict[str, int] = {}
        _, init_wall_us, init_boot_us, init_boot_id = read_clock_bracket(clock)
        self._throttler = CoalescedThrottler(
            plan=plan,
            store=store,
            run_id=run_id,
            boot_id=init_boot_id,
            now_wall_us=init_wall_us,
            now_boottime_us=init_boot_us,
        )
        self._fault_coalescer = CorrelatedFaultCoalescer()
        self._s1_call_timestamps: deque[int] = deque()
        self._restore_s1_hourly_window(
            boot_id=init_boot_id, now_wall_us=init_wall_us, now_boot_us=init_boot_us
        )
        self._canary_hit_timestamps: dict[str, deque[int]] = {}
        self._canary_suppressed_incarnations: set[tuple[str, str]] = set()
        self._last_s1_alert_scores: dict[str, float] = {}
        self._notified_budget_exhausted: set[str] = set()
        self._notified_ledger_unavailable: set[str] = set()
        self._dropped_inbox_dedupe_keys: set[str] = set()
        self._audited_out_of_scope_lanes: set[tuple[str, str]] = set()

    def configure_wave3_live_actions(
        self,
        *,
        nudge_port: WorkflowNudgePort | None = None,
        signal_port: OrchestratorSignalPort | None = None,
        subtree_authorizer: OrchestratorSubtreeAuthorizerPort | None = None,
        orchestrator_target: OrchestratorTarget | None = None,
        enable_drift_alerts: bool = False,
    ) -> "ObserveOnlySupervisor":
        """Bind Wave 3A live nudge/wake ports, subtree authorizer, local-first revoke hook, and drift alerts."""
        self._nudge_port = nudge_port
        self._signal_port = signal_port
        self._subtree_authorizer = subtree_authorizer
        self._orchestrator_target = orchestrator_target
        self._enable_drift_alerts = enable_drift_alerts or self._plan.spec.autonomy != "observe_only"
        register_hook = getattr(self._lease_port, "register_supervision_revocation_hook", None)
        if callable(register_hook):
            try:
                register_hook(self._run_id, self._handle_local_first_revocation, accepts_conn=True)
            except TypeError:
                register_hook(self._run_id, self._handle_local_first_revocation)
        return self

    def _handle_local_first_revocation(
        self, run_id: str, reason: str, conn: sqlite3.Connection | None = None
    ) -> None:
        self.fence_local()
        errors: list[str] = []
        if self._nudge_port is not None:
            try:
                self._nudge_port.revoke_run_edges(run_id, reason=reason)
            except Exception as exc:
                errors.append(f"nudge_port_revoke_failed:{type(exc).__name__}")
        if self._signal_port is not None:
            try:
                self._signal_port.revoke_run_signals(run_id, reason=reason)
            except Exception as exc:
                errors.append(f"signal_port_revoke_failed:{type(exc).__name__}")
        if errors:
            with suppress(Exception):
                self._upsert_tier_b_item(
                    kind="advisory",
                    severity="high",
                    dedupe_key=f"incomplete_revocation:{run_id}",
                    lane_key="run",
                    target_addr="run",
                    target_incarnation_id="run",
                    title=f"Incomplete revocation on {run_id}",
                    summary_md=f"Local-first revocation failed on port cancel: {', '.join(errors)}.",
                    evidence={"errors": errors, "reason": reason, "run_id": run_id},
                    now_wall_us=self._clock.wall_us(),
                    allow_displace_lower_severity=True,
                    conn=conn,
                )

    def fence_local(self) -> None:
        """Immediately latch the in-memory local deny fence for this supervisor instance."""
        self._fenced_local = True

    @classmethod
    def for_production(
        cls,
        *,
        human_input_lease_checker: Callable[[str], bool] | None,
        **kwargs: Any,
    ) -> "ObserveOnlySupervisor":
        """Production constructor requiring an explicit human_input_lease_checker."""
        if human_input_lease_checker is None or not callable(human_input_lease_checker):
            raise WorkflowPolicyError(
                "HUMAN_LEASE_CHECKER_REQUIRED",
                "ObserveOnlySupervisor.for_production requires an explicit human_input_lease_checker",
            )
        return cls(human_input_lease_checker=human_input_lease_checker, **kwargs)

    def _restore_s1_hourly_window(
        self, *, boot_id: str, now_wall_us: int, now_boot_us: int
    ) -> None:
        with self._store.read_conn() as conn:
            rows = conn.execute(
                """
                SELECT created_at_us FROM supervision_dispatch_log
                 WHERE run_id = ?
                   AND boot_id = ?
                   AND call_kind = 'system1'
                   AND status != 'rejected_quota'
                   AND created_at_us > ?
                 ORDER BY created_at_us ASC
                """,
                (self._run_id, boot_id, now_wall_us - _HOUR_US),
            ).fetchall()
        for row in rows:
            age_us = max(0, now_wall_us - int(row["created_at_us"]))
            self._s1_call_timestamps.append(max(0, now_boot_us - age_us))

    @property
    def throttler(self) -> CoalescedThrottler:
        return self._throttler

    @property
    def fault_coalescer(self) -> CorrelatedFaultCoalescer:
        return self._fault_coalescer

    def _verify_active_run_lease(self) -> dict[str, Any]:
        if self._fenced_local:
            raise WorkflowLeaseError(
                "SUPERVISION_LOCAL_FENCE", f"Supervision run {self._run_id!r} is locally fenced"
            )
        if degraded_marker_present_or_unsafe(self._store.state_dir, _DEGRADED_MARKER):
            raise WorkflowDegradedError(_ERR_DEGRADED_HALT, _MSG_STORE_DEGRADED)
        _, now_wall_us, now_boot_us, current_boot_id = read_clock_bracket(self._clock)
        with self._store.read_conn() as conn:
            run = conn.execute(
                "SELECT * FROM workflow_runs WHERE run_id = ?", (self._run_id,)
            ).fetchone()
            # A running row's pause_reasons_json is exactly '[]' (workflow_runs CHECK uses equality
            # for non-paused rows), so a supervision_dispatch_reconcile pause always stops here.
            if run is None or str(run["status"]) != "running":
                raise WorkflowLeaseError("RUN_NOT_RUNNING", f"Supervision run {self._run_id!r} is not running")
            self._lease_port.verify_active_lease(
                conn,
                run_id=self._run_id,
                grant_generation=int(run["grant_generation"]),
                expected_plan_digest=self._plan.workflow_plan_digest,
                expected_spec_digest=self._plan.spec_digest,
                expected_route_kind=self._plan.route_kind,
                expected_semantics_version=self._plan.semantics_version,
                expected_instance_name=str(run["instance_name"]),
                expected_run_parameters_digest=str(run["run_parameters_digest"]),
                now_us=now_wall_us,
                boottime_us=now_boot_us,
                boot_id=current_boot_id,
            )
            return dict(run)

    def _select_pool_route(
        self, pool: RoleRoutePool, *, call_kind: Literal["system1", "blind_check"]
    ) -> tuple[
        Literal["ok", "budget_exhausted", "ledger_unavailable"],
        RoutePoolEntry | None,
        ModelCatalogEntry | None,
    ]:
        """Host-selected coupled (route_id, reasoning_effort) failover across pool."""
        saw_ledger_error = False
        min_unit = (
            self._plan.min_decisions_unit_cost_microusd
            if call_kind == "system1"
            else self._plan.min_blind_check_unit_cost_microusd
        )
        for entry in pool.entries:
            cat = self._catalog.get_route(entry.route_id)
            if cat is None:
                continue
            if cat.egress_kind == "local_offline":
                return "ok", entry, cat
            needed = max(1, cat.estimated_unit_cost_microusd, min_unit)
            if not run_has_lease_spend_headroom(
                self._store, run_id=self._run_id, call_kind=call_kind, needed_microusd=needed
            ):
                continue
            try:
                if self._quota_ledger.has_headroom(entry.route_id, needed):
                    return "ok", entry, cat
            except Exception:
                saw_ledger_error = True
                continue
        if saw_ledger_error:
            return "ledger_unavailable", None, None
        return "budget_exhausted", None, None

    def _displace_lower_severity_inbox_item_in_tx(
        self, conn: Any, *, new_severity: str, now_wall_us: int
    ) -> bool:
        new_rank = _SEVERITY_RANK.get(new_severity, 0)
        victim = conn.execute(
            """
            SELECT item_id, severity FROM human_inbox_items
             WHERE workflow_run_id = ?
               AND status = 'open'
               AND kind = 'advisory'
               AND (CASE severity WHEN 'low' THEN 0 WHEN 'normal' THEN 1 WHEN 'high' THEN 2 ELSE 3 END) < ?
             ORDER BY (CASE severity WHEN 'low' THEN 0 WHEN 'normal' THEN 1 WHEN 'high' THEN 2 ELSE 3 END) ASC,
                      created_at_us ASC
             LIMIT 1
            """,
            (self._run_id, new_rank),
        ).fetchone()
        if victim is None:
            return False
        victim_id = str(victim["item_id"])
        conn.execute(
            """
            UPDATE human_inbox_items
               SET status = 'superseded', updated_at_us = ?
             WHERE item_id = ?
            """,
            (now_wall_us, victim_id),
        )
        append_audit_log_in_tx(
            conn,
            actor=_ACTOR_SUPERVISOR,
            action="supervision_inbox_item_displaced",
            target=f"{self._run_id}:{victim_id}",
            outcome="superseded",
            detail={
                "displaced_item_id": victim_id,
                "displaced_severity": str(victim["severity"]),
                "new_severity": new_severity,
            },
            now_us=now_wall_us,
        )
        return True

    def _notify_budget_exhausted(
        self, *, call_kind: Literal["system1", "blind_check"], now_wall_us: int
    ) -> str | None:
        if call_kind in self._notified_budget_exhausted:
            return None
        dedupe_key = f"budget_exhausted:{call_kind}"
        item_id = self._upsert_tier_b_item(
            kind="budget_exhausted",
            severity="high",
            dedupe_key=dedupe_key,
            lane_key=None,
            target_addr=None,
            target_incarnation_id=None,
            title=f"Supervision {call_kind} budget exhausted",
            summary_md=(
                f"Spend or route budget for `{call_kind}` is exhausted; "
                "Tier-0 deterministic backstops remain active."
            ),
            evidence={"call_kind": call_kind},
            now_wall_us=now_wall_us,
            allow_displace_lower_severity=True,
        )
        if item_id is not None:
            with self._store.write_tx() as conn:
                append_audit_log_in_tx(
                    conn,
                    actor=_ACTOR_SUPERVISOR,
                    action="supervision_budget_exhausted",
                    target=f"{self._run_id}:{call_kind}",
                    outcome="budget_exhausted",
                    detail={"call_kind": call_kind, "inbox_item_id": item_id},
                    now_us=now_wall_us,
                )
            self._notified_budget_exhausted.add(call_kind)
        return item_id

    def _notify_ledger_unavailable(
        self,
        *,
        call_kind: Literal["system1", "blind_check"],
        reason: str,
        now_wall_us: int,
    ) -> str | None:
        if call_kind in self._notified_ledger_unavailable:
            return None
        dedupe_key = f"ledger_unavailable:{call_kind}"
        item_id = self._upsert_tier_b_item(
            kind="advisory",
            severity="high",
            dedupe_key=dedupe_key,
            lane_key=None,
            target_addr=None,
            target_incarnation_id=None,
            title=f"Supervision {call_kind} quota ledger unavailable",
            summary_md=(
                f"Quota ledger failed (`{reason}`) for `{call_kind}`; "
                "metered calls abstained while Tier-0 deterministic backstops remain active."
            ),
            evidence={"call_kind": call_kind, "reason": reason},
            now_wall_us=now_wall_us,
            allow_displace_lower_severity=True,
        )
        if item_id is not None:
            with self._store.write_tx() as conn:
                append_audit_log_in_tx(
                    conn,
                    actor=_ACTOR_SUPERVISOR,
                    action="supervision_ledger_unavailable",
                    target=f"{self._run_id}:{call_kind}",
                    outcome="ledger_unavailable",
                    detail={"call_kind": call_kind, "inbox_item_id": item_id, "reason": reason},
                    now_us=now_wall_us,
                )
            self._notified_ledger_unavailable.add(call_kind)
        return item_id

    def _recover_exhaustion_or_ledger_notices(
        self, *, call_kind: Literal["system1", "blind_check"], now_wall_us: int
    ) -> None:
        budget_latched = call_kind in self._notified_budget_exhausted
        ledger_latched = call_kind in self._notified_ledger_unavailable
        budget_key = f"budget_exhausted:{call_kind}"
        ledger_key = f"ledger_unavailable:{call_kind}"
        with self._store.read_conn() as conn:
            open_rows = conn.execute(
                """
                SELECT dedupe_key FROM human_inbox_items
                 WHERE workflow_run_id = ?
                   AND status = 'open'
                   AND dedupe_key IN (?, ?)
                """,
                (self._run_id, budget_key, ledger_key),
            ).fetchall()
        open_keys = {str(r["dedupe_key"]) for r in open_rows}
        if not (budget_latched or ledger_latched or open_keys):
            return
        with self._store.write_tx() as conn:
            for key, is_latched, audit_action in (
                (budget_key, budget_latched, "supervision_budget_recovered"),
                (ledger_key, ledger_latched, "supervision_ledger_recovered"),
            ):
                if not (is_latched or key in open_keys):
                    continue
                cur = conn.execute(
                    """
                    UPDATE human_inbox_items
                       SET status = 'auto_resolved',
                           updated_at_us = ?
                     WHERE workflow_run_id = ?
                       AND dedupe_key = ?
                       AND status = 'open'
                    """,
                    (now_wall_us, self._run_id, key),
                )
                append_audit_log_in_tx(
                    conn,
                    actor=_ACTOR_SUPERVISOR,
                    action=audit_action,
                    target=f"{self._run_id}:{call_kind}",
                    outcome="auto_resolved",
                    detail={"call_kind": call_kind, "resolved_count": cur.rowcount},
                    now_us=now_wall_us,
                )
        self._notified_budget_exhausted.discard(call_kind)
        self._notified_ledger_unavailable.discard(call_kind)

    def _update_existing_tier_b_item_in_tx(
        self,
        conn: Any,
        existing: Mapping[str, Any],
        *,
        content_digest: str,
        review_pin: str,
        severity: str,
        title: str,
        summary_md: str,
        evidence_json: str,
        now_wall_us: int,
    ) -> str:
        item_id = str(existing["item_id"])
        if (
            str(existing["content_digest"]) != content_digest
            or str(existing["severity"]) != severity
        ):
            conn.execute(
                """
                UPDATE human_inbox_items
                   SET item_revision = item_revision + 1,
                       content_digest = ?,
                       review_pin_v2_sha256 = ?,
                       severity = ?,
                       title = ?,
                       summary_md = ?,
                       evidence_json = ?,
                       updated_at_us = ?
                 WHERE item_id = ?
                """,
                (
                    content_digest,
                    review_pin,
                    severity,
                    title,
                    summary_md,
                    evidence_json,
                    now_wall_us,
                    item_id,
                ),
            )
        return item_id

    def _insert_or_drop_tier_b_item_in_tx(
        self,
        conn: Any,
        *,
        params: Mapping[str, Any],
    ) -> tuple[str | None, bool]:
        open_cnt_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM human_inbox_items WHERE workflow_run_id = ? AND status = 'open'",
            (self._run_id,),
        ).fetchone()
        open_cnt = int(open_cnt_row["cnt"]) if open_cnt_row is not None else 0
        dedupe_key = str(params["dedupe_key"])
        if open_cnt >= self._plan.spec.limits.max_open_inbox_items and not (
            params["allow_displace_lower_severity"]
            and self._displace_lower_severity_inbox_item_in_tx(
                conn,
                new_severity=str(params["severity"]),
                now_wall_us=int(params["now_wall_us"]),
            )
        ):
            if dedupe_key not in self._dropped_inbox_dedupe_keys:
                append_audit_log_in_tx(
                    conn,
                    actor=_ACTOR_SUPERVISOR,
                    action="supervision_inbox_cap_dropped",
                    target=f"{self._run_id}:{params['lane_key'] or 'fleet'}",
                    outcome="dropped",
                    detail={
                        "dedupe_key": dedupe_key,
                        "kind": params["kind"],
                        "open_count": open_cnt,
                    },
                    now_us=int(params["now_wall_us"]),
                )
            return None, True
        item_id = f"sup_inbox_{secrets.token_hex(12)}"
        conn.execute(
            """
            INSERT INTO human_inbox_items (
                item_id, item_revision, content_digest, review_pin_v2_sha256,
                kind, severity, priority_rank, owner_scope, source_kind, source_id,
                source_label, lane_paused, awakeable_ref, status, workflow_run_id,
                lane_key, step_id, target_addr, target_incarnation_id, thread_id,
                title, summary_md, evidence_json, actions_json, dedupe_key,
                created_at_us, updated_at_us, audience_role
            ) VALUES (
                ?, 1, ?, ?,
                ?, ?, 50, ?, 'supervision_escalation', ?,
                'built-in', 0, NULL, 'open', ?,
                ?, NULL, ?, ?, NULL,
                ?, ?, ?, ?, ?,
                ?, ?, 'operator_only'
            )
            """,
            (
                item_id,
                params["content_digest"],
                params["review_pin"],
                params["kind"],
                params["severity"],
                f"run:{self._run_id}",
                self._plan.workflow_id,
                self._run_id,
                params["lane_key"],
                params["target_addr"],
                params["target_incarnation_id"],
                params["title"],
                params["summary_md"],
                params["evidence_json"],
                params["actions_json"],
                dedupe_key,
                params["now_wall_us"],
                params["now_wall_us"],
            ),
        )
        return item_id, False

    def _upsert_tier_b_item(
        self,
        *,
        kind: Literal["stuck_lane_escalation", "advisory", "budget_exhausted"],
        severity: Literal["low", "normal", "high", "critical"],
        dedupe_key: str,
        lane_key: str | None,
        target_addr: str | None,
        target_incarnation_id: str | None,
        title: str,
        summary_md: str,
        evidence: Mapping[str, Any],
        now_wall_us: int,
        allow_displace_lower_severity: bool = False,
        conn: sqlite3.Connection | None = None,
    ) -> str | None:
        evidence_json = canonical_json_str(dict(evidence))
        actions_json = canonical_json_str(["acknowledge", "dismiss"])
        content_digest = hashlib.sha256(
            canonical_json_str({"evidence": evidence_json, "summary": summary_md, "title": title}).encode(
                "utf-8"
            )
        ).hexdigest()
        review_pin = hashlib.sha256(
            f"supervision:{self._run_id}:{dedupe_key}:{content_digest}".encode("utf-8")
        ).hexdigest()
        tx_cm = nullcontext(conn) if conn is not None else self._store.write_tx()
        with tx_cm as tx_conn:
            conn = tx_conn
            existing = conn.execute(
                """
                SELECT item_id, content_digest, severity FROM human_inbox_items
                 WHERE workflow_run_id = ? AND dedupe_key = ? AND status = 'open'
                 LIMIT 1
                """,
                (self._run_id, dedupe_key),
            ).fetchone()
            if existing is not None:
                result_item_id: str | None = self._update_existing_tier_b_item_in_tx(
                    conn,
                    existing,
                    content_digest=content_digest,
                    review_pin=review_pin,
                    severity=severity,
                    title=title,
                    summary_md=summary_md,
                    evidence_json=evidence_json,
                    now_wall_us=now_wall_us,
                )
                was_dropped = False
            else:
                result_item_id, was_dropped = self._insert_or_drop_tier_b_item_in_tx(
                    conn,
                    params={
                        "actions_json": actions_json,
                        "allow_displace_lower_severity": allow_displace_lower_severity,
                        "content_digest": content_digest,
                        "dedupe_key": dedupe_key,
                        "evidence_json": evidence_json,
                        "kind": kind,
                        "lane_key": lane_key,
                        "now_wall_us": now_wall_us,
                        "review_pin": review_pin,
                        "severity": severity,
                        "summary_md": summary_md,
                        "target_addr": target_addr,
                        "target_incarnation_id": target_incarnation_id,
                        "title": title,
                    },
                )
        if was_dropped:
            self._dropped_inbox_dedupe_keys.add(dedupe_key)
        else:
            self._dropped_inbox_dedupe_keys.discard(dedupe_key)
        return result_item_id

    def _evaluate_hard_tier0(
        self, snapshot: TrustedLaneMetrics, *, now_mono_us: int
    ) -> tuple[str, bool] | None:
        """Stage 0A hard deterministic backstops. Returns (reason, is_coalesced_fault) or None."""
        t0 = self._plan.spec.tier0
        if snapshot.stage_elapsed_monotonic_s >= t0.max_stage_wall_s:
            return "tier0_stage_budget_exceeded", False
        if snapshot.stall_seconds >= t0.max_busy_stall_s:
            return "tier0_busy_stall", False
        cpu = snapshot.cgroup_cpu_delta_ms_per_s
        if snapshot.stall_seconds >= t0.hard_stall_s and (
            cpu is None or cpu < t0.cgroup_cpu_idle_threshold_ms_per_s
        ):
            return "tier0_hard_stall", False
        if snapshot.consecutive_broker_errors >= t0.consecutive_errors_k:
            err_cls = snapshot.last_broker_error_class or "upstream_5xx"
            n_group = self._metrics.lane_group_count(
                provider_route=snapshot.provider_route, remote_worker=snapshot.remote_worker
            )
            coalesced = self._fault_coalescer.record_fault(
                lane_key=snapshot.lane_key,
                provider_route=snapshot.provider_route,
                remote_worker=snapshot.remote_worker,
                error_class=err_cls,
                n_active_in_group=n_group,
                now_monotonic_us=now_mono_us,
            )
            return "tier0_consecutive_errors", coalesced
        if snapshot.max_repeated_failing_tool_count >= t0.repeated_tool_call_k:
            return "tier0_tool_loop", False
        return None

    def _is_ambiguous_tier0(self, snapshot: TrustedLaneMetrics) -> bool:
        """Stage 0B ambiguous gate: only invoke System-1 when ambiguous (never on healthy ticks)."""
        t0 = self._plan.spec.tier0
        if t0.ambiguous_stall_s <= snapshot.stall_seconds < t0.max_busy_stall_s:
            return True
        if 2 <= snapshot.consecutive_broker_errors < t0.consecutive_errors_k:
            return True
        if 2 <= snapshot.max_repeated_failing_tool_count < t0.repeated_tool_call_k:
            return True
        if snapshot.ping_pong_rounds >= t0.ambiguous_ping_pong_k:
            return True
        return False

    def _can_call_system1(self, now_boot_us: int, *, needed_calls: int = 1) -> bool:
        cutoff = now_boot_us - _HOUR_US
        while self._s1_call_timestamps and self._s1_call_timestamps[0] <= cutoff:
            self._s1_call_timestamps.popleft()
        return (
            len(self._s1_call_timestamps) + needed_calls
            <= self._plan.spec.limits.max_decisions_calls_per_hour
        )

    def _resolve_system1_excerpt(
        self,
        snapshot: TrustedLaneMetrics,
        *,
        route_id: str,
        use_kind: ExcerptUse,
        allow_excerpt: bool,
    ) -> tuple[str | None, ExcerptSource | None]:
        disc = self._plan.spec.excerpt_disclosure
        if (
            not allow_excerpt
            or (snapshot.lane_key, snapshot.incarnation_id) in self._canary_suppressed_incarnations
            or disc.mode != "error_excerpt"
            or route_id not in disc.allowed_routes
            or use_kind not in disc.permitted_uses
            or self._excerpt_provider is None
        ):
            return None, None
        provided = self._excerpt_provider(snapshot.lane_key)
        if provided is None or provided[1] not in disc.sources:
            return None, None
        return provided

    def _maybe_recheck_metrics_only(
        self,
        *,
        verdict: System1Verdict,
        had_excerpt: bool,
        snapshot: TrustedLaneMetrics,
        entry: RoutePoolEntry,
        cat: ModelCatalogEntry,
        use_kind: ExcerptUse,
        now_boot_us: int,
        now_wall_us: int,
    ) -> System1Verdict:
        if not (
            had_excerpt
            and verdict.kind is VerdictKind.EVALUATED
            and verdict.action_class == "none"
        ):
            return verdict
        if not self._can_call_system1(now_boot_us):
            return System1Verdict(
                kind=VerdictKind.ABSTAIN,
                route_id=entry.route_id,
                reasoning_effort=entry.reasoning_effort,
                abstain_reason="anti_suppression_recheck_unavailable",
            )
        self._s1_call_timestamps.append(now_boot_us)
        call_ctx = SupervisionCallContext(
            store=self._store,
            run_id=self._run_id,
            boot_id=snapshot.boot_id,
            now_wall_us=now_wall_us,
            quota_ledger=self._quota_ledger,
            canary_scanner=self._canary_scanner,
        )
        recheck = execute_decisions_call(
            call_ctx,
            plan=self._plan,
            snapshot=snapshot,
            entry=entry,
            catalog_entry=cat,
            evaluator=self._evaluator,
            excerpt=None,
            excerpt_source=None,
            use_kind=use_kind,
        )
        if recheck.kind is not VerdictKind.EVALUATED:
            return recheck
        if (
            recheck.action_class is not None
            and _ACTION_RANK[recheck.action_class] > _ACTION_RANK["none"]
        ):
            return recheck
        return verdict

    def _invoke_system1_with_guards(
        self,
        snapshot: TrustedLaneMetrics,
        *,
        use_kind: ExcerptUse,
        now_boot_us: int,
        now_wall_us: int,
        allow_excerpt: bool = True,
    ) -> System1Verdict:
        if not self._can_call_system1(now_boot_us):
            return System1Verdict(kind=VerdictKind.ABSTAIN, abstain_reason="decisions_hourly_cap")
        sel_status, entry, cat = self._select_pool_route(
            self._plan.spec.system1.route_pool, call_kind="system1"
        )
        if sel_status != "ok" or entry is None or cat is None:
            if sel_status == "ledger_unavailable":
                self._notify_ledger_unavailable(
                    call_kind="system1", reason="quota_ledger_error", now_wall_us=now_wall_us
                )
                return System1Verdict(kind=VerdictKind.ABSTAIN, abstain_reason="quota_ledger_error")
            self._notify_budget_exhausted(call_kind="system1", now_wall_us=now_wall_us)
            return System1Verdict(kind=VerdictKind.ABSTAIN, abstain_reason=_REASON_QUOTA_EXHAUSTED)
        can_recheck = self._can_call_system1(now_boot_us, needed_calls=2)
        excerpt, excerpt_source = self._resolve_system1_excerpt(
            snapshot,
            route_id=entry.route_id,
            use_kind=use_kind,
            allow_excerpt=allow_excerpt and can_recheck,
        )
        self._s1_call_timestamps.append(now_boot_us)
        call_ctx = SupervisionCallContext(
            store=self._store,
            run_id=self._run_id,
            boot_id=snapshot.boot_id,
            now_wall_us=now_wall_us,
            quota_ledger=self._quota_ledger,
            canary_scanner=self._canary_scanner,
        )
        verdict = execute_decisions_call(
            call_ctx,
            plan=self._plan,
            snapshot=snapshot,
            entry=entry,
            catalog_entry=cat,
            evaluator=self._evaluator,
            excerpt=excerpt,
            excerpt_source=excerpt_source,
            use_kind=use_kind,
        )
        verdict = self._maybe_recheck_metrics_only(
            verdict=verdict,
            had_excerpt=excerpt is not None,
            snapshot=snapshot,
            entry=entry,
            cat=cat,
            use_kind=use_kind,
            now_boot_us=now_boot_us,
            now_wall_us=now_wall_us,
        )
        if verdict.kind is VerdictKind.ABSTAIN:
            if verdict.abstain_reason == _REASON_QUOTA_EXHAUSTED:
                self._notify_budget_exhausted(call_kind="system1", now_wall_us=now_wall_us)
            elif verdict.abstain_reason in _LEDGER_ERROR_REASONS:
                self._notify_ledger_unavailable(
                    call_kind="system1",
                    reason=verdict.abstain_reason,
                    now_wall_us=now_wall_us,
                )
        elif verdict.kind is VerdictKind.EVALUATED:
            self._recover_exhaustion_or_ledger_notices(
                call_kind="system1", now_wall_us=now_wall_us
            )
        if (
            verdict.kind is VerdictKind.EVALUATED
            and verdict.action_class == "none"
            and verdict.alert_score is not None
        ):
            self._last_s1_alert_scores[snapshot.lane_key] = verdict.alert_score
        elif verdict.kind is VerdictKind.EVALUATED and verdict.action_class != "none":
            self._last_s1_alert_scores.pop(snapshot.lane_key, None)
        return verdict

    def _record_canary_trip(
        self, snapshot: TrustedLaneMetrics, *, now_boot_us: int, now_wall_us: int
    ) -> int:
        with self._store.write_tx() as conn:
            append_audit_log_in_tx(
                conn,
                actor=_ACTOR_SUPERVISOR,
                action="supervision_canary_tripped",
                target=f"{self._run_id}:{snapshot.lane_key}",
                outcome="canary_tripped",
                detail={"incarnation_id": snapshot.incarnation_id, "lane_key": snapshot.lane_key},
                now_us=now_wall_us,
            )
        self._metrics.increment_rollup(snapshot.lane_key, "canary_tripped_count")
        q = self._canary_hit_timestamps.setdefault(snapshot.lane_key, deque())
        if not (q and q[-1] == now_boot_us):
            q.append(now_boot_us)
        cutoff = now_boot_us - _HOUR_US
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= 2:
            self._canary_suppressed_incarnations.add((snapshot.lane_key, snapshot.incarnation_id))
            self._upsert_tier_b_item(
                kind="advisory",
                severity="high",
                dedupe_key=f"canary_security:{snapshot.lane_key}:{snapshot.incarnation_id}",
                lane_key=snapshot.lane_key,
                target_addr=snapshot.sandbox_addr,
                target_incarnation_id=snapshot.incarnation_id,
                title=f"Repeated classifier canary trip on {snapshot.lane_key}",
                summary_md="Classifier injection canary tripped >=2 times within 1 hour; fell back to metrics-only evaluation.",
                evidence={"hits_1h": len(q), "lane_key": snapshot.lane_key},
                now_wall_us=now_wall_us,
            )
        return len(q)

    def _evaluate_freshness_guard(
        self,
        snapshot: TrustedLaneMetrics,
        blind_verdict: BlindCheckVerdict,
        *,
        now_wall_us: int,
    ) -> tuple[bool, bool, str]:
        """Return (freshness_suppressed, forced_workspace_churn_escalate, reason)."""
        live = self._metrics.capture_snapshot(
            snapshot.lane_key, human_input_lease_active=self._human_lease_checker(snapshot.lane_key)
        )
        if live.incarnation_id != snapshot.incarnation_id or live.sandbox_addr != snapshot.sandbox_addr:
            return True, False, "incarnation_changed"
        if live.human_input_lease_active:
            return True, False, "human_input_lease_active"
        # Class A strictly narrowed host-authored progress suppresses any live side effect.
        if live.host_verified_progress_seq > snapshot.host_verified_progress_seq:
            return True, False, "freshness_suppressed_host_progress"
        # Class B workspace delta NEVER suppresses health_escalate_human or health_wake_orchestrator.
        if blind_verdict.tool != "health_nudge_lane":
            return False, False, "no_suppression"
        probe_res = self._metrics.maybe_probe_workspace(snapshot.lane_key)
        if probe_res is None or not probe_res.ok:
            return False, False, "workspace_probe_unproved"
        workspace_changed = (
            probe_res.head_sha != snapshot.workspace_head_sha
            or probe_res.tree_oid != snapshot.workspace_tree_oid
        )
        if not workspace_changed:
            return False, False, "no_workspace_delta"
        incident_id = compute_incident_id(
            run_id=self._run_id,
            lane_key=snapshot.lane_key,
            incarnation_id=snapshot.incarnation_id,
            host_verified_progress_seq=snapshot.host_verified_progress_seq,
        )
        max_def = self._plan.spec.tier0.max_workspace_deferrals_per_incident
        with self._store.write_tx() as conn:
            row = conn.execute(
                """
                SELECT deferral_count FROM supervision_incident_deferrals
                 WHERE run_id = ? AND lane_key = ? AND incident_id = ?
                """,
                (self._run_id, snapshot.lane_key, incident_id),
            ).fetchone()
            prev = int(row["deferral_count"]) if row is not None else 0
            if prev >= max_def:
                conn.execute(
                    """
                    INSERT INTO supervision_incident_deferrals (
                        run_id, lane_key, incident_id, deferral_count,
                        forced_escalated, last_workspace_tree_oid, updated_at_us
                    ) VALUES (?, ?, ?, ?, 1, ?, ?)
                    ON CONFLICT(run_id, lane_key, incident_id) DO UPDATE SET
                        forced_escalated = 1,
                        last_workspace_tree_oid = excluded.last_workspace_tree_oid,
                        updated_at_us = excluded.updated_at_us
                    """,
                    (
                        self._run_id,
                        snapshot.lane_key,
                        incident_id,
                        prev,
                        probe_res.tree_oid,
                        now_wall_us,
                    ),
                )
                return False, True, "workspace_churn_loop"
            conn.execute(
                """
                INSERT INTO supervision_incident_deferrals (
                    run_id, lane_key, incident_id, deferral_count,
                    forced_escalated, last_workspace_tree_oid, updated_at_us
                ) VALUES (?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(run_id, lane_key, incident_id) DO UPDATE SET
                    deferral_count = supervision_incident_deferrals.deferral_count + 1,
                    last_workspace_tree_oid = excluded.last_workspace_tree_oid,
                    updated_at_us = excluded.updated_at_us
                """,
                (
                    self._run_id,
                    snapshot.lane_key,
                    incident_id,
                    prev + 1,
                    probe_res.tree_oid,
                    now_wall_us,
                ),
            )
        return True, False, "workspace_delta_deferred"

    def _capture_replay_excerpt(self, lane_key: str) -> tuple[str | None, str | None]:
        disc = self._plan.spec.excerpt_disclosure
        if (
            disc.mode != "error_excerpt"
            or "replay" not in disc.permitted_uses
            or self._excerpt_provider is None
        ):
            return None, None
        provided = self._excerpt_provider(lane_key)
        if provided is None or provided[1] not in disc.sources:
            return None, None
        raw_text = provided[0].encode("utf-8")[: disc.max_bytes].decode("utf-8", errors="ignore")
        ex_json = canonical_json_str({"source": provided[1], "text": raw_text})
        return ex_json, hashlib.sha256(ex_json.encode("utf-8")).hexdigest()

    def _persist_calibration_row(
        self,
        *,
        snapshot: TrustedLaneMetrics,
        run_origin: RunOrigin,
        audit_stratum: AuditStratum,
        s1_verdict: System1Verdict | None,
        blind_verdict: BlindCheckVerdict,
        freshness_suppressed: bool,
        freshness_reason: str | None,
        inclusion: AuditInclusionMetrics | None,
        now_wall_us: int,
    ) -> str:
        outcome = score_confusion_outcome(
            run_origin=run_origin, s1_verdict=s1_verdict, blind_verdict=blind_verdict
        )
        sample_id = f"supcal_{secrets.token_hex(12)}"
        snapshot_id = f"snap_{snapshot.lane_key}_{snapshot.captured_wall_us}"
        nom_rate = inclusion.nominal_inclusion_rate if inclusion is not None else 1.0
        real_rate = inclusion.realized_inclusion_rate if inclusion is not None else 1.0
        wide_rate = inclusion.widened_slot_completion_rate if inclusion is not None else 1.0
        snapshot_payload_json = canonical_json_str(snapshot.to_canonical_metrics_dict())
        replay_excerpt_json, replay_excerpt_sha256 = self._capture_replay_excerpt(snapshot.lane_key)
        with self._store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO supervision_calibration_log (
                    sample_id, run_id, workflow_id, lane_key, sandbox_addr, incarnation_id,
                    snapshot_id, snapshot_sha256, run_origin, audit_stratum,
                    nominal_inclusion_rate, realized_inclusion_rate, widened_slot_completion_rate,
                    system1_route_id, system1_reasoning_effort, system1_verdict_kind,
                    system1_label, system1_class, canary_tripped,
                    blind_route_id, blind_reasoning_effort, blind_verdict_kind,
                    blind_tool, blind_class, confusion_outcome,
                    freshness_suppressed, freshness_reason,
                    snapshot_payload_json, replay_excerpt_json, replay_excerpt_sha256,
                    created_at_us
                ) VALUES (
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?,
                    ?, ?, ?,
                    ?
                )
                """,
                (
                    sample_id,
                    self._run_id,
                    self._plan.workflow_id,
                    snapshot.lane_key,
                    snapshot.sandbox_addr,
                    snapshot.incarnation_id,
                    snapshot_id,
                    snapshot.snapshot_sha256(),
                    run_origin,
                    audit_stratum,
                    nom_rate,
                    real_rate,
                    wide_rate,
                    s1_verdict.route_id if s1_verdict is not None else None,
                    s1_verdict.reasoning_effort if s1_verdict is not None else None,
                    s1_verdict.kind.value if s1_verdict is not None else None,
                    s1_verdict.label if s1_verdict is not None else None,
                    s1_verdict.action_class if s1_verdict is not None else None,
                    1 if (s1_verdict is not None and s1_verdict.canary_tripped) else 0,
                    blind_verdict.route_id,
                    blind_verdict.reasoning_effort,
                    blind_verdict.kind.value,
                    blind_verdict.tool,
                    blind_verdict.action_class,
                    outcome,
                    1 if freshness_suppressed else 0,
                    freshness_reason,
                    snapshot_payload_json,
                    replay_excerpt_json,
                    replay_excerpt_sha256,
                    now_wall_us,
                ),
            )
            conn.execute(
                "DELETE FROM supervision_calibration_log WHERE run_id = ? AND created_at_us < ?",
                (self._run_id, now_wall_us - _CALIBRATION_PRUNE_AGE_US),
            )
            conn.execute(
                """
                DELETE FROM supervision_calibration_log
                 WHERE sample_id IN (
                     SELECT sample_id FROM supervision_calibration_log
                      WHERE run_id = ?
                      ORDER BY created_at_us DESC
                      LIMIT -1 OFFSET ?
                 )
                """,
                (self._run_id, _CALIBRATION_MAX_ROWS_PER_RUN),
            )
        if self._enable_drift_alerts:
            evaluate_and_emit_drift_alerts(
                store=self._store,
                run_id=self._run_id,
                workflow_id=self._plan.workflow_id,
                config=self._plan.spec.calibration,
                now_wall_us=now_wall_us,
                emit_tier_b_fn=lambda kind, sev, dkey, title, summary, ev: self._upsert_tier_b_item(
                    kind=kind,
                    severity=sev,
                    dedupe_key=dkey,
                    lane_key=snapshot.lane_key,
                    target_addr=snapshot.sandbox_addr,
                    target_incarnation_id=snapshot.incarnation_id,
                    title=title,
                    summary_md=summary,
                    evidence=ev,
                    now_wall_us=now_wall_us,
                ),
            )
        return outcome

    def _dispatch_wave3_blind_action(
        self,
        snapshot: TrustedLaneMetrics,
        blind_verdict: BlindCheckVerdict,
        *,
        now_wall_us: int,
    ) -> tuple[str, str | None] | None:
        if (
            blind_verdict.tool == "health_nudge_lane"
            and self._plan.spec.autonomy in ("nudge_bounded", "orchestrator_signal")
            and self._plan.spec.limits.max_total_nudges_per_run > 0
            and self._nudge_port is not None
        ):
            run_row = self._verify_active_run_lease()
            return execute_bounded_nudge(
                store=self._store,
                plan=self._plan,
                run_id=self._run_id,
                grant_generation=int(run_row["grant_generation"]),
                snapshot=snapshot,
                template_id=blind_verdict.tool_arg or "",
                nudge_port=self._nudge_port,
                lease_port=self._lease_port,
                clock=self._clock,
                verify_active_lease_fn=lambda: (self._verify_active_run_lease(), None)[1],
                emit_tier_b_fn=lambda kind, sev, dkey, ev: self._upsert_tier_b_item(
                    kind=kind,
                    severity=sev,
                    dedupe_key=dkey,
                    lane_key=snapshot.lane_key,
                    target_addr=snapshot.sandbox_addr,
                    target_incarnation_id=snapshot.incarnation_id,
                    title=f"Supervisor nudge notice ({dkey}) on {snapshot.lane_key}",
                    summary_md=f"Bounded nudge policy event `{dkey}` on `{snapshot.lane_key}`.",
                    evidence=ev,
                    now_wall_us=now_wall_us,
                ),
            )
        if (
            blind_verdict.tool == "health_wake_orchestrator"
            and self._plan.spec.autonomy == "orchestrator_signal"
            and self._signal_port is not None
            and self._subtree_authorizer is not None
            and self._orchestrator_target is not None
        ):
            run_row = self._verify_active_run_lease()
            raw_ex = (
                (provided[1], provided[0])
                if self._excerpt_provider is not None
                and (provided := self._excerpt_provider(snapshot.lane_key)) is not None
                else None
            )
            return execute_orchestrator_wake(
                store=self._store,
                plan=self._plan,
                run_id=self._run_id,
                grant_generation=int(run_row["grant_generation"]),
                orchestrator_target=self._orchestrator_target,
                allowed_signals=frozenset(self._plan.spec.allowed_orchestrator_signals),
                snapshot=snapshot,
                reason_code=blind_verdict.tool_arg or "",
                raw_excerpt=raw_ex,
                runtime=OrchestratorWakeRuntime(
                    signal_port=self._signal_port,
                    subtree_authorizer=self._subtree_authorizer,
                    lease_port=self._lease_port,
                    canary_scanner=self._canary_scanner,
                    canary_suppressed_incarnations=self._canary_suppressed_incarnations,
                    clock=self._clock,
                    verify_active_lease_fn=lambda: (self._verify_active_run_lease(), None)[1],
                    emit_tier_b_fn=lambda kind, sev, dkey, ev: self._upsert_tier_b_item(
                        kind=kind,
                        severity=sev,
                        dedupe_key=dkey,
                        lane_key=snapshot.lane_key,
                        target_addr=snapshot.sandbox_addr,
                        target_incarnation_id=snapshot.incarnation_id,
                        title=f"Supervisor wake notice ({dkey}) on {snapshot.lane_key}",
                        summary_md=f"Orchestrator wake policy event `{dkey}` on `{snapshot.lane_key}`.",
                        evidence=ev,
                        now_wall_us=now_wall_us,
                    ),
                ),
            )
        return None

    def _classify_blind_abstain(self, blind_verdict: BlindCheckVerdict) -> str:
        if blind_verdict.abstain_reason == _REASON_QUOTA_EXHAUSTED:
            return "blind_check_budget_exhausted"
        if blind_verdict.abstain_reason in _LEDGER_ERROR_REASONS:
            return "blind_check_ledger_unavailable"
        return "blind_check_abstained"

    def _apply_observe_only_blind_action(
        self,
        snapshot: TrustedLaneMetrics,
        blind_verdict: BlindCheckVerdict,
        *,
        forced_churn_escalate: bool,
        now_wall_us: int,
    ) -> tuple[str, str | None]:
        if blind_verdict.kind is VerdictKind.ABSTAIN:
            return self._classify_blind_abstain(blind_verdict), None
        if blind_verdict.kind is not VerdictKind.EVALUATED or blind_verdict.tool == "health_record_ok":
            return "noop", None
        if forced_churn_escalate:
            item_id = self._upsert_tier_b_item(
                kind="stuck_lane_escalation",
                severity="high",
                dedupe_key=f"workspace_churn_loop:{snapshot.lane_key}:{snapshot.incarnation_id}",
                lane_key=snapshot.lane_key,
                target_addr=snapshot.sandbox_addr,
                target_incarnation_id=snapshot.incarnation_id,
                title=f"Workspace churn loop detected on {snapshot.lane_key}",
                summary_md="Lane repeatedly mutated workspace without Class A progress beyond deferral cap.",
                evidence={"category": "workspace_churn_loop", "stall_seconds": snapshot.stall_seconds},
                now_wall_us=now_wall_us,
            )
            return (
                "escalated_workspace_churn"
                if item_id is not None
                else "escalated_workspace_churn_inbox_cap_dropped"
            ), item_id
        if blind_verdict.tool == "health_escalate_human":
            cat = blind_verdict.tool_arg or "lane_stalled"
            item_id = self._upsert_tier_b_item(
                kind="stuck_lane_escalation",
                severity="high",
                dedupe_key=f"blind_escalate:{snapshot.lane_key}:{snapshot.incarnation_id}:{cat}",
                lane_key=snapshot.lane_key,
                target_addr=snapshot.sandbox_addr,
                target_incarnation_id=snapshot.incarnation_id,
                title=f"Supervisor escalation ({cat}) on {snapshot.lane_key}",
                summary_md=f"Blind verifier escalated {snapshot.lane_key} with category `{cat}`.",
                evidence={"category": cat, "stall_seconds": snapshot.stall_seconds},
                now_wall_us=now_wall_us,
            )
            return (
                "escalated_human"
                if item_id is not None
                else "escalated_human_inbox_cap_dropped"
            ), item_id
        wave3_res = self._dispatch_wave3_blind_action(
            snapshot, blind_verdict, now_wall_us=now_wall_us
        )
        if wave3_res is not None:
            return wave3_res
        # Disallowed mutating/waking tool under autonomy='observe_only': downgrade deterministically to Tier-B advisory.
        self._metrics.increment_rollup(snapshot.lane_key, "autonomy_downgrade_count")
        item_id = self._upsert_tier_b_item(
            kind="advisory",
            severity="normal",
            dedupe_key=f"autonomy_downgrade:{snapshot.lane_key}:{snapshot.incarnation_id}:{blind_verdict.tool}",
            lane_key=snapshot.lane_key,
            target_addr=snapshot.sandbox_addr,
            target_incarnation_id=snapshot.incarnation_id,
            title=f"Observe-only advisory (downgraded {blind_verdict.tool}) on {snapshot.lane_key}",
            summary_md=f"Autonomy `observe_only` refused `{blind_verdict.tool}` and downgraded it to an operator advisory.",
            evidence={
                "downgraded_tool": blind_verdict.tool,
                "tool_arg": blind_verdict.tool_arg,
                "stall_seconds": snapshot.stall_seconds,
            },
            now_wall_us=now_wall_us,
        )
        return (
            "downgraded_advisory"
            if item_id is not None
            else "downgraded_advisory_inbox_cap_dropped"
        ), item_id

    def _dispatch_blind_check_from_pool(
        self, snapshot: TrustedLaneMetrics, *, now_wall_us: int
    ) -> BlindCheckVerdict:
        sel_status, entry, cat = self._select_pool_route(
            self._plan.spec.blind_check.route_pool, call_kind="blind_check"
        )
        if sel_status != "ok" or entry is None or cat is None:
            if sel_status == "ledger_unavailable":
                self._notify_ledger_unavailable(
                    call_kind="blind_check",
                    reason="quota_ledger_error",
                    now_wall_us=now_wall_us,
                )
                return BlindCheckVerdict(
                    kind=VerdictKind.ABSTAIN, abstain_reason="quota_ledger_error"
                )
            self._notify_budget_exhausted(call_kind="blind_check", now_wall_us=now_wall_us)
            return BlindCheckVerdict(
                kind=VerdictKind.ABSTAIN, abstain_reason=_REASON_QUOTA_EXHAUSTED
            )
        call_ctx = SupervisionCallContext(
            store=self._store,
            run_id=self._run_id,
            boot_id=snapshot.boot_id,
            now_wall_us=now_wall_us,
            quota_ledger=self._quota_ledger,
            canary_scanner=self._canary_scanner,
        )
        blind_verdict = execute_blind_check_call(
            call_ctx,
            plan=self._plan,
            snapshot=snapshot,
            entry=entry,
            catalog_entry=cat,
            verifier=self._verifier,
            excerpt=None,
            excerpt_source=None,
            use_kind="live",
        )
        if blind_verdict.kind is VerdictKind.ABSTAIN:
            if blind_verdict.abstain_reason == _REASON_QUOTA_EXHAUSTED:
                self._notify_budget_exhausted(call_kind="blind_check", now_wall_us=now_wall_us)
            elif blind_verdict.abstain_reason in _LEDGER_ERROR_REASONS:
                self._notify_ledger_unavailable(
                    call_kind="blind_check",
                    reason=blind_verdict.abstain_reason,
                    now_wall_us=now_wall_us,
                )
        else:
            self._recover_exhaustion_or_ledger_notices(
                call_kind="blind_check", now_wall_us=now_wall_us
            )
        return blind_verdict

    def _run_blind_check_and_score(
        self,
        snapshot: TrustedLaneMetrics,
        *,
        run_origin: RunOrigin,
        audit_stratum: AuditStratum,
        s1_verdict: System1Verdict | None,
        inclusion: AuditInclusionMetrics | None,
        now_wall_us: int,
    ) -> tuple[BlindCheckVerdict, str, str | None, bool]:
        self._verify_active_run_lease()
        if not self._throttler.acquire_check_slot():
            abstain = BlindCheckVerdict(kind=VerdictKind.ABSTAIN, abstain_reason="concurrency_cap")
            self._persist_calibration_row(
                snapshot=snapshot,
                run_origin=run_origin,
                audit_stratum=audit_stratum,
                s1_verdict=s1_verdict,
                blind_verdict=abstain,
                freshness_suppressed=False,
                freshness_reason=None,
                inclusion=inclusion,
                now_wall_us=now_wall_us,
            )
            return abstain, "concurrency_capped", None, False
        try:
            blind_verdict = self._dispatch_blind_check_from_pool(
                snapshot, now_wall_us=now_wall_us
            )
        finally:
            self._throttler.release_check_slot()

        # Post-response lease & freshness verification before any side effect.
        self._verify_active_run_lease()
        suppressed, forced_churn, freshness_reason = self._evaluate_freshness_guard(
            snapshot, blind_verdict, now_wall_us=now_wall_us
        )
        # Point-in-time scoring is ALWAYS computed against frozen S_snapshot regardless of freshness suppression.
        self._persist_calibration_row(
            snapshot=snapshot,
            run_origin=run_origin,
            audit_stratum=audit_stratum,
            s1_verdict=s1_verdict,
            blind_verdict=blind_verdict,
            freshness_suppressed=suppressed,
            freshness_reason=freshness_reason if suppressed or forced_churn else None,
            inclusion=inclusion,
            now_wall_us=now_wall_us,
        )
        if suppressed:
            return blind_verdict, "freshness_suppressed", None, True
        action, item_id = self._apply_observe_only_blind_action(
            snapshot,
            blind_verdict,
            forced_churn_escalate=forced_churn,
            now_wall_us=now_wall_us,
        )
        return blind_verdict, action, item_id, False

    def _handle_tier0_hard_hit(
        self,
        snapshot: TrustedLaneMetrics,
        *,
        reason: str,
        coalesced: bool,
        now_wall_us: int,
    ) -> LaneTickOutcome:
        if coalesced:
            err_cls = snapshot.last_broker_error_class or "upstream_5xx"
            affected = self._fault_coalescer.affected_lanes(
                provider_route=snapshot.provider_route,
                remote_worker=snapshot.remote_worker,
                error_class=err_cls,
            )
            item_id = self._upsert_tier_b_item(
                kind="advisory",
                severity="high",
                dedupe_key=f"fleet_fault:{snapshot.provider_route}:{snapshot.remote_worker}:{err_cls}",
                lane_key=None,
                target_addr=None,
                target_incarnation_id=None,
                title=f"Correlated upstream fault ({err_cls}) on {snapshot.provider_route}",
                summary_md=f"Coalesced upstream fault across {len(affected)} lane(s) on `{snapshot.provider_route}` / `{snapshot.remote_worker}`.",
                evidence={
                    "affected_lanes": list(affected),
                    "error_class": err_cls,
                    "provider_route": snapshot.provider_route,
                    "remote_worker": snapshot.remote_worker,
                },
                now_wall_us=now_wall_us,
            )
            return LaneTickOutcome(
                lane_key=snapshot.lane_key,
                stage="tier0_hard",
                action="coalesced_fleet_advisory" if item_id is not None else "tier0_inbox_cap_dropped",
                tier0_reason=reason,
                inbox_item_id=item_id,
            )
        item_id = self._upsert_tier_b_item(
            kind="stuck_lane_escalation",
            severity="high",
            dedupe_key=f"tier0:{reason}:{snapshot.lane_key}:{snapshot.incarnation_id}",
            lane_key=snapshot.lane_key,
            target_addr=snapshot.sandbox_addr,
            target_incarnation_id=snapshot.incarnation_id,
            title=f"Tier-0 hard backstop ({reason}) on {snapshot.lane_key}",
            summary_md=f"Deterministic Tier-0 rule `{reason}` triggered for `{snapshot.lane_key}`.",
            evidence={
                "consecutive_broker_errors": snapshot.consecutive_broker_errors,
                "max_repeated_failing_tool_count": snapshot.max_repeated_failing_tool_count,
                "reason": reason,
                "stage_elapsed_monotonic_s": snapshot.stage_elapsed_monotonic_s,
                "stall_seconds": snapshot.stall_seconds,
            },
            now_wall_us=now_wall_us,
            allow_displace_lower_severity=True,
        )
        return LaneTickOutcome(
            lane_key=snapshot.lane_key,
            stage="tier0_hard",
            action="tier0_escalated" if item_id is not None else "tier0_inbox_cap_dropped",
            tier0_reason=reason,
            inbox_item_id=item_id,
        )

    def _execute_audit_pair(
        self,
        snap: TrustedLaneMetrics,
        *,
        stage: str,
        run_origin: RunOrigin,
        audit_stratum: AuditStratum,
        inclusion: AuditInclusionMetrics,
        now_boot_us: int,
        now_wall_us: int,
    ) -> LaneTickOutcome:
        s1_verdict = self._invoke_system1_with_guards(
            snap, use_kind="live", now_boot_us=now_boot_us, now_wall_us=now_wall_us
        )
        if s1_verdict.kind is VerdictKind.CANARY_TRIPPED:
            self._record_canary_trip(snap, now_boot_us=now_boot_us, now_wall_us=now_wall_us)
        blind, action, item_id, suppressed = self._run_blind_check_and_score(
            snap,
            run_origin=run_origin,
            audit_stratum=audit_stratum,
            s1_verdict=s1_verdict,
            inclusion=inclusion,
            now_wall_us=now_wall_us,
        )
        return LaneTickOutcome(
            lane_key=snap.lane_key,
            stage=stage,
            action=action,
            system1_verdict=s1_verdict,
            blind_verdict=blind,
            inbox_item_id=item_id,
            freshness_suppressed=suppressed,
        )

    def _run_scheduled_audits(
        self,
        active_lanes: tuple[str, ...],
        snapshots: Mapping[str, TrustedLaneMetrics],
        *,
        skip_near_threshold_lanes: frozenset[str] = frozenset(),
        now_boot_us: int,
        now_wall_us: int,
    ) -> list[LaneTickOutcome]:
        audit_active_lanes = tuple(
            lk for lk in active_lanes if not snapshots[lk].human_input_lease_active
        )
        if not audit_active_lanes:
            return []
        outcomes: list[LaneTickOutcome] = []
        due_lanes = self._throttler.due_uniform_audit_lanes(
            audit_active_lanes, now_boottime_us=now_boot_us
        )
        for lane_key in due_lanes:
            snap = snapshots[lane_key]
            inclusion = self._throttler.claim_uniform_audit(
                lane_key, active_lanes=audit_active_lanes, now_boottime_us=now_boot_us
            )
            if inclusion is not None:
                outcomes.append(
                    self._execute_audit_pair(
                        snap,
                        stage="audit_uniform",
                        run_origin="scheduled_uniform",
                        audit_stratum="uniform_scheduled",
                        inclusion=inclusion,
                        now_boot_us=now_boot_us,
                        now_wall_us=now_wall_us,
                    )
                )
        if due_lanes:
            return outcomes
        bc = self._plan.spec.blind_check
        stall_floor = math.floor(0.75 * self._plan.spec.tier0.ambiguous_stall_s)
        eligible = tuple(
            lk
            for lk in audit_active_lanes
            if lk not in skip_near_threshold_lanes
            and self._throttler.lane_state(lk) != "throttled"
            and (
                snapshots[lk].stall_seconds >= stall_floor
                or self._last_s1_alert_scores.get(lk, 0.0) >= bc.near_threshold_score_min
            )
        )
        claimed = self._throttler.claim_near_threshold_audit(
            eligible, active_lanes=audit_active_lanes, now_boottime_us=now_boot_us
        )
        if claimed is not None:
            lane_key, inclusion = claimed
            outcomes.append(
                self._execute_audit_pair(
                    snapshots[lane_key],
                    stage="audit_near_threshold",
                    run_origin="scheduled_near_threshold",
                    audit_stratum="near_threshold",
                    inclusion=inclusion,
                    now_boot_us=now_boot_us,
                    now_wall_us=now_wall_us,
                )
            )
        return outcomes

    def _check_wave3_human_lease_suspension(
        self,
        snap: TrustedLaneMetrics,
        *,
        now_boot_us: int,
        now_wall_us: int,
    ) -> LaneTickOutcome | None:
        if self._plan.spec.autonomy == "observe_only":
            return None
        hl_state, _ = evaluate_human_lease_with_grace(
            self._lease_port,
            sandbox_addr=snap.sandbox_addr,
            incarnation_id=snap.incarnation_id,
            grace_s=self._plan.spec.limits.human_lease_release_grace_s,
            clock=self._clock,
        )
        if hl_state == "unavailable":
            item_id = self._upsert_tier_b_item(
                kind="advisory",
                severity="high",
                dedupe_key=f"human_lease_check_unavailable:{snap.lane_key}",
                lane_key=snap.lane_key,
                target_addr=snap.sandbox_addr,
                target_incarnation_id=snap.incarnation_id,
                title=f"Human InputLease check unavailable on {snap.lane_key}",
                summary_md="Supervisor failed closed because human InputLease check was unavailable.",
                evidence={"lane_key": snap.lane_key, "reason": "human_lease_check_unavailable"},
                now_wall_us=now_wall_us,
            )
            return LaneTickOutcome(
                lane_key=snap.lane_key,
                stage="suppressed",
                action="human_lease_check_unavailable",
                inbox_item_id=item_id,
            )
        if hl_state == "active":
            start_us = self._human_lease_suspend_start_boot_us.setdefault(snap.lane_key, now_boot_us)
            if (now_boot_us - start_us) >= self._plan.spec.limits.max_human_lease_suspend_s * 1_000_000:
                item_id = self._upsert_tier_b_item(
                    kind="advisory",
                    severity="normal",
                    dedupe_key=f"human_lease_prolonged_suspend:{snap.lane_key}",
                    lane_key=snap.lane_key,
                    target_addr=snap.sandbox_addr,
                    target_incarnation_id=snap.incarnation_id,
                    title=f"Prolonged human InputLease suspension on {snap.lane_key}",
                    summary_md="Lane has been suspended under human InputLease past max_human_lease_suspend_s.",
                    evidence={"lane_key": snap.lane_key, "suspended_s": (now_boot_us - start_us) // 1_000_000},
                    now_wall_us=now_wall_us,
                )
                return LaneTickOutcome(
                    lane_key=snap.lane_key,
                    stage="suppressed",
                    action="human_lease_prolonged_suspend",
                    inbox_item_id=item_id,
                )
            return LaneTickOutcome(
                lane_key=snap.lane_key, stage="suppressed", action="human_input_lease_active"
            )
        self._human_lease_suspend_start_boot_us.pop(snap.lane_key, None)
        if hl_state == "in_grace":
            return LaneTickOutcome(
                lane_key=snap.lane_key, stage="suppressed", action="human_lease_release_grace"
            )
        return None

    def _tick_non_hard_lane(
        self,
        snap: TrustedLaneMetrics,
        *,
        now_boot_us: int,
        now_wall_us: int,
    ) -> LaneTickOutcome:
        wave3_hl = self._check_wave3_human_lease_suspension(
            snap, now_boot_us=now_boot_us, now_wall_us=now_wall_us
        )
        if wave3_hl is not None:
            return wave3_hl
        if snap.human_input_lease_active:
            return LaneTickOutcome(lane_key=snap.lane_key, stage="suppressed", action="human_input_lease_active")
        # Poll trailing throttler edge first.
        trailing = self._throttler.poll_trailing_due(
            snap.lane_key, now_boottime_us=now_boot_us, now_wall_us=now_wall_us
        )
        if trailing == "dispatch_trailing":
            blind, action, item_id, suppressed = self._run_blind_check_and_score(
                snap,
                run_origin="triggered_trailing",
                audit_stratum="triggered_trailing",
                s1_verdict=None,
                inclusion=None,
                now_wall_us=now_wall_us,
            )
            return LaneTickOutcome(
                lane_key=snap.lane_key,
                stage="triggered_trailing",
                action=action,
                blind_verdict=blind,
                inbox_item_id=item_id,
                freshness_suppressed=suppressed,
            )
        # Stage 0B: Ambiguous Tier-0 gate -> System-1.
        if not self._is_ambiguous_tier0(snap):
            return LaneTickOutcome(lane_key=snap.lane_key, stage="tier0_healthy", action="noop")
        s1_verdict = self._invoke_system1_with_guards(
            snap, use_kind="live", now_boot_us=now_boot_us, now_wall_us=now_wall_us
        )
        if s1_verdict.kind is VerdictKind.CANARY_TRIPPED:
            hits = self._record_canary_trip(snap, now_boot_us=now_boot_us, now_wall_us=now_wall_us)
            # Operational metrics-only fallback without recursion.
            s1_verdict = self._invoke_system1_with_guards(
                snap,
                use_kind="live",
                now_boot_us=now_boot_us,
                now_wall_us=now_wall_us,
                allow_excerpt=False,
            )
            if hits >= 2:
                decision = self._throttler.submit_system1_alert(
                    snap.lane_key, now_boottime_us=now_boot_us, now_wall_us=now_wall_us
                )
                if decision != "dispatch_leading":
                    return LaneTickOutcome(
                        lane_key=snap.lane_key,
                        stage="throttler",
                        action=decision,
                        system1_verdict=s1_verdict,
                    )
                blind, action, item_id, suppressed = self._run_blind_check_and_score(
                    snap,
                    run_origin="triggered_leading",
                    audit_stratum="triggered_leading",
                    s1_verdict=s1_verdict,
                    inclusion=None,
                    now_wall_us=now_wall_us,
                )
                return LaneTickOutcome(
                    lane_key=snap.lane_key,
                    stage="canary_escalated_blind_check",
                    action=action,
                    system1_verdict=s1_verdict,
                    blind_verdict=blind,
                    inbox_item_id=item_id,
                    freshness_suppressed=suppressed,
                )
        if s1_verdict.kind is not VerdictKind.EVALUATED or s1_verdict.action_class == "none":
            return LaneTickOutcome(
                lane_key=snap.lane_key,
                stage="system1",
                action="noop" if s1_verdict.kind is VerdictKind.EVALUATED else "abstained",
                system1_verdict=s1_verdict,
            )
        decision = self._throttler.submit_system1_alert(
            snap.lane_key, now_boottime_us=now_boot_us, now_wall_us=now_wall_us
        )
        if decision != "dispatch_leading":
            return LaneTickOutcome(
                lane_key=snap.lane_key,
                stage="throttler",
                action=decision,
                system1_verdict=s1_verdict,
            )
        blind, action, item_id, suppressed = self._run_blind_check_and_score(
            snap,
            run_origin="triggered_leading",
            audit_stratum="triggered_leading",
            s1_verdict=s1_verdict,
            inclusion=None,
            now_wall_us=now_wall_us,
        )
        return LaneTickOutcome(
            lane_key=snap.lane_key,
            stage="triggered_leading",
            action=action,
            system1_verdict=s1_verdict,
            blind_verdict=blind,
            inbox_item_id=item_id,
            freshness_suppressed=suppressed,
        )

    def _audit_out_of_scope_lanes(
        self,
        all_lanes: tuple[str, ...],
        all_snapshots: Mapping[str, TrustedLaneMetrics],
        scope: EffectiveTargetScope,
        *,
        now_wall_us: int,
    ) -> tuple[str, ...]:
        in_scope: list[str] = []
        to_audit: list[tuple[TrustedLaneMetrics, str]] = []
        for lk in all_lanes:
            snap = all_snapshots[lk]
            if _lane_in_target_scope(snap, scope):
                in_scope.append(lk)
                continue
            key = (snap.lane_key, snap.incarnation_id)
            if key not in self._audited_out_of_scope_lanes:
                reason = (
                    "remote_worker_disallowed"
                    if (not scope.allow_remote_workers and snap.remote_worker != "local")
                    else "not_in_bound_targets"
                )
                to_audit.append((snap, reason))
        if to_audit:
            with self._store.write_tx() as conn:
                for snap, reason in to_audit:
                    append_audit_log_in_tx(
                        conn,
                        actor=_ACTOR_SUPERVISOR,
                        action="supervision_lane_out_of_scope",
                        target=f"{self._run_id}:{snap.lane_key}",
                        outcome="skipped",
                        detail={
                            "incarnation_id": snap.incarnation_id,
                            "lane_key": snap.lane_key,
                            "reason": reason,
                            "remote_worker": snap.remote_worker,
                        },
                        now_us=now_wall_us,
                    )
            for snap, _ in to_audit:
                self._audited_out_of_scope_lanes.add((snap.lane_key, snap.incarnation_id))
        return tuple(in_scope)

    def run_tick(self) -> list[LaneTickOutcome]:
        """Execute one supervision tick: Pass 1 Tier-0 hard across all lanes, Pass 2 metered/audits."""
        if self._fenced_local:
            raise WorkflowLeaseError(
                "SUPERVISION_LOCAL_FENCE", f"Supervision run {self._run_id!r} is locally fenced"
            )
        run_row = self._verify_active_run_lease()
        scope = _parse_run_target_scope(run_row)
        _, now_wall_us, now_boot_us, _ = read_clock_bracket(self._clock)
        now_mono_us = _clock_monotonic_us(self._clock)
        retry_pending_settlements(
            self._store,
            run_id=self._run_id,
            quota_ledger=self._quota_ledger,
            now_wall_us=now_wall_us,
        )
        if self._throttler.observe_clock(now_boottime_us=now_boot_us, now_monotonic_us=now_mono_us):
            self._metrics.flush_rollups()
            return []
        all_lanes = self._metrics.active_lane_keys()
        all_snapshots = {
            lk: self._metrics.capture_snapshot(
                lk, human_input_lease_active=self._human_lease_checker(lk)
            )
            for lk in all_lanes
        }
        active_lanes = self._audit_out_of_scope_lanes(
            all_lanes, all_snapshots, scope, now_wall_us=now_wall_us
        )
        snapshots = {lk: all_snapshots[lk] for lk in active_lanes}
        # Pass 1: Stage 0A Hard Tier-0 backstops across ALL lanes first (zero model/ledger dependency, S-P3-3).
        outcomes: list[LaneTickOutcome] = []
        hard_tripped: set[str] = set()
        for lk in active_lanes:
            hard_hit = self._evaluate_hard_tier0(snapshots[lk], now_mono_us=now_mono_us)
            if hard_hit is not None:
                reason, coalesced = hard_hit
                hard_tripped.add(lk)
                outcomes.append(
                    self._handle_tier0_hard_hit(
                        snapshots[lk], reason=reason, coalesced=coalesced, now_wall_us=now_wall_us
                    )
                )
        # Pass 2: trailing / Stage 0B System-1 / blind checks on remaining lanes.
        skip_nt: set[str] = set(hard_tripped)
        for lk in active_lanes:
            if lk in hard_tripped:
                continue
            out = self._tick_non_hard_lane(
                snapshots[lk], now_boot_us=now_boot_us, now_wall_us=now_wall_us
            )
            if out.stage in ("triggered_leading", "triggered_trailing", "canary_escalated_blind_check"):
                skip_nt.add(lk)
            outcomes.append(out)
        outcomes.extend(
            self._run_scheduled_audits(
                active_lanes,
                snapshots,
                skip_near_threshold_lanes=frozenset(skip_nt),
                now_boot_us=now_boot_us,
                now_wall_us=now_wall_us,
            )
        )
        self._metrics.flush_rollups()
        return outcomes
