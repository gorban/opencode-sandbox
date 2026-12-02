"""Wave 2A observe-only supervision runtime, two-stage Tier-0/System-1/blind-check loop, and admission helpers."""

from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import json
import math
import secrets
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
    ERR_SUPERVISION_DISPATCH_RECONCILE,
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
    OwnerRoleLiteral,
    Principal,
    Role,
    SEMANTICS_VERSION_WAVE2_SUPERVISION,
    WorkflowLeasePort,
    WorkflowRunLeaseGrant,
    persisted_lease_expiry_reason,
    read_clock_bracket,
)
from oc_workflow.staging import degraded_marker_present_or_unsafe
from oc_workflow.store import (
    WorkflowStore,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
)
from oc_workflow.supervision_policy import (
    BlindCheckVerdict,
    BlindVerifierPort,
    DecisionsEvaluatorPort,
    LocalRulesV1Evaluator,
    OverlapCanaryScannerPort,
    QuotaLedgerPort,
    SimpleOverlapCanaryScanner,
    SyntheticBlindVerifier,
    System1Verdict,
    VerdictKind,
    execute_blind_check_call,
    execute_decisions_call,
    retry_pending_settlements,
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
_REASON_SUPERVISION_DISPATCH_RECONCILE = "supervision_dispatch_reconcile"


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
) -> None:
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
            effective_target_scope_json, lease_caps_json, cumulative_usage_json,
            owner_principal, owner_role, started_by, started_by_role,
            survives_restart, last_event_seq, last_tick_at_us, paused_at_us,
            created_at_us, updated_at_us
        ) VALUES (
            ?, ?, ?, ?, ?,
            'fleet_supervisor', ?, ?, 'running', '[]',
            ?, 0, 1, '{}', '{}',
            ?, ?, ?,
            ?, ?, ?,
            ?, ?, '{}',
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
            grant.run_parameters_digest,
            grant.lease_request_id,
            grant.grant_generation,
            grant.expires_at_us,
            grant.boot_id,
            grant.boottime_expires_at_us,
            canonical_json_str(scope.to_canonical_dict()),
            canonical_json_str(lease_caps),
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
    operator_session: OperatorSession | None = None,
    display_confirmation: OperatorDisplayConfirmation | None = None,
) -> AdmittedSupervisionRun:
    """Admit a Wave 2A mode='supervision' run with strict $0 auto vs metered Tier-A lease enforcement."""
    if degraded_marker_present_or_unsafe(store.state_dir, ".coord_degraded"):
        raise WorkflowDegradedError("DEGRADED_HALT_RECOVERY_REQUIRED", "Store is degraded")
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
    )
    boot_before_us, now_wall_us, _, current_boot_id = read_clock_bracket(clock)
    requires_tier_a = plan.is_metered or plan.spec.excerpt_disclosure.mode != "none"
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
    lease_caps = {
        "blind_check_caps": {"max_spend_microusd": plan.spec.limits.max_blind_check_spend_microusd},
        "decisions_caps": {
            "max_calls_per_hour": plan.spec.limits.max_decisions_calls_per_hour,
            "max_spend_microusd": plan.spec.limits.max_decisions_spend_microusd,
        },
        "lane_caps": {"max_review_rounds": 0, "max_spawns": 0, "max_turns": 0},
        "nudge_caps": {"max_per_target_per_hour": 0, "max_total": 0},
    }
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
    if degraded_marker_present_or_unsafe(store.state_dir, ".coord_degraded"):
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
    """Operator reconciliation for crash-abandoned uncertain supervision dispatches."""
    operator_session.require_operator()
    if degraded_marker_present_or_unsafe(store.state_dir, ".coord_degraded"):
        raise WorkflowDegradedError("DEGRADED_HALT_RECOVERY_REQUIRED", "Store is degraded")
    validate_opaque_id(run_id, label="run_id")
    now_wall_us = clock.wall_us()

    with store.read_conn() as conn:
        uncertain_rows = conn.execute(
            """
            SELECT dispatch_id, reservation_id, reserved_microusd
              FROM supervision_dispatch_log
             WHERE run_id = ? AND status = 'uncertain'
             ORDER BY created_at_us ASC
            """,
            (run_id,),
        ).fetchall()
    settled_ids: list[tuple[str, int]] = []
    for row in uncertain_rows:
        res_id = row["reservation_id"]
        amt = int(row["reserved_microusd"])
        if res_id is not None:
            quota_ledger.settle(str(res_id), actual_cost_microusd=amt)
        settled_ids.append((str(row["dispatch_id"]), amt))

    with store.write_tx() as conn:
        run = conn.execute("SELECT * FROM workflow_runs WHERE run_id = ?", (run_id,)).fetchone()
        if run is None:
            raise WorkflowSchemaError("UNKNOWN_RUN", f"Unknown run_id {run_id!r}")
        for dispatch_id, amt in settled_ids:
            conn.execute(
                """
                UPDATE supervision_dispatch_log
                   SET status = 'settled_unknown_outcome',
                       actual_cost_microusd = ?,
                       settlement_status = 'settled',
                       updated_at_us = ?
                 WHERE dispatch_id = ?
                """,
                (amt, now_wall_us, dispatch_id),
            )
        reasons = json.loads(str(run["pause_reasons_json"]))
        remaining = sorted(r for r in reasons if r != _REASON_SUPERVISION_DISPATCH_RECONCILE)
        new_status = str(run["status"])
        if new_status == "paused" and not remaining:
            new_status = "running"
        conn.execute(
            """
            UPDATE workflow_runs
               SET status = ?,
                   pause_reasons_json = ?,
                   paused_at_us = CASE WHEN ? = 'running' THEN NULL ELSE paused_at_us END,
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
            """,
            (new_status, canonical_json_str(remaining), new_status, now_wall_us, run_id),
        )
        total_settled = sum(amt for _, amt in settled_ids)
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
            outcome=new_status,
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
        total_settled_microusd=sum(amt for _, amt in settled_ids),
        remaining_pause_reasons=tuple(remaining),
        status=new_status,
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
        self._throttler = CoalescedThrottler(
            plan=plan, store=store, run_id=run_id, boot_id=clock.boot_id()
        )
        self._fault_coalescer = CorrelatedFaultCoalescer()
        self._s1_call_timestamps: deque[int] = deque()
        self._canary_hit_timestamps: dict[str, deque[int]] = {}
        self._last_s1_alert_scores: dict[str, float] = {}

    @property
    def throttler(self) -> CoalescedThrottler:
        return self._throttler

    @property
    def fault_coalescer(self) -> CorrelatedFaultCoalescer:
        return self._fault_coalescer

    def _verify_active_run_lease(self) -> dict[str, Any]:
        if degraded_marker_present_or_unsafe(self._store.state_dir, ".coord_degraded"):
            raise WorkflowDegradedError("DEGRADED_HALT_RECOVERY_REQUIRED", "Store is degraded")
        _, now_wall_us, now_boot_us, current_boot_id = read_clock_bracket(self._clock)
        with self._store.read_conn() as conn:
            run = conn.execute(
                "SELECT * FROM workflow_runs WHERE run_id = ?", (self._run_id,)
            ).fetchone()
            if run is None or str(run["status"]) != "running":
                raise WorkflowLeaseError("RUN_NOT_RUNNING", f"Supervision run {self._run_id!r} is not running")
            reasons = json.loads(str(run["pause_reasons_json"]))
            if _REASON_SUPERVISION_DISPATCH_RECONCILE in reasons:
                raise WorkflowPolicyError(
                    ERR_SUPERVISION_DISPATCH_RECONCILE,
                    f"Run {self._run_id!r} requires supervision_dispatch_reconcile",
                )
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
        self, pool: RoleRoutePool
    ) -> tuple[RoutePoolEntry, ModelCatalogEntry] | None:
        """Host-selected coupled (route_id, reasoning_effort) failover across pool."""
        for entry in pool.entries:
            cat = self._catalog.get_route(entry.route_id)
            if cat is None:
                continue
            if cat.egress_kind == "local_offline":
                return entry, cat
            needed = max(1, cat.estimated_unit_cost_microusd)
            if self._quota_ledger.has_headroom(entry.route_id, needed):
                return entry, cat
        return None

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
        with self._store.write_tx() as conn:
            existing = conn.execute(
                """
                SELECT item_id FROM human_inbox_items
                 WHERE workflow_run_id = ? AND dedupe_key = ? AND status = 'open'
                 LIMIT 1
                """,
                (self._run_id, dedupe_key),
            ).fetchone()
            if existing is not None:
                item_id = str(existing["item_id"])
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
            open_cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM human_inbox_items WHERE workflow_run_id = ? AND status = 'open'",
                (self._run_id,),
            ).fetchone()
            open_cnt = int(open_cnt_row["cnt"]) if open_cnt_row is not None else 0
            if open_cnt >= self._plan.spec.limits.max_open_inbox_items:
                return None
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
                    content_digest,
                    review_pin,
                    kind,
                    severity,
                    f"run:{self._run_id}",
                    self._plan.workflow_id,
                    self._run_id,
                    lane_key,
                    target_addr,
                    target_incarnation_id,
                    title,
                    summary_md,
                    evidence_json,
                    actions_json,
                    dedupe_key,
                    now_wall_us,
                    now_wall_us,
                ),
            )
            return item_id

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

    def _can_call_system1(self, now_boot_us: int) -> bool:
        cutoff = now_boot_us - _HOUR_US
        while self._s1_call_timestamps and self._s1_call_timestamps[0] <= cutoff:
            self._s1_call_timestamps.popleft()
        return len(self._s1_call_timestamps) < self._plan.spec.limits.max_decisions_calls_per_hour

    def _resolve_system1_excerpt(
        self, lane_key: str, *, route_id: str, use_kind: ExcerptUse, allow_excerpt: bool
    ) -> tuple[str | None, ExcerptSource | None]:
        disc = self._plan.spec.excerpt_disclosure
        if (
            not allow_excerpt
            or disc.mode != "error_excerpt"
            or route_id not in disc.allowed_routes
            or use_kind not in disc.permitted_uses
            or self._excerpt_provider is None
        ):
            return None, None
        provided = self._excerpt_provider(lane_key)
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
            and self._can_call_system1(now_boot_us)
        ):
            return verdict
        self._s1_call_timestamps.append(now_boot_us)
        recheck = execute_decisions_call(
            plan=self._plan,
            snapshot=snapshot,
            entry=entry,
            catalog_entry=cat,
            excerpt=None,
            excerpt_source=None,
            use_kind=use_kind,
            evaluator=self._evaluator,
            canary_scanner=self._canary_scanner,
            quota_ledger=self._quota_ledger,
            store=self._store,
            run_id=self._run_id,
            boot_id=snapshot.boot_id,
            now_wall_us=now_wall_us,
        )
        if (
            recheck.kind is VerdictKind.EVALUATED
            and recheck.action_class is not None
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
        selected = self._select_pool_route(self._plan.spec.system1.route_pool)
        if selected is None:
            return System1Verdict(kind=VerdictKind.ABSTAIN, abstain_reason="no_route_headroom")
        entry, cat = selected
        excerpt, excerpt_source = self._resolve_system1_excerpt(
            snapshot.lane_key, route_id=entry.route_id, use_kind=use_kind, allow_excerpt=allow_excerpt
        )
        self._s1_call_timestamps.append(now_boot_us)
        verdict = execute_decisions_call(
            plan=self._plan,
            snapshot=snapshot,
            entry=entry,
            catalog_entry=cat,
            excerpt=excerpt,
            excerpt_source=excerpt_source,
            use_kind=use_kind,
            evaluator=self._evaluator,
            canary_scanner=self._canary_scanner,
            quota_ledger=self._quota_ledger,
            store=self._store,
            run_id=self._run_id,
            boot_id=snapshot.boot_id,
            now_wall_us=now_wall_us,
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
                actor="host:supervisor",
                action="supervision_canary_tripped",
                target=f"{self._run_id}:{snapshot.lane_key}",
                outcome="canary_tripped",
                detail={"incarnation_id": snapshot.incarnation_id, "lane_key": snapshot.lane_key},
                now_us=now_wall_us,
            )
        self._metrics.increment_rollup(snapshot.lane_key, "canary_tripped_count")
        q = self._canary_hit_timestamps.setdefault(snapshot.lane_key, deque())
        q.append(now_boot_us)
        cutoff = now_boot_us - _HOUR_US
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= 2:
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
                    freshness_suppressed, freshness_reason, created_at_us
                ) VALUES (
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?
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
        return outcome

    def _apply_observe_only_blind_action(
        self,
        snapshot: TrustedLaneMetrics,
        blind_verdict: BlindCheckVerdict,
        *,
        forced_churn_escalate: bool,
        now_wall_us: int,
    ) -> tuple[str, str | None]:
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
            return "escalated_workspace_churn", item_id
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
            return "escalated_human", item_id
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
        return "downgraded_advisory", item_id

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
            selected = self._select_pool_route(self._plan.spec.blind_check.route_pool)
            if selected is None:
                blind_verdict = BlindCheckVerdict(
                    kind=VerdictKind.ABSTAIN, abstain_reason="no_route_headroom"
                )
            else:
                entry, cat = selected
                blind_verdict = execute_blind_check_call(
                    plan=self._plan,
                    snapshot=snapshot,
                    entry=entry,
                    catalog_entry=cat,
                    excerpt=None,
                    excerpt_source=None,
                    use_kind="live",
                    verifier=self._verifier,
                    canary_scanner=self._canary_scanner,
                    quota_ledger=self._quota_ledger,
                    store=self._store,
                    run_id=self._run_id,
                    boot_id=snapshot.boot_id,
                    now_wall_us=now_wall_us,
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
                action="coalesced_fleet_advisory",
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
        )
        return LaneTickOutcome(
            lane_key=snapshot.lane_key,
            stage="tier0_hard",
            action="tier0_escalated",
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
        outcomes: list[LaneTickOutcome] = []
        due_lanes = self._throttler.due_uniform_audit_lanes(active_lanes, now_boottime_us=now_boot_us)
        for lane_key in due_lanes:
            snap = snapshots[lane_key]
            if snap.human_input_lease_active:
                continue
            inclusion = self._throttler.claim_uniform_audit(
                lane_key, active_lanes=active_lanes, now_boottime_us=now_boot_us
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
            for lk in active_lanes
            if lk not in skip_near_threshold_lanes
            and self._throttler.lane_state(lk) != "throttled"
            and not snapshots[lk].human_input_lease_active
            and (
                snapshots[lk].stall_seconds >= stall_floor
                or self._last_s1_alert_scores.get(lk, 0.0) >= bc.near_threshold_score_min
            )
        )
        claimed = self._throttler.claim_near_threshold_audit(
            eligible, active_lanes=active_lanes, now_boottime_us=now_boot_us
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

    def _tick_single_lane(
        self,
        snap: TrustedLaneMetrics,
        *,
        now_mono_us: int,
        now_boot_us: int,
        now_wall_us: int,
    ) -> LaneTickOutcome:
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
        # Stage 0A: Hard Tier-0 deterministic backstop.
        hard_hit = self._evaluate_hard_tier0(snap, now_mono_us=now_mono_us)
        if hard_hit is not None:
            reason, coalesced = hard_hit
            return self._handle_tier0_hard_hit(
                snap, reason=reason, coalesced=coalesced, now_wall_us=now_wall_us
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

    def run_tick(self) -> list[LaneTickOutcome]:
        """Execute one supervision tick across all active lanes + scheduled audits + rollup flush."""
        self._verify_active_run_lease()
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
        active_lanes = self._metrics.active_lane_keys()
        snapshots = {
            lk: self._metrics.capture_snapshot(
                lk, human_input_lease_active=self._human_lease_checker(lk)
            )
            for lk in active_lanes
        }
        outcomes: list[LaneTickOutcome] = []
        skip_nt: set[str] = set()
        for lk in active_lanes:
            out = self._tick_single_lane(
                snapshots[lk],
                now_mono_us=now_mono_us,
                now_boot_us=now_boot_us,
                now_wall_us=now_wall_us,
            )
            if out.stage in ("tier0_hard", "triggered_leading", "triggered_trailing", "canary_escalated_blind_check"):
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
