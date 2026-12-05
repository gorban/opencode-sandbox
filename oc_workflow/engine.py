"""Wave 1 event-sourced workflow statechart engine (Flows A/B/C/D and awakeable hooks)."""

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
import sqlite3
import threading
from typing import Any

from oc_workflow.builtin_pipeline import (
    StepInputVerificationStamp,
    close_step_input_stamp,
    precheck_step_inputs_for_dispatch,
    verify_step_inputs_unchanged_in_tx,
)
from oc_workflow.canonical import (
    FIELD_RE,
    canonical_json_str,
    check_no_control_or_bidi,
    compute_repinned_v2_if_valid_in_tx,
    compute_run_parameters_digest,
    domain_sha256,
    require_strict_bool,
    require_strict_int,
    validate_daemon_incarnation,
    validate_hex_sha256,
    validate_opaque_id,
    validate_run_parameters_wave1,
)
from oc_workflow.errors import (
    ERR_AWAKEABLE_EXPIRED,
    ERR_HUMAN_INPUT_LEASE_ACTIVE,
    ERR_INVALID_ACTION_FOR_REVISION,
    ERR_LEASE_EXPIRED_REVOKE_REQUIRED,
    ERR_MAX_ACTIVE_RUNS_EXCEEDED,
    ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN,
    ERR_OPERATOR_RECONFIRM_REQUIRED,
    ERR_PLAN_DIGEST_MISMATCH,
    ERR_RUN_PAUSED,
    ERR_SNAPSHOT_INTEGRITY_FAILED,
    ERR_STALE_GRANT_GENERATION_OR_LEASE,
    ERR_STALE_SUPERVISOR_EPOCH,
    ERR_STEP_SUPERSEDED,
    ERR_STORE_DEGRADED_HALT,
    ERR_TARGET_CHANGED,
    ERR_UNSUPPORTED_ROLE,
    MaterializationError,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStaleError,
    WorkflowStoreError,
    WorkspaceProbeError,
)
from oc_workflow.plan import (
    CompiledWorkflowPlan,
    assert_plan_integrity,
    require_snapshot_integrity,
)
from oc_workflow.ports import (
    AutonomyMode,
    ClockPort,
    DEFAULT_WAKE_GRACE_US,
    DegradedStatePort,
    MAX_ACTIVE_WORKFLOW_RUNS,
    MAX_STEPS_PER_RUN,
    OBSERVE_ONLY_ALLOWED_EFFECTS,
    OBSERVE_ONLY_TIER1_ALLOWED,
    OperatorDisplayConfirmation,
    OperatorSession,
    Principal,
    Role,
    WorkflowLeasePort,
    WorkflowLeaseProposalReceipt,
    WorkflowRunLeaseGrant,
    WorkflowRunLeaseRequest,
    persisted_lease_expiry_reason,
    read_clock_bracket,
)
from oc_workflow.schema import (
    ALLOWED_WAVE1_AUTONOMY,
    APPROVING_GATE_ACTIONS,
    GATE_ACTION_TO_WHEN,
)
from oc_workflow.spool import (
    VerifyEvidence,
    canonicalize_verify_evidence,
)
from oc_workflow.staging import (
    WorkflowStagingManager,
    degraded_marker_present_or_unsafe,
)
from oc_workflow.store import (
    WorkflowStore,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
    revoke_run_in_tx as store_revoke_run_in_tx,
    supersede_gate_in_tx,
)

IDEM_KEY_DOMAIN = "oc-wf-idem-v1:"
ERR_MAX_STEPS_PER_RUN_EXCEEDED = "MAX_STEPS_PER_RUN_EXCEEDED"
ERR_CONFIG_MUTATION_DEFERRED = "CONFIG_MUTATION_DEFERRED_TO_WAVE2"
ERR_LIVE_MIGRATION_DEFERRED = "LIVE_MIGRATION_DEFERRED_TO_WAVE2"

_SQL_SELECT_RUN_BY_ID = "SELECT * FROM workflow_runs WHERE run_id = ?"
_SQL_SELECT_LANE = "SELECT * FROM workflow_lane_state WHERE run_id = ? AND lane_key = ?"
_SQL_SELECT_STEP = "SELECT * FROM workflow_steps WHERE run_id = ? AND step_id = ?"
_TERMINAL_RUN_STATUSES = frozenset({"completed", "failed", "cancelled", "revoked"})
_LABEL_ACTOR_IDENTIFIER = "actor.identifier"
_HOST_LEASE_EXPIRY_ACTOR = "host:lease_expiry"
_HOST_WORKFLOW_ENGINE_ACTOR = "host:workflow_engine"
_ERR_TRANSACTION_REQUIRED = "TRANSACTION_REQUIRED"
_ERR_UNSUPPORTED_CHANNEL = "UNSUPPORTED_CHANNEL"
_UTF8 = "utf-8"

_TERMINAL_ACTION_TO_STATUS: Mapping[str, str] = {
    "terminal_complete": "completed",
    "terminal_fail": "failed",
    "terminal_cancel": "cancelled",
    "terminal_reject": "cancelled",
}
_RECONCILE_TO_STEP_STATUS: Mapping[str, str] = {
    "completed": "completed",
    "failed_terminal": "failed_terminal",
    "cancelled": "cancelled",
    "requeue_pending": "pending",
}


@dataclass(frozen=True, slots=True)
class LeasedStepDispatch:
    """Durable lease token returned when Flow B leases an executable step."""

    run_id: str
    lane_key: str
    step_id: str
    state_name: str
    step_kind: str
    attempt_no: int
    lease_epoch: int
    grant_generation: int
    idempotency_key: str
    workflow_plan_digest: str
    spec_digest: str
    target_addr: str | None
    target_incarnation_id: str | None
    input_spool_relpath: str | None = None
    task_brief_sha256: str | None = None
    feedback_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class StepTransitionResult:
    """Result of advancing a lane statechart after step settlement or gate resolution."""

    run_id: str
    lane_key: str
    completed_step_id: str
    outcome_code: str
    next_state_name: str
    next_step_id: str | None
    run_status: str
    terminal: bool


def config_propose_revision(*, kind: str, **_kwargs: Any) -> Any:
    """Wave 1 fail-closed stub for runtime workflow config mutation (deferred to Wave 2)."""
    raise WorkflowPolicyError(
        ERR_CONFIG_MUTATION_DEFERRED,
        f"Runtime config mutation for kind={kind!r} is deferred to Wave 2",
    )


def migrate_workflow_run(run_id: str, new_spec_digest: str) -> Any:
    """Wave 1 fail-closed stub for live workflow run migration (deferred to Wave 2)."""
    raise WorkflowPolicyError(
        ERR_LIVE_MIGRATION_DEFERRED,
        f"Live migration for run {run_id!r} -> {new_spec_digest!r} is deferred to Wave 2",
    )


def _compute_idempotency_key(
    run_id: str,
    lane_key: str,
    step_id: str,
    attempt_no: int,
) -> str:
    digest = domain_sha256(
        IDEM_KEY_DOMAIN,
        {
            "attempt_no": attempt_no,
            "lane_key": lane_key,
            "run_id": run_id,
            "step_id": step_id,
        },
    )
    return f"idem_{digest[:32]}"


def _state_step_kind(shape: str) -> str:
    return "await_human_gate" if shape == "human_gate_async" else "execute"


def _state_is_side_effecting(shape: str) -> int:
    return 1 if shape == "ship_lane" else 0


def _safe_str_equal(left: object, right: object) -> bool:
    if type(left) is not str or type(right) is not str:
        return False
    return hmac.compare_digest(
        left.encode(_UTF8, "surrogatepass"),
        right.encode(_UTF8, "surrogatepass"),
    )


def _compute_limits_digest(plan: CompiledWorkflowPlan) -> str:
    return hashlib.sha256(
        canonical_json_str(plan.limits_snapshot).encode(_UTF8)
    ).hexdigest()


def _build_lease_request(
    *,
    actor: Principal,
    plan: CompiledWorkflowPlan,
    instance_name: str,
    params_digest: str,
    autonomy: AutonomyMode,
    requested_ttl_us: int,
    limits_digest: str | None = None,
    run_id: str | None = None,
    inputs: Mapping[str, str] | None = None,
) -> WorkflowRunLeaseRequest:
    owner_role = "operator" if actor.role == Role.OPERATOR else "orchestrator"
    return WorkflowRunLeaseRequest(
        workflow_id=plan.workflow_id,
        spec_digest=plan.spec_digest,
        workflow_plan_digest=plan.workflow_plan_digest,
        semantics_version=plan.semantics_version,
        route_kind=plan.route_kind,
        instance_name=instance_name,
        owner_principal=actor.identifier,
        owner_role=owner_role,
        autonomy=autonomy,
        requested_target_scope=plan.effective_scope,
        run_parameters_digest=params_digest,
        reachable_effects=plan.reachable_effects,
        lane_caps=plan.lane_caps,
        max_decisions_spend_microusd=plan.spec.limits.max_decisions_spend_microusd,
        max_blind_check_spend_microusd=plan.spec.limits.max_blind_check_spend_microusd,
        requested_ttl_us=requested_ttl_us,
        limits_digest=limits_digest,
        run_id=run_id,
        inputs=dict(inputs) if inputs is not None else None,
    )


def _check_observe_only_allowlist(
    plan: CompiledWorkflowPlan,
    *,
    autonomy: AutonomyMode,
    actor: Principal,
) -> None:
    if autonomy != "observe_only":
        return
    has_tier1_spend = (
        plan.spec.limits.max_decisions_spend_microusd > 0
        or plan.spec.limits.max_blind_check_spend_microusd > 0
    )
    allowed = (
        OBSERVE_ONLY_TIER1_ALLOWED
        if (actor.role == Role.OPERATOR and has_tier1_spend)
        else OBSERVE_ONLY_ALLOWED_EFFECTS
    )
    if not plan.reachable_effects <= allowed:
        disallowed = sorted(plan.reachable_effects - allowed)
        raise WorkflowPolicyError(
            ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN,
            f"observe_only disallows reachable effects: {disallowed}",
        )


_RECONCILE_TO_IDEM_STATUS: Mapping[str, str] = {
    "completed": "completed",
    "failed_terminal": "failed_terminal",
    "cancelled": "cancelled",
    "requeue_pending": "requeued_pending",
}


def _validate_display_confirmation(
    display_confirmation: object,
    *,
    plan: CompiledWorkflowPlan,
    actor: Principal,
) -> tuple[OperatorDisplayConfirmation, str]:
    if not isinstance(display_confirmation, OperatorDisplayConfirmation):
        raise WorkflowAuthError(
            ERR_OPERATOR_RECONFIRM_REQUIRED,
            "display_confirmation must be OperatorDisplayConfirmation",
        )
    validate_hex_sha256(display_confirmation.limits_digest, label="limits_digest")
    expected_limits_digest = _compute_limits_digest(plan)
    if not _safe_str_equal(display_confirmation.limits_digest, expected_limits_digest):
        raise WorkflowAuthError(
            ERR_OPERATOR_RECONFIRM_REQUIRED,
            "OperatorDisplayConfirmation limits_digest mismatch",
        )
    if not _safe_str_equal(display_confirmation.confirmed_by, actor.identifier):
        raise WorkflowAuthError(
            ERR_OPERATOR_RECONFIRM_REQUIRED,
            "OperatorDisplayConfirmation confirmed_by does not match actor",
        )
    require_strict_int(display_confirmation.confirmed_at_us, label="confirmed_at_us", min_value=0)
    return display_confirmation, expected_limits_digest


def _check_existing_snapshot_parity_in_tx(
    conn: sqlite3.Connection,
    plan: CompiledWorkflowPlan,
    lock_json_str: str,
) -> bool:
    existing = conn.execute(
        """
        SELECT spec_digest, workflow_id, route_kind, semantics_version, plan_json
          FROM workflow_spec_snapshots
         WHERE workflow_plan_digest = ?
        """,
        (plan.workflow_plan_digest,),
    ).fetchone()
    if existing is None:
        return False
    matches = (
        _safe_str_equal(str(existing["plan_json"]), lock_json_str)
        and _safe_str_equal(str(existing["spec_digest"]), plan.spec_digest)
        and str(existing["workflow_id"]) == plan.workflow_id
        and str(existing["route_kind"]) == plan.route_kind
        and str(existing["semantics_version"]) == plan.semantics_version
    )
    if not matches:
        raise WorkflowStoreError(
            ERR_SNAPSHOT_INTEGRITY_FAILED,
            f"Existing snapshot for {plan.workflow_plan_digest} does not match compiled plan",
        )
    return True


def _persist_spec_snapshot_in_tx(
    conn: sqlite3.Connection,
    plan: CompiledWorkflowPlan,
    lock_json_str: str,
    now_us: int,
) -> None:
    if _check_existing_snapshot_parity_in_tx(conn, plan, lock_json_str):
        return
    conn.execute(
        """
        INSERT INTO workflow_spec_snapshots (
            workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
            semantics_version, route_kind, source_provenance, plan_json, created_at_us
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            plan.workflow_plan_digest,
            plan.spec_digest,
            plan.workflow_id,
            plan.workflow_rev,
            plan.semantics_version,
            plan.route_kind,
            plan.source_provenance,
            lock_json_str,
            now_us,
        ),
    )


def _insert_admitted_run_in_tx(
    conn: sqlite3.Connection,
    *,
    plan: CompiledWorkflowPlan,
    grant: WorkflowRunLeaseGrant,
    actor: Principal,
    params: Mapping[str, str],
    params_digest: str,
    autonomy: AutonomyMode,
    survives_restart: bool,
    now_us: int,
    max_route_spend_microusd: int | None = None,
) -> None:
    from oc_workflow.quota_ledger import (
        compute_signed_lease_spend_ceiling,
        resolve_admitted_max_route_spend_microusd,
    )

    is_exclusive = 0 if autonomy == "observe_only" else 1
    lease_caps_dict: dict[str, Any] = {
        "blind_check_caps": json.loads(grant.blind_check_caps_json),
        "decisions_caps": json.loads(grant.decisions_caps_json),
        "lane_caps": grant.lane_caps.to_canonical_dict(),
        "nudge_caps": json.loads(grant.nudge_caps_json),
    }
    approved_ceiling = compute_signed_lease_spend_ceiling(
        route_kind=grant.route_kind,
        autonomy=grant.autonomy,
        lease_caps=lease_caps_dict,
    )
    resolved_route_spend = resolve_admitted_max_route_spend_microusd(
        explicit_cap=max_route_spend_microusd,
        lease_caps=lease_caps_dict,
        approved_ceiling=approved_ceiling,
    )
    lease_caps_dict["max_route_spend_microusd"] = resolved_route_spend
    lease_caps_json = canonical_json_str(lease_caps_dict)
    started_by_role = "operator" if actor.role == Role.OPERATOR else "orchestrator"
    try:
        conn.execute(
            """
            INSERT INTO workflow_runs (
                run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
                mode, route_kind, semantics_version, status, pause_reasons_json,
                autonomy, is_exclusive, state_version, state_json,
                run_parameters_json, run_parameters_digest, lease_request_id,
                grant_generation, lease_expires_at_us, lease_boot_id,
                lease_boottime_expires_at_us, effective_target_scope_json,
                lease_caps_json, max_route_spend_microusd, cumulative_usage_json,
                owner_principal, owner_role,
                started_by, started_by_role, survives_restart, last_event_seq,
                last_tick_at_us, paused_at_us, created_at_us, updated_at_us
            ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, 'admitted_staging', '[]',
                ?, ?, 1, '{}',
                ?, ?, ?,
                ?, ?, ?,
                ?, ?,
                ?, ?, '{}',
                ?, ?,
                ?, ?, ?, 0,
                NULL, NULL, ?, ?
            )
            """,
            (
                grant.run_id,
                plan.workflow_id,
                plan.spec_digest,
                plan.workflow_plan_digest,
                params["instance_name"],
                plan.spec.mode,
                plan.route_kind,
                plan.semantics_version,
                autonomy,
                is_exclusive,
                canonical_json_str(dict(params)),
                params_digest,
                grant.lease_request_id,
                grant.grant_generation,
                grant.expires_at_us,
                grant.boot_id,
                grant.boottime_expires_at_us,
                canonical_json_str(grant.effective_target_scope.to_canonical_dict()),
                lease_caps_json,
                resolved_route_spend,
                grant.owner_principal,
                grant.owner_role,
                actor.identifier,
                started_by_role,
                1 if survives_restart else 0,
                now_us,
                now_us,
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise WorkflowPolicyError("RUN_ADMISSION_CONFLICT", str(exc)) from exc


def _insert_step_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    lane_key: str,
    step_id: str,
    step_order: int,
    state_name: str,
    state_shape: str,
    effects: list[str] | tuple[str, ...],
    now_us: int,
) -> None:
    conn.execute(
        """
        INSERT INTO workflow_steps (
            run_id, step_id, lane_key, step_order, state_name, step_kind,
            effects_json, side_effecting, max_attempts, status,
            attempt_no, lease_epoch, grant_generation, updated_at_us
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 3, 'pending', 0, 0, 0, ?)
        """,
        (
            run_id,
            step_id,
            lane_key,
            step_order,
            state_name,
            _state_step_kind(state_shape),
            canonical_json_str(list(effects)),
            _state_is_side_effecting(state_shape),
            now_us,
        ),
    )


def _load_plan_body_in_tx(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
) -> dict[str, Any]:
    snap = conn.execute(
        "SELECT plan_json FROM workflow_spec_snapshots WHERE workflow_plan_digest = ?",
        (str(run["workflow_plan_digest"]),),
    ).fetchone()
    if snap is None:
        raise WorkflowStoreError(
            ERR_SNAPSHOT_INTEGRITY_FAILED,
            f"Missing snapshot for plan_digest={run['workflow_plan_digest']}",
        )
    lock = require_snapshot_integrity(
        str(snap["plan_json"]),
        expected_plan_digest=str(run["workflow_plan_digest"]),
        expected_spec_digest=str(run["spec_digest"]),
        expected_workflow_id=str(run["workflow_id"]),
        expected_route_kind=str(run["route_kind"]),
        expected_semantics_version=str(run["semantics_version"]),
        expected_autonomy=str(run["autonomy"]),
    )
    return dict(lock["plan_body"])


def _find_state_dict(plan_body: Mapping[str, Any], state_name: str) -> dict[str, Any]:
    for state in plan_body["states"]:
        if state["name"] == state_name:
            return dict(state)
    raise WorkflowStoreError("STATE_NOT_FOUND", f"State {state_name!r} missing from plan_body")


def _find_transition_dict(
    plan_body: Mapping[str, Any],
    src_state: str,
    when: str,
) -> dict[str, Any] | None:
    for tr in plan_body["transitions"]:
        if tr["src"] == src_state and tr["when"] == when:
            return dict(tr)
    return None


def _verify_target_ownership_in_tx(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
    lane: Mapping[str, Any],
) -> None:
    target_addr = lane["target_addr"]
    target_incarnation = lane["target_incarnation_id"]
    if bool(target_addr) != bool(target_incarnation):
        raise WorkflowStaleError(
            ERR_STALE_GRANT_GENERATION_OR_LEASE,
            "Partial target incarnation binding on lane",
        )
    if not target_addr and not target_incarnation:
        return
    if str(run["autonomy"]) == "observe_only":
        row = conn.execute(
            """
            SELECT 1 AS ok FROM workflow_observer_subscriptions
             WHERE run_id = ? AND sandbox_addr = ? AND incarnation_id = ?
            """,
            (str(run["run_id"]), str(target_addr), str(target_incarnation)),
        ).fetchone()
        if row is None:
            raise WorkflowStaleError(
                ERR_STALE_GRANT_GENERATION_OR_LEASE,
                "Observer subscription not held for target incarnation",
            )
        return
    row = conn.execute(
        """
        SELECT 1 AS ok FROM workflow_lane_leases
         WHERE sandbox_addr = ? AND incarnation_id = ?
           AND owner_workflow_run_id = ? AND grant_generation = ?
        """,
        (
            str(target_addr),
            str(target_incarnation),
            str(run["run_id"]),
            int(run["grant_generation"]),
        ),
    ).fetchone()
    if row is None:
        raise WorkflowStaleError(
            ERR_STALE_GRANT_GENERATION_OR_LEASE,
            "Exclusive lane lease not held for target incarnation",
        )


def _restore_paused_awakeables_and_timers_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    now_us: int,
    wake_grace_us: int = DEFAULT_WAKE_GRACE_US,
) -> None:
    conn.execute(
        """
        UPDATE workflow_awakeables
           SET expires_at_us = ? + paused_remaining_ttl_us,
               paused_remaining_ttl_us = NULL
         WHERE run_id = ?
           AND consumed_at_us IS NULL
           AND invalidated_at_us IS NULL
           AND paused_remaining_ttl_us IS NOT NULL
        """,
        (now_us, run_id),
    )
    conn.execute(
        """
        UPDATE workflow_timers
           SET status = 'pending',
               suspended_at_us = NULL,
               fire_at_wall_us = MAX(fire_at_wall_us, ?)
         WHERE run_id = ?
           AND status = 'suspended'
        """,
        (now_us + wake_grace_us, run_id),
    )


def _is_snapshot_intact_in_tx(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
) -> bool:
    try:
        _load_plan_body_in_tx(conn, run)
        return True
    except (WorkflowStoreError, WorkflowSchemaError, WorkflowPolicyError, ValueError):
        return False


def _unpause_reconciled_run_in_tx(
    conn: sqlite3.Connection,
    *,
    run: Mapping[str, Any],
    lease_valid: bool,
    now_us: int,
    wake_grace_us: int = DEFAULT_WAKE_GRACE_US,
) -> None:
    run_id = str(run["run_id"])
    if not _is_snapshot_intact_in_tx(conn, run):
        blocking_json = '["digest_mismatch"]'
    elif not lease_valid:
        blocking_json = '["lease_reconfirm_required"]'
    else:
        blocking_json = None
    if blocking_json is not None:
        conn.execute(
            """
            UPDATE workflow_runs
               SET pause_reasons_json = ?,
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
            """,
            (blocking_json, now_us, run_id),
        )
        return
    conn.execute(
        """
        UPDATE workflow_runs
           SET status = 'running',
               pause_reasons_json = '[]',
               paused_at_us = NULL,
               state_version = state_version + 1,
               updated_at_us = ?
         WHERE run_id = ?
        """,
        (now_us, run_id),
    )
    _restore_paused_awakeables_and_timers_in_tx(
        conn, run_id=run_id, now_us=now_us, wake_grace_us=wake_grace_us
    )


def _update_run_pause_after_reconcile_in_tx(
    conn: sqlite3.Connection,
    *,
    run: Mapping[str, Any],
    lease_valid: bool,
    now_us: int,
    wake_grace_us: int = DEFAULT_WAKE_GRACE_US,
) -> None:
    run_id = str(run["run_id"])
    row = conn.execute(
        """
        SELECT COUNT(*) AS cnt FROM workflow_steps
         WHERE run_id = ? AND status = 'uncertain_needs_reconcile'
        """,
        (run_id,),
    ).fetchone()
    remaining = int(row["cnt"]) if row is not None else 0
    reasons = list(json.loads(str(run["pause_reasons_json"])))
    if remaining == 0 and "needs_reconcile" in reasons:
        new_reasons = [r for r in reasons if r != "needs_reconcile"]
        if str(run["status"]) == "paused" and not new_reasons:
            _unpause_reconciled_run_in_tx(
                conn,
                run=run,
                lease_valid=lease_valid,
                now_us=now_us,
                wake_grace_us=wake_grace_us,
            )
            return
        conn.execute(
            """
            UPDATE workflow_runs
               SET pause_reasons_json = ?,
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
            """,
            (canonical_json_str(new_reasons), now_us, run_id),
        )
        return
    conn.execute(
        """
        UPDATE workflow_runs
           SET state_version = state_version + 1,
               updated_at_us = ?
         WHERE run_id = ?
        """,
        (now_us, run_id),
    )


def _awakeable_lane_step_matches(
    lane: Mapping[str, Any] | None,
    step: Mapping[str, Any] | None,
    aw: Mapping[str, Any],
    token_hash: str,
) -> bool:
    if lane is None or step is None:
        return False
    return (
        str(lane["status"]) == "lane_paused"
        and str(lane["active_step_id"]) == str(aw["step_id"])
        and int(lane["lane_seq"]) == int(aw["expected_lane_seq"])
        and lane["awaiting_awakeable_ref"] == token_hash
        and str(step["status"]) == "awaiting_gate"
        and str(step["step_kind"]) == "await_human_gate"
    )


def _record_reconciliation_receipt_in_tx(
    conn: sqlite3.Connection,
    *,
    actor_id: str,
    run_id: str,
    step: Mapping[str, Any],
    resolution_outcome: str,
    evidence_digest: str,
    failure_reason: str | None,
    note: str,
    supervisor_epoch: int,
    now_us: int,
) -> None:
    step_id = str(step["step_id"])
    seq, _ = append_workflow_event_in_tx(
        conn,
        run_id=run_id,
        event_type="step_reconciled",
        lane_key=str(step["lane_key"]),
        step_id=step_id,
        payload={
            "actor": actor_id,
            "evidence_digest": evidence_digest,
            "resolution": resolution_outcome,
        },
        now_us=now_us,
    )
    output_digest = evidence_digest if resolution_outcome == "completed" else None
    if step["idempotency_key"] is not None:
        conn.execute(
            """
            UPDATE step_idempotency_keys
               SET outcome_status = ?,
                   output_digest = ?,
                   failure_reason = ?,
                   recorded_seq = ?
             WHERE run_id = ? AND idempotency_key = ?
            """,
            (
                _RECONCILE_TO_IDEM_STATUS[resolution_outcome],
                output_digest,
                failure_reason,
                seq,
                run_id,
                str(step["idempotency_key"]),
            ),
        )
    attempt_no = max(1, int(step["attempt_no"]))
    rec_key = f"rec_{step_id}_a{attempt_no}_s{seq}"
    conn.execute(
        """
        INSERT INTO step_reconciliations (
            run_id, reconciliation_key, step_id, attempt_no, reconciled_epoch,
            resolution, output_digest, evidence_digest, reason, recorded_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            rec_key,
            step_id,
            attempt_no,
            supervisor_epoch,
            resolution_outcome,
            output_digest,
            evidence_digest,
            note or f"operator_reconcile:{resolution_outcome}",
            seq,
        ),
    )
    append_audit_log_in_tx(
        conn,
        actor=actor_id,
        action="workflow.step_reconciled",
        target=f"{run_id}:{step_id}",
        outcome=resolution_outcome,
        detail={
            "evidence_digest": evidence_digest,
            "note": note,
            "run_id": run_id,
            "step_id": step_id,
        },
        now_us=now_us,
    )


class WorkflowEngine:
    """Event-sourced Wave 1 workflow statechart engine with fail-closed fencing."""

    def __init__(
        self,
        store: WorkflowStore,
        staging: WorkflowStagingManager,
        lease_port: WorkflowLeasePort,
        clock: ClockPort,
        *,
        daemon_incarnation: str,
        degraded_port: DegradedStatePort | None = None,
        boot_barrier_completed: bool = False,
        supervisor_epoch: int = 1,
        wake_grace_us: int = DEFAULT_WAKE_GRACE_US,
    ) -> None:
        self.store = store
        self.staging = staging
        self.lease_port = lease_port
        self.clock = clock
        self.degraded_port = degraded_port
        self.daemon_incarnation = validate_daemon_incarnation(daemon_incarnation)
        self.boot_barrier_completed = require_strict_bool(
            boot_barrier_completed, label="boot_barrier_completed"
        )
        self.supervisor_epoch = require_strict_int(
            supervisor_epoch, label="supervisor_epoch", min_value=1
        )
        self.wake_grace_us = require_strict_int(
            wake_grace_us, label="wake_grace_us", min_value=0
        )
        self._digest_locks_guard = threading.Lock()
        self._digest_locks: dict[str, threading.Lock] = {}

    def _get_digest_lock(self, plan_digest: str) -> threading.Lock:
        validate_hex_sha256(plan_digest, label="plan_digest")
        with self._digest_locks_guard:
            lock = self._digest_locks.get(plan_digest)
            if lock is None:
                lock = threading.Lock()
                self._digest_locks[plan_digest] = lock
            return lock

    def is_store_degraded(self) -> bool:
        """Exact 3-part degraded-store predicate."""
        return (
            bool(self.degraded_port and self.degraded_port.hub_is_degraded)
            or degraded_marker_present_or_unsafe(self.store.state_dir, ".coord_degraded")
            or not self.boot_barrier_completed
        )

    def assert_store_not_degraded(self) -> None:
        """Fail closed whenever the store is degraded or boot barrier is incomplete."""
        if self.is_store_degraded():
            raise WorkflowDegradedError(
                ERR_STORE_DEGRADED_HALT,
                "Workflow store is degraded or boot barrier has not completed",
            )

    def mark_boot_barrier_completed(
        self,
        daemon_incarnation: str,
        supervisor_epoch: int,
    ) -> None:
        """Record completed boot barrier and active incarnation/epoch from restart.py."""
        validated_incarnation = validate_daemon_incarnation(daemon_incarnation)
        validated_epoch = require_strict_int(
            supervisor_epoch, label="supervisor_epoch", min_value=1
        )
        self.daemon_incarnation = validated_incarnation
        self.supervisor_epoch = validated_epoch
        self.boot_barrier_completed = True

    def handle_dashboard_workflow_start(
        self,
        actor: Principal,
        *,
        plan: CompiledWorkflowPlan,
        inputs: Mapping[str, Any],
        requested_ttl_us: int,
        displayed_workflow_plan_digest: str | None = None,
        run_id: str | None = None,
    ) -> WorkflowLeaseProposalReceipt:
        """Flow A dashboard entry: strictly proposal-only, never starts a run or mints a lease."""
        self.assert_store_not_degraded()
        if actor.role != Role.OPERATOR:
            raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "Dashboard workflow start requires OPERATOR")
        validate_opaque_id(actor.identifier, label=_LABEL_ACTOR_IDENTIFIER)
        if actor.channel not in ("dashboard_http", "local_cli_attended"):
            raise WorkflowAuthError(
                _ERR_UNSUPPORTED_CHANNEL,
                "handle_dashboard_workflow_start requires dashboard_http or local_cli_attended channel",
            )
        assert_plan_integrity(plan)
        if displayed_workflow_plan_digest is not None:
            validate_hex_sha256(
                displayed_workflow_plan_digest, label="displayed_workflow_plan_digest"
            )
            if not _safe_str_equal(plan.workflow_plan_digest, displayed_workflow_plan_digest):
                raise WorkflowPolicyError(
                    ERR_PLAN_DIGEST_MISMATCH, "Displayed workflow_plan_digest does not match plan"
                )
        params = validate_run_parameters_wave1(inputs)
        require_strict_int(requested_ttl_us, label="requested_ttl_us", min_value=1)
        params_digest = compute_run_parameters_digest(params)
        req = _build_lease_request(
            actor=actor,
            plan=plan,
            instance_name=params["instance_name"],
            params_digest=params_digest,
            autonomy=plan.spec.autonomy,
            requested_ttl_us=requested_ttl_us,
            limits_digest=_compute_limits_digest(plan),
            run_id=run_id,
            inputs=params,
        )
        return self.lease_port.propose_run_lease(
            actor,
            req,
            expected_workflow_plan_digest=plan.workflow_plan_digest,
        )

    def _validate_operator_cli_inputs(
        self,
        actor: Principal,
        *,
        plan: CompiledWorkflowPlan,
        skill_bytes: bytes,
        run_parameters: Mapping[str, Any],
        requested_ttl_us: int,
        display_confirmation: OperatorDisplayConfirmation,
        autonomy: AutonomyMode,
        survives_restart: bool,
    ) -> tuple[dict[str, str], str, WorkflowRunLeaseRequest, str]:
        if actor.role != Role.OPERATOR:
            raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "admit_run_operator_cli requires OPERATOR")
        validate_opaque_id(actor.identifier, label=_LABEL_ACTOR_IDENTIFIER)
        if actor.channel != "local_cli_attended":
            raise WorkflowAuthError(
                _ERR_UNSUPPORTED_CHANNEL,
                "admit_run_operator_cli requires local_cli_attended channel",
            )
        assert_plan_integrity(plan)
        if autonomy not in ALLOWED_WAVE1_AUTONOMY:
            raise WorkflowSchemaError("INVALID_AUTONOMY", f"Unsupported autonomy: {autonomy!r}")
        require_strict_bool(survives_restart, label="survives_restart")
        require_strict_int(requested_ttl_us, label="requested_ttl_us", min_value=1)
        params = validate_run_parameters_wave1(run_parameters)
        params_digest = compute_run_parameters_digest(params)
        _check_observe_only_allowlist(plan, autonomy=autonomy, actor=actor)
        if autonomy != plan.spec.autonomy:
            raise WorkflowPolicyError(
                "AUTONOMY_PLAN_MISMATCH",
                f"Requested autonomy {autonomy!r} does not match plan autonomy {plan.spec.autonomy!r}",
            )
        _, expected_limits_digest = _validate_display_confirmation(
            display_confirmation, plan=plan, actor=actor
        )
        if type(skill_bytes) is not bytes or not _safe_str_equal(
            hashlib.sha256(skill_bytes).hexdigest(), plan.skill_sha256
        ):
            raise WorkflowStoreError(
                "STAGED_SKILL_SHA256_MISMATCH",
                "skill_bytes SHA-256 does not match compiled plan.skill_sha256",
            )
        req = _build_lease_request(
            actor=actor,
            plan=plan,
            instance_name=params["instance_name"],
            params_digest=params_digest,
            autonomy=autonomy,
            requested_ttl_us=requested_ttl_us,
            limits_digest=expected_limits_digest,
        )
        lock_json_str = canonical_json_str(plan.to_lock_dict())
        return params, params_digest, req, lock_json_str

    def _phase1_admit_staging(
        self,
        actor: Principal,
        *,
        plan: CompiledWorkflowPlan,
        params: Mapping[str, str],
        params_digest: str,
        req: WorkflowRunLeaseRequest,
        display_confirmation: OperatorDisplayConfirmation,
        lock_json_str: str,
        autonomy: AutonomyMode,
        survives_restart: bool,
        max_route_spend_microusd: int | None = None,
    ) -> WorkflowRunLeaseGrant:
        with self.store.write_tx() as conn:
            self.assert_store_not_degraded()
            from oc_workflow.queue import assert_instance_not_blocked_in_tx

            assert_instance_not_blocked_in_tx(
                conn,
                params["instance_name"],
                starting_role="operator" if actor.role == Role.OPERATOR else "orchestrator",
            )
            boot_before_us, decision_now_us, _, current_boot_id = read_clock_bracket(self.clock)
            active_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM workflow_runs
                 WHERE status IN ('admitted_staging', 'running', 'paused')
                """
            ).fetchone()
            active_count = int(active_row["cnt"]) if active_row is not None else 0
            if active_count >= MAX_ACTIVE_WORKFLOW_RUNS:
                raise WorkflowPolicyError(
                    ERR_MAX_ACTIVE_RUNS_EXCEEDED,
                    f"Active workflow runs ({active_count}) reached cap {MAX_ACTIVE_WORKFLOW_RUNS}",
                )
            _check_existing_snapshot_parity_in_tx(conn, plan, lock_json_str)
            grant = self.lease_port.mint_operator_lease(
                conn,
                actor,
                req,
                display_confirmation=display_confirmation,
                now_us=decision_now_us,
                boottime_us=boot_before_us,
                boot_id=current_boot_id,
            )
            try:
                _persist_spec_snapshot_in_tx(conn, plan, lock_json_str, decision_now_us)
                _insert_admitted_run_in_tx(
                    conn,
                    plan=plan,
                    grant=grant,
                    actor=actor,
                    params=params,
                    params_digest=params_digest,
                    autonomy=autonomy,
                    survives_restart=survives_restart,
                    now_us=decision_now_us,
                    max_route_spend_microusd=max_route_spend_microusd,
                )
                append_workflow_event_in_tx(
                    conn,
                    run_id=grant.run_id,
                    event_type="run_admitted_staging",
                    payload={
                        "grant_generation": grant.grant_generation,
                        "workflow_plan_digest": plan.workflow_plan_digest,
                    },
                    now_us=decision_now_us,
                )
                append_audit_log_in_tx(
                    conn,
                    actor=actor.identifier,
                    action="workflow.admitted_staging",
                    target=grant.run_id,
                    outcome="admitted_staging",
                    detail={
                        "grant_generation": grant.grant_generation,
                        "workflow_id": plan.workflow_id,
                        "workflow_plan_digest": plan.workflow_plan_digest,
                    },
                    now_us=decision_now_us,
                )
            except BaseException:
                self.lease_port.release_run_lease_in_tx(
                    conn,
                    run_id=grant.run_id,
                    grant_generation=grant.grant_generation,
                    reason="PHASE1_ROLLBACK",
                    now_us=decision_now_us,
                )
                raise
            return grant

    def _phase3_promote_running(
        self,
        actor: Principal,
        *,
        plan: CompiledWorkflowPlan,
        grant: WorkflowRunLeaseGrant,
        instance_name: str,
        params_digest: str,
    ) -> None:
        self.assert_store_not_degraded()
        self.staging.verify_staged_artifacts(
            plan.workflow_plan_digest,
            expected_skill_sha256=plan.skill_sha256,
        )
        with self.store.write_tx() as conn:
            self.assert_store_not_degraded()
            _, promote_now_us, promote_boot_after, promote_boot_id = read_clock_bracket(self.clock)
            run = conn.execute(
                """
                SELECT status, lease_expires_at_us, lease_boot_id, lease_boottime_expires_at_us
                  FROM workflow_runs
                 WHERE run_id = ?
                """,
                (grant.run_id,),
            ).fetchone()
            if run is None or str(run["status"]) != "admitted_staging":
                raise WorkflowStoreError(
                    "RUN_NOT_IN_ADMITTED_STAGING",
                    f"Run {grant.run_id} is no longer in admitted_staging",
                )
            exp_reason = persisted_lease_expiry_reason(
                run,
                wall_us=promote_now_us,
                boottime_us=promote_boot_after,
                boot_id=promote_boot_id,
            )
            if exp_reason is not None:
                raise WorkflowLeaseError(
                    "LEASE_EXPIRED",
                    f"Lease expired during staging for {grant.run_id}: {exp_reason}",
                )
            self.lease_port.verify_active_lease(
                conn,
                run_id=grant.run_id,
                grant_generation=grant.grant_generation,
                expected_plan_digest=plan.workflow_plan_digest,
                expected_spec_digest=plan.spec_digest,
                expected_route_kind=plan.route_kind,
                expected_semantics_version=plan.semantics_version,
                expected_instance_name=instance_name,
                expected_run_parameters_digest=params_digest,
                now_us=promote_now_us,
                boottime_us=promote_boot_after,
                boot_id=promote_boot_id,
            )
            initial = plan.initial_state
            step_id = "main.s1"
            conn.execute(
                """
                INSERT INTO workflow_lane_state (
                    run_id, lane_key, current_state, active_step_id, lane_seq,
                    spawns_used, iteration_counts_json, status, updated_at_us
                ) VALUES (?, 'main', ?, ?, 1, 0, '{}', 'active', ?)
                """,
                (grant.run_id, initial.name, step_id, promote_now_us),
            )
            _insert_step_in_tx(
                conn,
                run_id=grant.run_id,
                lane_key="main",
                step_id=step_id,
                step_order=1,
                state_name=initial.name,
                state_shape=initial.shape,
                effects=initial.effects,
                now_us=promote_now_us,
            )
            cur = conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'running',
                       state_version = state_version + 1,
                       updated_at_us = ?
                 WHERE run_id = ? AND status = 'admitted_staging'
                """,
                (promote_now_us, grant.run_id),
            )
            if cur.rowcount != 1:
                raise WorkflowStoreError(
                    "PROMOTE_RUNNING_CAS_FAILED",
                    f"Failed CAS promoting {grant.run_id} to running",
                )
            append_workflow_event_in_tx(
                conn,
                run_id=grant.run_id,
                event_type="run_started",
                lane_key="main",
                step_id=step_id,
                payload={
                    "grant_generation": grant.grant_generation,
                    "initial_state": initial.name,
                    "workflow_plan_digest": plan.workflow_plan_digest,
                },
                now_us=promote_now_us,
            )
            append_audit_log_in_tx(
                conn,
                actor=actor.identifier,
                action="workflow.started",
                target=grant.run_id,
                outcome="running",
                detail={
                    "grant_generation": grant.grant_generation,
                    "workflow_id": plan.workflow_id,
                    "workflow_plan_digest": plan.workflow_plan_digest,
                },
                now_us=promote_now_us,
            )

    def _fail_admitted_staging(
        self,
        *,
        run_id: str,
        grant_generation: int,
        plan_digest: str,
        actor_id: str,
        reason: str,
        detail: str,
    ) -> None:
        with self.store.write_tx() as conn:
            self.assert_store_not_degraded()
            fail_now_us = self.clock.wall_us()
            cur = conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'failed',
                       state_version = state_version + 1,
                       updated_at_us = ?
                 WHERE run_id = ? AND status = 'admitted_staging'
                """,
                (fail_now_us, run_id),
            )
            if cur.rowcount == 1:
                from oc_workflow.queue import release_worker_reservation_in_tx

                release_worker_reservation_in_tx(conn, run_id=run_id)
                self.lease_port.release_run_lease_in_tx(
                    conn,
                    run_id=run_id,
                    grant_generation=grant_generation,
                    reason=reason,
                    now_us=fail_now_us,
                )
                append_workflow_event_in_tx(
                    conn,
                    run_id=run_id,
                    event_type="run_staging_failed",
                    payload={"detail": detail, "reason": reason},
                    now_us=fail_now_us,
                )
                append_audit_log_in_tx(
                    conn,
                    actor=actor_id,
                    action="workflow.staging_failed",
                    target=run_id,
                    outcome="failed",
                    detail={"detail": detail, "reason": reason},
                    now_us=fail_now_us,
                )
            ref_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM workflow_runs
                 WHERE workflow_plan_digest = ?
                   AND status IN ('admitted_staging', 'running', 'paused')
                """,
                (plan_digest,),
            ).fetchone()
            live_refcount = int(ref_row["cnt"]) if ref_row is not None else 0
        self.staging.cleanup_incomplete_staging(plan_digest, live_refcount=live_refcount)

    def admit_run_operator_cli(
        self,
        actor: Principal,
        *,
        plan: CompiledWorkflowPlan,
        skill_bytes: bytes,
        run_parameters: Mapping[str, Any],
        requested_ttl_us: int,
        display_confirmation: OperatorDisplayConfirmation,
        autonomy: AutonomyMode = "nudge_bounded",
        survives_restart: bool = True,
        max_route_spend_microusd: int | None = None,
    ) -> str:
        """Flow A 3-phase non-dispatchable admission (admitted_staging -> staging -> running)."""
        self.assert_store_not_degraded()
        params, params_digest, req, lock_json_str = self._validate_operator_cli_inputs(
            actor,
            plan=plan,
            skill_bytes=skill_bytes,
            run_parameters=run_parameters,
            requested_ttl_us=requested_ttl_us,
            display_confirmation=display_confirmation,
            autonomy=autonomy,
            survives_restart=survives_restart,
        )
        grant = self._phase1_admit_staging(
            actor,
            plan=plan,
            params=params,
            params_digest=params_digest,
            req=req,
            display_confirmation=display_confirmation,
            lock_json_str=lock_json_str,
            autonomy=autonomy,
            survives_restart=survives_restart,
            max_route_spend_microusd=max_route_spend_microusd,
        )

        with self._get_digest_lock(plan.workflow_plan_digest):
            try:
                self.assert_store_not_degraded()
                self.staging.materialize_and_verify(
                    plan.workflow_plan_digest,
                    skill_bytes=skill_bytes,
                    expected_skill_sha256=plan.skill_sha256,
                    lock_json_bytes=lock_json_str.encode(_UTF8),
                )
                self._phase3_promote_running(
                    actor,
                    plan=plan,
                    grant=grant,
                    instance_name=params["instance_name"],
                    params_digest=params_digest,
                )
            except WorkflowDegradedError:
                raise
            except Exception as exc:
                reason = (
                    "LEASE_INVALID_AFTER_STAGING"
                    if isinstance(exc, WorkflowLeaseError)
                    else "STAGING_FAILED"
                )
                self._fail_admitted_staging(
                    run_id=grant.run_id,
                    grant_generation=grant.grant_generation,
                    plan_digest=plan.workflow_plan_digest,
                    actor_id=actor.identifier,
                    reason=reason,
                    detail=str(exc),
                )
                raise
        return grant.run_id

    def _verify_run_lease_in_tx(
        self,
        conn: sqlite3.Connection,
        run: Mapping[str, Any],
        *,
        now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> None:
        eff_boottime = boottime_us
        eff_boot_id = boot_id
        if eff_boottime is None or eff_boot_id is None:
            _, _, eff_boottime, eff_boot_id = read_clock_bracket(self.clock)
        exp_reason = persisted_lease_expiry_reason(
            run,
            wall_us=now_us,
            boottime_us=eff_boottime,
            boot_id=eff_boot_id,
        )
        if exp_reason is not None:
            raise WorkflowLeaseError(
                "LEASE_EXPIRED", f"Lease expired for run {run['run_id']}: {exp_reason}"
            )
        self.lease_port.verify_active_lease(
            conn,
            run_id=str(run["run_id"]),
            grant_generation=int(run["grant_generation"]),
            expected_plan_digest=str(run["workflow_plan_digest"]),
            expected_spec_digest=str(run["spec_digest"]),
            expected_route_kind=str(run["route_kind"]),
            expected_semantics_version=str(run["semantics_version"]),
            expected_instance_name=str(run["instance_name"]),
            expected_run_parameters_digest=str(run["run_parameters_digest"]),
            now_us=now_us,
            boottime_us=eff_boottime,
            boot_id=eff_boot_id,
        )

    def _fail_exhausted_step_attempts_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        step_id: str,
        now_us: int,
    ) -> None:
        run_id = str(run["run_id"])
        conn.execute(
            """
            UPDATE workflow_steps
               SET status = 'failed_terminal',
                   failure_reason = 'MAX_ATTEMPTS_EXCEEDED',
                   updated_at_us = ?
             WHERE run_id = ? AND step_id = ? AND status = 'pending'
            """,
            (now_us, run_id, step_id),
        )
        counts: dict[str, int] = json.loads(str(lane["iteration_counts_json"]))
        self._settle_terminal_run_in_tx(
            conn,
            run=run,
            lane=lane,
            completed_step_id=step_id,
            outcome_code="max_attempts_exceeded",
            dst_state_name="failed",
            terminal_status="failed",
            counts=counts,
            now_us=now_us,
            failure_reason="MAX_ATTEMPTS_EXCEEDED",
        )

    def _verify_ship_lane_inputs_for_lease_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run_id: str,
        lane_key: str,
        step: Mapping[str, Any],
        explicit_run_id: str | None,
        prechecks: Mapping[
            tuple[str, str, str],
            tuple[StepInputVerificationStamp | None, Exception | None],
        ],
    ) -> tuple[bool, StepInputVerificationStamp | None]:
        step_id = str(step["step_id"])
        step_order = int(step["step_order"])
        stamp, precheck_exc = prechecks.get((run_id, lane_key, step_id), (None, None))
        if step_order > 1:
            if precheck_exc is not None:
                if (
                    explicit_run_id is None
                    and isinstance(precheck_exc, MaterializationError)
                    and precheck_exc.code == "STEP_INPUTS_NOT_MATERIALIZED"
                ):
                    return False, None
                raise precheck_exc
            if stamp is None:
                if explicit_run_id is None:
                    return False, None
                raise MaterializationError(
                    "STEP_INPUTS_NOT_MATERIALIZED",
                    f"Step inputs for {run_id}:{lane_key}/{step_id} are not materialized",
                )
            verify_step_inputs_unchanged_in_tx(conn, stamp)
            return True, stamp
        if precheck_exc is not None:
            raise precheck_exc
        if stamp is not None:
            verify_step_inputs_unchanged_in_tx(conn, stamp)
        return True, stamp

    def _lease_candidate_step_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        step: Mapping[str, Any],
        state_dict: Mapping[str, Any],
        now_us: int,
        explicit_run_id: str | None = None,
        prechecks: Mapping[
            tuple[str, str, str],
            tuple[StepInputVerificationStamp | None, Exception | None],
        ]
        | None = None,
    ) -> LeasedStepDispatch | None:
        run_id = str(run["run_id"])
        lane_key = str(lane["lane_key"])
        step_id = str(step["step_id"])
        if int(step["attempt_no"]) >= int(step["max_attempts"]):
            self._fail_exhausted_step_attempts_in_tx(
                conn, run=run, lane=lane, step_id=step_id, now_us=now_us
            )
            return None
        verified_stamp: StepInputVerificationStamp | None = None
        if state_dict["shape"] == "ship_lane":
            if int(lane["spawns_used"]) >= int(state_dict["max_spawns"]):
                conn.execute(
                    """
                    UPDATE workflow_steps
                       SET status = 'completed',
                           outcome_code = 'lane_spawn_limit',
                           updated_at_us = ?
                     WHERE run_id = ? AND step_id = ? AND status = 'pending'
                    """,
                    (now_us, run_id, step_id),
                )
                self._advance_statechart_in_tx(
                    conn,
                    run=run,
                    lane=lane,
                    completed_step_id=step_id,
                    state_name=str(step["state_name"]),
                    outcome_code="lane_spawn_limit",
                    now_us=now_us,
                )
                return None
            ready, verified_stamp = self._verify_ship_lane_inputs_for_lease_in_tx(
                conn,
                run_id=run_id,
                lane_key=lane_key,
                step=step,
                explicit_run_id=explicit_run_id,
                prechecks=prechecks or {},
            )
            if not ready:
                return None
            conn.execute(
                """
                UPDATE workflow_lane_state
                   SET spawns_used = spawns_used + 1,
                       updated_at_us = ?
                 WHERE run_id = ? AND lane_key = ?
                """,
                (now_us, run_id, lane_key),
            )
        next_attempt = int(step["attempt_no"]) + 1
        grant_gen = int(run["grant_generation"])
        idem_key = _compute_idempotency_key(run_id, lane_key, step_id, next_attempt)
        cur = conn.execute(
            """
            UPDATE workflow_steps
               SET status = 'leased',
                   attempt_no = ?,
                   lease_epoch = ?,
                   grant_generation = ?,
                   idempotency_key = ?,
                   updated_at_us = ?
             WHERE run_id = ? AND step_id = ? AND status = 'pending'
               AND attempt_no < max_attempts
            """,
            (next_attempt, self.supervisor_epoch, grant_gen, idem_key, now_us, run_id, step_id),
        )
        if cur.rowcount != 1:
            return None
        conn.execute(
            """
            UPDATE workflow_runs
               SET last_tick_at_us = ?,
                   updated_at_us = ?
             WHERE run_id = ?
            """,
            (now_us, now_us, run_id),
        )
        lease_event_payload: dict[str, Any] = {
            "attempt_no": next_attempt,
            "grant_generation": grant_gen,
            "idempotency_key": idem_key,
            "lease_epoch": self.supervisor_epoch,
        }
        if verified_stamp is not None:
            lease_event_payload["input_spool_relpath"] = verified_stamp.spool_relpath
            lease_event_payload["task_brief_sha256"] = verified_stamp.task_brief_sha256
            if verified_stamp.feedback_sha256 is not None:
                lease_event_payload["feedback_sha256"] = verified_stamp.feedback_sha256
        seq, _ = append_workflow_event_in_tx(
            conn,
            run_id=run_id,
            event_type="step_leased",
            lane_key=lane_key,
            step_id=step_id,
            payload=lease_event_payload,
            now_us=now_us,
        )
        conn.execute(
            """
            INSERT INTO step_idempotency_keys (
                run_id, idempotency_key, step_id, attempt_no, lease_epoch,
                outcome_status, output_digest, failure_reason, recorded_seq
            ) VALUES (?, ?, ?, ?, ?, 'leased', NULL, NULL, ?)
            """,
            (run_id, idem_key, step_id, next_attempt, self.supervisor_epoch, seq),
        )
        return LeasedStepDispatch(
            run_id=run_id,
            lane_key=lane_key,
            step_id=step_id,
            state_name=str(step["state_name"]),
            step_kind=str(step["step_kind"]),
            attempt_no=next_attempt,
            lease_epoch=self.supervisor_epoch,
            grant_generation=grant_gen,
            idempotency_key=idem_key,
            workflow_plan_digest=str(run["workflow_plan_digest"]),
            spec_digest=str(run["spec_digest"]),
            target_addr=lane["target_addr"],
            target_incarnation_id=lane["target_incarnation_id"],
            input_spool_relpath=(
                verified_stamp.spool_relpath if verified_stamp is not None else None
            ),
            task_brief_sha256=(
                verified_stamp.task_brief_sha256 if verified_stamp is not None else None
            ),
            feedback_sha256=(
                verified_stamp.feedback_sha256 if verified_stamp is not None else None
            ),
        )

    def _precheck_schedule_candidates(
        self,
        *,
        run_id: str | None,
    ) -> dict[tuple[str, str, str], tuple[StepInputVerificationStamp | None, Exception | None]]:
        prechecks: dict[
            tuple[str, str, str], tuple[StepInputVerificationStamp | None, Exception | None]
        ] = {}
        try:
            with self.store.read_conn() as conn:
                rows = conn.execute(
                    """
                    SELECT r.run_id, l.lane_key, s.step_id, s.step_order, s.state_name,
                           r.workflow_plan_digest, r.spec_digest, r.workflow_id,
                           r.route_kind, r.semantics_version, r.autonomy
                      FROM workflow_runs r
                      JOIN workflow_lane_state l ON l.run_id = r.run_id
                      JOIN workflow_steps s
                        ON s.run_id = l.run_id AND s.step_id = l.active_step_id
                     WHERE r.status = 'running'
                       AND l.status = 'active'
                       AND s.status = 'pending'
                       AND s.step_kind = 'execute'
                       AND (? IS NULL OR r.run_id = ?)
                     ORDER BY r.created_at_us ASC, l.lane_key ASC
                    """,
                    (run_id, run_id),
                ).fetchall()
                ship_candidates: list[tuple[str, str, str, int]] = []
                for row in rows:
                    try:
                        plan_body = _load_plan_body_in_tx(conn, row)
                        state_dict = _find_state_dict(plan_body, str(row["state_name"]))
                    except (WorkflowStoreError, WorkflowSchemaError):
                        continue
                    if state_dict.get("shape") == "ship_lane":
                        ship_candidates.append(
                            (
                                str(row["run_id"]),
                                str(row["lane_key"]),
                                str(row["step_id"]),
                                int(row["step_order"]),
                            )
                        )
            for cand_run_id, lane_key, step_id, step_order in ship_candidates:
                try:
                    stamp = precheck_step_inputs_for_dispatch(
                        self.store,
                        state_root=self.store.state_dir,
                        run_id=cand_run_id,
                        lane_key=lane_key,
                        step_id=step_id,
                        require_materialized=step_order > 1,
                    )
                    prechecks[(cand_run_id, lane_key, step_id)] = (stamp, None)
                except (
                    WorkflowStoreError,
                    WorkflowStaleError,
                    WorkflowSchemaError,
                    WorkflowAuthError,
                ) as exc:
                    prechecks[(cand_run_id, lane_key, step_id)] = (None, exc)
            return prechecks
        except Exception:
            for stamp, _ in prechecks.values():
                close_step_input_stamp(stamp)
            raise

    def _try_schedule_single_candidate_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        candidate: Mapping[str, Any],
        explicit_run_id: str | None,
        decision_now_us: int,
        prechecks: Mapping[
            tuple[str, str, str],
            tuple[StepInputVerificationStamp | None, Exception | None],
        ],
    ) -> tuple[LeasedStepDispatch | None, str | None]:
        cand_run_id = str(candidate["run_id"])
        run = conn.execute(_SQL_SELECT_RUN_BY_ID, (cand_run_id,)).fetchone()
        lane = conn.execute(
            _SQL_SELECT_LANE, (cand_run_id, str(candidate["lane_key"]))
        ).fetchone()
        step = conn.execute(
            _SQL_SELECT_STEP, (cand_run_id, str(candidate["step_id"]))
        ).fetchone()
        if run is None or lane is None or step is None:
            return None, None
        try:
            self._verify_run_lease_in_tx(conn, run, now_us=decision_now_us)
        except WorkflowLeaseError as exc:
            self.revoke_run_in_tx(
                conn,
                run_id=cand_run_id,
                actor_id=_HOST_LEASE_EXPIRY_ACTOR,
                reason=ERR_LEASE_EXPIRED_REVOKE_REQUIRED,
                now_us=decision_now_us,
            )
            return None, str(exc)
        _verify_target_ownership_in_tx(conn, run, lane)
        if (
            lane["target_addr"]
            and lane["target_incarnation_id"]
            and self.lease_port.has_active_human_input_lease(
                str(lane["target_addr"]), str(lane["target_incarnation_id"])
            )
        ):
            if explicit_run_id is not None:
                raise WorkflowLeaseError(
                    ERR_HUMAN_INPUT_LEASE_ACTIVE,
                    f"Human input lease active on {lane['target_addr']}",
                )
            return None, None
        plan_body = _load_plan_body_in_tx(conn, run)
        state_dict = _find_state_dict(plan_body, str(step["state_name"]))
        dispatch = self._lease_candidate_step_in_tx(
            conn,
            run=run,
            lane=lane,
            step=step,
            state_dict=state_dict,
            now_us=decision_now_us,
            explicit_run_id=explicit_run_id,
            prechecks=prechecks,
        )
        return dispatch, None

    def _try_schedule_candidate_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run_id: str | None,
        decision_now_us: int,
        prechecks: Mapping[
            tuple[str, str, str],
            tuple[StepInputVerificationStamp | None, Exception | None],
        ],
    ) -> tuple[LeasedStepDispatch | None, str | None]:
        candidates = conn.execute(
            """
            SELECT r.run_id, l.lane_key, s.step_id
              FROM workflow_runs r
              JOIN workflow_lane_state l ON l.run_id = r.run_id
              JOIN workflow_steps s
                ON s.run_id = l.run_id AND s.step_id = l.active_step_id
             WHERE r.status = 'running'
               AND l.status = 'active'
               AND s.status = 'pending'
               AND s.step_kind = 'execute'
               AND (? IS NULL OR r.run_id = ?)
             ORDER BY r.created_at_us ASC, l.lane_key ASC
            """,
            (run_id, run_id),
        ).fetchall()
        for candidate in candidates:
            dispatch, expired_detail = self._try_schedule_single_candidate_in_tx(
                conn,
                candidate=candidate,
                explicit_run_id=run_id,
                decision_now_us=decision_now_us,
                prechecks=prechecks,
            )
            if dispatch is not None or expired_detail is not None:
                return dispatch, expired_detail
        return None, None

    def schedule_next_step(
        self,
        *,
        run_id: str | None = None,
    ) -> LeasedStepDispatch | None:
        """Flow B: lease next pending execute step strictly for 'running' runs."""
        self.assert_store_not_degraded()
        prechecks = self._precheck_schedule_candidates(run_id=run_id)
        try:
            with self.store.write_tx() as conn:
                self.assert_store_not_degraded()
                decision_now_us = self.clock.wall_us()
                dispatch, expired_detail = self._try_schedule_candidate_in_tx(
                    conn,
                    run_id=run_id,
                    decision_now_us=decision_now_us,
                    prechecks=prechecks,
                )
        finally:
            for stamp, _ in prechecks.values():
                close_step_input_stamp(stamp)
        if expired_detail is not None:
            raise WorkflowLeaseError(ERR_LEASE_EXPIRED_REVOKE_REQUIRED, expired_detail)
        return dispatch

    def _settle_terminal_run_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        completed_step_id: str,
        outcome_code: str,
        dst_state_name: str,
        terminal_status: str,
        counts: Mapping[str, int],
        now_us: int,
        failure_reason: str | None = None,
    ) -> StepTransitionResult:
        run_id = str(run["run_id"])
        lane_key = str(lane["lane_key"])
        if failure_reason is not None:
            conn.execute(
                """
                UPDATE workflow_steps
                   SET failure_reason = ?,
                       updated_at_us = ?
                 WHERE run_id = ? AND step_id = ?
                """,
                (failure_reason, now_us, run_id, completed_step_id),
            )
        conn.execute(
            """
            UPDATE workflow_lane_state
               SET current_state = ?,
                   status = ?,
                   iteration_counts_json = ?,
                   awaiting_awakeable_ref = NULL,
                   updated_at_us = ?
             WHERE run_id = ? AND lane_key = ?
            """,
            (dst_state_name, terminal_status, canonical_json_str(dict(counts)), now_us, run_id, lane_key),
        )
        conn.execute(
            """
            UPDATE workflow_lane_state
               SET status = ?,
                   awaiting_awakeable_ref = NULL,
                   updated_at_us = ?
             WHERE run_id = ?
               AND lane_key != ?
               AND status NOT IN ('completed', 'failed', 'cancelled', 'revoked')
            """,
            (terminal_status, now_us, run_id, lane_key),
        )
        conn.execute(
            """
            UPDATE workflow_steps
               SET status = 'cancelled',
                   failure_reason = COALESCE(failure_reason, ?),
                   updated_at_us = ?
             WHERE run_id = ?
               AND status IN ('pending', 'leased', 'awaiting_gate')
            """,
            (f"run_{terminal_status}", now_us, run_id),
        )
        conn.execute(
            """
            UPDATE workflow_runs
               SET status = ?,
                   pause_reasons_json = '[]',
                   paused_at_us = NULL,
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
            """,
            (terminal_status, now_us, run_id),
        )
        conn.execute(
            """
            UPDATE workflow_timers
               SET status = 'cancelled',
                   suspended_at_us = NULL
             WHERE run_id = ?
               AND status IN ('pending', 'suspended')
            """,
            (run_id,),
        )
        conn.execute(
            "DELETE FROM workflow_lane_leases WHERE owner_workflow_run_id = ?",
            (run_id,),
        )
        conn.execute(
            "DELETE FROM workflow_worker_reservations WHERE run_id = ?",
            (run_id,),
        )
        conn.execute(
            "DELETE FROM workflow_observer_subscriptions WHERE run_id = ?",
            (run_id,),
        )
        supersede_gate_in_tx(
            conn,
            run_id=run_id,
            new_status="superseded",
            reason=f"run_{terminal_status}",
            now_us=now_us,
        )
        self.lease_port.release_run_lease_in_tx(
            conn,
            run_id=run_id,
            grant_generation=int(run["grant_generation"]),
            reason=f"run_{terminal_status}",
            now_us=now_us,
        )
        payload: dict[str, Any] = {
            "outcome_code": outcome_code,
            "terminal_state": dst_state_name,
            "terminal_status": terminal_status,
        }
        detail: dict[str, Any] = {
            "lane_key": lane_key,
            "outcome_code": outcome_code,
            "terminal_state": dst_state_name,
        }
        if failure_reason is not None:
            payload["failure_reason"] = failure_reason
            detail["failure_reason"] = failure_reason
        append_workflow_event_in_tx(
            conn,
            run_id=run_id,
            event_type="run_terminated",
            lane_key=lane_key,
            step_id=completed_step_id,
            payload=payload,
            now_us=now_us,
        )
        append_audit_log_in_tx(
            conn,
            actor=_HOST_WORKFLOW_ENGINE_ACTOR,
            action=f"workflow.{terminal_status}",
            target=run_id,
            outcome=terminal_status,
            detail=detail,
            now_us=now_us,
        )
        return StepTransitionResult(
            run_id=run_id,
            lane_key=lane_key,
            completed_step_id=completed_step_id,
            outcome_code=outcome_code,
            next_state_name=dst_state_name,
            next_step_id=None,
            run_status=terminal_status,
            terminal=True,
        )

    def _advance_statechart_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        completed_step_id: str,
        state_name: str,
        outcome_code: str,
        now_us: int,
    ) -> StepTransitionResult:
        run_id = str(run["run_id"])
        lane_key = str(lane["lane_key"])
        plan_body = _load_plan_body_in_tx(conn, run)
        counts: dict[str, int] = json.loads(str(lane["iteration_counts_json"]))
        tr = _find_transition_dict(plan_body, state_name, outcome_code)
        if tr is None:
            return self._settle_terminal_run_in_tx(
                conn,
                run=run,
                lane=lane,
                completed_step_id=completed_step_id,
                outcome_code=outcome_code,
                dst_state_name="failed",
                terminal_status="failed",
                counts=counts,
                now_us=now_us,
            )
        dst_state_name = str(tr["dst"])
        if tr.get("max_iterations") is not None:
            edge_key = f"{tr['src']}->{tr['when']}->{tr['dst']}"
            used = int(counts.get(edge_key, 0)) + 1
            if used > int(tr["max_iterations"]):
                dst_state_name = str(tr["on_exhausted_dst"])
            else:
                counts[edge_key] = used
        next_state = _find_state_dict(plan_body, dst_state_name)
        if next_state["terminal"]:
            terminal_status = _TERMINAL_ACTION_TO_STATUS.get(str(next_state.get("action")), "failed")
            return self._settle_terminal_run_in_tx(
                conn,
                run=run,
                lane=lane,
                completed_step_id=completed_step_id,
                outcome_code=outcome_code,
                dst_state_name=dst_state_name,
                terminal_status=terminal_status,
                counts=counts,
                now_us=now_us,
            )
        steps_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM workflow_steps WHERE run_id = ?", (run_id,)
        ).fetchone()
        total_steps = int(steps_row["cnt"]) if steps_row is not None else 0
        if total_steps >= MAX_STEPS_PER_RUN:
            return self._settle_terminal_run_in_tx(
                conn,
                run=run,
                lane=lane,
                completed_step_id=completed_step_id,
                outcome_code=outcome_code,
                dst_state_name="failed",
                terminal_status="failed",
                counts=counts,
                now_us=now_us,
                failure_reason=ERR_MAX_STEPS_PER_RUN_EXCEEDED,
            )
        next_lane_seq = int(lane["lane_seq"]) + 1
        new_step_id = f"{lane_key}.s{next_lane_seq}"
        open_lane_items = conn.execute(
            """
            SELECT awakeable_ref FROM human_inbox_items
             WHERE workflow_run_id = ?
               AND lane_key = ?
               AND step_id = ?
               AND status = 'open'
               AND awakeable_ref IS NOT NULL
            """,
            (run_id, lane_key, completed_step_id),
        ).fetchall()
        for open_row in open_lane_items:
            supersede_gate_in_tx(
                conn,
                run_id=run_id,
                awakeable_ref=str(open_row["awakeable_ref"]),
                new_status="superseded",
                reason="lane_advanced",
                now_us=now_us,
            )
        conn.execute(
            """
            UPDATE workflow_lane_state
               SET current_state = ?,
                   lane_seq = ?,
                   active_step_id = ?,
                   iteration_counts_json = ?,
                   status = 'active',
                   awaiting_awakeable_ref = NULL,
                   updated_at_us = ?
             WHERE run_id = ? AND lane_key = ?
            """,
            (
                dst_state_name,
                next_lane_seq,
                new_step_id,
                canonical_json_str(counts),
                now_us,
                run_id,
                lane_key,
            ),
        )
        conn.execute(
            """
            UPDATE workflow_runs
               SET state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
            """,
            (now_us, run_id),
        )
        _insert_step_in_tx(
            conn,
            run_id=run_id,
            lane_key=lane_key,
            step_id=new_step_id,
            step_order=next_lane_seq,
            state_name=dst_state_name,
            state_shape=str(next_state["shape"]),
            effects=list(next_state["effects"]),
            now_us=now_us,
        )
        append_workflow_event_in_tx(
            conn,
            run_id=run_id,
            event_type="lane_transitioned",
            lane_key=lane_key,
            step_id=new_step_id,
            payload={
                "from_state": state_name,
                "next_lane_seq": next_lane_seq,
                "outcome_code": outcome_code,
                "to_state": dst_state_name,
            },
            now_us=now_us,
        )
        return StepTransitionResult(
            run_id=run_id,
            lane_key=lane_key,
            completed_step_id=completed_step_id,
            outcome_code=outcome_code,
            next_state_name=dst_state_name,
            next_step_id=new_step_id,
            run_status="running",
            terminal=False,
        )

    def _verify_result_fence_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run_id: str,
        step_id: str,
        lease_epoch: int,
        grant_generation: int,
        decision_now_us: int,
    ) -> tuple[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]]:
        require_strict_int(lease_epoch, label="lease_epoch", min_value=1)
        require_strict_int(grant_generation, label="grant_generation", min_value=1)
        meta = conn.execute("SELECT current_epoch FROM supervisor_meta WHERE id = 1").fetchone()
        if meta is None:
            raise WorkflowStoreError("SUPERVISOR_META_MISSING", "supervisor_meta row 1 missing")
        live_epoch = int(meta["current_epoch"])
        if lease_epoch != self.supervisor_epoch or lease_epoch != live_epoch:
            raise WorkflowStaleError(
                ERR_STALE_SUPERVISOR_EPOCH,
                f"Callback lease_epoch={lease_epoch} != live epoch {self.supervisor_epoch}",
            )
        run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
        if run is None or str(run["status"]) != "running":
            raise WorkflowStaleError(
                ERR_STALE_GRANT_GENERATION_OR_LEASE,
                f"Run {run_id} is not running",
            )
        if (
            grant_generation != int(run["grant_generation"])
            or int(run["lease_expires_at_us"]) <= decision_now_us
        ):
            raise WorkflowStaleError(
                ERR_STALE_GRANT_GENERATION_OR_LEASE,
                f"Stale grant_generation or expired lease for {run_id}",
            )
        try:
            self._verify_run_lease_in_tx(conn, run, now_us=decision_now_us)
        except WorkflowLeaseError as exc:
            raise WorkflowStaleError(ERR_STALE_GRANT_GENERATION_OR_LEASE, str(exc)) from exc
        step = conn.execute(_SQL_SELECT_STEP, (run_id, step_id)).fetchone()
        if (
            step is None
            or str(step["status"]) != "leased"
            or int(step["lease_epoch"]) != lease_epoch
            or int(step["grant_generation"]) != grant_generation
        ):
            raise WorkflowStaleError(
                ERR_STALE_GRANT_GENERATION_OR_LEASE,
                f"Step {step_id} is not actively leased at ({lease_epoch}, {grant_generation})",
            )
        lane = conn.execute(_SQL_SELECT_LANE, (run_id, str(step["lane_key"]))).fetchone()
        if (
            lane is None
            or str(lane["status"]) != "active"
            or str(lane["active_step_id"]) != step_id
        ):
            raise WorkflowStaleError(
                ERR_STALE_GRANT_GENERATION_OR_LEASE,
                f"Step {step_id} is not the active step on an active lane",
            )
        _verify_target_ownership_in_tx(conn, run, lane)
        return run, lane, step

    def _check_verify_evidence_against_run(
        self,
        *,
        run: Mapping[str, Any],
        outcome_code: str,
        output_digest: str | None,
        verify_evidence: VerifyEvidence,
    ) -> tuple[str, dict[str, Any]]:
        try:
            run_params = json.loads(str(run["run_parameters_json"]))
        except ValueError as exc:
            raise WorkflowStoreError(
                "RUN_PARAMETERS_JSON_INVALID", "Invalid run_parameters_json"
            ) from exc
        run_base_sha = (
            str(run_params["base_commit_sha"])
            if isinstance(run_params, dict) and type(run_params.get("base_commit_sha")) is str
            else ""
        )
        try:
            verify_doc, _, verify_digest = canonicalize_verify_evidence(
                verify_evidence, expected_base_commit_sha=run_base_sha
            )
        except WorkspaceProbeError as exc:
            if exc.code in ("INVALID_VERIFY_PROVENANCE", "VERIFY_BASE_COMMIT_MISMATCH"):
                raise WorkflowPolicyError(exc.code, exc.detail) from exc
            raise WorkflowSchemaError(exc.code, exc.detail) from exc
        expected_passed = outcome_code == "verify_passed"
        if outcome_code in ("verify_failed", "verify_passed") and (
            verify_evidence.passed is not expected_passed
        ):
            raise WorkflowPolicyError(
                "VERIFY_VERDICT_MISMATCH",
                f"verify_evidence.passed={verify_evidence.passed!r} mismatches {outcome_code!r}",
            )
        if output_digest is not None and not _safe_str_equal(output_digest, verify_digest):
            raise WorkflowPolicyError(
                "VERIFY_OUTPUT_DIGEST_MISMATCH",
                "output_digest does not match canonical VerifyEvidence digest",
            )
        return verify_digest, verify_doc

    def _validate_step_verify_evidence_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        step: Mapping[str, Any],
        outcome_code: str,
        output_digest: str | None,
        verify_evidence: VerifyEvidence | None,
    ) -> tuple[str | None, dict[str, Any] | None]:
        plan_body = _load_plan_body_in_tx(conn, run)
        state_dict = _find_state_dict(plan_body, str(step["state_name"]))
        is_verify_state = (
            state_dict.get("shape") == "deterministic"
            and state_dict.get("action") == "safe_run_verify"
        )
        if not is_verify_state or outcome_code == "verify_probe_error":
            if verify_evidence is not None:
                raise WorkflowPolicyError(
                    "UNEXPECTED_VERIFY_EVIDENCE",
                    "verify_evidence is only allowed on safe_run_verify outcomes",
                )
            return output_digest, None
        if outcome_code == "verify_failed" and verify_evidence is None:
            raise WorkflowSchemaError(
                "VERIFY_EVIDENCE_REQUIRED",
                "Settling verify_failed requires bounded VerifyEvidence",
            )
        if verify_evidence is None:
            return output_digest, None
        return self._check_verify_evidence_against_run(
            run=run,
            outcome_code=outcome_code,
            output_digest=output_digest,
            verify_evidence=verify_evidence,
        )

    def apply_step_or_tool_result(
        self,
        *,
        run_id: str,
        step_id: str,
        lease_epoch: int,
        grant_generation: int,
        outcome_code: str,
        output_digest: str | None = None,
        failure_reason: str | None = None,
        verify_evidence: VerifyEvidence | None = None,
    ) -> StepTransitionResult:
        """Flow C: apply step result strictly after passing post-lock epoch/generation/lease fence."""
        self.assert_store_not_degraded()
        check_no_control_or_bidi(outcome_code, label="outcome_code")
        if not FIELD_RE.match(outcome_code):
            raise WorkflowSchemaError("INVALID_OUTCOME_CODE", f"Invalid outcome_code: {outcome_code!r}")
        if output_digest is not None:
            validate_hex_sha256(output_digest, label="output_digest")
        if failure_reason is not None:
            check_no_control_or_bidi(failure_reason, label="failure_reason")
        with self.store.write_tx() as conn:
            self.assert_store_not_degraded()
            decision_now_us = self.clock.wall_us()
            run, lane, step = self._verify_result_fence_in_tx(
                conn,
                run_id=run_id,
                step_id=step_id,
                lease_epoch=lease_epoch,
                grant_generation=grant_generation,
                decision_now_us=decision_now_us,
            )
            effective_digest, verify_doc = self._validate_step_verify_evidence_in_tx(
                conn,
                run=run,
                step=step,
                outcome_code=outcome_code,
                output_digest=output_digest,
                verify_evidence=verify_evidence,
            )
            conn.execute(
                """
                UPDATE workflow_steps
                   SET status = 'completed',
                       outcome_code = ?,
                       output_digest = ?,
                       failure_reason = ?,
                       updated_at_us = ?
                 WHERE run_id = ? AND step_id = ? AND status = 'leased'
                """,
                (outcome_code, effective_digest, failure_reason, decision_now_us, run_id, step_id),
            )
            event_payload: dict[str, Any] = {
                "failure_reason": failure_reason,
                "outcome_code": outcome_code,
                "output_digest": effective_digest,
            }
            if verify_doc is not None:
                event_payload["verify_evidence"] = verify_doc
            seq, _ = append_workflow_event_in_tx(
                conn,
                run_id=run_id,
                event_type="step_completed",
                lane_key=str(lane["lane_key"]),
                step_id=step_id,
                payload=event_payload,
                now_us=decision_now_us,
            )
            if step["idempotency_key"] is not None:
                conn.execute(
                    """
                    UPDATE step_idempotency_keys
                       SET outcome_status = 'completed',
                           output_digest = ?,
                           failure_reason = ?,
                           recorded_seq = ?
                     WHERE run_id = ? AND idempotency_key = ?
                    """,
                    (effective_digest, failure_reason, seq, run_id, str(step["idempotency_key"])),
                )
            return self._advance_statechart_in_tx(
                conn,
                run=run,
                lane=lane,
                completed_step_id=step_id,
                state_name=str(step["state_name"]),
                outcome_code=outcome_code,
                now_us=decision_now_us,
            )

    def _is_run_lease_active_in_tx(
        self,
        conn: sqlite3.Connection,
        run: Mapping[str, Any],
        *,
        now_us: int,
    ) -> bool:
        try:
            self._verify_run_lease_in_tx(conn, run, now_us=now_us)
            return True
        except WorkflowLeaseError:
            return False

    def _reconcile_completed_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        actor_id: str,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        step: Mapping[str, Any],
        outcome_code: str | None,
        evidence_digest: str,
        note: str,
        now_us: int,
    ) -> None:
        run_id = str(run["run_id"])
        step_id = str(step["step_id"])
        plan_body = _load_plan_body_in_tx(conn, run)
        if (
            type(outcome_code) is not str
            or not outcome_code
            or _find_transition_dict(plan_body, str(step["state_name"]), outcome_code) is None
        ):
            raise WorkflowSchemaError(
                "INVALID_RECONCILE_OUTCOME_CODE",
                f"Reconcile completed requires a declared transition outcome_code for state {step['state_name']!r}",
            )
        conn.execute(
            """
            UPDATE workflow_steps
               SET status = 'completed',
                   outcome_code = ?,
                   output_digest = ?,
                   updated_at_us = ?
             WHERE run_id = ? AND step_id = ? AND status = 'uncertain_needs_reconcile'
            """,
            (outcome_code, evidence_digest, now_us, run_id, step_id),
        )
        _record_reconciliation_receipt_in_tx(
            conn,
            actor_id=actor_id,
            run_id=run_id,
            step=step,
            resolution_outcome="completed",
            evidence_digest=evidence_digest,
            failure_reason=step["failure_reason"],
            note=note,
            supervisor_epoch=self.supervisor_epoch,
            now_us=now_us,
        )
        if str(run["status"]) in _TERMINAL_RUN_STATUSES:
            return
        if str(lane["active_step_id"]) == step_id:
            tr = self._advance_statechart_in_tx(
                conn,
                run=run,
                lane=lane,
                completed_step_id=step_id,
                state_name=str(step["state_name"]),
                outcome_code=outcome_code,
                now_us=now_us,
            )
            if tr.terminal:
                return
        lease_valid = self._is_run_lease_active_in_tx(conn, run, now_us=now_us)
        _update_run_pause_after_reconcile_in_tx(
            conn,
            run=run,
            lease_valid=lease_valid,
            now_us=now_us,
            wake_grace_us=self.wake_grace_us,
        )

    def _reconcile_requeue_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        actor_id: str,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        step: Mapping[str, Any],
        evidence_digest: str,
        note: str,
        now_us: int,
    ) -> None:
        run_id = str(run["run_id"])
        step_id = str(step["step_id"])
        if str(run["status"]) in _TERMINAL_RUN_STATUSES:
            raise WorkflowPolicyError(
                "REQUEUE_DISALLOWED",
                f"Cannot requeue step {step_id} on terminal run {run_id}",
            )
        if str(lane["active_step_id"]) != step_id:
            raise WorkflowPolicyError(
                "REQUEUE_DISALLOWED",
                f"Cannot requeue non-active step {step_id} on lane {lane['lane_key']}",
            )
        if int(step["attempt_no"]) >= int(step["max_attempts"]):
            raise WorkflowPolicyError(
                "REQUEUE_DISALLOWED",
                f"Step {step_id} exhausted max_attempts ({step['max_attempts']})",
            )
        conn.execute(
            """
            UPDATE workflow_steps
               SET status = 'pending',
                   lease_epoch = 0,
                   grant_generation = 0,
                   updated_at_us = ?
             WHERE run_id = ? AND step_id = ? AND status = 'uncertain_needs_reconcile'
            """,
            (now_us, run_id, step_id),
        )
        lease_valid = self._is_run_lease_active_in_tx(conn, run, now_us=now_us)
        _update_run_pause_after_reconcile_in_tx(
            conn,
            run=run,
            lease_valid=lease_valid,
            now_us=now_us,
            wake_grace_us=self.wake_grace_us,
        )
        _record_reconciliation_receipt_in_tx(
            conn,
            actor_id=actor_id,
            run_id=run_id,
            step=step,
            resolution_outcome="requeue_pending",
            evidence_digest=evidence_digest,
            failure_reason=step["failure_reason"],
            note=note,
            supervisor_epoch=self.supervisor_epoch,
            now_us=now_us,
        )

    def _reconcile_terminal_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        actor_id: str,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        step: Mapping[str, Any],
        resolution_outcome: str,
        evidence_digest: str,
        note: str,
        now_us: int,
    ) -> None:
        run_id = str(run["run_id"])
        step_id = str(step["step_id"])
        mapped_status = _RECONCILE_TO_STEP_STATUS[resolution_outcome]
        failure_reason = note or f"operator_reconciled_{resolution_outcome}"
        conn.execute(
            """
            UPDATE workflow_steps
               SET status = ?,
                   failure_reason = ?,
                   updated_at_us = ?
             WHERE run_id = ? AND step_id = ? AND status = 'uncertain_needs_reconcile'
            """,
            (mapped_status, failure_reason, now_us, run_id, step_id),
        )
        _record_reconciliation_receipt_in_tx(
            conn,
            actor_id=actor_id,
            run_id=run_id,
            step=step,
            resolution_outcome=resolution_outcome,
            evidence_digest=evidence_digest,
            failure_reason=failure_reason,
            note=note,
            supervisor_epoch=self.supervisor_epoch,
            now_us=now_us,
        )
        if str(run["status"]) in _TERMINAL_RUN_STATUSES:
            return
        terminal_status = "failed" if resolution_outcome == "failed_terminal" else "cancelled"
        counts: dict[str, int] = json.loads(str(lane["iteration_counts_json"]))
        self._settle_terminal_run_in_tx(
            conn,
            run=run,
            lane=lane,
            completed_step_id=step_id,
            outcome_code=f"reconciled_{resolution_outcome}",
            dst_state_name=terminal_status,
            terminal_status=terminal_status,
            counts=counts,
            now_us=now_us,
            failure_reason=failure_reason,
        )

    def reconcile_step(
        self,
        actor: Principal,
        *,
        run_id: str,
        step_id: str,
        resolution_outcome: str,
        evidence_digest: str,
        outcome_code: str | None = None,
        note: str = "",
    ) -> None:
        """OPERATOR-only reconciliation for an uncertain_needs_reconcile step."""
        self.assert_store_not_degraded()
        if actor.role != Role.OPERATOR:
            raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "reconcile_step requires OPERATOR")
        validate_opaque_id(actor.identifier, label=_LABEL_ACTOR_IDENTIFIER)
        validate_hex_sha256(evidence_digest, label="evidence_digest")
        if resolution_outcome not in _RECONCILE_TO_STEP_STATUS:
            raise WorkflowSchemaError(
                "INVALID_RECONCILE_RESOLUTION",
                f"Unsupported resolution_outcome: {resolution_outcome!r}",
            )
        if outcome_code is not None:
            check_no_control_or_bidi(outcome_code, label="outcome_code")
            if not FIELD_RE.match(outcome_code):
                raise WorkflowSchemaError(
                    "INVALID_RECONCILE_OUTCOME_CODE",
                    f"Invalid reconcile outcome_code: {outcome_code!r}",
                )
        check_no_control_or_bidi(note, label="note", allow_newlines=True)
        with self.store.write_tx() as conn:
            self.assert_store_not_degraded()
            now_us = self.clock.wall_us()
            run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
            step = conn.execute(_SQL_SELECT_STEP, (run_id, step_id)).fetchone()
            if run is None or step is None or str(step["status"]) != "uncertain_needs_reconcile":
                raise WorkflowPolicyError(
                    "STEP_NOT_UNCERTAIN",
                    f"Step {step_id} on run {run_id} is not uncertain_needs_reconcile",
                )
            lane = conn.execute(_SQL_SELECT_LANE, (run_id, str(step["lane_key"]))).fetchone()
            if lane is None:
                raise WorkflowStoreError("LANE_NOT_FOUND", f"Lane missing for {run_id}:{step_id}")
            if resolution_outcome == "completed":
                self._reconcile_completed_in_tx(
                    conn,
                    actor_id=actor.identifier,
                    run=run,
                    lane=lane,
                    step=step,
                    outcome_code=outcome_code,
                    evidence_digest=evidence_digest,
                    note=note,
                    now_us=now_us,
                )
            elif resolution_outcome == "requeue_pending":
                self._reconcile_requeue_in_tx(
                    conn,
                    actor_id=actor.identifier,
                    run=run,
                    lane=lane,
                    step=step,
                    evidence_digest=evidence_digest,
                    note=note,
                    now_us=now_us,
                )
            else:
                self._reconcile_terminal_in_tx(
                    conn,
                    actor_id=actor.identifier,
                    run=run,
                    lane=lane,
                    step=step,
                    resolution_outcome=resolution_outcome,
                    evidence_digest=evidence_digest,
                    note=note,
                    now_us=now_us,
                )

    def verify_gate_plan_and_state_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        step: Mapping[str, Any],
        action_id: str,
        expected_gate_kind: str,
        verified_snapshot_pin: bool,
    ) -> tuple[dict[str, Any], dict[str, Any], str]:
        """Verify ruling 6.7 rows 9-10 and ruling 6.8 gate_kind & GateSnapshotPin proof."""
        if expected_gate_kind not in ("code_review", "decision"):
            raise WorkflowPolicyError(
                ERR_TARGET_CHANGED,
                f"Invalid expected_gate_kind: {expected_gate_kind!r}",
            )
        if type(verified_snapshot_pin) is not bool:
            raise WorkflowPolicyError(
                ERR_TARGET_CHANGED,
                "verified_snapshot_pin must be a bool",
            )
        plan_body = _load_plan_body_in_tx(conn, run)
        state_name = str(step["state_name"])
        try:
            state_dict = _find_state_dict(plan_body, state_name)
        except WorkflowStoreError as exc:
            raise WorkflowStoreError(ERR_SNAPSHOT_INTEGRITY_FAILED, str(exc)) from exc
        if str(state_dict.get("shape")) != "human_gate_async":
            raise WorkflowPolicyError(
                ERR_TARGET_CHANGED,
                f"State {state_name!r} is not human_gate_async",
            )
        require_pin = bool(state_dict.get("require_commit_pin", False))
        plan_gate_kind = "code_review" if require_pin else "decision"
        if plan_gate_kind != expected_gate_kind:
            raise WorkflowPolicyError(
                ERR_TARGET_CHANGED,
                f"Plan gate_kind {plan_gate_kind!r} disagrees with item gate_kind {expected_gate_kind!r}",
            )
        if (
            require_pin
            and action_id in APPROVING_GATE_ACTIONS
            and verified_snapshot_pin is not True
        ):
            raise WorkflowPolicyError(
                ERR_TARGET_CHANGED,
                "Approving action on require_commit_pin gate requires verified GateSnapshotPin",
            )
        if action_id not in state_dict.get("actions", ()):
            raise WorkflowPolicyError(
                ERR_INVALID_ACTION_FOR_REVISION,
                f"Action {action_id!r} is not declared on gate state {state_name!r}",
            )
        outcome_code = GATE_ACTION_TO_WHEN[action_id]
        tr = _find_transition_dict(plan_body, state_name, outcome_code)
        if tr is None:
            raise WorkflowPolicyError(
                ERR_INVALID_ACTION_FOR_REVISION,
                f"Gate state {state_name!r} declares no {outcome_code!r} transition",
            )
        if action_id == "reject" and require_pin:
            dst_state = _find_state_dict(plan_body, str(tr["dst"]))
            if not dst_state.get("terminal") or str(dst_state.get("action")) != "terminal_reject":
                raise WorkflowPolicyError(
                    ERR_INVALID_ACTION_FOR_REVISION,
                    f"Gate state {state_name!r} gate_reject does not target terminal_reject",
                )
        return plan_body, state_dict, outcome_code

    def verify_gate_run_lease_and_lane_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        aw: Mapping[str, Any],
        awakeable_token_hash: str,
        now_us: int,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Run ruling 6.7 rows 4-8 in exact order using awakeable-sourced run/lane/step."""
        run_id = str(aw["run_id"])
        lane_key = str(aw["lane_key"])
        step_id = str(aw["step_id"])
        run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
        if run is None:
            raise WorkflowStaleError(ERR_STEP_SUPERSEDED, f"Unknown run {run_id}")
        if str(run["status"]) == "paused" or str(run["pause_reasons_json"]) != "[]":
            raise WorkflowPolicyError(ERR_RUN_PAUSED, f"Run {run_id} is paused")
        if str(run["status"]) != "running":
            raise WorkflowStaleError(ERR_STEP_SUPERSEDED, f"Run {run_id} not running")
        try:
            self._verify_run_lease_in_tx(conn, run, now_us=now_us)
        except (WorkflowLeaseError, WorkflowStaleError) as exc:
            raise WorkflowStaleError(ERR_STEP_SUPERSEDED, str(exc)) from exc
        lane = conn.execute(_SQL_SELECT_LANE, (run_id, lane_key)).fetchone()
        step = conn.execute(_SQL_SELECT_STEP, (run_id, step_id)).fetchone()
        if (
            lane is None
            or step is None
            or not _awakeable_lane_step_matches(lane, step, aw, awakeable_token_hash)
        ):
            raise WorkflowStaleError(
                ERR_STEP_SUPERSEDED,
                f"Lane/step state does not match awakeable for {run_id}:{step_id}",
            )
        return dict(run), dict(lane), dict(step)

    def consume_gate_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run_id: str,
        lane_key: str,
        step_id: str,
        awakeable_token_hash: str,
        action_id: str,
        now_us: int,
        receipt_digest: str | None = None,
        expected_gate_kind: str,
        verified_snapshot_pin: bool,
    ) -> StepTransitionResult:
        """Advance lane state inside inbox_resolve's BEGIN IMMEDIATE after awakeable consumption."""
        if not conn.in_transaction:
            raise WorkflowStoreError(
                _ERR_TRANSACTION_REQUIRED,
                "consume_gate_in_tx must be called inside an active SQLite transaction",
            )
        self.assert_store_not_degraded()
        require_strict_int(now_us, label="now_us", min_value=0)
        validate_hex_sha256(awakeable_token_hash, label="awakeable_token_hash")
        if action_id not in GATE_ACTION_TO_WHEN:
            raise WorkflowSchemaError("INVALID_GATE_ACTION", f"Unsupported action_id: {action_id!r}")
        if receipt_digest is not None:
            validate_hex_sha256(receipt_digest, label="receipt_digest")

        aw = conn.execute(
            "SELECT * FROM workflow_awakeables WHERE token_hash = ?", (awakeable_token_hash,)
        ).fetchone()
        if (
            aw is None
            or str(aw["run_id"]) != run_id
            or str(aw["lane_key"]) != lane_key
            or str(aw["step_id"]) != step_id
            or aw["consumed_at_us"] is None
            or aw["invalidated_at_us"] is not None
        ):
            raise WorkflowPolicyError(
                "AWAKEABLE_NOT_CONSUMED",
                "consume_gate_in_tx requires an already-consumed non-invalidated awakeable",
            )
        if int(aw["expires_at_us"]) <= now_us:
            raise WorkflowPolicyError(
                ERR_AWAKEABLE_EXPIRED,
                f"Awakeable {awakeable_token_hash} expired at {aw['expires_at_us']} <= {now_us}",
            )
        run, lane, step = self.verify_gate_run_lease_and_lane_in_tx(
            conn,
            aw=aw,
            awakeable_token_hash=awakeable_token_hash,
            now_us=now_us,
        )
        _, _, outcome_code = self.verify_gate_plan_and_state_in_tx(
            conn,
            run=run,
            step=step,
            action_id=action_id,
            expected_gate_kind=expected_gate_kind,
            verified_snapshot_pin=verified_snapshot_pin,
        )
        conn.execute(
            """
            UPDATE workflow_steps
               SET status = 'completed',
                   outcome_code = ?,
                   output_digest = ?,
                   updated_at_us = ?
             WHERE run_id = ? AND step_id = ? AND status = 'awaiting_gate'
            """,
            (outcome_code, receipt_digest, now_us, run_id, step_id),
        )
        append_workflow_event_in_tx(
            conn,
            run_id=run_id,
            event_type="gate_consumed",
            lane_key=lane_key,
            step_id=step_id,
            payload={
                "action_id": action_id,
                "awakeable_token_hash": awakeable_token_hash,
                "outcome_code": outcome_code,
            },
            now_us=now_us,
        )
        return self._advance_statechart_in_tx(
            conn,
            run=run,
            lane=lane,
            completed_step_id=step_id,
            state_name=str(step["state_name"]),
            outcome_code=outcome_code,
            now_us=now_us,
        )

    def _escalate_awakeable_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        aw: Mapping[str, Any],
        step: Mapping[str, Any],
        now_us: int,
    ) -> bool:
        plan_body = _load_plan_body_in_tx(conn, run)
        state_dict = _find_state_dict(plan_body, str(step["state_name"]))
        ttl_us = int(state_dict["ttl_s"]) * 1_000_000
        new_expires_at_us = now_us + ttl_us
        token_hash = str(aw["token_hash"])
        run_id = str(aw["run_id"])
        lane_key = str(aw["lane_key"])
        step_id = str(aw["step_id"])
        cur = conn.execute(
            """
            UPDATE workflow_awakeables
               SET escalated_at_us = ?,
                   expires_at_us = ?
             WHERE token_hash = ?
               AND escalated_at_us IS NULL
               AND consumed_at_us IS NULL
               AND invalidated_at_us IS NULL
            """,
            (now_us, new_expires_at_us, token_hash),
        )
        if cur.rowcount != 1:
            return False
        open_items = [
            dict(r)
            for r in conn.execute(
                """
                SELECT * FROM human_inbox_items
                 WHERE workflow_run_id = ?
                   AND awakeable_ref = ?
                   AND status = 'open'
                """,
                (run_id, token_hash),
            ).fetchall()
        ]
        bumped = False
        for item_row in open_items:
            old_rev = int(item_row["item_revision"])
            new_rev = old_rev + 1
            new_pin = compute_repinned_v2_if_valid_in_tx(
                conn, item_row, new_item_revision=new_rev
            )
            inbox_cur = conn.execute(
                """
                UPDATE human_inbox_items
                   SET severity = CASE WHEN severity = 'critical' THEN 'critical' ELSE 'high' END,
                       snooze_until_us = NULL,
                       item_revision = ?,
                       review_pin_v2_sha256 = ?,
                       updated_at_us = ?
                 WHERE item_id = ?
                   AND item_revision = ?
                   AND status = 'open'
                """,
                (new_rev, new_pin, now_us, str(item_row["item_id"]), old_rev),
            )
            if inbox_cur.rowcount > 0:
                bumped = True
        if bumped:
            conn.execute("UPDATE human_inbox_seq SET last_seq = last_seq + 1 WHERE id = 1")
        append_workflow_event_in_tx(
            conn,
            run_id=run_id,
            event_type="gate_escalated",
            lane_key=lane_key,
            step_id=step_id,
            payload={"new_expires_at_us": new_expires_at_us, "token_hash": token_hash},
            now_us=now_us,
        )
        append_audit_log_in_tx(
            conn,
            actor=_HOST_WORKFLOW_ENGINE_ACTOR,
            action="workflow.gate_escalated",
            target=f"{run_id}:{step_id}",
            outcome="escalated",
            detail={
                "new_expires_at_us": new_expires_at_us,
                "run_id": run_id,
                "step_id": step_id,
                "token_hash": token_hash,
            },
            now_us=now_us,
        )
        return True

    def _expire_awakeable_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        step: Mapping[str, Any],
        token_hash: str,
        outcome_code: str,
        step_status: str,
        reason: str,
        now_us: int,
    ) -> bool:
        run_id = str(run["run_id"])
        step_id = str(step["step_id"])
        cur = conn.execute(
            """
            UPDATE workflow_steps
               SET status = ?,
                   outcome_code = ?,
                   failure_reason = ?,
                   updated_at_us = ?
             WHERE run_id = ? AND step_id = ? AND status = 'awaiting_gate'
            """,
            (step_status, outcome_code, reason, now_us, run_id, step_id),
        )
        if cur.rowcount != 1:
            return False
        supersede_gate_in_tx(
            conn,
            run_id=run_id,
            awakeable_ref=token_hash,
            new_status="expired",
            reason=reason,
            now_us=now_us,
        )
        self._advance_statechart_in_tx(
            conn,
            run=run,
            lane=lane,
            completed_step_id=step_id,
            state_name=str(step["state_name"]),
            outcome_code=outcome_code,
            now_us=now_us,
        )
        return True

    def _dispatch_awakeable_timeout_action_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        step: Mapping[str, Any],
        aw: Mapping[str, Any],
        token_hash: str,
        now_us: int,
    ) -> str | None:
        on_timeout = str(aw["on_timeout"])
        if on_timeout == "escalate" and aw["escalated_at_us"] is None:
            ok = self._escalate_awakeable_in_tx(conn, run=run, aw=aw, step=step, now_us=now_us)
            return token_hash if ok else None
        timeout_map = {
            "escalate": ("gate_timeout_fail", "failed_terminal", "escalation_ttl_expired"),
            "fail": ("gate_timeout_fail", "failed_terminal", "gate_timeout"),
            "cancel": ("gate_timeout_cancel", "cancelled", "gate_timeout"),
        }
        outcome_code, step_status, reason = timeout_map[on_timeout]
        ok = self._expire_awakeable_in_tx(
            conn,
            run=run,
            lane=lane,
            step=step,
            token_hash=token_hash,
            outcome_code=outcome_code,
            step_status=step_status,
            reason=reason,
            now_us=now_us,
        )
        return token_hash if ok else None

    def _process_expired_awakeable_in_tx(
        self,
        conn: sqlite3.Connection,
        aw: Mapping[str, Any],
        *,
        now_us: int,
    ) -> str | None:
        run_id = str(aw["run_id"])
        token_hash = str(aw["token_hash"])
        run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
        if run is None or str(run["status"]) != "running":
            return None
        if not self._is_run_lease_active_in_tx(conn, run, now_us=now_us):
            self.revoke_run_in_tx(
                conn,
                run_id=run_id,
                actor_id=_HOST_LEASE_EXPIRY_ACTOR,
                reason=ERR_LEASE_EXPIRED_REVOKE_REQUIRED,
                now_us=now_us,
            )
            return token_hash
        lane = conn.execute(_SQL_SELECT_LANE, (run_id, str(aw["lane_key"]))).fetchone()
        step = conn.execute(_SQL_SELECT_STEP, (run_id, str(aw["step_id"]))).fetchone()
        if lane is None or step is None or not _awakeable_lane_step_matches(lane, step, aw, token_hash):
            return None
        try:
            _load_plan_body_in_tx(conn, run)
        except WorkflowStoreError:
            return None
        return self._dispatch_awakeable_timeout_action_in_tx(
            conn,
            run=run,
            lane=lane,
            step=step,
            aw=aw,
            token_hash=token_hash,
            now_us=now_us,
        )

    def check_gate_timeouts(self) -> list[str]:
        """Process expired open awakeables on running runs (fail, cancel, two-stage escalate)."""
        self.assert_store_not_degraded()
        processed: list[str] = []
        with self.store.write_tx() as conn:
            self.assert_store_not_degraded()
            decision_now_us = self.clock.wall_us()
            rows = conn.execute(
                """
                SELECT a.*
                  FROM workflow_awakeables a
                  JOIN workflow_runs r ON r.run_id = a.run_id
                 WHERE r.status = 'running'
                   AND a.consumed_at_us IS NULL
                   AND a.invalidated_at_us IS NULL
                   AND a.expires_at_us <= ?
                 ORDER BY a.expires_at_us ASC, a.token_hash ASC
                """,
                (decision_now_us,),
            ).fetchall()
            for aw in rows:
                token_hash = self._process_expired_awakeable_in_tx(
                    conn, aw, now_us=decision_now_us
                )
                if token_hash is not None:
                    processed.append(token_hash)
        return processed

    def revoke_run_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run_id: str,
        actor_id: str,
        reason: str,
        now_us: int,
    ) -> list[str]:
        """Atomically revoke a run, cancel timers/steps, supersede gates, and release leases."""
        if not conn.in_transaction:
            raise WorkflowStoreError(
                _ERR_TRANSACTION_REQUIRED,
                "revoke_run_in_tx must be called inside an active SQLite transaction",
            )
        self.assert_store_not_degraded()
        notify_fn = getattr(self.lease_port, "notify_run_revoked_local_first", None)
        hook_err: str | None = None
        if callable(notify_fn):
            try:
                try:
                    hook_err = notify_fn(run_id, reason, conn=conn)
                except TypeError:
                    hook_err = notify_fn(run_id, reason)
            except Exception as exc:
                hook_err = f"revocation_hook_failed:{type(exc).__name__}"
        cancelled = store_revoke_run_in_tx(
            conn,
            run_id=run_id,
            actor_id=actor_id,
            reason=reason,
            now_us=now_us,
            lease_port=self.lease_port,
        )
        if isinstance(hook_err, str) and hook_err:
            append_audit_log_in_tx(
                conn,
                actor=actor_id,
                action="supervision_revocation_hook_incomplete",
                target=run_id,
                outcome="incomplete",
                detail={"error": hook_err, "reason": reason, "run_id": run_id},
                now_us=now_us,
            )
        return cancelled

    def stop_paused_run(
        self,
        operator_session: OperatorSession,
        *,
        run_id: str,
        reason: str = "operator_stopped",
    ) -> list[str]:
        """Operator-authenticated revocation of a paused run (preserving uncertain steps)."""
        self.assert_store_not_degraded()
        operator_session.require_operator()
        check_no_control_or_bidi(reason, label="reason", allow_newlines=False)
        with self.store.write_tx() as conn:
            self.assert_store_not_degraded()
            now_us = self.clock.wall_us()
            run = conn.execute(
                "SELECT status FROM workflow_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if run is None or str(run["status"]) != "paused":
                raise WorkflowPolicyError(
                    "RUN_NOT_PAUSED", f"Run {run_id} is not in paused status"
                )
            return self.revoke_run_in_tx(
                conn,
                run_id=run_id,
                actor_id=operator_session.principal_id,
                reason=reason,
                now_us=now_us,
            )
