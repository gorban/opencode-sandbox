"""Wave 2D durable SQLite quota ledger, route picks, and reservation lifecycle helpers."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import hmac
import json
import secrets
import sqlite3
from typing import Any, Literal, TypeGuard

from oc_workflow.canonical import (
    PLAN_DIGEST_DOMAIN,
    check_no_control_or_bidi,
    domain_sha256,
    require_strict_int,
    validate_daemon_incarnation,
    validate_hex_sha256,
    validate_opaque_id,
)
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
    ERR_STALE_SUPERVISOR_EPOCH,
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
    ClockPort,
    EffectiveTargetScope,
    Principal,
    ReservationFence,
    Role,
    RunRoutePickAuthorizerPort,
    SystemClock,
    TransactionalQuotaLedgerPort,
    WorkflowLeasePort,
    persisted_lease_expiry_reason,
    read_clock_bracket,
)
from oc_workflow.staging import degraded_marker_present_or_unsafe
from oc_workflow.store import (
    WorkflowStore,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
)
from oc_workflow.supervision_policy import QuotaLedgerPort, QuotaReservation
from oc_workflow.supervision_schema import _REASONING_INDEX, validate_route_id

QUOTA_IDEM_DOMAIN = "oc-wf-quota-idem-v2:"
MAX_OPEN_ROUTE_PICKS_PER_RUN = 64

STATUS_PENDING_RESERVE = "pending_reserve"
STATUS_RESERVED_UNSTARTED = "reserved_unstarted"
STATUS_DISPATCHED_INFLIGHT = "dispatched_inflight"
STATUS_PENDING_SETTLE = "pending_settle"
STATUS_SETTLED = "settled"
STATUS_PENDING_RELEASE = "pending_release"
STATUS_RELEASED = "released"
STATUS_RETAINED_UNCERTAIN = "retained_uncertain"

ReservationStatus = Literal[
    "pending_reserve",
    "reserved_unstarted",
    "dispatched_inflight",
    "pending_settle",
    "settled",
    "pending_release",
    "released",
    "retained_uncertain",
]

ACTIVE_RESERVATION_STATUSES: frozenset[str] = frozenset(
    {
        STATUS_PENDING_RESERVE,
        STATUS_RESERVED_UNSTARTED,
        STATUS_DISPATCHED_INFLIGHT,
        STATUS_PENDING_SETTLE,
        STATUS_PENDING_RELEASE,
        STATUS_RETAINED_UNCERTAIN,
    }
)
TERMINAL_RUN_STATUSES: frozenset[str] = frozenset({"completed", "failed", "cancelled", "revoked"})

EVENT_QUOTA_RELEASE_DEFERRED = "workflow.quota_release_deferred"
EVENT_QUOTA_SETTLE_DEFERRED = "workflow.quota_settle_deferred"
EVENT_QUOTA_TERMINAL_CONFLICT = "workflow.quota_terminal_conflict"
EVENT_ROUTE_PICK_RECORDED = "workflow.route_pick_recorded"

_REASON_ROUTE_BUDGET_EXHAUSTED = "route_budget_exhausted"
_REASON_RUN_BUDGET_EXHAUSTED = "run_budget_exhausted"
_ACTOR_HOST_QUOTA = "host:quota_ledger"
_CHANNEL_ORCH_MCP = "orchestrator_mcp"
_POLICY_ORCH_PICK = "orchestrator_pick_from_pool"
_SQL_UPDATE_RES_STATUS_SETTLED_AT = (
    "UPDATE workflow_route_reservations SET status = ?, settled_at_us = ? "
    "WHERE quota_idem_key = ?"
)
_SQL_UPDATE_RES_BY_ID_STATUS = (
    "UPDATE workflow_route_reservations SET status = ?, settled_at_us = ? "
    "WHERE reservation_id = ?"
)
_SQL_SELECT_RES_BY_ID = (
    "SELECT * FROM workflow_route_reservations WHERE reservation_id = ?"
)
_SQL_SELECT_BUDGET_BY_SCOPE = (
    "SELECT limit_microusd, settled_microusd FROM workflow_quota_budgets "
    "WHERE budget_scope = ?"
)


_SEMANTICS_VERSION_WAVE2_V2 = "wave2-statechart-v2"
_MAX_SLOT_ID_LEN = 128
_MSG_MALFORMED_EXT_RES_ID = (
    "External ledger admitted reservation without valid opaque reservation_id"
)
_CODE_DUP_EXT_RES_ID = "DUPLICATE_EXTERNAL_RESERVATION_ID"
_MSG_DUP_EXT_RES_ID = "External ledger returned a duplicate reservation_id already bound to another key"
_SCOPE_PREFIX_ROUTE = "route:"
_SCOPE_PREFIX_RUN = "run:"


def _const_eq(left: Any, right: Any) -> bool:
    if type(left) is not str or type(right) is not str:
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def validate_route_slot_id(slot_id: str, *, expected_stage_id: str | None = None) -> str:
    """Validate canonical Wave 2D slot_id (stage:<s_id> | branch:<s_id>:<b_id> | subagent:<s_id>:<sub_id>)."""
    if not isinstance(slot_id, str) or not slot_id or len(slot_id) > _MAX_SLOT_ID_LEN:
        raise WorkflowSchemaError("INVALID_ROUTE_SLOT_ID", "slot_id must be a bounded non-empty string")
    check_no_control_or_bidi(slot_id, label="slot_id")
    parts = slot_id.split(":")
    kind = parts[0]
    if kind == "stage" and len(parts) == 2:
        stage_part = validate_opaque_id(parts[1], label="slot_stage_id")
    elif kind in ("branch", "subagent") and len(parts) == 3:
        stage_part = validate_opaque_id(parts[1], label="slot_stage_id")
        validate_opaque_id(parts[2], label=f"slot_{kind}_id")
    else:
        raise WorkflowSchemaError(
            "INVALID_ROUTE_SLOT_ID",
            f"slot_id {slot_id!r} must be stage:<id>, branch:<stage>:<id>, or subagent:<stage>:<id>",
        )
    if expected_stage_id is not None and stage_part != expected_stage_id:
        raise WorkflowPolicyError(
            ERR_ROUTE_SLOT_MISMATCH,
            f"slot_id {slot_id!r} stage {stage_part!r} does not match expected stage {expected_stage_id!r}",
        )
    return slot_id


def compute_quota_idem_key(
    *,
    run_id: str,
    step_id: str,
    slot_id: str,
    branch_id: str | None,
    subagent_id: str | None,
    spawn_seq: int,
    dispatch_nonce: str,
    route_id: str,
) -> str:
    """Compute a unique per-candidate QuotaLedger idempotency key."""
    validate_opaque_id(run_id, label="run_id")
    validate_opaque_id(step_id, label="step_id")
    validate_route_slot_id(slot_id)
    if branch_id is not None:
        validate_opaque_id(branch_id, label="branch_id")
    if subagent_id is not None:
        validate_opaque_id(subagent_id, label="subagent_id")
    validate_opaque_id(dispatch_nonce, label="dispatch_nonce")
    validate_route_id(route_id)
    require_strict_int(spawn_seq, label="spawn_seq", min_value=0)
    return domain_sha256(
        QUOTA_IDEM_DOMAIN,
        {
            "branch_id": branch_id,
            "dispatch_nonce": dispatch_nonce,
            "route_id": route_id,
            "run_id": run_id,
            "slot_id": slot_id,
            "spawn_seq": spawn_seq,
            "step_id": step_id,
            "subagent_id": subagent_id,
        },
    )


def _route_budget_scope(route_id: str) -> str:
    return f"route:{route_id}"


def _run_budget_scope(run_id: str) -> str:
    return f"run:{run_id}"


def _sum_active_reserved_for_route_in_tx(
    conn: sqlite3.Connection,
    route_id: str,
    *,
    exclude_idem_keys: frozenset[str] = frozenset(),
) -> int:
    if exclude_idem_keys:
        keys = sorted(exclude_idem_keys)
        placeholders = ",".join("?" for _ in keys)
        row = conn.execute(
            f"""
            SELECT COALESCE(SUM(reserved_microusd), 0) AS total
              FROM workflow_route_reservations
             WHERE route_id = ?
               AND quota_idem_key NOT IN ({placeholders})
               AND status IN (
                   'pending_reserve', 'reserved_unstarted', 'dispatched_inflight',
                   'pending_settle', 'pending_release', 'retained_uncertain'
               )
            """,
            (route_id, *keys),
        ).fetchone()
    else:
        row = conn.execute(
            """
            SELECT COALESCE(SUM(reserved_microusd), 0) AS total
              FROM workflow_route_reservations
             WHERE route_id = ?
               AND status IN (
                   'pending_reserve', 'reserved_unstarted', 'dispatched_inflight',
                   'pending_settle', 'pending_release', 'retained_uncertain'
               )
            """,
            (route_id,),
        ).fetchone()
    return int(row["total"])


def _sum_active_reserved_for_run_in_tx(
    conn: sqlite3.Connection,
    run_id: str,
    *,
    exclude_idem_keys: frozenset[str] = frozenset(),
) -> int:
    if exclude_idem_keys:
        keys = sorted(exclude_idem_keys)
        placeholders = ",".join("?" for _ in keys)
        row = conn.execute(
            f"""
            SELECT COALESCE(SUM(reserved_microusd), 0) AS total
              FROM workflow_route_reservations
             WHERE run_id = ?
               AND quota_idem_key NOT IN ({placeholders})
               AND status IN (
                   'pending_reserve', 'reserved_unstarted', 'dispatched_inflight',
                   'pending_settle', 'pending_release', 'retained_uncertain'
               )
            """,
            (run_id, *keys),
        ).fetchone()
    else:
        row = conn.execute(
            """
            SELECT COALESCE(SUM(reserved_microusd), 0) AS total
              FROM workflow_route_reservations
             WHERE run_id = ?
               AND status IN (
                   'pending_reserve', 'reserved_unstarted', 'dispatched_inflight',
                   'pending_settle', 'pending_release', 'retained_uncertain'
               )
            """,
            (run_id,),
        ).fetchone()
    return int(row["total"])


def _sum_settled_for_route_in_tx(conn: sqlite3.Connection, route_id: str) -> int:
    row = conn.execute(
        """
        SELECT COALESCE(SUM(actual_cost_microusd), 0) AS total
          FROM workflow_route_reservations
         WHERE route_id = ? AND status = 'settled'
        """,
        (route_id,),
    ).fetchone()
    return int(row["total"])


def _sum_settled_for_run_in_tx(conn: sqlite3.Connection, run_id: str) -> int:
    row = conn.execute(
        """
        SELECT COALESCE(SUM(actual_cost_microusd), 0) AS total
          FROM workflow_route_reservations
         WHERE run_id = ? AND status = 'settled'
        """,
        (run_id,),
    ).fetchone()
    return int(row["total"])


def _extract_run_cap_from_lease_caps(lease_caps_json: str) -> int | None:
    try:
        caps = json.loads(lease_caps_json)
    except (ValueError, TypeError) as exc:
        raise WorkflowPolicyError(
            "CORRUPT_LEASE_CAPS_JSON", "lease_caps_json is not valid JSON"
        ) from exc
    if not isinstance(caps, dict):
        raise WorkflowPolicyError("CORRUPT_LEASE_CAPS_JSON", "lease_caps_json must be a JSON object")
    if "max_route_spend_microusd" not in caps:
        return None
    raw = caps["max_route_spend_microusd"]
    if type(raw) is not int or raw < 0:
        raise WorkflowPolicyError(
            "INVALID_RUN_SPEND_CAP",
            "max_route_spend_microusd must be a non-negative strict integer",
        )
    return raw


_ERR_RUN_SPEND_CAP_EXCEEDS_LEASE = "RUN_SPEND_CAP_EXCEEDS_LEASE"


def _extract_nested_spend_cap(lease_caps: Mapping[str, Any], key: str) -> int:
    section = lease_caps.get(key)
    if not isinstance(section, Mapping) or "max_spend_microusd" not in section:
        return 0
    return require_strict_int(
        section["max_spend_microusd"], label=f"{key}.max_spend_microusd", min_value=0
    )


_VALID_ROUTE_KINDS = frozenset({"synthetic", "live"})
_VALID_AUTONOMY_MODES = frozenset({"observe_only", "nudge_bounded", "orchestrator_signal"})


def compute_signed_lease_spend_ceiling(
    *,
    route_kind: str,
    autonomy: str,
    lease_caps: Mapping[str, Any],
    plan_worst_case_spend_microusd: int | None = None,
) -> int:
    """Compute the authoritative operator-approved spend ceiling from a signed lease and plan."""
    if route_kind not in _VALID_ROUTE_KINDS or autonomy not in _VALID_AUTONOMY_MODES:
        raise WorkflowPolicyError(
            "INVALID_LEASE_ENVELOPE",
            f"Unsupported route_kind={route_kind!r} or autonomy={autonomy!r}",
        )
    lease_nested = _extract_nested_spend_cap(
        lease_caps, "decisions_caps"
    ) + _extract_nested_spend_cap(lease_caps, "blind_check_caps")
    if route_kind == "synthetic" or (autonomy == "observe_only" and lease_nested == 0):
        return 0
    if plan_worst_case_spend_microusd is not None:
        require_strict_int(
            plan_worst_case_spend_microusd,
            label="plan_worst_case_spend_microusd",
            min_value=0,
        )
        return plan_worst_case_spend_microusd
    return lease_nested


def resolve_admitted_max_route_spend_microusd(
    *,
    explicit_cap: int | None,
    lease_caps: Mapping[str, Any],
    approved_ceiling: int,
) -> int:
    """Resolve and validate the immutable max_route_spend_microusd persisted at run admission.

    explicit_cap may only tighten (never exceed) the operator-approved signed lease/plan ceiling.
    """
    require_strict_int(approved_ceiling, label="approved_ceiling", min_value=0)
    if explicit_cap is not None:
        require_strict_int(explicit_cap, label="max_route_spend_microusd", min_value=0)
        if explicit_cap > approved_ceiling:
            raise WorkflowPolicyError(
                _ERR_RUN_SPEND_CAP_EXCEEDS_LEASE,
                "max_route_spend_microusd exceeds operator-approved lease/plan spend ceiling",
            )
    existing = lease_caps.get("max_route_spend_microusd")
    if existing is not None:
        require_strict_int(existing, label="lease_caps.max_route_spend_microusd", min_value=0)
        if existing > approved_ceiling:
            raise WorkflowPolicyError(
                _ERR_RUN_SPEND_CAP_EXCEEDS_LEASE,
                "lease_caps.max_route_spend_microusd exceeds operator-approved lease/plan spend ceiling",
            )
        if explicit_cap is not None and existing != explicit_cap:
            raise WorkflowPolicyError(
                "RUN_SPEND_CAP_MISMATCH",
                "explicit max_route_spend_microusd disagrees with lease_caps",
            )
        return int(existing)
    if explicit_cap is not None:
        return explicit_cap
    return approved_ceiling


def _resolve_immutable_run_cap(run_row: Mapping[str, Any]) -> int:
    col_cap = run_row["max_route_spend_microusd"]
    if col_cap is not None and (type(col_cap) is not int or col_cap < 0):
        raise WorkflowPolicyError(
            "INVALID_RUN_SPEND_CAP",
            "workflow_runs.max_route_spend_microusd must be a non-negative strict integer",
        )
    json_cap = _extract_run_cap_from_lease_caps(str(run_row["lease_caps_json"]))
    if col_cap is not None and json_cap is not None:
        if col_cap != json_cap:
            raise WorkflowPolicyError(
                "RUN_SPEND_CAP_MISMATCH",
                "workflow_runs.max_route_spend_microusd disagrees with lease_caps_json",
            )
        return col_cap
    if col_cap is not None:
        return col_cap
    if json_cap is not None:
        return json_cap
    raise WorkflowPolicyError(
        "MISSING_RUN_SPEND_CAP",
        "Run requires an approved immutable max_route_spend_microusd spend cap",
    )


def _check_single_route_headroom_in_tx(
    conn: sqlite3.Connection,
    *,
    route_id: str,
    needed_microusd: int,
    exclude_idem_keys: frozenset[str] = frozenset(),
) -> bool:
    route_row = conn.execute(
        _SQL_SELECT_BUDGET_BY_SCOPE, (_route_budget_scope(route_id),)
    ).fetchone()
    if route_row is None:
        raise WorkflowPolicyError(
            "MISSING_ROUTE_BUDGET",
            f"Route {route_id!r} has no approved budget row in workflow_quota_budgets",
        )
    route_settled = max(
        int(route_row["settled_microusd"]), _sum_settled_for_route_in_tx(conn, route_id)
    )
    route_used = route_settled + _sum_active_reserved_for_route_in_tx(
        conn, route_id, exclude_idem_keys=exclude_idem_keys
    )
    return route_used + needed_microusd <= int(route_row["limit_microusd"])


def _check_single_run_headroom_in_tx(
    conn: sqlite3.Connection,
    *,
    run_row: Mapping[str, Any],
    needed_microusd: int,
    exclude_idem_keys: frozenset[str] = frozenset(),
) -> bool:
    run_id = str(run_row["run_id"])
    approved_run_cap = _resolve_immutable_run_cap(run_row)
    run_budget_row = conn.execute(
        _SQL_SELECT_BUDGET_BY_SCOPE, (_run_budget_scope(run_id),)
    ).fetchone()
    durable_run_settled = _sum_settled_for_run_in_tx(conn, run_id)
    if run_budget_row is not None:
        run_limit = min(int(run_budget_row["limit_microusd"]), approved_run_cap)
        run_settled = max(int(run_budget_row["settled_microusd"]), durable_run_settled)
    else:
        run_limit = approved_run_cap
        run_settled = durable_run_settled
    run_used = run_settled + _sum_active_reserved_for_run_in_tx(
        conn, run_id, exclude_idem_keys=exclude_idem_keys
    )
    return run_used + needed_microusd <= run_limit


def _check_batch_ceilings_in_tx(
    conn: sqlite3.Connection,
    *,
    run_rows_by_id: Mapping[str, Mapping[str, Any]],
    route_deltas: Mapping[str, int],
    run_deltas: Mapping[str, int],
    exclude_idem_keys: frozenset[str] = frozenset(),
) -> str | None:
    for route_id, needed in route_deltas.items():
        if not _check_single_route_headroom_in_tx(
            conn,
            route_id=route_id,
            needed_microusd=needed,
            exclude_idem_keys=exclude_idem_keys,
        ):
            return _REASON_ROUTE_BUDGET_EXHAUSTED
    for run_id, needed in run_deltas.items():
        if not _check_single_run_headroom_in_tx(
            conn,
            run_row=run_rows_by_id[run_id],
            needed_microusd=needed,
            exclude_idem_keys=exclude_idem_keys,
        ):
            return _REASON_RUN_BUDGET_EXHAUSTED
    return None


_ERR_MISSING_RUN_PLAN_SNAPSHOT = "MISSING_RUN_PLAN_SNAPSHOT"


def _compute_canonical_digest_or_fail(domain: str, payload: Any, *, detail: str) -> str:
    try:
        return domain_sha256(domain, payload)
    except (TypeError, ValueError) as exc:
        raise WorkflowPolicyError(_ERR_MISSING_RUN_PLAN_SNAPSHOT, detail) from exc


def _load_run_plan_snapshot_in_tx(
    conn: sqlite3.Connection, workflow_plan_digest: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    snap = conn.execute(
        "SELECT plan_json FROM workflow_spec_snapshots WHERE workflow_plan_digest = ?",
        (workflow_plan_digest,),
    ).fetchone()
    if snap is None or type(snap["plan_json"]) is not str:
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            f"Run plan snapshot {workflow_plan_digest!r} is missing",
        )
    try:
        plan_obj = json.loads(snap["plan_json"])
    except (ValueError, TypeError) as exc:
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            "Persisted run plan_json is corrupt",
        ) from exc
    if not isinstance(plan_obj, dict):
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            "Persisted run plan_json must be a JSON object",
        )
    plan_body = plan_obj.get("plan_body")
    if not isinstance(plan_body, dict):
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            "Persisted run plan_json lacks valid plan_body object",
        )
    actual_plan_digest = _compute_canonical_digest_or_fail(
        PLAN_DIGEST_DOMAIN, plan_body, detail="Persisted plan_body is not canonicalizable"
    )
    if not _const_eq(actual_plan_digest, workflow_plan_digest):
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            "Persisted plan_body digest does not match workflow_plan_digest",
        )
    return plan_obj, plan_body


def _lookup_pool_for_slot(
    route_pools: Mapping[str, Any], *, slot_id: str, kind: str, stage_id: str, parts: list[str]
) -> Any:
    pool = route_pools.get(slot_id)
    if pool is not None:
        return pool
    if kind == "stage":
        return route_pools.get(stage_id)
    if kind == "branch":
        return route_pools.get(f"{stage_id}:{parts[2]}")
    matches = [
        p
        for p in route_pools.values()
        if isinstance(p, Mapping)
        and p.get("stage_id") == stage_id
        and p.get("subagent_id") == parts[2]
    ]
    return matches[0] if len(matches) == 1 else None


def _find_approved_route_pool(
    route_pools: Mapping[str, Any], *, slot_id: str, stage_id: str
) -> Mapping[str, Any]:
    parts = slot_id.split(":")
    kind = parts[0]
    pool = _lookup_pool_for_slot(
        route_pools, slot_id=slot_id, kind=kind, stage_id=stage_id, parts=parts
    )
    if not isinstance(pool, Mapping) or pool.get("stage_id") != stage_id:
        raise WorkflowPolicyError(
            ERR_ROUTE_SLOT_MISMATCH,
            f"slot_id {slot_id!r} is not bound to an approved pool for stage {stage_id!r}",
        )
    slot_ok = (
        (kind == "stage" and pool.get("branch_id") is None and pool.get("subagent_id") is None)
        or (kind == "branch" and pool.get("branch_id") == parts[2] and pool.get("subagent_id") is None)
        or (kind == "subagent" and pool.get("subagent_id") == parts[2])
    )
    if not slot_ok:
        raise WorkflowPolicyError(
            ERR_ROUTE_SLOT_MISMATCH,
            f"slot_id {slot_id!r} kind does not match persisted pool metadata for stage {stage_id!r}",
        )
    return pool


def _verify_route_in_wave2_pool(
    route_pools: Any,
    plan_body: Mapping[str, Any],
    *,
    slot_id: str,
    stage_id: str,
    route_id: str,
    reasoning_effort: str,
) -> tuple[bool, str]:
    from oc_workflow.statechart_v2 import STATECHART_ROUTE_POOLS_DIGEST_DOMAIN

    if not isinstance(route_pools, Mapping):
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            "Persisted route_pools must be a JSON object",
        )
    expected_pools_digest = plan_body.get("route_pools_digest")
    actual_pools_digest = _compute_canonical_digest_or_fail(
        STATECHART_ROUTE_POOLS_DIGEST_DOMAIN,
        route_pools,
        detail="Persisted route_pools payload is not canonicalizable",
    )
    if not _const_eq(actual_pools_digest, expected_pools_digest):
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            "Persisted route_pools digest does not match plan_body.route_pools_digest",
        )
    pool = _find_approved_route_pool(route_pools, slot_id=slot_id, stage_id=stage_id)
    selection_policy = pool.get("selection_policy")
    if selection_policy not in ("host_auto_fallback", "orchestrator_pick_from_pool"):
        raise WorkflowPolicyError(
            ERR_ROUTE_NOT_IN_POOL,
            f"Approved pool for {slot_id!r} has unsupported selection_policy {selection_policy!r}",
        )
    entries = pool.get("entries")
    if not isinstance(entries, list):
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            f"Approved pool for {slot_id!r} has invalid entries",
        )
    matched = next(
        (e for e in entries if isinstance(e, Mapping) and e.get("route_id") == route_id),
        None,
    )
    if matched is None:
        raise WorkflowPolicyError(
            ERR_ROUTE_NOT_IN_POOL,
            f"Route {route_id!r} is not in approved pool for slot {slot_id!r}",
        )
    default_eff = matched.get("reasoning_effort")
    max_eff = matched.get("max_reasoning_effort")
    supported_efforts = matched.get("supported_reasoning_efforts")
    unsupported_eff = supported_efforts is not None and (
        not isinstance(supported_efforts, list) or reasoning_effort not in supported_efforts
    )
    if (
        type(default_eff) is not str
        or type(max_eff) is not str
        or default_eff not in _REASONING_INDEX
        or max_eff not in _REASONING_INDEX
        or _REASONING_INDEX[reasoning_effort] > _REASONING_INDEX[max_eff]
        or unsupported_eff
        or (selection_policy == "host_auto_fallback" and reasoning_effort != default_eff)
    ):
        raise WorkflowPolicyError(
            ERR_REASONING_EFFORT_EXCEEDS_CAP,
            f"Reasoning effort {reasoning_effort!r} is not permitted for {route_id!r} in {slot_id!r}",
        )
    needs_pick_override = (
        selection_policy == "orchestrator_pick_from_pool" and reasoning_effort != default_eff
    )
    return needs_pick_override, actual_pools_digest


def _verify_route_in_wave1_routes(
    resolved_routes: Any,
    plan_body: Mapping[str, Any],
    *,
    slot_id: str,
    stage_id: str,
    route_id: str,
) -> None:
    if not isinstance(resolved_routes, Mapping) or resolved_routes != plan_body.get("resolved_routes"):
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            "Persisted resolved_routes must match signed plan_body.resolved_routes",
        )
    parts = slot_id.split(":")
    role_filter = parts[2] if parts[0] == "branch" else None
    found = any(
        isinstance(entry, Mapping)
        and entry.get("state_name") == stage_id
        and entry.get("route") == route_id
        and (role_filter is None or entry.get("role") == role_filter)
        for entry in resolved_routes.values()
    )
    if not found:
        raise WorkflowPolicyError(
            ERR_ROUTE_NOT_IN_POOL,
            f"Route {route_id!r} is not in approved resolved_routes for slot {slot_id!r}",
        )


def _verify_scoped_route_pick_in_tx(
    conn: sqlite3.Connection,
    *,
    run_row: Mapping[str, Any],
    checked: ReservationFence,
    route_pools_digest: str,
    route_id: str,
) -> None:
    pick_row = conn.execute(
        """
        SELECT 1
          FROM workflow_route_picks p
          JOIN workflow_daemon_sessions d
            ON d.daemon_incarnation = p.daemon_incarnation
           AND d.status = 'active'
         WHERE p.run_id = ?
           AND p.lane_key = ?
           AND p.step_id = ?
           AND p.attempt_no = ?
           AND p.slot_id = ?
           AND p.spawn_seq = ?
           AND p.grant_generation = ?
           AND p.workflow_plan_digest = ?
           AND p.route_pools_digest = ?
           AND p.candidate_route_id = ?
           AND p.candidate_reasoning_effort = ?
           AND p.consumed_at_us IS NULL
           AND p.invalidated_at_us IS NULL
         LIMIT 1
        """,
        (
            str(run_row["run_id"]),
            checked.lane_key,
            checked.step_id,
            checked.attempt_no,
            checked.slot_id,
            checked.spawn_seq,
            int(run_row["grant_generation"]),
            str(run_row["workflow_plan_digest"]),
            route_pools_digest,
            route_id,
            checked.reasoning_effort,
        ),
    ).fetchone()
    if pick_row is None:
        raise WorkflowPolicyError(
            ERR_ROUTE_NOT_IN_POOL,
            f"Effort override ({route_id!r}, {checked.reasoning_effort!r}) requires an active, unconsumed, scoped route pick for {checked.slot_id!r}",
        )


def _verify_candidate_approved_for_run_in_tx(
    conn: sqlite3.Connection,
    *,
    run_row: Mapping[str, Any],
    checked: ReservationFence,
    stage_id: str,
    route_id: str,
) -> None:
    validate_route_slot_id(checked.slot_id, expected_stage_id=stage_id)
    workflow_plan_digest = str(run_row["workflow_plan_digest"])
    plan_obj, plan_body = _load_run_plan_snapshot_in_tx(conn, workflow_plan_digest)
    if "route_pools" in plan_obj:
        needs_pick_override, pools_digest = _verify_route_in_wave2_pool(
            plan_obj["route_pools"],
            plan_body,
            slot_id=checked.slot_id,
            stage_id=stage_id,
            route_id=route_id,
            reasoning_effort=checked.reasoning_effort,
        )
        if needs_pick_override:
            _verify_scoped_route_pick_in_tx(
                conn,
                run_row=run_row,
                checked=checked,
                route_pools_digest=pools_digest,
                route_id=route_id,
            )
    elif "resolved_routes" in plan_obj:
        _verify_route_in_wave1_routes(
            plan_obj["resolved_routes"],
            plan_body,
            slot_id=checked.slot_id,
            stage_id=stage_id,
            route_id=route_id,
        )
    else:
        raise WorkflowPolicyError(
            _ERR_MISSING_RUN_PLAN_SNAPSHOT,
            "Persisted run plan snapshot lacks approved route_pools/resolved_routes",
        )


def _validate_reservation_fence(fence: Any) -> ReservationFence:
    if not isinstance(fence, ReservationFence):
        raise WorkflowSchemaError("INVALID_RESERVATION_FENCE", "fence must be a ReservationFence")
    require_strict_int(fence.supervisor_epoch, label="supervisor_epoch", min_value=1)
    validate_opaque_id(fence.step_id, label="step_id")
    require_strict_int(fence.attempt_no, label="attempt_no", min_value=1)
    require_strict_int(fence.lease_epoch, label="lease_epoch", min_value=0)
    validate_opaque_id(fence.lane_key, label="lane_key")
    validate_route_slot_id(fence.slot_id)
    require_strict_int(fence.spawn_seq, label="spawn_seq", min_value=0)
    if fence.slot_id.startswith("subagent:"):
        if fence.spawn_seq < 1:
            raise WorkflowPolicyError(
                ERR_ROUTE_SLOT_MISMATCH,
                f"subagent slot {fence.slot_id!r} requires spawn_seq >= 1",
            )
    elif fence.spawn_seq != 0:
        raise WorkflowPolicyError(
            ERR_ROUTE_SLOT_MISMATCH,
            f"non-subagent slot {fence.slot_id!r} requires spawn_seq == 0",
        )
    if type(fence.reasoning_effort) is not str or fence.reasoning_effort not in _REASONING_INDEX:
        raise WorkflowSchemaError(
            "INVALID_REASONING_EFFORT",
            f"Invalid reasoning_effort: {fence.reasoning_effort!r}",
        )
    return fence


def _verify_step_reservation_fence_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    checked: ReservationFence,
) -> str:
    step_row = conn.execute(
        "SELECT lane_key, state_name, status, attempt_no, max_attempts, lease_epoch "
        "FROM workflow_steps WHERE run_id = ? AND step_id = ?",
        (run_id, checked.step_id),
    ).fetchone()
    if step_row is None or str(step_row["status"]) not in ("pending", "leased"):
        raise WorkflowPolicyError(
            "STEP_NOT_ELIGIBLE_FOR_RESERVATION",
            f"Step {checked.step_id!r} on run {run_id!r} is not in an eligible pending/leased state",
        )
    step_status = str(step_row["status"])
    expected_attempt = (
        int(step_row["attempt_no"]) + 1
        if step_status == "pending"
        else int(step_row["attempt_no"])
    )
    if (
        str(step_row["lane_key"]) != checked.lane_key
        or checked.attempt_no != expected_attempt
        or int(step_row["lease_epoch"]) != checked.lease_epoch
        or (step_status == "pending" and checked.attempt_no > int(step_row["max_attempts"]))
        or (step_status == "leased" and checked.lease_epoch != checked.supervisor_epoch)
    ):
        raise WorkflowPolicyError(
            "STEP_NOT_ELIGIBLE_FOR_RESERVATION",
            f"Step {checked.step_id!r} on run {run_id!r} failed active step/attempt/lease_epoch fence",
        )
    return str(step_row["state_name"])


def _verify_active_run_lease_fence_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    route_id: str,
    wall_now_us: int,
    boot_now_us: int | None,
    boot_id: str | None,
    fence: ReservationFence,
) -> sqlite3.Row:
    checked = _validate_reservation_fence(fence)
    run_row = conn.execute("SELECT * FROM workflow_runs WHERE run_id = ?", (run_id,)).fetchone()
    if run_row is None:
        raise WorkflowPolicyError("UNKNOWN_WORKFLOW_RUN", f"Run {run_id!r} not found")
    if str(run_row["status"]) != "running":
        raise WorkflowPolicyError(
            "RUN_NOT_RUNNING",
            f"Run {run_id!r} is in status {run_row['status']!r}, expected 'running'",
        )
    expiry_reason = persisted_lease_expiry_reason(
        dict(run_row), wall_us=wall_now_us, boottime_us=boot_now_us, boot_id=boot_id
    )
    if expiry_reason is not None:
        raise WorkflowLeaseError("LEASE_EXPIRED", f"Run lease expired ({expiry_reason})")
    revoked = conn.execute(
        "SELECT 1 FROM workflow_lease_revocations WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if revoked is not None:
        raise WorkflowLeaseError("LEASE_REVOKED", "Run lease has been revoked")
    meta = conn.execute("SELECT current_epoch FROM supervisor_meta WHERE id = 1").fetchone()
    if meta is None or int(meta["current_epoch"]) != checked.supervisor_epoch:
        raise WorkflowStaleError(
            ERR_STALE_SUPERVISOR_EPOCH,
            "Reservation rejected due to stale supervisor_epoch",
        )
    stage_id = _verify_step_reservation_fence_in_tx(conn, run_id=run_id, checked=checked)
    _verify_candidate_approved_for_run_in_tx(
        conn,
        run_row=run_row,
        checked=checked,
        stage_id=stage_id,
        route_id=route_id,
    )
    return run_row


def _increment_scope_settled_in_tx(
    conn: sqlite3.Connection,
    *,
    budget_scope: str,
    actual_cost_microusd: int,
    now_us: int,
) -> None:
    conn.execute(
        """
        UPDATE workflow_quota_budgets
           SET settled_microusd = settled_microusd + ?,
               updated_at_us = ?
         WHERE budget_scope = ?
        """,
        (actual_cost_microusd, now_us, budget_scope),
    )


def _touch_scope_updated_in_tx(
    conn: sqlite3.Connection,
    *,
    budget_scope: str,
    now_us: int,
) -> None:
    conn.execute(
        """
        UPDATE workflow_quota_budgets
           SET updated_at_us = ?
         WHERE budget_scope = ?
        """,
        (now_us, budget_scope),
    )


def _audit_quota_event_in_tx(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    run_id: str,
    lane_key: str,
    step_id: str,
    payload: Mapping[str, Any],
    now_us: int,
) -> None:
    append_workflow_event_in_tx(
        conn,
        run_id=run_id,
        event_type=event_type,
        lane_key=lane_key,
        step_id=step_id,
        payload=payload,
        now_us=now_us,
    )
    append_audit_log_in_tx(
        conn,
        actor=_ACTOR_HOST_QUOTA,
        action=event_type,
        target=f"{run_id}/{step_id}",
        outcome="recorded",
        detail=payload,
        now_us=now_us,
    )


class SqliteQuotaLedger:
    """Durable SQLite-backed TransactionalQuotaLedgerPort sharing WorkflowStore txs."""

    def __init__(
        self,
        store: WorkflowStore,
        *,
        clock: ClockPort | None = None,
    ) -> None:
        self._store = store
        self._clock: ClockPort = clock if clock is not None else SystemClock()
        self._boot_reconciled = False

    @property
    def boot_reconciled(self) -> bool:
        return self._boot_reconciled

    def mark_boot_reconciled(self, reconciled: bool) -> None:
        if type(reconciled) is not bool:
            raise WorkflowSchemaError("INVALID_RECONCILE_FLAG", "reconciled must be bool")
        self._boot_reconciled = reconciled

    def _now_us(self) -> int:
        _, wall_us, _, _ = read_clock_bracket(self._clock)
        return wall_us

    def _clock_bracket(self) -> tuple[int, int, str]:
        _, wall_us, boot_us, boot_id = read_clock_bracket(self._clock)
        return wall_us, boot_us, boot_id

    def set_budget_limit_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        budget_scope: str,
        limit_microusd: int,
        now_us: int,
    ) -> None:
        """Create or update a durable route:<route_id> or run:<run_id> budget ceiling."""
        require_strict_int(limit_microusd, label="limit_microusd", min_value=0)
        require_strict_int(now_us, label="now_us", min_value=0)
        if budget_scope.startswith(_SCOPE_PREFIX_ROUTE):
            route_id = validate_route_id(budget_scope.removeprefix(_SCOPE_PREFIX_ROUTE))
            initial_settled = _sum_settled_for_route_in_tx(conn, route_id)
        elif budget_scope.startswith(_SCOPE_PREFIX_RUN):
            run_id = validate_opaque_id(budget_scope.removeprefix(_SCOPE_PREFIX_RUN), label="run_id")
            initial_settled = _sum_settled_for_run_in_tx(conn, run_id)
        else:
            raise WorkflowSchemaError(
                "INVALID_BUDGET_SCOPE",
                f"budget_scope must start with 'route:' or 'run:', got {budget_scope!r}",
            )
        conn.execute(
            """
            INSERT INTO workflow_quota_budgets (
                budget_scope, limit_microusd, settled_microusd, updated_at_us
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT(budget_scope) DO UPDATE SET
                limit_microusd = excluded.limit_microusd,
                updated_at_us = excluded.updated_at_us
            """,
            (budget_scope, limit_microusd, initial_settled, now_us),
        )

    def has_headroom(self, route_id: str, needed_microusd: int) -> bool:
        validate_route_id(route_id)
        require_strict_int(needed_microusd, label="needed_microusd", min_value=0)
        if not self._boot_reconciled:
            return False
        with self._store.read_conn() as conn:
            row = conn.execute(_SQL_SELECT_BUDGET_BY_SCOPE, (_route_budget_scope(route_id),)).fetchone()
            if row is None:
                return False
            settled = max(int(row["settled_microusd"]), _sum_settled_for_route_in_tx(conn, route_id))
            used = settled + _sum_active_reserved_for_route_in_tx(conn, route_id)
            return used + needed_microusd <= int(row["limit_microusd"])

    def _check_existing_idempotent_reserve(
        self,
        conn: sqlite3.Connection,
        *,
        idempotency_key: str,
        run_id: str,
        route_id: str,
        max_cost_microusd: int,
        fence: ReservationFence,
    ) -> tuple[QuotaReservation | None, bool]:
        existing = conn.execute(
            "SELECT reservation_id, run_id, lane_key, step_id, attempt_no, "
            "route_id, reserved_microusd, status, slot_id, reasoning_effort, spawn_seq "
            "FROM workflow_route_reservations WHERE quota_idem_key = ?",
            (idempotency_key,),
        ).fetchone()
        if existing is None:
            return None, False
        stored_identity = (
            str(existing["run_id"]),
            str(existing["lane_key"]),
            str(existing["step_id"]),
            int(existing["attempt_no"]),
            str(existing["route_id"]),
            int(existing["reserved_microusd"]),
            str(existing["slot_id"]),
            str(existing["reasoning_effort"]),
            int(existing["spawn_seq"]),
        )
        expected_identity = (
            run_id,
            fence.lane_key,
            fence.step_id,
            fence.attempt_no,
            route_id,
            max_cost_microusd,
            fence.slot_id,
            fence.reasoning_effort,
            fence.spawn_seq,
        )
        if stored_identity != expected_identity:
            raise WorkflowQuotaConflictError(
                "QUOTA_IDEM_KEY_MISMATCH",
                f"quota_idem_key {idempotency_key!r} bound to different reservation identity",
            )
        st = str(existing["status"])
        if st == STATUS_PENDING_RESERVE and existing["reservation_id"] is None:
            return None, True
        if st == STATUS_RESERVED_UNSTARTED and existing["reservation_id"] is not None:
            return (
                QuotaReservation(
                    admitted=True,
                    reservation_id=str(existing["reservation_id"]),
                    reserved_microusd=int(existing["reserved_microusd"]),
                ),
                False,
            )
        raise WorkflowQuotaConflictError(
            "QUOTA_IDEM_KEY_TERMINAL_OR_ACTIVE",
            f"Cannot replay quota_idem_key {idempotency_key!r} from status {st!r}",
        )

    def reserve_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run_id: str,
        route_id: str,
        max_cost_microusd: int,
        idempotency_key: str,
        fence: ReservationFence,
    ) -> QuotaReservation:
        """Atomically verify mandatory run/lease/step fence + route/run ceilings and mint reservation_id."""
        if not self._boot_reconciled:
            raise WorkflowPolicyError(
                ERR_QUOTA_LEDGER_NOT_RECONCILED,
                "SqliteQuotaLedger requires boot reconciliation before admitting reservations",
            )
        validate_opaque_id(run_id, label="run_id")
        validate_route_id(route_id)
        require_strict_int(max_cost_microusd, label="max_cost_microusd", min_value=0)
        validate_opaque_id(idempotency_key, label="idempotency_key")
        wall_now, boot_now, boot_id = self._clock_bracket()
        run_row = _verify_active_run_lease_fence_in_tx(
            conn,
            run_id=run_id,
            route_id=route_id,
            wall_now_us=wall_now,
            boot_now_us=boot_now,
            boot_id=boot_id,
            fence=fence,
        )
        replay, has_pending = self._check_existing_idempotent_reserve(
            conn,
            idempotency_key=idempotency_key,
            run_id=run_id,
            route_id=route_id,
            max_cost_microusd=max_cost_microusd,
            fence=fence,
        )
        if replay is not None:
            return replay
        exclude = frozenset({idempotency_key}) if has_pending else frozenset()
        exhausted_reason = _check_batch_ceilings_in_tx(
            conn,
            run_rows_by_id={run_id: run_row},
            route_deltas={route_id: max_cost_microusd},
            run_deltas={run_id: max_cost_microusd},
            exclude_idem_keys=exclude,
        )
        if exhausted_reason is not None:
            return QuotaReservation(admitted=False, reason=exhausted_reason)
        return QuotaReservation(
            admitted=True,
            reservation_id=f"res_{secrets.token_hex(12)}",
            reserved_microusd=max_cost_microusd,
        )

    def settle_in_tx(
        self,
        conn: sqlite3.Connection,
        reservation_id: str,
        *,
        actual_cost_microusd: int,
        now_us: int,
    ) -> None:
        """Atomically settle a reservation across both route:<route_id> and run:<run_id> scopes."""
        validate_opaque_id(reservation_id, label="reservation_id")
        require_strict_int(actual_cost_microusd, label="actual_cost_microusd", min_value=0)
        require_strict_int(now_us, label="now_us", min_value=0)
        row = conn.execute(_SQL_SELECT_RES_BY_ID, (reservation_id,)).fetchone()
        if row is None:
            raise WorkflowPolicyError(
                "UNKNOWN_QUOTA_RESERVATION", f"Reservation {reservation_id!r} not found"
            )
        status = str(row["status"])
        if status == STATUS_SETTLED:
            if row["actual_cost_microusd"] == actual_cost_microusd:
                return
            raise WorkflowQuotaConflictError(
                ERR_QUOTA_SETTLE_CONFLICT,
                f"Reservation {reservation_id!r} already settled with different cost",
            )
        if status not in (STATUS_DISPATCHED_INFLIGHT, STATUS_PENDING_SETTLE):
            raise WorkflowQuotaConflictError(
                ERR_QUOTA_SETTLE_CONFLICT,
                f"Cannot settle reservation {reservation_id!r} from status {status!r}",
            )
        conn.execute(
            """
            UPDATE workflow_route_reservations
               SET status = 'settled',
                   actual_cost_microusd = ?,
                   settled_at_us = ?
             WHERE reservation_id = ?
            """,
            (actual_cost_microusd, now_us, reservation_id),
        )
        _increment_scope_settled_in_tx(
            conn,
            budget_scope=_route_budget_scope(str(row["route_id"])),
            actual_cost_microusd=actual_cost_microusd,
            now_us=now_us,
        )
        _increment_scope_settled_in_tx(
            conn,
            budget_scope=_run_budget_scope(str(row["run_id"])),
            actual_cost_microusd=actual_cost_microusd,
            now_us=now_us,
        )

    def release_in_tx(
        self,
        conn: sqlite3.Connection,
        reservation_id: str,
        *,
        now_us: int,
    ) -> None:
        """Atomically release a reservation across both route:<route_id> and run:<run_id> scopes."""
        validate_opaque_id(reservation_id, label="reservation_id")
        require_strict_int(now_us, label="now_us", min_value=0)
        row = conn.execute(_SQL_SELECT_RES_BY_ID, (reservation_id,)).fetchone()
        if row is None:
            raise WorkflowPolicyError(
                "UNKNOWN_QUOTA_RESERVATION", f"Reservation {reservation_id!r} not found"
            )
        status = str(row["status"])
        if status == STATUS_RELEASED:
            return
        if status not in (STATUS_RESERVED_UNSTARTED, STATUS_PENDING_RELEASE):
            raise WorkflowQuotaConflictError(
                ERR_QUOTA_RELEASE_CONFLICT,
                f"Cannot release reservation {reservation_id!r} from status {status!r}",
            )
        conn.execute(_SQL_UPDATE_RES_BY_ID_STATUS, (STATUS_RELEASED, now_us, reservation_id))
        _touch_scope_updated_in_tx(
            conn, budget_scope=_route_budget_scope(str(row["route_id"])), now_us=now_us
        )
        _touch_scope_updated_in_tx(
            conn, budget_scope=_run_budget_scope(str(row["run_id"])), now_us=now_us
        )

    def reconcile_on_boot_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        now_us: int,
    ) -> BootQuotaReconcileReport:
        """Reconcile all pending/in-flight SQLite route reservations inside one BEGIN IMMEDIATE tx."""
        require_strict_int(now_us, label="now_us", min_value=0)
        rows = conn.execute(
            """
            SELECT quota_idem_key, reservation_id, run_id, lane_key, step_id,
                   status, actual_cost_microusd
              FROM workflow_route_reservations
             WHERE status IN (
                 'pending_reserve', 'reserved_unstarted', 'dispatched_inflight',
                 'pending_settle', 'pending_release'
             )
             ORDER BY created_at_us ASC, quota_idem_key ASC
            """
        ).fetchall()
        settled = 0
        released = 0
        retained = 0
        for row in rows:
            st = str(row["status"])
            if st == STATUS_PENDING_SETTLE:
                raw_cost = row["actual_cost_microusd"]
                if raw_cost is None:
                    _fence_terminal_conflict_in_tx(
                        conn,
                        quota_idem_key=str(row["quota_idem_key"]),
                        run_id=str(row["run_id"]),
                        lane_key=str(row["lane_key"]),
                        step_id=str(row["step_id"]),
                        conflict_code="MISSING_ACTUAL_COST_MICROUSD",
                        detail="pending_settle row has NULL actual_cost_microusd",
                        now_us=now_us,
                    )
                    retained += 1
                else:
                    self.settle_in_tx(
                        conn,
                        str(row["reservation_id"]),
                        actual_cost_microusd=int(raw_cost),
                        now_us=now_us,
                    )
                    settled += 1
            elif st in (STATUS_PENDING_RELEASE, STATUS_RESERVED_UNSTARTED):
                self.release_in_tx(conn, str(row["reservation_id"]), now_us=now_us)
                released += 1
            elif st == STATUS_PENDING_RESERVE:
                conn.execute(
                    _SQL_UPDATE_RES_STATUS_SETTLED_AT,
                    (STATUS_RELEASED, now_us, str(row["quota_idem_key"])),
                )
                released += 1
            else:
                conn.execute(
                    _SQL_UPDATE_RES_STATUS_SETTLED_AT,
                    (STATUS_RETAINED_UNCERTAIN, now_us, str(row["quota_idem_key"])),
                )
                retained += 1
        self._reconcile_budget_settled_totals_in_tx(conn, now_us=now_us)
        return BootQuotaReconcileReport(
            settled_count=settled,
            released_count=released,
            retained_uncertain_count=retained,
            remaining_pending_reserve_count=0,
            barrier_lifted=True,
        )

    def _reconcile_budget_settled_totals_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        now_us: int,
    ) -> None:
        budget_rows = conn.execute(
            "SELECT budget_scope, settled_microusd FROM workflow_quota_budgets"
        ).fetchall()
        for b_row in budget_rows:
            scope = str(b_row["budget_scope"])
            if scope.startswith(_SCOPE_PREFIX_ROUTE):
                durable = _sum_settled_for_route_in_tx(conn, scope.removeprefix(_SCOPE_PREFIX_ROUTE))
            else:
                durable = _sum_settled_for_run_in_tx(conn, scope.removeprefix(_SCOPE_PREFIX_RUN))
            if durable > int(b_row["settled_microusd"]):
                conn.execute(
                    "UPDATE workflow_quota_budgets SET settled_microusd = ?, updated_at_us = ? "
                    "WHERE budget_scope = ?",
                    (durable, now_us, scope),
                )

    def reserve(
        self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
    ) -> QuotaReservation:
        if not self._boot_reconciled:
            raise WorkflowPolicyError(
                ERR_QUOTA_LEDGER_NOT_RECONCILED,
                "SqliteQuotaLedger requires boot reconciliation before admitting reservations",
            )
        validate_route_id(route_id)
        require_strict_int(max_cost_microusd, label="max_cost_microusd", min_value=0)
        validate_opaque_id(idempotency_key, label="idempotency_key")
        with self._store.read_conn() as conn:
            existing = conn.execute(
                "SELECT reservation_id, route_id, reserved_microusd, status "
                "FROM workflow_route_reservations WHERE quota_idem_key = ?",
                (idempotency_key,),
            ).fetchone()
        if existing is not None:
            if (
                str(existing["route_id"]) != route_id
                or int(existing["reserved_microusd"]) != max_cost_microusd
            ):
                raise WorkflowQuotaConflictError(
                    "QUOTA_IDEM_KEY_MISMATCH",
                    f"quota_idem_key {idempotency_key!r} bound to different (route_id, max_cost)",
                )
            st = str(existing["status"])
            if st == STATUS_RESERVED_UNSTARTED and existing["reservation_id"] is not None:
                return QuotaReservation(
                    admitted=True,
                    reservation_id=str(existing["reservation_id"]),
                    reserved_microusd=int(existing["reserved_microusd"]),
                )
            if st != STATUS_PENDING_RESERVE:
                raise WorkflowQuotaConflictError(
                    "QUOTA_IDEM_KEY_TERMINAL_OR_ACTIVE",
                    f"Cannot replay quota_idem_key {idempotency_key!r} from status {st!r}",
                )
        raise WorkflowPolicyError(
            "TRANSACTIONAL_RESERVE_REQUIRED",
            "SqliteQuotaLedger requires reserve_in_tx inside BEGIN IMMEDIATE; unpersisted reserve() is forbidden",
        )

    def settle(self, reservation_id: str, *, actual_cost_microusd: int) -> None:
        now_us = self._now_us()
        with self._store.write_tx() as conn:
            self.settle_in_tx(
                conn, reservation_id, actual_cost_microusd=actual_cost_microusd, now_us=now_us
            )

    def release(self, reservation_id: str) -> None:
        now_us = self._now_us()
        with self._store.write_tx() as conn:
            self.release_in_tx(conn, reservation_id, now_us=now_us)


# ---------------------------------------------------------------------------
# Host-authoritative Option B: submit_orchestrator_route_pick
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OrchestratorRoutePick:
    """Host-recorded Option B route pick bound to step/attempt/slot/spawn_seq."""

    run_id: str
    lane_key: str
    step_id: str
    stage_id: str
    slot_id: str
    attempt_no: int
    spawn_seq: int
    candidate_route_id: str
    candidate_reasoning_effort: str
    picked_by: str
    picked_at_us: int
    daemon_incarnation: str
    grant_generation: int


@dataclass(frozen=True, slots=True)
class RoutePickTarget:
    """Target step/slot/candidate coordinates for submit_orchestrator_route_pick."""

    run_id: str
    lane_key: str
    step_id: str
    stage_id: str
    slot_id: str
    attempt_no: int
    candidate_route_id: str
    candidate_reasoning_effort: str | None = None
    spawn_seq: int = 0


@dataclass(frozen=True, slots=True)
class RoutePickPolicyEnvelope:
    """Pinned plan/catalog policy envelope verified by submit_orchestrator_route_pick."""

    workflow_plan_digest: str
    route_pools_digest: str
    selection_policy: str
    default_efforts_by_route: Mapping[str, str]
    max_efforts_by_route: Mapping[str, str]
    catalog_supported_efforts_by_route: Mapping[str, frozenset[str]]
    max_subagent_spawns: int = 0


def _authorize_route_picker_actor(actor: Principal) -> None:
    if actor.role != Role.ORCHESTRATOR or actor.channel != _CHANNEL_ORCH_MCP:
        raise WorkflowAuthError(
            ERR_FORBIDDEN_ROUTE_SELECTOR_ROLE,
            "Route pick requires authenticated Role.ORCHESTRATOR over orchestrator_mcp",
        )
    validate_opaque_id(actor.identifier, label="actor.identifier")


def _sanitize_audit_label(raw: Any) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > _MAX_SLOT_ID_LEN:
        return "unknown"
    try:
        check_no_control_or_bidi(raw, label="audit_label")
    except WorkflowSchemaError:
        return "unknown"
    return raw


def _audit_route_pick_refusal(
    store: WorkflowStore,
    *,
    actor: Principal,
    target: RoutePickTarget,
    error_code: str,
    now_us: int,
) -> None:
    safe_actor = _sanitize_audit_label(actor.identifier)
    safe_run = _sanitize_audit_label(target.run_id)
    safe_step = _sanitize_audit_label(target.step_id)
    safe_stage = _sanitize_audit_label(target.stage_id)
    with store.write_tx() as conn:
        append_audit_log_in_tx(
            conn,
            actor=safe_actor,
            action="workflow.route_pick_refused",
            target=f"{safe_run}/{safe_step}",
            outcome="refused",
            detail={
                "error_code": error_code,
                "run_id": safe_run,
                "stage_id": safe_stage,
                "step_id": safe_step,
            },
            now_us=now_us,
        )


def _authorize_route_picker_run_ownership(
    actor: Principal,
    run_row: Mapping[str, Any],
    *,
    subtree_authorizer: RunRoutePickAuthorizerPort | None,
) -> None:
    owner_role = str(run_row["owner_role"])
    if owner_role == "orchestrator":
        if not _const_eq(str(run_row["owner_principal"]), actor.identifier):
            raise WorkflowAuthError(
                ERR_FORBIDDEN_NOT_OWNER,
                "Orchestrator may pick routes only on runs it owns",
            )
        return
    scope_dict = json.loads(str(run_row["effective_target_scope_json"]))
    scope = EffectiveTargetScope(
        target_selector=scope_dict["target_selector"],
        bound_targets=tuple(scope_dict.get("bound_targets", ())),
        allow_remote_workers=bool(scope_dict.get("allow_remote_workers", False)),
    )
    if not isinstance(subtree_authorizer, RunRoutePickAuthorizerPort) or not (
        subtree_authorizer.is_authorized_for_run(
            actor=actor,
            run_id=str(run_row["run_id"]),
            target_scope=scope,
        )
    ):
        raise WorkflowAuthError(
            ERR_FORBIDDEN_NOT_OWNER,
            "Operator-owned run requires explicit RunRoutePickAuthorizerPort grant",
        )


def _verify_pick_run_security_in_tx(
    conn: sqlite3.Connection,
    *,
    run_row: Mapping[str, Any],
    policy: RoutePickPolicyEnvelope,
    daemon_incarnation: str,
    wall_now: int,
    boot_now: int,
    boot_id: str,
) -> None:
    if str(run_row["semantics_version"]) != _SEMANTICS_VERSION_WAVE2_V2:
        raise WorkflowPolicyError(
            "UNSUPPORTED_SEMANTICS_VERSION",
            f"Option B route picks require {_SEMANTICS_VERSION_WAVE2_V2}",
        )
    expiry_reason = persisted_lease_expiry_reason(
        dict(run_row), wall_us=wall_now, boottime_us=boot_now, boot_id=boot_id
    )
    if expiry_reason is not None:
        raise WorkflowLeaseError("LEASE_EXPIRED", f"Run lease expired ({expiry_reason})")
    revoked = conn.execute(
        "SELECT 1 FROM workflow_lease_revocations WHERE run_id = ?",
        (str(run_row["run_id"]),),
    ).fetchone()
    if revoked is not None:
        raise WorkflowLeaseError("LEASE_REVOKED", "Run lease has been revoked")
    session = conn.execute(
        "SELECT status FROM workflow_daemon_sessions WHERE daemon_incarnation = ?",
        (daemon_incarnation,),
    ).fetchone()
    if session is None or str(session["status"]) != "active":
        raise WorkflowLeaseError(
            "DAEMON_SESSION_NOT_ACTIVE",
            "Route pick requires an active workflow_daemon_sessions entry",
        )
    if not _const_eq(str(run_row["workflow_plan_digest"]), policy.workflow_plan_digest):
        raise WorkflowPolicyError(
            "WORKFLOW_PLAN_DIGEST_MISMATCH",
            "policy.workflow_plan_digest does not match persisted workflow_runs.workflow_plan_digest",
        )
    _, plan_body = _load_run_plan_snapshot_in_tx(conn, policy.workflow_plan_digest)
    stored_pools_digest = plan_body.get("route_pools_digest")
    if not _const_eq(stored_pools_digest, policy.route_pools_digest):
        raise WorkflowPolicyError(
            "ROUTE_POOLS_DIGEST_MISMATCH",
            "policy.route_pools_digest must match persisted workflow_spec_snapshots.route_pools_digest",
        )


def _validate_pick_candidate_and_effort(
    target: RoutePickTarget,
    policy: RoutePickPolicyEnvelope,
) -> str:
    if policy.selection_policy != _POLICY_ORCH_PICK:
        raise WorkflowPolicyError(
            ERR_ORCHESTRATOR_PICK_NOT_ENABLED,
            f"Slot {target.slot_id!r} uses policy {policy.selection_policy!r}",
        )
    validate_route_id(target.candidate_route_id)
    if target.candidate_route_id not in policy.default_efforts_by_route:
        raise WorkflowPolicyError(
            ERR_ROUTE_NOT_IN_POOL,
            f"Candidate route {target.candidate_route_id!r} is not in approved pool",
        )
    eff: Any = (
        policy.default_efforts_by_route[target.candidate_route_id]
        if target.candidate_reasoning_effort is None
        else target.candidate_reasoning_effort
    )
    max_eff = policy.max_efforts_by_route.get(target.candidate_route_id)
    supported = policy.catalog_supported_efforts_by_route.get(target.candidate_route_id, frozenset())
    if (
        type(eff) is not str
        or type(max_eff) is not str
        or eff not in _REASONING_INDEX
        or max_eff not in _REASONING_INDEX
        or _REASONING_INDEX[eff] > _REASONING_INDEX[max_eff]
        or eff not in supported
    ):
        raise WorkflowPolicyError(
            ERR_REASONING_EFFORT_EXCEEDS_CAP,
            f"Reasoning effort {eff!r} exceeds cap {max_eff!r} or unsupported by catalog",
        )
    return eff


def _verify_pick_step_fence_in_tx(
    conn: sqlite3.Connection,
    target: RoutePickTarget,
    policy: RoutePickPolicyEnvelope,
) -> None:
    if target.spawn_seq == 0 and not target.slot_id.startswith(("stage:", "branch:")):
        raise WorkflowPolicyError(
            ERR_ROUTE_SLOT_MISMATCH,
            "Stage/branch pick (spawn_seq=0) requires stage: or branch: slot_id",
        )
    if target.spawn_seq >= 1 and not target.slot_id.startswith("subagent:"):
        raise WorkflowPolicyError(
            ERR_ROUTE_SLOT_MISMATCH,
            "Subagent pick (spawn_seq>=1) requires subagent: slot_id",
        )
    step_row = conn.execute(
        "SELECT lane_key, state_name, status, attempt_no FROM workflow_steps "
        "WHERE run_id = ? AND step_id = ?",
        (target.run_id, target.step_id),
    ).fetchone()
    if (
        step_row is None
        or str(step_row["lane_key"]) != target.lane_key
        or str(step_row["state_name"]) != target.stage_id
    ):
        raise WorkflowPolicyError("ROUTE_PICK_STEP_MISMATCH", "Step does not match lane/stage")
    st = str(step_row["status"])
    cur_attempt = int(step_row["attempt_no"])
    if target.spawn_seq == 0:
        if st != "pending" or target.attempt_no != cur_attempt + 1:
            raise WorkflowPolicyError(
                "ROUTE_PICK_STEP_STATE_INVALID",
                "Stage/branch pick requires pending step and next attempt_no",
            )
    else:
        if (
            st != "leased"
            or target.attempt_no != cur_attempt
            or target.spawn_seq > policy.max_subagent_spawns
        ):
            raise WorkflowPolicyError(
                "ROUTE_PICK_SUBAGENT_STATE_INVALID",
                "Subagent pick requires leased step, current attempt_no, and bounded spawn_seq",
            )


def _verify_pick_uniqueness_and_cap_in_tx(
    conn: sqlite3.Connection,
    target: RoutePickTarget,
) -> None:
    dup = conn.execute(
        """
        SELECT 1 FROM workflow_route_picks
         WHERE run_id = ? AND lane_key = ? AND step_id = ?
           AND attempt_no = ? AND slot_id = ? AND spawn_seq = ?
        """,
        (
            target.run_id,
            target.lane_key,
            target.step_id,
            target.attempt_no,
            target.slot_id,
            target.spawn_seq,
        ),
    ).fetchone()
    if dup is not None:
        raise WorkflowPolicyError(
            ERR_DUPLICATE_ROUTE_PICK,
            "First-pick-wins: route pick already recorded for this step/attempt/slot/spawn_seq",
        )
    cnt_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt FROM workflow_route_picks
         WHERE run_id = ? AND consumed_at_us IS NULL AND invalidated_at_us IS NULL
        """,
        (target.run_id,),
    ).fetchone()
    if int(cnt_row["cnt"]) >= MAX_OPEN_ROUTE_PICKS_PER_RUN:
        raise WorkflowPolicyError(
            ERR_ROUTE_PICK_LIMIT_EXCEEDED,
            f"Open route picks per run capped at {MAX_OPEN_ROUTE_PICKS_PER_RUN}",
        )


def submit_orchestrator_route_pick(
    store: WorkflowStore,
    lease_port: WorkflowLeasePort,
    clock: ClockPort,
    actor: Principal,
    *,
    target: RoutePickTarget,
    policy: RoutePickPolicyEnvelope,
    daemon_incarnation: str,
    subtree_authorizer: RunRoutePickAuthorizerPort | None = None,
) -> OrchestratorRoutePick:
    """Host-clamped Option B route pick API.

    Derives picked_by strictly from the authenticated Principal and stamps
    picked_at_us exclusively from the host clock (never caller-supplied).
    """
    if degraded_marker_present_or_unsafe(store.state_dir, ".coord_degraded"):
        raise WorkflowDegradedError(
            "DEGRADED_HALT_RECOVERY_REQUIRED",
            "Route pick refused while .coord_degraded marker is present or unsafe",
        )
    _, wall_now, boot_now, boot_id = read_clock_bracket(clock)
    try:
        _authorize_route_picker_actor(actor)
        validate_opaque_id(target.run_id, label="run_id")
        validate_opaque_id(target.lane_key, label="lane_key")
        validate_opaque_id(target.step_id, label="step_id")
        validate_opaque_id(target.stage_id, label="stage_id")
        require_strict_int(target.attempt_no, label="attempt_no", min_value=1)
        require_strict_int(target.spawn_seq, label="spawn_seq", min_value=0)
        validate_hex_sha256(policy.workflow_plan_digest, label="workflow_plan_digest")
        validate_hex_sha256(policy.route_pools_digest, label="route_pools_digest")
        validate_daemon_incarnation(daemon_incarnation)
        validate_route_slot_id(target.slot_id, expected_stage_id=target.stage_id)
        eff = _validate_pick_candidate_and_effort(target, policy)
    except (WorkflowAuthError, WorkflowPolicyError) as exc:
        _audit_route_pick_refusal(
            store, actor=actor, target=target, error_code=exc.code, now_us=wall_now
        )
        raise

    try:
        with store.write_tx() as conn:
            run_row = conn.execute(
                "SELECT * FROM workflow_runs WHERE run_id = ?", (target.run_id,)
            ).fetchone()
            if run_row is None or str(run_row["status"]) != "running":
                raise WorkflowPolicyError(
                    "RUN_NOT_RUNNING", "Route pick requires an active running run"
                )
            _authorize_route_picker_run_ownership(
                actor, run_row, subtree_authorizer=subtree_authorizer
            )
            _verify_pick_run_security_in_tx(
                conn,
                run_row=run_row,
                policy=policy,
                daemon_incarnation=daemon_incarnation,
                wall_now=wall_now,
                boot_now=boot_now,
                boot_id=boot_id,
            )
            lease_port.verify_active_lease(
                conn,
                run_id=target.run_id,
                grant_generation=int(run_row["grant_generation"]),
                expected_plan_digest=policy.workflow_plan_digest,
                expected_spec_digest=str(run_row["spec_digest"]),
                expected_route_kind=str(run_row["route_kind"]),
                expected_semantics_version=str(run_row["semantics_version"]),
                expected_instance_name=str(run_row["instance_name"]),
                expected_run_parameters_digest=str(run_row["run_parameters_digest"]),
                now_us=wall_now,
                boottime_us=boot_now,
                boot_id=boot_id,
            )
            _verify_pick_step_fence_in_tx(conn, target, policy)
            _verify_pick_uniqueness_and_cap_in_tx(conn, target)
            grant_gen = int(run_row["grant_generation"])
            conn.execute(
                """
                INSERT INTO workflow_route_picks (
                    run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq,
                    stage_id, daemon_incarnation, grant_generation,
                    workflow_plan_digest, route_pools_digest,
                    candidate_route_id, candidate_reasoning_effort,
                    picked_by, picked_at_us
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target.run_id,
                    target.lane_key,
                    target.step_id,
                    target.attempt_no,
                    target.slot_id,
                    target.spawn_seq,
                    target.stage_id,
                    daemon_incarnation,
                    grant_gen,
                    policy.workflow_plan_digest,
                    policy.route_pools_digest,
                    target.candidate_route_id,
                    eff,
                    actor.identifier,
                    wall_now,
                ),
            )
            _audit_quota_event_in_tx(
                conn,
                event_type=EVENT_ROUTE_PICK_RECORDED,
                run_id=target.run_id,
                lane_key=target.lane_key,
                step_id=target.step_id,
                payload={
                    "attempt_no": target.attempt_no,
                    "candidate_reasoning_effort": eff,
                    "candidate_route_id": target.candidate_route_id,
                    "picked_by": actor.identifier,
                    "route_pools_digest": policy.route_pools_digest,
                    "slot_id": target.slot_id,
                    "spawn_seq": target.spawn_seq,
                    "workflow_plan_digest": policy.workflow_plan_digest,
                },
                now_us=wall_now,
            )
    except (WorkflowAuthError, WorkflowLeaseError, WorkflowPolicyError) as exc:
        _audit_route_pick_refusal(
            store, actor=actor, target=target, error_code=exc.code, now_us=wall_now
        )
        raise
    return OrchestratorRoutePick(
        run_id=target.run_id,
        lane_key=target.lane_key,
        step_id=target.step_id,
        stage_id=target.stage_id,
        slot_id=target.slot_id,
        attempt_no=target.attempt_no,
        spawn_seq=target.spawn_seq,
        candidate_route_id=target.candidate_route_id,
        candidate_reasoning_effort=eff,
        picked_by=actor.identifier,
        picked_at_us=wall_now,
        daemon_incarnation=daemon_incarnation,
        grant_generation=grant_gen,
    )


# ---------------------------------------------------------------------------
# Reservation lifecycle, fail_fast & 4-terminal-status disposition helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RouteReservationSpec:
    """Parameters for inserting one durable workflow_route_reservations row."""

    quota_idem_key: str
    run_id: str
    lane_key: str
    step_id: str
    attempt_no: int
    slot_id: str
    route_id: str
    reasoning_effort: str
    reserved_microusd: int
    status: ReservationStatus = STATUS_PENDING_RESERVE
    reservation_id: str | None = None
    branch_id: str | None = None
    subagent_id: str | None = None
    spawn_seq: int = 0


@dataclass(frozen=True, slots=True)
class ReservationDispositionSummary:
    """Counts returned by fail_fast or terminal-run reservation disposition."""

    released_count: int = 0
    settled_count: int = 0
    pending_release_keys: tuple[str, ...] = ()
    pending_settle_keys: tuple[str, ...] = ()
    pending_reserve_keys: tuple[str, ...] = ()
    retained_uncertain_count: int = 0


def insert_route_reservation_in_tx(
    conn: sqlite3.Connection,
    spec: RouteReservationSpec,
    *,
    now_us: int,
) -> None:
    """Insert one durable workflow_route_reservations row inside an active tx."""
    require_strict_int(now_us, label="now_us", min_value=0)
    validate_opaque_id(spec.quota_idem_key, label="quota_idem_key")
    if spec.reservation_id is not None:
        validate_opaque_id(spec.reservation_id, label="reservation_id")
    validate_opaque_id(spec.run_id, label="run_id")
    validate_opaque_id(spec.lane_key, label="lane_key")
    validate_opaque_id(spec.step_id, label="step_id")
    require_strict_int(spec.attempt_no, label="attempt_no", min_value=1)
    validate_route_slot_id(spec.slot_id)
    if spec.branch_id is not None:
        validate_opaque_id(spec.branch_id, label="branch_id")
    if spec.subagent_id is not None:
        validate_opaque_id(spec.subagent_id, label="subagent_id")
    require_strict_int(spec.spawn_seq, label="spawn_seq", min_value=0)
    validate_route_id(spec.route_id)
    if spec.reasoning_effort not in _REASONING_INDEX:
        raise WorkflowSchemaError(
            "INVALID_REASONING_EFFORT",
            f"Unsupported reasoning_effort {spec.reasoning_effort!r}",
        )
    require_strict_int(spec.reserved_microusd, label="reserved_microusd", min_value=0)
    conn.execute(
        """
        INSERT INTO workflow_route_reservations (
            quota_idem_key, reservation_id, run_id, lane_key, step_id,
            attempt_no, slot_id, branch_id, subagent_id, spawn_seq,
            route_id, reasoning_effort, reserved_microusd, status, created_at_us
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            spec.quota_idem_key,
            spec.reservation_id,
            spec.run_id,
            spec.lane_key,
            spec.step_id,
            spec.attempt_no,
            spec.slot_id,
            spec.branch_id,
            spec.subagent_id,
            spec.spawn_seq,
            spec.route_id,
            spec.reasoning_effort,
            spec.reserved_microusd,
            spec.status,
            now_us,
        ),
    )


def mark_reservation_dispatched_in_tx(
    conn: sqlite3.Connection,
    *,
    quota_idem_key: str,
    now_us: int,
) -> None:
    """Durable first-write launch boundary: reserved_unstarted -> dispatched_inflight."""
    require_strict_int(now_us, label="now_us", min_value=0)
    cur = conn.execute(
        """
        UPDATE workflow_route_reservations
           SET status = 'dispatched_inflight',
               dispatched_at_us = ?
         WHERE quota_idem_key = ?
           AND status = 'reserved_unstarted'
        """,
        (now_us, quota_idem_key),
    )
    if int(cur.rowcount) != 1:
        raise WorkflowPolicyError(
            "RESERVATION_NOT_UNSTARTED",
            f"Reservation {quota_idem_key!r} is not in reserved_unstarted state",
        )


@dataclass(slots=True)
class _DispositionCounters:
    released: int = 0
    settled: int = 0
    retained: int = 0
    pending_release: list[str] = field(default_factory=list)
    pending_settle: list[str] = field(default_factory=list)
    pending_reserve: list[str] = field(default_factory=list)


def _dispose_inflight_reservation_in_tx(
    conn: sqlite3.Connection,
    *,
    key: str,
    res_id: str,
    measured_costs: Mapping[str, int],
    quota_ledger: TransactionalQuotaLedgerPort | None,
    now_us: int,
    counters: _DispositionCounters,
) -> None:
    cost = measured_costs.get(key)
    if cost is None:
        cost = measured_costs.get(res_id)
    if cost is None:
        conn.execute(_SQL_UPDATE_RES_STATUS_SETTLED_AT, (STATUS_RETAINED_UNCERTAIN, now_us, key))
        counters.retained += 1
        return
    require_strict_int(cost, label="actual_cost_microusd", min_value=0)
    if quota_ledger is not None:
        quota_ledger.settle_in_tx(conn, res_id, actual_cost_microusd=cost, now_us=now_us)
        counters.settled += 1
        return
    conn.execute(
        """
        UPDATE workflow_route_reservations
           SET status = 'pending_settle',
               actual_cost_microusd = ?,
               settled_at_us = ?
         WHERE quota_idem_key = ?
        """,
        (cost, now_us, key),
    )
    counters.pending_settle.append(key)


def _dispose_single_reservation_in_tx(
    conn: sqlite3.Connection,
    row: Mapping[str, Any],
    *,
    measured_costs: Mapping[str, int],
    quota_ledger: TransactionalQuotaLedgerPort | None,
    now_us: int,
    counters: _DispositionCounters,
) -> None:
    key = str(row["quota_idem_key"])
    st = str(row["status"])
    res_id = row["reservation_id"]
    if st == STATUS_PENDING_RESERVE:
        counters.pending_reserve.append(key)
        return
    if st == STATUS_RESERVED_UNSTARTED:
        if quota_ledger is not None:
            quota_ledger.release_in_tx(conn, str(res_id), now_us=now_us)
            counters.released += 1
        else:
            conn.execute(_SQL_UPDATE_RES_STATUS_SETTLED_AT, (STATUS_PENDING_RELEASE, now_us, key))
            counters.pending_release.append(key)
        return
    if st == STATUS_DISPATCHED_INFLIGHT:
        _dispose_inflight_reservation_in_tx(
            conn,
            key=key,
            res_id=str(res_id),
            measured_costs=measured_costs,
            quota_ledger=quota_ledger,
            now_us=now_us,
            counters=counters,
        )
        return
    if st == STATUS_PENDING_RELEASE:
        counters.pending_release.append(key)
    elif st == STATUS_PENDING_SETTLE:
        counters.pending_settle.append(key)
    else:
        counters.retained += 1


def _run_disposition_loop_in_tx(
    conn: sqlite3.Connection,
    rows: Sequence[Mapping[str, Any]],
    *,
    measured_costs: Mapping[str, int] | None,
    quota_ledger: TransactionalQuotaLedgerPort | None,
    now_us: int,
) -> ReservationDispositionSummary:
    costs = measured_costs or {}
    counters = _DispositionCounters()
    for row in rows:
        _dispose_single_reservation_in_tx(
            conn,
            row,
            measured_costs=costs,
            quota_ledger=quota_ledger,
            now_us=now_us,
            counters=counters,
        )
    return ReservationDispositionSummary(
        released_count=counters.released,
        settled_count=counters.settled,
        pending_release_keys=tuple(counters.pending_release),
        pending_settle_keys=tuple(counters.pending_settle),
        pending_reserve_keys=tuple(counters.pending_reserve),
        retained_uncertain_count=counters.retained,
    )


def dispose_fail_fast_sibling_reservations_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    lane_key: str,
    step_id: str,
    measured_costs: Mapping[str, int] | None = None,
    quota_ledger: TransactionalQuotaLedgerPort | None = None,
    now_us: int,
) -> ReservationDispositionSummary:
    """Spend-safe fail_fast cancellation: release ONLY unstarted, retain unmeasured in-flight."""
    require_strict_int(now_us, label="now_us", min_value=0)
    rows = conn.execute(
        """
        SELECT * FROM workflow_route_reservations
         WHERE run_id = ? AND lane_key = ? AND step_id = ?
           AND status IN (
               'pending_reserve', 'reserved_unstarted', 'dispatched_inflight',
               'pending_release', 'pending_settle', 'retained_uncertain'
           )
         ORDER BY created_at_us ASC, quota_idem_key ASC
        """,
        (run_id, lane_key, step_id),
    ).fetchall()
    return _run_disposition_loop_in_tx(
        conn,
        rows,
        measured_costs=measured_costs,
        quota_ledger=quota_ledger,
        now_us=now_us,
    )


def dispose_run_reservations_on_terminal_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    terminal_status: str,
    measured_costs: Mapping[str, int] | None = None,
    quota_ledger: TransactionalQuotaLedgerPort | None = None,
    now_us: int,
) -> ReservationDispositionSummary:
    """Exhaustive reservation disposition across ALL FOUR terminal run statuses."""
    require_strict_int(now_us, label="now_us", min_value=0)
    if terminal_status not in TERMINAL_RUN_STATUSES:
        raise WorkflowSchemaError(
            "INVALID_TERMINAL_STATUS",
            f"terminal_status must be in {sorted(TERMINAL_RUN_STATUSES)}, got {terminal_status!r}",
        )
    conn.execute(
        """
        UPDATE workflow_route_picks
           SET invalidated_at_us = ?,
               invalidated_reason = ?
         WHERE run_id = ?
           AND consumed_at_us IS NULL
           AND invalidated_at_us IS NULL
        """,
        (now_us, f"run_{terminal_status}", run_id),
    )
    rows = conn.execute(
        """
        SELECT * FROM workflow_route_reservations
         WHERE run_id = ?
           AND status IN (
               'pending_reserve', 'reserved_unstarted', 'dispatched_inflight',
               'pending_release', 'pending_settle', 'retained_uncertain'
           )
         ORDER BY created_at_us ASC, quota_idem_key ASC
        """,
        (run_id,),
    ).fetchall()
    return _run_disposition_loop_in_tx(
        conn,
        rows,
        measured_costs=measured_costs,
        quota_ledger=quota_ledger,
        now_us=now_us,
    )


# ---------------------------------------------------------------------------
# External non-SQLite QuotaLedgerPort 3-step helper & non-lossy compensation
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ExternalReservationRecord:
    """One external QuotaLedgerPort reservation acquired during Step 2."""

    quota_idem_key: str
    reservation_id: str
    run_id: str
    lane_key: str
    step_id: str
    route_id: str
    reserved_microusd: int


def _is_valid_external_reservation_id(reservation_id: Any) -> TypeGuard[str]:
    if not isinstance(reservation_id, str):
        return False
    try:
        validate_opaque_id(reservation_id, label="reservation_id")
    except WorkflowSchemaError:
        return False
    return True


def _fence_terminal_conflict_in_tx(
    conn: sqlite3.Connection,
    *,
    quota_idem_key: str,
    run_id: str,
    lane_key: str,
    step_id: str,
    conflict_code: str,
    detail: str,
    now_us: int,
) -> None:
    cur = conn.execute(
        """
        UPDATE workflow_route_reservations
           SET status = ?,
               settled_at_us = ?
         WHERE quota_idem_key = ?
           AND status NOT IN ('settled', 'released')
        """,
        (STATUS_RETAINED_UNCERTAIN, now_us, quota_idem_key),
    )
    if int(cur.rowcount) != 1:
        return
    _audit_quota_event_in_tx(
        conn,
        event_type=EVENT_QUOTA_TERMINAL_CONFLICT,
        run_id=run_id,
        lane_key=lane_key,
        step_id=step_id,
        payload={
            "conflict_code": conflict_code,
            "detail": detail,
            "quota_idem_key": quota_idem_key,
        },
        now_us=now_us,
    )


def _attempt_external_release(
    store: WorkflowStore,
    quota_ledger: QuotaLedgerPort,
    *,
    quota_idem_key: str,
    reservation_id: str,
    run_id: str,
    lane_key: str,
    step_id: str,
    now_us: int,
) -> Literal["released", "deferred", "conflict"]:
    try:
        quota_ledger.release(reservation_id)
    except WorkflowQuotaConflictError as exc:
        with store.write_tx() as conn:
            _fence_terminal_conflict_in_tx(
                conn,
                quota_idem_key=quota_idem_key,
                run_id=run_id,
                lane_key=lane_key,
                step_id=step_id,
                conflict_code=exc.code,
                detail=exc.detail,
                now_us=now_us,
            )
        return "conflict"
    except Exception as exc:
        with store.write_tx() as conn:
            _audit_quota_event_in_tx(
                conn,
                event_type=EVENT_QUOTA_RELEASE_DEFERRED,
                run_id=run_id,
                lane_key=lane_key,
                step_id=step_id,
                payload={
                    "error": type(exc).__name__,
                    "quota_idem_key": quota_idem_key,
                    "reservation_id": reservation_id,
                },
                now_us=now_us,
            )
        return "deferred"
    with store.write_tx() as conn:
        conn.execute(
            """
            UPDATE workflow_route_reservations
               SET status = 'released',
                   settled_at_us = ?
             WHERE quota_idem_key = ?
               AND status = 'pending_release'
            """,
            (now_us, quota_idem_key),
        )
    return "released"


def _recover_inflight_intent_external(
    store: WorkflowStore,
    quota_ledger: QuotaLedgerPort,
    intent: RouteReservationSpec,
    *,
    now_us: int,
) -> None:
    try:
        res = quota_ledger.reserve(
            idempotency_key=intent.quota_idem_key,
            route_id=intent.route_id,
            max_cost_microusd=intent.reserved_microusd,
        )
    except WorkflowQuotaConflictError as exc:
        with store.write_tx() as conn:
            _fence_terminal_conflict_in_tx(
                conn,
                quota_idem_key=intent.quota_idem_key,
                run_id=intent.run_id,
                lane_key=intent.lane_key,
                step_id=intent.step_id,
                conflict_code=exc.code,
                detail=exc.detail,
                now_us=now_us,
            )
        return
    except Exception as exc:
        with store.write_tx() as conn:
            _audit_quota_event_in_tx(
                conn,
                event_type=EVENT_QUOTA_RELEASE_DEFERRED,
                run_id=intent.run_id,
                lane_key=intent.lane_key,
                step_id=intent.step_id,
                payload={"error": type(exc).__name__, "quota_idem_key": intent.quota_idem_key},
                now_us=now_us,
            )
        return
    if not res.admitted:
        with store.write_tx() as conn:
            conn.execute(
                """
                UPDATE workflow_route_reservations
                   SET status = 'released',
                       actual_cost_microusd = 0,
                       settled_at_us = ?
                 WHERE quota_idem_key = ?
                   AND status = 'pending_reserve'
                   AND reservation_id IS NULL
                """,
                (now_us, intent.quota_idem_key),
            )
        return
    if not _is_valid_external_reservation_id(res.reservation_id):
        with store.write_tx() as conn:
            _fence_terminal_conflict_in_tx(
                conn,
                quota_idem_key=intent.quota_idem_key,
                run_id=intent.run_id,
                lane_key=intent.lane_key,
                step_id=intent.step_id,
                conflict_code="MALFORMED_EXTERNAL_RESERVATION_ID",
                detail=_MSG_MALFORMED_EXT_RES_ID,
                now_us=now_us,
            )
        return
    try:
        with store.write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE workflow_route_reservations
                   SET status = 'pending_release',
                       reservation_id = ?,
                       settled_at_us = ?
                 WHERE quota_idem_key = ?
                   AND status = 'pending_reserve'
                """,
                (res.reservation_id, now_us, intent.quota_idem_key),
            )
    except sqlite3.IntegrityError:
        with store.write_tx() as conn:
            _fence_terminal_conflict_in_tx(
                conn,
                quota_idem_key=intent.quota_idem_key,
                run_id=intent.run_id,
                lane_key=intent.lane_key,
                step_id=intent.step_id,
                conflict_code=_CODE_DUP_EXT_RES_ID,
                detail=_MSG_DUP_EXT_RES_ID,
                now_us=now_us,
            )
        return
    if int(cur.rowcount) != 1:
        return
    _attempt_external_release(
        store,
        quota_ledger,
        quota_idem_key=intent.quota_idem_key,
        reservation_id=res.reservation_id,
        run_id=intent.run_id,
        lane_key=intent.lane_key,
        step_id=intent.step_id,
        now_us=now_us,
    )


def _stage_external_release_row(
    store: WorkflowStore,
    rec: ExternalReservationRecord,
    *,
    now_us: int,
) -> bool:
    try:
        with store.write_tx() as conn:
            cur = conn.execute(
                """
                UPDATE workflow_route_reservations
                   SET status = 'pending_release',
                       reservation_id = COALESCE(reservation_id, ?),
                       settled_at_us = ?
                 WHERE quota_idem_key = ?
                   AND status IN ('pending_reserve', 'reserved_unstarted', 'pending_release')
                """,
                (rec.reservation_id, now_us, rec.quota_idem_key),
            )
    except sqlite3.IntegrityError:
        with store.write_tx() as conn:
            _fence_terminal_conflict_in_tx(
                conn,
                quota_idem_key=rec.quota_idem_key,
                run_id=rec.run_id,
                lane_key=rec.lane_key,
                step_id=rec.step_id,
                conflict_code=_CODE_DUP_EXT_RES_ID,
                detail=_MSG_DUP_EXT_RES_ID,
                now_us=now_us,
            )
        return False
    return int(cur.rowcount) == 1


def compensate_external_reservations_non_lossy(
    store: WorkflowStore,
    quota_ledger: QuotaLedgerPort,
    *,
    external_acquired: Sequence[ExternalReservationRecord],
    pending_intents: Sequence[RouteReservationSpec],
    in_flight_intent: Sequence[RouteReservationSpec],
    now_us: int,
) -> None:
    """Non-lossy external rollback following unified R8 transient-vs-conflict rules."""
    acquired_keys = {rec.quota_idem_key for rec in external_acquired}
    inflight_keys = {item.quota_idem_key for item in in_flight_intent}
    if acquired_keys:
        to_release = [
            rec for rec in external_acquired if _stage_external_release_row(store, rec, now_us=now_us)
        ]
        for rec in to_release:
            _attempt_external_release(
                store,
                quota_ledger,
                quota_idem_key=rec.quota_idem_key,
                reservation_id=rec.reservation_id,
                run_id=rec.run_id,
                lane_key=rec.lane_key,
                step_id=rec.step_id,
                now_us=now_us,
            )
    for intent in in_flight_intent:
        _recover_inflight_intent_external(store, quota_ledger, intent, now_us=now_us)
    unattempted = [
        item.quota_idem_key
        for item in pending_intents
        if item.quota_idem_key not in acquired_keys and item.quota_idem_key not in inflight_keys
    ]
    if unattempted:
        with store.write_tx() as conn:
            for key in unattempted:
                conn.execute(
                    """
                    UPDATE workflow_route_reservations
                       SET status = 'released',
                           settled_at_us = ?
                     WHERE quota_idem_key = ?
                       AND status = 'pending_reserve'
                       AND reservation_id IS NULL
                    """,
                    (now_us, key),
                )


def _reserve_branch_candidates_external(
    store: WorkflowStore,
    quota_ledger: QuotaLedgerPort,
    candidates: Sequence[RouteReservationSpec],
    *,
    external_acquired: list[ExternalReservationRecord],
    in_flight_intent: list[RouteReservationSpec],
    now_us: int,
) -> ExternalReservationRecord:
    for cand in candidates:
        in_flight_intent.clear()
        in_flight_intent.append(cand)
        res = quota_ledger.reserve(
            idempotency_key=cand.quota_idem_key,
            route_id=cand.route_id,
            max_cost_microusd=cand.reserved_microusd,
        )
        if not res.admitted:
            in_flight_intent.clear()
            with store.write_tx() as conn:
                conn.execute(
                    """
                    UPDATE workflow_route_reservations
                       SET status = 'released',
                           actual_cost_microusd = 0,
                           settled_at_us = ?
                     WHERE quota_idem_key = ?
                       AND status = 'pending_reserve'
                       AND reservation_id IS NULL
                    """,
                    (now_us, cand.quota_idem_key),
                )
            continue
        if not _is_valid_external_reservation_id(res.reservation_id):
            in_flight_intent.clear()
            with store.write_tx() as conn:
                _fence_terminal_conflict_in_tx(
                    conn,
                    quota_idem_key=cand.quota_idem_key,
                    run_id=cand.run_id,
                    lane_key=cand.lane_key,
                    step_id=cand.step_id,
                    conflict_code="MALFORMED_EXTERNAL_RESERVATION_ID",
                    detail=_MSG_MALFORMED_EXT_RES_ID,
                    now_us=now_us,
                )
            raise WorkflowQuotaConflictError(
                ERR_QUOTA_RELEASE_CONFLICT,
                _MSG_MALFORMED_EXT_RES_ID,
            )
        rec = ExternalReservationRecord(
            quota_idem_key=cand.quota_idem_key,
            reservation_id=res.reservation_id,
            run_id=cand.run_id,
            lane_key=cand.lane_key,
            step_id=cand.step_id,
            route_id=cand.route_id,
            reserved_microusd=cand.reserved_microusd,
        )
        external_acquired.append(rec)
        in_flight_intent.clear()
        try:
            with store.write_tx() as conn:
                cur = conn.execute(
                    """
                    UPDATE workflow_route_reservations
                       SET status = 'reserved_unstarted',
                           reservation_id = ?
                     WHERE quota_idem_key = ?
                       AND status = 'pending_reserve'
                    """,
                    (res.reservation_id, cand.quota_idem_key),
                )
        except sqlite3.IntegrityError as exc:
            external_acquired.pop()
            with store.write_tx() as conn:
                _fence_terminal_conflict_in_tx(
                    conn,
                    quota_idem_key=cand.quota_idem_key,
                    run_id=cand.run_id,
                    lane_key=cand.lane_key,
                    step_id=cand.step_id,
                    conflict_code=_CODE_DUP_EXT_RES_ID,
                    detail=_MSG_DUP_EXT_RES_ID,
                    now_us=now_us,
                )
            raise WorkflowQuotaConflictError(_CODE_DUP_EXT_RES_ID, _MSG_DUP_EXT_RES_ID) from exc
        if int(cur.rowcount) != 1:
            raise WorkflowPolicyError(
                "RESERVATION_JOURNAL_MISMATCH",
                f"Failed to journal reservation_id for {cand.quota_idem_key!r}",
            )
        return rec
    raise WorkflowPolicyError(
        ERR_ROUTE_QUOTA_EXHAUSTED,
        "All candidate routes exhausted quota during external 3-step reserve",
    )


def _verify_intents_run_lease_fence_in_tx(
    conn: sqlite3.Connection,
    intents: Sequence[RouteReservationSpec],
    *,
    wall_now_us: int,
    boot_now_us: int,
    boot_id: str,
    expected_supervisor_epoch: int,
    expected_lease_epoch: int,
) -> dict[str, sqlite3.Row]:
    run_rows_by_id: dict[str, sqlite3.Row] = {}
    for spec in intents:
        run_rows_by_id[spec.run_id] = _verify_active_run_lease_fence_in_tx(
            conn,
            run_id=spec.run_id,
            route_id=spec.route_id,
            wall_now_us=wall_now_us,
            boot_now_us=boot_now_us,
            boot_id=boot_id,
            fence=ReservationFence(
                supervisor_epoch=expected_supervisor_epoch,
                step_id=spec.step_id,
                attempt_no=spec.attempt_no,
                lease_epoch=expected_lease_epoch,
                lane_key=spec.lane_key,
                slot_id=spec.slot_id,
                reasoning_effort=spec.reasoning_effort,
                spawn_seq=spec.spawn_seq,
            ),
        )
    return run_rows_by_id


def _verify_tx1_external_ceilings_in_tx(
    conn: sqlite3.Connection,
    *,
    branch_candidate_intents: Sequence[Sequence[RouteReservationSpec]],
    run_rows_by_id: Mapping[str, sqlite3.Row],
) -> tuple[tuple[RouteReservationSpec, ...], ...]:
    run_min_deltas: dict[str, int] = {}
    single_route_deltas: dict[str, int] = {}
    eligible_groups: list[tuple[RouteReservationSpec, ...]] = []
    for group in branch_candidate_intents:
        if len({c.run_id for c in group}) != 1:
            raise WorkflowPolicyError(
                "MIXED_RUN_CANDIDATE_GROUP",
                "All candidates in a branch candidate group must share a single run_id",
            )
        run_id = group[0].run_id
        run_row = run_rows_by_id[run_id]
        route_ok = tuple(
            cand
            for cand in group
            if _check_single_route_headroom_in_tx(
                conn, route_id=cand.route_id, needed_microusd=cand.reserved_microusd
            )
        )
        if not route_ok:
            raise WorkflowPolicyError(ERR_ROUTE_QUOTA_EXHAUSTED, _REASON_ROUTE_BUDGET_EXHAUSTED)
        eligible = tuple(
            cand
            for cand in route_ok
            if _check_single_run_headroom_in_tx(
                conn, run_row=run_row, needed_microusd=cand.reserved_microusd
            )
        )
        if not eligible:
            raise WorkflowPolicyError(ERR_ROUTE_QUOTA_EXHAUSTED, _REASON_RUN_BUDGET_EXHAUSTED)
        eligible_groups.append(eligible)
        if len({c.route_id for c in eligible}) == 1:
            rid = eligible[0].route_id
            single_route_deltas[rid] = single_route_deltas.get(rid, 0) + min(
                c.reserved_microusd for c in eligible
            )
        run_min_deltas[run_id] = run_min_deltas.get(run_id, 0) + min(
            c.reserved_microusd for c in eligible
        )
    reason = _check_batch_ceilings_in_tx(
        conn,
        run_rows_by_id=run_rows_by_id,
        route_deltas=single_route_deltas,
        run_deltas=run_min_deltas,
    )
    if reason is not None:
        raise WorkflowPolicyError(ERR_ROUTE_QUOTA_EXHAUSTED, reason)
    return tuple(eligible_groups)


def _read_compensation_wall_us(clock: ClockPort, *, fallback_wall_us: int) -> int:
    try:
        _, wall_comp, _, _ = read_clock_bracket(clock)
    except Exception:
        return fallback_wall_us
    return wall_comp


def _verify_tx2_external_ceilings_in_tx(
    conn: sqlite3.Connection,
    *,
    external_acquired: Sequence[ExternalReservationRecord],
    all_intent_keys: frozenset[str],
    run_rows_by_id: Mapping[str, sqlite3.Row],
) -> None:
    route_deltas: dict[str, int] = {}
    run_deltas: dict[str, int] = {}
    for rec in external_acquired:
        route_deltas[rec.route_id] = route_deltas.get(rec.route_id, 0) + rec.reserved_microusd
        run_deltas[rec.run_id] = run_deltas.get(rec.run_id, 0) + rec.reserved_microusd
    reason = _check_batch_ceilings_in_tx(
        conn,
        run_rows_by_id=run_rows_by_id,
        route_deltas=route_deltas,
        run_deltas=run_deltas,
        exclude_idem_keys=all_intent_keys,
    )
    if reason is not None:
        raise WorkflowPolicyError(ERR_ROUTE_QUOTA_EXHAUSTED, reason)


def execute_external_three_step_reserve(
    store: WorkflowStore,
    quota_ledger: QuotaLedgerPort,
    *,
    branch_candidate_intents: Sequence[Sequence[RouteReservationSpec]],
    finalize_in_tx: Callable[[sqlite3.Connection, tuple[ExternalReservationRecord, ...]], Any],
    clock: ClockPort,
    expected_supervisor_epoch: int,
    expected_lease_epoch: int,
) -> Any:
    """Execute strict 3-step external QuotaLedgerPort reservation with mandatory Tx 1 & Tx 2 fences and ceilings."""
    if not isinstance(clock, ClockPort):
        raise WorkflowSchemaError("INVALID_CLOCK_PORT", "clock must implement ClockPort")
    if not branch_candidate_intents or any(not group for group in branch_candidate_intents):
        raise WorkflowSchemaError(
            "EMPTY_RESERVATION_INTENTS",
            "branch_candidate_intents and each branch candidate group must be non-empty",
        )
    all_intents = tuple(cand for group in branch_candidate_intents for cand in group)
    for spec in all_intents:
        if spec.status != STATUS_PENDING_RESERVE or spec.reservation_id is not None:
            raise WorkflowSchemaError(
                "INVALID_INITIAL_RESERVATION_INTENT",
                "External 3-step intents must start in pending_reserve with reservation_id=None",
            )
    _, wall_tx1, boot_tx1, boot_id_tx1 = read_clock_bracket(clock)
    with store.write_tx() as conn:
        run_rows_tx1 = _verify_intents_run_lease_fence_in_tx(
            conn,
            all_intents,
            wall_now_us=wall_tx1,
            boot_now_us=boot_tx1,
            boot_id=boot_id_tx1,
            expected_supervisor_epoch=expected_supervisor_epoch,
            expected_lease_epoch=expected_lease_epoch,
        )
        eligible_groups = _verify_tx1_external_ceilings_in_tx(
            conn,
            branch_candidate_intents=branch_candidate_intents,
            run_rows_by_id=run_rows_tx1,
        )
        eligible_intents = tuple(cand for group in eligible_groups for cand in group)
        for spec in eligible_intents:
            insert_route_reservation_in_tx(conn, spec, now_us=wall_tx1)

    external_acquired: list[ExternalReservationRecord] = []
    in_flight_intent: list[RouteReservationSpec] = []
    try:
        for group in eligible_groups:
            _reserve_branch_candidates_external(
                store,
                quota_ledger,
                group,
                external_acquired=external_acquired,
                in_flight_intent=in_flight_intent,
                now_us=wall_tx1,
            )
        acquired_keys = {rec.quota_idem_key for rec in external_acquired}
        all_intent_keys = frozenset(spec.quota_idem_key for spec in eligible_intents)
        unused_keys = [
            spec.quota_idem_key for spec in eligible_intents if spec.quota_idem_key not in acquired_keys
        ]
        acquired_specs = tuple(
            spec for spec in eligible_intents if spec.quota_idem_key in acquired_keys
        )
        _, wall_tx2, boot_tx2, boot_id_tx2 = read_clock_bracket(clock)
        with store.write_tx() as conn:
            run_rows_tx2 = _verify_intents_run_lease_fence_in_tx(
                conn,
                acquired_specs,
                wall_now_us=wall_tx2,
                boot_now_us=boot_tx2,
                boot_id=boot_id_tx2,
                expected_supervisor_epoch=expected_supervisor_epoch,
                expected_lease_epoch=expected_lease_epoch,
            )
            _verify_tx2_external_ceilings_in_tx(
                conn,
                external_acquired=external_acquired,
                all_intent_keys=all_intent_keys,
                run_rows_by_id=run_rows_tx2,
            )
            for key in unused_keys:
                conn.execute(
                    """
                    UPDATE workflow_route_reservations
                       SET status = 'released',
                           settled_at_us = ?
                     WHERE quota_idem_key = ?
                       AND status = 'pending_reserve'
                       AND reservation_id IS NULL
                    """,
                    (wall_tx2, key),
                )
            return finalize_in_tx(conn, tuple(external_acquired))
    except BaseException:
        wall_comp = _read_compensation_wall_us(clock, fallback_wall_us=wall_tx1)
        compensate_external_reservations_non_lossy(
            store,
            quota_ledger,
            external_acquired=external_acquired,
            pending_intents=eligible_intents,
            in_flight_intent=in_flight_intent,
            now_us=wall_comp,
        )
        raise
