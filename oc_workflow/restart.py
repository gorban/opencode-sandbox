"""Section 4 Option A restart path, daemon boot barrier, batched Tier-A resume, and callback fencing."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hmac
import json
import math
import secrets
import sqlite3
from typing import Any, Literal

from oc_workflow.canonical import (
    AUDIT_GENESIS_HASH,
    canonical_json_str,
    domain_sha256,
    require_strict_int,
    validate_opaque_id,
)
from oc_workflow.errors import (
    ERR_BATCH_CARD_ALREADY_CONSUMED,
    ERR_BATCH_CARD_EXPIRED,
    ERR_CARD_NOT_FOUND_OR_PRIOR_INCARNATION,
    ERR_CARD_SELECTION_MISMATCH,
    ERR_CARD_SUPERSEDED,
    ERR_DAEMON_INCARNATION_MISMATCH,
    ERR_DEGRADED_HALT_RECOVERY_REQUIRED,
    ERR_LEASE_EXPIRED_REVOKE_REQUIRED,
    ERR_MAX_BATCH_CARD_RUNS_EXCEEDED,
    ERR_OPERATOR_RECONFIRM_REQUIRED,
    ERR_PLAN_DIGEST_CHANGED_AFTER_DISPLAY,
    ERR_RECONCILE_REQUIRED,
    ERR_SNAPSHOT_INTEGRITY_FAILED,
    ERR_STAGING_INCOMPLETE_ON_CRASH,
    ERR_STALE_GRANT_GENERATION_OR_LEASE,
    ERR_STALE_SUPERVISOR_EPOCH,
    ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY,
    ERR_SUPERVISION_DISPATCH_RECONCILE,
    ERR_UNSUPPORTED_ROLE,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowPostCommitError,
    WorkflowSchemaError,
    WorkflowStaleError,
    WorkflowStoreError,
)
from oc_workflow.plan import verify_snapshot_integrity
from oc_workflow.ports import (
    ClockPort,
    DEFAULT_RESUME_CARD_TTL_US,
    DEFAULT_WAKE_GRACE_US,
    DegradedStatePort,
    EffectiveTargetScope,
    ExcludedPausedRun,
    LaneCaps,
    MAX_BATCH_CARD_ACTIVE_RUNS,
    OBSERVE_ONLY_ALLOWED_EFFECTS,
    OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS,
    OperatorSession,
    Principal,
    ResumedGrantSpec,
    Role,
    SEMANTICS_VERSION_WAVE2_SUPERVISION,
    SEMANTICS_VERSION_WAVE3_SUPERVISION,
    SUPERVISION_METERED_EFFECTS,
    WorkflowLeasePort,
    WorkflowResumeBatchCard,
    WorkflowResumeBatchEntry,
    compute_resume_batch_card_digest,
    persisted_lease_expiry_reason,
    read_clock_bracket,
)
from oc_workflow.spool import OrphanSpoolCleanupReport, cleanup_orphan_gate_spools
from oc_workflow.staging import (
    StagingCleanupReport,
    WorkflowStagingManager,
    degraded_marker_present_or_unsafe,
    has_revocation_tombstone,
    mark_store_degraded_best_effort,
    scan_revocation_tombstones,
    unlink_revocation_tombstones,
)
from oc_workflow.store import (
    WorkflowStore,
    allocate_generations_in_tx,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
    ensure_supervisor_meta_in_tx,
    revoke_run_in_tx,
    verify_audit_chain,
    verify_sqlite_schema_hygiene,
    verify_workflow_event_chain,
)
from oc_workflow.supervision_policy import (
    QuotaLedgerPort,
    release_reserving_dispatch_in_tx,
)
from oc_workflow.supervision_schema import verify_supervision_snapshot_integrity

_REASON_LEASE_RECONFIRM = "lease_reconfirm_required"
_REASON_NEEDS_RECONCILE = "needs_reconcile"
_REASON_SUPERVISION_DISPATCH_RECONCILE = "supervision_dispatch_reconcile"
_REASON_DIGEST_MISMATCH = "digest_mismatch"
_REASON_OPERATOR_PAUSED = "operator_paused"
_AUTONOMY_OBSERVE_ONLY = "observe_only"
_MODE_DEGRADED_HALT = "degraded_halt"
_SYSTEM_ACTOR = "system:workflow_engine"
_COL_LEASE_CAPS_JSON = "lease_caps_json"
_KEY_MAX_SPEND_MICROUSD = "max_spend_microusd"
_SQL_DELETE_LANE_LEASES = "DELETE FROM workflow_lane_leases WHERE owner_workflow_run_id = ?"
_SQL_SELECT_RUN_BY_ID = "SELECT * FROM workflow_runs WHERE run_id = ?"

PAUSE_REASONS: frozenset[str] = frozenset(
    {
        _REASON_LEASE_RECONFIRM,
        _REASON_NEEDS_RECONCILE,
        _REASON_SUPERVISION_DISPATCH_RECONCILE,
        _REASON_DIGEST_MISMATCH,
        _REASON_OPERATOR_PAUSED,
    }
)

_ZERO_INT_CAP_KEYS: tuple[str, ...] = (
    "max_decisions_spend_microusd",
    "max_blind_check_spend_microusd",
    "max_decisions_calls_per_hour",
    "max_total_nudges_per_run",
    "max_nudges_per_target_per_hour",
)
_FLEET_ZERO_INT_KEYS: tuple[str, ...] = (
    "fleet_max_concurrent_checks",
    "fleet_max_checks_per_hour",
    "fleet_audit_checks_per_hour",
    "max_total_orchestrator_wakes_per_run",
    "max_orchestrator_wakes_per_hour",
)
_ZERO_SPEND_USD_KEYS: tuple[str, ...] = (
    "max_decisions_spend_usd",
    "max_blind_check_spend_usd",
)
_MAX_SQLITE_INT64 = (1 << 63) - 1
_CAP_USAGE_PAIRS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("max_total_nudges_per_run", ("nudges_used",)),
    ("max_total_orchestrator_wakes_per_run", ("orchestrator_wakes_used",)),
    (
        "max_decisions_spend_microusd",
        ("decisions_spend_microusd", "decisions_reserved_microusd"),
    ),
    (
        "max_blind_check_spend_microusd",
        ("blind_check_spend_microusd", "blind_check_reserved_microusd"),
    ),
    ("max_turns", ("turns_used",)),
    ("max_spawns", ("spawns_used",)),
    ("max_review_rounds", ("review_rounds_used",)),
)
_CARD_FINGERPRINT_DOMAIN = "oc-wf-card-cache-v1:"


@dataclass(frozen=True, slots=True)
class BootResult:
    """Outcome of daemon boot or post-recovery handoff."""

    mode: Literal["degraded_halt", "ready"]
    daemon_incarnation: str | None
    supervisor_epoch: int
    failed_staging_run_ids: tuple[str, ...] = ()
    auto_resumed_run_ids: tuple[str, ...] = ()
    paused_run_ids: tuple[str, ...] = ()
    revoked_run_ids: tuple[str, ...] = ()
    fenced_step_keys: tuple[tuple[str, str], ...] = ()
    staging_cleanup_reports: tuple[StagingCleanupReport, ...] = ()
    spool_cleanup_report: OrphanSpoolCleanupReport = OrphanSpoolCleanupReport()


@dataclass(frozen=True, slots=True)
class ResumedRunReceipt:
    """Receipt for a single run resumed through batched Tier-A approval."""

    card_id: str
    run_id: str
    grant_generation: int
    lease_expires_at_us: int
    state_version: int
    resumed_at_us: int


@dataclass(frozen=True, slots=True)
class WorkflowResumeOutcome:
    """Result of an explicit workflow_resume() call."""

    run_id: str
    status: Literal["paused", "running"]
    remaining_reasons: tuple[str, ...]
    grant_generation: int
    state_version: int


@dataclass(frozen=True, slots=True)
class CallbackFenceOutcome:
    """Result of passing the post-lock late-result callback fence."""

    run_id: str
    step_id: str
    lease_epoch: int
    grant_generation: int
    verified_at_us: int


@dataclass(slots=True)
class _LiveBatchCardRecord:
    """Mutable in-memory host wrapper for an active daemon-incarnation batch card."""

    card: WorkflowResumeBatchCard
    consumed_at_us: int | None = None
    card_boot_id: str | None = None
    card_boottime_expires_at_us: int | None = None
    entries_boottime_exp: dict[str, int] | None = None


@dataclass(slots=True)
class _BootTxSummary:
    """Internal summary returned from the atomic boot transaction."""

    supervisor_epoch: int
    boot_now_us: int
    failed_staging_run_ids: list[str]
    auto_resumed_rows: list[tuple[Mapping[str, Any], int]]
    paused_run_ids: list[str]
    revoked_run_ids: list[str]
    fenced_step_keys: list[tuple[str, str]]
    staging_cleanup_targets: list[tuple[str, int]]
    live_run_ids: frozenset[str]
    open_gate_item_ids: frozenset[str]
    boot_boottime_us: int = 0
    boot_id: str = ""
    flushed_tombstone_filenames: tuple[str, ...] = ()
    unclean_prior_session: bool = False


def _ascii_digest_equal(left: object, right: object) -> bool:
    """Constant-time equality for ASCII digests/tokens without non-ASCII TypeError."""
    return (
        isinstance(left, str)
        and type(left) is str
        and isinstance(right, str)
        and type(right) is str
        and left.isascii()
        and right.isascii()
        and hmac.compare_digest(left, right)
    )


def _utf8_digest_equal(left: object, right: object) -> bool:
    """Constant-time equality for arbitrary UTF-8 strings without non-ASCII TypeError."""
    if not isinstance(left, str) or type(left) is not str:
        return False
    if not isinstance(right, str) or type(right) is not str:
        return False
    return hmac.compare_digest(
        left.encode("utf-8", "surrogatepass"),
        right.encode("utf-8", "surrogatepass"),
    )


def _is_zero_int(value: Any) -> bool:
    """Strict non-bool integer zero check."""
    return type(value) is int and value == 0


def _is_zero_usd(value: Any) -> bool:
    """Strict zero check for legacy float/int USD cap fields."""
    if type(value) is int:
        return value == 0
    return type(value) is float and math.isfinite(value) and not value


def _parse_json_object(raw_json: str, label: str) -> dict[str, Any]:
    """Parse a JSON text column and require a JSON object."""
    try:
        parsed = json.loads(raw_json)
    except (TypeError, ValueError) as exc:
        raise WorkflowStoreError("INVALID_JSON_OBJECT", f"Invalid {label}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise WorkflowStoreError("INVALID_JSON_OBJECT", f"{label} must be a JSON object")
    return parsed


def _parse_pause_reasons(raw_json: str) -> set[str]:
    """Parse and validate workflow_runs.pause_reasons_json against PAUSE_REASONS."""
    try:
        parsed = json.loads(raw_json)
    except (TypeError, ValueError) as exc:
        raise WorkflowStoreError("INVALID_PAUSE_REASONS", f"Corrupt pause_reasons_json: {exc}") from exc
    if not isinstance(parsed, list):
        raise WorkflowStoreError("INVALID_PAUSE_REASONS", "pause_reasons_json must be a JSON array")
    reasons: set[str] = set()
    for item in parsed:
        if type(item) is not str or item not in PAUSE_REASONS:
            raise WorkflowStoreError("INVALID_PAUSE_REASONS", f"Unknown pause reason: {item!r}")
        reasons.add(item)
    return reasons


def _strict_nonneg_int(mapping: Mapping[str, Any], key: str) -> int:
    val = mapping.get(key, 0)
    if type(val) is int and val >= 0:
        return val
    return 0


_NESTED_CAP_MAP: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    (
        "lane_caps",
        (
            ("max_turns", "max_turns"),
            ("max_review_rounds", "max_review_rounds"),
            ("max_spawns", "max_spawns"),
        ),
    ),
    (
        "decisions_caps",
        (
            (_KEY_MAX_SPEND_MICROUSD, "max_decisions_spend_microusd"),
            ("max_calls_per_hour", "max_decisions_calls_per_hour"),
        ),
    ),
    (
        "blind_check_caps",
        ((_KEY_MAX_SPEND_MICROUSD, "max_blind_check_spend_microusd"),),
    ),
    (
        "nudge_caps",
        (
            ("max_total", "max_total_nudges_per_run"),
            ("max_per_target_per_hour", "max_nudges_per_target_per_hour"),
        ),
    ),
    (
        "orchestrator_wake_caps",
        (
            ("max_total", "max_total_orchestrator_wakes_per_run"),
            ("max_per_hour", "max_orchestrator_wakes_per_hour"),
        ),
    ),
)


def _merge_nested_cap_section(
    flat: dict[str, Any],
    section: object,
    key_pairs: tuple[tuple[str, str], ...],
) -> None:
    if not isinstance(section, Mapping):
        return
    for src_key, dst_key in key_pairs:
        if src_key in section and dst_key not in flat:
            flat[dst_key] = section[src_key]


def _normalize_caps_dict(caps: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize both flat and engine.py-nested lease_caps_json into flat cap keys."""
    flat: dict[str, Any] = {k: v for k, v in caps.items() if not isinstance(v, Mapping)}
    for section_key, key_pairs in _NESTED_CAP_MAP:
        _merge_nested_cap_section(flat, caps.get(section_key), key_pairs)
    return flat


def _effective_usage_json_in_tx(
    conn: sqlite3.Connection, run_id: str, cumulative_usage_json: str
) -> str:
    """Merge live counted nudge/wake ledger rows into cumulative_usage_json conservatively."""
    usage = _parse_json_object(cumulative_usage_json, "cumulative_usage_json")
    nudge_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt
          FROM supervision_nudge_events
         WHERE run_id = ? AND status IN ('reserved', 'sent', 'uncertain')
        """,
        (run_id,),
    ).fetchone()
    wake_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt
          FROM supervision_orchestrator_wakes
         WHERE run_id = ? AND status IN ('reserved', 'sent', 'uncertain')
        """,
        (run_id,),
    ).fetchone()
    nudge_cnt = int(nudge_row["cnt"])
    wake_cnt = int(wake_row["cnt"])
    cur_nudge = _strict_nonneg_int(usage, "nudges_used")
    cur_wake = _strict_nonneg_int(usage, "orchestrator_wakes_used")
    if nudge_cnt <= cur_nudge and wake_cnt <= cur_wake:
        return cumulative_usage_json
    merged = dict(usage)
    merged["nudges_used"] = max(nudge_cnt, cur_nudge)
    merged["orchestrator_wakes_used"] = max(wake_cnt, cur_wake)
    return canonical_json_str(merged)


def compute_remaining_limits_json(lease_caps_json: str, cumulative_usage_json: str) -> str:
    """Compute canonical remaining limits JSON from lease caps minus cumulative usage."""
    raw_caps = _parse_json_object(lease_caps_json, _COL_LEASE_CAPS_JSON)
    caps = _normalize_caps_dict(raw_caps)
    usage = _parse_json_object(cumulative_usage_json, "cumulative_usage_json")
    remaining: dict[str, Any] = {}
    handled_caps: set[str] = set()
    for cap_key, usage_keys in _CAP_USAGE_PAIRS:
        if cap_key in caps and type(caps[cap_key]) is int:
            used_total = sum(_strict_nonneg_int(usage, uk) for uk in usage_keys)
            remaining[cap_key] = max(0, caps[cap_key] - used_total)
            handled_caps.add(cap_key)
    for key, val in caps.items():
        if key in handled_caps:
            continue
        if type(val) is int:
            remaining[key] = max(0, val - _strict_nonneg_int(usage, key))
        else:
            remaining[key] = val
    return canonical_json_str({"remaining": remaining, "usage": usage})


def _read_run_latest_event_hash_in_tx(conn: sqlite3.Connection, run_id: str) -> str:
    """Return latest workflow_event_log.entry_hash for run_id or AUDIT_GENESIS_HASH."""
    row = conn.execute(
        """
        SELECT entry_hash
          FROM workflow_event_log
         WHERE run_id = ?
         ORDER BY seq DESC
         LIMIT 1
        """,
        (run_id,),
    ).fetchone()
    if row is None:
        return AUDIT_GENESIS_HASH
    return str(row["entry_hash"])


def _has_exclusive_lane_lease_in_tx(conn: sqlite3.Connection, run_id: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM workflow_lane_leases WHERE owner_workflow_run_id = ? LIMIT 1",
        (run_id,),
    ).fetchone()
    return row is not None


def _has_uncertain_workflow_steps_in_tx(conn: sqlite3.Connection, run_id: str) -> bool:
    row = conn.execute(
        """
        SELECT 1
          FROM workflow_steps
         WHERE run_id = ?
           AND status = 'uncertain_needs_reconcile'
         LIMIT 1
        """,
        (run_id,),
    ).fetchone()
    return row is not None


def _has_uncertain_supervision_dispatches_in_tx(conn: sqlite3.Connection, run_id: str) -> bool:
    row = conn.execute(
        """
        SELECT 1
          FROM supervision_dispatch_log
         WHERE run_id = ?
           AND (
               status IN ('in_flight', 'uncertain')
               OR settlement_status = 'pending'
           )
         LIMIT 1
        """,
        (run_id,),
    ).fetchone()
    return row is not None


def _has_uncertain_steps_in_tx(conn: sqlite3.Connection, run_id: str) -> bool:
    return _has_uncertain_workflow_steps_in_tx(
        conn, run_id
    ) or _has_uncertain_supervision_dispatches_in_tx(conn, run_id)


def _verify_run_snapshot_in_tx(
    conn: sqlite3.Connection, run: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Verify workflow_spec_snapshots integrity and full run-row parity."""
    plan_digest = str(run["workflow_plan_digest"])
    snap = conn.execute(
        "SELECT * FROM workflow_spec_snapshots WHERE workflow_plan_digest = ?",
        (plan_digest,),
    ).fetchone()
    if snap is None:
        return None
    if (
        not _ascii_digest_equal(snap["workflow_plan_digest"], plan_digest)
        or not _ascii_digest_equal(snap["spec_digest"], run["spec_digest"])
        or str(snap["workflow_id"]) != str(run["workflow_id"])
        or str(snap["route_kind"]) != str(run["route_kind"])
        or str(snap["semantics_version"]) != str(run["semantics_version"])
    ):
        return None
    plan_json = str(snap["plan_json"])
    sem = str(run["semantics_version"])
    if sem in (SEMANTICS_VERSION_WAVE2_SUPERVISION, SEMANTICS_VERSION_WAVE3_SUPERVISION):
        verifier = verify_supervision_snapshot_integrity
    elif sem == "wave2-statechart-v1":
        from oc_workflow.statechart_v2 import verify_wave2_statechart_snapshot_integrity

        verifier = verify_wave2_statechart_snapshot_integrity
    else:
        verifier = verify_snapshot_integrity
    if not verifier(
        plan_json,
        expected_plan_digest=plan_digest,
        expected_spec_digest=str(run["spec_digest"]),
        expected_workflow_id=str(run["workflow_id"]),
        expected_route_kind=str(run["route_kind"]),
        expected_semantics_version=str(run["semantics_version"]),
        expected_autonomy=str(run["autonomy"]),
    ):
        return None
    return _parse_json_object(plan_json, "workflow_spec_snapshots.plan_json")


def _plan_limits_are_zero_dollar(mapping: Mapping[str, Any]) -> bool:
    """Fail-closed check requiring all 5 zero-int cap keys present and zero in plan limits."""
    for key in _ZERO_INT_CAP_KEYS:
        if key not in mapping or not _is_zero_int(mapping[key]):
            return False
    for key in _FLEET_ZERO_INT_KEYS:
        if key in mapping and not _is_zero_int(mapping[key]):
            return False
    for key in _ZERO_SPEND_USD_KEYS:
        if key in mapping and not _is_zero_usd(mapping[key]):
            return False
    return True


def _nested_subdict_is_zero(sub: object, required_key: str) -> bool:
    if not isinstance(sub, Mapping):
        return False
    if required_key not in sub or not _is_zero_int(sub[required_key]):
        return False
    for key, val in sub.items():
        if key == required_key:
            continue
        if key.endswith("_usd"):
            if not _is_zero_usd(val):
                return False
        elif not _is_zero_int(val):
            return False
    return True


def _nested_lease_caps_are_zero_dollar(caps: Mapping[str, Any]) -> bool:
    if not (
        _nested_subdict_is_zero(caps.get("decisions_caps"), _KEY_MAX_SPEND_MICROUSD)
        and _nested_subdict_is_zero(caps.get("blind_check_caps"), _KEY_MAX_SPEND_MICROUSD)
        and _nested_subdict_is_zero(caps.get("nudge_caps"), "max_total")
    ):
        return False
    if "orchestrator_wake_caps" in caps and not _nested_subdict_is_zero(
        caps.get("orchestrator_wake_caps"), "max_total"
    ):
        return False
    for key in (*_ZERO_INT_CAP_KEYS, *_FLEET_ZERO_INT_KEYS):
        if key in caps and not _is_zero_int(caps[key]):
            return False
    for key in _ZERO_SPEND_USD_KEYS:
        if key in caps and not _is_zero_usd(caps[key]):
            return False
    return True


def _lease_caps_are_zero_dollar(caps: Mapping[str, Any]) -> bool:
    """Fail-closed $0 check supporting both flat and engine.py-nested lease_caps_json."""
    if any(k in caps for k in ("decisions_caps", "blind_check_caps", "nudge_caps")):
        return _nested_lease_caps_are_zero_dollar(caps)
    return _plan_limits_are_zero_dollar(caps)


def _supervision_plan_is_zero_dollar(
    lock_dict: Mapping[str, Any],
    plan_body: Mapping[str, Any],
    caps: Mapping[str, Any],
    plan_limits: Mapping[str, Any],
    raw_effects: list[Any],
) -> bool:
    if (
        lock_dict.get("is_metered") is not False
        or plan_body.get("is_metered") is not False
        or lock_dict.get("route_kind") != "synthetic"
    ):
        return False
    if not set(raw_effects).issubset(OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS):
        return False
    flat_caps = _normalize_caps_dict(caps)
    if not (
        _is_zero_int(flat_caps.get("max_decisions_spend_microusd"))
        and _is_zero_int(flat_caps.get("max_blind_check_spend_microusd"))
        and _is_zero_int(plan_limits.get("max_decisions_spend_microusd"))
        and _is_zero_int(plan_limits.get("max_blind_check_spend_microusd"))
    ):
        return False
    if "max_total_nudges_per_run" in flat_caps and not _is_zero_int(
        flat_caps["max_total_nudges_per_run"]
    ):
        return False
    return True


def _satisfies_zero_dollar_observe_only_in_tx(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
    lock_dict: Mapping[str, Any],
) -> bool:
    """Strict $0 observe_only auto-resume predicate (Wave 1 and Wave 2A offline supervision)."""
    if str(run["autonomy"]) != _AUTONOMY_OBSERVE_ONLY or int(run["is_exclusive"]) != 0:
        return False
    if _has_exclusive_lane_lease_in_tx(conn, str(run["run_id"])):
        return False
    if _has_uncertain_steps_in_tx(conn, str(run["run_id"])):
        return False
    plan_body = lock_dict.get("plan_body")
    if not isinstance(plan_body, Mapping):
        return False
    if (
        lock_dict.get("autonomy") != _AUTONOMY_OBSERVE_ONLY
        or plan_body.get("autonomy") != _AUTONOMY_OBSERVE_ONLY
        or lock_dict.get("excerpt_disclosure") != "none"
        or plan_body.get("excerpt_disclosure") != "none"
    ):
        return False
    raw_effects = plan_body.get("reachable_effects")
    if not isinstance(raw_effects, list) or any(type(e) is not str for e in raw_effects):
        return False
    try:
        caps = _parse_json_object(str(run[_COL_LEASE_CAPS_JSON]), _COL_LEASE_CAPS_JSON)
    except WorkflowStoreError:
        return False
    plan_limits = plan_body.get("limits")
    if not isinstance(plan_limits, Mapping):
        return False
    if str(run["semantics_version"]) == SEMANTICS_VERSION_WAVE2_SUPERVISION:
        return _supervision_plan_is_zero_dollar(lock_dict, plan_body, caps, plan_limits, raw_effects)
    if not set(raw_effects).issubset(OBSERVE_ONLY_ALLOWED_EFFECTS):
        return False
    return _lease_caps_are_zero_dollar(caps) and _plan_limits_are_zero_dollar(plan_limits)


def _metered_supervision_budget_ok(
    raw_effects: Sequence[str],
    caps: Mapping[str, Any],
    usage: Mapping[str, Any],
    *,
    plan_body: Mapping[str, Any] | None = None,
) -> bool:
    """Verify positive caps for reachable live model effects and remaining headroom."""
    max_dec = _strict_nonneg_int(caps, "max_decisions_spend_microusd")
    max_bc = _strict_nonneg_int(caps, "max_blind_check_spend_microusd")
    if "call_decisions_model" in raw_effects and max_dec == 0:
        return False
    if "call_blind_check_model" in raw_effects and max_bc == 0:
        return False
    dec_used = _strict_nonneg_int(usage, "decisions_spend_microusd") + _strict_nonneg_int(
        usage, "decisions_reserved_microusd"
    )
    bc_used = _strict_nonneg_int(usage, "blind_check_spend_microusd") + _strict_nonneg_int(
        usage, "blind_check_reserved_microusd"
    )
    min_dec_unit = max(1, _strict_nonneg_int(plan_body or {}, "min_decisions_unit_cost_microusd"))
    min_bc_unit = max(1, _strict_nonneg_int(plan_body or {}, "min_blind_check_unit_cost_microusd"))
    if (max_dec > 0 and dec_used + min_dec_unit > max_dec) or (
        max_bc > 0 and bc_used + min_bc_unit > max_bc
    ):
        return False
    return True


def _satisfies_auto_resume_metered_supervision_in_tx(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
    lock_dict: Mapping[str, Any],
    *,
    boot_id: str | None,
) -> bool:
    """Same-boot auto-resume check for metered observe_only supervision when opted in."""
    if str(run["semantics_version"]) != SEMANTICS_VERSION_WAVE2_SUPERVISION:
        return False
    if str(run["autonomy"]) != _AUTONOMY_OBSERVE_ONLY or int(run["is_exclusive"]) != 0:
        return False
    run_id = str(run["run_id"])
    if _has_exclusive_lane_lease_in_tx(conn, run_id) or _has_uncertain_steps_in_tx(conn, run_id):
        return False
    plan_body = lock_dict.get("plan_body")
    if (
        not isinstance(plan_body, Mapping)
        or lock_dict.get("autonomy") != _AUTONOMY_OBSERVE_ONLY
        or plan_body.get("autonomy") != _AUTONOMY_OBSERVE_ONLY
        or plan_body.get("auto_resume_metered_observe_only") is not True
    ):
        return False
    raw_effects = plan_body.get("reachable_effects")
    if (
        not isinstance(raw_effects, list)
        or any(type(e) is not str for e in raw_effects)
        or not set(raw_effects).issubset(
            OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS | SUPERVISION_METERED_EFFECTS
        )
    ):
        return False
    lease_boot = run.get("lease_boot_id")
    if boot_id is None or lease_boot is None or not _ascii_digest_equal(lease_boot, boot_id):
        return False
    try:
        caps = _normalize_caps_dict(
            _parse_json_object(str(run[_COL_LEASE_CAPS_JSON]), _COL_LEASE_CAPS_JSON)
        )
        usage = _parse_json_object(str(run["cumulative_usage_json"]), "cumulative_usage_json")
    except WorkflowStoreError:
        return False
    return _metered_supervision_budget_ok(raw_effects, caps, usage, plan_body=plan_body)


def _suspend_and_coalesce_timers_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    now_us: int,
    wake_grace_us: int,
) -> None:
    """Suspend pending timers and coalesce overdue deadlines behind wake_grace_us."""
    min_fire_us = now_us + wake_grace_us
    conn.execute(
        """
        UPDATE workflow_timers
           SET status = 'suspended',
               suspended_at_us = ?,
               fire_at_wall_us = MAX(fire_at_wall_us, ?)
         WHERE run_id = ?
           AND status = 'pending'
        """,
        (now_us, min_fire_us, run_id),
    )


def _reschedule_timers_after_resume_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    resume_now_us: int,
    wake_grace_us: int,
) -> None:
    """Resume suspended/pending timers with wake_grace_us coalescing (zero overdue burst)."""
    min_fire_us = resume_now_us + wake_grace_us
    conn.execute(
        """
        UPDATE workflow_timers
           SET status = 'pending',
               suspended_at_us = NULL,
               fire_at_wall_us = MAX(fire_at_wall_us, ?)
         WHERE run_id = ?
           AND status IN ('pending', 'suspended')
        """,
        (min_fire_us, run_id),
    )


def _restore_open_awakeables_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    resume_now_us: int,
) -> None:
    """Restore open awakeable deadlines from paused_remaining_ttl_us on resume."""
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
        (resume_now_us, run_id),
    )


def _pause_run_in_tx(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
    *,
    add_reasons: set[str],
    now_us: int,
    wake_grace_us: int,
    release_exclusive_leases: bool = False,
) -> list[str]:
    """Transition a run into paused, snapshot open awakeable TTL once, and suspend timers."""
    run_id = str(run["run_id"])
    reasons = sorted(_parse_pause_reasons(str(run["pause_reasons_json"])) | add_reasons)
    effective_paused_at_us = int(run["paused_at_us"]) if run["paused_at_us"] is not None else now_us
    conn.execute(
        """
        UPDATE workflow_runs
           SET status = 'paused',
               pause_reasons_json = ?,
               state_version = state_version + 1,
               paused_at_us = ?,
               updated_at_us = ?
         WHERE run_id = ?
        """,
        (canonical_json_str(reasons), effective_paused_at_us, now_us, run_id),
    )
    conn.execute(
        """
        UPDATE workflow_awakeables
           SET paused_remaining_ttl_us = MAX(
                   0,
                   MIN(expires_at_us - created_at_us, expires_at_us - ?)
               )
         WHERE run_id = ?
           AND consumed_at_us IS NULL
           AND invalidated_at_us IS NULL
           AND paused_remaining_ttl_us IS NULL
        """,
        (effective_paused_at_us, run_id),
    )
    if release_exclusive_leases:
        conn.execute(_SQL_DELETE_LANE_LEASES, (run_id,))
    _suspend_and_coalesce_timers_in_tx(
        conn, run_id=run_id, now_us=now_us, wake_grace_us=wake_grace_us
    )
    append_workflow_event_in_tx(
        conn,
        run_id=run_id,
        event_type="run_paused",
        payload={
            "pause_reasons": reasons,
            "added_reasons": sorted(add_reasons),
            "paused_at_us": effective_paused_at_us,
        },
        now_us=now_us,
    )
    return reasons


def _revoke_run_in_tx(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
    *,
    lease_port: WorkflowLeasePort,
    reason: str,
    now_us: int,
    actor: str = _SYSTEM_ACTOR,
) -> list[str]:
    """Delegate deterministic revocation to shared store.revoke_run_in_tx."""
    return revoke_run_in_tx(
        conn,
        run_id=str(run["run_id"]),
        actor_id=actor,
        reason=reason,
        now_us=now_us,
        lease_port=lease_port,
    )


def _fail_incomplete_staging_run_in_tx(
    conn: sqlite3.Connection,
    run: Mapping[str, Any],
    *,
    lease_port: WorkflowLeasePort,
    reason: str,
    now_us: int,
) -> None:
    """Fail closed an incomplete admitted_staging run stranded across a crash."""
    run_id = str(run["run_id"])
    conn.execute(
        """
        UPDATE workflow_runs
           SET status = 'failed',
               pause_reasons_json = '[]',
               paused_at_us = NULL,
               state_version = state_version + 1,
               updated_at_us = ?
         WHERE run_id = ?
           AND status = 'admitted_staging'
        """,
        (now_us, run_id),
    )
    lease_port.release_run_lease_in_tx(
        conn,
        run_id=run_id,
        grant_generation=int(run["grant_generation"]),
        reason=reason,
        now_us=now_us,
    )
    conn.execute(_SQL_DELETE_LANE_LEASES, (run_id,))
    conn.execute("DELETE FROM workflow_worker_reservations WHERE run_id = ?", (run_id,))
    conn.execute("DELETE FROM workflow_observer_subscriptions WHERE run_id = ?", (run_id,))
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
    append_workflow_event_in_tx(
        conn,
        run_id=run_id,
        event_type="run_staging_failed",
        payload={"reason": reason, "prior_status": "admitted_staging"},
        now_us=now_us,
    )
    append_audit_log_in_tx(
        conn,
        actor=_SYSTEM_ACTOR,
        action="workflow.staging_failed",
        target=run_id,
        outcome="failed",
        detail={"run_id": run_id, "reason": reason},
        now_us=now_us,
    )


def _fence_leased_steps_in_tx(
    conn: sqlite3.Connection,
    *,
    boot_now_us: int,
) -> tuple[set[str], list[tuple[str, str]]]:
    """Fence all prior-epoch LEASED steps inside the boot transaction."""
    rows = conn.execute(
        """
        SELECT run_id, step_id, lane_key, side_effecting, attempt_no, max_attempts, idempotency_key
          FROM workflow_steps
         WHERE status = 'leased'
         ORDER BY run_id ASC, step_order ASC, step_id ASC
        """
    ).fetchall()
    uncertain_run_ids: set[str] = set()
    fenced_keys: list[tuple[str, str]] = []
    for step in rows:
        run_id = str(step["run_id"])
        step_id = str(step["step_id"])
        fenced_keys.append((run_id, step_id))
        if int(step["side_effecting"]) == 1:
            _mark_step_uncertain_in_tx(conn, step, boot_now_us=boot_now_us)
            uncertain_run_ids.add(run_id)
        elif int(step["attempt_no"]) < int(step["max_attempts"]):
            _requeue_pure_step_in_tx(conn, step, boot_now_us=boot_now_us)
        else:
            _fail_step_terminal_in_tx(conn, step, boot_now_us=boot_now_us)
    return uncertain_run_ids, fenced_keys


def _mark_step_uncertain_in_tx(
    conn: sqlite3.Connection,
    step: Mapping[str, Any],
    *,
    boot_now_us: int,
) -> None:
    run_id = str(step["run_id"])
    step_id = str(step["step_id"])
    reason = "prior_epoch_side_effect_uncertain"
    conn.execute(
        """
        UPDATE workflow_steps
           SET status = 'uncertain_needs_reconcile',
               failure_reason = ?,
               updated_at_us = ?
         WHERE run_id = ? AND step_id = ?
        """,
        (reason, boot_now_us, run_id, step_id),
    )
    seq, _ = append_workflow_event_in_tx(
        conn,
        run_id=run_id,
        lane_key=str(step["lane_key"]),
        step_id=step_id,
        event_type="step_fenced_uncertain",
        payload={"reason": reason},
        now_us=boot_now_us,
    )
    if step["idempotency_key"] is not None:
        conn.execute(
            """
            UPDATE step_idempotency_keys
               SET outcome_status = 'uncertain_needs_reconcile',
                   failure_reason = ?,
                   recorded_seq = ?
             WHERE run_id = ? AND idempotency_key = ?
            """,
            (reason, seq, run_id, str(step["idempotency_key"])),
        )


def _requeue_pure_step_in_tx(
    conn: sqlite3.Connection,
    step: Mapping[str, Any],
    *,
    boot_now_us: int,
) -> None:
    run_id = str(step["run_id"])
    step_id = str(step["step_id"])
    reason = "prior_epoch_pure_step_requeued"
    conn.execute(
        """
        UPDATE workflow_steps
           SET status = 'pending',
               lease_epoch = 0,
               grant_generation = 0,
               failure_reason = ?,
               updated_at_us = ?
         WHERE run_id = ? AND step_id = ?
        """,
        (reason, boot_now_us, run_id, step_id),
    )
    seq, _ = append_workflow_event_in_tx(
        conn,
        run_id=run_id,
        lane_key=str(step["lane_key"]),
        step_id=step_id,
        event_type="step_requeued_on_boot",
        payload={"reason": reason},
        now_us=boot_now_us,
    )
    if step["idempotency_key"] is not None:
        conn.execute(
            """
            UPDATE step_idempotency_keys
               SET outcome_status = 'requeued_pending',
                   failure_reason = ?,
                   recorded_seq = ?
             WHERE run_id = ? AND idempotency_key = ?
            """,
            (reason, seq, run_id, str(step["idempotency_key"])),
        )


def _fail_step_terminal_in_tx(
    conn: sqlite3.Connection,
    step: Mapping[str, Any],
    *,
    boot_now_us: int,
) -> None:
    run_id = str(step["run_id"])
    step_id = str(step["step_id"])
    reason = "max_attempts_exceeded_on_recovery"
    conn.execute(
        """
        UPDATE workflow_steps
           SET status = 'failed_terminal',
               failure_reason = ?,
               updated_at_us = ?
         WHERE run_id = ? AND step_id = ?
        """,
        (reason, boot_now_us, run_id, step_id),
    )
    seq, _ = append_workflow_event_in_tx(
        conn,
        run_id=run_id,
        lane_key=str(step["lane_key"]),
        step_id=step_id,
        event_type="step_failed_on_boot",
        payload={"reason": reason},
        now_us=boot_now_us,
    )
    if step["idempotency_key"] is not None:
        conn.execute(
            """
            UPDATE step_idempotency_keys
               SET outcome_status = 'failed_terminal',
                   failure_reason = ?,
                   recorded_seq = ?
             WHERE run_id = ? AND idempotency_key = ?
            """,
            (reason, seq, run_id, str(step["idempotency_key"])),
        )


def _extract_resumed_cap_jsons(
    raw_caps: Mapping[str, Any],
    flat_caps: Mapping[str, Any],
) -> tuple[str, str, str]:
    """Extract canonical nudge, decisions, and blind-check cap JSON strings from lease_caps_json."""
    raw_nudge = raw_caps.get("nudge_caps")
    if isinstance(raw_nudge, Mapping):
        nudge_caps_json = canonical_json_str(dict(raw_nudge))
    else:
        nudge_dict: dict[str, Any] = {
            "max_total": _strict_nonneg_int(flat_caps, "max_total_nudges_per_run")
        }
        if "max_nudges_per_target_per_hour" in flat_caps:
            nudge_dict["max_per_target_per_hour"] = _strict_nonneg_int(
                flat_caps, "max_nudges_per_target_per_hour"
            )
        nudge_caps_json = canonical_json_str(nudge_dict)

    raw_decisions = raw_caps.get("decisions_caps")
    if isinstance(raw_decisions, Mapping):
        decisions_caps_json = canonical_json_str(dict(raw_decisions))
    else:
        decisions_dict: dict[str, Any] = {
            _KEY_MAX_SPEND_MICROUSD: _strict_nonneg_int(
                flat_caps, "max_decisions_spend_microusd"
            )
        }
        if "max_decisions_calls_per_hour" in flat_caps:
            decisions_dict["max_calls_per_hour"] = _strict_nonneg_int(
                flat_caps, "max_decisions_calls_per_hour"
            )
        decisions_caps_json = canonical_json_str(decisions_dict)

    raw_blind = raw_caps.get("blind_check_caps")
    if isinstance(raw_blind, Mapping):
        blind_check_caps_json = canonical_json_str(dict(raw_blind))
    else:
        blind_check_caps_json = canonical_json_str(
            {
                _KEY_MAX_SPEND_MICROUSD: _strict_nonneg_int(
                    flat_caps, "max_blind_check_spend_microusd"
                )
            }
        )
    return nudge_caps_json, decisions_caps_json, blind_check_caps_json


def _parse_effective_target_scope(raw_json: str) -> EffectiveTargetScope:
    scope_dict = _parse_json_object(raw_json, "effective_target_scope_json")
    selector = str(scope_dict.get("target_selector", "launched_targets"))
    bound_raw = scope_dict.get("bound_targets", [])
    bound = tuple(str(x) for x in bound_raw) if isinstance(bound_raw, list) else ()
    raw_allow_remote = scope_dict.get("allow_remote_workers", False)
    allow_remote = raw_allow_remote if type(raw_allow_remote) is bool else False
    return EffectiveTargetScope(
        target_selector="bound_targets" if selector == "bound_targets" else "launched_targets",
        bound_targets=bound,
        allow_remote_workers=allow_remote,
    )


def _record_grant_if_supported(
    lease_port: WorkflowLeasePort,
    run: Mapping[str, Any],
    *,
    grant_generation: int,
    issued_at_us: int,
    expires_at_us: int,
    boottime_expires_at_us: int | None = None,
    boot_id: str | None = None,
) -> None:
    """Sync in-memory lease grant when the lease port supports record_resumed_grant."""
    recorder = getattr(lease_port, "record_resumed_grant", None)
    if not callable(recorder):
        return
    scope = _parse_effective_target_scope(str(run["effective_target_scope_json"]))
    raw_caps = _parse_json_object(str(run[_COL_LEASE_CAPS_JSON]), _COL_LEASE_CAPS_JSON)
    caps_dict = _normalize_caps_dict(raw_caps)
    lane_caps = LaneCaps(
        max_turns=_strict_nonneg_int(caps_dict, "max_turns"),
        max_review_rounds=_strict_nonneg_int(caps_dict, "max_review_rounds"),
        max_spawns=_strict_nonneg_int(caps_dict, "max_spawns"),
    )
    nudge_caps_json, decisions_caps_json, blind_check_caps_json = _extract_resumed_cap_jsons(
        raw_caps, caps_dict
    )
    eff_boottime_exp = (
        boottime_expires_at_us
        if boottime_expires_at_us is not None
        else run.get("lease_boottime_expires_at_us")
    )
    eff_boot_id = boot_id if boot_id is not None else run.get("lease_boot_id")
    spec = ResumedGrantSpec(
        run_id=str(run["run_id"]),
        workflow_id=str(run["workflow_id"]),
        spec_digest=str(run["spec_digest"]),
        workflow_plan_digest=str(run["workflow_plan_digest"]),
        semantics_version=str(run["semantics_version"]),
        route_kind=str(run["route_kind"]),  # type: ignore[arg-type]
        instance_name=str(run["instance_name"]),
        run_parameters_digest=str(run["run_parameters_digest"]),
        grant_generation=grant_generation,
        owner_principal=str(run["owner_principal"]),
        owner_role=str(run["owner_role"]),  # type: ignore[arg-type]
        autonomy=str(run["autonomy"]),  # type: ignore[arg-type]
        effective_target_scope=scope,
        lane_caps=lane_caps,
        issued_at_us=issued_at_us,
        expires_at_us=expires_at_us,
        nudge_caps_json=nudge_caps_json,
        decisions_caps_json=decisions_caps_json,
        blind_check_caps_json=blind_check_caps_json,
        boottime_expires_at_us=eff_boottime_exp if type(eff_boottime_exp) is int else None,
        boot_id=eff_boot_id if type(eff_boot_id) is str else None,
    )
    recorder(spec)


def _verify_optional_digest_pin(
    expected: str | None,
    actual: str,
    *,
    label: str,
    run_id: str,
) -> None:
    if expected is None:
        return
    if not _ascii_digest_equal(expected, actual):
        raise WorkflowStaleError(
            ERR_STALE_GRANT_GENERATION_OR_LEASE,
            f"{label} mismatch for {run_id!r}",
        )


def verify_callback_fence_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    step_id: str,
    lease_epoch: int,
    grant_generation: int,
    current_epoch: int,
    decision_now_us: int,
    expected_spec_digest: str | None = None,
    expected_plan_digest: str | None = None,
    boottime_us: int | None = None,
    boot_id: str | None = None,
    require_boottime: bool = False,
) -> CallbackFenceOutcome:
    """Enforce epoch, grant_generation, digest, and post-lock lease expiry inside BEGIN IMMEDIATE."""
    if not conn.in_transaction:
        raise WorkflowStoreError(
            "TRANSACTION_REQUIRED",
            "verify_callback_fence_in_tx must be called inside an active SQLite transaction",
        )
    require_strict_int(lease_epoch, label="lease_epoch", min_value=0)
    require_strict_int(grant_generation, label="grant_generation", min_value=0)
    require_strict_int(current_epoch, label="current_epoch", min_value=1)
    require_strict_int(decision_now_us, label="decision_now_us", min_value=0)

    if lease_epoch != current_epoch:
        raise WorkflowStaleError(
            ERR_STALE_SUPERVISOR_EPOCH,
            f"Callback epoch {lease_epoch} != current_epoch {current_epoch}",
        )
    meta = conn.execute(_SQL_SELECT_SUPERVISOR_EPOCH).fetchone()
    if meta is not None and int(meta["current_epoch"]) != current_epoch:
        raise WorkflowStaleError(
            ERR_STALE_SUPERVISOR_EPOCH,
            f"supervisor_meta.current_epoch {meta['current_epoch']} != {current_epoch}",
        )
    run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
    if run is None or str(run["status"]) != "running":
        raise WorkflowStaleError(
            ERR_STALE_GRANT_GENERATION_OR_LEASE,
            f"Run {run_id!r} is not running",
        )
    if (
        int(run["grant_generation"]) != grant_generation
        or persisted_lease_expiry_reason(
            run,
            wall_us=decision_now_us,
            boottime_us=boottime_us,
            boot_id=boot_id,
            require_boottime=require_boottime,
        )
        is not None
    ):
        raise WorkflowStaleError(
            ERR_STALE_GRANT_GENERATION_OR_LEASE,
            f"Stale grant_generation or expired lease for {run_id!r}",
        )
    _verify_optional_digest_pin(
        expected_spec_digest, str(run["spec_digest"]), label="spec_digest", run_id=run_id
    )
    _verify_optional_digest_pin(
        expected_plan_digest,
        str(run["workflow_plan_digest"]),
        label="workflow_plan_digest",
        run_id=run_id,
    )
    step = conn.execute(
        "SELECT status, lease_epoch, grant_generation FROM workflow_steps WHERE run_id = ? AND step_id = ?",
        (run_id, step_id),
    ).fetchone()
    if (
        step is None
        or str(step["status"]) != "leased"
        or int(step["lease_epoch"]) != current_epoch
        or int(step["grant_generation"]) != grant_generation
    ):
        raise WorkflowStaleError(
            ERR_STALE_GRANT_GENERATION_OR_LEASE,
            f"Step {step_id!r} is not actively leased for generation {grant_generation}",
        )
    return CallbackFenceOutcome(
        run_id=run_id,
        step_id=step_id,
        lease_epoch=lease_epoch,
        grant_generation=grant_generation,
        verified_at_us=decision_now_us,
    )


def _settle_verified_pending_dispatches_in_tx(
    conn: sqlite3.Connection,
    *,
    boot_now_us: int,
    quota_ledger: QuotaLedgerPort,
) -> None:
    pending_rows = conn.execute(
        """
        SELECT dispatch_id, reservation_id, reserved_microusd, actual_cost_microusd
          FROM supervision_dispatch_log
         WHERE status IN ('settled', 'settled_unknown_outcome')
           AND settlement_status = 'pending'
        """
    ).fetchall()
    for row in pending_rows:
        res_id = row["reservation_id"]
        billed = (
            int(row["actual_cost_microusd"])
            if row["actual_cost_microusd"] is not None
            else int(row["reserved_microusd"])
        )
        try:
            if res_id is not None:
                quota_ledger.settle(str(res_id), actual_cost_microusd=billed)
        except Exception:
            continue
        conn.execute(
            """
            UPDATE supervision_dispatch_log
               SET settlement_status = 'settled',
                   actual_cost_microusd = ?,
                   updated_at_us = ?
             WHERE dispatch_id = ?
            """,
            (billed, boot_now_us, str(row["dispatch_id"])),
        )


def _release_reserving_ledger_best_effort(
    quota_ledger: QuotaLedgerPort,
    *,
    dispatch_id: str,
    reservation_id: object,
) -> None:
    try:
        if reservation_id is not None:
            quota_ledger.release(str(reservation_id))
            return
        release_by_key = getattr(quota_ledger, "release_by_idempotency_key", None)
        if callable(release_by_key):
            release_by_key(dispatch_id)
    except Exception:
        return


def _reconcile_supervision_dispatches_at_boot_in_tx(
    conn: sqlite3.Connection,
    *,
    boot_now_us: int,
    quota_ledger: QuotaLedgerPort | None = None,
) -> set[str]:
    """Release reserving rows, settle verified pending rows, and fence crash-abandoned in_flight dispatches."""
    reserving_rows = conn.execute(
        """
        SELECT dispatch_id, run_id, call_kind, reservation_id, reserved_microusd
          FROM supervision_dispatch_log
         WHERE status = 'reserving'
        """
    ).fetchall()
    for row in reserving_rows:
        dispatch_id = str(row["dispatch_id"])
        if quota_ledger is not None:
            _release_reserving_ledger_best_effort(
                quota_ledger,
                dispatch_id=dispatch_id,
                reservation_id=row["reservation_id"],
            )
        release_reserving_dispatch_in_tx(
            conn,
            dispatch_id=dispatch_id,
            run_id=str(row["run_id"]),
            call_kind="system1" if str(row["call_kind"]) == "system1" else "blind_check",
            reserved_microusd=int(row["reserved_microusd"]),
            now_wall_us=boot_now_us,
        )
    if quota_ledger is not None:
        _settle_verified_pending_dispatches_in_tx(
            conn, boot_now_us=boot_now_us, quota_ledger=quota_ledger
        )
    in_flight_rows = conn.execute(
        """
        SELECT dispatch_id, run_id
          FROM supervision_dispatch_log
         WHERE status = 'in_flight'
        """
    ).fetchall()
    uncertain_run_ids: set[str] = set()
    for row in in_flight_rows:
        conn.execute(
            """
            UPDATE supervision_dispatch_log
               SET status = 'uncertain',
                   updated_at_us = ?
             WHERE dispatch_id = ?
            """,
            (boot_now_us, str(row["dispatch_id"])),
        )
        uncertain_run_ids.add(str(row["run_id"]))
    for row in conn.execute(
        """
        SELECT DISTINCT run_id
          FROM supervision_dispatch_log
         WHERE status = 'uncertain'
            OR (status IN ('settled', 'settled_unknown_outcome') AND settlement_status = 'pending')
        """
    ).fetchall():
        uncertain_run_ids.add(str(row["run_id"]))
    return uncertain_run_ids


_SQL_SELECT_SUPERVISOR_EPOCH = "SELECT current_epoch FROM supervisor_meta WHERE id = 1"


class WorkflowRestartController:
    """Host-side Section 4 Option A restart, boot barrier, batched resume, and fence controller."""

    def __init__(
        self,
        *,
        store: WorkflowStore,
        staging: WorkflowStagingManager,
        lease_port: WorkflowLeasePort,
        clock: ClockPort,
        degraded_port: DegradedStatePort | None = None,
        wake_grace_us: int = DEFAULT_WAKE_GRACE_US,
        card_ttl_us: int = DEFAULT_RESUME_CARD_TTL_US,
        require_clean_shutdown_guard: bool | None = None,
        quota_ledger: QuotaLedgerPort | None = None,
    ) -> None:
        self.store = store
        self.staging = staging
        self.lease_port = lease_port
        self.clock = clock
        self.degraded_port = degraded_port
        self.quota_ledger = quota_ledger
        self.wake_grace_us = require_strict_int(wake_grace_us, label="wake_grace_us", min_value=0)
        self.card_ttl_us = require_strict_int(card_ttl_us, label="card_ttl_us", min_value=1)
        self.require_clean_shutdown_guard: bool = (
            bool(getattr(lease_port, "requires_clean_shutdown_guard", False))
            if require_clean_shutdown_guard is None
            else bool(require_clean_shutdown_guard)
        )

        self.daemon_incarnation: str | None = None
        self.supervisor_epoch: int = 0
        self.boot_barrier_completed: bool = False
        self.boot_mode: Literal["uninitialized", "degraded_halt", "ready"] = "uninitialized"
        self._live_cards: dict[str, _LiveBatchCardRecord] = {}
        self._card_cache_index: dict[tuple[str, tuple[str, ...] | None, str], str] = {}

    def is_store_degraded(self) -> bool:
        """Exact 3-part runtime degraded-store predicate."""
        return (
            bool(self.degraded_port and self.degraded_port.hub_is_degraded)
            or degraded_marker_present_or_unsafe(self.store.state_dir, ".coord_degraded")
            or not self.boot_barrier_completed
        )

    def _persisted_dirty_shutdown_flag(self) -> bool:
        with self.store.read_conn() as conn:
            row = conn.execute(
                "SELECT dirty_shutdown FROM supervisor_meta WHERE id = 1"
            ).fetchone()
        return row is not None and int(row["dirty_shutdown"]) == 1

    def _is_boot_gate_blocked(
        self,
        *,
        dirty_shutdown: bool = False,
        check_persisted_dirty_shutdown: bool = True,
    ) -> bool:
        if (
            bool(self.degraded_port and self.degraded_port.hub_is_degraded)
            or degraded_marker_present_or_unsafe(self.store.state_dir, ".coord_degraded")
            or degraded_marker_present_or_unsafe(self.store.state_dir, ".coord_session_active")
            or bool(dirty_shutdown)
        ):
            return True
        if check_persisted_dirty_shutdown:
            return self._persisted_dirty_shutdown_flag()
        return False

    def _require_not_degraded(self) -> None:
        if self.is_store_degraded():
            raise WorkflowDegradedError(
                ERR_DEGRADED_HALT_RECOVERY_REQUIRED,
                "Store is degraded or boot barrier has not completed",
            )

    def boot_workflow_engine(self, *, dirty_shutdown: bool = False) -> BootResult:
        """Execute Boot Step 1 degraded/unclean gate, then Steps 2-6 if clean."""
        self.boot_barrier_completed = False
        self._live_cards.clear()
        self._card_cache_index.clear()
        if self._is_boot_gate_blocked(
            dirty_shutdown=dirty_shutdown, check_persisted_dirty_shutdown=True
        ):
            self.boot_mode = _MODE_DEGRADED_HALT
            self.daemon_incarnation = None
            return BootResult(
                mode=_MODE_DEGRADED_HALT,
                daemon_incarnation=None,
                supervisor_epoch=self.supervisor_epoch,
            )
        return self._execute_boot_steps_2_to_6()

    def complete_post_recovery_boot(self) -> BootResult:
        """Complete Boot Steps 2-6 strictly after degraded & unclean markers are cleared."""
        if self._is_boot_gate_blocked(
            dirty_shutdown=False, check_persisted_dirty_shutdown=False
        ):
            raise WorkflowDegradedError(
                ERR_DEGRADED_HALT_RECOVERY_REQUIRED,
                "Degraded or unclean session marker still present; recovery incomplete",
            )
        if self.boot_barrier_completed:
            raise WorkflowPolicyError(
                "BOOT_BARRIER_ALREADY_COMPLETED",
                "Boot barrier already completed for this daemon incarnation",
            )
        return self._execute_boot_steps_2_to_6()

    def _execute_boot_steps_2_to_6(self) -> BootResult:
        new_incarnation = secrets.token_hex(32)
        summary = self._run_boot_transaction(new_incarnation=new_incarnation)

        if summary.flushed_tombstone_filenames:
            try:
                unlink_revocation_tombstones(
                    self.store.state_dir, summary.flushed_tombstone_filenames
                )
            except (WorkflowStoreError, OSError):
                pass

        cleanup_reports: list[StagingCleanupReport] = []
        for plan_digest, live_refcount in summary.staging_cleanup_targets:
            report = self.staging.cleanup_incomplete_staging(
                plan_digest, live_refcount=live_refcount
            )
            cleanup_reports.append(report)

        spool_cleanup = cleanup_orphan_gate_spools(
            self.store.state_dir,
            live_run_ids=summary.live_run_ids,
            open_gate_item_ids=summary.open_gate_item_ids,
        )

        setter = getattr(self.lease_port, "set_daemon_incarnation", None)
        if callable(setter):
            setter(new_incarnation)
        for run_row, fresh_gen in summary.auto_resumed_rows:
            _record_grant_if_supported(
                self.lease_port,
                run_row,
                grant_generation=fresh_gen,
                issued_at_us=summary.boot_now_us,
                expires_at_us=int(run_row["lease_expires_at_us"]),
                boottime_expires_at_us=(
                    int(run_row["lease_boottime_expires_at_us"])
                    if run_row.get("lease_boottime_expires_at_us") is not None
                    else None
                ),
                boot_id=(
                    str(run_row["lease_boot_id"])
                    if run_row.get("lease_boot_id") is not None
                    else None
                ),
            )

        with self.store.write_tx() as conn:
            reconcile_interrupted_replay_grants_in_tx(
                conn,
                current_daemon_incarnation=new_incarnation,
                now_wall_us=self.clock.wall_us(),
            )
        self._live_cards.clear()
        self._card_cache_index.clear()
        self.daemon_incarnation = new_incarnation
        self.supervisor_epoch = summary.supervisor_epoch
        self.boot_barrier_completed = True
        self.boot_mode = "ready"
        return BootResult(
            mode="ready",
            daemon_incarnation=new_incarnation,
            supervisor_epoch=summary.supervisor_epoch,
            failed_staging_run_ids=tuple(summary.failed_staging_run_ids),
            auto_resumed_run_ids=tuple(str(r["run_id"]) for r, _ in summary.auto_resumed_rows),
            paused_run_ids=tuple(summary.paused_run_ids),
            revoked_run_ids=tuple(summary.revoked_run_ids),
            fenced_step_keys=tuple(summary.fenced_step_keys),
            staging_cleanup_reports=tuple(cleanup_reports),
            spool_cleanup_report=spool_cleanup,
        )

    def _apply_durable_revocations_at_boot_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        tombstones: Sequence[tuple[str, dict[str, Any]]],
        boot_now_us: int,
    ) -> list[str]:
        revoked_run_ids: list[str] = []
        target_ids: dict[str, tuple[str, str, int]] = {}
        for _, rec in tombstones:
            rid = str(rec["run_id"])
            target_ids[rid] = (
                str(rec["revoked_by"]),
                str(rec["reason"]),
                int(rec["revoked_at_us"]),
            )
        for row in conn.execute(
            "SELECT run_id, revoked_by, reason, revoked_at_us FROM workflow_lease_revocations"
        ).fetchall():
            rid = str(row["run_id"])
            target_ids.setdefault(
                rid,
                (str(row["revoked_by"]), str(row["reason"]), int(row["revoked_at_us"])),
            )
        for rid, (revoked_by, reason, revoked_at_us) in sorted(target_ids.items()):
            conn.execute(
                """
                INSERT OR IGNORE INTO workflow_lease_revocations
                    (run_id, revoked_by, reason, revoked_at_us)
                VALUES (?, ?, ?, ?)
                """,
                (rid, revoked_by, reason, revoked_at_us),
            )
            run = conn.execute(_SQL_SELECT_RUN_BY_ID, (rid,)).fetchone()
            if run is not None and str(run["status"]) in ("admitted_staging", "running", "paused"):
                _revoke_run_in_tx(
                    conn,
                    run,
                    lease_port=self.lease_port,
                    reason="durable_revocation_tombstone_at_boot",
                    now_us=boot_now_us,
                    actor=revoked_by,
                )
                revoked_run_ids.append(rid)
        return revoked_run_ids

    def _run_boot_transaction(self, *, new_incarnation: str | None = None) -> _BootTxSummary:
        try:
            tombstones = scan_revocation_tombstones(self.store.state_dir)
        except WorkflowStoreError as exc:
            mark_store_degraded_best_effort(
                self.store.state_dir, reason="revocation_tombstone_unproved"
            )
            self.boot_barrier_completed = False
            self.boot_mode = _MODE_DEGRADED_HALT
            self.daemon_incarnation = None
            raise WorkflowDegradedError(
                ERR_DEGRADED_HALT_RECOVERY_REQUIRED,
                f"Durable revocation state unproved at boot: {exc}",
            ) from exc

        with self.store.write_tx() as conn:
            _, boot_now_us, boot_after_us, current_boot_id = read_clock_bracket(self.clock)
            verify_sqlite_schema_hygiene(conn)
            ensure_supervisor_meta_in_tx(conn, now_us=boot_now_us)
            try:
                verify_audit_chain(conn)
                verify_workflow_event_chain(conn)
            except WorkflowStoreError as exc:
                self.boot_barrier_completed = False
                self.boot_mode = _MODE_DEGRADED_HALT
                self.daemon_incarnation = None
                raise WorkflowDegradedError(
                    ERR_DEGRADED_HALT_RECOVERY_REQUIRED,
                    f"Journal or audit chain verification failed at boot: {exc}",
                ) from exc

            unclean_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM workflow_daemon_sessions WHERE status = 'active'"
            ).fetchone()
            unclean_prior = bool(
                self.require_clean_shutdown_guard
                and unclean_row is not None
                and int(unclean_row["cnt"]) > 0
            )
            if unclean_prior:
                conn.execute(
                    """
                    UPDATE workflow_daemon_sessions
                       SET status = 'unclean_recovered',
                           shutdown_at_us = ?
                     WHERE status = 'active'
                    """,
                    (boot_now_us,),
                )
            if self.require_clean_shutdown_guard and new_incarnation is not None:
                conn.execute(
                    """
                    INSERT INTO workflow_daemon_sessions
                        (daemon_incarnation, status, started_at_us, shutdown_at_us)
                    VALUES (?, 'active', ?, NULL)
                    """,
                    (new_incarnation, boot_now_us),
                )

            epoch_row = conn.execute(
                """
                UPDATE supervisor_meta
                   SET current_epoch = current_epoch + 1,
                       dirty_shutdown = 0,
                       updated_at_us = ?
                 WHERE id = 1
                RETURNING current_epoch
                """,
                (boot_now_us,),
            ).fetchone()
            if epoch_row is None:
                raise WorkflowStoreError("SUPERVISOR_META_MISSING", "supervisor_meta row 1 missing")
            new_epoch = int(epoch_row["current_epoch"])

            tombstone_revoked_ids = self._apply_durable_revocations_at_boot_in_tx(
                conn, tombstones=tombstones, boot_now_us=boot_now_us
            )
            uncertain_run_ids, fenced_step_keys = _fence_leased_steps_in_tx(
                conn, boot_now_us=boot_now_us
            )
            supervision_uncertain_ids = _reconcile_supervision_dispatches_at_boot_in_tx(
                conn, boot_now_us=boot_now_us, quota_ledger=self.quota_ledger
            )
            failed_staging_run_ids, failed_digests = self._fail_staging_runs_in_tx(
                conn, boot_now_us=boot_now_us
            )
            auto_resumed_rows, paused_ids, revoked_ids = self._process_active_runs_at_boot_in_tx(
                conn,
                uncertain_run_ids=uncertain_run_ids,
                supervision_uncertain_ids=supervision_uncertain_ids,
                boot_now_us=boot_now_us,
                boot_boottime_us=boot_after_us,
                boot_id=current_boot_id,
                unclean_prior_session=unclean_prior,
            )
            all_revoked_ids = sorted(set(tombstone_revoked_ids) | set(revoked_ids))
            staging_targets = self._compute_staging_refcounts_in_tx(conn, failed_digests)
            live_run_ids = frozenset(
                str(r["run_id"])
                for r in conn.execute(
                    "SELECT run_id FROM workflow_runs WHERE status IN ('admitted_staging', 'running', 'paused')"
                ).fetchall()
            )
            open_gate_item_ids = frozenset(
                str(r["item_id"])
                for r in conn.execute(
                    "SELECT item_id FROM human_inbox_items WHERE status = 'open'"
                ).fetchall()
            )
            append_audit_log_in_tx(
                conn,
                actor=_SYSTEM_ACTOR,
                action="daemon_boot_option_a",
                target=f"epoch:{new_epoch}",
                outcome="ok",
                detail={
                    "supervisor_epoch": new_epoch,
                    "failed_staging": failed_staging_run_ids,
                    "auto_resumed": [str(r["run_id"]) for r, _ in auto_resumed_rows],
                    "paused": paused_ids,
                    "revoked": all_revoked_ids,
                    "unclean_prior_session": unclean_prior,
                },
                now_us=boot_now_us,
            )
        return _BootTxSummary(
            supervisor_epoch=new_epoch,
            boot_now_us=boot_now_us,
            failed_staging_run_ids=failed_staging_run_ids,
            auto_resumed_rows=auto_resumed_rows,
            paused_run_ids=paused_ids,
            revoked_run_ids=all_revoked_ids,
            fenced_step_keys=fenced_step_keys,
            staging_cleanup_targets=staging_targets,
            live_run_ids=live_run_ids,
            open_gate_item_ids=open_gate_item_ids,
            boot_boottime_us=boot_after_us,
            boot_id=current_boot_id,
            flushed_tombstone_filenames=tuple(fname for fname, _ in tombstones),
            unclean_prior_session=unclean_prior,
        )

    def _fail_staging_runs_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        boot_now_us: int,
    ) -> tuple[list[str], list[str]]:
        rows = conn.execute(
            """
            SELECT *
              FROM workflow_runs
             WHERE status = 'admitted_staging'
             ORDER BY run_id ASC
            """
        ).fetchall()
        failed_ids: list[str] = []
        failed_digests: list[str] = []
        seen_digests: set[str] = set()
        for run in rows:
            _fail_incomplete_staging_run_in_tx(
                conn,
                run,
                lease_port=self.lease_port,
                reason=ERR_STAGING_INCOMPLETE_ON_CRASH,
                now_us=boot_now_us,
            )
            from oc_workflow.queue import requeue_staging_failed_entry_in_tx

            requeue_staging_failed_entry_in_tx(
                conn,
                run_id=str(run["run_id"]),
                reason=ERR_STAGING_INCOMPLETE_ON_CRASH,
                now_us=boot_now_us,
            )
            failed_ids.append(str(run["run_id"]))
            digest = str(run["workflow_plan_digest"])
            if digest not in seen_digests:
                seen_digests.add(digest)
                failed_digests.append(digest)
        return failed_ids, failed_digests

    def _process_active_runs_at_boot_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        uncertain_run_ids: set[str],
        supervision_uncertain_ids: set[str] | None = None,
        boot_now_us: int,
        boot_boottime_us: int | None = None,
        boot_id: str | None = None,
        unclean_prior_session: bool = False,
    ) -> tuple[list[tuple[Mapping[str, Any], int]], list[str], list[str]]:
        sup_uncertain = supervision_uncertain_ids or set()
        rows = conn.execute(
            """
            SELECT *
              FROM workflow_runs
             WHERE status IN ('running', 'paused')
             ORDER BY run_id ASC
            """
        ).fetchall()
        auto_resumed: list[tuple[Mapping[str, Any], int]] = []
        paused_ids: list[str] = []
        revoked_ids: list[str] = []
        for run in rows:
            outcome = self._handle_single_boot_run_in_tx(
                conn,
                run,
                uncertain_run_ids=uncertain_run_ids,
                supervision_uncertain_ids=sup_uncertain,
                boot_now_us=boot_now_us,
                boot_boottime_us=boot_boottime_us,
                boot_id=boot_id,
                unclean_prior_session=unclean_prior_session,
            )
            kind, gen = outcome
            run_id = str(run["run_id"])
            if kind == "revoked":
                revoked_ids.append(run_id)
            elif kind == "auto_resumed":
                auto_resumed.append((run, gen))
            else:
                paused_ids.append(run_id)
        return auto_resumed, paused_ids, revoked_ids

    def _handle_single_boot_run_in_tx(
        self,
        conn: sqlite3.Connection,
        run: Mapping[str, Any],
        *,
        uncertain_run_ids: set[str],
        supervision_uncertain_ids: set[str] | None = None,
        boot_now_us: int,
        boot_boottime_us: int | None = None,
        boot_id: str | None = None,
        unclean_prior_session: bool = False,
    ) -> tuple[Literal["revoked", "auto_resumed", "paused"], int]:
        run_id = str(run["run_id"])
        if int(run["survives_restart"]) == 0:
            _revoke_run_in_tx(
                conn,
                run,
                lease_port=self.lease_port,
                reason="survives_restart_false_at_boot",
                now_us=boot_now_us,
            )
            return "revoked", 0
        exp_reason = persisted_lease_expiry_reason(
            run,
            wall_us=boot_now_us,
            boottime_us=boot_boottime_us,
            boot_id=boot_id,
            require_boottime=self.require_clean_shutdown_guard,
        )
        if exp_reason is not None:
            if exp_reason == "lease_expired":
                boot_revoke_reason = "lease_expired_before_boot"
            elif exp_reason == "lease_boottime_expired":
                boot_revoke_reason = "lease_boottime_expired_before_boot"
            else:
                boot_revoke_reason = exp_reason
            _revoke_run_in_tx(
                conn,
                run,
                lease_port=self.lease_port,
                reason=boot_revoke_reason,
                now_us=boot_now_us,
            )
            return "revoked", 0

        needs_reconcile = (
            unclean_prior_session
            or run_id in uncertain_run_ids
            or _has_uncertain_workflow_steps_in_tx(conn, run_id)
        )
        sup_reconcile = (
            (supervision_uncertain_ids is not None and run_id in supervision_uncertain_ids)
            or _has_uncertain_supervision_dispatches_in_tx(conn, run_id)
        )
        boot_add: set[str] = set()
        if needs_reconcile:
            boot_add.add(_REASON_NEEDS_RECONCILE)
        if sup_reconcile:
            boot_add.add(_REASON_SUPERVISION_DISPATCH_RECONCILE)
        lock_dict = _verify_run_snapshot_in_tx(conn, run)
        if lock_dict is None:
            _pause_run_in_tx(
                conn,
                run,
                add_reasons=boot_add | {_REASON_DIGEST_MISMATCH},
                now_us=boot_now_us,
                wake_grace_us=self.wake_grace_us,
                release_exclusive_leases=True,
            )
            return "paused", 0

        if str(run["autonomy"]) == _AUTONOMY_OBSERVE_ONLY and _has_exclusive_lane_lease_in_tx(
            conn, run_id
        ):
            _pause_run_in_tx(
                conn,
                run,
                add_reasons=boot_add | {_REASON_DIGEST_MISMATCH},
                now_us=boot_now_us,
                wake_grace_us=self.wake_grace_us,
                release_exclusive_leases=True,
            )
            append_audit_log_in_tx(
                conn,
                actor=_SYSTEM_ACTOR,
                action="observe_only_exclusive_lease_violation",
                target=run_id,
                outcome="paused",
                detail={"run_id": run_id, "pause_reason": _REASON_DIGEST_MISMATCH},
                now_us=boot_now_us,
            )
            return "paused", 0

        return self._decide_auto_resume_or_pause_in_tx(
            conn,
            run,
            lock_dict=lock_dict,
            boot_add=boot_add,
            boot_now_us=boot_now_us,
            boot_id=boot_id,
        )

    def _decide_auto_resume_or_pause_in_tx(
        self,
        conn: sqlite3.Connection,
        run: Mapping[str, Any],
        *,
        lock_dict: Mapping[str, Any],
        boot_add: set[str],
        boot_now_us: int,
        boot_id: str | None = None,
    ) -> tuple[Literal["auto_resumed", "paused"], int]:
        run_id = str(run["run_id"])
        existing_reasons = _parse_pause_reasons(str(run["pause_reasons_json"])) | boot_add
        is_zero_dollar = _satisfies_zero_dollar_observe_only_in_tx(conn, run, lock_dict)
        is_metered_auto_resume = _satisfies_auto_resume_metered_supervision_in_tx(
            conn, run, lock_dict, boot_id=boot_id
        )
        blocking = existing_reasons & {
            _REASON_NEEDS_RECONCILE,
            _REASON_SUPERVISION_DISPATCH_RECONCILE,
            _REASON_DIGEST_MISMATCH,
            _REASON_OPERATOR_PAUSED,
        }
        if (is_zero_dollar or is_metered_auto_resume) and not blocking:
            fresh_gen = allocate_generations_in_tx(conn, count=1)[0]
            conn.execute(
                """
                UPDATE workflow_runs
                   SET status = 'running',
                       pause_reasons_json = '[]',
                       grant_generation = ?,
                       paused_at_us = NULL,
                       state_version = state_version + 1,
                       updated_at_us = ?
                 WHERE run_id = ?
                """,
                (fresh_gen, boot_now_us, run_id),
            )
            _restore_open_awakeables_in_tx(conn, run_id=run_id, resume_now_us=boot_now_us)
            _reschedule_timers_after_resume_in_tx(
                conn, run_id=run_id, resume_now_us=boot_now_us, wake_grace_us=self.wake_grace_us
            )
            append_workflow_event_in_tx(
                conn,
                run_id=run_id,
                event_type="run_auto_resumed",
                payload={"grant_generation": fresh_gen},
                now_us=boot_now_us,
            )
            return "auto_resumed", fresh_gen

        add_reasons = (
            set(boot_add)
            if (
                (is_zero_dollar or is_metered_auto_resume)
                and _REASON_OPERATOR_PAUSED in existing_reasons
            )
            else (boot_add | {_REASON_LEASE_RECONFIRM})
        )
        _pause_run_in_tx(
            conn,
            run,
            add_reasons=add_reasons,
            now_us=boot_now_us,
            wake_grace_us=self.wake_grace_us,
        )
        return "paused", 0

    def _compute_staging_refcounts_in_tx(
        self,
        conn: sqlite3.Connection,
        failed_digests: Sequence[str],
    ) -> list[tuple[str, int]]:
        targets: list[tuple[str, int]] = []
        for digest in failed_digests:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                  FROM workflow_runs
                 WHERE workflow_plan_digest = ?
                   AND status IN ('running', 'paused')
                """,
                (digest,),
            ).fetchone()
            live_refcount = int(row["cnt"]) if row is not None else 0
            targets.append((digest, live_refcount))
        return targets

    def sweep_expired_paused_runs(self) -> tuple[str, ...]:
        """Revoke paused runs whose durable lease expired (wall or CLOCK_BOOTTIME) while paused."""
        self._require_not_degraded()
        revoked: list[str] = []
        with self.store.write_tx() as conn:
            self._require_not_degraded()
            _, now_us, boot_after_us, current_boot_id = read_clock_bracket(self.clock)
            rows = conn.execute(
                """
                SELECT *
                  FROM workflow_runs
                 WHERE status = 'paused'
                 ORDER BY run_id ASC
                """
            ).fetchall()
            for run in rows:
                exp_reason = persisted_lease_expiry_reason(
                    run,
                    wall_us=now_us,
                    boottime_us=boot_after_us,
                    boot_id=current_boot_id,
                    require_boottime=self.require_clean_shutdown_guard,
                )
                if exp_reason is None:
                    continue
                _revoke_run_in_tx(
                    conn,
                    run,
                    lease_port=self.lease_port,
                    reason="lease_expired_sweeper",
                    now_us=now_us,
                )
                revoked.append(str(run["run_id"]))
        return tuple(revoked)

    def pause_run(self, operator_session: OperatorSession, *, run_id: str) -> list[str]:
        """Explicit operator pause snapshotting open awakeable TTL and suspending timers."""
        operator_session.require_operator()
        self._require_not_degraded()
        validate_opaque_id(run_id, label="run_id")
        with self.store.write_tx() as conn:
            self._require_not_degraded()
            now_us = self.clock.wall_us()
            run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
            if run is None or str(run["status"]) not in ("running", "paused"):
                raise WorkflowPolicyError("RUN_NOT_PAUSABLE", f"Run {run_id!r} cannot be paused")
            reasons = _pause_run_in_tx(
                conn,
                run,
                add_reasons={_REASON_OPERATOR_PAUSED},
                now_us=now_us,
                wake_grace_us=self.wake_grace_us,
            )
            append_audit_log_in_tx(
                conn,
                actor=operator_session.principal_id,
                action="workflow_paused",
                target=run_id,
                outcome="paused",
                detail={"run_id": run_id, "pause_reasons": reasons},
                now_us=now_us,
            )
            return reasons

    def stop_paused_run(
        self,
        operator_session: OperatorSession,
        *,
        run_id: str,
        reason: str = "operator_stopped",
    ) -> list[str]:
        """Revoke a paused run, bumping state_version, superseding gates, and releasing leases."""
        operator_session.require_operator()
        self._require_not_degraded()
        validate_opaque_id(run_id, label="run_id")
        with self.store.write_tx() as conn:
            self._require_not_degraded()
            now_us = self.clock.wall_us()
            run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
            if run is None or str(run["status"]) != "paused":
                raise WorkflowPolicyError("RUN_NOT_PAUSED", f"Run {run_id!r} is not paused")
            return _revoke_run_in_tx(
                conn,
                run,
                lease_port=self.lease_port,
                reason=reason,
                now_us=now_us,
                actor=operator_session.principal_id,
            )

    def build_resume_batch_card(
        self,
        operator_session: OperatorSession,
        *,
        include_run_ids: Sequence[str] | None = None,
        fresh_lease_ttl_us: int | None = None,
    ) -> WorkflowResumeBatchCard:
        """Render or return cached immutable Tier-A WorkflowResumeBatchCard."""
        operator_session.require_operator()
        self._require_not_degraded()
        if fresh_lease_ttl_us is not None:
            require_strict_int(fresh_lease_ttl_us, label="fresh_lease_ttl_us", min_value=1)
        normalized_include = self._normalize_include_run_ids(include_run_ids)

        with self.store.write_tx() as conn:
            self._require_not_degraded()
            mint_boot_before, mint_now_us, mint_boot_after, current_boot_id = read_clock_bracket(
                self.clock
            )
            self._enforce_active_run_cap_in_tx(conn, include_subset=normalized_include is not None)
            eligible_specs, excluded = self._classify_paused_runs_in_tx(
                conn,
                mint_now_us=mint_now_us,
                mint_boot_before_us=mint_boot_before,
                mint_boot_after_us=mint_boot_after,
                current_boot_id=current_boot_id,
                normalized_include=normalized_include,
                fresh_lease_ttl_us=fresh_lease_ttl_us,
            )
            # Eligible runs are paused runs within either the capped active set or the capped
            # include list, so the card never lists more than MAX_BATCH_CARD_ACTIVE_RUNS.
            fingerprint = self._compute_card_fingerprint(eligible_specs, excluded, fresh_lease_ttl_us)
            cache_key = (operator_session.session_id, normalized_include, fingerprint)
            cached = self._lookup_cached_card(
                cache_key,
                mint_now_us=mint_now_us,
                mint_boot_after_us=mint_boot_after,
                current_boot_id=current_boot_id,
            )
            if cached is not None:
                return cached
            card, card_boottime_exp, entries_boottime = self._mint_and_store_batch_card_in_tx(
                conn,
                operator_session=operator_session,
                eligible_specs=eligible_specs,
                excluded=excluded,
                mint_now_us=mint_now_us,
                mint_boot_before_us=mint_boot_before,
                current_boot_id=current_boot_id,
            )

        self._live_cards[card.card_id] = _LiveBatchCardRecord(
            card=card,
            card_boot_id=current_boot_id,
            card_boottime_expires_at_us=card_boottime_exp,
            entries_boottime_exp=entries_boottime,
        )
        self._card_cache_index[cache_key] = card.card_id
        return card

    def _normalize_include_run_ids(
        self,
        include_run_ids: Sequence[str] | None,
    ) -> tuple[str, ...] | None:
        if include_run_ids is None:
            return None
        if isinstance(include_run_ids, (str, bytes)) or not isinstance(include_run_ids, Sequence):
            raise WorkflowPolicyError(
                ERR_CARD_SELECTION_MISMATCH,
                "include_run_ids must be a sequence of run_id strings",
            )
        if not include_run_ids:
            raise WorkflowPolicyError(
                ERR_CARD_SELECTION_MISMATCH,
                "include_run_ids must be non-empty",
            )
        if len(include_run_ids) > MAX_BATCH_CARD_ACTIVE_RUNS:
            raise WorkflowPolicyError(
                ERR_MAX_BATCH_CARD_RUNS_EXCEEDED,
                f"include_run_ids size {len(include_run_ids)} exceeds {MAX_BATCH_CARD_ACTIVE_RUNS}",
            )
        seen: set[str] = set()
        for rid in include_run_ids:
            validated_id = validate_opaque_id(rid, label="run_id")
            if validated_id in seen:
                raise WorkflowPolicyError(
                    ERR_CARD_SELECTION_MISMATCH,
                    f"Duplicate run_id in include_run_ids: {validated_id!r}",
                )
            seen.add(validated_id)
        return tuple(sorted(seen))

    def _enforce_active_run_cap_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        include_subset: bool,
    ) -> None:
        if include_subset:
            return
        row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
              FROM workflow_runs
             WHERE status IN ('admitted_staging', 'running', 'paused')
            """
        ).fetchone()
        active_cnt = int(row["cnt"]) if row is not None else 0
        if active_cnt > MAX_BATCH_CARD_ACTIVE_RUNS:
            raise WorkflowPolicyError(
                ERR_MAX_BATCH_CARD_RUNS_EXCEEDED,
                f"Active/paused run count {active_cnt} exceeds {MAX_BATCH_CARD_ACTIVE_RUNS}",
            )

    def _build_eligible_entry_tuple_in_tx(
        self,
        conn: sqlite3.Connection,
        run: Mapping[str, Any],
        *,
        mint_now_us: int,
        mint_boot_before_us: int,
        fresh_lease_ttl_us: int | None,
    ) -> tuple[Mapping[str, Any], str, str, int, int]:
        run_id = str(run["run_id"])
        head_hash = _read_run_latest_event_hash_in_tx(conn, run_id)
        eff_usage = _effective_usage_json_in_tx(conn, run_id, str(run["cumulative_usage_json"]))
        rem_json = compute_remaining_limits_json(
            str(run[_COL_LEASE_CAPS_JSON]), eff_usage
        )
        if fresh_lease_ttl_us is not None:
            fresh_exp = mint_now_us + fresh_lease_ttl_us
            fresh_boot_exp = mint_boot_before_us + fresh_lease_ttl_us
        else:
            fresh_exp = int(run["lease_expires_at_us"])
            stored_boot_exp = run.get("lease_boottime_expires_at_us")
            if type(stored_boot_exp) is int:
                fresh_boot_exp = stored_boot_exp
            else:
                remaining_wall = max(1, fresh_exp - mint_now_us)
                fresh_boot_exp = mint_boot_before_us + remaining_wall
        if fresh_exp > _MAX_SQLITE_INT64 or fresh_boot_exp > _MAX_SQLITE_INT64:
            raise WorkflowSchemaError(
                "INT_OUT_OF_RANGE",
                "fresh_lease_ttl_us overflows 64-bit integer timestamp",
            )
        return run, head_hash, rem_json, fresh_exp, fresh_boot_exp

    def _classify_paused_runs_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        mint_now_us: int,
        mint_boot_before_us: int,
        mint_boot_after_us: int,
        current_boot_id: str,
        normalized_include: tuple[str, ...] | None,
        fresh_lease_ttl_us: int | None,
    ) -> tuple[list[tuple[Mapping[str, Any], str, str, int, int]], tuple[ExcludedPausedRun, ...]]:
        rows = conn.execute(
            "SELECT * FROM workflow_runs WHERE status = 'paused' ORDER BY run_id ASC"
        ).fetchall()
        eligible: list[tuple[Mapping[str, Any], str, str, int, int]] = []
        excluded: list[ExcludedPausedRun] = []
        include_set = set(normalized_include) if normalized_include is not None else None
        for run in rows:
            run_id = str(run["run_id"])
            excl_reasons = self._paused_run_exclusion_reasons_in_tx(
                conn,
                run,
                mint_now_us=mint_now_us,
                boottime_us=mint_boot_after_us,
                boot_id=current_boot_id,
            )
            if not excl_reasons and include_set is not None and run_id not in include_set:
                excl_reasons = ("operator_unchecked",)
            if excl_reasons:
                excluded.append(
                    ExcludedPausedRun(
                        run_id=run_id,
                        workflow_id=str(run["workflow_id"]),
                        exclusion_reasons=excl_reasons,
                        state_version=int(run["state_version"]),
                    )
                )
                continue
            eligible.append(
                self._build_eligible_entry_tuple_in_tx(
                    conn,
                    run,
                    mint_now_us=mint_now_us,
                    mint_boot_before_us=mint_boot_before_us,
                    fresh_lease_ttl_us=fresh_lease_ttl_us,
                )
            )
        self._verify_include_subset_resolved(include_set, eligible)
        return eligible, tuple(excluded)

    def _verify_include_subset_resolved(
        self,
        include_set: set[str] | None,
        eligible: list[tuple[Mapping[str, Any], str, str, int, int]],
    ) -> None:
        if include_set is None:
            return
        eligible_ids = {str(r["run_id"]) for r, _, _, _, _ in eligible}
        missing = sorted(include_set - eligible_ids)
        if missing:
            raise WorkflowPolicyError(
                ERR_CARD_SELECTION_MISMATCH,
                f"include_run_ids contains unknown, non-paused, or ineligible runs: {missing}",
            )

    def _paused_run_exclusion_reasons_in_tx(
        self,
        conn: sqlite3.Connection,
        run: Mapping[str, Any],
        *,
        mint_now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> tuple[str, ...]:
        reasons = _parse_pause_reasons(str(run["pause_reasons_json"]))
        excl: set[str] = set()
        exp_reason = persisted_lease_expiry_reason(
            run,
            wall_us=mint_now_us,
            boottime_us=boottime_us,
            boot_id=boot_id,
            require_boottime=self.require_clean_shutdown_guard,
        )
        if exp_reason is not None:
            excl.add("lease_expired")
        if _verify_run_snapshot_in_tx(conn, run) is None:
            excl.add(_REASON_DIGEST_MISMATCH)
        if _has_uncertain_workflow_steps_in_tx(conn, str(run["run_id"])):
            excl.add(_REASON_NEEDS_RECONCILE)
        if _has_uncertain_supervision_dispatches_in_tx(conn, str(run["run_id"])):
            excl.add(_REASON_SUPERVISION_DISPATCH_RECONCILE)
        excl.update(reasons - {_REASON_LEASE_RECONFIRM})
        if _REASON_LEASE_RECONFIRM not in reasons and not excl:
            excl.add("not_reconfirm_paused")
        return tuple(sorted(excl))

    def _compute_card_fingerprint(
        self,
        eligible_specs: Sequence[tuple[Mapping[str, Any], str, str, int, int]],
        excluded: tuple[ExcludedPausedRun, ...],
        fresh_lease_ttl_us: int | None,
    ) -> str:
        payload = {
            "eligible": [
                {
                    "run_id": str(r["run_id"]),
                    "state_version": int(r["state_version"]),
                    "last_event_seq": int(r["last_event_seq"]),
                    "head_hash": head_hash,
                    "remaining_limits_json": rem_json,
                    "lease_expires_at_us": int(r["lease_expires_at_us"]),
                    "spec_digest": str(r["spec_digest"]),
                    "workflow_plan_digest": str(r["workflow_plan_digest"]),
                }
                for r, head_hash, rem_json, _, _ in eligible_specs
            ],
            "excluded": [
                {
                    "run_id": x.run_id,
                    "reasons": list(x.exclusion_reasons),
                    "state_version": x.state_version,
                }
                for x in excluded
            ],
            "fresh_lease_ttl_us": fresh_lease_ttl_us,
        }
        return domain_sha256(_CARD_FINGERPRINT_DOMAIN, payload)

    def _lookup_cached_card(
        self,
        cache_key: tuple[str, tuple[str, ...] | None, str],
        *,
        mint_now_us: int,
        mint_boot_after_us: int | None = None,
        current_boot_id: str | None = None,
    ) -> WorkflowResumeBatchCard | None:
        card_id = self._card_cache_index.get(cache_key)
        if card_id is None:
            return None
        rec = self._live_cards.get(card_id)
        if rec is None or rec.consumed_at_us is not None:
            return None
        if not _ascii_digest_equal(rec.card.daemon_incarnation, self.daemon_incarnation):
            return None
        if rec.card.card_expires_at_us <= mint_now_us:
            return None
        if (
            rec.card_boot_id is not None
            and current_boot_id is not None
            and not _ascii_digest_equal(rec.card_boot_id, current_boot_id)
        ):
            return None
        if (
            rec.card_boottime_expires_at_us is not None
            and mint_boot_after_us is not None
            and rec.card_boottime_expires_at_us <= mint_boot_after_us
        ):
            return None
        return rec.card

    def _mint_and_store_batch_card_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        operator_session: OperatorSession,
        eligible_specs: Sequence[tuple[Mapping[str, Any], str, str, int, int]],
        excluded: tuple[ExcludedPausedRun, ...],
        mint_now_us: int,
        mint_boot_before_us: int,
        current_boot_id: str,
    ) -> tuple[WorkflowResumeBatchCard, int, dict[str, int]]:
        if self.daemon_incarnation is None:
            raise WorkflowStoreError(
                ERR_DAEMON_INCARNATION_MISMATCH,
                "daemon_incarnation is not initialized",
            )
        generations = (
            allocate_generations_in_tx(conn, count=len(eligible_specs)) if eligible_specs else []
        )
        entries_boottime: dict[str, int] = {}
        entry_list: list[WorkflowResumeBatchEntry] = []
        for (run, head_hash, rem_json, fresh_exp, fresh_boot_exp), gen in zip(
            eligible_specs, generations, strict=True
        ):
            rid = str(run["run_id"])
            entries_boottime[rid] = fresh_boot_exp
            entry_list.append(
                WorkflowResumeBatchEntry(
                    run_id=rid,
                    workflow_id=str(run["workflow_id"]),
                    spec_digest=str(run["spec_digest"]),
                    workflow_plan_digest=str(run["workflow_plan_digest"]),
                    started_by_role=str(run["started_by_role"]),  # type: ignore[arg-type]
                    autonomy=str(run["autonomy"]),  # type: ignore[arg-type]
                    route_kind=str(run["route_kind"]),  # type: ignore[arg-type]
                    state_version=int(run["state_version"]),
                    last_event_seq=int(run["last_event_seq"]),
                    head_hash=head_hash,
                    remaining_limits_json=rem_json,
                    reserved_grant_generation=gen,
                    fresh_lease_expires_at_us=fresh_exp,
                    instance_name=str(run["instance_name"]),
                    reachable_effects=self._extract_reachable_effects_in_tx(conn, run),
                    target_scope=_parse_effective_target_scope(
                        str(run["effective_target_scope_json"])
                    ),
                    allowed_orchestrator_signals=(),
                    semantics_version=str(run["semantics_version"]),
                )
            )
        entries = tuple(entry_list)
        card_id = f"wfbatch_{secrets.token_hex(16)}"
        card_expires_at_us = mint_now_us + self.card_ttl_us
        card_boottime_expires_at_us = mint_boot_before_us + self.card_ttl_us
        card_digest = compute_resume_batch_card_digest(
            card_id=card_id,
            daemon_incarnation=self.daemon_incarnation,
            operator_session_id=operator_session.session_id,
            card_expires_at_us=card_expires_at_us,
            eligible_entries=entries,
            excluded_runs_with_reasons=excluded,
        )
        conn.execute(
            """
            INSERT INTO workflow_resume_batch_cards
                (card_id, daemon_incarnation, card_digest, operator_session_id,
                 expires_at_us, card_boot_id, card_boottime_expires_at_us,
                 entries_boottime_json, consuming_request_id, consumed_at_us, created_at_us)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
            """,
            (
                card_id,
                self.daemon_incarnation,
                card_digest,
                operator_session.session_id,
                card_expires_at_us,
                current_boot_id,
                card_boottime_expires_at_us,
                canonical_json_str(entries_boottime),
                mint_now_us,
            ),
        )
        card = WorkflowResumeBatchCard(
            card_id=card_id,
            daemon_incarnation=self.daemon_incarnation,
            operator_session_id=operator_session.session_id,
            card_expires_at_us=card_expires_at_us,
            eligible_entries=entries,
            excluded_runs_with_reasons=excluded,
            card_digest=card_digest,
        )
        return card, card_boottime_expires_at_us, entries_boottime

    def _extract_reachable_effects_in_tx(
        self,
        conn: sqlite3.Connection,
        run: Mapping[str, Any],
    ) -> tuple[str, ...]:
        plan_doc = _verify_run_snapshot_in_tx(conn, run)
        if plan_doc is None:
            return ()
        body = (
            plan_doc["plan_body"]
            if str(run.get("semantics_version", ""))
            in (
                SEMANTICS_VERSION_WAVE2_SUPERVISION,
                SEMANTICS_VERSION_WAVE3_SUPERVISION,
                "wave2-statechart-v1",
            )
            and isinstance(plan_doc.get("plan_body"), Mapping)
            else plan_doc
        )
        raw_effects = body.get("reachable_effects", ())
        if not isinstance(raw_effects, (list, tuple)):
            return ()
        return tuple(sorted(str(e) for e in raw_effects if type(e) is str))

    def _verify_held_apart_runs_unchanged_in_tx(
        self,
        conn: sqlite3.Connection,
        excluded: tuple[ExcludedPausedRun, ...],
        *,
        decision_now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> None:
        """Re-read every held-apart run in tx; refuse CARD_SUPERSEDED on any drift (prdn-held-apart-reread)."""
        for item in excluded:
            row = conn.execute(
                "SELECT * FROM workflow_runs WHERE run_id = ?",
                (item.run_id,),
            ).fetchone()
            if (
                row is None
                or str(row["status"]) != "paused"
                or int(row["state_version"]) != item.state_version
            ):
                raise WorkflowStaleError(
                    ERR_CARD_SUPERSEDED,
                    f"Held-apart run {item.run_id} changed state_version or status after card display",
                )
            live_reasons = self._paused_run_exclusion_reasons_in_tx(
                conn,
                row,
                mint_now_us=decision_now_us,
                boottime_us=boottime_us,
                boot_id=boot_id,
            )
            recorded_non_subset = tuple(
                r for r in item.exclusion_reasons if r != "operator_unchecked"
            )
            if live_reasons != recorded_non_subset:
                raise WorkflowStaleError(
                    ERR_CARD_SUPERSEDED,
                    f"Held-apart run {item.run_id} pause/exclusion reasons changed after card display",
                )

    def _assert_session_active_in_tx(self, conn: sqlite3.Connection) -> None:
        if not self.require_clean_shutdown_guard or self.daemon_incarnation is None:
            return
        row = conn.execute(
            "SELECT status FROM workflow_daemon_sessions WHERE daemon_incarnation = ?",
            (self.daemon_incarnation,),
        ).fetchone()
        if row is None or str(row["status"]) != "active":
            raise WorkflowLeaseError(
                "DAEMON_SHUTTING_DOWN",
                "Daemon session is no longer active for admission or resume",
            )

    def approve_resume_batch(
        self,
        operator_session: OperatorSession,
        *,
        card_id: str,
        card_digest: str,
        selected_run_ids: Sequence[str],
        consuming_request_id: str | None = None,
    ) -> list[ResumedRunReceipt]:
        """Atomically consume a single-use WorkflowResumeBatchCard and resume all selected runs."""
        rec = self._precheck_approve_batch(
            operator_session,
            card_id=card_id,
            card_digest=card_digest,
            selected_run_ids=selected_run_ids,
        )
        card = rec.card
        expired_run_ids: list[str] = []
        resumed_rows: list[tuple[Mapping[str, Any], WorkflowResumeBatchEntry, int]] = []
        receipts: list[ResumedRunReceipt] = []
        decision_now_us = 0
        current_boot_id = ""

        with self.store.write_tx() as conn:
            self._require_not_degraded()
            self._assert_session_active_in_tx(conn)
            resume_boot_before, decision_now_us, resume_boot_after, current_boot_id = (
                read_clock_bracket(self.clock)
            )
            if card.card_expires_at_us <= decision_now_us:
                raise WorkflowStaleError(ERR_BATCH_CARD_EXPIRED, "Batch card expired before commit")
            if rec.card_boot_id is not None and not _ascii_digest_equal(
                rec.card_boot_id, current_boot_id
            ):
                raise WorkflowStaleError(ERR_BATCH_CARD_EXPIRED, "Batch card boot_id mismatch")
            if (
                rec.card_boottime_expires_at_us is not None
                and rec.card_boottime_expires_at_us <= resume_boot_after
            ):
                raise WorkflowStaleError(
                    ERR_BATCH_CARD_EXPIRED, "Batch card boottime expired before commit"
                )
            self._verify_held_apart_runs_unchanged_in_tx(
                conn,
                card.excluded_runs_with_reasons,
                decision_now_us=decision_now_us,
                boottime_us=resume_boot_after,
                boot_id=current_boot_id,
            )
            expired_run_ids = self._find_expired_batch_runs_in_tx(
                conn,
                card.eligible_entries,
                decision_now_us=decision_now_us,
                boottime_us=resume_boot_after,
                boot_id=current_boot_id,
            )
            if not expired_run_ids:
                self._consume_batch_card_row_in_tx(
                    conn,
                    card,
                    operator_session.session_id,
                    decision_now_us=decision_now_us,
                    consuming_request_id=consuming_request_id,
                )
                receipts, resumed_rows = self._apply_batch_entries_in_tx(
                    conn,
                    card=card,
                    operator_session=operator_session,
                    decision_now_us=decision_now_us,
                    resume_boot_before_us=resume_boot_before,
                    resume_boot_after_us=resume_boot_after,
                    current_boot_id=current_boot_id,
                    entries_boottime_exp=rec.entries_boottime_exp or {},
                )

        if expired_run_ids:
            self._commit_expired_revocations(
                expired_run_ids, reason="lease_expired_before_approval"
            )
            raise WorkflowLeaseError(
                ERR_LEASE_EXPIRED_REVOKE_REQUIRED,
                f"Lease expired for runs: {','.join(expired_run_ids)}",
            )

        rec.consumed_at_us = decision_now_us
        try:
            for run_row, entry, clamped_boot_exp in resumed_rows:
                _record_grant_if_supported(
                    self.lease_port,
                    run_row,
                    grant_generation=entry.reserved_grant_generation,
                    issued_at_us=decision_now_us,
                    expires_at_us=entry.fresh_lease_expires_at_us,
                    boottime_expires_at_us=clamped_boot_exp,
                    boot_id=current_boot_id,
                )
        except Exception as exc:
            raise WorkflowPostCommitError(
                "POST_COMMIT_GRANT_SYNC_FAILED",
                f"Resume batch committed in SQLite but post-commit grant sync failed: {exc}",
            ) from exc
        return receipts

    def _precheck_approve_batch(
        self,
        operator_session: OperatorSession,
        *,
        card_id: str,
        card_digest: str,
        selected_run_ids: Sequence[str],
    ) -> _LiveBatchCardRecord:
        operator_session.require_operator()
        self._require_not_degraded()
        rec = self._live_cards.get(card_id)
        if rec is None:
            raise WorkflowStaleError(
                ERR_CARD_NOT_FOUND_OR_PRIOR_INCARNATION,
                f"Batch card {card_id!r} not found in live daemon incarnation",
            )
        card = rec.card
        if not _ascii_digest_equal(card.daemon_incarnation, self.daemon_incarnation):
            raise WorkflowStaleError(
                ERR_DAEMON_INCARNATION_MISMATCH,
                "Batch card daemon_incarnation does not match live daemon",
            )
        if card.operator_session_id != operator_session.session_id:
            raise WorkflowAuthError(
                "OPERATOR_SESSION_MISMATCH",
                "Batch card bound to a different operator session",
            )
        if rec.consumed_at_us is not None:
            raise WorkflowStaleError(ERR_BATCH_CARD_ALREADY_CONSUMED, "Batch card already consumed")
        _, pre_wall_us, pre_boot_after, pre_boot_id = read_clock_bracket(self.clock)
        if pre_wall_us >= card.card_expires_at_us:
            raise WorkflowStaleError(ERR_BATCH_CARD_EXPIRED, "Batch card expired")
        if rec.card_boot_id is not None and not _ascii_digest_equal(rec.card_boot_id, pre_boot_id):
            raise WorkflowStaleError(ERR_BATCH_CARD_EXPIRED, "Batch card boot_id mismatch")
        if (
            rec.card_boottime_expires_at_us is not None
            and pre_boot_after >= rec.card_boottime_expires_at_us
        ):
            raise WorkflowStaleError(ERR_BATCH_CARD_EXPIRED, "Batch card boottime expired")
        if not _ascii_digest_equal(card_digest, card.card_digest):
            raise WorkflowStaleError("CARD_DIGEST_MISMATCH", "Batch card digest mismatch")
        if (
            isinstance(selected_run_ids, (str, bytes))
            or not isinstance(selected_run_ids, Sequence)
            or any(type(rid) is not str for rid in selected_run_ids)
        ):
            raise WorkflowPolicyError(
                ERR_CARD_SELECTION_MISMATCH,
                "selected_run_ids must be a sequence of run_id strings",
            )
        expected_ids = tuple(entry.run_id for entry in card.eligible_entries)
        if (
            not expected_ids
            or len(expected_ids) > MAX_BATCH_CARD_ACTIVE_RUNS
            or len(selected_run_ids) != len(expected_ids)
            or len(set(selected_run_ids)) != len(selected_run_ids)
            or tuple(sorted(selected_run_ids)) != expected_ids
        ):
            raise WorkflowPolicyError(
                ERR_CARD_SELECTION_MISMATCH,
                "selected_run_ids must match card.eligible_entries verbatim",
            )
        return rec

    def _find_expired_batch_runs_in_tx(
        self,
        conn: sqlite3.Connection,
        entries: tuple[WorkflowResumeBatchEntry, ...],
        *,
        decision_now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> list[str]:
        expired: list[str] = []
        for entry in entries:
            row = conn.execute(
                """
                SELECT status, lease_expires_at_us, lease_boot_id, lease_boottime_expires_at_us
                  FROM workflow_runs
                 WHERE run_id = ?
                """,
                (entry.run_id,),
            ).fetchone()
            if (
                row is not None
                and str(row["status"]) == "paused"
                and persisted_lease_expiry_reason(
                    row,
                    wall_us=decision_now_us,
                    boottime_us=boottime_us,
                    boot_id=boot_id,
                    require_boottime=self.require_clean_shutdown_guard,
                )
                is not None
            ):
                expired.append(entry.run_id)
        return expired

    def _consume_batch_card_row_in_tx(
        self,
        conn: sqlite3.Connection,
        card: WorkflowResumeBatchCard,
        session_id: str,
        *,
        decision_now_us: int,
        consuming_request_id: str | None = None,
    ) -> None:
        cur = conn.execute(
            """
            UPDATE workflow_resume_batch_cards
               SET consumed_at_us = ?,
                   consuming_request_id = ?
             WHERE card_id = ?
               AND daemon_incarnation = ?
               AND card_digest = ?
               AND operator_session_id = ?
               AND consumed_at_us IS NULL
               AND expires_at_us > ?
            """,
            (
                decision_now_us,
                consuming_request_id,
                card.card_id,
                card.daemon_incarnation,
                card.card_digest,
                session_id,
                decision_now_us,
            ),
        )
        if cur.rowcount != 1:
            raise WorkflowStaleError(
                ERR_BATCH_CARD_ALREADY_CONSUMED,
                "Batch card already consumed, expired, or invalid",
            )

    def _apply_batch_entries_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        card: WorkflowResumeBatchCard,
        operator_session: OperatorSession,
        decision_now_us: int,
        resume_boot_before_us: int,
        resume_boot_after_us: int,
        current_boot_id: str,
        entries_boottime_exp: Mapping[str, int],
    ) -> tuple[
        list[ResumedRunReceipt],
        list[tuple[Mapping[str, Any], WorkflowResumeBatchEntry, int]],
    ]:
        seq_row = conn.execute(
            "SELECT next_generation FROM workflow_generation_seq WHERE id = 1"
        ).fetchone()
        if seq_row is None:
            raise WorkflowStoreError("GENERATION_SEQ_MISSING", "workflow_generation_seq missing")
        seq_high_water = int(seq_row["next_generation"])
        receipts: list[ResumedRunReceipt] = []
        resumed_rows: list[tuple[Mapping[str, Any], WorkflowResumeBatchEntry, int]] = []

        for entry in card.eligible_entries:
            run, clamped_boot_exp = self._validate_batch_entry_in_tx(
                conn,
                entry=entry,
                seq_high_water=seq_high_water,
                decision_now_us=decision_now_us,
                resume_boot_before_us=resume_boot_before_us,
                resume_boot_after_us=resume_boot_after_us,
                pinned_entry_boottime_exp=entries_boottime_exp.get(entry.run_id),
            )
            receipt = self._resume_batch_entry_in_tx(
                conn,
                card=card,
                entry=entry,
                operator_session=operator_session,
                decision_now_us=decision_now_us,
                clamped_boot_exp=clamped_boot_exp,
                current_boot_id=current_boot_id,
            )
            receipts.append(receipt)
            resumed_rows.append((run, entry, clamped_boot_exp))

        append_audit_log_in_tx(
            conn,
            actor=operator_session.principal_id,
            action="workflow_resume_batch_approved",
            target=card.card_id,
            outcome="approved",
            detail={
                "card_id": card.card_id,
                "card_digest": card.card_digest,
                "operator_id": operator_session.principal_id,
                "resumed_grants": [
                    {
                        "run_id": r.run_id,
                        "grant_generation": r.grant_generation,
                        "lease_expires_at_us": r.lease_expires_at_us,
                    }
                    for r in receipts
                ],
            },
            now_us=decision_now_us,
        )
        return receipts, resumed_rows

    def _assert_run_not_revoked_for_resume_in_tx(
        self,
        conn: sqlite3.Connection,
        run_id: str,
    ) -> None:
        rev_row = conn.execute(
            "SELECT 1 FROM workflow_lease_revocations WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        is_revoked_fn = getattr(self.lease_port, "is_run_revoked", None)
        port_revoked = callable(is_revoked_fn) and bool(is_revoked_fn(run_id))
        if (
            rev_row is not None
            or port_revoked
            or has_revocation_tombstone(self.store.state_dir, run_id)
        ):
            raise WorkflowLeaseError(
                "LEASE_REVOKED_OR_MISSING",
                f"Lease durably or locally revoked for run {run_id!r}",
            )

    def _compute_clamped_resume_boottime(
        self,
        *,
        run_id: str,
        fresh_lease_expires_at_us: int,
        decision_now_us: int,
        resume_boot_before_us: int,
        resume_boot_after_us: int,
        pinned_entry_boottime_exp: int | None,
    ) -> int:
        if fresh_lease_expires_at_us <= decision_now_us:
            raise WorkflowStaleError(
                "FRESH_LEASE_ALREADY_EXPIRED",
                f"Proposed lease already expired for {run_id!r}",
            )
        remaining_wall_us = fresh_lease_expires_at_us - decision_now_us
        if pinned_entry_boottime_exp is None:
            return resume_boot_before_us + remaining_wall_us
        if pinned_entry_boottime_exp <= resume_boot_after_us:
            raise WorkflowStaleError(
                "FRESH_LEASE_ALREADY_EXPIRED",
                f"Pinned boottime lease expired for {run_id!r}",
            )
        return min(pinned_entry_boottime_exp, resume_boot_before_us + remaining_wall_us)

    def _validate_batch_entry_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        entry: WorkflowResumeBatchEntry,
        seq_high_water: int,
        decision_now_us: int,
        resume_boot_before_us: int,
        resume_boot_after_us: int,
        pinned_entry_boottime_exp: int | None,
    ) -> tuple[Mapping[str, Any], int]:
        run = conn.execute(_SQL_SELECT_RUN_BY_ID, (entry.run_id,)).fetchone()
        if run is None or str(run["status"]) != "paused":
            raise WorkflowStaleError(
                ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY,
                f"Run {entry.run_id!r} is no longer paused",
            )
        self._assert_run_not_revoked_for_resume_in_tx(conn, entry.run_id)
        reasons = _parse_pause_reasons(str(run["pause_reasons_json"]))
        if reasons != {_REASON_LEASE_RECONFIRM} or _has_uncertain_steps_in_tx(
            conn, entry.run_id
        ):
            raise WorkflowStaleError(
                ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY,
                f"Run {entry.run_id!r} has blocking pause reasons or uncertain steps: {sorted(reasons)}",
            )
        run_head = _read_run_latest_event_hash_in_tx(conn, entry.run_id)
        if (
            int(run["state_version"]) != entry.state_version
            or int(run["last_event_seq"]) != entry.last_event_seq
            or not _ascii_digest_equal(run_head, entry.head_hash)
        ):
            raise WorkflowStaleError(
                ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY,
                f"Run {entry.run_id!r} mutated after card display",
            )
        if (
            not _ascii_digest_equal(run["spec_digest"], entry.spec_digest)
            or not _ascii_digest_equal(run["workflow_plan_digest"], entry.workflow_plan_digest)
            or _verify_run_snapshot_in_tx(conn, run) is None
        ):
            raise WorkflowStaleError(
                ERR_PLAN_DIGEST_CHANGED_AFTER_DISPLAY,
                f"Snapshot or plan digest drifted for {entry.run_id!r}",
            )
        if _parse_effective_target_scope(str(run["effective_target_scope_json"])) != entry.target_scope:
            raise WorkflowStaleError(
                ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY,
                f"Effective target scope drifted for {entry.run_id!r}",
            )
        clamped_boot_exp = self._compute_clamped_resume_boottime(
            run_id=entry.run_id,
            fresh_lease_expires_at_us=entry.fresh_lease_expires_at_us,
            decision_now_us=decision_now_us,
            resume_boot_before_us=resume_boot_before_us,
            resume_boot_after_us=resume_boot_after_us,
            pinned_entry_boottime_exp=pinned_entry_boottime_exp,
        )
        eff_usage = _effective_usage_json_in_tx(conn, entry.run_id, str(run["cumulative_usage_json"]))
        expected_rem = compute_remaining_limits_json(
            str(run[_COL_LEASE_CAPS_JSON]), eff_usage
        )
        if not _utf8_digest_equal(expected_rem, entry.remaining_limits_json):
            raise WorkflowStaleError(
                ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY,
                f"Remaining limits drifted for {entry.run_id!r}",
            )
        if not (int(run["grant_generation"]) < entry.reserved_grant_generation < seq_high_water):
            raise WorkflowStaleError(
                ERR_STALE_GRANT_GENERATION_OR_LEASE,
                f"Invalid reserved_grant_generation for {entry.run_id!r}",
            )
        return run, clamped_boot_exp

    def _resume_batch_entry_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        card: WorkflowResumeBatchCard,
        entry: WorkflowResumeBatchEntry,
        operator_session: OperatorSession,
        decision_now_us: int,
        clamped_boot_exp: int,
        current_boot_id: str,
    ) -> ResumedRunReceipt:
        _restore_open_awakeables_in_tx(conn, run_id=entry.run_id, resume_now_us=decision_now_us)
        _reschedule_timers_after_resume_in_tx(
            conn,
            run_id=entry.run_id,
            resume_now_us=decision_now_us,
            wake_grace_us=self.wake_grace_us,
        )
        conn.execute(
            """
            UPDATE workflow_lane_leases
               SET grant_generation = ?
             WHERE owner_workflow_run_id = ?
            """,
            (entry.reserved_grant_generation, entry.run_id),
        )
        updated_row = conn.execute(
            """
            UPDATE workflow_runs
               SET status = 'running',
                   pause_reasons_json = '[]',
                   grant_generation = ?,
                   lease_expires_at_us = ?,
                   lease_boot_id = ?,
                   lease_boottime_expires_at_us = ?,
                   paused_at_us = NULL,
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
               AND status = 'paused'
               AND state_version = ?
            RETURNING state_version
            """,
            (
                entry.reserved_grant_generation,
                entry.fresh_lease_expires_at_us,
                current_boot_id,
                clamped_boot_exp,
                decision_now_us,
                entry.run_id,
                entry.state_version,
            ),
        ).fetchone()
        if updated_row is None:
            raise WorkflowStaleError(
                ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY,
                f"Concurrent state_version change for {entry.run_id!r}",
            )
        new_state_version = int(updated_row["state_version"])
        append_workflow_event_in_tx(
            conn,
            run_id=entry.run_id,
            event_type="run_resumed_batch",
            payload={
                "card_id": card.card_id,
                "grant_generation": entry.reserved_grant_generation,
                "lease_expires_at_us": entry.fresh_lease_expires_at_us,
                "operator_id": operator_session.principal_id,
            },
            now_us=decision_now_us,
        )
        return ResumedRunReceipt(
            card_id=card.card_id,
            run_id=entry.run_id,
            grant_generation=entry.reserved_grant_generation,
            lease_expires_at_us=entry.fresh_lease_expires_at_us,
            state_version=new_state_version,
            resumed_at_us=decision_now_us,
        )

    def _commit_expired_revocations(self, run_ids: Sequence[str], *, reason: str) -> None:
        with self.store.write_tx() as conn:
            self._require_not_degraded()
            _, revoke_now_us, revoke_boot_after, current_boot_id = read_clock_bracket(self.clock)
            for run_id in run_ids:
                run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
                if (
                    run is not None
                    and str(run["status"]) == "paused"
                    and persisted_lease_expiry_reason(
                        run,
                        wall_us=revoke_now_us,
                        boottime_us=revoke_boot_after,
                        boot_id=current_boot_id,
                        require_boottime=self.require_clean_shutdown_guard,
                    )
                    is not None
                ):
                    _revoke_run_in_tx(
                        conn,
                        run,
                        lease_port=self.lease_port,
                        reason=reason,
                        now_us=revoke_now_us,
                    )

    def _commit_lease_revocation(
        self,
        run_id: str,
        *,
        actor_id: str,
        reason: str,
    ) -> None:
        with self.store.write_tx() as conn:
            self._require_not_degraded()
            revoke_now_us = self.clock.wall_us()
            run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
            if run is not None and str(run["status"]) == "paused":
                _revoke_run_in_tx(
                    conn,
                    run,
                    lease_port=self.lease_port,
                    reason=reason,
                    now_us=revoke_now_us,
                    actor=actor_id,
                )

    def workflow_resume(self, actor: Principal, *, run_id: str) -> WorkflowResumeOutcome:
        """Role-allowlisted fail-closed resume clearing only operator_paused for Role.OPERATOR."""
        if not isinstance(actor, Principal) or actor.role not in (Role.OPERATOR, Role.ORCHESTRATOR):
            raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "Unsupported role for workflow_resume")
        validate_opaque_id(actor.identifier, label="actor.identifier")
        self._require_not_degraded()
        validate_opaque_id(run_id, label="run_id")

        expired = False
        outcome: WorkflowResumeOutcome | None = None
        record_grant_row: Mapping[str, Any] | None = None
        decision_now_us = 0
        decision_boot_after = 0
        decision_boot_id = ""

        try:
            with self.store.write_tx() as conn:
                self._require_not_degraded()
                self._assert_session_active_in_tx(conn)
                _, decision_now_us, decision_boot_after, decision_boot_id = read_clock_bracket(
                    self.clock
                )
                run = conn.execute(_SQL_SELECT_RUN_BY_ID, (run_id,)).fetchone()
                if run is None:
                    raise WorkflowSchemaError("UNKNOWN_RUN", f"Unknown run_id {run_id!r}")
                reasons = self._check_workflow_resume_authority(actor, run)
                self._assert_run_not_revoked_for_resume_in_tx(conn, run_id)
                if (
                    persisted_lease_expiry_reason(
                        run,
                        wall_us=decision_now_us,
                        boottime_us=decision_boot_after,
                        boot_id=decision_boot_id,
                        require_boottime=self.require_clean_shutdown_guard,
                    )
                    is not None
                ):
                    expired = True
                else:
                    outcome, record_grant_row = self._execute_operator_resume_in_tx(
                        conn,
                        actor=actor,
                        run=run,
                        reasons=reasons,
                        decision_now_us=decision_now_us,
                        boottime_us=decision_boot_after,
                        boot_id=decision_boot_id,
                    )
        except WorkflowLeaseError as exc:
            self._handle_resume_lease_error(run_id, exc)

        if expired:
            self._commit_expired_revocations((run_id,), reason="lease_expired_before_resume")
            raise WorkflowLeaseError(
                ERR_LEASE_EXPIRED_REVOKE_REQUIRED,
                f"Lease expired for run {run_id!r}",
            )

        if outcome is None:
            raise WorkflowStoreError("RESUME_OUTCOME_MISSING", f"Resume failed for run {run_id!r}")
        if record_grant_row is not None:
            _record_grant_if_supported(
                self.lease_port,
                record_grant_row,
                grant_generation=outcome.grant_generation,
                issued_at_us=decision_now_us,
                expires_at_us=int(record_grant_row["lease_expires_at_us"]),
                boottime_expires_at_us=(
                    int(record_grant_row["lease_boottime_expires_at_us"])
                    if record_grant_row.get("lease_boottime_expires_at_us") is not None
                    else None
                ),
                boot_id=(
                    str(record_grant_row["lease_boot_id"])
                    if record_grant_row.get("lease_boot_id") is not None
                    else None
                ),
            )
        return outcome

    def _handle_resume_lease_error(self, run_id: str, exc: WorkflowLeaseError) -> None:
        if exc.code not in ("LEASE_REVOKED_OR_MISSING", "LEASE_EXPIRED"):
            raise exc
        self._commit_lease_revocation(
            run_id,
            actor_id="host:lease_revoked_or_expired",
            reason=exc.code,
        )
        if exc.code == "LEASE_EXPIRED":
            raise WorkflowLeaseError(
                ERR_LEASE_EXPIRED_REVOKE_REQUIRED,
                f"Lease expired for run {run_id!r}",
            ) from exc
        raise WorkflowLeaseError(
            "LEASE_REVOKED_OR_MISSING",
            f"Lease revoked or missing for run {run_id!r}",
        ) from exc

    def _check_orchestrator_resume_authority(
        self,
        actor: Principal,
        run: Mapping[str, Any],
        reasons: set[str],
    ) -> None:
        if (
            str(run["owner_role"]) != "orchestrator"
            or str(run["owner_principal"]) != actor.identifier
        ):
            raise WorkflowAuthError("FORBIDDEN_NOT_OWNER", "Orchestrator does not own this run")
        if _REASON_DIGEST_MISMATCH in reasons:
            raise WorkflowPolicyError(ERR_SNAPSHOT_INTEGRITY_FAILED, "Run blocked by digest_mismatch")
        if _REASON_NEEDS_RECONCILE in reasons:
            raise WorkflowPolicyError(ERR_RECONCILE_REQUIRED, "Run requires operator reconciliation")
        if _REASON_SUPERVISION_DISPATCH_RECONCILE in reasons:
            raise WorkflowPolicyError(
                ERR_SUPERVISION_DISPATCH_RECONCILE,
                "Run requires operator supervision dispatch reconciliation",
            )
        if _REASON_LEASE_RECONFIRM in reasons:
            raise WorkflowPolicyError(
                ERR_OPERATOR_RECONFIRM_REQUIRED,
                "Orchestrator cannot bypass Option A operator reconfirmation",
            )
        if _REASON_OPERATOR_PAUSED in reasons:
            raise WorkflowAuthError(
                ERR_OPERATOR_RECONFIRM_REQUIRED,
                "Orchestrator cannot clear operator_paused",
            )
        raise WorkflowPolicyError("RUN_NOT_OPERATOR_PAUSED", "Run is not resumable by orchestrator")

    def _check_workflow_resume_authority(
        self,
        actor: Principal,
        run: Mapping[str, Any],
    ) -> set[str]:
        reasons = _parse_pause_reasons(str(run["pause_reasons_json"]))
        if actor.role == Role.ORCHESTRATOR:
            self._check_orchestrator_resume_authority(actor, run, reasons)
        if _REASON_DIGEST_MISMATCH in reasons:
            raise WorkflowPolicyError(ERR_SNAPSHOT_INTEGRITY_FAILED, "Run blocked by digest_mismatch")
        if str(run["status"]) != "paused" or _REASON_OPERATOR_PAUSED not in reasons:
            raise WorkflowPolicyError("RUN_NOT_OPERATOR_PAUSED", "Run is not operator_paused")
        return reasons

    def _clear_operator_paused_partial_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        actor: Principal,
        run: Mapping[str, Any],
        remaining: list[str],
        next_version: int,
        decision_now_us: int,
    ) -> WorkflowResumeOutcome:
        run_id = str(run["run_id"])
        conn.execute(
            """
            UPDATE workflow_runs
               SET pause_reasons_json = ?,
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
            """,
            (canonical_json_str(remaining), decision_now_us, run_id),
        )
        append_workflow_event_in_tx(
            conn,
            run_id=run_id,
            event_type="pause_reason_cleared",
            payload={
                "cleared_reason": _REASON_OPERATOR_PAUSED,
                "remaining_reasons": remaining,
                "actor": actor.identifier,
            },
            now_us=decision_now_us,
        )
        append_audit_log_in_tx(
            conn,
            actor=actor.identifier,
            action="pause_reason_cleared",
            target=run_id,
            outcome="paused",
            detail={
                "run_id": run_id,
                "cleared_reason": _REASON_OPERATOR_PAUSED,
                "remaining": remaining,
            },
            now_us=decision_now_us,
        )
        return WorkflowResumeOutcome(
            run_id=run_id,
            status="paused",
            remaining_reasons=tuple(remaining),
            grant_generation=int(run["grant_generation"]),
            state_version=next_version,
        )

    def _verify_run_active_lease_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        grant_generation: int,
        decision_now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> None:
        self.lease_port.verify_active_lease(
            conn,
            run_id=str(run["run_id"]),
            grant_generation=grant_generation,
            expected_plan_digest=str(run["workflow_plan_digest"]),
            expected_spec_digest=str(run["spec_digest"]),
            expected_route_kind=str(run["route_kind"]),
            expected_semantics_version=str(run["semantics_version"]),
            expected_instance_name=str(run["instance_name"]),
            expected_run_parameters_digest=str(run["run_parameters_digest"]),
            now_us=decision_now_us,
            boottime_us=boottime_us,
            boot_id=boot_id,
        )

    def _resolve_resume_generation_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run: Mapping[str, Any],
        is_zero_dollar: bool,
        decision_now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> tuple[int, bool]:
        current_gen = int(run["grant_generation"])
        if not is_zero_dollar:
            self._verify_run_active_lease_in_tx(
                conn,
                run=run,
                grant_generation=current_gen,
                decision_now_us=decision_now_us,
                boottime_us=boottime_us,
                boot_id=boot_id,
            )
            return current_gen, False

        getter = getattr(self.lease_port, "get_grant", None)
        if not callable(getter):
            self._verify_run_active_lease_in_tx(
                conn,
                run=run,
                grant_generation=current_gen,
                decision_now_us=decision_now_us,
                boottime_us=boottime_us,
                boot_id=boot_id,
            )
            return current_gen, False

        run_id = str(run["run_id"])
        existing = getter(run_id)
        if existing is not None:
            if existing.revoked:
                raise WorkflowLeaseError(
                    "LEASE_REVOKED_OR_MISSING",
                    f"Lease revoked for run {run_id!r}",
                )
            if existing.expires_at_us <= decision_now_us or (
                existing.boottime_expires_at_us is not None
                and (
                    boottime_us is None
                    or existing.boottime_expires_at_us <= boottime_us
                    or existing.boot_id is None
                    or boot_id is None
                    or not _ascii_digest_equal(existing.boot_id, boot_id)
                )
            ):
                raise WorkflowLeaseError(
                    "LEASE_EXPIRED",
                    f"Lease expired for run {run_id!r}",
                )
            if _ascii_digest_equal(existing.daemon_incarnation, self.daemon_incarnation):
                self._verify_run_active_lease_in_tx(
                    conn,
                    run=run,
                    grant_generation=current_gen,
                    decision_now_us=decision_now_us,
                    boottime_us=boottime_us,
                    boot_id=boot_id,
                )
                return current_gen, False

        fresh_gen = allocate_generations_in_tx(conn, count=1)[0]
        return fresh_gen, True

    def _execute_operator_resume_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        actor: Principal,
        run: Mapping[str, Any],
        reasons: set[str],
        decision_now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> tuple[WorkflowResumeOutcome, Mapping[str, Any] | None]:
        run_id = str(run["run_id"])
        remaining = sorted(reasons - {_REASON_OPERATOR_PAUSED})
        next_version = int(run["state_version"]) + 1
        if remaining:
            return (
                self._clear_operator_paused_partial_in_tx(
                    conn,
                    actor=actor,
                    run=run,
                    remaining=remaining,
                    next_version=next_version,
                    decision_now_us=decision_now_us,
                ),
                None,
            )

        if _has_uncertain_steps_in_tx(conn, run_id):
            raise WorkflowPolicyError(
                ERR_RECONCILE_REQUIRED,
                f"Run {run_id!r} has unresolved uncertain steps requiring reconciliation",
            )
        lock_dict = _verify_run_snapshot_in_tx(conn, run)
        if lock_dict is None:
            raise WorkflowPolicyError(
                ERR_SNAPSHOT_INTEGRITY_FAILED,
                f"Snapshot integrity failed for {run_id!r}",
            )

        is_zero_dollar = _satisfies_zero_dollar_observe_only_in_tx(conn, run, lock_dict)
        effective_gen, needs_record_grant = self._resolve_resume_generation_in_tx(
            conn,
            run=run,
            is_zero_dollar=is_zero_dollar,
            decision_now_us=decision_now_us,
            boottime_us=boottime_us,
            boot_id=boot_id,
        )

        _restore_open_awakeables_in_tx(conn, run_id=run_id, resume_now_us=decision_now_us)
        _reschedule_timers_after_resume_in_tx(
            conn,
            run_id=run_id,
            resume_now_us=decision_now_us,
            wake_grace_us=self.wake_grace_us,
        )
        conn.execute(
            """
            UPDATE workflow_runs
               SET status = 'running',
                   pause_reasons_json = '[]',
                   paused_at_us = NULL,
                   grant_generation = ?,
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
            """,
            (effective_gen, decision_now_us, run_id),
        )
        append_workflow_event_in_tx(
            conn,
            run_id=run_id,
            event_type="run_resumed",
            payload={
                "actor": actor.identifier,
                "role": actor.role.value,
                "grant_generation": effective_gen,
            },
            now_us=decision_now_us,
        )
        append_audit_log_in_tx(
            conn,
            actor=actor.identifier,
            action="workflow_resumed",
            target=run_id,
            outcome="running",
            detail={
                "run_id": run_id,
                "role": actor.role.value,
                "grant_generation": effective_gen,
            },
            now_us=decision_now_us,
        )
        return (
            WorkflowResumeOutcome(
                run_id=run_id,
                status="running",
                remaining_reasons=(),
                grant_generation=effective_gen,
                state_version=next_version,
            ),
            run if needs_record_grant else None,
        )

    def apply_step_callback_fence(
        self,
        *,
        run_id: str,
        step_id: str,
        lease_epoch: int,
        grant_generation: int,
        expected_spec_digest: str | None = None,
        expected_plan_digest: str | None = None,
    ) -> CallbackFenceOutcome:
        """Acquire BEGIN IMMEDIATE, sample post-lock clock, and run verify_callback_fence_in_tx."""
        self._require_not_degraded()
        with self.store.write_tx() as conn:
            self._require_not_degraded()
            _, decision_now_us, decision_boot_after, decision_boot_id = read_clock_bracket(self.clock)
            return verify_callback_fence_in_tx(
                conn,
                run_id=run_id,
                step_id=step_id,
                lease_epoch=lease_epoch,
                grant_generation=grant_generation,
                current_epoch=self.supervisor_epoch,
                decision_now_us=decision_now_us,
                expected_spec_digest=expected_spec_digest,
                expected_plan_digest=expected_plan_digest,
                boottime_us=decision_boot_after,
                boot_id=decision_boot_id,
                require_boottime=self.require_clean_shutdown_guard,
            )


def reconcile_interrupted_replay_grants_in_tx(
    conn: sqlite3.Connection,
    *,
    current_daemon_incarnation: str,
    now_wall_us: int,
) -> dict[str, list[str]]:
    """Expire prior-incarnation/expired active replay grants and fence interrupted executing grants."""
    now_ms = now_wall_us // 1_000
    expired_ids = [
        str(r["grant_id"])
        for r in conn.execute(
            """
            SELECT grant_id FROM calibration_replay_grants
             WHERE status = 'active'
               AND (daemon_incarnation != ? OR expires_at_ms <= ?)
            """,
            (current_daemon_incarnation, now_ms),
        ).fetchall()
    ]
    if expired_ids:
        placeholders = ",".join("?" for _ in expired_ids)
        conn.execute(
            f"""
            UPDATE calibration_replay_grants
               SET status = 'expired', completed_at_us = COALESCE(completed_at_us, ?)
             WHERE grant_id IN ({placeholders})
            """,
            (now_wall_us, *expired_ids),
        )
    revoked_exec_ids = [
        str(r["grant_id"])
        for r in conn.execute(
            """
            SELECT grant_id FROM calibration_replay_grants
             WHERE status = 'executing'
               AND daemon_incarnation != ?
            """,
            (current_daemon_incarnation,),
        ).fetchall()
    ]
    uncertain_call_ids: list[str] = []
    if revoked_exec_ids:
        placeholders = ",".join("?" for _ in revoked_exec_ids)
        conn.execute(
            f"""
            UPDATE calibration_replay_grants
               SET status = 'revoked', completed_at_us = COALESCE(completed_at_us, ?)
             WHERE grant_id IN ({placeholders})
            """,
            (now_wall_us, *revoked_exec_ids),
        )
        uncertain_call_ids = [
            str(r["call_id"])
            for r in conn.execute(
                f"""
                SELECT call_id FROM calibration_replay_calls
                 WHERE grant_id IN ({placeholders}) AND status = 'in_flight'
                """,
                tuple(revoked_exec_ids),
            ).fetchall()
        ]
        if uncertain_call_ids:
            call_ph = ",".join("?" for _ in uncertain_call_ids)
            conn.execute(
                f"""
                UPDATE calibration_replay_calls
                   SET status = 'uncertain'
                 WHERE call_id IN ({call_ph})
                """,
                tuple(uncertain_call_ids),
            )
    return {
        "expired_grant_ids": expired_ids,
        "revoked_executing_grant_ids": revoked_exec_ids,
        "uncertain_call_ids": uncertain_call_ids,
    }


def reconcile_interrupted_replay_grants(
    store: WorkflowStore,
    *,
    current_daemon_incarnation: str,
    now_wall_us: int,
) -> dict[str, list[str]]:
    """Transactional startup/recovery reconciliation for interrupted calibration replay grants."""
    with store.write_tx() as conn:
        return reconcile_interrupted_replay_grants_in_tx(
            conn,
            current_daemon_incarnation=current_daemon_incarnation,
            now_wall_us=now_wall_us,
        )


def _fenced_update_reservation_in_tx(
    conn: sqlite3.Connection,
    *,
    quota_idem_key: str,
    expected_status: str,
    new_status: str,
    supervisor_epoch: int,
    now_us: int,
    reservation_id: str | None = None,
    set_reservation_id: bool = False,
    actual_cost_microusd: int | None = None,
) -> bool:
    meta = conn.execute(_SQL_SELECT_SUPERVISOR_EPOCH).fetchone()
    if meta is None or int(meta["current_epoch"]) != supervisor_epoch:
        return False
    if set_reservation_id:
        cur = conn.execute(
            """
            UPDATE workflow_route_reservations
               SET status = ?,
                   reservation_id = ?,
                   settled_at_us = ?
             WHERE quota_idem_key = ?
               AND status = ?
            """,
            (new_status, reservation_id, now_us, quota_idem_key, expected_status),
        )
    elif actual_cost_microusd is not None:
        cur = conn.execute(
            """
            UPDATE workflow_route_reservations
               SET status = ?,
                   actual_cost_microusd = ?,
                   settled_at_us = ?
             WHERE quota_idem_key = ?
               AND status = ?
            """,
            (new_status, actual_cost_microusd, now_us, quota_idem_key, expected_status),
        )
    else:
        cur = conn.execute(
            """
            UPDATE workflow_route_reservations
               SET status = ?,
                   settled_at_us = ?
             WHERE quota_idem_key = ?
               AND status = ?
            """,
            (new_status, now_us, quota_idem_key, expected_status),
        )
    return int(cur.rowcount) == 1


def _audit_boot_quota_event_in_tx(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    row: Mapping[str, Any],
    payload: Mapping[str, Any],
    now_us: int,
) -> None:
    run_id = str(row["run_id"])
    lane_key = str(row["lane_key"])
    step_id = str(row["step_id"])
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
        actor="host:boot_quota_reconciler",
        action=event_type,
        target=f"{run_id}/{step_id}",
        outcome="recorded",
        detail=payload,
        now_us=now_us,
    )


def _fenced_audit_deferred_boot_event(
    store: WorkflowStore,
    *,
    event_type: str,
    row: Mapping[str, Any],
    payload: Mapping[str, Any],
    supervisor_epoch: int,
    now_us: int,
) -> bool:
    with store.write_tx() as conn:
        meta = conn.execute(_SQL_SELECT_SUPERVISOR_EPOCH).fetchone()
        if meta is None or int(meta["current_epoch"]) != supervisor_epoch:
            return False
        _audit_boot_quota_event_in_tx(
            conn, event_type=event_type, row=row, payload=payload, now_us=now_us
        )
    return True


def _fenced_retain_conflict_boot_row(
    store: WorkflowStore,
    *,
    row: Mapping[str, Any],
    expected_status: str,
    conflict_code: str,
    supervisor_epoch: int,
    now_us: int,
    stats: dict[str, int],
) -> bool:
    from oc_workflow.quota_ledger import EVENT_QUOTA_TERMINAL_CONFLICT, STATUS_RETAINED_UNCERTAIN

    key = str(row["quota_idem_key"])
    with store.write_tx() as conn:
        ok = _fenced_update_reservation_in_tx(
            conn,
            quota_idem_key=key,
            expected_status=expected_status,
            new_status=STATUS_RETAINED_UNCERTAIN,
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
        )
        if ok:
            _audit_boot_quota_event_in_tx(
                conn,
                event_type=EVENT_QUOTA_TERMINAL_CONFLICT,
                row=row,
                payload={"conflict_code": conflict_code, "quota_idem_key": key},
                now_us=now_us,
            )
    if ok:
        stats["retained"] += 1
    return ok


def _boot_release_external_row(
    store: WorkflowStore,
    quota_ledger: Any,
    row: Mapping[str, Any],
    *,
    expected_status: str,
    reservation_id: str,
    supervisor_epoch: int,
    now_us: int,
    stats: dict[str, int],
) -> bool:
    from oc_workflow.errors import WorkflowQuotaConflictError
    from oc_workflow.quota_ledger import (
        EVENT_QUOTA_RELEASE_DEFERRED,
        STATUS_PENDING_RELEASE,
        STATUS_RELEASED,
        STATUS_RESERVED_UNSTARTED,
    )

    key = str(row["quota_idem_key"])
    active_status = expected_status
    if active_status == STATUS_RESERVED_UNSTARTED:
        with store.write_tx() as conn:
            ok_stage = _fenced_update_reservation_in_tx(
                conn,
                quota_idem_key=key,
                expected_status=STATUS_RESERVED_UNSTARTED,
                new_status=STATUS_PENDING_RELEASE,
                supervisor_epoch=supervisor_epoch,
                now_us=now_us,
            )
        if not ok_stage:
            return False
        active_status = STATUS_PENDING_RELEASE
    try:
        quota_ledger.release(reservation_id)
    except WorkflowQuotaConflictError as exc:
        return _fenced_retain_conflict_boot_row(
            store,
            row=row,
            expected_status=active_status,
            conflict_code=exc.code,
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
            stats=stats,
        )
    except Exception as exc:
        ok = _fenced_audit_deferred_boot_event(
            store,
            event_type=EVENT_QUOTA_RELEASE_DEFERRED,
            row=row,
            payload={"error": type(exc).__name__, "quota_idem_key": key},
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
        )
        if ok:
            stats["deferred_release"] += 1
        return ok
    with store.write_tx() as conn:
        ok = _fenced_update_reservation_in_tx(
            conn,
            quota_idem_key=key,
            expected_status=active_status,
            new_status=STATUS_RELEASED,
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
        )
    if ok:
        stats["released"] += 1
    return ok


def _boot_settle_external_row(
    store: WorkflowStore,
    quota_ledger: Any,
    row: Mapping[str, Any],
    *,
    supervisor_epoch: int,
    now_us: int,
    stats: dict[str, int],
) -> bool:
    from oc_workflow.errors import WorkflowQuotaConflictError
    from oc_workflow.quota_ledger import (
        EVENT_QUOTA_SETTLE_DEFERRED,
        STATUS_PENDING_SETTLE,
        STATUS_SETTLED,
    )

    key = str(row["quota_idem_key"])
    raw_cost = row["actual_cost_microusd"]
    if raw_cost is None:
        return _fenced_retain_conflict_boot_row(
            store,
            row=row,
            expected_status=STATUS_PENDING_SETTLE,
            conflict_code="MISSING_ACTUAL_COST_MICROUSD",
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
            stats=stats,
        )
    res_id = str(row["reservation_id"])
    cost = int(raw_cost)
    try:
        quota_ledger.settle(res_id, actual_cost_microusd=cost)
    except WorkflowQuotaConflictError as exc:
        return _fenced_retain_conflict_boot_row(
            store,
            row=row,
            expected_status=STATUS_PENDING_SETTLE,
            conflict_code=exc.code,
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
            stats=stats,
        )
    except Exception as exc:
        ok = _fenced_audit_deferred_boot_event(
            store,
            event_type=EVENT_QUOTA_SETTLE_DEFERRED,
            row=row,
            payload={"error": type(exc).__name__, "quota_idem_key": key},
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
        )
        if ok:
            stats["deferred_settle"] += 1
        return ok
    with store.write_tx() as conn:
        ok = _fenced_update_reservation_in_tx(
            conn,
            quota_idem_key=key,
            expected_status=STATUS_PENDING_SETTLE,
            new_status=STATUS_SETTLED,
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
        )
    if ok:
        stats["settled"] += 1
    return ok


def _boot_replay_pending_reserve_external(
    store: WorkflowStore,
    quota_ledger: Any,
    row: Mapping[str, Any],
    *,
    supervisor_epoch: int,
    now_us: int,
    stats: dict[str, int],
) -> bool:
    from oc_workflow.errors import WorkflowQuotaConflictError
    from oc_workflow.quota_ledger import (
        EVENT_QUOTA_RELEASE_DEFERRED,
        STATUS_PENDING_RELEASE,
        STATUS_PENDING_RESERVE,
        STATUS_RELEASED,
        _is_valid_external_reservation_id,
    )

    key = str(row["quota_idem_key"])
    try:
        res = quota_ledger.reserve(
            idempotency_key=key,
            route_id=str(row["route_id"]),
            max_cost_microusd=int(row["reserved_microusd"]),
        )
    except WorkflowQuotaConflictError as exc:
        return _fenced_retain_conflict_boot_row(
            store,
            row=row,
            expected_status=STATUS_PENDING_RESERVE,
            conflict_code=exc.code,
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
            stats=stats,
        )
    except Exception as exc:
        return _fenced_audit_deferred_boot_event(
            store,
            event_type=EVENT_QUOTA_RELEASE_DEFERRED,
            row=row,
            payload={"error": type(exc).__name__, "quota_idem_key": key},
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
        )
    if not res.admitted:
        with store.write_tx() as conn:
            ok = _fenced_update_reservation_in_tx(
                conn,
                quota_idem_key=key,
                expected_status=STATUS_PENDING_RESERVE,
                new_status=STATUS_RELEASED,
                supervisor_epoch=supervisor_epoch,
                now_us=now_us,
                actual_cost_microusd=0,
            )
        if ok:
            stats["released"] += 1
        return ok
    if not _is_valid_external_reservation_id(res.reservation_id):
        return _fenced_retain_conflict_boot_row(
            store,
            row=row,
            expected_status=STATUS_PENDING_RESERVE,
            conflict_code="MALFORMED_EXTERNAL_RESERVATION_ID",
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
            stats=stats,
        )
    try:
        with store.write_tx() as conn:
            ok = _fenced_update_reservation_in_tx(
                conn,
                quota_idem_key=key,
                expected_status=STATUS_PENDING_RESERVE,
                new_status=STATUS_PENDING_RELEASE,
                supervisor_epoch=supervisor_epoch,
                now_us=now_us,
                reservation_id=res.reservation_id,
                set_reservation_id=True,
            )
    except sqlite3.IntegrityError:
        return _fenced_retain_conflict_boot_row(
            store,
            row=row,
            expected_status=STATUS_PENDING_RESERVE,
            conflict_code="DUPLICATE_EXTERNAL_RESERVATION_ID",
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
            stats=stats,
        )
    if not ok:
        return False
    return _boot_release_external_row(
        store,
        quota_ledger,
        row,
        expected_status=STATUS_PENDING_RELEASE,
        reservation_id=res.reservation_id,
        supervisor_epoch=supervisor_epoch,
        now_us=now_us,
        stats=stats,
    )


def _boot_reconcile_external_row(
    store: WorkflowStore,
    quota_ledger: Any,
    row: Mapping[str, Any],
    *,
    supervisor_epoch: int,
    now_us: int,
    stats: dict[str, int],
) -> bool:
    from oc_workflow.quota_ledger import (
        STATUS_DISPATCHED_INFLIGHT,
        STATUS_PENDING_RELEASE,
        STATUS_PENDING_RESERVE,
        STATUS_RESERVED_UNSTARTED,
        STATUS_RETAINED_UNCERTAIN,
    )

    st = str(row["status"])
    key = str(row["quota_idem_key"])
    if st == STATUS_PENDING_RESERVE:
        return _boot_replay_pending_reserve_external(
            store, quota_ledger, row, supervisor_epoch=supervisor_epoch, now_us=now_us, stats=stats
        )
    if st == STATUS_DISPATCHED_INFLIGHT:
        with store.write_tx() as conn:
            ok = _fenced_update_reservation_in_tx(
                conn,
                quota_idem_key=key,
                expected_status=STATUS_DISPATCHED_INFLIGHT,
                new_status=STATUS_RETAINED_UNCERTAIN,
                supervisor_epoch=supervisor_epoch,
                now_us=now_us,
            )
        if ok:
            stats["retained"] += 1
        return ok
    if st in (STATUS_PENDING_RELEASE, STATUS_RESERVED_UNSTARTED):
        return _boot_release_external_row(
            store,
            quota_ledger,
            row,
            expected_status=st,
            reservation_id=str(row["reservation_id"]),
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
            stats=stats,
        )
    return _boot_settle_external_row(
        store, quota_ledger, row, supervisor_epoch=supervisor_epoch, now_us=now_us, stats=stats
    )


def reconcile_route_reservations_on_boot(
    store: WorkflowStore,
    quota_ledger: Any,
    *,
    supervisor_epoch: int,
    now_us: int,
) -> Any:
    """Host-owned two-path boot reconciler for workflow_route_reservations.

    Path A (TransactionalQuotaLedgerPort): single BEGIN IMMEDIATE tx, lifting
    boot_reconciled strictly after commit.
    Path B (external QuotaLedgerPort): epoch-verified committed read -> lock-free
    remote calls -> short fenced per-row BEGIN IMMEDIATE updates -> barrier lift
    strictly when epoch still matches, zero pending_reserve rows remain, and all
    fenced updates succeeded.
    """
    from oc_workflow.ports import BootQuotaReconcileReport, TransactionalQuotaLedgerPort

    require_strict_int(supervisor_epoch, label="supervisor_epoch", min_value=1)
    require_strict_int(now_us, label="now_us", min_value=0)
    if isinstance(quota_ledger, TransactionalQuotaLedgerPort):
        with store.write_tx() as conn:
            meta = conn.execute(_SQL_SELECT_SUPERVISOR_EPOCH).fetchone()
            if meta is None or int(meta["current_epoch"]) != supervisor_epoch:
                raise WorkflowStaleError(
                    ERR_STALE_SUPERVISOR_EPOCH,
                    "Boot quota reconciliation rejected due to stale supervisor_epoch",
                )
            report = quota_ledger.reconcile_on_boot_in_tx(conn, now_us=now_us)
        quota_ledger.mark_boot_reconciled(report.barrier_lifted)
        return report

    with store.read_conn() as conn:
        meta = conn.execute(_SQL_SELECT_SUPERVISOR_EPOCH).fetchone()
        if meta is None or int(meta["current_epoch"]) != supervisor_epoch:
            raise WorkflowStaleError(
                ERR_STALE_SUPERVISOR_EPOCH,
                "Boot quota reconciliation rejected due to stale supervisor_epoch",
            )
        snapshot_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT quota_idem_key, reservation_id, run_id, lane_key, step_id,
                       route_id, reserved_microusd, actual_cost_microusd, status
                  FROM workflow_route_reservations
                 WHERE status IN (
                     'pending_reserve', 'reserved_unstarted', 'dispatched_inflight',
                     'pending_release', 'pending_settle'
                 )
                 ORDER BY created_at_us ASC, quota_idem_key ASC
                """
            ).fetchall()
        ]
    stats: dict[str, int] = {
        "deferred_release": 0,
        "deferred_settle": 0,
        "released": 0,
        "retained": 0,
        "settled": 0,
    }
    all_fenced_ok = True
    for row in snapshot_rows:
        if not _boot_reconcile_external_row(
            store,
            quota_ledger,
            row,
            supervisor_epoch=supervisor_epoch,
            now_us=now_us,
            stats=stats,
        ):
            all_fenced_ok = False
    with store.read_conn() as conn:
        end_meta = conn.execute(_SQL_SELECT_SUPERVISOR_EPOCH).fetchone()
        epoch_still_current = end_meta is not None and int(end_meta["current_epoch"]) == supervisor_epoch
        rem_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM workflow_route_reservations "
            "WHERE status = 'pending_reserve'"
        ).fetchone()
    remaining = int(rem_row["cnt"])
    barrier_lifted = epoch_still_current and remaining == 0 and all_fenced_ok
    return BootQuotaReconcileReport(
        settled_count=stats["settled"],
        released_count=stats["released"],
        retained_uncertain_count=stats["retained"],
        deferred_release_count=stats["deferred_release"],
        deferred_settle_count=stats["deferred_settle"],
        remaining_pending_reserve_count=remaining,
        barrier_lifted=barrier_lifted,
    )
