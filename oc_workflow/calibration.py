"""Wave 3A calibration drift alerts, per-record queries, and Tier-A CalibrationReplayGrant replay."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from typing import Any, Literal

import oc_controller
from oc_workflow.canonical import (
    HOST_TIME_MS_LIMIT_LABEL,
    MAX_HOST_TIME_MS,
    canonical_json_bytes,
    canonical_json_str,
    domain_sha256,
    require_host_time_ms,
    require_host_time_us,
    require_strict_int,
    validate_opaque_id,
)
from oc_workflow.errors import WorkflowAuthError, WorkflowPolicyError, WorkflowSchemaError
from oc_workflow.ports import (
    ClockPort,
    Principal,
    Role,
    SEMANTICS_VERSION_WAVE3_CALIBRATION_REPLAY,
    read_host_wall_us,
)
from oc_workflow.store import WorkflowStore, append_audit_log_in_tx
from oc_workflow.supervision_actions import frame_untrusted_excerpt
from oc_workflow.supervision_policy import (
    BlindCheckVerdict,
    DecisionsEvaluatorPort,
    OverlapCanaryScannerPort,
    QuotaLedgerPort,
    System1Verdict,
    VerdictKind,
    score_confusion_outcome,
)
from oc_workflow.supervision_schema import (
    CalibrationDriftConfig,
    CompiledSupervisionPlan,
    ExcerptDisclosurePolicy,
    SupervisionModelCatalogPort,
    compile_supervision_plan,
    compute_rubric_digest_from_outbound_params,
    compute_token_cost_microusd,
    extract_outbound_rubric_params,
    parse_and_validate_supervision_toml,
)
from oc_workflow.throttler import compute_fn_hat

REPLAY_SAMPLES_DIGEST_DOMAIN = "oc-workflow:replay-samples:v1:"
MAX_CALIBRATION_QUERY_LIMIT = 50
MAX_REPLAY_SAMPLES = 200
MAX_REPLAY_TTL_MS = 3_600_000
MAX_REPLAY_SPEND_MICROUSD = 5_000_000
MAX_CACHED_CANDIDATES = 256
_CANDIDATE_PRUNE_AGE_US = 30 * 86_400 * 1_000_000
_DAY_US = 86_400 * 1_000_000

VALID_CONFUSION_OUTCOMES = frozenset(
    {
        "TP",
        "FP",
        "TN",
        "FN",
        "class_mismatch",
        "excluded_trailing",
        "abstained_unscored",
    }
)
VALID_AUDIT_STRATA = frozenset(
    {
        "triggered_leading",
        "triggered_trailing",
        "uniform_scheduled",
        "near_threshold",
    }
)
_ORACLE_FORBIDDEN_FIELDS = frozenset(
    {
        "blind_verdict_kind",
        "blind_tool",
        "blind_class",
        "confusion_outcome",
        "audit_stratum",
        "system1_label",
        "system1_class",
    }
)


@dataclass(frozen=True, slots=True)
class DriftEvaluationResult:
    fp_drift_triggered: bool
    fn_drift_triggered: bool
    fp_alert_item_id: str | None
    fn_alert_item_id: str | None
    fp_rate: float | None
    fn_24h: int
    fn_hat: float | None
    fn_hat_rate: float | None
    near_threshold_fn_24h: int


def _cooldown_active_in_db(
    store: WorkflowStore,
    *,
    run_id: str,
    dedupe_key: str,
    cooldown_s: int,
    now_wall_us: int,
) -> bool:
    with store.read_conn() as conn:
        row = conn.execute(
            """
            SELECT MAX(updated_at_us) AS last_ts
              FROM human_inbox_items
             WHERE workflow_run_id = ? AND dedupe_key = ?
            """,
            (run_id, dedupe_key),
        ).fetchone()
    last_ts = row["last_ts"] if row is not None else None
    if last_ts is None:
        return False
    return (now_wall_us - int(last_ts)) < cooldown_s * 1_000_000


def _compute_uniform_ht_metrics(
    uniform_rows: Sequence[Mapping[str, Any]],
) -> tuple[int, int, float | None, float | None]:
    tn = 0
    fn = 0
    w_fn = 0.0
    w_total = 0.0
    has_invalid_p = False
    for row in uniform_rows:
        outcome = str(row["confusion_outcome"])
        if outcome not in ("TN", "FN"):
            continue
        p_i = float(row["realized_inclusion_rate"])
        if outcome == "TN":
            tn += 1
        else:
            fn += 1
        inv_p = compute_fn_hat(1, p_i)
        if inv_p is None:
            has_invalid_p = True
            continue
        w_total += inv_p
        if outcome == "FN":
            w_fn += inv_p
    if has_invalid_p or w_total <= 0.0:
        return tn, fn, None, None
    return tn, fn, w_fn, w_fn / w_total


def _maybe_emit_drift_alert(
    *,
    store: WorkflowStore,
    run_id: str,
    dedupe_key: str,
    cooldown_s: int,
    now_wall_us: int,
    triggered: bool,
    title: str,
    summary: str,
    payload: dict[str, Any],
    emit_tier_b_fn: Callable[[str, str, str, str, str, dict[str, Any]], str | None],
) -> str | None:
    if not triggered:
        return None
    if _cooldown_active_in_db(
        store,
        run_id=run_id,
        dedupe_key=dedupe_key,
        cooldown_s=cooldown_s,
        now_wall_us=now_wall_us,
    ):
        return None
    return emit_tier_b_fn("classifier_drift", "normal", dedupe_key, title, summary, payload)


def _count_drift_window_rows(
    rows: Sequence[Mapping[str, Any]],
) -> tuple[int, int, int, int, list[Mapping[str, Any]]]:
    tp = fp = abstained = near_fn = 0
    uniform_rows: list[Mapping[str, Any]] = []
    for row in rows:
        stratum = row["audit_stratum"]
        outcome = row["confusion_outcome"]
        if outcome == "abstained_unscored":
            abstained += 1
        if stratum == "triggered_leading" and outcome == "TP":
            tp += 1
        elif stratum == "triggered_leading" and outcome == "FP":
            fp += 1
        elif stratum == "near_threshold" and outcome == "FN":
            near_fn += 1
        elif stratum == "uniform_scheduled":
            uniform_rows.append(row)
    return tp, fp, abstained, near_fn, uniform_rows


def evaluate_and_emit_drift_alerts(
    *,
    store: WorkflowStore,
    run_id: str,
    workflow_id: str,
    config: CalibrationDriftConfig,
    now_wall_us: int,
    emit_tier_b_fn: Callable[[str, str, str, str, str, dict[str, Any]], str | None],
) -> DriftEvaluationResult:
    """Evaluate 24h FP (triggered_leading) and FN/Horvitz-Thompson FN_hat (uniform_scheduled) drift."""
    window_start = max(0, now_wall_us - _DAY_US)
    with store.read_conn() as conn:
        rows = conn.execute(
            """
            SELECT audit_stratum, confusion_outcome, realized_inclusion_rate
              FROM supervision_calibration_log
             WHERE run_id = ? AND created_at_us >= ?
            """,
            (run_id, window_start),
        ).fetchall()

    tp, fp, abstained_count, near_threshold_fn, uniform_rows = _count_drift_window_rows(rows)
    n_fp = tp + fp
    fp_rate = (fp / n_fp) if n_fp > 0 else None
    tn, fn_24h, fn_hat, fn_hat_rate = _compute_uniform_ht_metrics(uniform_rows)
    n_uniform = tn + fn_24h

    fp_triggered = (
        n_fp >= config.min_calibration_samples
        and fp_rate is not None
        and fp_rate > config.fp_drift_warn_threshold
    )
    ht_fn_triggered = n_uniform >= config.min_calibration_samples and (
        (fn_hat_rate is not None and fn_hat_rate > config.fn_hat_rate_warn_threshold)
        or (fn_hat is not None and fn_hat >= config.fn_hat_warn_count_24h)
    )
    fn_triggered = fn_24h >= config.fn_drift_warn_count_24h or ht_fn_triggered

    fp_item_id = _maybe_emit_drift_alert(
        store=store,
        run_id=run_id,
        dedupe_key=f"classifier_drift:fp:{run_id}",
        cooldown_s=config.drift_alert_cooldown_s,
        now_wall_us=now_wall_us,
        triggered=fp_triggered,
        title=f"Classifier FP drift on {workflow_id}",
        summary=f"Classifier FP drift on `{workflow_id}` — [Request Calibration Replay in Approval Inbox]",
        payload={
            "abstained_count": abstained_count,
            "fp": fp,
            "fp_rate": round(fp_rate or 0.0, 4),
            "n_samples": n_fp,
            "stratum": "triggered_leading",
            "threshold": config.fp_drift_warn_threshold,
            "tp": tp,
        },
        emit_tier_b_fn=emit_tier_b_fn,
    )
    fn_item_id = _maybe_emit_drift_alert(
        store=store,
        run_id=run_id,
        dedupe_key=f"classifier_drift:fn:{run_id}",
        cooldown_s=config.drift_alert_cooldown_s,
        now_wall_us=now_wall_us,
        triggered=fn_triggered,
        title=f"Classifier FN drift on {workflow_id}",
        summary=f"Classifier FN drift on `{workflow_id}` — [Request Calibration Replay in Approval Inbox]",
        payload={
            "abstained_count": abstained_count,
            "fn_24h": fn_24h,
            "fn_hat": round(fn_hat, 4) if fn_hat is not None else None,
            "fn_hat_rate": round(fn_hat_rate, 4) if fn_hat_rate is not None else None,
            "n_uniform": n_uniform,
            "near_threshold_fn_24h": near_threshold_fn,
            "stratum": "uniform_scheduled",
            "tn": tn,
        },
        emit_tier_b_fn=emit_tier_b_fn,
    )
    return DriftEvaluationResult(
        fp_drift_triggered=fp_triggered,
        fn_drift_triggered=fn_triggered,
        fp_alert_item_id=fp_item_id,
        fn_alert_item_id=fn_item_id,
        fp_rate=fp_rate,
        fn_24h=fn_24h,
        fn_hat=fn_hat,
        fn_hat_rate=fn_hat_rate,
        near_threshold_fn_24h=near_threshold_fn,
    )


@dataclass(frozen=True, slots=True)
class CalibrationCallerContext:
    """Host-derived caller context for per-record calibration authorization (never from request args)."""

    caller_role: Literal["operator", "orchestrator"]
    caller_principal: str
    allowed_run_ids: frozenset[str] | None = None
    subtree_targets: frozenset[tuple[str, str]] | None = None
    allow_excerpt_read: bool = False


def _extract_run_orchestrator_target(run_row: Mapping[str, Any]) -> tuple[str, str] | None:
    raw_params = run_row.get("run_parameters_json")
    if not isinstance(raw_params, str) or not raw_params:
        return None
    try:
        parsed = json.loads(raw_params)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    ot = parsed.get("orchestrator_target")
    if not isinstance(ot, dict):
        return None
    addr = ot.get("orchestrator_addr")
    inc = ot.get("orchestrator_incarnation_id")
    if isinstance(addr, str) and isinstance(inc, str):
        return addr, inc
    return None


def build_calibration_caller_context(
    *,
    authenticated_principal: Principal,
    store: WorkflowStore,
    caller_sandbox_addr: str | None = None,
    caller_incarnation_id: str | None = None,
    live_subtree_targets: frozenset[tuple[str, str]] | None = None,
    allow_excerpt_read: bool = False,
) -> CalibrationCallerContext:
    """Construct CalibrationCallerContext strictly from authenticated host identity & live SubtreeBudget."""
    validate_opaque_id(authenticated_principal.identifier, label="caller_principal")
    if authenticated_principal.role == Role.OPERATOR:
        return CalibrationCallerContext(
            caller_role="operator",
            caller_principal=authenticated_principal.identifier,
            allowed_run_ids=None,
            subtree_targets=None,
            allow_excerpt_read=allow_excerpt_read,
        )
    if authenticated_principal.role != Role.ORCHESTRATOR:
        raise WorkflowAuthError("CALIBRATION_ROLE_FORBIDDEN", "Unsupported role for calibration access")
    if live_subtree_targets is None:
        raise WorkflowAuthError(
            "SUBTREE_BUDGET_REQUIRED",
            "Orchestrator calibration access requires live SubtreeBudget targets",
        )
    allowed: set[str] = set()
    with store.read_conn() as conn:
        run_rows = conn.execute(
            "SELECT run_id, owner_role, owner_principal, run_parameters_json FROM workflow_runs"
        ).fetchall()
    for row in run_rows:
        if (
            str(row["owner_role"]) == "orchestrator"
            and str(row["owner_principal"]) == authenticated_principal.identifier
        ):
            allowed.add(str(row["run_id"]))
            continue
        ot = _extract_run_orchestrator_target(row)
        if (
            ot is not None
            and caller_sandbox_addr is not None
            and caller_incarnation_id is not None
            and ot[0] == caller_sandbox_addr
            and hmac.compare_digest(ot[1], caller_incarnation_id)
        ):
            allowed.add(str(row["run_id"]))
    return CalibrationCallerContext(
        caller_role="orchestrator",
        caller_principal=authenticated_principal.identifier,
        allowed_run_ids=frozenset(allowed),
        subtree_targets=live_subtree_targets,
        allow_excerpt_read=allow_excerpt_read,
    )


def _authorize_run_for_caller(
    conn: sqlite3.Connection, caller: CalibrationCallerContext, run_id: str
) -> dict[str, Any]:
    validate_opaque_id(run_id, label="run_id")
    row = conn.execute("SELECT * FROM workflow_runs WHERE run_id = ?", (run_id,)).fetchone()
    if row is None:
        raise WorkflowAuthError("CALIBRATION_RUN_NOT_FOUND", f"Unknown run_id {run_id!r}")
    if caller.caller_role == "operator":
        return dict(row)
    if caller.subtree_targets is None or caller.allowed_run_ids is None or run_id not in caller.allowed_run_ids:
        raise WorkflowAuthError(
            "CALIBRATION_RUN_UNAUTHORIZED",
            f"Caller {caller.caller_principal!r} is not authorized for run {run_id!r}",
        )
    return dict(row)


def _row_authorized_for_caller(
    caller: CalibrationCallerContext, row: Mapping[str, Any]
) -> bool:
    if caller.caller_role == "operator":
        return True
    if caller.subtree_targets is None:
        return False
    return (str(row["sandbox_addr"]), str(row["incarnation_id"])) in caller.subtree_targets


def _parse_verified_snapshot_payload(row: Mapping[str, Any]) -> dict[str, Any] | None:
    raw_payload = row.get("snapshot_payload_json")
    if raw_payload is None:
        return None
    raw_str = str(raw_payload)
    computed = hashlib.sha256(raw_str.encode("utf-8")).hexdigest()
    expected = str(row["snapshot_sha256"])
    if not hmac.compare_digest(computed, expected):
        raise WorkflowPolicyError(
            "SNAPSHOT_HASH_MISMATCH",
            f"Calibration row {row['sample_id']!r} snapshot_sha256 mismatch",
        )
    parsed = json.loads(raw_str)
    if not isinstance(parsed, dict):
        raise WorkflowPolicyError(
            "SNAPSHOT_PAYLOAD_INVALID",
            f"Calibration row {row['sample_id']!r} snapshot_payload_json must be a JSON object",
        )
    return parsed


def _verify_and_frame_row_excerpt(
    row: Mapping[str, Any],
    *,
    active_disclosure: ExcerptDisclosurePolicy | None,
    canary_scanner: OverlapCanaryScannerPort,
    on_canary_hit: Callable[[str], None] | None = None,
) -> str | None:
    raw_json = row.get("replay_excerpt_json")
    raw_sha = row.get("replay_excerpt_sha256")
    if (
        raw_json is None
        or raw_sha is None
        or active_disclosure is None
        or active_disclosure.mode != "error_excerpt"
        or "replay" not in active_disclosure.permitted_uses
    ):
        return None
    computed = hashlib.sha256(str(raw_json).encode("utf-8")).hexdigest()
    if not hmac.compare_digest(computed, str(raw_sha)):
        raise WorkflowPolicyError(
            "REPLAY_EXCERPT_HASH_MISMATCH",
            f"Calibration row {row['sample_id']!r} replay_excerpt_sha256 mismatch",
        )
    parsed = json.loads(str(raw_json))
    source = str(parsed["source"])
    text = str(parsed["text"])
    if source not in active_disclosure.sources:
        return None
    framed = frame_untrusted_excerpt(text, source=source, max_bytes=active_disclosure.max_bytes)
    if canary_scanner.scan_bytes(framed.encode("utf-8")).blocked:
        if on_canary_hit is not None:
            on_canary_hit(str(row["sample_id"]))
        return None
    return framed


@dataclass(frozen=True, slots=True)
class CalibrationExampleRecord:
    sample_id: str
    run_id: str
    workflow_id: str
    lane_key: str
    sandbox_addr: str
    incarnation_id: str
    snapshot_id: str
    snapshot_sha256: str
    run_origin: str
    audit_stratum: str
    confusion_outcome: str
    system1_label: str | None
    system1_class: str | None
    blind_tool: str | None
    blind_class: str | None
    metrics: Mapping[str, Any] | None
    framed_excerpt: str | None
    created_at_us: int


@dataclass(frozen=True, slots=True)
class CalibrationExamplesPage:
    items: tuple[CalibrationExampleRecord, ...]
    next_cursor_created_at_us: int | None
    next_cursor_sample_id: str | None


def _parse_calibration_filters(
    outcomes: Sequence[str] | None,
    strata: Sequence[str] | None,
) -> tuple[set[str] | None, set[str] | None]:
    outcome_filter: set[str] | None = None
    if outcomes is not None:
        if any(o not in VALID_CONFUSION_OUTCOMES for o in outcomes):
            raise WorkflowSchemaError("INVALID_FILTER", "Unknown confusion outcome filter")
        outcome_filter = set(outcomes)
    strata_filter: set[str] | None = None
    if strata is not None:
        if any(s not in VALID_AUDIT_STRATA for s in strata):
            raise WorkflowSchemaError("INVALID_FILTER", "Unknown audit stratum filter")
        strata_filter = set(strata)
    return outcome_filter, strata_filter


def _build_calibration_example_record(
    row: Mapping[str, Any],
    *,
    caller: CalibrationCallerContext,
    active_disclosure: ExcerptDisclosurePolicy | None,
    canary_scanner: OverlapCanaryScannerPort,
    on_canary_hit: Callable[[str], None],
) -> CalibrationExampleRecord:
    metrics_dict = _parse_verified_snapshot_payload(row)
    framed_excerpt = (
        _verify_and_frame_row_excerpt(
            row,
            active_disclosure=active_disclosure,
            canary_scanner=canary_scanner,
            on_canary_hit=on_canary_hit,
        )
        if caller.allow_excerpt_read
        else None
    )
    return CalibrationExampleRecord(
        sample_id=str(row["sample_id"]),
        run_id=str(row["run_id"]),
        workflow_id=str(row["workflow_id"]),
        lane_key=str(row["lane_key"]),
        sandbox_addr=str(row["sandbox_addr"]),
        incarnation_id=str(row["incarnation_id"]),
        snapshot_id=str(row["snapshot_id"]),
        snapshot_sha256=str(row["snapshot_sha256"]),
        run_origin=str(row["run_origin"]),
        audit_stratum=str(row["audit_stratum"]),
        confusion_outcome=str(row["confusion_outcome"]),
        system1_label=row["system1_label"],
        system1_class=row["system1_class"],
        blind_tool=row["blind_tool"],
        blind_class=row["blind_class"],
        metrics=metrics_dict,
        framed_excerpt=framed_excerpt,
        created_at_us=int(row["created_at_us"]),
    )


def calibration_examples_query(
    store: WorkflowStore,
    *,
    caller: CalibrationCallerContext,
    run_id: str,
    canary_scanner: OverlapCanaryScannerPort,
    outcomes: Sequence[str] | None = None,
    strata: Sequence[str] | None = None,
    limit: int = 20,
    cursor_created_at_us: int | None = None,
    cursor_sample_id: str | None = None,
    active_disclosure: ExcerptDisclosurePolicy | None = None,
    now_wall_us: int | None = None,
) -> CalibrationExamplesPage:
    """Per-record authorized, bounded keyset-paginated calibration examples query."""
    require_strict_int(limit, label="limit", min_value=1, max_value=MAX_CALIBRATION_QUERY_LIMIT)
    if (cursor_created_at_us is None) != (cursor_sample_id is None):
        raise WorkflowSchemaError("INVALID_CURSOR", "cursor_created_at_us and cursor_sample_id must pair")
    outcome_filter, strata_filter = _parse_calibration_filters(outcomes, strata)

    with store.read_conn() as conn:
        _authorize_run_for_caller(conn, caller, run_id)
        if cursor_created_at_us is not None and cursor_sample_id is not None:
            rows = conn.execute(
                """
                SELECT * FROM supervision_calibration_log
                 WHERE run_id = ?
                   AND (created_at_us < ? OR (created_at_us = ? AND sample_id < ?))
                 ORDER BY created_at_us DESC, sample_id DESC
                """,
                (run_id, cursor_created_at_us, cursor_created_at_us, cursor_sample_id),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM supervision_calibration_log
                 WHERE run_id = ?
                 ORDER BY created_at_us DESC, sample_id DESC
                """,
                (run_id,),
            ).fetchall()

    filtered = [
        row
        for row in rows
        if _row_authorized_for_caller(caller, row)
        and (outcome_filter is None or str(row["confusion_outcome"]) in outcome_filter)
        and (strata_filter is None or str(row["audit_stratum"]) in strata_filter)
    ]
    has_more = len(filtered) > limit
    page_rows = filtered[:limit]
    canary_hits: list[str] = []
    records = [
        _build_calibration_example_record(
            row,
            caller=caller,
            active_disclosure=active_disclosure,
            canary_scanner=canary_scanner,
            on_canary_hit=canary_hits.append,
        )
        for row in page_rows
    ]
    if canary_hits:
        audit_now_us = require_host_time_us(
            now_wall_us if now_wall_us is not None else (time.time_ns() // 1_000),
            label="now_wall_us",
            min_value=0,
        )
        with store.write_tx() as wconn:
            for hit_sample_id in canary_hits:
                append_audit_log_in_tx(
                    wconn,
                    actor=caller.caller_principal,
                    action="calibration_example_canary_hit",
                    target=hit_sample_id,
                    outcome="stripped",
                    detail={"run_id": run_id, "sample_id": hit_sample_id},
                    now_us=audit_now_us,
                )
    next_ts = records[-1].created_at_us if has_more else None
    next_id = records[-1].sample_id if has_more else None
    return CalibrationExamplesPage(
        items=tuple(records),
        next_cursor_created_at_us=next_ts,
        next_cursor_sample_id=next_id,
    )


def _summarize_stratum_rows(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    counts = dict.fromkeys(sorted(VALID_CONFUSION_OUTCOMES), 0)
    for r in rows:
        counts[str(r["confusion_outcome"])] += 1
    tp_fp = counts["TP"] + counts["FP"]
    precision = (counts["TP"] / tp_fp) if tp_fp > 0 else None
    fp_rate = (counts["FP"] / tp_fp) if tp_fp > 0 else None
    _, _, fn_hat, fn_hat_rate = _compute_uniform_ht_metrics(rows)
    return {
        "counts": counts,
        "fn_hat": fn_hat,
        "fn_hat_rate": fn_hat_rate,
        "fp_rate": fp_rate,
        "precision": precision,
        "total_rows": len(rows),
    }


def compute_calibration_scorecard(
    store: WorkflowStore,
    *,
    caller: CalibrationCallerContext,
    run_id: str,
    active_plan: CompiledSupervisionPlan | None = None,
) -> dict[str, Any]:
    """Per-record authorized stratified calibration inspection scorecard (zero unauthorized oracle)."""
    with store.read_conn() as conn:
        _authorize_run_for_caller(conn, caller, run_id)
        rows = conn.execute(
            "SELECT * FROM supervision_calibration_log WHERE run_id = ?", (run_id,)
        ).fetchall()
    authorized_rows = [r for r in rows if _row_authorized_for_caller(caller, r)]
    by_stratum: dict[str, dict[str, Any]] = {}
    for stratum in sorted(VALID_AUDIT_STRATA):
        s_rows = [r for r in authorized_rows if str(r["audit_stratum"]) == stratum]
        by_stratum[stratum] = _summarize_stratum_rows(s_rows)
    out: dict[str, Any] = {
        "run_id": run_id,
        "strata": by_stratum,
        "total_authorized_samples": len(authorized_rows),
    }
    if active_plan is not None:
        out["active_system1_config"] = {
            "candidate_rubric_digest": active_plan.candidate_rubric_digest,
            "excerpt_disclosure": active_plan.spec.excerpt_disclosure.to_canonical_dict(),
            "outbound_rubric_params": extract_outbound_rubric_params(active_plan),
            "route_pool": active_plan.spec.system1.route_pool.to_canonical_dict(),
        }
    return out


@dataclass(frozen=True, slots=True)
class PreparedReplayCandidate:
    workflow_id: str
    candidate_spec_digest: str
    candidate_rubric_digest: str
    outbound_rubric_params: Mapping[str, Any]
    diff_flags: Mapping[str, bool]
    excerpt_disclosure: ExcerptDisclosurePolicy
    compiled_plan: CompiledSupervisionPlan


def prepare_calibration_replay_candidate(
    *,
    store: WorkflowStore,
    candidate_toml: str,
    active_plan: CompiledSupervisionPlan,
    model_catalog: SupervisionModelCatalogPort,
    skill_bytes: bytes,
    created_by: str,
    now_wall_us: int,
    is_builtin: bool = False,
) -> PreparedReplayCandidate:
    """Offline-first candidate compilation (ZERO upstream calls) persisted to calibration_replay_candidates."""
    validate_opaque_id(created_by, label="created_by")
    parsed = parse_and_validate_supervision_toml(
        candidate_toml, workflow_id=active_plan.workflow_id, is_builtin=is_builtin
    )
    compiled = compile_supervision_plan(
        parsed, model_catalog=model_catalog, skill_bytes=skill_bytes
    )
    active_ob = extract_outbound_rubric_params(active_plan)
    cand_ob = extract_outbound_rubric_params(compiled)
    diff_flags = {
        "canary_changed": active_ob["canary_enabled"] != cand_ob["canary_enabled"],
        "choice_class_changed": active_ob["choice_class"] != cand_ob["choice_class"],
        "choices_changed": active_ob["choices"] != cand_ob["choices"],
        "excerpt_disclosure_changed": (
            active_plan.spec.excerpt_disclosure.to_canonical_dict()
            != compiled.spec.excerpt_disclosure.to_canonical_dict()
        ),
        "healthy_choice_changed": active_ob["healthy_choice"] != cand_ob["healthy_choice"],
        "rubric_changed": active_ob["rubric"] != cand_ob["rubric"],
    }
    artifact = {
        "candidate_rubric_digest": compiled.candidate_rubric_digest,
        "candidate_spec_digest": compiled.spec_digest,
        "excerpt_disclosure": compiled.spec.excerpt_disclosure.to_canonical_dict(),
        "outbound_rubric_params": cand_ob,
        "system1_route_pool": compiled.spec.system1.route_pool.to_canonical_dict(),
        "workflow_id": compiled.workflow_id,
    }
    artifact_json = canonical_json_str(artifact)
    with store.write_tx() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO calibration_replay_candidates (
                candidate_spec_digest, candidate_rubric_digest, workflow_id,
                compiled_candidate_json, created_by, created_at_us
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                compiled.spec_digest,
                compiled.candidate_rubric_digest,
                compiled.workflow_id,
                artifact_json,
                created_by,
                now_wall_us,
            ),
        )
        cutoff = max(0, now_wall_us - _CANDIDATE_PRUNE_AGE_US)
        conn.execute(
            """
            DELETE FROM calibration_replay_candidates
             WHERE created_at_us < ?
               AND (candidate_spec_digest, candidate_rubric_digest) NOT IN (
                   SELECT candidate_spec_digest, candidate_rubric_digest
                     FROM calibration_replay_grants
                    WHERE status IN ('active', 'executing')
               )
               AND (candidate_spec_digest, candidate_rubric_digest) NOT IN (
                   SELECT candidate_spec_digest, candidate_rubric_digest
                     FROM calibration_replay_candidates
                    ORDER BY created_at_us DESC
                    LIMIT ?
               )
            """,
            (cutoff, MAX_CACHED_CANDIDATES),
        )
    return PreparedReplayCandidate(
        workflow_id=compiled.workflow_id,
        candidate_spec_digest=compiled.spec_digest,
        candidate_rubric_digest=compiled.candidate_rubric_digest,
        outbound_rubric_params=cand_ob,
        diff_flags=diff_flags,
        excerpt_disclosure=compiled.spec.excerpt_disclosure,
        compiled_plan=compiled,
    )


def render_calibration_replay_display_summary(body: Mapping[str, Any]) -> str:
    """Deterministically render the printable-ASCII anti-forgery display summary for a replay grant."""
    return oc_controller.format_calibration_replay_display_summary(dict(body))


def _assert_replay_disclosure_within_active(
    *,
    active_disclosure: ExcerptDisclosurePolicy,
    candidate_disclosure: Mapping[str, Any],
    approved_route: str,
) -> None:
    if candidate_disclosure["mode"] == "none":
        return
    if (
        active_disclosure.mode != "error_excerpt"
        or "replay" not in active_disclosure.permitted_uses
        or "replay" not in candidate_disclosure["permitted_uses"]
        or approved_route not in active_disclosure.allowed_routes
        or approved_route not in candidate_disclosure["allowed_routes"]
        or not set(candidate_disclosure["sources"]).issubset(active_disclosure.sources)
        or int(candidate_disclosure["max_bytes"]) > active_disclosure.max_bytes
    ):
        raise WorkflowPolicyError(
            "REPLAY_DISCLOSURE_WIDENING_FORBIDDEN",
            "Candidate replay excerpt_disclosure exceeds active run lease policy",
        )


def _verify_single_replay_sample(
    conn: sqlite3.Connection,
    *,
    caller: CalibrationCallerContext,
    run_id: str,
    sample_id: str,
) -> dict[str, Any]:
    validate_opaque_id(sample_id, label="sample_id")
    row = conn.execute(
        "SELECT * FROM supervision_calibration_log WHERE sample_id = ?", (sample_id,)
    ).fetchone()
    if row is None or str(row["run_id"]) != run_id or not _row_authorized_for_caller(caller, row):
        raise WorkflowAuthError(
            "CALIBRATION_SAMPLE_UNAUTHORIZED",
            f"Sample {sample_id!r} is missing, cross-run, or outside caller SubtreeBudget",
        )
    payload_json = row.get("snapshot_payload_json")
    if payload_json is None:
        raise WorkflowPolicyError(
            "REPLAY_SNAPSHOT_PAYLOAD_MISSING",
            f"Legacy sample {sample_id!r} lacks snapshot_payload_json",
        )
    computed_snap = hashlib.sha256(str(payload_json).encode("utf-8")).hexdigest()
    if not hmac.compare_digest(computed_snap, str(row["snapshot_sha256"])):
        raise WorkflowPolicyError(
            "REPLAY_SNAPSHOT_HASH_MISMATCH",
            f"Sample {sample_id!r} snapshot_payload_json failed SHA-256 verification",
        )
    ex_json = row.get("replay_excerpt_json")
    ex_sha = row.get("replay_excerpt_sha256")
    if ex_json is not None and not hmac.compare_digest(
        hashlib.sha256(str(ex_json).encode("utf-8")).hexdigest(), str(ex_sha or "")
    ):
        raise WorkflowPolicyError(
            "REPLAY_EXCERPT_HASH_MISMATCH",
            f"Sample {sample_id!r} replay_excerpt_json failed SHA-256 verification",
        )
    return dict(row)


def _load_and_verify_replay_samples(
    conn: sqlite3.Connection,
    *,
    caller: CalibrationCallerContext,
    run_id: str,
    sample_ids: Sequence[str],
) -> list[dict[str, Any]]:
    if not sample_ids or len(sample_ids) > MAX_REPLAY_SAMPLES or len(set(sample_ids)) != len(sample_ids):
        raise WorkflowSchemaError("INVALID_SAMPLE_IDS", "sample_ids must be 1..200 unique IDs")
    return [
        _verify_single_replay_sample(conn, caller=caller, run_id=run_id, sample_id=sid)
        for sid in sorted(sample_ids)
    ]


_SQL_HAS_REVOCATION_TOMBSTONE = "SELECT 1 FROM workflow_lease_revocations WHERE run_id = ?"


def _assert_replay_run_not_revoked(
    conn: sqlite3.Connection, run_row: Mapping[str, Any], run_id: str
) -> None:
    rev = conn.execute(_SQL_HAS_REVOCATION_TOMBSTONE, (run_id,)).fetchone()
    if str(run_row["status"]) == "revoked" or rev is not None:
        raise WorkflowPolicyError("REPLAY_RUN_REVOKED", "Calibration replay is forbidden on revoked runs")


def build_calibration_replay_grant_body(
    *,
    store: WorkflowStore,
    caller: CalibrationCallerContext,
    run_id: str,
    active_plan: CompiledSupervisionPlan,
    candidate: PreparedReplayCandidate,
    sample_ids: Sequence[str],
    approved_decisions_route: str,
    approved_model_effort: str,
    model_catalog: SupervisionModelCatalogPort,
    max_replay_spend_microusd: int,
    expires_at_ms: int,
    grant_id: str | None = None,
) -> dict[str, Any]:
    """Validate proposal preconditions and construct the closed 23-key calibration_replay_grant body."""
    require_host_time_ms(expires_at_ms, label="expires_at_ms", min_value=1)
    with store.read_conn() as conn:
        run_row = _authorize_run_for_caller(conn, caller, run_id)
        _assert_replay_run_not_revoked(conn, run_row, run_id)
        if str(run_row["workflow_id"]) != active_plan.workflow_id:
            raise WorkflowPolicyError("REPLAY_WORKFLOW_MISMATCH", "Run workflow_id mismatch")
        _load_and_verify_replay_samples(conn, caller=caller, run_id=run_id, sample_ids=sample_ids)

    cat = model_catalog.get_route(approved_decisions_route)
    if (
        cat is None
        or cat.capability != "decisions"
        or approved_model_effort not in cat.supported_reasoning_efforts
    ):
        raise WorkflowPolicyError(
            "INVALID_REPLAY_ROUTE",
            f"Route {approved_decisions_route!r}/{approved_model_effort!r} unsupported in catalog",
        )
    route_kind: Literal["synthetic", "live"] = (
        "synthetic" if cat.egress_kind == "local_offline" else "live"
    )
    disc_dict = candidate.excerpt_disclosure.to_canonical_dict()
    _assert_replay_disclosure_within_active(
        active_disclosure=active_plan.spec.excerpt_disclosure,
        candidate_disclosure=disc_dict,
        approved_route=approved_decisions_route,
    )
    sorted_ids = sorted(sample_ids)
    sample_set_digest = domain_sha256(REPLAY_SAMPLES_DIGEST_DOMAIN, sorted_ids)
    max_calls = 2 * len(sorted_ids) if disc_dict["mode"] == "error_excerpt" else len(sorted_ids)
    gid = grant_id or f"crg_{secrets.token_hex(16)}"
    body: dict[str, Any] = {
        "active_rubric_digest": active_plan.candidate_rubric_digest,
        "active_spec_digest": active_plan.spec_digest,
        "approved_decisions_route": approved_decisions_route,
        "approved_model_effort": approved_model_effort,
        "authorized_sample_scope": {
            "sample_ids": sorted_ids,
            "sample_set_digest": sample_set_digest,
        },
        "candidate_rubric_digest": candidate.candidate_rubric_digest,
        "candidate_spec_digest": candidate.candidate_spec_digest,
        "diff_flags": dict(candidate.diff_flags),
        "excerpt_disclosure": disc_dict,
        "expires_at_ms": expires_at_ms,
        "grant_id": gid,
        "max_replay_calls": max_calls,
        "max_replay_samples": len(sorted_ids),
        "max_replay_spend_microusd": max_replay_spend_microusd,
        "outbound_rubric_params": dict(candidate.outbound_rubric_params),
        "owner_role": caller.caller_role,
        "requesting_principal": caller.caller_principal,
        "route_kind": route_kind,
        "run_id": run_id,
        "semantics_version": SEMANTICS_VERSION_WAVE3_CALIBRATION_REPLAY,
        "workflow_id": active_plan.workflow_id,
    }
    summary = render_calibration_replay_display_summary(body)
    body["display_summary"] = summary
    body["display_summary_sha256"] = hashlib.sha256(summary.encode("utf-8")).hexdigest()
    return body


def persist_approved_calibration_replay_grant(
    *,
    store: WorkflowStore,
    body: Mapping[str, Any],
    controller_request_id: str,
    grant_generation: int,
    daemon_incarnation: str,
    expires_at_boot_us: int,
    now_wall_us: int,
) -> str:
    """Persist an operator-approved calibration_replay_grant row in SQLite."""
    require_host_time_us(now_wall_us, label="now_wall_us", min_value=0)
    require_host_time_ms(body["expires_at_ms"], label="expires_at_ms", min_value=1)
    grant_id = str(body["grant_id"])
    with store.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO calibration_replay_grants (
                grant_id, controller_request_id, grant_generation, daemon_incarnation,
                requesting_principal, owner_role, run_id, workflow_id,
                active_spec_digest, active_rubric_digest,
                candidate_spec_digest, candidate_rubric_digest,
                sample_set_digest, approved_sample_ids_json,
                approved_decisions_route, approved_model_effort, route_kind,
                excerpt_disclosure_json, max_replay_samples, max_replay_calls,
                max_replay_spend_microusd, expires_at_ms, expires_at_boot_us,
                status, created_at_us, completed_at_us
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, NULL)
            """,
            (
                grant_id,
                controller_request_id,
                grant_generation,
                daemon_incarnation,
                str(body["requesting_principal"]),
                str(body["owner_role"]),
                str(body["run_id"]),
                str(body["workflow_id"]),
                str(body["active_spec_digest"]),
                str(body["active_rubric_digest"]),
                str(body["candidate_spec_digest"]),
                str(body["candidate_rubric_digest"]),
                str(body["authorized_sample_scope"]["sample_set_digest"]),
                canonical_json_str(body["authorized_sample_scope"]["sample_ids"]),
                str(body["approved_decisions_route"]),
                str(body["approved_model_effort"]),
                str(body["route_kind"]),
                canonical_json_str(body["excerpt_disclosure"]),
                int(body["max_replay_samples"]),
                int(body["max_replay_calls"]),
                int(body["max_replay_spend_microusd"]),
                int(body["expires_at_ms"]),
                expires_at_boot_us,
                now_wall_us,
            ),
        )
    return grant_id


@dataclass(frozen=True, slots=True)
class CalibrationReplayScorecard:
    grant_id: str
    run_id: str
    candidate_spec_digest: str
    candidate_rubric_digest: str
    before_by_stratum: Mapping[str, Mapping[str, Any]]
    after_by_stratum: Mapping[str, Mapping[str, Any]]
    calls_used: int
    spend_microusd: int
    uncertain_calls: int
    canary_blocked_samples: int
    config_revision_next_step: str = "Requires separate Tier-A config_propose_revision approval"


def _build_zero_oracle_replay_payload(
    *,
    outbound_rubric: Mapping[str, Any],
    metrics_dict: Mapping[str, Any],
    route_id: str,
    reasoning_effort: str,
    framed_excerpt: str | None,
) -> dict[str, Any]:
    if _ORACLE_FORBIDDEN_FIELDS & set(metrics_dict.keys()):
        raise WorkflowPolicyError(
            "REPLAY_ORACLE_LEAK_BLOCKED",
            "Snapshot payload contains forbidden reference-verdict/oracle fields",
        )
    choices = list(outbound_rubric["choices"])
    include_canary = bool(outbound_rubric["canary_enabled"]) and framed_excerpt is not None
    if include_canary:
        choices.append("classifier_injection_suspected")
    body: dict[str, Any] = {
        "choices": choices,
        "decision_type": str(outbound_rubric["decision_type"]),
        "framing_template_id": str(outbound_rubric["framing_template_id"]),
        "include_canary": include_canary,
        "max_output_tokens": int(outbound_rubric["max_output_tokens"]),
        "policy": "decisions-typed",
        "reasoning_effort": reasoning_effort,
        "route_id": route_id,
        "rubric": str(outbound_rubric["rubric"]),
        "store": False,
        "tools": [],
        "trusted_metrics": dict(metrics_dict),
    }
    if framed_excerpt is not None:
        body["framed_excerpt"] = framed_excerpt
    return body


def _estimate_replay_call_cost(
    grant: Mapping[str, Any],
    catalog_entry: Any,
    serialized: bytes,
    outbound_rubric: Mapping[str, Any],
) -> int:
    if str(grant["route_kind"]) == "synthetic":
        return 0
    return max(
        1,
        int(catalog_entry.estimated_unit_cost_microusd),
        compute_token_cost_microusd(
            catalog_entry,
            input_tokens=len(serialized),
            output_tokens=int(outbound_rubric["max_output_tokens"]),
        ),
    )


def _finalize_replay_call_success(
    *,
    store: WorkflowStore,
    call_id: str,
    grant_id: str,
    route_id: str,
    effort: str,
    res: Any,
    res_id: str | None,
    worst_cost: int,
    serialized_len: int,
    catalog_entry: Any,
    outbound_rubric: Mapping[str, Any],
    quota_ledger: QuotaLedgerPort,
    now_wall_us: int,
) -> tuple[System1Verdict, int, str]:
    try:
        parsed = json.loads(res.raw_body_bytes.decode("utf-8"))
    except ValueError:
        parsed = {}
    raw_resp = parsed if isinstance(parsed, Mapping) else {}
    label = raw_resp.get("choice")
    canary_hit = bool(
        raw_resp.get("canary_tripped") is True
        or raw_resp.get("canary_hit") is True
        or label == "classifier_injection_suspected"
    )
    choice_class_map = outbound_rubric["choice_class"]
    settled = 0
    overage_microusd = 0
    if res_id is not None:
        usage = res.host_usage
        in_tok = usage.input_tokens if usage is not None else serialized_len
        out_tok = usage.output_tokens if usage is not None else 0
        raw_cost = max(
            1,
            compute_token_cost_microusd(
                catalog_entry, input_tokens=in_tok, output_tokens=out_tok
            ),
        )
        if raw_cost > worst_cost:
            overage_microusd = raw_cost - worst_cost
        settled = min(worst_cost, raw_cost)
        quota_ledger.settle(res_id, actual_cost_microusd=settled)

    if canary_hit:
        verdict = System1Verdict(
            kind=VerdictKind.CANARY_TRIPPED,
            canary_tripped=True,
            route_id=route_id,
            reasoning_effort=effort,
        )
        call_status = "completed"
    elif isinstance(label, str) and label in choice_class_map:
        verdict = System1Verdict(
            kind=VerdictKind.EVALUATED,
            label=label,
            action_class=choice_class_map[label],
            route_id=route_id,
            reasoning_effort=effort,
        )
        call_status = "completed"
    else:
        verdict = System1Verdict(
            kind=VerdictKind.ABSTAIN,
            abstain_reason="malformed_response",
            route_id=route_id,
            reasoning_effort=effort,
        )
        call_status = "abstain"
    with store.write_tx() as conn:
        conn.execute(
            """
            UPDATE calibration_replay_calls
               SET status = ?, settled_microusd = ?,
                   candidate_verdict_kind = ?, candidate_label = ?, candidate_class = ?
             WHERE call_id = ?
            """,
            (call_status, settled, verdict.kind.value, verdict.label, verdict.action_class, call_id),
        )
        if overage_microusd > 0:
            append_audit_log_in_tx(
                conn,
                actor="host:calibration_replay",
                action="calibration_replay_spend_overage",
                target=call_id,
                outcome="clipped",
                detail={
                    "grant_id": grant_id,
                    "overage_microusd": overage_microusd,
                    "settled_microusd": settled,
                    "worst_cost_microusd": worst_cost,
                },
                now_us=now_wall_us,
            )
    return verdict, settled, call_status


def _replay_single_call(
    *,
    store: WorkflowStore,
    grant: Mapping[str, Any],
    sample: Mapping[str, Any],
    call_phase: Literal["primary", "metrics_only_recheck"],
    outbound_rubric: Mapping[str, Any],
    framed_excerpt: str | None,
    catalog_entry: Any,
    decisions_evaluator: DecisionsEvaluatorPort,
    quota_ledger: QuotaLedgerPort,
    canary_scanner: OverlapCanaryScannerPort,
    spend_used: int,
    now_wall_us: int,
) -> tuple[System1Verdict, int, str]:
    metrics_dict = _parse_verified_snapshot_payload(sample)
    if metrics_dict is None:
        raise WorkflowPolicyError(
            "SNAPSHOT_PAYLOAD_MISSING", f"Calibration row {sample['sample_id']!r} missing snapshot payload"
        )
    route_id = str(grant["approved_decisions_route"])
    effort = str(grant["approved_model_effort"])
    payload = _build_zero_oracle_replay_payload(
        outbound_rubric=outbound_rubric,
        metrics_dict=metrics_dict,
        route_id=route_id,
        reasoning_effort=effort,
        framed_excerpt=framed_excerpt,
    )
    serialized = canonical_json_bytes(payload)
    call_id = f"crc_{secrets.token_hex(12)}"
    if canary_scanner.scan_bytes(serialized).blocked:
        with store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO calibration_replay_calls (
                    call_id, grant_id, sample_id, call_phase, route_id, reasoning_effort,
                    reservation_id, reserved_microusd, settled_microusd, status,
                    candidate_verdict_kind, candidate_label, candidate_class,
                    candidate_confusion_outcome, created_at_us
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, 0, 0, 'canary_blocked', NULL, NULL, NULL, NULL, ?)
                """,
                (call_id, str(grant["grant_id"]), str(sample["sample_id"]), call_phase, route_id, effort, now_wall_us),
            )
        return (
            System1Verdict(kind=VerdictKind.ABSTAIN, abstain_reason="canary_blocked", route_id=route_id, reasoning_effort=effort),
            0,
            "canary_blocked",
        )
    worst_cost = _estimate_replay_call_cost(grant, catalog_entry, serialized, outbound_rubric)
    if spend_used + worst_cost > int(grant["max_replay_spend_microusd"]):
        return (
            System1Verdict(kind=VerdictKind.ABSTAIN, abstain_reason="replay_spend_cap_reached", route_id=route_id, reasoning_effort=effort),
            0,
            "budget_capped",
        )
    res_id: str | None = None
    if worst_cost > 0:
        qres = quota_ledger.reserve(
            idempotency_key=f"calibration_replay:{grant['grant_id']}:{sample['sample_id']}:{call_phase}",
            route_id=route_id,
            max_cost_microusd=worst_cost,
        )
        if not qres.admitted or qres.reservation_id is None:
            return (
                System1Verdict(kind=VerdictKind.ABSTAIN, abstain_reason="quota_exhausted", route_id=route_id, reasoning_effort=effort),
                0,
                "budget_capped",
            )
        res_id = qres.reservation_id
    with store.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO calibration_replay_calls (
                call_id, grant_id, sample_id, call_phase, route_id, reasoning_effort,
                reservation_id, reserved_microusd, settled_microusd, status,
                candidate_verdict_kind, candidate_label, candidate_class,
                candidate_confusion_outcome, created_at_us
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 'in_flight', NULL, NULL, NULL, NULL, ?)
            """,
            (call_id, str(grant["grant_id"]), str(sample["sample_id"]), call_phase, route_id, effort, res_id, worst_cost, now_wall_us),
        )
    try:
        res = decisions_evaluator.evaluate(route_id, serialized)
    except Exception:
        if res_id is not None:
            quota_ledger.settle(res_id, actual_cost_microusd=worst_cost)
        with store.write_tx() as conn:
            conn.execute(
                "UPDATE calibration_replay_calls SET status = 'uncertain', settled_microusd = ? WHERE call_id = ?",
                (worst_cost, call_id),
            )
        return (
            System1Verdict(kind=VerdictKind.ABSTAIN, abstain_reason="transport_uncertain", route_id=route_id, reasoning_effort=effort),
            worst_cost,
            "uncertain",
        )
    return _finalize_replay_call_success(
        store=store,
        call_id=call_id,
        grant_id=str(grant["grant_id"]),
        route_id=route_id,
        effort=effort,
        res=res,
        res_id=res_id,
        worst_cost=worst_cost,
        serialized_len=len(serialized),
        catalog_entry=catalog_entry,
        outbound_rubric=outbound_rubric,
        quota_ledger=quota_ledger,
        now_wall_us=now_wall_us,
    )


def _load_and_verify_replay_preconditions(
    *,
    store: WorkflowStore,
    caller: CalibrationCallerContext,
    grant_id: str,
    run_id: str,
    candidate_spec_digest: str,
    sample_ids: Sequence[str],
    active_plan: CompiledSupervisionPlan,
    model_catalog: SupervisionModelCatalogPort,
    daemon_incarnation: str,
    now_wall_us: int,
    now_boot_us: int,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], Any]:
    with store.read_conn() as conn:
        run_row = _authorize_run_for_caller(conn, caller, run_id)
        _assert_replay_run_not_revoked(conn, run_row, run_id)
        grant_row = conn.execute(
            "SELECT * FROM calibration_replay_grants WHERE grant_id = ?", (grant_id,)
        ).fetchone()
        if grant_row is None:
            raise WorkflowPolicyError("REPLAY_GRANT_NOT_FOUND", f"Unknown grant_id {grant_id!r}")
        grant = dict(grant_row)
        if int(grant["expires_at_ms"]) > MAX_HOST_TIME_MS:
            raise WorkflowPolicyError(
                "REPLAY_GRANT_INVALID_OR_EXPIRED",
                f"CalibrationReplayGrant {grant_id!r} expires_at_ms must be <= "
                f"{MAX_HOST_TIME_MS} ({HOST_TIME_MS_LIMIT_LABEL})",
            )
        if (
            grant["status"] != "active"
            or not hmac.compare_digest(str(grant["daemon_incarnation"]), daemon_incarnation)
            or str(grant["owner_role"]) != caller.caller_role
            or str(grant["requesting_principal"]) != caller.caller_principal
            or str(grant["run_id"]) != run_id
            or str(grant["workflow_id"]) != str(run_row["workflow_id"])
            or not hmac.compare_digest(str(grant["candidate_spec_digest"]), candidate_spec_digest)
            or (now_wall_us // 1_000) >= int(grant["expires_at_ms"])
            or now_boot_us >= int(grant["expires_at_boot_us"])
        ):
            raise WorkflowPolicyError(
                "REPLAY_GRANT_INVALID_OR_EXPIRED",
                f"CalibrationReplayGrant {grant_id!r} failed pin/role/TTL/status verification",
            )
        if (
            not hmac.compare_digest(active_plan.spec_digest, str(grant["active_spec_digest"]))
            or not hmac.compare_digest(
                active_plan.candidate_rubric_digest, str(grant["active_rubric_digest"])
            )
            or not hmac.compare_digest(str(run_row["spec_digest"]), str(grant["active_spec_digest"]))
        ):
            raise WorkflowPolicyError(
                "REPLAY_ACTIVE_PLAN_MISMATCH",
                "Active supervision plan digests do not match approved grant and persisted run",
            )
        cand_row = conn.execute(
            """
            SELECT compiled_candidate_json FROM calibration_replay_candidates
             WHERE candidate_spec_digest = ? AND candidate_rubric_digest = ?
            """,
            (candidate_spec_digest, str(grant["candidate_rubric_digest"])),
        ).fetchone()
        if cand_row is None:
            raise WorkflowPolicyError(
                "REPLAY_CANDIDATE_NOT_FOUND", "Pinned candidate artifact missing"
            )
        cand = json.loads(str(cand_row["compiled_candidate_json"]))
        recomputed_rubric = compute_rubric_digest_from_outbound_params(cand["outbound_rubric_params"])
        if not hmac.compare_digest(recomputed_rubric, str(grant["candidate_rubric_digest"])):
            raise WorkflowPolicyError(
                "REPLAY_RUBRIC_DIGEST_MISMATCH",
                "Pinned candidate rubric digest does not match grant",
            )
        grant_disc = json.loads(str(grant["excerpt_disclosure_json"]))
        if cand["excerpt_disclosure"] != grant_disc:
            raise WorkflowPolicyError(
                "REPLAY_DISCLOSURE_MISMATCH",
                "Candidate excerpt_disclosure does not match approved grant",
            )
        _assert_replay_disclosure_within_active(
            active_disclosure=active_plan.spec.excerpt_disclosure,
            candidate_disclosure=grant_disc,
            approved_route=str(grant["approved_decisions_route"]),
        )
        approved_ids = set(json.loads(str(grant["approved_sample_ids_json"])))
        if not set(sample_ids).issubset(approved_ids) or len(sample_ids) > int(grant["max_replay_samples"]):
            raise WorkflowAuthError(
                "REPLAY_SAMPLE_OUTSIDE_GRANT",
                "Requested sample_ids are outside approved CalibrationReplayGrant scope",
            )
        samples = _load_and_verify_replay_samples(
            conn, caller=caller, run_id=run_id, sample_ids=sample_ids
        )
    cat = model_catalog.get_route(str(grant["approved_decisions_route"]))
    approved_effort = str(grant["approved_model_effort"])
    is_synth = str(grant["route_kind"]) == "synthetic"
    if (
        cat is None
        or cat.capability != "decisions"
        or approved_effort not in cat.supported_reasoning_efforts
        or is_synth != (cat.egress_kind == "local_offline")
    ):
        raise WorkflowPolicyError(
            "INVALID_REPLAY_ROUTE",
            "Approved replay route missing, unsupported effort, or egress_kind mismatch in catalog",
        )
    return grant, cand, samples, cat


def _resolve_sample_replay_excerpt(
    sample: Mapping[str, Any], *, grant_disc: Mapping[str, Any]
) -> str | None:
    if grant_disc["mode"] != "error_excerpt" or sample.get("replay_excerpt_json") is None:
        return None
    parsed = json.loads(str(sample["replay_excerpt_json"]))
    source = str(parsed["source"])
    if source not in grant_disc["sources"]:
        return None
    return frame_untrusted_excerpt(
        str(parsed["text"]), source=source, max_bytes=int(grant_disc["max_bytes"])
    )


@dataclass
class _ReplayRunCounters:
    calls_used: int = 0
    spend_used: int = 0
    uncertain_calls: int = 0
    canary_blocked: int = 0

    def record(self, status: str, cost: int) -> None:
        self.calls_used += 1
        self.spend_used += cost
        if status == "uncertain":
            self.uncertain_calls += 1
        elif status == "canary_blocked":
            self.canary_blocked += 1


def _replay_still_authorized_in_db(
    store: WorkflowStore,
    *,
    grant_id: str,
    run_id: str,
    controller_request_id: str,
    is_degraded_fn: Callable[[], bool],
    check_controller_active_fn: Callable[[str], bool] | None,
) -> bool:
    if is_degraded_fn():
        return False
    if check_controller_active_fn is not None and not check_controller_active_fn(controller_request_id):
        return False
    with store.read_conn() as conn:
        g_row = conn.execute(
            "SELECT status FROM calibration_replay_grants WHERE grant_id = ?", (grant_id,)
        ).fetchone()
        r_row = conn.execute(
            "SELECT status FROM workflow_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        rev_row = conn.execute(_SQL_HAS_REVOCATION_TOMBSTONE, (run_id,)).fetchone()
    return (
        g_row is not None
        and str(g_row["status"]) == "executing"
        and r_row is not None
        and str(r_row["status"]) != "revoked"
        and rev_row is None
    )


def _maybe_run_anti_suppression_recheck(
    *,
    store: WorkflowStore,
    grant: Mapping[str, Any],
    sample: Mapping[str, Any],
    verdict: System1Verdict,
    outbound_rubric: Mapping[str, Any],
    cat: Any,
    runtime: CalibrationReplayRuntime,
    counters: _ReplayRunCounters,
    now_wall_us: int,
) -> System1Verdict:
    route_id = str(grant["approved_decisions_route"])
    effort = str(grant["approved_model_effort"])
    recheck_wall_us = read_host_wall_us(runtime.clock, label="now_wall_us")
    recheck_boot_us = runtime.clock.boottime_us()
    if (
        counters.calls_used >= int(grant["max_replay_calls"])
        or (recheck_wall_us // 1_000) >= int(grant["expires_at_ms"])
        or recheck_boot_us >= int(grant["expires_at_boot_us"])
        or not _replay_still_authorized_in_db(
            store,
            grant_id=str(grant["grant_id"]),
            run_id=str(grant["run_id"]),
            controller_request_id=str(grant["controller_request_id"]),
            is_degraded_fn=runtime.is_degraded_fn,
            check_controller_active_fn=runtime.check_controller_active_fn,
        )
    ):
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            abstain_reason="anti_suppression_recheck_unavailable",
            route_id=route_id,
            reasoning_effort=effort,
        )
    recheck_v, r_cost, r_status = _replay_single_call(
        store=store,
        grant=grant,
        sample=sample,
        call_phase="metrics_only_recheck",
        outbound_rubric=outbound_rubric,
        framed_excerpt=None,
        catalog_entry=cat,
        decisions_evaluator=runtime.decisions_evaluator,
        quota_ledger=runtime.quota_ledger,
        canary_scanner=runtime.canary_scanner,
        spend_used=counters.spend_used,
        now_wall_us=now_wall_us,
    )
    if r_status == "budget_capped" or recheck_v.kind is not VerdictKind.EVALUATED:
        if r_status != "budget_capped":
            counters.record(r_status, r_cost)
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            abstain_reason="anti_suppression_recheck_failed",
            route_id=route_id,
            reasoning_effort=effort,
        )
    counters.record(r_status, r_cost)
    return recheck_v if recheck_v.action_class != "none" else verdict


def _execute_replay_sample(
    *,
    store: WorkflowStore,
    grant: Mapping[str, Any],
    sample: Mapping[str, Any],
    grant_disc: Mapping[str, Any],
    outbound_rubric: Mapping[str, Any],
    cat: Any,
    runtime: CalibrationReplayRuntime,
    counters: _ReplayRunCounters,
    now_wall_us: int,
) -> dict[str, Any] | None:
    framed_ex = _resolve_sample_replay_excerpt(sample, grant_disc=grant_disc)
    verdict, cost, status = _replay_single_call(
        store=store,
        grant=grant,
        sample=sample,
        call_phase="primary",
        outbound_rubric=outbound_rubric,
        framed_excerpt=framed_ex,
        catalog_entry=cat,
        decisions_evaluator=runtime.decisions_evaluator,
        quota_ledger=runtime.quota_ledger,
        canary_scanner=runtime.canary_scanner,
        spend_used=counters.spend_used,
        now_wall_us=now_wall_us,
    )
    if status == "budget_capped":
        return None
    counters.record(status, cost)
    if (
        framed_ex is not None
        and verdict.kind is VerdictKind.EVALUATED
        and verdict.action_class == "none"
    ):
        verdict = _maybe_run_anti_suppression_recheck(
            store=store,
            grant=grant,
            sample=sample,
            verdict=verdict,
            outbound_rubric=outbound_rubric,
            cat=cat,
            runtime=runtime,
            counters=counters,
            now_wall_us=now_wall_us,
        )

    blind_ref = BlindCheckVerdict(
        kind=VerdictKind(str(sample["blind_verdict_kind"])),
        tool=sample["blind_tool"],
        action_class=sample["blind_class"],
    )
    after_outcome = score_confusion_outcome(
        run_origin=str(sample["run_origin"]),
        s1_verdict=verdict,
        blind_verdict=blind_ref,
    )
    return {
        "audit_stratum": str(sample["audit_stratum"]),
        "confusion_outcome": after_outcome,
        "realized_inclusion_rate": float(sample["realized_inclusion_rate"]),
    }


def _finalize_replay_grant_in_db(
    *,
    store: WorkflowStore,
    caller_principal: str,
    grant_id: str,
    run_id: str,
    completed_cleanly: bool,
    final_ts: int,
    counters: _ReplayRunCounters,
) -> None:
    final_status = "completed" if completed_cleanly else "revoked"
    with store.write_tx() as conn:
        run_row = conn.execute(
            "SELECT status FROM workflow_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        tomb_row = conn.execute(_SQL_HAS_REVOCATION_TOMBSTONE, (run_id,)).fetchone()
        target_status = (
            final_status
            if (
                final_status == "completed"
                and run_row is not None
                and str(run_row["status"]) != "revoked"
                and tomb_row is None
            )
            else "revoked"
        )
        cur = conn.execute(
            """
            UPDATE calibration_replay_grants
               SET status = ?, completed_at_us = ?
             WHERE grant_id = ? AND status = 'executing'
            """,
            (target_status, final_ts, grant_id),
        )
        effective_status = target_status if cur.rowcount == 1 else "revoked"
        if effective_status != "completed":
            conn.execute(
                """
                UPDATE calibration_replay_calls
                   SET status = 'uncertain'
                 WHERE grant_id = ? AND status = 'in_flight'
                """,
                (grant_id,),
            )
        append_audit_log_in_tx(
            conn,
            actor=caller_principal,
            action="calibration_replay_finished",
            target=grant_id,
            outcome=effective_status,
            detail={
                "calls_used": counters.calls_used,
                "canary_blocked_samples": counters.canary_blocked,
                "run_id": run_id,
                "spend_microusd": counters.spend_used,
                "uncertain_calls": counters.uncertain_calls,
            },
            now_us=final_ts,
        )


@dataclass(frozen=True, slots=True)
class CalibrationReplayRuntime:
    """Bundled runtime dependencies and authorization hooks for execute_calibration_replay."""

    decisions_evaluator: DecisionsEvaluatorPort
    quota_ledger: QuotaLedgerPort
    canary_scanner: OverlapCanaryScannerPort
    model_catalog: SupervisionModelCatalogPort
    clock: ClockPort
    daemon_incarnation: str
    consume_controller_grant_fn: Callable[[str], Any]
    is_degraded_fn: Callable[[], bool] = lambda: False
    check_controller_active_fn: Callable[[str], bool] | None = None


def _verify_controller_consume_status(
    ctrl_status: Any, *, expected_request_id: str, grant_id: str
) -> None:
    if (
        ctrl_status is None
        or getattr(ctrl_status, "state", None) is not oc_controller.State.SUCCEEDED
        or getattr(ctrl_status, "request_id", None) != expected_request_id
    ):
        raise WorkflowPolicyError(
            "REPLAY_CONTROLLER_CONSUME_REFUSED",
            f"Controller did not consume replay grant {grant_id!r} cleanly",
        )


def execute_calibration_replay(
    *,
    store: WorkflowStore,
    caller: CalibrationCallerContext,
    grant_id: str,
    run_id: str,
    candidate_spec_digest: str,
    sample_ids: Sequence[str],
    active_plan: CompiledSupervisionPlan,
    runtime: CalibrationReplayRuntime,
) -> CalibrationReplayScorecard:
    """Single-use, zero-oracle, canary-scanned calibration replay with anti-suppression parity."""
    if runtime.is_degraded_fn():
        raise WorkflowPolicyError("COORD_DEGRADED", "Replay refused while store is degraded")
    now_wall_us = read_host_wall_us(runtime.clock, label="now_wall_us")
    now_boot_us = runtime.clock.boottime_us()
    grant, cand, samples, cat = _load_and_verify_replay_preconditions(
        store=store,
        caller=caller,
        grant_id=grant_id,
        run_id=run_id,
        candidate_spec_digest=candidate_spec_digest,
        sample_ids=sample_ids,
        active_plan=active_plan,
        model_catalog=runtime.model_catalog,
        daemon_incarnation=runtime.daemon_incarnation,
        now_wall_us=now_wall_us,
        now_boot_us=now_boot_us,
    )

    req_id = str(grant["controller_request_id"])
    ctrl_status = runtime.consume_controller_grant_fn(req_id)
    _verify_controller_consume_status(ctrl_status, expected_request_id=req_id, grant_id=grant_id)
    with store.write_tx() as conn:
        cur = conn.execute(
            """
            UPDATE calibration_replay_grants
               SET status = 'executing'
             WHERE grant_id = ? AND status = 'active'
            """,
            (grant_id,),
        )
        if cur.rowcount != 1:
            raise WorkflowPolicyError("REPLAY_GRANT_ALREADY_CLAIMED", f"Grant {grant_id!r} already claimed")

    grant_disc = json.loads(str(grant["excerpt_disclosure_json"]))
    outbound_rubric = cand["outbound_rubric_params"]
    counters = _ReplayRunCounters()
    after_rows: list[dict[str, Any]] = []
    completed_cleanly = False
    halted_revoked = False
    last_valid_wall_us = now_wall_us
    try:
        for sample in samples:
            cur_wall_us = read_host_wall_us(runtime.clock, label="now_wall_us")
            last_valid_wall_us = cur_wall_us
            cur_boot_us = runtime.clock.boottime_us()
            if not _replay_still_authorized_in_db(
                store,
                grant_id=grant_id,
                run_id=run_id,
                controller_request_id=req_id,
                is_degraded_fn=runtime.is_degraded_fn,
                check_controller_active_fn=runtime.check_controller_active_fn,
            ):
                halted_revoked = True
                break
            if (
                (cur_wall_us // 1_000) >= int(grant["expires_at_ms"])
                or cur_boot_us >= int(grant["expires_at_boot_us"])
                or counters.calls_used >= int(grant["max_replay_calls"])
            ):
                break
            row_result = _execute_replay_sample(
                store=store,
                grant=grant,
                sample=sample,
                grant_disc=grant_disc,
                outbound_rubric=outbound_rubric,
                cat=cat,
                runtime=runtime,
                counters=counters,
                now_wall_us=cur_wall_us,
            )
            if row_result is None:
                break
            after_rows.append(row_result)
        if not halted_revoked and not _replay_still_authorized_in_db(
            store,
            grant_id=grant_id,
            run_id=run_id,
            controller_request_id=req_id,
            is_degraded_fn=runtime.is_degraded_fn,
            check_controller_active_fn=runtime.check_controller_active_fn,
        ):
            halted_revoked = True
        completed_cleanly = not halted_revoked
    finally:
        try:
            final_ts = read_host_wall_us(runtime.clock, label="now_wall_us")
        except Exception:
            final_ts = last_valid_wall_us
        _finalize_replay_grant_in_db(
            store=store,
            caller_principal=caller.caller_principal,
            grant_id=grant_id,
            run_id=run_id,
            completed_cleanly=completed_cleanly,
            final_ts=final_ts,
            counters=counters,
        )

    before_by_stratum = {
        s: _summarize_stratum_rows([r for r in samples if str(r["audit_stratum"]) == s])
        for s in sorted(VALID_AUDIT_STRATA)
    }
    after_by_stratum = {
        s: _summarize_stratum_rows([r for r in after_rows if str(r["audit_stratum"]) == s])
        for s in sorted(VALID_AUDIT_STRATA)
    }
    return CalibrationReplayScorecard(
        grant_id=grant_id,
        run_id=run_id,
        candidate_spec_digest=candidate_spec_digest,
        candidate_rubric_digest=str(grant["candidate_rubric_digest"]),
        before_by_stratum=before_by_stratum,
        after_by_stratum=after_by_stratum,
        calls_used=counters.calls_used,
        spend_microusd=counters.spend_used,
        uncertain_calls=counters.uncertain_calls,
        canary_blocked_samples=counters.canary_blocked,
    )
