"""Wave 3A live bounded nudging, orchestrator incident-dossier wakes, and local-first revocation."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from typing import Any, Literal

from oc_workflow.canonical import (
    canonical_json_bytes,
    canonical_json_str,
    domain_sha256,
    sanitise_authored_text,
    validate_opaque_id,
)
from oc_workflow.errors import WorkflowPolicyError, WorkflowSchemaError
from oc_workflow.metrics import TrustedLaneMetrics
from oc_workflow.ports import (
    ClockPort,
    DefiniteNudgeDeliveryFailure,
    DefiniteWakeDeliveryFailure,
    HumanLeaseCheckResult,
    OrchestratorSignalPort,
    OrchestratorSubtreeAuthorizerPort,
    OrchestratorTarget,
    OrchestratorWakeRequest,
    Principal,
    WorkflowLeasePort,
    WorkflowNudgePort,
    WorkflowNudgeRequest,
    read_host_wall_us,
)
from oc_workflow.store import WorkflowStore, append_audit_log_in_tx, revoke_run_in_tx
from oc_workflow.supervision_policy import OverlapCanaryScannerPort
from oc_workflow.supervision_schema import (
    CompiledSupervisionPlan,
    ExcerptDisclosurePolicy,
)

NUDGE_INCIDENT_ID_DOMAIN = "oc-workflow:nudge-incident-id:v1:"
MAX_INCIDENT_DOSSIER_BYTES = 8192
MAX_NUDGE_HISTORY_PER_RUN = 2000
MAX_WAKE_HISTORY_PER_RUN = 2000
_ONE_HOUR_US = 3_600 * 1_000_000
_DAY_US = 86_400 * 1_000_000
_UNTRUSTED_TAG_OPEN_RE = re.compile(r"<\s*oc-untrusted-data", re.IGNORECASE)
_UNTRUSTED_TAG_CLOSE_RE = re.compile(r"</\s*oc-untrusted-data", re.IGNORECASE)
_COUNTED_EVENT_STATUSES = ("reserved", "sent", "uncertain")


def compute_nudge_incident_id(
    run_id: str,
    sandbox_addr: str,
    host_verified_progress_seq: int,
) -> str:
    """Host-derived incident key for nudge caps (excludes incarnation_id so restarts cannot reset caps)."""
    return domain_sha256(
        NUDGE_INCIDENT_ID_DOMAIN,
        {
            "host_verified_progress_seq": int(host_verified_progress_seq),
            "run_id": run_id,
            "sandbox_addr": sandbox_addr,
        },
    )[:32]


def _clock_boot_sample(clock: ClockPort) -> tuple[int, int, str]:
    return read_host_wall_us(clock, label="now_wall_us"), int(clock.boottime_us()), str(clock.boot_id())


def frame_untrusted_excerpt(
    raw_excerpt: str,
    *,
    source: str,
    max_bytes: int,
    nonce_factory: Callable[[], str] | None = None,
) -> str:
    """Strip forbidden chars, neutralize opening+closing tags, clamp UTF-8 bytes, and nonce-frame."""
    cleaned = sanitise_authored_text(raw_excerpt, allow_newlines=True, replacement="")
    neutralized = _UNTRUSTED_TAG_CLOSE_RE.sub("[/oc-untrusted-data", cleaned)
    neutralized = _UNTRUSTED_TAG_OPEN_RE.sub("[oc-untrusted-data", neutralized)
    encoded = neutralized.encode("utf-8")
    if len(encoded) > max_bytes:
        neutralized = sanitise_authored_text(
            encoded[:max_bytes].decode("utf-8", errors="ignore"),
            allow_newlines=True,
            replacement="",
        )
    gen = nonce_factory or (lambda: secrets.token_hex(16))
    nonce = gen()
    while nonce in neutralized:
        nonce = gen()
    return (
        f'<oc-untrusted-data source="{source}" nonce="{nonce}">\n'
        f"{neutralized}\n"
        f'</oc-untrusted-data nonce="{nonce}">'
    )


def evaluate_human_lease_with_grace(
    lease_port: WorkflowLeasePort,
    *,
    sandbox_addr: str,
    incarnation_id: str,
    grace_s: int,
    clock: ClockPort,
) -> tuple[Literal["active", "in_grace", "inactive", "unavailable"], HumanLeaseCheckResult]:
    """Fresh three-state human InputLease check with boot-clock release grace (S-P3-6)."""
    if not hasattr(lease_port, "check_human_input_lease"):
        raise WorkflowPolicyError(
            "THREE_STATE_HUMAN_LEASE_REQUIRED",
            "Wave 3A supervision requires three-state check_human_input_lease",
        )
    try:
        res: HumanLeaseCheckResult = lease_port.check_human_input_lease(  # type: ignore[attr-defined]
            sandbox_addr, incarnation_id
        )
    except Exception:
        res = HumanLeaseCheckResult(state="unavailable", reason="human_lease_checker_exception")
    if res.state == "unavailable":
        return "unavailable", res
    if res.state == "active":
        return "active", res
    _, now_boot_us, current_boot_id = _clock_boot_sample(clock)
    if (
        grace_s > 0
        and res.last_released_boot_us is not None
        and res.last_released_boot_id == current_boot_id
    ):
        elapsed_us = now_boot_us - res.last_released_boot_us
        if elapsed_us < grace_s * 1_000_000:
            return "in_grace", res
    return "inactive", res


def _build_trusted_dossier_envelope(
    *,
    dossier_id: str,
    run_id: str,
    workflow_id: str,
    reason_code: str,
    orchestrator_target: OrchestratorTarget,
    snapshot: TrustedLaneMetrics,
    nudge_count_for_incident: int,
    now_wall_us: int,
) -> dict[str, Any]:
    return {
        "cgroup_cpu_ms_per_s": snapshot.cgroup_cpu_delta_ms_per_s,
        "consecutive_errors": snapshot.consecutive_broker_errors,
        "created_at_us": now_wall_us,
        "dossier_id": dossier_id,
        "http_429_count_5m": snapshot.broker_status_429_5m,
        "http_5xx_count_5m": snapshot.broker_status_5xx_5m,
        "incarnation_id": snapshot.incarnation_id,
        "lane_key": snapshot.lane_key,
        "nudge_count_for_incident": nudge_count_for_incident,
        "quota_5h_remaining_pct": (
            round(max(0.0, 100.0 - snapshot.quota_5h_pct), 2)
            if snapshot.quota_5h_pct is not None
            else None
        ),
        "reason_code": reason_code,
        "recipient_orchestrator_addr": orchestrator_target.orchestrator_addr,
        "recipient_orchestrator_incarnation_id": orchestrator_target.orchestrator_incarnation_id,
        "repeated_tool_call_count": snapshot.max_repeated_failing_tool_count,
        "run_id": run_id,
        "sandbox_addr": snapshot.sandbox_addr,
        "snapshot_id": f"snap_{snapshot.lane_key}_{snapshot.captured_wall_us}",
        "snapshot_sha256": snapshot.snapshot_sha256(),
        "stall_seconds": snapshot.stall_seconds,
        "workflow_id": workflow_id,
        "workspace_progress_seq": snapshot.host_verified_progress_seq,
    }


@dataclass(frozen=True, slots=True)
class DossierScanHooks:
    """Optional hooks for IncidentDossier framing and canary-hit auditing."""

    on_canary_hit: Callable[[str], None] | None = None
    nonce_factory: Callable[[], str] | None = None


def _scan_dossier_or_strip_excerpt(
    *,
    dossier: dict[str, Any],
    base: Mapping[str, Any],
    excerpt_included: bool,
    lane_inc: tuple[str, str],
    canary_scanner: OverlapCanaryScannerPort,
    canary_suppressed_incarnations: set[tuple[str, str]],
    on_canary_hit: Callable[[str], None] | None,
) -> tuple[dict[str, Any], bytes, bool]:
    serialized = canonical_json_bytes(dossier)
    if not canary_scanner.scan_bytes(serialized).blocked:
        return dossier, serialized, excerpt_included
    if not excerpt_included:
        raise WorkflowPolicyError(
            "DOSSIER_CANARY_BLOCKED",
            "Metrics-only IncidentDossier tripped OverlapCanaryScanner",
        )
    canary_suppressed_incarnations.add(lane_inc)
    if on_canary_hit is not None:
        on_canary_hit("dossier_excerpt_canary_stripped")
    stripped = dict(base)
    stripped_bytes = canonical_json_bytes(stripped)
    if canary_scanner.scan_bytes(stripped_bytes).blocked:
        raise WorkflowPolicyError(
            "DOSSIER_CANARY_BLOCKED",
            "Metrics-only IncidentDossier tripped OverlapCanaryScanner",
        )
    return stripped, stripped_bytes, False


def build_and_scan_incident_dossier(
    *,
    dossier_id: str,
    run_id: str,
    workflow_id: str,
    reason_code: str,
    orchestrator_target: OrchestratorTarget,
    snapshot: TrustedLaneMetrics,
    nudge_count_for_incident: int,
    disclosure: ExcerptDisclosurePolicy,
    raw_excerpt: tuple[str, str] | None,
    canary_scanner: OverlapCanaryScannerPort,
    canary_suppressed_incarnations: set[tuple[str, str]],
    now_wall_us: int,
    hooks: DossierScanHooks | None = None,
) -> tuple[dict[str, Any], bytes, str, bool]:
    """Build bounded Host-Verified IncidentDossier with separate orchestrator_wake opt-in & canary scan."""
    on_canary_hit = hooks.on_canary_hit if hooks is not None else None
    nonce_factory = hooks.nonce_factory if hooks is not None else None
    base = _build_trusted_dossier_envelope(
        dossier_id=dossier_id,
        run_id=run_id,
        workflow_id=workflow_id,
        reason_code=reason_code,
        orchestrator_target=orchestrator_target,
        snapshot=snapshot,
        nudge_count_for_incident=nudge_count_for_incident,
        now_wall_us=now_wall_us,
    )
    lane_inc = (snapshot.lane_key, snapshot.incarnation_id)
    include_excerpt = (
        disclosure.mode == "error_excerpt"
        and "orchestrator_wake" in disclosure.permitted_uses
        and raw_excerpt is not None
        and raw_excerpt[0] in disclosure.sources
        and lane_inc not in canary_suppressed_incarnations
    )
    dossier = dict(base)
    excerpt_included = False
    if include_excerpt and raw_excerpt is not None:
        source, text = raw_excerpt
        dossier["untrusted_error_excerpt"] = frame_untrusted_excerpt(
            text,
            source=source,
            max_bytes=disclosure.max_bytes,
            nonce_factory=nonce_factory,
        )
        excerpt_included = True

    dossier, serialized, excerpt_included = _scan_dossier_or_strip_excerpt(
        dossier=dossier,
        base=base,
        excerpt_included=excerpt_included,
        lane_inc=lane_inc,
        canary_scanner=canary_scanner,
        canary_suppressed_incarnations=canary_suppressed_incarnations,
        on_canary_hit=on_canary_hit,
    )
    if len(serialized) > MAX_INCIDENT_DOSSIER_BYTES:
        raise WorkflowSchemaError(
            "DOSSIER_TOO_LARGE",
            f"IncidentDossier exceeds {MAX_INCIDENT_DOSSIER_BYTES} bytes",
        )
    digest = hashlib.sha256(serialized).hexdigest()
    return dossier, serialized, digest, excerpt_included


def _assert_run_lease_active_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    grant_generation: int,
    now_wall_us: int,
    now_boot_us: int,
    current_boot_id: str,
) -> None:
    rev = conn.execute(
        "SELECT 1 FROM workflow_lease_revocations WHERE run_id = ?", (run_id,)
    ).fetchone()
    if rev is not None:
        raise WorkflowPolicyError("RUN_REVOKED", f"Run {run_id} has a revocation record")
    row = conn.execute(
        """
        SELECT status, grant_generation, lease_expires_at_us,
               lease_boottime_expires_at_us, lease_boot_id
          FROM workflow_runs
         WHERE run_id = ?
        """,
        (run_id,),
    ).fetchone()
    if row is None or str(row["status"]) != "running":
        raise WorkflowPolicyError("RUN_NOT_RUNNING", f"Run {run_id} is not running")
    if int(row["grant_generation"]) != grant_generation:
        raise WorkflowPolicyError("GRANT_GENERATION_MISMATCH", f"Stale grant generation for {run_id}")
    if int(row["lease_expires_at_us"]) <= now_wall_us:
        raise WorkflowPolicyError("LEASE_EXPIRED", f"Wall lease expired for {run_id}")
    boot_exp = row["lease_boottime_expires_at_us"]
    lease_boot = row["lease_boot_id"]
    if boot_exp is not None and (
        lease_boot != current_boot_id or int(boot_exp) <= now_boot_us
    ):
        raise WorkflowPolicyError("LEASE_BOOTTIME_EXPIRED", f"Boottime lease expired for {run_id}")


def _elapsed_event_us(
    row: Mapping[str, Any],
    *,
    now_wall_us: int,
    now_boot_us: int,
    current_boot_id: str,
) -> int:
    if str(row["boot_id"]) == current_boot_id:
        return max(0, now_boot_us - int(row["created_boot_us"]))
    return max(0, now_wall_us - int(row["created_at_us"]))


@dataclass(frozen=True, slots=True)
class _NudgeCapCounts:
    total_for_run: int
    addr_last_hour: int
    since_last_addr_us: int | None
    for_incident: int


_CONSECUTIVE_FAILURE_NOTICE_THRESHOLD = 3


def _sync_run_action_usage_in_tx(
    conn: sqlite3.Connection, *, run_id: str, usage_key: str, table: str
) -> None:
    count = int(
        conn.execute(
            f"SELECT COUNT(*) AS c FROM {table} WHERE run_id = ? AND status IN ('reserved', 'sent', 'uncertain')",
            (run_id,),
        ).fetchone()["c"]
    )
    row = conn.execute(
        "SELECT cumulative_usage_json FROM workflow_runs WHERE run_id = ?", (run_id,)
    ).fetchone()
    if row is None:
        return
    usage = json.loads(str(row["cumulative_usage_json"]))
    usage[usage_key] = count
    conn.execute(
        "UPDATE workflow_runs SET cumulative_usage_json = ? WHERE run_id = ?",
        (canonical_json_str(usage), run_id),
    )


def _consecutive_failed_streak(
    store: WorkflowStore,
    *,
    table: str,
    id_col: str,
    run_id: str,
    target_col: str,
    target_val: str,
) -> int:
    with store.read_conn() as conn:
        rows = conn.execute(
            f"""
            SELECT status FROM {table}
             WHERE run_id = ? AND {target_col} = ?
               AND status IN ('reserved', 'sent', 'uncertain', 'failed')
             ORDER BY created_at_us DESC, {id_col} DESC
             LIMIT ?
            """,
            (run_id, target_val, _CONSECUTIVE_FAILURE_NOTICE_THRESHOLD),
        ).fetchall()
    streak = 0
    for row in rows:
        if str(row["status"]) != "failed":
            break
        streak += 1
    return streak


def _query_nudge_cap_counts_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    sandbox_addr: str,
    incident_id: str,
    now_wall_us: int,
    now_boot_us: int,
    current_boot_id: str,
) -> _NudgeCapCounts:
    total = int(
        conn.execute(
            """
            SELECT COUNT(*) AS c FROM supervision_nudge_events
             WHERE run_id = ? AND status IN ('reserved', 'sent', 'uncertain')
            """,
            (run_id,),
        ).fetchone()["c"]
    )
    inc_count = int(
        conn.execute(
            """
            SELECT COUNT(*) AS c FROM supervision_nudge_events
             WHERE run_id = ? AND incident_id = ? AND status IN ('reserved', 'sent', 'uncertain')
            """,
            (run_id, incident_id),
        ).fetchone()["c"]
    )
    addr_rows = conn.execute(
        """
        SELECT status, boot_id, created_at_us, created_boot_us
          FROM supervision_nudge_events
         WHERE run_id = ? AND sandbox_addr = ?
           AND status IN ('reserved', 'sent', 'uncertain', 'failed')
        """,
        (run_id, sandbox_addr),
    ).fetchall()
    counted_elapsed: list[int] = []
    all_elapsed: list[int] = []
    for row in addr_rows:
        elapsed = _elapsed_event_us(
            row, now_wall_us=now_wall_us, now_boot_us=now_boot_us, current_boot_id=current_boot_id
        )
        all_elapsed.append(elapsed)
        if str(row["status"]) != "failed":
            counted_elapsed.append(elapsed)
    last_hour = sum(1 for elapsed in counted_elapsed if elapsed < _ONE_HOUR_US)
    min_elapsed = min(all_elapsed) if all_elapsed else None
    return _NudgeCapCounts(
        total_for_run=total,
        addr_last_hour=last_hour,
        since_last_addr_us=min_elapsed,
        for_incident=inc_count,
    )


def _prune_nudge_events_in_tx(
    conn: sqlite3.Connection, *, run_id: str, now_wall_us: int
) -> None:
    cutoff = max(0, now_wall_us - _DAY_US)
    conn.execute(
        """
        DELETE FROM supervision_nudge_events
         WHERE run_id = ?
           AND status NOT IN ('reserved', 'sent', 'uncertain')
           AND created_at_us < ?
           AND nudge_id NOT IN (
               SELECT nudge_id FROM supervision_nudge_events
                WHERE run_id = ?
                ORDER BY created_at_us DESC, nudge_id DESC
                LIMIT ?
           )
        """,
        (run_id, cutoff, run_id, MAX_NUDGE_HISTORY_PER_RUN),
    )


def _prune_wake_events_in_tx(
    conn: sqlite3.Connection, *, run_id: str, now_wall_us: int
) -> None:
    cutoff = max(0, now_wall_us - _DAY_US)
    conn.execute(
        """
        DELETE FROM supervision_orchestrator_wakes
         WHERE run_id = ?
           AND status NOT IN ('reserved', 'sent', 'uncertain')
           AND created_at_us < ?
           AND wake_id NOT IN (
               SELECT wake_id FROM supervision_orchestrator_wakes
                WHERE run_id = ?
                ORDER BY created_at_us DESC, wake_id DESC
                LIMIT ?
           )
        """,
        (run_id, cutoff, run_id, MAX_WAKE_HISTORY_PER_RUN),
    )


def _update_nudge_status(
    store: WorkflowStore,
    *,
    run_id: str,
    nudge_id: str,
    status: str,
    error_code: str | None = None,
) -> None:
    with store.write_tx() as conn:
        conn.execute(
            """
            UPDATE supervision_nudge_events
               SET status = ?, error_code = ?
             WHERE nudge_id = ?
            """,
            (status, error_code, nudge_id),
        )
        _sync_run_action_usage_in_tx(
            conn, run_id=run_id, usage_key="nudges_used", table="supervision_nudge_events"
        )


def _update_wake_status(
    store: WorkflowStore,
    *,
    run_id: str,
    wake_id: str,
    status: str,
    error_code: str | None = None,
) -> None:
    with store.write_tx() as conn:
        conn.execute(
            """
            UPDATE supervision_orchestrator_wakes
               SET status = ?, error_code = ?
             WHERE wake_id = ?
            """,
            (status, error_code, wake_id),
        )
        _sync_run_action_usage_in_tx(
            conn,
            run_id=run_id,
            usage_key="orchestrator_wakes_used",
            table="supervision_orchestrator_wakes",
        )


def _reserve_nudge_in_tx(
    store: WorkflowStore,
    *,
    plan: CompiledSupervisionPlan,
    run_id: str,
    grant_generation: int,
    snapshot: TrustedLaneMetrics,
    incident_id: str,
    template_id: str,
    thread_id: str,
    now_wall_us: int,
    now_boot_us: int,
    current_boot_id: str,
) -> tuple[str | None, str]:
    limits = plan.spec.limits
    with store.write_tx() as conn:
        _assert_run_lease_active_in_tx(
            conn,
            run_id=run_id,
            grant_generation=grant_generation,
            now_wall_us=now_wall_us,
            now_boot_us=now_boot_us,
            current_boot_id=current_boot_id,
        )
        counts = _query_nudge_cap_counts_in_tx(
            conn,
            run_id=run_id,
            sandbox_addr=snapshot.sandbox_addr,
            incident_id=incident_id,
            now_wall_us=now_wall_us,
            now_boot_us=now_boot_us,
            current_boot_id=current_boot_id,
        )
        if counts.total_for_run >= limits.max_total_nudges_per_run:
            return None, "nudge_run_cap_reached"
        if counts.addr_last_hour >= limits.max_nudges_per_target_per_hour:
            return None, "nudge_hourly_cap_reached"
        if (
            counts.since_last_addr_us is not None
            and counts.since_last_addr_us < limits.min_nudge_interval_s * 1_000_000
        ):
            return None, "nudge_deferred_min_interval"
        if counts.for_incident >= limits.max_nudges_per_incident:
            return None, "nudge_incident_cap_escalated"
        nudge_id = f"ndg_{secrets.token_hex(16)}"
        conn.execute(
            """
            INSERT INTO supervision_nudge_events (
                nudge_id, run_id, workflow_id, lane_key, sandbox_addr, incarnation_id,
                incident_id, template_id, thread_id, status, grant_generation,
                boot_id, created_at_us, created_boot_us, error_code
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?, ?, ?, NULL)
            """,
            (
                nudge_id,
                run_id,
                plan.workflow_id,
                snapshot.lane_key,
                snapshot.sandbox_addr,
                snapshot.incarnation_id,
                incident_id,
                template_id,
                thread_id,
                grant_generation,
                current_boot_id,
                now_wall_us,
                now_boot_us,
            ),
        )
        append_audit_log_in_tx(
            conn,
            actor="host:supervisor",
            action="supervision_nudge_reserved",
            target=snapshot.sandbox_addr,
            outcome="reserved",
            detail={
                "incident_id": incident_id,
                "nudge_id": nudge_id,
                "run_id": run_id,
                "template_id": template_id,
            },
            now_us=now_wall_us,
        )
        _sync_run_action_usage_in_tx(
            conn, run_id=run_id, usage_key="nudges_used", table="supervision_nudge_events"
        )
        _prune_nudge_events_in_tx(conn, run_id=run_id, now_wall_us=now_wall_us)
        return nudge_id, "reserved"


def execute_bounded_nudge(
    *,
    store: WorkflowStore,
    plan: CompiledSupervisionPlan,
    run_id: str,
    grant_generation: int,
    snapshot: TrustedLaneMetrics,
    template_id: str,
    nudge_port: WorkflowNudgePort,
    lease_port: WorkflowLeasePort,
    clock: ClockPort,
    verify_active_lease_fn: Callable[[], None],
    emit_tier_b_fn: Callable[[str, str, str, dict[str, Any]], str | None],
    thread_id: str = "main",
) -> tuple[str, str | None]:
    """Execute a live bounded nudge with three-state InputLease, durable reserve, and post-reserve fence."""
    verify_active_lease_fn()
    hl_state, _ = evaluate_human_lease_with_grace(
        lease_port,
        sandbox_addr=snapshot.sandbox_addr,
        incarnation_id=snapshot.incarnation_id,
        grace_s=plan.spec.limits.human_lease_release_grace_s,
        clock=clock,
    )
    if hl_state == "unavailable":
        item_id = emit_tier_b_fn(
            "advisory",
            "high",
            f"human_lease_check_unavailable:{snapshot.lane_key}",
            {"lane_key": snapshot.lane_key, "reason": "human_lease_check_unavailable"},
        )
        return "human_lease_check_unavailable", item_id
    if hl_state in ("active", "in_grace"):
        return f"nudge_deferred_{hl_state}", None
    if (
        template_id not in plan.spec.blind_check.allowed_template_ids
        or template_id not in plan.spec.templates
    ):
        return "nudge_refused_unknown_template", None

    now_wall_us, now_boot_us, current_boot_id = _clock_boot_sample(clock)
    incident_id = compute_nudge_incident_id(
        run_id, snapshot.sandbox_addr, snapshot.host_verified_progress_seq
    )
    nudge_id, status_or_reason = _reserve_nudge_in_tx(
        store,
        plan=plan,
        run_id=run_id,
        grant_generation=grant_generation,
        snapshot=snapshot,
        incident_id=incident_id,
        template_id=template_id,
        thread_id=thread_id,
        now_wall_us=now_wall_us,
        now_boot_us=now_boot_us,
        current_boot_id=current_boot_id,
    )
    if nudge_id is None:
        if status_or_reason == "nudge_deferred_min_interval":
            return status_or_reason, None
        item_id = emit_tier_b_fn(
            "stuck_lane_escalation",
            "high",
            f"{status_or_reason}:{snapshot.sandbox_addr}:{incident_id}",
            {"incident_id": incident_id, "reason": status_or_reason},
        )
        return status_or_reason, item_id

    # Post-reserve re-verification BEFORE port dispatch (S-P3-2 & S-P3-6)
    try:
        verify_active_lease_fn()
    except Exception:
        _update_nudge_status(
            store,
            run_id=run_id,
            nudge_id=nudge_id,
            status="cancelled_before_send",
            error_code="revoked_post_reserve",
        )
        return "nudge_cancelled_post_reserve", None
    post_hl, _ = evaluate_human_lease_with_grace(
        lease_port,
        sandbox_addr=snapshot.sandbox_addr,
        incarnation_id=snapshot.incarnation_id,
        grace_s=plan.spec.limits.human_lease_release_grace_s,
        clock=clock,
    )
    if post_hl != "inactive":
        _update_nudge_status(
            store,
            run_id=run_id,
            nudge_id=nudge_id,
            status="cancelled_before_send",
            error_code=f"human_lease_{post_hl}_post_reserve",
        )
        return "nudge_cancelled_post_reserve", None

    try:
        nudge_port.send_nudge(
            WorkflowNudgeRequest(
                nudge_id=nudge_id,
                run_id=run_id,
                workflow_id=plan.workflow_id,
                target_addr=snapshot.sandbox_addr,
                target_incarnation_id=snapshot.incarnation_id,
                thread_id=thread_id,
                template_id=template_id,
                body=plan.spec.templates[template_id],
                grant_generation=grant_generation,
            )
        )
    except DefiniteNudgeDeliveryFailure as exc:
        _update_nudge_status(
            store, run_id=run_id, nudge_id=nudge_id, status="failed", error_code=exc.code
        )
        streak = _consecutive_failed_streak(
            store,
            table="supervision_nudge_events",
            id_col="nudge_id",
            run_id=run_id,
            target_col="sandbox_addr",
            target_val=snapshot.sandbox_addr,
        )
        item_id: str | None = None
        if streak >= _CONSECUTIVE_FAILURE_NOTICE_THRESHOLD:
            item_id = emit_tier_b_fn(
                "advisory",
                "high",
                f"nudge_delivery_failing:{snapshot.sandbox_addr}",
                {"consecutive_failures": streak, "error_code": exc.code, "sandbox_addr": snapshot.sandbox_addr},
            )
        return "nudge_failed_definite", item_id
    except Exception:
        _update_nudge_status(
            store,
            run_id=run_id,
            nudge_id=nudge_id,
            status="uncertain",
            error_code="transport_uncertain",
        )
        return "nudge_uncertain", None

    _update_nudge_status(store, run_id=run_id, nudge_id=nudge_id, status="sent")
    return "nudged_lane", nudge_id


def _reserve_wake_in_tx(
    store: WorkflowStore,
    *,
    plan: CompiledSupervisionPlan,
    run_id: str,
    grant_generation: int,
    orchestrator_target: OrchestratorTarget,
    reason_code: str,
    snapshot: TrustedLaneMetrics,
    dossier_sha256: str,
    excerpt_included: bool,
    thread_id: str,
    now_wall_us: int,
    now_boot_us: int,
    current_boot_id: str,
) -> tuple[str | None, str]:
    limits = plan.spec.limits
    with store.write_tx() as conn:
        _assert_run_lease_active_in_tx(
            conn,
            run_id=run_id,
            grant_generation=grant_generation,
            now_wall_us=now_wall_us,
            now_boot_us=now_boot_us,
            current_boot_id=current_boot_id,
        )
        rows = conn.execute(
            """
            SELECT status, boot_id, created_at_us, created_boot_us
              FROM supervision_orchestrator_wakes
             WHERE run_id = ? AND status IN ('reserved', 'sent', 'uncertain', 'failed')
            """,
            (run_id,),
        ).fetchall()
        counted_rows = [row for row in rows if str(row["status"]) != "failed"]
        if len(counted_rows) >= limits.max_total_orchestrator_wakes_per_run:
            return None, "orchestrator_wake_run_cap_reached"
        counted_elapsed = [
            _elapsed_event_us(
                row,
                now_wall_us=now_wall_us,
                now_boot_us=now_boot_us,
                current_boot_id=current_boot_id,
            )
            for row in counted_rows
        ]
        all_elapsed = [
            _elapsed_event_us(
                row,
                now_wall_us=now_wall_us,
                now_boot_us=now_boot_us,
                current_boot_id=current_boot_id,
            )
            for row in rows
        ]
        last_hour = sum(1 for elapsed in counted_elapsed if elapsed < _ONE_HOUR_US)
        min_elapsed = min(all_elapsed) if all_elapsed else None
        if last_hour >= limits.max_orchestrator_wakes_per_hour:
            return None, "orchestrator_wake_hourly_cap_reached"
        if (
            min_elapsed is not None
            and min_elapsed < limits.min_orchestrator_wake_interval_s * 1_000_000
        ):
            return None, "wake_deferred_min_interval"
        wake_id = f"wke_{secrets.token_hex(16)}"
        conn.execute(
            """
            INSERT INTO supervision_orchestrator_wakes (
                wake_id, run_id, workflow_id, recipient_orchestrator_addr,
                recipient_orchestrator_incarnation_id, reason_code, lane_key,
                sandbox_addr, incarnation_id, snapshot_id, snapshot_sha256,
                dossier_sha256, excerpt_included, thread_id, status, grant_generation,
                boot_id, created_at_us, created_boot_us, error_code
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?, ?, ?, NULL)
            """,
            (
                wake_id,
                run_id,
                plan.workflow_id,
                orchestrator_target.orchestrator_addr,
                orchestrator_target.orchestrator_incarnation_id,
                reason_code,
                snapshot.lane_key,
                snapshot.sandbox_addr,
                snapshot.incarnation_id,
                f"snap_{snapshot.lane_key}_{snapshot.captured_wall_us}",
                snapshot.snapshot_sha256(),
                dossier_sha256,
                1 if excerpt_included else 0,
                thread_id,
                grant_generation,
                current_boot_id,
                now_wall_us,
                now_boot_us,
            ),
        )
        append_audit_log_in_tx(
            conn,
            actor="host:supervisor",
            action="supervision_orchestrator_wake_reserved",
            target=orchestrator_target.orchestrator_addr,
            outcome="reserved",
            detail={
                "dossier_sha256": dossier_sha256,
                "excerpt_included": excerpt_included,
                "reason_code": reason_code,
                "run_id": run_id,
                "wake_id": wake_id,
            },
            now_us=now_wall_us,
        )
        _sync_run_action_usage_in_tx(
            conn,
            run_id=run_id,
            usage_key="orchestrator_wakes_used",
            table="supervision_orchestrator_wakes",
        )
        _prune_wake_events_in_tx(conn, run_id=run_id, now_wall_us=now_wall_us)
        return wake_id, "reserved"


@dataclass(frozen=True, slots=True)
class OrchestratorWakeRuntime:
    """Bundled runtime ports and callbacks for execute_orchestrator_wake."""

    signal_port: OrchestratorSignalPort
    subtree_authorizer: OrchestratorSubtreeAuthorizerPort
    lease_port: WorkflowLeasePort
    canary_scanner: OverlapCanaryScannerPort
    canary_suppressed_incarnations: set[tuple[str, str]]
    clock: ClockPort
    verify_active_lease_fn: Callable[[], None]
    emit_tier_b_fn: Callable[[str, str, str, dict[str, Any]], str | None]


def _verify_wake_post_reserve(
    *,
    runtime: OrchestratorWakeRuntime,
    orchestrator_target: OrchestratorTarget,
    snapshot: TrustedLaneMetrics,
    grace_s: int,
) -> bool:
    try:
        runtime.verify_active_lease_fn()
    except Exception:
        return False
    post_hl, _ = evaluate_human_lease_with_grace(
        runtime.lease_port,
        sandbox_addr=snapshot.sandbox_addr,
        incarnation_id=snapshot.incarnation_id,
        grace_s=grace_s,
        clock=runtime.clock,
    )
    return post_hl == "inactive" and runtime.subtree_authorizer.verify_recipient_and_subtree(
        orchestrator_addr=orchestrator_target.orchestrator_addr,
        orchestrator_incarnation_id=orchestrator_target.orchestrator_incarnation_id,
        sandbox_addr=snapshot.sandbox_addr,
        incarnation_id=snapshot.incarnation_id,
    )


def execute_orchestrator_wake(
    *,
    store: WorkflowStore,
    plan: CompiledSupervisionPlan,
    run_id: str,
    grant_generation: int,
    orchestrator_target: OrchestratorTarget,
    allowed_signals: frozenset[str],
    snapshot: TrustedLaneMetrics,
    reason_code: str,
    raw_excerpt: tuple[str, str] | None,
    runtime: OrchestratorWakeRuntime,
    thread_id: str = "main",
) -> tuple[str, str | None]:
    """Execute a live recipient/subtree-verified, canary-scanned IncidentDossier orchestrator wake."""
    signal_port = runtime.signal_port
    subtree_authorizer = runtime.subtree_authorizer
    lease_port = runtime.lease_port
    canary_scanner = runtime.canary_scanner
    canary_suppressed_incarnations = runtime.canary_suppressed_incarnations
    clock = runtime.clock
    verify_active_lease_fn = runtime.verify_active_lease_fn
    emit_tier_b_fn = runtime.emit_tier_b_fn
    verify_active_lease_fn()
    if (
        reason_code not in allowed_signals
        or reason_code not in plan.spec.blind_check.allowed_reason_codes
    ):
        item_id = emit_tier_b_fn(
            "advisory",
            "normal",
            f"disallowed_orchestrator_signal:{snapshot.lane_key}:{reason_code}",
            {"reason_code": reason_code},
        )
        return "wake_downgraded_disallowed_signal", item_id
    if not subtree_authorizer.verify_recipient_and_subtree(
        orchestrator_addr=orchestrator_target.orchestrator_addr,
        orchestrator_incarnation_id=orchestrator_target.orchestrator_incarnation_id,
        sandbox_addr=snapshot.sandbox_addr,
        incarnation_id=snapshot.incarnation_id,
    ):
        item_id = emit_tier_b_fn(
            "advisory",
            "normal",
            f"wake_refused_recipient_or_subtree:{snapshot.lane_key}:{reason_code}",
            {
                "orchestrator_addr": orchestrator_target.orchestrator_addr,
                "reason_code": reason_code,
            },
        )
        return "wake_refused_recipient_or_subtree", item_id

    hl_state, _ = evaluate_human_lease_with_grace(
        lease_port,
        sandbox_addr=snapshot.sandbox_addr,
        incarnation_id=snapshot.incarnation_id,
        grace_s=plan.spec.limits.human_lease_release_grace_s,
        clock=clock,
    )
    if hl_state == "unavailable":
        item_id = emit_tier_b_fn(
            "advisory",
            "high",
            f"human_lease_check_unavailable:{snapshot.lane_key}",
            {"lane_key": snapshot.lane_key, "reason": "human_lease_check_unavailable"},
        )
        return "human_lease_check_unavailable", item_id
    if hl_state in ("active", "in_grace"):
        return f"wake_deferred_{hl_state}", None

    now_wall_us, now_boot_us, current_boot_id = _clock_boot_sample(clock)
    incident_id = compute_nudge_incident_id(
        run_id, snapshot.sandbox_addr, snapshot.host_verified_progress_seq
    )
    with store.read_conn() as rconn:
        nudge_count = int(
            rconn.execute(
                """
                SELECT COUNT(*) AS c FROM supervision_nudge_events
                 WHERE run_id = ? AND incident_id = ? AND status IN ('reserved', 'sent', 'uncertain')
                """,
                (run_id, incident_id),
            ).fetchone()["c"]
        )
    dossier_id = f"dos_{secrets.token_hex(12)}"
    _, dossier_bytes, dossier_sha256, excerpt_included = build_and_scan_incident_dossier(
        dossier_id=dossier_id,
        run_id=run_id,
        workflow_id=plan.workflow_id,
        reason_code=reason_code,
        orchestrator_target=orchestrator_target,
        snapshot=snapshot,
        nudge_count_for_incident=nudge_count,
        disclosure=plan.spec.excerpt_disclosure,
        raw_excerpt=raw_excerpt,
        canary_scanner=canary_scanner,
        canary_suppressed_incarnations=canary_suppressed_incarnations,
        now_wall_us=now_wall_us,
    )
    wake_id, status_or_reason = _reserve_wake_in_tx(
        store,
        plan=plan,
        run_id=run_id,
        grant_generation=grant_generation,
        orchestrator_target=orchestrator_target,
        reason_code=reason_code,
        snapshot=snapshot,
        dossier_sha256=dossier_sha256,
        excerpt_included=excerpt_included,
        thread_id=thread_id,
        now_wall_us=now_wall_us,
        now_boot_us=now_boot_us,
        current_boot_id=current_boot_id,
    )
    if wake_id is None:
        if status_or_reason == "wake_deferred_min_interval":
            return status_or_reason, None
        item_id = emit_tier_b_fn(
            "advisory",
            "high",
            f"{status_or_reason}:{run_id}:{reason_code}",
            {"reason": status_or_reason, "reason_code": reason_code},
        )
        return status_or_reason, item_id

    # Post-reserve re-verification BEFORE port dispatch
    if not _verify_wake_post_reserve(
        runtime=runtime,
        orchestrator_target=orchestrator_target,
        snapshot=snapshot,
        grace_s=plan.spec.limits.human_lease_release_grace_s,
    ):
        _update_wake_status(
            store,
            run_id=run_id,
            wake_id=wake_id,
            status="cancelled_before_send",
            error_code="post_reserve_fenced",
        )
        return "wake_cancelled_post_reserve", None

    try:
        signal_port.deliver_incident_dossier(
            OrchestratorWakeRequest(
                wake_id=wake_id,
                run_id=run_id,
                workflow_id=plan.workflow_id,
                recipient_orchestrator_addr=orchestrator_target.orchestrator_addr,
                recipient_orchestrator_incarnation_id=orchestrator_target.orchestrator_incarnation_id,
                thread_id=thread_id,
                reason_code=reason_code,
                dossier_json=dossier_bytes.decode("utf-8"),
                dossier_sha256=dossier_sha256,
                grant_generation=grant_generation,
            )
        )
    except DefiniteWakeDeliveryFailure as exc:
        _update_wake_status(
            store, run_id=run_id, wake_id=wake_id, status="failed", error_code=exc.code
        )
        streak = _consecutive_failed_streak(
            store,
            table="supervision_orchestrator_wakes",
            id_col="wake_id",
            run_id=run_id,
            target_col="recipient_orchestrator_addr",
            target_val=orchestrator_target.orchestrator_addr,
        )
        item_id: str | None = None
        if streak >= _CONSECUTIVE_FAILURE_NOTICE_THRESHOLD:
            item_id = emit_tier_b_fn(
                "advisory",
                "high",
                f"wake_delivery_failing:{orchestrator_target.orchestrator_addr}",
                {
                    "consecutive_failures": streak,
                    "error_code": exc.code,
                    "recipient_orchestrator_addr": orchestrator_target.orchestrator_addr,
                },
            )
        return "wake_failed_definite", item_id
    except Exception:
        _update_wake_status(
            store,
            run_id=run_id,
            wake_id=wake_id,
            status="uncertain",
            error_code="transport_uncertain",
        )
        return "wake_uncertain", None

    _update_wake_status(store, run_id=run_id, wake_id=wake_id, status="sent")
    return "woke_orchestrator", wake_id


@dataclass(frozen=True, slots=True)
class LocalFirstRevocationReport:
    run_id: str
    revoked_edge_ids: tuple[str, ...]
    revoked_signal_ids: tuple[str, ...]
    complete: bool
    errors: tuple[str, ...]
    incomplete_notice_item_id: str | None = None


def _record_incomplete_revocation(
    *,
    store: WorkflowStore,
    actor: Principal,
    run_id: str,
    reason: str,
    clock: ClockPort,
    now_wall_us: int | None,
    errors: list[str],
    emit_incomplete_notice_fn: Callable[[str, str, str, dict[str, Any]], str | None] | None,
) -> str | None:
    incomplete_item_id: str | None = None
    if emit_incomplete_notice_fn is not None:
        try:
            incomplete_item_id = emit_incomplete_notice_fn(
                "advisory",
                "high",
                f"incomplete_revocation:{run_id}",
                {"errors": errors, "reason": reason, "run_id": run_id},
            )
        except Exception as exc:
            errors.append(f"incomplete_notice_failed:{type(exc).__name__}")
    try:
        audit_ts = (
            now_wall_us if now_wall_us is not None else read_host_wall_us(clock, label="now_wall_us")
        )
        with store.write_tx() as conn:
            append_audit_log_in_tx(
                conn,
                actor=actor.identifier,
                action="supervision_revocation_incomplete",
                target=run_id,
                outcome="incomplete",
                detail={"errors": errors, "reason": reason, "run_id": run_id},
                now_us=audit_ts,
            )
    except Exception as exc:
        errors.append(f"audit_log_failed:{type(exc).__name__}")
    return incomplete_item_id


def revoke_supervision_run_local_first(
    *,
    store: WorkflowStore,
    actor: Principal,
    run_id: str,
    reason: str,
    lease_port: WorkflowLeasePort,
    clock: ClockPort,
    on_local_fence: Callable[[str], None],
    nudge_port: WorkflowNudgePort | None = None,
    signal_port: OrchestratorSignalPort | None = None,
    emit_incomplete_notice_fn: Callable[[str, str, str, dict[str, Any]], str | None] | None = None,
) -> LocalFirstRevocationReport:
    """prd_m2.md local-cancel-first revocation: mandatory local fence -> port cancels -> durable revoke."""
    validate_opaque_id(run_id, label="run_id")
    on_local_fence(run_id)
    errors: list[str] = []
    revoked_edges: list[str] = []
    revoked_signals: list[str] = []
    if nudge_port is not None:
        try:
            revoked_edges.extend(nudge_port.revoke_run_edges(run_id, reason=reason))
        except Exception as exc:
            errors.append(f"nudge_port_revoke_failed:{type(exc).__name__}")
    if signal_port is not None:
        try:
            revoked_signals.extend(signal_port.revoke_run_signals(run_id, reason=reason))
        except Exception as exc:
            errors.append(f"signal_port_revoke_failed:{type(exc).__name__}")

    try:
        lease_port.revoke_lease(actor, run_id, reason)
    except Exception as exc:
        errors.append(f"lease_port_revoke_failed:{type(exc).__name__}")
    now_wall_us: int | None = None
    try:
        now_wall_us = read_host_wall_us(clock, label="now_wall_us")
        with store.write_tx() as conn:
            revoke_run_in_tx(
                conn,
                run_id=run_id,
                actor_id=actor.identifier,
                reason=reason,
                now_us=now_wall_us,
            )
    except Exception as exc:
        errors.append(f"db_revoke_failed:{type(exc).__name__}")

    incomplete_item_id: str | None = None
    if errors:
        incomplete_item_id = _record_incomplete_revocation(
            store=store,
            actor=actor,
            run_id=run_id,
            reason=reason,
            clock=clock,
            now_wall_us=now_wall_us,
            errors=errors,
            emit_incomplete_notice_fn=emit_incomplete_notice_fn,
        )
    return LocalFirstRevocationReport(
        run_id=run_id,
        revoked_edge_ids=tuple(revoked_edges),
        revoked_signal_ids=tuple(revoked_signals),
        complete=not errors,
        errors=tuple(errors),
        incomplete_notice_item_id=incomplete_item_id,
    )


class InMemoryWorkflowNudgePort:
    """In-memory WorkflowNudgePort enforcing host-principal derivation and run revocation fencing."""

    def __init__(self) -> None:
        self.sent: list[WorkflowNudgeRequest] = []
        self.revoked_runs: set[str] = set()
        self.pending_by_run: dict[str, list[str]] = {}

    def send_nudge(self, request: WorkflowNudgeRequest) -> str:
        if request.run_id in self.revoked_runs:
            raise DefiniteNudgeDeliveryFailure("edge_revoked", f"Run {request.run_id} edges revoked")
        self.sent.append(request)
        return f"msg_{request.nudge_id}"

    def revoke_run_edges(self, run_id: str, reason: str = "workflow_lease_revoked") -> list[str]:
        del reason
        self.revoked_runs.add(run_id)
        return self.pending_by_run.pop(run_id, [f"edge_nudge_{run_id}"])


class InMemoryOrchestratorSignalPort:
    """In-memory OrchestratorSignalPort enforcing run revocation fencing."""

    def __init__(self) -> None:
        self.delivered: list[OrchestratorWakeRequest] = []
        self.revoked_runs: set[str] = set()
        self.pending_by_run: dict[str, list[str]] = {}

    def deliver_incident_dossier(self, request: OrchestratorWakeRequest) -> str:
        if request.run_id in self.revoked_runs:
            raise DefiniteWakeDeliveryFailure("edge_revoked", f"Run {request.run_id} signals revoked")
        self.delivered.append(request)
        return f"msg_{request.wake_id}"

    def revoke_run_signals(self, run_id: str, reason: str = "workflow_lease_revoked") -> list[str]:
        del reason
        self.revoked_runs.add(run_id)
        return self.pending_by_run.pop(run_id, [f"edge_wake_{run_id}"])


class InMemoryOrchestratorSubtreeAuthorizer:
    """In-memory live recipient incarnation and SubtreeBudget verifier."""

    def __init__(
        self,
        *,
        live_orchestrators: Mapping[str, str],
        subtrees: Mapping[str, frozenset[tuple[str, str]]],
    ) -> None:
        self._live_orchestrators = dict(live_orchestrators)
        self._subtrees = dict(subtrees)

    def verify_recipient_and_subtree(
        self,
        *,
        orchestrator_addr: str,
        orchestrator_incarnation_id: str,
        sandbox_addr: str,
        incarnation_id: str,
    ) -> bool:
        live_inc = self._live_orchestrators.get(orchestrator_addr)
        if live_inc is None or not hmac.compare_digest(live_inc, orchestrator_incarnation_id):
            return False
        allowed = self._subtrees.get(orchestrator_addr, frozenset())
        return (sandbox_addr, incarnation_id) in allowed


# Only pre-enqueue admission/policy/incarnation refusals map to Definite*Failure.
# CoordBackpressureError and DeadlockCycleError are intentionally excluded so they
# fail conservatively as 'uncertain' and remain charged against nudge/wake caps.
_PRE_ADMISSION_HUB_ERROR_NAMES: frozenset[str] = frozenset(
    {
        "AddressError",
        "CoordAuthError",
        "CoordPolicyError",
        "CoordValidationError",
        "IncarnationMismatchError",
        "RevokedError",
    }
)


def _is_definite_pre_admission_hub_error(exc: Exception) -> bool:
    """Return True ONLY for hub refusals proven to occur before enqueue commit."""
    return type(exc).__name__ in _PRE_ADMISSION_HUB_ERROR_NAMES


def _canonical_hub_dst(dst_addr: str) -> str:
    return dst_addr.strip()


class HubWorkflowCoordinationAdapter:
    """Concrete WorkflowNudgePort & OrchestratorSignalPort dispatching via oc_hub.send()."""

    def __init__(self, *, hub: Any, operator_principal: Any) -> None:
        self._hub = hub
        self._operator = operator_principal
        self._edge_pins: dict[tuple[str, str, str], tuple[str, int]] = {}

    def grant_workflow_edge(
        self,
        *,
        run_id: str,
        dst_addr: str,
        allowed_msg_kinds: tuple[str, ...],
        allowed_threads: tuple[str, ...] = ("main",),
        lease_request_id: str | None = None,
        hub_edge_generation: int = 1,
    ) -> tuple[str, int]:
        """Grant a workflow:<run_id> hub edge and record its (edge_id, hub_edge_generation) pin."""
        edge = self._hub.grant_edge(
            self._operator,
            src_actor=f"workflow:{run_id}",
            dst_addr=dst_addr,
            allowed_threads=allowed_threads,
            allowed_msg_kinds=allowed_msg_kinds,
            lease_request_id=lease_request_id,
            grant_generation=hub_edge_generation,
        )
        pin = (str(edge.edge_id), int(edge.grant_generation))
        canon_dst = _canonical_hub_dst(str(edge.dst_addr))
        for msg_kind in allowed_msg_kinds:
            self._edge_pins[(run_id, canon_dst, msg_kind)] = pin
        return pin

    def _resolve_expected_edge_pin(
        self,
        *,
        run_id: str,
        dst_addr: str,
        msg_kind: str,
        explicit_edge_id: str | None,
        explicit_generation: int | None,
    ) -> tuple[str | None, int | None, str | None]:
        pin = self._edge_pins.get((run_id, _canonical_hub_dst(dst_addr), msg_kind))
        if explicit_edge_id is not None and (
            pin is None or not hmac.compare_digest(pin[0], explicit_edge_id)
        ):
            return None, None, "HUB_EDGE_ID_MISMATCH"
        if pin is None:
            return None, None, "HUB_EDGE_NOT_PINNED"
        expected_edge_id = explicit_edge_id if explicit_edge_id is not None else pin[0]
        expected_gen = explicit_generation if explicit_generation is not None else pin[1]
        return expected_edge_id, expected_gen, None

    def _clear_run_edge_pins(self, run_id: str) -> None:
        for key in [k for k in self._edge_pins if k[0] == run_id]:
            del self._edge_pins[key]

    def _workflow_principal(self, run_id: str) -> Any:
        from oc_coord_contract import CoordRole, PrincipalCtx

        return PrincipalCtx(role=CoordRole.WORKFLOW, actor_id=run_id)

    def send_nudge(self, request: WorkflowNudgeRequest) -> str:
        expected_edge_id, expected_edge_gen, err_code = self._resolve_expected_edge_pin(
            run_id=request.run_id,
            dst_addr=request.target_addr,
            msg_kind="nudge",
            explicit_edge_id=request.hub_edge_id,
            explicit_generation=request.hub_edge_generation,
        )
        if err_code is not None:
            raise DefiniteNudgeDeliveryFailure(
                err_code,
                f"Hub edge pin check failed ({err_code}) for workflow:{request.run_id} -> {request.target_addr}",
            )
        caller = self._workflow_principal(request.run_id)
        try:
            res = self._hub.send(
                caller,
                target=request.target_addr,
                thread_id=request.thread_id,
                msg_kind="nudge",
                body_text=request.body,
                workflow_id=request.workflow_id,
                expected_dst_incarnation=request.target_incarnation_id,
                expected_grant_generation=expected_edge_gen,
                expected_edge_id=expected_edge_id,
            )
            return str(res["msg_id"])
        except Exception as exc:
            if _is_definite_pre_admission_hub_error(exc):
                raise DefiniteNudgeDeliveryFailure(type(exc).__name__, str(exc)) from exc
            raise

    def deliver_incident_dossier(self, request: OrchestratorWakeRequest) -> str:
        expected_edge_id, expected_edge_gen, err_code = self._resolve_expected_edge_pin(
            run_id=request.run_id,
            dst_addr=request.recipient_orchestrator_addr,
            msg_kind="incident_dossier",
            explicit_edge_id=request.hub_edge_id,
            explicit_generation=request.hub_edge_generation,
        )
        if err_code is not None:
            raise DefiniteWakeDeliveryFailure(
                err_code,
                f"Hub edge pin check failed ({err_code}) for workflow:{request.run_id} -> {request.recipient_orchestrator_addr}",
            )
        caller = self._workflow_principal(request.run_id)
        try:
            res = self._hub.send(
                caller,
                target=request.recipient_orchestrator_addr,
                thread_id=request.thread_id,
                msg_kind="incident_dossier",
                body_text=request.dossier_json,
                workflow_id=request.workflow_id,
                expected_dst_incarnation=request.recipient_orchestrator_incarnation_id,
                expected_grant_generation=expected_edge_gen,
                expected_edge_id=expected_edge_id,
            )
            return str(res["msg_id"])
        except Exception as exc:
            if _is_definite_pre_admission_hub_error(exc):
                raise DefiniteWakeDeliveryFailure(type(exc).__name__, str(exc)) from exc
            raise

    def revoke_run_edges(self, run_id: str, reason: str = "workflow_lease_revoked") -> list[str]:
        self._clear_run_edge_pins(run_id)
        return list(self._hub.revoke_workflow_edges(self._operator, run_id=run_id, reason=reason))

    def revoke_run_signals(self, run_id: str, reason: str = "workflow_lease_revoked") -> list[str]:
        return self.revoke_run_edges(run_id, reason=reason)
