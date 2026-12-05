"""Host-authoritative workflow queue, closed worker concurrency caps, and fail-closed blockers."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import json
import sqlite3
import time
from typing import Any, Literal
import uuid

from oc_workflow.canonical import (
    check_no_control_or_bidi,
    compute_run_parameters_digest,
    require_strict_bool,
    require_strict_int,
    validate_hex_sha256,
    validate_opaque_id,
    validate_run_parameters_wave1,
)
from oc_workflow.errors import (
    ERR_UNSUPPORTED_ROLE,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowPolicyError,
    WorkflowSchemaError,
)
from oc_workflow.ports import EffectiveTargetScope, OwnerRoleLiteral, Principal, Role
from oc_workflow.staging import degraded_marker_present_or_unsafe
from oc_workflow.statechart_v2 import (
    TaskInputsProvenance,
    parse_bound_target_worker,
    validate_worker_target_name,
    validate_workflow_id,
)
from oc_workflow.store import WorkflowStore, append_audit_log_in_tx, append_workflow_event_in_tx

MAX_ACTIVE_WORKFLOW_RUNS = 16
MAX_QUEUED_WORKFLOW_RUNS = 128
MAX_ORCHESTRATOR_QUEUED_RUNS = 64
DEFAULT_QUEUE_PRIORITY = 100
MAX_QUEUE_PRIORITY = 1000
MAX_BLOCKERS_PER_ENTRY = 16
MAX_BLOCKER_KEY_BYTES = 128
MAX_BLOCKER_SUMMARY_BYTES = 256

BlockerSource = Literal["manual", "workflow_run", "external_ref"]
ExternalSystem = Literal["none", "jira", "github", "linear"]
QueueStatus = Literal["queued", "blocked", "dispatched", "cancelled"]

VALID_BLOCKER_SOURCES: frozenset[str] = frozenset({"manual", "workflow_run", "external_ref"})
VALID_EXTERNAL_SYSTEMS: frozenset[str] = frozenset({"none", "jira", "github", "linear"})

_ERR_INVALID_QUEUE = "INVALID_QUEUE_REQUEST"
_ERR_UNKNOWN_WORKER = "UNKNOWN_WORKER_TARGET"
_ERR_QUEUE_BLOCKED = "WORKFLOW_QUEUE_ENTRY_BLOCKED"
_ERR_CONCURRENCY = "WORKER_CONCURRENCY_LIMIT_REACHED"
_ERR_NOT_FOUND = "QUEUE_ENTRY_NOT_FOUND"
_ERR_NOT_OWNER = "FORBIDDEN_NOT_OWNER"
_ERR_FORBIDDEN_RESOLVER = "FORBIDDEN_BLOCKER_RESOLVER"
_ERR_STALE_DIGEST = "STALE_QUEUE_PLAN_DIGEST"
_SQL_SELECT_QUEUE_ENTRY = "SELECT * FROM workflow_run_queue WHERE queue_id = ?"


@dataclass(frozen=True, slots=True)
class WorkflowBlocker:
    blocker_id: str
    source: BlockerSource
    summary: str
    created_by: str
    created_by_role: OwnerRoleLiteral
    external_system: ExternalSystem = "none"
    external_key: str = ""
    resolved: bool = False
    resolved_by: str | None = None
    resolved_at_us: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "blocker_id": self.blocker_id,
            "created_by": self.created_by,
            "created_by_role": self.created_by_role,
            "external_key": self.external_key,
            "external_system": self.external_system,
            "resolved": self.resolved,
            "resolved_at_us": self.resolved_at_us,
            "resolved_by": self.resolved_by,
            "source": self.source,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> WorkflowBlocker:
        return validate_blocker(
            cls(
                blocker_id=raw["blocker_id"],
                source=raw["source"],
                summary=raw["summary"],
                created_by=raw["created_by"],
                created_by_role=raw["created_by_role"],
                external_system=raw.get("external_system", "none"),
                external_key=raw.get("external_key", ""),
                resolved=raw.get("resolved", False),
                resolved_by=raw.get("resolved_by"),
                resolved_at_us=raw.get("resolved_at_us"),
            )
        )


@dataclass(frozen=True, slots=True)
class WorkerConcurrencyLimit:
    worker_target: str
    max_concurrent_runs: int
    max_concurrent_lanes: int
    max_supervision_runs: int
    updated_by: str
    updated_at_us: int


@dataclass(frozen=True, slots=True)
class QueueEntryView:
    queue_id: str
    workflow_id: str
    workflow_plan_digest: str
    spec_digest: str
    instance_name: str
    worker_target: str
    priority: int
    status: QueueStatus
    requested_by: str
    requested_by_role: OwnerRoleLiteral
    run_parameters: dict[str, str]
    run_parameters_digest: str
    blockers: tuple[WorkflowBlocker, ...]
    dispatched_run_id: str | None
    created_at_us: int
    updated_at_us: int

    @property
    def unresolved_blockers(self) -> tuple[WorkflowBlocker, ...]:
        return tuple(b for b in self.blockers if not b.resolved)

    @property
    def can_approve_and_start(self) -> bool:
        return self.status == "queued" and not self.unresolved_blockers

    @property
    def task_inputs_provenance(self) -> TaskInputsProvenance:
        return "operator_input" if self.requested_by_role == "operator" else "worker_derived"


def validate_blocker(blocker: WorkflowBlocker) -> WorkflowBlocker:
    """Strictly validate one WorkflowBlocker record before persisting."""
    validate_opaque_id(blocker.blocker_id, label="blocker_id")
    validate_opaque_id(blocker.created_by, label="created_by")
    if blocker.created_by_role not in ("operator", "orchestrator"):
        raise WorkflowSchemaError(_ERR_INVALID_QUEUE, "Invalid blocker created_by_role")
    if blocker.source not in VALID_BLOCKER_SOURCES:
        raise WorkflowSchemaError(_ERR_INVALID_QUEUE, f"Invalid blocker source {blocker.source!r}")
    if blocker.external_system not in VALID_EXTERNAL_SYSTEMS:
        raise WorkflowSchemaError(
            _ERR_INVALID_QUEUE, f"Invalid external_system {blocker.external_system!r}"
        )
    if blocker.source == "external_ref" and blocker.external_system == "none":
        raise WorkflowSchemaError(
            _ERR_INVALID_QUEUE, "external_ref blocker requires non-'none' external_system"
        )
    if blocker.source != "external_ref" and blocker.external_system != "none":
        raise WorkflowSchemaError(
            _ERR_INVALID_QUEUE, "Non-external_ref blocker must set external_system='none'"
        )
    if type(blocker.external_key) is not str:
        raise WorkflowSchemaError(_ERR_INVALID_QUEUE, "external_key must be str")
    check_no_control_or_bidi(blocker.external_key, label="external_key")
    if len(blocker.external_key.encode("utf-8")) > MAX_BLOCKER_KEY_BYTES:
        raise WorkflowSchemaError(_ERR_INVALID_QUEUE, "external_key exceeds 128 bytes")
    if type(blocker.summary) is not str or not blocker.summary.strip():
        raise WorkflowSchemaError(_ERR_INVALID_QUEUE, "blocker summary must be non-empty str")
    check_no_control_or_bidi(blocker.summary, label="blocker.summary")
    if len(blocker.summary.encode("utf-8")) > MAX_BLOCKER_SUMMARY_BYTES:
        raise WorkflowSchemaError(_ERR_INVALID_QUEUE, "blocker summary exceeds 256 bytes")
    require_strict_bool(blocker.resolved, label="blocker.resolved")
    return blocker


def _require_queue_actor(actor: Principal) -> OwnerRoleLiteral:
    if actor.role not in (Role.OPERATOR, Role.ORCHESTRATOR):
        raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "Queue action requires operator or orchestrator")
    validate_opaque_id(actor.identifier, label="identifier")
    return "operator" if actor.role == Role.OPERATOR else "orchestrator"


def _require_operator_actor(actor: Principal) -> None:
    if actor.role != Role.OPERATOR:
        raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "Operator role required")
    validate_opaque_id(actor.identifier, label="identifier")


def _row_to_entry_view(row: Mapping[str, Any]) -> QueueEntryView:
    raw_blockers = json.loads(row["blockers_json"])
    blockers = tuple(WorkflowBlocker.from_dict(item) for item in raw_blockers)
    return QueueEntryView(
        queue_id=str(row["queue_id"]),
        workflow_id=str(row["workflow_id"]),
        workflow_plan_digest=str(row["workflow_plan_digest"]),
        spec_digest=str(row["spec_digest"]),
        instance_name=str(row["instance_name"]),
        worker_target=str(row["worker_target"]),
        priority=int(row["priority"]),
        status=row["status"],
        requested_by=str(row["requested_by"]),
        requested_by_role=row["requested_by_role"],
        run_parameters=json.loads(row["run_parameters_json"]),
        run_parameters_digest=str(row["run_parameters_digest"]),
        blockers=blockers,
        dispatched_run_id=row["dispatched_run_id"],
        created_at_us=int(row["created_at_us"]),
        updated_at_us=int(row["updated_at_us"]),
    )


def _validate_worker_against_scope(
    worker_target: str, target_scope: EffectiveTargetScope
) -> None:
    if not target_scope.allow_remote_workers and worker_target != "workstation":
        raise WorkflowPolicyError(
            "REMOTE_WORKER_FORBIDDEN",
            "Remote worker_target requires allow_remote_workers=true",
        )
    if target_scope.target_selector == "bound_targets":
        for target in target_scope.bound_targets:
            resolved = parse_bound_target_worker(target)
            if resolved != worker_target:
                raise WorkflowPolicyError(
                    "WORKER_SCOPE_MISMATCH",
                    f"Bound target {target!r} resolves to {resolved!r} != {worker_target!r}",
                )


def _is_protected_blocker_for_orchestrator(blocker: WorkflowBlocker, actor_id: str) -> bool:
    return (
        not blocker.resolved
        and (
            blocker.created_by_role != "orchestrator"
            or blocker.created_by != actor_id
            or blocker.source == "external_ref"
        )
    )


def assert_instance_not_blocked_in_tx(
    conn: sqlite3.Connection,
    instance_name: str,
    *,
    starting_role: OwnerRoleLiteral | None = None,
) -> None:
    """Fail closed if an active blocked queue entry fences this start for instance_name."""
    row = conn.execute(
        "SELECT queue_id, blockers_json FROM workflow_run_queue WHERE instance_name = ? AND status = 'blocked'",
        (instance_name,),
    ).fetchone()
    if row is None:
        return
    if starting_role == "operator":
        blockers = tuple(WorkflowBlocker.from_dict(item) for item in json.loads(row["blockers_json"]))
        fences_operator = any(
            not b.resolved and (b.created_by_role == "operator" or b.source == "external_ref")
            for b in blockers
        )
        if not fences_operator:
            return
    raise WorkflowPolicyError(
        _ERR_QUEUE_BLOCKED,
        f"Instance {instance_name!r} has an active blocked queue entry ({row['queue_id']})",
    )


def assert_worker_capacity_in_tx(
    conn: sqlite3.Connection,
    *,
    worker_target: str,
    incoming_reserved_lanes: int,
    exclude_run_id: str | None = None,
) -> WorkerConcurrencyLimit:
    """Enforce closed worker registry and single-formula non-double-counting concurrency caps."""
    validate_worker_target_name(worker_target)
    require_strict_int(incoming_reserved_lanes, label="incoming_reserved_lanes", min_value=0, max_value=64)
    limit_row = conn.execute(
        """
        SELECT worker_target, max_concurrent_runs, max_concurrent_lanes,
               max_supervision_runs, updated_by, updated_at_us
        FROM workflow_worker_concurrency_limits
        WHERE worker_target = ?
        """,
        (worker_target,),
    ).fetchone()
    if limit_row is None:
        raise WorkflowPolicyError(
            _ERR_UNKNOWN_WORKER, f"Unregistered worker_target {worker_target!r}"
        )
    limit = WorkerConcurrencyLimit(
        worker_target=str(limit_row["worker_target"]),
        max_concurrent_runs=int(limit_row["max_concurrent_runs"]),
        max_concurrent_lanes=int(limit_row["max_concurrent_lanes"]),
        max_supervision_runs=int(limit_row["max_supervision_runs"]),
        updated_by=str(limit_row["updated_by"]),
        updated_at_us=int(limit_row["updated_at_us"]),
    )
    if exclude_run_id is not None:
        global_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM workflow_runs "
            "WHERE status IN ('admitted_staging', 'running', 'paused') AND run_id != ?",
            (exclude_run_id,),
        ).fetchone()
    else:
        global_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM workflow_runs WHERE status IN ('admitted_staging', 'running', 'paused')"
        ).fetchone()
    if int(global_row["cnt"]) >= MAX_ACTIVE_WORKFLOW_RUNS:
        raise WorkflowPolicyError(
            _ERR_CONCURRENCY,
            f"Global active workflow ceiling ({MAX_ACTIVE_WORKFLOW_RUNS}) reached",
        )
    if incoming_reserved_lanes == 0:
        sup_row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM workflow_worker_reservations r
            JOIN workflow_runs w ON w.run_id = r.run_id
            WHERE r.worker_target = ?
              AND r.reserved_lanes = 0
              AND w.status IN ('admitted_staging', 'running', 'paused')
              AND (? IS NULL OR r.run_id != ?)
            """,
            (worker_target, exclude_run_id, exclude_run_id),
        ).fetchone()
        if int(sup_row["cnt"]) + 1 > limit.max_supervision_runs:
            raise WorkflowPolicyError(
                _ERR_CONCURRENCY,
                f"Supervision run ceiling ({limit.max_supervision_runs}) reached on {worker_target!r}",
            )
        return limit

    cap_row = conn.execute(
        """
        SELECT COUNT(*) AS active_runs, COALESCE(SUM(r.reserved_lanes), 0) AS active_lanes
        FROM workflow_worker_reservations r
        JOIN workflow_runs w ON w.run_id = r.run_id
        WHERE r.worker_target = ?
          AND r.reserved_lanes > 0
          AND w.status IN ('admitted_staging', 'running', 'paused')
          AND (? IS NULL OR r.run_id != ?)
        """,
        (worker_target, exclude_run_id, exclude_run_id),
    ).fetchone()
    active_runs = int(cap_row["active_runs"])
    active_lanes = int(cap_row["active_lanes"])
    if active_runs + 1 > limit.max_concurrent_runs or (
        active_lanes + incoming_reserved_lanes > limit.max_concurrent_lanes
    ):
        raise WorkflowPolicyError(
            _ERR_CONCURRENCY,
            f"Worker {worker_target!r} concurrency cap reached "
            f"(runs={active_runs}/{limit.max_concurrent_runs}, "
            f"lanes={active_lanes}+{incoming_reserved_lanes}/{limit.max_concurrent_lanes})",
        )
    return limit


def reserve_worker_capacity_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    worker_target: str,
    reserved_lanes: int,
    created_at_us: int,
    exclude_run_id: str | None = None,
) -> WorkerConcurrencyLimit:
    """Atomically verify worker capacity and insert a workflow_worker_reservations row."""
    validate_opaque_id(run_id, label="run_id")
    limit = assert_worker_capacity_in_tx(
        conn,
        worker_target=worker_target,
        incoming_reserved_lanes=reserved_lanes,
        exclude_run_id=exclude_run_id,
    )
    conn.execute(
        """
        INSERT INTO workflow_worker_reservations (
            run_id, worker_target, reserved_lanes, created_at_us
        ) VALUES (?, ?, ?, ?)
        """,
        (run_id, worker_target, reserved_lanes, created_at_us),
    )
    return limit


def release_worker_reservation_in_tx(conn: sqlite3.Connection, *, run_id: str) -> int:
    """Release any worker reservation row when a run reaches a terminal status."""
    cur = conn.execute(
        "DELETE FROM workflow_worker_reservations WHERE run_id = ?",
        (run_id,),
    )
    return int(cur.rowcount)


def requeue_staging_failed_entry_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    reason: str,
    now_us: int,
) -> QueueEntryView | None:
    """Atomically requeue a dispatched entry whose run failed before leaving admitted_staging."""
    validate_opaque_id(run_id, label="run_id")
    require_strict_int(now_us, label="now_us", min_value=0)
    if (
        not isinstance(reason, str)
        or not reason.strip()
        or len(reason.encode("utf-8")) > MAX_BLOCKER_SUMMARY_BYTES
    ):
        raise WorkflowSchemaError(_ERR_INVALID_QUEUE, "reason must be a non-empty bounded string")
    check_no_control_or_bidi(reason, label="reason")
    row = conn.execute(
        """
        SELECT * FROM workflow_run_queue
         WHERE dispatched_run_id = ? AND status = 'dispatched'
        """,
        (run_id,),
    ).fetchone()
    if row is None:
        return None
    run_row = conn.execute(
        "SELECT status FROM workflow_runs WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    step_cnt = int(
        conn.execute(
            "SELECT COUNT(*) AS cnt FROM workflow_steps WHERE run_id = ?",
            (run_id,),
        ).fetchone()["cnt"]
    )
    lane_cnt = int(
        conn.execute(
            "SELECT COUNT(*) AS cnt FROM workflow_lane_state WHERE run_id = ?",
            (run_id,),
        ).fetchone()["cnt"]
    )
    if (
        run_row is None
        or str(run_row["status"]) not in ("admitted_staging", "failed")
        or step_cnt > 0
        or lane_cnt > 0
    ):
        raise WorkflowPolicyError(
            "RUN_LEFT_ADMITTED_STAGING",
            f"Run {run_id!r} cannot be staging-requeued after leaving admitted_staging",
        )
    entry = _row_to_entry_view(row)
    next_status: QueueStatus = "blocked" if entry.unresolved_blockers else "queued"
    conn.execute(
        """
        UPDATE workflow_run_queue
           SET status = ?, dispatched_run_id = NULL, updated_at_us = ?
         WHERE queue_id = ?
        """,
        (next_status, now_us, entry.queue_id),
    )
    payload = {
        "failed_run_id": run_id,
        "new_status": next_status,
        "queue_id": entry.queue_id,
        "reason": reason,
    }
    append_workflow_event_in_tx(
        conn,
        event_type="workflow.queue_entry_requeued_after_staging_failure",
        run_id=None,
        payload=payload,
        now_us=now_us,
    )
    append_audit_log_in_tx(
        conn,
        actor="host:workflow_queue",
        action="workflow.queue_entry_requeued_after_staging_failure",
        target=entry.queue_id,
        outcome="requeued",
        detail=payload,
        now_us=now_us,
    )
    updated_row = conn.execute(_SQL_SELECT_QUEUE_ENTRY, (entry.queue_id,)).fetchone()
    return _row_to_entry_view(updated_row)


class WorkflowQueueService:
    """SQLite-backed workflow queue with closed worker registry and fail-closed blockers."""

    def __init__(
        self,
        store: WorkflowStore,
        *,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self._store = store
        self._clock: Callable[[], int] = clock if clock is not None else (lambda: time.time_ns() // 1000)

    def _now_us(self, explicit_now_us: int | None = None) -> int:
        if explicit_now_us is None:
            return require_strict_int(self._clock(), label="now_us", min_value=0)
        return require_strict_int(explicit_now_us, label="now_us", min_value=0)

    def _require_not_degraded(self) -> None:
        if degraded_marker_present_or_unsafe(self._store.state_dir, ".coord_degraded"):
            raise WorkflowDegradedError(
                "DEGRADED_HALT_RECOVERY_REQUIRED",
                "Workflow queue halted while .coord_degraded marker is present or unsafe",
            )

    def set_worker_concurrency_limit(
        self,
        actor: Principal,
        *,
        worker_target: str,
        max_concurrent_runs: int,
        max_concurrent_lanes: int,
        max_supervision_runs: int = 4,
        now_us: int | None = None,
    ) -> WorkerConcurrencyLimit:
        _require_operator_actor(actor)
        self._require_not_degraded()
        ts = self._now_us(now_us)
        wt = validate_worker_target_name(worker_target)
        runs = require_strict_int(
            max_concurrent_runs, label="max_concurrent_runs", min_value=1, max_value=16
        )
        lanes = require_strict_int(
            max_concurrent_lanes, label="max_concurrent_lanes", min_value=1, max_value=64
        )
        sup_runs = require_strict_int(
            max_supervision_runs, label="max_supervision_runs", min_value=1, max_value=16
        )
        with self._store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO workflow_worker_concurrency_limits (
                    worker_target, max_concurrent_runs, max_concurrent_lanes,
                    max_supervision_runs, updated_by, updated_at_us
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(worker_target) DO UPDATE SET
                    max_concurrent_runs = excluded.max_concurrent_runs,
                    max_concurrent_lanes = excluded.max_concurrent_lanes,
                    max_supervision_runs = excluded.max_supervision_runs,
                    updated_by = excluded.updated_by,
                    updated_at_us = excluded.updated_at_us
                """,
                (wt, runs, lanes, sup_runs, actor.identifier, ts),
            )
            append_workflow_event_in_tx(
                conn,
                event_type="workflow.worker_limit_updated",
                run_id=None,
                payload={
                    "max_concurrent_lanes": lanes,
                    "max_concurrent_runs": runs,
                    "max_supervision_runs": sup_runs,
                    "updated_by": actor.identifier,
                    "worker_target": wt,
                },
                now_us=ts,
            )
        return WorkerConcurrencyLimit(
            worker_target=wt,
            max_concurrent_runs=runs,
            max_concurrent_lanes=lanes,
            max_supervision_runs=sup_runs,
            updated_by=actor.identifier,
            updated_at_us=ts,
        )

    def get_worker_concurrency_limit(self, worker_target: str) -> WorkerConcurrencyLimit | None:
        wt = validate_worker_target_name(worker_target)
        row = self._store.conn.execute(
            """
            SELECT worker_target, max_concurrent_runs, max_concurrent_lanes,
                   max_supervision_runs, updated_by, updated_at_us
            FROM workflow_worker_concurrency_limits
            WHERE worker_target = ?
            """,
            (wt,),
        ).fetchone()
        if row is None:
            return None
        return WorkerConcurrencyLimit(
            worker_target=str(row["worker_target"]),
            max_concurrent_runs=int(row["max_concurrent_runs"]),
            max_concurrent_lanes=int(row["max_concurrent_lanes"]),
            max_supervision_runs=int(row["max_supervision_runs"]),
            updated_by=str(row["updated_by"]),
            updated_at_us=int(row["updated_at_us"]),
        )

    def enqueue(
        self,
        actor: Principal,
        *,
        workflow_id: str,
        workflow_plan_digest: str,
        spec_digest: str,
        run_parameters: Mapping[str, Any],
        target_scope: EffectiveTargetScope,
        worker_target: str = "workstation",
        priority: int = DEFAULT_QUEUE_PRIORITY,
        blockers: Sequence[WorkflowBlocker] = (),
        queue_id: str | None = None,
        now_us: int | None = None,
    ) -> QueueEntryView:
        role_str = _require_queue_actor(actor)
        self._require_not_degraded()
        wf_id = validate_workflow_id(workflow_id)
        ts = self._now_us(None if role_str == "orchestrator" else now_us)
        wt = validate_worker_target_name(worker_target)
        _validate_worker_against_scope(wt, target_scope)
        plan_digest = validate_hex_sha256(workflow_plan_digest, label="workflow_plan_digest")
        sp_digest = validate_hex_sha256(spec_digest, label="spec_digest")
        clean_params = validate_run_parameters_wave1(run_parameters)
        params_digest = compute_run_parameters_digest(clean_params)
        prio = require_strict_int(
            priority, label="priority", min_value=0, max_value=MAX_QUEUE_PRIORITY
        )
        if role_str == "orchestrator" and prio > DEFAULT_QUEUE_PRIORITY:
            raise WorkflowPolicyError(
                "ORCHESTRATOR_PRIORITY_FORBIDDEN",
                f"Orchestrator priority cannot exceed default ({DEFAULT_QUEUE_PRIORITY})",
            )
        checked_blockers = self._validate_initial_blockers(blockers, actor=actor, role_str=role_str)
        qid = validate_opaque_id(queue_id or f"q_{uuid.uuid4().hex[:16]}", label="queue_id")
        status: QueueStatus = "blocked" if any(not b.resolved for b in checked_blockers) else "queued"
        blockers_json = json.dumps(
            [b.to_dict() for b in checked_blockers], separators=(",", ":"), sort_keys=True
        )
        params_json = json.dumps(clean_params, separators=(",", ":"), sort_keys=True)

        with self._store.write_tx() as conn:
            self._check_known_plan_snapshot_in_tx(
                conn, workflow_id=wf_id, plan_digest=plan_digest, spec_digest=sp_digest
            )
            self._check_worker_and_queue_capacity_in_tx(conn, worker_target=wt, role_str=role_str)
            try:
                conn.execute(
                    """
                    INSERT INTO workflow_run_queue (
                        queue_id, workflow_id, workflow_plan_digest, spec_digest,
                        instance_name, worker_target, priority, status,
                        requested_by, requested_by_role, run_parameters_json,
                        run_parameters_digest, blockers_json, dispatched_run_id,
                        created_at_us, updated_at_us
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                    """,
                    (
                        qid,
                        wf_id,
                        plan_digest,
                        sp_digest,
                        clean_params["instance_name"],
                        wt,
                        prio,
                        status,
                        actor.identifier,
                        role_str,
                        params_json,
                        params_digest,
                        blockers_json,
                        ts,
                        ts,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise WorkflowPolicyError(
                    "QUEUE_INSTANCE_DUPLICATE",
                    f"Active queue entry already exists for {clean_params['instance_name']!r}",
                ) from exc
            append_workflow_event_in_tx(
                conn,
                event_type="workflow.queue_enqueued",
                run_id=None,
                payload={
                    "blocker_count": len(checked_blockers),
                    "instance_name": clean_params["instance_name"],
                    "priority": prio,
                    "queue_id": qid,
                    "requested_by": actor.identifier,
                    "requested_by_role": role_str,
                    "status": status,
                    "worker_target": wt,
                    "workflow_id": wf_id,
                    "workflow_plan_digest": plan_digest,
                },
                now_us=ts,
            )
            row = conn.execute(
                _SQL_SELECT_QUEUE_ENTRY, (qid,)
            ).fetchone()
        return _row_to_entry_view(row)

    def _check_known_plan_snapshot_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        workflow_id: str,
        plan_digest: str,
        spec_digest: str,
    ) -> None:
        any_snap = conn.execute(
            "SELECT 1 FROM workflow_spec_snapshots WHERE workflow_id = ? LIMIT 1",
            (workflow_id,),
        ).fetchone()
        if any_snap is None:
            return
        match = conn.execute(
            """
            SELECT 1 FROM workflow_spec_snapshots
            WHERE workflow_id = ? AND workflow_plan_digest = ? AND spec_digest = ?
            """,
            (workflow_id, plan_digest, spec_digest),
        ).fetchone()
        if match is None:
            raise WorkflowPolicyError(
                _ERR_STALE_DIGEST,
                f"Unknown plan/spec digest for registered workflow {workflow_id!r}",
            )

    def _validate_initial_blockers(
        self,
        blockers: Sequence[WorkflowBlocker],
        *,
        actor: Principal,
        role_str: OwnerRoleLiteral,
    ) -> tuple[WorkflowBlocker, ...]:
        if len(blockers) > MAX_BLOCKERS_PER_ENTRY:
            raise WorkflowSchemaError(_ERR_INVALID_QUEUE, "Too many blockers on queue entry")
        seen: set[str] = set()
        out: list[WorkflowBlocker] = []
        for raw in blockers:
            normalized = WorkflowBlocker(
                blocker_id=raw.blocker_id,
                source=raw.source,
                summary=raw.summary,
                created_by=actor.identifier,
                created_by_role=role_str,
                external_system=raw.external_system,
                external_key=raw.external_key,
                resolved=raw.resolved,
                resolved_by=raw.resolved_by,
                resolved_at_us=raw.resolved_at_us,
            )
            validate_blocker(normalized)
            if normalized.blocker_id in seen:
                raise WorkflowSchemaError(
                    _ERR_INVALID_QUEUE, f"Duplicate blocker_id {normalized.blocker_id!r}"
                )
            seen.add(normalized.blocker_id)
            out.append(normalized)
        return tuple(out)

    def _check_worker_and_queue_capacity_in_tx(
        self, conn: sqlite3.Connection, *, worker_target: str, role_str: OwnerRoleLiteral
    ) -> None:
        w_row = conn.execute(
            "SELECT worker_target FROM workflow_worker_concurrency_limits WHERE worker_target = ?",
            (worker_target,),
        ).fetchone()
        if w_row is None:
            raise WorkflowPolicyError(
                _ERR_UNKNOWN_WORKER, f"Unregistered worker_target {worker_target!r}"
            )
        total = int(
            conn.execute(
                "SELECT COUNT(*) AS cnt FROM workflow_run_queue WHERE status IN ('queued', 'blocked')"
            ).fetchone()["cnt"]
        )
        if total >= MAX_QUEUED_WORKFLOW_RUNS:
            raise WorkflowPolicyError(
                "QUEUE_CAPACITY_EXCEEDED",
                f"Workflow queue reached maximum capacity ({MAX_QUEUED_WORKFLOW_RUNS})",
            )
        if role_str == "orchestrator":
            orch = int(
                conn.execute(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM workflow_run_queue
                    WHERE status IN ('queued', 'blocked') AND requested_by_role = 'orchestrator'
                    """
                ).fetchone()["cnt"]
            )
            if orch >= MAX_ORCHESTRATOR_QUEUED_RUNS:
                raise WorkflowPolicyError(
                    "QUEUE_CAPACITY_EXCEEDED",
                    f"Orchestrator queue share ceiling ({MAX_ORCHESTRATOR_QUEUED_RUNS}) reached",
                )

    def get_entry(self, queue_id: str) -> QueueEntryView | None:
        row = self._store.conn.execute(
            _SQL_SELECT_QUEUE_ENTRY, (queue_id,)
        ).fetchone()
        return _row_to_entry_view(row) if row is not None else None

    def list_entries(self, *, worker_target: str | None = None) -> tuple[QueueEntryView, ...]:
        if worker_target is not None:
            wt = validate_worker_target_name(worker_target)
            rows = self._store.conn.execute(
                """
                SELECT * FROM workflow_run_queue
                WHERE worker_target = ?
                ORDER BY priority DESC, created_at_us ASC, queue_id ASC
                """,
                (wt,),
            ).fetchall()
        else:
            rows = self._store.conn.execute(
                """
                SELECT * FROM workflow_run_queue
                ORDER BY priority DESC, created_at_us ASC, queue_id ASC
                """
            ).fetchall()
        return tuple(_row_to_entry_view(r) for r in rows)

    def _load_mutable_entry_in_tx(
        self, conn: sqlite3.Connection, *, queue_id: str, actor: Principal, role_str: OwnerRoleLiteral
    ) -> QueueEntryView:
        row = conn.execute(
            _SQL_SELECT_QUEUE_ENTRY, (queue_id,)
        ).fetchone()
        if row is None:
            raise WorkflowPolicyError(_ERR_NOT_FOUND, f"Queue entry {queue_id!r} not found")
        entry = _row_to_entry_view(row)
        if entry.status not in ("queued", "blocked"):
            raise WorkflowPolicyError(
                "QUEUE_ENTRY_NOT_MUTABLE",
                f"Queue entry {queue_id!r} is in terminal status {entry.status!r}",
            )
        if role_str == "orchestrator" and (
            entry.requested_by_role != "orchestrator" or entry.requested_by != actor.identifier
        ):
            raise WorkflowAuthError(
                _ERR_NOT_OWNER, f"Orchestrator does not own queue entry {queue_id!r}"
            )
        return entry

    def add_blocker(
        self,
        actor: Principal,
        *,
        queue_id: str,
        blocker_id: str,
        source: BlockerSource,
        summary: str,
        external_system: ExternalSystem = "none",
        external_key: str = "",
        now_us: int | None = None,
    ) -> QueueEntryView:
        role_str = _require_queue_actor(actor)
        self._require_not_degraded()
        ts = self._now_us(now_us)
        blocker = validate_blocker(
            WorkflowBlocker(
                blocker_id=blocker_id,
                source=source,
                summary=summary,
                created_by=actor.identifier,
                created_by_role=role_str,
                external_system=external_system,
                external_key=external_key,
                resolved=False,
            )
        )
        with self._store.write_tx() as conn:
            entry = self._load_mutable_entry_in_tx(
                conn, queue_id=queue_id, actor=actor, role_str=role_str
            )
            if len(entry.blockers) >= MAX_BLOCKERS_PER_ENTRY:
                raise WorkflowSchemaError(_ERR_INVALID_QUEUE, "Max blockers reached on entry")
            if any(b.blocker_id == blocker.blocker_id for b in entry.blockers):
                raise WorkflowSchemaError(
                    _ERR_INVALID_QUEUE, f"Duplicate blocker_id {blocker.blocker_id!r}"
                )
            updated_blockers = [*entry.blockers, blocker]
            blockers_json = json.dumps(
                [b.to_dict() for b in updated_blockers], separators=(",", ":"), sort_keys=True
            )
            conn.execute(
                """
                UPDATE workflow_run_queue
                SET status = 'blocked', blockers_json = ?, updated_at_us = ?
                WHERE queue_id = ?
                """,
                (blockers_json, ts, queue_id),
            )
            append_workflow_event_in_tx(
                conn,
                event_type="workflow.queue_blocker_added",
                run_id=None,
                payload={
                    "blocker_id": blocker.blocker_id,
                    "created_by": actor.identifier,
                    "created_by_role": role_str,
                    "external_key": blocker.external_key,
                    "external_system": blocker.external_system,
                    "queue_id": queue_id,
                    "source": blocker.source,
                },
                now_us=ts,
            )
            row = conn.execute(
                _SQL_SELECT_QUEUE_ENTRY, (queue_id,)
            ).fetchone()
        return _row_to_entry_view(row)

    def resolve_blocker(
        self,
        actor: Principal,
        *,
        queue_id: str,
        blocker_id: str,
        now_us: int | None = None,
    ) -> QueueEntryView:
        role_str = _require_queue_actor(actor)
        self._require_not_degraded()
        ts = self._now_us(now_us)
        with self._store.write_tx() as conn:
            entry = self._load_mutable_entry_in_tx(
                conn, queue_id=queue_id, actor=actor, role_str=role_str
            )
            updated: list[WorkflowBlocker] = []
            found = False
            for b in entry.blockers:
                if b.blocker_id != blocker_id:
                    updated.append(b)
                    continue
                found = True
                if role_str == "orchestrator" and _is_protected_blocker_for_orchestrator(
                    b, actor.identifier
                ):
                    raise WorkflowAuthError(
                        _ERR_FORBIDDEN_RESOLVER,
                        f"Orchestrator cannot resolve operator or external_ref blocker {blocker_id!r}",
                    )
                updated.append(
                    WorkflowBlocker(
                        blocker_id=b.blocker_id,
                        source=b.source,
                        summary=b.summary,
                        created_by=b.created_by,
                        created_by_role=b.created_by_role,
                        external_system=b.external_system,
                        external_key=b.external_key,
                        resolved=True,
                        resolved_by=actor.identifier,
                        resolved_at_us=ts,
                    )
                )
            if not found:
                raise WorkflowPolicyError(
                    "BLOCKER_NOT_FOUND", f"Blocker {blocker_id!r} not found on {queue_id!r}"
                )
            new_status: QueueStatus = (
                "blocked" if any(not b.resolved for b in updated) else "queued"
            )
            blockers_json = json.dumps(
                [b.to_dict() for b in updated], separators=(",", ":"), sort_keys=True
            )
            conn.execute(
                """
                UPDATE workflow_run_queue
                SET status = ?, blockers_json = ?, updated_at_us = ?
                WHERE queue_id = ?
                """,
                (new_status, blockers_json, ts, queue_id),
            )
            append_workflow_event_in_tx(
                conn,
                event_type="workflow.queue_blocker_resolved",
                run_id=None,
                payload={
                    "blocker_id": blocker_id,
                    "new_status": new_status,
                    "queue_id": queue_id,
                    "resolved_by": actor.identifier,
                },
                now_us=ts,
            )
            row = conn.execute(
                _SQL_SELECT_QUEUE_ENTRY, (queue_id,)
            ).fetchone()
        return _row_to_entry_view(row)

    def cancel(
        self,
        actor: Principal,
        *,
        queue_id: str,
        now_us: int | None = None,
    ) -> QueueEntryView:
        role_str = _require_queue_actor(actor)
        self._require_not_degraded()
        ts = self._now_us(now_us)
        with self._store.write_tx() as conn:
            entry = self._load_mutable_entry_in_tx(
                conn, queue_id=queue_id, actor=actor, role_str=role_str
            )
            if role_str == "orchestrator" and any(
                _is_protected_blocker_for_orchestrator(b, actor.identifier) for b in entry.blockers
            ):
                raise WorkflowAuthError(
                    _ERR_FORBIDDEN_RESOLVER,
                    f"Orchestrator cannot cancel queue entry {queue_id!r} holding an operator or external_ref blocker",
                )
            conn.execute(
                "UPDATE workflow_run_queue SET status = 'cancelled', updated_at_us = ? WHERE queue_id = ?",
                (ts, queue_id),
            )
            append_workflow_event_in_tx(
                conn,
                event_type="workflow.queue_cancelled",
                run_id=None,
                payload={"cancelled_by": actor.identifier, "queue_id": queue_id},
                now_us=ts,
            )
            row = conn.execute(
                _SQL_SELECT_QUEUE_ENTRY, (queue_id,)
            ).fetchone()
        return _row_to_entry_view(row)

    def _promote_entry_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        actor: Principal,
        queue_id: str,
        expected_digest: str,
        run_id: str,
        incoming_reserved_lanes: int,
        ts: int,
    ) -> QueueEntryView:
        row = conn.execute(_SQL_SELECT_QUEUE_ENTRY, (queue_id,)).fetchone()
        if row is None:
            raise WorkflowPolicyError(_ERR_NOT_FOUND, f"Queue entry {queue_id!r} not found")
        entry = _row_to_entry_view(row)
        if not entry.can_approve_and_start:
            raise WorkflowPolicyError(
                _ERR_QUEUE_BLOCKED,
                f"Queue entry {queue_id!r} cannot be promoted (status={entry.status!r}, "
                f"unresolved_blockers={len(entry.unresolved_blockers)})",
            )
        if entry.workflow_plan_digest != expected_digest:
            raise WorkflowPolicyError(
                _ERR_STALE_DIGEST,
                f"Queue entry {queue_id!r} plan digest is stale",
            )
        run_row = conn.execute(
            "SELECT status FROM workflow_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        if run_row is not None and str(run_row["status"]) in ("admitted_staging", "running", "paused"):
            reserve_worker_capacity_in_tx(
                conn,
                run_id=run_id,
                worker_target=entry.worker_target,
                reserved_lanes=incoming_reserved_lanes,
                created_at_us=ts,
                exclude_run_id=run_id,
            )
        else:
            assert_worker_capacity_in_tx(
                conn,
                worker_target=entry.worker_target,
                incoming_reserved_lanes=incoming_reserved_lanes,
            )
        conn.execute(
            """
            UPDATE workflow_run_queue
            SET status = 'dispatched', dispatched_run_id = ?, updated_at_us = ?
            WHERE queue_id = ?
            """,
            (run_id, ts, queue_id),
        )
        append_workflow_event_in_tx(
            conn,
            event_type="workflow.queue_dispatched",
            run_id=None,
            payload={
                "dispatched_by": actor.identifier,
                "dispatched_run_id": run_id,
                "queue_id": queue_id,
                "task_inputs_provenance": entry.task_inputs_provenance,
                "worker_target": entry.worker_target,
            },
            now_us=ts,
        )
        updated_row = conn.execute(_SQL_SELECT_QUEUE_ENTRY, (queue_id,)).fetchone()
        return _row_to_entry_view(updated_row)

    def promote_entry_for_run(
        self,
        actor: Principal,
        *,
        queue_id: str,
        approved_workflow_plan_digest: str,
        run_id: str,
        incoming_reserved_lanes: int,
        now_us: int | None = None,
    ) -> QueueEntryView:
        """Promote one queued entry for Tier-A lease dispatch after blocker, digest, and capacity checks."""
        _require_operator_actor(actor)
        self._require_not_degraded()
        ts = self._now_us(now_us)
        expected_digest = validate_hex_sha256(
            approved_workflow_plan_digest, label="approved_workflow_plan_digest"
        )
        validate_opaque_id(run_id, label="run_id")
        with self._store.write_tx() as conn:
            return self._promote_entry_in_tx(
                conn,
                actor=actor,
                queue_id=queue_id,
                expected_digest=expected_digest,
                run_id=run_id,
                incoming_reserved_lanes=incoming_reserved_lanes,
                ts=ts,
            )

    def requeue_dispatched_entry(
        self,
        actor: Principal,
        *,
        queue_id: str,
        run_id: str,
        now_us: int | None = None,
    ) -> QueueEntryView:
        """Return a dispatched queue entry back to queued/blocked if its run never started."""
        _require_operator_actor(actor)
        self._require_not_degraded()
        ts = self._now_us(now_us)
        validate_opaque_id(run_id, label="run_id")
        with self._store.write_tx() as conn:
            row = conn.execute(_SQL_SELECT_QUEUE_ENTRY, (queue_id,)).fetchone()
            if row is None:
                raise WorkflowPolicyError(_ERR_NOT_FOUND, f"Queue entry {queue_id!r} not found")
            entry = _row_to_entry_view(row)
            if entry.status != "dispatched" or entry.dispatched_run_id != run_id:
                raise WorkflowPolicyError(
                    "QUEUE_ENTRY_NOT_DISPATCHED",
                    f"Queue entry {queue_id!r} is not dispatched for run {run_id!r}",
                )
            existing_run = conn.execute(
                "SELECT 1 FROM workflow_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if existing_run is not None:
                raise WorkflowPolicyError(
                    "DISPATCHED_RUN_ALREADY_STARTED",
                    f"Run {run_id!r} already exists in workflow_runs; cannot requeue {queue_id!r}",
                )
            next_status: QueueStatus = "blocked" if entry.unresolved_blockers else "queued"
            conn.execute(
                """
                UPDATE workflow_run_queue
                SET status = ?, dispatched_run_id = NULL, updated_at_us = ?
                WHERE queue_id = ?
                """,
                (next_status, ts, queue_id),
            )
            append_workflow_event_in_tx(
                conn,
                event_type="workflow.queue_requeued",
                run_id=None,
                payload={
                    "new_status": next_status,
                    "queue_id": queue_id,
                    "requeued_by": actor.identifier,
                    "unstarted_run_id": run_id,
                },
                now_us=ts,
            )
            updated_row = conn.execute(_SQL_SELECT_QUEUE_ENTRY, (queue_id,)).fetchone()
        return _row_to_entry_view(updated_row)

    def claim_next_dispatchable(
        self,
        actor: Principal,
        *,
        worker_target: str,
        approved_workflow_plan_digest: str,
        run_id: str,
        incoming_reserved_lanes: int,
        now_us: int | None = None,
    ) -> QueueEntryView | None:
        """Atomically select and promote highest-priority unblocked approved entry on worker_target."""
        _require_operator_actor(actor)
        self._require_not_degraded()
        ts = self._now_us(now_us)
        wt = validate_worker_target_name(worker_target)
        expected_digest = validate_hex_sha256(
            approved_workflow_plan_digest, label="approved_workflow_plan_digest"
        )
        validate_opaque_id(run_id, label="run_id")
        with self._store.write_tx() as conn:
            row = conn.execute(
                """
                SELECT queue_id FROM workflow_run_queue
                WHERE worker_target = ? AND status = 'queued' AND workflow_plan_digest = ?
                ORDER BY priority DESC, created_at_us ASC, queue_id ASC
                LIMIT 1
                """,
                (wt, expected_digest),
            ).fetchone()
            if row is None:
                return None
            return self._promote_entry_in_tx(
                conn,
                actor=actor,
                queue_id=str(row["queue_id"]),
                expected_digest=expected_digest,
                run_id=run_id,
                incoming_reserved_lanes=incoming_reserved_lanes,
                ts=ts,
            )
