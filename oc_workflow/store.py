"""Hardened host SQLite store, Wave 1 canonical DDL, and transactional log primitives."""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
import hmac
import math
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time
from typing import Any, Literal, Self
from urllib.parse import quote

from oc_workflow.canonical import (
    AUDIT_GENESIS_HASH,
    WORKFLOW_EVENT_HASH_DOMAIN,
    canonical_audit_json,
    canonical_json_str,
    check_no_control_or_bidi,
    compute_audit_hash,
    domain_sha256,
    require_strict_int,
)
from oc_workflow.errors import WorkflowSchemaError, WorkflowStoreError
from oc_workflow.ports import WorkflowLeasePort
from oc_workflow.staging import open_trusted_dir_nofollow

DEFAULT_DB_FILENAME = "registry.sqlite"
DEFAULT_BUSY_TIMEOUT_MS = 5000
_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
_VALID_SUPERSEDE_STATUSES = frozenset({"superseded", "expired"})
_TERMINAL_NON_REVOKED_RUN_STATUSES = frozenset({"completed", "failed", "cancelled"})
_ERR_UNSAFE_DB_FILE = "UNSAFE_DB_FILE"
_ERR_UNSAFE_SQLITE_PRAGMA = "UNSAFE_SQLITE_PRAGMA"
_ERR_UNSAFE_SQLITE_SCHEMA = "UNSAFE_SQLITE_SCHEMA"
_ERR_AUDIT_CHAIN_BROKEN = "AUDIT_CHAIN_BROKEN"
_ERR_EVENT_CHAIN_BROKEN = "EVENT_CHAIN_BROKEN"
_ERR_SUPERVISOR_META_MISSING = "SUPERVISOR_META_MISSING"
_MSG_SUPERVISOR_META_MISSING = "supervisor_meta row 1 missing"

WORKFLOW_STRICT_TABLES: frozenset[str] = frozenset(
    {
        "supervisor_meta",
        "workflow_spec_snapshots",
        "workflow_generation_seq",
        "workflow_runs",
        "workflow_lane_state",
        "workflow_steps",
        "step_idempotency_keys",
        "step_reconciliations",
        "workflow_event_log",
        "workflow_awakeables",
        "workflow_lane_leases",
        "workflow_observer_subscriptions",
        "workflow_timers",
        "workflow_resume_batch_cards",
        "human_inbox_seq",
        "human_inbox_items",
    }
)

REQUIRED_STORE_TABLES: frozenset[str] = WORKFLOW_STRICT_TABLES | frozenset({"audit_log"})

_DDL_STATEMENTS: tuple[str, ...] = (
    # Compatible shared audit_log table (matches oc_registry.py byte-for-byte)
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        outcome TEXT NOT NULL,
        detail_json TEXT NOT NULL,
        created_at REAL NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    )
    """,
    # 0. Supervisor epoch & hash-chain head metadata
    """
    CREATE TABLE IF NOT EXISTS supervisor_meta (
        id             INTEGER PRIMARY KEY CHECK (id = 1),
        journal_id     TEXT NOT NULL,
        current_epoch  INTEGER NOT NULL CHECK (current_epoch >= 1),
        last_event_seq INTEGER NOT NULL CHECK (last_event_seq >= 0),
        head_hash      TEXT NOT NULL CHECK (length(head_hash) = 64),
        dirty_shutdown INTEGER NOT NULL CHECK (dirty_shutdown IN (0, 1)),
        updated_at_us  INTEGER NOT NULL CHECK (updated_at_us >= 0)
    ) STRICT
    """,
    # 1. Immutable compiled workflow snapshots
    """
    CREATE TABLE IF NOT EXISTS workflow_spec_snapshots (
        workflow_plan_digest TEXT PRIMARY KEY CHECK (length(workflow_plan_digest) = 64),
        spec_digest          TEXT NOT NULL CHECK (length(spec_digest) = 64),
        workflow_id          TEXT NOT NULL,
        workflow_rev         INTEGER NOT NULL CHECK (workflow_rev >= 1),
        semantics_version    TEXT NOT NULL,
        route_kind           TEXT NOT NULL CHECK (route_kind IN ('synthetic', 'live')),
        source_provenance    TEXT NOT NULL CHECK (source_provenance IN ('built-in', 'operator-authored', 'proposed-by-o', 'operator-edited')),
        plan_json            TEXT NOT NULL,
        created_at_us        INTEGER NOT NULL CHECK (created_at_us >= 0)
    ) STRICT
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_workflow_spec_snapshots_spec_digest
        ON workflow_spec_snapshots(spec_digest)
    """,
    # 2. Durable monotonic grant_generation allocator
    """
    CREATE TABLE IF NOT EXISTS workflow_generation_seq (
        id              INTEGER PRIMARY KEY CHECK (id = 1),
        next_generation INTEGER NOT NULL CHECK (next_generation >= 1)
    ) STRICT
    """,
    "INSERT OR IGNORE INTO workflow_generation_seq (id, next_generation) VALUES (1, 1)",
    # 3. Authoritative workflow run rows
    """
    CREATE TABLE IF NOT EXISTS workflow_runs (
        run_id                      TEXT PRIMARY KEY,
        workflow_id                 TEXT NOT NULL,
        spec_digest                 TEXT NOT NULL CHECK (length(spec_digest) = 64),
        workflow_plan_digest        TEXT NOT NULL REFERENCES workflow_spec_snapshots(workflow_plan_digest),
        instance_name               TEXT NOT NULL,
        mode                        TEXT NOT NULL CHECK (mode IN ('statechart', 'fleet_supervisor')),
        route_kind                  TEXT NOT NULL CHECK (route_kind IN ('synthetic', 'live')),
        semantics_version           TEXT NOT NULL,
        status                      TEXT NOT NULL CHECK (status IN ('admitted_staging', 'running', 'paused', 'completed', 'failed', 'cancelled', 'revoked')),
        pause_reasons_json          TEXT NOT NULL DEFAULT '[]',
        autonomy                    TEXT NOT NULL CHECK (autonomy IN ('observe_only', 'nudge_bounded', 'orchestrator_signal')),
        is_exclusive                INTEGER NOT NULL CHECK (is_exclusive IN (0, 1)),
        state_version               INTEGER NOT NULL DEFAULT 1 CHECK (state_version >= 1),
        state_json                  TEXT NOT NULL DEFAULT '{}',
        run_parameters_json         TEXT NOT NULL DEFAULT '{}',
        run_parameters_digest       TEXT NOT NULL CHECK (length(run_parameters_digest) = 64),
        lease_request_id            TEXT,
        grant_generation            INTEGER NOT NULL CHECK (grant_generation >= 1),
        lease_expires_at_us         INTEGER NOT NULL CHECK (lease_expires_at_us >= 0),
        effective_target_scope_json TEXT NOT NULL,
        lease_caps_json             TEXT NOT NULL,
        cumulative_usage_json       TEXT NOT NULL DEFAULT '{}',
        owner_principal             TEXT NOT NULL,
        owner_role                  TEXT NOT NULL CHECK (owner_role IN ('operator', 'orchestrator')),
        started_by                  TEXT NOT NULL,
        started_by_role             TEXT NOT NULL CHECK (started_by_role IN ('operator', 'orchestrator')),
        survives_restart            INTEGER NOT NULL CHECK (survives_restart IN (0, 1)),
        last_event_seq              INTEGER NOT NULL DEFAULT 0 CHECK (last_event_seq >= 0),
        last_tick_at_us             INTEGER,
        paused_at_us                INTEGER,
        created_at_us               INTEGER NOT NULL CHECK (created_at_us >= 0),
        updated_at_us               INTEGER NOT NULL CHECK (updated_at_us >= 0),
        CHECK ((status = 'paused' AND pause_reasons_json != '[]') OR (status != 'paused' AND pause_reasons_json = '[]')),
        CHECK ((autonomy = 'observe_only' AND is_exclusive = 0) OR (autonomy != 'observe_only' AND is_exclusive = 1)),
        UNIQUE (run_id, is_exclusive)
    ) STRICT
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_runs_active_instance
        ON workflow_runs(instance_name)
        WHERE status IN ('admitted_staging', 'running', 'paused')
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_runs_lease_request
        ON workflow_runs(lease_request_id)
        WHERE lease_request_id IS NOT NULL
    """,
    # 4. Per-(run_id, lane_key) statechart position, lane_seq, loop counters, spawns_used & pinned snapshot
    """
    CREATE TABLE IF NOT EXISTS workflow_lane_state (
        run_id                  TEXT NOT NULL REFERENCES workflow_runs(run_id),
        lane_key                TEXT NOT NULL,
        current_state           TEXT NOT NULL,
        active_step_id          TEXT NOT NULL,
        lane_seq                INTEGER NOT NULL DEFAULT 1 CHECK (lane_seq >= 1),
        spawns_used             INTEGER NOT NULL DEFAULT 0 CHECK (spawns_used >= 0),
        iteration_counts_json   TEXT NOT NULL DEFAULT '{}',
        status                  TEXT NOT NULL CHECK (status IN ('active', 'lane_paused', 'completed', 'failed', 'cancelled', 'revoked')),
        awaiting_awakeable_ref  TEXT REFERENCES workflow_awakeables(token_hash),
        target_addr             TEXT,
        target_incarnation_id   TEXT,
        pinned_repo_id          TEXT,
        pinned_base_commit_sha  TEXT,
        pinned_commit_sha       TEXT,
        pinned_tree_oid         TEXT,
        pinned_artifact_digest  TEXT,
        spool_relpath           TEXT,
        updated_at_us           INTEGER NOT NULL CHECK (updated_at_us >= 0),
        PRIMARY KEY (run_id, lane_key)
    ) STRICT
    """,
    # 5. Dynamically instantiated workflow steps
    """
    CREATE TABLE IF NOT EXISTS workflow_steps (
        run_id           TEXT NOT NULL REFERENCES workflow_runs(run_id),
        step_id          TEXT NOT NULL,
        lane_key         TEXT NOT NULL,
        step_order       INTEGER NOT NULL CHECK (step_order >= 0),
        state_name       TEXT NOT NULL,
        step_kind        TEXT NOT NULL CHECK (step_kind IN ('execute', 'await_human_gate')),
        effects_json     TEXT NOT NULL,
        side_effecting   INTEGER NOT NULL CHECK (side_effecting IN (0, 1)),
        max_attempts     INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 16),
        status           TEXT NOT NULL CHECK (status IN (
                             'pending', 'leased', 'awaiting_gate',
                             'uncertain_needs_reconcile', 'completed', 'failed_terminal', 'cancelled'
                         )),
        attempt_no       INTEGER NOT NULL DEFAULT 0 CHECK (attempt_no >= 0),
        lease_epoch      INTEGER NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
        grant_generation INTEGER NOT NULL DEFAULT 0 CHECK (grant_generation >= 0),
        idempotency_key  TEXT,
        outcome_code     TEXT,
        output_digest    TEXT,
        failure_reason   TEXT,
        updated_at_us    INTEGER NOT NULL CHECK (updated_at_us >= 0),
        PRIMARY KEY (run_id, step_id),
        FOREIGN KEY (run_id, lane_key) REFERENCES workflow_lane_state(run_id, lane_key),
        CHECK ((step_kind = 'await_human_gate' AND status NOT IN ('leased', 'uncertain_needs_reconcile'))
            OR (step_kind = 'execute' AND status != 'awaiting_gate'))
    ) STRICT
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_workflow_steps_status_epoch
        ON workflow_steps(status, lease_epoch)
    """,
    # 6. Per-attempt idempotency fencing
    """
    CREATE TABLE IF NOT EXISTS step_idempotency_keys (
        run_id          TEXT NOT NULL REFERENCES workflow_runs(run_id),
        idempotency_key TEXT NOT NULL,
        step_id         TEXT NOT NULL,
        attempt_no      INTEGER NOT NULL CHECK (attempt_no >= 1),
        lease_epoch     INTEGER NOT NULL CHECK (lease_epoch >= 1),
        outcome_status  TEXT NOT NULL CHECK (outcome_status IN (
                            'leased', 'completed', 'failed_terminal',
                            'requeued_pending', 'uncertain_needs_reconcile', 'cancelled'
                        )),
        output_digest   TEXT,
        failure_reason  TEXT,
        recorded_seq    INTEGER NOT NULL CHECK (recorded_seq >= 1),
        PRIMARY KEY (run_id, idempotency_key),
        FOREIGN KEY (run_id, step_id) REFERENCES workflow_steps(run_id, step_id)
    ) STRICT
    """,
    # 7. Operator reconciliation receipts for uncertain steps
    """
    CREATE TABLE IF NOT EXISTS step_reconciliations (
        run_id             TEXT NOT NULL REFERENCES workflow_runs(run_id),
        reconciliation_key TEXT NOT NULL,
        step_id            TEXT NOT NULL,
        attempt_no         INTEGER NOT NULL CHECK (attempt_no >= 1),
        reconciled_epoch   INTEGER NOT NULL CHECK (reconciled_epoch >= 1),
        resolution         TEXT NOT NULL CHECK (resolution IN ('completed', 'requeue_pending', 'failed_terminal', 'cancelled')),
        output_digest      TEXT,
        evidence_digest    TEXT NOT NULL CHECK (length(evidence_digest) = 64),
        reason             TEXT NOT NULL,
        recorded_seq       INTEGER NOT NULL CHECK (recorded_seq >= 1),
        PRIMARY KEY (run_id, reconciliation_key),
        FOREIGN KEY (run_id, step_id) REFERENCES workflow_steps(run_id, step_id)
    ) STRICT
    """,
    # 8. Hash-chained append-only event journal
    """
    CREATE TABLE IF NOT EXISTS workflow_event_log (
        seq              INTEGER PRIMARY KEY AUTOINCREMENT,
        supervisor_epoch INTEGER NOT NULL CHECK (supervisor_epoch >= 1),
        event_type       TEXT NOT NULL,
        run_id           TEXT,
        lane_key         TEXT,
        step_id          TEXT,
        payload_json     TEXT NOT NULL,
        created_at_us    INTEGER NOT NULL CHECK (created_at_us >= 0),
        prev_hash        TEXT NOT NULL CHECK (length(prev_hash) = 64),
        entry_hash       TEXT NOT NULL CHECK (length(entry_hash) = 64)
    ) STRICT
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_workflow_event_log_run_seq
        ON workflow_event_log(run_id, seq)
    """,
    # 9. Single-use role-fenced awakeables
    """
    CREATE TABLE IF NOT EXISTS workflow_awakeables (
        token_hash               TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
        run_id                   TEXT NOT NULL REFERENCES workflow_runs(run_id),
        lane_key                 TEXT NOT NULL,
        step_id                  TEXT NOT NULL,
        expected_lane_seq        INTEGER NOT NULL CHECK (expected_lane_seq >= 1),
        allowed_resolver_role    TEXT NOT NULL CHECK (allowed_resolver_role IN ('OPERATOR_ONLY', 'HOST_INTERNAL')),
        expected_repo_id         TEXT,
        expected_base_commit_sha TEXT,
        expected_commit_sha      TEXT,
        expected_tree_oid        TEXT,
        expected_artifact_digest TEXT,
        on_timeout               TEXT NOT NULL CHECK (on_timeout IN ('escalate', 'fail', 'cancel')),
        created_at_us            INTEGER NOT NULL CHECK (created_at_us >= 0),
        expires_at_us            INTEGER NOT NULL CHECK (expires_at_us >= 0),
        escalated_at_us          INTEGER CHECK (escalated_at_us IS NULL OR escalated_at_us >= 0),
        paused_remaining_ttl_us  INTEGER CHECK (paused_remaining_ttl_us IS NULL OR paused_remaining_ttl_us >= 0),
        consumed_at_us           INTEGER,
        invalidated_at_us        INTEGER,
        invalidated_reason       TEXT,
        CHECK (NOT (consumed_at_us IS NOT NULL AND invalidated_at_us IS NOT NULL)),
        FOREIGN KEY (run_id, lane_key) REFERENCES workflow_lane_state(run_id, lane_key),
        FOREIGN KEY (run_id, step_id)  REFERENCES workflow_steps(run_id, step_id)
    ) STRICT
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_awakeables_open_lane
        ON workflow_awakeables(run_id, lane_key)
        WHERE consumed_at_us IS NULL AND invalidated_at_us IS NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_workflow_awakeables_run_open
        ON workflow_awakeables(run_id, consumed_at_us, invalidated_at_us, expires_at_us)
    """,
    # 10. Exclusive single-owner lane leases
    """
    CREATE TABLE IF NOT EXISTS workflow_lane_leases (
        sandbox_addr          TEXT NOT NULL,
        incarnation_id        TEXT NOT NULL,
        owner_workflow_run_id TEXT NOT NULL,
        is_exclusive          INTEGER NOT NULL DEFAULT 1 CHECK (is_exclusive = 1),
        grant_generation      INTEGER NOT NULL CHECK (grant_generation >= 1),
        acquired_at_us        INTEGER NOT NULL CHECK (acquired_at_us >= 0),
        PRIMARY KEY (sandbox_addr, incarnation_id),
        FOREIGN KEY (owner_workflow_run_id, is_exclusive) REFERENCES workflow_runs(run_id, is_exclusive)
    ) STRICT
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_workflow_lane_leases_owner
        ON workflow_lane_leases(owner_workflow_run_id)
    """,
    # 11. Nonexclusive observer subscriptions
    """
    CREATE TABLE IF NOT EXISTS workflow_observer_subscriptions (
        run_id           TEXT NOT NULL,
        is_exclusive     INTEGER NOT NULL DEFAULT 0 CHECK (is_exclusive = 0),
        sandbox_addr     TEXT NOT NULL,
        incarnation_id   TEXT NOT NULL,
        subscribed_at_us INTEGER NOT NULL CHECK (subscribed_at_us >= 0),
        PRIMARY KEY (run_id, sandbox_addr, incarnation_id),
        FOREIGN KEY (run_id, is_exclusive) REFERENCES workflow_runs(run_id, is_exclusive)
    ) STRICT
    """,
    # 12. Durable timers
    """
    CREATE TABLE IF NOT EXISTS workflow_timers (
        timer_id                 TEXT PRIMARY KEY,
        run_id                   TEXT NOT NULL REFERENCES workflow_runs(run_id),
        lane_key                 TEXT NOT NULL,
        fire_at_monotonic_offset INTEGER NOT NULL CHECK (fire_at_monotonic_offset >= 0),
        fire_at_wall_us          INTEGER NOT NULL CHECK (fire_at_wall_us >= 0),
        kind                     TEXT NOT NULL,
        payload_json             TEXT NOT NULL,
        status                   TEXT NOT NULL CHECK (status IN ('pending', 'suspended', 'fired', 'cancelled')),
        suspended_at_us          INTEGER,
        created_at_us            INTEGER NOT NULL CHECK (created_at_us >= 0)
    ) STRICT
    """,
    # 13. Option A single-use Tier-A resume batch cards
    """
    CREATE TABLE IF NOT EXISTS workflow_resume_batch_cards (
        card_id             TEXT PRIMARY KEY,
        daemon_incarnation  TEXT NOT NULL CHECK (length(daemon_incarnation) = 64),
        card_digest         TEXT NOT NULL CHECK (length(card_digest) = 64),
        operator_session_id TEXT NOT NULL,
        expires_at_us       INTEGER NOT NULL CHECK (expires_at_us >= 0),
        consumed_at_us      INTEGER,
        created_at_us       INTEGER NOT NULL CHECK (created_at_us >= 0)
    ) STRICT
    """,
    # 14. Dedicated monotonic inbox sequence counter
    """
    CREATE TABLE IF NOT EXISTS human_inbox_seq (
        id       INTEGER PRIMARY KEY CHECK (id = 1),
        last_seq INTEGER NOT NULL DEFAULT 0 CHECK (last_seq >= 0)
    ) STRICT
    """,
    "INSERT OR IGNORE INTO human_inbox_seq (id, last_seq) VALUES (1, 0)",
    # 15. Tier-B Human Inbox items
    """
    CREATE TABLE IF NOT EXISTS human_inbox_items (
        item_id                  TEXT PRIMARY KEY,
        item_revision            INTEGER NOT NULL DEFAULT 1 CHECK (item_revision >= 1),
        content_digest           TEXT NOT NULL,
        review_pin_v2_sha256     TEXT NOT NULL,
        kind                     TEXT NOT NULL CHECK (kind IN (
                                     'human_gate_async',
                                     'captain_hold',
                                     'stuck_lane_escalation',
                                     'classifier_drift',
                                     'budget_exhausted',
                                     'advisory'
                                 )),
        severity                 TEXT NOT NULL CHECK (severity IN ('low', 'normal', 'high', 'critical')),
        priority_rank            INTEGER NOT NULL DEFAULT 50 CHECK (priority_rank BETWEEN 0 AND 100),
        owner_scope              TEXT NOT NULL,
        source_kind              TEXT NOT NULL CHECK (source_kind IN (
                                     'host_workflow_engine',
                                     'supervision_escalation',
                                     'orchestrator_advisory',
                                     'calibration_drift'
                                 )),
        source_id                TEXT NOT NULL,
        source_label             TEXT NOT NULL CHECK (source_label IN (
                                     'built-in',
                                     'operator-authored',
                                     'operator-edited',
                                     'proposed-by-o',
                                     'external-peer',
                                     'sandbox-output'
                                 )),
        lane_paused              INTEGER NOT NULL DEFAULT 0 CHECK (lane_paused IN (0, 1)),
        awakeable_ref            TEXT REFERENCES workflow_awakeables(token_hash) ON DELETE RESTRICT,
        status                   TEXT NOT NULL CHECK (status IN (
                                     'open',
                                     'resolved',
                                     'superseded',
                                     'expired',
                                     'auto_resolved'
                                 )),
        workflow_run_id          TEXT REFERENCES workflow_runs(run_id),
        lane_key                 TEXT,
        step_id                  TEXT,
        target_addr              TEXT,
        target_incarnation_id    TEXT,
        thread_id                TEXT,
        title                    TEXT NOT NULL,
        summary_md               TEXT NOT NULL,
        evidence_json            TEXT NOT NULL DEFAULT '{}',
        actions_json             TEXT NOT NULL,
        dedupe_key               TEXT,
        expected_lane_seq        INTEGER CHECK (expected_lane_seq IS NULL OR expected_lane_seq >= 1),
        expected_repo_id         TEXT,
        expected_base_commit_sha TEXT,
        expected_commit_sha      TEXT,
        expected_tree_oid        TEXT,
        diff_digest              TEXT,
        expected_artifact_digest TEXT,
        spool_relpath            TEXT,
        auto_resolve_guard       TEXT,
        snooze_until_us          INTEGER CHECK (snooze_until_us IS NULL OR snooze_until_us >= 0),
        resolution_decision      TEXT,
        resolution_note          TEXT,
        resolved_by              TEXT,
        created_at_us            INTEGER NOT NULL CHECK (created_at_us >= 0),
        updated_at_us            INTEGER NOT NULL CHECK (updated_at_us >= 0),
        CHECK (lane_paused = 0 OR source_kind = 'host_workflow_engine'),
        CHECK (lane_paused = 0 OR awakeable_ref IS NOT NULL),
        CHECK (awakeable_ref IS NULL OR source_kind = 'host_workflow_engine'),
        CHECK (auto_resolve_guard IS NULL OR lane_paused = 0),
        CHECK (auto_resolve_guard IS NULL OR awakeable_ref IS NULL),
        CHECK (lane_paused = 0 OR (
            workflow_run_id IS NOT NULL
            AND lane_key IS NOT NULL
            AND step_id IS NOT NULL
            AND expected_lane_seq IS NOT NULL
            AND spool_relpath IS NOT NULL
        ))
    ) STRICT
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_human_inbox_open_dedupe
        ON human_inbox_items (owner_scope, source_kind, source_id, lane_paused, dedupe_key)
        WHERE status = 'open' AND dedupe_key IS NOT NULL
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_human_inbox_awakeable
        ON human_inbox_items (awakeable_ref)
        WHERE awakeable_ref IS NOT NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_human_inbox_order
        ON human_inbox_items (priority_rank DESC, COALESCE(expected_lane_seq, 9223372036854775807) ASC, item_id ASC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_human_inbox_run_status
        ON human_inbox_items (workflow_run_id, status)
    """,
)


def _dict_row_factory(cursor: sqlite3.Cursor, row: tuple[Any, ...]) -> dict[str, Any]:
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description or ())}


def _first_column_value(row: Mapping[str, Any] | None) -> Any:
    if row is None or not row:
        return None
    return next(iter(row.values()))


def _require_in_transaction(conn: sqlite3.Connection) -> None:
    if not conn.in_transaction:
        raise WorkflowStoreError(
            "TRANSACTION_REQUIRED",
            "Write store helper must be called inside an active SQLite transaction",
        )


def _ascii_digest_equal(left: object, right: str) -> bool:
    return (
        type(left) is str
        and left.isascii()
        and right.isascii()
        and hmac.compare_digest(left, right)
    )


def _validate_regular_private_stat(st: os.stat_result, label: str) -> None:
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise WorkflowStoreError(_ERR_UNSAFE_DB_FILE, f"{label} must be a regular file")
    if st.st_nlink != 1:
        raise WorkflowStoreError(_ERR_UNSAFE_DB_FILE, f"{label} must not be hard-linked")
    if st.st_uid != os.geteuid():
        raise WorkflowStoreError(_ERR_UNSAFE_DB_FILE, f"{label} not owned by current uid")
    if stat.S_IMODE(st.st_mode) != 0o600:
        raise WorkflowStoreError(_ERR_UNSAFE_DB_FILE, f"{label} mode must be 0o600")


def _verify_existing_sidecars(dir_fd: int, db_filename: str) -> None:
    for suffix in _SIDECAR_SUFFIXES:
        sidecar_name = f"{db_filename}{suffix}"
        try:
            fd = os.open(sidecar_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise WorkflowStoreError(
                _ERR_UNSAFE_DB_FILE, f"Cannot open sidecar {sidecar_name}: {exc}"
            ) from exc
        try:
            _validate_regular_private_stat(os.fstat(fd), sidecar_name)
        finally:
            os.close(fd)


def _ensure_private_db_file(dir_fd: int, db_filename: str) -> tuple[int, int]:
    created = False
    try:
        fd = os.open(
            db_filename,
            os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW,
            0o600,
            dir_fd=dir_fd,
        )
        created = True
    except FileExistsError:
        try:
            fd = os.open(db_filename, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except OSError as exc:
            raise WorkflowStoreError(_ERR_UNSAFE_DB_FILE, f"Cannot open {db_filename}: {exc}") from exc
    except OSError as exc:
        raise WorkflowStoreError(_ERR_UNSAFE_DB_FILE, f"Cannot create {db_filename}: {exc}") from exc
    try:
        if created:
            os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        _validate_regular_private_stat(st, db_filename)
        return st.st_dev, st.st_ino
    finally:
        os.close(fd)


def _verify_connected_db_identity(
    conn: sqlite3.Connection,
    trusted_dir: Path,
    dir_fd: int,
    expected_dev_ino: tuple[int, int],
) -> None:
    recheck_fd = open_trusted_dir_nofollow(trusted_dir, max_mode_mask=0o077)
    try:
        orig_st = os.fstat(dir_fd)
        recheck_st = os.fstat(recheck_fd)
        if (orig_st.st_dev, orig_st.st_ino) != (recheck_st.st_dev, recheck_st.st_ino):
            raise WorkflowStoreError(
                _ERR_UNSAFE_DB_FILE,
                f"state_dir changed identity during open: {trusted_dir}",
            )
    finally:
        os.close(recheck_fd)

    main_file: str | None = None
    for row in conn.execute("PRAGMA main.database_list").fetchall():
        if row.get("name") == "main":
            raw_file = row.get("file")
            main_file = raw_file if type(raw_file) is str else None
            break
    if not main_file:
        raise WorkflowStoreError(_ERR_UNSAFE_DB_FILE, "SQLite main database_list file missing")
    try:
        fd = os.open(main_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise WorkflowStoreError(_ERR_UNSAFE_DB_FILE, f"Cannot verify connected DB {main_file}: {exc}") from exc
    try:
        st = os.fstat(fd)
        _validate_regular_private_stat(st, main_file)
        if (st.st_dev, st.st_ino) != expected_dev_ino:
            raise WorkflowStoreError(
                _ERR_UNSAFE_DB_FILE,
                f"Connected SQLite file identity mismatch: {main_file}",
            )
    finally:
        os.close(fd)


def _apply_connection_pragmas(conn: sqlite3.Connection, busy_timeout_ms: int) -> None:
    conn.execute("PRAGMA trusted_schema = OFF")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
    journal_mode = _first_column_value(conn.execute("PRAGMA journal_mode = WAL").fetchone())
    if journal_mode is None or str(journal_mode).lower() != "wal":
        raise WorkflowStoreError(_ERR_UNSAFE_SQLITE_PRAGMA, "Failed to enable WAL journal_mode")
    conn.execute("PRAGMA synchronous = FULL")
    sync_val = _first_column_value(conn.execute("PRAGMA synchronous").fetchone())
    fk_val = _first_column_value(conn.execute("PRAGMA foreign_keys").fetchone())
    ts_val = _first_column_value(conn.execute("PRAGMA trusted_schema").fetchone())
    if sync_val is None or int(sync_val) != 2:
        raise WorkflowStoreError(_ERR_UNSAFE_SQLITE_PRAGMA, "PRAGMA synchronous is not FULL")
    if fk_val is None or int(fk_val) != 1:
        raise WorkflowStoreError(_ERR_UNSAFE_SQLITE_PRAGMA, "PRAGMA foreign_keys is not ON")
    if ts_val is None or int(ts_val) != 0:
        raise WorkflowStoreError(_ERR_UNSAFE_SQLITE_PRAGMA, "PRAGMA trusted_schema is not OFF")


def _is_virtual_table_sql(sql: object) -> bool:
    if type(sql) is not str:
        return False
    normalized = " ".join(sql.lower().split())
    return normalized.startswith("create virtual table")


def verify_sqlite_schema_hygiene(conn: sqlite3.Connection) -> None:
    """Reject any trigger, view, virtual table, or shadow table in main schema."""
    rows = conn.execute("SELECT type, name, sql FROM main.sqlite_schema").fetchall()
    for row in rows:
        obj_type = str(row["type"]).lower()
        if obj_type in ("trigger", "view"):
            raise WorkflowStoreError(
                _ERR_UNSAFE_SQLITE_SCHEMA,
                f"Disallowed SQLite {obj_type}: {row['name']}",
            )
        if _is_virtual_table_sql(row["sql"]):
            raise WorkflowStoreError(
                _ERR_UNSAFE_SQLITE_SCHEMA,
                f"Disallowed SQLite virtual table: {row['name']}",
            )
    for row in conn.execute("PRAGMA main.table_list").fetchall():
        tbl_type = str(row["type"]).lower()
        if tbl_type != "table":
            raise WorkflowStoreError(
                _ERR_UNSAFE_SQLITE_SCHEMA,
                f"Disallowed SQLite table_list type {tbl_type!r}: {row['name']}",
            )


def _verify_strict_tables(conn: sqlite3.Connection) -> None:
    strict_map = {
        str(row["name"]): (str(row["type"]).lower(), int(row["strict"]))
        for row in conn.execute("PRAGMA main.table_list").fetchall()
    }
    for tbl in WORKFLOW_STRICT_TABLES:
        entry = strict_map.get(tbl)
        if entry is None or entry != ("table", 1):
            raise WorkflowStoreError(
                _ERR_UNSAFE_SQLITE_SCHEMA,
                f"Required STRICT table missing or non-STRICT: {tbl}",
            )


def ensure_supervisor_meta_in_tx(
    conn: sqlite3.Connection,
    *,
    now_us: int,
    journal_id: str | None = None,
) -> dict[str, Any]:
    """Ensure supervisor_meta singleton row (id=1) exists and return it."""
    _require_in_transaction(conn)
    require_strict_int(now_us, label="now_us", min_value=0)
    resolved_journal_id = journal_id or f"wfj_{secrets.token_hex(16)}"
    conn.execute(
        """
        INSERT OR IGNORE INTO supervisor_meta
            (id, journal_id, current_epoch, last_event_seq, head_hash, dirty_shutdown, updated_at_us)
        VALUES (1, ?, 1, 0, ?, 0, ?)
        """,
        (resolved_journal_id, AUDIT_GENESIS_HASH, now_us),
    )
    row = conn.execute("SELECT * FROM supervisor_meta WHERE id = 1").fetchone()
    if row is None:
        raise WorkflowStoreError(_ERR_SUPERVISOR_META_MISSING, _MSG_SUPERVISOR_META_MISSING)
    return dict(row)


def _initialize_schema(
    conn: sqlite3.Connection,
    *,
    init_supervisor_meta: bool,
    now_us: int,
) -> None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        for stmt in _DDL_STATEMENTS:
            conn.execute(stmt)
        if init_supervisor_meta:
            ensure_supervisor_meta_in_tx(conn, now_us=now_us)
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


class WorkflowStore:
    """Hardened host-owned SQLite store for Wave 1 workflow, inbox, and audit state."""

    def __init__(
        self,
        *,
        state_dir: Path,
        db_path: Path,
        conn: sqlite3.Connection,
    ) -> None:
        self._state_dir = state_dir
        self._db_path = db_path
        self._conn = conn
        self._closed = False

    @property
    def state_dir(self) -> Path:
        return self._state_dir

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def conn(self) -> sqlite3.Connection:
        if self._closed:
            raise WorkflowStoreError("STORE_CLOSED", "WorkflowStore is closed")
        return self._conn

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        """Run an explicit BEGIN IMMEDIATE transaction with automatic COMMIT/ROLLBACK."""
        conn = self.conn
        if conn.in_transaction:
            raise WorkflowStoreError("NESTED_TRANSACTION", "write_tx cannot be nested")
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    @contextmanager
    def read_conn(self) -> Iterator[sqlite3.Connection]:
        """Provide a consistent read-only snapshot connection."""
        conn = self.conn
        if conn.in_transaction:
            yield conn
            return
        conn.execute("BEGIN DEFERRED")
        try:
            yield conn
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")


def open_workflow_store(
    state_dir: Path,
    *,
    db_filename: str = DEFAULT_DB_FILENAME,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    init_supervisor_meta: bool = True,
    now_us: int | None = None,
) -> WorkflowStore:
    """Open and harden $STATE/registry.sqlite, verify schema hygiene, and apply Wave 1 DDL."""
    require_strict_int(busy_timeout_ms, label="busy_timeout_ms", min_value=0)
    if (
        type(db_filename) is not str
        or not db_filename
        or "/" in db_filename
        or "\x00" in db_filename
        or db_filename in (".", "..")
    ):
        raise WorkflowStoreError(_ERR_UNSAFE_DB_FILE, f"Invalid db_filename: {db_filename!r}")
    raw_state_dir = Path(state_dir)
    trusted_dir = raw_state_dir if raw_state_dir.is_absolute() else Path.cwd() / raw_state_dir
    db_path = trusted_dir / db_filename
    dir_fd = open_trusted_dir_nofollow(trusted_dir, max_mode_mask=0o077)
    try:
        _verify_existing_sidecars(dir_fd, db_filename)
        expected_dev_ino = _ensure_private_db_file(dir_fd, db_filename)

        db_uri = f"file:{quote(str(db_path), safe='/')}?mode=rw"
        conn = sqlite3.connect(db_uri, uri=True, isolation_level=None)
        conn.row_factory = _dict_row_factory
        try:
            _verify_connected_db_identity(conn, trusted_dir, dir_fd, expected_dev_ino)
            _apply_connection_pragmas(conn, busy_timeout_ms)
            verify_sqlite_schema_hygiene(conn)
            init_ts = time.time_ns() // 1_000 if now_us is None else now_us
            _initialize_schema(conn, init_supervisor_meta=init_supervisor_meta, now_us=init_ts)
            verify_sqlite_schema_hygiene(conn)
            _verify_strict_tables(conn)
            _verify_existing_sidecars(dir_fd, db_filename)
        except BaseException:
            conn.close()
            raise
    finally:
        os.close(dir_fd)
    return WorkflowStore(state_dir=trusted_dir, db_path=db_path, conn=conn)


def allocate_generations_in_tx(conn: sqlite3.Connection, count: int = 1) -> list[int]:
    """Allocate `count` strictly monotonic grant_generation integers from workflow_generation_seq."""
    _require_in_transaction(conn)
    require_strict_int(count, label="count", min_value=1)
    conn.execute(
        "INSERT OR IGNORE INTO workflow_generation_seq (id, next_generation) VALUES (1, 1)"
    )
    row = conn.execute(
        """
        UPDATE workflow_generation_seq
           SET next_generation = next_generation + ?
         WHERE id = 1
        RETURNING next_generation - ? AS first_gen
        """,
        (count, count),
    ).fetchone()
    if row is None:
        raise WorkflowStoreError("GENERATION_SEQ_MISSING", "workflow_generation_seq missing row 1")
    first_gen = int(row["first_gen"])
    return list(range(first_gen, first_gen + count))


def append_audit_log_in_tx(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    target: str,
    outcome: str,
    detail: Mapping[str, Any],
    now_us: int,
) -> str:
    """Append a hash-chained audit_log entry matching oc_registry._compute_audit_hash and return entry_hash."""
    _require_in_transaction(conn)
    require_strict_int(now_us, label="now_us", min_value=0)
    last_row = conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = str(last_row["entry_hash"]) if last_row is not None else AUDIT_GENESIS_HASH
    created_at = now_us / 1_000_000.0
    detail_with_ts = dict(detail)
    detail_with_ts["ts_us"] = now_us
    detail_json = canonical_audit_json(detail_with_ts)
    entry_hash = compute_audit_hash(
        prev_hash, actor, action, target, outcome, detail_json, created_at
    )
    conn.execute(
        """
        INSERT INTO audit_log
            (actor, action, target, outcome, detail_json, created_at, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (actor, action, target, outcome, detail_json, created_at, prev_hash, entry_hash),
    )
    return entry_hash


_AUDIT_TEXT_COLUMNS = (
    "actor",
    "action",
    "target",
    "outcome",
    "detail_json",
    "prev_hash",
    "entry_hash",
)


def _validate_audit_row_types(row: Mapping[str, Any]) -> int | float:
    for col in _AUDIT_TEXT_COLUMNS:
        if type(row[col]) is not str:
            raise WorkflowStoreError(
                _ERR_AUDIT_CHAIN_BROKEN,
                f"audit_log non-TEXT column {col} at id={row['id']}",
            )
    created_at = row["created_at"]
    if type(created_at) not in (int, float) or not math.isfinite(float(created_at)):
        raise WorkflowStoreError(
            _ERR_AUDIT_CHAIN_BROKEN,
            f"audit_log invalid created_at at id={row['id']}",
        )
    return created_at


def verify_audit_chain(conn: sqlite3.Connection) -> int:
    """Verify the entire audit_log hash chain and return the verified row count."""
    rows = conn.execute(
        """
        SELECT id, actor, action, target, outcome, detail_json, created_at, prev_hash, entry_hash
          FROM audit_log
         ORDER BY id ASC
        """
    ).fetchall()
    expected_prev = AUDIT_GENESIS_HASH
    count = 0
    for row in rows:
        created_at = _validate_audit_row_types(row)
        if not _ascii_digest_equal(row["prev_hash"], expected_prev):
            raise WorkflowStoreError(
                _ERR_AUDIT_CHAIN_BROKEN,
                f"audit_log prev_hash mismatch at id={row['id']}",
            )
        recomputed = compute_audit_hash(
            row["prev_hash"],
            row["actor"],
            row["action"],
            row["target"],
            row["outcome"],
            row["detail_json"],
            created_at,
        )
        if not _ascii_digest_equal(row["entry_hash"], recomputed):
            raise WorkflowStoreError(
                _ERR_AUDIT_CHAIN_BROKEN,
                f"audit_log entry_hash mismatch at id={row['id']}",
            )
        expected_prev = row["entry_hash"]
        count += 1
    return count


def _compute_workflow_event_hash(
    *,
    seq: int,
    supervisor_epoch: int,
    event_type: str,
    run_id: str | None,
    lane_key: str | None,
    step_id: str | None,
    payload_json: str,
    created_at_us: int,
    prev_hash: str,
) -> str:
    return domain_sha256(
        WORKFLOW_EVENT_HASH_DOMAIN,
        {
            "seq": seq,
            "supervisor_epoch": supervisor_epoch,
            "event_type": event_type,
            "run_id": run_id,
            "lane_key": lane_key,
            "step_id": step_id,
            "payload_json": payload_json,
            "created_at_us": created_at_us,
            "prev_hash": prev_hash,
        },
    )


def append_workflow_event_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str | None,
    event_type: str,
    payload: Mapping[str, Any],
    now_us: int,
    lane_key: str | None = None,
    step_id: str | None = None,
) -> tuple[int, str]:
    """Append a hash-chained workflow_event_log row, update supervisor_meta and workflow_runs.last_event_seq."""
    _require_in_transaction(conn)
    require_strict_int(now_us, label="now_us", min_value=0)
    meta = conn.execute(
        "SELECT current_epoch, last_event_seq, head_hash FROM supervisor_meta WHERE id = 1"
    ).fetchone()
    if meta is None:
        raise WorkflowStoreError(_ERR_SUPERVISOR_META_MISSING, _MSG_SUPERVISOR_META_MISSING)
    next_seq = int(meta["last_event_seq"]) + 1
    supervisor_epoch = int(meta["current_epoch"])
    prev_hash = str(meta["head_hash"])
    payload_json = canonical_json_str(dict(payload))
    entry_hash = _compute_workflow_event_hash(
        seq=next_seq,
        supervisor_epoch=supervisor_epoch,
        event_type=event_type,
        run_id=run_id,
        lane_key=lane_key,
        step_id=step_id,
        payload_json=payload_json,
        created_at_us=now_us,
        prev_hash=prev_hash,
    )
    conn.execute(
        """
        INSERT INTO workflow_event_log
            (seq, supervisor_epoch, event_type, run_id, lane_key, step_id,
             payload_json, created_at_us, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            next_seq,
            supervisor_epoch,
            event_type,
            run_id,
            lane_key,
            step_id,
            payload_json,
            now_us,
            prev_hash,
            entry_hash,
        ),
    )
    conn.execute(
        """
        UPDATE supervisor_meta
           SET last_event_seq = ?,
               head_hash = ?,
               updated_at_us = ?
         WHERE id = 1
        """,
        (next_seq, entry_hash, now_us),
    )
    if run_id is not None:
        conn.execute(
            "UPDATE workflow_runs SET last_event_seq = ? WHERE run_id = ?",
            (next_seq, run_id),
        )
    return next_seq, entry_hash


def _verify_event_row(row: Mapping[str, Any], expected_seq: int, expected_prev: str) -> str:
    if int(row["seq"]) != expected_seq:
        raise WorkflowStoreError(
            _ERR_EVENT_CHAIN_BROKEN,
            f"workflow_event_log sequence gap: expected {expected_seq}, got {row['seq']}",
        )
    if not _ascii_digest_equal(row["prev_hash"], expected_prev):
        raise WorkflowStoreError(
            _ERR_EVENT_CHAIN_BROKEN,
            f"workflow_event_log prev_hash mismatch at seq={row['seq']}",
        )
    recomputed = _compute_workflow_event_hash(
        seq=int(row["seq"]),
        supervisor_epoch=int(row["supervisor_epoch"]),
        event_type=str(row["event_type"]),
        run_id=row["run_id"],
        lane_key=row["lane_key"],
        step_id=row["step_id"],
        payload_json=str(row["payload_json"]),
        created_at_us=int(row["created_at_us"]),
        prev_hash=str(row["prev_hash"]),
    )
    if not _ascii_digest_equal(row["entry_hash"], recomputed):
        raise WorkflowStoreError(
            _ERR_EVENT_CHAIN_BROKEN,
            f"workflow_event_log entry_hash mismatch at seq={row['seq']}",
        )
    return str(row["entry_hash"])


def _verify_all_runs_last_event_seq(
    conn: sqlite3.Connection,
    run_last_seqs: Mapping[str, int],
) -> None:
    run_rows = conn.execute("SELECT run_id, last_event_seq FROM workflow_runs").fetchall()
    for run_row in run_rows:
        rid = str(run_row["run_id"])
        expected_run_seq = run_last_seqs.get(rid, 0)
        if int(run_row["last_event_seq"]) != expected_run_seq:
            raise WorkflowStoreError(
                _ERR_EVENT_CHAIN_BROKEN,
                f"workflow_runs.last_event_seq mismatch for {rid}",
            )


def _verify_supervisor_meta_head(
    conn: sqlite3.Connection,
    expected_seq: int,
    expected_prev: str,
) -> None:
    meta = conn.execute(
        "SELECT last_event_seq, head_hash FROM supervisor_meta WHERE id = 1"
    ).fetchone()
    if meta is None:
        raise WorkflowStoreError(_ERR_EVENT_CHAIN_BROKEN, _MSG_SUPERVISOR_META_MISSING)
    if int(meta["last_event_seq"]) != expected_seq or not _ascii_digest_equal(
        meta["head_hash"], expected_prev
    ):
        raise WorkflowStoreError(
            _ERR_EVENT_CHAIN_BROKEN,
            "supervisor_meta head does not match workflow_event_log",
        )


def _verify_single_run_last_event_seq(
    conn: sqlite3.Connection,
    run_id: str,
    run_last_seq: int,
) -> None:
    run_row = conn.execute(
        "SELECT last_event_seq FROM workflow_runs WHERE run_id = ?", (run_id,)
    ).fetchone()
    if run_row is not None and int(run_row["last_event_seq"]) != run_last_seq:
        raise WorkflowStoreError(
            _ERR_EVENT_CHAIN_BROKEN,
            f"workflow_runs.last_event_seq mismatch for {run_id}",
        )


def verify_workflow_event_chain(
    conn: sqlite3.Connection,
    run_id: str | None = None,
) -> tuple[int, str]:
    """Verify the global workflow_event_log chain and supervisor_meta/run parity.

    Returns `(last_seq, head_hash)` for the global journal when `run_id is None`,
    or `(run_last_seq, run_last_hash)` for the specified `run_id`.
    """
    rows = conn.execute(
        """
        SELECT seq, supervisor_epoch, event_type, run_id, lane_key, step_id,
               payload_json, created_at_us, prev_hash, entry_hash
          FROM workflow_event_log
         ORDER BY seq ASC
        """
    ).fetchall()
    expected_seq = 0
    expected_prev = AUDIT_GENESIS_HASH
    run_last_seq = 0
    run_last_hash = AUDIT_GENESIS_HASH
    run_last_seqs: dict[str, int] = {}
    for row in rows:
        expected_seq += 1
        expected_prev = _verify_event_row(row, expected_seq, expected_prev)
        row_run_id = row["run_id"]
        if row_run_id is not None:
            run_last_seqs[str(row_run_id)] = expected_seq
            if run_id is not None and row_run_id == run_id:
                run_last_seq = expected_seq
                run_last_hash = expected_prev

    _verify_supervisor_meta_head(conn, expected_seq, expected_prev)
    if run_id is not None:
        _verify_single_run_last_event_seq(conn, run_id, run_last_seq)
        return run_last_seq, run_last_hash
    _verify_all_runs_last_event_seq(conn, run_last_seqs)
    return expected_seq, expected_prev


def _supersede_single_awakeable_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    awakeable_ref: str,
    new_status: str,
    reason: str,
    now_us: int,
) -> list[dict[str, Any]]:
    conn.execute(
        """
        UPDATE workflow_awakeables
           SET invalidated_at_us = ?,
               invalidated_reason = ?
         WHERE token_hash = ?
           AND run_id = ?
           AND consumed_at_us IS NULL
           AND invalidated_at_us IS NULL
        """,
        (now_us, reason, awakeable_ref, run_id),
    )
    rows = conn.execute(
        """
        UPDATE human_inbox_items
           SET status = ?,
               snooze_until_us = NULL,
               item_revision = item_revision + 1,
               updated_at_us = ?
         WHERE workflow_run_id = ?
           AND awakeable_ref = ?
           AND status = 'open'
        RETURNING item_id
        """,
        (new_status, now_us, run_id, awakeable_ref),
    ).fetchall()
    conn.execute(
        """
        UPDATE workflow_lane_state
           SET awaiting_awakeable_ref = NULL,
               updated_at_us = ?
         WHERE run_id = ?
           AND awaiting_awakeable_ref = ?
        """,
        (now_us, run_id, awakeable_ref),
    )
    return rows


def _supersede_all_run_awakeables_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    new_status: str,
    reason: str,
    now_us: int,
) -> list[dict[str, Any]]:
    conn.execute(
        """
        UPDATE workflow_awakeables
           SET invalidated_at_us = ?,
               invalidated_reason = ?
         WHERE run_id = ?
           AND consumed_at_us IS NULL
           AND invalidated_at_us IS NULL
        """,
        (now_us, reason, run_id),
    )
    rows = conn.execute(
        """
        UPDATE human_inbox_items
           SET status = ?,
               snooze_until_us = NULL,
               item_revision = item_revision + 1,
               updated_at_us = ?
         WHERE workflow_run_id = ?
           AND status = 'open'
        RETURNING item_id
        """,
        (new_status, now_us, run_id),
    ).fetchall()
    conn.execute(
        """
        UPDATE workflow_lane_state
           SET awaiting_awakeable_ref = NULL,
               updated_at_us = ?
         WHERE run_id = ?
           AND awaiting_awakeable_ref IS NOT NULL
        """,
        (now_us, run_id),
    )
    return rows


def supersede_gate_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    new_status: Literal["superseded", "expired"] = "superseded",
    reason: str,
    now_us: int,
    awakeable_ref: str | None = None,
) -> list[str]:
    """Atomically invalidate open awakeables, close open inbox items, and bump human_inbox_seq."""
    _require_in_transaction(conn)
    if type(new_status) is not str or new_status not in _VALID_SUPERSEDE_STATUSES:
        raise WorkflowSchemaError("INVALID_GATE_STATUS", f"Unsupported supersede status: {new_status!r}")
    require_strict_int(now_us, label="now_us", min_value=0)
    if awakeable_ref is not None:
        rows = _supersede_single_awakeable_in_tx(
            conn,
            run_id=run_id,
            awakeable_ref=awakeable_ref,
            new_status=new_status,
            reason=reason,
            now_us=now_us,
        )
    else:
        rows = _supersede_all_run_awakeables_in_tx(
            conn,
            run_id=run_id,
            new_status=new_status,
            reason=reason,
            now_us=now_us,
        )
    affected_item_ids = [str(row["item_id"]) for row in rows]
    if affected_item_ids:
        conn.execute("UPDATE human_inbox_seq SET last_seq = last_seq + 1 WHERE id = 1")
    return affected_item_ids


def _cleanup_revoked_run_resources_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    reason: str,
    now_us: int,
) -> list[str]:
    superseded_item_ids = supersede_gate_in_tx(
        conn,
        run_id=run_id,
        new_status="superseded",
        reason=reason,
        now_us=now_us,
    )
    conn.execute(
        """
        UPDATE workflow_lane_state
           SET status = 'revoked',
               awaiting_awakeable_ref = NULL,
               updated_at_us = ?
         WHERE run_id = ?
           AND status NOT IN ('completed', 'failed', 'cancelled', 'revoked')
        """,
        (now_us, run_id),
    )
    conn.execute(
        """
        UPDATE workflow_steps
           SET status = 'cancelled',
               failure_reason = ?,
               updated_at_us = ?
         WHERE run_id = ?
           AND status IN ('pending', 'leased', 'awaiting_gate')
        """,
        (reason, now_us, run_id),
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
        "DELETE FROM workflow_observer_subscriptions WHERE run_id = ?",
        (run_id,),
    )
    return superseded_item_ids


def revoke_run_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    actor_id: str,
    reason: str,
    now_us: int,
    lease_port: WorkflowLeasePort | None = None,
) -> list[str]:
    """Atomically revoke a workflow run, cancel active work/timers, supersede gates, and release leases."""
    _require_in_transaction(conn)
    require_strict_int(now_us, label="now_us", min_value=0)
    check_no_control_or_bidi(reason, label="reason")
    if not reason.strip():
        raise WorkflowSchemaError("INVALID_REASON", "reason must be non-empty")
    check_no_control_or_bidi(actor_id, label="actor_id")
    if not actor_id.strip():
        raise WorkflowSchemaError("INVALID_ACTOR_ID", "actor_id must be non-empty")

    run_row = conn.execute(
        "SELECT run_id, status, grant_generation FROM workflow_runs WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if run_row is None:
        raise WorkflowStoreError("RUN_NOT_FOUND", f"Workflow run not found: {run_id}")

    current_status = str(run_row["status"])
    if current_status in _TERMINAL_NON_REVOKED_RUN_STATUSES:
        return []
    if current_status == "revoked":
        return _cleanup_revoked_run_resources_in_tx(
            conn,
            run_id=run_id,
            reason=reason,
            now_us=now_us,
        )

    conn.execute(
        """
        UPDATE workflow_runs
           SET status = 'revoked',
               pause_reasons_json = '[]',
               paused_at_us = NULL,
               state_version = state_version + 1,
               updated_at_us = ?
         WHERE run_id = ?
        """,
        (now_us, run_id),
    )
    superseded_item_ids = _cleanup_revoked_run_resources_in_tx(
        conn,
        run_id=run_id,
        reason=reason,
        now_us=now_us,
    )
    if lease_port is not None:
        lease_port.release_run_lease_in_tx(
            conn,
            run_id=run_id,
            grant_generation=int(run_row["grant_generation"]),
            reason=reason,
            now_us=now_us,
        )

    append_workflow_event_in_tx(
        conn,
        run_id=run_id,
        event_type="run_revoked",
        payload={
            "actor_id": actor_id,
            "reason": reason,
            "superseded_item_ids": superseded_item_ids,
        },
        now_us=now_us,
    )
    append_audit_log_in_tx(
        conn,
        actor=actor_id,
        action="workflow.revoked",
        target=run_id,
        outcome="revoked",
        detail={
            "reason": reason,
            "superseded_item_ids": superseded_item_ids,
        },
        now_us=now_us,
    )
    return superseded_item_ids
