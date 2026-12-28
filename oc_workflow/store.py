"""Hardened host SQLite store, Wave 1 canonical DDL, and transactional log primitives."""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
import functools
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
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
    compute_repinned_v2_if_valid_in_tx,
    domain_sha256,
    map_allowed_resolver_role,
    require_host_time_us,
    require_strict_int,
)
from oc_workflow.errors import WorkflowSchemaError, WorkflowStoreError
from oc_workflow.ports import WorkflowLeasePort
from oc_workflow.staging import open_trusted_dir_nofollow

DEFAULT_DB_FILENAME = "registry.sqlite"
DEFAULT_BUSY_TIMEOUT_MS = 5000
_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
_VALID_SUPERSEDE_STATUSES = frozenset({"superseded", "expired"})
_MODE_RESTORE_PAUSED: Literal["restore_paused"] = "restore_paused"
_MODE_ESCALATE: Literal["escalate"] = "escalate"
_VALID_DEADLINE_UPDATE_MODES = frozenset({_MODE_RESTORE_PAUSED, _MODE_ESCALATE})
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
        "workflow_lease_revocations",
        "workflow_daemon_sessions",
        "human_inbox_seq",
        "human_inbox_items",
        "metrics_rollups",
        "supervision_dispatch_log",
        "supervision_calibration_log",
        "supervision_throttler_state",
        "supervision_incident_deferrals",
        "supervision_lane_progress_state",
        "workflow_worker_concurrency_limits",
        "workflow_run_queue",
        "workflow_worker_reservations",
        "workflow_stage_outputs",
        "supervision_nudge_events",
        "supervision_orchestrator_wakes",
        "supervision_human_lease_releases",
        "calibration_replay_candidates",
        "calibration_replay_grants",
        "calibration_replay_calls",
    }
)

REQUIRED_STORE_TABLES: frozenset[str] = WORKFLOW_STRICT_TABLES | frozenset({"audit_log"})
_TABLE_NAME_PLACEHOLDER = "{table_name}"
_SQL_PRAGMA_FK_ON = "PRAGMA foreign_keys = ON"
_SQL_BEGIN_IMMEDIATE = "BEGIN IMMEDIATE"

_DDL_WORKFLOW_AWAKEABLES_WAVE1B = """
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
"""

_DDL_WORKFLOW_AWAKEABLES_WAVE1C_TMPL = """
    CREATE TABLE IF NOT EXISTS {table_name} (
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
        item_id                  TEXT REFERENCES human_inbox_items(item_id) DEFERRABLE INITIALLY DEFERRED,
        CHECK (NOT (consumed_at_us IS NOT NULL AND invalidated_at_us IS NOT NULL)),
        CHECK (item_id IS NOT NULL OR consumed_at_us IS NOT NULL OR invalidated_at_us IS NOT NULL),
        FOREIGN KEY (run_id, lane_key) REFERENCES workflow_lane_state(run_id, lane_key),
        FOREIGN KEY (run_id, step_id)  REFERENCES workflow_steps(run_id, step_id)
    ) STRICT
"""

_DDL_AWAKEABLES_BASE_INDEXES: tuple[str, ...] = (
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_awakeables_open_lane
        ON workflow_awakeables(run_id, lane_key)
        WHERE consumed_at_us IS NULL AND invalidated_at_us IS NULL
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_workflow_awakeables_run_open
        ON workflow_awakeables(run_id, consumed_at_us, invalidated_at_us, expires_at_us)
    """,
)

_DDL_AWAKEABLES_WAVE1C_EXTRA_INDEXES: tuple[str, ...] = (
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_awakeables_item
        ON workflow_awakeables (item_id)
        WHERE item_id IS NOT NULL
    """,
)

_DDL_HUMAN_INBOX_ITEMS_WAVE1B = """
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
"""

_DDL_HUMAN_INBOX_ITEMS_WAVE1C_TMPL = """
    CREATE TABLE IF NOT EXISTS {table_name} (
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
        gate_kind                TEXT CHECK (gate_kind IN ('code_review', 'decision')),
        audience_role            TEXT CHECK (audience_role IN ('operator_only', 'host_internal')),
        replacement_seq          INTEGER NOT NULL DEFAULT 0 CHECK (replacement_seq >= 0),
        supersedes_item_id       TEXT REFERENCES human_inbox_items(item_id),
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
            AND (gate_kind IS 'decision' OR spool_relpath IS NOT NULL)
        )),
        CHECK (kind != 'human_gate_async' OR (
            source_kind = 'host_workflow_engine'
            AND lane_paused = 1
            AND gate_kind IS NOT NULL
            AND audience_role IS NOT NULL
        )),
        CHECK (gate_kind IS NOT 'decision' OR (
            expected_repo_id IS NULL
            AND expected_base_commit_sha IS NULL
            AND expected_commit_sha IS NULL
            AND expected_tree_oid IS NULL
            AND expected_artifact_digest IS NULL
            AND diff_digest IS NULL
            AND spool_relpath IS NULL
        )),
        CHECK ((replacement_seq = 0 AND supersedes_item_id IS NULL)
            OR (replacement_seq > 0 AND supersedes_item_id IS NOT NULL))
    ) STRICT
"""

_DDL_INBOX_BASE_INDEXES: tuple[str, ...] = (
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

_DDL_INBOX_WAVE1C_EXTRA_INDEXES: tuple[str, ...] = (
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_human_inbox_step_history
        ON human_inbox_items (workflow_run_id, lane_key, step_id, replacement_seq)
        WHERE kind = 'human_gate_async' AND source_kind = 'host_workflow_engine'
          AND lane_paused = 1 AND workflow_run_id IS NOT NULL
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_human_inbox_step_open
        ON human_inbox_items (workflow_run_id, lane_key, step_id)
        WHERE status = 'open' AND kind = 'human_gate_async'
          AND source_kind = 'host_workflow_engine'
          AND lane_paused = 1 AND workflow_run_id IS NOT NULL
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_human_inbox_supersedes
        ON human_inbox_items (supersedes_item_id)
        WHERE supersedes_item_id IS NOT NULL
    """,
)

_DDL_WAVE1C_TRIGGERS: tuple[str, ...] = (
    """
    CREATE TRIGGER IF NOT EXISTS trg_workflow_awakeables_immutable_item_id
    BEFORE UPDATE OF item_id ON workflow_awakeables
    BEGIN
        SELECT RAISE(ABORT, 'workflow_awakeables.item_id is immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_human_inbox_items_immutable_gate_kind
    BEFORE UPDATE OF gate_kind ON human_inbox_items
    BEGIN
        SELECT RAISE(ABORT, 'human_inbox_items.gate_kind is immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_human_inbox_items_immutable_audience_role
    BEFORE UPDATE OF audience_role ON human_inbox_items
    BEGIN
        SELECT RAISE(ABORT, 'human_inbox_items.audience_role is immutable');
    END
    """,
)

_DDL_PREFIX_STATEMENTS: tuple[str, ...] = (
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
        lease_boot_id               TEXT,
        lease_boottime_expires_at_us INTEGER CHECK (lease_boottime_expires_at_us IS NULL OR lease_boottime_expires_at_us >= 0),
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
)

_DDL_POST_AWAKEABLES_STATEMENTS: tuple[str, ...] = (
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
        card_id                     TEXT PRIMARY KEY,
        daemon_incarnation          TEXT NOT NULL CHECK (length(daemon_incarnation) = 64),
        card_digest                 TEXT NOT NULL CHECK (length(card_digest) = 64),
        operator_session_id         TEXT NOT NULL,
        expires_at_us               INTEGER NOT NULL CHECK (expires_at_us >= 0),
        card_boot_id                TEXT,
        card_boottime_expires_at_us INTEGER CHECK (card_boottime_expires_at_us IS NULL OR card_boottime_expires_at_us >= 0),
        entries_boottime_json       TEXT,
        consuming_request_id        TEXT,
        consumed_at_us              INTEGER,
        created_at_us               INTEGER NOT NULL CHECK (created_at_us >= 0)
    ) STRICT
    """,
    # 13b. Durable lease revocation records (Wave 1D)
    """
    CREATE TABLE IF NOT EXISTS workflow_lease_revocations (
        run_id        TEXT PRIMARY KEY,
        revoked_by    TEXT NOT NULL,
        reason        TEXT NOT NULL,
        revoked_at_us INTEGER NOT NULL CHECK (revoked_at_us >= 0)
    ) STRICT
    """,
    # 13c. Pre-activation durable daemon session guard (Wave 1D)
    """
    CREATE TABLE IF NOT EXISTS workflow_daemon_sessions (
        daemon_incarnation TEXT PRIMARY KEY CHECK (length(daemon_incarnation) = 64),
        status             TEXT NOT NULL CHECK (status IN ('active', 'clean_shutdown', 'unclean_recovered')),
        started_at_us      INTEGER NOT NULL CHECK (started_at_us >= 0),
        shutdown_at_us     INTEGER CHECK (shutdown_at_us IS NULL OR shutdown_at_us >= 0)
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
)

_DDL_WAVE1B_STATEMENTS: tuple[str, ...] = (
    *_DDL_PREFIX_STATEMENTS,
    _DDL_WORKFLOW_AWAKEABLES_WAVE1B,
    *_DDL_AWAKEABLES_BASE_INDEXES,
    *_DDL_POST_AWAKEABLES_STATEMENTS,
    _DDL_HUMAN_INBOX_ITEMS_WAVE1B,
    *_DDL_INBOX_BASE_INDEXES,
)

_DDL_STATEMENTS: tuple[str, ...] = (
    *_DDL_PREFIX_STATEMENTS,
    _DDL_WORKFLOW_AWAKEABLES_WAVE1C_TMPL.replace(_TABLE_NAME_PLACEHOLDER, "workflow_awakeables"),
    *_DDL_AWAKEABLES_BASE_INDEXES,
    *_DDL_AWAKEABLES_WAVE1C_EXTRA_INDEXES,
    *_DDL_POST_AWAKEABLES_STATEMENTS,
    _DDL_HUMAN_INBOX_ITEMS_WAVE1C_TMPL.replace(_TABLE_NAME_PLACEHOLDER, "human_inbox_items"),
    *_DDL_INBOX_BASE_INDEXES,
    *_DDL_INBOX_WAVE1C_EXTRA_INDEXES,
    *_DDL_WAVE1C_TRIGGERS,
)


@dataclass(frozen=True, slots=True)
class Wave1CMigrationResult:
    """Summary returned after migrating a Wave 1B store to the Wave 1C schema."""

    migrated: bool
    awakeables_migrated: int
    awakeables_verified_origin: int
    awakeables_unverified_terminal: int
    inbox_items_migrated: int


@dataclass(frozen=True, slots=True)
class _InboxSchemaSignatures:
    wave1b_objects: frozenset[tuple[str, str, str, str | None]]
    wave1c_fresh_objects: frozenset[tuple[str, str, str, str | None]]
    wave1c_migrated_objects: frozenset[tuple[str, str, str, str | None]]
    canonical_triggers: frozenset[tuple[str, str, str]]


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
    conn.execute(_SQL_PRAGMA_FK_ON)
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


def _snapshot_inbox_schema_objects(
    conn: sqlite3.Connection,
) -> frozenset[tuple[str, str, str, str | None]]:
    """Read every sqlite_master row for awakeables/inbox plus all triggers and views (exact sql)."""
    rows = conn.execute(
        """
        SELECT type, name, tbl_name, sql
          FROM main.sqlite_master
         WHERE tbl_name IN ('workflow_awakeables', 'human_inbox_items')
            OR type IN ('trigger', 'view')
        """
    ).fetchall()
    return frozenset(
        (
            str(row["type"]),
            str(row["name"]),
            str(row["tbl_name"]),
            None if row["sql"] is None else str(row["sql"]),
        )
        for row in rows
    )


def _build_in_memory_db(statements: tuple[str, ...]) -> sqlite3.Connection:
    mem = sqlite3.connect(":memory:", isolation_level=None)
    mem.row_factory = _dict_row_factory
    mem.execute("PRAGMA legacy_alter_table = OFF")
    mem.execute(_SQL_PRAGMA_FK_ON)
    mem.execute(_SQL_BEGIN_IMMEDIATE)
    for stmt in statements:
        mem.execute(stmt)
    ensure_supervisor_meta_in_tx(mem, now_us=0, journal_id="wfj_schema_probe")
    mem.execute("COMMIT")
    return mem


@functools.lru_cache(maxsize=1)
def _get_inbox_schema_signatures() -> _InboxSchemaSignatures:
    """Derive exact Wave 1B, fresh Wave 1C, and migrated Wave 1C signatures on this SQLite lib."""
    mem_1b = _build_in_memory_db(_DDL_WAVE1B_STATEMENTS)
    try:
        wave1b_objects = _snapshot_inbox_schema_objects(mem_1b)
    finally:
        mem_1b.close()

    mem_1c = _build_in_memory_db(_DDL_STATEMENTS)
    try:
        wave1c_fresh_objects = _snapshot_inbox_schema_objects(mem_1c)
        canonical_triggers = frozenset(
            (name, tbl_name, sql)
            for obj_type, name, tbl_name, sql in wave1c_fresh_objects
            if obj_type == "trigger" and sql is not None
        )
    finally:
        mem_1c.close()

    mem_mig = _build_in_memory_db(_DDL_WAVE1B_STATEMENTS)
    try:
        _execute_wave1b_to_wave1c_rebuild(mem_mig)
        wave1c_migrated_objects = _snapshot_inbox_schema_objects(mem_mig)
    finally:
        mem_mig.close()

    return _InboxSchemaSignatures(
        wave1b_objects=wave1b_objects,
        wave1c_fresh_objects=wave1c_fresh_objects,
        wave1c_migrated_objects=wave1c_migrated_objects,
        canonical_triggers=canonical_triggers,
    )


def detect_inbox_schema_mode(
    conn: sqlite3.Connection,
) -> Literal["wave1c", "wave1b", "invalid"]:
    """Classify store schema via exact sqlite_master match (reads zero inbox rows)."""
    sigs = _get_inbox_schema_signatures()
    current = _snapshot_inbox_schema_objects(conn)
    if current == sigs.wave1c_fresh_objects or current == sigs.wave1c_migrated_objects:
        return "wave1c"
    if current == sigs.wave1b_objects:
        return "wave1b"
    return "invalid"


def verify_sqlite_schema_hygiene(conn: sqlite3.Connection) -> None:
    """Reject any non-allowlisted trigger, any view, virtual table, or shadow table."""
    allowed_triggers = _get_inbox_schema_signatures().canonical_triggers
    rows = conn.execute("SELECT type, name, tbl_name, sql FROM main.sqlite_schema").fetchall()
    for row in rows:
        obj_type = str(row["type"]).lower()
        if obj_type == "view":
            raise WorkflowStoreError(
                _ERR_UNSAFE_SQLITE_SCHEMA,
                f"Disallowed SQLite view: {row['name']}",
            )
        if obj_type == "trigger":
            key = (str(row["name"]), str(row["tbl_name"]), str(row["sql"] or ""))
            if key not in allowed_triggers:
                raise WorkflowStoreError(
                    _ERR_UNSAFE_SQLITE_SCHEMA,
                    f"Disallowed SQLite trigger: {row['name']}",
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
    require_host_time_us(now_us, label="now_us", min_value=0)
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


def _collect_verified_gate_posted_events(
    conn: sqlite3.Connection,
) -> dict[str, list[tuple[str, str, str, str]]]:
    """Extract (run_id, lane_key, step_id, item_id) tuples keyed by awakeable_ref from gate_posted."""
    by_ref: dict[str, list[tuple[str, str, str, str]]] = {}
    rows = conn.execute(
        """
        SELECT run_id, lane_key, step_id, payload_json
          FROM workflow_event_log
         WHERE event_type = 'gate_posted'
         ORDER BY seq ASC
        """
    ).fetchall()
    for row in rows:
        try:
            payload = json.loads(str(row["payload_json"]))
        except ValueError:
            continue
        if not isinstance(payload, Mapping):
            continue
        ref = payload.get("awakeable_ref")
        item_id = payload.get("item_id")
        if (
            type(ref) is str
            and type(item_id) is str
            and type(row["run_id"]) is str
            and type(row["lane_key"]) is str
            and type(row["step_id"]) is str
        ):
            by_ref.setdefault(ref, []).append(
                (str(row["run_id"]), str(row["lane_key"]), str(row["step_id"]), item_id)
            )
    return by_ref


def _resolve_verified_origin_in_tx(
    conn: sqlite3.Connection,
    awakeables: list[dict[str, Any]],
    inbox_by_id: Mapping[str, dict[str, Any]],
) -> tuple[dict[str, str | None], dict[str, dict[str, Any]], int, int]:
    """Verify every awakeable's origin against verified gate_posted events (ruling 6.7)."""
    verify_workflow_event_chain(conn)
    events_by_ref = _collect_verified_gate_posted_events(conn)
    backfill_item_id: dict[str, str | None] = {}
    verified_item_awakeable: dict[str, dict[str, Any]] = {}
    unverified_open_runs: set[str] = set()
    verified_count = 0
    unverified_terminal_count = 0

    for aw in awakeables:
        token_hash = str(aw["token_hash"])
        is_open = aw["consumed_at_us"] is None and aw["invalidated_at_us"] is None
        matches = events_by_ref.get(token_hash, [])
        verified_id: str | None = None
        if len(matches) == 1:
            ev_run, ev_lane, ev_step, ev_item_id = matches[0]
            item = inbox_by_id.get(ev_item_id)
            if (
                item is not None
                and ev_run == str(aw["run_id"])
                and ev_lane == str(aw["lane_key"])
                and ev_step == str(aw["step_id"])
                and item.get("awakeable_ref") == token_hash
                and item.get("workflow_run_id") == aw["run_id"]
            ):
                verified_id = ev_item_id
        if verified_id is not None:
            backfill_item_id[token_hash] = verified_id
            verified_item_awakeable[verified_id] = aw
            verified_count += 1
        elif is_open:
            unverified_open_runs.add(str(aw["run_id"]))
        else:
            backfill_item_id[token_hash] = None
            unverified_terminal_count += 1

    if unverified_open_runs:
        raise WorkflowStoreError(
            "MIGRATION_UNVERIFIED_OPEN_AWAKEABLE",
            "Open awakeables lack verified gate_posted origin for runs: "
            + ", ".join(sorted(unverified_open_runs)),
        )
    return backfill_item_id, verified_item_awakeable, verified_count, unverified_terminal_count


def _copy_awakeables_into_new_in_tx(
    conn: sqlite3.Connection,
    awakeables: list[dict[str, Any]],
    backfill_item_id: Mapping[str, str | None],
) -> None:
    for aw in awakeables:
        token_hash = str(aw["token_hash"])
        conn.execute(
            """
            INSERT INTO workflow_awakeables_new (
                token_hash, run_id, lane_key, step_id, expected_lane_seq, allowed_resolver_role,
                expected_repo_id, expected_base_commit_sha, expected_commit_sha, expected_tree_oid,
                expected_artifact_digest, on_timeout, created_at_us, expires_at_us,
                escalated_at_us, paused_remaining_ttl_us, consumed_at_us, invalidated_at_us,
                invalidated_reason, item_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                token_hash,
                aw["run_id"],
                aw["lane_key"],
                aw["step_id"],
                aw["expected_lane_seq"],
                aw["allowed_resolver_role"],
                aw["expected_repo_id"],
                aw["expected_base_commit_sha"],
                aw["expected_commit_sha"],
                aw["expected_tree_oid"],
                aw["expected_artifact_digest"],
                aw["on_timeout"],
                aw["created_at_us"],
                aw["expires_at_us"],
                aw["escalated_at_us"],
                aw["paused_remaining_ttl_us"],
                aw["consumed_at_us"],
                aw["invalidated_at_us"],
                aw["invalidated_reason"],
                backfill_item_id[token_hash],
            ),
        )


def _copy_inbox_items_into_new_in_tx(
    conn: sqlite3.Connection,
    inbox_rows: list[dict[str, Any]],
    verified_item_awakeable: Mapping[str, dict[str, Any]],
) -> None:
    for row in inbox_rows:
        item_id = str(row["item_id"])
        is_gate = str(row["kind"]) == "human_gate_async"
        gate_kind: str | None = "code_review" if is_gate else None
        audience_role: str | None = None
        if is_gate:
            verified_aw = verified_item_awakeable.get(item_id)
            if verified_aw is not None:
                mapped = map_allowed_resolver_role(verified_aw.get("allowed_resolver_role"))
                if mapped is None:
                    raise WorkflowStoreError(
                        "MIGRATION_UNKNOWN_RESOLVER_ROLE",
                        f"Unknown allowed_resolver_role for item {item_id}",
                    )
                audience_role = mapped
            else:
                # Fail-closed: never grant operator_only from an unverified legacy association.
                audience_role = "host_internal"
        conn.execute(
            """
            INSERT INTO human_inbox_items_new (
                item_id, item_revision, content_digest, review_pin_v2_sha256,
                kind, severity, priority_rank,
                owner_scope, source_kind, source_id, source_label,
                lane_paused, awakeable_ref, status,
                workflow_run_id, lane_key, step_id, target_addr, target_incarnation_id, thread_id,
                title, summary_md, evidence_json, actions_json, dedupe_key,
                expected_lane_seq, expected_repo_id, expected_base_commit_sha,
                expected_commit_sha, expected_tree_oid, diff_digest, expected_artifact_digest,
                spool_relpath, auto_resolve_guard, snooze_until_us,
                resolution_decision, resolution_note, resolved_by,
                created_at_us, updated_at_us,
                gate_kind, audience_role, replacement_seq, supersedes_item_id
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, 0, NULL
            )
            """,
            (
                item_id,
                row["item_revision"],
                row["content_digest"],
                row["review_pin_v2_sha256"],
                row["kind"],
                row["severity"],
                row["priority_rank"],
                row["owner_scope"],
                row["source_kind"],
                row["source_id"],
                row["source_label"],
                row["lane_paused"],
                row["awakeable_ref"],
                row["status"],
                row["workflow_run_id"],
                row["lane_key"],
                row["step_id"],
                row["target_addr"],
                row["target_incarnation_id"],
                row["thread_id"],
                row["title"],
                row["summary_md"],
                row["evidence_json"],
                row["actions_json"],
                row["dedupe_key"],
                row["expected_lane_seq"],
                row["expected_repo_id"],
                row["expected_base_commit_sha"],
                row["expected_commit_sha"],
                row["expected_tree_oid"],
                row["diff_digest"],
                row["expected_artifact_digest"],
                row["spool_relpath"],
                row["auto_resolve_guard"],
                row["snooze_until_us"],
                row["resolution_decision"],
                row["resolution_note"],
                row["resolved_by"],
                row["created_at_us"],
                row["updated_at_us"],
                gate_kind,
                audience_role,
            ),
        )


def _execute_wave1b_to_wave1c_rebuild(conn: sqlite3.Connection) -> Wave1CMigrationResult:
    """Execute SQLite 12-step table rebuild of workflow_awakeables and human_inbox_items."""
    if conn.in_transaction:
        raise WorkflowStoreError(
            "MIGRATION_IN_TRANSACTION",
            "migrate_wave1b_to_wave1c must be called outside an active transaction",
        )
    conn.execute("PRAGMA legacy_alter_table = OFF")
    conn.execute("PRAGMA foreign_keys = OFF")
    try:
        conn.execute(_SQL_BEGIN_IMMEDIATE)
        try:
            awakeables = [
                dict(r) for r in conn.execute("SELECT * FROM workflow_awakeables").fetchall()
            ]
            inbox_rows = [
                dict(r) for r in conn.execute("SELECT * FROM human_inbox_items").fetchall()
            ]
            inbox_by_id = {str(r["item_id"]): r for r in inbox_rows}
            backfill_ids, verified_aw, verified_cnt, unverified_term_cnt = (
                _resolve_verified_origin_in_tx(conn, awakeables, inbox_by_id)
            )
            conn.execute(
                _DDL_WORKFLOW_AWAKEABLES_WAVE1C_TMPL.replace(
                    _TABLE_NAME_PLACEHOLDER, "workflow_awakeables_new"
                )
            )
            conn.execute(
                _DDL_HUMAN_INBOX_ITEMS_WAVE1C_TMPL.replace(
                    _TABLE_NAME_PLACEHOLDER, "human_inbox_items_new"
                )
            )
            _copy_awakeables_into_new_in_tx(conn, awakeables, backfill_ids)
            _copy_inbox_items_into_new_in_tx(conn, inbox_rows, verified_aw)
            conn.execute("DROP TABLE human_inbox_items")
            conn.execute("DROP TABLE workflow_awakeables")
            conn.execute("ALTER TABLE workflow_awakeables_new RENAME TO workflow_awakeables")
            conn.execute("ALTER TABLE human_inbox_items_new RENAME TO human_inbox_items")
            for stmt in (
                *_DDL_AWAKEABLES_BASE_INDEXES,
                *_DDL_AWAKEABLES_WAVE1C_EXTRA_INDEXES,
                *_DDL_INBOX_BASE_INDEXES,
                *_DDL_INBOX_WAVE1C_EXTRA_INDEXES,
                *_DDL_WAVE1C_TRIGGERS,
            ):
                conn.execute(stmt)
            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise WorkflowStoreError(
                    "MIGRATION_FOREIGN_KEY_CHECK_FAILED",
                    f"PRAGMA foreign_key_check failed with {len(fk_violations)} violation(s)",
                )
            conn.execute("COMMIT")
            return Wave1CMigrationResult(
                migrated=True,
                awakeables_migrated=len(awakeables),
                awakeables_verified_origin=verified_cnt,
                awakeables_unverified_terminal=unverified_term_cnt,
                inbox_items_migrated=len(inbox_rows),
            )
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.execute(_SQL_PRAGMA_FK_ON)
        fk_val = _first_column_value(conn.execute("PRAGMA foreign_keys").fetchone())
        if fk_val is None or int(fk_val) != 1:
            raise WorkflowStoreError(
                _ERR_UNSAFE_SQLITE_PRAGMA,
                "Failed to restore PRAGMA foreign_keys = ON after migration",
            )


def migrate_wave1b_to_wave1c(conn: sqlite3.Connection) -> Wave1CMigrationResult:
    """Migrate an existing Wave 1B store to Wave 1C using SQLite's 12-step rebuild (ruling 6.7)."""
    if conn.in_transaction:
        raise WorkflowStoreError(
            "MIGRATION_IN_TRANSACTION",
            "migrate_wave1b_to_wave1c must be called outside an active transaction",
        )
    mode = detect_inbox_schema_mode(conn)
    if mode == "wave1c":
        return Wave1CMigrationResult(
            migrated=False,
            awakeables_migrated=0,
            awakeables_verified_origin=0,
            awakeables_unverified_terminal=0,
            inbox_items_migrated=0,
        )
    if mode != "wave1b":
        raise WorkflowStoreError(
            _ERR_UNSAFE_SQLITE_SCHEMA,
            "Cannot migrate store: schema matches neither Wave 1B nor Wave 1C",
        )
    return _execute_wave1b_to_wave1c_rebuild(conn)


def _ensure_supervisor_meta_tx(conn: sqlite3.Connection, *, now_us: int) -> None:
    conn.execute(_SQL_BEGIN_IMMEDIATE)
    try:
        ensure_supervisor_meta_in_tx(conn, now_us=now_us)
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


_WAVE1D_MIGRATION_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("workflow_runs", "lease_boot_id", "ALTER TABLE workflow_runs ADD COLUMN lease_boot_id TEXT"),
    (
        "workflow_runs",
        "lease_boottime_expires_at_us",
        "ALTER TABLE workflow_runs ADD COLUMN lease_boottime_expires_at_us INTEGER",
    ),
    (
        "workflow_resume_batch_cards",
        "card_boot_id",
        "ALTER TABLE workflow_resume_batch_cards ADD COLUMN card_boot_id TEXT",
    ),
    (
        "workflow_resume_batch_cards",
        "card_boottime_expires_at_us",
        "ALTER TABLE workflow_resume_batch_cards ADD COLUMN card_boottime_expires_at_us INTEGER",
    ),
    (
        "workflow_resume_batch_cards",
        "entries_boottime_json",
        "ALTER TABLE workflow_resume_batch_cards ADD COLUMN entries_boottime_json TEXT",
    ),
    (
        "workflow_resume_batch_cards",
        "consuming_request_id",
        "ALTER TABLE workflow_resume_batch_cards ADD COLUMN consuming_request_id TEXT",
    ),
    (
        "supervision_calibration_log",
        "snapshot_payload_json",
        "ALTER TABLE supervision_calibration_log ADD COLUMN snapshot_payload_json TEXT",
    ),
    (
        "supervision_calibration_log",
        "replay_excerpt_json",
        "ALTER TABLE supervision_calibration_log ADD COLUMN replay_excerpt_json TEXT",
    ),
    (
        "supervision_calibration_log",
        "replay_excerpt_sha256",
        "ALTER TABLE supervision_calibration_log ADD COLUMN replay_excerpt_sha256 TEXT",
    ),
)

_WAVE1D_NEW_TABLES: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS workflow_lease_revocations (
        run_id        TEXT PRIMARY KEY,
        revoked_by    TEXT NOT NULL,
        reason        TEXT NOT NULL,
        revoked_at_us INTEGER NOT NULL CHECK (revoked_at_us >= 0)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS workflow_daemon_sessions (
        daemon_incarnation TEXT PRIMARY KEY CHECK (length(daemon_incarnation) = 64),
        status             TEXT NOT NULL CHECK (status IN ('active', 'clean_shutdown', 'unclean_recovered')),
        started_at_us      INTEGER NOT NULL CHECK (started_at_us >= 0),
        shutdown_at_us     INTEGER CHECK (shutdown_at_us IS NULL OR shutdown_at_us >= 0)
    ) STRICT
    """,
)


_WAVE2A_TABLE_NAMES: tuple[str, ...] = (
    "metrics_rollups",
    "supervision_dispatch_log",
    "supervision_calibration_log",
    "supervision_throttler_state",
    "supervision_incident_deferrals",
    "supervision_lane_progress_state",
)

_WAVE2A_NEW_TABLES: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS metrics_rollups (
        run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
        lane_key                    TEXT NOT NULL,
        resolution_s                INTEGER NOT NULL CHECK (resolution_s IN (60, 300, 3600)),
        bucket_start_us             INTEGER NOT NULL,
        counters_json               TEXT NOT NULL,
        updated_at_us               INTEGER NOT NULL,
        PRIMARY KEY (run_id, lane_key, resolution_s, bucket_start_us)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS supervision_dispatch_log (
        dispatch_id                 TEXT PRIMARY KEY,
        run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
        lane_key                    TEXT NOT NULL,
        call_kind                   TEXT NOT NULL CHECK (call_kind IN ('system1', 'blind_check')),
        route_id                    TEXT NOT NULL,
        reasoning_effort            TEXT NOT NULL,
        status                      TEXT NOT NULL CHECK (status IN (
                                        'reserving', 'in_flight', 'settled',
                                        'settled_unknown_outcome', 'uncertain', 'rejected_quota'
                                    )),
        reservation_id              TEXT,
        reserved_microusd           INTEGER NOT NULL DEFAULT 0 CHECK (reserved_microusd >= 0),
        actual_cost_microusd        INTEGER CHECK (actual_cost_microusd IS NULL OR actual_cost_microusd >= 0),
        settlement_status           TEXT NOT NULL CHECK (settlement_status IN ('pending', 'settled', 'released')),
        boot_id                     TEXT NOT NULL,
        created_at_us               INTEGER NOT NULL,
        updated_at_us               INTEGER NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS supervision_calibration_log (
        sample_id                    TEXT PRIMARY KEY,
        run_id                       TEXT NOT NULL REFERENCES workflow_runs(run_id),
        workflow_id                  TEXT NOT NULL,
        lane_key                     TEXT NOT NULL,
        sandbox_addr                 TEXT NOT NULL,
        incarnation_id               TEXT NOT NULL,
        snapshot_id                  TEXT NOT NULL,
        snapshot_sha256              TEXT NOT NULL,
        run_origin                   TEXT NOT NULL CHECK (run_origin IN (
                                         'triggered_leading', 'triggered_trailing',
                                         'scheduled_uniform', 'scheduled_near_threshold'
                                     )),
        audit_stratum                TEXT NOT NULL CHECK (audit_stratum IN (
                                         'triggered_leading', 'triggered_trailing',
                                         'uniform_scheduled', 'near_threshold'
                                     )),
        nominal_inclusion_rate       REAL NOT NULL CHECK (nominal_inclusion_rate > 0.0 AND nominal_inclusion_rate <= 1.0),
        realized_inclusion_rate      REAL NOT NULL CHECK (realized_inclusion_rate >= 0.0 AND realized_inclusion_rate <= 1.0),
        widened_slot_completion_rate REAL NOT NULL CHECK (widened_slot_completion_rate >= 0.0 AND widened_slot_completion_rate <= 1.0),
        system1_route_id             TEXT,
        system1_reasoning_effort     TEXT,
        system1_verdict_kind         TEXT CHECK (system1_verdict_kind IS NULL OR system1_verdict_kind IN (
                                         'evaluated', 'abstain', 'canary_tripped'
                                     )),
        system1_label                TEXT,
        system1_class                TEXT CHECK (system1_class IS NULL OR system1_class IN ('none', 'check', 'escalate')),
        canary_tripped               INTEGER NOT NULL DEFAULT 0 CHECK (canary_tripped IN (0, 1)),
        blind_route_id               TEXT,
        blind_reasoning_effort       TEXT,
        blind_verdict_kind           TEXT NOT NULL CHECK (blind_verdict_kind IN ('evaluated', 'abstain')),
        blind_tool                   TEXT,
        blind_class                  TEXT CHECK (blind_class IS NULL OR blind_class IN ('none', 'check', 'escalate')),
        confusion_outcome            TEXT NOT NULL CHECK (confusion_outcome IN (
                                         'TP', 'FP', 'TN', 'FN', 'class_mismatch',
                                         'excluded_trailing', 'abstained_unscored'
                                     )),
        freshness_suppressed         INTEGER NOT NULL DEFAULT 0 CHECK (freshness_suppressed IN (0, 1)),
        freshness_reason             TEXT,
        snapshot_payload_json        TEXT,
        replay_excerpt_json          TEXT,
        replay_excerpt_sha256        TEXT,
        created_at_us                INTEGER NOT NULL,
        CHECK (
            (blind_verdict_kind = 'abstain')
            OR (blind_route_id IS NOT NULL AND blind_reasoning_effort IS NOT NULL)
        ),
        CHECK ((replay_excerpt_json IS NULL) = (replay_excerpt_sha256 IS NULL))
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS supervision_throttler_state (
        run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
        lane_key                    TEXT NOT NULL,
        state                       TEXT NOT NULL CHECK (state IN ('idle', 'throttled')),
        window_end_boottime_us      INTEGER NOT NULL DEFAULT 0,
        boot_id                     TEXT NOT NULL,
        trailing_queued             INTEGER NOT NULL DEFAULT 0 CHECK (trailing_queued IN (0, 1)),
        suppressed_count            INTEGER NOT NULL DEFAULT 0 CHECK (suppressed_count >= 0),
        updated_at_us               INTEGER NOT NULL,
        PRIMARY KEY (run_id, lane_key)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS supervision_incident_deferrals (
        run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
        lane_key                    TEXT NOT NULL,
        incident_id                 TEXT NOT NULL,
        deferral_count              INTEGER NOT NULL DEFAULT 0 CHECK (deferral_count >= 0),
        forced_escalated            INTEGER NOT NULL DEFAULT 0 CHECK (forced_escalated IN (0, 1)),
        last_workspace_tree_oid     TEXT,
        updated_at_us               INTEGER NOT NULL,
        PRIMARY KEY (run_id, lane_key, incident_id)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS supervision_lane_progress_state (
        run_id                         TEXT NOT NULL REFERENCES workflow_runs(run_id),
        lane_key                       TEXT NOT NULL,
        incarnation_id                 TEXT NOT NULL,
        boot_id                        TEXT NOT NULL,
        last_progress_monotonic_us     INTEGER NOT NULL CHECK (last_progress_monotonic_us >= 0),
        stage_started_monotonic_us     INTEGER NOT NULL CHECK (stage_started_monotonic_us >= 0),
        host_verified_progress_seq     INTEGER NOT NULL DEFAULT 0 CHECK (host_verified_progress_seq >= 0),
        class_a_resets_this_stage      INTEGER NOT NULL DEFAULT 0 CHECK (class_a_resets_this_stage >= 0),
        counted_pinned_test_ids_json   TEXT NOT NULL DEFAULT '[]',
        counted_pinned_check_ids_json  TEXT NOT NULL DEFAULT '[]',
        updated_at_us                  INTEGER NOT NULL,
        PRIMARY KEY (run_id, lane_key)
    ) STRICT
    """,
)


_WAVE2C_TABLE_NAMES: tuple[str, ...] = (
    "workflow_worker_concurrency_limits",
    "workflow_run_queue",
    "workflow_worker_reservations",
    "workflow_stage_outputs",
)

_WAVE2C_NEW_TABLES: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS workflow_worker_concurrency_limits (
        worker_target        TEXT PRIMARY KEY,
        max_concurrent_runs  INTEGER NOT NULL CHECK (max_concurrent_runs >= 1 AND max_concurrent_runs <= 16),
        max_concurrent_lanes INTEGER NOT NULL CHECK (max_concurrent_lanes >= 1 AND max_concurrent_lanes <= 64),
        max_supervision_runs INTEGER NOT NULL DEFAULT 4 CHECK (max_supervision_runs >= 1 AND max_supervision_runs <= 16),
        updated_by           TEXT NOT NULL,
        updated_at_us        INTEGER NOT NULL CHECK (updated_at_us >= 0)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS workflow_run_queue (
        queue_id              TEXT PRIMARY KEY,
        workflow_id           TEXT NOT NULL,
        workflow_plan_digest  TEXT NOT NULL CHECK (length(workflow_plan_digest) = 64),
        spec_digest           TEXT NOT NULL CHECK (length(spec_digest) = 64),
        instance_name         TEXT NOT NULL,
        worker_target         TEXT NOT NULL REFERENCES workflow_worker_concurrency_limits(worker_target),
        priority              INTEGER NOT NULL DEFAULT 100 CHECK (priority >= 0 AND priority <= 1000),
        status                TEXT NOT NULL CHECK (status IN ('queued', 'blocked', 'dispatched', 'cancelled')),
        requested_by          TEXT NOT NULL,
        requested_by_role     TEXT NOT NULL CHECK (requested_by_role IN ('operator', 'orchestrator')),
        run_parameters_json   TEXT NOT NULL,
        run_parameters_digest TEXT NOT NULL CHECK (length(run_parameters_digest) = 64),
        blockers_json         TEXT NOT NULL DEFAULT '[]',
        dispatched_run_id     TEXT,
        created_at_us         INTEGER NOT NULL CHECK (created_at_us >= 0),
        updated_at_us         INTEGER NOT NULL CHECK (updated_at_us >= 0)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS workflow_worker_reservations (
        run_id         TEXT PRIMARY KEY REFERENCES workflow_runs(run_id),
        worker_target  TEXT NOT NULL REFERENCES workflow_worker_concurrency_limits(worker_target),
        reserved_lanes INTEGER NOT NULL CHECK (reserved_lanes >= 0 AND reserved_lanes <= 64),
        created_at_us  INTEGER NOT NULL CHECK (created_at_us >= 0)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS workflow_stage_outputs (
        run_id         TEXT NOT NULL REFERENCES workflow_runs(run_id),
        lane_key       TEXT NOT NULL,
        stage_id       TEXT NOT NULL,
        output_key     TEXT NOT NULL,
        attempt_epoch  INTEGER NOT NULL CHECK (attempt_epoch >= 1),
        value_json     TEXT NOT NULL,
        provenance     TEXT NOT NULL CHECK (provenance IN ('host_verified', 'operator_input', 'authored_inert', 'worker_derived')),
        recorded_at_us INTEGER NOT NULL CHECK (recorded_at_us >= 0),
        PRIMARY KEY (run_id, lane_key, stage_id, output_key)
    ) STRICT
    """,
)

_WAVE2C_POST_CREATE_STATEMENTS: tuple[str, ...] = (
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_run_queue_active_instance
        ON workflow_run_queue(instance_name)
        WHERE status IN ('queued', 'blocked')
    """,
    """
    INSERT OR IGNORE INTO workflow_worker_concurrency_limits (
        worker_target, max_concurrent_runs, max_concurrent_lanes,
        max_supervision_runs, updated_by, updated_at_us
    ) VALUES ('workstation', 2, 4, 4, 'host:default', 0)
    """,
)

_WAVE3A_TABLE_NAMES: tuple[str, ...] = (
    "supervision_nudge_events",
    "supervision_orchestrator_wakes",
    "supervision_human_lease_releases",
    "calibration_replay_candidates",
    "calibration_replay_grants",
    "calibration_replay_calls",
)

_WAVE3A_NEW_TABLES: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS supervision_nudge_events (
        nudge_id         TEXT PRIMARY KEY,
        run_id           TEXT NOT NULL REFERENCES workflow_runs(run_id),
        workflow_id      TEXT NOT NULL,
        lane_key         TEXT NOT NULL,
        sandbox_addr     TEXT NOT NULL,
        incarnation_id   TEXT NOT NULL,
        incident_id      TEXT NOT NULL,
        template_id      TEXT NOT NULL,
        thread_id        TEXT NOT NULL,
        status           TEXT NOT NULL CHECK (status IN (
                             'reserved', 'sent', 'failed', 'uncertain', 'cancelled_before_send'
                         )),
        grant_generation INTEGER NOT NULL CHECK (grant_generation >= 1),
        boot_id          TEXT NOT NULL,
        created_at_us    INTEGER NOT NULL CHECK (created_at_us >= 0),
        created_boot_us  INTEGER NOT NULL CHECK (created_boot_us >= 0),
        error_code       TEXT
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS supervision_orchestrator_wakes (
        wake_id                              TEXT PRIMARY KEY,
        run_id                               TEXT NOT NULL REFERENCES workflow_runs(run_id),
        workflow_id                          TEXT NOT NULL,
        recipient_orchestrator_addr          TEXT NOT NULL,
        recipient_orchestrator_incarnation_id TEXT NOT NULL,
        reason_code                          TEXT NOT NULL,
        lane_key                             TEXT NOT NULL,
        sandbox_addr                         TEXT NOT NULL,
        incarnation_id                       TEXT NOT NULL,
        snapshot_id                          TEXT NOT NULL,
        snapshot_sha256                      TEXT NOT NULL CHECK (length(snapshot_sha256) = 64),
        dossier_sha256                       TEXT NOT NULL CHECK (length(dossier_sha256) = 64),
        excerpt_included                     INTEGER NOT NULL CHECK (excerpt_included IN (0, 1)),
        thread_id                            TEXT NOT NULL,
        status                               TEXT NOT NULL CHECK (status IN (
                                                 'reserved', 'sent', 'failed', 'uncertain', 'cancelled_before_send'
                                             )),
        grant_generation                     INTEGER NOT NULL CHECK (grant_generation >= 1),
        boot_id                              TEXT NOT NULL,
        created_at_us                        INTEGER NOT NULL CHECK (created_at_us >= 0),
        created_boot_us                      INTEGER NOT NULL CHECK (created_boot_us >= 0),
        error_code                           TEXT
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS calibration_replay_candidates (
        candidate_spec_digest   TEXT NOT NULL CHECK (length(candidate_spec_digest) = 64),
        candidate_rubric_digest TEXT NOT NULL CHECK (length(candidate_rubric_digest) = 64),
        workflow_id             TEXT NOT NULL,
        compiled_candidate_json TEXT NOT NULL,
        created_by              TEXT NOT NULL,
        created_at_us           INTEGER NOT NULL CHECK (created_at_us >= 0),
        PRIMARY KEY (candidate_spec_digest, candidate_rubric_digest)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS calibration_replay_grants (
        grant_id                 TEXT PRIMARY KEY,
        controller_request_id    TEXT NOT NULL UNIQUE,
        grant_generation         INTEGER NOT NULL CHECK (grant_generation >= 1),
        daemon_incarnation       TEXT NOT NULL CHECK (length(daemon_incarnation) = 64),
        requesting_principal     TEXT NOT NULL,
        owner_role               TEXT NOT NULL CHECK (owner_role IN ('operator', 'orchestrator')),
        run_id                   TEXT NOT NULL REFERENCES workflow_runs(run_id),
        workflow_id              TEXT NOT NULL,
        active_spec_digest       TEXT NOT NULL CHECK (length(active_spec_digest) = 64),
        active_rubric_digest     TEXT NOT NULL CHECK (length(active_rubric_digest) = 64),
        candidate_spec_digest    TEXT NOT NULL CHECK (length(candidate_spec_digest) = 64),
        candidate_rubric_digest  TEXT NOT NULL CHECK (length(candidate_rubric_digest) = 64),
        sample_set_digest        TEXT NOT NULL CHECK (length(sample_set_digest) = 64),
        approved_sample_ids_json TEXT NOT NULL,
        approved_decisions_route TEXT NOT NULL,
        approved_model_effort    TEXT NOT NULL,
        route_kind               TEXT NOT NULL CHECK (route_kind IN ('synthetic', 'live')),
        excerpt_disclosure_json  TEXT NOT NULL,
        max_replay_samples       INTEGER NOT NULL CHECK (max_replay_samples >= 1 AND max_replay_samples <= 200),
        max_replay_calls         INTEGER NOT NULL CHECK (max_replay_calls >= 1 AND max_replay_calls <= 400),
        max_replay_spend_microusd INTEGER NOT NULL CHECK (max_replay_spend_microusd >= 0),
        expires_at_ms            INTEGER NOT NULL CHECK (expires_at_ms >= 1),
        expires_at_boot_us       INTEGER NOT NULL CHECK (expires_at_boot_us >= 0),
        status                   TEXT NOT NULL CHECK (status IN (
                                     'active', 'executing', 'completed', 'revoked', 'expired'
                                 )),
        created_at_us            INTEGER NOT NULL CHECK (created_at_us >= 0),
        completed_at_us          INTEGER CHECK (completed_at_us IS NULL OR completed_at_us >= 0)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS calibration_replay_calls (
        call_id                     TEXT PRIMARY KEY,
        grant_id                    TEXT NOT NULL REFERENCES calibration_replay_grants(grant_id),
        sample_id                   TEXT NOT NULL,
        call_phase                  TEXT NOT NULL CHECK (call_phase IN ('primary', 'metrics_only_recheck')),
        route_id                    TEXT NOT NULL,
        reasoning_effort            TEXT NOT NULL,
        reservation_id              TEXT,
        reserved_microusd           INTEGER NOT NULL CHECK (reserved_microusd >= 0),
        settled_microusd            INTEGER NOT NULL CHECK (settled_microusd >= 0),
        status                      TEXT NOT NULL CHECK (status IN (
                                        'in_flight', 'completed', 'abstain', 'uncertain', 'canary_blocked'
                                    )),
        candidate_verdict_kind      TEXT,
        candidate_label             TEXT,
        candidate_class             TEXT,
        candidate_confusion_outcome TEXT,
        created_at_us               INTEGER NOT NULL CHECK (created_at_us >= 0),
        UNIQUE (grant_id, sample_id, call_phase)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS supervision_human_lease_releases (
        target_addr      TEXT NOT NULL,
        boot_id          TEXT NOT NULL,
        released_boot_us INTEGER NOT NULL CHECK (released_boot_us >= 0),
        released_wall_us INTEGER NOT NULL CHECK (released_wall_us >= 0),
        PRIMARY KEY (target_addr, boot_id)
    ) STRICT
    """,
)

_WAVE3A_POST_CREATE_STATEMENTS: tuple[str, ...] = (
    """
    CREATE INDEX IF NOT EXISTS idx_sup_nudge_run_time
        ON supervision_nudge_events(run_id, created_at_us)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_sup_nudge_run_addr_boot
        ON supervision_nudge_events(run_id, sandbox_addr, boot_id, created_boot_us)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_sup_wake_run_time
        ON supervision_orchestrator_wakes(run_id, created_at_us)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_sup_wake_run_boot
        ON supervision_orchestrator_wakes(run_id, boot_id, created_boot_us)
    """,
)


def _collect_missing_wave1d_columns(conn: sqlite3.Connection) -> list[str]:
    missing: list[str] = []
    cols_cache: dict[str, set[str]] = {}
    for table, col, alter_sql in _WAVE1D_MIGRATION_COLUMNS:
        if table not in cols_cache:
            cols_cache[table] = {
                str(r["name"]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
        if col not in cols_cache[table]:
            missing.append(alter_sql)
    return missing


def _collect_missing_wave1d_tables(conn: sqlite3.Connection) -> list[str]:
    existing_tables = {
        str(row["name"])
        for row in conn.execute("SELECT name FROM main.sqlite_master WHERE type = 'table'").fetchall()
    }
    missing: list[str] = []
    wave2c_added = False
    wave3a_added = False
    all_names = (
        "workflow_lease_revocations",
        "workflow_daemon_sessions",
        *_WAVE2A_TABLE_NAMES,
        *_WAVE2C_TABLE_NAMES,
        *_WAVE3A_TABLE_NAMES,
    )
    all_ddls = (*_WAVE1D_NEW_TABLES, *_WAVE2A_NEW_TABLES, *_WAVE2C_NEW_TABLES, *_WAVE3A_NEW_TABLES)
    for tbl_name, create_sql in zip(all_names, all_ddls, strict=True):
        if tbl_name not in existing_tables:
            missing.append(create_sql)
            if tbl_name in _WAVE2C_TABLE_NAMES:
                wave2c_added = True
            elif tbl_name in _WAVE3A_TABLE_NAMES:
                wave3a_added = True
    if wave2c_added:
        missing.extend(_WAVE2C_POST_CREATE_STATEMENTS)
    if wave3a_added:
        missing.extend(_WAVE3A_POST_CREATE_STATEMENTS)
    return missing


def _ensure_wave1d_schema_additions(conn: sqlite3.Connection) -> None:
    """Idempotently add Wave 1D, Wave 2A, and Wave 2C columns and STRICT tables to existing stores."""
    missing_stmts = _collect_missing_wave1d_columns(conn) + _collect_missing_wave1d_tables(conn)
    if not missing_stmts:
        return
    conn.execute(_SQL_BEGIN_IMMEDIATE)
    try:
        for stmt in missing_stmts:
            conn.execute(stmt)
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _initialize_schema(
    conn: sqlite3.Connection,
    *,
    init_supervisor_meta: bool,
    now_us: int,
    schema_mode: Literal["wave1c", "wave1b"] = "wave1c",
    auto_migrate: bool = False,
) -> None:
    existing_tables = {
        str(row["name"])
        for row in conn.execute("SELECT name FROM main.sqlite_master WHERE type = 'table'").fetchall()
    }
    if "workflow_awakeables" in existing_tables or "human_inbox_items" in existing_tables:
        detected = detect_inbox_schema_mode(conn)
        if detected == "invalid":
            raise WorkflowStoreError(
                _ERR_UNSAFE_SQLITE_SCHEMA,
                "Existing inbox/awakeable tables failed Wave 1B/Wave 1C schema validation",
            )
        if detected == "wave1b" and auto_migrate:
            migrate_wave1b_to_wave1c(conn)
        _ensure_wave1d_schema_additions(conn)
        if init_supervisor_meta:
            _ensure_supervisor_meta_tx(conn, now_us=now_us)
        return
    base_statements = _DDL_WAVE1B_STATEMENTS if schema_mode == "wave1b" else _DDL_STATEMENTS
    statements = (
        *base_statements,
        *_WAVE2A_NEW_TABLES,
        *_WAVE2C_NEW_TABLES,
        *_WAVE2C_POST_CREATE_STATEMENTS,
        *_WAVE3A_NEW_TABLES,
        *_WAVE3A_POST_CREATE_STATEMENTS,
    )
    conn.execute(_SQL_BEGIN_IMMEDIATE)
    try:
        for stmt in statements:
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
        self._conn_lock = threading.RLock()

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
        with self._conn_lock:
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
        with self._conn_lock:
            conn = self.conn
            if conn.in_transaction:
                raise WorkflowStoreError("NESTED_TRANSACTION", "write_tx cannot be nested")
            conn.execute(_SQL_BEGIN_IMMEDIATE)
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
        with self._conn_lock:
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
    schema_mode: Literal["wave1c", "wave1b"] = "wave1c",
    auto_migrate: bool = False,
) -> WorkflowStore:
    """Open and harden $STATE/registry.sqlite, verify schema hygiene, and apply Wave 1 DDL."""
    require_strict_int(busy_timeout_ms, label="busy_timeout_ms", min_value=0)
    if schema_mode not in ("wave1c", "wave1b"):
        raise WorkflowSchemaError("INVALID_SCHEMA_MODE", f"Unsupported schema_mode: {schema_mode!r}")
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
        conn = sqlite3.connect(
            db_uri, uri=True, isolation_level=None, check_same_thread=False
        )
        conn.row_factory = _dict_row_factory
        try:
            _verify_connected_db_identity(conn, trusted_dir, dir_fd, expected_dev_ino)
            _apply_connection_pragmas(conn, busy_timeout_ms)
            verify_sqlite_schema_hygiene(conn)
            init_ts = require_host_time_us(
                time.time_ns() // 1_000 if now_us is None else now_us,
                label="now_us",
                min_value=0,
            )
            _initialize_schema(
                conn,
                init_supervisor_meta=init_supervisor_meta,
                now_us=init_ts,
                schema_mode=schema_mode,
                auto_migrate=auto_migrate,
            )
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
    require_host_time_us(now_us, label="now_us", min_value=0)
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
    require_host_time_us(now_us, label="now_us", min_value=0)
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


def _close_open_inbox_rows_with_repin_in_tx(
    conn: sqlite3.Connection,
    open_rows: list[dict[str, Any]],
    *,
    new_status: str,
    now_us: int,
) -> list[dict[str, Any]]:
    updated: list[dict[str, Any]] = []
    for row in open_rows:
        old_rev = int(row["item_revision"])
        new_rev = old_rev + 1
        new_pin = compute_repinned_v2_if_valid_in_tx(conn, row, new_item_revision=new_rev)
        cur = conn.execute(
            """
            UPDATE human_inbox_items
               SET status = ?,
                   snooze_until_us = NULL,
                   item_revision = ?,
                   review_pin_v2_sha256 = ?,
                   updated_at_us = ?
             WHERE item_id = ? AND item_revision = ? AND status = 'open'
            """,
            (new_status, new_rev, new_pin, now_us, str(row["item_id"]), old_rev),
        )
        if cur.rowcount == 1:
            updated.append({"item_id": str(row["item_id"])})
    return updated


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
    open_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT * FROM human_inbox_items
             WHERE workflow_run_id = ?
               AND awakeable_ref = ?
               AND status = 'open'
            """,
            (run_id, awakeable_ref),
        ).fetchall()
    ]
    rows = _close_open_inbox_rows_with_repin_in_tx(
        conn, open_rows, new_status=new_status, now_us=now_us
    )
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
    open_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT * FROM human_inbox_items
             WHERE workflow_run_id = ?
               AND status = 'open'
               AND (dedupe_key IS NULL OR dedupe_key NOT LIKE 'incomplete_revocation:%')
            """,
            (run_id,),
        ).fetchall()
    ]
    rows = _close_open_inbox_rows_with_repin_in_tx(
        conn, open_rows, new_status=new_status, now_us=now_us
    )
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
    require_host_time_us(now_us, label="now_us", min_value=0)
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


def _bump_open_inbox_item_for_deadline_in_tx(
    conn: sqlite3.Connection,
    item_row: Mapping[str, Any],
    *,
    now_us: int,
    escalate: bool,
) -> str | None:
    old_rev = int(item_row["item_revision"])
    new_rev = old_rev + 1
    new_pin = compute_repinned_v2_if_valid_in_tx(
        conn, item_row, new_item_revision=new_rev
    )
    item_id = str(item_row["item_id"])
    if escalate:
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
            (new_rev, new_pin, now_us, item_id, old_rev),
        )
    else:
        inbox_cur = conn.execute(
            """
            UPDATE human_inbox_items
               SET item_revision = ?,
                   review_pin_v2_sha256 = ?,
                   updated_at_us = ?
             WHERE item_id = ?
               AND item_revision = ?
               AND status = 'open'
            """,
            (new_rev, new_pin, now_us, item_id, old_rev),
        )
    return item_id if inbox_cur.rowcount > 0 else None


def _update_awakeable_deadline_and_bump_inbox_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    token_hash: str,
    new_expires_at_us: int,
    now_us: int,
    mode: Literal["restore_paused", "escalate"],
) -> tuple[bool, list[str]]:
    """Single authorized writer for workflow_awakeables.expires_at_us.

    Atomically updates expires_at_us for one open awakeable and bumps item_revision,
    repins review_pin_v2_sha256, updates updated_at_us, and increments human_inbox_seq
    for every open human_inbox_items row bound to (run_id, token_hash) in the same
    caller-managed transaction.
    """
    _require_in_transaction(conn)
    require_host_time_us(new_expires_at_us, label="new_expires_at_us", min_value=0)
    require_host_time_us(now_us, label="now_us", min_value=0)
    if type(mode) is not str or mode not in _VALID_DEADLINE_UPDATE_MODES:
        raise WorkflowSchemaError(
            "INVALID_DEADLINE_MODE",
            f"Unsupported deadline update mode: {mode!r}",
        )

    escalate = mode == _MODE_ESCALATE
    if escalate:
        cur = conn.execute(
            """
            UPDATE workflow_awakeables
               SET escalated_at_us = ?,
                   expires_at_us = ?
             WHERE token_hash = ?
               AND run_id = ?
               AND escalated_at_us IS NULL
               AND consumed_at_us IS NULL
               AND invalidated_at_us IS NULL
               AND paused_remaining_ttl_us IS NULL
            """,
            (now_us, new_expires_at_us, token_hash, run_id),
        )
    else:
        cur = conn.execute(
            """
            UPDATE workflow_awakeables
               SET expires_at_us = ?,
                   paused_remaining_ttl_us = NULL
             WHERE token_hash = ?
               AND run_id = ?
               AND consumed_at_us IS NULL
               AND invalidated_at_us IS NULL
               AND paused_remaining_ttl_us IS NOT NULL
            """,
            (new_expires_at_us, token_hash, run_id),
        )

    if cur.rowcount != 1:
        return False, []

    open_items = [
        dict(r)
        for r in conn.execute(
            """
            SELECT * FROM human_inbox_items
             WHERE workflow_run_id = ?
               AND awakeable_ref = ?
               AND status = 'open'
             ORDER BY item_id ASC
            """,
            (run_id, token_hash),
        ).fetchall()
    ]
    bumped_ids: list[str] = []
    for item_row in open_items:
        bumped_id = _bump_open_inbox_item_for_deadline_in_tx(
            conn, item_row, now_us=now_us, escalate=escalate
        )
        if bumped_id is not None:
            bumped_ids.append(bumped_id)

    if bumped_ids:
        conn.execute("UPDATE human_inbox_seq SET last_seq = last_seq + 1 WHERE id = 1")
    return True, bumped_ids


def restore_paused_awakeables_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    now_us: int,
) -> list[str]:
    """Restore paused open awakeable deadlines for run_id and bump their open inbox items."""
    _require_in_transaction(conn)
    require_host_time_us(now_us, label="now_us", min_value=0)
    rows = conn.execute(
        """
        SELECT token_hash, paused_remaining_ttl_us
          FROM workflow_awakeables
         WHERE run_id = ?
           AND consumed_at_us IS NULL
           AND invalidated_at_us IS NULL
           AND paused_remaining_ttl_us IS NOT NULL
         ORDER BY token_hash ASC
        """,
        (run_id,),
    ).fetchall()
    bumped_all: list[str] = []
    for row in rows:
        remaining_us = max(0, int(row["paused_remaining_ttl_us"]))
        _, bumped = _update_awakeable_deadline_and_bump_inbox_in_tx(
            conn,
            run_id=run_id,
            token_hash=str(row["token_hash"]),
            new_expires_at_us=now_us + remaining_us,
            now_us=now_us,
            mode=_MODE_RESTORE_PAUSED,
        )
        bumped_all.extend(bumped)
    return sorted(bumped_all)


def escalate_awakeable_deadline_in_tx(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    token_hash: str,
    new_expires_at_us: int,
    now_us: int,
) -> tuple[bool, list[str]]:
    """Extend an open awakeable deadline on escalation and bump/escalate open inbox items."""
    return _update_awakeable_deadline_and_bump_inbox_in_tx(
        conn,
        run_id=run_id,
        token_hash=token_hash,
        new_expires_at_us=new_expires_at_us,
        now_us=now_us,
        mode=_MODE_ESCALATE,
    )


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
        UPDATE calibration_replay_grants
           SET status = 'revoked',
               completed_at_us = COALESCE(completed_at_us, ?)
         WHERE run_id = ?
           AND status IN ('active', 'executing')
        """,
        (now_us, run_id),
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
    conn.execute(
        "DELETE FROM workflow_worker_reservations WHERE run_id = ?",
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
    require_host_time_us(now_us, label="now_us", min_value=0)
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
