"""Unit tests for the hardened Wave 1 SQLite workflow store."""

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import unittest
from unittest import mock

from oc_workflow.canonical import (
    AUDIT_GENESIS_HASH,
    WORKFLOW_EVENT_HASH_DOMAIN,
    canonical_audit_json,
    domain_sha256,
)
from oc_workflow.errors import WorkflowSchemaError, WorkflowStoreError
from oc_workflow.store import (
    REQUIRED_STORE_TABLES,
    WORKFLOW_STRICT_TABLES,
    WorkflowStore,
    _update_awakeable_deadline_and_bump_inbox_in_tx,
    allocate_generations_in_tx,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
    ensure_supervisor_meta_in_tx,
    escalate_awakeable_deadline_in_tx,
    open_workflow_store,
    restore_paused_awakeables_in_tx,
    revoke_run_in_tx,
    supersede_gate_in_tx,
    verify_audit_chain,
    verify_workflow_event_chain,
)

_SHA_A = "a" * 64
_SHA_B = "b" * 64
_SHA_C = "c" * 64
_SHA_D = "d" * 64
_SHA_E = "e" * 64
_SHA_F = "f" * 64
_NOW_US = 1_760_000_000_123_456


def _make_private_dir(parent: Path, name: str = "state") -> Path:
    d = parent / name
    d.mkdir(mode=0o700)
    os.chmod(d, 0o700)
    return d


def _seed_snapshot_and_run(
    conn: sqlite3.Connection,
    *,
    run_id: str = "wfrun_001",
    instance_name: str = "inst-alpha",
    autonomy: str = "nudge_bounded",
    is_exclusive: int = 1,
    now_us: int = _NOW_US,
) -> None:
    conn.execute(
        """
        INSERT OR IGNORE INTO workflow_spec_snapshots
            (workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
             semantics_version, route_kind, source_provenance, plan_json, created_at_us)
        VALUES (?, ?, 'builtin/prd-crew', 1, 'wave1-statechart-v1', 'synthetic', 'built-in', '{}', ?)
        """,
        (_SHA_A, _SHA_B, now_us),
    )
    conn.execute(
        """
        INSERT INTO workflow_runs
            (run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
             mode, route_kind, semantics_version, status, pause_reasons_json,
             autonomy, is_exclusive, state_version, state_json, run_parameters_json,
             run_parameters_digest, lease_request_id, grant_generation, lease_expires_at_us,
             effective_target_scope_json, lease_caps_json, cumulative_usage_json,
             owner_principal, owner_role, started_by, started_by_role, survives_restart,
             last_event_seq, created_at_us, updated_at_us)
        VALUES (?, 'builtin/prd-crew', ?, ?, ?,
                'statechart', 'synthetic', 'wave1-statechart-v1', 'running', '[]',
                ?, ?, 1, '{}', '{}',
                ?, ?, 1, ?,
                '{}', '{}', '{}',
                'op:alice', 'operator', 'op:alice', 'operator', 1,
                0, ?, ?)
        """,
        (
            run_id,
            _SHA_B,
            _SHA_A,
            instance_name,
            autonomy,
            is_exclusive,
            _SHA_C,
            f"lr_{run_id}",
            now_us + 60_000_000,
            now_us,
            now_us,
        ),
    )


def _seed_lane_step_gate(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    lane_key: str,
    step_id: str,
    token_hash: str,
    item_id: str,
    now_us: int = _NOW_US,
) -> None:
    conn.execute(
        """
        INSERT INTO workflow_lane_state
            (run_id, lane_key, current_state, active_step_id, lane_seq,
             spawns_used, iteration_counts_json, status, updated_at_us)
        VALUES (?, ?, 'human_gate', ?, 1, 0, '{}', 'lane_paused', ?)
        """,
        (run_id, lane_key, step_id, now_us),
    )
    conn.execute(
        """
        INSERT INTO workflow_steps
            (run_id, step_id, lane_key, step_order, state_name, step_kind,
             effects_json, side_effecting, status, updated_at_us)
        VALUES (?, ?, ?, 1, 'human_gate', 'await_human_gate', '["post_human_gate"]', 0, 'awaiting_gate', ?)
        """,
        (run_id, step_id, lane_key, now_us),
    )
    conn.execute(
        """
        INSERT INTO workflow_awakeables
            (token_hash, run_id, lane_key, step_id, expected_lane_seq,
             allowed_resolver_role, on_timeout, created_at_us, expires_at_us, item_id)
        VALUES (?, ?, ?, ?, 1, 'OPERATOR_ONLY', 'fail', ?, ?, ?)
        """,
        (token_hash, run_id, lane_key, step_id, now_us, now_us + 300_000_000, item_id),
    )
    conn.execute(
        """
        UPDATE workflow_lane_state
           SET awaiting_awakeable_ref = ?
         WHERE run_id = ? AND lane_key = ?
        """,
        (token_hash, run_id, lane_key),
    )
    conn.execute(
        """
        INSERT INTO human_inbox_items
            (item_id, item_revision, content_digest, review_pin_v2_sha256,
             kind, severity, priority_rank, owner_scope, source_kind, source_id,
             source_label, lane_paused, awakeable_ref, status, workflow_run_id,
             lane_key, step_id, title, summary_md, evidence_json, actions_json,
             expected_lane_seq, spool_relpath, snooze_until_us, created_at_us, updated_at_us,
             gate_kind, audience_role)
        VALUES (?, 1, ?, ?,
                'human_gate_async', 'high', 80, ?, 'host_workflow_engine', ?,
                'built-in', 1, ?, 'open', ?,
                ?, ?, 'Review gate', 'Summary', '{}', '[]',
                1, ?, ?, ?, ?,
                'code_review', 'operator_only')
        """,
        (
            item_id,
            _SHA_D,
            _SHA_E,
            f"run:{run_id}",
            run_id,
            token_hash,
            run_id,
            lane_key,
            step_id,
            f"gates/{item_id}",
            now_us + 10_000_000,
            now_us,
            now_us,
        ),
    )


class TestWorkflowStoreDDLAndPragmas(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = _make_private_dir(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_open_creates_all_tables_pragmas_and_strict_enforcement(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            self.assertIsInstance(store, WorkflowStore)
            self.assertEqual(os.stat(store.db_path).st_mode & 0o777, 0o600)
            with store.read_conn() as conn:
                tables = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM main.sqlite_schema WHERE type = 'table'"
                    ).fetchall()
                }
                self.assertTrue(REQUIRED_STORE_TABLES.issubset(tables))
                self.assertEqual(len(WORKFLOW_STRICT_TABLES), 34)
                self.assertIn("workflow_lease_revocations", WORKFLOW_STRICT_TABLES)
                self.assertIn("workflow_daemon_sessions", WORKFLOW_STRICT_TABLES)
                for w2a_tbl in (
                    "metrics_rollups",
                    "supervision_dispatch_log",
                    "supervision_calibration_log",
                    "supervision_throttler_state",
                    "supervision_incident_deferrals",
                    "supervision_lane_progress_state",
                    "supervision_nudge_events",
                    "supervision_orchestrator_wakes",
                    "calibration_replay_candidates",
                    "calibration_replay_grants",
                    "calibration_replay_calls",
                ):
                    self.assertIn(w2a_tbl, WORKFLOW_STRICT_TABLES)

                strict_rows = {
                    row["name"]: int(row["strict"])
                    for row in conn.execute("PRAGMA main.table_list").fetchall()
                }
                for tbl in WORKFLOW_STRICT_TABLES:
                    self.assertEqual(strict_rows.get(tbl), 1, f"{tbl} must be STRICT")

                self.assertEqual(
                    str(conn.execute("PRAGMA journal_mode").fetchone()["journal_mode"]).lower(),
                    "wal",
                )
                self.assertEqual(int(conn.execute("PRAGMA synchronous").fetchone()["synchronous"]), 2)
                self.assertEqual(int(conn.execute("PRAGMA foreign_keys").fetchone()["foreign_keys"]), 1)
                self.assertEqual(
                    int(conn.execute("PRAGMA trusted_schema").fetchone()["trusted_schema"]), 0
                )
                self.assertEqual(int(conn.execute("PRAGMA busy_timeout").fetchone()["timeout"]), 5000)

            # STRICT rejects text in an INTEGER column
            with store.write_tx() as conn:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        "UPDATE workflow_generation_seq SET next_generation = 'not-an-int' WHERE id = 1"
                    )

    def test_trap_t9_composite_fk_and_awakeable_constraints(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                _seed_snapshot_and_run(
                    conn,
                    run_id="wfrun_obs",
                    instance_name="inst-obs",
                    autonomy="observe_only",
                    is_exclusive=0,
                )
                _seed_snapshot_and_run(
                    conn,
                    run_id="wfrun_exc",
                    instance_name="inst-exc",
                    autonomy="nudge_bounded",
                    is_exclusive=1,
                )

            # observe_only run cannot acquire exclusive lane lease
            with store.write_tx() as conn:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        """
                        INSERT INTO workflow_lane_leases
                            (sandbox_addr, incarnation_id, owner_workflow_run_id,
                             is_exclusive, grant_generation, acquired_at_us)
                        VALUES ('lane-1', 'inc-1', 'wfrun_obs', 1, 1, ?)
                        """,
                        (_NOW_US,),
                    )

            # exclusive run cannot insert observer subscription
            with store.write_tx() as conn:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        """
                        INSERT INTO workflow_observer_subscriptions
                            (run_id, is_exclusive, sandbox_addr, incarnation_id, subscribed_at_us)
                        VALUES ('wfrun_exc', 0, 'lane-1', 'inc-1', ?)
                        """,
                        (_NOW_US,),
                    )

            # valid exclusive lease and valid observer subscription succeed
            with store.write_tx() as conn:
                conn.execute(
                    """
                    INSERT INTO workflow_lane_leases
                        (sandbox_addr, incarnation_id, owner_workflow_run_id,
                         is_exclusive, grant_generation, acquired_at_us)
                    VALUES ('lane-1', 'inc-1', 'wfrun_exc', 1, 1, ?)
                    """,
                    (_NOW_US,),
                )
                conn.execute(
                    """
                    INSERT INTO workflow_observer_subscriptions
                        (run_id, is_exclusive, sandbox_addr, incarnation_id, subscribed_at_us)
                    VALUES ('wfrun_obs', 0, 'lane-1', 'inc-1', ?)
                    """,
                    (_NOW_US,),
                )

    def test_human_inbox_items_check_constraints(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                _seed_snapshot_and_run(conn, run_id="wfrun_chk")
                _seed_lane_step_gate(
                    conn,
                    run_id="wfrun_chk",
                    lane_key="lane-1",
                    step_id="step-1",
                    token_hash=_SHA_D,
                    item_id="gate_ok",
                )

            # auto_resolve_guard forbidden when lane_paused = 1 or awakeable_ref IS NOT NULL
            with store.write_tx() as conn:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        "UPDATE human_inbox_items SET auto_resolve_guard = 'progress' WHERE item_id = 'gate_ok'"
                    )

            # lane_paused = 1 requires source_kind = 'host_workflow_engine' and awakeable_ref IS NOT NULL
            with store.write_tx() as conn:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        """
                        INSERT INTO human_inbox_items
                            (item_id, content_digest, review_pin_v2_sha256, kind, severity,
                             owner_scope, source_kind, source_id, source_label, lane_paused,
                             awakeable_ref, status, title, summary_md, actions_json,
                             created_at_us, updated_at_us)
                        VALUES ('bad_gate', ?, ?, 'advisory', 'normal',
                                'run:wfrun_chk', 'orchestrator_advisory', 'orch', 'proposed-by-o',
                                1, NULL, 'open', 't', 's', '[]', ?, ?)
                        """,
                        (_SHA_D, _SHA_E, _NOW_US, _NOW_US),
                    )


class TestWorkflowStoreHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rejects_symlink_state_dir_and_symlink_ancestor(self) -> None:
        real_dir = _make_private_dir(self.root, "real")
        link_dir = self.root / "link"
        link_dir.symlink_to(real_dir)

        with self.assertRaises(WorkflowStoreError) as ctx:
            open_workflow_store(link_dir)
        self.assertTrue(ctx.exception.code.startswith("UNTRUSTED_"), ctx.exception.code)

        _make_private_dir(real_dir, "child")
        linked_child = link_dir / "child"
        with self.assertRaises(WorkflowStoreError) as ctx2:
            open_workflow_store(linked_child)
        self.assertTrue(ctx2.exception.code.startswith("UNTRUSTED_"), ctx2.exception.code)

    def test_rejects_group_writable_and_world_readable_state_dir(self) -> None:
        for mode_label, mode_val in (("group_writable_0775", 0o775), ("group_readable_0755", 0o755)):
            with self.subTest(mode=mode_label):
                bad_dir = self.root / f"bad_{mode_label}"
                bad_dir.mkdir()
                os.chmod(bad_dir, mode_val)
                with self.assertRaises(WorkflowStoreError) as ctx:
                    open_workflow_store(bad_dir)
                self.assertEqual(ctx.exception.code, "UNTRUSTED_DIR_MODE")

    def test_rejects_world_writable_non_sticky_parent(self) -> None:
        parent = self.root / "world_parent"
        parent.mkdir()
        os.chmod(parent, 0o777)
        try:
            child = _make_private_dir(parent, "state")
            with self.assertRaises(WorkflowStoreError) as ctx:
                open_workflow_store(child)
            self.assertEqual(ctx.exception.code, "UNTRUSTED_PARENT_WORLD_WRITABLE")
        finally:
            os.chmod(parent, 0o700)

    def test_rejects_opencode_sandbox_home(self) -> None:
        fake_home = _make_private_dir(self.root, "fake_home")
        fake_sandbox = _make_private_dir(fake_home, "opencode-sandbox")
        nested_state = _make_private_dir(fake_sandbox, "state")
        with mock.patch.dict(os.environ, {"HOME": str(fake_home)}):
            with self.assertRaises(WorkflowStoreError) as ctx1:
                open_workflow_store(fake_sandbox)
            self.assertTrue(ctx1.exception.code.startswith("UNTRUSTED_"), ctx1.exception.code)
            with self.assertRaises(WorkflowStoreError) as ctx2:
                open_workflow_store(nested_state)
            self.assertTrue(ctx2.exception.code.startswith("UNTRUSTED_"), ctx2.exception.code)

    def test_rejects_symlink_and_bad_mode_and_hardlink_db_file(self) -> None:
        state_dir = _make_private_dir(self.root, "state_sym")
        target = self.root / "outside.sqlite"
        target.write_bytes(b"")
        os.chmod(target, 0o600)
        (state_dir / "registry.sqlite").symlink_to(target)
        with self.assertRaises(WorkflowStoreError) as ctx:
            open_workflow_store(state_dir)
        self.assertEqual(ctx.exception.code, "UNSAFE_DB_FILE")

        state_dir2 = _make_private_dir(self.root, "state_mode")
        db_file = state_dir2 / "registry.sqlite"
        db_file.write_bytes(b"")
        os.chmod(db_file, 0o644)
        with self.assertRaises(WorkflowStoreError) as ctx2:
            open_workflow_store(state_dir2)
        self.assertEqual(ctx2.exception.code, "UNSAFE_DB_FILE")

        state_dir3 = _make_private_dir(self.root, "state_hardlink")
        db_file3 = state_dir3 / "registry.sqlite"
        db_file3.write_bytes(b"")
        os.chmod(db_file3, 0o600)
        os.link(db_file3, self.root / "hardlink.sqlite")
        with self.assertRaises(WorkflowStoreError) as ctx3:
            open_workflow_store(state_dir3)
        self.assertEqual(ctx3.exception.code, "UNSAFE_DB_FILE")

    def test_rejects_symlink_or_world_readable_wal_sidecar(self) -> None:
        state_dir = _make_private_dir(self.root, "state_wal_sym")
        wal_target = self.root / "evil.wal"
        wal_target.write_bytes(b"")
        os.chmod(wal_target, 0o600)
        (state_dir / "registry.sqlite-wal").symlink_to(wal_target)
        with self.assertRaises(WorkflowStoreError) as ctx:
            open_workflow_store(state_dir)
        self.assertEqual(ctx.exception.code, "UNSAFE_DB_FILE")

        state_dir2 = _make_private_dir(self.root, "state_wal_mode")
        wal_file = state_dir2 / "registry.sqlite-wal"
        wal_file.write_bytes(b"")
        os.chmod(wal_file, 0o644)
        with self.assertRaises(WorkflowStoreError) as ctx2:
            open_workflow_store(state_dir2)
        self.assertEqual(ctx2.exception.code, "UNSAFE_DB_FILE")

        for suffix in ("-shm", "-journal"):
            with self.subTest(suffix=suffix):
                sd = _make_private_dir(self.root, f"state_sym{suffix}")
                tgt = self.root / f"evil{suffix}"
                tgt.write_bytes(b"")
                os.chmod(tgt, 0o600)
                (sd / f"registry.sqlite{suffix}").symlink_to(tgt)
                with self.assertRaises(WorkflowStoreError) as ctx_s:
                    open_workflow_store(sd)
                self.assertEqual(ctx_s.exception.code, "UNSAFE_DB_FILE")

        sd_hl = _make_private_dir(self.root, "state_sidecar_hardlink")
        sc = sd_hl / "registry.sqlite-wal"
        sc.write_bytes(b"")
        os.chmod(sc, 0o600)
        os.link(sc, self.root / "wal_hardlink")
        with self.assertRaises(WorkflowStoreError) as ctx_hl:
            open_workflow_store(sd_hl)
        self.assertEqual(ctx_hl.exception.code, "UNSAFE_DB_FILE")

        sd_nul = _make_private_dir(self.root, "state_nul")
        with self.assertRaises(WorkflowStoreError) as ctx_nul:
            open_workflow_store(sd_nul, db_filename="bad\x00name.sqlite")
        self.assertEqual(ctx_nul.exception.code, "UNSAFE_DB_FILE")

    def test_rejects_preexisting_trigger_view_and_virtual_table(self) -> None:
        for kind, sql in (
            (
                "trigger",
                "CREATE TABLE t (x INTEGER); CREATE TRIGGER tr AFTER INSERT ON t BEGIN SELECT 1; END;",
            ),
            ("view", "CREATE VIEW v AS SELECT 1 AS x;"),
            ("virtual_table", "CREATE VIRTUAL TABLE vt USING fts5(body);"),
            ("mixed_case_virtual_table", "CrEaTe  ViRtUaL\tTaBlE vt2 USING fts5(body);"),
            (
                "comment_smuggled_virtual_table",
                "CREATE /*comment*/ VIRTUAL TABLE vt3 USING fts5(body);",
            ),
            (
                "preseeded_non_strict_workflow_table",
                "CREATE TABLE workflow_generation_seq (id INTEGER PRIMARY KEY, next_generation INTEGER);",
            ),
        ):
            with self.subTest(kind=kind):
                state_dir = _make_private_dir(self.root, f"state_{kind}")
                db_path = state_dir / "registry.sqlite"
                raw = sqlite3.connect(str(db_path))
                try:
                    raw.executescript(sql)
                finally:
                    raw.close()
                os.chmod(db_path, 0o600)
                with self.assertRaises(WorkflowStoreError) as ctx:
                    open_workflow_store(state_dir)
                self.assertEqual(ctx.exception.code, "UNSAFE_SQLITE_SCHEMA")


class TestWorkflowStorePrimitives(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = _make_private_dir(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_write_tx_rollback_and_no_nesting(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            def _abort_tx() -> None:
                with store.write_tx() as conn:
                    allocate_generations_in_tx(conn, count=2)
                    raise RuntimeError("abort tx")

            with self.assertRaises(RuntimeError):
                _abort_tx()

            with store.write_tx() as conn:
                gens = allocate_generations_in_tx(conn, count=1)
                self.assertEqual(gens, [1])
                with self.assertRaises(WorkflowStoreError) as ctx:
                    with store.write_tx():
                        pass
                self.assertEqual(ctx.exception.code, "NESTED_TRANSACTION")

    def test_allocate_generations_monotonic_across_reopen(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                self.assertEqual(allocate_generations_in_tx(conn, count=1), [1])
                self.assertEqual(allocate_generations_in_tx(conn, count=3), [2, 3, 4])
                with self.assertRaises(WorkflowSchemaError):
                    allocate_generations_in_tx(conn, count=0)
                with self.assertRaises(WorkflowSchemaError):
                    allocate_generations_in_tx(conn, count=True)  # type: ignore[arg-type]

        with open_workflow_store(self.state_dir, now_us=_NOW_US + 1) as store2:
            with store2.write_tx() as conn:
                self.assertEqual(allocate_generations_in_tx(conn, count=2), [5, 6])

    def test_audit_log_hash_chain_parity_and_tamper_detection(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                h1 = append_audit_log_in_tx(
                    conn,
                    actor="operator:alice",
                    action="workflow.start",
                    target="wfrun_001",
                    outcome="ok",
                    detail={"workflow_id": "builtin/prd-crew"},
                    now_us=_NOW_US,
                )
                h2 = append_audit_log_in_tx(
                    conn,
                    actor="operator:alice",
                    action="workflow.resume",
                    target="wfrun_001",
                    outcome="ok",
                    detail={"grant_generation": 2},
                    now_us=_NOW_US + 500,
                )

            self.assertIsInstance(h1, str)
            self.assertEqual(len(h1), 64)
            self.assertNotEqual(h1, h2)

            # Verify exact byte-for-byte parity with oc_registry._compute_audit_hash formula
            expected_detail_json = canonical_audit_json(
                {"ts_us": _NOW_US, "workflow_id": "builtin/prd-crew"}
            )
            expected_payload = canonical_audit_json(
                {
                    "actor": "operator:alice",
                    "action": "workflow.start",
                    "target": "wfrun_001",
                    "outcome": "ok",
                    "detail_json": expected_detail_json,
                    "created_at": _NOW_US / 1_000_000.0,
                }
            )
            expected_h1 = hashlib.sha256(
                f"{AUDIT_GENESIS_HASH}{expected_payload}".encode("utf-8")
            ).hexdigest()
            self.assertEqual(h1, expected_h1)

            with store.read_conn() as conn:
                self.assertEqual(verify_audit_chain(conn), 2)
                row1 = conn.execute("SELECT * FROM audit_log ORDER BY id ASC LIMIT 1").fetchone()
                self.assertEqual(json.loads(row1["detail_json"])["ts_us"], _NOW_US)
                self.assertEqual(row1["prev_hash"], AUDIT_GENESIS_HASH)
                self.assertEqual(row1["entry_hash"], h1)

            # Tamper with each field and non-TEXT/non-finite storage classes
            tamper_cases = (
                ("outcome", "UPDATE audit_log SET outcome = 'tampered' WHERE id = 1"),
                ("detail_json", "UPDATE audit_log SET detail_json = '{}' WHERE id = 1"),
                ("prev_hash", f"UPDATE audit_log SET prev_hash = '{_SHA_A}' WHERE id = 1"),
                ("entry_hash", f"UPDATE audit_log SET entry_hash = '{_SHA_A}' WHERE id = 1"),
                ("created_at_float", "UPDATE audit_log SET created_at = 1.5 WHERE id = 1"),
                ("created_at_str", "UPDATE audit_log SET created_at = 'corrupt' WHERE id = 1"),
                ("created_at_inf", "UPDATE audit_log SET created_at = 1e999 WHERE id = 1"),
            )
            for label, sql in tamper_cases:
                with self.subTest(tamper=label):
                    with store.write_tx() as conn:
                        row_backup = dict(
                            conn.execute("SELECT * FROM audit_log WHERE id = 1").fetchone()
                        )
                        conn.execute(sql)
                        with self.assertRaises(WorkflowStoreError) as ctx:
                            verify_audit_chain(conn)
                        self.assertEqual(ctx.exception.code, "AUDIT_CHAIN_BROKEN")
                        conn.execute(
                            """
                            UPDATE audit_log
                               SET actor = ?, action = ?, target = ?, outcome = ?,
                                   detail_json = ?, created_at = ?, prev_hash = ?, entry_hash = ?
                             WHERE id = 1
                            """,
                            (
                                row_backup["actor"],
                                row_backup["action"],
                                row_backup["target"],
                                row_backup["outcome"],
                                row_backup["detail_json"],
                                row_backup["created_at"],
                                row_backup["prev_hash"],
                                row_backup["entry_hash"],
                            ),
                        )

            # Non-TEXT storage class masquerading as numeric string must fail verification
            with store.write_tx() as conn:
                append_audit_log_in_tx(
                    conn,
                    actor="123",
                    action="workflow.ping",
                    target="wfrun_001",
                    outcome="ok",
                    detail={},
                    now_us=_NOW_US + 900,
                )
                conn.execute("UPDATE audit_log SET actor = CAST('123' AS BLOB) WHERE id = 3")
                with self.assertRaises(WorkflowStoreError) as ctx_type:
                    verify_audit_chain(conn)
                self.assertEqual(ctx_type.exception.code, "AUDIT_CHAIN_BROKEN")

    def test_workflow_event_log_chain_run_sync_and_tamper_detection(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                _seed_snapshot_and_run(conn, run_id="wfrun_001")
                seq1, h1 = append_workflow_event_in_tx(
                    conn,
                    run_id=None,
                    event_type="supervisor_boot",
                    payload={"epoch": 1},
                    now_us=_NOW_US + 10,
                )
                seq2, h2 = append_workflow_event_in_tx(
                    conn,
                    run_id="wfrun_001",
                    event_type="run_started",
                    payload={"grant_generation": 1},
                    now_us=_NOW_US + 20,
                    lane_key="main",
                    step_id="step_1",
                )

            self.assertEqual((seq1, seq2), (1, 2))
            expected_h1 = domain_sha256(
                WORKFLOW_EVENT_HASH_DOMAIN,
                {
                    "seq": 1,
                    "supervisor_epoch": 1,
                    "event_type": "supervisor_boot",
                    "run_id": None,
                    "lane_key": None,
                    "step_id": None,
                    "payload_json": '{"epoch":1}',
                    "created_at_us": _NOW_US + 10,
                    "prev_hash": AUDIT_GENESIS_HASH,
                },
            )
            self.assertEqual(h1, expected_h1)

            with store.read_conn() as conn:
                self.assertEqual(verify_workflow_event_chain(conn), (2, h2))
                self.assertEqual(verify_workflow_event_chain(conn, "wfrun_001"), (2, h2))
                run_row = conn.execute(
                    "SELECT last_event_seq FROM workflow_runs WHERE run_id = 'wfrun_001'"
                ).fetchone()
                self.assertEqual(int(run_row["last_event_seq"]), 2)

            # Tampering with workflow_runs.last_event_seq fails closed
            with store.write_tx() as conn:
                conn.execute("UPDATE workflow_runs SET last_event_seq = 1 WHERE run_id = 'wfrun_001'")
            with store.read_conn() as conn:
                with self.assertRaises(WorkflowStoreError) as ctx_run:
                    verify_workflow_event_chain(conn, "wfrun_001")
                self.assertEqual(ctx_run.exception.code, "EVENT_CHAIN_BROKEN")
            with store.write_tx() as conn:
                conn.execute("UPDATE workflow_runs SET last_event_seq = 2 WHERE run_id = 'wfrun_001'")

            # Deleting supervisor_meta row 1 fails closed
            with store.write_tx() as conn:
                meta_backup = dict(conn.execute("SELECT * FROM supervisor_meta WHERE id = 1").fetchone())
                conn.execute("DELETE FROM supervisor_meta WHERE id = 1")
                with self.assertRaises(WorkflowStoreError) as ctx_meta:
                    verify_workflow_event_chain(conn)
                self.assertEqual(ctx_meta.exception.code, "EVENT_CHAIN_BROKEN")
                conn.execute(
                    """
                    INSERT INTO supervisor_meta
                        (id, journal_id, current_epoch, last_event_seq, head_hash, dirty_shutdown, updated_at_us)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        meta_backup["id"],
                        meta_backup["journal_id"],
                        meta_backup["current_epoch"],
                        meta_backup["last_event_seq"],
                        meta_backup["head_hash"],
                        meta_backup["dirty_shutdown"],
                        meta_backup["updated_at_us"],
                    ),
                )

            # Tampering with payload breaks verification
            with store.write_tx() as conn:
                conn.execute(
                    "UPDATE workflow_event_log SET payload_json = '{\"epoch\":99}' WHERE seq = 1"
                )
            with store.read_conn() as conn:
                with self.assertRaises(WorkflowStoreError) as ctx:
                    verify_workflow_event_chain(conn, "wfrun_001")
                self.assertEqual(ctx.exception.code, "EVENT_CHAIN_BROKEN")

    def test_supersede_gate_single_and_run_wide(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                _seed_snapshot_and_run(conn, run_id="wfrun_gate")
                _seed_lane_step_gate(
                    conn,
                    run_id="wfrun_gate",
                    lane_key="lane-a",
                    step_id="step-a1",
                    token_hash=_SHA_D,
                    item_id="gate_a1",
                )
                _seed_lane_step_gate(
                    conn,
                    run_id="wfrun_gate",
                    lane_key="lane-b",
                    step_id="step-b1",
                    token_hash=_SHA_F,
                    item_id="gate_b1",
                )

            # Invalid and unhashable status rejected
            with store.write_tx() as conn:
                for bad_status in ("resolved", ["superseded"]):
                    with self.assertRaises(WorkflowSchemaError):
                        supersede_gate_in_tx(
                            conn,
                            run_id="wfrun_gate",
                            new_status=bad_status,  # type: ignore[arg-type]
                            reason="bad",
                            now_us=_NOW_US + 100,
                        )

            # Single awakeable supersede leaves sibling lane-b untouched
            with store.write_tx() as conn:
                evicted = supersede_gate_in_tx(
                    conn,
                    run_id="wfrun_gate",
                    awakeable_ref=_SHA_D,
                    new_status="superseded",
                    reason="lane_advanced",
                    now_us=_NOW_US + 100,
                )
            self.assertEqual(evicted, ["gate_a1"])

            with store.read_conn() as conn:
                aw_a = conn.execute(
                    "SELECT invalidated_at_us, invalidated_reason FROM workflow_awakeables WHERE token_hash = ?",
                    (_SHA_D,),
                ).fetchone()
                self.assertEqual(int(aw_a["invalidated_at_us"]), _NOW_US + 100)
                self.assertEqual(aw_a["invalidated_reason"], "lane_advanced")

                item_a = conn.execute(
                    "SELECT status, snooze_until_us, item_revision FROM human_inbox_items WHERE item_id = 'gate_a1'"
                ).fetchone()
                self.assertEqual(item_a["status"], "superseded")
                self.assertIsNone(item_a["snooze_until_us"])
                self.assertEqual(int(item_a["item_revision"]), 2)

                lane_a = conn.execute(
                    "SELECT awaiting_awakeable_ref FROM workflow_lane_state WHERE run_id = 'wfrun_gate' AND lane_key = 'lane-a'"
                ).fetchone()
                self.assertIsNone(lane_a["awaiting_awakeable_ref"])

                item_b = conn.execute(
                    "SELECT status FROM human_inbox_items WHERE item_id = 'gate_b1'"
                ).fetchone()
                self.assertEqual(item_b["status"], "open")

                seq1 = int(
                    conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()[
                        "last_seq"
                    ]
                )
                self.assertEqual(seq1, 1)

            # Run-wide expire closes remaining lane-b gate
            with store.write_tx() as conn:
                evicted2 = supersede_gate_in_tx(
                    conn,
                    run_id="wfrun_gate",
                    awakeable_ref=None,
                    new_status="expired",
                    reason="gate_timeout",
                    now_us=_NOW_US + 200,
                )
            self.assertEqual(evicted2, ["gate_b1"])

            with store.read_conn() as conn:
                aw_b = conn.execute(
                    "SELECT invalidated_at_us, invalidated_reason FROM workflow_awakeables WHERE token_hash = ?",
                    (_SHA_F,),
                ).fetchone()
                self.assertEqual(int(aw_b["invalidated_at_us"]), _NOW_US + 200)
                self.assertEqual(aw_b["invalidated_reason"], "gate_timeout")

                item_b = conn.execute(
                    "SELECT status, snooze_until_us, item_revision FROM human_inbox_items WHERE item_id = 'gate_b1'"
                ).fetchone()
                self.assertEqual(item_b["status"], "expired")
                self.assertIsNone(item_b["snooze_until_us"])
                self.assertEqual(int(item_b["item_revision"]), 2)

                seq2 = int(
                    conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()[
                        "last_seq"
                    ]
                )
                self.assertEqual(seq2, 2)

    def test_in_tx_helpers_require_active_transaction(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            conn = store.conn
            self.assertFalse(conn.in_transaction)
            calls = (
                ("ensure_supervisor_meta_in_tx", lambda: ensure_supervisor_meta_in_tx(conn, now_us=_NOW_US)),
                ("allocate_generations_in_tx", lambda: allocate_generations_in_tx(conn, count=1)),
                (
                    "append_audit_log_in_tx",
                    lambda: append_audit_log_in_tx(
                        conn,
                        actor="op:alice",
                        action="workflow.ping",
                        target="wfrun_1",
                        outcome="ok",
                        detail={},
                        now_us=_NOW_US,
                    ),
                ),
                (
                    "append_workflow_event_in_tx",
                    lambda: append_workflow_event_in_tx(
                        conn,
                        run_id=None,
                        event_type="ping",
                        payload={},
                        now_us=_NOW_US,
                    ),
                ),
                (
                    "supersede_gate_in_tx",
                    lambda: supersede_gate_in_tx(
                        conn,
                        run_id="wfrun_1",
                        new_status="superseded",
                        reason="test",
                        now_us=_NOW_US,
                    ),
                ),
                (
                    "revoke_run_in_tx",
                    lambda: revoke_run_in_tx(
                        conn,
                        run_id="wfrun_1",
                        actor_id="op:alice",
                        reason="test",
                        now_us=_NOW_US,
                    ),
                ),
            )
            for name, fn in calls:
                with self.subTest(helper=name):
                    with self.assertRaises(WorkflowStoreError) as ctx:
                        fn()
                    self.assertEqual(ctx.exception.code, "TRANSACTION_REQUIRED")

    def test_verify_workflow_event_chain_global_detects_tampered_run_last_event_seq(self) -> None:
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                _seed_snapshot_and_run(conn, run_id="wfrun_with_ev", instance_name="inst-ev")
                _seed_snapshot_and_run(conn, run_id="wfrun_zero_ev", instance_name="inst-zero")
                append_workflow_event_in_tx(
                    conn,
                    run_id="wfrun_with_ev",
                    event_type="run_started",
                    payload={"ok": True},
                    now_us=_NOW_US + 10,
                )

            with store.read_conn() as conn:
                seq, _ = verify_workflow_event_chain(conn)
                self.assertEqual(seq, 1)

            # Tamper run with events
            with store.write_tx() as conn:
                conn.execute(
                    "UPDATE workflow_runs SET last_event_seq = 0 WHERE run_id = 'wfrun_with_ev'"
                )
            with store.read_conn() as conn:
                with self.assertRaises(WorkflowStoreError) as ctx1:
                    verify_workflow_event_chain(conn)
                self.assertEqual(ctx1.exception.code, "EVENT_CHAIN_BROKEN")
            with store.write_tx() as conn:
                conn.execute(
                    "UPDATE workflow_runs SET last_event_seq = 1 WHERE run_id = 'wfrun_with_ev'"
                )

            # Tamper run with 0 events
            with store.write_tx() as conn:
                conn.execute(
                    "UPDATE workflow_runs SET last_event_seq = 1 WHERE run_id = 'wfrun_zero_ev'"
                )
            with store.read_conn() as conn:
                with self.assertRaises(WorkflowStoreError) as ctx2:
                    verify_workflow_event_chain(conn)
                self.assertEqual(ctx2.exception.code, "EVENT_CHAIN_BROKEN")

    def test_revoke_run_in_tx_cancels_active_preserves_terminal_and_uncertain(self) -> None:
        class _RecordingLeasePort:
            def __init__(self) -> None:
                self.released: list[tuple[str, int, str, int]] = []

            def release_run_lease_in_tx(
                self,
                txn: sqlite3.Connection,
                *,
                run_id: str,
                grant_generation: int,
                reason: str,
                now_us: int,
            ) -> None:
                del txn
                self.released.append((run_id, grant_generation, reason, now_us))

        lease_port = _RecordingLeasePort()
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                _seed_snapshot_and_run(conn, run_id="wfrun_rev", instance_name="inst-rev")
                conn.execute(
                    """
                    UPDATE workflow_runs
                       SET status = 'paused',
                           pause_reasons_json = '["manual_pause"]',
                           paused_at_us = ?
                     WHERE run_id = 'wfrun_rev'
                    """,
                    (_NOW_US,),
                )
                # Gate lane (lane_paused + awaiting_gate step + awakeable + open inbox item)
                _seed_lane_step_gate(
                    conn,
                    run_id="wfrun_rev",
                    lane_key="lane-gate",
                    step_id="step-gate",
                    token_hash=_SHA_D,
                    item_id="gate_rev",
                )
                # Active lane with pending, leased, uncertain_needs_reconcile, and completed steps
                conn.execute(
                    """
                    INSERT INTO workflow_lane_state
                        (run_id, lane_key, current_state, active_step_id, lane_seq,
                         spawns_used, iteration_counts_json, status, updated_at_us)
                    VALUES ('wfrun_rev', 'lane-active', 'verify', 'step-leased', 1, 0, '{}', 'active', ?)
                    """,
                    (_NOW_US,),
                )
                # Already-terminal lanes that MUST be preserved
                conn.execute(
                    """
                    INSERT INTO workflow_lane_state
                        (run_id, lane_key, current_state, active_step_id, lane_seq,
                         spawns_used, iteration_counts_json, status, updated_at_us)
                    VALUES
                        ('wfrun_rev', 'lane-done', 'done', 'step-done', 2, 0, '{}', 'completed', ?),
                        ('wfrun_rev', 'lane-fail', 'err', 'step-fail', 2, 0, '{}', 'failed', ?)
                    """,
                    (_NOW_US, _NOW_US),
                )
                conn.execute(
                    """
                    INSERT INTO workflow_steps
                        (run_id, step_id, lane_key, step_order, state_name, step_kind,
                         effects_json, side_effecting, status, updated_at_us)
                    VALUES
                        ('wfrun_rev', 'step-pending', 'lane-active', 1, 'verify', 'execute', '["run_safe_verify"]', 0, 'pending', ?),
                        ('wfrun_rev', 'step-leased', 'lane-active', 2, 'verify', 'execute', '["run_safe_verify"]', 0, 'leased', ?),
                        ('wfrun_rev', 'step-uncertain', 'lane-active', 3, 'ship', 'execute', '["spawn_lane"]', 1, 'uncertain_needs_reconcile', ?),
                        ('wfrun_rev', 'step-done', 'lane-done', 4, 'done', 'execute', '["terminal_complete"]', 0, 'completed', ?)
                    """,
                    (_NOW_US, _NOW_US, _NOW_US, _NOW_US),
                )
                # Timers: pending, suspended (with suspended_at_us), fired
                conn.execute(
                    """
                    INSERT INTO workflow_timers
                        (timer_id, run_id, lane_key, fire_at_monotonic_offset, fire_at_wall_us,
                         kind, payload_json, status, suspended_at_us, created_at_us)
                    VALUES
                        ('tmr-pending', 'wfrun_rev', 'lane-active', 100, ?, 'tick', '{}', 'pending', NULL, ?),
                        ('tmr-suspended', 'wfrun_rev', 'lane-active', 200, ?, 'tick', '{}', 'suspended', ?, ?),
                        ('tmr-fired', 'wfrun_rev', 'lane-done', 50, ?, 'tick', '{}', 'fired', NULL, ?)
                    """,
                    (
                        _NOW_US + 100,
                        _NOW_US,
                        _NOW_US + 200,
                        _NOW_US + 50,
                        _NOW_US,
                        _NOW_US + 50,
                        _NOW_US,
                    ),
                )
                # Exclusive lane lease
                conn.execute(
                    """
                    INSERT INTO workflow_lane_leases
                        (sandbox_addr, incarnation_id, owner_workflow_run_id,
                         is_exclusive, grant_generation, acquired_at_us)
                    VALUES ('lane-active', 'inc-1', 'wfrun_rev', 1, 1, ?)
                    """,
                    (_NOW_US,),
                )

            with store.write_tx() as conn:
                superseded = revoke_run_in_tx(
                    conn,
                    run_id="wfrun_rev",
                    actor_id="operator:alice",
                    reason="operator_abort",
                    now_us=_NOW_US + 500,
                    lease_port=lease_port,  # type: ignore[arg-type]
                )
            self.assertEqual(superseded, ["gate_rev"])
            self.assertEqual(lease_port.released, [("wfrun_rev", 1, "operator_abort", _NOW_US + 500)])

            with store.read_conn() as conn:
                run_row = conn.execute(
                    "SELECT status, pause_reasons_json, paused_at_us, state_version, updated_at_us "
                    "FROM workflow_runs WHERE run_id = 'wfrun_rev'"
                ).fetchone()
                self.assertEqual(run_row["status"], "revoked")
                self.assertEqual(run_row["pause_reasons_json"], "[]")
                self.assertIsNone(run_row["paused_at_us"])
                self.assertEqual(int(run_row["state_version"]), 2)
                self.assertEqual(int(run_row["updated_at_us"]), _NOW_US + 500)

                lanes = {
                    row["lane_key"]: (row["status"], row["awaiting_awakeable_ref"])
                    for row in conn.execute(
                        "SELECT lane_key, status, awaiting_awakeable_ref FROM workflow_lane_state WHERE run_id = 'wfrun_rev'"
                    ).fetchall()
                }
                self.assertEqual(lanes["lane-active"], ("revoked", None))
                self.assertEqual(lanes["lane-gate"], ("revoked", None))
                self.assertEqual(lanes["lane-done"], ("completed", None))
                self.assertEqual(lanes["lane-fail"], ("failed", None))

                steps = {
                    row["step_id"]: (row["status"], row["failure_reason"])
                    for row in conn.execute(
                        "SELECT step_id, status, failure_reason FROM workflow_steps WHERE run_id = 'wfrun_rev'"
                    ).fetchall()
                }
                self.assertEqual(steps["step-pending"], ("cancelled", "operator_abort"))
                self.assertEqual(steps["step-leased"], ("cancelled", "operator_abort"))
                self.assertEqual(steps["step-gate"], ("cancelled", "operator_abort"))
                self.assertEqual(steps["step-uncertain"], ("uncertain_needs_reconcile", None))
                self.assertEqual(steps["step-done"], ("completed", None))

                timers = {
                    row["timer_id"]: (row["status"], row["suspended_at_us"])
                    for row in conn.execute(
                        "SELECT timer_id, status, suspended_at_us FROM workflow_timers WHERE run_id = 'wfrun_rev'"
                    ).fetchall()
                }
                self.assertEqual(timers["tmr-pending"], ("cancelled", None))
                self.assertEqual(timers["tmr-suspended"], ("cancelled", None))
                self.assertEqual(timers["tmr-fired"], ("fired", None))

                leases = conn.execute(
                    "SELECT * FROM workflow_lane_leases WHERE owner_workflow_run_id = 'wfrun_rev'"
                ).fetchall()
                self.assertEqual(leases, [])

                audit = conn.execute(
                    "SELECT actor, action, target, outcome, detail_json FROM audit_log ORDER BY id DESC LIMIT 1"
                ).fetchone()
                self.assertEqual(audit["actor"], "operator:alice")
                self.assertEqual(audit["action"], "workflow.revoked")
                self.assertEqual(audit["target"], "wfrun_rev")
                self.assertEqual(audit["outcome"], "revoked")
                self.assertEqual(json.loads(audit["detail_json"])["superseded_item_ids"], ["gate_rev"])

                self.assertEqual(verify_audit_chain(conn), 1)
                ev_seq, _ = verify_workflow_event_chain(conn)
                self.assertEqual(ev_seq, 1)

            # Idempotent re-revoke preserves state_version, last_event_seq, audit/event count, and lease_port
            with store.write_tx() as conn:
                superseded_again = revoke_run_in_tx(
                    conn,
                    run_id="wfrun_rev",
                    actor_id="operator:alice",
                    reason="operator_abort",
                    now_us=_NOW_US + 600,
                    lease_port=lease_port,  # type: ignore[arg-type]
                )
            self.assertEqual(superseded_again, [])
            self.assertEqual(len(lease_port.released), 1)
            with store.read_conn() as conn:
                run_after = conn.execute(
                    "SELECT state_version, last_event_seq FROM workflow_runs WHERE run_id = 'wfrun_rev'"
                ).fetchone()
                self.assertEqual(int(run_after["state_version"]), 2)
                self.assertEqual(int(run_after["last_event_seq"]), 1)
                self.assertEqual(verify_audit_chain(conn), 1)
                ev_seq_after, _ = verify_workflow_event_chain(conn)
                self.assertEqual(ev_seq_after, 1)

            # Missing run, control/bidi, and blank reason/actor_id fail closed
            with store.write_tx() as conn:
                with self.assertRaises(WorkflowStoreError) as ctx_missing:
                    revoke_run_in_tx(
                        conn,
                        run_id="wfrun_missing",
                        actor_id="operator:alice",
                        reason="abort",
                        now_us=_NOW_US + 700,
                    )
                self.assertEqual(ctx_missing.exception.code, "RUN_NOT_FOUND")
                for bad_reason in ("bad\x1breason", "", "   "):
                    with self.assertRaises(WorkflowSchemaError):
                        revoke_run_in_tx(
                            conn,
                            run_id="wfrun_rev",
                            actor_id="operator:alice",
                            reason=bad_reason,
                            now_us=_NOW_US + 700,
                        )
                for bad_actor in ("", " \t "):
                    with self.assertRaises(WorkflowSchemaError):
                        revoke_run_in_tx(
                            conn,
                            run_id="wfrun_rev",
                            actor_id=bad_actor,
                            reason="abort",
                            now_us=_NOW_US + 700,
                        )

    def test_revoke_run_in_tx_preserves_terminal_runs_and_cleans_observer_subs(self) -> None:
        class _RecordingLeasePort:
            def __init__(self) -> None:
                self.released: list[str] = []

            def release_run_lease_in_tx(
                self,
                txn: sqlite3.Connection,
                *,
                run_id: str,
                grant_generation: int,
                reason: str,
                now_us: int,
            ) -> None:
                del txn, grant_generation, reason, now_us
                self.released.append(run_id)

        lease_port = _RecordingLeasePort()
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                for terminal_status in ("completed", "failed", "cancelled"):
                    rid = f"wfrun_{terminal_status}"
                    _seed_snapshot_and_run(conn, run_id=rid, instance_name=f"inst-{terminal_status}")
                    conn.execute(
                        "UPDATE workflow_runs SET status = ? WHERE run_id = ?",
                        (terminal_status, rid),
                    )
                    res = revoke_run_in_tx(
                        conn,
                        run_id=rid,
                        actor_id="operator:alice",
                        reason="late_revoke",
                        now_us=_NOW_US + 100,
                        lease_port=lease_port,  # type: ignore[arg-type]
                    )
                    self.assertEqual(res, [])
                    row = conn.execute(
                        "SELECT status, state_version, last_event_seq FROM workflow_runs WHERE run_id = ?",
                        (rid,),
                    ).fetchone()
                    self.assertEqual(row["status"], terminal_status)
                    self.assertEqual(int(row["state_version"]), 1)
                    self.assertEqual(int(row["last_event_seq"]), 0)

                self.assertEqual(lease_port.released, [])
                self.assertEqual(verify_audit_chain(conn), 0)
                self.assertEqual(verify_workflow_event_chain(conn)[0], 0)

                # Observe-only run with observer subscription cleans up subscription on revoke
                _seed_snapshot_and_run(
                    conn,
                    run_id="wfrun_obs_rev",
                    instance_name="inst-obs-rev",
                    autonomy="observe_only",
                    is_exclusive=0,
                )
                conn.execute(
                    """
                    INSERT INTO workflow_observer_subscriptions
                        (run_id, is_exclusive, sandbox_addr, incarnation_id, subscribed_at_us)
                    VALUES ('wfrun_obs_rev', 0, 'lane-obs', 'inc-obs', ?)
                    """,
                    (_NOW_US,),
                )
                revoke_run_in_tx(
                    conn,
                    run_id="wfrun_obs_rev",
                    actor_id="operator:alice",
                    reason="stop_observer",
                    now_us=_NOW_US + 200,
                )
                subs = conn.execute(
                    "SELECT * FROM workflow_observer_subscriptions WHERE run_id = 'wfrun_obs_rev'"
                ).fetchall()
                self.assertEqual(subs, [])

    def test_non_ascii_hash_tamper_fails_closed_without_type_error(self) -> None:
        non_ascii_hash = "\u00e9" * 64
        with open_workflow_store(self.state_dir, now_us=_NOW_US) as store:
            with store.write_tx() as conn:
                append_audit_log_in_tx(
                    conn,
                    actor="operator:alice",
                    action="workflow.ping",
                    target="wfrun_1",
                    outcome="ok",
                    detail={},
                    now_us=_NOW_US,
                )
                append_workflow_event_in_tx(
                    conn,
                    run_id=None,
                    event_type="supervisor_boot",
                    payload={"epoch": 1},
                    now_us=_NOW_US + 1,
                )

            # Non-ASCII audit_log.entry_hash
            with store.write_tx() as conn:
                conn.execute("UPDATE audit_log SET entry_hash = ? WHERE id = 1", (non_ascii_hash,))
            with store.read_conn() as conn:
                with self.assertRaises(WorkflowStoreError) as ctx_audit:
                    verify_audit_chain(conn)
                self.assertEqual(ctx_audit.exception.code, "AUDIT_CHAIN_BROKEN")

            # Non-ASCII supervisor_meta.head_hash
            with store.write_tx() as conn:
                orig_head = conn.execute(
                    "SELECT head_hash FROM supervisor_meta WHERE id = 1"
                ).fetchone()["head_hash"]
                conn.execute("UPDATE supervisor_meta SET head_hash = ? WHERE id = 1", (non_ascii_hash,))
                with self.assertRaises(WorkflowStoreError) as ctx_meta:
                    verify_workflow_event_chain(conn)
                self.assertEqual(ctx_meta.exception.code, "EVENT_CHAIN_BROKEN")
                conn.execute("UPDATE supervisor_meta SET head_hash = ? WHERE id = 1", (orig_head,))

            # Non-ASCII workflow_event_log.entry_hash
            with store.write_tx() as conn:
                conn.execute(
                    "UPDATE workflow_event_log SET entry_hash = ? WHERE seq = 1",
                    (non_ascii_hash,),
                )
            with store.read_conn() as conn:
                with self.assertRaises(WorkflowStoreError) as ctx_ev:
                    verify_workflow_event_chain(conn)
                self.assertEqual(ctx_ev.exception.code, "EVENT_CHAIN_BROKEN")


# --- Wave 2C workflow queue, worker concurrency limits & blockers ---

from pathlib import Path
import tempfile
import unittest

from oc_workflow.canonical import canonical_json_str, compute_run_parameters_digest
from oc_workflow.errors import (
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowPolicyError,
    WorkflowSchemaError,
)
from oc_workflow.ports import EffectiveTargetScope, Principal, Role
from oc_workflow.queue import (
    DEFAULT_QUEUE_PRIORITY,
    MAX_ACTIVE_WORKFLOW_RUNS,
    MAX_BLOCKERS_PER_ENTRY,
    MAX_ORCHESTRATOR_QUEUED_RUNS,
    MAX_QUEUED_WORKFLOW_RUNS,
    WorkflowBlocker,
    WorkflowQueueService,
    assert_instance_not_blocked_in_tx,
    assert_worker_capacity_in_tx,
    release_worker_reservation_in_tx,
    reserve_worker_capacity_in_tx,
    validate_blocker,
)
from oc_workflow.store import open_workflow_store, revoke_run_in_tx


def _q_op(pid: str = "op-1") -> Principal:
    return Principal(
        role=Role.OPERATOR,
        identifier=pid,
        session_id="sess_1",
        channel="local_cli_attended",
    )


def _q_orch(pid: str = "orch-1") -> Principal:
    return Principal(
        role=Role.ORCHESTRATOR,
        identifier=pid,
        session_id="sess_o",
        channel="orchestrator_mcp",
    )


def _q_params(instance: str = "inst-1") -> dict[str, str]:
    return {
        "base_commit_sha": "1" * 40,
        "instance_name": instance,
        "repo_id": "demo-repo",
        "task_brief_md": "Deliver feature",
        "task_title": "Feature",
    }


def _insert_dummy_run_in_tx(
    conn,
    *,
    run_id: str,
    instance_name: str,
    status: str = "running",
    autonomy: str = "nudge_bounded",
) -> None:
    plan_digest = "a" * 64
    spec_digest = "b" * 64
    conn.execute(
        """
        INSERT OR IGNORE INTO workflow_spec_snapshots (
            workflow_plan_digest, spec_digest, workflow_id,
            workflow_rev, semantics_version, route_kind,
            source_provenance, plan_json, created_at_us
        ) VALUES (?, ?, 'builtin/prd-delivery-pipeline-v2', 1, 'wave2-statechart-v1',
                  'synthetic', 'built-in', '{}', 1)
        """,
        (plan_digest, spec_digest),
    )
    params = _q_params(instance_name)
    conn.execute(
        """
        INSERT INTO workflow_runs (
            run_id, workflow_id, spec_digest, workflow_plan_digest,
            instance_name, mode, route_kind, semantics_version,
            status, pause_reasons_json, autonomy, is_exclusive,
            state_version, state_json, run_parameters_json, run_parameters_digest,
            lease_request_id, grant_generation, lease_expires_at_us,
            lease_boot_id, lease_boottime_expires_at_us,
            effective_target_scope_json, lease_caps_json, cumulative_usage_json,
            owner_principal, owner_role, started_by, started_by_role,
            survives_restart, last_event_seq, last_tick_at_us, paused_at_us,
            created_at_us, updated_at_us
        ) VALUES (?, 'builtin/prd-delivery-pipeline-v2', ?, ?, ?, 'statechart', 'synthetic',
                  'wave2-statechart-v1', ?, ?, ?, ?, 1, '{}', ?, ?, NULL, 1, 9999999,
                  'boot1', 9999999, '{}', '{}', '{}', 'op-1', 'operator', 'op-1', 'operator',
                  1, 0, NULL, NULL, 1, 1)
        """,
        (
            run_id,
            spec_digest,
            plan_digest,
            instance_name,
            status,
            '["operator_paused"]' if status == "paused" else "[]",
            autonomy,
            0 if autonomy == "observe_only" else 1,
            canonical_json_str(params),
            compute_run_parameters_digest(params),
        ),
    )


class TestWorkflowQueue(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="oc-wf-queue-")
        self.state_dir = Path(self._td.name) / "state"
        self.state_dir.mkdir(mode=0o700)
        self.store = open_workflow_store(self.state_dir, now_us=100)
        self.queue = WorkflowQueueService(self.store)
        self.plan_digest = "a" * 64
        self.spec_digest = "b" * 64
        self.local_scope = EffectiveTargetScope(
            target_selector="launched_targets", bound_targets=(), allow_remote_workers=False
        )

    def tearDown(self) -> None:
        self.store.close()
        self._td.cleanup()

    def test_default_workstation_limit_and_operator_only_worker_registration(self) -> None:
        ws = self.queue.get_worker_concurrency_limit("workstation")
        self.assertIsNotNone(ws)
        assert ws is not None
        self.assertEqual((ws.max_concurrent_runs, ws.max_concurrent_lanes, ws.max_supervision_runs), (2, 4, 4))
        self.assertIsNone(self.queue.get_worker_concurrency_limit("gpu-box-1"))

        with self.assertRaises(WorkflowAuthError):
            self.queue.set_worker_concurrency_limit(
                _q_orch(), worker_target="gpu-box-1", max_concurrent_runs=2, max_concurrent_lanes=4
            )
        lim = self.queue.set_worker_concurrency_limit(
            _q_op(),
            worker_target="gpu-box-1",
            max_concurrent_runs=3,
            max_concurrent_lanes=6,
            max_supervision_runs=2,
            now_us=200,
        )
        self.assertEqual(lim.worker_target, "gpu-box-1")
        self.assertEqual(self.queue.get_worker_concurrency_limit("gpu-box-1"), lim)

        # Updating existing row hits ON CONFLICT path
        lim2 = self.queue.set_worker_concurrency_limit(
            _q_op(), worker_target="gpu-box-1", max_concurrent_runs=1, max_concurrent_lanes=2, now_us=250
        )
        self.assertEqual(lim2.max_concurrent_runs, 1)

    def test_enqueue_sybil_scope_priority_duplicate_and_degraded_guards(self) -> None:
        # Unregistered worker_target fails closed (Sybil prevention)
        remote_scope = EffectiveTargetScope(
            target_selector="launched_targets", bound_targets=(), allow_remote_workers=True
        )
        with self.assertRaises(WorkflowPolicyError) as ctx:
            self.queue.enqueue(
                _q_orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-sybil"),
                target_scope=remote_scope,
                worker_target="unregistered-w1",
            )
        self.assertEqual(ctx.exception.code, "UNKNOWN_WORKER_TARGET")

        # Remote worker with allow_remote_workers=False fails closed
        self.queue.set_worker_concurrency_limit(
            _q_op(), worker_target="gpu-box-1", max_concurrent_runs=2, max_concurrent_lanes=4
        )
        with self.assertRaises(WorkflowPolicyError) as ctx2:
            self.queue.enqueue(
                _q_op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-rem"),
                target_scope=self.local_scope,
                worker_target="gpu-box-1",
            )
        self.assertEqual(ctx2.exception.code, "REMOTE_WORKER_FORBIDDEN")

        # bound_targets worker mismatch fails closed
        bad_bound_scope = EffectiveTargetScope(
            target_selector="bound_targets",
            bound_targets=("gpu-box-1 / lane-a",),
            allow_remote_workers=True,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx3:
            self.queue.enqueue(
                _q_op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-bm"),
                target_scope=bad_bound_scope,
                worker_target="workstation",
            )
        self.assertEqual(ctx3.exception.code, "WORKER_SCOPE_MISMATCH")

        # Matching bound_targets succeeds
        good_bound = self.queue.enqueue(
            _q_op(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-bound-ok"),
            target_scope=bad_bound_scope,
            worker_target="gpu-box-1",
            priority=500,
        )
        self.assertTrue(good_bound.can_approve_and_start)
        self.assertEqual(good_bound.task_inputs_provenance, "operator_input")

        # Orchestrator priority > 100 rejected
        with self.assertRaises(WorkflowPolicyError) as ctx4:
            self.queue.enqueue(
                _q_orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-o-prio"),
                target_scope=self.local_scope,
                priority=DEFAULT_QUEUE_PRIORITY + 1,
            )
        self.assertEqual(ctx4.exception.code, "ORCHESTRATOR_PRIORITY_FORBIDDEN")

        # Unsupported role rejected
        job_actor = Principal(
            role=Role.JOB, identifier="job-1", session_id="s", channel="host_internal"
        )
        with self.assertRaises(WorkflowAuthError):
            self.queue.enqueue(
                job_actor,
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-host"),
                target_scope=self.local_scope,
            )

        # Duplicate active instance fails closed
        with self.assertRaises(WorkflowPolicyError) as ctx5:
            self.queue.enqueue(
                _q_op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-bound-ok"),
                target_scope=self.local_scope,
            )
        self.assertEqual(ctx5.exception.code, "QUEUE_INSTANCE_DUPLICATE")

        # .coord_degraded halts queue mutations
        (self.state_dir / ".coord_degraded").write_text("degraded", encoding="utf-8")
        with self.assertRaises(WorkflowDegradedError):
            self.queue.enqueue(
                _q_op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-deg"),
                target_scope=self.local_scope,
            )

    def test_blocker_lifecycle_ownership_external_ref_and_direct_start_fence(self) -> None:
        # Blocker validation error branches
        for bad_blocker in (
            WorkflowBlocker("b1", "manual", "ok", "op-1", "invalid"),  # type: ignore[arg-type]
            WorkflowBlocker("b1", "bad", "ok", "op-1", "operator"),  # type: ignore[arg-type]
            WorkflowBlocker("b1", "manual", "ok", "op-1", "operator", external_system="bad"),  # type: ignore[arg-type]
            WorkflowBlocker("b1", "external_ref", "ok", "op-1", "operator", external_system="none"),
            WorkflowBlocker("b1", "manual", "ok", "op-1", "operator", external_system="jira"),
            WorkflowBlocker("b1", "manual", "ok", "op-1", "operator", external_key=123),  # type: ignore[arg-type]
            WorkflowBlocker("b1", "manual", "ok", "op-1", "operator", external_key="x" * 129),
            WorkflowBlocker("b1", "manual", "   ", "op-1", "operator"),
            WorkflowBlocker("b1", "manual", "x" * 257, "op-1", "operator"),
        ):
            with self.assertRaises(WorkflowSchemaError):
                validate_blocker(bad_blocker)

        # Initial blockers duplicate and max limit
        dup = [
            WorkflowBlocker("b1", "manual", "a", "orch-1", "orchestrator"),
            WorkflowBlocker("b1", "manual", "b", "orch-1", "orchestrator"),
        ]
        with self.assertRaises(WorkflowSchemaError):
            self.queue.enqueue(
                _q_orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-dup-b"),
                target_scope=self.local_scope,
                blockers=dup,
            )
        too_many = [
            WorkflowBlocker(f"b{i}", "manual", "x", "orch-1", "orchestrator")
            for i in range(MAX_BLOCKERS_PER_ENTRY + 1)
        ]
        with self.assertRaises(WorkflowSchemaError):
            self.queue.enqueue(
                _q_orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-many-b"),
                target_scope=self.local_scope,
                blockers=too_many,
            )

        # Enqueue by orchestrator with external_ref Jira blocker
        entry = self.queue.enqueue(
            _q_orch("orch-1"),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-blocked"),
            target_scope=self.local_scope,
            blockers=(
                WorkflowBlocker(
                    blocker_id="jira_1",
                    source="external_ref",
                    external_system="jira",
                    external_key="PROJ-123",
                    summary="Waiting on upstream API ticket",
                    created_by="orch-1",
                    created_by_role="orchestrator",
                ),
            ),
            queue_id="q_blocked_1",
            now_us=10,
        )
        self.assertEqual(entry.status, "blocked")
        self.assertFalse(entry.can_approve_and_start)
        self.assertEqual(entry.task_inputs_provenance, "worker_derived")
        self.assertEqual(self.queue.get_entry("q_blocked_1"), entry)
        self.assertIsNone(self.queue.get_entry("q_nonexistent"))
        self.assertEqual(len(self.queue.list_entries()), 1)
        self.assertEqual(len(self.queue.list_entries(worker_target="workstation")), 1)

        # Direct start fence fails closed while blocked
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as fctx:
                assert_instance_not_blocked_in_tx(conn, "inst-blocked")
            self.assertEqual(fctx.exception.code, "WORKFLOW_QUEUE_ENTRY_BLOCKED")

        # Promotion fails closed while blocked
        with self.assertRaises(WorkflowPolicyError) as pctx:
            self.queue.promote_entry_for_run(
                _q_op(),
                queue_id="q_blocked_1",
                approved_workflow_plan_digest=self.plan_digest,
                run_id="run_b1",
                incoming_reserved_lanes=2,
            )
        self.assertEqual(pctx.exception.code, "WORKFLOW_QUEUE_ENTRY_BLOCKED")

        # Orchestrator cannot resolve external_ref blocker
        with self.assertRaises(WorkflowAuthError) as rctx:
            self.queue.resolve_blocker(_q_orch("orch-1"), queue_id="q_blocked_1", blocker_id="jira_1")
        self.assertEqual(rctx.exception.code, "FORBIDDEN_BLOCKER_RESOLVER")

        # Different orchestrator cannot mutate entry
        with self.assertRaises(WorkflowAuthError) as octx:
            self.queue.add_blocker(
                _q_orch("orch-2"),
                queue_id="q_blocked_1",
                blocker_id="b_other",
                source="manual",
                summary="Nope",
            )
        self.assertEqual(octx.exception.code, "FORBIDDEN_NOT_OWNER")

        # Operator adds an operator blocker; orchestrator cannot resolve it either
        entry2 = self.queue.add_blocker(
            _q_op(),
            queue_id="q_blocked_1",
            blocker_id="op_hold",
            source="manual",
            summary="Human freeze",
            now_us=20,
        )
        self.assertEqual(len(entry2.unresolved_blockers), 2)
        with self.assertRaises(WorkflowAuthError) as rctx2:
            self.queue.resolve_blocker(_q_orch("orch-1"), queue_id="q_blocked_1", blocker_id="op_hold")
        self.assertEqual(rctx2.exception.code, "FORBIDDEN_BLOCKER_RESOLVER")

        # Duplicate blocker_id and missing blocker_id errors
        with self.assertRaises(WorkflowSchemaError):
            self.queue.add_blocker(
                _q_op(), queue_id="q_blocked_1", blocker_id="op_hold", source="manual", summary="dup"
            )
        with self.assertRaises(WorkflowPolicyError):
            self.queue.resolve_blocker(_q_op(), queue_id="q_blocked_1", blocker_id="missing_b")
        with self.assertRaises(WorkflowPolicyError):
            self.queue.resolve_blocker(_q_op(), queue_id="missing_q", blocker_id="op_hold")

        # Orchestrator adds and resolves its own manual blocker -> still blocked by operator + jira
        self.queue.add_blocker(
            _q_orch("orch-1"),
            queue_id="q_blocked_1",
            blocker_id="orch_self",
            source="manual",
            summary="Waiting on local check",
            now_us=25,
        )
        mid = self.queue.resolve_blocker(
            _q_orch("orch-1"), queue_id="q_blocked_1", blocker_id="orch_self", now_us=30
        )
        self.assertEqual(mid.status, "blocked")
        self.assertFalse(mid.can_approve_and_start)

        # Operator resolves remaining two -> transitions blocked -> queued (never auto-starts)
        mid2 = self.queue.resolve_blocker(_q_op(), queue_id="q_blocked_1", blocker_id="op_hold", now_us=35)
        self.assertEqual(mid2.status, "blocked")
        ready = self.queue.resolve_blocker(_q_op(), queue_id="q_blocked_1", blocker_id="jira_1", now_us=40)
        self.assertEqual(ready.status, "queued")
        self.assertTrue(ready.can_approve_and_start)

        # Direct start fence now passes
        with self.store.write_tx() as conn:
            assert_instance_not_blocked_in_tx(conn, "inst-blocked")

        # Stale plan digest refuses promotion
        with self.assertRaises(WorkflowPolicyError) as sctx:
            self.queue.promote_entry_for_run(
                _q_op(),
                queue_id="q_blocked_1",
                approved_workflow_plan_digest="f" * 64,
                run_id="run_b1",
                incoming_reserved_lanes=2,
            )
        self.assertEqual(sctx.exception.code, "STALE_QUEUE_PLAN_DIGEST")

        # Valid promotion dispatches and preserves worker_derived task_inputs_provenance
        dispatched = self.queue.promote_entry_for_run(
            _q_op(),
            queue_id="q_blocked_1",
            approved_workflow_plan_digest=self.plan_digest,
            run_id="run_b1",
            incoming_reserved_lanes=2,
            now_us=50,
        )
        self.assertEqual(dispatched.status, "dispatched")
        self.assertEqual(dispatched.dispatched_run_id, "run_b1")
        self.assertEqual(dispatched.task_inputs_provenance, "worker_derived")
        self.assertFalse(dispatched.can_approve_and_start)

        # Terminal entry is no longer mutable
        with self.assertRaises(WorkflowPolicyError) as mctx:
            self.queue.cancel(_q_op(), queue_id="q_blocked_1")
        self.assertEqual(mctx.exception.code, "QUEUE_ENTRY_NOT_MUTABLE")
        with self.assertRaises(WorkflowPolicyError):
            self.queue.promote_entry_for_run(
                _q_op(),
                queue_id="missing_q",
                approved_workflow_plan_digest=self.plan_digest,
                run_id="run_x",
                incoming_reserved_lanes=1,
            )

    def test_max_blockers_via_add_blocker_and_cancel_and_claim_priority(self) -> None:
        e1 = self.queue.enqueue(
            _q_op(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-low"),
            target_scope=self.local_scope,
            priority=50,
            queue_id="q_low",
            now_us=1,
        )
        e2 = self.queue.enqueue(
            _q_op(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-high"),
            target_scope=self.local_scope,
            priority=200,
            queue_id="q_high",
            now_us=2,
        )
        self.assertTrue(e1.can_approve_and_start and e2.can_approve_and_start)

        # Claim picks highest priority first
        claimed = self.queue.claim_next_dispatchable(
            _q_op(),
            worker_target="workstation",
            approved_workflow_plan_digest=self.plan_digest,
            run_id="run_high",
            incoming_reserved_lanes=1,
            now_us=10,
        )
        self.assertIsNotNone(claimed)
        assert claimed is not None
        self.assertEqual(claimed.queue_id, "q_high")

        # Fill blockers up to MAX_BLOCKERS_PER_ENTRY then overflow
        for i in range(MAX_BLOCKERS_PER_ENTRY):
            self.queue.add_blocker(
                _q_op(), queue_id="q_low", blocker_id=f"blk_{i}", source="manual", summary="hold"
            )
        with self.assertRaises(WorkflowSchemaError):
            self.queue.add_blocker(
                _q_op(), queue_id="q_low", blocker_id="blk_over", source="manual", summary="overflow"
            )
        cancelled = self.queue.cancel(_q_op(), queue_id="q_low", now_us=20)
        self.assertEqual(cancelled.status, "cancelled")

        # Empty queue returns None
        self.assertIsNone(
            self.queue.claim_next_dispatchable(
                _q_op(),
                worker_target="workstation",
                approved_workflow_plan_digest=self.plan_digest,
                run_id="run_none",
                incoming_reserved_lanes=1,
            )
        )

    def test_concurrency_single_formula_supervision_separation_and_terminal_cleanup(self) -> None:
        # Fill workstation delivery capacity (default 2 runs / 4 lanes)
        with self.store.write_tx() as conn:
            with self.assertRaises(WorkflowPolicyError) as uctx:
                assert_worker_capacity_in_tx(
                    conn, worker_target="unknown-worker", incoming_reserved_lanes=1
                )
            self.assertEqual(uctx.exception.code, "UNKNOWN_WORKER_TARGET")

            _insert_dummy_run_in_tx(conn, run_id="r_del_1", instance_name="d1", status="running")
            reserve_worker_capacity_in_tx(
                conn, run_id="r_del_1", worker_target="workstation", reserved_lanes=2, created_at_us=1
            )
            _insert_dummy_run_in_tx(conn, run_id="r_del_2", instance_name="d2", status="paused")
            reserve_worker_capacity_in_tx(
                conn, run_id="r_del_2", worker_target="workstation", reserved_lanes=2, created_at_us=2
            )

            # 3rd delivery run blocked by max_concurrent_runs & max_concurrent_lanes
            with self.assertRaises(WorkflowPolicyError) as cctx:
                assert_worker_capacity_in_tx(
                    conn, worker_target="workstation", incoming_reserved_lanes=1
                )
            self.assertEqual(cctx.exception.code, "WORKER_CONCURRENCY_LIMIT_REACHED")

            # Observe-only supervision run (reserved_lanes=0) STILL fits (never starved by delivery runs!)
            for idx in range(4):
                sid = f"r_sup_{idx}"
                _insert_dummy_run_in_tx(
                    conn, run_id=sid, instance_name=f"sup-{idx}", status="running", autonomy="observe_only"
                )
                reserve_worker_capacity_in_tx(
                    conn, run_id=sid, worker_target="workstation", reserved_lanes=0, created_at_us=10 + idx
                )
            # 5th supervision run hits max_supervision_runs (4)
            with self.assertRaises(WorkflowPolicyError) as sctx:
                assert_worker_capacity_in_tx(
                    conn, worker_target="workstation", incoming_reserved_lanes=0
                )
            self.assertEqual(sctx.exception.code, "WORKER_CONCURRENCY_LIMIT_REACHED")

            # Revoking r_del_1 releases its worker reservation atomically via store.revoke_run_in_tx
            revoke_run_in_tx(
                conn, run_id="r_del_1", actor_id="op-1", reason="test_revoke", now_us=50
            )
            # Explicit release on r_del_2 (e.g., cancelled/completed/failed)
            self.assertEqual(release_worker_reservation_in_tx(conn, run_id="r_del_2"), 1)
            assert_worker_capacity_in_tx(conn, worker_target="workstation", incoming_reserved_lanes=4)

    def test_global_active_run_cap_and_queue_capacity_caps(self) -> None:
        # Orchestrator capped at MAX_ORCHESTRATOR_QUEUED_RUNS (64) while operator still has 64 slots
        for i in range(MAX_ORCHESTRATOR_QUEUED_RUNS):
            self.queue.enqueue(
                _q_orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params(f"o-{i}"),
                target_scope=self.local_scope,
                queue_id=f"qo_{i}",
            )
        with self.assertRaises(WorkflowPolicyError) as octx:
            self.queue.enqueue(
                _q_orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("o-overflow"),
                target_scope=self.local_scope,
            )
        self.assertEqual(octx.exception.code, "QUEUE_CAPACITY_EXCEEDED")

        # Operator fills remaining 64 slots up to MAX_QUEUED_WORKFLOW_RUNS (128)
        for i in range(MAX_QUEUED_WORKFLOW_RUNS - MAX_ORCHESTRATOR_QUEUED_RUNS):
            self.queue.enqueue(
                _q_op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params(f"p-{i}"),
                target_scope=self.local_scope,
                queue_id=f"qp_{i}",
            )
        with self.assertRaises(WorkflowPolicyError) as tctx:
            self.queue.enqueue(
                _q_op(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("p-overflow"),
                target_scope=self.local_scope,
            )
        self.assertEqual(tctx.exception.code, "QUEUE_CAPACITY_EXCEEDED")

        # Global MAX_ACTIVE_WORKFLOW_RUNS (16) ceiling
        with self.store.write_tx() as conn:
            for i in range(MAX_ACTIVE_WORKFLOW_RUNS):
                _insert_dummy_run_in_tx(conn, run_id=f"g_{i}", instance_name=f"g-{i}")
            with self.assertRaises(WorkflowPolicyError) as gctx:
                assert_worker_capacity_in_tx(
                    conn, worker_target="workstation", incoming_reserved_lanes=1
                )
            self.assertEqual(gctx.exception.code, "WORKER_CONCURRENCY_LIMIT_REACHED")

    def test_gate2_cancel_blocker_bypass_hol_clock_fencing_and_requeue(self) -> None:
        # S-P2-2: Orchestrator cannot cancel an entry holding an operator or external_ref blocker
        q_orch = self.queue.enqueue(
            _q_orch(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-hold"),
            target_scope=self.local_scope,
            queue_id="q_hold",
        )
        self.queue.add_blocker(
            _q_op(), queue_id=q_orch.queue_id, blocker_id="b_op", source="manual", summary="Operator hold"
        )
        with self.assertRaises(WorkflowAuthError) as cctx:
            self.queue.cancel(_q_orch(), queue_id=q_orch.queue_id)
        self.assertEqual(cctx.exception.code, "FORBIDDEN_BLOCKER_RESOLVER")

        q_ext = self.queue.enqueue(
            _q_orch(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-ext"),
            target_scope=self.local_scope,
            blockers=[
                WorkflowBlocker(
                    blocker_id="b_jira",
                    source="external_ref",
                    summary="Blocked by Jira",
                    created_by="orch-1",
                    created_by_role="orchestrator",
                    external_system="jira",
                    external_key="PROJ-42",
                )
            ],
            queue_id="q_ext",
        )
        with self.assertRaises(WorkflowAuthError) as ectx:
            self.queue.cancel(_q_orch(), queue_id=q_ext.queue_id)
        self.assertEqual(ectx.exception.code, "FORBIDDEN_BLOCKER_RESOLVER")

        # S-P3-7(b): Orchestrator-only manual blocker fences orchestrator start, NOT operator start
        q_ob = self.queue.enqueue(
            _q_orch(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-ob"),
            target_scope=self.local_scope,
            blockers=[
                WorkflowBlocker(
                    blocker_id="b_self",
                    source="manual",
                    summary="Orchestrator self hold",
                    created_by="orch-1",
                    created_by_role="orchestrator",
                )
            ],
            queue_id="q_ob",
        )
        with self.store.read_conn() as conn:
            assert_instance_not_blocked_in_tx(conn, "inst-ob", starting_role="operator")
            with self.assertRaises(WorkflowPolicyError):
                assert_instance_not_blocked_in_tx(conn, "inst-ob", starting_role="orchestrator")
            # Operator & external_ref blockers fence operator direct starts too!
            with self.assertRaises(WorkflowPolicyError):
                assert_instance_not_blocked_in_tx(conn, "inst-hold", starting_role="operator")
            with self.assertRaises(WorkflowPolicyError):
                assert_instance_not_blocked_in_tx(conn, "inst-ext", starting_role="operator")
        self.assertEqual(q_ob.status, "blocked")

        # S-P3-7(a): invalid workflow_id refused; orchestrator cannot backdate now_us=0;
        # stale-digest orchestrator head does NOT head-of-line block valid operator entry!
        import itertools
        ticks = itertools.count(5_000, 1_000)
        clocked_q = WorkflowQueueService(self.store, clock=lambda: next(ticks))
        with self.assertRaises(WorkflowSchemaError):
            clocked_q.enqueue(
                _q_orch(),
                workflow_id="free text workflow id!",
                workflow_plan_digest=self.plan_digest,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-badwf"),
                target_scope=self.local_scope,
            )
        stale_digest = "f" * 64
        q_stale = clocked_q.enqueue(
            _q_orch(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=stale_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-stale"),
            target_scope=self.local_scope,
            priority=100,
            now_us=0,  # ignored for orchestrator; host clock (5_000) wins!
            queue_id="q_stale",
        )
        self.assertEqual(q_stale.created_at_us, 5_000)
        q_good = clocked_q.enqueue(
            _q_op(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-good"),
            target_scope=self.local_scope,
            priority=100,
            queue_id="q_good",
        )
        claimed = clocked_q.claim_next_dispatchable(
            _q_op(),
            worker_target="workstation",
            approved_workflow_plan_digest=self.plan_digest,
            run_id="r_good_1",
            incoming_reserved_lanes=1,
        )
        self.assertIsNotNone(claimed)
        assert claimed is not None
        self.assertEqual(claimed.queue_id, q_good.queue_id)

        # G-P3-2: requeue_dispatched_entry restores entry when run never started, refuses if run exists
        requeued = clocked_q.requeue_dispatched_entry(_q_op(), queue_id=q_good.queue_id, run_id="r_good_1")
        self.assertEqual(requeued.status, "queued")
        self.assertIsNone(requeued.dispatched_run_id)
        with self.assertRaises(WorkflowPolicyError):
            clocked_q.requeue_dispatched_entry(_q_op(), queue_id="missing_q", run_id="r_good_1")
        with self.assertRaises(WorkflowPolicyError):
            clocked_q.requeue_dispatched_entry(_q_op(), queue_id=q_good.queue_id, run_id="r_good_1")

        # Promote with an already-existing workflow_runs row reserves atomically in same tx, and requeue refuses!
        with self.store.write_tx() as conn:
            _insert_dummy_run_in_tx(conn, run_id="r_atomic_1", instance_name="inst-good")
        promoted = self.queue.promote_entry_for_run(
            _q_op(),
            queue_id=q_good.queue_id,
            approved_workflow_plan_digest=self.plan_digest,
            run_id="r_atomic_1",
            incoming_reserved_lanes=1,
            now_us=10_000,
        )
        self.assertEqual(promoted.status, "dispatched")
        with self.store.read_conn() as conn:
            res_row = conn.execute(
                "SELECT worker_target, reserved_lanes FROM workflow_worker_reservations WHERE run_id = 'r_atomic_1'"
            ).fetchone()
        self.assertIsNotNone(res_row)
        self.assertEqual(int(res_row["reserved_lanes"]), 1)
        with self.assertRaises(WorkflowPolicyError) as rq_ctx:
            self.queue.requeue_dispatched_entry(_q_op(), queue_id=q_good.queue_id, run_id="r_atomic_1", now_us=10_001)
        self.assertEqual(rq_ctx.exception.code, "DISPATCHED_RUN_ALREADY_STARTED")

        # Registered workflow_spec_snapshots rejects unknown plan digest at enqueue!
        with self.store.write_tx() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id,
                    workflow_rev, semantics_version, route_kind,
                    source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, 'builtin/prd-delivery-pipeline-v2', 1, 'wave2-statechart-v1',
                          'synthetic', 'built-in', '{}', 1)
                """,
                (self.plan_digest, self.spec_digest),
            )
        with self.assertRaises(WorkflowPolicyError) as snap_ctx:
            self.queue.enqueue(
                _q_orch(),
                workflow_id="builtin/prd-delivery-pipeline-v2",
                workflow_plan_digest="e" * 64,
                spec_digest=self.spec_digest,
                run_parameters=_q_params("inst-unk-snap"),
                target_scope=self.local_scope,
            )
        self.assertEqual(snap_ctx.exception.code, "STALE_QUEUE_PLAN_DIGEST")
        # Matching snapshot digest succeeds cleanly
        ok_snap = self.queue.enqueue(
            _q_orch(),
            workflow_id="builtin/prd-delivery-pipeline-v2",
            workflow_plan_digest=self.plan_digest,
            spec_digest=self.spec_digest,
            run_parameters=_q_params("inst-ok-snap"),
            target_scope=self.local_scope,
        )
        self.assertEqual(ok_snap.status, "queued")

    def test_wave3a_calibration_excerpt_check_constraint_and_revoke_replay_grants(self) -> None:
        now_us = _NOW_US
        with self.store.write_tx() as conn:
            _seed_snapshot_and_run(
                conn, run_id="wfrun_w3_rev", instance_name="inst-w3", autonomy="nudge_bounded"
            )
            conn.execute(
                """
                INSERT INTO calibration_replay_candidates (
                    candidate_spec_digest, candidate_rubric_digest, workflow_id,
                    compiled_candidate_json, created_by, created_at_us
                ) VALUES (?, ?, 'user/w3-sup', '{}', 'operator:alice', ?)
                """,
                ("a" * 64, "b" * 64, now_us),
            )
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
                    status, created_at_us
                ) VALUES (
                    'crg_rev_target_1', 'req_crg_1', 1, ?,
                    'operator:alice', 'operator', 'wfrun_w3_rev', 'user/w3-sup',
                    ?, ?, ?, ?,
                    ?, '["s1"]',
                    'decisions:local-rules-v1', 'none', 'synthetic',
                    '{}', 1, 1,
                    0, ?, ?, 'active', ?
                )
                """,
                ("d" * 64, "a" * 64, "b" * 64, "a" * 64, "b" * 64, "e" * 64, 9_999_999_999_999, 9_999_999_999, now_us),
            )
            # CHECK constraint forbids mismatched replay_excerpt_json / replay_excerpt_sha256
            with self.assertRaises(sqlite3.IntegrityError):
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
                        'supcal_bad_chk', 'wfrun_w3_rev', 'user/w3-sup', 'lane-a', 'lane-a', 'inc_1',
                        'snap_1', ?, 'system1_triggered', 'triggered_leading',
                        1.0, 1.0, 1.0,
                        'decisions:local-rules-v1', 'none', 'evaluated',
                        'healthy', 'none', 0,
                        'synthetic:blind-verifier-v1', 'none', 'evaluated',
                        'health_record_ok', 'none', 'TN',
                        0, NULL,
                        '{}', '{"source":"broker_error_body","text":"x"}', NULL,
                        ?
                    )
                    """,
                    ("f" * 64, now_us),
                )
            revoke_run_in_tx(
                conn,
                run_id="wfrun_w3_rev",
                actor_id="operator:alice",
                reason="test_revoke",
                now_us=now_us + 10,
            )
        with self.store.read_conn() as conn:
            st = conn.execute(
                "SELECT status FROM calibration_replay_grants WHERE grant_id = 'crg_rev_target_1'"
            ).fetchone()["status"]
        self.assertEqual(st, "revoked")


def _extract_const_sql_text(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _extract_const_sql_text(node.left)
        right = _extract_const_sql_text(node.right)
        if left is not None and right is not None:
            return left + right
        return None
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            else:
                parts.append(" ")
        return "".join(parts)
    return None


def _is_direct_awakeable_deadline_mutation_sql(sql: str) -> bool:
    norm = re.sub(r"\s+", " ", sql).strip().lower()
    if "workflow_awakeables" not in norm:
        return False
    update_match = re.search(
        r"\bupdate\s+(?:or\s+\w+\s+)?workflow_awakeables\s+set\b(.*)$",
        norm,
    )
    if update_match is not None:
        set_clause = re.split(r"\bwhere\b", update_match.group(1), maxsplit=1)[0]
        if re.search(r"\bexpires_at_us\s*=", set_clause):
            return True
    if re.search(
        r"\b(?:insert\s+or\s+replace\s+into|replace\s+into)\s+workflow_awakeables\b",
        norm,
    ):
        return True
    if re.search(
        r"\bworkflow_awakeables\b.*\bon\s+conflict\b.*\bdo\s+update\b.*\bexpires_at_us\s*=",
        norm,
    ):
        return True
    if re.search(
        r"\bcreate\s+(?:temp(?:orary)?\s+)?trigger\b.*\bexpires_at_us\b",
        norm,
    ):
        return True
    return False


def _scan_source_for_awakeable_deadline_mutations(
    source: str, relpath: str
) -> set[tuple[str, str]]:
    tree = ast.parse(source, filename=relpath)
    hits: set[tuple[str, str]] = set()

    def walk(node: ast.AST, scope: tuple[str, ...]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            child_scope = scope + (node.name,)
            for child in ast.iter_child_nodes(node):
                walk(child, child_scope)
            return
        text = _extract_const_sql_text(node)
        if text is not None:
            if _is_direct_awakeable_deadline_mutation_sql(text):
                owner = ".".join(scope) if scope else "<module>"
                hits.add((relpath, owner))
            if isinstance(node, (ast.BinOp, ast.JoinedStr)):
                return
        for child in ast.iter_child_nodes(node):
            walk(child, scope)

    walk(tree, ())
    return hits


class TestAwakeableDeadlineSingleWriter(unittest.TestCase):
    def test_only_shared_store_helper_updates_awakeable_expires_at_us(self) -> None:
        pkg_dir = Path(__file__).resolve().parent.parent / "oc_workflow"
        found: set[tuple[str, str]] = set()
        for py_path in sorted(pkg_dir.rglob("*.py")):
            relpath = py_path.relative_to(pkg_dir.parent).as_posix()
            found |= _scan_source_for_awakeable_deadline_mutations(
                py_path.read_text(encoding="utf-8"), relpath
            )
        self.assertEqual(
            found,
            {("oc_workflow/store.py", "_update_awakeable_deadline_and_bump_inbox_in_tx")},
        )

        # Self-check: verify the AST scanner catches every bypass shape.
        bypass_samples = {
            "update": 'def f(c): c.execute("UPDATE workflow_awakeables SET expires_at_us = 1")',
            "concat": 'def f(c): c.execute("UPDATE workflow_awakeables " + "SET expires_at_us = 1")',
            "module_const": 'SQL = "UPDATE workflow_awakeables SET expires_at_us = ? WHERE run_id = ?"',
            "insert_or_replace": 'def f(c): c.execute("INSERT OR REPLACE INTO workflow_awakeables VALUES (1)")',
            "replace_into": 'def f(c): c.execute("REPLACE INTO workflow_awakeables (token_hash) VALUES (?)")',
            "upsert": (
                'def f(c): c.execute("INSERT INTO workflow_awakeables (token_hash) VALUES (?) '
                'ON CONFLICT(token_hash) DO UPDATE SET expires_at_us = excluded.expires_at_us")'
            ),
            "trigger": (
                'SQL = "CREATE TRIGGER t AFTER UPDATE ON workflow_runs '
                'BEGIN UPDATE workflow_awakeables SET expires_at_us = 1; END"'
            ),
            "trigger_of_col": (
                'SQL = "CREATE TRIGGER t BEFORE UPDATE OF expires_at_us ON workflow_awakeables '
                'BEGIN SELECT 1; END"'
            ),
        }
        for label, src in bypass_samples.items():
            self.assertTrue(
                _scan_source_for_awakeable_deadline_mutations(src, f"synthetic/{label}.py"),
                f"AST guard failed to flag synthetic bypass {label}",
            )

    def test_shared_deadline_writer_guards_and_multi_awakeable_sorting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = _make_private_dir(Path(td))
            store = open_workflow_store(state_dir, now_us=_NOW_US)
            try:
                with self.assertRaises(WorkflowStoreError) as ctx_tx:
                    restore_paused_awakeables_in_tx(
                        store.conn, run_id="wfrun_001", now_us=_NOW_US
                    )
                self.assertEqual(ctx_tx.exception.code, "TRANSACTION_REQUIRED")

                with store.write_tx() as conn:
                    _seed_snapshot_and_run(conn, run_id="wfrun_dl")
                    seq_before = int(
                        conn.execute(
                            "SELECT last_seq FROM human_inbox_seq WHERE id = 1"
                        ).fetchone()["last_seq"]
                    )
                    # Invalid mode raises WorkflowSchemaError
                    with self.assertRaises(WorkflowSchemaError) as ctx_mode:
                        _update_awakeable_deadline_and_bump_inbox_in_tx(
                            conn,
                            run_id="wfrun_dl",
                            token_hash="1" * 64,
                            new_expires_at_us=_NOW_US + 1000,
                            now_us=_NOW_US,
                            mode="bad_mode",  # type: ignore[arg-type]
                        )
                    self.assertEqual(ctx_mode.exception.code, "INVALID_DEADLINE_MODE")

                    # No paused awakeables -> empty list, human_inbox_seq unchanged
                    self.assertEqual(
                        restore_paused_awakeables_in_tx(
                            conn, run_id="wfrun_dl", now_us=_NOW_US
                        ),
                        [],
                    )
                    seq_noop = int(
                        conn.execute(
                            "SELECT last_seq FROM human_inbox_seq WHERE id = 1"
                        ).fetchone()["last_seq"]
                    )
                    self.assertEqual(seq_noop, seq_before)

                    # Seed three paused awakeables on distinct lanes:
                    # - tok_a -> item_z (higher item_id, lower token_hash)
                    # - tok_b -> item_a (lower item_id, higher token_hash)
                    # - tok_c -> no open inbox item (exercises bumped_ids empty branch)
                    for step_idx, (lane_key, tok, aw_item_id, item_status, rem_ttl) in enumerate(
                        [
                            ("lane_1", "1" * 64, "item_z", "open", 5_000_000),
                            ("lane_2", "2" * 64, "item_a", "open", 8_000_000),
                            ("lane_3", "3" * 64, "item_closed_only", "resolved", 9_000_000),
                        ],
                        start=1,
                    ):
                        step_id = f"{lane_key}.s{step_idx}"
                        conn.execute(
                            """
                            INSERT INTO workflow_lane_state (
                                run_id, lane_key, current_state, active_step_id, lane_seq,
                                spawns_used, iteration_counts_json, status, updated_at_us
                            ) VALUES ('wfrun_dl', ?, 'gate', ?, 1, 0, '{}', 'active', ?)
                            """,
                            (lane_key, step_id, _NOW_US),
                        )
                        conn.execute(
                            """
                            INSERT INTO workflow_steps (
                                run_id, step_id, lane_key, step_order, state_name, step_kind,
                                effects_json, side_effecting, status, updated_at_us
                            ) VALUES (?, ?, ?, ?, 'gate', 'await_human_gate',
                                      '["post_human_gate"]', 0, 'awaiting_gate', ?)
                            """,
                            ("wfrun_dl", step_id, lane_key, step_idx, _NOW_US),
                        )
                        conn.execute(
                            """
                            INSERT INTO workflow_awakeables (
                                token_hash, run_id, lane_key, step_id, expected_lane_seq,
                                allowed_resolver_role, on_timeout, created_at_us, expires_at_us,
                                paused_remaining_ttl_us, item_id
                            ) VALUES (?, ?, ?, ?, ?, 'OPERATOR_ONLY', 'escalate', ?, ?, ?, ?)
                            """,
                            (
                                tok,
                                "wfrun_dl",
                                lane_key,
                                step_id,
                                step_idx,
                                _NOW_US,
                                _NOW_US + 1_000_000,
                                rem_ttl,
                                aw_item_id,
                            ),
                        )
                        conn.execute(
                            """
                            INSERT INTO human_inbox_items (
                                item_id, item_revision, content_digest, review_pin_v2_sha256,
                                kind, severity, priority_rank, owner_scope, source_kind,
                                source_id, source_label, lane_paused, awakeable_ref, status,
                                workflow_run_id, lane_key, step_id, title, summary_md,
                                actions_json, expected_lane_seq, spool_relpath,
                                created_at_us, updated_at_us, gate_kind, audience_role
                            ) VALUES (
                                ?, 1, ?, ?, 'human_gate_async', 'normal', 50, 'operator',
                                'host_workflow_engine', ?, 'built-in', 1, ?, ?,
                                ?, ?, ?, 'Decision', 'Choose',
                                '["approve","reject"]', ?, NULL, ?, ?,
                                'decision', 'operator_only'
                            )
                            """,
                            (
                                aw_item_id,
                                _SHA_A,
                                _SHA_B,
                                "wfrun_dl",
                                tok,
                                item_status,
                                "wfrun_dl",
                                lane_key,
                                step_id,
                                step_idx,
                                _NOW_US,
                                _NOW_US,
                            ),
                        )

                    # Security P3-1: escalate refuses a paused awakeable (paused_remaining_ttl_us IS NOT NULL)
                    esc_paused, esc_ids = escalate_awakeable_deadline_in_tx(
                        conn,
                        run_id="wfrun_dl",
                        token_hash="1" * 64,
                        new_expires_at_us=_NOW_US + 60_000_000,
                        now_us=_NOW_US + 100,
                    )
                    self.assertFalse(esc_paused)
                    self.assertEqual(esc_ids, [])

                    # Restore paused awakeables -> returns strictly sorted item_ids
                    resume_us = _NOW_US + 20_000_000
                    bumped = restore_paused_awakeables_in_tx(
                        conn, run_id="wfrun_dl", now_us=resume_us
                    )
                    self.assertEqual(bumped, ["item_a", "item_z"])

                    # After restore (paused_remaining_ttl_us IS NULL), escalation succeeds once
                    esc_ok, esc_bumped = escalate_awakeable_deadline_in_tx(
                        conn,
                        run_id="wfrun_dl",
                        token_hash="1" * 64,
                        new_expires_at_us=resume_us + 90_000_000,
                        now_us=resume_us + 1000,
                    )
                    self.assertTrue(esc_ok)
                    self.assertEqual(esc_bumped, ["item_z"])
                    # Second escalation on same awakeable is a no-op
                    esc_again, esc_again_ids = escalate_awakeable_deadline_in_tx(
                        conn,
                        run_id="wfrun_dl",
                        token_hash="1" * 64,
                        new_expires_at_us=resume_us + 180_000_000,
                        now_us=resume_us + 2000,
                    )
                    self.assertFalse(esc_again)
                    self.assertEqual(esc_again_ids, [])

                    # Year-9999 cap on supersede_gate_in_tx now_us
                    with self.assertRaises(WorkflowSchemaError):
                        supersede_gate_in_tx(
                            conn,
                            run_id="wfrun_dl",
                            new_status="superseded",
                            reason="cap_check",
                            now_us=253_402_300_799_999_999 + 1,
                        )
            finally:
                store.close()

    def test_p2_4_direct_writers_and_ast_guard_for_unguarded_host_time_writers(self) -> None:
        from oc_workflow.calibration import persist_approved_calibration_replay_grant
        from oc_workflow.queue import WorkflowQueueService

        max_us = 253_402_300_799_999_999
        max_ms = 253_402_300_799_999

        # 1. open_workflow_store rejects now_us > MAX_HOST_TIME_US
        with tempfile.TemporaryDirectory() as td_open:
            st_dir = _make_private_dir(Path(td_open))
            with self.assertRaises(WorkflowSchemaError):
                open_workflow_store(st_dir, now_us=max_us + 1)

        # 2. WorkflowQueueService._now_us & persist_approved_calibration_replay_grant reject > cap
        with tempfile.TemporaryDirectory() as td_q:
            st_dir = _make_private_dir(Path(td_q))
            store = open_workflow_store(st_dir, now_us=_NOW_US)
            try:
                q_bad_clock = WorkflowQueueService(store, clock=lambda: max_us + 1)
                with self.assertRaises(WorkflowSchemaError):
                    q_bad_clock._now_us()
                q_ok = WorkflowQueueService(store, clock=lambda: _NOW_US)
                with self.assertRaises(WorkflowSchemaError):
                    q_ok._now_us(max_us + 1)
                with self.assertRaises(WorkflowSchemaError):
                    persist_approved_calibration_replay_grant(
                        store=store,
                        body={"grant_id": "g1", "expires_at_ms": max_ms},
                        controller_request_id="req1",
                        grant_generation=1,
                        daemon_incarnation="a" * 64,
                        expires_at_boot_us=1_000,
                        now_wall_us=max_us + 1,
                    )
                with self.assertRaises(WorkflowSchemaError):
                    persist_approved_calibration_replay_grant(
                        store=store,
                        body={"grant_id": "g1", "expires_at_ms": max_ms + 1},
                        controller_request_id="req1",
                        grant_generation=1,
                        daemon_incarnation="a" * 64,
                        expires_at_boot_us=1_000,
                        now_wall_us=_NOW_US,
                    )
            finally:
                store.close()

        # 3. AST guard: catches any unguarded .wall_us(), time.time_ns(), or wall-time require_strict_int
        wall_label_tokens = (
            "wall",
            "now_us",
            "expires_at_us",
            "expires_at_ms",
            "created_at_us",
            "updated_at_us",
            "snooze_until_us",
            "confirmed_at_us",
            "revoked_at_us",
            "recorded_at_us",
            "requested_ttl_us",
            "wake_grace_us",
            "fire_at_wall_us",
            "gate_ttl_us",
            "card_ttl_us",
            "fresh_lease_ttl_us",
            "ttl_ms",
        )
        sanctioned_wall_us_funcs = {
            ("oc_workflow/ports.py", "read_host_wall_us"),
        }
        sanctioned_time_ns_funcs = {
            ("oc_controller.py", "default_boottime_wall_bracket_clock"),
            ("oc_workflow/ports.py", "wall_us"),
            ("oc_workflow/ports.py", "read_bracket_us"),
            ("oc_workflow/ports.py", "revoke_lease"),
            ("oc_workflow/store.py", "open_workflow_store"),
            ("oc_workflow/calibration.py", "calibration_examples_query"),
            ("oc_workflow/queue.py", "__init__"),
        }
        host_time_validators = {
            "require_host_time_us",
            "require_host_time_ms",
            "_check_wall_ms",
            "read_host_wall_us",
            "_now_us",
        }

        def _call_name(call: ast.Call) -> str:
            if isinstance(call.func, ast.Name):
                return call.func.id
            if isinstance(call.func, ast.Attribute):
                return call.func.attr
            return ""

        def _is_time_ns_call(call: ast.Call) -> bool:
            return (
                isinstance(call.func, ast.Attribute)
                and call.func.attr == "time_ns"
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id == "time"
            )

        def _wall_label_from_strict_int(call: ast.Call) -> str | None:
            if not (isinstance(call.func, ast.Name) and call.func.id == "require_strict_int"):
                return None
            for kw in call.keywords:
                if (
                    kw.arg == "label"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                    and "boottime" not in kw.value.value
                    and kw.value.value != "tier0.max_stage_wall_s"
                    and any(tok in kw.value.value for tok in wall_label_tokens)
                ):
                    return kw.value.value
            return None

        def _scan_function(rel_path: str, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
            cur_fn = fn.name
            calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call)]
            fn_calls = {_call_name(c) for c in calls}
            out: list[str] = []
            has_time_ns = False
            for child in calls:
                if (
                    isinstance(child.func, ast.Attribute)
                    and child.func.attr == "wall_us"
                    and (rel_path, cur_fn) not in sanctioned_wall_us_funcs
                ):
                    out.append(f"{rel_path}:{child.lineno} ({cur_fn}): direct .wall_us()")
                if _is_time_ns_call(child):
                    has_time_ns = True
                    if (rel_path, cur_fn) not in sanctioned_time_ns_funcs:
                        out.append(f"{rel_path}:{child.lineno} ({cur_fn}): direct time.time_ns()")
                bad_lbl = _wall_label_from_strict_int(child)
                if bad_lbl is not None:
                    out.append(f"{rel_path}:{child.lineno} ({cur_fn}): require_strict_int({bad_lbl!r})")
            if (
                has_time_ns
                and (rel_path, cur_fn) in sanctioned_time_ns_funcs
                and (rel_path, cur_fn)
                not in {
                    ("oc_workflow/queue.py", "__init__"),
                    ("oc_controller.py", "default_boottime_wall_bracket_clock"),
                }
                and not (fn_calls & host_time_validators)
            ):
                out.append(f"{rel_path}:{fn.lineno} ({cur_fn}): sanctioned time.time_ns() unvalidated")
            return out

        def _scan_source(rel_path: str, src: str) -> list[str]:
            tree = ast.parse(src, filename=rel_path)
            findings: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    findings.extend(_scan_function(rel_path, node))
            return findings

        # Self-test: verify the AST guard catches synthetic new unguarded writers
        bad_wall_src = "def write_row(clock):\n    ts = clock.wall_us()\n    return ts\n"
        bad_ns_src = "import time\ndef write_row():\n    return time.time_ns() // 1000\n"
        bad_int_src = "def write_row(now_us):\n    require_strict_int(now_us, label='now_us', min_value=0)\n"
        self.assertTrue(_scan_source("oc_workflow/synthetic_new.py", bad_wall_src))
        self.assertTrue(_scan_source("oc_workflow/synthetic_new.py", bad_ns_src))
        self.assertTrue(_scan_source("oc_workflow/synthetic_new.py", bad_int_src))

        # Scan the entire oc_workflow package + oc_controller.py
        repo_root = Path(__file__).resolve().parent.parent
        all_findings: list[str] = []
        scan_paths = [repo_root / "oc_controller.py"] + sorted((repo_root / "oc_workflow").glob("*.py"))
        for path in scan_paths:
            rel = path.relative_to(repo_root).as_posix()
            all_findings.extend(_scan_source(rel, path.read_text(encoding="utf-8")))
        self.assertEqual(
            all_findings,
            [],
            "Unguarded host-time writers found:\n" + "\n".join(all_findings),
        )


if __name__ == "__main__":
    unittest.main()
