"""Unit tests for the hardened Wave 1 SQLite workflow store."""

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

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
    allocate_generations_in_tx,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
    open_workflow_store,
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
             allowed_resolver_role, on_timeout, created_at_us, expires_at_us)
        VALUES (?, ?, ?, ?, 1, 'OPERATOR_ONLY', 'fail', ?, ?)
        """,
        (token_hash, run_id, lane_key, step_id, now_us, now_us + 300_000_000),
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
             expected_lane_seq, spool_relpath, snooze_until_us, created_at_us, updated_at_us)
        VALUES (?, 1, ?, ?,
                'human_gate_async', 'high', 80, ?, 'host_workflow_engine', ?,
                'built-in', 1, ?, 'open', ?,
                ?, ?, 'Review gate', 'Summary', '{}', '[]',
                1, ?, ?, ?, ?)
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
                self.assertEqual(len(WORKFLOW_STRICT_TABLES), 16)

                strict_rows = {
                    row["name"]: int(row["strict"])
                    for row in conn.execute("PRAGMA main.table_list").fetchall()
                }
                for tbl in WORKFLOW_STRICT_TABLES:
                    self.assertEqual(strict_rows.get(tbl), 1, f"{tbl} must be STRICT")

                self.assertEqual(str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower(), "wal")
                self.assertEqual(int(conn.execute("PRAGMA synchronous").fetchone()[0]), 2)
                self.assertEqual(int(conn.execute("PRAGMA foreign_keys").fetchone()[0]), 1)
                self.assertEqual(int(conn.execute("PRAGMA trusted_schema").fetchone()[0]), 0)
                self.assertEqual(int(conn.execute("PRAGMA busy_timeout").fetchone()[0]), 5000)

            # STRICT rejects text in an INTEGER column
            with self.assertRaises(sqlite3.IntegrityError):
                with store.write_tx() as conn:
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
            with self.assertRaises(sqlite3.IntegrityError):
                with store.write_tx() as conn:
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
            with self.assertRaises(sqlite3.IntegrityError):
                with store.write_tx() as conn:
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
            with self.assertRaises(sqlite3.IntegrityError):
                with store.write_tx() as conn:
                    conn.execute(
                        "UPDATE human_inbox_items SET auto_resolve_guard = 'progress' WHERE item_id = 'gate_ok'"
                    )

            # lane_paused = 1 requires source_kind = 'host_workflow_engine' and awakeable_ref IS NOT NULL
            with self.assertRaises(sqlite3.IntegrityError):
                with store.write_tx() as conn:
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
        self.assertEqual(ctx.exception.code, "UNSAFE_STATE_DIR")

        nested = _make_private_dir(real_dir, "child")
        del nested
        with self.assertRaises(WorkflowStoreError) as ctx2:
            open_workflow_store(link_dir / "child")
        self.assertEqual(ctx2.exception.code, "UNSAFE_STATE_DIR")

    def test_rejects_group_writable_state_dir(self) -> None:
        bad_dir = self.root / "bad_mode"
        bad_dir.mkdir()
        os.chmod(bad_dir, 0o775)
        with self.assertRaises(WorkflowStoreError) as ctx:
            open_workflow_store(bad_dir)
        self.assertEqual(ctx.exception.code, "UNSAFE_STATE_DIR")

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
            with self.assertRaises(RuntimeError):
                with store.write_tx() as conn:
                    allocate_generations_in_tx(conn, count=2)
                    raise RuntimeError("abort tx")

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
            for bad_status in ("resolved", ["superseded"]):
                with self.assertRaises(WorkflowSchemaError):
                    with store.write_tx() as conn:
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
                    conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()[0]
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
                    conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()[0]
                )
                self.assertEqual(seq2, 2)


if __name__ == "__main__":
    unittest.main()
