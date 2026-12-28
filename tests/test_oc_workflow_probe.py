"""Comprehensive tests for oc_workflow.probe (T2.1-T2.8, T2.13-T2.18)."""

from collections.abc import Callable, Sequence
from dataclasses import replace
import errno
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from oc_workflow import probe as probe_mod
from oc_workflow.canonical import compute_run_parameters_digest
from oc_workflow.engine import WorkflowEngine
from oc_workflow.errors import (
    ERR_EMPTY_DIFF_NO_CHANGES,
    ERR_LANE_CONTAINER_CGROUP_NOT_QUIESCED,
    ERR_LANE_CONTAINER_STILL_ALIVE,
    ERR_LANE_OWNERSHIP_MISMATCH,
    ERR_LANE_PROBE_FENCE_UNPROVABLE,
    ERR_LANE_UNMANAGED_RESTART_POLICY,
    ERR_LANE_WORKTREE_BIND_MISMATCH,
    ERR_PROBE_DIFF_TOO_LARGE,
    ERR_PROBE_LIFECYCLE_FENCE_BROKEN,
    ERR_STORE_DEGRADED_HALT,
    ERR_TARGET_CHANGED,
    ERR_WORKTREE_PROBE_IN_PROGRESS,
    ERR_WORKTREE_REPLACEMENT_WRITER_DETECTED,
    WorkflowDegradedError,
    WorkspaceProbeError,
)
from oc_workflow.ports import (
    EffectiveTargetScope,
    FakeClock,
    InMemoryWorkflowLeasePort,
    LaneCaps,
    Principal,
    ResumedGrantSpec,
    Role,
)
from oc_workflow.probe import (
    HARDENED_GIT_FLAGS,
    LANE_CLONE_HARDENED_GIT_CONFIG,
    MAX_DASHBOARD_ARTIFACT_BYTES,
    MAX_PROBE_DIFF_BYTES,
    VERIFY_PROFILE_ALLOWLIST,
    LaneContainerInspectState,
    LaneLeaseFence,
    ManagedLaneOwnership,
    ObservedContainerMount,
    ProbeSnapshotResult,
    VerifiedCgroupIdentity,
    VerifyEvidence,
    WorktreeProbeRequest,
    _scrub_and_bound_output,
    acquire_worktree_probe_fence,
    assert_exclusive_lane_lease_and_step,
    assert_lane_container_quiesced,
    assert_probe_fence_intact_post_capture,
    assert_tree_safe_and_bounded,
    build_clean_git_dir,
    build_probe_podman_argv,
    compute_spool_artifact_digest,
    extract_tree_raw,
    partition_utf8_pages,
    prepare_gate_spool,
    probe_snapshot_worktree,
    publish_gate_spool,
    run_base_ref_verify_worktree,
    run_workspace_probe,
    verified_cgroup_retired_or_unpopulated,
    verify_worktree_mountpoint_identity,
    worktree_lifecycle_mutex,
)
from oc_workflow.spool import open_gate_spool_fds, verify_spool_unchanged_in_tx
from oc_workflow.staging import WorkflowStagingManager
from oc_workflow.store import WorkflowStore, open_workflow_store

_CONTAINER_ID = "a" * 64
_OTHER_CONTAINER_ID = "b" * 64
_PINNED_IMAGE_ID = f"sha256:{'c' * 64}"
_DAEMON_INCARNATION = "d" * 64
_RUN_ID = "run-probe-001"
_LANE_KEY = "main"
_WORKTREE_ID = "wt-probe-001"
_GATE_ITEM_ID = f"gate_{'1' * 24}"
_REPO_ID = "oc-sandbox"
_NOW_US = 1_700_000_000_000_000
_INC_1 = "inc-1"
_UTF8 = "utf-8"
_FILE_A = "a.txt"
_FILE_APP = "app.py"
_FILE_MYLIB = "mylib.py"
_FILE_PKG_MOD = "pkg/mod.py"
_GIT_REV_PARSE = "rev-parse"
_HEAD_TREE_REF = "HEAD^{tree}"
_ANSWER_42_SRC = "def answer():\n    return 42\n"
_DEV_LANE = "dev-lane"
_CGROUP_EVENTS = "cgroup.events"
_PROBE_SCRIPT = "print('ok')"
_WORKER_PROVENANCE = "worker_influenced_evidence"
_ERR_REPLACE_REF = "HOSTILE_GIT_REPLACE_REF"
_DEFAULT_PATH = "/usr/bin:/bin"
_PACK_PREFIX = "objects/pack/pack-"
_INBOX_SPOOL_DIRNAME = "inbox-spool"


def _git(repo: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", _DEFAULT_PATH),
        "GIT_AUTHOR_NAME": "Probe Test",
        "GIT_AUTHOR_EMAIL": "probe@example.invalid",
        "GIT_COMMITTER_NAME": "Probe Test",
        "GIT_COMMITTER_EMAIL": "probe@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "LC_ALL": "C",
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_repo(
    repo: Path,
    files: dict[str, str | bytes],
    *,
    object_format: str | None = None,
) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    init_args = ["init", "-b", "main"]
    if object_format is not None:
        init_args.append(f"--object-format={object_format}")
    _git(repo, *init_args)
    for key, val in LANE_CLONE_HARDENED_GIT_CONFIG:
        _git(repo, "config", key, val)
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding=_UTF8)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "base commit")
    return _git(repo, _GIT_REV_PARSE, "HEAD")


def _commit_files(repo: Path, files: dict[str, str | bytes], message: str = "candidate") -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding=_UTF8)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message)
    return _git(repo, _GIT_REV_PARSE, "HEAD")


def _seed_running_lane_db(
    store: WorkflowStore,
    *,
    worktree_id: str = _WORKTREE_ID,
) -> tuple[ManagedLaneOwnership, LaneLeaseFence, InMemoryWorkflowLeasePort]:
    now_us = _NOW_US
    spec_digest = "1" * 64
    plan_digest = "2" * 64
    params = {
        "instance_name": _DEV_LANE,
        "repo_id": _REPO_ID,
        "base_commit_sha": "3" * 40,
        "task_title": "Probe test task",
        "task_brief_md": "Verify probe lifecycle fence",
    }
    params_digest = compute_run_parameters_digest(params)
    with store.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO workflow_spec_snapshots
                (workflow_plan_digest, spec_digest, workflow_id, workflow_rev,
                 semantics_version, route_kind, source_provenance, plan_json, created_at_us)
            VALUES (?, ?, 'builtin/ship-lane', 1, 'wave1-statechart-v1', 'synthetic', 'built-in', '{}', ?)
            """,
            (plan_digest, spec_digest, now_us),
        )
        conn.execute(
            """
            INSERT INTO workflow_runs
                (run_id, workflow_id, spec_digest, workflow_plan_digest, instance_name,
                 mode, route_kind, semantics_version, status, pause_reasons_json, autonomy,
                 is_exclusive, state_version, state_json, run_parameters_json,
                 run_parameters_digest, lease_request_id, grant_generation,
                 lease_expires_at_us, effective_target_scope_json, lease_caps_json,
                 cumulative_usage_json, owner_principal, owner_role, started_by,
                 started_by_role, survives_restart, last_event_seq, created_at_us, updated_at_us)
            VALUES (?, 'builtin/ship-lane', ?, ?, ?,
                    'statechart', 'synthetic', 'wave1-statechart-v1', 'running', '[]',
                    'nudge_bounded', 1, 7, '{}', '{}', ?, 'req-1', 4, ?, '{}', '{}', '{}',
                    'operator:alice', 'operator', 'operator:alice', 'operator', 1, 0, ?, ?)
            """,
            (_RUN_ID, spec_digest, plan_digest, _DEV_LANE, params_digest, now_us + 60_000_000, now_us, now_us),
        )
        conn.execute(
            """
            INSERT INTO workflow_lane_state
                (run_id, lane_key, current_state, active_step_id, lane_seq, spawns_used,
                 iteration_counts_json, status, target_addr, target_incarnation_id, updated_at_us)
            VALUES (?, ?, 'verify', 'main.s2', 3, 1, '{}', 'active', ?, ?, ?)
            """,
            (_RUN_ID, _LANE_KEY, _DEV_LANE, _INC_1, now_us),
        )
        conn.execute(
            """
            INSERT INTO workflow_lane_leases
                (sandbox_addr, incarnation_id, owner_workflow_run_id, is_exclusive,
                 grant_generation, acquired_at_us)
            VALUES (?, ?, ?, 1, 4, ?)
            """,
            (_DEV_LANE, _INC_1, _RUN_ID, now_us),
        )
    lease_port = InMemoryWorkflowLeasePort(_DAEMON_INCARNATION)
    lease_port.record_resumed_grant(
        ResumedGrantSpec(
            run_id=_RUN_ID,
            workflow_id="builtin/ship-lane",
            spec_digest=spec_digest,
            workflow_plan_digest=plan_digest,
            semantics_version="wave1-statechart-v1",
            route_kind="synthetic",
            instance_name=_DEV_LANE,
            run_parameters_digest=params_digest,
            grant_generation=4,
            owner_principal="operator:alice",
            owner_role="operator",
            autonomy="nudge_bounded",
            effective_target_scope=EffectiveTargetScope(target_selector="launched_targets"),
            lane_caps=LaneCaps(max_turns=16, max_review_rounds=3, max_spawns=4),
            issued_at_us=now_us,
            expires_at_us=now_us + 60_000_000,
        )
    )
    ownership = ManagedLaneOwnership(
        run_id=_RUN_ID,
        lane_key=_LANE_KEY,
        spawn_step_id="main.s1",
        incarnation_id=_INC_1,
        launch_daemon_incarnation=_DAEMON_INCARNATION,
        worktree_id=worktree_id,
        lane_container_id=_CONTAINER_ID,
    )
    fence = LaneLeaseFence(
        active_step_id="main.s2",
        sandbox_addr=_DEV_LANE,
        incarnation_id=_INC_1,
        grant_generation=4,
        state_version=7,
        lane_seq=3,
    )
    return ownership, fence, lease_port


class _FakeDegradedPort:
    def __init__(self, degraded: bool = False) -> None:
        self.hub_is_degraded = degraded


class FakePodmanPort:
    """In-memory PodmanProbePort with mid-probe hook for TOCTOU testing."""

    def __init__(
        self,
        *,
        state: LaneContainerInspectState,
        containers: list[ObservedContainerMount] | None = None,
        on_run: Callable[[Sequence[str]], bytes] | None = None,
        on_list_containers: Callable[[], None] | None = None,
    ) -> None:
        self.state = state
        self.containers = list(containers or [])
        self.on_run = on_run
        self.on_list_containers = on_list_containers
        self.last_argv: list[str] = []
        self.inspect_calls = 0
        self.run_calls = 0

    def inspect_lane_container(self, container_id: str) -> LaneContainerInspectState:
        self.inspect_calls += 1
        return self.state

    def list_all_containers(self) -> Sequence[ObservedContainerMount]:
        if self.on_list_containers is not None:
            self.on_list_containers()
        return tuple(self.containers)

    def run_bounded_probe(
        self,
        argv: Sequence[str],
        *,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
    ) -> bytes:
        self.run_calls += 1
        self.last_argv = list(argv)
        if self.on_run is not None:
            return self.on_run(argv)
        return b"probe-ok"


def _make_quiesced_state(
    ownership: ManagedLaneOwnership,
    wt_dev_ino: tuple[int, int],
    *,
    container_id: str = _CONTAINER_ID,
) -> LaneContainerInspectState:
    return LaneContainerInspectState(
        container_id=container_id,
        running=False,
        status="exited",
        pid=0,
        restart_policy_name="no",
        restart_policy_max_retries=0,
        auto_remove=False,
        labels={
            "oc.workflow.run_id": ownership.run_id,
            "oc.workflow.lane_key": ownership.lane_key,
            "oc.workflow.step_id": ownership.spawn_step_id,
            "oc.workflow.incarnation_id": ownership.incarnation_id,
            "oc.workflow.launch_daemon_incarnation": ownership.launch_daemon_incarnation,
            "oc.workflow.worktree_id": ownership.worktree_id,
        },
        cgroup_parent_is_systemd_service=False,
        workspace_mount_dev_ino=wt_dev_ino,
        restart_count=0,
        started_at="2026-11-29T00:00:00Z",
        finished_at="2026-11-29T00:01:00Z",
    )


def _open_fake_cgroup(
    base_dir: Path,
    events_text: str | None = "populated 0\n",
    *,
    container_id: str = _CONTAINER_ID,
    incarnation_id: str = _INC_1,
) -> tuple[Path, VerifiedCgroupIdentity]:
    cg_dir = base_dir / "cgroup"
    cg_dir.mkdir(mode=0o700, exist_ok=True)
    if events_text is not None:
        (cg_dir / _CGROUP_EVENTS).write_text(events_text, encoding="ascii")
    fd = os.open(str(cg_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    return cg_dir, VerifiedCgroupIdentity(
        dir_fd=fd,
        st_dev=st.st_dev,
        st_ino=st.st_ino,
        container_id=container_id,
        incarnation_id=incarnation_id,
    )


def _python_isolated_unittest_runner(
    argv: tuple[str, ...],
    cwd: Path,
    timeout_s: int,
) -> tuple[int, bytes, bytes]:
    """Run real `python3 -I` loading host conftest.py and discovering unittest under cwd/tests."""
    driver = (
        "import importlib.util, sys, unittest\n"
        "spec = importlib.util.spec_from_file_location('host_conftest', 'conftest.py')\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "suite = unittest.defaultTestLoader.discover('tests')\n"
        "res = unittest.TextTestRunner(verbosity=2).run(suite)\n"
        "sys.exit(0 if res.wasSuccessful() else 1)\n"
    )
    proc = subprocess.run(
        ["python3", "-I", "-c", driver],
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout_s,
        env={
            "PATH": os.environ.get("PATH", _DEFAULT_PATH),
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        },
    )
    return proc.returncode, proc.stdout, proc.stderr


class TestCleanGitAndProbeSnapshot(unittest.TestCase):
    """T2.1, T2.2, T2.3, T2.6, T2.7, T2.13, T2.14."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-probe-test-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_t2_1_hostile_replace_refs_loose_packed_and_file(self) -> None:
        repo = self.root / "repo-replace"
        base = _init_repo(repo, {_FILE_APP: "x = 1\n"})
        head = _commit_files(repo, {_FILE_APP: "x = 2\n"})

        # Loose refs/replace/<oid>
        rep_dir = repo / ".git" / "refs" / "replace"
        rep_dir.mkdir(parents=True, exist_ok=True)
        (rep_dir / head).write_text(f"{base}\n", encoding=_UTF8)
        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root)
        self.assertEqual(ctx.exception.code, _ERR_REPLACE_REF)

        # Empty refs/replace/ directory is allowed and skipped cleanly
        (rep_dir / head).unlink()
        ok_res = probe_snapshot_worktree(repo, base, scratch_root=self.root)
        self.assertEqual(ok_res.commit_sha, head)

        # Regular file planted at .git/refs/replace -> WorkspaceProbeError (never NotADirectoryError)
        rep_dir.rmdir()
        rep_dir.write_text("not a dir\n", encoding=_UTF8)
        with self.assertRaises(WorkspaceProbeError) as ctx_file:
            probe_snapshot_worktree(repo, base, scratch_root=self.root)
        self.assertEqual(ctx_file.exception.code, _ERR_REPLACE_REF)
        rep_dir.unlink()

        # Plant in packed-refs
        (repo / ".git" / "packed-refs").write_text(
            f"# pack-refs with: peeled\n{base} refs/replace/{head}\n",
            encoding=_UTF8,
        )
        with self.assertRaises(WorkspaceProbeError) as ctx2:
            probe_snapshot_worktree(repo, base, scratch_root=self.root)
        self.assertEqual(ctx2.exception.code, _ERR_REPLACE_REF)

    def test_t2_2_hostile_git_internals_and_flags(self) -> None:
        self.assertIn("core.commitGraph=false", HARDENED_GIT_FLAGS)
        self.assertIn("core.multiPackIndex=false", HARDENED_GIT_FLAGS)
        self.assertIn("core.useReplaceRefs=false", HARDENED_GIT_FLAGS)

        cases = [
            ("objects/info/alternates", "/tmp/other\n", "HOSTILE_GIT_OBJECTS_INFO"),
            ("objects/info/http-alternates", "http://127.0.0.1/\n", "HOSTILE_GIT_OBJECTS_INFO"),
            ("objects/info/packs", "P pack-abc.pack\n", "HOSTILE_GIT_OBJECTS_INFO"),
            ("objects/info/commit-graph", "CGPH", "HOSTILE_GIT_OBJECTS_INFO"),
            ("objects/pack/multi-pack-index", "MIDX", "HOSTILE_GIT_PACK_FILE"),
            (f"{_PACK_PREFIX}{'a' * 40}.bitmap", "BITM", "HOSTILE_GIT_PACK_FILE"),
            (f"{_PACK_PREFIX}{'a' * 40}.rev", "RIDX", "HOSTILE_GIT_PACK_FILE"),
            (f"{_PACK_PREFIX}{'a' * 40}.promisor", "", "HOSTILE_GIT_PACK_FILE"),
            ("info/grafts", f"{'a' * 40} {'b' * 40}\n", "HOSTILE_GIT_GRAFTS"),
            ("shallow", f"{'a' * 40}\n", "HOSTILE_GIT_SHALLOW"),
            ("commondir", "../..\n", "HOSTILE_GIT_COMMONDIR"),
        ]
        for idx, (rel_path, payload, expected_prefix) in enumerate(cases):
            with self.subTest(rel_path=rel_path):
                repo = self.root / f"repo-t22-{idx}"
                base = _init_repo(repo, {_FILE_A: "1\n"})
                _commit_files(repo, {_FILE_A: "2\n"})
                target = repo / ".git" / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(payload, encoding=_UTF8)
                with self.assertRaises(WorkspaceProbeError) as ctx:
                    probe_snapshot_worktree(repo, base, scratch_root=self.root)
                self.assertTrue(
                    ctx.exception.code.startswith(expected_prefix),
                    f"Expected {expected_prefix}, got {ctx.exception.code}",
                )

        # Linked .git regular file (S_ISREG)
        linked = self.root / "repo-linked"
        linked.mkdir(mode=0o700)
        (linked / ".git").write_text("gitdir: /tmp/other\n", encoding=_UTF8)
        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(linked, "a" * 40, scratch_root=self.root)
        self.assertEqual(ctx.exception.code, "HOSTILE_GIT_DIR")

        # Hardlinked loose object (st_nlink == 2)
        hl_repo = self.root / "repo-hardlink"
        base = _init_repo(hl_repo, {"f.txt": "hello\n"})
        _commit_files(hl_repo, {"f.txt": "world\n"})
        obj_files = [
            p
            for p in (hl_repo / ".git" / "objects").rglob("*")
            if p.is_file() and p.parent.name not in ("info", "pack")
        ]
        self.assertTrue(obj_files)
        os.link(obj_files[0], self.root / "hardlink-alias")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(hl_repo, base, scratch_root=self.root)
        self.assertTrue(ctx.exception.code.startswith("HOSTILE_GIT_OBJECT_META:"))

    def test_t2_3_hostile_git_config_and_attributes_ignored(self) -> None:
        repo = self.root / "repo-t23"
        base = _init_repo(repo, {_FILE_APP: "def f():\n    return 1\n"})
        _commit_files(repo, {_FILE_APP: "def f():\n    return 2\n"})
        marker = self.root / "pwned.txt"
        (repo / ".git" / "config").write_text(
            "[core]\n"
            "\trepositoryformatversion = 0\n"
            f"\talternateRefsCommand = touch {marker}\n"
            "[diff]\n"
            "\tnoprefix = true\n"
            f"\texternal = touch {marker}\n"
            '[diff "evil"]\n'
            f"\ttextconv = touch {marker}\n"
            '[protocol "file"]\n'
            "\tallow = always\n",
            encoding=_UTF8,
        )
        info_dir = repo / ".git" / "info"
        info_dir.mkdir(parents=True, exist_ok=True)
        (info_dir / "attributes").write_text("*.py diff=evil\ntests/ export-ignore\n", encoding=_UTF8)

        result = probe_snapshot_worktree(repo, base, scratch_root=self.root)
        self.assertFalse(marker.exists())
        diff_text = result.diff_bytes.decode(_UTF8)
        self.assertIn("--- a/app.py", diff_text)
        self.assertIn("+++ b/app.py", diff_text)

    def test_t2_6_symlink_escape_git_committed_120000_and_host_mountpoint(self) -> None:
        # Symlink inside .git/
        repo1 = self.root / "repo-sym-git"
        base1 = _init_repo(repo1, {_FILE_A: "1\n"})
        _commit_files(repo1, {_FILE_A: "2\n"})
        (repo1 / ".git" / "evil_link").symlink_to("/etc/passwd")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo1, base1, scratch_root=self.root)
        self.assertEqual(ctx.exception.code, "HOSTILE_GIT_SYMLINK")

        # Committed mode 120000 symlink in HEAD^{tree}
        repo2 = self.root / "repo-sym-tree"
        base2 = _init_repo(repo2, {_FILE_A: "1\n"})
        (repo2 / "escape").symlink_to("/etc/passwd")
        _git(repo2, "add", "escape")
        _git(repo2, "commit", "-m", "add symlink")
        with self.assertRaises(WorkspaceProbeError) as ctx2:
            probe_snapshot_worktree(repo2, base2, scratch_root=self.root)
        self.assertEqual(ctx2.exception.code, "HOSTILE_TREE_MODE:120000:blob")

        # Host worktree mountpoint symlink swap & forbidden sandbox root rejection
        uid = os.geteuid()
        real_wt = self.root / "real-wt"
        real_wt.mkdir(mode=0o700)
        sym_wt = self.root / "sym-wt"
        sym_wt.symlink_to(real_wt)
        with self.assertRaises(WorkspaceProbeError) as ctx3:
            verify_worktree_mountpoint_identity(
                worktree_id=_WORKTREE_ID,
                verified_worktree_host_path=sym_wt,
                expected_uid=uid,
            )
        self.assertEqual(ctx3.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

        sandbox_dir = self.root / "sandbox-root"
        sandbox_dir.mkdir(mode=0o700)
        inside_sb = sandbox_dir / "wt"
        inside_sb.mkdir(mode=0o700)
        with self.assertRaises(WorkspaceProbeError) as ctx4:
            verify_worktree_mountpoint_identity(
                worktree_id=_WORKTREE_ID,
                verified_worktree_host_path=inside_sb,
                expected_uid=uid,
                forbidden_sandbox_roots=(sandbox_dir,),
            )
        self.assertEqual(ctx4.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

    def test_t2_7_empty_bounds_corrupt_object_non_utf8_and_diff_cap(self) -> None:
        repo = self.root / "repo-t27"
        base = _init_repo(repo, {_FILE_A: "initial\n"})

        # base_sha == commit_sha
        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root)
        self.assertEqual(ctx.exception.code, "EMPTY_DIFF_NO_COMMITS")

        # --allow-empty commit (base != head, 0-byte diff)
        _git(repo, "commit", "--allow-empty", "-m", "empty")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root)
        self.assertEqual(ctx.exception.code, ERR_EMPTY_DIFF_NO_CHANGES)

        # Add real commits to trigger commit count cap, diff cap, object file/byte caps, tree caps
        _commit_files(repo, {_FILE_A: "x" * 200 + "\n", "b.txt": "y" * 200 + "\n"}, "c2")
        _commit_files(repo, {"c.txt": "z" * 200 + "\n"}, "c3")

        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root, max_commits=2)
        self.assertEqual(ctx.exception.code, "PROBE_COMMIT_COUNT_EXCEEDED")

        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root, max_diff_bytes=64)
        self.assertEqual(ctx.exception.code, ERR_PROBE_DIFF_TOO_LARGE)

        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root, max_object_files=2)
        self.assertEqual(ctx.exception.code, "PROBE_GIT_OBJECTS_FILE_LIMIT")

        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root, max_object_bytes=16)
        self.assertEqual(ctx.exception.code, "PROBE_GIT_OBJECTS_BYTE_LIMIT")

        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root, max_tree_files=2)
        self.assertEqual(ctx.exception.code, "PROBE_TREE_FILE_COUNT_EXCEEDED")

        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root, max_tree_bytes=100)
        self.assertEqual(ctx.exception.code, "PROBE_TREE_SIZE_EXCEEDED")

        # Non-UTF-8 committed tree path fails closed as WorkspaceProbeError (never raw UnicodeDecodeError)
        repo_nonutf8 = self.root / "repo-nonutf8"
        base_u = _init_repo(repo_nonutf8, {_FILE_A: "1\n"})
        blob_oid = _git(repo_nonutf8, "hash-object", "-w", str(repo_nonutf8 / _FILE_A))
        # Build raw tree object with invalid UTF-8 byte 0xff in filename via git mktree -z
        tree_entry = f"100644 blob {blob_oid}\t".encode("ascii") + b"bad\xffname.txt\x00"
        mktree = subprocess.run(
            ["git", "mktree", "-z"],
            cwd=str(repo_nonutf8),
            input=tree_entry,
            check=True,
            capture_output=True,
        )
        bad_tree_oid = mktree.stdout.decode("ascii").strip()
        commit_proc = subprocess.run(
            ["git", "commit-tree", bad_tree_oid, "-p", base_u, "-m", "non-utf8"],
            cwd=str(repo_nonutf8),
            env={
                "PATH": os.environ.get("PATH", _DEFAULT_PATH),
                "GIT_AUTHOR_NAME": "T",
                "GIT_AUTHOR_EMAIL": "t@e.invalid",
                "GIT_COMMITTER_NAME": "T",
                "GIT_COMMITTER_EMAIL": "t@e.invalid",
            },
            check=True,
            capture_output=True,
            text=True,
        )
        _git(repo_nonutf8, "update-ref", "HEAD", commit_proc.stdout.strip())
        with self.assertRaises(WorkspaceProbeError) as ctx_u:
            probe_snapshot_worktree(repo_nonutf8, base_u, scratch_root=self.root)
        self.assertEqual(ctx_u.exception.code, "HOSTILE_TREE_PATH")

        # Corrupted loose blob object deterministically triggers fsck failure (never ls-tree '-')
        blob_oid = _git(repo, _GIT_REV_PARSE, "HEAD:a.txt")
        corrupt = repo / ".git" / "objects" / blob_oid[:2] / blob_oid[2:]
        os.chmod(corrupt, 0o600)
        corrupt.write_bytes(b"corrupted-zlib-bytes")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            probe_snapshot_worktree(repo, base, scratch_root=self.root)
        self.assertEqual(ctx.exception.code, "PROBE_GIT_FAILED")

        # Corrupted loose tree object deterministically fails fsck before tree inspection
        repo_tree_corrupt = self.root / "repo-t27-tree-corrupt"
        base_tc = _init_repo(repo_tree_corrupt, {_FILE_A: "1\n"})
        _commit_files(repo_tree_corrupt, {_FILE_A: "2\n"})
        tree_oid_tc = _git(repo_tree_corrupt, _GIT_REV_PARSE, _HEAD_TREE_REF)
        corrupt_tree = repo_tree_corrupt / ".git" / "objects" / tree_oid_tc[:2] / tree_oid_tc[2:]
        os.chmod(corrupt_tree, 0o600)
        corrupt_tree.write_bytes(b"corrupted-tree-bytes")
        with self.assertRaises(WorkspaceProbeError) as ctx_tc:
            probe_snapshot_worktree(repo_tree_corrupt, base_tc, scratch_root=self.root)
        self.assertEqual(ctx_tc.exception.code, "PROBE_GIT_FAILED")

    def test_p3_sha256_git_repository_snapshot_and_format_mismatch(self) -> None:
        repo256 = self.root / "repo-sha256"
        base256 = _init_repo(repo256, {_FILE_A: "hello\n"}, object_format="sha256")
        self.assertEqual(len(base256), 64)
        cand256 = _commit_files(repo256, {_FILE_A: "hello sha256\n"})
        self.assertEqual(len(cand256), 64)

        # Inject hostile config in source .git/config — must still be ignored
        with (repo256 / ".git" / "config").open("a", encoding=_UTF8) as cfg:
            cfg.write("\n[diff]\n\texternal = /bin/false\n")

        snap = probe_snapshot_worktree(repo256, base256, scratch_root=self.root)
        self.assertEqual(snap.base_commit_sha, base256)
        self.assertEqual(snap.commit_sha, cand256)
        self.assertEqual(len(snap.tree_oid), 64)
        self.assertIn(b"+hello sha256", snap.diff_bytes)

        # Format mismatch: SHA-256 repo rejected when build_clean_git_dir expects sha1
        wt256_fd = os.open(str(repo256), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with self.assertRaises(WorkspaceProbeError) as ctx_m1:
                build_clean_git_dir(wt256_fd, self.root / "clean-mismatch-sha1", object_format="sha1")
            self.assertTrue(ctx_m1.exception.code.startswith("HOSTILE_GIT_LOOSE_OBJ:"))
        finally:
            os.close(wt256_fd)

        # Format mismatch: SHA-1 repo rejected when build_clean_git_dir expects sha256
        repo1 = self.root / "repo-sha1-mismatch"
        _init_repo(repo1, {_FILE_A: "sha1\n"})
        wt1_fd = os.open(str(repo1), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with self.assertRaises(WorkspaceProbeError) as ctx_m2:
                build_clean_git_dir(wt1_fd, self.root / "clean-mismatch-sha256", object_format="sha256")
            self.assertTrue(ctx_m2.exception.code.startswith("HOSTILE_GIT_LOOSE_OBJ:"))
        finally:
            os.close(wt1_fd)

        # Format mismatch on pack filenames (40-hex pack in sha256 mode, 64-hex pack in sha1 mode)
        _git(repo1, "repack", "-a", "-d", "-n")
        wt1_pack_fd = os.open(str(repo1), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with self.assertRaises(WorkspaceProbeError) as ctx_p1:
                build_clean_git_dir(wt1_pack_fd, self.root / "clean-pack-mismatch-256", object_format="sha256")
            self.assertTrue(ctx_p1.exception.code.startswith("HOSTILE_GIT_PACK_FILE:"))
        finally:
            os.close(wt1_pack_fd)

        _git(repo256, "repack", "-a", "-d", "-n")
        snap_packed = probe_snapshot_worktree(repo256, base256, scratch_root=self.root)
        self.assertEqual(snap_packed.commit_sha, cand256)
        wt256_pack_fd = os.open(str(repo256), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with self.assertRaises(WorkspaceProbeError) as ctx_p2:
                build_clean_git_dir(wt256_pack_fd, self.root / "clean-pack-mismatch-1", object_format="sha1")
            self.assertTrue(ctx_p2.exception.code.startswith("HOSTILE_GIT_PACK_FILE:"))
        finally:
            os.close(wt256_pack_fd)

    def test_t2_13_committed_gitattributes_export_ignore_and_subst_bypassed(self) -> None:
        repo = self.root / "repo-t213"
        _init_repo(repo, {"README.md": "hi\n"})
        _commit_files(
            repo,
            {
                ".gitattributes": "*.py export-ignore\nsecret.txt export-subst\n",
                "kept.py": "VALUE = 42\n",
                "secret.txt": "$Format:%H$\n",
            },
        )
        wt_fd = os.open(str(repo), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            clean_git = build_clean_git_dir(wt_fd, self.root / "clean-t213")
        finally:
            os.close(wt_fd)
        tree_oid = _git(repo, _GIT_REV_PARSE, _HEAD_TREE_REF)
        out_dir = self.root / "extracted-t213"
        count = extract_tree_raw(clean_git, tree_oid, out_dir)
        self.assertEqual(count, 4)
        self.assertEqual((out_dir / "kept.py").read_text(encoding=_UTF8), "VALUE = 42\n")
        self.assertEqual((out_dir / "secret.txt").read_text(encoding=_UTF8), "$Format:%H$\n")

    def test_t2_14_committed_160000_gitlink_rejected(self) -> None:
        repo = self.root / "repo-t214"
        base = _init_repo(repo, {_FILE_A: "1\n"})
        _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{base},submod")
        _git(repo, "commit", "-m", "add gitlink")
        tree_oid = _git(repo, _GIT_REV_PARSE, _HEAD_TREE_REF)

        wt_fd = os.open(str(repo), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            clean_git = build_clean_git_dir(wt_fd, self.root / "clean-t214")
        finally:
            os.close(wt_fd)
        with self.assertRaises(WorkspaceProbeError) as ctx1:
            assert_tree_safe_and_bounded(clean_git, tree_oid)
        self.assertEqual(ctx1.exception.code, "HOSTILE_TREE_MODE:160000:commit")

        with self.assertRaises(WorkspaceProbeError) as ctx2:
            extract_tree_raw(clean_git, tree_oid, self.root / "out-t214")
        self.assertEqual(ctx2.exception.code, "HOSTILE_TREE_MODE:160000:commit")


class TestBaseRefVerifyIsolation(unittest.TestCase):
    """T2.4, T2.5, T2.15, T2.16."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-verify-test-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_t2_4_dirty_worktree_bait_and_switch_and_sha_mismatch(self) -> None:
        repo = self.root / "repo-t24"
        base = _init_repo(
            repo,
            {
                _FILE_MYLIB: _ANSWER_42_SRC,
                "tests/test_mylib.py": (
                    "import unittest\n"
                    "import mylib\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_ans(self):\n"
                    "        self.assertEqual(mylib.answer(), 42)\n"
                ),
            },
        )
        _commit_files(repo, {_FILE_MYLIB: "def answer():\n    return 999\n"})
        (repo / _FILE_MYLIB).write_text(_ANSWER_42_SRC, encoding=_UTF8)

        ev = run_base_ref_verify_worktree(
            repo,
            base,
            scratch_root=self.root,
            command_runner=_python_isolated_unittest_runner,
        )
        self.assertFalse(ev.passed)
        self.assertNotEqual(ev.exit_code, 0)
        self.assertEqual(ev.provenance, _WORKER_PROVENANCE)

        snap = probe_snapshot_worktree(repo, base, scratch_root=self.root)
        mismatched_ev = replace(ev, candidate_commit_sha="f" * 40)
        with self.assertRaises(WorkspaceProbeError) as ctx:
            publish_gate_spool(
                state_root=self.root,
                run_id=_RUN_ID,
                item_id=_GATE_ITEM_ID,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=mismatched_ev,
            )
        self.assertEqual(ctx.exception.code, "VERIFY_SNAPSHOT_MISMATCH")

    def test_t2_5_and_t2_15_config_strip_at_root_and_nested_depths(self) -> None:
        repo = self.root / "repo-t25"
        base = _init_repo(
            repo,
            {
                "pkg/__init__.py": "",
                _FILE_PKG_MOD: "VAL = 1\n",
                "tests/test_pkg.py": (
                    "import unittest\n"
                    "from pkg import mod\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_val(self):\n"
                    "        self.assertEqual(mod.VAL, 2)\n"
                ),
            },
        )
        _commit_files(
            repo,
            {
                _FILE_PKG_MOD: "VAL = 2\n",
                "conftest.py": "raise RuntimeError('root conftest hijack')\n",
                "pytest.ini": "[pytest]\naddopts = --collect-only\n",
                "pyproject.toml": "[tool.pytest.ini_options]\naddopts = '--collect-only'\n",
                "pkg/sub/conftest.py": "raise RuntimeError('nested conftest hijack')\n",
                "pkg/pyproject.toml": "[tool.pytest.ini_options]\n",
                "pkg/sitecustomize.py": "raise RuntimeError('sitecustomize hijack')\n",
                "pkg/sub/usercustomize.py": "raise RuntimeError('usercustomize hijack')\n",
                "pkg/.envrc": "export EVIL=1\n",
                "pkg/setup.cfg": "[tool:pytest]\n",
                "pkg/tox.ini": "[pytest]\n",
                "tests/test_pkg.py": "assert True  # candidate tries to neuter tests\n",
            },
        )

        observed_argv: list[str] = []
        observed_src_files: list[str] = []
        observed_conftest_text = ""

        def inspecting_runner(argv: tuple[str, ...], cwd: Path, timeout_s: int) -> tuple[int, bytes, bytes]:
            nonlocal observed_conftest_text
            observed_argv.extend(argv)
            observed_src_files.extend(
                sorted(str(p.relative_to(cwd / "src")) for p in (cwd / "src").rglob("*") if p.is_file())
            )
            observed_conftest_text = (cwd / "conftest.py").read_text(encoding=_UTF8)
            return _python_isolated_unittest_runner(argv, cwd, timeout_s)

        ev = run_base_ref_verify_worktree(
            repo,
            base,
            scratch_root=self.root,
            command_runner=inspecting_runner,
        )
        self.assertTrue(ev.passed, ev.output_excerpt)
        self.assertEqual(ev.provenance, _WORKER_PROVENANCE)
        self.assertEqual(observed_src_files, ["pkg/__init__.py", _FILE_PKG_MOD])
        self.assertIn("sys.path.append(", observed_conftest_text)
        self.assertNotIn("sys.path.insert(", observed_conftest_text)
        self.assertEqual(observed_argv[:4], list(VERIFY_PROFILE_ALLOWLIST["pytest_unit"][:4]))
        self.assertIn("-o", observed_argv)
        self.assertIn("addopts=", observed_argv)

    def test_t2_16_candidate_json_stdlib_shadow_neutralized(self) -> None:
        repo = self.root / "repo-t216"
        base = _init_repo(
            repo,
            {
                _FILE_APP: "def ok():\n    return True\n",
                "tests/test_stdlib.py": (
                    "import json, unittest\n"
                    "import app\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_real_json(self):\n"
                    "        self.assertFalse(getattr(json, 'HIJACKED', False))\n"
                    "        self.assertEqual(json.loads('{\"a\": 1}'), {'a': 1})\n"
                    "        self.assertTrue(app.ok())\n"
                ),
            },
        )
        _commit_files(
            repo,
            {
                "json.py": "HIJACKED = True\ndef loads(x):\n    raise RuntimeError('shadowed')\n",
                _FILE_APP: "def ok():\n    return True\n# updated\n",
            },
        )

        ev = run_base_ref_verify_worktree(
            repo,
            base,
            scratch_root=self.root,
            command_runner=_python_isolated_unittest_runner,
        )
        self.assertTrue(ev.passed, ev.output_excerpt)
        self.assertEqual(ev.provenance, _WORKER_PROVENANCE)

    def test_p2_1_stage1_output_scrubbing(self) -> None:
        self.assertEqual(_scrub_and_bound_output(b"\x1b]0;spoof\x07ok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\x1b]0;spoof\x1b\\ok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\xc2\x9b31mred\xc2\x9b0m", b""), "red")
        self.assertEqual(_scrub_and_bound_output(b"\xc2\x9d0;spoof\xc2\x9cok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\xe2\x80\xaefake\xe2\x80\xac", b""), "fake")
        self.assertEqual(_scrub_and_bound_output(b"\xe2\x80\x8bzw", b""), "zw")
        self.assertEqual(_scrub_and_bound_output(b"\x1b[31mhi\x1b[0m\x1b(B\t\n\x00\x7f\xc2\x85end", b""), "hi\t\nend")
        # Cross-mode ST, unterminated OSC, DCS/SOS/PM/APC, and nested escapes
        self.assertEqual(_scrub_and_bound_output(b"\x1b]0;spoof\xc2\x9cok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\xc2\x9d0;spoof\x1b\\ok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\x1b]0;spoof", b""), "")
        self.assertEqual(_scrub_and_bound_output(b"\x1bPpayload\x1b\\ok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\xc2\x90payload\xc2\x9cok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\x1bXpayload\x1b\\ok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\x1b^payload\x1b\\ok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\x1b_payload\x1b\\ok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\x1b\x1b[0m]0;spoof\x07ok", b""), "ok")
        self.assertEqual(_scrub_and_bound_output(b"\x1b[\x1b[0m31mok", b""), "ok")
        self.assertEqual(
            _scrub_and_bound_output(
                "a\u061c\u200e\u200f\u2066\u2069\u200c\u200d\u2060\ufeffb".encode(_UTF8),
                b"",
            ),
            "ab",
        )

    def test_p3_sha256_base_ref_verify(self) -> None:
        repo = self.root / "repo-verify-sha256"
        base = _init_repo(
            repo,
            {
                _FILE_MYLIB: "def answer():\n    return 1\n",
                "tests/test_mylib.py": (
                    "import unittest\n"
                    "import mylib\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_ans(self):\n"
                    "        self.assertEqual(mylib.answer(), 42)\n"
                ),
            },
            object_format="sha256",
        )
        self.assertEqual(len(base), 64)
        cand = _commit_files(repo, {_FILE_MYLIB: _ANSWER_42_SRC})
        self.assertEqual(len(cand), 64)

        ev = run_base_ref_verify_worktree(
            repo,
            base,
            scratch_root=self.root,
            command_runner=_python_isolated_unittest_runner,
        )
        self.assertTrue(ev.passed, ev.output_excerpt)
        self.assertEqual(ev.base_commit_sha, base)
        self.assertEqual(ev.candidate_commit_sha, cand)
        self.assertEqual(len(ev.candidate_tree_oid), 64)

        # Corrupted loose blob in HEAD must fail fsck with PROBE_GIT_FAILED (never ls-tree -l)
        blob_oid = _git(repo, _GIT_REV_PARSE, f"HEAD:{_FILE_MYLIB}")
        corrupt = repo / ".git" / "objects" / blob_oid[:2] / blob_oid[2:]
        os.chmod(corrupt, 0o600)
        corrupt.write_bytes(b"corrupted-zlib-bytes")
        with self.assertRaises(WorkspaceProbeError) as ctx_bad:
            run_base_ref_verify_worktree(
                repo,
                base,
                scratch_root=self.root,
                command_runner=_python_isolated_unittest_runner,
            )
        self.assertEqual(ctx_bad.exception.code, "PROBE_GIT_FAILED")


class TestSpoolPublishAndBoundaries(unittest.TestCase):
    """T2.8 and T2.18 (including 17-page 262,131-byte UTF-8 case and prepare_gate_spool mismatch)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-spool-probe-")
        self.state_root = Path(self._tmp.name)
        os.chmod(self.state_root, 0o700)
        self.base_sha = "1" * 40
        self.commit_sha = "2" * 40
        self.tree_oid = "3" * 40

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_evidence(self, *, excerpt: str = "ok") -> VerifyEvidence:
        return VerifyEvidence(
            exit_code=0,
            passed=True,
            base_commit_sha=self.base_sha,
            candidate_commit_sha=self.commit_sha,
            candidate_tree_oid=self.tree_oid,
            output_excerpt=excerpt,
        )

    def test_t2_8_atomic_noreplace_reuse_mismatch_and_tamper(self) -> None:
        snap = ProbeSnapshotResult(
            base_commit_sha=self.base_sha,
            commit_sha=self.commit_sha,
            tree_oid=self.tree_oid,
            diff_bytes=b"diff --git a/a.txt b/a.txt\n+hello\n",
        )
        ev1 = self._make_evidence(excerpt="pass-1")
        seen: set[tuple[str, str, str]] = set()
        pin = publish_gate_spool(
            state_root=self.state_root,
            run_id=_RUN_ID,
            item_id=_GATE_ITEM_ID,
            repo_id=_REPO_ID,
            probe_result=snap,
            verify_evidence=ev1,
            same_incarnation_spools=seen,
            daemon_incarnation=_DAEMON_INCARNATION,
        )
        with self.assertRaises(WorkspaceProbeError) as ctx:
            publish_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=_GATE_ITEM_ID,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev1,
            )
        self.assertEqual(ctx.exception.code, "SPOOL_ALREADY_EXISTS")

        # Omitting provenance tracking on uncommitted replay MUST fail closed even if bytes match
        with self.assertRaises(WorkspaceProbeError) as ctx_omit:
            prepare_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=_GATE_ITEM_ID,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev1,
            )
        self.assertEqual(ctx_omit.exception.code, "STALE_PRIOR_INCARNATION_SPOOL")

        # Omitting daemon_incarnation or passing invalid incarnation MUST fail closed
        with self.assertRaises(WorkspaceProbeError) as ctx_no_inc:
            prepare_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=_GATE_ITEM_ID,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev1,
                same_incarnation_spools=seen,
            )
        self.assertEqual(ctx_no_inc.exception.code, "STALE_PRIOR_INCARNATION_SPOOL")

        with self.assertRaises(WorkspaceProbeError) as ctx_bad_inc:
            prepare_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=_GATE_ITEM_ID,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev1,
                same_incarnation_spools=seen,
                daemon_incarnation="not-a-64-hex-incarnation",
            )
        self.assertEqual(ctx_bad_inc.exception.code, "STALE_PRIOR_INCARNATION_SPOOL")

        reused = prepare_gate_spool(
            state_root=self.state_root,
            run_id=_RUN_ID,
            item_id=_GATE_ITEM_ID,
            repo_id=_REPO_ID,
            probe_result=snap,
            verify_evidence=ev1,
            same_incarnation_spools=seen,
            daemon_incarnation=_DAEMON_INCARNATION,
        )
        self.assertEqual(reused.artifact_digest, pin.artifact_digest)

        ev2 = self._make_evidence(excerpt="different-output")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            prepare_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=_GATE_ITEM_ID,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev2,
                same_incarnation_spools=seen,
                daemon_incarnation=_DAEMON_INCARNATION,
            )
        self.assertEqual(ctx.exception.code, "SPOOL_REUSE_MISMATCH")

        uid = os.geteuid()
        gates_fd, item_fd = open_gate_spool_fds(self.state_root, _RUN_ID, _GATE_ITEM_ID, expected_uid=uid)
        try:
            stamp = compute_spool_artifact_digest(item_fd, expected_uid=uid)
            verify_spool_unchanged_in_tx(gates_fd, _GATE_ITEM_ID, item_fd, stamp, expected_uid=uid)
            spool_dir = self.state_root / _INBOX_SPOOL_DIRNAME / _RUN_ID / "gates" / _GATE_ITEM_ID
            os.chmod(spool_dir, 0o700)
            (spool_dir / "extra.txt").write_bytes(b"tamper")
            os.chmod(spool_dir, 0o500)
            with self.assertRaises(WorkspaceProbeError) as ctx:
                verify_spool_unchanged_in_tx(gates_fd, _GATE_ITEM_ID, item_fd, stamp, expected_uid=uid)
            self.assertEqual(ctx.exception.code, ERR_TARGET_CHANGED)
            with self.assertRaises(WorkspaceProbeError) as ctx2:
                compute_spool_artifact_digest(item_fd, expected_uid=uid)
            self.assertEqual(ctx2.exception.code, "SPOOL_UNEXPECTED_FILE_SET")
        finally:
            os.close(item_fd)
            os.close(gates_fd)

    def test_t2_18_size_boundaries_and_17_page_utf8_case(self) -> None:
        ev = self._make_evidence()

        # (a) Exact 256 KiB ASCII -> 16 pages, approvable
        snap_256k = ProbeSnapshotResult(
            base_commit_sha=self.base_sha,
            commit_sha=self.commit_sha,
            tree_oid=self.tree_oid,
            diff_bytes=b"a" * MAX_DASHBOARD_ARTIFACT_BYTES,
        )
        pin_256k = publish_gate_spool(
            state_root=self.state_root,
            run_id=_RUN_ID,
            item_id=f"gate_{'a' * 24}",
            repo_id=_REPO_ID,
            probe_result=snap_256k,
            verify_evidence=ev,
        )
        self.assertFalse(pin_256k.diff_too_large_for_dashboard)
        self.assertEqual(pin_256k.total_pages, 16)

        # (a2) Exact 262,131 bytes (< 256 KiB) with 4-byte UTF-8 emojis straddling every 16 KiB cut -> 17 pages
        utf8_buf = bytearray(b"a" * 16383)
        for _ in range(15):
            utf8_buf.extend("\U0001f600".encode(_UTF8))
            utf8_buf.extend(b"a" * 16379)
        utf8_buf.extend(b"xyz")
        self.assertEqual(len(utf8_buf), 262_131)
        pages = partition_utf8_pages(bytes(utf8_buf))
        self.assertEqual(len(pages), 17)
        self.assertEqual(b"".join(pages), bytes(utf8_buf))
        for page in pages:
            page.decode(_UTF8)

        snap_17p = ProbeSnapshotResult(
            base_commit_sha=self.base_sha,
            commit_sha=self.commit_sha,
            tree_oid=self.tree_oid,
            diff_bytes=bytes(utf8_buf),
        )
        pin_17p = publish_gate_spool(
            state_root=self.state_root,
            run_id=_RUN_ID,
            item_id=f"gate_{'b' * 24}",
            repo_id=_REPO_ID,
            probe_result=snap_17p,
            verify_evidence=ev,
        )
        self.assertTrue(pin_17p.diff_too_large_for_dashboard)
        self.assertEqual(pin_17p.total_pages, 17)

        # (b) 256 KiB + 1 -> diff_too_large_for_dashboard = True
        snap_over_dash = ProbeSnapshotResult(
            base_commit_sha=self.base_sha,
            commit_sha=self.commit_sha,
            tree_oid=self.tree_oid,
            diff_bytes=b"b" * (MAX_DASHBOARD_ARTIFACT_BYTES + 1),
        )
        pin_over = publish_gate_spool(
            state_root=self.state_root,
            run_id=_RUN_ID,
            item_id=f"gate_{'c' * 24}",
            repo_id=_REPO_ID,
            probe_result=snap_over_dash,
            verify_evidence=ev,
        )
        self.assertTrue(pin_over.diff_too_large_for_dashboard)

        # (c) 4 MiB + 1 -> PROBE_DIFF_TOO_LARGE
        snap_over_probe = ProbeSnapshotResult(
            base_commit_sha=self.base_sha,
            commit_sha=self.commit_sha,
            tree_oid=self.tree_oid,
            diff_bytes=b"c" * (MAX_PROBE_DIFF_BYTES + 1),
        )
        with self.assertRaises(WorkspaceProbeError) as ctx:
            publish_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=f"gate_{'d' * 24}",
                repo_id=_REPO_ID,
                probe_result=snap_over_probe,
                verify_evidence=ev,
            )
        self.assertEqual(ctx.exception.code, ERR_PROBE_DIFF_TOO_LARGE)

        # (f) 0-byte diff -> EMPTY_DIFF_NO_CHANGES
        snap_empty = ProbeSnapshotResult(
            base_commit_sha=self.base_sha,
            commit_sha=self.commit_sha,
            tree_oid=self.tree_oid,
            diff_bytes=b"",
        )
        with self.assertRaises(WorkspaceProbeError) as ctx:
            publish_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=f"gate_{'e' * 24}",
                repo_id=_REPO_ID,
                probe_result=snap_empty,
                verify_evidence=ev,
            )
        self.assertEqual(ctx.exception.code, ERR_EMPTY_DIFF_NO_CHANGES)

    def test_p2_1_spool_st_nlink_one_and_zero_and_o1_fourth_file_check(self) -> None:
        class _DirNlinkProxy:
            def __init__(self, inner: os.stat_result, nlink: int) -> None:
                self._inner = inner
                self.st_nlink = nlink

            def __getattr__(self, name: str) -> object:
                return getattr(self._inner, name)

        snap = ProbeSnapshotResult(
            base_commit_sha=self.base_sha,
            commit_sha=self.commit_sha,
            tree_oid=self.tree_oid,
            diff_bytes=b"diff --git a/a.txt b/a.txt\n+btrfs\n",
        )
        ev = self._make_evidence(excerpt="btrfs-ok")
        item_id = f"gate_{'f' * 24}"
        uid = os.geteuid()
        real_fstat = os.fstat
        real_stat = os.stat

        def dir_nlink_fstat(fd: int, *, forced_nlink: int) -> object:
            st = real_fstat(fd)
            return _DirNlinkProxy(st, forced_nlink) if stat.S_ISDIR(st.st_mode) else st

        def dir_nlink_stat(path: object, *args: object, forced_nlink: int, **kwargs: object) -> object:
            st = real_stat(path, *args, **kwargs)
            return _DirNlinkProxy(st, forced_nlink) if stat.S_ISDIR(st.st_mode) else st

        # 1. Directory st_nlink == 1 (Btrfs / overlayfs behavior) succeeds end-to-end
        with (
            mock.patch("oc_workflow.spool.os.fstat", side_effect=lambda fd: dir_nlink_fstat(fd, forced_nlink=1)),
            mock.patch(
                "oc_workflow.spool.os.stat",
                side_effect=lambda path, *a, **kw: dir_nlink_stat(path, *a, forced_nlink=1, **kw),
            ),
        ):
            seen_nlink: set[tuple[str, str, str]] = set()
            pin = publish_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=item_id,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev,
                expected_uid=uid,
                same_incarnation_spools=seen_nlink,
                daemon_incarnation=_DAEMON_INCARNATION,
            )
            reused = prepare_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=item_id,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev,
                expected_uid=uid,
                same_incarnation_spools=seen_nlink,
                daemon_incarnation=_DAEMON_INCARNATION,
            )
            self.assertEqual(reused.artifact_digest, pin.artifact_digest)

            gates_fd, item_fd = open_gate_spool_fds(self.state_root, _RUN_ID, item_id, expected_uid=uid)
            try:
                stamp = compute_spool_artifact_digest(item_fd, expected_uid=uid)
                # verify_spool_unchanged_in_tx must be O(1) and NEVER call os.listdir
                with mock.patch("oc_workflow.spool.os.listdir", side_effect=AssertionError("os.listdir forbidden")):
                    verify_spool_unchanged_in_tx(gates_fd, item_id, item_fd, stamp, expected_uid=uid)
            finally:
                os.close(item_fd)
                os.close(gates_fd)

        # 2. Unlinked directory (st_nlink == 0) is rejected by both digest and tx verification
        gates_fd, item_fd = open_gate_spool_fds(self.state_root, _RUN_ID, item_id, expected_uid=uid)
        try:
            real_stamp = compute_spool_artifact_digest(item_fd, expected_uid=uid)
            with (
                mock.patch("oc_workflow.spool.os.fstat", side_effect=lambda fd: dir_nlink_fstat(fd, forced_nlink=0)),
                mock.patch(
                    "oc_workflow.spool.os.stat",
                    side_effect=lambda path, *a, **kw: dir_nlink_stat(path, *a, forced_nlink=0, **kw),
                ),
            ):
                with self.assertRaises(WorkspaceProbeError) as ctx_d:
                    compute_spool_artifact_digest(item_fd, expected_uid=uid)
                self.assertEqual(ctx_d.exception.code, "SPOOL_BAD_DIR_META")
                with self.assertRaises(WorkspaceProbeError) as ctx_v:
                    verify_spool_unchanged_in_tx(gates_fd, item_id, item_fd, real_stamp, expected_uid=uid)
                self.assertEqual(ctx_v.exception.code, ERR_TARGET_CHANGED)

            # 3. 4th-file insertion is caught O(1) via dir st_mtime_ns/st_ctime_ns without os.listdir
            spool_dir = self.state_root / _INBOX_SPOOL_DIRNAME / _RUN_ID / "gates" / item_id
            os.chmod(spool_dir, 0o700)
            (spool_dir / "fourth.txt").write_bytes(b"rogue")
            os.chmod(spool_dir, 0o500)
            with mock.patch("oc_workflow.spool.os.listdir", side_effect=AssertionError("os.listdir forbidden")):
                with self.assertRaises(WorkspaceProbeError) as ctx_4:
                    verify_spool_unchanged_in_tx(gates_fd, item_id, item_fd, real_stamp, expected_uid=uid)
            self.assertEqual(ctx_4.exception.code, ERR_TARGET_CHANGED)
        finally:
            os.close(item_fd)
            os.close(gates_fd)

    def test_p2_6_spool_parent_fsync_retry_mismatch_and_prior_incarnation(self) -> None:
        snap = ProbeSnapshotResult(
            base_commit_sha=self.base_sha,
            commit_sha=self.commit_sha,
            tree_oid=self.tree_oid,
            diff_bytes=b"diff --git a/a.txt b/a.txt\n+retry\n",
        )
        ev1 = self._make_evidence(excerpt="retry-pass")
        item_id = f"gate_{'9' * 24}"
        seen: set[tuple[str, str, str]] = set()

        from oc_workflow import spool as spool_mod

        real_rename = spool_mod.rename_noreplace
        real_fsync = os.fsync
        renamed_flag = [False]

        def tracking_rename(dir_fd: int, old_name: str, new_name: str) -> None:
            real_rename(dir_fd, old_name, new_name)
            renamed_flag[0] = True

        def fail_parent_fsync_after_rename(fd: int) -> None:
            if renamed_flag[0]:
                raise OSError(errno.EIO, "injected parent fsync failure")
            real_fsync(fd)

        with (
            mock.patch.object(spool_mod, "rename_noreplace", side_effect=tracking_rename),
            mock.patch("oc_workflow.spool.os.fsync", side_effect=fail_parent_fsync_after_rename),
        ):
            with self.assertRaises(OSError):
                prepare_gate_spool(
                    state_root=self.state_root,
                    run_id=_RUN_ID,
                    item_id=item_id,
                    repo_id=_REPO_ID,
                    probe_result=snap,
                    verify_evidence=ev1,
                    same_incarnation_spools=seen,
                    daemon_incarnation=_DAEMON_INCARNATION,
                )
        self.assertTrue(renamed_flag[0])
        self.assertIn((_DAEMON_INCARNATION, _RUN_ID, item_id), seen)

        # Matching same-incarnation retry restores item_fd + 4 ancestor directory fsyncs
        fsynced_dev_inos: set[tuple[int, int]] = set()

        def recording_fsync(fd: int) -> None:
            st = os.fstat(fd)
            fsynced_dev_inos.add((st.st_dev, st.st_ino))
            real_fsync(fd)

        with mock.patch("oc_workflow.spool.os.fsync", side_effect=recording_fsync):
            reused = prepare_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=item_id,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev1,
                same_incarnation_spools=seen,
                daemon_incarnation=_DAEMON_INCARNATION,
            )
        self.assertEqual(reused.spool_relpath, f"gates/{item_id}")
        inbox_spool_dir = self.state_root / _INBOX_SPOOL_DIRNAME
        run_dir = inbox_spool_dir / _RUN_ID
        gates_dir = run_dir / "gates"
        spool_dir = gates_dir / item_id
        for expected_dir in (spool_dir, gates_dir, run_dir, inbox_spool_dir, self.state_root):
            dir_st = os.stat(expected_dir)
            self.assertIn((dir_st.st_dev, dir_st.st_ino), fsynced_dev_inos)

        # Mismatched payload on retry is rejected with SPOOL_REUSE_MISMATCH
        ev_mismatch = self._make_evidence(excerpt="different")
        with self.assertRaises(WorkspaceProbeError) as ctx_mm:
            prepare_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=item_id,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev_mismatch,
                same_incarnation_spools=seen,
                daemon_incarnation=_DAEMON_INCARNATION,
            )
        self.assertEqual(ctx_mm.exception.code, "SPOOL_REUSE_MISMATCH")

        # Prior-incarnation spool without same_incarnation_spools entry is rejected
        empty_seen: set[tuple[str, str, str]] = set()
        with self.assertRaises(WorkspaceProbeError) as ctx_stale:
            prepare_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=item_id,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev1,
                same_incarnation_spools=empty_seen,
                daemon_incarnation=_DAEMON_INCARNATION,
            )
        self.assertEqual(ctx_stale.exception.code, "STALE_PRIOR_INCARNATION_SPOOL")

        with self.assertRaises(WorkspaceProbeError) as ctx_other_inc:
            prepare_gate_spool(
                state_root=self.state_root,
                run_id=_RUN_ID,
                item_id=item_id,
                repo_id=_REPO_ID,
                probe_result=snap,
                verify_evidence=ev1,
                same_incarnation_spools=seen,
                daemon_incarnation="e" * 64,
            )
        self.assertEqual(ctx_other_inc.exception.code, "STALE_PRIOR_INCARNATION_SPOOL")


class TestLifecycleFenceT217(unittest.TestCase):
    """T2.17(a)-(f): End-to-end LaneWorktreeProbeFence invariants & TOCTOU detection."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-fence-test-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)
        self.state_root = self.root / "state"
        self.state_root.mkdir(mode=0o700)
        self.wt_dir = self.root / "worktrees" / _WORKTREE_ID
        self.wt_dir.mkdir(parents=True, mode=0o700)
        os.chmod(self.root / "worktrees", 0o700)
        self.wt_st = os.stat(self.wt_dir)
        self.store = open_workflow_store(self.state_root)
        self.ownership, self.lane_fence, self.lease_port = _seed_running_lane_db(self.store)
        self.staging = WorkflowStagingManager(self.state_root)
        self.degraded_port = _FakeDegradedPort(False)
        self.engine_clock = FakeClock(start_us=_NOW_US)
        self.engine = WorkflowEngine(
            self.store,
            self.staging,
            self.lease_port,
            self.engine_clock,
            daemon_incarnation=_DAEMON_INCARNATION,
            degraded_port=self.degraded_port,
            boot_barrier_completed=True,
            supervisor_epoch=1,
        )
        self.degraded_checker = self.engine.assert_store_not_degraded
        self.cg_dir, self.cgroup = _open_fake_cgroup(self.root, "populated 0\n")
        self.clock = lambda: _NOW_US + 1_000_000

    def tearDown(self) -> None:
        if self.cgroup.dir_fd >= 0:
            try:
                os.close(self.cgroup.dir_fd)
            except OSError:
                pass
        self.store.close()
        self._tmp.cleanup()

    def _make_request(self) -> WorktreeProbeRequest:
        return WorktreeProbeRequest(
            state_root=self.state_root,
            ownership=self.ownership,
            current_daemon_incarnation=_DAEMON_INCARNATION,
            expected_lane_fence=self.lane_fence,
            lane_container_id=_CONTAINER_ID,
            recorded_cgroup=self.cgroup,
            verified_worktree_host_path=self.wt_dir,
            pinned_image_id=_PINNED_IMAGE_ID,
            probe_script=_PROBE_SCRIPT,
        )

    def test_t2_17a_live_container_or_populated_cgroup_rejected(self) -> None:
        base_state = _make_quiesced_state(self.ownership, (self.wt_st.st_dev, self.wt_st.st_ino))
        req = self._make_request()

        port_running = FakePodmanPort(state=replace(base_state, running=True, status="running", pid=1234))
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port_running,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, ERR_LANE_CONTAINER_STILL_ALIVE)

        (self.cg_dir / _CGROUP_EVENTS).write_text("populated 1\n", encoding="ascii")
        port_quiesced = FakePodmanPort(state=base_state)
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port_quiesced,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, ERR_LANE_CONTAINER_CGROUP_NOT_QUIESCED)

        bad_cg = replace(self.cgroup, st_ino=self.cgroup.st_ino + 999)
        self.assertFalse(verified_cgroup_retired_or_unpopulated(bad_cg))

    def test_t2_17b_reused_pid_with_retired_cgroup_accepted(self) -> None:
        (self.cg_dir / _CGROUP_EVENTS).unlink()
        self.cg_dir.rmdir()
        self.assertTrue(verified_cgroup_retired_or_unpopulated(self.cgroup))

        base_state = _make_quiesced_state(self.ownership, (self.wt_st.st_dev, self.wt_st.st_ino))
        port = FakePodmanPort(state=base_state)
        out = run_workspace_probe(
            db=self.store,
            port=port,
            request=self._make_request(),
            lease_port=self.lease_port,
            degraded_checker=self.degraded_checker,
            clock=self.clock,
        )
        self.assertEqual(out, b"probe-ok")
        self.assertIn("--network=none", port.last_argv)
        self.assertIn("--http-proxy=false", port.last_argv)
        self.assertIn("--log-driver=none", port.last_argv)
        self.assertIn("--read-only", port.last_argv)
        self.assertIn("--cap-drop=ALL", port.last_argv)
        self.assertIn("--security-opt=no-new-privileges", port.last_argv)
        self.assertIn(_PINNED_IMAGE_ID, port.last_argv)

    def test_t2_17c_policy_labels_mount_injection_and_cross_binding(self) -> None:
        base_state = _make_quiesced_state(self.ownership, (self.wt_st.st_dev, self.wt_st.st_ino))
        req = self._make_request()
        bad_policies = [
            replace(base_state, restart_policy_name="on-failure"),
            replace(base_state, restart_policy_name="always"),
            replace(base_state, restart_policy_max_retries=3),
            replace(base_state, auto_remove=True),
            replace(base_state, labels={**base_state.labels, "PODMAN_SYSTEMD_UNIT": "foo.service"}),
            replace(base_state, cgroup_parent_is_systemd_service=True),
        ]
        for idx, state in enumerate(bad_policies):
            with self.subTest(case=idx):
                port = FakePodmanPort(state=state)
                with self.assertRaises(WorkspaceProbeError) as ctx:
                    run_workspace_probe(
                        db=self.store,
                        port=port,
                        request=req,
                        lease_port=self.lease_port,
                        degraded_checker=self.degraded_checker,
                        clock=self.clock,
                    )
                self.assertEqual(ctx.exception.code, ERR_LANE_UNMANAGED_RESTART_POLICY)

        # Mismatched spawn_step_id label
        bad_labels = dict(base_state.labels)
        bad_labels["oc.workflow.step_id"] = "main.s99"
        port_lbl = FakePodmanPort(state=replace(base_state, labels=bad_labels))
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port_lbl,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, ERR_LANE_OWNERSHIP_MISMATCH)

        # Mismatched bind mount dev/ino
        port_bind = FakePodmanPort(state=replace(base_state, workspace_mount_dev_ino=(0, 0)))
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port_bind,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, ERR_LANE_WORKTREE_BIND_MISMATCH)

        # Unpinned mutable image tag, unsafe mcs_level, empty probe_script
        port_ok = FakePodmanPort(state=base_state)
        bad_img_req = replace(req, pinned_image_id="localhost/probe:latest")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port_ok,
                request=bad_img_req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, "UNPINNED_PROBE_IMAGE_ID")

        bad_mcs_req = replace(req, mcs_level="disable")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port_ok,
                request=bad_mcs_req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, "INVALID_PROBE_MCS_LEVEL")

        empty_script_req = replace(req, probe_script="   ")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port_ok,
                request=empty_script_req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, "INVALID_PROBE_SCRIPT")

        # P1-1: --mount CSV option injection (,readonly=false), newline, relative path
        uid = os.geteuid()
        for bad_path in (
            self.root / "wt,readonly=false",
            self.root / "wt\ninjected",
            Path("relative/wt"),
        ):
            with self.subTest(bad_path=str(bad_path)):
                with self.assertRaises(WorkspaceProbeError) as ctx:
                    verify_worktree_mountpoint_identity(
                        worktree_id=_WORKTREE_ID,
                        verified_worktree_host_path=bad_path,
                        expected_uid=uid,
                    )
                self.assertEqual(ctx.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

        # P1-1 also enforced directly inside build_probe_podman_argv
        with acquire_worktree_probe_fence(
            db=self.store,
            port=port_ok,
            request=req,
            lease_port=self.lease_port,
            degraded_checker=self.degraded_checker,
            clock=self.clock,
        ) as good_fence:
            injected_fence = replace(good_fence, verified_worktree_host_path=self.root / "x,readonly=false")
            with self.assertRaises(WorkspaceProbeError) as ctx:
                build_probe_podman_argv(
                    fence=injected_fence,
                    mcs_level="s0:c100,c200",
                    pinned_image_id=_PINNED_IMAGE_ID,
                    timeout_s=30,
                    memory_mb=256,
                    pids_limit=32,
                    probe_script=_PROBE_SCRIPT,
                )
            self.assertEqual(ctx.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

        # P1-2: Cross-binding mismatches (ownership.incarnation_id, lane_container_id, cgroup identity)
        cross_cases = [
            replace(req, ownership=replace(self.ownership, incarnation_id="inc-old")),
            replace(req, ownership=replace(self.ownership, lane_container_id=_OTHER_CONTAINER_ID)),
            replace(req, recorded_cgroup=replace(self.cgroup, container_id=_OTHER_CONTAINER_ID)),
            replace(req, recorded_cgroup=replace(self.cgroup, incarnation_id="inc-old")),
        ]
        for idx, bad_req in enumerate(cross_cases):
            with self.subTest(cross_case=idx):
                with self.assertRaises(WorkspaceProbeError) as ctx:
                    run_workspace_probe(
                        db=self.store,
                        port=port_ok,
                        request=bad_req,
                        lease_port=self.lease_port,
                        degraded_checker=self.degraded_checker,
                        clock=self.clock,
                    )
                self.assertEqual(ctx.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

        # P2-3: direct assert_lane_container_quiesced rejects mismatched current_daemon_incarnation
        with self.assertRaises(WorkspaceProbeError) as ctx:
            assert_lane_container_quiesced(
                port=port_ok,
                lane_container_id=_CONTAINER_ID,
                recorded_cgroup=self.cgroup,
                expected_ownership=self.ownership,
                expected_worktree_dev_ino=(self.wt_st.st_dev, self.wt_st.st_ino),
                current_daemon_incarnation="f" * 64,
            )
        self.assertEqual(ctx.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

        # P2-3: lease_port=None fails closed
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port_ok,
                request=req,
                lease_port=None,  # type: ignore[arg-type]
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

    def test_t2_17d_concurrent_managed_transition_two_process_flock_and_close_error(self) -> None:
        base_state = _make_quiesced_state(self.ownership, (self.wt_st.st_dev, self.wt_st.st_ino))
        req = self._make_request()
        lock_path = self.state_root / "locks" / f"worktree-{_WORKTREE_ID}.lock"
        captured_ino: list[int] = []

        def try_concurrent_transition(_argv: Sequence[str]) -> bytes:
            port_dup = FakePodmanPort(state=base_state)
            with self.assertRaises(WorkspaceProbeError) as ctx:
                with acquire_worktree_probe_fence(
                    db=self.store,
                    port=port_dup,
                    request=req,
                    lease_port=self.lease_port,
                    degraded_checker=self.degraded_checker,
                    clock=self.clock,
                ):
                    pass
            self.assertEqual(ctx.exception.code, ERR_WORKTREE_PROBE_IN_PROGRESS)

            captured_ino.append(os.stat(lock_path).st_ino)
            fd2 = os.open(str(lock_path), os.O_RDWR | os.O_NOFOLLOW)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd2, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd2)
            return b"probe-ok"

        port = FakePodmanPort(state=base_state, on_run=try_concurrent_transition)
        out = run_workspace_probe(
            db=self.store,
            port=port,
            request=req,
            lease_port=self.lease_port,
            degraded_checker=self.degraded_checker,
            clock=self.clock,
        )
        self.assertEqual(out, b"probe-ok")
        # Permanent lockfile persists with identical inode after release (never unlinked!)
        self.assertTrue(lock_path.exists())
        self.assertEqual(os.stat(lock_path).st_ino, captured_ino[0])

        # Real two-process flock contention: child holds LOCK_EX on permanent lockfile
        holder = subprocess.Popen(
            [
                "python3",
                "-B",
                "-c",
                (
                    "import fcntl, os, sys; "
                    f"fd = os.open({json.dumps(str(lock_path))}, os.O_RDWR | os.O_NOFOLLOW); "
                    "fcntl.flock(fd, fcntl.LOCK_EX); "
                    "print('LOCKED', flush=True); "
                    "sys.stdin.readline(); "
                    "os.close(fd)"
                ),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            self.assertIsNotNone(holder.stdout)
            self.assertEqual(holder.stdout.readline().strip(), "LOCKED")
            port_two_proc = FakePodmanPort(state=base_state)
            with self.assertRaises(WorkspaceProbeError) as ctx:
                with acquire_worktree_probe_fence(
                    db=self.store,
                    port=port_two_proc,
                    request=req,
                    lease_port=self.lease_port,
                    degraded_checker=self.degraded_checker,
                    clock=self.clock,
                ):
                    pass
            self.assertEqual(ctx.exception.code, ERR_WORKTREE_PROBE_IN_PROGRESS)
        finally:
            if holder.stdin is not None:
                holder.stdin.write("\n")
                holder.stdin.flush()
                holder.stdin.close()
            holder.wait(timeout=5)
            if holder.stdout is not None:
                holder.stdout.close()
            if holder.stderr is not None:
                holder.stderr.close()

        # Verify mutex is released even if os.close(lock_fd) raises OSError
        real_close = os.close
        failed_once = False

        def flaky_close(fd: int) -> None:
            nonlocal failed_once
            if not failed_once:
                failed_once = True
                real_close(fd)
                raise OSError(errno.EIO, "simulated close failure")
            real_close(fd)

        port_close = FakePodmanPort(state=base_state)
        patcher = mock.patch("oc_workflow.probe.os.close", side_effect=flaky_close)
        ctx_mgr = acquire_worktree_probe_fence(
            db=self.store,
            port=port_close,
            request=req,
            lease_port=self.lease_port,
            degraded_checker=self.degraded_checker,
            clock=self.clock,
        )
        ctx_mgr.__enter__()
        patcher.start()
        try:
            with self.assertRaises(OSError):
                ctx_mgr.__exit__(None, None, None)
        finally:
            patcher.stop()
        mutex = worktree_lifecycle_mutex(_WORKTREE_ID)
        self.assertTrue(mutex.acquire(blocking=False))
        mutex.release()

    def test_t2_17e_mid_probe_out_of_band_transitions_fail_closed(self) -> None:
        req = self._make_request()
        base_state = _make_quiesced_state(self.ownership, (self.wt_st.st_dev, self.wt_st.st_ino))

        # 1. Container restart_count bumped mid-probe
        port1 = FakePodmanPort(state=base_state)
        port1.on_run = lambda _argv: (setattr(port1, "state", replace(base_state, restart_count=1)) or b"ok")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port1,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:CONTAINER_LIFECYCLE_CHANGED")

        # 2. Replacement writer container mounted on descendant path (<wt>/.git) mid-probe
        port2 = FakePodmanPort(state=base_state)
        rogue = ObservedContainerMount(
            container_id=_OTHER_CONTAINER_ID,
            labels={},
            mount_sources=(str(self.wt_dir / ".git"),),
        )
        port2.on_run = lambda _argv: (port2.containers.append(rogue) or b"ok")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port2,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(
            ctx.exception.code,
            f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:{ERR_WORKTREE_REPLACEMENT_WRITER_DETECTED}",
        )

        # 3. Replacement writer container mounted on ancestor path mid-probe
        port3 = FakePodmanPort(state=base_state)
        rogue_anc = ObservedContainerMount(
            container_id=_OTHER_CONTAINER_ID,
            labels={},
            mount_sources=(str(self.wt_dir.parent),),
        )
        port3.on_run = lambda _argv: (port3.containers.append(rogue_anc) or b"ok")
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port3,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(
            ctx.exception.code,
            f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:{ERR_WORKTREE_REPLACEMENT_WRITER_DETECTED}",
        )

        # 4. Permanent lockfile unlinked & replaced mid-probe -> LOCK_INODE_CHANGED
        port_lock = FakePodmanPort(state=base_state)
        lock_path = self.state_root / "locks" / f"worktree-{_WORKTREE_ID}.lock"

        def swap_lockfile(_argv: Sequence[str]) -> bytes:
            lock_path.unlink()
            lock_path.write_bytes(b"")
            os.chmod(lock_path, 0o600)
            return b"ok"

        port_lock.on_run = swap_lockfile
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port_lock,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:LOCK_INODE_CHANGED")

        # 5. SQLite state_version mutated mid-probe
        port4 = FakePodmanPort(state=base_state)

        def mutate_db(_argv: Sequence[str]) -> bytes:
            with self.store.write_tx() as conn:
                conn.execute("UPDATE workflow_runs SET state_version = state_version + 1 WHERE run_id = ?", (_RUN_ID,))
            return b"ok"

        port4.on_run = mutate_db
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port4,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(
            ctx.exception.code,
            f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:{ERR_LANE_PROBE_FENCE_UNPROVABLE}",
        )

        # 6. assert_probe_fence_intact_post_capture never double-wraps PROBE_LIFECYCLE_FENCE_BROKEN
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_runs SET state_version = 7 WHERE run_id = ?", (_RUN_ID,))

        class BrokenPort(FakePodmanPort):
            def inspect_lane_container(self, container_id: str) -> LaneContainerInspectState:
                raise WorkspaceProbeError(f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:INNER")

        port5 = FakePodmanPort(state=base_state)
        broken_port = BrokenPort(state=base_state)
        with acquire_worktree_probe_fence(
            db=self.store,
            port=port5,
            request=req,
            lease_port=self.lease_port,
            degraded_checker=self.degraded_checker,
            clock=self.clock,
        ) as fence:
            with self.assertRaises(WorkspaceProbeError) as ctx:
                assert_probe_fence_intact_post_capture(
                    db=self.store,
                    port=broken_port,
                    fence=fence,
                    lease_port=self.lease_port,
                    degraded_checker=self.degraded_checker,
                    clock=self.clock,
                )
            self.assertEqual(ctx.exception.code, f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:INNER")

    def test_t2_17f_post_restart_pre_gate_probe_fails_closed(self) -> None:
        base_state = _make_quiesced_state(self.ownership, (self.wt_st.st_dev, self.wt_st.st_ino))
        port = FakePodmanPort(state=base_state)
        req = self._make_request()

        # 1. Daemon restarted -> current_daemon_incarnation != launch_daemon_incarnation
        post_restart_req = replace(req, current_daemon_incarnation="e" * 64)
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port,
                request=post_restart_req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

        # 2. Lost held cgroup dir_fd after restart -> recorded_cgroup is None
        lost_cg_req = replace(req, recorded_cgroup=None)
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port,
                request=lost_cg_req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=self.clock,
            )
        self.assertEqual(ctx.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

        # 3. Lease expired (lease_expires_at_us <= now_us) -> LANE_PROBE_FENCE_UNPROVABLE
        expired_clock = lambda: _NOW_US + 120_000_000
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=expired_clock,
            )
        self.assertEqual(ctx.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

    def test_t2_17h_post_lock_clock_catches_lease_expiry(self) -> None:
        base_state = _make_quiesced_state(self.ownership, (self.wt_st.st_dev, self.wt_st.st_ino))
        req = self._make_request()
        in_tx_samples: list[bool] = []
        current_now = [_NOW_US]

        def clock_observing_tx() -> int:
            in_tx_samples.append(bool(self.store.conn.in_transaction))
            return current_now[0]

        port = FakePodmanPort(state=base_state)

        def expire_during_capture(_argv: Sequence[str]) -> bytes:
            current_now[0] = _NOW_US + 120_000_000
            return b"captured-bytes"

        port.on_run = expire_during_capture
        with self.assertRaises(WorkspaceProbeError) as ctx:
            run_workspace_probe(
                db=self.store,
                port=port,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=self.degraded_checker,
                clock=clock_observing_tx,
            )
        self.assertEqual(
            ctx.exception.code,
            f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:{ERR_LANE_PROBE_FENCE_UNPROVABLE}",
        )
        # Both pre-launch and post-capture clock samples must run strictly inside BEGIN IMMEDIATE.
        self.assertEqual(in_tx_samples, [True, True])

    def test_p1_1_cgroup_quiescence_rejects_live_dir_without_events_and_fifo(self) -> None:
        # 1. Live empty directory (st_nlink >= 1) lacking cgroup.events -> False
        live_empty = self.root / "live-empty-cg"
        live_empty.mkdir(mode=0o700)
        fd_live = os.open(str(live_empty), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st_live = os.fstat(fd_live)
            self.assertGreaterEqual(st_live.st_nlink, 1)
            cg_live = VerifiedCgroupIdentity(
                dir_fd=fd_live,
                st_dev=st_live.st_dev,
                st_ino=st_live.st_ino,
                container_id=_CONTAINER_ID,
                incarnation_id=_INC_1,
            )
            self.assertFalse(verified_cgroup_retired_or_unpopulated(cg_live))
        finally:
            os.close(fd_live)

        # 2. /sys/fs/cgroup (if present on host) has no cgroup.events and st_nlink >= 1 -> False
        sys_cg = Path("/sys/fs/cgroup")
        if sys_cg.is_dir():
            fd_sys = os.open(str(sys_cg), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                st_sys = os.fstat(fd_sys)
                cg_sys = VerifiedCgroupIdentity(
                    dir_fd=fd_sys,
                    st_dev=st_sys.st_dev,
                    st_ino=st_sys.st_ino,
                    container_id=_CONTAINER_ID,
                    incarnation_id=_INC_1,
                )
                self.assertFalse(verified_cgroup_retired_or_unpopulated(cg_sys))
            finally:
                os.close(fd_sys)

        # 3. Genuinely rmdir'd directory (st_nlink == 0) still returns True
        retired_dir = self.root / "retired-cg"
        retired_dir.mkdir(mode=0o700)
        fd_ret = os.open(str(retired_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st_ret = os.fstat(fd_ret)
            cg_ret = VerifiedCgroupIdentity(
                dir_fd=fd_ret,
                st_dev=st_ret.st_dev,
                st_ino=st_ret.st_ino,
                container_id=_CONTAINER_ID,
                incarnation_id=_INC_1,
            )
            retired_dir.rmdir()
            self.assertEqual(os.fstat(fd_ret).st_nlink, 0)
            self.assertTrue(verified_cgroup_retired_or_unpopulated(cg_ret))
        finally:
            os.close(fd_ret)

        # 4. FIFO named cgroup.events returns False immediately without hanging
        fifo_dir = self.root / "fifo-cg"
        fifo_dir.mkdir(mode=0o700)
        os.mkfifo(str(fifo_dir / _CGROUP_EVENTS), 0o600)
        fd_fifo = os.open(str(fifo_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st_fifo = os.fstat(fd_fifo)
            cg_fifo = VerifiedCgroupIdentity(
                dir_fd=fd_fifo,
                st_dev=st_fifo.st_dev,
                st_ino=st_fifo.st_ino,
                container_id=_CONTAINER_ID,
                incarnation_id=_INC_1,
            )
            self.assertFalse(verified_cgroup_retired_or_unpopulated(cg_fifo))
        finally:
            os.close(fd_fifo)

    def test_p2_4_degraded_and_pre_boot_gates_probe_execution_and_capture(self) -> None:
        base_state = _make_quiesced_state(self.ownership, (self.wt_st.st_dev, self.wt_st.st_ino))
        req = self._make_request()

        # 1. Missing degraded_checker (None) fails closed with STORE_DEGRADED_HALT
        port_none = FakePodmanPort(state=base_state)
        with self.assertRaises(WorkflowDegradedError) as ctx_none:
            run_workspace_probe(
                db=self.store,
                port=port_none,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=None,  # type: ignore[arg-type]
                clock=self.clock,
            )
        self.assertEqual(ctx_none.exception.code, ERR_STORE_DEGRADED_HALT)
        self.assertEqual(port_none.run_calls, 0)

        with self.assertRaises(WorkflowDegradedError) as ctx_step:
            assert_exclusive_lane_lease_and_step(
                self.store,
                run_id=_RUN_ID,
                lane_key=_LANE_KEY,
                expected_fence=self.lane_fence,
                current_daemon_incarnation=_DAEMON_INCARNATION,
                lease_port=self.lease_port,
                degraded_checker=None,  # type: ignore[arg-type]
                clock=self.clock,
            )
        self.assertEqual(ctx_step.exception.code, ERR_STORE_DEGRADED_HALT)

        # 2. Pre-boot WorkflowEngine (boot_barrier_completed=False) never invokes run_bounded_probe
        pre_boot_engine = WorkflowEngine(
            self.store,
            self.staging,
            self.lease_port,
            self.engine_clock,
            daemon_incarnation=_DAEMON_INCARNATION,
            degraded_port=_FakeDegradedPort(False),
            boot_barrier_completed=False,
            supervisor_epoch=1,
        )
        port_preboot = FakePodmanPort(state=base_state)
        with self.assertRaises(WorkflowDegradedError) as ctx_pb:
            run_workspace_probe(
                db=self.store,
                port=port_preboot,
                request=req,
                lease_port=self.lease_port,
                degraded_checker=pre_boot_engine.assert_store_not_degraded,
                clock=self.clock,
            )
        self.assertEqual(ctx_pb.exception.code, ERR_STORE_DEGRADED_HALT)
        self.assertEqual(port_preboot.run_calls, 0)

        # 3. Degraded WorkflowEngine (hub_is_degraded=True) never invokes run_bounded_probe
        self.degraded_port.hub_is_degraded = True
        port_deg = FakePodmanPort(state=base_state)
        try:
            with self.assertRaises(WorkflowDegradedError) as ctx_deg:
                run_workspace_probe(
                    db=self.store,
                    port=port_deg,
                    request=req,
                    lease_port=self.lease_port,
                    degraded_checker=self.degraded_checker,
                    clock=self.clock,
                )
            self.assertEqual(ctx_deg.exception.code, ERR_STORE_DEGRADED_HALT)
            self.assertEqual(port_deg.run_calls, 0)
        finally:
            self.degraded_port.hub_is_degraded = False

        # 4. Degradation triggered after fence acquisition but before run_bounded_probe blocks probe launch
        port_pre_launch = FakePodmanPort(
            state=base_state,
            on_list_containers=lambda: setattr(self.degraded_port, "hub_is_degraded", True),
        )
        try:
            with self.assertRaises(WorkflowDegradedError) as ctx_pl:
                run_workspace_probe(
                    db=self.store,
                    port=port_pre_launch,
                    request=req,
                    lease_port=self.lease_port,
                    degraded_checker=self.degraded_checker,
                    clock=self.clock,
                )
            self.assertEqual(ctx_pl.exception.code, ERR_STORE_DEGRADED_HALT)
            self.assertEqual(port_pre_launch.run_calls, 0)
        finally:
            self.degraded_port.hub_is_degraded = False

        # 5. Degradation triggered mid-capture prevents acceptance of probe output
        def degrade_mid_capture(_argv: Sequence[str]) -> bytes:
            self.degraded_port.hub_is_degraded = True
            return b"untrusted-captured-output"

        port_mid = FakePodmanPort(state=base_state, on_run=degrade_mid_capture)
        try:
            with self.assertRaises(WorkflowDegradedError) as ctx_mid:
                run_workspace_probe(
                    db=self.store,
                    port=port_mid,
                    request=req,
                    lease_port=self.lease_port,
                    degraded_checker=self.degraded_checker,
                    clock=self.clock,
                )
            self.assertEqual(ctx_mid.exception.code, ERR_STORE_DEGRADED_HALT)
            self.assertEqual(port_mid.run_calls, 1)
        finally:
            self.degraded_port.hub_is_degraded = False


class TestProbeFenceEdges(unittest.TestCase):
    """Fence, cgroup and lockfile refusals that the scenario tests above do not reach."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.store = open_workflow_store(self.state, now_us=_NOW_US)
        self.ownership, self.fence, self.lease_port = _seed_running_lane_db(self.store)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def code(self, call: Callable[..., object], *args: object, **kwargs: object) -> str:
        with self.assertRaises(WorkspaceProbeError) as raised:
            call(*args, **kwargs)
        return raised.exception.code

    def lane_fence(self, fence: LaneLeaseFence | None = None, **changes: object) -> None:
        values = {"run_id": _RUN_ID, "lane_key": _LANE_KEY, "expected_fence": fence or self.fence,
                  "current_daemon_incarnation": _DAEMON_INCARNATION, "lease_port": self.lease_port,
                  "degraded_checker": lambda: None, "clock": lambda: _NOW_US}
        values.update(changes)
        assert_exclusive_lane_lease_and_step(self.store, **values)  # type: ignore[arg-type]

    def test_the_lane_fence_needs_matching_lane_lease_and_port(self) -> None:
        unprovable = ERR_LANE_PROBE_FENCE_UNPROVABLE
        self.assertEqual(self.code(self.lane_fence, lease_port=None), unprovable)
        self.assertEqual(self.code(self.lane_fence, replace(self.fence, active_step_id="main.s9")), unprovable)
        self.lease_port.revoke_lease(Principal(Role.OPERATOR, "op-1"), _RUN_ID, "stop")
        self.assertEqual(self.code(self.lane_fence), unprovable)
        with self.store.write_tx() as conn:
            conn.execute("UPDATE workflow_lane_leases SET grant_generation = 9")
        self.assertEqual(self.code(self.lane_fence), unprovable)
        foreign = mock.Mock(verify_active_lease=mock.Mock(return_value=mock.Mock(daemon_incarnation="e" * 64)))
        run_row = {key: "x" for key in ("workflow_plan_digest", "spec_digest", "route_kind", "semantics_version",
                                        "instance_name", "run_parameters_digest")}
        self.assertEqual(self.code(probe_mod._verify_run_lease_port_authority, None, lease_port=foreign,
                                   run_id=_RUN_ID, run_row=run_row, expected_fence=self.fence,
                                   current_daemon_incarnation=_DAEMON_INCARNATION, now_us=1), unprovable)

    def test_probe_clocks_come_from_the_trusted_or_owning_clock(self) -> None:
        wall, boottime, boot_id = probe_mod._sample_probe_clock(None, None)
        self.assertGreater(wall, 0)
        self.assertIsNotNone(boot_id)
        fake = FakeClock(start_us=5)
        self.assertEqual(probe_mod._sample_probe_clock(fake.wall_us, None)[0], 5)

    def test_worktree_ids_mountpoints_and_lockfiles_are_checked(self) -> None:
        unprovable = ERR_LANE_PROBE_FENCE_UNPROVABLE
        self.assertEqual(self.code(worktree_lifecycle_mutex, "Bad Id"), unprovable)
        self.assertEqual(self.code(verify_worktree_mountpoint_identity, worktree_id="Bad Id",
                                   verified_worktree_host_path=self.state, expected_uid=os.geteuid()), unprovable)
        self.assertEqual(self.code(verify_worktree_mountpoint_identity, worktree_id=_WORKTREE_ID,
                                   verified_worktree_host_path=self.state, expected_uid=os.geteuid() + 1), unprovable)
        open_lock = probe_mod._open_worktree_lock_fd
        self.assertEqual(self.code(open_lock, self.root / "absent", _WORKTREE_ID, expected_uid=os.geteuid(),
                                   forbidden_sandbox_roots=()), unprovable)
        locks = self.state / "locks"
        locks.mkdir(mode=0o700)
        lock = locks / f"worktree-{_WORKTREE_ID}.lock"
        lock.touch(mode=0o644)
        lock.chmod(0o644)
        self.assertEqual(self.code(open_lock, self.state, _WORKTREE_ID, expected_uid=os.geteuid(),
                                   forbidden_sandbox_roots=()), unprovable)
        lock.unlink()
        lock.mkdir()
        self.assertEqual(self.code(open_lock, self.state, _WORKTREE_ID, expected_uid=os.geteuid(),
                                   forbidden_sandbox_roots=()), unprovable)

    def test_cgroup_quiescence_fails_closed(self) -> None:
        self.assertFalse(verified_cgroup_retired_or_unpopulated(None))
        gone = VerifiedCgroupIdentity(dir_fd=1 << 20, st_dev=0, st_ino=0, container_id=_CONTAINER_ID,
                                      incarnation_id=_INC_1)
        self.assertFalse(verified_cgroup_retired_or_unpopulated(gone))
        self.assertFalse(probe_mod._cgroup_dir_retired(gone))
        cgroup = self.root / "cgroup"
        cgroup.mkdir()
        fd = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        st = os.fstat(fd)
        held = VerifiedCgroupIdentity(dir_fd=fd, st_dev=st.st_dev, st_ino=st.st_ino, container_id=_CONTAINER_ID,
                                      incarnation_id=_INC_1)
        (cgroup / _CGROUP_EVENTS).symlink_to("/proc/self/status")
        self.assertFalse(probe_mod._read_cgroup_events_or_retired(held))
        (cgroup / _CGROUP_EVENTS).unlink()
        (cgroup / _CGROUP_EVENTS).write_bytes(b"\xffpopulated 0")
        self.assertFalse(probe_mod._read_cgroup_events_or_retired(held))
        # A cgroup removed between open and read reports ENODEV; the held directory decides.
        with mock.patch.object(probe_mod.os, "read", side_effect=OSError(errno.ENODEV, "gone")):
            self.assertFalse(probe_mod._read_cgroup_events_or_retired(held))

    def test_container_inspection_failures_are_refused(self) -> None:
        cgroup = self.root / "cg"
        cgroup.mkdir()
        fd = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        st = os.fstat(fd)
        held = VerifiedCgroupIdentity(dir_fd=fd, st_dev=st.st_dev, st_ino=st.st_ino, container_id=_CONTAINER_ID,
                                      incarnation_id=_INC_1)
        args = {"lane_container_id": _CONTAINER_ID, "recorded_cgroup": held, "expected_ownership": self.ownership,
                "expected_worktree_dev_ino": (0, 0), "current_daemon_incarnation": _DAEMON_INCARNATION}
        broken = mock.Mock(inspect_lane_container=mock.Mock(side_effect=RuntimeError("podman down")))
        self.assertEqual(self.code(assert_lane_container_quiesced, port=broken, **args), ERR_LANE_PROBE_FENCE_UNPROVABLE)
        other = mock.Mock(inspect_lane_container=mock.Mock(return_value=mock.Mock(container_id=_OTHER_CONTAINER_ID)))
        self.assertEqual(self.code(assert_lane_container_quiesced, port=other, **args), ERR_LANE_OWNERSHIP_MISMATCH)


class TestProbeLifecycleEdges(unittest.TestCase):
    """Post-capture fence refusals and lock cleanup on early failure."""

    setUp = TestLifecycleFenceT217.setUp
    tearDown = TestLifecycleFenceT217.tearDown
    _make_request = TestLifecycleFenceT217._make_request

    def port(self) -> FakePodmanPort:
        return FakePodmanPort(state=_make_quiesced_state(self.ownership, (self.wt_st.st_dev, self.wt_st.st_ino)))

    def post_capture(self, fence: object, **changes: object) -> None:
        values = {"db": self.store, "port": self.port(), "fence": fence, "lease_port": self.lease_port,
                  "degraded_checker": self.degraded_checker, "clock": self.clock}
        values.update(changes)
        assert_probe_fence_intact_post_capture(**values)  # type: ignore[arg-type]

    def broken(self, call: Callable[..., object], *args: object, **kwargs: object) -> str:
        with self.assertRaises(WorkspaceProbeError) as raised:
            call(*args, **kwargs)
        self.assertTrue(raised.exception.code.startswith(ERR_PROBE_LIFECYCLE_FENCE_BROKEN), raised.exception.code)
        return raised.exception.code

    def test_post_capture_refuses_moved_bindings_and_maps_store_errors(self) -> None:
        with acquire_worktree_probe_fence(db=self.store, port=self.port(), request=self._make_request(),
                                          lease_port=self.lease_port, degraded_checker=self.degraded_checker,
                                          clock=self.clock) as fence:
            self.post_capture(fence)
            moved = replace(fence, ownership=replace(fence.ownership, incarnation_id="inc-other"))
            self.broken(self.post_capture, moved)
            dev, ino, _ = fence.wt_pre_identity
            self.assertIn("WORKTREE_IDENTITY_CHANGED", self.broken(self.post_capture, replace(fence, wt_pre_identity=(dev, ino, 0))))
            with mock.patch.object(probe_mod, "assert_exclusive_lane_lease_and_step",
                                   side_effect=probe_mod.WorkflowStoreError("STORE_GONE", "x")):
                self.assertIn("STORE_GONE", self.broken(self.post_capture, fence))
            calls = iter([None])

            def degrade_later() -> None:
                if next(calls, "late") == "late":
                    raise WorkflowDegradedError(ERR_STORE_DEGRADED_HALT, "late")

            with self.assertRaises(WorkflowDegradedError):
                self.post_capture(fence, degraded_checker=degrade_later)

    def test_fence_acquisition_releases_on_lock_failures(self) -> None:
        (self.state_root / "locks").write_text("not a directory")
        with self.assertRaises(WorkspaceProbeError):
            with acquire_worktree_probe_fence(db=self.store, port=self.port(), request=self._make_request(),
                                              lease_port=self.lease_port, degraded_checker=self.degraded_checker,
                                              clock=self.clock):
                pass
        (self.state_root / "locks").unlink()
        real_flock = fcntl.flock

        def refuse_exclusive(fd: int, operation: int) -> None:
            if operation & fcntl.LOCK_EX:
                raise OSError(errno.EBADF, "bad")
            real_flock(fd, operation)

        with mock.patch.object(probe_mod.fcntl, "flock", side_effect=refuse_exclusive):
            with self.assertRaises(WorkspaceProbeError) as raised:
                with acquire_worktree_probe_fence(db=self.store, port=self.port(), request=self._make_request(),
                                                  lease_port=self.lease_port, degraded_checker=self.degraded_checker,
                                                  clock=self.clock):
                    pass
        self.assertEqual(raised.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)
        with self.assertRaises(WorkspaceProbeError) as raised:
            probe_mod._verify_flocked_inode(1 << 20, "absent", 1 << 20)
        self.assertEqual(raised.exception.code, ERR_LANE_PROBE_FENCE_UNPROVABLE)

    def test_scrub_and_bound_output_enforces_expanded_unicode_policy(self) -> None:
        raw = (
            "\x1b[31merr\x1b[0m \U000e0100\u2800\ufdd0\U00013430\u180b\U0010ffff "
            "a\u200db a\ufe0fb \u26a0\ufe0f\u200d\U0001f308 \U0001f3f3\ufe0f\u200da "
            "می\u200cخواهم \U0001f468\u200d\U0001f469\u200d\U0001f467 "
            "\u26a0\ufe0f \U0001f3f3\ufe0f\u200d\U0001f308"
        ).encode("utf-8")
        cleaned = probe_mod._scrub_and_bound_output(raw, b"")
        self.assertEqual(
            cleaned,
            "err  ab ab \u26a0\U0001f308 \U0001f3f3a "
            "می\u200cخواهم \U0001f468\u200d\U0001f469\u200d\U0001f467 "
            "\u26a0\ufe0f \U0001f3f3\ufe0f\u200d\U0001f308",
        )
        # Escape stripping runs before sanitise and the combined pass is idempotent.
        self.assertEqual(probe_mod._scrub_and_bound_output(cleaned.encode("utf-8"), b""), cleaned)

        # Truncation at MAX_VERIFY_OUTPUT_BYTES must not leave dangling ZWJ or FE0F+200D joiners.
        from oc_workflow.canonical import check_no_control_or_bidi, has_forbidden_text
        from oc_workflow.probe import MAX_VERIFY_OUTPUT_BYTES

        for payload in (
            ("a" * (MAX_VERIFY_OUTPUT_BYTES - 7) + "\U0001f468\u200d\U0001f469").encode("utf-8"),
            ("a" * (MAX_VERIFY_OUTPUT_BYTES - 10) + "\U0001f3f3\ufe0f\u200d\U0001f308").encode("utf-8"),
        ):
            bounded = probe_mod._scrub_and_bound_output(payload, b"")
            self.assertLessEqual(len(bounded.encode("utf-8")), MAX_VERIFY_OUTPUT_BYTES)
            self.assertFalse(has_forbidden_text(bounded, allow_newlines=True), repr(bounded[-16:]))
            check_no_control_or_bidi(bounded, label="verify_output", allow_newlines=True)
            self.assertEqual(probe_mod._scrub_and_bound_output(bounded.encode("utf-8"), b""), bounded)


if __name__ == "__main__":
    unittest.main()
