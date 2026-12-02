"""Unit and security regression tests for oc_workflow.staging."""

from concurrent.futures import ThreadPoolExecutor
import copy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from oc_workflow.canonical import (
    PLAN_DIGEST_DOMAIN,
    SPEC_DIGEST_DOMAIN,
    canonical_json_bytes,
    domain_sha256,
)
from oc_workflow.errors import ERR_PLAN_DIGEST_MISMATCH, WorkflowSchemaError, WorkflowStoreError
from oc_workflow import staging as staging_mod
from oc_workflow.staging import (
    WorkflowStagingManager,
    _assert_trusted_ancestor_stat,
    assert_not_in_sandbox,
    assert_trusted_dir,
    degraded_marker_present_or_unsafe,
    open_trusted_dir_nofollow,
    read_regular_nofollow,
    unlink_nofollow,
    write_file_atomic_nofollow,
)


def _make_plan_lock_dict(label: str = "wave1-demo") -> tuple[str, bytes, str, dict[str, Any]]:
    skill_bytes = f"# Skill {label}\n\nFollow the canonical statechart.\n".encode("utf-8")
    skill_sha256 = hashlib.sha256(skill_bytes).hexdigest()
    spec_digest = domain_sha256(SPEC_DIGEST_DOMAIN, {"id": f"builtin/{label}", "v": 1})
    limits = {"max_run_seconds": 3600, "max_state_transitions": 64}
    resolved_routes = {
        "ship:implementor": {
            "capabilities": ["ship_lane_implementor"],
            "model_id": "synth-impl",
            "provider_id": "synthetic",
            "role": "implementor",
            "route": "synthetic:synth-impl",
            "route_id": "ship:implementor",
            "route_kind": "synthetic",
            "state_name": "ship",
        },
        "ship:reviewer": {
            "capabilities": ["ship_lane_reviewer"],
            "model_id": "synth-rev",
            "provider_id": "synthetic",
            "role": "reviewer",
            "route": "synthetic:synth-rev",
            "route_id": "ship:reviewer",
            "route_kind": "synthetic",
            "state_name": "ship",
        },
    }
    plan_body: dict[str, Any] = {
        "autonomy": "nudge_bounded",
        "excerpt_disclosure": "none",
        "limits": copy.deepcopy(limits),
        "reachable_effects": ["dispatch_lane"],
        "resolved_routes": copy.deepcopy(resolved_routes),
        "route_kind": "synthetic",
        "semantics_version": "wave1-statechart-v1",
        "skill_sha256": skill_sha256,
        "spec_digest": spec_digest,
        "workflow_id": f"builtin/{label}",
    }
    plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    lock_doc: dict[str, Any] = {
        "autonomy": "nudge_bounded",
        "excerpt_disclosure": "none",
        "limits": copy.deepcopy(limits),
        "plan_body": plan_body,
        "reachable_effects": ["dispatch_lane"],
        "resolved_routes": copy.deepcopy(resolved_routes),
        "route_kind": "synthetic",
        "semantics_version": "wave1-statechart-v1",
        "skill_sha256": skill_sha256,
        "source_provenance": "built-in",
        "spec_digest": spec_digest,
        "workflow_id": f"builtin/{label}",
        "workflow_plan_digest": plan_digest,
        "workflow_rev": 1,
    }
    return plan_digest, skill_bytes, skill_sha256, lock_doc


def _make_plan_fixture(label: str = "wave1-demo") -> tuple[str, bytes, str, bytes]:
    plan_digest, skill_bytes, skill_sha256, lock_doc = _make_plan_lock_dict(label)
    return plan_digest, skill_bytes, skill_sha256, canonical_json_bytes(lock_doc)


def _chmod_if_not_symlink(path: Path, mode: int) -> None:
    if not path.is_symlink():
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def _make_tree_writable(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        base = Path(dirpath)
        for name in filenames:
            _chmod_if_not_symlink(base / name, 0o600)
        for name in dirnames:
            _chmod_if_not_symlink(base / name, 0o700)
    _chmod_if_not_symlink(root, 0o700)


class TrustedDirAndPrimitivesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-wf-staging-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(mode=0o700)

    def tearDown(self) -> None:
        _make_tree_writable(self.root)
        self._tmp.cleanup()

    def test_assert_trusted_dir_accepts_private_dir_and_rejects_unsafe(self) -> None:
        assert_trusted_dir(self.state_dir)

        symlink_dir = self.root / "state-link"
        os.symlink(self.state_dir, symlink_dir)
        with self.assertRaises(WorkflowStoreError):
            assert_trusted_dir(symlink_dir)

        unsafe_dir = self.root / "unsafe-mode"
        unsafe_dir.mkdir(mode=0o700)
        os.chmod(unsafe_dir, 0o775)
        with self.assertRaises(WorkflowStoreError):
            assert_trusted_dir(unsafe_dir)

        ww_parent = self.root / "ww-parent"
        ww_parent.mkdir(mode=0o700)
        child = ww_parent / "child"
        child.mkdir(mode=0o700)
        os.chmod(ww_parent, 0o777)
        with self.assertRaises(WorkflowStoreError) as ctx:
            assert_trusted_dir(child)
        self.assertEqual(ctx.exception.code, "UNTRUSTED_PARENT_WORLD_WRITABLE")

        nul_path = Path(f"{self.state_dir}\x00evil")
        with self.assertRaises(WorkflowStoreError) as nul_ctx:
            assert_trusted_dir(nul_path)
        self.assertEqual(nul_ctx.exception.code, "INVALID_PATH")

    def test_s3a_sandbox_root_exclusion_direct_symlink_and_home_tampering(self) -> None:
        direct_sandbox_paths = [
            Path("/sandbox"),
            Path("/sandbox/state"),
            Path.home() / "opencode-sandbox",
            Path.home() / "opencode-sandbox" / "state",
        ]
        for target in direct_sandbox_paths:
            with self.assertRaises(WorkflowStoreError) as ctx:
                assert_not_in_sandbox(target)
            self.assertEqual(ctx.exception.code, "UNTRUSTED_SANDBOX_PATH")
            with self.assertRaises(WorkflowStoreError) as ctx2:
                assert_trusted_dir(target)
            self.assertEqual(ctx2.exception.code, "UNTRUSTED_SANDBOX_PATH")
            self.assertTrue(degraded_marker_present_or_unsafe(target))

        sym_sandbox = self.root / "link-to-sandbox"
        os.symlink("/sandbox/state", sym_sandbox)
        with self.assertRaises(WorkflowStoreError) as s_ctx:
            assert_trusted_dir(sym_sandbox)
        self.assertEqual(s_ctx.exception.code, "UNTRUSTED_SANDBOX_PATH")

        sym_home_sb = self.root / "link-to-home-sandbox"
        os.symlink(str(Path.home() / "opencode-sandbox" / "state"), sym_home_sb)
        with self.assertRaises(WorkflowStoreError) as h_ctx:
            assert_trusted_dir(sym_home_sb)
        self.assertEqual(h_ctx.exception.code, "UNTRUSTED_SANDBOX_PATH")

        # Tampering HOME cannot bypass pwd.getpwuid(os.geteuid()).pw_dir exclusion.
        pw_sandbox = Path(pwd.getpwuid(os.geteuid()).pw_dir) / "opencode-sandbox" / "state"
        fake_home = str(self.root / "fake-home")
        with patch.dict(os.environ, {"HOME": fake_home}):
            with self.assertRaises(WorkflowStoreError) as pw_ctx:
                assert_not_in_sandbox(pw_sandbox)
            self.assertEqual(pw_ctx.exception.code, "UNTRUSTED_SANDBOX_PATH")

        # Path.home() failing alone still blocks via pwd.getpwuid().
        with patch("oc_workflow.staging.Path.home", side_effect=RuntimeError("no home")):
            with self.assertRaises(WorkflowStoreError) as nohome_ctx:
                assert_not_in_sandbox(pw_sandbox)
            self.assertEqual(nohome_ctx.exception.code, "UNTRUSTED_SANDBOX_PATH")

        # pwd.getpwuid() failing alone still blocks via Path.home().
        home_sandbox = Path.home() / "opencode-sandbox" / "state"
        with patch("oc_workflow.staging.pwd.getpwuid", side_effect=KeyError("no pwd")):
            with self.assertRaises(WorkflowStoreError) as nopwd_ctx:
                assert_not_in_sandbox(home_sandbox)
            self.assertEqual(nopwd_ctx.exception.code, "UNTRUSTED_SANDBOX_PATH")

        # Both Path.home() and pwd.getpwuid() failing MUST fail closed.
        with (
            patch("oc_workflow.staging.Path.home", side_effect=RuntimeError("no home")),
            patch("oc_workflow.staging.pwd.getpwuid", side_effect=KeyError("no pwd")),
        ):
            with self.assertRaises(WorkflowStoreError) as both_ctx:
                assert_not_in_sandbox(self.state_dir)
            self.assertEqual(both_ctx.exception.code, "UNTRUSTED_SANDBOX_PATH")
            self.assertTrue(degraded_marker_present_or_unsafe(self.state_dir))

    def test_s3b_strict_ancestor_and_leaf_mode_hardening(self) -> None:
        # 0o755 state_dir rejected by default max_mode_mask=0o077
        mode755_dir = self.root / "state-755"
        mode755_dir.mkdir(mode=0o700)
        os.chmod(mode755_dir, 0o755)
        with self.assertRaises(WorkflowStoreError) as ctx755:
            assert_trusted_dir(mode755_dir)
        self.assertEqual(ctx755.exception.code, "UNTRUSTED_DIR_MODE")
        self.assertTrue(degraded_marker_present_or_unsafe(mode755_dir))

        # 0o775 group-writable ancestor rejected
        gw_parent = self.root / "gw-parent"
        gw_parent.mkdir(mode=0o700)
        gw_child = gw_parent / "state"
        gw_child.mkdir(mode=0o700)
        os.chmod(gw_parent, 0o775)
        with self.assertRaises(WorkflowStoreError) as gw_ctx:
            assert_trusted_dir(gw_child)
        self.assertEqual(gw_ctx.exception.code, "UNTRUSTED_PARENT_MODE")

        # Non-root sticky 0o1777 ancestor rejected
        sticky_parent = self.root / "nonroot-sticky"
        sticky_parent.mkdir(mode=0o700)
        sticky_child = sticky_parent / "state"
        sticky_child.mkdir(mode=0o700)
        os.chmod(sticky_parent, 0o1777)
        with self.assertRaises(WorkflowStoreError) as st_ctx:
            assert_trusted_dir(sticky_child)
        self.assertEqual(st_ctx.exception.code, "UNTRUSTED_PARENT_WORLD_WRITABLE")

        # Foreign-UID ancestor rejected
        foreign_uid = os.geteuid() + 1000
        foreign_st = os.stat_result((stat.S_IFDIR | 0o755, 1, 1, 2, foreign_uid, 0, 0, 0, 0, 0))
        with self.assertRaises(WorkflowStoreError) as uid_ctx:
            _assert_trusted_ancestor_stat(foreign_st, "foreign")
        self.assertEqual(uid_ctx.exception.code, "UNTRUSTED_PARENT_OWNER")

        # Root-owned sticky dir (like /tmp) allowed
        root_sticky_st = os.stat_result((stat.S_IFDIR | 0o1777, 1, 1, 2, 0, 0, 0, 0, 0, 0))
        _assert_trusted_ancestor_stat(root_sticky_st, "tmp")

    def test_s3c_fedora_atomic_home_symlink_traversal_and_negative_cases(self) -> None:
        # Real Fedora Atomic host check when /home is a symlink and ~/.cache is writable.
        if Path("/home").is_symlink():
            pw_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
            cache_dir = pw_home / ".cache"
            if cache_dir.is_dir() and os.access(cache_dir, os.W_OK):
                with tempfile.TemporaryDirectory(
                    prefix="oc-wf-atomic-home-", dir=str(cache_dir)
                ) as home_tmp:
                    private_dir = Path(home_tmp) / "state"
                    private_dir.mkdir(mode=0o700)
                    os.chmod(private_dir, 0o700)
                    assert_trusted_dir(private_dir)
                    self.assertFalse(
                        degraded_marker_present_or_unsafe(private_dir, ".coord_degraded")
                    )

        # Deterministic unit test (runs on both Fedora Atomic and Ubuntu CI) for /home -> var/home.
        euid = os.geteuid()
        dir_root = os.stat_result((stat.S_IFDIR | 0o755, 1, 1, 2, 0, 0, 0, 0, 0, 0))
        dir_user = os.stat_result((stat.S_IFDIR | 0o700, 2, 1, 2, euid, 0, 0, 0, 0, 0))
        root_lnk = os.stat_result((stat.S_IFLNK | 0o777, 3, 1, 1, 0, 0, 0, 0, 0, 0))
        user_lnk = os.stat_result((stat.S_IFLNK | 0o777, 4, 1, 1, euid, 0, 0, 0, 0, 0))

        fd_map = {
            ("/", None): 100,
            ("var", 100): 101,
            ("home", 101): 102,
            ("alice", 102): 103,
            ("state", 103): 104,
        }
        stat_map = {100: dir_root, 101: dir_root, 102: dir_root, 103: dir_user, 104: dir_user}

        def _fake_open(name: str, flags: int, dir_fd: int | None = None) -> int:
            del flags
            key = (name, dir_fd)
            if key in fd_map:
                return fd_map[key]
            raise OSError(f"unexpected open {key!r}")

        def _fake_fstat(fd: int) -> os.stat_result:
            return stat_map[fd]

        real_lstat = os.lstat
        real_readlink = os.readlink

        def _make_lstat(fake_stat: os.stat_result) -> Any:
            def _lstat(path: Any, *, dir_fd: int | None = None) -> os.stat_result:
                if dir_fd == 100 and path == "home":
                    return fake_stat
                return real_lstat(path) if dir_fd is None else real_lstat(path, dir_fd=dir_fd)

            return _lstat

        def _make_readlink(fake_target: str) -> Any:
            def _readlink(path: Any, *, dir_fd: int | None = None) -> str:
                if dir_fd == 100 and path == "home":
                    return fake_target
                return real_readlink(path) if dir_fd is None else real_readlink(path, dir_fd=dir_fd)

            return _readlink

        target = Path("/home/alice/state")
        with (
            patch("oc_workflow.staging.os.open", side_effect=_fake_open),
            patch("oc_workflow.staging.os.fstat", side_effect=_fake_fstat),
            patch("oc_workflow.staging.os.close"),
            patch("oc_workflow.staging.os.lstat", side_effect=_make_lstat(root_lnk)),
            patch("oc_workflow.staging.os.readlink", side_effect=_make_readlink("var/home")),
        ):
            fd = open_trusted_dir_nofollow(target)
            self.assertEqual(fd, 104)

        # Non-root /home symlink must be rejected.
        with (
            patch("oc_workflow.staging.os.open", side_effect=_fake_open),
            patch("oc_workflow.staging.os.fstat", side_effect=_fake_fstat),
            patch("oc_workflow.staging.os.close"),
            patch("oc_workflow.staging.os.lstat", side_effect=_make_lstat(user_lnk)),
            patch("oc_workflow.staging.os.readlink", side_effect=_make_readlink("var/home")),
        ):
            with self.assertRaises(WorkflowStoreError) as nonroot_ctx:
                open_trusted_dir_nofollow(target)
            self.assertEqual(nonroot_ctx.exception.code, "UNTRUSTED_PARENT_OPEN")

        # Root /home symlink pointing to wrong target must be rejected.
        with (
            patch("oc_workflow.staging.os.open", side_effect=_fake_open),
            patch("oc_workflow.staging.os.fstat", side_effect=_fake_fstat),
            patch("oc_workflow.staging.os.close"),
            patch("oc_workflow.staging.os.lstat", side_effect=_make_lstat(root_lnk)),
            patch("oc_workflow.staging.os.readlink", side_effect=_make_readlink("/tmp/evil")),
        ):
            with self.assertRaises(WorkflowStoreError) as badtgt_ctx:
                open_trusted_dir_nofollow(target)
            self.assertEqual(badtgt_ctx.exception.code, "UNTRUSTED_PARENT_OPEN")

    def test_degraded_marker_present_or_unsafe_all_cases(self) -> None:
        self.assertFalse(degraded_marker_present_or_unsafe(self.state_dir))

        marker = self.state_dir / ".coord_degraded"
        marker.write_text("degraded\n", encoding="utf-8")
        self.assertTrue(degraded_marker_present_or_unsafe(self.state_dir))
        marker.unlink()
        self.assertFalse(degraded_marker_present_or_unsafe(self.state_dir))

        os.symlink(self.root / "nonexistent-target", marker)
        self.assertTrue(degraded_marker_present_or_unsafe(self.state_dir))
        marker.unlink()

        marker.mkdir(mode=0o700)
        self.assertTrue(degraded_marker_present_or_unsafe(self.state_dir))
        marker.rmdir()

        os.chmod(self.state_dir, 0o777)
        self.assertTrue(degraded_marker_present_or_unsafe(self.state_dir))
        os.chmod(self.state_dir, 0o700)

        sym_state = self.root / "sym-state"
        os.symlink(self.state_dir, sym_state)
        self.assertTrue(degraded_marker_present_or_unsafe(sym_state))

        self.assertTrue(degraded_marker_present_or_unsafe(Path(f"{self.state_dir}\x00bad")))

        real_lstat = os.lstat

        def _boom_lstat(path: object, *, dir_fd: int | None = None) -> os.stat_result:
            if dir_fd is not None and path == ".coord_degraded":
                raise PermissionError("simulated EACCES")
            return real_lstat(path)  # type: ignore[arg-type]

        with patch("oc_workflow.staging.os.lstat", side_effect=_boom_lstat):
            self.assertTrue(degraded_marker_present_or_unsafe(self.state_dir))

    def test_write_read_unlink_nofollow_and_safety_checks(self) -> None:
        out = write_file_atomic_nofollow(self.state_dir, "hello.txt", b"payload-123", mode=0o400)
        self.assertEqual(out, self.state_dir / "hello.txt")
        self.assertEqual(stat.S_IMODE(os.lstat(out).st_mode), 0o400)
        self.assertEqual(read_regular_nofollow(self.state_dir, "hello.txt", max_bytes=64), b"payload-123")

        for bad in ("", ".", "..", "a/b", "a\\b", "bad\x00name"):
            with self.assertRaises(WorkflowStoreError):
                write_file_atomic_nofollow(self.state_dir, bad, b"x")

        for bad_mode in (0o666, 0o620, 0o1400, -1, True):
            with self.assertRaises(WorkflowStoreError) as mode_ctx:
                write_file_atomic_nofollow(
                    self.state_dir, "badmode.txt", b"x", mode=bad_mode  # type: ignore[arg-type]
                )
            self.assertEqual(mode_ctx.exception.code, "UNSAFE_FILE_MODE")

        with self.assertRaises(WorkflowStoreError) as ctx:
            read_regular_nofollow(self.state_dir, "hello.txt", max_bytes=4)
        self.assertEqual(ctx.exception.code, "FILE_TOO_LARGE")

        hardlink = self.state_dir / "hello-hardlink.txt"
        os.link(out, hardlink)
        with self.assertRaises(WorkflowStoreError) as ctx:
            read_regular_nofollow(self.state_dir, "hello.txt", max_bytes=64)
        self.assertEqual(ctx.exception.code, "UNSAFE_HARDLINK")
        hardlink.unlink()

        subdir = self.state_dir / "dir-target"
        subdir.mkdir(mode=0o700)
        with self.assertRaises(WorkflowStoreError):
            write_file_atomic_nofollow(self.state_dir, "dir-target", b"nope")
        self.assertEqual([e for e in os.listdir(self.state_dir) if ".tmp." in e], [])

        with self.assertRaises(WorkflowStoreError):
            unlink_nofollow(self.state_dir, "dir-target")
        self.assertTrue(unlink_nofollow(self.state_dir, "hello.txt"))
        self.assertFalse(unlink_nofollow(self.state_dir, "hello.txt"))

    def test_unlink_nofollow_fails_closed_on_symlink_or_nondir_parent(self) -> None:
        dangling_parent = self.root / "dangling-parent"
        os.symlink(self.root / "does-not-exist", dangling_parent)
        dangling_child = dangling_parent / "child"
        with self.assertRaises(WorkflowStoreError):
            unlink_nofollow(dangling_child, "target.txt")

        file_parent = self.root / "file-parent"
        file_parent.write_bytes(b"not-a-dir")
        file_child = file_parent / "child"
        with self.assertRaises(WorkflowStoreError):
            unlink_nofollow(file_child, "target.txt")

        self.assertFalse(unlink_nofollow(self.state_dir / "absent-leaf", "target.txt"))


class WorkflowStagingManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-wf-mgr-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(mode=0o700)
        self.mgr = WorkflowStagingManager(self.state_dir)

    def tearDown(self) -> None:
        _make_tree_writable(self.root)
        self._tmp.cleanup()

    def test_materialize_and_verify_canonical_layout_and_modes(self) -> None:
        plan_digest, skill_bytes, skill_sha256, lock_bytes = _make_plan_fixture()
        artifacts = self.mgr.materialize_and_verify(
            plan_digest,
            skill_bytes=skill_bytes,
            expected_skill_sha256=skill_sha256,
            lock_json_bytes=lock_bytes,
        )

        self.assertEqual(artifacts.plan_digest, plan_digest)
        self.assertEqual(artifacts.skill_dir, self.state_dir / "staging" / "skills" / f"wf-{plan_digest}")
        self.assertEqual(artifacts.skill_path, artifacts.skill_dir / "SKILL.md")
        self.assertEqual(artifacts.lock_path, self.state_dir / "staging" / "plans" / f"{plan_digest}.lock.json")
        self.assertFalse((self.state_dir / "workflow_staging").exists())
        self.assertEqual(stat.S_IMODE(os.lstat(artifacts.skill_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(artifacts.skill_path).st_mode), 0o400)
        self.assertEqual(stat.S_IMODE(os.lstat(artifacts.lock_path).st_mode), 0o400)

        verified = self.mgr.verify_staged_artifacts(plan_digest, expected_skill_sha256=skill_sha256)
        self.assertEqual(verified, artifacts)

    def test_materialize_rejects_digest_mismatch_without_writing(self) -> None:
        plan_digest, skill_bytes, skill_sha256, lock_bytes = _make_plan_fixture()
        wrong_sha = "0" * 64
        with self.assertRaises(WorkflowStoreError) as ctx:
            self.mgr.materialize_and_verify(
                plan_digest,
                skill_bytes=skill_bytes,
                expected_skill_sha256=wrong_sha,
                lock_json_bytes=lock_bytes,
            )
        self.assertEqual(ctx.exception.code, "STAGED_SKILL_SHA256_MISMATCH")
        self.assertFalse((self.state_dir / "staging").exists())

        with self.assertRaises(WorkflowStoreError) as ctx2:
            self.mgr.materialize_and_verify(
                wrong_sha,
                skill_bytes=skill_bytes,
                expected_skill_sha256=skill_sha256,
                lock_json_bytes=lock_bytes,
            )
        self.assertEqual(ctx2.exception.code, ERR_PLAN_DIGEST_MISMATCH)
        self.assertFalse((self.state_dir / "staging").exists())

    def test_lock_json_parity_and_strict_parsing_hygiene(self) -> None:
        plan_digest, skill_bytes, skill_sha256, valid_lock = _make_plan_lock_dict("hygiene")
        other_sha = "f" * 64
        valid_body = copy.deepcopy(valid_lock["plan_body"])
        body_bad_skill = dict(valid_body, skill_sha256=other_sha)
        bad_skill_plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, body_bad_skill)

        missing_plan_digest = copy.deepcopy(valid_lock)
        del missing_plan_digest["workflow_plan_digest"]
        wrong_plan_digest = dict(valid_lock, workflow_plan_digest=other_sha)
        missing_skill_sha = copy.deepcopy(valid_lock)
        del missing_skill_sha["skill_sha256"]
        wrong_skill_sha = dict(valid_lock, skill_sha256=other_sha)
        bad_body_skill_lock = dict(
            valid_lock, workflow_plan_digest=bad_skill_plan_digest, plan_body=body_bad_skill
        )
        non_dict_body = dict(valid_lock, plan_body=["not-a-dict"])

        cases: list[tuple[str, bytes, str]] = [
            # Missing / mismatched top-level workflow_plan_digest
            (plan_digest, canonical_json_bytes(missing_plan_digest), ERR_PLAN_DIGEST_MISMATCH),
            (plan_digest, canonical_json_bytes(wrong_plan_digest), ERR_PLAN_DIGEST_MISMATCH),
            # Missing / mismatched top-level skill_sha256
            (plan_digest, canonical_json_bytes(missing_skill_sha), "STAGED_SKILL_SHA256_MISMATCH"),
            (plan_digest, canonical_json_bytes(wrong_skill_sha), "STAGED_SKILL_SHA256_MISMATCH"),
            # Mismatched plan_body["skill_sha256"]
            (bad_skill_plan_digest, canonical_json_bytes(bad_body_skill_lock), "STAGED_SKILL_SHA256_MISMATCH"),
            # Non-dict plan_body
            (plan_digest, canonical_json_bytes(non_dict_body), "INVALID_LOCK_JSON"),
            # NaN constant
            (plan_digest, b'{"workflow_plan_digest":"' + plan_digest.encode() + b'","skill_sha256":"' + skill_sha256.encode() + b'","plan_body":{"x":NaN}}', "INVALID_LOCK_JSON"),
            # Duplicate keys
            (plan_digest, b'{"workflow_plan_digest":"' + plan_digest.encode() + b'","workflow_plan_digest":"' + plan_digest.encode() + b'","skill_sha256":"' + skill_sha256.encode() + b'","plan_body":{}}', "INVALID_LOCK_JSON"),
        ]
        for digest, bad_lock, expected_code in cases:
            with self.assertRaises(WorkflowStoreError) as ctx:
                self.mgr.materialize_and_verify(
                    digest,
                    skill_bytes=skill_bytes,
                    expected_skill_sha256=skill_sha256,
                    lock_json_bytes=bad_lock,
                )
            self.assertEqual(ctx.exception.code, expected_code)

    def test_s6_full_snapshot_integrity_parity_on_staged_lock_tampering(self) -> None:
        plan_digest, skill_bytes, skill_sha256, valid_lock = _make_plan_lock_dict("s6-parity")
        artifacts = self.mgr.materialize_and_verify(
            plan_digest,
            skill_bytes=skill_bytes,
            expected_skill_sha256=skill_sha256,
            lock_json_bytes=canonical_json_bytes(valid_lock),
        )

        tampered_docs: list[tuple[str, dict[str, Any]]] = [
            ("autonomy", dict(valid_lock, autonomy="observe_only")),
            ("route_kind", dict(valid_lock, route_kind="live")),
            ("spec_digest", dict(valid_lock, spec_digest="f" * 64)),
            ("workflow_id", dict(valid_lock, workflow_id="builtin/other")),
            ("semantics_version", dict(valid_lock, semantics_version="wave2-statechart-v1")),
            ("resolved_routes", dict(valid_lock, resolved_routes={})),
            ("extra_key", dict(valid_lock, injected="evil")),
            ("workflow_rev", dict(valid_lock, workflow_rev=2)),
            ("source_provenance", dict(valid_lock, source_provenance="user")),
        ]
        missing_limits = copy.deepcopy(valid_lock)
        del missing_limits["limits"]
        tampered_docs.append(("missing_limits", missing_limits))

        for label, bad_doc in tampered_docs:
            with self.subTest(tamper=label):
                os.chmod(artifacts.lock_path, 0o600)
                artifacts.lock_path.write_bytes(canonical_json_bytes(bad_doc))
                os.chmod(artifacts.lock_path, 0o400)
                with self.assertRaises(WorkflowStoreError) as ctx:
                    self.mgr.verify_staged_artifacts(
                        plan_digest, expected_skill_sha256=skill_sha256
                    )
                self.assertEqual(ctx.exception.code, "LOCK_DIGEST_MISMATCH")

        # Non-ASCII digest fields must raise WorkflowStoreError (never TypeError).
        non_ascii_sha = "\u00e9" * 64
        body_non_ascii = dict(valid_lock["plan_body"], skill_sha256=non_ascii_sha)
        non_ascii_cases: list[tuple[str, dict[str, Any], str]] = [
            ("non_ascii_plan_digest", dict(valid_lock, workflow_plan_digest=non_ascii_sha), ERR_PLAN_DIGEST_MISMATCH),
            ("non_ascii_top_skill", dict(valid_lock, skill_sha256=non_ascii_sha), "STAGED_SKILL_SHA256_MISMATCH"),
            ("non_ascii_body_skill", dict(valid_lock, plan_body=body_non_ascii), "STAGED_SKILL_SHA256_MISMATCH"),
        ]
        for label, bad_doc, expected_code in non_ascii_cases:
            with self.subTest(non_ascii=label):
                os.chmod(artifacts.lock_path, 0o600)
                artifacts.lock_path.write_bytes(canonical_json_bytes(bad_doc))
                os.chmod(artifacts.lock_path, 0o400)
                with self.assertRaises(WorkflowStoreError) as ctx:
                    self.mgr.verify_staged_artifacts(
                        plan_digest, expected_skill_sha256=skill_sha256
                    )
                self.assertEqual(ctx.exception.code, expected_code)

    def test_symlink_attacks_rejected_at_every_level(self) -> None:
        plan_digest, skill_bytes, skill_sha256, lock_bytes = _make_plan_fixture()

        sym_state = self.root / "sym-state"
        os.symlink(self.state_dir, sym_state)
        sym_mgr = WorkflowStagingManager(sym_state)
        with self.assertRaises(WorkflowStoreError):
            sym_mgr.materialize_and_verify(
                plan_digest,
                skill_bytes=skill_bytes,
                expected_skill_sha256=skill_sha256,
                lock_json_bytes=lock_bytes,
            )

        decoy_dir = self.root / "decoy"
        decoy_dir.mkdir(mode=0o700)
        os.symlink(decoy_dir, self.state_dir / "staging")
        with self.assertRaises(WorkflowStoreError):
            self.mgr.materialize_and_verify(
                plan_digest,
                skill_bytes=skill_bytes,
                expected_skill_sha256=skill_sha256,
                lock_json_bytes=lock_bytes,
            )
        (self.state_dir / "staging").unlink()

        artifacts = self.mgr.materialize_and_verify(
            plan_digest,
            skill_bytes=skill_bytes,
            expected_skill_sha256=skill_sha256,
            lock_json_bytes=lock_bytes,
        )

        # Replace SKILL.md with a symlink.
        decoy_skill = self.root / "decoy-skill.md"
        decoy_skill.write_bytes(skill_bytes)
        os.chmod(decoy_skill, 0o400)
        artifacts.skill_path.unlink()
        os.symlink(decoy_skill, artifacts.skill_path)
        with self.assertRaises(WorkflowStoreError):
            self.mgr.verify_staged_artifacts(plan_digest, expected_skill_sha256=skill_sha256)
        artifacts.skill_path.unlink()
        write_file_atomic_nofollow(artifacts.skill_dir, "SKILL.md", skill_bytes, mode=0o400)

        # Replace <digest>.lock.json with a symlink.
        decoy_lock = self.root / "decoy.lock.json"
        decoy_lock.write_bytes(lock_bytes)
        os.chmod(decoy_lock, 0o400)
        artifacts.lock_path.unlink()
        os.symlink(decoy_lock, artifacts.lock_path)
        with self.assertRaises(WorkflowStoreError):
            self.mgr.verify_staged_artifacts(plan_digest, expected_skill_sha256=skill_sha256)
        artifacts.lock_path.unlink()
        write_file_atomic_nofollow(self.mgr.plans_root, f"{plan_digest}.lock.json", lock_bytes, mode=0o400)

        # Symlink attacks on intermediate dirs: skills/, wf-<digest>/, plans/.
        for target_dir in (self.mgr.skills_root, artifacts.skill_dir, self.mgr.plans_root):
            backup = target_dir.with_name(target_dir.name + ".bak")
            target_dir.rename(backup)
            os.symlink(backup, target_dir)
            with self.assertRaises(WorkflowStoreError):
                self.mgr.verify_staged_artifacts(plan_digest, expected_skill_sha256=skill_sha256)
            target_dir.unlink()
            backup.rename(target_dir)

    def test_world_readable_staging_subdir_rejected_during_verify_and_cleanup(self) -> None:
        plan_digest, skill_bytes, skill_sha256, lock_bytes = _make_plan_fixture("mode755")
        artifacts = self.mgr.materialize_and_verify(
            plan_digest,
            skill_bytes=skill_bytes,
            expected_skill_sha256=skill_sha256,
            lock_json_bytes=lock_bytes,
        )
        for subdir in (self.mgr.staging_root, self.mgr.skills_root, artifacts.skill_dir, self.mgr.plans_root):
            os.chmod(subdir, 0o755)
            with self.assertRaises(WorkflowStoreError) as v_ctx:
                self.mgr.verify_staged_artifacts(plan_digest, expected_skill_sha256=skill_sha256)
            self.assertEqual(v_ctx.exception.code, "UNTRUSTED_DIR_MODE")
            with self.assertRaises(WorkflowStoreError) as c_ctx:
                self.mgr.cleanup_incomplete_staging(plan_digest, live_refcount=1)
            self.assertEqual(c_ctx.exception.code, "UNTRUSTED_DIR_MODE")
            os.chmod(subdir, 0o700)

    def test_verify_rejects_hardlink_and_size_cap(self) -> None:
        plan_digest, skill_bytes, skill_sha256, lock_bytes = _make_plan_fixture()
        artifacts = self.mgr.materialize_and_verify(
            plan_digest,
            skill_bytes=skill_bytes,
            expected_skill_sha256=skill_sha256,
            lock_json_bytes=lock_bytes,
        )

        hl = self.root / "skill-hardlink"
        os.link(artifacts.skill_path, hl)
        with self.assertRaises(WorkflowStoreError) as ctx:
            self.mgr.verify_staged_artifacts(plan_digest, expected_skill_sha256=skill_sha256)
        self.assertEqual(ctx.exception.code, "UNSAFE_HARDLINK")
        hl.unlink()

        tiny_mgr = WorkflowStagingManager(self.state_dir, max_skill_bytes=8, max_lock_bytes=8)
        with self.assertRaises(WorkflowStoreError) as ctx2:
            tiny_mgr.verify_staged_artifacts(plan_digest, expected_skill_sha256=skill_sha256)
        self.assertEqual(ctx2.exception.code, "FILE_TOO_LARGE")

    def test_concurrent_same_digest_materialization(self) -> None:
        plan_digest, skill_bytes, skill_sha256, lock_bytes = _make_plan_fixture("concurrent")

        def _worker(_: int) -> str:
            res = self.mgr.materialize_and_verify(
                plan_digest,
                skill_bytes=skill_bytes,
                expected_skill_sha256=skill_sha256,
                lock_json_bytes=lock_bytes,
            )
            verified = self.mgr.verify_staged_artifacts(
                plan_digest, expected_skill_sha256=skill_sha256
            )
            self.assertEqual(res, verified)
            return res.lock_sha256

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(_worker, range(24)))

        self.assertEqual(len(set(results)), 1)
        skill_dir = self.state_dir / "staging" / "skills" / f"wf-{plan_digest}"
        plans_dir = self.state_dir / "staging" / "plans"
        self.assertEqual([e for e in os.listdir(skill_dir) if ".tmp." in e], [])
        self.assertEqual([e for e in os.listdir(plans_dir) if ".tmp." in e], [])

    def test_cleanup_incomplete_staging_refcount_one_preserves_shared_files(self) -> None:
        plan_digest, skill_bytes, skill_sha256, lock_bytes = _make_plan_fixture("refcount-one")
        artifacts = self.mgr.materialize_and_verify(
            plan_digest,
            skill_bytes=skill_bytes,
            expected_skill_sha256=skill_sha256,
            lock_json_bytes=lock_bytes,
        )
        skill_tmp = artifacts.skill_dir / ".SKILL.md.tmp.0123456789abcdef"
        plan_tmp = self.mgr.plans_root / f".{plan_digest}.lock.json.tmp.fedcba9876543210"
        skill_tmp.write_bytes(b"partial-skill")
        plan_tmp.write_bytes(b"partial-lock")

        report = self.mgr.cleanup_incomplete_staging(plan_digest, live_refcount=1)
        self.assertEqual(report.live_refcount, 1)
        self.assertEqual(set(report.removed_tmp_files), {skill_tmp.name, plan_tmp.name})
        self.assertEqual(report.removed_shared_files, ())
        self.assertFalse(report.removed_skill_dir)
        self.assertFalse(skill_tmp.exists())
        self.assertFalse(plan_tmp.exists())
        self.assertTrue(artifacts.skill_path.exists())
        self.assertTrue(artifacts.lock_path.exists())
        self.assertTrue(artifacts.skill_dir.exists())

        verified = self.mgr.verify_staged_artifacts(plan_digest, expected_skill_sha256=skill_sha256)
        self.assertEqual(verified, artifacts)

    def test_cleanup_incomplete_staging_refcount_zero_removes_all_and_rmdir(self) -> None:
        plan_digest, skill_bytes, skill_sha256, lock_bytes = _make_plan_fixture("refcount-zero")
        artifacts = self.mgr.materialize_and_verify(
            plan_digest,
            skill_bytes=skill_bytes,
            expected_skill_sha256=skill_sha256,
            lock_json_bytes=lock_bytes,
        )
        skill_tmp = artifacts.skill_dir / ".tmp.aaaaaaaaaaaaaaaa"
        plan_tmp = self.mgr.plans_root / f".{plan_digest}.lock.json.tmp.bbbbbbbbbbbbbbbb"
        skill_tmp.write_bytes(b"partial-skill")
        plan_tmp.write_bytes(b"partial-lock")

        report = self.mgr.cleanup_incomplete_staging(plan_digest, live_refcount=0)
        self.assertEqual(report.live_refcount, 0)
        self.assertEqual(set(report.removed_tmp_files), {skill_tmp.name, plan_tmp.name})
        self.assertEqual(set(report.removed_shared_files), {"SKILL.md", f"{plan_digest}.lock.json"})
        self.assertTrue(report.removed_skill_dir)
        self.assertFalse(skill_tmp.exists())
        self.assertFalse(plan_tmp.exists())
        self.assertFalse(artifacts.skill_path.exists())
        self.assertFalse(artifacts.lock_path.exists())
        self.assertFalse(artifacts.skill_dir.exists())

    def test_cleanup_cross_digest_isolation_and_bad_refcount_and_symlink_tmp(self) -> None:
        digest_a, skill_a, sha_a, lock_a = _make_plan_fixture("digest-a")
        digest_b, skill_b, sha_b, lock_b = _make_plan_fixture("digest-b")
        self.mgr.materialize_and_verify(
            digest_a, skill_bytes=skill_a, expected_skill_sha256=sha_a, lock_json_bytes=lock_a
        )
        self.mgr.materialize_and_verify(
            digest_b, skill_bytes=skill_b, expected_skill_sha256=sha_b, lock_json_bytes=lock_b
        )

        # In-flight temp file for digest_A must survive cleanup of digest_B.
        tmp_a = self.mgr.plans_root / f".{digest_a}.lock.json.tmp.1111111111111111"
        tmp_b = self.mgr.plans_root / f".{digest_b}.lock.json.tmp.2222222222222222"
        tmp_a.write_bytes(b"in-flight-a")
        tmp_b.write_bytes(b"stale-b")

        report_b = self.mgr.cleanup_incomplete_staging(digest_b, live_refcount=0)
        self.assertEqual(report_b.removed_tmp_files, (tmp_b.name,))
        self.assertTrue(tmp_a.exists())
        self.assertFalse(tmp_b.exists())
        self.mgr.verify_staged_artifacts(digest_a, expected_skill_sha256=sha_a)

        # Negative and bool live_refcount rejected fail-closed.
        for bad_ref in (-1, False, True):
            with self.assertRaises(WorkflowSchemaError):
                self.mgr.cleanup_incomplete_staging(digest_a, live_refcount=bad_ref)

        # Symlinked .tmp.* file in plans/ rejected fail-closed during cleanup.
        sym_tmp = self.mgr.plans_root / f".{digest_a}.lock.json.tmp.3333333333333333"
        os.symlink(self.root / "outside", sym_tmp)
        with self.assertRaises(WorkflowStoreError) as sym_ctx:
            self.mgr.cleanup_incomplete_staging(digest_a, live_refcount=1)
        self.assertEqual(sym_ctx.exception.code, "NON_REGULAR_UNLINK_TARGET")


class StagingRefusalEdgeTests(unittest.TestCase):
    """Refusals of the staging manager and tombstone helpers that the tests above do not reach."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oc-wf-edges-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(mode=0o700)
        self.mgr = WorkflowStagingManager(self.state_dir)
        self.plan_digest, self.skill_bytes, self.skill_sha256, self.lock_bytes = _make_plan_fixture()

    def tearDown(self) -> None:
        _make_tree_writable(self.root)
        self._tmp.cleanup()

    def refused(self, code: str, call: Any, *args: Any, **kwargs: Any) -> None:
        with self.assertRaises(WorkflowStoreError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def materialize(self, manager: WorkflowStagingManager | None = None, **changes: Any) -> Any:
        values = {"skill_bytes": self.skill_bytes, "expected_skill_sha256": self.skill_sha256,
                  "lock_json_bytes": self.lock_bytes}
        values.update(changes)
        return (manager or self.mgr).materialize_and_verify(self.plan_digest, **values)

    def test_lock_json_must_be_strict_and_bound_to_its_plan(self) -> None:
        verify = staging_mod._verify_lock_json_digest
        invalid = staging_mod._ERR_INVALID_LOCK_JSON
        plan, skill = "a" * 64, "b" * 64
        for raw in (b"\xff", b"[]"):
            with self.subTest(raw=raw):
                self.refused(invalid, verify, raw, expected_plan_digest=plan, expected_skill_sha256=skill)
        pinned = {"workflow_plan_digest": plan, "skill_sha256": skill}
        unencodable = json.dumps({**pinned, "plan_body": {"skill_sha256": skill, "note": "\ud800"}}).encode()
        self.refused(invalid, verify, unencodable, expected_plan_digest=plan, expected_skill_sha256=skill)
        other_plan = json.dumps({**pinned, "plan_body": {"skill_sha256": skill}}).encode()
        self.refused(ERR_PLAN_DIGEST_MISMATCH, verify, other_plan, expected_plan_digest=plan,
                     expected_skill_sha256=skill)
        pins = staging_mod._extract_plan_body_pins
        self.refused(invalid, pins, {})
        self.refused(invalid, pins, {"spec_digest": "s", "workflow_id": "w", "route_kind": "live",
                                     "semantics_version": "v", "autonomy": "a"})

    def test_materialization_checks_its_inputs_and_its_readback(self) -> None:
        self.refused("INVALID_PAYLOAD_TYPE", self.materialize, skill_bytes="text")
        self.refused("FILE_TOO_LARGE", self.materialize, WorkflowStagingManager(self.state_dir, max_skill_bytes=1))
        self.refused("FILE_TOO_LARGE", self.materialize, WorkflowStagingManager(self.state_dir, max_lock_bytes=1))
        with patch.object(staging_mod, "_write_temp_and_replace", side_effect=OSError("disk full")):
            self.refused("STAGING_MATERIALIZE_FAILED", self.materialize)
        real_verify = self.mgr._verify_staged_fds

        def other_lock(*args: Any, **kwargs: Any) -> Any:
            return replace(real_verify(*args, **kwargs), lock_sha256="0" * 64)

        with patch.object(self.mgr, "_verify_staged_fds", side_effect=other_lock):
            self.refused("STAGED_LOCK_SHA256_MISMATCH", self.materialize)
        self.materialize()
        self.refused(staging_mod._ERR_SKILL_SHA_MISMATCH, self.mgr.verify_staged_artifacts, self.plan_digest,
                     expected_skill_sha256="0" * 64)

    def test_cleanup_tolerates_missing_or_busy_directories(self) -> None:
        staging_dir = self.state_dir / "staging"
        staging_dir.mkdir(mode=0o700)
        report = self.mgr.cleanup_incomplete_staging(self.plan_digest, live_refcount=0)
        self.assertFalse(report.removed_skill_dir)
        (staging_dir / "skills").mkdir(mode=0o700)
        self.assertFalse(self.mgr.cleanup_incomplete_staging(self.plan_digest, live_refcount=0).removed_skill_dir)
        self.materialize()
        (staging_dir / "skills" / f"wf-{self.plan_digest}" / "notes.txt").write_text("kept")
        report = self.mgr.cleanup_incomplete_staging(self.plan_digest, live_refcount=0)
        self.assertFalse(report.removed_skill_dir)
        self.assertIn("SKILL.md", report.removed_shared_files)

    def test_tombstones_fail_closed(self) -> None:
        write = staging_mod.write_revocation_tombstone
        for revoked_by in ("", "\ud800"):
            with self.subTest(revoked_by=revoked_by):
                self.refused("INVALID_TOMBSTONE", write, self.state_dir, run_id="run-1", revoked_by=revoked_by,
                             reason="r", revoked_at_us=1)
        parse = staging_mod._parse_tombstone_bytes
        unproved = staging_mod._ERR_REVOCATION_TOMBSTONE_UNPROVED
        self.refused(unproved, parse, "run-1.json", b'{"run_id": "run-1"}')
        fields = {"run_id": "run-2", "revoked_by": "op", "reason": "r", "revoked_at_us": 1}
        self.refused(unproved, parse, "run-1.json", json.dumps(fields).encode())
        self.assertTrue(staging_mod.has_revocation_tombstone(self.root / "absent", "run-1"))
        revocations = self.state_dir / staging_mod.REVOCATIONS_DIR_NAME
        revocations.mkdir(mode=0o700)
        (revocations / "run-1.json").mkdir()
        self.assertTrue(staging_mod.has_revocation_tombstone(self.state_dir, "run-1"))
        revocations.chmod(0o755)
        self.assertTrue(staging_mod.has_revocation_tombstone(self.state_dir, "run-1"))
        revocations.chmod(0o700)
        with patch.object(staging_mod.os, "listdir", side_effect=PermissionError("denied")):
            self.refused(unproved, staging_mod.scan_revocation_tombstones, self.state_dir)
        self.assertIsNone(staging_mod.unlink_revocation_tombstones(self.state_dir, []))
        self.assertFalse(staging_mod.mark_store_degraded_best_effort(self.root / "absent", reason="test"))


if __name__ == "__main__":
    unittest.main()
