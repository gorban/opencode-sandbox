"""Unit and security regression tests for oc_workflow.staging."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from oc_workflow.canonical import PLAN_DIGEST_DOMAIN, canonical_json_bytes, domain_sha256
from oc_workflow.errors import ERR_PLAN_DIGEST_MISMATCH, WorkflowSchemaError, WorkflowStoreError
from oc_workflow.staging import (
    WorkflowStagingManager,
    assert_trusted_dir,
    degraded_marker_present_or_unsafe,
    read_regular_nofollow,
    unlink_nofollow,
    write_file_atomic_nofollow,
)


def _make_plan_fixture(label: str = "wave1-demo") -> tuple[str, bytes, str, bytes]:
    skill_bytes = f"# Skill {label}\n\nFollow the canonical statechart.\n".encode("utf-8")
    skill_sha256 = hashlib.sha256(skill_bytes).hexdigest()
    plan_body = {
        "autonomy": "nudge_bounded",
        "route_kind": "synthetic",
        "semantics_version": "wave1-statechart-v1",
        "skill_sha256": skill_sha256,
        "workflow_id": f"builtin/{label}",
    }
    plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    lock_doc = {
        "workflow_plan_digest": plan_digest,
        "skill_sha256": skill_sha256,
        "plan_body": plan_body,
    }
    lock_bytes = canonical_json_bytes(lock_doc)
    return plan_digest, skill_bytes, skill_sha256, lock_bytes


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

        with self.assertRaises(WorkflowStoreError) as nul_ctx:
            assert_trusted_dir(Path(f"{self.state_dir}\x00evil"))
        self.assertEqual(nul_ctx.exception.code, "INVALID_PATH")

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
        with self.assertRaises(WorkflowStoreError):
            unlink_nofollow(dangling_parent / "child", "target.txt")

        file_parent = self.root / "file-parent"
        file_parent.write_bytes(b"not-a-dir")
        with self.assertRaises(WorkflowStoreError):
            unlink_nofollow(file_parent / "child", "target.txt")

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
        plan_digest, skill_bytes, skill_sha256, _ = _make_plan_fixture("hygiene")
        other_sha = "f" * 64
        valid_body = {
            "autonomy": "nudge_bounded",
            "route_kind": "synthetic",
            "semantics_version": "wave1-statechart-v1",
            "skill_sha256": skill_sha256,
            "workflow_id": "builtin/hygiene",
        }
        body_bad_skill = dict(valid_body, skill_sha256=other_sha)
        bad_skill_plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, body_bad_skill)

        cases: list[tuple[str, bytes, str]] = [
            # Missing / mismatched top-level workflow_plan_digest
            (plan_digest, canonical_json_bytes({"skill_sha256": skill_sha256, "plan_body": valid_body}), ERR_PLAN_DIGEST_MISMATCH),
            (plan_digest, canonical_json_bytes({"workflow_plan_digest": other_sha, "skill_sha256": skill_sha256, "plan_body": valid_body}), ERR_PLAN_DIGEST_MISMATCH),
            # Missing / mismatched top-level skill_sha256
            (plan_digest, canonical_json_bytes({"workflow_plan_digest": plan_digest, "plan_body": valid_body}), "STAGED_SKILL_SHA256_MISMATCH"),
            (plan_digest, canonical_json_bytes({"workflow_plan_digest": plan_digest, "skill_sha256": other_sha, "plan_body": valid_body}), "STAGED_SKILL_SHA256_MISMATCH"),
            # Mismatched plan_body["skill_sha256"]
            (bad_skill_plan_digest, canonical_json_bytes({"workflow_plan_digest": bad_skill_plan_digest, "skill_sha256": skill_sha256, "plan_body": body_bad_skill}), "STAGED_SKILL_SHA256_MISMATCH"),
            # Non-dict plan_body
            (plan_digest, canonical_json_bytes({"workflow_plan_digest": plan_digest, "skill_sha256": skill_sha256, "plan_body": ["not-a-dict"]}), "INVALID_LOCK_JSON"),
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

    def test_symlink_attacks_rejected_at_every_level(self) -> None:
        plan_digest, skill_bytes, skill_sha256, lock_bytes = _make_plan_fixture()

        sym_state = self.root / "sym-state"
        os.symlink(self.state_dir, sym_state)
        with self.assertRaises(WorkflowStoreError):
            WorkflowStagingManager(sym_state).materialize_and_verify(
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


if __name__ == "__main__":
    unittest.main()
