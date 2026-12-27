"""Check exact native build staging without executing an artifact."""

import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from oc_google import native_artifacts


class NativeBuildStagingTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.source = root / "source"
        self.output = root / "destination"
        self.source.mkdir(mode=0o700)
        self.output.mkdir(mode=0o700)
        self.files = {"agy_acp_server.par": b"synthetic native", "localharness_external": b"synthetic companion"}
        for name, data in self.files.items():
            (self.source / name).write_bytes(data)
        pins = {name: (len(data), hashlib.sha256(data).hexdigest()) for name, data in self.files.items()}
        self.enterContext(patch.object(native_artifacts, "_PINNED", pins))

    def test_stages_both_pins_and_returns_stable_build_identity(self):
        result = native_artifacts.stage_standalone(self.source, self.output)
        self.assertEqual(result.entrypoint, self.output / "agy_acp_server.par")
        self.assertRegex(result.digest, r"^[0-9a-f]{64}$")
        for name, data in self.files.items():
            staged = self.output / name
            self.assertEqual(staged.read_bytes(), data)
            self.assertEqual(staged.stat().st_mode & 0o777, 0o500)
        second = self.output.parent / "second"
        second.mkdir(mode=0o700)
        self.assertEqual(native_artifacts.stage_standalone(self.source, second).digest, result.digest)

    def test_wrong_same_length_companion_cannot_qualify_the_build(self):
        (self.source / "localharness_external").write_bytes(b"x" * len(self.files["localharness_external"]))
        with self.assertRaisesRegex(native_artifacts.NativeArtifactError, "did not match"):
            native_artifacts.stage_standalone(self.source, self.output)

    def test_symlink_and_group_writable_members_are_refused(self):
        artifact = self.source / "agy_acp_server.par"
        artifact.chmod(0o620)
        with self.assertRaises(native_artifacts.NativeArtifactError):
            native_artifacts.stage_standalone(self.source, self.output)
        artifact.unlink()
        artifact.symlink_to(self.source / "localharness_external")
        with self.assertRaises(native_artifacts.NativeArtifactError):
            native_artifacts.stage_standalone(self.source, self.output)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_refuses_populated_or_symlink_staging_without_overwrite(self):
        existing = self.output / "agy_acp_server.par"
        existing.write_bytes(b"leave alone")
        with self.assertRaises(native_artifacts.NativeArtifactError):
            native_artifacts.stage_standalone(self.source, self.output)
        linked = self.output.parent / "alias"
        linked.symlink_to(self.output, target_is_directory=True)
        with self.assertRaises(native_artifacts.NativeArtifactError):
            native_artifacts.stage_standalone(self.source, linked)
        self.assertEqual(existing.read_bytes(), b"leave alone")

    def test_source_check_opens_both_members_without_reading_and_refuses_a_missing_one(self):
        source = os.open(self.source, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, source)
        native_artifacts.verify_standalone_source(source)
        (self.source / "localharness_external").unlink()
        with self.assertRaisesRegex(native_artifacts.NativeArtifactError, "unavailable"):
            native_artifacts.verify_standalone_source(source)

    def test_a_member_truncated_after_it_is_opened_is_refused(self):
        opened = native_artifacts._open_member

        def open_then_truncate(source, name, size):
            result = opened(source, name, size)
            (self.source / name).write_bytes(b"")
            return result

        with patch.object(native_artifacts, "_open_member", side_effect=open_then_truncate), \
                self.assertRaisesRegex(native_artifacts.NativeArtifactError, "changed during staging"):
            native_artifacts.stage_standalone(self.source, self.output)

    def test_a_staging_directory_replaced_during_the_copy_is_refused(self):
        copied = native_artifacts._copy_member

        def copy_then_replace(source, destination, name, size, digest):
            copied(source, destination, name, size, digest)
            if name == "localharness_external":
                self.output.rename(self.output.with_name("moved"))
                self.output.mkdir(mode=0o700)

        with patch.object(native_artifacts, "_copy_member", side_effect=copy_then_replace), \
                self.assertRaisesRegex(native_artifacts.NativeArtifactError, "directory changed"):
            native_artifacts.stage_standalone(self.source, self.output)

    def test_os_errors_during_member_open_source_check_and_staging_are_handled(self):
        with self.assertRaises(OSError):
            native_artifacts._open_member_fd(-1, "agy_acp_server.par")
        with self.assertRaisesRegex(native_artifacts.NativeArtifactError, "unavailable"):
            native_artifacts.verify_standalone_source(-1)
        with self.assertRaisesRegex(native_artifacts.NativeArtifactError, "unavailable"):
            native_artifacts.stage_standalone(self.source / "missing", self.output)


class VerifiedBuildStoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.source = root / "source"
        self.store = root / "verified-builds"
        self.source.mkdir(mode=0o700)
        self.store.mkdir(mode=0o700)
        self.blobs = {
            "agy_acp_server.par": b"fake-par-binary",
            "localharness_external": b"fake-harness-binary",
        }
        self.pinned = {
            name: (len(data), hashlib.sha256(data).hexdigest())
            for name, data in self.blobs.items()
        }
        for name, data in self.blobs.items():
            path = self.source / name
            path.write_bytes(data)
            path.chmod(0o500)
        self.patcher = patch.object(native_artifacts, "_PINNED", self.pinned)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def test_ensure_verified_build_stages_ro_pair_only_reuses_and_prunes_obsolete_digests(self):
        import stat

        obsolete = self.store / ("0" * 64)
        obsolete.mkdir(mode=0o700)
        (obsolete / "agy_acp_server.par").write_bytes(b"old")
        obsolete.chmod(0o500)
        partial = self.store / ".staging-deadbeef"
        partial.mkdir(mode=0o700)
        (partial / "partial").write_bytes(b"half")

        staged = native_artifacts.ensure_verified_build(self.source, self.store, min_free_mib=1)
        expected_dir = self.store / native_artifacts.pinned_build_digest()
        self.assertEqual(staged.entrypoint, expected_dir / "agy_acp_server.par")
        self.assertEqual(stat.S_IMODE(expected_dir.lstat().st_mode), 0o500)
        # Condition 2: ONLY the vendor pair lives inside verified-builds/<digest>/ (never metadata-proxy.py!).
        self.assertEqual(sorted(p.name for p in expected_dir.iterdir()), sorted(self.blobs))
        self.assertFalse(obsolete.exists())
        self.assertFalse(partial.exists())

        # Second call verifies SHA-256 in place without copying again.
        with patch.object(native_artifacts, "_copy_member", side_effect=AssertionError("should not copy")):
            reused = native_artifacts.ensure_verified_build(self.source, self.store, min_free_mib=1)
        self.assertEqual(reused, staged)

    def test_pruning_sees_a_stage_left_while_waiting_for_the_store_lock(self):
        abandoned = self.store / ".staging-abandoned"
        opened, flock, listdir = os.open, native_artifacts.fcntl.flock, os.listdir
        stale = set()
        locked = False

        def remember_open(path, flags, *args, **kwargs):
            fd = opened(path, flags, *args, **kwargs)
            stale.discard(fd)
            if flags & os.O_DIRECTORY and not locked:
                stale.add(fd)
            return fd

        def acquire(fd, operation):
            nonlocal locked
            abandoned.mkdir(mode=0o700)
            flock(fd, operation)
            locked = True

        def listing(fd):
            return [] if fd in stale else listdir(fd)

        with patch.object(os, "open", remember_open), patch.object(os, "listdir", listing), \
                patch.object(native_artifacts.fcntl, "flock", acquire):
            native_artifacts.ensure_verified_build(self.source, self.store, min_free_mib=1)
        self.assertTrue(locked)
        self.assertFalse(abandoned.exists())

    def test_fresh_listing_refuses_a_different_directory_and_closes_only_the_reopen(self):
        store = os.open(self.store, native_artifacts._DIRECTORY)
        self.addCleanup(os.close, store)
        opened = os.open
        scans = []

        def redirect(path, flags, *, dir_fd):
            self.assertEqual((path, flags, dir_fd), (".", native_artifacts._DIRECTORY, store))
            scans.append(opened(self.source, flags))
            return scans[-1]

        with patch.object(os, "open", redirect), self.assertRaisesRegex(OSError, "Directory changed"):
            native_artifacts._prune_store_entries(store, native_artifacts.pinned_build_digest())
        with self.assertRaises(OSError):
            os.fstat(scans[0])
        self.assertTrue(os.path.samestat(os.fstat(store), self.store.stat()))

    def test_ensure_verified_build_checks_free_space_and_cleans_partial_on_error(self):
        with self.assertRaisesRegex(native_artifacts.NativeArtifactError, "Insufficient free space"):
            native_artifacts.ensure_verified_build(self.source, self.store, min_free_mib=10**9)

        def fail_copy(source, destination, name, size, digest):
            (Path(os.path.join(self.store, ".staging-check")) if False else None)
            raise native_artifacts.NativeArtifactError("boom")

        with patch.object(native_artifacts, "_copy_member", side_effect=fail_copy), \
                self.assertRaisesRegex(native_artifacts.NativeArtifactError, "boom"):
            native_artifacts.ensure_verified_build(self.source, self.store, min_free_mib=1)
        self.assertEqual([p.name for p in self.store.iterdir() if p.name.startswith(".staging-")], [])

    def test_scan_verified_builds_reports_stale_staging_and_obsolete_digests(self):
        obsolete = self.store / ("1" * 64)
        obsolete.mkdir(mode=0o500)
        stale = self.store / ".staging-abcdef"
        stale.mkdir(mode=0o700)
        report = native_artifacts.scan_verified_builds(self.store)
        self.assertEqual(report.obsolete_digests, ("1" * 64,))
        self.assertEqual(report.stale_staging, (".staging-abcdef",))

    def test_verified_build_store_safety_refusal_edges(self):
        from types import SimpleNamespace

        store_fd = os.open(self.store, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, store_fd)

        # _rmtree_owned_fd refuses non-owned directory
        sub = self.store / "other-owned"
        sub.mkdir(mode=0o700)
        with (
            patch.object(
                native_artifacts.os,
                "fstat",
                return_value=SimpleNamespace(st_uid=os.geteuid() + 1, st_mode=0o040700),
            ),
            self.assertRaisesRegex(native_artifacts.NativeArtifactError, "non-owned"),
        ):
            native_artifacts._rmtree_owned_fd(store_fd, "other-owned")
        sub.rmdir()

        # _verify_stored_member: OSError on open and bad mode/size
        self.assertFalse(native_artifacts._verify_stored_member(store_fd, "missing-member", 1, "0" * 64))
        bad_member = self.store / "bad-member"
        bad_member.write_bytes(b"hello")
        bad_member.chmod(0o600)
        self.assertFalse(native_artifacts._verify_stored_member(store_fd, "bad-member", 5, hashlib.sha256(b"hello").hexdigest()))
        bad_member.unlink()

        # _verify_existing_build: bad dir mode and wrong member set
        digest = native_artifacts.pinned_build_digest()
        bad_build = self.store / digest
        bad_build.mkdir(mode=0o700)
        self.assertFalse(native_artifacts._verify_existing_build(store_fd, digest))
        bad_build.chmod(0o500)
        self.assertFalse(native_artifacts._verify_existing_build(store_fd, digest))
        bad_build.chmod(0o700)
        bad_build.rmdir()

        # _prune_store_entries ignores unrelated entries and non-dir .staging-* files
        (self.store / "unrelated.txt").write_text("keep", encoding="ascii")
        (self.store / ".staging-file").write_text("file", encoding="ascii")
        native_artifacts._prune_store_entries(store_fd, digest)
        self.assertTrue((self.store / "unrelated.txt").exists())
        self.assertTrue((self.store / ".staging-file").exists())
        (self.store / "unrelated.txt").unlink()
        (self.store / ".staging-file").unlink()

        # _stage_verified_pair swallows cleanup OSError when failing
        src_fd = os.open(self.source, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, src_fd)
        with (
            patch.object(native_artifacts, "_copy_member", side_effect=native_artifacts.NativeArtifactError("boom")),
            patch.object(native_artifacts, "_rmtree_owned_fd", side_effect=OSError("cleanup err")),
            self.assertRaisesRegex(native_artifacts.NativeArtifactError, "boom"),
        ):
            native_artifacts._stage_verified_pair(src_fd, store_fd, digest)
        for leftover in self.store.glob(".staging-*"):
            leftover.rmdir()

        # ensure_verified_build: non-canonical symlink store, non-0700 store, and missing store OSError
        alias = self.store.parent / "store-alias"
        alias.symlink_to(self.store, target_is_directory=True)
        with self.assertRaisesRegex(native_artifacts.NativeArtifactError, "not canonical"):
            native_artifacts.ensure_verified_build(self.source, alias, min_free_mib=1)
        self.store.chmod(0o755)
        try:
            with self.assertRaisesRegex(native_artifacts.NativeArtifactError, "not private"):
                native_artifacts.ensure_verified_build(self.source, self.store, min_free_mib=1)
        finally:
            self.store.chmod(0o700)
        with self.assertRaisesRegex(native_artifacts.NativeArtifactError, "unavailable"):
            native_artifacts.ensure_verified_build(self.source, self.store.parent / "no-such-store", min_free_mib=1)
