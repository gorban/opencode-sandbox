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
