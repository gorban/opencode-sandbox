"""Unprivileged synthetic checks for the pinned source quarantine."""

import contextlib
import errno
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import materialize_source as materializer
import test_verify_source as fixture
import verify_source as source


@unittest.skipIf(os.geteuid() == 0, "requires an unprivileged test account")
class MaterializeTests(unittest.TestCase):
    def setUp(self):
        staged = fixture.SourceTests()
        staged.setUp()
        self.addCleanup(staged.doCleanups)
        self.stage = staged.stage
        self.pin, self.binding = staged.prepare()
        self.driver, self.launcher = staged.driver, staged.launcher
        self.addCleanup(self._scratch().cleanup)

    def _scratch(self):
        directory = tempfile.TemporaryDirectory()
        self.quarantine = Path(directory.name)
        self.tree = self.quarantine / "tree"
        return directory

    def run_copy(self, *, binding=None, quarantine=None):
        return materializer.materialize(
            str(self.stage), self.pin, str(quarantine or self.quarantine),
            binding=self.binding if binding is None else binding,
        )

    def scratch_retry(self):
        retry = self._scratch()
        self.addCleanup(retry.cleanup)

    def test_verified_tree_preserves_content_modes_and_excludes_receipts(self):
        result = self.run_copy()
        driver = self.tree / "tests/claude_picker_guest.py"
        launcher = self.tree / "oc-sandbox"
        self.assertEqual((driver.read_bytes(), launcher.read_bytes()), (self.driver, self.launcher))
        self.assertEqual(stat.S_IMODE(driver.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(launcher.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(driver.parent.stat().st_mode), 0o700)
        self.assertEqual(result["scope"], "source-quarantine-only")
        self.assertEqual(result["members"], 3)
        self.assertEqual(result["tree_identity"]["inode"], self.tree.stat().st_ino)
        self.assertEqual([path.name for path in self.quarantine.iterdir()], ["tree"])
        with self.assertRaises(source.Rejected):
            self.run_copy()

    def test_invalid_archive_precedes_any_output(self):
        archive = self.stage / source.ARCHIVE
        with archive.open("r+b") as stream:
            stream.seek(-1, os.SEEK_END)
            stream.write(b"x")
        with (
            patch.object(os, "mkdir", side_effect=AssertionError("output before validation")),
            self.assertRaisesRegex(source.Rejected, "tar ending"),
        ):
            self.run_copy()
        self.assertEqual(list(self.quarantine.iterdir()), [])

    def test_finite_short_writes_are_completed(self):
        write = os.write

        def short(fd, contents):
            return write(fd, contents[:2])

        with patch.object(os, "write", side_effect=short) as writer:
            result = self.run_copy()
        self.assertGreater(writer.call_count, 2)
        self.assertEqual(result["members"], 3)
        self.assertEqual((self.tree / "oc-sandbox").read_bytes(), self.launcher)

    def test_zero_or_failed_write_leaves_unaccepted_tree(self):
        write = os.write
        for failure in (0, OSError(errno.ENOSPC, "test")):
            with self.subTest(failure=failure):
                self.scratch_retry()
                progress = iter((None, failure))

                def interrupted(fd, contents, progress=progress):
                    outcome = next(progress)
                    if isinstance(outcome, OSError):
                        raise outcome
                    return write(fd, contents[:2]) if outcome is None else outcome

                with (
                    patch.object(os, "write", side_effect=interrupted),
                    self.assertRaises((source.Rejected, OSError)),
                ):
                    self.run_copy()
                self.assertTrue(self.tree.is_dir())
                with self.assertRaises(source.Rejected):
                    self.run_copy()

    def test_misc_wrong_quarantine_paths_leave_data_untouched(self):
        destination = self.quarantine / "elsewhere"
        destination.mkdir(mode=0o700)
        alias = self.quarantine / "alias"
        alias.symlink_to(destination, target_is_directory=True)
        for output in (alias, self.stage, f"{destination}/../elsewhere"):
            with self.subTest(output=output), self.assertRaises((source.Rejected, OSError)):
                self.run_copy(quarantine=output)
        self.assertEqual(list(destination.iterdir()), [])
        destination.chmod(0o755)
        with self.assertRaisesRegex(source.Rejected, "unsafe quarantine metadata"):
            self.run_copy(quarantine=destination)

    def test_inventory_uses_a_fresh_directory_cursor(self):
        (self.quarantine / "entry").touch()
        descriptor = os.open(self.quarantine, source.DIR_FLAGS)
        self.addCleanup(os.close, descriptor)
        with os.scandir(descriptor) as rows:
            self.assertEqual(next(rows).name, "entry")
            self.assertGreater(os.lseek(descriptor, 0, os.SEEK_CUR), 0)
            materializer.require_contents(descriptor, {"entry"})

    def test_mount_mismatch_refuses_before_first_member_write(self):
        real_mount = materializer.mount_id

        def wrong_mount(fdinfo, fd):
            same = real_mount(fdinfo, fd)
            return same + int(stat.S_ISREG(os.fstat(fd).st_mode))

        with (
            patch.object(materializer, "mount_id", side_effect=wrong_mount),
            patch.object(os, "write", side_effect=AssertionError("write on wrong mount")),
            self.assertRaisesRegex(source.Rejected, "mount changed"),
        ):
            self.run_copy()

    def test_reopen_refuses_byte_identical_file_replacement(self):
        verify_tree = materializer.Quarantine.verify_tree

        def replace(instance, directory, relative, children):
            if not relative:
                target = self.tree / "oc-sandbox"
                substitute = self.tree / "replacement"
                substitute.write_bytes(target.read_bytes())
                substitute.chmod(0o700)
                substitute.replace(target)
            return verify_tree(instance, directory, relative, children)

        with (
            patch.object(materializer.Quarantine, "verify_tree", replace),
            self.assertRaisesRegex(source.Rejected, "entry changed"),
        ):
            self.run_copy()

    def test_reopen_refuses_private_directory_mode_and_owner_changes(self):
        verify_tree = materializer.Quarantine.verify_tree

        def downgrade(instance, directory, relative, children):
            if not relative:
                (self.tree / "tests").chmod(0o755)
            return verify_tree(instance, directory, relative, children)

        with (
            patch.object(materializer.Quarantine, "verify_tree", downgrade),
            self.assertRaisesRegex(source.Rejected, "unsafe quarantine metadata"),
        ):
            self.run_copy()
        self.scratch_retry()
        with (
            patch.object(os, "getegid", return_value=os.getegid() + 1),
            self.assertRaisesRegex(source.Rejected, "unsafe quarantine metadata"),
        ):
            self.run_copy()

    def test_late_input_rename_rejects_quarantine_receipt(self):
        populate = materializer.populate

        def move(*args):
            result = populate(*args)
            archive = self.stage / source.ARCHIVE
            original = archive.read_bytes()
            archive.rename(self.stage / "retired")
            archive.write_bytes(original)
            archive.chmod(0o600)
            return result

        with (
            patch.object(materializer, "populate", side_effect=move),
            self.assertRaisesRegex(source.Rejected, "input changed"),
        ):
            self.run_copy()
        self.assertTrue(self.tree.is_dir())

    def test_quarantine_path_replaced_after_verification_refuses_receipt(self):
        populate = materializer.populate
        parked = self.quarantine.with_name(self.quarantine.name + "-parked")

        def move(*args):
            result = populate(*args)
            self.quarantine.rename(parked)
            self.quarantine.mkdir(mode=0o700)
            return result

        with patch.object(materializer, "populate", side_effect=move):
            try:
                with self.assertRaisesRegex(source.Rejected, "entry changed"):
                    self.run_copy()
            finally:
                self.quarantine.rmdir()
                parked.rename(self.quarantine)

    def test_cli_on_write_failure_emits_only_fixed_diagnostic(self):
        output = io.StringIO()
        errors = io.StringIO()
        args = [str(self.stage), self.pin, str(self.quarantine)]
        with (
            patch.object(materializer, "materialize", side_effect=OSError(errno.EIO, "private input")),
            contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors),
        ):
            self.assertEqual(materializer.main(args), 1)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(errors.getvalue(), "Source materialization rejected.\n")
