"""Check stage finalization using synthetic local files only."""

from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import peer_acquisition_stage as stage
from peer_acquisition_commands import GuestPaths
import peer_image_archive as image_archive
from test_peer_image_archive import _fixture, _json


@contextmanager
def _synthetic_stage():
    raw, source = _fixture()
    with tempfile.TemporaryDirectory(prefix="oc-peer-stage-") as temporary:
        parent = Path(temporary)
        root = parent / "stage"
        root.mkdir(mode=0o700)
        archive = root / "image.tar"
        archive.write_bytes(raw)
        archive.chmod(0o600)
        yield archive, raw, _json(source)


_SOURCE = (33001, 33101)
_STAT_FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")


def _paths(archive):
    return GuestPaths("/usr/bin/podman", "/var/tmp/acq/home", "/var/tmp/acq/run", "/var/tmp/acq/tmp",
                      "/var/tmp/acq/auth.json", str(archive))


@contextmanager
def _simulated_root_custody(archive):
    """Exact owned temp files with a synthetic UID/GID and fchown readback."""
    actual_stat, actual_fstat = os.stat, os.fstat
    files = archive.stat().st_ino, archive.parent.stat().st_ino
    owners = {inode: (*_SOURCE, 0) for inode in files}
    fd = os.open(archive.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        pin = actual_fstat(fd)

        def with_owners(info):
            uid, gid, ctime_delta = owners.get(info.st_ino, (0, 0, 0))
            result = {name: getattr(info, name) for name in _STAT_FIELDS}
            result.update(st_uid=uid, st_gid=gid)
            result["st_ctime_ns"] += ctime_delta
            return SimpleNamespace(**result)

        def transfer(descriptor, uid, gid):
            info = actual_fstat(descriptor)
            _, _, ctime_delta = owners[info.st_ino]
            owners[info.st_ino] = (uid, gid, ctime_delta + 100)

        with (patch.object(stage.os, "getresuid", return_value=(0, 0, 0)),
              patch.object(stage.os, "getresgid", return_value=(0, 0, 0)),
              patch.object(stage.os, "geteuid", return_value=0),
              patch.object(stage.os, "stat", side_effect=lambda *a, **k: with_owners(actual_stat(*a, **k))),
              patch.object(stage.os, "fstat", side_effect=lambda held: with_owners(actual_fstat(held))),
              patch.object(stage.os, "fchown", side_effect=transfer) as chown,
              patch.object(stage.time, "monotonic", return_value=10) as clock):
            yield SimpleNamespace(fd=fd, pin=pin, files=files, owners=owners, chown=chown, transfer=transfer,
                                  clock=clock, actual_fstat=actual_fstat)
    finally:
        os.close(fd)


def _guest_finalize(archive, receipt, custody, **overrides):
    pins = {
        "stage_fd": custody.fd, "stage_dev": custody.pin.st_dev, "stage_ino": custody.pin.st_ino,
        "source_uid": _SOURCE[0], "source_gid": _SOURCE[1], "deadline": 20,
    } | overrides
    return stage.finalize_guest_stage(_paths(archive), receipt, hashlib.sha256(receipt).hexdigest(), **pins)


class GuestStageHandoffTests(unittest.TestCase):
    def assert_no_receipts(self, archive):
        self.assertFalse(os.path.lexists(archive.with_name(stage.SOURCE_RECEIPT_NAME)))
        self.assertFalse(os.path.lexists(archive.with_name(stage.EXPORT_RECEIPT_NAME)))

    def test_handoff_preserves_default_rule_and_finalizes_root_owned_exact_archive(self):
        with _synthetic_stage() as (archive, raw, receipt), _simulated_root_custody(archive) as custody:
            with self.assertRaises(stage.StageError):
                stage.finalize_stage(str(archive), receipt)
            self.assert_no_receipts(archive)
            effects = []

            def record_transfer(fd, uid, gid):
                effects.append((custody.actual_fstat(fd).st_ino, fd, uid, gid))
                custody.transfer(fd, uid, gid)

            custody.chown.side_effect = record_transfer
            result = _guest_finalize(archive, receipt, custody)
            self.assertEqual([effect[0] for effect in effects], list(custody.files))
            self.assertEqual([effect[2:] for effect in effects], [(0, 0), (0, 0)])
            self.assertEqual(effects[1][1], custody.fd)
            self.assertEqual(custody.actual_fstat(custody.fd).st_ino, custody.pin.st_ino)
            self.assertEqual(result.archive_sha256, hashlib.sha256(raw).hexdigest())
            self.assertEqual(archive.with_name(stage.SOURCE_RECEIPT_NAME).read_bytes(), receipt)
            self.assertEqual(archive.with_name(stage.EXPORT_RECEIPT_NAME).read_bytes(), result.export_receipt)

    def test_invalid_pins_source_receipt_and_inventory_make_no_ownership_change(self):
        with _synthetic_stage() as (archive, _, receipt), _simulated_root_custody(archive) as custody:
            for override in ({"stage_ino": custody.pin.st_ino + 1}, {"source_gid": _SOURCE[1] + 1},
                             {"deadline": 10}):
                with self.subTest(pins=override), self.assertRaises(stage.StageError):
                    _guest_finalize(archive, receipt, custody, **override)
            paths = _paths(archive)
            with self.assertRaisesRegex(stage.StageError, "source receipt pin"):
                stage.finalize_guest_stage(
                    paths, receipt, "0" * 64, stage_fd=custody.fd, stage_dev=custody.pin.st_dev,
                    stage_ino=custody.pin.st_ino, source_uid=_SOURCE[0], source_gid=_SOURCE[1], deadline=20,
                )
            extra = archive.with_name("unexpected")
            extra.touch()
            with self.assertRaisesRegex(stage.StageError, "inventory"):
                _guest_finalize(archive, receipt, custody)
            extra.unlink()
            with (patch.object(stage.os, "getresuid", return_value=(0, 0, _SOURCE[0])),
                  self.assertRaisesRegex(stage.StageError, "root supervisor")):
                _guest_finalize(archive, receipt, custody)
            custody.chown.assert_not_called()
            self.assert_no_receipts(archive)

    def test_links_and_linked_parent_are_refused_before_transfer(self):
        with _synthetic_stage() as (archive, _, receipt):
            link = archive.parent.parent / "linked-stage"
            link.symlink_to(archive.parent, target_is_directory=True)
            with _simulated_root_custody(archive) as custody:
                with self.assertRaises(stage.StageError):
                    _guest_finalize(link / archive.name, receipt, custody)
                hardlink = archive.parent.parent / "extra-archive"
                os.link(archive, hardlink)
                with self.assertRaisesRegex(stage.StageError, "single-link 0600"):
                    _guest_finalize(archive, receipt, custody)
                hardlink.unlink()
                archive.rename(hardlink)
                archive.symlink_to(hardlink)
                with self.assertRaisesRegex(stage.StageError, "single-link 0600"):
                    _guest_finalize(archive, receipt, custody)
                custody.chown.assert_not_called()
                self.assert_no_receipts(archive)

    def test_partial_transfer_is_terminal_with_no_receipts_or_followup_transfer(self):
        with _synthetic_stage() as (archive, _, receipt), _simulated_root_custody(archive) as custody:
            def fail_directory(fd, uid, gid):
                if fd == custody.fd:
                    raise OSError(errno.EPERM, "simulated directory refusal")
                custody.transfer(fd, uid, gid)

            custody.chown.side_effect = fail_directory
            with (patch.object(stage, "_finalize") as finalize, self.assertRaises(stage.StageError)):
                _guest_finalize(archive, receipt, custody)
            finalize.assert_not_called()
            with self.assertRaisesRegex(stage.StageError, "single-link 0600"):
                _guest_finalize(archive, receipt, custody)
            self.assertEqual(custody.chown.call_count, 2)
            self.assertEqual(custody.owners[custody.files[0]][:2], (0, 0))
            self.assertEqual(custody.owners[custody.files[1]][:2], _SOURCE)
            self.assert_no_receipts(archive)

    def test_deadline_or_same_byte_archive_replacement_after_file_transfer_refuses_directory(self):
        for change in ("deadline", "archive"):
            with (
                self.subTest(change=change),
                _synthetic_stage() as (archive, raw, receipt),
                _simulated_root_custody(archive) as custody,
            ):
                def transfer_then_change(
                    fd, uid, gid, *, custody=custody, change=change, archive=archive, raw=raw
                ):
                    custody.transfer(fd, uid, gid)
                    if change == "deadline":
                        custody.clock.return_value = 20
                    else:
                        archive.rename(archive.parent.parent / "old-archive")
                        archive.write_bytes(raw)
                        archive.chmod(0o600)

                custody.chown.side_effect = transfer_then_change
                with (patch.object(stage, "_finalize") as finalize, self.assertRaises(stage.StageError)):
                    _guest_finalize(archive, receipt, custody)
                custody.chown.assert_called_once()
                finalize.assert_not_called()
                self.assert_no_receipts(archive)

    def test_same_byte_stage_replacement_after_stage_transfer_is_refused(self):
        with _synthetic_stage() as (archive, raw, receipt), _simulated_root_custody(archive) as custody:
            def replace_directory_after_transfer(fd, uid, gid):
                custody.transfer(fd, uid, gid)
                if fd == custody.fd:
                    archive.parent.rename(archive.parent.with_name("old-stage"))
                    archive.parent.mkdir(mode=0o700)
                    archive.write_bytes(raw)
                    archive.chmod(0o600)

            custody.chown.side_effect = replace_directory_after_transfer
            with (patch.object(stage, "_finalize") as finalize,
                  self.assertRaisesRegex(stage.StageError, "stage identity")):
                _guest_finalize(archive, receipt, custody)
            finalize.assert_not_called()
            self.assertEqual(custody.chown.call_count, 2)
            self.assert_no_receipts(archive)

    def test_late_visible_stage_switch_never_publishes_in_the_substitute(self):
        with _synthetic_stage() as (archive, raw, receipt), _simulated_root_custody(archive) as custody:
            prior = archive.parent.with_name("prior-stage")
            check_held = stage._check_held_archive
            check_deadline = stage._check_handoff_deadline
            after_readback = switched = False

            def mark_exact_readback(*args):
                nonlocal after_readback
                check_held(*args)
                if custody.owners[custody.files[1]][:2] == (0, 0):
                    after_readback = True

            def switch_at_final_handoff(deadline):
                nonlocal switched
                check_deadline(deadline)
                if after_readback and not switched:
                    archive.parent.rename(prior)
                    archive.parent.mkdir(mode=0o700)
                    archive.write_bytes(raw)
                    archive.chmod(0o600)
                    switched = True

            with (patch.object(stage, "_check_held_archive", side_effect=mark_exact_readback),
                  patch.object(stage, "_check_handoff_deadline", side_effect=switch_at_final_handoff),
                  patch.object(stage, "_hash_fd", wraps=stage._hash_fd) as hash_fd,
                  self.assertRaises(stage.StageError)):
                _guest_finalize(archive, receipt, custody)
            self.assertTrue(switched)
            self.assertEqual(custody.chown.call_count, 2)
            self.assert_no_receipts(archive)
            self.assert_no_receipts(prior / archive.name)
            hash_fd.assert_not_called()


class StageTests(unittest.TestCase):
    def assert_receipts_absent(self, archive):
        for name in (stage.SOURCE_RECEIPT_NAME, stage.EXPORT_RECEIPT_NAME):
            self.assertFalse(os.path.lexists(archive.with_name(name)))

    def test_verifies_and_publishes_exact_receipts_and_pins(self):
        with _synthetic_stage() as (archive, raw, source_receipt):
            result = stage.finalize_stage(str(archive), source_receipt)
            self.assertEqual(result.archive_size, len(raw))
            self.assertEqual(result.archive_sha256, hashlib.sha256(raw).hexdigest())
            source = archive.with_name(stage.SOURCE_RECEIPT_NAME)
            export = archive.with_name(stage.EXPORT_RECEIPT_NAME)
            self.assertEqual(source.read_bytes(), source_receipt)
            self.assertEqual(result.export_receipt, export.read_bytes())
            report = json.loads(result.export_receipt)
            self.assertEqual(export.read_bytes(), _json(report))
            self.assertEqual(report["archive_sha256"], result.archive_sha256)
            self.assertEqual(report["archive_size"], result.archive_size)
            self.assertEqual(report["source_receipt_sha256"], result.source_receipt_sha256)
            self.assertEqual(result.source_receipt_sha256, hashlib.sha256(source_receipt).hexdigest())
            self.assertEqual(result.export_receipt_sha256, hashlib.sha256(export.read_bytes()).hexdigest())
            for path in (source, export):
                metadata = path.lstat()
                self.assertTrue(stat.S_ISREG(metadata.st_mode))
                self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o600)
                self.assertEqual(metadata.st_uid, os.geteuid())
                self.assertEqual(metadata.st_nlink, 1)

    def test_rejects_noncanonical_or_unbound_source_without_publication(self):
        with _synthetic_stage() as (archive, _, source_receipt):
            wrong = json.loads(source_receipt)
            wrong["image_id"] = "0" * 64
            for invalid in (source_receipt + b"\n", _json(wrong), b'{"x":1,"x":1}'):
                with self.subTest(invalid=invalid), self.assertRaises(stage.StageError):
                    stage.finalize_stage(str(archive), invalid)
                self.assert_receipts_absent(archive)

    def test_invalid_archive_and_archive_size_fail_before_publication(self):
        with _synthetic_stage() as (archive, raw, source_receipt):
            with (
                patch.object(stage, "_MAX_ARCHIVE", len(raw) - 1),
                self.assertRaisesRegex(stage.StageError, "archive exceeds"),
            ):
                stage.finalize_stage(str(archive), source_receipt)
            archive.write_bytes(b"invalid OCI archive")
            with self.assertRaises(stage.StageError):
                stage.finalize_stage(str(archive), source_receipt)
            self.assert_receipts_absent(archive)

    def test_rejects_unsafe_archive_and_stage_paths(self):
        with _synthetic_stage() as (archive, _, source_receipt):
            root = archive.parent
            other = root / "second-link.tar"
            os.link(archive, other)
            with self.assertRaisesRegex(stage.StageError, "single-link 0600"):
                stage.finalize_stage(str(archive), source_receipt)
            other.unlink()
            symlink = root / "alias.tar"
            symlink.symlink_to(archive.name)
            unsafe_parent = root.parent / "linked-stage"
            unsafe_parent.symlink_to(root.name, target_is_directory=True)
            for path in (symlink, unsafe_parent / archive.name):
                with self.subTest(path=path), self.assertRaises(stage.StageError):
                    stage.finalize_stage(str(path), source_receipt)
            archive.chmod(0o644)
            with self.assertRaisesRegex(stage.StageError, "single-link 0600"):
                stage.finalize_stage(str(archive), source_receipt)
            archive.chmod(0o600)
            root.chmod(0o755)
            with self.assertRaises(stage.StageError):
                stage.finalize_stage(str(archive), source_receipt)
            self.assert_receipts_absent(archive)

    def test_existing_receipt_is_not_followed_or_replaced(self):
        with _synthetic_stage() as (archive, _, source_receipt):
            target = archive.parent.parent / "outside"
            target.write_bytes(b"untouched")
            destination = archive.with_name(stage.EXPORT_RECEIPT_NAME)
            destination.symlink_to(target)
            with self.assertRaisesRegex(stage.StageError, "Receipt already exists"):
                stage.finalize_stage(str(archive), source_receipt)
            self.assertTrue(destination.is_symlink())
            self.assertEqual(target.read_bytes(), b"untouched")
            self.assertFalse(archive.with_name(stage.SOURCE_RECEIPT_NAME).exists())

    def test_verifier_success_does_not_accept_same_byte_archive_or_stage_replacement(self):
        verify = stage.verify_archive
        for replace_stage in (False, True):
            with self.subTest(replace_stage=replace_stage), _synthetic_stage() as fixture:
                archive, raw, source_receipt = fixture

                def verify_then_replace(
                    *args, replace_stage=replace_stage, archive=archive, raw=raw, **kwargs
                ):
                    report = verify(*args, **kwargs)
                    if replace_stage:
                        archive.parent.rename(archive.parent.with_name("prior-stage"))
                        archive.parent.mkdir(mode=0o700)
                    else:
                        archive.rename(archive.with_name("prior-archive.tar"))
                    archive.write_bytes(raw)
                    archive.chmod(0o600)
                    return report

                with (
                    patch.object(stage, "verify_archive", side_effect=verify_then_replace),
                    self.assertRaisesRegex(stage.StageError, "changed during finalization"),
                ):
                    stage.finalize_stage(str(archive), source_receipt)
                self.assert_receipts_absent(archive)

    def test_partial_export_publication_is_preserved_for_inspection(self):
        write = os.write
        prefix = b'{"archive_sha256'
        with _synthetic_stage() as (archive, raw, source_receipt):
            export_fd = None

            def fail_export_after_prefix(fd, data):
                nonlocal export_fd
                if bytes(data).startswith(prefix):
                    export_fd = fd
                    return write(fd, data[:len(prefix)])
                if fd == export_fd:
                    raise OSError(errno.ENOSPC, "synthetic disk full")
                return write(fd, data)

            with (
                patch.object(stage.os, "write", side_effect=fail_export_after_prefix),
                self.assertRaises(stage.StageError),
            ):
                stage.finalize_stage(str(archive), source_receipt)
            source = archive.with_name(stage.SOURCE_RECEIPT_NAME)
            export = archive.with_name(stage.EXPORT_RECEIPT_NAME)
            self.assertEqual(source.read_bytes(), source_receipt)
            self.assertEqual(export.read_bytes(), prefix)
            self.assertEqual(archive.read_bytes(), raw)
            with self.assertRaisesRegex(stage.StageError, "Receipt already exists"):
                stage.finalize_stage(str(archive), source_receipt)
            self.assertEqual(export.read_bytes(), prefix)

    def test_interruption_leaves_created_receipt_for_inspection(self):
        with _synthetic_stage() as (archive, _, source_receipt):
            with (
                patch.object(stage.os, "write", side_effect=KeyboardInterrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                stage.finalize_stage(str(archive), source_receipt)
            source = archive.with_name(stage.SOURCE_RECEIPT_NAME)
            self.assertEqual(source.read_bytes(), b"")
            self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o600)
            self.assertFalse(archive.with_name(stage.EXPORT_RECEIPT_NAME).exists())

    def test_interrupt_or_exit_survives_ordinary_close_failures_and_all_closes_run(self):
        for interruption in (KeyboardInterrupt(), SystemExit(42)):
            with self.subTest(interruption=type(interruption)), _synthetic_stage() as fixture:
                self._check_interrupt_survives_close_failures(interruption, fixture)

    def _check_interrupt_survives_close_failures(self, interruption, fixture):
        close = os.close
        archive, _, source_receipt = fixture
        source = archive.with_name(stage.SOURCE_RECEIPT_NAME)
        failed_closes = []
        interrupting = False

        def interrupt_write(*_args):
            nonlocal interrupting
            interrupting = True
            raise interruption

        def close_then_fail(fd):
            identity = os.fstat(fd)
            close(fd)
            if interrupting:
                failed_closes.append(identity.st_ino)
                raise OSError(errno.EIO, "synthetic close failure")

        with (
            patch.object(stage.os, "write", side_effect=interrupt_write),
            patch.object(stage.os, "close", side_effect=close_then_fail),
            self.assertRaises(type(interruption)) as result,
        ):
            stage.finalize_stage(str(archive), source_receipt)
        self.assertIs(result.exception, interruption)
        self.assertEqual(failed_closes, [source.stat().st_ino, archive.stat().st_ino,
                                         archive.parent.stat().st_ino])
        self.assertEqual(len(interruption.__notes__), len(failed_closes))
        self.assertFalse(archive.with_name(stage.EXPORT_RECEIPT_NAME).exists())

    def test_nested_verifier_close_failure_also_preserves_interrupt(self):
        close = os.close
        with _synthetic_stage() as (archive, _, source_receipt):
            interruption = KeyboardInterrupt()
            interrupting = False
            closed = []

            def interrupt_graph(*_args):
                nonlocal interrupting
                interrupting = True
                raise interruption

            def close_then_fail(fd):
                close(fd)
                if interrupting:
                    closed.append(fd)
                    raise OSError(errno.EIO, "synthetic close failure")

            with (
                patch.object(image_archive, "_verify_graph", side_effect=interrupt_graph),
                patch.object(stage.os, "close", side_effect=close_then_fail),
                self.assertRaises(KeyboardInterrupt) as result,
            ):
                stage.finalize_stage(str(archive), source_receipt)
            self.assertIs(result.exception, interruption)
            self.assertEqual(len(closed), 4)
            self.assertEqual(len(set(closed)), len(closed))
            self.assertEqual(len(interruption.__notes__), len(closed))
            self.assert_receipts_absent(archive)

    def test_ordinary_close_failure_refuses_success(self):
        close = os.close
        with _synthetic_stage() as (archive, _, source_receipt):
            export = archive.with_name(stage.EXPORT_RECEIPT_NAME)
            failed = []

            def close_then_fail_export(fd):
                is_export = export.exists() and os.path.samestat(os.fstat(fd), export.stat())
                close(fd)
                if is_export:
                    failed.append(fd)
                    raise OSError(errno.EIO, "synthetic close failure")

            with (
                patch.object(stage.os, "close", side_effect=close_then_fail_export),
                self.assertRaises(stage.StageError) as result,
            ):
                stage.finalize_stage(str(archive), source_receipt)
            self.assertEqual(len(failed), 1)
            self.assertEqual(result.exception.__cause__.errno, errno.EIO)
            self.assertTrue(export.exists())

    def test_directory_transfer_closes_new_owner_once_when_old_close_fails(self):
        open_fd = os.open
        close = os.close
        with _synthetic_stage() as (archive, _, source_receipt):
            opened = []
            closed = []

            def open_and_record(*args, **kwargs):
                fd = open_fd(*args, **kwargs)
                opened.append(fd)
                return fd

            def close_then_fail_first(fd):
                close(fd)
                closed.append(fd)
                if len(closed) == 1:
                    raise OSError(errno.EIO, "synthetic directory close failure")

            with (
                patch.object(stage.os, "open", side_effect=open_and_record),
                patch.object(stage.os, "close", side_effect=close_then_fail_first),
                self.assertRaises(stage.StageError),
            ):
                stage.finalize_stage(str(archive), source_receipt)
            self.assertEqual(len(opened), 2)
            self.assertEqual(closed, opened)
            self.assert_receipts_absent(archive)

    def test_exclusive_create_preserves_receipt_appearing_after_preflight(self):
        verify = stage.verify_archive
        with _synthetic_stage() as (archive, _, source_receipt):
            source = archive.with_name(stage.SOURCE_RECEIPT_NAME)

            def verify_then_create_source(*args, **kwargs):
                report = verify(*args, **kwargs)
                source.write_bytes(b"unexpected existing receipt")
                return report

            with (
                patch.object(stage, "verify_archive", side_effect=verify_then_create_source),
                self.assertRaises(stage.StageError),
            ):
                stage.finalize_stage(str(archive), source_receipt)
            self.assertEqual(source.read_bytes(), b"unexpected existing receipt")
            self.assertFalse(archive.with_name(stage.EXPORT_RECEIPT_NAME).exists())

    def test_same_byte_receipt_replacement_is_rejected_on_final_readback(self):
        sync = os.fsync
        with _synthetic_stage() as (archive, _, source_receipt):
            source = archive.with_name(stage.SOURCE_RECEIPT_NAME)

            def sync_then_replace_source(fd):
                sync(fd)
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    source.rename(source.with_name("prior-source.json"))
                    source.write_bytes(source_receipt)
                    source.chmod(0o600)

            with (
                patch.object(stage.os, "fsync", side_effect=sync_then_replace_source),
                self.assertRaisesRegex(stage.StageError, "stage file changed"),
            ):
                stage.finalize_stage(str(archive), source_receipt)


if __name__ == "__main__":
    unittest.main()
