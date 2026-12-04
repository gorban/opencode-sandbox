"""Synthetic source bundle and private local materialization tests."""

from contextlib import contextmanager
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import peer_guest_bundle as bundles


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _manifest(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def _tar(files, *, file_mode=0o444, form=tarfile.USTAR_FORMAT):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:", format=form) as writer:
        for name, data in files.items():
            header = tarfile.TarInfo(name)
            header.mode = file_mode
            header.size = len(data)
            writer.addfile(header, io.BytesIO(data))
    return output.getvalue()


def _fixture():
    files = {name: f"# offline fixture {index}\n".encode("ascii")
             for index, name in enumerate(bundles.ROLE_SOURCE_NAMES)}
    raw = _tar(files)
    record = {
        "schema": "google-peer-role-source-v1",
        "source_commit": "f" * 40,
        "source_tree": "c" * 40,
        "archive_bytes": len(raw),
        "archive_sha256": _sha(raw),
        "members": {name: {"sha256": _sha(data), "size": len(data)} for name, data in files.items()},
    }
    return files, raw, record


def _pin_archive(record, archive):
    return record | {"archive_bytes": len(archive), "archive_sha256": _sha(archive)}


def _verify(record, archive, **kwargs):
    manifest = _manifest(record)
    return bundles.verify_bundle(manifest, archive, _sha(manifest), **kwargs)


@contextmanager
def _private_destination():
    with tempfile.TemporaryDirectory(prefix="oc-role-bundle-") as temporary:
        parent = Path(temporary)
        stage = parent / "stage"
        stage.mkdir(mode=0o700)
        fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            with patch.object(bundles, "_trusted_uid", side_effect=lambda uid: uid == os.geteuid()):
                yield stage, fd, info
        finally:
            os.close(fd)


def _materialize(fd, info, record, archive):
    manifest = _manifest(record)
    return bundles.materialize_bundle(fd, info.st_dev, info.st_ino, manifest, archive, _sha(manifest))


class BundleVerificationTests(unittest.TestCase):
    def test_verifies_explicit_exact_inventory_and_source_provenance(self):
        files, raw, record = _fixture()
        checked = _verify(record, raw, expected_inventory=bundles.ROLE_SOURCE_NAMES)
        self.assertEqual(tuple(member.name for member in checked.members), tuple(files))
        self.assertEqual({member.name: member.data for member in checked.members}, files)
        self.assertEqual(tuple(member.sha256 for member in checked.members), tuple(map(_sha, files.values())))
        self.assertEqual(checked.archive_size, len(raw))
        self.assertEqual(checked.archive_sha256, _sha(raw))
        self.assertEqual(checked.manifest_sha256, _sha(_manifest(record)))
        self.assertEqual(checked.source_commit, record["source_commit"])
        self.assertEqual(checked.source_tree, record["source_tree"])

    def test_exact_eighteen_member_bundle_requires_the_deny_entry_only(self):
        files, _, record = _fixture()
        self.assertEqual(len(files), 18)
        self.assertIn("peer_deny_entry.py", files)
        for name, include in (("peer_deny_entry.py", False), ("peer_deny_helper.py", True)):
            with self.subTest(name=name):
                members = files | {name: b"# unexpected support\n"} if include else {
                    key: data for key, data in files.items() if key != name
                }
                changed_archive = _tar(members)
                changed_record = _pin_archive(record, changed_archive) | {
                    "members": {key: {"sha256": _sha(data), "size": len(data)} for key, data in members.items()},
                }
                with self.assertRaisesRegex(bundles.BundleError, "member inventory"):
                    _verify(changed_record, changed_archive)

    def test_restating_manifest_pin_cannot_hide_missing_deny_archive_member(self):
        files, _, record = _fixture()
        files.pop("peer_deny_entry.py")
        absence = _tar(files)
        changed_record = _pin_archive(record, absence)
        with self.assertRaisesRegex(bundles.BundleError, "corresponding regular canonical USTAR"):
            _verify(changed_record, absence)

    def test_requires_exact_manifest_pin_canonical_bytes_and_unique_fields(self):
        _, raw, record = _fixture()
        good = _manifest(record)
        wrong = b'{"schema":null,' + good[1:]
        for noncanonical in (good[:-1], b" " + good, wrong, good + b"\n", b"\xff"):
            pin = _sha(noncanonical)
            with self.subTest(length=len(noncanonical)), self.assertRaises(bundles.BundleError):
                bundles.verify_bundle(noncanonical, raw, pin)
        with self.assertRaisesRegex(bundles.BundleError, "manifest pin or size"):
            bundles.verify_bundle(good, raw, "a" * 64)

    def test_rejects_expanding_or_substituting_inventory(self):
        files, raw, record = _fixture()
        with self.assertRaisesRegex(bundles.BundleError, "reviewed role source inventory"):
            _verify(record, raw, expected_inventory=tuple(files) + ("peer_other.py",))
        first, *remaining = files
        substituted = tuple(remaining) + ("peer_other.py",)
        with self.assertRaisesRegex(bundles.BundleError, "reviewed role source inventory"):
            _verify(record, raw, expected_inventory=substituted)
        changed_members = {name: pins for name, pins in record["members"].items() if name != first}
        changed_members["peer_other.py"] = record["members"][first]
        changed = record | {"members": changed_members}
        with self.assertRaisesRegex(bundles.BundleError, "member inventory"):
            _verify(changed, raw)

    def test_checks_outer_digest_and_member_digest_independently(self):
        files, raw, record = _fixture()
        first = next(iter(files))
        changed = bytearray(raw)
        changed[512] ^= 1
        wrong = bytes(changed)
        with self.assertRaisesRegex(bundles.BundleError, "archive pin"):
            _verify(record, wrong)
        changed_record = _pin_archive(record, wrong)
        with self.assertRaisesRegex(bundles.BundleError, "member content"):
            _verify(changed_record, wrong)

        members = dict(record["members"])
        members[first] = members[first] | {"size": bundles._MAX_SOURCE + 1}
        with self.assertRaisesRegex(bundles.BundleError, "member pin"):
            _verify(record | {"members": members}, raw)

    def test_requires_corresponding_regular_ustar_header_and_zero_padding(self):
        files, raw, record = _fixture()
        first = next(iter(files))
        bad_padding = bytearray(raw)
        bad_padding[512 + len(files[first])] = 1
        for malformed in (
            _tar(files, file_mode=0o644), _tar(files, form=tarfile.GNU_FORMAT),
            _tar(dict(reversed(tuple(files.items())))),
            _tar({"/" + first: files[first], **{k: v for k, v in files.items() if k != first}}),
            _tar({**files, "peer_extra.py": b"redundant\n"}),
            bytes(bad_padding), raw[:-1], raw + bytes(512), raw[:-1] + b"x",
        ):
            changed_record = _pin_archive(record, malformed)
            with self.subTest(length=len(malformed)), self.assertRaises(bundles.BundleError):
                _verify(changed_record, malformed)


class BundleMaterializationTests(unittest.TestCase):
    def test_creates_exact_read_only_files_and_keeps_stage_private(self):
        files, archive, record = _fixture()
        with _private_destination() as (stage, fd, info):
            checked = _materialize(fd, info, record, archive)
            self.assertEqual(checked.archive_size, len(archive))
            self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)
            self.assertEqual({path.name for path in stage.iterdir()}, set(files))
            self.assertTrue(os.path.samestat(os.fstat(fd), info))
            for name, expected in files.items():
                destination = stage / name
                metadata = destination.lstat()
                self.assertEqual(destination.read_bytes(), expected)
                self.assertTrue(stat.S_ISREG(metadata.st_mode))
                self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o444)
                self.assertEqual(metadata.st_uid, os.geteuid())
                self.assertEqual(metadata.st_nlink, 1)

    def test_verification_failure_publishes_no_members(self):
        _, archive, record = _fixture()
        with _private_destination() as (stage, fd, info):
            with self.assertRaisesRegex(bundles.BundleError, "archive pin"):
                _materialize(fd, info, record, archive[:-1] + b"x")
            self.assertEqual(list(stage.iterdir()), [])

    def test_refuses_wrong_directory_pin_mode_and_owner(self):
        _, archive, record = _fixture()
        with _private_destination() as (stage, fd, info):
            manifest = _manifest(record)
            pin = _sha(manifest)
            with self.assertRaisesRegex(bundles.BundleError, "root-owned private"):
                bundles.materialize_bundle(fd, info.st_dev, info.st_ino + 1, manifest, archive, pin)
            with (
                patch.object(bundles, "_trusted_uid", return_value=False),
                self.assertRaisesRegex(bundles.BundleError, "root-owned private"),
            ):
                _materialize(fd, info, record, archive)
            stage.chmod(0o755)
            with self.assertRaisesRegex(bundles.BundleError, "root-owned private"):
                _materialize(fd, info, record, archive)
            self.assertEqual(list(stage.iterdir()), [])

    def test_refuses_a_nonfresh_stage_even_if_extra_is_bytecode(self):
        _, archive, record = _fixture()
        with _private_destination() as (stage, fd, info):
            bytecode = stage / "__pycache__"
            bytecode.mkdir()
            with self.assertRaisesRegex(bundles.BundleError, "Unexpected entry"):
                _materialize(fd, info, record, archive)
            self.assertEqual({path.name for path in stage.iterdir()}, {bytecode.name})

    def test_exclusive_creation_does_not_overwrite_late_symlink(self):
        _, archive, record = _fixture()
        open_file = os.open
        name = bundles.ROLE_SOURCE_NAMES[0]
        with _private_destination() as (stage, fd, info):
            external = stage.with_name("existing")
            external.write_bytes(b"unchanged")
            existing = stage / name

            def insert_link_before_open(path, flags, mode, *, dir_fd):
                self.assertEqual(path, name)
                self.assertEqual(dir_fd, fd)
                self.assertTrue(flags & os.O_NOFOLLOW and flags & os.O_EXCL)
                existing.symlink_to(external)
                return open_file(path, flags, mode, dir_fd=dir_fd)

            with (
                patch.object(bundles.os, "open", side_effect=insert_link_before_open),
                self.assertRaisesRegex(bundles.BundleError, "materialization failed"),
            ):
                _materialize(fd, info, record, archive)
            self.assertTrue(existing.is_symlink())
            self.assertEqual(external.read_bytes(), b"unchanged")

    def test_partial_failure_leaves_the_private_stage_for_cleanup(self):
        files, archive, record = _fixture()
        first, second, *_ = files
        write = os.write
        with _private_destination() as (stage, fd, info):
            calls = iter((False, True))

            def write_or_fail(target, raw):
                if next(calls):
                    raise OSError(errno.ENOSPC, "synthetic disk full")
                return write(target, raw)

            with (
                patch.object(bundles.os, "write", side_effect=write_or_fail),
                self.assertRaisesRegex(bundles.BundleError, "materialization failed"),
            ):
                _materialize(fd, info, record, archive)
            self.assertEqual({path.name for path in stage.iterdir()}, {first, second})
            self.assertEqual((stage / first).read_bytes(), files[first])
            self.assertEqual((stage / second).read_bytes(), b"")
            self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)

    def test_final_readback_rejects_same_byte_replacement(self):
        files, archive, record = _fixture()
        fsync = os.fsync
        first = next(iter(files))
        with _private_destination() as (stage, fd, info):
            original = stage / first

            def sync_then_replace(target):
                fsync(target)
                if target == fd:
                    original.rename(stage.with_name("previous"))
                    original.write_bytes(files[first])
                    original.chmod(0o444)

            with (
                patch.object(bundles.os, "fsync", side_effect=sync_then_replace),
                self.assertRaisesRegex(bundles.BundleError, "identity changed before completion"),
            ):
                _materialize(fd, info, record, archive)
            self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()
