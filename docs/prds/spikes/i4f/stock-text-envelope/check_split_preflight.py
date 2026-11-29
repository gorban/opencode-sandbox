"""Fixture-only tests for the offline verifier."""

from dataclasses import FrozenInstanceError
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import split_preflight as preflight


UTC_DAY = date(2040, 2, 9)
FIXTURE_PATHS = (
    "source.tar",
    "fixture/WALKTHROUGH.md",
    "fixture/capture.py",
    "fixture/check_capture.py",
    "stock/opencode",
    "stock/lib/ld-musl-x86_64.so.1",
    "stock/lib/libstdc++.so.6",
    "stock/lib/libgcc_s.so.1",
)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class PreflightTests(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.stage = Path(scratch)
        self.directory = os.open(self.stage, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.directory)
        self.manifest = self.stage / "split-manifest.json"
        self.files = {}
        for name in FIXTURE_PATHS:
            path = self.stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            data = f"inert preflight fixture for {name}\n".encode()
            path.write_bytes(data)
            self.files[name] = {"size": len(data), "sha256": sha256(data)}
        self.fields = {"version": 1, "utc_day": UTC_DAY.isoformat(), "files": self.files}
        self.clock = self.enterContext(patch.object(preflight, "datetime"))
        self.clock.now.return_value = datetime(2040, 2, 9, 23, 59, tzinfo=timezone.utc)

    def pin(self, raw=None):
        if raw is None:
            raw = json.dumps(self.fields, indent=2).encode() + b"\n"
        self.manifest.write_bytes(raw)
        return sha256(raw)

    def test_verified_result_is_immutable_and_binds_exact_inputs(self):
        pin = self.pin()
        result = preflight.verify(self.directory, pin)
        self.assertEqual(result.utc_day, UTC_DAY)
        self.assertEqual(result.manifest.sha256, pin)
        self.assertEqual(result.manifest.identity.inode, self.manifest.stat().st_ino)
        self.assertEqual(result.stage.inode, self.stage.stat().st_ino)
        self.assertEqual({entry.path: entry.sha256 for entry in result.artifacts},
                         {name: spec["sha256"] for name, spec in self.files.items()})
        self.assertEqual(self.clock.now.call_count, 2)
        self.clock.now.assert_called_with(timezone.utc)
        with self.assertRaises(FrozenInstanceError):
            result.manifest.identity.inode = 0

    def test_verification_leaves_access_times(self):
        pin = self.pin()
        paths = [self.manifest, *(self.stage / path for path in FIXTURE_PATHS)]
        for path in paths:
            os.utime(path, ns=(1_000_000_000, path.stat().st_mtime_ns))
        before = [path.stat().st_atime_ns for path in paths]
        preflight.verify(self.directory, pin)
        self.assertEqual([path.stat().st_atime_ns for path in paths], before)

    def test_reviewed_pin_precedes_manifest_parsing_and_artifact_reads(self):
        pin = self.pin()
        self.manifest.write_bytes(self.manifest.read_bytes() + b" ")
        with patch.object(preflight, "_parse_manifest") as parse:
            with self.assertRaisesRegex(preflight.PreflightError, "manifest digest differs"):
                preflight.verify(self.directory, pin)
        parse.assert_not_called()
        with patch.object(preflight, "_readable") as read:
            with self.assertRaisesRegex(preflight.PreflightError, "invalid reviewed manifest digest"):
                preflight.verify(self.directory, "f" * 63)
        read.assert_not_called()

    def test_bad_encoding_or_manifest_shape_precedes_artifact_reads(self):
        raw = json.dumps(self.fields).encode()
        source_size = self.files["source.tar"]["size"]
        size = f'"size": {source_size}'.encode()
        for bad in (
            b"\xff",
            b"\xef\xbb\xbf" + raw,
            b"{} trailing",
            b"[]",
            b'{"version":1,' + raw[1:],
            raw.replace(b'"size":', b'"size": 1, "size":', 1),
            raw.replace(b'"version": 1', b'"version": true'),
            raw.replace(b'"size":', b'"extra": 2, "size":', 1),
            raw.replace(size, size + b'.0', 1),
            raw.replace(size, b'"size": NaN', 1),
            raw.replace(size, b'"size": 0', 1),
            raw.replace(b'"sha256": "', b'"sha256": "A', 1),
            raw.replace(b'"source.tar"', b'"../source.tar"'),
            raw.replace(b'"source.tar"', b'"/source.tar"'),
            raw.replace(b'"stock/opencode"', b'"stock/plugin.py"'),
            raw.replace(b'"2040-02-09"', b'"2040-02-30"'),
            raw.replace(b'"2040-02-09"', b'"20400209"'),
            raw.replace(b'"2040-02-09"', b'"2040-02-09T00:00:00Z"'),
            raw.replace(b'"2040-02-09"', b'"2040-2-9"'),
        ):
            with self.subTest(raw=bad), patch.object(preflight, "_verify_file") as artifact:
                with self.assertRaises(preflight.PreflightError):
                    preflight.verify(self.directory, self.pin(bad))
                artifact.assert_not_called()

    def test_oversize_manifest_is_refused_before_read(self):
        pin = self.pin(b" " * 4097)
        with patch.object(preflight, "_read_chunks") as read:
            with self.assertRaisesRegex(preflight.PreflightError, "manifest size outside bound"):
                preflight.verify(self.directory, pin)
        read.assert_not_called()

    def test_wrong_day_precedes_artifact_reads(self):
        self.fields["utc_day"] = "2040-02-08"
        with patch.object(preflight, "_verify_file") as artifact:
            with self.assertRaisesRegex(preflight.PreflightError, "current UTC day differs"):
                preflight.verify(self.directory, self.pin())
        artifact.assert_not_called()

    def test_unreadable_clock_refuses_evidence(self):
        self.clock.now.side_effect = OSError
        with patch.object(preflight, "_verify_file") as artifact:
            with self.assertRaisesRegex(preflight.PreflightError, "UTC clock unavailable"):
                preflight.verify(self.directory, self.pin())
        artifact.assert_not_called()

    def test_day_rollover_refuses_evidence(self):
        self.clock.now.side_effect = (
            datetime(2040, 2, 9, 23, 59, tzinfo=timezone.utc),
            datetime(2040, 2, 10, 0, 0, tzinfo=timezone.utc),
        )
        with self.assertRaisesRegex(preflight.PreflightError, "current UTC day differs"):
            preflight.verify(self.directory, self.pin())

    def test_missing_size_and_same_size_digest_changes(self):
        pin = self.pin()
        stock = self.stage / "stock/opencode"
        original = stock.read_bytes()
        stock.write_bytes(original[::-1])
        with self.assertRaisesRegex(preflight.PreflightError, "staged digest differs at stock/opencode"):
            preflight.verify(self.directory, pin)
        stock.write_bytes(original + b"x")
        with self.assertRaisesRegex(preflight.PreflightError, "staged size differs at stock/opencode"):
            preflight.verify(self.directory, pin)
        stock.unlink()
        with self.assertRaisesRegex(preflight.PreflightError, "staged input or UTC clock unavailable"):
            preflight.verify(self.directory, pin)

    def test_symlink_and_fifo_artifacts_are_refused(self):
        pin = self.pin()
        stock = self.stage / "stock/opencode"
        target = self.stage / "same-bytes"
        stock.rename(target)
        stock.symlink_to(target)
        with self.assertRaisesRegex(preflight.PreflightError, "expected a regular staged file"):
            preflight.verify(self.directory, pin)
        stock.unlink()
        os.mkfifo(stock)
        with self.assertRaisesRegex(preflight.PreflightError, "expected a regular staged file"):
            preflight.verify(self.directory, pin)

    def test_manifest_symlink_and_symlinked_ancestor_are_refused(self):
        pin = self.pin()
        target = self.stage / "manifest-copy"
        self.manifest.rename(target)
        self.manifest.symlink_to(target)
        with self.assertRaisesRegex(preflight.PreflightError, "expected a regular staged file"):
            preflight.verify(self.directory, pin)
        self.manifest.unlink()
        target.rename(self.manifest)
        stock = self.stage / "stock"
        moved = self.stage / "stock-copy"
        stock.rename(moved)
        stock.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(preflight.PreflightError, "staged input or UTC clock unavailable"):
            preflight.verify(self.directory, pin)

    def test_file_changes_during_hash_are_refused(self):
        pin = self.pin()
        stock = self.stage / "stock/opencode"
        source_read = preflight._read_chunks

        def reading(fd, size):
            yield from source_read(fd, size)
            if os.fstat(fd).st_ino == stock.stat().st_ino:
                stock.chmod(0o400)

        with patch.object(preflight, "_read_chunks", side_effect=reading):
            with self.assertRaisesRegex(preflight.PreflightError, "staged file changed at stock/opencode"):
                preflight.verify(self.directory, pin)

    def test_same_bytes_at_replaced_manifest_or_artifact_path_are_refused(self):
        pin = self.pin()
        for target in (self.manifest, self.stage / "fixture/capture.py"):
            with self.subTest(target=target):
                verify_file = preflight._verify_file

                def verifying(*args):
                    result = verify_file(*args)
                    if result.path == FIXTURE_PATHS[-1]:
                        replacement = self.stage / "same-bytes"
                        replacement.write_bytes(target.read_bytes())
                        replacement.replace(target)
                    return result

                with patch.object(preflight, "_verify_file", side_effect=verifying):
                    with self.assertRaisesRegex(preflight.PreflightError, "staged path changed at"):
                        preflight.verify(self.directory, pin)

    def test_manifest_directory_fd_required(self):
        pin = self.pin()
        with self.manifest.open("rb") as file:
            with self.assertRaisesRegex(preflight.PreflightError, "expected an open stage directory"):
                preflight.verify(file.fileno(), pin)


if __name__ == "__main__":
    unittest.main()
