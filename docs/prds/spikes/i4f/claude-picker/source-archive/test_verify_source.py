"""Synthetic raw-header and descriptor tests for the offline source tranche."""

import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, call, patch

import verify_source as source


UNSAFE_INPUT_METADATA = "unsafe input metadata"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def integer(value, width):
    return f"{value:0{width - 1}o}".encode("ascii") + b"\0"


def checksum(record):
    record[148:156] = b" " * 8
    record[148:156] = integer(sum(record[:512]), 8)


def member(path, body=b"", kind=b"0", mode=0o664):
    record = bytearray(512)
    record[:len(path)] = path
    record[100:108] = integer(mode, 8)
    record[108:116] = record[116:124] = integer(0, 8)
    record[124:136] = integer(len(body), 12)
    record[136:148] = integer(0, 12)
    record[156:157] = kind
    record[257:265] = b"ustar\x0000"
    record[265:269] = record[297:301] = b"root"
    record[329:337] = record[337:345] = integer(0, 8)
    checksum(record)
    return bytes(record) + body + bytes((-len(body)) % 512)


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.stage = Path(self.dir.name)
        self.driver = b"fixture driver\n"
        self.launcher = b"fixture launcher\n"
        self.records = [
            member(b"tests/", kind=b"5", mode=0o775),
            member(b"tests/claude_picker_guest.py", self.driver),
            member(b"oc-sandbox", self.launcher, mode=0o775),
        ]
        self.manifest = {
            "head": source.FROZEN.head,
            "tree": source.FROZEN.tree,
            "entries": [
                {"path": "tests", "kind": "directory"},
                {"path": "tests/claude_picker_guest.py", "kind": "file", "size": len(self.driver),
                 "executable": False, "sha256": digest(self.driver)},
                {"path": "oc-sandbox", "kind": "file", "size": len(self.launcher),
                 "executable": True, "sha256": digest(self.launcher)},
            ],
        }
        self.archive = self.stage / source.ARCHIVE
        self.expected = self.stage / source.MANIFEST

    def prepare(self, archive=None, manifest=None):
        if archive is None:
            archive = b"".join(self.records) + bytes(6144)
        if manifest is None:
            manifest = json.dumps(self.manifest).encode("ascii")
        for path, data in ((self.archive, archive), (self.expected, manifest)):
            path.write_bytes(data)
            path.chmod(0o600)
        return digest(manifest), replace(
            source.FROZEN, size=len(archive), digest=digest(archive),
            driver=digest(self.driver), launcher=digest(self.launcher),
        )

    def verify(self, pins):
        pin, binding = pins
        return source.verify_source(str(self.stage), pin, binding=binding)

    def test_positive_and_no_publication(self):
        pins = self.prepare()
        baseline = {path.name: path.read_bytes() for path in self.stage.iterdir()}
        with patch("socket.socket", side_effect=AssertionError("socket")), patch(
            "subprocess.Popen", side_effect=AssertionError("subprocess")
        ):
            result = self.verify(pins)
        self.assertEqual(result["members"], 3)
        self.assertEqual(result["scope"], "offline-source-only")
        self.assertEqual(baseline, {path.name: path.read_bytes() for path in self.stage.iterdir()})
        self.assertTrue(set(result).isdisjoint({"verified_cleanup", "stopped_or_discarded", "approved"}))

    def test_archive_digest_and_exact_length(self):
        pin, binding = self.prepare()
        for change, reason in (({"digest": "a" * 64}, "archive digest mismatch"),
                               ({"size": binding.size - 1}, "invalid input length")):
            pins = (pin, replace(binding, **change))
            with self.subTest(change=change), self.assertRaisesRegex(source.Rejected, reason):
                self.verify(pins)

    def test_manifest_pin_and_full_inventory(self):
        _, binding = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "manifest digest mismatch"):
            self.verify(("a" * 64, binding))
        record = self.manifest["entries"][-1]
        record["executable"] = False
        pins = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "source inventory mismatch"):
            self.verify(pins)
        record["executable"] = True
        self.manifest["entries"].append({"path": "extra", "kind": "directory"})
        pins = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "source inventory mismatch"):
            self.verify(pins)
        self.manifest["entries"].pop(0)
        pins = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "invalid member ancestry"):
            self.verify(pins)

    def test_duplicate_fields_paths_and_wrong_head(self):
        raw = json.dumps(self.manifest).encode("ascii")
        pins = self.prepare(manifest=b'{"head": "wrong", ' + raw[1:])
        with self.assertRaisesRegex(source.Rejected, "duplicate manifest field"):
            self.verify(pins)
        self.manifest["entries"].append(self.manifest["entries"][0])
        pins = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "duplicate manifest member"):
            self.verify(pins)
        self.manifest["head"] = "wrong"
        pins = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "invalid source manifest"):
            self.verify(pins)

    def test_rejects_noncanonical_paths_and_raw_duplicate_directories(self):
        for name in (b"/tests/", b"./tests/", b"tests//", b"tests/../", b"te\\sts/", b"tes\nts/"):
            self.records[0] = member(name, kind=b"5", mode=0o775)
            pins = self.prepare()
            with self.subTest(name=name), self.assertRaisesRegex(source.Rejected, "unsafe member path"):
                self.verify(pins)
        self.records[0] = member(b"tests/", kind=b"5", mode=0o775)
        for duplicate in (b"tests", b"tests/"):
            raw = b"".join(self.records) + member(duplicate, kind=b"5", mode=0o775) + bytes(6144)
            pins = self.prepare(archive=raw)
            with self.subTest(duplicate=duplicate), self.assertRaisesRegex(source.Rejected, "duplicate tar member"):
                self.verify(pins)

    def test_rejects_malformed_raw_fields_before_extracting_content(self):
        original = self.records[0]
        for offset, value, reason in (
            (16, 65, "name field"), (107, 32, "numeric field"), (110, 50, "ownership"),
            (265, 110, "ownership"), (156, 50, "entry type"), (156, 120, "entry type"),
            (157, 65, "header layout"), (345, 65, "header layout"),
        ):
            changed = bytearray(original)
            changed[offset] = value
            checksum(changed)
            self.records[0] = bytes(changed)
            pins = self.prepare()
            with self.subTest(offset=offset, value=value), self.assertRaisesRegex(source.Rejected, reason):
                self.verify(pins)
        self.records[0] = member(b"tests/", kind=b"5", mode=0o777)
        pins = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "directory metadata"):
            self.verify(pins)

    def test_checksum_padding_eof_and_file_limit(self):
        raw = b"".join(self.records) + bytes(6144)
        corrupted = bytearray(raw)
        corrupted[0] ^= 1
        pins = self.prepare(archive=bytes(corrupted))
        with self.assertRaisesRegex(source.Rejected, "checksum mismatch"):
            self.verify(pins)
        corrupted = bytearray(raw)
        corrupted[1024 + len(self.driver)] = 1
        pins = self.prepare(archive=bytes(corrupted))
        with self.assertRaisesRegex(source.Rejected, "member padding"):
            self.verify(pins)
        for altered, reason in ((raw[:-1], "payload boundary"), (raw + b"\0", "tar ending"),
                                (raw[:-1] + b"x", "tar ending")):
            pins = self.prepare(archive=altered)
            with self.subTest(size=len(altered)), self.assertRaisesRegex(source.Rejected, reason):
                self.verify(pins)
        pins = self.prepare()
        with patch.object(source, "FILE_CAP", 1), self.assertRaisesRegex(source.Rejected, "manifest entry"):
            self.verify(pins)
        header = member(b"overlarge", bytes(source.FILE_CAP + 1))[:512]
        with self.assertRaisesRegex(source.Rejected, "file metadata"):
            source.tar_header(header)

    def test_exact_handles_finite_short_reads(self):
        stream = Mock()
        stream.read.side_effect = [b"ab", b"c", b"def"]
        self.assertEqual(source.exact(stream, 6), b"abcdef")
        self.assertEqual(stream.read.call_args_list, [call(6), call(4), call(3)])

    def test_exact_stops_at_eof_and_skips_zero_length_reads(self):
        stream = Mock()
        stream.read.return_value = b""
        self.assertEqual(source.exact(stream, 0), b"")
        stream.read.assert_not_called()
        stream.read.side_effect = [b"ab", b""]
        with self.assertRaisesRegex(source.Rejected, "truncated input"):
            source.exact(stream, 3)
        self.assertEqual(stream.read.call_args_list, [call(3), call(1)])

    def test_rejects_unexpected_files_unsafe_modes_and_link_types(self):
        pins = self.prepare()
        other = self.stage / "injected"
        other.touch()
        with self.assertRaisesRegex(source.Rejected, "unexpected stage entry"):
            self.verify(pins)
        other.unlink()
        self.archive.chmod(0o644)
        with self.assertRaisesRegex(source.Rejected, UNSAFE_INPUT_METADATA):
            self.verify(pins)
        self.archive.chmod(0o600)
        with tempfile.TemporaryDirectory() as external:
            outside = Path(external) / "outside"
            outside.write_bytes(self.archive.read_bytes())
            outside.chmod(0o600)
            self.archive.unlink()
            for attach in (os.symlink, os.link):
                with self.subTest(attach=attach):
                    attach(outside, self.archive)
                    with self.assertRaisesRegex(source.Rejected, UNSAFE_INPUT_METADATA):
                        self.verify(pins)
                    self.archive.unlink()
            os.mkfifo(self.archive, 0o600)
            with self.assertRaisesRegex(source.Rejected, UNSAFE_INPUT_METADATA):
                self.verify(pins)

    def test_rejects_replaced_file_and_stage(self):
        pins = self.prepare()
        actual = source.verify_archive

        def replace_file(*args):
            actual(*args)
            raw = self.archive.read_bytes()
            self.archive.unlink()
            self.archive.write_bytes(raw)
            self.archive.chmod(0o600)

        with (
            patch.object(source, "verify_archive", side_effect=replace_file),
            self.assertRaisesRegex(source.Rejected, "input changed during verification"),
        ):
            self.verify(pins)
        self.stage.chmod(0o755)
        with self.assertRaisesRegex(source.Rejected, "unsafe stage ownership or mode"):
            self.verify(pins)

    def test_rejects_fifo_replacement_before_data_open(self):
        pins = self.prepare()
        original_open = os.open
        archive_data_attempts = []

        def replace_before_open(path, flags, *args, **kwargs):
            if path == source.ARCHIVE:
                self.archive.unlink()
                os.mkfifo(self.archive, 0o600)
                if not flags & os.O_PATH:
                    archive_data_attempts.append(path)
                    raise AssertionError("would open substituted FIFO for data")
            return original_open(path, flags, *args, **kwargs)

        with (
            patch.object(source.os, "open", side_effect=replace_before_open),
            self.assertRaisesRegex(source.Rejected, UNSAFE_INPUT_METADATA),
        ):
            self.verify(pins)
        self.assertEqual(archive_data_attempts, [])

    def test_final_path_rejects_swapped_ancestor_with_same_held_directory(self):
        pins = self.prepare()
        parent = self.stage
        stage = parent / "outer" / "stage"
        stage.mkdir(mode=0o700, parents=True)
        self.archive.rename(stage / source.ARCHIVE)
        self.expected.rename(stage / source.MANIFEST)
        self.stage = stage
        before = source.identity(stage.stat())
        actual = source.verify_archive

        def swap_ancestor(*args):
            actual(*args)
            moved = parent / "moved"
            stage.parent.rename(moved)
            stage.parent.symlink_to(moved, target_is_directory=True)
            self.assertEqual(source.identity(os.stat(stage, follow_symlinks=False)), before)

        with patch.object(source, "verify_archive", side_effect=swap_ancestor), self.assertRaises(OSError):
            self.verify(pins)

    def test_non_proc_directory_is_rejected_before_pinning_inputs(self):
        pins = self.prepare()
        original_open = os.open
        original_is_procfs = source.is_procfs

        def deny_proc_dir(fd):
            self.assertTrue(original_is_procfs(fd))
            return False

        def watch_open(path, flags, *args, **kwargs):
            self.assertNotIn(path, (source.MANIFEST, source.ARCHIVE))
            return original_open(path, flags, *args, **kwargs)

        with (
            patch.object(source, "is_procfs", side_effect=deny_proc_dir),
            patch.object(source.os, "open", side_effect=watch_open),
            self.assertRaisesRegex(source.Rejected, "verified procfs is required"),
        ):
            self.verify(pins)

    def test_cli_reasons_do_not_publish_data_or_paths(self):
        private_marker = "contains-a-private-path"
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = source.main(["/" + private_marker, "a" * 64])
        self.assertEqual(status, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "Offline source rejected (input unavailable or unsafe).\n")


if __name__ == "__main__":
    unittest.main()
