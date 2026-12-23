"""Exercise opaque-byte intake with local synthetic artifacts."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, call, patch

import test_verify_source as fixture
import verify_source as source


def write_private(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


def json_bytes(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.stage = Path(scratch.name, "candidate")
        self.pin_dir = Path(scratch.name, "expected")
        for directory in (self.stage, self.pin_dir):
            directory.mkdir(mode=0o700)
        self.pin_file = self.pin_dir / source.PIN_FILE

        driver, launcher = b"driver\n", b"launcher\n"
        path = "tests/claude_picker_guest.py"
        archive = (
            fixture.member(b"tests/", kind=b"5", mode=0o775)
            + fixture.member(path.encode("ascii"), driver)
            + fixture.member(b"oc-sandbox", launcher, mode=0o775)
            + bytes(6144)
        )
        self.binding = replace(
            source.FROZEN, size=len(archive), digest=fixture.digest(archive),
            driver=fixture.digest(driver), launcher=fixture.digest(launcher),
        )
        write_private(self.stage / source.ARCHIVE, archive)
        self.manifest = {
            "head": self.binding.head, "tree": self.binding.tree,
            "entries": [
                {"path": "tests", "kind": "directory"},
                {"path": path, "kind": "file", "size": len(driver), "executable": False,
                 "sha256": self.binding.driver},
                {"path": "oc-sandbox", "kind": "file", "size": len(launcher), "executable": True,
                 "sha256": self.binding.launcher},
            ],
        }
        self.write_manifest()
        self.images = []
        for number, policy in enumerate(source.IMAGES, 1):
            data = bytes([number]) * (number + 10)
            write_private(self.stage / policy.filename, data)
            self.images.append({
                "filename": policy.filename, "alias": policy.alias, "owner": policy.owner,
                "oc_hash": policy.oc_hash, "size": len(data), "sha256": fixture.digest(data),
                "config_id": fixture.digest(data + b"declared config"),
            })
        cache = b"opaque, not a tar header or zero tail\n" * 40
        write_private(self.stage / source.CACHE_FILE, cache)
        self.cache = {
            "filename": source.CACHE_FILE, "size": len(cache), "sha256": fixture.digest(cache),
            "tree_sha256": source.CACHE_TREE, "uid": 1002, "gid": 1002, "zero_tail_size": 1024,
            "receipt_size": source.CACHE_RECEIPT_SIZE, "receipt_sha256": source.CACHE_RECEIPT_DIGEST,
        }
        self.document = {"schema": 1, "source": self.expected_source(), "images": self.images, "cache": self.cache}

    def write_manifest(self):
        raw = json_bytes(self.manifest)
        write_private(self.stage / source.MANIFEST, raw)
        self.manifest_pin = fixture.digest(raw)

    def expected_source(self):
        return source.source_pins(self.binding, self.manifest_pin)

    def prepare(self, raw=None):
        if raw is None:
            raw = json_bytes(self.document)
        write_private(self.pin_file, raw)
        return str(self.stage), self.manifest_pin, str(self.pin_dir), fixture.digest(raw)

    def verify(self, args):
        return source.verify_artifact_bytes(*args, binding=self.binding)

    def test_positive_measures_bytes_without_claiming_archive_semantics(self):
        args = self.prepare()
        with (
            patch("socket.socket", side_effect=AssertionError("socket")),
            patch("subprocess.Popen", side_effect=AssertionError("subprocess")),
        ):
            result = self.verify(args)
        self.assertEqual(result, {
            "scope": "offline-artifact-bytes", "source": self.expected_source(), "members": 3,
            "pins_sha256": args[-1],
            "artifacts": [
                {key: record[key] for key in ("filename", "size", "sha256")}
                for record in [*self.images, self.cache]
            ],
            "declared_image_ids": [record["config_id"] for record in self.images],
        })

    def test_independent_pin_digest_and_source_binding(self):
        args = self.prepare()
        bad_pin = (*args[:-1], "a" * 64)
        with self.assertRaisesRegex(source.Rejected, "independent artifact pin mismatch"):
            self.verify(bad_pin)
        self.document["source"]["archive_sha256"] = "a" * 64
        args = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "invalid artifact pin document"):
            self.verify(args)

    def test_closed_role_order_and_fields(self):
        self.images[0], self.images[2] = self.images[2], self.images[0]
        args = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "invalid artifact binding"):
            self.verify(args)
        self.images[0], self.images[2] = self.images[2], self.images[0]
        policy = self.images[0].copy()
        for field in ("alias", "owner", "oc_hash", "config_id", "size", "filename"):
            self.images[0] = policy | {field: False}
            args = self.prepare()
            with self.subTest(field=field), self.assertRaises(source.Rejected):
                self.verify(args)
        self.images[0] = policy | {"optional": "private"}
        args = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "invalid artifact fields"):
            self.verify(args)

    def test_rejects_aliased_digests_and_declared_ids(self):
        first, middle, last = self.images
        original = middle["config_id"]
        middle["config_id"] = first["config_id"]
        args = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "duplicate declared image ID"):
            self.verify(args)
        middle["config_id"] = original
        self.cache["sha256"] = last["sha256"]
        args = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "duplicate artifact digest"):
            self.verify(args)

    def test_rejects_invalid_cache_receipt_tree_owner_and_tail_pins(self):
        original = self.cache.copy()
        for field, value in (
            ("receipt_size", True), ("receipt_sha256", "a" * 64), ("tree_sha256", "b" * 64),
            ("uid", -1), ("gid", 2**32 - 1), ("zero_tail_size", 1025),
        ):
            self.document["cache"] = original | {field: value}
            args = self.prepare()
            with self.subTest(field=field), self.assertRaises(source.Rejected):
                self.verify(args)

    def test_strict_json_rejects_scalar_abuse_and_duplicate_fields(self):
        canonical = json_bytes(self.document)
        duplicate = b'{"schema":1,' + canonical[1:]
        for raw in (duplicate, canonical.replace(b'"schema":1', b'"schema":true')):
            args = self.prepare(raw)
            with self.assertRaises(source.Rejected):
                self.verify(args)
        for value in (b"1.0", b"NaN", b"Infinity", b"-Infinity"):
            raw = canonical.replace(b'"schema":1', b'"schema":' + value)
            args = self.prepare(raw)
            with self.subTest(value=value), self.assertRaisesRegex(source.Rejected, "non-integer JSON number"):
                self.verify(args)

    def test_strict_numbers_also_apply_to_source_manifest(self):
        self.manifest["entries"][-1]["size"] = float(len(b"launcher\n"))
        self.write_manifest()
        self.document["source"] = self.expected_source()
        args = self.prepare()
        with self.assertRaisesRegex(source.Rejected, "non-integer JSON number"):
            self.verify(args)

    def test_checks_measured_total_and_individual_caps_before_streaming(self):
        args = self.prepare()
        limit = sum(row["size"] for row in [*self.images, self.cache]) - 1
        with (
            patch.object(source, "ARTIFACT_TOTAL_CAP", limit),
            patch.object(source, "read_document") as reader,
            self.assertRaisesRegex(source.Rejected, "artifact total exceeds cap"),
        ):
            self.verify(args)
        reader.assert_not_called()
        limit = self.cache["size"] - 1
        with (
            patch.object(source, "CACHE_PROFILE_CAP", limit),
            patch.object(source, "read_document") as reader,
            self.assertRaisesRegex(source.Rejected, "invalid input length"),
        ):
            self.verify(args)
        reader.assert_not_called()

    def test_pin_document_cap_is_checked_before_any_payload_read(self):
        args = self.prepare(b"x" * (source.PIN_CAP + 1))
        with (
            patch.object(source, "read_document") as reader,
            self.assertRaisesRegex(source.Rejected, "invalid input length"),
        ):
            self.verify(args)
        reader.assert_not_called()

    def test_checks_declared_size_before_streaming(self):
        self.images[0]["size"] += 1
        args = self.prepare()
        with (
            patch.object(source, "measure_artifact") as measure,
            self.assertRaisesRegex(source.Rejected, "artifact size mismatch"),
        ):
            self.verify(args)
        measure.assert_not_called()

    def test_bounded_chunks_short_reads_and_extra_byte(self):
        raw = b"abcdefg"
        record = {"filename": "synthetic", "size": len(raw), "sha256": fixture.digest(raw)}
        stream = Mock()
        stream.read.side_effect = [b"ab", b"cd", b"efg", b""]
        with patch.object(source, "CHUNK_CAP", 4):
            measured = source.measure_artifact(stream, record)
        self.assertEqual(measured, record)
        self.assertEqual(stream.read.call_args_list, [call(4), call(2), call(3), call(1)])
        stream = io.BytesIO(raw + b"x")
        with self.assertRaisesRegex(source.Rejected, "artifact length changed"):
            source.measure_artifact(stream, record)

    def test_closed_directories_and_input_inode_uniqueness(self):
        args = self.prepare()
        other = self.pin_dir / "untrusted.json"
        other.touch()
        with self.assertRaisesRegex(source.Rejected, "unexpected stage entry"):
            self.verify(args)
        other.unlink()
        archive = self.stage / source.CACHE_FILE
        with archive.open("rb") as stream:
            aliases = {"first": (stream, 0), "second": (stream, 0)}
            with self.assertRaisesRegex(source.Rejected, "aliased intake inputs"):
                source.check_distinct_inputs(aliases)
        os.link(archive, self.stage.parent / "hardlink")
        with self.assertRaisesRegex(source.Rejected, "unsafe input metadata"):
            self.verify(args)

    def test_readback_notices_earlier_artifact_changed_while_measuring_last(self):
        args = self.prepare()
        measure = source.measure_artifact

        def change_earlier(stream, record):
            result = measure(stream, record)
            if record["filename"] == source.CACHE_FILE:
                path = self.stage / self.images[0]["filename"]
                with path.open("r+b") as moved:
                    moved.write(b"z")
            return result

        with (
            patch.object(source, "measure_artifact", side_effect=change_earlier),
            self.assertRaisesRegex(source.Rejected, "input changed during verification"),
        ):
            self.verify(args)

    def test_failed_cli_never_prints_partial_result_or_private_path(self):
        args = self.prepare()
        archive = self.stage / self.images[0]["filename"]
        write_private(archive, b"x" * self.images[0]["size"])
        stdout, stderr = io.StringIO(), io.StringIO()

        verify = source.verify_artifact_bytes

        def verify_fixture(*inputs):
            return verify(*inputs, binding=self.binding)

        command = [source.ARTIFACT_OPTION, *args]
        with (
            patch.object(source, "verify_artifact_bytes", side_effect=verify_fixture),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            status = source.main(command)
        self.assertEqual(status, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "Offline artifact bytes rejected.\n")


if __name__ == "__main__":
    unittest.main()
