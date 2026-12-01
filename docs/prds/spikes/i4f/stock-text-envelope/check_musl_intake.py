"""Synthetic archive checks for the offline musl intake."""

import gzip
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import musl_intake as intake


INDEX_NAME = "index.json"
SHA256_PREFIX = "sha256:"


def member(archive, name, raw=b"", *, kind=tarfile.REGTYPE, target=""):
    entry = tarfile.TarInfo(name)
    entry.size = len(raw)
    entry.type = kind
    entry.linkname = target
    archive.addfile(entry, io.BytesIO(raw))


def oci(member_name=None, tail=None):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        member(archive, "blobs", kind=tarfile.DIRTYPE)
        member(archive, "blobs/sha256", kind=tarfile.DIRTYPE)
        member(archive, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        member(archive, INDEX_NAME, b"{}")
        if member_name is not None:
            member(archive, member_name, b"unrecognized")
    if tail is not None:
        raw.seek(-len(tail), os.SEEK_END)
        raw.write(tail)
    raw.seek(0)
    return raw


class IntakeChecks(unittest.TestCase):
    def test_archive_digest_binds_exact_size_and_bytes(self):
        with tempfile.TemporaryFile() as stream:
            data = b"pinned input"
            stream.write(data)
            stream.seek(0)
            valid = hashlib.sha256(data).hexdigest()
            fd = stream.fileno()
            size = len(data)
            intake.archive_digest(fd, size, size, valid)
            wrong_size = size + 1
            with self.assertRaisesRegex(intake.PreflightError, "size mismatch"):
                intake.archive_digest(fd, size, wrong_size, valid)
            stream.write(b"t")
            stream.seek(0)
            with self.assertRaisesRegex(intake.PreflightError, "digest mismatch"):
                intake.archive_digest(fd, size, size, valid)

    def test_stale_archive_pin_fails_before_tar_decode(self):
        with tempfile.TemporaryDirectory() as stage:
            image = Path(stage) / intake.IMAGE
            source = Path(stage) / intake.SOURCE
            image.touch(mode=0o600)
            source.touch(mode=0o600)
            with image.open("r+b") as stream:
                stream.truncate(intake.IMAGE_SIZE)
            with source.open("r+b") as stream:
                stream.truncate(intake.SOURCE_SIZE)
            # This case starts after custody of the historical runtime is established.
            # The archive refusal must also be tested when the checkout launcher has changed.
            with (
                patch.object(intake, "runtime_provenance", return_value={}),
                self.assertRaisesRegex(intake.PreflightError, "digest mismatch"),
            ):
                intake.verify(stage, 1, 1, 8 << 30, 8 << 30)

    def test_stale_runtime_pin(self):
        with tempfile.TemporaryDirectory() as stage:
            path = Path(stage) / "code"
            path.write_bytes(b"stale")
            with self.assertRaisesRegex(intake.PreflightError, "stale runtime source pin"):
                intake.trusted_source(path, "0" * 64)

    def test_wrong_blob_size_duplicate_and_media_type(self):
        sha = SHA256_PREFIX + "a" * 64
        entry = tarfile.TarInfo("blobs/sha256/" + sha[7:])
        entry.size = 2
        record = {"digest": sha, "size": 2, "mediaType": intake.LAYER_TYPE}
        files = {entry.name: entry}
        seen = set()
        self.assertIs(intake.reference(record, intake.LAYER_TYPE, files, seen), entry)
        with self.assertRaisesRegex(intake.PreflightError, "size or inventory mismatch"):
            intake.reference(record, intake.LAYER_TYPE, files, seen)
        with self.assertRaisesRegex(intake.PreflightError, "size or inventory mismatch"):
            intake.reference({**record, "size": 3}, intake.LAYER_TYPE, files, set())
        with self.assertRaisesRegex(intake.PreflightError, "descriptor"):
            intake.reference(record, intake.CONFIG_TYPE, files, set())

    def test_outer_inventory_rejects_extra_or_duplicate_file(self):
        with tarfile.open(fileobj=oci(), mode="r:") as archive:
            self.assertEqual({"oci-layout", INDEX_NAME}, intake.index_members(archive).keys())
        for name in ("extra", f"./{INDEX_NAME}", INDEX_NAME):
            with (
                self.subTest(name=name),
                tarfile.open(fileobj=oci(name), mode="r:") as archive,
                self.assertRaisesRegex(intake.PreflightError, "unexpected outer OCI member"),
            ):
                intake.index_members(archive)

    def test_outer_inventory_rejects_pax_before_reading_its_payload(self):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT, pax_headers={"comment": "extension"}) as archive:
            member(archive, INDEX_NAME, b"{}")
        raw.seek(0)
        with self.assertRaisesRegex(intake.PreflightError, "unsupported outer OCI tar header"):
            tarfile.open(fileobj=raw, mode="r:", tarinfo=intake.OCIEntry)

    def test_outer_inventory_rejects_post_terminator_content(self):
        with (
            tarfile.open(fileobj=oci(tail=b"nonzero"), mode="r:") as archive,
            self.assertRaisesRegex(intake.PreflightError, "unexpected outer OCI trailer"),
        ):
            intake.index_members(archive)

    def test_layer_bounds_and_diff_id_cover_post_tar_bytes(self):
        raw = b"data before and after an end marker" + bytes(1024)
        compressed = gzip.compress(raw)
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as inflated:
            reader = intake.MeasuredStream(inflated, len(raw))
            self.assertEqual(raw, reader.read(intake.MIB))
            self.assertEqual(b"", reader.read(intake.MIB))
            reader.check(SHA256_PREFIX + hashlib.sha256(raw).hexdigest())
            changed = SHA256_PREFIX + hashlib.sha256(raw[:-1]).hexdigest()
            with self.assertRaisesRegex(intake.PreflightError, "digest or size mismatch"):
                reader.check(changed)
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as inflated:
            reader = intake.MeasuredStream(inflated, len(raw) - 1)
            with self.assertRaisesRegex(intake.PreflightError, "layer exceeds byte bound"):
                reader.read(intake.MIB)

    def test_layer_rejects_relevant_whiteouts_and_symlink_ancestors(self):
        for name, kind, expectation in (
            ("usr/.wh.local", tarfile.REGTYPE, "whiteout"),
            ("usr/local/.wh..wh..opq", tarfile.REGTYPE, "whiteout"),
            ("usr/local/bin", tarfile.SYMTYPE, "ancestor"),
            ("usr/lib/" + intake.LIBSTD_NAME, tarfile.SYMTYPE, "alias target"),
        ):
            with self.subTest(name=name):
                raw = io.BytesIO()
                with tarfile.open(fileobj=raw, mode="w") as layer:
                    member(layer, name, kind=kind, target="alternate" if kind == tarfile.SYMTYPE else "")
                raw.seek(0)
                with self.assertRaisesRegex(intake.PreflightError, expectation):
                    intake.measure_members(raw, {}, {})

    def test_wrong_elf_format_rejects_before_mapping(self):
        with self.assertRaisesRegex(intake.PreflightError, "unexpected ELF64 header"):
            intake.elf_segments(bytes(64), 64)

    def test_capacity_refuses_either_short_measurement_and_unbounded_writers(self):
        layers = [{"expanded_bytes": 10}, {"expanded_bytes": 12}]
        large = 8 << 30
        planned = intake.budget(layers, 17, 21, large, large)
        required = planned["required_bytes"]
        self.assertEqual(planned["expanded_layers_bytes"], 22)
        self.assertEqual(planned["temporary_import_bytes"], intake.IMAGE_SIZE + 22)
        self.assertEqual(intake.budget(layers, 17, 21, required, required)["required_bytes"], required)
        for free, quota in ((required - 1, large), (large, required - 1)):
            with self.assertRaisesRegex(intake.PreflightError, "declared capacity falls short"):
                intake.budget(layers, 17, 21, free, quota)
        with self.assertRaisesRegex(intake.PreflightError, "evidence budget outside"):
            intake.budget(layers, 17, (512 << 20) + 1, large, large)


if __name__ == "__main__":
    unittest.main()
