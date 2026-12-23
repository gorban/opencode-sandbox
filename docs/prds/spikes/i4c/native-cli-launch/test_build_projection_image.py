"""Test candidate image construction with synthetic formatter and verifier capabilities."""

from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import shutil
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import build_projection_image as builder
from capture_runnable_elf import StaticCapture, capture_static_bundle
import projection_manifest as projection
import runnable_elf as elf


_MANIFEST = Path(__file__).with_name("runnable_elf_manifest.json").read_bytes()
_ASSETS = os.environ.get("OC_RUNNABLE_ELF_ASSETS")
_SOURCE_TREE = "9f7c3cc677c8b929579b3b58c66a90f3c004ef2d"
_RECIPE = "51" * 32
_BLOCK = 4096
_DATA = b"d" * (2 * _BLOCK)
_HASHES = b"h" * _BLOCK
_ROOT = "31" * 32
_ENTRIES = ((".", 0o555, None), ("bin", 0o555, None), ("lib64", 0o555, None),
            ("bin/fixture", 0o555, b"fixture"), ("lib64/dependency", 0o444, b"dependency"))
_CAPTURE = StaticCapture(sha256(_MANIFEST).hexdigest(), ())


class Formatter:
    def __init__(self, data=_DATA, hashes=_HASHES, root=_ROOT):
        self.data = data
        self.verity_result = hashes, root
        self.archives = []
        self.verity_inputs = []

    def format_erofs(self, archive):
        self.archives.append(archive)
        return self.data

    def format_verity(self, data):
        self.verity_inputs.append(data)
        return self.verity_result


class Verifier:
    def __init__(self, change=None):
        self.calls = []
        self.change = change

    def verify_projection(self, raw, recipe_sha256, geometry):
        self.calls.append((raw, recipe_sha256, geometry))
        readback = builder.ProjectionBuildReadback(
            sha256(raw).hexdigest(), recipe_sha256, geometry, geometry.data_blocks,
        )
        return self.change(readback) if self.change is not None else readback


def build(capture, first, repeat, verifier, *, source_tree=_SOURCE_TREE, recipe_sha256=_RECIPE):
    return builder.build_projection_image(
        capture, _MANIFEST, source_tree=source_tree, recipe_sha256=recipe_sha256,
        first=first, repeat=repeat, verifier=verifier,
    )


def archive_inventory(archive):
    with tarfile.open(fileobj=BytesIO(archive), mode="r:") as reader:
        return [
            (member.name, member.mode, member.uid, member.gid, member.mtime, member.type,
             reader.extractfile(member).read() if member.isfile() else None)
            for member in reader
        ]


def replace_archive_byte(archive, offset, value=b"X"):
    return archive[:offset] + value + archive[offset + 1:]


class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.capture_check = self.enterContext(patch.object(projection, "verify_capture"))
        self.enterContext(patch.object(builder, "_tar_entries", return_value=_ENTRIES))
        self.first, self.repeat, self.verifier = Formatter(), Formatter(), Verifier()

    def run_build(self, **pins):
        return build(_CAPTURE, self.first, self.repeat, self.verifier, **pins)

    def assert_no_verification(self):
        self.assertEqual(self.verifier.calls, [])

    def test_reparses_fixed_archive_and_passes_same_immutable_bytes_to_both_builders(self):
        raw, manifest = self.run_build()
        self.capture_check.assert_called_once_with(_CAPTURE, _MANIFEST)
        first_archive, = self.first.archives
        repeated_archive, = self.repeat.archives
        self.assertIs(first_archive, repeated_archive)
        self.assertEqual(archive_inventory(first_archive), [
            (name, mode, 0, 0, 1, tarfile.DIRTYPE if data is None else tarfile.REGTYPE, data)
            for name, mode, data in _ENTRIES
        ])
        self.assertEqual(first_archive[-1024:], bytes(1024))
        self.assertIs(self.first.verity_inputs[0], _DATA)
        self.assertIs(self.repeat.verity_inputs[0], _DATA)
        observed_raw, observed_recipe, observed_geometry = self.verifier.calls[0]
        self.assertIs(observed_raw, raw)
        self.assertEqual((observed_recipe, observed_geometry), (_RECIPE, manifest.geometry))
        self.assertEqual(raw, _DATA + _HASHES)
        self.assertEqual(manifest.source_tree, _SOURCE_TREE)
        self.assertEqual(manifest.capture_manifest_sha256, _CAPTURE.manifest_sha256)
        self.assertEqual(manifest.raw_disk_sha256, sha256(raw).hexdigest())
        expected_geometry = projection.VerityGeometry(
            version=1, data_block_size=_BLOCK, hash_block_size=_BLOCK,
            raw_blocks=3, data_start=0, data_blocks=2, hash_start=2, hash_blocks=1, algorithm="sha256",
            salt=sha256(b"oc-sandbox-gemini-inert-verity-v1").hexdigest(), root_digest=_ROOT, optional_args=(),
        )
        self.assertEqual(manifest.geometry, expected_geometry)
        independent_expected = projection.ImageManifest(
            _SOURCE_TREE, _CAPTURE.manifest_sha256, _RECIPE, sha256(_DATA + _HASHES).hexdigest(), expected_geometry,
        )
        projection.verify_image(independent_expected, manifest, raw, _DATA + _HASHES)

    def test_malformed_archive_refuses_before_any_formatter(self):
        good = builder._serialize_ustar(_ENTRIES)
        for label, altered in {
            "non-USTAR magic": replace_archive_byte(good, 257),
            "changed type": replace_archive_byte(good, 156, tarfile.SYMTYPE),
            "changed name": replace_archive_byte(good, 0),
            "duplicate root": good[:512] + good,
            "noncanonical checksum": replace_archive_byte(good, 148, b" "),
            "changed data": replace_archive_byte(good, 2048),
            "nonzero member padding": replace_archive_byte(good, 2055),
            "nonzero EOF": replace_archive_byte(good, len(good) - 1),
            "missing EOF block": good[:-512],
            "trailing extra block": good + bytes(512),
        }.items():
            with self.subTest(label=label), patch.object(builder, "_serialize_ustar", return_value=altered):
                with self.assertRaises(elf.Refused):
                    self.run_build()
        self.assertEqual(self.first.archives, [])
        self.assertEqual(self.repeat.archives, [])
        self.assert_no_verification()

    def test_legacy_regular_typeflag_cannot_stand_in_for_directory(self):
        canonical = builder._serialize_ustar(_ENTRIES)
        header = replace_archive_byte(canonical[:512], 156, tarfile.AREGTYPE)
        checksum, _ = tarfile.calc_chksums(header)
        header = header[:148] + f"{checksum:06o}\0 ".encode("ascii") + header[156:]
        # The correct checksum makes this parse as a directory despite the raw NUL.
        parsed = tarfile.TarInfo.frombuf(header, encoding="ascii", errors="strict")
        self.assertEqual((parsed.name, parsed.type), (".", tarfile.DIRTYPE))
        with patch.object(builder, "_serialize_ustar", return_value=header + canonical[512:]):
            with self.assertRaises(elf.Refused):
                self.run_build()
        self.assertEqual(self.first.archives, [])
        self.assertEqual(self.repeat.archives, [])
        self.assert_no_verification()

    def test_extra_ustar_entry_and_extension_records_refused(self):
        good = builder._serialize_ustar(_ENTRIES)
        for kind in (tarfile.REGTYPE, tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.LNKTYPE, tarfile.CHRTYPE):
            member = tarfile.TarInfo("extra")
            member.type = kind
            header = member.tobuf(format=tarfile.USTAR_FORMAT)
            changed = good[:512] + header + good[512:]
            with self.subTest(kind=kind), patch.object(builder, "_serialize_ustar", return_value=changed):
                with self.assertRaises(elf.Refused):
                    self.run_build()
        self.assertEqual(self.first.archives, [])

    def test_caps_and_exact_data_type_before_verity(self):
        outputs = (b"", _DATA[:-1], bytes(_BLOCK), bytes(16 * 1024 * 1024 + _BLOCK),
                   bytearray(_DATA), memoryview(_DATA))
        for value in outputs:
            with self.subTest(value_type=type(value), size=len(value)):
                self.first.data = value
                with self.assertRaises(elf.Refused):
                    self.run_build()
        self.assertEqual(self.first.verity_inputs, [])
        self.assertEqual(self.repeat.archives, [])
        self.assert_no_verification()

    def test_rejects_short_padded_mutable_or_malformed_verity_output(self):
        outputs = ([], (_HASHES,), [_HASHES, _ROOT], (_HASHES[:-1], _ROOT), (_HASHES * 2, _ROOT),
                   (bytearray(_HASHES), _ROOT), (memoryview(_HASHES), _ROOT),
                   (_HASHES, _ROOT[:63]), (_HASHES, "AB" * 32), (_HASHES, b"31" * 32))
        for value in outputs:
            with self.subTest(value_type=type(value), count=len(value)):
                self.first.verity_result = value
                with self.assertRaises(elf.Refused):
                    self.run_build()
        self.assertEqual(self.repeat.archives, [])
        self.assert_no_verification()

    def test_two_leaf_blocks_require_their_parent_hash_block(self):
        first = Formatter(data=bytes(129 * _BLOCK), hashes=bytes(3 * _BLOCK))
        self.first = first
        self.repeat = Formatter(data=first.data, hashes=first.verity_result[0])
        raw, manifest = self.run_build()
        self.assertEqual((manifest.geometry.data_blocks, manifest.geometry.hash_blocks), (129, 3))
        self.assertEqual(len(raw), 132 * _BLOCK)
        self.first.verity_result = bytes(2 * _BLOCK), _ROOT
        with self.assertRaises(elf.Refused):
            self.run_build()

    def test_data_hash_or_root_disagreement_stops_before_readback(self):
        for repeat in (Formatter(data=_DATA[:-1] + b"x"), Formatter(hashes=b"x" + _HASHES[1:]),
                       Formatter(root="a1" * 32)):
            self.repeat = repeat
            with self.assertRaises(elf.Refused):
                self.run_build()
        self.assert_no_verification()

    def test_rejects_donor_raw_and_recipe_and_wrong_extent(self):
        donor = sha256(b"x" * (_BLOCK * 3)).hexdigest()
        for changed in (
            {"raw_sha256": donor}, {"raw_sha256": b"31" * 32},
            {"recipe_sha256": "52" * 32}, {"recipe_sha256": b"51" * 32},
            {"erofs_data_blocks": 1}, {"erofs_data_blocks": 3}, {"erofs_data_blocks": True},
            {"erofs_data_blocks": 2.0},
        ):
            with self.subTest(changed=changed):
                self.verifier = Verifier(lambda readback: replace(readback, **changed))
                with self.assertRaises(elf.Refused):
                    self.run_build()

    def test_rejects_reported_gap_trailer_overrides_and_false_geometry_types(self):
        for changed in (
            {"data_start": 1, "hash_start": 3, "raw_blocks": 4},
            {"hash_start": 3, "raw_blocks": 4}, {"raw_blocks": 4},
            {"hash_blocks": 2, "raw_blocks": 4}, {"version": True}, {"hash_start": 2.0},
            {"raw_blocks": 3.0}, {"root_digest": "a1" * 32},
            {"optional_args": ("check_at_most_once",)},
        ):
            with self.subTest(changed=changed):
                self.verifier = Verifier(
                    lambda readback: replace(readback, geometry=replace(readback.geometry, **changed)),
                )
                with self.assertRaises(elf.Refused):
                    self.run_build()

    def test_requires_exact_immutable_receipt_type(self):
        self.verifier = Verifier(lambda readback: SimpleNamespace(**vars(readback)))
        with self.assertRaises(elf.Refused):
            self.run_build()

    def test_missing_or_overlapping_capabilities_refused(self):
        for first, repeat, verifier in (
            (self.first, self.first, self.verifier),
            (self.first, self.repeat, self.first),
            (self.first, self.repeat, self.repeat),
        ):
            with self.assertRaises(elf.Refused):
                build(_CAPTURE, first, repeat, verifier)
        self.assertEqual(self.first.archives, [])
        self.assertEqual(self.repeat.archives, [])
        self.assert_no_verification()
        with self.assertRaises(elf.Refused):
            build(_CAPTURE, None, self.repeat, self.verifier)

    def test_pin_validation_precedes_capture_or_formatter(self):
        for pins in ({"source_tree": "z" * 40}, {"source_tree": "ab" * 19}, {"recipe_sha256": "AB" * 32}):
            with self.subTest(pins=pins), self.assertRaises(elf.Refused):
                self.run_build(**pins)
        self.capture_check.assert_not_called()
        self.assertEqual(self.first.archives, [])

    def test_capture_and_ordinary_capability_failure_return_no_candidate(self):
        self.capture_check.side_effect = elf.Refused("fixture capture")
        with self.assertRaises(elf.Refused):
            self.run_build()
        self.assertEqual(self.first.archives, [])
        self.capture_check.side_effect = None
        for capability, operation in (
            (self.first, "format_erofs"), (self.first, "format_verity"),
            (self.repeat, "format_erofs"), (self.verifier, "verify_projection"),
        ):
            with self.subTest(operation=operation):
                with patch.object(capability, operation, side_effect=TimeoutError("private fixture retirement")):
                    with self.assertRaisesRegex(elf.Refused, "^Inert projection build refused$") as caught:
                        self.run_build()
                self.assertIsNone(caught.exception.__context__)

    def test_control_exceptions_propagate_unchanged(self):
        for capability, operation in (
            (self.first, "format_erofs"), (self.repeat, "format_verity"), (self.verifier, "verify_projection"),
        ):
            for interrupt in (KeyboardInterrupt(), SystemExit(9)):
                with self.subTest(operation=operation, exception=type(interrupt)):
                    with patch.object(capability, operation, side_effect=interrupt):
                        with self.assertRaises(type(interrupt)) as caught:
                            self.run_build()
                    self.assertIs(caught.exception, interrupt)


@unittest.skipUnless(_ASSETS, "requires the four pinned inert ELF assets")
class CapturedInputTests(unittest.TestCase):
    def setUp(self):
        self.stage = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins = elf._manifest(_MANIFEST)
        for directory in (self.stage / "bin", self.stage / "lib64"):
            directory.mkdir()
        for name, pin in self.pins.items():
            target = self.stage / name[1:]
            shutil.copyfile(Path(_ASSETS) / target.name, target)
            target.chmod(int(pin["mode"], 8))
        for directory in (self.stage, self.stage / "bin", self.stage / "lib64"):
            directory.chmod(0o555)
            self.addCleanup(directory.chmod, 0o700)
        descriptor = os.open(self.stage, os.O_PATH | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        self.capture = capture_static_bundle(descriptor, os.getuid(), os.getgid(), _MANIFEST)

    def test_real_captured_data_is_canonical_and_source_replacement_cannot_change_it(self):
        baseline = Formatter()
        build(self.capture, baseline, Formatter(), Verifier())
        first_member = self.capture.members[0]
        source = self.stage / first_member.relative_path
        source.parent.chmod(0o700)
        source.unlink()
        source.write_bytes(b"unrelated replacement")
        first, repeat = Formatter(), Formatter()
        build(self.capture, first, repeat, Verifier())
        actual = archive_inventory(first.archives[0])
        expected = [
            (name, 0o555, 0, 0, 1, tarfile.DIRTYPE, None) for name in (".", "bin", "lib64")
        ] + [
            (member.relative_path, int(self.pins["/" + member.relative_path]["mode"], 8),
             0, 0, 1, tarfile.REGTYPE, member.data) for member in self.capture.members
        ]
        self.assertEqual(actual, expected)
        self.assertEqual(first.archives, repeat.archives)
        self.assertEqual(first.archives, baseline.archives)

    def test_real_capture_rejects_mutable_or_substituted_payload_before_handoff(self):
        first, *tail = self.capture.members
        for data in (bytearray(first.data), first.data[:-1] + bytes([first.data[-1] ^ 1])):
            capture = StaticCapture(self.capture.manifest_sha256, (replace(first, data=data), *tail))
            formatter, repeat, verifier = Formatter(), Formatter(), Verifier()
            with self.assertRaises(elf.Refused):
                build(capture, formatter, repeat, verifier)
            self.assertEqual((formatter.archives, repeat.archives, verifier.calls), ([], [], []))


if __name__ == "__main__":
    unittest.main()
