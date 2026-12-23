"""Readback contract tests for typed inert witnesses without any live runtime."""

from dataclasses import replace
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from capture_runnable_elf import StaticCapture, capture_static_bundle
import projection_manifest as projection
import runnable_elf as elf


_MANIFEST = Path(__file__).with_name("runnable_elf_manifest.json").read_bytes()
_ASSETS = os.environ.get("OC_RUNNABLE_ELF_ASSETS")
_BLOCK = 4096
_GEOMETRY = projection.VerityGeometry(
    version=1, data_block_size=4096, hash_block_size=4096, raw_blocks=5,
    data_start=1, data_blocks=2, hash_start=3, hash_blocks=1, algorithm="sha256",
    salt="24" * 32, root_digest="31" * 32, optional_args=(),
)
_IMAGE = projection.ImageManifest(
    source_tree="66123395ad080fb65357f6e3aa818ea9805da23f",
    capture_manifest_sha256="4ab1f5c8c3d65367a9a7e25668aedced879e160220b020fbafb7b28f8d4af009",
    recipe_sha256="51" * 32,
    raw_disk_sha256="204dd5983c305fb35905b769fd7f5baa08928f4a4a2d26dda9ffa997a508b79b",
    geometry=_GEOMETRY,
)
_READBACK = projection.ReadbackFacts(
    geometry=replace(_GEOMETRY), verified_bytes=8192, status="V",
    filesystem_magic=0xE0F5E1E2, mount_flags=0x01 | 0x02 | 0x04 | 0x08,
)


def synthetic_raw():
    """Represent regions as inert byte patterns with no real filesystem."""
    return bytes(_BLOCK) + b"d" * (2 * _BLOCK) + b"h" * _BLOCK + b"t" * _BLOCK


class ImageTests(unittest.TestCase):
    def test_exact_image_pin_and_repeat(self):
        measured = projection.ImageManifest(**vars(_IMAGE))
        projection.verify_image(_IMAGE, measured, synthetic_raw(), synthetic_raw())

    def test_wrong_full_disk_bytes_and_repeat_refused(self):
        measured = projection.ImageManifest(**vars(_IMAGE))
        raw = synthetic_raw()
        for offset in (0, _BLOCK, 3 * _BLOCK, 4 * _BLOCK):
            modified = bytearray(raw)
            modified[offset] ^= 1
            changed = bytes(modified)
            with self.subTest(offset=offset), self.assertRaises(elf.Refused):
                projection.verify_image(_IMAGE, measured, changed, changed)
        with self.assertRaises(elf.Refused):
            projection.verify_image(_IMAGE, measured, raw, changed)
        truncated = raw[:-1]
        with self.assertRaises(elf.Refused):
            projection.verify_image(_IMAGE, measured, truncated, truncated)

    def test_consistent_donor_cannot_replace_independent_pin(self):
        raw = synthetic_raw()
        rebuilt = synthetic_raw()
        for changed in (
            replace(_IMAGE, source_tree="ab" * 20),
            replace(_IMAGE, recipe_sha256="ab" * 32),
            replace(_IMAGE, capture_manifest_sha256="ab" * 32),
            replace(_IMAGE, raw_disk_sha256="ab" * 32),
            replace(_IMAGE, geometry=replace(_GEOMETRY, salt="ab" * 32)),
            replace(_IMAGE, geometry=replace(_GEOMETRY, root_digest="ab" * 32)),
        ):
            with self.subTest(changed=changed), self.assertRaises(elf.Refused):
                projection.verify_image(_IMAGE, changed, raw, rebuilt)


class ReadbackTests(unittest.TestCase):
    def compare_layout(self, data_blocks, hash_blocks):
        geometry = replace(_GEOMETRY, data_blocks=data_blocks, hash_start=1 + data_blocks,
                           hash_blocks=hash_blocks, raw_blocks=2 + data_blocks + hash_blocks)
        expected = projection.ImageManifest(**(vars(_IMAGE) | {"geometry": geometry}))
        observed = projection.ReadbackFacts(
            **(vars(_READBACK) | {"geometry": geometry, "verified_bytes": data_blocks * _BLOCK}),
        )
        projection.verify_readback(expected, observed)

    def test_hash_region_includes_every_merkle_level(self):
        # 129 data digests need two leaf hash blocks and one parent hash block.
        for hash_blocks in (1, 2):
            with self.subTest(hash_blocks=hash_blocks), self.assertRaises(elf.Refused):
                self.compare_layout(129, hash_blocks)

    def test_hash_region_can_include_pinned_padding(self):
        # One data block has no on-disk tree. The pinned layout still reserves a hash region.
        for data_blocks, hash_blocks in ((1, 1), (128, 1), (129, 3), (129, 4), (4096, 33)):
            with self.subTest(data_blocks=data_blocks, hash_blocks=hash_blocks):
                self.compare_layout(data_blocks, hash_blocks)

    def test_complete_verified_projection(self):
        projection.verify_readback(_IMAGE, _READBACK)

    def test_all_verity_fields_are_required(self):
        for changed in (
            {"version": True},
            {"version": 0},
            {"data_block_size": 8192},
            {"hash_block_size": 8192},
            {"raw_blocks": 6},
            {"data_start": 0},
            {"data_blocks": 3},
            {"hash_start": 2},
            {"hash_blocks": 2},
            {"algorithm": "sha512"},
            {"salt": "ab" * 32},
            {"root_digest": "ab" * 32},
            {"optional_args": ("check_at_most_once",)},
            {"optional_args": ("ignore_zero_blocks",)},
            {"optional_args": ("use_fec_from_device",)},
            {"optional_args": []},
        ):
            measured = projection.ReadbackFacts(
                **(vars(_READBACK) | {"geometry": replace(_GEOMETRY, **changed)}),
            )
            with self.subTest(changed=changed), self.assertRaises(elf.Refused):
                projection.verify_readback(_IMAGE, measured)

    def test_impossible_geometry_refused_even_when_both_agree(self):
        for changed in (
            {"data_start": -1}, {"raw_blocks": 8193}, {"data_blocks": 4097},
            {"hash_blocks": 257}, {"hash_start": 2}, {"raw_blocks": 3},
        ):
            impossible = replace(_GEOMETRY, **changed)
            expected = projection.ImageManifest(**(vars(_IMAGE) | {"geometry": impossible}))
            measured = projection.ReadbackFacts(**(vars(_READBACK) | {"geometry": impossible}))
            with self.subTest(changed=changed), self.assertRaises(elf.Refused):
                projection.verify_readback(expected, measured)

    def test_post_read_validity_magic_and_effective_mount_flags(self):
        for changed in (
            {"verified_bytes": _BLOCK},
            {"verified_bytes": 3 * _BLOCK},
            {"status": "C"},
            {"status": ""},
            {"filesystem_magic": 0xEF53},
            {"mount_flags": -1},
            {"mount_flags": True},
            *({"mount_flags": _READBACK.mount_flags ^ missing} for missing in (1, 2, 4, 8)),
        ):
            measured = projection.ReadbackFacts(**(vars(_READBACK) | changed))
            with self.subTest(changed=changed), self.assertRaises(elf.Refused):
                projection.verify_readback(_IMAGE, measured)


@unittest.skipUnless(_ASSETS, "requires the four pinned inert ELF assets")
class CaptureTests(unittest.TestCase):
    def setUp(self):
        stage = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for directory in (stage / "bin", stage / "lib64"):
            directory.mkdir()
        for path, pin in elf._manifest(_MANIFEST).items():
            target = stage / path[1:]
            shutil.copyfile(Path(_ASSETS) / target.name, target)
            target.chmod(int(pin["mode"], 8))
        for directory in (stage, stage / "bin", stage / "lib64"):
            directory.chmod(0o555)
            self.addCleanup(directory.chmod, 0o700)
        fd = os.open(stage, os.O_PATH | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.stage = stage
        self.capture = capture_static_bundle(fd, os.getuid(), os.getgid(), _MANIFEST)

    def test_exact_capture_remains_the_builder_input_after_path_replacement(self):
        projection.verify_capture(self.capture, _MANIFEST)
        member = self.capture.members[0]
        target = self.stage / member.relative_path
        target.parent.chmod(0o700)
        target.unlink()
        target.write_bytes(b"unrelated file")
        projection.verify_capture(self.capture, _MANIFEST)

    def test_capture_rejects_changed_payload_even_with_original_metadata(self):
        member, *rest = self.capture.members
        changed = replace(member, data=member.data[:-1] + bytes([member.data[-1] ^ 1]))
        for mutated in (
            changed,
            replace(member, data=bytearray(member.data)),
            replace(member, sha256="ab" * 32),
            replace(member, dependencies=()),
            replace(member, interpreter="bin/other"),
        ):
            capture = StaticCapture(manifest_sha256=self.capture.manifest_sha256, members=(mutated, *rest))
            with self.assertRaises(elf.Refused):
                projection.verify_capture(capture, _MANIFEST)

    def test_capture_rejects_string_subclasses_in_edges(self):
        class Text(str):
            pass

        member, *rest = self.capture.members
        for field, value in (
            ("dependencies", (Text(member.dependencies[0]), *member.dependencies[1:])),
            ("interpreter", Text(member.interpreter)),
        ):
            mutated = replace(member, **{field: value})
            capture = StaticCapture(manifest_sha256=self.capture.manifest_sha256, members=(mutated, *rest))
            with self.subTest(field=field), self.assertRaises(elf.Refused):
                projection.verify_capture(capture, _MANIFEST)

    def test_capture_requires_exact_pin_members_and_order(self):
        for altered in (
            replace(self.capture, manifest_sha256="ab" * 32),
            replace(self.capture, members=self.capture.members[1:]),
            replace(self.capture, members=self.capture.members[::-1]),
        ):
            with self.assertRaises(elf.Refused):
                projection.verify_capture(altered, _MANIFEST)
        with self.assertRaises(elf.Refused):
            projection.verify_capture(self.capture, _MANIFEST + b" ")


if __name__ == "__main__":
    unittest.main()
