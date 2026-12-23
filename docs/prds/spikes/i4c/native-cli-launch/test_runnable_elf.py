"""Static controls. Set OC_RUNNABLE_ELF_ASSETS to the four pinned files by basename."""

import json
import os
from pathlib import Path
import struct
import unittest

import runnable_elf as elf


MANIFEST = Path(__file__).with_name("runnable_elf_manifest.json").read_bytes()
ENTRY = "/bin/holder-fixture"
MARKER = "/lib64/libfixture-marker.so.1"
LIBC = "/lib64/libc.so.6"
LOADER = "/lib64/ld-linux-x86-64.so.2"
ASSETS = os.environ.get("OC_RUNNABLE_ELF_ASSETS")


def replace(data, fmt, offset, value):
    changed = bytearray(data)
    struct.pack_into(fmt, changed, offset, value)
    return bytes(changed)


def program_offset(data, tag, occurrence=0):
    count = struct.unpack_from("<H", data, 56)[0]
    offsets = range(64, 64 + 56 * count, 56)
    return [offset for offset in offsets if struct.unpack_from("<I", data, offset)[0] == tag][occurrence]


def dynamic_offset(data, tag, occurrence=0):
    header = program_offset(data, 2)
    start = struct.unpack_from("<Q", data, header + 8)[0]
    size = struct.unpack_from("<Q", data, header + 32)[0]
    offsets = range(start, start + size, 16)
    return [offset for offset in offsets if struct.unpack_from("<q", data, offset)[0] == tag][occurrence]


class ManifestTests(unittest.TestCase):
    def test_pinned_manifest_has_exact_paths_and_total(self):
        members = elf._manifest(MANIFEST)
        self.assertEqual(set(members), {ENTRY, MARKER, LIBC, LOADER})
        self.assertEqual(sum(member["size"] for member in members.values()), 3_577_704)

    def test_manifest_and_blob_are_typed_and_bounded(self):
        for data in (bytearray(MANIFEST), MANIFEST + b" ", b"x" * 8193):
            with self.subTest(length=len(data)), self.assertRaises(elf.Refused):
                elf.inspect_member(data, ENTRY, b"")
        for path, data in ((ENTRY, b""), (ENTRY, bytearray(12632)), ("bin/holder-fixture", b""), ([], b"")):
            with self.subTest(path=path), self.assertRaises(elf.Refused):
                elf.inspect_member(MANIFEST, path, data)


@unittest.skipUnless(ASSETS, "requires four pinned inert ELF files via OC_RUNNABLE_ELF_ASSETS")
class PinnedMemberTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.members = elf._manifest(MANIFEST)
        cls.files = {path: Path(ASSETS, Path(path).name).read_bytes() for path in cls.members}

    def assert_parser_refuses(self, path, data):
        # Exercise structure checks without replacing the production pins.
        with self.assertRaises(elf.Refused):
            elf._measure(path, data, self.members[path])

    def test_all_four_measurements_match_independent_inventory(self):
        expected = {
            ENTRY: elf.StaticMember(0, 0x1090, LOADER, None, ("libfixture-marker.so.1", "libc.so.6")),
            MARKER: elf.StaticMember(0, 0, None, "libfixture-marker.so.1", ("libc.so.6",)),
            LIBC: elf.StaticMember(3, 0x7D520, LOADER, "libc.so.6", ("ld-linux-x86-64.so.2",)),
            LOADER: elf.StaticMember(3, 0x2D920, None, "ld-linux-x86-64.so.2", ()),
        }
        for path, data in self.files.items():
            with self.subTest(path=path):
                self.assertEqual(elf.inspect_member(MANIFEST, path, data), expected[path])

    def test_swaps_byte_change_and_self_repin_refused(self):
        for path, data in self.files.items():
            changed = data[:-1] + bytes([data[-1] ^ 1])
            with self.subTest(path=path), self.assertRaises(elf.Refused):
                elf.inspect_member(MANIFEST, path, changed)
        with self.assertRaises(elf.Refused):
            elf.inspect_member(MANIFEST, LOADER, self.files[LIBC])
        with self.assertRaises(elf.Refused):
            elf.inspect_member(MANIFEST, MARKER, self.files[LOADER])
        manifest = json.loads(MANIFEST)
        manifest["files"][ENTRY]["sha256"] = "0" * 64
        repinned_manifest = json.dumps(manifest).encode()
        with self.assertRaises(elf.Refused):
            elf.inspect_member(repinned_manifest, ENTRY, self.files[ENTRY])

    def test_truncation_header_bounds_and_program_order(self):
        data = self.files[ENTRY]
        for changed in (data[:63], data[:70], replace(data, "<H", 52, 63),
                        replace(data, "<H", 56, 15), replace(data, "<I", program_offset(data, 4), 3)):
            self.assert_parser_refuses(ENTRY, changed)

    def test_load_congruence_flags_and_relro_coverage(self):
        data = self.files[ENTRY]
        read = program_offset(data, 1)
        rx = program_offset(data, 1, 1)
        relro = program_offset(data, 0x6474E552)
        for changed in (
            replace(data, "<Q", read + 40, 0x1001),
            replace(data, "<Q", rx + 8, 0x1001),
            replace(data, "<I", rx + 4, 7),
            replace(data, "<Q", rx + 40, 0x2000),
            replace(replace(data, "<Q", relro + 32, 16), "<Q", relro + 40, 16),
        ):
            self.assert_parser_refuses(ENTRY, changed)

    def test_interpreter_uses_exact_path_and_terminator(self):
        for path in (ENTRY, LIBC):
            data = self.files[path]
            segment = program_offset(data, 3)
            start = struct.unpack_from("<Q", data, segment + 8)[0]
            size = struct.unpack_from("<Q", data, segment + 32)[0]
            with self.subTest(path=path):
                self.assert_parser_refuses(path, replace(data, "B", start, 0))
                self.assert_parser_refuses(path, replace(data, "B", start + size - 1, 65))

    def test_exact_dynamic_tags_first_null_and_padding(self):
        data = self.files[ENTRY]
        first_null = dynamic_offset(data, 0)
        debug = dynamic_offset(data, 21)
        for changed in (
            replace(data, "<q", debug, 29),  # unexpected RUNPATH
            replace(data, "<q", debug, 5),  # duplicate STRTAB
            replace(data, "<Q", first_null + 8, 1),
            replace(data, "<q", first_null + 16, 1),
            replace(data, "<Q", first_null + 24, 1),
            replace(data, "<Q", dynamic_offset(data, 30) + 8, 4),  # unlisted dynamic flag
        ):
            self.assert_parser_refuses(ENTRY, changed)

    def test_full_code_and_relocation_spans(self):
        data = self.files[LIBC]
        self.assert_parser_refuses(LIBC, replace(data, "<Q", dynamic_offset(data, 0x70000001) + 8, 0x400000))
        self.assert_parser_refuses(LIBC, replace(data, "<Q", dynamic_offset(data, 2) + 8, 25))

        data = self.files[ENTRY]
        rx = struct.unpack_from("<Q", data, program_offset(data, 1, 1) + 16)[0]
        self.assert_parser_refuses(ENTRY, replace(data, "<Q", dynamic_offset(data, 3) + 8, rx))
        self.assert_parser_refuses(ENTRY, replace(data, "<Q", dynamic_offset(data, 12) + 8, 8))

    def test_needed_and_soname_bind_to_exact_manifest_metadata(self):
        data = self.files[ENTRY]
        needed = dynamic_offset(data, 1)
        needed2 = dynamic_offset(data, 1, 1)
        offset = struct.unpack_from("<Q", data, needed + 8)[0]
        self.assert_parser_refuses(ENTRY, replace(data, "<Q", needed2 + 8, offset))
        self.assert_parser_refuses(ENTRY, replace(data, "<Q", needed + 8, offset + 1))
        self.assert_parser_refuses(ENTRY, data.replace(b"libc.so.6\0", b"libX.so.6\0", 1))

        data = self.files[MARKER]
        self.assert_parser_refuses(MARKER, data.replace(b"libfixture-marker.so.1\0", b"libfixture-markeX.so.1\0", 1))


if __name__ == "__main__":
    unittest.main()
