"""Offline custody controls for the exact four inert ELF files."""

from dataclasses import replace
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import capture_runnable_elf as capture
import runnable_elf as elf


MANIFEST = Path(__file__).with_name("runnable_elf_manifest.json").read_bytes()
ASSETS = os.environ.get("OC_RUNNABLE_ELF_ASSETS")
ENTRY = "/bin/holder-fixture"
LOADER = "/lib64/ld-linux-x86-64.so.2"
MARKER = "/lib64/libfixture-marker.so.1"
LIBC = "/lib64/libc.so.6"


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.measurements = {
            ENTRY: elf.StaticMember(0, 0, LOADER, None, ("libfixture-marker.so.1", "libc.so.6")),
            MARKER: elf.StaticMember(0, 0, None, "libfixture-marker.so.1", ("libc.so.6",)),
            LIBC: elf.StaticMember(0, 0, LOADER, "libc.so.6", ("ld-linux-x86-64.so.2",)),
            LOADER: elf.StaticMember(0, 0, None, "ld-linux-x86-64.so.2", ()),
        }

    def test_bounded_graph_only_cycle(self):
        self.measurements[LIBC] = replace(self.measurements[LIBC], needed=("libfixture-marker.so.1",))
        resolved = capture._resolve_closure(self.measurements)
        self.assertEqual(resolved[ENTRY], ((MARKER, LIBC), LOADER))
        self.assertEqual(resolved[LIBC], ((MARKER,), LOADER))

    def test_absent_wrong_or_unreached_target(self):
        for modified in (
            {path: member for path, member in self.measurements.items() if path != LOADER},
            self.measurements | {MARKER: replace(self.measurements[MARKER], soname="other.so")},
            self.measurements | {ENTRY: replace(self.measurements[ENTRY], needed=("libc.so.6",))},
            self.measurements | {ENTRY: replace(self.measurements[ENTRY], interpreter=LIBC)},
        ):
            with self.assertRaises(elf.Refused):
                capture._resolve_closure(modified)

    def test_manifest_or_descriptor_refused(self):
        for descriptor, uid, gid, manifest in (
            (-1, 0, 0, MANIFEST),
            (False, 0, 0, MANIFEST),
            (0, False, 0, MANIFEST),
            (0, 0, 2**32 - 1, MANIFEST),
            (0, 0, 0, MANIFEST + b" "),
        ):
            with self.assertRaises(elf.Refused):
                capture.capture_static_bundle(descriptor, uid, gid, manifest)


@unittest.skipUnless(ASSETS, "requires the exact four inert ELF files via OC_RUNNABLE_ELF_ASSETS")
class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stage = self.work / "stage"
        self.stage.mkdir()
        self.dirs = [self.stage, self.stage / "bin", self.stage / "lib64"]
        for directory in self.dirs[1:]:
            directory.mkdir()
        for path, member in elf._manifest(MANIFEST).items():
            dest = self.stage / path[1:]
            shutil.copyfile(Path(ASSETS) / dest.name, dest)
            dest.chmod(int(member["mode"], 8))
        for directory in self.dirs:
            directory.chmod(0o555)
            self.addCleanup(directory.chmod, 0o700)
        self.fd = os.open(self.stage, os.O_PATH | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.uid, self.gid = os.getuid(), os.getgid()

    def run_capture(self):
        return capture.capture_static_bundle(self.fd, self.uid, self.gid, MANIFEST)

    def test_exact_closed_capture_and_independent_byte_strings(self):
        receipt = self.run_capture()
        self.assertEqual(receipt.manifest_sha256, hashlib.sha256(MANIFEST).hexdigest())
        self.assertEqual(sum(item.size for item in receipt.members), 3_577_704)
        by_path = {item.relative_path: item for item in receipt.members}
        self.assertEqual(set(by_path), {path[1:] for path in (ENTRY, LOADER, MARKER, LIBC)})
        self.assertEqual(by_path[ENTRY[1:]].dependencies, (MARKER[1:], LIBC[1:]))
        self.assertEqual(by_path[ENTRY[1:]].interpreter, LOADER[1:])
        self.assertEqual(by_path[LIBC[1:]].dependencies, (LOADER[1:],))
        for item in receipt.members:
            current = (self.stage / item.relative_path).stat()
            self.assertEqual((item.device, item.inode), (current.st_dev, current.st_ino))
            self.assertEqual(item.sha256, hashlib.sha256(item.data).hexdigest())
        entry = by_path[ENTRY[1:]]
        (self.stage / "bin").chmod(0o700)
        (self.stage / entry.relative_path).unlink()
        (self.stage / entry.relative_path).write_bytes(b"later path contents")
        self.assertEqual(entry.sha256, hashlib.sha256(entry.data).hexdigest())

    def test_directory_and_file_modes(self):
        for path, mode in ((self.stage, 0o555), (self.stage / "bin", 0o555),
                           (self.stage / "lib64", 0o555), (self.stage / MARKER[1:], 0o444)):
            path.chmod(0o700)
            with self.subTest(path=path.name), self.assertRaises(elf.Refused):
                self.run_capture()
            path.chmod(mode)

    def test_uid_and_gid_are_required_independently(self):
        for uid, gid in ((self.uid + 1, self.gid), (self.uid, self.gid + 1)):
            with self.assertRaises(elf.Refused):
                capture.capture_static_bundle(self.fd, uid, gid, MANIFEST)

    def test_supply_inventory_extra_tree_and_missing_file(self):
        directory = self.stage / "lib64"
        directory.chmod(0o700)
        extra = directory / "unused"
        extra.mkdir()
        directory.chmod(0o555)
        with self.assertRaises(elf.Refused):
            self.run_capture()
        directory.chmod(0o700)
        extra.rmdir()
        (self.stage / MARKER[1:]).unlink()
        directory.chmod(0o555)
        with self.assertRaises(elf.Refused):
            self.run_capture()

    def test_symlink_and_hardlink_refused(self):
        directory = self.stage / "lib64"
        target = self.stage / MARKER[1:]
        relocated = self.work / "original"
        directory.chmod(0o700)
        target.rename(relocated)
        for link in (os.symlink, os.link):
            link(relocated, target)
            directory.chmod(0o555)
            with self.assertRaises(elf.Refused):
                self.run_capture()
            directory.chmod(0o700)
            target.unlink()

    def test_visible_replacement_with_identical_bytes_refused(self):
        path = self.stage / MARKER[1:]
        inspect = elf.inspect_member

        def replace_after_read(manifest, member, data):
            measured = inspect(manifest, member, data)
            if member == MARKER:
                pending = self.work / "replacement"
                pending.write_bytes(data)
                pending.chmod(0o444)
                path.parent.chmod(0o700)
                pending.replace(path)
                path.parent.chmod(0o555)
            return measured

        with patch.object(elf, "inspect_member", side_effect=replace_after_read), self.assertRaises(elf.Refused):
            self.run_capture()


if __name__ == "__main__":
    unittest.main()
