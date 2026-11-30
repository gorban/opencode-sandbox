"""Offline package checks with synthetic data files and a private literal Git tree."""

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import split_package as package


MANIFEST = package.MANIFEST
CONTROL = package.CONTROL
IMAGE = package.musl_intake.IMAGE
SOURCE = package.musl_intake.SOURCE
ERROR = package.PreflightError
CAPACITY = package.Capacity(8 << 30, 8 << 30)
CONFIG = b'{"synthetic-config":true}'
TEST_IMAGE = b"synthetic stock OCI data"
TEST_SOURCE = b"synthetic image-build source data"
FIRST_PATH = "zero"
SECOND_PATH = "z" * 105 + "/module"
FD_DIRECTORY = "/proc/self/fd"
SHORT_CAPACITY_ERROR = "falls short"
REVIEWED_INVENTORY_ERROR = "reviewed inventory"
TEST_MODULE = "module[1]"
TEST_SHA_PREFIX = "sha256:"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(data):
    return json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")


def independent_pins(stage):
    # Exercise the order, separator and precise integer framing independently.
    parts = [b"oc-i4f-split-package-v1\x00"]
    for name in (MANIFEST, CONTROL, IMAGE, SOURCE):
        raw = (stage / name).read_bytes()
        parts.extend((name.encode("ascii"), b"\x00", len(raw).to_bytes(8, byteorder="big"), raw))
    return package.DetachedPins(sha((stage / MANIFEST).read_bytes()), sha(b"".join(parts)))


def measure_fixture(image_fd, source_fd):
    for fd, expected in ((image_fd, TEST_IMAGE), (source_fd, TEST_SOURCE)):
        raw = os.pread(fd, len(expected) + 1, 0)
        if raw != expected:
            raise ERROR("synthetic intake pin mismatch")
    oci = {
        "file": IMAGE, "bytes": len(TEST_IMAGE), "sha256": sha(TEST_IMAGE),
        "manifest": TEST_SHA_PREFIX + "a" * 64, "source_local_manifest_pin": TEST_SHA_PREFIX + "b" * 64,
        "config_id": TEST_SHA_PREFIX + "c" * 64, "config_runtime": {"synthetic": True},
        "referenced_blob_count": 3,
        "layers": [{"digest": TEST_SHA_PREFIX + "d" * 64, "bytes": 10,
                    "diff_id": TEST_SHA_PREFIX + "e" * 64, "expanded_bytes": 200}],
        "elf": {"stock": {"sha256": "f" * 64}}, "aliases": {"loader": "libc"},
    }
    source = {
        "file": SOURCE, "bytes": len(TEST_SOURCE), "sha256": sha(TEST_SOURCE),
        "commit": "1" * 40, "tree": "2" * 40, "containerfile_agent_sha256": "3" * 64,
    }
    return oci, source


class PackageChecks(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.scratch / "repo"
        self.repo.mkdir()
        self.output = self.scratch / "output"
        self.output.mkdir(mode=0o700)
        self.git("init", "-q", "--object-format=sha1", "--template=")
        capture = self.repo / package.CAPTURE
        capture.parent.mkdir(parents=True)
        capture.write_bytes(Path(__file__).with_name("capture.py").read_bytes())
        launcher = b'#!/bin/bash\natomic_host_file "$BUILD/Containerfile.agent" 0644 <<\'EOF\'\nFROM fixture\nEOF\n'
        (self.repo / "oc-sandbox").write_bytes(launcher)
        (self.repo / TEST_MODULE).write_bytes(b"trusted tool\n")
        (self.repo / TEST_MODULE).chmod(0o755)
        (self.repo / "empty").touch()
        (self.repo / "link").symlink_to(TEST_MODULE)
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-q", "-m", "fixture")
        head = self.git("rev-parse", "HEAD")
        tree = self.git("rev-parse", "HEAD^{tree}")
        self.controller = package.Controller(head, tree, sha(launcher), sha(b"FROM fixture\n"), sha(capture.read_bytes()))
        self.selection = package.Selection("1234567890abcdef" * 2, "2026-11-30", self.controller, (
            self.pin(FIRST_PATH, "empty", ("controller",)),
            self.pin(SECOND_PATH, TEST_MODULE, ("observer", "terminal")),
        ), 512)
        self.image_fd = self.data_file(IMAGE, TEST_IMAGE)
        self.source_fd = self.data_file(SOURCE, TEST_SOURCE)
        self.data = package.HeldDataInputs(self.image_fd, self.source_fd, self.output, CAPACITY)
        self.measure = self.enterContext(patch.object(package.musl_intake, "measure_archives", side_effect=measure_fixture))
        self.runtime = self.enterContext(patch.object(package.musl_intake, "runtime_provenance",
                                                     side_effect=AssertionError("ambient runtime lookup")))

    def git(self, *args):
        return subprocess.check_output(("/usr/bin/git", "-C", str(self.repo), *args), env=package.GIT_ENV).decode().strip()

    def pin(self, path, repo_path, roles):
        raw = (self.repo / repo_path).read_bytes()
        blob = self.git("hash-object", "--no-filters", "--", repo_path)
        return package.MemberPin(path, roles, sha(raw), package.GitOrigin(repo_path, blob))

    def data_file(self, name, data):
        path = self.scratch / name
        path.write_bytes(data)
        path.chmod(0o400)
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        return fd

    def assemble(self, selection=None, data=None):
        return package.assemble(self.repo, self.selection if selection is None else selection,
                                self.data if data is None else data)

    def verify(self, stage, *, selection=None, pins=None, capacity=CAPACITY):
        expected = package.Expectations(self.selection if selection is None else selection,
                                        independent_pins(stage) if pins is None else pins, capacity)
        fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY)
        try:
            return package.verify_stage(fd, expected)
        finally:
            os.close(fd)

    def update(self, stage, transform):
        path = stage / MANIFEST
        record = json.loads(path.read_bytes())
        transform(record)
        path.write_bytes(json_bytes(record))

    def change_control(self, stage, raw):
        (stage / CONTROL).write_bytes(raw)
        self.update(stage, lambda manifest: manifest["control"].update(sha256=sha(raw), bytes=len(raw)))

    def test_deterministic_round_trip_and_independent_framing(self):
        os.lseek(self.image_fd, 2, os.SEEK_SET)
        with patch.dict(os.environ, {"GIT_DIR": "/dev/null", "GIT_CONFIG_COUNT": "1",
                                     "GIT_CONFIG_KEY_0": "core.bare", "GIT_CONFIG_VALUE_0": "true"}):
            built = self.assemble()
        self.assertEqual(os.lseek(self.image_fd, 0, os.SEEK_CUR), 2)
        self.assertEqual(independent_pins(built.stage), built.measurement.pins)
        self.assertEqual(self.assemble().measurement.pins, built.measurement.pins)
        self.assertEqual(self.verify(built.stage, pins=built.measurement.pins), built.measurement)
        self.assertTrue(built.measurement.containerfile_agent_changed)
        manifest = json.loads((built.stage / MANIFEST).read_bytes())
        self.assertEqual([member["bytes"] for member in manifest["control"]["members"]], [0, 13])
        self.assertEqual(manifest["oci"]["sha256"], sha(TEST_IMAGE))
        self.assertEqual(manifest["image_build_source"]["sha256"], sha(TEST_SOURCE))
        self.assertEqual(manifest["oci"]["closure_sha256"],
                         sha(json_bytes(measure_fixture(self.image_fd, self.source_fd)[0])))
        self.runtime.assert_not_called()

    def test_fixed_config_and_independent_config_pin(self):
        digest = sha(CONFIG)
        pin = package.MemberPin("opencode.json", ("stock-config",), digest, None)
        selection = replace(self.selection, members=(pin, *self.selection.members), config_sha256=digest)
        data = replace(self.data, fixed_config=CONFIG)
        with patch.object(package, "CONFIG_SHA", digest):
            built = self.assemble(selection, data)
            self.assertEqual(self.verify(built.stage, selection=selection, pins=built.measurement.pins),
                             built.measurement)
            wrong_config = replace(data, fixed_config=b"unexpected")
            with self.assertRaisesRegex(ERROR, "config bytes"):
                self.assemble(selection, wrong_config)
            second_config = replace(pin, path="second")
            duplicate = replace(selection, members=(pin, second_config, *self.selection.members))
            with self.assertRaisesRegex(ERROR, "config count"):
                self.assemble(duplicate, data)
            missing_pin = replace(selection, config_sha256=None)
            with self.assertRaisesRegex(ERROR, "config pin"):
                self.assemble(missing_pin, data)
            with self.assertRaisesRegex(ERROR, "unrequested fixed config"):
                self.assemble(self.selection, data)

    def test_independent_case_date_and_provenance(self):
        built = self.assemble()
        for change in (
            {"case_id": "2" * 32},
            {"utc_day": "2026-11-29"},
            {"controller": replace(self.controller, launcher_sha256="9" * 64)},
        ):
            selection = replace(self.selection, **change)
            with self.subTest(change=change), self.assertRaisesRegex(ERROR, "case|provenance"):
                self.verify(built.stage, selection=selection)
        for change in (
            {"tree": "0" * 40}, {"commit": self.controller.tree},
            {"launcher_sha256": "a" * 64}, {"containerfile_agent_sha256": "a" * 64},
            {"capture_sha256": "a" * 64},
        ):
            controller = replace(self.controller, **change)
            selection = replace(self.selection, controller=controller)
            with self.subTest(change=change), self.assertRaisesRegex(ERROR, "commit|provenance"):
                self.assemble(selection)
        for change in ({"utc_day": "2026-02-29"}, {"case_id": "0" * 32}):
            selection = replace(self.selection, **change)
            with self.subTest(change=change), self.assertRaisesRegex(ERROR, "case ID|UTC day"):
                self.assemble(selection)

    def test_literal_git_entry_modes_and_blob_pins(self):
        first, second = self.selection.members
        for origin, digest, expected in (
            (replace(second.origin, blob=first.origin.blob), second.sha256, "Git blob ID"),
            (second.origin, first.sha256, "SHA-256"),
            (replace(second.origin, repo_path="link"), second.sha256, "regular blob"),
            (replace(second.origin, repo_path="module*"), second.sha256, "literal Git"),
            (replace(second.origin, repo_path="oc-sandbox"), second.sha256, "launcher restricted"),
        ):
            member = replace(second, origin=origin, sha256=digest)
            selection = replace(self.selection, members=(first, member))
            with self.subTest(origin=origin), self.assertRaisesRegex(ERROR, expected):
                self.assemble(selection)
        stage = self.assemble().stage
        origin = replace(second.origin, blob=first.origin.blob)
        self.update(stage, lambda manifest: manifest["control"]["members"][1]["origin"].update(blob=origin.blob))
        selection = replace(self.selection, members=(first, replace(second, origin=origin)))
        with self.assertRaisesRegex(ERROR, "Git blob mismatch"):
            self.verify(stage, selection=selection)

    def test_detached_pins_are_independent_and_manifest_checked_first(self):
        built = self.assemble()
        for key in ("manifest_sha256", "package_sha256"):
            wrong = replace(built.measurement.pins, **{key: "0" * 64})
            with self.subTest(key=key), self.assertRaisesRegex(ERROR, key.split("_")[0] + " pin"):
                self.verify(built.stage, pins=wrong)
        (built.stage / MANIFEST).write_bytes(b"invalid JSON")
        with (
            patch.object(package, "_read_manifest", side_effect=AssertionError("decoded before checking pin")),
            self.assertRaisesRegex(ERROR, "manifest pin"),
        ):
            self.verify(built.stage, pins=built.measurement.pins)

    def test_repinned_manifest_does_not_expand_selection(self):
        stage = self.assemble().stage
        original = (stage / MANIFEST).read_bytes()
        for mutate, expected in (
            (lambda record: record["control"]["members"].append(record["control"]["members"][0]), "member count"),
            (lambda record: record["control"]["members"][0].update(roles=["stock"]), REVIEWED_INVENTORY_ERROR),
            (lambda record: record["capacity"].update(evidence_bytes=511), "evidence budget"),
            (lambda record: record["control"]["members"][0].update(bytes=False), REVIEWED_INVENTORY_ERROR),
            (lambda record: record["control"]["members"][0]["origin"].update(extra=True), REVIEWED_INVENTORY_ERROR),
        ):
            with self.subTest(expected=expected):
                (stage / MANIFEST).write_bytes(original)
                self.update(stage, mutate)
                with self.assertRaisesRegex(ERROR, expected):
                    self.verify(stage)

    def test_json_encoding_key_closure_and_caps(self):
        stage = self.assemble().stage
        path = stage / MANIFEST
        original = path.read_bytes()
        for data, expected in (
            (original + b"\n", "noncanonical"), (b"\xef\xbb\xbf" + original, "manifest JSON"),
            (b'{"schema":null,' + original[1:], "duplicate"), (b"\xff" + original, "manifest JSON"),
            (b'{"bad":NaN}', "number"), (b'{"bad":1e999}', "number"),
            (json_bytes({**json.loads(original), "unreviewed": True}), "field set"),
            (b" " * (package.MAX_MANIFEST + 1), "size outside"),
        ):
            with self.subTest(expected=expected):
                path.write_bytes(data)
                with self.assertRaisesRegex(ERROR, expected):
                    self.verify(stage)

    def test_manifest_and_control_include_their_exact_upper_bounds(self):
        stage = self.assemble().stage
        path = stage / MANIFEST
        original = path.read_bytes()
        first, second = self.selection.members
        role = first.roles[0] + "r" * (package.MAX_MANIFEST - len(original))
        selection = replace(self.selection, members=(replace(first, roles=(role,)), second))
        self.update(stage, lambda manifest: manifest["control"]["members"][0].update(roles=[role]))
        self.assertEqual(path.stat().st_size, package.MAX_MANIFEST)
        self.verify(stage, selection=selection)

        manifest = json.loads(original)
        manifest["control"]["members"].pop()
        manifest["control"]["bytes"] = package.MAX_CONTROL
        manifest["control"]["members"][0]["bytes"] = package.MAX_CONTROL - 3 * package.BLOCK
        selection = replace(self.selection, members=(first,))
        package._read_manifest(json_bytes(manifest), selection)
        manifest["control"]["bytes"] += package.BLOCK
        manifest["control"]["members"][0]["bytes"] += package.BLOCK
        oversized = json_bytes(manifest)
        with self.assertRaisesRegex(ERROR, "invalid control archive pin"):
            package._read_manifest(oversized, selection)

    def test_exact_ustar_path_fields_and_termination(self):
        stage = self.assemble().stage
        control = (stage / CONTROL).read_bytes()
        self.assertEqual(control[100:124], b"0000444\0" + b"0000000\0" * 2)
        self.assertEqual(control[257:265], b"ustar\0" + b"00")
        self.assertEqual(control[512:518], b"module")
        self.assertEqual(control[857:962], b"z" * 105)
        self.assertEqual(control[-1024:], bytes(1024))
        for at, value, message in ((104, b"6", "header"), (156, b"1", "header"),
                                   (124, b"\x80", "header"), (155, b"\0", "header"),
                                   (1040, b"\x01", "padding"), (len(control) - 1, b"x", "terminator")):
            with self.subTest(at=at):
                self.change_control(stage, control[:at] + value + control[at + 1:])
                with self.assertRaisesRegex(ERROR, message):
                    self.verify(stage)
        self.change_control(stage, control + bytes(512))
        with self.assertRaisesRegex(ERROR, "control size mismatch"):
            self.verify(stage)

    def test_role_names_require_printable_ascii(self):
        first, second = self.selection.members
        for role in ("stock\nreader", "stock\0reader", "stock-café"):
            member = replace(first, roles=(role,))
            selection = replace(self.selection, members=(member, second))
            with self.subTest(role=role), self.assertRaisesRegex(ERROR, "invalid reviewed member pin"):
                self.assemble(selection)

    def test_paths_and_count_limits(self):
        first, second = self.selection.members
        for path in ("/x", "x/", "x//y", "../x", ".", "x/./z", "a\\b", "é", "raw\n", "a" * 101,
                     "a" * 156 + "/file", first.path, first.path + "/x"):
            member = replace(second, path=path)
            selection = replace(self.selection, members=(first, member))
            with self.subTest(path=path), self.assertRaisesRegex(ERROR, "path|collision"):
                self.assemble(selection)
        for origin_path in ("../x", "empty", "empty/x"):
            origin = replace(second.origin, repo_path=origin_path)
            member = replace(second, origin=origin)
            selection = replace(self.selection, members=(first, member))
            with self.subTest(path=origin_path), self.assertRaisesRegex(ERROR, "path|collision"):
                self.assemble(selection)
        selection = replace(self.selection, members=(first,) * 129)
        with self.assertRaisesRegex(ERROR, "member count"):
            self.assemble(selection)
        self.assertEqual(package.MAX_CONTROL, 134_152_192)
        self.assertEqual(len(package._header("a" * 155 + "/" + "b" * 100, 0)), 512)
        with self.assertRaisesRegex(ERROR, "member size"):
            package._header("x", package.MAX_CONTROL + 1)

    def test_directory_file_modes_links_and_extras(self):
        stage = self.assemble().stage
        pins = independent_pins(stage)
        stage.chmod(0o755)
        with self.assertRaisesRegex(ERROR, "unsafe held stage"):
            self.verify(stage, pins=pins)
        stage.chmod(0o700)
        image = stage / IMAGE
        image.chmod(0o644)
        with self.assertRaisesRegex(ERROR, "unsafe held package file"):
            self.verify(stage, pins=pins)
        image.chmod(0o400)
        (stage / "extra").touch()
        with self.assertRaisesRegex(ERROR, "inventory"):
            self.verify(stage, pins=pins)
        (stage / "extra").unlink()
        for kind in ("hardlink", "symlink", "fifo"):
            with self.subTest(kind=kind):
                source = stage / SOURCE
                source.unlink()
                if kind == "hardlink":
                    os.link(image, source)
                elif kind == "symlink":
                    source.symlink_to(IMAGE)
                else:
                    os.mkfifo(source, 0o600)
                with self.assertRaisesRegex(ERROR, "unsafe held package file|expected a regular"):
                    self.verify(stage, pins=pins)

    def test_inode_or_inventory_change_with_all_descriptors_held(self):
        for change in ("same-bytes-inode", "extra-file", "same-file-metadata"):
            with self.subTest(change=change):
                stage = self.assemble().stage
                pins = independent_pins(stage)

                def drift(*args, change=change, stage=stage):
                    if change == "same-bytes-inode":
                        other = self.scratch / "replacement"
                        other.write_bytes(TEST_SOURCE)
                        other.chmod(0o600)
                        other.replace(stage / SOURCE)
                    elif change == "extra-file":
                        (stage / "extra").touch()
                    else:
                        (stage / SOURCE).chmod(0o400)
                    return measure_fixture(*args)

                with (
                    patch.object(package.musl_intake, "measure_archives", side_effect=drift),
                    self.assertRaisesRegex(ERROR, "changed|inventory"),
                ):
                    self.verify(stage, pins=pins)

    def test_intake_and_capacity_match_independent_observations(self):
        built = self.assemble()
        stage = built.stage
        original = (stage / MANIFEST).read_bytes()
        for record, field in (("oci", "closure_sha256"), ("image_build_source", "sha256")):
            with self.subTest(record=record):
                (stage / MANIFEST).write_bytes(original)
                self.update(stage, lambda manifest, record=record, field=field: manifest[record].update({field: "0" * 64}))
                with self.assertRaisesRegex(ERROR, "held OCI or image-build source"):
                    self.verify(stage)
        (stage / MANIFEST).write_bytes(original)
        required = built.measurement.required_bytes
        self.assertEqual(required, (stage / CONTROL).stat().st_size + 65536 + len(TEST_SOURCE)
                         + 2 * len(TEST_IMAGE) + 2 * 200 + (384 << 20) + self.selection.evidence_bytes)
        receipt = self.verify(stage, capacity=package.Capacity(required, required))
        self.assertEqual(receipt.pins, built.measurement.pins)
        self.assertEqual(receipt.required_bytes, required)
        for capacity in (package.Capacity(required - 1, required), package.Capacity(required, required - 1)):
            with self.subTest(capacity=capacity), self.assertRaisesRegex(ERROR, SHORT_CAPACITY_ERROR):
                self.verify(stage, capacity=capacity)
        self.update(stage, lambda manifest: manifest["capacity"].update(required_bytes=required - 1))
        with self.assertRaisesRegex(ERROR, "measured budget"):
            self.verify(stage)
        (stage / MANIFEST).write_bytes(original)
        (stage / IMAGE).write_bytes(b"x" * len(TEST_IMAGE))
        with self.assertRaisesRegex(ERROR, "synthetic intake pin"):
            self.verify(stage)

    def test_scratch_rmdir_failure_keeps_the_primary_error(self):
        insufficient = package.Capacity(1, 1)
        data = replace(self.data, capacity=insufficient)
        with (
            patch.object(package.os, "rmdir", side_effect=PermissionError("private cleanup detail")) as cleanup,
            self.assertRaisesRegex(ERROR, SHORT_CAPACITY_ERROR) as caught,
        ):
            self.assemble(data=data)
        cleanup.assert_called_once()
        self.assertEqual(caught.exception.__notes__, ["could not completely discard owned scratch stage"])

    def test_scratch_rmdir_note_survives_primary_oserror_wrapper(self):
        failure = OSError("primary diagnostic detail")
        failure.add_note("unrelated cause note")
        with (
            patch.object(package, "_assemble_stage", side_effect=failure),
            patch.object(package.os, "rmdir", side_effect=PermissionError("private cleanup detail")) as cleanup,
            self.assertRaisesRegex(ERROR, "^trusted source or held assembly input unavailable$") as caught,
        ):
            self.assemble()
        cleanup.assert_called_once()
        self.assertIs(caught.exception.__cause__, failure)
        self.assertEqual(getattr(caught.exception, "__notes__", None),
                         ["could not completely discard owned scratch stage"])

    def test_failure_closes_owned_fds_and_cleans_partial_stage(self):
        before = set(os.listdir(FD_DIRECTORY))
        insufficient = package.Capacity(1, 1)
        data = replace(self.data, capacity=insufficient)
        with self.assertRaisesRegex(ERROR, SHORT_CAPACITY_ERROR):
            self.assemble(data=data)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(set(os.listdir(FD_DIRECTORY)), before)
        self.assertEqual(os.pread(self.image_fd, len(TEST_IMAGE), 0), TEST_IMAGE)
        self.assertEqual(os.pread(self.source_fd, len(TEST_SOURCE), 0), TEST_SOURCE)
        built = self.assemble()
        with self.assertRaisesRegex(ERROR, SHORT_CAPACITY_ERROR):
            self.verify(built.stage, capacity=insufficient)
        self.assertEqual(set(os.listdir(FD_DIRECTORY)), before)
        flags = os.O_PATH | os.O_DIRECTORY
        fd = os.open(built.stage, flags)
        try:
            expected = package.Expectations(self.selection, built.measurement.pins, CAPACITY)
            with self.assertRaisesRegex(ERROR, "readable held descriptor"):
                package.verify_stage(fd, expected)
            self.assertTrue(os.fstat(fd))
        finally:
            os.close(fd)


if __name__ == "__main__":
    unittest.main()
