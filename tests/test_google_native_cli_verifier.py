"""Deterministic offline fixture tests. This suite starts no child processes."""

from contextlib import ExitStack
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from oc_google import native_cli_verifier as verifier


LOADER = "ld-linux-x86-64.so.2"
INTERPRETER = b"/lib64/ld-linux-x86-64.so.2\x00"
ENTRY = "bin/agy"
LIBRARY = "lib64/libexample.so.1"
TRANSITIVE = "lib64/libdependency.so.2"
LOADER_PATH = f"lib64/{LOADER}"
STRINGS, DYNAMIC, INTERP = 384, 512, 768
BASE = 0x10000
HEADER_SIZE, PROGRAM_SIZE = 64, 56


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return json.dumps(value, sort_keys=True).encode("ascii")


def elf(*needed, interpreter=None, extra_dynamic=()):
    data = bytearray(1024)
    ident = b"\x7fELF\x02\x01\x01\0" + bytes(8)
    struct.pack_into("<16sHHIQQQIHHHHHH", data, 0, ident, 3, 62, 1, 0, HEADER_SIZE,
                     0, 0, HEADER_SIZE, PROGRAM_SIZE, 2 + (interpreter is not None), 0, 0, 0)
    position = STRINGS + 1
    dynamic = []
    for name in needed:
        dynamic.append((1, position - STRINGS))
        encoded = name.encode("ascii") + b"\0"
        data[position:position + len(encoded)] = encoded
        position += len(encoded)
    dynamic.extend(((5, BASE + STRINGS), (10, position - STRINGS), *extra_dynamic, (0, 0)))
    for index, (tag, value) in enumerate(dynamic):
        struct.pack_into("<qQ", data, DYNAMIC + index * 16, tag, value)
    programs = [(1, 5, 0, BASE, BASE, len(data), len(data), 4096),
                (2, 4, DYNAMIC, BASE + DYNAMIC, BASE + DYNAMIC, len(dynamic) * 16, len(dynamic) * 16, 8)]
    if interpreter is not None:
        data[INTERP:INTERP + len(interpreter)] = interpreter
        programs.append((3, 4, INTERP, BASE + INTERP, BASE + INTERP, len(interpreter), len(interpreter), 1))
    for index, program in enumerate(programs):
        struct.pack_into("<IIQQQQQQ", data, HEADER_SIZE + index * PROGRAM_SIZE, *program)
    return bytes(data)


class Bundle:
    def __init__(self, root):
        self.root = root
        self.root.mkdir()
        for directory in ("bin", "lib64"):
            (root / directory).mkdir()
        self.files = {}
        self.graph = {ENTRY: ["libexample.so.1"], LIBRARY: ["libdependency.so.2"],
                      TRANSITIVE: ["libexample.so.1", LOADER], LOADER_PATH: [LOADER]}
        for path, needed in self.graph.items():
            role = {ENTRY: "entry", LOADER_PATH: "loader"}.get(path, "library")
            self.write(path, elf(*needed, interpreter=INTERPRETER if path == ENTRY else None), role)
        settings = {"externalConfig": False, "network": False, "tools": [], "useG1Credits": False}
        self.write("settings.json", json_bytes({"schema": "synthetic-settings@1", **settings}))
        self.write("release.json", json_bytes({"schema": "synthetic-release@1", "kind": "synthetic",
                                               "entrySha256": self.files[ENTRY]["sha256"]}))
        self.write("runtime.json", json_bytes({
            "schema": "synthetic-runtime@1",
            "image": "synthetic-google-cli-guest@1",
            "policy": "synthetic-deny-tools-network-credits@1",
            "libraryPath": "/lib64",
            "loader": LOADER_PATH,
            "needed": self.graph,
        }))
        self.write("effective.json", json_bytes({
            "schema": "synthetic-effective@1",
            "entrySha256": self.files[ENTRY]["sha256"],
            "runtimeSha256": self.files["runtime.json"]["sha256"],
            "settingsSha256": self.files["settings.json"]["sha256"],
            "configInputs": ["/settings.json"],
            "argv": ["/bin/agy", "acp"],
            "cwd": "/synthetic/empty",
            "environment": {"HOME": "/synthetic/home", "XDG_CACHE_HOME": "/synthetic/cache",
                            "XDG_CONFIG_HOME": "/synthetic/config", "XDG_DATA_HOME": "/synthetic/data",
                            "XDG_RUNTIME_DIR": "/synthetic/runtime", "XDG_STATE_HOME": "/synthetic/state"},
            "settings": settings,
        }))

    def write(self, path, data, role=None):
        if role is None:
            role = self.files.get(path, {}).get("role", "record")
        member = self.root / path
        if member.exists():
            member.chmod(0o600)
        member.write_bytes(data)
        member.chmod(0o555 if role in {"loader", "entry"} else 0o444)
        self.files[path] = {"role": role, "size": len(data), "sha256": digest(data)}

    def edit_record(self, path, edit):
        value = json.loads((self.root / path).read_bytes())
        edit(value)
        self.write(path, json_bytes(value))
        if path == "settings.json":
            self.edit_record("effective.json", lambda record: record.update(settingsSha256=self.files[path]["sha256"]))
        if path == "runtime.json":
            self.edit_record("effective.json", lambda record: record.update(runtimeSha256=self.files[path]["sha256"]))

    def manifest(self):
        return {"schema": "google-cli-artifacts@1", "kind": "synthetic", "architecture": "x86_64-gnu-linux",
                "argv": ["/bin/agy", "acp"], "files": self.files}

    def seal(self, data=None):
        self.root.chmod(0o700)
        if data is None:
            data = json_bytes(self.manifest())
        self.write("manifest.json", data)
        del self.files["manifest.json"]
        for directory in ("bin", "lib64", "."):
            (self.root / directory).chmod(0o555)
        return digest(data)

    def cleanup(self):
        for directory in (".", "bin", "lib64", "old-lib64", "new-lib64"):
            path = self.root / directory
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-google-cli-test-")))
        self.number = 0
        for module, name in ((subprocess, "Popen"), (os, "system"), (socket, "socket")):
            self.enterContext(patch.object(module, name, side_effect=AssertionError("offline boundary crossed")))
        for name in dir(os):
            if name.startswith(("exec", "spawn", "posix_spawn", "fork")):
                self.enterContext(patch.object(os, name, side_effect=AssertionError("a process would start")))

    def bundle(self):
        self.number += 1
        bundle = Bundle(self.scratch / f"tree-{self.number}")
        self.addCleanup(bundle.cleanup)
        return bundle

    def verify(self, bundle, pin, *, owner=None):
        fd = os.open(bundle.root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            result = verifier.verify_synthetic_bundle(fd, os.getuid() if owner is None else owner, pin)
        finally:
            self.assertGreater(os.fstat(fd).st_ino, 0, "the caller still owns its descriptor")
            os.close(fd)
        return result

    def refuses(self, bundle, pin):
        with self.assertRaisesRegex(verifier.ArtifactRefusal, "^Synthetic Google CLI bundle refused$"):
            self.verify(bundle, pin)

    def test_deterministic_closed_graph_with_cycle_and_loader_self_dependency(self):
        bundle = self.bundle()
        pin = bundle.seal()
        self.assertEqual(pin, self.bundle().seal())
        self.assertEqual(self.verify(bundle, pin), verifier.SyntheticBundleVerified(pin))

    def test_entry_loader_and_transitive_bytes_cannot_repin_themselves(self):
        for path in (ENTRY, LOADER_PATH, LIBRARY, TRANSITIVE):
            with self.subTest(path=path):
                bundle = self.bundle()
                external_pin = bundle.seal()
                old = (bundle.root / path).read_bytes()
                bundle.write(path, old[:-1] + b"x")
                self.refuses(bundle, external_pin)
                self.assertNotEqual(bundle.seal(), external_pin)
                self.refuses(bundle, external_pin)

    def test_graph_and_loader_controls_under_freshly_pinned_manifest(self):
        cases = {
            "interpreter": elf("libexample.so.1", interpreter=b"/lib64/unknown.so.2\0"),
            "no interpreter": elf("libexample.so.1"),
            "missing dependency": elf("libmissing.so.1", interpreter=INTERPRETER),
            "unreferenced objects": elf(interpreter=INTERPRETER),
            "escape": elf("../libexample.so.1", interpreter=INTERPRETER),
            "absolute": elf("/lib64/libexample.so.1", interpreter=INTERPRETER),
            "duplicates": elf("libexample.so.1", "libexample.so.1", interpreter=INTERPRETER),
        }
        for tag in (15, 29, 0x6FFFFEFB, 0x6FFFFEFC, 0x7FFFFFFF, 0x7FFFFFFD, 0x6FFFFFFB):
            cases[f"dynamic tag {tag}"] = elf("libexample.so.1", interpreter=INTERPRETER, extra_dynamic=((tag, 1),))
        for case, changed in cases.items():
            with self.subTest(case=case):
                bundle = self.bundle()
                bundle.write(ENTRY, changed)
                entry_sha = bundle.files[ENTRY]["sha256"]
                for record in ("release.json", "effective.json"):
                    bundle.edit_record(record, lambda obj: obj.update(entrySha256=entry_sha))
                if case in {"missing dependency", "unreferenced objects"}:
                    names = ["libmissing.so.1"] if case == "missing dependency" else []
                    bundle.edit_record("runtime.json", lambda obj: obj["needed"].update({ENTRY: names}))
                self.refuses(bundle, bundle.seal())

    def test_elf_malformed_class_machine_headers_and_dynamic_range(self):
        patches = ((4, "<B", 1), (18, "<H", 183), (32, "<Q", 1000), (56, "<H", 0xffff),
                   (HEADER_SIZE + 32, "<Q", 2**63), (HEADER_SIZE + PROGRAM_SIZE + 16, "<Q", BASE + DYNAMIC + 8),
                   (DYNAMIC + 16 + 8, "<Q", BASE + 1024), (DYNAMIC + 3 * 16, "<q", 1))
        for offset, encoding, value in patches:
            with self.subTest(offset=offset, encoding=encoding, value=value):
                bundle = self.bundle()
                changed = bytearray((bundle.root / ENTRY).read_bytes())
                struct.pack_into(encoding, changed, offset, value)
                bundle.write(ENTRY, bytes(changed))
                entry_sha = bundle.files[ENTRY]["sha256"]
                for record in ("release.json", "effective.json"):
                    bundle.edit_record(record, lambda obj: obj.update(entrySha256=entry_sha))
                self.refuses(bundle, bundle.seal())

    def test_elf_rejects_ambiguous_memory_only_load_mapping(self):
        bundle = self.bundle()
        changed = bytearray((bundle.root / ENTRY).read_bytes())
        struct.pack_into("<H", changed, 56, 4)
        # An empty file mapping can still overwrite the page containing DT_STRTAB.
        struct.pack_into("<IIQQQQQQ", changed, HEADER_SIZE + 3 * PROGRAM_SIZE,
                         1, 6, 0, BASE, BASE, 0, 4096, 4096)
        bundle.write(ENTRY, bytes(changed))
        entry_sha = bundle.files[ENTRY]["sha256"]
        for record in ("release.json", "effective.json"):
            bundle.edit_record(record, lambda obj: obj.update(entrySha256=entry_sha))
        self.refuses(bundle, bundle.seal())

    def test_elf_rejects_unmeasured_program_header_and_interpreter_mappings(self):
        for case in ("unbound PT_PHDR", "unmapped PHDR table", "aliased PHDR table",
                     "unmapped PT_INTERP", "mismapped PT_INTERP"):
            with self.subTest(case=case):
                bundle = self.bundle()
                changed = bytearray((bundle.root / ENTRY).read_bytes())
                if case == "unbound PT_PHDR":
                    end = HEADER_SIZE + 3 * PROGRAM_SIZE
                    changed[HEADER_SIZE + PROGRAM_SIZE:end + PROGRAM_SIZE] = changed[HEADER_SIZE:end]
                    struct.pack_into("<H", changed, 56, 4)
                    struct.pack_into("<IIQQQQQQ", changed, HEADER_SIZE,
                                     6, 4, HEADER_SIZE, BASE + HEADER_SIZE, BASE + HEADER_SIZE, 0, 0, 8)
                elif case == "unmapped PHDR table":
                    # The only load covers the dynamic and string tables but omits the PHDR table.
                    struct.pack_into("<QQQQQ", changed, HEADER_SIZE + 8,
                                     STRINGS, BASE + STRINGS, BASE + STRINGS, 1024 - STRINGS, 1024 - STRINGS)
                elif case == "aliased PHDR table":
                    struct.pack_into("<H", changed, 56, 4)
                    struct.pack_into("<IIQQQQQQ", changed, HEADER_SIZE + 3 * PROGRAM_SIZE,
                                     1, 4, 0, BASE + 8192, BASE + 8192, 192, 192, 4096)
                else:
                    # Preserve exact interpreter file bytes while changing their virtual mapping.
                    address = BASE + (8192 if case == "unmapped PT_INTERP" else INTERP + 8)
                    struct.pack_into("<Q", changed, HEADER_SIZE + 2 * PROGRAM_SIZE + 16, address)
                bundle.write(ENTRY, bytes(changed))
                entry_sha = bundle.files[ENTRY]["sha256"]
                for record in ("release.json", "effective.json"):
                    bundle.edit_record(record, lambda obj: obj.update(entrySha256=entry_sha))
                self.refuses(bundle, bundle.seal())

    def test_manifest_schema_bounds_and_duplicate_keys(self):
        def change_size(obj, value):
            obj["files"][ENTRY]["size"] = value

        edits = (
            lambda obj: obj.update(kind="vendor"),
            lambda obj: obj.update(extra=True),
            lambda obj: obj.update(argv=["agy", "acp"]),
            lambda obj: obj["files"].update({"lib64/../escape.so": obj["files"][LIBRARY]}),
            lambda obj: obj["files"].pop(LOADER_PATH),
            lambda obj: obj["files"][ENTRY].update(role="library"),
            lambda obj: change_size(obj, True),
            lambda obj: change_size(obj, 1.0),
            lambda obj: change_size(obj, 0),
            lambda obj: change_size(obj, verifier._MAX_MEMBER + 1),
        )
        for edit in edits:
            with self.subTest(edit=edit):
                bundle = self.bundle()
                manifest = bundle.manifest()
                edit(manifest)
                self.refuses(bundle, bundle.seal(json_bytes(manifest)))
        for contents in (b'{"kind":"synthetic","kind":"synthetic"}', b"\xef\xbb\xbf{}", b'{"extra":NaN}',
                         b"[" * 2500, b" " * (verifier._MAX_JSON + 1)):
            bundle = self.bundle()
            self.refuses(bundle, bundle.seal(contents))

    def test_aggregate_budget_refuses_before_member_capture(self):
        bundle = self.bundle()
        manifest = bundle.manifest()
        for index in range(9):
            manifest["files"][f"lib64/lib{index}.so"] = {
                "role": "library", "size": verifier._MAX_MEMBER, "sha256": "0" * 64,
            }
        pin = bundle.seal(json_bytes(manifest))
        with patch.object(verifier._Snapshot, "open_directories", side_effect=AssertionError("member walk started")):
            self.refuses(bundle, pin)

    def test_closed_settings_and_effective_evidence(self):
        changes = {
            "entry binding": ("release.json", lambda obj: obj.update(entrySha256="0" * 64)),
            "image": ("runtime.json", lambda obj: obj.update(image="third-party")),
            "policy": ("runtime.json", lambda obj: obj.update(policy="allow")),
            "runtime path": ("runtime.json", lambda obj: obj.update(libraryPath="/other")),
            "runtime dependencies": ("runtime.json", lambda obj: obj["needed"].update({ENTRY: []})),
            "credits": ("settings.json", lambda obj: obj.update(useG1Credits=True)),
            "boolean confusion": ("settings.json", lambda obj: obj.update(useG1Credits=0)),
            "tools": ("settings.json", lambda obj: obj.update(tools=["shell"])),
            "network": ("effective.json", lambda obj: obj["settings"].update(network=True)),
            "stale runtime": ("effective.json", lambda obj: obj.update(runtimeSha256="0" * 64)),
            "stale settings": ("effective.json", lambda obj: obj.update(settingsSha256="0" * 64)),
            "argv override": ("effective.json", lambda obj: obj.update(argv=["/bin/agy", "acp", "--tool"])),
            "cwd override": ("effective.json", lambda obj: obj.update(cwd="/somewhere")),
            "path override": ("effective.json", lambda obj: obj.update(configInputs=["/settings.json", "/other"])),
            "env override": ("effective.json", lambda obj: obj["environment"].update(LD_PRELOAD="/tmp/test.so")),
            "config omission": ("effective.json", lambda obj: obj.pop("configInputs")),
        }
        for case, (path, edit) in changes.items():
            with self.subTest(case=case):
                bundle = self.bundle()
                bundle.edit_record(path, edit)
                self.refuses(bundle, bundle.seal())

    def test_files_modes_types_ownership_and_exact_inventory(self):
        for case in ("symlink", "hardlink", "fifo", "writable", "privileged", "extra", "missing",
                     "dir symlink", "root writable", "wrong owner", "wrong member owner", "wrong size"):
            with self.subTest(case=case):
                bundle = self.bundle()
                pin = bundle.seal()
                member = bundle.root / LIBRARY
                if case in {"symlink", "hardlink", "fifo", "extra", "missing"}:
                    member.parent.chmod(0o700)
                    target = self.scratch / f"target-{bundle.root.name}"
                    if case in {"symlink", "hardlink", "fifo", "missing"}:
                        member.rename(target)
                    if case == "symlink":
                        member.symlink_to(target)
                    if case == "hardlink":
                        os.link(target, member)
                    if case == "fifo":
                        os.mkfifo(member, 0o444)
                    if case == "extra":
                        (member.parent / "extra").touch()
                    member.parent.chmod(0o555)
                elif case == "writable":
                    member.chmod(0o644)
                elif case == "privileged":
                    member.chmod(0o4444)
                elif case == "dir symlink":
                    bundle.root.chmod(0o700)
                    (bundle.root / "lib64").rename(bundle.root / "old-lib64")
                    (bundle.root / "lib64").symlink_to("old-lib64")
                    bundle.root.chmod(0o555)
                elif case == "root writable":
                    bundle.root.chmod(0o755)
                elif case == "wrong size":
                    bundle.write(LIBRARY, b"short")
                elif case == "wrong owner":
                    unexpected_uid = os.getuid() + 1
                    with self.assertRaises(verifier.ArtifactRefusal):
                        self.verify(bundle, pin, owner=unexpected_uid)
                    continue
                elif case == "wrong member owner":
                    member_inode = member.stat().st_ino
                    real_fstat = os.fstat

                    def wrong_owner(fd):
                        info = real_fstat(fd)
                        if info.st_ino == member_inode:
                            return SimpleNamespace(st_uid=info.st_uid + 1, st_dev=info.st_dev,
                                                   st_ino=info.st_ino, st_mode=info.st_mode)
                        return info

                    with patch.object(os, "fstat", side_effect=wrong_owner):
                        self.refuses(bundle, pin)
                    continue
                self.refuses(bundle, pin)

    def test_rewrites_during_read_and_between_hash_and_parse(self):
        bundle = self.bundle()
        pin = bundle.seal()
        member = bundle.root / ENTRY
        original = member.read_bytes()
        changed = original[:-1] + b"x"
        real_hash = hashlib.sha256

        def rewrite_during_hash(data):
            if data == original:
                member.chmod(0o755)
                member.write_bytes(changed)
                member.chmod(0o555)
            return real_hash(data)

        with patch.object(verifier.hashlib, "sha256", side_effect=rewrite_during_hash):
            self.refuses(bundle, pin)

        bundle.write(ENTRY, original)
        pin = bundle.seal()
        real_parse = verifier.dependency_names
        parsed = []

        def rewrite_before_parse(data, *, entry):
            if entry:
                member.chmod(0o755)
                member.write_bytes(changed)
                member.chmod(0o555)
                parsed.append(data)
            return real_parse(data, entry=entry)

        with patch.object(verifier, "dependency_names", side_effect=rewrite_before_parse):
            self.refuses(bundle, pin)
        self.assertEqual(parsed, [original])
        self.assertEqual(member.read_bytes(), changed)

    def test_replacement_before_final_inventory(self):
        for subtree in (False, True):
            with self.subTest(subtree=subtree):
                bundle = self.bundle()
                pin = bundle.seal()
                validate_records = verifier._confirm_records

                def replace(*args):
                    validate_records(*args)
                    directory = bundle.root / "lib64"
                    if subtree:
                        bundle.root.chmod(0o700)
                        directory.rename(bundle.root / "old-lib64")
                        directory.mkdir()
                        for source in (bundle.root / "old-lib64").iterdir():
                            destination = directory / source.name
                            destination.write_bytes(source.read_bytes())
                            destination.chmod(source.stat().st_mode & 0o777)
                        directory.chmod(0o555)
                        bundle.root.chmod(0o555)
                    else:
                        directory.chmod(0o700)
                        source = bundle.root / LIBRARY
                        replacement = directory / "new"
                        replacement.write_bytes(source.read_bytes())
                        replacement.chmod(0o444)
                        replacement.replace(source)
                        directory.chmod(0o555)

                with patch.object(verifier, "_confirm_records", side_effect=replace):
                    self.refuses(bundle, pin)

    def test_openat2_constraints_for_every_lookup_and_kernel_failure(self):
        bundle = self.bundle()
        pin = bundle.seal()
        cdll = ctypes.CDLL

        def trace(syscall_nr, parent, path, how, size):
            self.assertEqual(syscall_nr.value, 437)
            self.assertEqual(size.value, 24)
            self.assertEqual((how._obj.flags != 0, how._obj.mode, how._obj.resolve), (True, 0, 0x0d))
            return real_syscall(syscall_nr, parent, path, how, size)

        real_syscall = cdll(None, use_errno=True).syscall
        real_syscall.restype = ctypes.c_long
        callback = Mock(side_effect=trace)
        with patch.object(verifier.ctypes, "CDLL", return_value=Mock(syscall=callback)):
            self.verify(bundle, pin)
        paths = {call.args[2].value for call in callback.call_args_list}
        self.assertEqual(paths, {b"manifest.json", b"bin", b"lib64", b".", b"agy",
                                 b"libdependency.so.2", b"libexample.so.1", os.fsencode(LOADER),
                                 b"release.json", b"runtime.json", b"settings.json", b"effective.json"})

        for error in (errno.ENOSYS, errno.EINVAL, errno.EXDEV, errno.EPERM):
            def failure(*_args):
                ctypes.set_errno(error)
                return -1

            with patch.object(verifier.ctypes, "CDLL", return_value=Mock(syscall=Mock(side_effect=failure))):
                self.refuses(bundle, pin)

    def test_real_same_device_bind_in_isolated_mount_namespace(self):
        # Opt in as an isolated run with
        # unshare --user --map-root-user --mount env OC_TEST_GOOGLE_CLI_BIND=1 python3 -B -m unittest ...
        if os.environ.get("OC_TEST_GOOGLE_CLI_BIND") != "1":
            self.skipTest("requires the isolated mount test")
        libc = ctypes.CDLL(None, use_errno=True)
        # Create a fresh namespace even if the test was opted into on a capable host.
        if libc.unshare(ctypes.c_int(0x00020000)) != 0:
            self.fail("could not isolate the bind mount")
        ms_rec, ms_private, ms_bind = 0x4000, 0x40000, 0x1000
        self.assertEqual(libc.mount(None, b"/", None, ctypes.c_ulong(ms_rec | ms_private), None), 0)
        bundle = self.bundle()
        pin = bundle.seal()
        selected = bundle.root / "lib64"
        source = self.scratch / "bind-source"
        source.mkdir()
        self.addCleanup(source.chmod, 0o700)
        for member in selected.iterdir():
            copied = source / member.name
            copied.write_bytes(member.read_bytes())
            copied.chmod(member.stat().st_mode & 0o777)
        source.chmod(0o555)
        self.assertEqual(source.stat().st_dev, selected.stat().st_dev)
        self.assertEqual(libc.mount(os.fsencode(source), os.fsencode(selected), None, ctypes.c_ulong(ms_bind), None), 0)
        try:
            self.assertTrue(os.path.samestat(source.stat(), selected.stat()))
            self.refuses(bundle, pin)
        finally:
            self.assertEqual(libc.umount2(os.fsencode(selected), ctypes.c_int(0)), 0)
        self.verify(bundle, pin)

    def test_native_refuses_before_path_descriptor_or_environment_inspection(self):
        bundle = self.bundle()
        pin = bundle.seal()
        fd = os.open(bundle.root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)

        def tripwire(*_args, **_kwargs):
            raise AssertionError("native refusal inspected its environment or supplied input")

        class UnexpectedInput:
            __fspath__ = __int__ = __index__ = __repr__ = __bool__ = tripwire
            __getitem__ = __iter__ = get = tripwire

        with ExitStack() as stack:
            # Resolve these targets before os is patched: a coverage tracer inspects newly loaded
            # code with the os functions that the tripwires replace.
            stack.enter_context(patch("builtins.open", side_effect=tripwire))
            stack.enter_context(patch.object(verifier, "_openat2", side_effect=tripwire))
            for name in ("open", "fstat", "stat", "lstat", "scandir", "read", "dup", "fspath", "getenv",
                         "getuid", "geteuid", "uname", "close"):
                stack.enter_context(patch.object(os, name, side_effect=tripwire))
            stack.enter_context(patch.object(os, "environ", UnexpectedInput()))
            for args in ((fd, 1000, pin), (UnexpectedInput(), UnexpectedInput(), UnexpectedInput())):
                with self.assertRaisesRegex(verifier.ArtifactRefusal, "^Google CLI native admission is closed$"):
                    verifier.refuse_native_admission(*args)

    def test_refusal_and_success_close_internally_owned_descriptors(self):
        bundle = self.bundle()
        pin = bundle.seal()
        before = set(os.listdir("/proc/self/fd"))
        self.verify(bundle, pin)
        self.refuses(bundle, "0" * 64)
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)


if __name__ == "__main__":
    unittest.main()
