"""Tests for the shared metadata-only oc_providers contract and openai verify."""

import ast
from dataclasses import FrozenInstanceError
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import warnings
from unittest.mock import patch

from oc_egress import shim
from oc_openai import proof_gate, shell_cleanup_owner
from oc_openai.cli import Reason, RouteUnavailable, run
from oc_providers import (
    ActiveBinding,
    ConnectionStatus,
    PROVIDERS,
    ReadinessState,
    SavedProfile,
    VerifyResult,
)
from oc_providers.contracts import ProviderSessionAdapter, sanitize_display_text, scoped_provider_id
from oc_providers import seccomp as seccomp_mod
from oc_remote import bundle, image_builder, image_ledger, templates
from oc_workflow import statechart_v2


class _Terminal:
    def __init__(self, attended=True):
        self._attended = attended
        self.out = []
        self.err = []

    def attended(self):
        return self._attended

    def write(self, message):
        self.out.append(message)

    def error(self, message):
        self.err.append(message)

    def confirm(self, message):
        return False


class _VerifyBackend:
    def __init__(self, result=None, error=None):
        self._result = result
        self._error = error

    def verify(self):
        if self._error is not None:
            raise self._error
        return self._result


class ProviderContractsTests(unittest.TestCase):
    def test_canonical_provider_ids_and_frozen_dtos(self):
        self.assertEqual(PROVIDERS, frozenset({"openai", "claude", "google"}))
        profile = SavedProfile("openai", "personal", True, False, True, ReadinessState.READY)
        status = ConnectionStatus("openai", (profile,), "personal")
        binding = ActiveBinding("openai", "reg-1", "gen-1", "personal", "epoch-1")
        verified = VerifyResult("openai", "personal", ReadinessState.READY, ("gpt-6.2-sol",))
        self.assertEqual(status.active, "personal")
        self.assertEqual(binding.provider, "openai")
        self.assertEqual(verified.models, ("gpt-6.2-sol",))
        with self.assertRaises(FrozenInstanceError):
            verified.models = ()

    def test_display_text_limit_and_scoped_ids_refuse_invalid_arguments(self):
        for max_len in (0, -1, True, 1.5):
            with self.subTest(max_len=max_len), self.assertRaisesRegex(ValueError, "max_len"):
                sanitize_display_text("label", max_len=max_len)
        self.assertEqual(scoped_provider_id("claude", "work"), "claude--work")
        for kind, label in (("mistral", "work"), ("claude", "Work"), ("claude", "")):
            with self.subTest(kind=kind, label=label), self.assertRaisesRegex(ValueError, "identifier"):
                scoped_provider_id(kind, label)

    def test_cli_verify_prints_redacted_models_and_fails_closed_on_invalid_result(self):
        terminal = _Terminal()
        ok_backend = _VerifyBackend(
            VerifyResult("openai", "work", ReadinessState.READY, ("gpt-6.2-sol", "gpt-6.2-mini"))
        )
        rc = run(["verify"], terminal=terminal, backend_factory=lambda: ok_backend)
        self.assertEqual(rc, 0)
        self.assertEqual(terminal.err, [])
        self.assertIn("Verified ChatGPT registration work (ready): gpt-6.2-sol, gpt-6.2-mini", terminal.out[0])

        bad_terminal = _Terminal()
        bad_backend = _VerifyBackend(VerifyResult("openai", "work", ReadinessState.READY, ()))
        self.assertEqual(run(["verify"], terminal=bad_terminal, backend_factory=lambda: bad_backend), 1)
        self.assertTrue(bad_terminal.err)

        unavail_terminal = _Terminal()
        unavail_backend = _VerifyBackend(error=RouteUnavailable(Reason.CONNECTION_CHANGED))
        self.assertEqual(run(["verify"], terminal=unavail_terminal, backend_factory=lambda: unavail_backend), 1)
        self.assertTrue(unavail_terminal.err)

    def test_provider_session_adapter_protocol_includes_optional_display_label(self):
        params = inspect.signature(ProviderSessionAdapter.provider_config_entry).parameters
        self.assertIn("display_label", params)
        self.assertEqual(params["display_label"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertIsNone(params["display_label"].default)

    def test_session_broker_annotations_evaluate_eagerly_for_python_312(self):
        from oc_openai import session_broker

        annotations = inspect.get_annotations(session_broker._relay_create_name, eval_str=True)
        self.assertIn("args", annotations)
        self.assertIs(annotations["return"], str)


_SAMPLE_DEFAULT_PROFILE = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "defaultErrnoRet": 1,
    "archMap": [{"architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86"]}],
    "syscalls": [
        {"names": ["read", "add_key", "write"], "action": "SCMP_ACT_ALLOW"},
        {"names": ["keyctl", "request_key"], "action": "SCMP_ACT_ALLOW"},
    ],
}


class _ClosesOnce:
    """Checks for everything that opens a file from its number. `_users_of_the_open_file` gives the calls by name."""

    def _open_files(self):
        """The number and the file behind it, for each open file of this process."""
        found = {}
        for number in map(int, os.listdir("/proc/self/fd")):
            try:
                info = os.fstat(number)
            except OSError:  # the one that listdir itself used
                continue
            found[number] = (info.st_dev, info.st_ino)
        return found

    def test_an_interrupt_while_the_file_is_opened_stays_an_interrupt(self):
        """The signal comes when Python has made the file object, but has not given it to us yet."""
        fdopen = os.fdopen

        def interrupted(*args, **options):
            return fdopen(*args, **options), signal.raise_signal(signal.SIGINT)

        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        users = self._users_of_the_open_file()
        for name, use in users.items():
            before = self._open_files()
            with self.subTest(name), warnings.catch_warnings():
                warnings.simplefilter("ignore", ResourceWarning)
                with patch.object(os, "fdopen", interrupted), self.assertRaises(KeyboardInterrupt):
                    use()
                self.assertEqual(self._open_files(), before)

    def test_a_file_with_the_same_number_is_never_closed(self):
        """os.fdopen closes its file and fails. Before we can do anything, somebody else opens a file of their own."""
        fdopen, others = os.fdopen, []
        other = self.root / "of-somebody-else"
        other.write_text("of somebody else")

        def taken(*args, **options):
            fdopen(*args, **options).close()
            others.append(os.open(other, os.O_RDONLY))
            raise KeyboardInterrupt

        users = self._users_of_the_open_file()
        for name, use in users.items():
            before = self._open_files()
            with self.subTest(name):
                with patch.object(os, "fdopen", taken), self.assertRaises(KeyboardInterrupt):
                    use()
                info = other.stat()
                self.assertEqual(self._open_files(), before | {others[-1]: (info.st_dev, info.st_ino)})
                os.close(others[-1])

    def test_the_file_is_closed_once_when_all_goes_well(self):
        users = self._users_of_the_open_file()
        for name, use in users.items():
            before = self._open_files()
            with self.subTest(name):
                use()
                self.assertEqual(self._open_files(), before)


class OpenedByNumberTests(_ClosesOnce, unittest.TestCase):
    """The same checks for the other modules. Each has the form in its own code: few imports are allowed there."""

    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.root.chmod(0o700)

    def _users_of_the_open_file(self):
        folder, target = self.root / "folder", self.root / "target"
        cache, build = folder / image_builder._OMZ_DIR_NAME, folder / "build"
        for path in (folder, target, cache, build):
            path.mkdir(mode=0o700)
        image = "sha256:" + "a" * 64
        for path, text in ((folder / "file", "text"), (folder / "ledger", "{}"), (build / "relay.iid", image),
                           (cache / image_builder._OMZ_RECEIPT_NAME, "{}")):
            path.write_text(text)
            path.chmod(0o600)
        source = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, source)
        copies = iter(range(9))

        def copy_entry():
            fresh = target / f"copy-{next(copies)}"
            fresh.mkdir()
            destination = os.open(fresh, os.O_RDONLY | os.O_DIRECTORY)
            try:
                image_builder._copy_regular_entry(source, destination, "file")
            finally:
                os.close(destination)
            self.assertEqual((fresh / "file").read_text(), "text")

        def copy_for_merge():
            budget = statechart_v2._CopyBudget(9, 99)
            statechart_v2._copy_regular_file_nofollow(source, "file", target / "merge", "x", budget)
            self.assertEqual((target / "merge").read_text(), "text")

        def write_ready():
            shim._write_ready_file(target, 18080)
            self.assertEqual((target / "ready").read_text(), "18080\n")

        def write_evidence():
            path = target / f"evidence-{next(copies)}"
            proof_gate._write_fd_fsync(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), b"text")
            self.assertEqual(path.read_text(), "text")

        def write_journal():
            shell_cleanup_owner._atomic_fsync_write(target / "journal", b"text")
            self.assertEqual((target / "journal").read_text(), "text")

        def reads(expected, function, *words, **options):
            return lambda: self.assertEqual(function(*words, **options), expected)

        return {
            "bundle source": reads(b"text", bundle._read_regular_rel_fd, source, "file"),
            "bundle file": reads(b"text", bundle._read_private_regular_fd, source, "file"),
            "helper": reads(b"text", templates._read_regular_in_dir, source, "file"),
            "ledger": reads({}, image_ledger.RemoteImageLedger(folder / "ledger").load),
            "cache file": reads(
                b"text", image_builder._read_verified_file_bytes, source, "file", rel="file", euid=os.geteuid()),
            "cache receipt": reads(False, image_builder._verify_omz_cache, source, "another one"),
            "image ID": reads("a" * 64, image_builder._parse_iid_file, source, "build", "relay"),
            "copy for an image": copy_entry,
            "copy for a merge": copy_for_merge,
            "ready file": write_ready,
            "evidence": write_evidence,
            "journal": write_journal,
        }


class ClosingRuleTests(unittest.TestCase):
    """Only one side may own a file number: os.fdopen or os.close."""

    ROOT = Path(__file__).resolve().parents[1]
    # Here os.close gets another number, and only the variable has the same name.
    OTHER_NUMBER = {("oc-opencode-update.py", "read_old"), ("oc-opencode-update.py", "promote"),
                    ("tools/dashboard/generate.py", "_write_file_at")}

    @staticmethod
    def _closes_twice(function):
        """Whether a function closes a number itself that it also gives to os.fdopen without closefd=False."""
        given, closed = set(), set()
        for node in ast.walk(function):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            name, number = ast.unparse(node.func), ast.unparse(node.args[0])
            if name == "os.close":
                closed.add(number)
            elif name == "os.fdopen" and "closefd=False" not in map(ast.unparse, node.keywords):
                given.add(number)
        return bool(given & closed)

    def _functions(self, source):
        kinds = (ast.FunctionDef, ast.AsyncFunctionDef)
        return [node for node in ast.walk(ast.parse(source)) if isinstance(node, kinds)]

    def test_no_function_closes_a_number_that_a_stream_owns(self):
        paths = [path for pattern in ("*.py", "oc_*/**/*.py", "tools/**/*.py") for path in self.ROOT.glob(pattern)]
        self.assertIn(self.ROOT / "oc_providers/seccomp.py", paths)
        sources = {path: text for path in paths if "os.fdopen(" in (text := path.read_text(encoding="utf-8"))}
        found = {(str(path.relative_to(self.ROOT)), function.name) for path, text in sources.items()
                 for function in self._functions(text) if self._closes_twice(function)}
        self.assertEqual(found, self.OTHER_NUMBER)

    def test_the_rule_sees_the_wrong_form_and_accepts_the_right_one(self):
        wrong = "def f(fd):\n try:\n  with os.fdopen(fd, 'rb') as s:\n   fd = -1\n finally:\n  os.close(fd)\n"
        for source, expected in ((wrong, True), (wrong.replace("'rb'", "'rb', closefd=True"), True),
                                 (wrong.replace("'rb'", "'rb', closefd=False"), False),
                                 (wrong.replace("os.close(fd)", "os.close(other)"), False),
                                 (wrong.replace("def f", "async def f"), True)):
            with self.subTest(source):
                self.assertEqual([self._closes_twice(function) for function in self._functions(source)], [expected])


class SeccompHelperTests(_ClosesOnce, unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.root.chmod(0o700)
        self.raw = json.dumps(_SAMPLE_DEFAULT_PROFILE).encode("utf-8")

    def test_derive_seccomp_profile_strips_keyring_and_rejects_bad_inputs(self):
        body, digest = seccomp_mod.derive_seccomp_profile(self.raw)
        self.assertEqual(hashlib.sha256(body).hexdigest(), digest)
        parsed = json.loads(body)
        self.assertEqual(
            parsed["syscalls"],
            [
                {"names": ["read", "write"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["add_key", "keyctl", "request_key"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38},
            ],
        )
        for bad in (
            b"",
            b"x" * (seccomp_mod.MAX_PROFILE_BYTES + 1),
            b"\xff\xfe",
            b"{not-json",
            b"[]",
            json.dumps({**_SAMPLE_DEFAULT_PROFILE, "extra": 1}).encode(),
            json.dumps({**_SAMPLE_DEFAULT_PROFILE, "defaultAction": "SCMP_ACT_ALLOW"}).encode(),
            json.dumps({**_SAMPLE_DEFAULT_PROFILE, "syscalls": "bad"}).encode(),
            json.dumps({**_SAMPLE_DEFAULT_PROFILE, "syscalls": ["not-a-dict"]}).encode(),
            json.dumps({**_SAMPLE_DEFAULT_PROFILE, "syscalls": [{"names": ["read"], "bogus": 1}]}).encode(),
            json.dumps({**_SAMPLE_DEFAULT_PROFILE, "syscalls": [{"names": [123]}]}).encode(),
        ):
            with self.subTest(bad=bad[:40]), self.assertRaises(seccomp_mod.SeccompProfileError):
                seccomp_mod.derive_seccomp_profile(bad)
        # Derived body exceeding MAX_PROFILE_BYTES is refused
        big_raw = json.dumps({
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW", "comment": "a" * (seccomp_mod.MAX_PROFILE_BYTES - 120)}],
        }, separators=(",", ":")).encode()
        self.assertLessEqual(len(big_raw), seccomp_mod.MAX_PROFILE_BYTES)
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "exceeds size limit"):
            seccomp_mod.derive_seccomp_profile(big_raw)

    def test_read_checked_source_file_and_host_snippet_enforce_nofollow_mode_owner_and_size(self):
        src = self.root / "default.json"
        src.write_bytes(self.raw)
        src.chmod(0o644)
        self.assertEqual(seccomp_mod.read_checked_source_file(src), self.raw)

        # Host reader snippet matches directly and enforces O_NOFOLLOW + mode + size
        ok_res = subprocess.run(
            [sys.executable, "-IB", "-c", seccomp_mod.HOST_READ_DEFAULT_PROFILE_PY, str(src)],
            capture_output=True, check=True,
        )
        self.assertEqual(ok_res.stdout, self.raw)

        sym = self.root / "link.json"
        sym.symlink_to(src)
        with self.assertRaises(OSError):
            seccomp_mod.read_checked_source_file(sym)
        self.assertNotEqual(
            subprocess.run([sys.executable, "-IB", "-c", seccomp_mod.HOST_READ_DEFAULT_PROFILE_PY, str(sym)],
                           capture_output=True).returncode, 0,
        )

        # Writable source refused
        src.chmod(0o664)
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "unsafe default"):
            seccomp_mod.read_checked_source_file(src)
        self.assertNotEqual(
            subprocess.run([sys.executable, "-IB", "-c", seccomp_mod.HOST_READ_DEFAULT_PROFILE_PY, str(src)],
                           capture_output=True).returncode, 0,
        )
        src.chmod(0o644)

        # Empty and oversized sources refused
        empty = self.root / "empty.json"
        empty.write_bytes(b"")
        empty.chmod(0o644)
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "size limit"):
            seccomp_mod.read_checked_source_file(empty)
        big = self.root / "big.json"
        big.write_bytes(b"x" * (seccomp_mod.MAX_PROFILE_BYTES + 1))
        big.chmod(0o644)
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "size limit"):
            seccomp_mod.read_checked_source_file(big)

        # stream_closed_once closes raw fd if os.fdopen fails
        r_fd, w_fd = os.pipe()
        os.close(w_fd)
        with patch.object(seccomp_mod.os, "fdopen", side_effect=RuntimeError("boom")), \
                patch.object(seccomp_mod.os, "close", wraps=os.close) as close_spy:
            with self.assertRaisesRegex(RuntimeError, "boom"):
                with seccomp_mod.stream_closed_once(r_fd, "rb"):
                    self.fail("there is no open file")
        close_spy.assert_called_once_with(r_fd)

    def _users_of_the_open_file(self):
        """Everything in this module that opens a file, ready to be called."""
        source = self.root / "default.json"
        source.write_bytes(self.raw)
        source.chmod(0o644)
        body, digest = seccomp_mod.derive_seccomp_profile(self.raw)
        run_dir, fresh = self.root / "run", self.root / "fresh"
        for folder in (run_dir, fresh):
            folder.mkdir(mode=0o700)
        profile = seccomp_mod.write_profile_atomic(run_dir, body, digest)

        def host_text():
            output = io.TextIOWrapper(io.BytesIO())
            with patch.object(sys, "argv", ["-c", str(source)]), patch.object(sys, "stdout", output):
                exec(compile(seccomp_mod.HOST_READ_DEFAULT_PROFILE_PY, "host text", "exec"), {})
            self.assertEqual(output.buffer.getvalue(), self.raw)

        return {
            "host text": host_text,
            "read": lambda: seccomp_mod.read_checked_source_file(source),
            "verify": lambda: seccomp_mod.verify_profile_file(profile, digest),
            "write": lambda: seccomp_mod.write_profile_atomic(fresh, body, digest),
        }

    def test_an_interrupted_write_leaves_no_file(self):
        body, digest = seccomp_mod.derive_seccomp_profile(self.raw)
        run_dir = self.root / "run"
        run_dir.mkdir(mode=0o700)
        with patch.object(os, "fdopen", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            seccomp_mod.write_profile_atomic(run_dir, body, digest)
        self.assertEqual(list(run_dir.iterdir()), [])

    def test_what_was_written_is_in_the_file_before_it_is_closed(self):
        target = self.root / "written"
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with seccomp_mod.stream_closed_once(fd, "wb") as stream:
            stream.write(b"short")  # stays in the stream's own memory until then
        self.assertEqual(target.read_bytes(), b"short")

    def test_write_verify_prepare_and_hardening_verification_fail_closed(self):
        body, digest = seccomp_mod.derive_seccomp_profile(self.raw)

        # Invalid digest or body rejected BEFORE touching run_dir
        missing_dir = self.root / "does-not-exist"
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "invalid seccomp digest"):
            seccomp_mod.write_profile_atomic(missing_dir, body, "bad")
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "body/digest mismatch"):
            seccomp_mod.write_profile_atomic(missing_dir, b"{}", digest)

        # Loose run_dir rejected
        loose = self.root / "loose"
        loose.mkdir(mode=0o755)
        loose.chmod(0o755)
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "unsafe run directory"):
            seccomp_mod.write_profile_atomic(loose, body, digest)

        # Write failure cleans up temp file cleanly
        run_dir = self.root / "run"
        run_dir.mkdir(mode=0o700)
        run_dir.chmod(0o700)
        with patch.object(seccomp_mod.os, "replace", side_effect=OSError("replace failed")):
            with self.assertRaises(OSError):
                seccomp_mod.write_profile_atomic(run_dir, body, digest)
        self.assertEqual(list(run_dir.iterdir()), [])

        # Prepare + host identity binding (success + mismatch)
        profile = seccomp_mod.prepare_run_seccomp_profile(
            run_dir,
            read_host_default_profile=lambda: self.raw,
            resolve_host_path=lambda p: str(p),
            read_host_file_identity=lambda p: seccomp_mod.format_file_identity(Path(p).lstat()),
        )
        self.assertEqual(profile.digest, digest)
        self.assertEqual(profile.hardening, f"seccomp-{digest[:32]}-core0")
        self.assertEqual(
            seccomp_mod.container_hardening_args(profile),
            ["--security-opt", f"seccomp={profile.host_path}", "--ulimit", "core=0",
             "--label", f"oc.hardening={profile.hardening}"],
        )

        # Host identity mismatch refused
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "identities differ"):
            seccomp_mod.prepare_run_seccomp_profile(
                run_dir,
                read_host_default_profile=lambda: self.raw,
                read_host_file_identity=lambda _p: "0:0:0:0:0",
            )

        # Host path validation refuses relative, comma, control char, '..', wrong filename
        for bad_host in (
            "relative/path.json",
            f"/tmp/a,b/{profile.path.name}",
            f"/tmp/a\nb/{profile.path.name}",
            f"/tmp/a\x7fb/{profile.path.name}",
            f"/tmp/../{profile.path.name}",
            "/tmp/wrong-name.json",
        ):
            with self.subTest(bad_host=bad_host), self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "host seccomp"):
                seccomp_mod._validate_host_path(bad_host, profile.path.name)

        # verify_profile_file refusals: bad digest, bad name, wrong mode, hardlink, digest tamper
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "invalid seccomp digest"):
            seccomp_mod.verify_profile_file(profile.path, "not-hex")
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "filename"):
            seccomp_mod.verify_profile_file(run_dir / "other.json", digest)
        profile.path.chmod(0o644)
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "unsafe derived"):
            seccomp_mod.verify_profile_file(profile.path, digest)
        profile.path.chmod(0o600)
        alias = run_dir / "hardlink.json"
        alias.hardlink_to(profile.path)
        try:
            with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "unsafe derived"):
                seccomp_mod.verify_profile_file(profile.path, digest)
        finally:
            alias.unlink()
        profile.path.write_bytes(b"{}")
        with self.assertRaisesRegex(seccomp_mod.SeccompProfileError, "digest mismatch"):
            seccomp_mod.verify_profile_file(profile.path, digest)
        profile.path.write_bytes(body)

        # verify_container_hardening positive (with & without SELinux level) and every negative case
        good_no_sel = {
            "HostConfig": {
                "SecurityOpt": ["no-new-privileges", f"seccomp={profile.host_path}"],
                "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}],
            },
            "Config": {"Labels": {"oc.hardening": profile.hardening}},
        }
        seccomp_mod.verify_container_hardening(good_no_sel, profile, expected_selinux_level=None)
        good_sel = {
            **good_no_sel,
            "HostConfig": {
                **good_no_sel["HostConfig"],
                "SecurityOpt": ["no-new-privileges", f"seccomp={profile.host_path}", "label=level:s0:c1,c2"],
            },
        }
        seccomp_mod.verify_container_hardening(good_sel, profile, expected_selinux_level="s0:c1,c2")

        for bad_inspect in (
            {"HostConfig": None, "Config": {}},
            {**good_no_sel, "Config": {"Labels": {}}},
            {**good_no_sel, "HostConfig": {**good_no_sel["HostConfig"], "SecurityOpt": "bad"}},
            {**good_no_sel, "HostConfig": {**good_no_sel["HostConfig"], "SecurityOpt": [123]}},
            {**good_no_sel, "HostConfig": {**good_no_sel["HostConfig"], "SecurityOpt": ["no-new-privileges"]}},
            {**good_no_sel, "HostConfig": {**good_no_sel["HostConfig"], "Ulimits": "bad"}},
            {**good_no_sel, "HostConfig": {**good_no_sel["HostConfig"], "Ulimits": []}},
            {**good_no_sel, "HostConfig": {**good_no_sel["HostConfig"], "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": False, "Hard": 0}]}},
            {**good_no_sel, "HostConfig": {**good_no_sel["HostConfig"], "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 1}]}},
        ):
            with self.subTest(bad_inspect=bad_inspect), self.assertRaises(seccomp_mod.SeccompProfileError):
                seccomp_mod.verify_container_hardening(bad_inspect, profile, expected_selinux_level=None)


if __name__ == "__main__":
    unittest.main()
