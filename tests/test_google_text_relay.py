"""Inert Google relay construction and refusal boundary tests."""

import ast
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures.seccomp_profile import hardening_spec  # noqa: E402
from unittest.mock import patch

from oc_google import google_relay_entry as entry
from oc_google import text_adapter, text_relay
from oc_openai.session_broker import _SessionJob


def _spec():
    return {
        "instance": "default", "pod": "oc", "agent": "oc-agent", "relay": "oc-openai-relay",
        "chromium": "oc-chromium", "home_vol": "oc-openai-home", "postgres": "", "pg_secret": "",
        "dind": "", "dind_run": "", "relay_image": "a" * 64, "agent_image": "b" * 64,
        "agent_mem": "1g", "sandbox": "/sandbox", "cwd": "work", "level": "s0:c10,c20",
        **hardening_spec(),
    }


class EntryTests(unittest.TestCase):
    def _assert_inert_source(self, source):
        tree = ast.parse(source)
        top_imports = [node for node in tree.body if isinstance(node, ast.Import)]
        self.assertEqual(len(top_imports), 2)
        self.assertEqual({alias.name for node in top_imports for alias in node.names}, {"re", "sys"})
        self.assertEqual([node for node in ast.walk(tree) if isinstance(node, ast.Import)], top_imports)
        self.assertFalse(any(isinstance(node, ast.ImportFrom) for node in ast.walk(tree)))

        expressions = [node for node in tree.body if isinstance(node, ast.Expr)]
        self.assertEqual(len(expressions), 1)
        self.assertIsInstance(expressions[0].value, ast.Constant)
        self.assertIsInstance(expressions[0].value.value, str)

        expected_assignments = {
            ast.dump(ast.parse(line).body[0], include_attributes=False) for line in (
                'INERT_REFUSAL = "google_relay_inert_refusal\\n"',
                '_INCARNATION = re.compile(r"inc_[0-9a-f]{32}\\Z", re.ASCII)',
                '_DECIMAL = re.compile(r"[1-9]\\d{0,18}\\Z", re.ASCII)',
                '_MAX_INTEGER = 2**63 - 1',
            )
        }
        assignments = [ast.dump(node, include_attributes=False)
                       for node in tree.body if isinstance(node, ast.Assign)]
        self.assertEqual(set(assignments), expected_assignments)
        self.assertEqual(len(assignments), len(expected_assignments))

        classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]
        self.assertEqual(len(classes), 1)
        expected_class = ast.parse("class _UsageError(ValueError):\n    pass\n").body[0]
        self.assertEqual(ast.dump(classes[0], include_attributes=False),
                         ast.dump(expected_class, include_attributes=False))

        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
        self.assertEqual({node.name for node in functions}, {"parse_args", "refuse", "main"})
        self.assertEqual(len(functions), 3)
        for function in functions:
            self.assertEqual(function.decorator_list, [])
            self.assertIsNone(function.returns)
            self.assertEqual(getattr(function, "type_params", []), [])
            arguments = [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]
            self.assertTrue(all(argument.annotation is None for argument in arguments))
            self.assertIsNone(function.args.vararg)
            self.assertIsNone(function.args.kwarg)
            defaults = (*function.args.defaults, *function.args.kw_defaults)
            self.assertTrue(all(isinstance(default, ast.Constant) and default.value is None
                                for default in defaults))

        guards = [node for node in tree.body if isinstance(node, ast.If)]
        self.assertEqual(len(guards), 1)
        guard = guards[0]
        self.assertIsInstance(guard.test, ast.Compare)
        self.assertIsInstance(guard.test.left, ast.Name)
        self.assertEqual(guard.test.left.id, "__name__")
        self.assertEqual(len(guard.test.ops), 1)
        self.assertIsInstance(guard.test.ops[0], ast.Eq)
        self.assertEqual(len(guard.test.comparators), 1)
        self.assertIsInstance(guard.test.comparators[0], ast.Constant)
        self.assertEqual(guard.test.comparators[0].value, "__main__")
        self.assertEqual(len(guard.body), 1)
        self.assertIsInstance(guard.body[0], ast.Raise)
        exit_call = guard.body[0].exc
        self.assertIsInstance(exit_call, ast.Call)
        self.assertIsInstance(exit_call.func, ast.Name)
        self.assertEqual(exit_call.func.id, "SystemExit")
        self.assertEqual(len(exit_call.args), 1)
        main_call = exit_call.args[0]
        self.assertIsInstance(main_call, ast.Call)
        self.assertIsInstance(main_call.func, ast.Name)
        self.assertEqual(main_call.func.id, "main")
        self.assertEqual((main_call.args, main_call.keywords, exit_call.keywords), ([], [], []))
        self.assertEqual(guard.orelse, [])

        allowed = (ast.Expr, ast.Import, ast.Assign, ast.ClassDef, ast.FunctionDef, ast.If)
        self.assertTrue(all(isinstance(node, allowed) for node in tree.body))

    def test_parser_and_refusal_are_exact_and_inert(self):
        valid = ["relay", "inc_" + "0" * 32, "1", str(2**63 - 1), "8416"]
        self.assertEqual(entry.parse_args(valid), (valid[1], 1, 2**63 - 1, 8416))
        invalid = (
            valid[:-1], valid + ["extra"], [*valid[:2], "01", *valid[3:]],
            [*valid[:3], str(2**63), valid[4]], [*valid[:4], "8400"],
            [*valid[:2], "١", *valid[3:]], [*valid[:4], "--verify-ready"],
        )
        for argv in invalid:
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                entry.parse_args(argv)
        for argv in (valid, ["relay", "bad"]):
            stdout, stderr = io.StringIO(), io.StringIO()
            self.assertEqual(entry.refuse(argv, stdout, stderr), 64)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "google_relay_inert_refusal\n")

    def test_entry_source_has_no_runtime_or_import_action(self):
        source = Path(entry.__file__).read_text()
        self._assert_inert_source(source)
        forbidden = {"__import__", "eval", "exec", "open"}
        tree = ast.parse(source)
        self.assertFalse(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                             and node.func.id in forbidden for node in ast.walk(tree)))
        self.assertFalse(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                             and node.func.attr == "import_module" for node in ast.walk(tree)))
        self.assertNotIn("socket", source)
        self.assertNotIn("subprocess", source)
        self.assertNotIn("thread", source)

    def test_entry_import_time_effect_mutations_are_rejected(self):
        source = Path(entry.__file__).read_text()
        mutations = (
            source.replace("def parse_args(argv):", "@print('effect')\ndef parse_args(argv):"),
            source.replace("def parse_args(argv):", "def parse_args(argv=print('effect')):"),
            source.replace("class _UsageError(ValueError):", "class _UsageError(print('effect')):"),
            source.replace("class _UsageError(ValueError):\n    pass",
                           "class _UsageError(ValueError):\n    print('effect')"),
            source.replace('INERT_REFUSAL = "google_relay_inert_refusal\\n"',
                           "INERT_REFUSAL = [print('effect')]"),
        )
        for mutated in mutations:
            with self.subTest(source=mutated), self.assertRaises(AssertionError):
                self._assert_inert_source(mutated)


class ConstructionTests(unittest.TestCase):
    def setUp(self):
        # Private per-test parent isolates every fixture from concurrent activity in /tmp.
        sandbox = tempfile.TemporaryDirectory(prefix="oc-google-suite-", dir="/tmp")
        self.addCleanup(sandbox.cleanup)
        self._sandbox = Path(sandbox.name)
        self._sandbox.chmod(0o700)
        self.root = Path(tempfile.mkdtemp(prefix="oc-google-relay-", dir=self._sandbox))
        self.root.chmod(0o700)
        self.job = _SessionJob(self.root, "inc_" + "1" * 32)
        self.job.prepare()
        self.checkout = Path(__file__).resolve().parent.parent

    def _temp_dir(self, prefix):
        temporary = tempfile.TemporaryDirectory(prefix=prefix, dir=self._sandbox)
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name)

    def _construct(self, **changes):
        values = {"slot_index": 1, "port": 8401, "provider_label": "google/personal",
                  "checkout_root": self.checkout}
        values.update(changes)
        return text_relay.construct_unprepared_relay(_spec(), self.job, **values)

    def _copy_checkout(self, *, parent=None):
        target_parent = self._sandbox if parent is None else parent
        temporary = tempfile.TemporaryDirectory(prefix="oc-google-checkout-", dir=target_parent)
        self.addCleanup(temporary.cleanup)
        checkout = Path(temporary.name)
        for relative in ("oc_openai/managed/relay.py", "oc_openai/session_relay.py",
                         "oc_google/google_relay_entry.py"):
            target = checkout / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.checkout / relative, target)
            target.chmod(0o644)
        return checkout

    def _replace_same_bytes(self, target):
        original = target.stat()
        replacement = target.with_name(target.name + ".replacement")
        replacement.write_bytes(target.read_bytes())
        replacement.chmod(original.st_mode & 0o777)
        self.assertNotEqual((replacement.stat().st_dev, replacement.stat().st_ino),
                            (original.st_dev, original.st_ino))
        os.replace(replacement, target)

    def test_construction_sees_additions_after_each_directory_was_pinned(self):
        opened, listdir = os.open, os.listdir
        folders = {path.name: path for path in (self.root, self.job.source_dir, self.root / "google-relay-control")}
        snapshots = {}
        pinned = set()

        def remember_open(path, flags, *args, **kwargs):
            fd = opened(path, flags, *args, **kwargs)
            snapshots.pop(fd, None)
            if path in folders and flags & os.O_DIRECTORY and not flags & os.O_PATH:
                folder = folders[path]
                snapshots[fd] = (folder, listdir(folder))
                pinned.add(path)
            return fd

        def listing(fd):
            if fd not in snapshots:
                return listdir(fd)
            # Closing this scan rewinds the old handle for its next use only.
            folder, names = snapshots[fd]
            snapshots[fd] = (folder, listdir(folder))
            return names

        with patch.object(os, "open", remember_open), patch.object(os, "listdir", listing):
            result = self._construct()
        self.assertEqual(pinned, set(folders))
        self.assertIn(text_relay.ENTRY, result)

    def test_closed_stage_ready_record_and_one_call_argv_delta(self):
        with patch.object(text_relay.relay_mod, "_build_relay_args", wraps=text_relay.relay_mod._build_relay_args) as build:
            result = self._construct()
        self.assertEqual(build.call_count, 1)
        self.assertEqual(result[-8:], ["a" * 64, "python3", "-B", text_relay.ENTRY,
                                      self.job.incarnation, "1", str(self.job.lease.deadline_ns), "8401"])
        self.assertEqual(set(path.name for path in self.job.source_dir.iterdir()),
                         {"relay.py", "session_relay.py", "google_relay_entry.py"})
        for name in ("relay.py", "session_relay.py", "google_relay_entry.py"):
            self.assertEqual((self.job.source_dir / name).stat().st_mode & 0o777, 0o444)
        control = self.root / "google-relay-control"
        self.assertEqual(set(path.name for path in control.iterdir()), {"google-relay.ready"})
        self.assertEqual((control / "google-relay.ready").stat().st_mode & 0o777, 0o400)
        record = json.loads((control / "google-relay.ready").read_text())
        self.assertEqual(record["schema"], text_relay.SCHEMA)
        self.assertEqual([member["name"] for member in record["members"]],
                         ["relay.py", "session_relay.py", "google_relay_entry.py"])
        self.assertEqual(self.root.stat().st_nlink, 7)
        self.assertFalse(self.job.provider_socket.exists())

    def test_boundary_rejects_prepared_bad_authority_and_unnormalized_paths_before_builder(self):
        invalid = (
            {"slot_index": True}, {"port": 8400}, {"provider_label": "openai/personal"},
            {"checkout_root": str(self.checkout) + "/../" + self.checkout.name}, {"checkout_root": ""},
        )
        for changes in invalid:
            with self.subTest(changes=changes), patch.object(text_relay.relay_mod, "_build_relay_args") as build:
                with self.assertRaises(text_relay.GoogleRelayConstructionError):
                    self._construct(**changes)
                build.assert_not_called()

    def test_prepared_spec_is_rejected_before_and_after_normalization(self):
        prepared = {**_spec(), "_prepared_pod": "oc-prepared"}
        with patch.object(text_relay.relay_mod, "_validate_spec") as validate, \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            text_relay.construct_unprepared_relay(
                prepared, self.job, slot_index=1, port=8401, provider_label="google/personal",
                checkout_root=self.checkout,
            )
        validate.assert_not_called()
        with patch.object(text_relay.relay_mod, "_validate_spec", return_value=prepared), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()

    def test_keyboard_interrupt_from_builder_propagates_and_descriptors_close(self):
        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self._construct()

    def test_safe_absolute_rejects_root_double_slash_and_trailing_slash(self):
        for path in ("/", "//tmp/google", str(self.root) + "/"):
            with self.subTest(path=path), self.assertRaises(text_relay.GoogleRelayConstructionError):
                text_relay._safe_absolute(path)

    def test_all_job_paths_require_exact_lexical_absolute_form(self):
        for attribute in ("source_dir", "provider_socket", "grant", "proof_file"):
            original = getattr(self.job, attribute)
            setattr(self.job, attribute, str(original) + "/")
            try:
                with self.assertRaises(text_relay.GoogleRelayConstructionError):
                    self._construct()
            finally:
                setattr(self.job, attribute, original)

    def test_failure_is_terminal_and_marker_is_created_with_private_mode(self):
        real_write = text_relay._write_once

        def fail_entry(parent_fd, name, data, mode):
            if name == "google_relay_entry.py":
                raise OSError("injected write failure")
            return real_write(parent_fd, name, data, mode)

        with patch.object(text_relay, "_write_once", side_effect=fail_entry), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        control = self.root / "google-relay-control"
        self.assertEqual(set(path.name for path in control.iterdir()), {"google-relay.failed"})
        self.assertEqual((control / "google-relay.failed").stat().st_mode & 0o777, 0o400)
        self.assertEqual(
            (control / "google-relay.failed").read_bytes(),
            b'{"code":"construction_failed","schema":"google-relay-failed/v1"}\n',
        )
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()

    def test_post_mkdir_pre_descriptor_return_failure_is_terminal(self):
        real_fsync = text_relay.os.fsync
        injected = False

        def fail_root_sync(descriptor):
            nonlocal injected
            root = self.root.stat()
            current = os.fstat(descriptor)
            if (current.st_dev, current.st_ino) == (root.st_dev, root.st_ino) and not injected:
                injected = True
                raise OSError("injected root sync failure")
            return real_fsync(descriptor)

        with patch.object(text_relay.os, "fsync", side_effect=fail_root_sync), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        control = self.root / "google-relay-control"
        self.assertEqual(set(path.name for path in control.iterdir()), {"google-relay.failed"})
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()

    def test_post_mkdir_descriptor_chmod_failure_is_terminal(self):
        real_chmod = text_relay.os.chmod
        attempts = 0

        def fail_first_chmod(*args, **kwargs):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise OSError("injected pinned chmod failure")
            return real_chmod(*args, **kwargs)

        with patch.object(text_relay.os, "chmod", side_effect=fail_first_chmod), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertEqual(attempts, 2)
        self.assertEqual(
            set(path.name for path in (self.root / "google-relay-control").iterdir()),
            {"google-relay.failed"},
        )

    def test_post_mkdir_unrecoverable_chmod_failure_still_refuses_retry(self):
        with patch.object(text_relay.os, "chmod", side_effect=OSError("chmod unavailable")), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertEqual(list((self.root / "google-relay-control").iterdir()), [])
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()

    def test_interrupt_after_control_path_pin_closes_every_descriptor(self):
        for interrupt in (KeyboardInterrupt, SystemExit):
            with self.subTest(interrupt=interrupt.__name__):
                temporary = tempfile.TemporaryDirectory(prefix="oc-google-control-interrupt-", dir=self._sandbox)
                self.addCleanup(temporary.cleanup)
                job = _SessionJob(Path(temporary.name), "inc_" + "8" * 32)
                job.prepare()
                spec = _spec()
                before = set(os.listdir("/proc/self/fd"))

                def interrupt_pinned_chmod(path, _mode):
                    self.assertTrue(str(path).startswith("/proc/self/fd/"))
                    raise interrupt

                with patch.object(text_relay.os, "chmod", side_effect=interrupt_pinned_chmod), \
                        self.assertRaises(interrupt):
                    text_relay.construct_unprepared_relay(
                        spec, job, slot_index=1, port=8401, provider_label="google/personal",
                        checkout_root=self.checkout,
                    )
                self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_post_open_fchmod_failure_is_terminal(self):
        real_fchmod = text_relay.os.fchmod
        injected = False

        def fail_first_fchmod(*args, **kwargs):
            nonlocal injected
            if not injected:
                injected = True
                raise OSError("injected chmod failure")
            return real_fchmod(*args, **kwargs)

        with patch.object(text_relay.os, "fchmod", side_effect=fail_first_fchmod), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertEqual(
            set(path.name for path in (self.root / "google-relay-control").iterdir()),
            {"google-relay.failed"},
        )

    def test_pin_closes_raw_descriptors_when_initial_fstat_fails(self):
        parent_fd = os.open(self.root.parent, text_relay._OPEN_DIR)
        root_fd = os.open(self.root, text_relay._OPEN_DIR)
        identity = self.root.stat()
        pinned = (parent_fd, root_fd, identity.st_dev, identity.st_ino)
        with patch.object(text_relay, "_open_owned_dir_pin", return_value=pinned), \
                patch.object(text_relay.os, "fstat", side_effect=OSError("injected fstat failure")), \
                self.assertRaises(OSError):
            text_relay._pin(self.root, private=True)
        for descriptor in (parent_fd, root_fd):
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_cleanup_failure_attempts_all_and_propagates_control_flow(self):
        first_oserror = OSError("first close failure")
        second_oserror = OSError("second close failure")
        cases = (
            ((first_oserror, KeyboardInterrupt()), KeyboardInterrupt, first_oserror),
            ((KeyboardInterrupt(), first_oserror), KeyboardInterrupt, first_oserror),
            ((first_oserror, SystemExit()), SystemExit, first_oserror),
            ((first_oserror, second_oserror), OSError, first_oserror),
        )
        for errors, expected, selected in cases:
            with self.subTest(errors=tuple(type(error).__name__ for error in errors)):
                calls = []

                def closer(error):
                    calls.append(error)
                    raise error

                with self.assertRaises(expected) as raised:
                    text_relay._finish_cleanup(
                        (lambda error=error: closer(error) for error in errors)
                    )
                if expected is OSError:
                    self.assertIs(raised.exception, selected)
                else:
                    self.assertIn("OSError", raised.exception.__notes__[0])
                self.assertEqual(calls, list(errors))

    def test_active_ordinary_primary_survives_only_ordinary_cleanup_failure(self):
        primary = RuntimeError("active construction failure")
        calls = []

        def fail_cleanup():
            calls.append("failed")
            raise OSError("close")

        text_relay._finish_cleanup((fail_cleanup, lambda: calls.append("finished")), primary=primary)
        self.assertEqual(calls, ["failed", "finished"])
        self.assertIn("OSError", primary.__notes__[0])

    def test_cleanup_control_flow_supersedes_active_ordinary_primary(self):
        for cleanup_error in (KeyboardInterrupt(), SystemExit()):
            with self.subTest(cleanup=type(cleanup_error).__name__):
                primary = RuntimeError("active construction failure")
                calls = []

                def fail_cleanup():
                    calls.append("failed")
                    raise cleanup_error

                def finish_cleanup():
                    calls.append("finished")

                with self.assertRaises(type(cleanup_error)) as raised:
                    text_relay._finish_cleanup(
                        (fail_cleanup, finish_cleanup), primary=primary,
                    )
                self.assertIs(raised.exception, cleanup_error)
                self.assertIs(raised.exception.__context__, primary)
                self.assertEqual(calls, ["failed", "finished"])

    def test_active_control_flow_survives_ordinary_cleanup_failure(self):
        for primary in (KeyboardInterrupt(), SystemExit()):
            with self.subTest(primary=type(primary).__name__):
                text_relay._finish_cleanup(
                    (lambda: (_ for _ in ()).throw(OSError("close")),), primary=primary,
                )
                self.assertIn("OSError", primary.__notes__[0])

    def test_pin_close_is_idempotent(self):
        pin = text_relay._pin(self.root, private=True)
        before = set(os.listdir("/proc/self/fd"))
        pin.close()
        after_first = set(os.listdir("/proc/self/fd"))
        pin.close()
        self.assertEqual(set(os.listdir("/proc/self/fd")), after_first)
        self.assertEqual(len(before - after_first), 2)

    def test_outer_cleanup_failure_closes_checkout_and_job_pins(self):
        primary = OSError("injected custody cleanup failure")
        real_close = text_relay._Custody.close
        before = set(os.listdir("/proc/self/fd"))

        def close_then_fail(custody):
            real_close(custody)
            raise primary

        with patch.object(text_relay._Custody, "close", new=close_then_fail), \
                self.assertRaises(OSError) as raised:
            self._construct()
        self.assertIs(raised.exception, primary)
        self.assertEqual(
            set(path.name for path in (self.root / "google-relay-control").iterdir()),
            {"google-relay.ready", "google-relay.failed"},
        )
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_interrupt_after_constructed_layout_is_terminal_without_new_marker_io(self):
        real_construct = text_relay._construct_from_layout
        for interrupt in (KeyboardInterrupt(), SystemExit()):
            with self.subTest(interrupt=type(interrupt).__name__):
                temporary = tempfile.TemporaryDirectory(
                    prefix="oc-google-result-interrupt-", dir=self._sandbox,
                )
                self.addCleanup(temporary.cleanup)
                job = _SessionJob(Path(temporary.name), "inc_" + "c" * 32)
                job.prepare()
                before = set(os.listdir("/proc/self/fd"))
                spec = _spec()

                def interrupt_after_construct(*args, **kwargs):
                    real_construct(*args, **kwargs)
                    raise interrupt

                with patch.object(
                    text_relay, "_record_failed_marker", wraps=text_relay._record_failed_marker,
                ) as failed_marker, patch.object(
                    text_relay, "_construct_from_layout", side_effect=interrupt_after_construct,
                ), self.assertRaises(type(interrupt)) as raised:
                    text_relay.construct_unprepared_relay(
                        spec, job, slot_index=1, port=8401,
                        provider_label="google/personal", checkout_root=self.checkout,
                    )
                self.assertIs(raised.exception, interrupt)
                self.assertEqual(
                    set(path.name for path in (job.root / "google-relay-control").iterdir()),
                    {"google-relay.ready"},
                )
                failed_marker.assert_not_called()
                self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_unrelated_caller_exception_does_not_suppress_local_cleanup_failure(self):
        directory = tempfile.TemporaryDirectory(prefix="oc-google-unrelated-primary-", dir=self._sandbox)
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "source").write_bytes(b"source")
        parent_fd = os.open(root, text_relay._OPEN_DIR)
        real_close = text_relay.os.close
        close_failure = OSError("local close failure")
        unrelated = RuntimeError("unrelated caller failure")
        injected = False
        before = set(os.listdir("/proc/self/fd"))

        def close_then_fail(descriptor):
            nonlocal injected
            real_close(descriptor)
            if not injected:
                injected = True
                raise close_failure

        try:
            try:
                raise unrelated
            except RuntimeError:
                with patch.object(text_relay.os, "close", side_effect=close_then_fail), \
                        self.assertRaises(OSError) as raised:
                    text_relay._read_file(parent_fd, "source")
            self.assertIs(raised.exception, close_failure)
            self.assertTrue(injected)
            self.assertEqual(getattr(unrelated, "__notes__", []), [])
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)
        finally:
            real_close(parent_fd)

    def test_unrelated_caller_exception_does_not_suppress_constructor_cleanup_failure(self):
        real_close = text_relay._Custody.close
        close_failure = OSError("local owner close failure")
        unrelated = RuntimeError("unrelated caller failure")
        before = set(os.listdir("/proc/self/fd"))

        def close_then_fail(custody):
            real_close(custody)
            raise close_failure

        try:
            raise unrelated
        except RuntimeError:
            with patch.object(text_relay._Custody, "close", new=close_then_fail), \
                    self.assertRaises(OSError) as raised:
                self._construct()
        self.assertIs(raised.exception, close_failure)
        self.assertEqual(getattr(unrelated, "__notes__", []), [])
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_source_path_close_interrupt_transfers_descriptor_ownership(self):
        for interrupt in (KeyboardInterrupt(), SystemExit()):
            with self.subTest(interrupt=type(interrupt).__name__):
                checkout = text_relay._pin(self.checkout, private=False)
                real_close = text_relay.os.close
                before = set(os.listdir("/proc/self/fd"))
                injected = False

                def close_then_interrupt(descriptor):
                    nonlocal injected
                    real_close(descriptor)
                    if not injected:
                        injected = True
                        raise interrupt

                try:
                    with patch.object(text_relay.os, "close", side_effect=close_then_interrupt), \
                            self.assertRaises(type(interrupt)) as raised:
                        text_relay._source_path(checkout, "oc_openai/managed/relay.py")
                    self.assertIs(raised.exception, interrupt)
                    self.assertTrue(injected)
                    self.assertEqual(set(os.listdir("/proc/self/fd")), before)
                finally:
                    checkout.close()

    def test_control_cleanup_failure_preserves_primary_and_closes_path_pin(self):
        primary = OSError("injected root sync failure")
        cleanup = OSError("injected control close failure")
        real_fsync = text_relay.os.fsync
        real_open_control = text_relay._open_control_directory
        real_close = text_relay.os.close
        control_descriptor = None
        injected_sync = injected_close = False
        root_identity = self.root.stat()
        before = set(os.listdir("/proc/self/fd"))

        def capture_control(*args, **kwargs):
            nonlocal control_descriptor
            result = real_open_control(*args, **kwargs)
            control_descriptor = result[0]
            return result

        def fail_root_sync(descriptor):
            nonlocal injected_sync
            current = os.fstat(descriptor)
            if ((current.st_dev, current.st_ino) == (root_identity.st_dev, root_identity.st_ino)
                    and not injected_sync):
                injected_sync = True
                raise primary
            return real_fsync(descriptor)

        def close_control_then_fail(descriptor):
            nonlocal injected_close
            real_close(descriptor)
            if descriptor == control_descriptor and not injected_close:
                injected_close = True
                raise cleanup

        with patch.object(text_relay, "_open_control_directory", side_effect=capture_control), \
                patch.object(text_relay.os, "fsync", side_effect=fail_root_sync), \
                patch.object(text_relay.os, "close", side_effect=close_control_then_fail), \
                self.assertRaises(text_relay.GoogleRelayConstructionError) as raised:
            self._construct()
        self.assertIs(raised.exception.__cause__, primary)
        self.assertTrue(injected_sync)
        self.assertTrue(injected_close)
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_failed_marker_interrupt_propagates_with_builder_primary_as_context(self):
        real_write = text_relay._write_once
        for interrupt in (KeyboardInterrupt(), SystemExit()):
            with self.subTest(interrupt=type(interrupt).__name__):
                temporary = tempfile.TemporaryDirectory(
                    prefix="oc-google-marker-primary-", dir=self._sandbox,
                )
                self.addCleanup(temporary.cleanup)
                job = _SessionJob(Path(temporary.name), "inc_" + "a" * 32)
                job.prepare()
                primary = RuntimeError("builder-primary")

                def interrupt_marker(parent_fd, name, data, mode):
                    if name == "google-relay.failed":
                        raise interrupt
                    return real_write(parent_fd, name, data, mode)

                spec = _spec()
                with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=primary), \
                        patch.object(text_relay, "_write_once", side_effect=interrupt_marker):
                    with self.assertRaises(type(interrupt)) as raised:
                        text_relay.construct_unprepared_relay(
                            spec, job, slot_index=1, port=8401,
                            provider_label="google/personal", checkout_root=self.checkout,
                        )
                self.assertIs(raised.exception, interrupt)
                self.assertIsInstance(raised.exception.__context__, text_relay.GoogleRelayConstructionError)
                self.assertIs(raised.exception.__context__.__cause__, primary)

    def test_recovery_interrupt_propagates_with_configuration_primary_as_context(self):
        for interrupt in (KeyboardInterrupt(), SystemExit()):
            with self.subTest(interrupt=type(interrupt).__name__):
                temporary = tempfile.TemporaryDirectory(
                    prefix="oc-google-recovery-primary-", dir=self._sandbox,
                )
                self.addCleanup(temporary.cleanup)
                job = _SessionJob(Path(temporary.name), "inc_" + "b" * 32)
                job.prepare()
                primary = RuntimeError("configuration-primary")
                before = set(os.listdir("/proc/self/fd"))

                spec = _spec()
                with patch.object(text_relay, "_configure_control_path", side_effect=primary), \
                        patch.object(text_relay.os, "chmod", side_effect=interrupt):
                    with self.assertRaises(type(interrupt)) as raised:
                        text_relay.construct_unprepared_relay(
                            spec, job, slot_index=1, port=8401,
                            provider_label="google/personal", checkout_root=self.checkout,
                        )
                self.assertIs(raised.exception, interrupt)
                self.assertIs(raised.exception.__context__, primary)
                self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_file_finalizers_propagate_close_interrupt_with_body_primary_as_context(self):
        for operation in ("read", "write"):
            for interrupt in (KeyboardInterrupt(), SystemExit()):
                with self.subTest(operation=operation, interrupt=type(interrupt).__name__):
                    directory = tempfile.TemporaryDirectory(
                        prefix="oc-google-file-primary-", dir=self._sandbox,
                    )
                    self.addCleanup(directory.cleanup)
                    root = Path(directory.name)
                    (root / "source").write_bytes(b"source")
                    parent_fd = os.open(root, text_relay._OPEN_DIR)
                    real_close = text_relay.os.close
                    primary = RuntimeError(f"{operation}-primary")
                    before = set(os.listdir("/proc/self/fd"))
                    injected = False

                    def close_then_interrupt(descriptor):
                        nonlocal injected
                        real_close(descriptor)
                        if not injected:
                            injected = True
                            raise interrupt

                    try:
                        with patch.object(text_relay.os, "close", side_effect=close_then_interrupt):
                            if operation == "read":
                                with patch.object(text_relay.os, "fstat", side_effect=primary), \
                                        self.assertRaises(type(interrupt)) as raised:
                                    text_relay._read_file(parent_fd, "source")
                            else:
                                with patch.object(text_relay.os, "fchmod", side_effect=primary), \
                                        self.assertRaises(type(interrupt)) as raised:
                                    text_relay._write_once(parent_fd, "output", b"data", 0o400)
                        self.assertIs(raised.exception, interrupt)
                        self.assertIs(raised.exception.__context__, primary)
                        self.assertTrue(injected)
                        self.assertEqual(set(os.listdir("/proc/self/fd")), before)
                    finally:
                        real_close(parent_fd)

    def test_source_parent_duplicate_failure_closes_every_descriptor(self):
        checkout = text_relay._pin(self.checkout, private=False)
        custody = text_relay._Custody()
        real_dup = text_relay.os.dup
        calls = 0

        def fail_second_dup(descriptor):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("injected source parent duplicate failure")
            return real_dup(descriptor)

        before = set(os.listdir("/proc/self/fd"))
        try:
            with patch.object(text_relay.os, "dup", side_effect=fail_second_dup), \
                    self.assertRaises(OSError):
                text_relay._source_path(
                    checkout, "oc_openai/managed/relay.py", custody=custody,
                )
            self.assertEqual(calls, 2)
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)
        finally:
            custody.close()
            checkout.close()

    def test_preflight_rejects_extra_source_without_creating_control(self):
        (self.job.source_dir / "unexpected").write_text("x")
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertFalse((self.root / "google-relay-control").exists())

    def test_invalid_existing_sources_fail_preflight_without_control_mutation(self):
        for name in ("relay.py", "session_relay.py"):
            for defect in ("mode", "bytes", "hardlink"):
                with self.subTest(name=name, defect=defect):
                    temporary = tempfile.TemporaryDirectory(
                        prefix="oc-google-preflight-source-", dir=self._sandbox,
                    )
                    self.addCleanup(temporary.cleanup)
                    root = Path(temporary.name)
                    job = _SessionJob(root, "inc_" + "9" * 32)
                    job.prepare()
                    target = job.source_dir / name
                    holder = None
                    if defect == "mode":
                        target.chmod(0o644)
                    elif defect == "bytes":
                        target.chmod(0o600)
                        target.write_bytes(b"tampered\n")
                        target.chmod(0o444)
                    else:
                        holder = tempfile.TemporaryDirectory(
                            prefix="oc-google-preflight-hardlink-", dir=self._sandbox,
                        )
                        self.addCleanup(holder.cleanup)
                        os.link(target, Path(holder.name) / name)
                    spec = _spec()
                    with self.assertRaises(text_relay.GoogleRelayConstructionError):
                        text_relay.construct_unprepared_relay(
                            spec, job, slot_index=1, port=8401,
                            provider_label="google/personal", checkout_root=self.checkout,
                        )
                    self.assertFalse((root / "google-relay-control").exists())

    def test_preflight_rejects_extra_job_root_child(self):
        (self.root / "unexpected").mkdir()
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertFalse((self.root / "google-relay-control").exists())

    def test_preexisting_control_and_second_attempt_are_terminal(self):
        (self.root / "google-relay-control").mkdir(mode=0o700)
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertEqual(list((self.root / "google-relay-control").iterdir()), [])

    def test_wrong_root_or_source_metadata_fails_before_builder(self):
        for target, mode in ((self.root, 0o750), (self.job.source_dir / "relay.py", 0o644)):
            original = target.stat().st_mode & 0o777
            target.chmod(mode)
            try:
                with patch.object(text_relay.relay_mod, "_build_relay_args") as build, \
                        self.assertRaises(text_relay.GoogleRelayConstructionError):
                    self._construct()
                build.assert_not_called()
            finally:
                target.chmod(original)

    def test_checkout_symlink_is_rejected(self):
        checkout = self._copy_checkout()
        entry_path = checkout / "oc_google/google_relay_entry.py"
        backup = entry_path.with_suffix(".backup")
        entry_path.rename(backup)
        entry_path.symlink_to(backup.name)
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct(checkout_root=checkout)

    def test_hardlinked_checkout_and_staged_sources_are_rejected(self):
        checkout = self._copy_checkout()
        checkout_entry = checkout / "oc_google/google_relay_entry.py"
        os.link(checkout_entry, checkout_entry.with_suffix(".hardlink"))
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct(checkout_root=checkout)

        staged = self.job.source_dir / "relay.py"
        holder = tempfile.TemporaryDirectory(prefix="oc-google-hardlink-holder-", dir=self._sandbox)
        self.addCleanup(holder.cleanup)
        os.link(staged, Path(holder.name) / "outside-source-hardlink")
        with patch.object(text_relay, "_read_file", wraps=text_relay._read_file) as read, \
                self.assertRaises(text_relay.GoogleRelayConstructionError) as raised:
            self._construct()
        self.assertEqual(str(raised.exception), "invalid source member: relay.py")
        self.assertTrue(any(call.args[1] == "relay.py" for call in read.call_args_list))

    def test_default_checkout_acquisition_and_loaded_module_mismatch(self):
        result = text_relay.construct_unprepared_relay(
            _spec(), self.job, slot_index=1, port=8401, provider_label="google/personal",
        )
        self.assertIn(text_relay.ENTRY, result)

        temporary = tempfile.TemporaryDirectory(prefix="oc-google-default-mismatch-", dir=self._sandbox)
        self.addCleanup(temporary.cleanup)
        job = _SessionJob(Path(temporary.name), "inc_" + "6" * 32)
        job.prepare()
        spec = _spec()
        real_lstat = text_relay.os.lstat
        loaded_path = Path(os.path.abspath(text_relay.__file__))

        def mismatch(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if Path(path) == loaded_path:
                return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino + 1)
            return info

        with patch.object(text_relay.os, "lstat", side_effect=mismatch), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            text_relay.construct_unprepared_relay(
                spec, job, slot_index=1, port=8401, provider_label="google/personal",
            )

    def test_builder_mcs_accepts_one_shared_category_and_rejects_exact_pair(self):
        with patch.object(text_relay.relay_mod, "_random_relay_mcs_level", return_value="s0:c10,c500"):
            self._construct()

        temporary = tempfile.TemporaryDirectory(prefix="oc-google-mcs-collision-", dir=self._sandbox)
        self.addCleanup(temporary.cleanup)
        job = _SessionJob(Path(temporary.name), "inc_" + "7" * 32)
        job.prepare()
        spec = _spec()
        with patch.object(text_relay.relay_mod, "_random_relay_mcs_level", return_value="s0:c10,c20"), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            text_relay.construct_unprepared_relay(
                spec, job, slot_index=1, port=8401, provider_label="google/personal",
                checkout_root=self.checkout,
            )

    def test_exact_provider_socket_and_proof_final_names_are_required(self):
        for attribute, value in (("provider_socket", self.root / "provider/other.sock"),
                                 ("proof_file", self.root / "proof/other")):
            original = getattr(self.job, attribute)
            setattr(self.job, attribute, value)
            try:
                with patch.object(text_relay.relay_mod, "_build_relay_args") as build, \
                        self.assertRaises(text_relay.GoogleRelayConstructionError):
                    self._construct()
                build.assert_not_called()
            finally:
                setattr(self.job, attribute, original)

    def test_post_builder_source_mutation_fails_closed(self):
        original = text_relay.relay_mod._build_relay_args

        def mutate(*args, **kwargs):
            result = original(*args, **kwargs)
            (self.job.source_dir / "google_relay_entry.py").chmod(0o400)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=mutate), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertEqual(
            set(path.name for path in (self.root / "google-relay-control").iterdir()),
            {"google-relay.ready", "google-relay.failed"},
        )

    def test_same_byte_post_ready_inode_replacement_fails_closed(self):
        original = text_relay.relay_mod._build_relay_args

        def replace(*args, **kwargs):
            result = original(*args, **kwargs)
            target = self.job.source_dir / "google_relay_entry.py"
            self._replace_same_bytes(target)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=replace), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        control = self.root / "google-relay-control"
        self.assertEqual(set(path.name for path in control.iterdir()),
                         {"google-relay.ready", "google-relay.failed"})
        self.assertEqual((control / "google-relay.failed").stat().st_mode & 0o777, 0o400)

    def test_same_byte_ready_marker_inode_replacement_fails_closed(self):
        original = text_relay.relay_mod._build_relay_args

        def replace_marker(*args, **kwargs):
            result = original(*args, **kwargs)
            target = self.root / "google-relay-control/google-relay.ready"
            self._replace_same_bytes(target)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=replace_marker), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertTrue((self.root / "google-relay-control/google-relay.failed").exists())

    def test_oversized_ready_marker_replacement_fails_closed(self):
        original = text_relay.relay_mod._build_relay_args

        def replace_marker(*args, **kwargs):
            result = original(*args, **kwargs)
            target = self.root / "google-relay-control/google-relay.ready"
            replacement = target.with_name(target.name + ".replacement")
            replacement.write_bytes(b"x" * (text_relay._MAX_RECORD + 1))
            replacement.chmod(0o400)
            os.replace(replacement, target)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=replace_marker), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()

    def test_same_byte_checkout_source_replacement_fails_closed(self):
        original = text_relay.relay_mod._build_relay_args
        checkout = self._copy_checkout()

        def replace_checkout(*args, **kwargs):
            result = original(*args, **kwargs)
            self._replace_same_bytes(checkout / "oc_google/google_relay_entry.py")
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=replace_checkout), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct(checkout_root=checkout)

    def test_retained_source_descriptors_close_after_success(self):
        real_open, real_close = text_relay.os.open, text_relay.os.close
        retained = set()

        def track_open(path, *args, **kwargs):
            descriptor = real_open(path, *args, **kwargs)
            if str(path) in {*text_relay._SOURCE_NAMES, text_relay._READY_RECORD}:
                retained.add(descriptor)
            return descriptor

        def track_close(descriptor):
            retained.discard(descriptor)
            return real_close(descriptor)

        with patch.object(text_relay.os, "open", side_effect=track_open), \
                patch.object(text_relay.os, "close", side_effect=track_close):
            self._construct()
        self.assertEqual(retained, set())

    def test_retained_descriptors_close_after_failure(self):
        before = set(os.listdir("/proc/self/fd"))
        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=RuntimeError("failure")), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_layout_close_failure_records_terminal_marker(self):
        real_layout = text_relay._open_job_layout
        real_close = text_relay.os.close
        captured = []
        injected = False

        def capture_layout(job_pin):
            layout = real_layout(job_pin)
            captured.extend(descriptor for descriptor, _identity in layout)
            return layout

        def close_then_fail_once(descriptor):
            nonlocal injected
            if descriptor in captured and not injected:
                injected = True
                real_close(descriptor)
                raise OSError("injected post-success layout close failure")
            return real_close(descriptor)

        with patch.object(text_relay, "_open_job_layout", side_effect=capture_layout), \
                patch.object(text_relay.os, "close", side_effect=close_then_fail_once), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertTrue(injected)
        self.assertEqual(
            set(path.name for path in (self.root / "google-relay-control").iterdir()),
            {"google-relay.ready", "google-relay.failed"},
        )

    def test_layout_close_failure_closes_remaining_layout(self):
        real_layout = text_relay._open_job_layout
        real_close = text_relay.os.close
        captured = []
        injected = False

        def capture_layout(job_pin):
            layout = real_layout(job_pin)
            captured.extend(descriptor for descriptor, _identity in layout)
            return layout

        def close_then_fail_once(descriptor):
            nonlocal injected
            if descriptor in captured and not injected:
                injected = True
                real_close(descriptor)
                raise OSError("injected layout close failure")
            return real_close(descriptor)

        with patch.object(text_relay, "_open_job_layout", side_effect=capture_layout), \
                patch.object(text_relay.os, "close", side_effect=close_then_fail_once), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertTrue(injected)
        for descriptor in captured:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_staged_entry_and_ready_record_remain_pinned_through_builder(self):
        real_open = text_relay.os.open
        captured = {}
        entry_name, ready_name = "google_relay_entry.py", "google-relay.ready"

        def track_open(path, *args, **kwargs):
            descriptor = real_open(path, *args, **kwargs)
            name = str(path)
            if name in {entry_name, ready_name}:
                identity = text_relay._Identity.from_stat(os.fstat(descriptor))
                if (name == entry_name and identity.mode == 0o444) or name == ready_name:
                    captured.setdefault(name, (descriptor, identity))
            return descriptor

        original = text_relay.relay_mod._build_relay_args

        def require_pins(*args, **kwargs):
            self.assertEqual(set(captured), {entry_name, ready_name})
            for descriptor, identity in captured.values():
                self.assertEqual(text_relay._Identity.from_stat(os.fstat(descriptor)), identity)
            return original(*args, **kwargs)

        with patch.object(text_relay.os, "open", side_effect=track_open), \
                patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=require_pins):
            self._construct()

    def test_failed_diagnostic_failure_preserves_original_and_receipt_is_not_reusable(self):
        primary = RuntimeError("primary builder failure")
        real_write = text_relay._write_once

        def fail_diagnostic(parent_fd, name, data, mode):
            if name == "google-relay.failed":
                raise text_relay.GoogleRelayConstructionError("diagnostic write failure")
            return real_write(parent_fd, name, data, mode)

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=primary), \
                patch.object(text_relay, "_write_once", side_effect=fail_diagnostic):
            with self.assertRaises(text_relay.GoogleRelayConstructionError) as raised:
                self._construct()
        self.assertIs(raised.exception.__cause__, primary)
        control = self.root / "google-relay-control"
        self.assertEqual(set(path.name for path in control.iterdir()), {"google-relay.ready"})
        with patch.object(text_relay.relay_mod, "_build_relay_args") as builder, \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        builder.assert_not_called()

    def test_post_ready_control_path_replacement_fails_closed(self):
        original = text_relay.relay_mod._build_relay_args
        holder = tempfile.TemporaryDirectory(prefix="oc-google-control-holder-", dir=self._sandbox)
        self.addCleanup(holder.cleanup)

        def replace(*args, **kwargs):
            result = original(*args, **kwargs)
            control = self.root / "google-relay-control"
            retained = Path(holder.name) / "retained"
            control.rename(retained)
            control.mkdir(mode=0o700)
            shutil.copyfile(retained / "google-relay.ready", control / "google-relay.ready")
            (control / "google-relay.ready").chmod(0o400)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=replace), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()

    def test_post_ready_checkout_directory_replacement_fails_closed(self):
        original = text_relay.relay_mod._build_relay_args
        checkout = self._copy_checkout()
        holder = tempfile.TemporaryDirectory(prefix="oc-google-source-holder-", dir=self._sandbox)
        self.addCleanup(holder.cleanup)

        def replace(*args, **kwargs):
            result = original(*args, **kwargs)
            old = Path(holder.name) / "oc_google"
            (checkout / "oc_google").rename(old)
            (checkout / "oc_google").mkdir(mode=0o700)
            os.link(old / "google_relay_entry.py", checkout / "oc_google/google_relay_entry.py")
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=replace), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct(checkout_root=checkout)

    def test_builder_cannot_inject_privilege_or_mutate_authority(self):
        original = text_relay.relay_mod._build_relay_args
        for scene in ("privileged", "prepared"):
            with self.subTest(scene=scene):
                spec = _spec()
                temporary = tempfile.TemporaryDirectory(prefix="oc-google-builder-", dir=self._sandbox)
                self.addCleanup(temporary.cleanup)
                job = _SessionJob(Path(temporary.name), "inc_" + "3" * 32)
                job.prepare()

                def mutate(*args, **kwargs):
                    result = original(*args, **kwargs)
                    if scene == "privileged":
                        result.insert(-8, "--privileged")
                    else:
                        spec["_prepared_pod"] = "foreign"
                    return result

                with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=mutate), \
                        self.assertRaises(text_relay.GoogleRelayConstructionError):
                    text_relay.construct_unprepared_relay(
                        spec, job, slot_index=1, port=8401, provider_label="google/personal",
                        checkout_root=self.checkout,
                    )

    def test_builder_cannot_change_exact_job_or_lease_snapshot(self):
        original = text_relay.relay_mod._build_relay_args
        scenes = (
            "normalized", "root", "source", "provider", "grant", "proof", "incarnation", "generation",
            "lease", "lease_directory", "lease_active_record", "lease_deadline",
        )
        for scene in scenes:
            with self.subTest(scene=scene):
                temporary = tempfile.TemporaryDirectory(prefix="oc-google-authority-", dir=self._sandbox)
                self.addCleanup(temporary.cleanup)
                job = _SessionJob(Path(temporary.name), "inc_" + "4" * 32)
                job.prepare()
                spec = _spec()

                def mutate(normalized, *args, **kwargs):
                    result = original(normalized, *args, **kwargs)
                    if scene == "normalized":
                        normalized["cwd"] = "changed"
                    elif scene == "root":
                        job.root = job.root / "changed"
                    elif scene == "source":
                        job.source_dir = job.root / "changed"
                    elif scene == "provider":
                        job.provider_socket = job.root / "provider/changed.sock"
                    elif scene == "grant":
                        job.grant = job.root / "changed"
                    elif scene == "proof":
                        job.proof_file = job.root / "proof/changed"
                    elif scene == "incarnation":
                        job.incarnation = "inc_" + "5" * 32
                    elif scene == "generation":
                        job.generation += 1
                    elif scene == "lease":
                        job.lease = replace(job.lease)
                    elif scene == "lease_directory":
                        object.__setattr__(job.lease, "directory", job.root / "changed")
                    elif scene == "lease_active_record":
                        object.__setattr__(job.lease, "active_record", b"changed")
                    else:
                        object.__setattr__(job.lease, "deadline_ns", job.lease.deadline_ns + 1)
                    return result

                with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=mutate), \
                        self.assertRaises(text_relay.GoogleRelayConstructionError):
                    text_relay.construct_unprepared_relay(
                        spec, job, slot_index=1, port=8401, provider_label="google/personal",
                        checkout_root=self.checkout,
                    )

    def test_partial_layout_acquisition_closes_source_descriptor(self):
        real_open = text_relay.os.open
        source_descriptor = []

        def fail_provider(path, *args, **kwargs):
            if path == "provider":
                raise OSError("injected provider open failure")
            descriptor = real_open(path, *args, **kwargs)
            if path == "source":
                source_descriptor.append(descriptor)
            return descriptor

        with patch.object(text_relay.os, "open", side_effect=fail_provider), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertEqual(len(source_descriptor), 1)
        with self.assertRaises(OSError):
            os.fstat(source_descriptor[0])

    def test_umask_does_not_weaken_source_or_marker_modes(self):
        for mask in (0, 0o777):
            with self.subTest(mask=oct(mask)):
                temporary = tempfile.TemporaryDirectory(prefix="oc-google-umask-", dir=self._sandbox)
                self.addCleanup(temporary.cleanup)
                job = _SessionJob(Path(temporary.name), "inc_" + "2" * 32)
                job.prepare()
                old = os.umask(mask)
                try:
                    text_relay.construct_unprepared_relay(
                        _spec(), job, slot_index=2, port=8402, provider_label="google/work",
                        checkout_root=self.checkout,
                    )
                finally:
                    os.umask(old)
                self.assertEqual((job.source_dir / "google_relay_entry.py").stat().st_mode & 0o777, 0o444)
                self.assertEqual((job.root / "google-relay-control/google-relay.ready").stat().st_mode & 0o777, 0o400)

    def test_proof_and_socket_are_never_opened_or_read(self):
        real_open = text_relay.os.open

        def guarded_open(path, *args, **kwargs):
            if str(path) in ("provider.sock", "relay"):
                raise AssertionError("forbidden boundary object opened")
            return real_open(path, *args, **kwargs)

        with patch.object(text_relay.os, "open", side_effect=guarded_open):
            self._construct()

    def test_adapter_guard_remains_unwired(self):
        source = Path(text_adapter.__file__).read_text()
        self.assertIn('raise ProviderIntegrityError("google_attended_relay_unwired"', source)
        self.assertNotIn("construct_unprepared_relay", source)


class _HoldOnce:
    """A custody that refuses its first descriptor, as when the bound is reached."""

    def hold(self, _descriptor, _identity):
        raise text_relay.GoogleRelayConstructionError("source descriptor bound exceeded")


class RelayHelperRefusalTests(unittest.TestCase):
    """Each pinning, reading and staging helper refuses a changed or unexpected object."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-google-helper-", dir="/tmp")))
        self.root.chmod(0o700)

    def directory(self, name, mode=0o700):
        path = self.root / name
        path.mkdir()
        path.chmod(mode)
        return path

    def pin(self, path, *, private=True):
        pinned = text_relay._pin(path, private=private)
        self.addCleanup(pinned.close)
        return pinned

    def test_a_pin_refuses_a_changed_parent_a_replaced_directory_or_a_writable_checkout(self):
        pinned = self.pin(self.directory("a"))
        self.root.chmod(0o750)
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "pinned parent changed"):
            pinned.verify(private=True)
        self.root.chmod(0o700)
        spare = self.directory("spare")
        pinned = self.pin(self.directory("b"))
        # Swap names so the parent's link count, and so its identity, stays the same.
        (self.root / "b").rename(self.root / "b-moved")
        spare.rename(self.root / "b")
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "pinned directory changed"):
            pinned.verify(private=True)
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "writable by another user"):
            text_relay._pin(self.directory("shared", 0o775), private=False)

    def test_a_pin_needs_an_openable_directory_with_the_measured_identity(self):
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "lexical"):
            text_relay._safe_absolute(5)
        with patch.object(text_relay, "_open_owned_dir_pin", return_value=None), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "could not be pinned"):
            text_relay._pin(self.root / "missing", private=True)
        real = text_relay._open_owned_dir_pin

        def moved(path):
            parent_fd, root_fd, dev, ino = real(path)
            return parent_fd, root_fd, dev, ino + 1

        with patch.object(text_relay, "_open_owned_dir_pin", side_effect=moved), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "pin identity changed"):
            text_relay._pin(self.directory("c"), private=True)

    def test_custody_and_diagnostics_keep_their_bounds_and_the_primary_error(self):
        with patch.object(text_relay, "_MAX_HELD_DESCRIPTORS", 0), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "bound exceeded"):
            text_relay._Custody().hold(0, None)
        primary = text_relay.GoogleRelayConstructionError("primary")

        def unexpected():
            raise ValueError("unexpected")

        with self.assertRaises(ValueError) as raised:
            text_relay._run_diagnostic(unexpected, primary=primary)
        self.assertIs(raised.exception.__context__, primary)

        def failed():
            raise OSError("diagnostic failed")

        text_relay._run_diagnostic(failed, primary=primary)
        self.assertIn("diagnostic also failed", primary.__notes__[0])

    def test_reads_and_writes_refuse_growth_and_short_writes(self):
        folder = self.directory("files")
        (folder / "member").write_bytes(b"1234")
        (folder / "member").chmod(0o444)
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with patch.object(text_relay.os, "read", return_value=b"12345"), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "source member changed"):
            text_relay._read_file(fd, "member", max_size=4)
        with patch.object(text_relay.os, "write", return_value=0), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "short write"):
            text_relay._write_once(fd, "written", b"data", 0o400)

    def test_directories_must_have_the_expected_mode(self):
        self.directory("open", 0o755)
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "invalid directory: open"):
            text_relay._open_dir(fd, "open")

    def test_an_absolute_child_must_keep_its_identity(self):
        child = self.directory("child")
        identity = text_relay._Identity.from_stat(os.lstat(child))
        text_relay._verify_absolute_child(self.root, "child", identity)
        child.chmod(0o750)
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "absolute child changed"):
            text_relay._verify_absolute_child(self.root, "child", identity)

    def test_the_failed_marker_is_written_once_and_read_back(self):
        control = self.directory("control")
        fd = os.open(control, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        text_relay._record_failed_marker(fd)
        before = (control / text_relay._FAILED_RECORD).stat()
        text_relay._record_failed_marker(fd)
        self.assertEqual((control / text_relay._FAILED_RECORD).stat().st_ino, before.st_ino)
        (control / text_relay._FAILED_RECORD).unlink()
        changed = text_relay._File("name", b"other", None, 5, "")
        with patch.object(text_relay, "_read_file", return_value=changed):
            text_relay._record_failed_marker(fd)  # a diagnostic never raises

    def test_control_directory_refusals_close_what_they_opened(self):
        root_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, root_fd)
        job = SimpleNamespace(root_fd=root_fd)
        with self.assertRaises(FileNotFoundError):
            text_relay._open_control_directory(job, None)
        self.directory("google-relay-control")
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "google-relay-control"):
            text_relay._open_control_directory(job, None)
        text_relay._recover_control_failure(job, None, None, None, None)
        path_fd = os.open(self.root / "google-relay-control", os.O_PATH | os.O_DIRECTORY)
        self.addCleanup(os.close, path_fd)
        text_relay._recover_control_failure(job, path_fd, (0, 0), None, None)
        self.assertEqual(list((self.root / "google-relay-control").iterdir()), [])

    def test_builder_arguments_must_keep_the_hardened_prefix(self):
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "hardening changed"):
            text_relay._validate_builder_args([], {"pod": "oc", "instance": "default"}, None, 1, 8401, "google/x")


class RelayConstructionRaceTests(unittest.TestCase):
    """Faults injected into one construction step refuse the whole relay."""

    setUp = ConstructionTests.setUp
    _temp_dir = ConstructionTests._temp_dir
    _construct = ConstructionTests._construct
    _copy_checkout = ConstructionTests._copy_checkout

    def refused(self, message, **changes):
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, message):
            self._construct(**changes)

    def test_an_invalid_spec_or_job_is_refused_before_staging(self):
        with patch.object(text_relay.relay_mod, "_validate_spec", side_effect=ValueError("bad")):
            self.refused("invalid relay specification")
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "invalid session job"):
            text_relay._validate_job(object())
        original = self.job.source_dir
        self.job.source_dir = self.root / "grant"
        try:
            self.refused("job layout changed")
        finally:
            self.job.source_dir = original

    def test_checkout_sources_must_be_private_held_and_unchanged(self):
        checkout = self._copy_checkout()
        (checkout / "oc_openai").chmod(0o775)
        self.refused("untrusted source directory", checkout_root=checkout)
        (checkout / "oc_openai").chmod(0o755)
        pinned = text_relay._pin(checkout, private=False)
        self.addCleanup(pinned.close)
        before = os.listdir("/proc/self/fd")
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "bound exceeded"):
            text_relay._source_path(pinned, "oc_openai/session_relay.py", custody=_HoldOnce())
        self.assertEqual(os.listdir("/proc/self/fd"), before)
        read = text_relay._read_file

        def chmod_parent(parent_fd, name, **kwargs):
            os.chmod(f"/proc/self/fd/{parent_fd}", 0o750)
            return read(parent_fd, name, **kwargs)

        with patch.object(text_relay, "_read_file", side_effect=chmod_parent), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "source parent changed"):
            text_relay._source_path(pinned, "oc_openai/session_relay.py")
        (checkout / "oc_openai").chmod(0o755)
        trusted = text_relay._load_trusted_sources(pinned, None)
        with (checkout / "oc_google/google_relay_entry.py").open("ab") as stream:
            stream.write(b"# changed\n")
        with self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "checkout source changed"):
            text_relay._verify_checkout_sources(pinned, trusted)

    def test_an_existing_or_shared_control_directory_is_refused(self):
        (self.root / "google-relay-control").mkdir(mode=0o700)
        self.refused("job root is not closed")
        (self.root / "google-relay-control").rmdir()
        mkdir = os.mkdir

        def preexisting(name, mode=0o777, *, dir_fd=None):
            mkdir(name, mode, dir_fd=dir_fd)
            if name == "google-relay-control":
                raise FileExistsError(name)

        with patch.object(text_relay.os, "mkdir", side_effect=preexisting):
            self.refused("control directory already exists")

    def fsync_then(self, action):
        real = os.fsync
        done = []

        def fsync(descriptor):
            info = os.fstat(descriptor)
            root = self.root.stat()
            if not done and (info.st_dev, info.st_ino) == (root.st_dev, root.st_ino) \
                    and (self.root / "google-relay-control").exists():
                done.append(True)
                action()
            return real(descriptor)

        return patch.object(text_relay.os, "fsync", side_effect=fsync)

    def test_control_directory_link_accounting_and_emptiness_are_checked(self):
        with self.fsync_then(lambda: (self.root / "intruder").mkdir()):
            self.refused("link accounting failed")
        for leftover in ("intruder", "google-relay-control"):
            shutil.rmtree(self.root / leftover)
        self.job.prepare() if not self.job.source_dir.exists() else None
        with self.fsync_then(lambda: (self.root / "google-relay-control" / "planted").write_bytes(b"")):
            self.refused("control directory is not empty")

    def test_staging_and_the_ready_record_must_stay_closed(self):
        write = text_relay._write_once

        def plant_after(target, planted):
            def wrapped(parent_fd, name, data, mode):
                write(parent_fd, name, data, mode)
                if name == target:
                    os.close(os.open(planted, os.O_CREAT | os.O_WRONLY, 0o400, dir_fd=parent_fd))
            return wrapped

        with patch.object(text_relay, "_write_once",
                          side_effect=plant_after(text_relay._GOOGLE_ENTRY_SOURCE, "extra.py")):
            self.refused("staged source is not closed")

    def test_the_ready_record_bound_and_contents_are_checked(self):
        with patch.object(text_relay, "_MAX_RECORD", 16):
            self.refused("ready record is too large")

    def test_the_ready_record_cannot_gain_a_sibling(self):
        write = text_relay._write_once

        def plant(parent_fd, name, data, mode):
            write(parent_fd, name, data, mode)
            if name == text_relay._READY_RECORD:
                os.close(os.open("planted", os.O_CREAT | os.O_WRONLY, 0o400, dir_fd=parent_fd))

        with patch.object(text_relay, "_write_once", side_effect=plant):
            self.refused("ready record changed")

    def test_a_job_root_entry_or_aliased_layout_is_refused(self):
        payload = text_relay._ready_payload

        def plant_file(*args):
            (self.root / "planted").write_bytes(b"")
            return payload(*args)

        with patch.object(text_relay, "_ready_payload", side_effect=plant_file):
            self.refused("job root changed")

    def test_aliased_job_directories_are_refused(self):
        opened = text_relay._open_job_layout

        def aliased(job_pin):
            layout = opened(job_pin)
            return [*layout[:3], (layout[3][0], layout[0][1])]

        with patch.object(text_relay, "_open_job_layout", side_effect=aliased):
            self.refused("aliased job layout")

    def test_a_job_that_moves_during_projection_is_refused(self):
        validate = text_relay._validate_job
        calls = []

        def moved(job):
            calls.append(job)
            return validate(job) if len(calls) == 1 else Path("/elsewhere")

        with patch.object(text_relay, "_validate_job", side_effect=moved):
            self.refused("job changed during projection")

    def test_staged_members_and_the_ready_record_are_reverified(self):
        verify = text_relay._verify_source_artifact

        def tamper(case):
            def wrapped(source_fd, control_fd, trusted, staged, marker):
                if case == "extra":
                    os.close(os.open("extra", os.O_CREAT | os.O_WRONLY, 0o400, dir_fd=control_fd))
                elif case == "member":
                    staged = {**staged, "relay.py": replace(staged["relay.py"], digest="0" * 64)}
                else:
                    marker = replace(marker, data=b"other")
                return verify(source_fd, control_fd, trusted, staged, marker)
            return wrapped

        for case, message in (("extra", "artifact set changed"), ("member", "staged member identity changed"),
                              ("marker", "ready record changed")):
            with self.subTest(case=case):
                self.setUp()
                with patch.object(text_relay, "_verify_source_artifact", side_effect=tamper(case)):
                    self.refused(message)


    def test_sibling_folders_next_to_job_root_checkout_and_sources_do_not_refuse_construction(self):
        original = text_relay.relay_mod._build_relay_args
        cases = ("job_parent", "checkout_parent", "checkout_root", "source_pycache")
        for idx, case in enumerate(cases):
            with self.subTest(case=case):
                job_parent = self._temp_dir(f"oc-google-jp-{idx}-")
                job_parent.chmod(0o700)
                job_root = job_parent / "job"
                job_root.mkdir(mode=0o700)
                job = _SessionJob(job_root, f"inc_{idx:032x}")
                job.prepare()
                checkout_parent = self._temp_dir(f"oc-google-cp-{idx}-")
                checkout_parent.chmod(0o700)
                checkout = self._copy_checkout(parent=checkout_parent)

                def create_neighbor(*args, _case=case, _jp=job_parent, _cp=checkout_parent, _co=checkout, **kwargs):
                    result = original(*args, **kwargs)
                    if _case == "job_parent":
                        (_jp / "sibling-job").mkdir()
                    elif _case == "checkout_parent":
                        (_cp / "sibling-checkout").mkdir()
                    elif _case == "checkout_root":
                        (_co / "sibling-in-checkout").mkdir()
                    else:
                        (_co / "oc_openai/__pycache__").mkdir()
                        (_co / "oc_google/__pycache__").mkdir()
                    return result

                with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=create_neighbor):
                    argv = text_relay.construct_unprepared_relay(
                        _spec(), job, slot_index=1, port=8401,
                        provider_label="google/personal", checkout_root=checkout,
                    )
                self.assertIn(text_relay.ENTRY, argv)
                record = json.loads((job_root / "google-relay-control/google-relay.ready").read_text())
                for key in ("job_parent", "checkout", "checkout_parent"):
                    self.assertNotIn("nlink", record[key])
                for key in ("job_root", "source", "provider", "grant", "proof", "control"):
                    self.assertIn("nlink", record[key])
                for member in record["members"]:
                    self.assertEqual(member["nlink"], 1)

    def test_pycache_created_in_source_parent_during_read_does_not_refuse_source_path(self):
        checkout = self._copy_checkout()
        pinned = text_relay._pin(checkout, private=False)
        self.addCleanup(pinned.close)
        real_read = text_relay._read_file

        def create_pycache(parent_fd, name, **kwargs):
            (checkout / "oc_openai/__pycache__").mkdir(exist_ok=True)
            return real_read(parent_fd, name, **kwargs)

        with patch.object(text_relay, "_read_file", side_effect=create_pycache):
            loaded = text_relay._source_path(pinned, "oc_openai/session_relay.py")
        self.assertEqual(loaded.name, "session_relay.py")
        self.assertEqual(loaded.identity.nlink, 1)

    def test_folder_swaps_are_still_refused_for_every_changed_directory_check(self):
        original = text_relay.relay_mod._build_relay_args

        # 1. Swapping job_root's parent folder at the lexical path is still refused
        job_parent_holder = self._temp_dir("oc-google-swap-jp-")
        job_parent_holder.chmod(0o700)
        job_parent = job_parent_holder / "parent"
        job_parent.mkdir(mode=0o700)
        job_root = job_parent / "job"
        job_root.mkdir(mode=0o700)
        job = _SessionJob(job_root, "inc_" + "e" * 32)
        job.prepare()
        checkout = self._copy_checkout()

        def swap_job_parent(*args, **kwargs):
            result = original(*args, **kwargs)
            moved = job_parent_holder / "parent-old"
            job_parent.rename(moved)
            job_parent.mkdir(mode=0o700)
            (job_parent / "job").mkdir(mode=0o700)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=swap_job_parent), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "pinned directory changed"):
            text_relay.construct_unprepared_relay(
                _spec(), job, slot_index=1, port=8401,
                provider_label="google/personal", checkout_root=checkout,
            )

        # 2. Swapping checkout's parent folder at the lexical path is still refused
        cp_holder = self._temp_dir("oc-google-swap-cp-")
        cp_holder.chmod(0o700)
        checkout_parent = cp_holder / "parent"
        checkout_parent.mkdir(mode=0o700)
        checkout2 = self._copy_checkout(parent=checkout_parent)
        job2_root = self._temp_dir("oc-google-swap-job2-")
        job2_root.chmod(0o700)
        job2 = _SessionJob(job2_root, "inc_" + "f" * 32)
        job2.prepare()

        def swap_checkout_parent(*args, **kwargs):
            result = original(*args, **kwargs)
            moved = cp_holder / "parent-old"
            checkout_parent.rename(moved)
            checkout_parent.mkdir(mode=0o700)
            shutil.copytree(moved / checkout2.name, checkout_parent / checkout2.name)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=swap_checkout_parent), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "pinned directory changed"):
            text_relay.construct_unprepared_relay(
                _spec(), job2, slot_index=1, port=8401,
                provider_label="google/personal", checkout_root=checkout2,
            )

        # 3. Swapping checkout root itself (same parent, identical files) is still refused
        checkout3 = self._copy_checkout()
        job3_root = self._temp_dir("oc-google-swap-job3-")
        job3_root.chmod(0o700)
        job3 = _SessionJob(job3_root, "inc_" + "0" * 31 + "1")
        job3.prepare()
        swap_holder = self._temp_dir("oc-google-swap-co-")

        def swap_checkout_root(*args, **kwargs):
            result = original(*args, **kwargs)
            moved = swap_holder / "checkout-old"
            checkout3.rename(moved)
            shutil.copytree(moved, checkout3)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=swap_checkout_root), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "pinned directory changed"):
            text_relay.construct_unprepared_relay(
                _spec(), job3, slot_index=1, port=8401,
                provider_label="google/personal", checkout_root=checkout3,
            )

        # 4. Swapping source parent directory (checkout/oc_openai) with identical bytes is still refused
        checkout4 = self._copy_checkout()
        job4_root = self._temp_dir("oc-google-swap-job4-")
        job4_root.chmod(0o700)
        job4 = _SessionJob(job4_root, "inc_" + "0" * 31 + "2")
        job4.prepare()
        src_swap_holder = self._temp_dir("oc-google-swap-src-")

        def swap_source_parent(*args, **kwargs):
            result = original(*args, **kwargs)
            moved = src_swap_holder / "oc_openai-old"
            (checkout4 / "oc_openai").rename(moved)
            shutil.copytree(moved, checkout4 / "oc_openai")
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=swap_source_parent), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "checkout source changed"):
            text_relay.construct_unprepared_relay(
                _spec(), job4, slot_index=1, port=8401,
                provider_label="google/personal", checkout_root=checkout4,
            )

        # 5. Held directory mode tamper is still caught by _Custody.verify()
        checkout5 = self._copy_checkout()
        job5_root = self._temp_dir("oc-google-swap-job5-")
        job5_root.chmod(0o700)
        job5 = _SessionJob(job5_root, "inc_" + "0" * 31 + "3")
        job5.prepare()

        def chmod_held_source_parent(*args, **kwargs):
            result = original(*args, **kwargs)
            (checkout5 / "oc_openai").chmod(0o750)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=chmod_held_source_parent), \
                self.assertRaisesRegex(text_relay.GoogleRelayConstructionError, "retained source changed"):
            text_relay.construct_unprepared_relay(
                _spec(), job5, slot_index=1, port=8401,
                provider_label="google/personal", checkout_root=checkout5,
            )


if __name__ == "__main__":
    unittest.main()
