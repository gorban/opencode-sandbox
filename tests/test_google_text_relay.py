"""Inert Google relay construction and refusal boundary tests."""

import ast
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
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
    }


class EntryTests(unittest.TestCase):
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
        tree = ast.parse(source)
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        self.assertEqual(imports, {"re", "sys"})
        self.assertNotIn("socket", source)
        self.assertNotIn("subprocess", source)
        self.assertNotIn("thread", source)


class ConstructionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-google-relay-", dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.job = _SessionJob(self.root, "inc_" + "1" * 32)
        self.job.prepare()
        self.checkout = Path(__file__).resolve().parent.parent

    def _construct(self, **changes):
        values = {"slot_index": 1, "port": 8401, "provider_label": "google/personal",
                  "checkout_root": self.checkout}
        values.update(changes)
        return text_relay.construct_unprepared_relay(_spec(), self.job, **values)

    def _copy_checkout(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-google-checkout-", dir="/tmp")
        self.addCleanup(temporary.cleanup)
        checkout = Path(temporary.name)
        for relative in ("oc_openai/managed/relay.py", "oc_openai/session_relay.py",
                         "oc_google/google_relay_entry.py"):
            target = checkout / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.checkout / relative, target)
            target.chmod(0o644)
        return checkout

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
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()

    def test_preflight_rejects_extra_source_without_creating_control(self):
        (self.job.source_dir / "unexpected").write_text("x")
        with self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertFalse((self.root / "google-relay-control").exists())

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
            payload = target.read_bytes()
            target.unlink()
            target.write_bytes(payload)
            target.chmod(0o444)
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
            payload = target.read_bytes()
            target.unlink()
            target.write_bytes(payload)
            target.chmod(0o400)
            return result

        with patch.object(text_relay.relay_mod, "_build_relay_args", side_effect=replace_marker), \
                self.assertRaises(text_relay.GoogleRelayConstructionError):
            self._construct()
        self.assertTrue((self.root / "google-relay-control/google-relay.failed").exists())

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
        holder = tempfile.TemporaryDirectory(prefix="oc-google-control-holder-", dir="/tmp")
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
        holder = tempfile.TemporaryDirectory(prefix="oc-google-source-holder-", dir="/tmp")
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
                temporary = tempfile.TemporaryDirectory(prefix="oc-google-builder-", dir="/tmp")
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
                temporary = tempfile.TemporaryDirectory(prefix="oc-google-authority-", dir="/tmp")
                self.addCleanup(temporary.cleanup)
                job = _SessionJob(Path(temporary.name), "inc_" + "4" * 32)
                job.prepare()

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
                        _spec(), job, slot_index=1, port=8401, provider_label="google/personal",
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
                temporary = tempfile.TemporaryDirectory(prefix="oc-google-umask-", dir="/tmp")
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


if __name__ == "__main__":
    unittest.main()
