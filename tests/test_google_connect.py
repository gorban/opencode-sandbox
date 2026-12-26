"""Exercise attended enrollment boundaries with local fixtures only."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext, redirect_stderr, suppress
import errno
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import pty
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import RLock
import time
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import oc_google

import google_connect_driver as offline
import google_home_controller as controller
from google_connect_driver import run_connect

from oc_google import auth_offer, connect, metadata_workflow, native_artifacts
from oc_google.native_service import NativeInvocation, NativeRetirementUnconfirmed
from oc_google.token_diagnostic import (
    CurrentTierDetail, LoadBodyReason, OriginalProjectDetail, PostTokenDiagnostic, PostTokenStage, TokenDiagnostic,
    TokenStage, scoped_post_token,
)


class OfflineGuestGuardTest(unittest.TestCase):
    def seal(self, uid, boot="00000000-0000-0000-0000-000000000001"):
        cases = {
            label: {"case": f"/run/user/{uid}/oc-g-connect-fixture-{index:08d}",
                    "config": "2" * 64, "root_id": [0, index * 3 + 1], "home_id": [0, index * 3 + 2],
                    "sandbox_id": [0, index * 3 + 3]}
            for index, label in enumerate(offline.LABELS)
        }
        return {"version": 1, "uid": uid, "boot": boot, "tree": "1" * 40,
                "source": dict.fromkeys(offline.SOURCE_FILES, "3" * 64), "firewall": "4" * 64, "cases": cases}

    def test_loopback_firewall_refuses_extra_rules_or_an_accept_default(self):
        import json

        name = "oc_gemini_fixture"
        base = {"family": "inet", "table": name}
        def match(left, right):
            return {"match": {"left": left, "right": right, "op": "=="}}
        loopback = [match({"meta": {"key": "oifname"}}, "lo"), {"accept": None}]
        reply = [
            match({"ct": {"key": "direction"}}, "reply"),
            match({"payload": {"protocol": "tcp", "field": "sport"}}, 22),
            match({"ct": {"key": "state"}}, "established"), {"accept": None},
        ]
        chains = [{"chain": {**base, "name": hook, "type": "filter", "hook": hook, "prio": 0, "policy": "drop"}}
                  for hook in ("output", "forward")]
        table = [{"table": {"family": "inet", "name": name}}, *chains,
                 *({"rule": {**base, "chain": "output", "expr": rule}} for rule in (loopback, reply))]
        def data(entries):
            return json.dumps({"nftables": entries}).encode("ascii")

        self.assertRegex(offline.firewall(data(table)), r"^[0-9a-f]{64}$")
        extra_rule = {"rule": {**base, "chain": "output", "expr": [{"accept": None}]}}
        extra_rule_data = data([*table, extra_rule])
        with self.assertRaises(offline.Refused):
            offline.firewall(extra_rule_data)
        chains[0]["chain"]["policy"] = "accept"
        accept_default_data = data(table)
        with self.assertRaises(offline.Refused):
            offline.firewall(accept_default_data)

    def test_projection_changes_only_account_home_and_binds_sealed_descriptor(self):
        root = Path(__file__).resolve().parents[1]
        original = (root / offline.CONFIG).read_text(encoding="utf-8")
        home = Path("/run/user/1001/oc-g-connect-fixture-abcd1234/home")
        output = offline.project_config(original, home)
        start = original.index("def _account_home()")
        end = original.index("def default_config_dir()")
        self.assertEqual(output[:start], original[:start])
        self.assertEqual(output[output.index("def default_config_dir()"):], original[end:])
        self.assertIn(f"    return Path({str(home)!r})", output)
        self.assertIn('env_home = os.environ.get("HOME")', output)
        with patch.object(offline, "copied_source", return_value={"fixture": "digest"}):
            seal = {"uid": 1001, "tree": "fixture", "cases": {"fixture-alpha": {"config": "digest"}}}
            fd = offline.prepare_descriptor(home.parent, "fixture-alpha", seal)
        try:
            self.assertEqual(offline.read_descriptor(fd)["label"], "fixture-alpha")
            with self.assertRaises(OSError):
                os.write(fd, b"tampered")
        finally:
            os.close(fd)

    def test_real_exchange_refused_before_any_config_lookup(self):
        case = Path("/fixture")
        config = Mock()
        with self.assertRaises(offline.Refused):
            offline.case_precheck(config, case / "home", case / "home/opencode-sandbox", "fixture-alpha", 1001)
        self.assertEqual(config.mock_calls, [])

    def test_stale_boot_or_unexpected_uid_refuses_before_runtime(self):
        uid = os.getuid()
        seal = self.seal(uid)
        with patch.object(offline, "protected"), patch.object(offline, "proof_file", return_value=seal), \
                patch.object(offline, "account", return_value=Mock(pw_uid=uid)), \
                patch.object(offline, "topology", return_value="new") as topology, \
                patch.object(offline, "bridge") as bridge:
            with self.assertRaises(offline.Refused):
                offline.guest()
            topology.assert_called_once_with(bridge)
            bridge.assert_not_called()
            topology.reset_mock()
            seal["uid"] = uid + 1
            with self.assertRaises(offline.Refused):
                offline.guest()
            topology.assert_not_called()
            bridge.assert_not_called()

    def test_valid_projected_home_drives_config_and_exact_vendor_resolution(self):
        original = (Path(__file__).resolve().parents[1] / offline.CONFIG).read_text(encoding="utf-8")
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            home = root / "home"
            sandbox = home / "opencode-sandbox"
            config_dir, artifact = home / ".config/oc-sandbox", home / offline.ARTIFACT
            old_umask = os.umask(0o077)
            try:
                for path in (sandbox, config_dir, artifact):
                    path.mkdir(mode=0o700, parents=True)
            finally:
                os.umask(old_umask)
            label = "fixture-alpha"
            (config_dir / "providers.toml").write_text(
                f'[providers.google.{label}]\nenabled = true\nauth_mode = "subscription"\n', encoding="ascii",
            )
            names = ("agy_acp_server.par", "localharness_external")
            for name in names:
                (artifact / name).write_bytes(b"fixture")
            vendor = dict.fromkeys(names, (7, sha256(b"fixture").hexdigest()))
            module = ModuleType("oc_providers.config")
            module.__package__ = "oc_providers"
            marker = SimpleNamespace(SYNTHETIC_FIXTURE_EXCHANGE=True)
            with patch.dict(sys.modules, {"oc_providers.config": module}):
                exec(compile(offline.project_config(original, home), "projected-config.py", "exec"), module.__dict__)
                with patch.object(connect, "_account_home", module._account_home), \
                        patch.object(oc_google, "metadata_destination", marker), \
                        patch.object(offline, "PINS", vendor), patch.object(native_artifacts, "_PINNED", vendor), \
                        patch.dict(os.environ, {"HOME": str(home)}):
                    def check():
                        offline.case_precheck(module, home, sandbox, label, os.getuid())
                    check()
                    with patch.dict(os.environ, {"HOME": str(root)}):
                        with self.assertRaises((offline.Refused, RuntimeError)):
                            check()
                    with self.assertRaises(offline.Refused):
                        offline.case_precheck(module, home, sandbox, "fixture-beta", os.getuid())
                    node = offline.checked_node
                    def aliased(path, *args, **kwargs):
                        return node(sandbox if path == artifact else path, *args, **kwargs)
                    with patch.object(offline, "checked_node", side_effect=aliased):
                        with self.assertRaises(offline.Refused):
                            check()
                    (artifact / names[0]).write_bytes(b"changed")
                    with self.assertRaises(offline.Refused):
                        check()

    def test_case_pin_refuses_replacement_and_nonempty_sandbox(self):
        uid = os.getuid()
        with TemporaryDirectory() as temporary:
            runtime = Path(temporary) / str(uid)
            case = runtime / "oc-g-connect-fixture-abcd1234"
            home = case / "home"
            sandbox = home / "opencode-sandbox"
            for directory in (runtime, case, home, sandbox):
                directory.mkdir(mode=0o700)
            case_record = {"case": str(case), "home_id": offline.identity(home.stat()), "config": "2" * 64,
                           "root_id": offline.identity(case.stat()), "sandbox_id": offline.identity(sandbox.stat())}
            seal = {"uid": uid, "cases": {"fixture-alpha": case_record}}
            with patch.object(offline, "USER_RUNTIME", runtime.parent):
                with offline.case_paths(seal, "fixture-alpha") as found:
                    self.assertEqual(found, (case, home, sandbox))
                marker = sandbox / "unexpected"
                marker.touch()
                paths = offline.case_paths(seal, "fixture-alpha")
                with self.assertRaises(offline.Refused, msg="Nonempty sandbox reached enrollment"):
                    self.enterContext(paths)
                marker.unlink()
                sandbox.rename(sandbox.with_name("retained"))
                sandbox.mkdir(mode=0o700)
                paths = offline.case_paths(seal, "fixture-alpha")
                with self.assertRaises(offline.Refused, msg="Replacement sandbox reached enrollment"):
                    self.enterContext(paths)
                case.rename(case.with_name("replaced"))
                case.mkdir(mode=0o700)
                paths = offline.case_paths(seal, "fixture-alpha")
                with self.assertRaises(offline.Refused, msg="Replacement case reached enrollment"):
                    self.enterContext(paths)

    def test_boot_and_pid_identity_precede_firewall_and_source(self):
        uid = os.getuid()
        boot = "00000000-0000-0000-0000-000000000001"
        seal = self.seal(uid, boot)
        receipts = (str(uid).encode("ascii"), b"net:[10]", b"pid:[20]")
        with patch.object(offline, "protected"), patch.object(offline, "proof_file", return_value=seal), \
                patch.object(offline, "account", return_value=Mock(pw_uid=uid)), \
                patch.object(offline, "topology", return_value=boot), \
                patch.object(offline, "local_placement", return_value=boot) as local, \
                patch.object(offline, "bridge", side_effect=receipts) as bridge, \
                patch.object(os, "readlink", side_effect=("net:[10]", "pid:[21]")):
            with self.assertRaises(offline.Refused):
                offline.guest()
            self.assertEqual([call.args for call in bridge.call_args_list],
                             [("/usr/bin/id", "-ru"), ("/usr/bin/readlink", "/proc/self/ns/net"),
                              ("/usr/bin/readlink", "/proc/self/ns/pid")])
            bridge.reset_mock()
            local.return_value = "alternate-boot"
            with self.assertRaises(offline.Refused):
                offline.guest()
            bridge.assert_not_called()

    def test_nonobject_and_duplicate_proof_rejected(self):
        for data in (b'[]', b'{"label":"one","label":"two"}'):
            with self.subTest(data=data), self.assertRaises(offline.Refused):
                offline.read_proof(data)

    def test_malformed_nested_case_rejected_before_any_host_or_vendor_call(self):
        uid = os.getuid()
        for invalid in ([], {}, {"case": "/fixture"},
                        self.seal(uid)["cases"]["fixture-beta"] | {"root_id": [0, True]},
                        self.seal(uid)["cases"]["fixture-beta"] | {"config": "malformed"},
                        self.seal(uid)["cases"]["fixture-beta"] | {"case": "/fixture"}):
            with self.subTest(invalid=invalid):
                seal = self.seal(uid)
                seal["cases"]["fixture-beta"] = invalid
                with patch.object(offline, "protected"), patch.object(offline, "proof_file", return_value=seal), \
                        patch.object(offline, "account", return_value=Mock(pw_uid=uid)) as account, \
                        patch.object(offline, "topology") as topology, patch.object(offline, "bridge") as bridge, \
                        patch.object(offline, "vendor_pair") as vendor:
                    with self.assertRaises(offline.Refused):
                        offline.guest()
                    for operation in (account, topology, bridge, vendor):
                        operation.assert_not_called()

    def test_home_fingerprint_checks_fixed_cap_and_all_entries(self):
        with TemporaryDirectory() as temporary:
            home = Path(temporary)
            (home / "directory").mkdir(mode=0o700)
            leaf = home / "directory" / "file"
            leaf.touch(mode=0o600)
            (home / "another").touch()
            with patch.object(offline, "TEST_HOME", home), patch.object(offline, "HOME_ENTRY_LIMIT", 4):
                baseline = offline.home_snapshot(os.getuid())
                self.assertEqual(baseline[0], 4)
                self.assertRegex(baseline[1], r"^[0-9a-f]{64}$")
                self.assertEqual(offline.home_snapshot(os.getuid()), baseline)
                leaf.chmod(0o400)
                self.assertNotEqual(offline.home_snapshot(os.getuid()), baseline)
                (home / "above-cap").touch()
                with self.assertRaises(offline.Refused):
                    offline.home_snapshot(os.getuid())

    def test_targeted_ordinary_check_avoids_restricted_store(self):
        uid = os.getuid()
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = root / "rootless-store"
            store.mkdir(mode=0o700)
            (root / ".config").mkdir(mode=0o700)
            opened = os.open

            def read_directory(path, *args, **kwargs):
                if path == "rootless-store":
                    raise PermissionError("opaque subordinate UID directory")
                return opened(path, *args, **kwargs)
            with patch.object(offline, "TEST_HOME", root), \
                    patch.object(offline.os, "open", side_effect=read_directory) as read:
                offline.ordinary_provider_roots(uid, offline.identity(root.stat()))
                self.assertNotIn("rootless-store", [call.args[0] for call in read.call_args_list])
                with self.assertRaises(PermissionError):
                    offline.home_snapshot(uid)

    def test_invalid_provider_leaf_or_parent_refuses_targeted_check(self):
        for case in ("leaf", "dangling leaf", "parent symlink", "parent file", "inaccessible parent"):
            with self.subTest(case=case), TemporaryDirectory() as temporary:
                root = Path(temporary)
                config = root / ".config"
                if case == "parent symlink":
                    config.symlink_to(root / "missing")
                elif case == "parent file":
                    config.touch()
                else:
                    config.mkdir(mode=0o700)
                    target = config / "oc-sandbox"
                    if case == "leaf":
                        target.mkdir()
                    if case == "dangling leaf":
                        target.symlink_to(root / "missing")

                opened = os.open

                def read_directory(path, *args, **kwargs):
                    if case == "inaccessible parent" and path == ".config":
                        raise PermissionError("fixture blocked directory")
                    return opened(path, *args, **kwargs)
                with patch.object(offline, "TEST_HOME", root), patch.object(offline.os, "open", side_effect=read_directory):
                    uid = os.getuid()
                    home_id = offline.identity(root.stat())
                    with self.assertRaises((offline.Refused, PermissionError)):
                        offline.ordinary_provider_roots(uid, home_id)

    def test_unbound_home_before_refuses_before_targeted_walk(self):
        scope = {"uid": 1000, "tree": "1" * 40, "boot": "0" * 36, "home_id": [2, 6], "seal": "2" * 64}
        before = {"version": 2, "scope": scope, "entries": 65_956, "sha256": "3" * 64, "start_sha256": "5" * 64,
                  "case_start_sha256": dict.fromkeys(offline.LABELS, "a" * 64)}
        for case, changed in (
            ("valid", before), ("wrong seal", before | {"scope": scope | {"seal": "4" * 64}}),
            ("wrong tree", before | {"scope": scope | {"tree": "4" * 40}}),
            ("wrong boot", before | {"scope": scope | {"boot": "4" * 36}}),
            ("wrong uid", before | {"scope": scope | {"uid": 1001}}),
            ("wrong home inode", before | {"scope": scope | {"home_id": [2, 7]}}),
            ("invalid digest", before | {"sha256": "invalid"}),
            ("malformed", before | {"entries": False}), ("missing", FileNotFoundError()),
            ("already settled", before),
        ):
            with self.subTest(case=case), patch.object(offline, "home_evidence_scope", return_value=scope), \
                    patch.object(offline, "absent", return_value=case != "already settled"), \
                    patch.object(offline, "proof_file", side_effect=[changed]), \
                    patch.object(offline, "ordinary_provider_roots") as targeted:
                if case == "valid":
                    offline.check_home_before({})
                    targeted.assert_called_once_with(1000, [2, 6])
                else:
                    with self.assertRaises((offline.Refused, FileNotFoundError)):
                        offline.check_home_before({})
                    targeted.assert_not_called()

    def test_root_controller_binds_before_and_requires_real_completion(self):
        uid = max(os.getuid(), 1)
        seal = self.seal(uid)
        scope = {"uid": uid, "tree": seal["tree"], "boot": seal["boot"], "home_id": [2, 6],
                 "seal": "2" * 64, "attempt": "5" * 64}
        evidence = {"entries": 65_956, "sha256": "3" * 64}
        start = b"s" * controller.START_BYTES
        with TemporaryDirectory() as temporary:
            capsule = Path(temporary)
            case, home = capsule / "case", capsule / "case/home"
            sandbox = home / "opencode-sandbox"
            sandbox.mkdir(parents=True)
            with patch.object(offline, "CAPSULE", capsule), \
                    patch.object(offline, "root_home_scope", return_value=(seal, scope)), \
                    patch.object(offline, "case_paths", return_value=nullcontext((case, home, sandbox))), \
                    patch.object(offline, "proof_file", side_effect=lambda path: json.loads(path.read_bytes())), \
                    patch.object(offline, "capture_home_evidence", return_value=evidence):
                offline.begin_home_attestation(start)
                before = json.loads((capsule / offline.HOME_BEFORE).read_text())
                self.assertEqual(before, {"version": 2, "scope": scope, **evidence,
                                          "start_sha256": offline.start_digest(scope, start),
                                          "case_start_sha256": offline.case_start_commitments(scope, start)})
                self.assertEqual(stat.S_IMODE((capsule / offline.HOME_BEFORE).stat().st_mode), 0o444)
                with self.assertRaises(offline.Refused):
                    offline.begin_home_attestation(start)

            captured = {"scope": scope, "home_before_sha256": "6" * 64, "after": evidence}
            for after, complete in ((evidence, True), (evidence | {"sha256": "4" * 64}, False)):
                with self.subTest(complete=complete), patch.object(offline, "CAPSULE", capsule), \
                        patch.object(offline, "root_home_scope", return_value=(seal, scope)), \
                        patch.object(offline, "verified_home_before", return_value=before), \
                        patch.object(offline, "absent", return_value=True), \
                        patch.object(offline, "capture_home_evidence") as outside_window, \
                        patch.object(offline, "write_protected") as write, patch("builtins.print") as display:
                    def read_record(path):
                        if path.name == offline.HOME_BEFORE:
                            return before
                        return json.loads(write.call_args.args[1])

                    def digest_record(path):
                        if path.name == offline.NATIVE_RESULT:
                            return sha256(write.call_args.args[1]).hexdigest()
                        return "6" * 64

                    with patch.object(offline, "proof_file", side_effect=read_record), \
                            patch.object(offline, "digest", side_effect=digest_record):
                        self.assertEqual(offline.finish_home_attestation(
                            0, controller.POSITIVE, True, captured | {"after": after}), int(not complete))
                    outside_window.assert_not_called()
                    native_write, home_write = (call.args for call in write.call_args_list)
                    self.assertEqual(native_write[0].name, offline.NATIVE_RESULT)
                    self.assertEqual(home_write[0].name, offline.HOME_RESULT)
                    receipt = json.loads(home_write[1])
                    self.assertEqual(receipt["native_result_sha256"], sha256(native_write[1]).hexdigest())
                    self.assertEqual(receipt["home_before_sha256"], "6" * 64)
                    self.assertEqual(receipt["after"], after)
                    self.assertEqual(receipt["completed"], complete)
                    self.assertEqual((receipt["scope"], receipt["exit_status"]), (scope, 0))
                    self.assertEqual(display.called, complete)

    def test_incomplete_receipt_withholds_after_and_custody(self):
        scope = {"fixture": "scope"}
        with TemporaryDirectory() as temporary, patch.object(offline, "CAPSULE", Path(temporary)), \
                patch.object(offline, "root_home_scope", return_value=({}, scope)), \
                patch.object(offline, "capture_home_evidence") as after:
            offline.record_incomplete_home_attestation("release")
            receipt = json.loads((offline.CAPSULE / offline.HOME_RESULT).read_text())
            self.assertEqual(receipt, {"version": 1, "scope": scope, "phase": "release", "after": None,
                                       "home_unchanged": None, "completed": False, "custody": "unconfirmed"})
            self.assertFalse((offline.CAPSULE / offline.NATIVE_RESULT).exists())
            after.assert_not_called()

    def test_absence_revalidates_each_ancestor_link(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            share = root / ".local/share"
            path = Path(".local/share/oc-sandbox/google/standalone-1.5.2")
            (root / path.parent).mkdir(parents=True)
            original_stat = os.stat

            def swap(name, *args, **kwargs):
                if name == path.name:
                    share.rename(share.with_name("old-share"))
                    share.mkdir()
                    raise FileNotFoundError()
                return original_stat(name, *args, **kwargs)

            fd = os.open(root, offline.DIRECTORY)
            try:
                with patch.object(offline.os, "stat", side_effect=swap), self.assertRaises(offline.Refused):
                    offline.require_absent_beneath(fd, path)
            finally:
                os.close(fd)

    def test_controller_refuses_tampered_source_before_driver_code(self):
        with TemporaryDirectory() as temporary:
            source = Path(temporary)
            (source / controller.DRIVER).parent.mkdir()
            entry = source / controller.DRIVER
            entry.write_bytes(b"raise AssertionError('must not import driver')")
            helper = source / "helper.py"
            helper.write_bytes(b"altered")
            self_bytes = b"measured controller"
            manifest = {"tree": "1" * 40, "controller": sha256(self_bytes).hexdigest(),
                        "source": {controller.DRIVER: sha256(entry.read_bytes()).hexdigest(),
                                   "helper.py": sha256(b"expected").hexdigest()}}
            payload = json.dumps(manifest).encode("ascii")

            def read(path, _):
                if path == controller.CONTROLLER:
                    return self_bytes
                if path == controller.MANIFEST:
                    return payload
                return path.read_bytes()

            with patch.object(controller, "SOURCE", source), patch.object(controller, "protected_directory"), \
                    patch.object(controller, "protected_bytes", side_effect=read):
                digest = sha256(payload).hexdigest()
                with self.assertRaises(controller.ControllerRefused):
                    controller.pinned_driver(digest)
                with self.assertRaises(controller.ControllerRefused):
                    controller.pinned_driver("0" * 64)

    def test_controller_owns_exact_held_exec_vector(self):
        seal = {"uid": 1000, "tree": "1" * 40, "source": {}, "boot": "test-boot"}
        user = SimpleNamespace(pw_uid=1000, pw_gid=1001, pw_name="oc-gemini-proof",
                               pw_dir="/home/oc-gemini-proof")
        driver = {"absent": Mock(return_value=True), "proof_file": Mock(return_value=seal),
                  "install_seal": Mock(), "validate_seal": Mock(), "HOME_BEFORE": "home-before",
                  "HOME_BEFORE_STAGE": "stage", "HOME_RESULT": "home-result", "NATIVE_RESULT": "native-result",
                  "write_protected": Mock()}
        driver["install_seal"].side_effect = lambda _tree, allocate: allocate()
        with TemporaryDirectory() as tmp, patch.object(controller, "CAPSULE", Path(tmp)), \
                patch.object(controller, "pinned_driver", return_value=(driver, seal)), \
                patch.object(controller, "deployment_binding", return_value={
                    "capsule": "d" * 32, "capsule_id": controller.directory_id(Path(tmp).stat()), "boot": "test-boot",
                }), patch.object(controller, "consume_boot_lease"), \
                patch.object(controller, "controller_identity", return_value={"pid": 102}), \
                patch.object(controller, "allocate_case_process"), \
                patch.object(controller, "protected_bytes", side_effect=lambda *_: driver["write_protected"].call_args.args[1]), \
                patch.object(controller.pwd, "getpwnam", return_value=user), \
                patch.object(controller, "inspect_devbox", return_value="a" * 64) as inspect, \
                patch.object(controller, "observe_run", return_value=0) as owned:
            pin = "c" * 64
            self.assertEqual(controller.run_controller(pin, "e" * 64), 0)
            args = owned.call_args.args[1]
            prefix, = inspect.call_args.args
            self.assertEqual(args, (*prefix, "exec", "-i", "--user", "1000:1001", "a" * 64,
                                    "/usr/bin/env", "-i", "HOME=/home/oc-gemini-proof", "PATH=/usr/bin:/bin",
                                    "LANG=C.UTF-8", "/usr/bin/python3", "-IBS",
                                    "/home/.oc-gemini-cold-proof/google_home_controller.py", "--held-exec", pin))

    def test_two_barriers_hold_transport_through_capture_and_retirement(self):
        good = controller.OUTCOME + b"\0" + controller.POSITIVE
        for case, messages, status, interrupted, phase, captures in (
            ("positive", (controller.READY, good, controller.RETIRED), 0, None, None, True),
            ("wrong ready", (controller.RELEASE,), 0, None, "ready", False),
            ("early EOF", (controller.READY, controller.ControllerRefused()), 0, None, "child", False),
            ("wrong status", (controller.READY, controller.OUTCOME + b"\1" + controller.POSITIVE),
             0, None, "child", False),
            ("duplicate ready", (controller.READY, controller.READY), 0, None, "child", False),
            ("duplicate outcome", (controller.READY, good, good), 0, None, "release", True),
            ("capture exception", (controller.READY, good), 0, "capture_home_after", "capture", True),
            ("wrong retire", (controller.READY, good, controller.READY), 0, None, "release", True),
            ("duplicate retire", (controller.READY, good, controller.RETIRED), 0, "require_eof", "release", True),
            ("client failure", (controller.READY, good, controller.RETIRED), 7, None, "release", True),
        ):
            with self.subTest(case=case):
                owner = Mock()
                client = owner.client
                channel = owner.channel
                driver = {name: getattr(owner, name) for name in (
                    "begin_home_attestation", "capture_home_after", "finish_home_attestation",
                    "record_incomplete_home_attestation",
                )}
                driver["finish_home_attestation"].return_value = 0
                channel.read.side_effect = messages
                client.wait.return_value = status
                if interrupted == "capture_home_after":
                    owner.capture_home_after.side_effect = PermissionError()
                elif interrupted == "require_eof":
                    channel.require_eof.side_effect = controller.ControllerRefused()
                with patch.object(controller, "held_client", return_value=nullcontext(client)), \
                        patch.object(controller, "Frames", return_value=channel), patch("builtins.print"):
                    self.assertEqual(controller.observe_run(driver, ("fixture",)), int(phase is not None))
                self.assertEqual(owner.capture_home_after.called, captures)
                if phase is None:
                    owner.record_incomplete_home_attestation.assert_not_called()
                    self.assertEqual([call[0] for call in owner.mock_calls if call[0] in {
                        "channel.read", "begin_home_attestation", "channel.write", "capture_home_after",
                        "client.stdin.close", "channel.require_eof", "client.wait", "finish_home_attestation",
                    }], ["channel.read", "begin_home_attestation", "channel.write", "channel.read",
                         "capture_home_after", "channel.write", "client.stdin.close", "channel.read",
                         "channel.require_eof", "client.wait", "finish_home_attestation"])
                    owner.finish_home_attestation.assert_called_once_with(
                        0, controller.POSITIVE, True, owner.capture_home_after.return_value,
                    )
                else:
                    owner.finish_home_attestation.assert_not_called()
                    owner.record_incomplete_home_attestation.assert_called_once_with(phase)

    def test_supervisor_owns_child_and_refuses_unexpected_descendant(self):
        uid = 1000
        seal = {"uid": uid, "tree": "1" * 40, "source": {}}
        for unexpected in (False, True):
            with self.subTest(unexpected=unexpected):
                owner = Mock()
                driver = {"guest": Mock(return_value=seal), "private_inventory": owner.inventory,
                          "authorize_home_start": owner.before}
                channel = owner.channel
                value = b"s" * controller.START_BYTES
                channel.read.side_effect = (controller.START + value, controller.RELEASE)
                child_check = [None, controller.ControllerRefused()] if unexpected else [None] * 3

                def run_child(*_args, stdin, **_kwargs):
                    self.assertEqual(stdin.read(controller.START_BYTES + 1), value)
                    self.assertEqual(stdin.read(1), b"")
                    return 0, controller.POSITIVE

                with patch.object(controller, "pinned_driver", return_value=(driver, seal)), \
                        patch.object(controller.os, "getuid", return_value=uid), \
                        patch.object(controller.os, "geteuid", return_value=uid), \
                        patch.dict(os.environ, {"HOME": controller.HOME}), \
                        patch.object(controller, "subreaper", owner.subreaper), \
                        patch.object(controller, "no_children", side_effect=child_check), \
                        patch.object(controller, "Frames", return_value=channel), \
                        patch.object(controller, "bounded_run", side_effect=run_child) as child:
                    if unexpected:
                        with self.assertRaises(controller.ControllerRefused):
                            controller.run_held_supervisor("pin")
                        channel.write.assert_called_once_with(controller.READY)
                    else:
                        self.assertEqual(controller.run_held_supervisor("pin"), 0)
                        self.assertEqual([call.args[0] for call in channel.write.call_args_list],
                                         [controller.READY, controller.OUTCOME + b"\0" + controller.POSITIVE,
                                          controller.RETIRED])
                        self.assertEqual(owner.inventory.call_count, 3)
                    child.assert_called_once()
                    self.assertEqual(child.call_args.args, (controller.fixture_command(),))
                    self.assertEqual(child.call_args.kwargs["env"], controller.ENV | {"HOME": controller.HOME})
                    owner.before.assert_called_once_with(seal, value)

    def test_real_pipe_transport_holds_creation_and_release_outside_observation(self):
        import textwrap

        script = textwrap.dedent("""
            import os, struct, sys
            from pathlib import Path
            store = Path(sys.argv[1])
            def send(payload):
                os.write(1, struct.pack("!H", len(payload)) + payload)
            def receive(expected):
                size, = struct.unpack("!H", os.read(0, 2))
                assert os.read(0, size) == expected
            store.write_text("exec open")
            send(b"R")
            size, = struct.unpack("!H", os.read(0, 2))
            start = os.read(0, size)
            assert len(start) == 33 and start[:1] == b"S"
            send(b"O" + bytes((0,)) + bytes.fromhex(sys.argv[2]))
            receive(b"L")
            assert os.read(0, 1) == b""
            store.write_text("exec released")
            send(b"D")
        """)
        with TemporaryDirectory() as temporary:
            store = Path(temporary) / "synthetic-database"
            store.write_text("exec not created")
            window = []

            def begin(value):
                self.assertEqual(len(value), controller.START_BYTES)
                window.append(store.read_text())

            def capture():
                window.append(store.read_text())
                return tuple(window)

            def finish(status, output, verified, held):
                self.assertEqual((status, output, verified), (0, controller.POSITIVE, True))
                self.assertEqual(held, ("exec open", "exec open"))
                self.assertEqual(store.read_text(), "exec released")
                return 0

            incomplete = Mock()
            driver = {"begin_home_attestation": begin, "capture_home_after": capture,
                      "finish_home_attestation": finish, "record_incomplete_home_attestation": incomplete}
            argv = (sys.executable, "-IBS", "-c", script, str(store), controller.POSITIVE.hex())
            with patch("builtins.print"):
                self.assertEqual(controller.observe_run(driver, argv), 0)
            incomplete.assert_not_called()

    def test_controller_bounds_owned_process_output_and_time(self):
        status, output = controller.bounded_run((sys.executable, "-IBS", "-c", "print('synthetic'); raise SystemExit(7)"),
                                                seconds=3, limit=32)
        self.assertEqual((status, output), (7, b"synthetic\n"))
        with self.assertRaises(controller.ControllerRefused):
            controller.bounded_run((sys.executable, "-IBS", "-c", "print('x' * 100)"), seconds=3, limit=32)
        with self.assertRaises(subprocess.TimeoutExpired):
            controller.bounded_run((sys.executable, "-IBS", "-c", "import time; time.sleep(10)"),
                                   seconds=0.1, limit=32)

    def test_other_case_config_refused_before_import(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(offline, "CAPSULE", root), patch.object(offline, "SOURCE", root / "source"), \
                    patch.object(offline, "protected", return_value=Mock(st_mode=0o444)):
                protected_source = offline.SOURCE / offline.CONFIG
                protected_source.parent.mkdir(parents=True)
                original = (Path(__file__).resolve().parents[1] / offline.CONFIG).read_text(encoding="utf-8")
                protected_source.write_text(original, encoding="utf-8")
                label = "fixture-alpha"
                target = root / "case-config" / label / "config.py"
                target.parent.mkdir(parents=True)
                target.write_text(offline.project_config(original, root / "other-home"), encoding="utf-8")
                seal = {"cases": {label: {"config": sha256(target.read_bytes()).hexdigest()}}}
                with self.assertRaises(offline.Refused):
                    offline.load_projected_config(seal, label, root / "correct-home")

    def test_ordinary_home_directory_swap_refuses_without_traversal(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            home, outside = root / "ordinary", root / "outside"
            home.mkdir(mode=0o700)
            outside.mkdir(mode=0o700)
            (home / "sub").mkdir(mode=0o700)
            open_dir = os.open

            def swap(path, *args, **kwargs):
                if path == "sub":
                    (home / "sub").rename(home / "retained")
                    (home / "sub").symlink_to(outside)
                return open_dir(path, *args, **kwargs)
            with patch.object(offline, "TEST_HOME", home), patch.object(offline.os, "open", side_effect=swap):
                with self.assertRaises((offline.Refused, OSError)):
                    offline.home_snapshot(os.getuid())

    def test_source_shadow_and_symlink_refused(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            valid = root / "driver.py"
            valid.touch(mode=0o400)
            root.chmod(0o500)
            try:
                self.assertEqual(set(offline.copied_source(root, os.getuid(), ("driver.py",))), {"driver.py"})
                root.chmod(0o700)
                shadow = root / "provider.py"
                shadow.symlink_to(valid)
                root.chmod(0o500)
                with self.assertRaises(offline.Refused):
                    offline.copied_source(root, os.getuid(), ("driver.py",))
            finally:
                root.chmod(0o700)

    def test_ordinary_home_inventory_does_not_follow_and_detects_change(self):
        with TemporaryDirectory() as temporary:
            base = Path(temporary)
            home = base / "home"
            home.mkdir(mode=0o700)
            target = base / "unread"
            target.mkdir()
            (home / "link").symlink_to(target)
            with patch.object(offline, "TEST_HOME", home):
                before = offline.home_snapshot(os.getuid())
                (target / "ignored").touch()
                self.assertEqual(offline.home_snapshot(os.getuid()), before)
                (home / "changed").touch()
                self.assertNotEqual(offline.home_snapshot(os.getuid()), before)
                (home / ".config").symlink_to(target)
                with self.assertRaises(offline.Refused):
                    offline.home_snapshot(os.getuid())


class TerminalOwnerTest(unittest.TestCase):
    def setUp(self):
        self.identity = self.enterContext(patch.object(connect._TerminalOwner, "_identify", return_value=(1, 2)))
        self.owner = connect._TerminalOwner(7)
        self.enterContext(patch.object(self.owner, "_ready", return_value=True))

    def test_short_offer_is_single_shot_and_revokes(self):
        with patch.object(connect, "_libc_write", return_value=1) as write:
            with self.assertRaises(connect.ConnectError):
                self.owner.offer(SimpleNamespace(url="https://example.invalid/synthetic"))
            self.assertFalse(self.owner.authorized())
        expected = b"Google sign-in link for this workstation\nhttps://example.invalid/synthetic\n"
        write.assert_called_once_with(7, expected, len(expected))

    def test_lost_foreground_stays_revoked_after_return(self):
        self.identity.return_value = (1, 3)
        self.assertFalse(self.owner.authorized())
        self.identity.return_value = (1, 2)
        self.assertFalse(self.owner.authorized())

    def test_job_control_signal_during_offer_revokes_after_write(self):
        def signal_and_write(_fd, data, _length):
            self.owner.mark_signal(signal.SIGCONT, None)
            return len(data)

        with patch.object(connect, "_libc_write", side_effect=signal_and_write) as write:
            with self.assertRaises(connect.ConnectError):
                self.owner.offer(SimpleNamespace(url="https://example.invalid/synthetic"))
            self.assertFalse(self.owner.authorized())
        write.assert_called_once()

    def test_queued_bytes_are_flushed_before_bounded_consent_read(self):
        calls = Mock()
        calls.read.side_effect = [b"y", b"\n"]
        with patch.object(connect.termios, "tcflush", calls.flush), patch.object(self.owner, "write_once", calls.notice), \
                patch.object(connect.os, "read", calls.read):
            self.assertTrue(self.owner.consent("fixture"))
        self.assertEqual([item[0] for item in calls.mock_calls], ["flush", "notice", "read", "read"])
        text = calls.notice.call_args.args[0]
        for wording in ("cloud-platform", "Broad access", "userinfo.email", "aicode", "offline refresh", "zero inference"):
            self.assertIn(wording, text)


    def test_decline_blank_timeout_or_read_race_latches_rejection(self):
        for label, chunks, ready in (
            ("decline", [b"n", b"\n"], True),
            ("blank", [b"\n"], True),
            ("timeout", [], False),
            ("read race", [BlockingIOError(errno.EAGAIN, "fixture input race")], True),
        ):
            with self.subTest(label=label):
                self.owner.cancelled = False
                with patch.object(connect.termios, "tcflush"), patch.object(self.owner, "write_once"), \
                        patch.object(self.owner, "_ready", return_value=ready), \
                        patch.object(connect.os, "read", side_effect=chunks):
                    self.assertFalse(self.owner.consent("fixture"))
                self.assertFalse(self.owner.authorized())


class TerminalDescriptorTest(unittest.TestCase):
    def test_tty_identity_requires_readable_input_and_writable_output(self):
        def tty_ioctl(fd, operation, _buffer):
            if operation == connect._TIOCGPTN:
                raise OSError(errno.ENOTTY, "fixture terminal slave")
            return b"tty1"

        for input_mode, output_mode in ((os.O_WRONLY, os.O_RDWR), (os.O_RDWR, os.O_RDONLY)):
            with self.subTest(input_mode=input_mode, output_mode=output_mode), \
                    patch.object(connect, "terminal", return_value=(1, 2, 3, 4, 5)), \
                    patch.object(connect, "ioctl", side_effect=tty_ioctl), \
                    patch.object(connect.os, "tcgetpgrp", return_value=6), \
                    patch.object(connect.os, "getpgrp", return_value=6), \
                    patch.object(connect.os, "getsid", return_value=4), \
                    patch.object(connect, "fcntl", create=True,
                                 side_effect=lambda fd, _operation: (input_mode, output_mode)[fd]):
                with self.assertRaisesRegex(connect.ConnectError, "readable input and writable output"):
                    connect._TerminalOwner(7)


class ConnectTest(unittest.TestCase):
    def test_google_fixture_driver_refuses_unsealed_connect(self):
        driver = Path(__file__).with_name("google_connect_driver.py")
        with TemporaryDirectory(prefix="oc-google-unsealed-") as path:
            home = Path(path)
            result = subprocess.run(
                [sys.executable, "-IBS", str(driver), "--fixture", "fixture-alpha", "2"],
                env={"HOME": str(home)}, stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=False,
            )
            self.assertEqual((result.returncode, result.stdout), (1, b""))
            self.assertEqual(result.stderr, b"Offline Google fixture refused before enrollment.\n")
            self.assertEqual(list(home.iterdir()), [])

    def test_cli_path_is_refused_before_terminal_or_resources(self):
        spec = SimpleNamespace(enabled=True, auth_mode="subscription", cli_path="/path/ignored")
        with patch.object(connect, "load_managed_provider_config_with_digest", return_value=(Mock(get=Mock(return_value=spec)), None)), \
                patch.object(connect, "_attended_owner") as attended, patch.object(connect, "RegistrationJournal") as journal:
            with self.assertRaisesRegex(connect.ConnectError, "without a CLI override"):
                connect.connect_for("fixture")
        attended.assert_not_called()
        journal.assert_not_called()

    def test_consent_refusal_precedes_runtime_openssl_and_journal(self):
        spec = SimpleNamespace(enabled=True, auth_mode="subscription", cli_path=None)
        owner = Mock(consent=Mock(return_value=False))
        with patch.object(connect, "load_managed_provider_config_with_digest", return_value=(Mock(get=Mock(return_value=spec)), None)), \
                patch.object(connect, "_attended_owner", return_value=nullcontext(owner)), \
                patch.object(connect, "_preflight"), patch.object(connect, "_private_runtime") as place, \
                patch.object(connect, "_artifacts", return_value=nullcontext(1)), \
                patch.object(connect, "verify_standalone_source", create=True) as source_check, \
                patch.object(connect, "host") as host, patch.object(connect, "RegistrationJournal") as journal:
            with self.assertRaisesRegex(connect.ConnectError, "cancelled"):
                connect.connect_for("fixture")
        source_check.assert_called_once_with(1)
        owner.consent.assert_called_once_with("fixture")
        place.assert_not_called()
        host.assert_not_called()
        journal.assert_not_called()

    def test_missing_or_untrusted_artifact_refuses_before_consent_or_effects(self):
        spec = SimpleNamespace(enabled=True, auth_mode="subscription", cli_path=None)
        owner = Mock()
        for failure in ("missing", "symlink", "writable", "size"):
            with self.subTest(failure=failure), TemporaryDirectory() as path:
                source = Path(path)
                (source / "companion").write_bytes(b"fixture")
                member = source / "standalone"
                if failure == "symlink":
                    member.symlink_to(source / "companion")
                elif failure != "missing":
                    member.write_bytes(b"x" if failure == "size" else b"fixture")
                    member.chmod(0o620 if failure == "writable" else 0o600)
                source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with patch.object(connect, "load_managed_provider_config_with_digest", return_value=(Mock(get=Mock(return_value=spec)), None)), \
                            patch.object(connect, "_attended_owner", return_value=nullcontext(owner)), \
                            patch.object(connect, "_preflight"), patch.object(connect, "_private_runtime") as place, \
                            patch.object(connect, "_artifacts", return_value=nullcontext(source_fd)), \
                            patch.object(native_artifacts, "_PINNED", {"standalone": (7, ""), "companion": (7, "")}), \
                            patch.object(connect, "host") as host, patch.object(connect, "RegistrationJournal") as journal:
                        with self.assertRaises(native_artifacts.NativeArtifactError):
                            connect.connect_for("fixture")
                finally:
                    os.close(source_fd)
                owner.consent.assert_not_called()
                place.assert_not_called()
                host.assert_not_called()
                journal.assert_not_called()

    def test_preflight_verifies_the_exact_host_shell_and_env_tools(self):
        def host(tool, *args, **_kwargs):
            if args == ("-c", "%u %f", "--", "/usr/bin/xdg-open"):
                return Mock(returncode=0, stdout=b"0 81a4\n")
            replies = {
                "id": b"1000\n", "readlink": b"net:[123]\n",
                "stat": b"0 755\n", "test": b"",
            }
            return Mock(stdout=replies[tool])

        bridge = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)
        with patch.object(connect.os, "getuid", return_value=1000), \
                patch.object(connect.os, "geteuid", return_value=1000), \
                patch.object(connect.os, "lstat", return_value=bridge), \
                patch.object(connect.os, "readlink", return_value="net:[123]"), \
                patch.object(connect, "check_private_directory"), patch.object(connect, "host", side_effect=host) as verify:
            connect._preflight(Path("/fixture"))
        for path in ("/usr/bin/sh", "/usr/bin/env"):
            self.assertIn(("stat", "-Lc", "%u %a", "--", path), [call.args for call in verify.call_args_list])
            self.assertIn(("test", "-x", path), [call.args for call in verify.call_args_list])

        verify.assert_any_call("stat", "-c", "%u %f", "--", "/usr/bin/xdg-open", timeout=2, check=False)
        self.assertEqual([call.args for call in verify.call_args_list if "/usr/bin/xdg-open" in call.args], [
            ("stat", "-c", "%u %f", "--", "/usr/bin/xdg-open"),
        ])

    def test_unsafe_xdg_open_refuses_public_connect_before_consent_or_resources(self):
        spec = SimpleNamespace(enabled=True, auth_mode="subscription", cli_path=None)
        config = Mock(get=Mock(return_value=spec))
        bridge = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)
        target = ("-c", "%u %f", "--", "/usr/bin/xdg-open")
        for case, status, stdout in (
            ("missing", 1, b""),
            ("link", 0, b"0 a1ff\n"),
            ("directory", 0, b"0 41ed\n"),
            ("fifo", 0, b"0 11a4\n"),
            ("untrusted owner", 0, b"1000 81ed\n"),
            ("group writable", 0, b"0 81fd\n"),
            ("other writable", 0, b"0 81ef\n"),
            ("bad format", 0, b"0 81_8\n"),
            ("extra data", 0, b"0 81ed\nhost-output-marker\n"),
        ):
            with self.subTest(case=case):
                owner, output = Mock(), StringIO()

                def host(tool, *args, **kwargs):
                    if args == target:
                        return Mock(returncode=status, stdout=stdout, stderr=b"host-error-marker")
                    return Mock(stdout={"id": b"1000\n", "readlink": b"net:[123]\n",
                                        "stat": b"0 755\n", "test": b""}[tool])

                with patch.object(connect, "load_managed_provider_config_with_digest", return_value=(config, None)), \
                        patch.object(connect, "_attended_owner", return_value=nullcontext(owner)), \
                        patch.object(connect.os, "getuid", return_value=1000), \
                        patch.object(connect.os, "geteuid", return_value=1000), \
                        patch.object(connect.os, "lstat", return_value=bridge), \
                        patch.object(connect.os, "readlink", return_value="net:[123]"), \
                        patch.object(connect, "check_private_directory"), \
                        patch.object(connect, "host", side_effect=host) as verify, \
                        patch.object(connect, "_artifacts", side_effect=AssertionError("artifact access")) as artifacts, \
                        patch.object(connect, "_private_runtime") as runtime, \
                        patch.object(connect, "RegistrationJournal") as journal, \
                        patch.object(connect, "enroll_metadata") as enroll, redirect_stderr(output):
                    self.assertEqual(run_connect("fixture"), 1)
                self.assertEqual(output.getvalue(), "oc-sandbox google: "
                                 "Google sign-in requires a protected /usr/bin/xdg-open on the workstation.\n")
                verify.assert_any_call("stat", *target, timeout=2, check=False)
                owner.consent.assert_not_called()
                artifacts.assert_not_called()
                runtime.assert_not_called()
                journal.assert_not_called()
                enroll.assert_not_called()

    def test_runtime_refuses_wrong_certificate_sans_or_nonprivate_tls_key(self):
        for failure in ("san", "key"):
            with self.subTest(failure=failure), TemporaryDirectory() as path:
                root = Path(path)
                key = root / "metadata-key.pem"
                key.touch(mode=0o600)
                key.chmod(0o640)
                root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                custody = SimpleNamespace(root=root, root_fd=root_fd, cold=False)
                output = (b"X509v3 Subject Alternative Name:\n DNS:oauth2.googleapis.com, DNS:cloudcode-pa.googleapis.com\n"
                          if failure == "key" else b"X509v3 Subject Alternative Name:\n DNS:other.invalid\n")
                message = "private TLS key" if failure == "key" else "certificate scope"
                try:
                    mkdir = os.mkdir
                    with patch.object(connect, "stage_standalone"), patch.object(connect, "check_private_directory"), \
                            patch.object(connect, "public_certificate"), patch.object(connect, "host", return_value=Mock(stdout=output)), \
                            patch.object(connect.os, "mkdir", wraps=mkdir) as make_directory:
                        with self.assertRaisesRegex(connect.ConnectError, message):
                            connect._prepare_runtime(custody, 1)
                    make_directory.assert_called_once_with("native", 0o700, dir_fd=root_fd)
                finally:
                    os.close(root_fd)

    def test_success_follows_initial_and_cold_cleanups_and_uses_compiled_exchange(self):
        events = []
        spec = SimpleNamespace(enabled=True, auth_mode="subscription", cli_path=None)
        owner = SimpleNamespace(fence=RLock(), deadline=float("inf"), authorized=lambda: True, offer=Mock(), consent=lambda _: True,
                                write_once=lambda _: events.append("reported"))

        @contextmanager
        def place(parent, label, cold, owner):
            yield cold
            events.append(("clean", cold))

        enrollment = object()

        def inspect_reopen(*args, runtime_scope, **kwargs):
            with runtime_scope:
                events.append("cold")

        with patch.object(connect, "load_managed_provider_config_with_digest", return_value=(Mock(get=Mock(return_value=spec)), None)), \
                patch.object(connect, "_attended_owner", return_value=nullcontext(owner)), \
                patch.object(connect, "_preflight"), patch.object(connect, "_private_runtime", place), \
                patch.object(connect, "_artifacts", return_value=nullcontext(1)), \
                patch.object(connect, "verify_standalone_source", create=True), \
                patch.object(connect, "_prepare_runtime", side_effect=lambda custody, _: custody), \
                patch.object(connect, "enroll_metadata", return_value=enrollment) as enroll, \
                patch.object(connect, "reopen_metadata", side_effect=inspect_reopen) as reopen:
            self.assertEqual(connect.connect_for("fixture"), 0)
        self.assertEqual(events, [("clean", False), "cold", ("clean", True), "reported"])
        self.assertIs(enroll.call_args.kwargs["destination"], connect.exchange)
        self.assertIs(reopen.call_args.kwargs["destination"], connect.exchange)
        self.assertIs(reopen.call_args.args[1], enrollment)

    def test_invalid_label_stops_before_config(self):
        with patch.object(connect, "load_managed_provider_config_with_digest") as config:
            with self.assertRaisesRegex(connect.ConnectError, "Invalid Google registration label"):
                connect.connect_for("../../sandbox")
        config.assert_not_called()


class RuntimeCustodyTest(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory()))
        self.owner = Mock(authorized=Mock(return_value=True))
        self.unit = "oc-google-acp-" + "1" * 24 + ".service"
        self.identity = NativeInvocation(self.unit, "2" * 32, b"/fixture", 123)

    def test_unknown_launch_retains_root_and_exact_durable_launch_record(self):
        record = Mock()
        with ExitStack() as runtime:
            custody = runtime.enter_context(connect._private_runtime(self.parent, "fixture", False, self.owner))
            root = custody.root
            custody.bind(record)
            custody.before_spawn(self.unit)
            with self.assertRaisesRegex(connect.CustodyUnconfirmed, "requires inspection"):
                runtime.close()
        self.assertTrue(root.is_dir())
        event, data = record.call_args.args
        self.assertEqual((event, data["label"], data["root"], data["unit"], data["inode"]),
                         ("launch", "fixture", str(root), self.unit, root.stat().st_ino))

    def test_verified_retirement_permits_exact_runtime_and_private_key_cleanup(self):
        record = Mock()
        with connect._private_runtime(self.parent, "fixture", False, self.owner) as custody:
            root = custody.root
            (root / "local.key").touch(mode=0o600)
            custody.bind(record)
            custody.before_spawn(self.unit)
            custody.attest(self.identity)
            custody.retire(self.identity)
        self.assertEqual([item.args[0] for item in record.call_args_list], ["launch", "attested", "retired"])
        self.assertFalse(root.exists())
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_runtime_cleanup_failure_preserves_active_error_and_cause(self):
        cause = ValueError("fixture original cause")
        primary = connect.ConnectError("Google sign-in cancelled.")
        storage = OSError("fixture cleanup failed")

        with patch.object(connect._RuntimeCustody, "cleanup", side_effect=storage):
            with self.assertRaises(connect.ConnectError) as caught:
                with connect._private_runtime(self.parent, "fixture", False, self.owner) as custody:
                    root = custody.root
                    raise primary from cause
        self.assertIs(caught.exception, primary)
        self.assertIs(primary.__cause__, cause)
        uncertainty, = primary.cleanup_uncertainties
        self.assertIsInstance(uncertainty, connect.CustodyUnconfirmed)
        self.assertIs(uncertainty.__cause__, storage)
        self.assertTrue(root.is_dir())

    def test_runtime_cleanup_exit_is_not_hidden_by_an_active_error(self):
        exit_request = SystemExit(17)

        def fail_during_private_runtime():
            with connect._private_runtime(self.parent, "fixture", False, self.owner):
                raise ValueError("fixture primary failure")

        with patch.object(connect._RuntimeCustody, "cleanup", side_effect=exit_request):
            with self.assertRaises(SystemExit) as caught:
                fail_during_private_runtime()
        self.assertIs(caught.exception, exit_request)

    def test_interrupted_runtime_cleanup_reports_private_custody_for_inspection(self):
        interruption = KeyboardInterrupt("fixture cleanup interruption")

        def cancelled(_label):
            with connect._private_runtime(self.parent, "fixture", False, self.owner):
                raise connect.ConnectError("Google sign-in cancelled.")

        output = StringIO()
        with patch.object(connect._RuntimeCustody, "cleanup", side_effect=interruption), \
                patch.object(connect, "connect_for", side_effect=cancelled), redirect_stderr(output):
            self.assertEqual(run_connect("fixture"), 130)
        self.assertIn("Google sign-in cancelled.", output.getvalue())
        self.assertIn("Google enrollment cleanup requires inspection.", output.getvalue())
        uncertainty, = interruption.cleanup_uncertainties
        self.assertIsInstance(uncertainty, connect.CustodyUnconfirmed)

    def test_public_error_projection_keeps_safe_primary_and_inspection_notice(self):

        def cancelled(_label):
            with connect._private_runtime(self.parent, "fixture", False, self.owner) as custody:
                custody.bind(Mock())
                custody.before_spawn(self.unit)
                raise connect.ConnectError("Google sign-in cancelled.")

        output = StringIO()
        with patch.object(connect, "connect_for", side_effect=cancelled), redirect_stderr(output):
            self.assertEqual(run_connect("fixture"), 1)
        self.assertEqual(output.getvalue().splitlines(), [
            "oc-sandbox google: Google sign-in cancelled.",
            "oc-sandbox google: Google enrollment cleanup requires inspection.",
        ])
        self.assertEqual(len(list(self.parent.iterdir())), 1)

    def test_keyboard_interrupt_preserves_redacted_cancellation_and_exit_code(self):
        output = StringIO()
        with patch.object(connect, "connect_for", side_effect=KeyboardInterrupt("private fixture detail")), \
                redirect_stderr(output):
            self.assertEqual(run_connect("fixture"), 130)
        self.assertEqual(output.getvalue(), "oc-sandbox google: Google sign-in cancelled.\n")

    def test_callback_diagnostic_uses_only_original_foreground_pty(self):
        self.assert_diagnostic_uses_original_pty(
            "callback", b"Google sign-in callback: The callback Referer header was refused.",
            b"synthetic-referer-marker",
        )

    def test_token_diagnostic_uses_only_original_foreground_pty(self):
        self.assert_diagnostic_uses_original_pty(
            "token", b"Google sign-in token reply: The token endpoint returned HTTP 400.",
            b"synthetic-token-marker",
        )

    def test_token_scope_diagnostic_uses_only_original_foreground_pty(self):
        self.assert_diagnostic_uses_original_pty(
            "scope", b"Google sign-in token reply: The token grant included an unapproved permission.",
            b"synthetic-unapproved-permission",
        )

    def test_token_diagnostic_text_covers_every_stage(self):
        self.assertEqual(set(connect._TOKEN_DETAILS), set(TokenStage))
        self.assertEqual(set(connect._POST_TOKEN_DETAILS), set(PostTokenStage))
        self.assertEqual(set(connect._LOAD_BODY_DETAILS), set(LoadBodyReason))
        for mapping, detail in (
            (connect._CURRENT_TIER_DETAILS, CurrentTierDetail),
            (connect._ORIGINAL_PROJECT_DETAILS, OriginalProjectDetail),
        ):
            self.assertEqual(set(mapping), set(detail))
            self.assertEqual(len(set(mapping.values())), len(detail))

    def test_post_token_load_body_uses_only_original_foreground_pty(self):
        self.assert_diagnostic_uses_original_pty(
            "load", b"Google enrollment metadata: The LOAD metadata body was refused. Failed checks include "
            b"top-level field allowlist, current tier structure, original project. "
            b"Current tier check found an explicit null. Original project check found a missing key.",
            b"synthetic-load-marker",
        )

    def test_load_body_details_only_use_the_bounded_exact_failure_snapshot(self):
        token = TokenDiagnostic()
        error = ValueError("synthetic raw exception")
        error.load_body_reasons = tuple(reversed(tuple(LoadBodyReason)))
        tier = max(CurrentTierDetail, key=lambda detail: len(connect._CURRENT_TIER_DETAILS[detail]))
        project = max(OriginalProjectDetail, key=lambda detail: len(connect._ORIGINAL_PROJECT_DETAILS[detail]))
        error.load_account_details = tier, project
        post = PostTokenDiagnostic()
        post.mark(error, PostTokenStage.LOAD_BODY)
        error.load_body_reasons = ("synthetic altered reason",)
        error.load_account_details = ("synthetic altered tier", "synthetic altered project")
        owner = Mock()
        connect._write_enrollment_detail(owner, error, token, post)
        line = owner.write_once.call_args.args[0]
        expected = ", ".join(connect._LOAD_BODY_DETAILS[reason] for reason in LoadBodyReason)
        self.assertEqual(line, "Google enrollment metadata: The LOAD metadata body was refused. "
                              f"Failed checks include {expected}. "
                              f"Current tier check found {connect._CURRENT_TIER_DETAILS[tier]}. "
                              f"Original project check found {connect._ORIGINAL_PROJECT_DETAILS[project]}.\n")
        self.assertLess(len(line.encode("ascii")), 512)
        for other, scope in ((ValueError(str(error)), post), (error, PostTokenDiagnostic())):
            owner.reset_mock()
            connect._write_enrollment_detail(owner, other, token, scope)
            owner.write_once.assert_not_called()
        owner.reset_mock()
        error.__context__ = ValueError("synthetic replaced context")
        connect._write_enrollment_detail(owner, error, token, post)
        owner.write_once.assert_not_called()

    def test_invalid_load_reason_metadata_keeps_the_plain_body_message(self):
        token, post, owner = TokenDiagnostic(), PostTokenDiagnostic(), Mock()
        error = ValueError("synthetic raw exception")
        error.load_body_reasons = (LoadBodyReason.SIZE, "synthetic open category")
        post.mark(error, PostTokenStage.LOAD_BODY)
        connect._write_enrollment_detail(owner, error, token, post)
        owner.write_once.assert_called_once_with("Google enrollment metadata: The LOAD metadata body was refused.\n")

    def test_unvalidated_load_account_details_keep_existing_top_level_reasons(self):
        pair = (CurrentTierDetail.NULL, OriginalProjectDetail.ABSENT)
        both = (LoadBodyReason.CURRENT_TIER, LoadBodyReason.ORIGINAL_PROJECT)
        for reasons, details in (
            (both, None), (both, list(pair)), (both, pair[::-1]), (both, pair[:1]),
            (both, pair + (CurrentTierDetail.NULL,)), (both, (CurrentTierDetail.NULL, "synthetic raw detail")),
            ((LoadBodyReason.CURRENT_TIER,), pair), ((LoadBodyReason.ORIGINAL_PROJECT,), pair),
        ):
            error = ValueError("synthetic raw exception")
            error.load_body_reasons = reasons
            error.load_account_details = details
            post, owner = PostTokenDiagnostic(), Mock()
            post.mark(error, PostTokenStage.LOAD_BODY)
            connect._write_enrollment_detail(owner, error, TokenDiagnostic(), post)
            existing = ", ".join(connect._LOAD_BODY_DETAILS[reason] for reason in reasons)
            owner.write_once.assert_called_once_with("Google enrollment metadata: The LOAD metadata body was refused. "
                                                    f"Failed checks include {existing}.\n")

    def test_post_token_detail_cannot_preempt_token_callback_or_inherit_custody(self):
        callback = metadata_workflow.CallbackWorkflowError(auth_offer.CallbackDiagnostic.NO_MATCHING_CALLBACK)
        token = RuntimeError("fixture token")
        token.token_stage = TokenStage.HTTP_400
        token_diagnostic = TokenDiagnostic()
        token_diagnostic.mark(token)
        for error, expected in (
            (callback, "Google sign-in callback: No matching callback was accepted.\n"),
            (token, "Google sign-in token reply: The token endpoint returned HTTP 400.\n"),
        ):
            with self.subTest(error=type(error).__name__):
                post = PostTokenDiagnostic()
                post.mark(error, PostTokenStage.LOAD_BODY)
                owner = Mock()
                connect._write_enrollment_detail(owner, error, token_diagnostic, post)
                owner.write_once.assert_called_once_with(expected)
        original = RuntimeError("original fixture failure")
        original.__context__ = NativeRetirementUnconfirmed("fixture custody uncertainty")
        post = PostTokenDiagnostic()
        post.mark(original, PostTokenStage.LOAD_BODY)
        owner = Mock()
        for error, attempt in (
            (original, post), (RuntimeError(str(original)), post), (original, PostTokenDiagnostic()),
        ):
            connect._write_enrollment_detail(owner, error, token_diagnostic, attempt)
        owner.write_once.assert_not_called()
        replaced_context = RuntimeError("fixture failure before cleanup")
        post = PostTokenDiagnostic()
        post.mark(replaced_context, PostTokenStage.LOAD_BODY)
        replaced_context.__context__ = RuntimeError("fixture cleanup replaced the context")
        connect._write_enrollment_detail(owner, replaced_context, token_diagnostic, post)
        owner.write_once.assert_not_called()

    def assert_diagnostic_uses_original_pty(self, kind, expected_stage, marker):
        generic = b"oc-sandbox google: Workstation enrollment did not complete.\n"

        terminal_states = (("foreground", "background") if kind == "callback"
                           else ("foreground", "background", "interrupted", "custody"))
        if kind == "load":
            terminal_states += ("expired",)
        for terminal_state in terminal_states:
            with self.subTest(terminal_state=terminal_state):
                stderr = self.parent / f"stderr-{terminal_state}"
                runtime = self.parent / f"runtime-{terminal_state}"
                runtime.mkdir(mode=0o700)
                process, terminal = pty.fork()
                if process == 0:
                    with stderr.open("wb") as stream:
                        os.dup2(stream.fileno(), 2)
                    sys.stderr = os.fdopen(2, "w", buffering=1)
                    try:
                        self.run_pty_diagnostic_fixture(run_connect, runtime, terminal_state, kind)
                    except BaseException:
                        os._exit(2)
                    os._exit(0)

                output = bytearray()
                deadline = time.monotonic() + 5
                finished = False
                try:
                    while time.monotonic() < deadline:
                        if not select.select([terminal], [], [], .05)[0]:
                            continue
                        try:
                            chunk = os.read(terminal, 4096)
                        except OSError as error:
                            if error.errno != errno.EIO:
                                raise
                            chunk = b""
                        if not chunk:
                            finished = True
                            break
                        output.extend(chunk)
                        self.assertLess(len(output), 8192)
                finally:
                    if not finished:
                        with suppress(ProcessLookupError):
                            os.kill(process, signal.SIGKILL)
                    os.close(terminal)
                    _, status = os.waitpid(process, 0)
                self.assertTrue(finished)
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                self.assertEqual(list(runtime.iterdir()), [])
                expected_stderr = generic
                if terminal_state == "custody":
                    expected_stderr += b"oc-sandbox google: Google enrollment cleanup requires inspection.\n"
                self.assertEqual(stderr.read_bytes(), expected_stderr)
                self.assertEqual(bytes(output).strip(), expected_stage if terminal_state == "foreground" else b"")
                self.assertNotIn(marker, output)
                self.assertNotIn(marker, stderr.read_bytes())
                runtime.rmdir()

    @staticmethod
    def run_pty_diagnostic_fixture(run_connect, runtime, terminal_state, kind):
        spec = SimpleNamespace(enabled=True, auth_mode="subscription", cli_path=None)
        original_runtime = connect._private_runtime
        original_cleanup = connect._RuntimeCustody.cleanup
        blocker = None
        read_fd, write_fd = os.pipe()

        @contextmanager
        def place(parent, label, cold, owner):
            nonlocal blocker
            try:
                with original_runtime(parent, label, cold, owner) as custody:
                    yield custody
            finally:
                if terminal_state == "interrupted" and not cold:
                    os.kill(os.getpid(), signal.SIGINT)
                if terminal_state == "expired" and not cold:
                    owner.deadline = time.monotonic() - 1
                if terminal_state == "background" and not cold:
                    assert not list(runtime.iterdir())
                    blocker = os.fork()
                    if blocker == 0:
                        os.close(write_fd)
                        os.read(read_fd, 1)
                        os._exit(0)
                    os.setpgid(blocker, blocker)
                    os.tcsetpgrp(0, blocker)

        def cleanup(custody):
            original_cleanup(custody)
            if terminal_state == "custody" and not custody.cold:
                raise OSError("synthetic cleanup uncertainty")

        def refuse_callback(*args, authorized, fence, **kwargs):
            from test_google_auth_offer import exchange, offer, placement, request

            with placement(authorized=authorized, opened=False) as (gate, _recorder, port), \
                    ThreadPoolExecutor(max_workers=1) as browser:
                disclosed = gate.accept_offer(offer(port))
                payload = request(port, extra_headers=b"Referer: https://fixture.invalid/synthetic-referer-marker\x00\r\n")
                reply = browser.submit(exchange, port, payload)
                owner = SimpleNamespace(fence=fence, authorizes_offer=lambda _: True, active=authorized)
                try:
                    metadata_workflow._receive_callback(
                        disclosed, gate, notify=lambda _: None, deadline=time.monotonic() + 2, owner=owner,
                        profile=None,
                    )
                finally:
                    assert reply.result(timeout=3) == auth_offer.acknowledgement(False)

        def refuse_token(*args, authorized, fence, destination, diagnostic=None, post_diagnostic=None, **kwargs):
            from oc_google import enrollment, metadata_destination
            from test_google_enrollment import BEARER, LOAD_REQUEST, SUBJECT
            from test_google_metadata_destination import FakeChannel, IPV4, response
            from test_google_oauth_exchange import AUTHORIZATION, CODE, SCOPE, STATE, form, grant, offer

            if kind == "scope":
                channels = (FakeChannel(response(grant(scope=SCOPE + " synthetic-unapproved-permission"))),)
            elif kind == "load":
                channels = (
                    FakeChannel(response(grant())), FakeChannel(response(SUBJECT)),
                    FakeChannel(response(b'{"synthetic-load-marker":1,"currentTier":null}')),
                )
            else:
                channels = (FakeChannel(response(status=b"HTTP/1.1 400 synthetic-token-marker")),)
            trust = Mock(wrap_socket=Mock(side_effect=channels))
            gate = Mock(take_forwarded=Mock(return_value=auth_offer.Callback(STATE, CODE)))
            route_type = metadata_destination.MetadataRoute
            routes = (route_type.TOKEN, route_type.USERINFO, route_type.LOAD_CODE_ASSIST)
            sent = []

            def spend(route, send):
                with fence:
                    assert authorized()
                    assert route is routes[len(sent)]
                    send()
                    sent.append(route)

            # Passing the optional observer only when the launcher supplied it
            # also lets this PTY regression run against the unchanged baseline.
            options = {} if diagnostic is None else {"diagnostic": diagnostic}
            with patch.object(metadata_destination.socket, "socket", return_value=FakeChannel()), \
                    patch.object(metadata_destination, "_resolve", return_value=(2, IPV4)), \
                    patch.object(metadata_destination, "_system_tls_context", return_value=trust):
                try:
                    verified = enrollment.verify_initial_exchange(
                        offer=offer(), callback_gate=gate, authorization=AUTHORIZATION, form=form(),
                        bind_subject=Mock(), deadline=time.monotonic() + 2, spend=spend,
                        destination=destination, **options,
                    )
                    if kind == "load":
                        live = scoped_post_token(post_diagnostic, fence, authorized)
                        verified.load_code_assist(authorization=BEARER, body=LOAD_REQUEST, post_diagnostic=live)
                finally:
                    assert len(sent) == len(channels)
                    assert all(len(channel.sent) == 1 for channel in channels)

        refuse = refuse_callback if kind == "callback" else refuse_token
        try:
            with patch.object(connect, "load_managed_provider_config_with_digest", return_value=(Mock(get=Mock(return_value=spec)), None)), \
                    patch.object(connect, "scratch_parent", return_value=runtime), \
                    patch.object(connect, "_preflight"), patch.object(connect, "_private_runtime", place), \
                    patch.object(connect, "_artifacts", return_value=nullcontext(1)), \
                    patch.object(connect, "verify_standalone_source"), \
                    patch.object(connect, "_prepare_runtime"), patch.object(connect, "RegistrationJournal"), \
                    patch.object(connect._TerminalOwner, "consent", return_value=True), \
                    patch.object(connect._RuntimeCustody, "cleanup", autospec=True, side_effect=cleanup), \
                    patch.object(connect, "enroll_metadata", side_effect=refuse):
                assert run_connect("fixture") == 1
        finally:
            os.close(write_fd)
            os.close(read_fd)
            if blocker is not None:
                os.waitpid(blocker, 0)

    def test_diagnostic_write_refusal_or_cleanup_uncertainty_preserves_primary_error(self):
        spec = SimpleNamespace(enabled=True, auth_mode="subscription", cli_path=None)
        for uncertain in (False, True):
            with self.subTest(uncertain=uncertain), TemporaryDirectory(dir=self.parent) as directory:
                runtime = Path(directory)
                owner = Mock(fence=RLock(), authorized=Mock(return_value=True), consent=Mock(return_value=True))
                primary = metadata_workflow.CallbackWorkflowError(auth_offer.CallbackDiagnostic.HEADER_REFERER)
                original_cleanup = connect._RuntimeCustody.cleanup

                def cleanup(custody):
                    original_cleanup(custody)
                    if uncertain and not custody.cold:
                        raise OSError("synthetic cleanup failure")

                def refuse_write(_message):
                    self.assertEqual(list(runtime.iterdir()), [])
                    raise connect.ConnectError("synthetic diagnostic output refusal")

                owner.write_once.side_effect = refuse_write
                with patch.object(connect, "load_managed_provider_config_with_digest", return_value=(Mock(get=Mock(return_value=spec)), None)), \
                        patch.object(connect, "scratch_parent", return_value=runtime), \
                        patch.object(connect, "_preflight"), patch.object(connect, "_attended_owner",
                                                                          return_value=nullcontext(owner)), \
                        patch.object(connect, "_artifacts", return_value=nullcontext(1)), \
                        patch.object(connect, "verify_standalone_source"), \
                        patch.object(connect, "_prepare_runtime"), patch.object(connect, "RegistrationJournal"), \
                        patch.object(connect, "enroll_metadata", side_effect=primary), \
                        patch.object(connect._RuntimeCustody, "cleanup", autospec=True, side_effect=cleanup):
                    with self.assertRaises(metadata_workflow.CallbackWorkflowError) as result:
                        connect.connect_for("fixture")
                self.assertIs(result.exception, primary)
                self.assertEqual(connect.needs_custody_inspection(primary), uncertain)
                self.assertEqual(owner.write_once.call_count, 0 if uncertain else 1)

    def test_cold_runtime_does_not_replace_replica_cleanup(self):
        with ExitStack() as runtime:
            custody = runtime.enter_context(connect._private_runtime(self.parent, "fixture", True, self.owner))
            replica = custody.root / "profile"
            replica.mkdir()
            with self.assertRaisesRegex(connect.CustodyUnconfirmed, "requires inspection"):
                runtime.close()
        self.assertTrue(replica.is_dir())

    def test_cold_disappearance_with_quarantine_requires_inspection(self):
        with ExitStack() as runtime:
            custody = runtime.enter_context(connect._private_runtime(self.parent, "fixture", True, self.owner))
            quarantine = self.parent / custody.quarantine
            os.rename(custody.root, quarantine)
            with self.assertRaisesRegex(connect.CustodyUnconfirmed, "requires inspection"):
                runtime.close()
        self.assertTrue(quarantine.is_dir())


class TerminalIdentityTest(unittest.TestCase):
    """The terminal owner's identity, readiness and write checks, with the tty calls faked."""

    def identify(self, *, foreground=6, ptn_error=errno.ENOTTY, devices=(b"tty1", b"tty1", b"tty1")):
        answers = iter(devices)

        def tty_ioctl(_fd, operation, _buffer):
            if operation == connect._TIOCGPTN:
                if ptn_error is None:
                    return b"\0\0\0\0"
                raise OSError(ptn_error, "fixture")
            return next(answers)

        with patch.object(connect, "terminal", return_value=(1, 2, 3, 4, 5)), \
                patch.object(connect, "ioctl", side_effect=tty_ioctl), \
                patch.object(connect.os, "tcgetpgrp", return_value=foreground), \
                patch.object(connect.os, "getpgrp", return_value=6), \
                patch.object(connect.os, "getsid", return_value=4), \
                patch.object(connect, "fcntl", side_effect=lambda _fd, _operation: os.O_RDWR):
            return connect._TerminalOwner(7)

    def test_identity_needs_the_foreground_a_terminal_slave_and_one_device(self):
        owner = self.identify()
        self.assertEqual(owner.identity, ((1, 2, 3, 4, 5), b"tty1"))
        for options, message in (({"foreground": 5}, "foreground"), ({"ptn_error": None}, "controlling terminal"),
                                 ({"devices": (b"tty1", b"tty2")}, "share a controlling terminal")):
            with self.subTest(message=message), self.assertRaisesRegex(connect.ConnectError, message):
                self.identify(**options)
        with self.assertRaises(OSError):
            self.identify(ptn_error=errno.EIO)

    def owner(self, fd):
        with patch.object(connect._TerminalOwner, "_identify", return_value=(1, 2)):
            return connect._TerminalOwner(fd)

    def test_a_failing_identity_check_revokes(self):
        owner = self.owner(7)
        with patch.object(owner, "_identify", side_effect=OSError("tty gone")):
            self.assertFalse(owner.authorized())

    def test_readiness_follows_the_descriptor_and_latches_a_hangup(self):
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        owner = self.owner(write_end)
        with patch.object(owner, "_identify", return_value=(1, 2)):
            self.assertTrue(owner._ready(select.POLLOUT, time.monotonic() + 1))
            reader = self.owner(read_end)
        with patch.object(reader, "_identify", return_value=(1, 2)):
            self.assertFalse(reader._ready(select.POLLIN, time.monotonic() + 0.15))
            os.close(write_end)
            self.assertFalse(reader._ready(select.POLLIN, time.monotonic() + 1))
            self.assertTrue(reader.cancelled)

    def test_readiness_polls_again_after_an_empty_poll(self):
        owner = self.owner(7)
        poll = Mock()
        poll.poll.side_effect = [[], [(7, select.POLLIN)]]
        with patch.object(owner, "_identify", return_value=(1, 2)), \
                patch.object(connect.select, "poll", return_value=poll):
            self.assertTrue(owner._ready(select.POLLIN, time.monotonic() + 30))
        self.assertEqual(poll.poll.call_count, 2)

    def test_one_write_succeeds_whole_or_revokes(self):
        owner = self.owner(7)
        with patch.object(owner, "_ready", return_value=True), patch.object(owner, "_identify", return_value=(1, 2)):
            with patch.object(connect, "_libc_write", side_effect=lambda _fd, data, size: size):
                owner.write_once("hello\n")
            with patch.object(connect, "_libc_write", side_effect=OSError("tty gone")), \
                    self.assertRaisesRegex(connect.ConnectError, "did not settle"):
                owner.write_once("hello\n")
        owner = self.owner(7)
        with patch.object(owner, "_ready", return_value=False), \
                self.assertRaisesRegex(connect.ConnectError, "write was unavailable"):
            owner.write_once("hello\n")

    def test_consent_needs_an_owner_a_flush_and_a_complete_answer(self):
        owner = self.owner(7)
        owner.cancelled = True
        self.assertFalse(owner.consent("fixture"))
        owner = self.owner(7)
        with patch.object(owner, "_identify", return_value=(1, 2)), \
                patch.object(connect.termios, "tcflush", side_effect=OSError("no tty")):
            self.assertFalse(owner.consent("fixture"))
        owner = self.owner(7)
        with patch.object(owner, "_identify", return_value=(1, 2)), patch.object(connect.termios, "tcflush"), \
                patch.object(owner, "write_once"), patch.object(owner, "_ready", return_value=True), \
                patch.object(connect.os, "read", side_effect=[b"y", b""]):
            self.assertFalse(owner.consent("fixture"))

    def test_the_attended_owner_opens_the_tty_and_restores_signal_handlers(self):
        read_end, write_end = os.pipe()
        os.close(write_end)
        before = signal.getsignal(signal.SIGINT)
        with patch.object(connect.os, "open", return_value=read_end), \
                patch.object(connect._TerminalOwner, "_identify", return_value=(1, 2)):
            with connect._attended_owner() as owner:
                self.assertEqual(signal.getsignal(signal.SIGINT), owner.mark_signal)
        self.assertIs(signal.getsignal(signal.SIGINT), before)
        read_end, write_end = os.pipe()
        os.close(write_end)
        with patch.object(connect.os, "open", return_value=read_end), \
                patch.object(connect._TerminalOwner, "_identify", return_value=(1, 2)), \
                patch.object(connect._TerminalOwner, "authorized", return_value=False), \
                self.assertRaisesRegex(connect.ConnectError, "foreground"):
            with connect._attended_owner():
                pass


class PreflightRefusalTest(unittest.TestCase):
    def test_preflight_refuses_root_an_untrusted_bridge_another_account_or_unprotected_tools(self):
        bridge = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)

        def run(uid=1000, bridge_info=bridge, account=b"1000\n", tool=b"0 755\n"):
            replies = {"id": account, "readlink": b"net:[123]\n", "stat": tool, "test": b""}
            with patch.object(connect.os, "getuid", return_value=uid), \
                    patch.object(connect.os, "geteuid", return_value=uid), \
                    patch.object(connect.os, "lstat", return_value=bridge_info), \
                    patch.object(connect.os, "readlink", return_value="net:[123]"), \
                    patch.object(connect, "check_private_directory"), \
                    patch.object(connect, "host", side_effect=lambda tool_name, *a, **k: Mock(stdout=replies[tool_name])):
                connect._preflight(Path("/fixture"))

        for options, message in (({"uid": 0}, "non-root"),
                                 ({"bridge_info": SimpleNamespace(st_mode=stat.S_IFREG | 0o777, st_uid=0)}, "host bridge"),
                                 ({"account": b"1001\n"}, "loopback and account"),
                                 ({"tool": b"0 777\n"}, "protected workstation tools")):
            with self.subTest(message=message), self.assertRaisesRegex(connect.ConnectError, message):
                run(**options)


class ArtifactAndCustodyTest(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        self.home.chmod(0o700)

    def test_artifacts_must_exist_and_stay_the_same_directory(self):
        artifacts = self.home / ".local/share/oc-sandbox/google/standalone-1.5.2"
        with patch.object(connect, "_account_home", return_value=self.home):
            with self.assertRaisesRegex(connect.ConnectError, "Install the pinned"):
                self.enterContext(connect._artifacts())
            artifacts.mkdir(parents=True, mode=0o700)
            for path in (self.home / ".local", self.home / ".local/share", self.home / ".local/share/oc-sandbox",
                         self.home / ".local/share/oc-sandbox/google"):
                path.chmod(0o700)
            with self.assertRaisesRegex(connect.ConnectError, "changed during staging"), connect._artifacts():
                artifacts.rename(artifacts.with_name("moved"))
                artifacts.mkdir(mode=0o700)
            with self.assertRaisesRegex(connect.ConnectError, "changed during staging"), connect._artifacts():
                artifacts.rmdir()

    def custody(self, *, cold=False):
        parent = self.home / "parent"
        parent.mkdir(mode=0o700)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent_fd)
        root = parent / "oc-g-runtime"
        root.mkdir(mode=0o700)
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, root_fd)
        return connect._RuntimeCustody(parent, parent_fd, root, root_fd, "fixture", cold)

    def test_custody_binds_once_and_follows_one_launch_identity(self):
        custody = self.custody()
        records = []
        with self.assertRaisesRegex(connect.CustodyUnconfirmed, "launch custody changed"):
            custody.before_spawn("unit-a")
        custody.bind(lambda kind, value: records.append(kind))
        with self.assertRaisesRegex(connect.CustodyUnconfirmed, "already bound"):
            custody.bind(print)
        custody.before_spawn("unit-a")
        identity = NativeInvocation("unit-a", "e" * 32, b"/group", 1)
        with self.assertRaisesRegex(connect.CustodyUnconfirmed, "identity changed"):
            custody.attest(NativeInvocation("unit-b", "e" * 32, b"/group", 1))
        custody.attest(identity)
        with self.assertRaisesRegex(connect.CustodyUnconfirmed, "retirement identity changed"):
            custody.retire(NativeInvocation("unit-a", "f" * 32, b"/group", 1))
        custody.retire(identity)
        self.assertEqual(records, ["launch", "attested", "retired"])

    def test_no_spawn_returns_the_replica_and_unlaunched_custody_skips_retirement(self):
        custody = self.custody()
        custody.bind(lambda *_: None)
        custody.retire(NativeInvocation("unit", "e" * 32, b"/group", 1))
        replica = Mock()
        custody.cleanable = False
        custody.no_spawn(replica)
        self.assertTrue(custody.cleanable)
        self.assertTrue(replica._failed_to_spawn.call_args.args[0]())
        custody.delegate_cold_cleanup()
        self.assertTrue(custody.cold_replica_managed)

    def test_a_replaced_runtime_or_parent_is_refused(self):
        custody = self.custody()
        custody.bind(lambda *_: None)
        custody.root.rename(custody.root.with_name("moved"))
        custody.root.mkdir(mode=0o700)
        with self.assertRaisesRegex(connect.CustodyUnconfirmed, "runtime identity changed"):
            custody.before_spawn("unit")
        custody.parent.rename(custody.parent.with_name("moved-parent"))
        custody.parent.mkdir(mode=0o700)
        with self.assertRaisesRegex(connect.CustodyUnconfirmed, "parent changed"):
            custody.before_spawn("unit")

    def test_cleanup_of_a_vanished_runtime_depends_on_the_phase(self):
        custody = self.custody()
        shutil.rmtree(custody.root)
        with self.assertRaisesRegex(connect.CustodyUnconfirmed, "disappearance"):
            custody.cleanup()

    def test_cleanup_accepts_a_removed_cold_runtime_and_confirms_removal_otherwise(self):
        parent = self.home / "cold"
        parent.mkdir(mode=0o700)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent_fd)
        root = parent / "oc-g-runtime"
        root.mkdir(mode=0o700)
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, root_fd)
        root.rmdir()
        connect._RuntimeCustody(parent, parent_fd, root, root_fd, "fixture", True).cleanup()
        custody = self.custody()
        real_fstat = os.fstat

        def linked_root(fd):
            # The removed root still reports a link, as if another name kept it alive.
            return SimpleNamespace(st_nlink=1) if fd == custody.root_fd else real_fstat(fd)

        with patch.object(custody, "_verify"), patch.object(connect.os, "fstat", side_effect=linked_root), \
                self.assertRaisesRegex(connect.CustodyUnconfirmed, "could not confirm removal"):
            custody.cleanup()

    def test_private_runtime_needs_a_private_parent_a_current_owner_and_a_new_root(self):
        parent = self.home / "runtime-parent"
        parent.mkdir(mode=0o750)
        owner = SimpleNamespace(authorized=lambda: True)
        with self.assertRaisesRegex(connect.ConnectError, "parent is unavailable"), \
                connect._private_runtime(parent, "fixture", False, owner):
            pass
        parent.chmod(0o700)
        with self.assertRaisesRegex(connect.ConnectError, "cancelled"), \
                connect._private_runtime(parent, "fixture", False, SimpleNamespace(authorized=lambda: False)):
            pass
        real_open = os.open
        calls = []

        def fail_root(path, *args, **kwargs):
            calls.append(path)
            if len(calls) == 2:
                raise OSError("runtime vanished")
            return real_open(path, *args, **kwargs)

        with patch.object(connect.os, "open", side_effect=fail_root), \
                self.assertRaisesRegex(connect.CustodyUnconfirmed, "creation requires inspection"), \
                connect._private_runtime(parent, "fixture", False, owner):
            pass


class EnrollmentDetailAndRuntimeTest(unittest.TestCase):
    """Details shown after a failed enrollment, and the per-phase private TLS runtime."""

    setUp = ArtifactAndCustodyTest.setUp
    custody = ArtifactAndCustodyTest.custody

    def test_errors_with_a_cause_or_notes_print_no_detail(self):
        owner = Mock()
        error = ValueError("wrapped")
        error.__cause__ = OSError("cause")
        connect._write_enrollment_detail(owner, error, TokenDiagnostic(), PostTokenDiagnostic())
        owner.write_once.assert_not_called()

    def test_post_token_detail_for_a_stage_other_than_the_load_body(self):
        diagnostic, error = PostTokenDiagnostic(), ValueError("fixture")
        diagnostic.mark(error, PostTokenStage.AUTH_COMPLETE)
        self.assertEqual(connect._post_token_detail(diagnostic, error),
                         "Google enrollment metadata: " + connect._POST_TOKEN_DETAILS[PostTokenStage.AUTH_COMPLETE])

    def test_no_spawn_without_a_replica_only_records(self):
        custody = self.custody()
        records = []
        custody.bind(lambda kind, value: records.append(kind))
        custody.no_spawn(None)
        self.assertEqual(records, ["no-spawn"])

    def test_cold_runtime_certificate_names_the_catalog_route_and_needs_a_private_key(self):
        custody = self.custody(cold=True)
        names = ", ".join("DNS:" + route.value[0] for route in (
            connect.MetadataRoute.TOKEN, connect.MetadataRoute.LOAD_CODE_ASSIST,
            connect.MetadataRoute.FETCH_AVAILABLE_MODELS))

        def host(*args, **_kwargs):
            if "x509" in args:
                return Mock(stdout=b"X509v3 Subject Alternative Name:\n    " + names.encode() + b"\n")
            key = custody.root / "metadata-key.pem"
            key.write_bytes(b"key")
            key.chmod(0o600)
            return Mock(stdout=b"")

        with patch.object(connect, "check_private_directory"), \
                patch.object(connect, "stage_standalone", return_value="build"), \
                patch.object(connect, "public_certificate"), patch.object(connect, "host", side_effect=host):
            runtime = connect._prepare_runtime(custody, 3)
        self.assertEqual((runtime.root, runtime.build, runtime.custody), (custody.root, "build", custody))
        self.assertIn(names.encode(), (custody.root / "openssl.cnf").read_bytes())


# ---------------------------------------------------------------------------
# PR 1a standalone Google CLI (`oc-sandbox google {connect|status|disconnect}`)
# ---------------------------------------------------------------------------

import fcntl as _cli_fcntl
import hashlib as _cli_hashlib
import io as _cli_io
import json as _cli_json
import secrets as _cli_secrets
import shutil as _cli_shutil
import subprocess as _cli_subprocess
import time as _cli_time
from types import SimpleNamespace as _cli_NS

from oc_google import native_artifacts as _cli_artifacts
from oc_google import native_service as _cli_service
from oc_google import registration as _cli_reg
from oc_orchestrator import runtime as _cli_orch_runtime
from oc_providers import config as _cli_provider_config


_CLI_SOURCE = Path(__file__).resolve().parents[1]


def _cli_write_json(directory: Path, name: str, payload: dict) -> Path:
    path = directory / name
    path.write_text(_cli_json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n", encoding="ascii")
    path.chmod(0o600)
    return path


def _cli_fake_reg(
    home: Path,
    label: str,
    *,
    phase=_cli_reg.Phase.COLD_RETIREMENT_OBSERVED,
    build_digest: str | None = None,
    models: tuple[str, ...] = ("gemini-2.5-flash",),
    lock_marker: bytes = _cli_reg._LOCK_READY,
    parked_lock: bool = False,
    with_token: bool = True,
    corrupt_record: bool = False,
    extra_subject_keys: int = 0,
    no_subject_key: bool = False,
    account_hold_key: str | None = "default",
) -> dict:
    state = home / ".local" / "state" / "oc-sandbox" / "google"
    for ancestor in (home / ".local", home / ".local" / "state", home / ".local" / "state" / "oc-sandbox"):
        ancestor.mkdir(mode=0o700, exist_ok=True)
    for sub in (state, state / "registrations", state / "profiles"):
        sub.mkdir(mode=0o700, exist_ok=True)
        sub.chmod(0o700)
    reg_dir = state / "registrations" / label
    reg_dir.mkdir(mode=0o700)
    reg_dir.chmod(0o700)

    generation = _cli_secrets.token_hex(16)
    reg_id = _cli_secrets.token_hex(16)
    attempt = _cli_secrets.token_hex(16)
    digest = build_digest if build_digest is not None else _cli_artifacts.pinned_build_digest()

    prof_dir = state / "profiles" / generation
    prof_dir.mkdir(mode=0o700)
    prof_dir.chmod(0o700)
    prof_info = prof_dir.lstat()

    acp_dir = prof_dir / "antigravity-acp"
    acp_dir.mkdir(mode=0o700)
    acp_dir.chmod(0o700)
    cred_id = None
    token_path = acp_dir / "acp_token.json"
    if with_token:
        token_path.write_text('{"refresh_token":"fake-token-never-real"}\n', encoding="ascii")
        token_path.chmod(0o600)
        cred_id = _cli_reg.FileIdentity.of(token_path.lstat())

    lock_name = f".registration-held-{_cli_secrets.token_hex(16)}" if parked_lock else "registration.lock"
    lock_path = reg_dir / lock_name
    lock_path.write_bytes(lock_marker)
    lock_path.chmod(0o600)
    lock_info = lock_path.lstat()

    key_id = _cli_reg.FileIdentity(0, 1)
    if not no_subject_key:
        key_path = reg_dir / f"subject-{generation}.key"
        key_path.write_bytes(_cli_secrets.token_bytes(32))
        key_path.chmod(0o600)
        key_id = _cli_reg.FileIdentity.of(key_path.lstat())
    for _ in range(extra_subject_keys):
        extra = reg_dir / f"subject-{_cli_secrets.token_hex(16)}.key"
        extra.write_bytes(_cli_secrets.token_bytes(32))
        extra.chmod(0o600)

    rec_path = reg_dir / "registration.json"
    if corrupt_record:
        rec_path.write_text("{corrupt-json", encoding="ascii")
        rec_path.chmod(0o600)
    else:
        has_cred = phase in (
            _cli_reg.Phase.ENROLLMENT_RETIRED,
            _cli_reg.Phase.COLD_PENDING,
            _cli_reg.Phase.COLD_CHECKING,
            _cli_reg.Phase.COLD_RETIREMENT_OBSERVED,
        )
        has_nonce = phase in (_cli_reg.Phase.COLD_PENDING, _cli_reg.Phase.COLD_CHECKING)
        is_terminal = phase is _cli_reg.Phase.COLD_RETIREMENT_OBSERVED
        payload = {
            "version": 2 if is_terminal else 1,
            "enrollment": {
                "label": label,
                "registration_id": reg_id,
                "generation": generation,
                "attempt": attempt,
                "build_digest": digest,
                "profile_identity": {"device": prof_info.st_dev, "inode": prof_info.st_ino},
                "subject_key_identity": {"device": key_id.device, "inode": key_id.inode},
            },
            "lock_identity": {"device": lock_info.st_dev, "inode": lock_info.st_ino},
            "phase": phase.value,
            "check_nonce": _cli_secrets.token_hex(16) if has_nonce else None,
            "credential_identity": (
                {"device": cred_id.device, "inode": cred_id.inode} if (has_cred and cred_id is not None) else None
            ),
            "subject_digest": _cli_hashlib.sha256(b"fake-subject").hexdigest() if has_cred else None,
            "cold_subject_observed": False,
            "enrollment_metadata_spent": 3 if has_cred else 0,
            "cold_metadata_spent": 4 if is_terminal else 0,
            "metadata_pending": False,
        }
        if is_terminal:
            payload["historical_catalog_models"] = list(models)
        if has_cred and account_hold_key is not None:
            resolved_key = (
                _cli_hashlib.sha256(f"fake-hold-{label}".encode("ascii")).hexdigest()
                if account_hold_key == "default"
                else account_hold_key
            )
            payload["account_hold_key"] = resolved_key
        _cli_write_json(reg_dir, "registration.json", payload)

    return {
        "state": state,
        "reg_dir": reg_dir,
        "prof_dir": prof_dir,
        "token_path": token_path,
        "lock_path": lock_path,
        "generation": generation,
        "registration_id": reg_id,
    }


class _CliFakeOwner:
    def __init__(self, *, confirm_answer: bool = True):
        self.confirm_answer = confirm_answer
        self.written: list[str] = []
        self.prompts: list[str] = []

    def authorized(self) -> bool:
        return True

    def write_once(self, message: str) -> None:
        self.written.append(message)

    def confirm_prompt(self, prompt: str) -> bool:
        self.prompts.append(prompt)
        return self.confirm_answer


class GoogleStandaloneDisconnectTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(TemporaryDirectory()))
        scratch.chmod(0o700)
        self.home = scratch / "home"
        self.runtime = scratch / "runtime"
        self.home.mkdir(mode=0o700)
        self.runtime.mkdir(mode=0o700)
        self.enterContext(patch.object(_cli_reg, "_account_home", return_value=self.home))
        self.enterContext(patch.object(connect, "_account_home", return_value=self.home))
        self.enterContext(patch.object(connect, "scratch_parent", return_value=self.runtime))
        self.enterContext(patch.object(_cli_orch_runtime, "_HOST_MODE", "distrobox"))

    def _run_disconnect(self, label: str, *, confirm: bool = True, hook=None, unit_host=None):
        owner = _CliFakeOwner(confirm_answer=confirm)

        def fake_host(program, *args, **kwargs):
            if unit_host is not None:
                return unit_host(program, *args, **kwargs)
            return _cli_NS(returncode=0, stdout=b"ActiveState=inactive\nSubState=dead\n", stderr=b"")

        with (
            patch.object(connect, "_attended_owner") as attended,
            patch.object(connect, "host", side_effect=fake_host),
        ):
            attended.return_value.__enter__.return_value = owner
            attended.return_value.__exit__.return_value = False
            rc = connect.disconnect_for(label, runtime_parent=self.runtime, _hook=hook)
        return rc, owner

    def _assert_clean(self, state: Path, generation: str, label: str):
        for dirpath, dirnames, filenames in os.walk(state):
            for name in (*dirnames, *filenames):
                self.assertNotIn(generation, name, f"leftover generation entry: {dirpath}/{name}")
                self.assertNotEqual(name, label)
                self.assertNotEqual(name, f".disconnect-{label}")

    def test_disconnect_removes_sibling_profile_and_label_completely(self):
        target = _cli_fake_reg(self.home, "personal")
        sibling = _cli_fake_reg(self.home, "work")
        rc, owner = self._run_disconnect("personal")
        self.assertEqual(rc, 0)
        self._assert_clean(target["state"], target["generation"], "personal")
        self.assertTrue(sibling["token_path"].exists())
        self.assertTrue(sibling["reg_dir"].exists())
        self.assertIn("Removed local Google registration personal", "".join(owner.written))
        self.assertIn("Google account settings", "".join(owner.written))
        self.assertIn(target["generation"], "".join(owner.prompts))

    def test_disconnect_crash_resume_at_every_deletion_step(self):
        stages = (
            "after_runtime_token_unlink",
            "after_runtime_rename",
            "after_profile_token_unlink",
            "after_profile_rename",
            "after_profile_removed",
            "after_label_rename",
        )
        for stage in stages:
            with self.subTest(stage=stage):
                label = f"crash-{stage.replace('_', '-')}"[:30]
                info = _cli_fake_reg(self.home, label)
                rt_name = "oc-g-" + _cli_secrets.token_hex(12)
                rt_dir = self.runtime / rt_name
                rt_dir.mkdir(mode=0o700)
                (rt_dir / "metadata-key.pem").write_text("fake-key\n", encoding="ascii")
                (rt_dir / "metadata-key.pem").chmod(0o600)
                rt_profile = rt_dir / "profile"
                rt_profile.mkdir(mode=0o700)
                rt_profile.chmod(0o700)
                rt_acp = rt_profile / "antigravity-acp"
                rt_acp.mkdir(mode=0o700)
                rt_acp.chmod(0o700)
                (rt_acp / "acp_token.json").write_text('{"refresh_token":"copy"}\n', encoding="ascii")
                (rt_acp / "acp_token.json").chmod(0o600)
                rt_stat = rt_dir.lstat()
                unit = f"oc-google-acp-{_cli_secrets.token_hex(12)}.service"
                _cli_write_json(
                    info["reg_dir"],
                    "enrollment-native-launch.json",
                    {
                        "label": label,
                        "registration": info["registration_id"],
                        "generation": info["generation"],
                        "root": str(rt_dir),
                        "device": rt_stat.st_dev,
                        "inode": rt_stat.st_ino,
                        "unit": unit,
                    },
                )

                class _Crash(RuntimeError):
                    pass

                def fail_at(cur):
                    if cur == stage:
                        raise _Crash(stage)

                with self.assertRaises(_Crash):
                    self._run_disconnect(label, hook=fail_at)
                if stage == "after_profile_token_unlink":
                    self.assertFalse(info["token_path"].exists())
                    self.assertTrue(info["prof_dir"].exists())
                if stage == "after_profile_rename":
                    self.assertTrue((info["state"] / "profiles" / f".disconnect-profile-{info['generation']}").exists())
                if stage == "after_label_rename":
                    self.assertTrue((info["state"] / "registrations" / f".disconnect-{label}").exists())

                rc, second_owner = self._run_disconnect(label)
                self.assertEqual(rc, 0)
                self._assert_clean(info["state"], info["generation"], label)
                self.assertFalse(rt_dir.exists())
                self.assertIn(f"Removed local Google registration {label}", "".join(second_owner.written))

    def test_begin_refuses_interrupted_disconnect_and_dual_moved_live_does_not_enotempty(self):
        # Regression for Gate 2 Security P2-1 & General P2-1:
        # 1. Crash after label rename -> begin() on same label MUST refuse naming disconnect.
        info = _cli_fake_reg(self.home, "work")

        class _Crash(RuntimeError):
            pass

        with self.assertRaises(_Crash):
            self._run_disconnect("work", hook=lambda s: (_ for _ in ()).throw(_Crash()) if s == "after_label_rename" else None)
        moved = info["state"] / "registrations" / ".disconnect-work"
        self.assertTrue(moved.exists())
        with self.assertRaisesRegex(_cli_reg.RegistrationUnavailable, r"oc-sandbox google disconnect work"):
            _cli_reg.RegistrationJournal("work").begin(_cli_artifacts.pinned_build_digest())

        # 2. Even if both live `work` and non-empty `.disconnect-work` exist on disk, disconnect drains
        # `.disconnect-work` first and then removes `work` without OSError ENOTEMPTY!
        second = _cli_fake_reg(self.home, "work")
        self.assertTrue(moved.exists() and second["reg_dir"].exists())
        rc, owner = self._run_disconnect("work")
        self.assertEqual(rc, 0)
        self._assert_clean(second["state"], second["generation"], "work")
        self.assertIn("Removed local Google registration work", "".join(owner.written))

    def test_disconnect_handles_readonly_profile_subdir_and_wraps_oserror_cleanly(self):
        # Regression for Gate 2 Security P2-2 & General P2-1:
        # 1. Read-only (0500) subfolder inside profiles/<gen> is chmodded 0700 via dir_fd and removed cleanly.
        ro_info = _cli_fake_reg(self.home, "rosub")
        ro_sub = ro_info["prof_dir"] / "readonly-cache"
        ro_sub.mkdir(mode=0o700)
        (ro_sub / "leaf.dat").write_text("data\n", encoding="ascii")
        ro_sub.chmod(0o500)
        rc, _ = self._run_disconnect("rosub")
        self.assertEqual(rc, 0)
        self._assert_clean(ro_info["state"], ro_info["generation"], "rosub")

        # 2. Unrecoverable OSError during deletion turns into redacted RegistrationUnavailable (no traceback),
        # reporting what was already removed and that disconnect can be repeated.
        err_info = _cli_fake_reg(self.home, "fsfail")
        with (
            patch.object(_cli_reg, "_remove_label_stage", side_effect=OSError(5, "EIO")),
            self.assertRaises(_cli_reg.RegistrationUnavailable) as ctx,
        ):
            self._run_disconnect("fsfail")
        msg = str(ctx.exception)
        self.assertIn("already removed: login profile", msg)
        self.assertIn("oc-sandbox google disconnect fsfail", msg)
        # Re-running without the fault completes cleanly.
        rc2, _ = self._run_disconnect("fsfail")
        self.assertEqual(rc2, 0)
        self._assert_clean(err_info["state"], err_info["generation"], "fsfail")

    def test_disconnect_absent_profiles_dir_never_prints_none(self):
        # Regression for Gate 2 Security P3-3:
        info = _cli_fake_reg(self.home, "noprof")
        _cli_shutil.rmtree(info["state"] / "profiles")
        rc, owner = self._run_disconnect("noprof")
        self.assertEqual(rc, 0)
        prompt_text = "".join(owner.prompts)
        self.assertNotIn("Profile: None", prompt_text)
        self.assertIn(info["generation"], prompt_text)
        self.assertIn("[already removed]", prompt_text)

    def test_disconnect_unreadable_record_parked_lock_crashed_begin_receipts_and_quarantine(self):
        # Single key recovers generation; zero/multiple keys delete nothing.
        single = _cli_fake_reg(self.home, "singlekey", corrupt_record=True)
        rc, owner = self._run_disconnect("singlekey")
        self.assertEqual(rc, 0)
        self.assertIn(single["generation"], "".join(owner.prompts))
        self._assert_clean(single["state"], single["generation"], "singlekey")

        zero = _cli_fake_reg(self.home, "zerokey", corrupt_record=True, no_subject_key=True)
        with self.assertRaises(_cli_reg.RegistrationUnavailable):
            self._run_disconnect("zerokey")
        self.assertTrue(zero["token_path"].exists())

        multi = _cli_fake_reg(self.home, "multikey", corrupt_record=True, extra_subject_keys=1)
        with self.assertRaises(_cli_reg.RegistrationUnavailable):
            self._run_disconnect("multikey")
        self.assertTrue(multi["token_path"].exists())

        # Parked lock busy -> RegistrationBusy; released -> removed.
        parked = _cli_fake_reg(self.home, "parked", parked_lock=True)
        fd = os.open(parked["lock_path"], os.O_RDWR)
        try:
            _cli_fcntl.flock(fd, _cli_fcntl.LOCK_EX | _cli_fcntl.LOCK_NB)
            with patch.object(_cli_reg, "_LOCK_TIME", 0.05), self.assertRaises(_cli_reg.RegistrationBusy):
                self._run_disconnect("parked")
        finally:
            os.close(fd)
        self.assertEqual(self._run_disconnect("parked")[0], 0)
        self._assert_clean(parked["state"], parked["generation"], "parked")

        # Crashed begin() empty & 0-byte-lock-only stubs removed; unexpected non-empty missing-lock refused.
        regs = parked["state"] / "registrations"
        (regs / "emptystub").mkdir(mode=0o700)
        self.assertEqual(self._run_disconnect("emptystub")[0], 0)
        (regs / "lockstub").mkdir(mode=0o700)
        (regs / "lockstub" / "registration.lock").write_bytes(b"")
        (regs / "lockstub" / "registration.lock").chmod(0o600)
        self.assertEqual(self._run_disconnect("lockstub")[0], 0)
        (regs / "badnolock").mkdir(mode=0o700)
        (regs / "badnolock" / "stray.json").write_text("{}\n", encoding="ascii")
        (regs / "badnolock" / "stray.json").chmod(0o600)
        with self.assertRaises(_cli_reg.RegistrationUnavailable):
            self._run_disconnect("badnolock")

        # Enrollment native launch receipt active unit / systemctl failure / container / bad unit pattern refused.
        live = _cli_fake_reg(self.home, "enrolling", phase=_cli_reg.Phase.ENROLLING)
        unit = f"oc-google-acp-{_cli_secrets.token_hex(12)}.service"
        rt_dir = self.runtime / ("oc-g-" + _cli_secrets.token_hex(12))
        rt_dir.mkdir(mode=0o700)
        rt_stat = rt_dir.lstat()
        _cli_write_json(
            live["reg_dir"],
            "enrollment-native-launch.json",
            {
                "label": "enrolling",
                "registration": live["registration_id"],
                "generation": live["generation"],
                "root": str(rt_dir),
                "device": rt_stat.st_dev,
                "inode": rt_stat.st_ino,
                "unit": unit,
            },
        )
        with self.assertRaises(_cli_reg.RegistrationUnavailable):
            self._run_disconnect(
                "enrolling",
                unit_host=lambda *a, **k: _cli_NS(returncode=0, stdout=b"ActiveState=active\n", stderr=b""),
            )
        with self.assertRaises(_cli_reg.RegistrationUnavailable):
            self._run_disconnect("enrolling", unit_host=lambda *a, **k: (_ for _ in ()).throw(_cli_orch_runtime.Failure("timeout")))
        with (
            patch.object(_cli_orch_runtime, "_HOST_MODE", "local"),
            patch.object(connect.os.path, "lexists", side_effect=lambda p: p == "/run/.containerenv"),
            self.assertRaises(connect.ConnectError),
        ):
            self._run_disconnect("enrolling")
        _cli_write_json(
            live["reg_dir"],
            "enrollment-native-launch.json",
            {
                "label": "enrolling",
                "registration": live["registration_id"],
                "generation": live["generation"],
                "root": str(rt_dir),
                "device": rt_stat.st_dev,
                "inode": rt_stat.st_ino,
                "unit": "sshd.service",
            },
        )
        with self.assertRaises(_cli_reg.RegistrationUnavailable):
            self._run_disconnect("enrolling")

        # Quarantined .oc-g-<24hex>-retire/runtime child identity match vs mismatch.
        q_info = _cli_fake_reg(self.home, "quarantined")
        q_leaf = "oc-g-" + _cli_secrets.token_hex(12)
        q_dir = self.runtime / f".{q_leaf}-retire"
        q_dir.mkdir(mode=0o700)
        q_child = q_dir / "runtime"
        q_child.mkdir(mode=0o700)
        q_stat = q_child.lstat()
        _cli_write_json(
            q_info["reg_dir"],
            "cold-custody.json",
            {
                "registration": q_info["registration_id"],
                "generation": q_info["generation"],
                "check": _cli_secrets.token_hex(16),
                "root": str(self.runtime / q_leaf),
                "device": q_stat.st_dev,
                "inode": q_stat.st_ino,
                "uid": os.geteuid(),
                "unit": unit,
            },
        )
        self.assertEqual(self._run_disconnect("quarantined")[0], 0)
        self.assertFalse(q_dir.exists())


class GoogleStandaloneStatusAndErrorTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(TemporaryDirectory()))
        scratch.chmod(0o700)
        self.home = scratch / "home"
        self.runtime = scratch / "runtime"
        self.home.mkdir(mode=0o700)
        self.runtime.mkdir(mode=0o700)
        self.enterContext(patch.object(_cli_reg, "_account_home", return_value=self.home))
        self.enterContext(patch.object(connect, "_account_home", return_value=self.home))
        self.enterContext(patch.object(connect, "scratch_parent", return_value=self.runtime))

    def tearDown(self):
        _cli_orch_runtime.configure_host_mode("distrobox")

    def test_status_grouping_busy_type_orphan_profiles_zero_token_reads_and_unsafe_positions(self):
        cfg_dir = self.home / ".config" / "oc-sandbox"
        (self.home / ".config").mkdir(mode=0o700)
        cfg_dir.mkdir(mode=0o700)
        (cfg_dir / "providers.toml").write_text(
            '[providers.google.personal]\nenabled = true\nauth_mode = "subscription"\n'
            '[providers.google.unconnected]\nenabled = true\nauth_mode = "subscription"\n',
            encoding="utf-8",
        )
        (cfg_dir / "providers.toml").chmod(0o600)

        ready = _cli_fake_reg(self.home, "personal", phase=_cli_reg.Phase.COLD_RETIREMENT_OBSERVED)
        _cli_fake_reg(self.home, "oldbuild", phase=_cli_reg.Phase.COLD_RETIREMENT_OBSERVED, build_digest="0" * 64)
        for i in range(11):
            _cli_fake_reg(self.home, f"inc-{i}", phase=_cli_reg.Phase.PENDING if i % 2 == 0 else _cli_reg.Phase.COLD_PENDING)
        busy = _cli_fake_reg(self.home, "live-busy", phase=_cli_reg.Phase.ENROLLING)

        real_read = os.read
        token_reads = []
        token_ino = ready["token_path"].lstat().st_ino

        def spy_read(fd, n):
            if os.fstat(fd).st_ino == token_ino:
                token_reads.append(fd)
            return real_read(fd, n)

        real_cat = _cli_reg.RegistrationJournal.read_historical_catalog

        def cat_with_bad(self_j, **kw):
            c = real_cat(self_j, **kw)
            return _cli_reg.HistoricalGoogleCatalog((*c.models, "bad\x1b[31mmodel"))

        lock_fd = os.open(busy["lock_path"], os.O_RDWR)
        try:
            _cli_fcntl.flock(lock_fd, _cli_fcntl.LOCK_EX | _cli_fcntl.LOCK_NB)
            out = _cli_io.StringIO()
            with (
                patch.object(_cli_reg, "_LOCK_TIME", 0.05),
                patch.object(os, "read", side_effect=spy_read),
                patch.object(_cli_reg.RegistrationJournal, "read_historical_catalog", cat_with_bad),
                patch.object(
                    connect, "load_managed_provider_config_with_digest",
                    side_effect=lambda: _cli_provider_config.load_managed_provider_config_with_digest(config_dir=cfg_dir),
                ),
            ):
                rc = connect.status_report(stream=out, runtime_parent=self.runtime)
        finally:
            os.close(lock_fd)

        text = out.getvalue()
        self.assertEqual(rc, 0, text)
        self.assertEqual(token_reads, [])
        self.assertIn("personal: ready", text)
        self.assertNotIn("\x1b", text)
        self.assertIn("oldbuild: artifact_mismatch", text)
        self.assertIn("unconnected: not connected", text)
        self.assertIn("live-busy: busy", text)
        self.assertIn("Incomplete registrations (11):", text)

        orphan = ready["state"] / "profiles" / _cli_secrets.token_hex(16)
        orphan.mkdir(mode=0o700)
        old_ts = _cli_time.time() - 7200
        os.utime(orphan, (old_ts, old_ts))
        (ready["state"] / "registrations" / "RAW_BAD_NAME_999").mkdir(mode=0o755)
        leftover = self.runtime / ("oc-g-" + _cli_secrets.token_hex(12))
        leftover.mkdir(mode=0o700)
        os.utime(leftover, (old_ts, old_ts))

        out2 = _cli_io.StringIO()
        with patch.object(
            connect, "load_managed_provider_config_with_digest",
            side_effect=lambda: _cli_provider_config.load_managed_provider_config_with_digest(config_dir=cfg_dir),
        ):
            rc2 = connect.status_report(stream=out2, runtime_parent=self.runtime)
        text2 = out2.getvalue()
        self.assertEqual(rc2, 1)
        self.assertIn("Orphan profile directories: 1", text2)
        self.assertNotIn("RAW_BAD_NAME_999", text2)
        self.assertIn(leftover.name, text2)

    def test_host_mode_preflight_native_service_and_actionable_errors(self):
        _cli_orch_runtime.configure_host_mode("local")
        ns = _cli_NS(argv=("/usr/bin/systemd-run", "--user"))
        with patch.object(_cli_service.subprocess, "Popen") as popen:
            _cli_service._spawn(ns)
            self.assertEqual(popen.call_args.args[0][0], "/usr/bin/env")
            self.assertNotIn("/run/host", popen.call_args.kwargs["env"]["DBUS_SESSION_BUS_ADDRESS"])

        for marker in ("/run/.containerenv", "/.dockerenv"):
            with (
                patch.object(connect.os.path, "lexists", side_effect=lambda p, m=marker: p == m),
                self.assertRaisesRegex(connect.ConnectError, "container"),
            ):
                connect._preflight(self.runtime)

        fake_vfs = _cli_NS(f_frsize=4096, f_bavail=100 * 256)
        with (
            patch.object(connect.os.path, "lexists", return_value=False),
            patch.object(connect.os, "fstatvfs", return_value=fake_vfs),
            self.assertRaisesRegex(connect.ConnectError, r"100 MiB.*2048 MiB"),
        ):
            connect._preflight(self.runtime)

        with patch.object(connect, "load_managed_provider_config_with_digest", return_value=(None, None)), self.assertRaises(connect.ConnectError) as ctx:
            connect._connect_metadata_for("personal")
        self.assertIn("[providers.google.personal]", str(ctx.exception))

        self.assertRegex(_cli_artifacts.pinned_build_digest(), r"^[0-9a-f]{64}$")
        art = self.home / "art"
        art.mkdir(mode=0o700)
        fd = os.open(art, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with self.assertRaisesRegex(_cli_artifacts.NativeArtifactError, r"agy_acp_server\.par.*missing"):
            _cli_artifacts.verify_standalone_source(fd)
        (art / "agy_acp_server.par").symlink_to(art / "other")
        with self.assertRaisesRegex(_cli_artifacts.NativeArtifactError, r"unsafe permissions"):
            _cli_artifacts.verify_standalone_source(fd)


class GoogleStandaloneLauncherDispatchTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(TemporaryDirectory()))
        scratch.chmod(0o700)
        self.home = scratch / "home"
        self.checkout = scratch / "checkout"
        self.home.mkdir(mode=0o700)
        self.checkout.mkdir(mode=0o700)
        self.launcher = self.checkout / "oc-sandbox"
        _cli_shutil.copy2(_CLI_SOURCE / "oc-sandbox", self.launcher)
        for pkg in ("oc_providers", "oc_orchestrator", "oc_google"):
            d = self.checkout / pkg
            d.mkdir(mode=0o700)
            (d / "__init__.py").write_text("", encoding="ascii")
        self.bootstrap = self.checkout / "oc_google" / "cli_entry.py"
        _cli_shutil.copy2(_CLI_SOURCE / "oc_google" / "cli_entry.py", self.bootstrap)
        (self.checkout / "oc_providers" / "config.py").write_text(
            "class ProviderConfigError(RuntimeError): pass\n", encoding="ascii"
        )
        (self.checkout / "oc_orchestrator" / "runtime.py").write_text(
            "MODE = None\nclass Failure(RuntimeError): pass\ndef configure_host_mode(m):\n    global MODE; MODE = m\n",
            encoding="ascii",
        )
        (self.checkout / "oc_google" / "native_artifacts.py").write_text(
            "class NativeArtifactError(RuntimeError): pass\n", encoding="ascii"
        )
        (self.checkout / "oc_google" / "registration.py").write_text(
            "class RegistrationUnavailable(RuntimeError): pass\n", encoding="ascii"
        )
        (self.checkout / "oc_google" / "connect.py").write_text(
            "from pathlib import Path\n"
            "from oc_orchestrator import runtime\n"
            "from oc_providers.config import ProviderConfigError\n"
            "class ConnectError(RuntimeError): pass\n"
            "class CustodyUnconfirmed(ConnectError): pass\n"
            "def connect_for(label):\n"
            "    if label == 'badcfg': raise ProviderConfigError('bad providers.toml')\n"
            "    print(f'STUB connect {label} mode={runtime.MODE} cwd={Path.cwd()}')\n"
            "    return 0\n"
            "def status_report(stream=None):\n"
            "    print(f'STUB status mode={runtime.MODE}')\n"
            "    return 0\n"
            "def refresh_for(label):\n"
            "    print(f'STUB refresh {label} mode={runtime.MODE}')\n"
            "    return 0\n"
            "def disconnect_for(label):\n"
            "    print(f'STUB disconnect {label} mode={runtime.MODE}')\n"
            "    return 0\n",
            encoding="ascii",
        )
        self.env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin", "PYTHONPATH": str(self.home)}

    def _launch(self, *args, extra_env=None):
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        return _cli_subprocess.run(
            [str(self.launcher), *args],
            cwd=self.home,
            env=env,
            stdin=_cli_subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_launcher_dispatch_strict_verify_package_and_error_handling(self):
        help_res = self._launch("-h")
        self.assertEqual(help_res.returncode, 0)
        self.assertIn("google {connect LABEL|refresh LABEL|status|recover-hold LABEL|disconnect LABEL}", help_res.stdout)

        for bad in (("google",), ("google", "bogus"), ("google", "status", "extra"), ("google", "disconnect")):
            r = self._launch(*bad)
            self.assertEqual(r.returncode, 2)
            self.assertIn("usage: oc-sandbox google", r.stderr)

        for bad_label in ("--all", "UPPER", "bad_name", "../x", "a" * 33):
            self.assertEqual(self._launch("google", "connect", bad_label).returncode, 2)
            self.assertEqual(self._launch("google", "refresh", bad_label).returncode, 2)
            self.assertEqual(self._launch("google", "disconnect", bad_label).returncode, 2)
        self.assertEqual(self._launch("google", "refresh").returncode, 2)
        self.assertEqual(self._launch("google", "refresh", "personal", "extra").returncode, 2)
        r_ref = self._launch("google", "refresh", "personal")
        self.assertEqual(r_ref.returncode, 0, r_ref.stderr)
        self.assertIn("STUB refresh personal mode=local", r_ref.stdout)

        r_local = self._launch("google", "status")
        self.assertEqual(r_local.returncode, 0, r_local.stderr)
        self.assertIn("STUB status mode=local", r_local.stdout)

        r_box = self._launch("google", "connect", "personal", extra_env={"CONTAINER_ID": "devbox"})
        self.assertEqual(r_box.returncode, 0, r_box.stderr)
        self.assertIn("STUB connect personal mode=distrobox", r_box.stdout)
        self.assertIn(f"cwd={self.checkout}", r_box.stdout)

        r_cfg = self._launch("google", "connect", "badcfg")
        self.assertEqual(r_cfg.returncode, 1)
        self.assertIn("bad providers.toml", r_cfg.stderr)
        self.assertNotIn("Traceback", r_cfg.stderr)

        # Non-isolated python refused.
        r_noiso = _cli_subprocess.run(
            ["/usr/bin/python3", str(self.bootstrap), "local", "status"],
            cwd=self.home, env=self.env, capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(r_noiso.returncode, 0)

        # Regression for Security P3-1 & General P2-3: __pycache__ and non-.py files rejected!
        cache_dir = self.checkout / "oc_orchestrator" / "__pycache__"
        cache_dir.mkdir(mode=0o700)
        self.assertEqual(self._launch("google", "status").returncode, 1)
        cache_dir.rmdir()
        extra_txt = self.checkout / "oc_providers" / "junk.txt"
        extra_txt.write_text("x", encoding="ascii")
        self.assertEqual(self._launch("google", "status").returncode, 1)
        extra_txt.unlink()
        self.assertEqual(self._launch("google", "status").returncode, 0)

    def test_registration_status_equality_and_disconnect_p3_fixes(self):
        from oc_google import registration as _reg

        s_with = _reg.RegistrationStatus("personal", "r1", "g1", _reg.Phase.COLD_RETIREMENT_OBSERVED, "a" * 64)
        s_without = _reg.RegistrationStatus("personal", "r1", "g1", _reg.Phase.COLD_RETIREMENT_OBSERVED)
        self.assertEqual(s_with, s_without)
        self.assertEqual(s_with.build_digest, "a" * 64)

        # Disconnect P3-b: owned profile directory with mode 0500 is cleaned instead of refused.
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        fake_home = Path(scratch.name) / "home"
        fake_home.mkdir(mode=0o700)
        prof_dir = _cli_fake_reg(fake_home, "roprof")["prof_dir"]
        prof_dir.chmod(0o500)
        try:
            with patch.object(_reg, "_account_home", return_value=fake_home), \
                    patch.object(connect, "_account_home", return_value=fake_home):
                journal = _reg.RegistrationJournal("roprof")
                with journal.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=fake_home / "rt") as plan:
                    self.assertTrue(plan.summary.profile_has_token)
                    self.assertTrue(plan.execute())
                self.assertFalse(prof_dir.exists())
        finally:
            if prof_dir.exists():
                prof_dir.chmod(0o700)

        # Disconnect P3-a: OSError after acp_token.json unlink explicitly says acp_token.json is already removed.
        fake_home2 = Path(scratch.name) / "home2"
        fake_home2.mkdir(mode=0o700)
        _cli_fake_reg(fake_home2, "errprof")
        with patch.object(_reg, "_account_home", return_value=fake_home2):
            journal2 = _reg.RegistrationJournal("errprof")
            with journal2.prepare_disconnect(check_unit_inactive=lambda _u: None, runtime_parent=fake_home2 / "rt") as plan2:
                def fail_after_unlink(stage):
                    if stage == "after_profile_token_unlink":
                        raise OSError("synthetic fs error")
                with self.assertRaisesRegex(_reg.RegistrationUnavailable, "acp_token\\.json already removed"):
                    plan2.execute(_hook=fail_after_unlink)

    def test_recover_hold_cli_co_affected_labels_and_status_display(self):
        import io
        from oc_google import registration as _reg
        from oc_providers.ordinary_holds import OrdinaryHoldRecord, OrdinaryHoldStore

        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        fake_home = Path(scratch.name) / "home"
        fake_home.mkdir(mode=0o700)
        state = fake_home / ".local" / "state" / "oc-sandbox" / "google"
        state.mkdir(parents=True, mode=0o700)
        store = OrdinaryHoldStore(state, "google", sandbox_root=fake_home / "opencode-sandbox")
        store.load_or_create_scope_key()
        shared_key = "c" * 64

        _cli_fake_reg(fake_home, "personal", account_hold_key=shared_key)
        _cli_fake_reg(fake_home, "work", account_hold_key=shared_key)
        _cli_fake_reg(fake_home, "legacy", account_hold_key=None)

        live = store.acquire_live_slot(shared_key)
        rec = OrdinaryHoldRecord(
            provider="google", account_key=shared_key, reason="overage_hold",
            created_at_unix=1_760_000_000, launch_id="1" * 32, slot_live_id=live.slot_live_id,
            operation_id="2" * 32, model="gemini-2.5-flash", worst_case_input=100,
            worst_case_output=100, worst_case_units=200, observed_input=100,
            observed_output=300, consecutive_missing_usage=0,
        )
        store.settle_pending_send(
            shared_key, operation_id="2" * 32, settlement_outcome="overage_hold",
            hold_on_ambiguity=False, hold_record=rec,
        )

        with patch.object(_reg, "_account_home", return_value=fake_home), \
                patch.object(connect, "_account_home", return_value=fake_home), \
                patch.object(connect, "load_managed_provider_config_with_digest", return_value=(None, None)):
            # Status shows held for BOTH co-affected labels and reconnect needed for legacy!
            buf = io.StringIO()
            rc_st = connect.status_report(stream=buf, runtime_parent=fake_home / "rt")
            out = buf.getvalue()
            self.assertEqual(rc_st, 1)  # legacy missing key needs inspection/reconnect
            self.assertIn("personal: held (overage_hold; run: oc-sandbox google recover-hold personal)", out)
            self.assertIn("work: held (overage_hold; run: oc-sandbox google recover-hold work)", out)
            self.assertIn("legacy: reconnect needed", out)

            # Unattended recover-hold refused with exit 2!
            err_unatt = io.StringIO()
            with patch.object(connect, "_attended_owner", side_effect=connect.ConnectError("attended TTY required")):
                rc_unatt = connect.recover_hold_for("personal", err_stream=err_unatt)
            self.assertEqual(rc_unatt, 2)
            self.assertTrue(store.inspect_account(shared_key).held)

            # Active live lock refuses recover-hold with exit 1!
            err_live = io.StringIO()
            fake_owner = _CliFakeOwner(confirm_answer=True)
            @contextmanager
            def _owner_cm():
                yield fake_owner
            with patch.object(connect, "_attended_owner", _owner_cm):
                rc_live = connect.recover_hold_for("personal", err_stream=err_live)
            self.assertEqual(rc_live, 1)
            self.assertIn("active session", err_live.getvalue().lower())
            self.assertTrue(store.inspect_account(shared_key).held)

            # Release live lock -> attended recover-hold shows BOTH google/personal and google/work, archives & clears!
            store.release_live_slot_clean(live)
            fake_owner2 = _CliFakeOwner(confirm_answer=True)
            @contextmanager
            def _owner_cm2():
                yield fake_owner2
            err_ok = io.StringIO()
            with patch.object(connect, "_attended_owner", _owner_cm2):
                rc_ok = connect.recover_hold_for("personal", err_stream=err_ok)
            self.assertEqual(rc_ok, 0, err_ok.getvalue())
            joined = "".join(fake_owner2.written) + "".join(fake_owner2.prompts)
            self.assertIn("google/personal", joined)
            self.assertIn("google/work", joined)
            self.assertIn("recovered/", joined)
            self.assertFalse(store.inspect_account(shared_key).held)

        # Shell wrapper accepts google recover-hold LABEL and rejects bad labels with exit 2.
        help_res = self._launch("-h")
        self.assertIn("google {connect LABEL|refresh LABEL|status|recover-hold LABEL|disconnect LABEL}", help_res.stdout)
        self.assertEqual(self._launch("google", "recover-hold").returncode, 2)
        self.assertEqual(self._launch("google", "recover-hold", "BAD_LABEL").returncode, 2)


class GoogleCliEntryInProcessTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(TemporaryDirectory()))
        scratch.chmod(0o700)
        self.root = scratch

    def test_trusted_node_verify_package_and_load_package(self):
        from oc_google import cli_entry

        src = self.root / "mod.py"
        src.write_text("x = 1\n", encoding="ascii")
        src.chmod(0o600)
        cli_entry.trusted_node(src)
        cli_entry.trusted_node(self.root, directory=True)

        with self.assertRaisesRegex(ValueError, "unsafe"):
            cli_entry.trusted_node(src, directory=True)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            cli_entry.trusted_node(self.root, directory=False)
        fake_other = _cli_NS(lstat=lambda: _cli_NS(st_mode=0o100600, st_uid=os.geteuid() + 1, st_nlink=1))
        with self.assertRaisesRegex(ValueError, "unsafe"):
            cli_entry.trusted_node(fake_other)
        src.chmod(0o620)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            cli_entry.trusted_node(src)
        src.chmod(0o600)
        hard = self.root / "hard.py"
        hard.hardlink_to(src)
        try:
            with self.assertRaisesRegex(ValueError, "unsafe"):
                cli_entry.trusted_node(src)
        finally:
            hard.unlink()

        pkg = self.root / "scratch_google_pkg"
        nested = pkg / "sub"
        nested.mkdir(parents=True, mode=0o700)
        pkg.chmod(0o700)
        (pkg / "__init__.py").write_text("VALUE = 7\n", encoding="ascii")
        (pkg / "__init__.py").chmod(0o600)
        (nested / "child.py").write_text("Y = 2\n", encoding="ascii")
        (nested / "child.py").chmod(0o600)
        cli_entry.verify_package(pkg)

        cache = nested / "__pycache__"
        cache.mkdir(mode=0o700)
        with self.assertRaisesRegex(cli_entry.UnverifiedCacheError, "cache directory") as raised:
            cli_entry.verify_package(pkg)
        self.assertEqual(raised.exception.cache_dir, cache)

        err_buf = StringIO()
        with patch.object(cli_entry, "load_cli", side_effect=cli_entry.UnverifiedCacheError(cache)):
            rc = cli_entry.run(["local", "status"], stdout=StringIO(), stderr=err_buf)
        self.assertEqual(rc, 1)
        self.assertIn(f"rm -r -- {shlex.quote(str(cache))}", err_buf.getvalue())
        self.assertNotIn("rm -rf", err_buf.getvalue())
        self.assertTrue(cache.is_dir())

        err_fb = StringIO()
        with patch.object(cli_entry, "load_cli", side_effect=cli_entry.UnverifiedCacheError(Path("/bad\x9b/__pycache__"))):
            rc_fb = cli_entry.run(["local", "status"], stdout=StringIO(), stderr=err_fb)
        self.assertEqual(rc_fb, 1)
        self.assertIn("trusted workstation command unavailable", err_fb.getvalue())
        cache.rmdir()

        non_py = nested / "notes.txt"
        non_py.write_text("hi", encoding="ascii")
        non_py.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "non-source"):
            cli_entry.verify_package(pkg)
        non_py.unlink()

        self.assertEqual(cli_entry._repo_root(), Path(cli_entry.__file__).parent.parent)
        self.addCleanup(sys.modules.pop, "scratch_google_pkg", None)
        with patch.object(cli_entry, "_repo_root", return_value=self.root):
            mod = cli_entry._load_package("scratch_google_pkg")
            self.assertEqual(mod.VALUE, 7)
            for bad_spec in (None, _cli_NS(loader=None)):
                with (
                    patch.object(cli_entry.importlib.util, "spec_from_file_location", return_value=bad_spec),
                    self.assertRaisesRegex(ValueError, "unavailable"),
                ):
                    cli_entry._load_package("scratch_google_pkg")

    def test_load_cli_dispatch_run_and_main_entry(self):
        import runpy
        from oc_google import cli_entry

        with patch.object(cli_entry.sys, "flags", _cli_NS(isolated=0, dont_write_bytecode=1)):
            with self.assertRaisesRegex(ValueError, "isolated Python"):
                cli_entry.load_cli()
        with patch.object(cli_entry.sys, "flags", _cli_NS(isolated=1, dont_write_bytecode=0)):
            with self.assertRaisesRegex(ValueError, "isolated Python"):
                cli_entry.load_cli()
        with (
            patch.object(cli_entry.sys, "flags", _cli_NS(isolated=1, dont_write_bytecode=1)),
            patch.object(cli_entry, "_load_package") as loader,
        ):
            loaded = cli_entry.load_cli()
            self.assertEqual(len(loaded), 5)
            self.assertEqual([c.args[0] for c in loader.call_args_list], ["oc_providers", "oc_orchestrator", "oc_google"])

        fake_connect = _cli_NS(
            ConnectError=connect.ConnectError,
            CustodyUnconfirmed=connect.CustodyUnconfirmed,
            status_report=lambda stream=None: (stream.write("OK\n"), 0)[1],
            connect_for=lambda label: 11 if label == "personal" else 1,
            recover_hold_for=lambda label, stream=None, err_stream=None: 13 if label == "personal" else 1,
            disconnect_for=lambda label: 12 if label == "personal" else 1,
        )
        fake_runtime = _cli_NS(Failure=_cli_orch_runtime.Failure, configure_host_mode=lambda mode: None)
        fake_bundle = (fake_connect, _cli_artifacts, _cli_reg, fake_runtime, _cli_provider_config)

        err = _cli_io.StringIO()
        with patch.object(cli_entry, "load_cli", side_effect=ValueError("bad")):
            self.assertEqual(cli_entry.run(["local", "status"], stdout=_cli_io.StringIO(), stderr=err), 1)
        self.assertIn("trusted workstation command unavailable", err.getvalue())

        with patch.object(cli_entry, "load_cli", return_value=fake_bundle):
            for bad_argv in (
                [], ["local"], ["bogus", "status"], ["local", "status", "extra"],
                ["local", "connect"], ["local", "recover-hold"], ["local", "disconnect"], ["local", "unknown"],
            ):
                err = _cli_io.StringIO()
                self.assertEqual(cli_entry.run(bad_argv, stdout=_cli_io.StringIO(), stderr=err), 2)
                self.assertIn("usage: oc-sandbox google", err.getvalue())

            out = _cli_io.StringIO()
            self.assertEqual(cli_entry.run(["local", "status"], stdout=out, stderr=_cli_io.StringIO()), 0)
            self.assertEqual(out.getvalue(), "OK\n")
            self.assertEqual(cli_entry.run(["distrobox", "connect", "personal"], stdout=_cli_io.StringIO(), stderr=_cli_io.StringIO()), 11)
            self.assertEqual(cli_entry.run(["local", "recover-hold", "personal"], stdout=_cli_io.StringIO(), stderr=_cli_io.StringIO()), 13)
            self.assertEqual(cli_entry.run(["local", "disconnect", "personal"], stdout=_cli_io.StringIO(), stderr=_cli_io.StringIO()), 12)

            def fail_msg(_label):
                raise connect.ConnectError("explicit error")

            def fail_blank(_label):
                raise connect.ConnectError("   ")

            fake_connect.connect_for = fail_msg
            err = _cli_io.StringIO()
            self.assertEqual(cli_entry.run(["local", "connect", "personal"], stdout=_cli_io.StringIO(), stderr=err), 1)
            self.assertIn("explicit error", err.getvalue())

            fake_connect.connect_for = fail_blank
            err = _cli_io.StringIO()
            self.assertEqual(cli_entry.run(["local", "connect", "personal"], stdout=_cli_io.StringIO(), stderr=err), 1)
            self.assertIn("Google workstation command failed.", err.getvalue())

            with patch.object(cli_entry.sys, "argv", ["cli_entry.py", "local", "status"]):
                self.assertEqual(cli_entry.main(), 0)

        err = _cli_io.StringIO()
        with (
            patch.object(sys, "argv", [str(_CLI_SOURCE / "oc_google" / "cli_entry.py"), "local", "status"]),
            patch.object(sys, "stderr", err),
            patch.object(sys, "flags", _cli_NS(isolated=0, dont_write_bytecode=1)),
            self.assertRaises(SystemExit) as raised,
        ):
            runpy.run_path(str(_CLI_SOURCE / "oc_google" / "cli_entry.py"), run_name="__main__")
        self.assertEqual(raised.exception.code, 1)


class GoogleStandaloneStatusAndDisconnectEdgeTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(TemporaryDirectory()))
        scratch.chmod(0o700)
        self.home = scratch / "home"
        self.runtime = scratch / "runtime"
        self.home.mkdir(mode=0o700)
        self.runtime.mkdir(mode=0o700)
        self.enterContext(patch.object(_cli_reg, "_account_home", return_value=self.home))
        self.enterContext(patch.object(connect, "_account_home", return_value=self.home))
        self.enterContext(patch.object(connect, "scratch_parent", return_value=self.runtime))

    def test_connect_status_and_disconnect_edge_branches(self):
        from oc_providers.ordinary_holds import OrdinaryHoldError, OrdinaryHoldLockBusyError

        not_a_dir = self.home / "plain-file"
        not_a_dir.write_text("x", encoding="ascii")
        with self.assertRaisesRegex(connect.ConnectError, "runtime parent is unavailable"):
            connect._check_runtime_free_space(not_a_dir)

        # Fixed sizes, so neither side of the limit depends on the machine that runs this.
        enough = connect._MIN_RUNTIME_FREE_MIB * 256
        with patch.object(connect.os, "fstatvfs", return_value=_cli_NS(f_frsize=4096, f_bavail=enough)):
            self.assertIsNone(connect._check_runtime_free_space(self.runtime))
        with (
            patch.object(connect.os, "fstatvfs", return_value=_cli_NS(f_frsize=4096, f_bavail=enough - 1)),
            self.assertRaisesRegex(connect.ConnectError, "2047 MiB available, 2048 MiB required"),
        ):
            connect._check_runtime_free_space(self.runtime)

        self.assertEqual(connect._format_age(5), "5s")
        self.assertEqual(connect._format_age(125), "2m")
        self.assertEqual(connect._format_age(7200), "2h")
        self.assertEqual(connect._format_age(90000), "1d")

        self.assertEqual(connect._scan_runtime_leftovers(self.runtime / "missing"), ())
        (self.runtime / "unrelated-note").write_text("x", encoding="ascii")
        rt_name = "oc-g-" + _cli_secrets.token_hex(12)
        rt_entry = self.runtime / rt_name
        rt_entry.mkdir(mode=0o700)
        real_lstat = Path.lstat

        def flaky_lstat(path_obj):
            if path_obj.name == rt_name:
                raise OSError("vanished")
            return real_lstat(path_obj)

        with patch.object(Path, "lstat", flaky_lstat):
            self.assertEqual(connect._scan_runtime_leftovers(self.runtime), ())

        _cli_fake_reg(self.home, "personal", phase=_cli_reg.Phase.COLD_RETIREMENT_OBSERVED)
        j = _cli_reg.RegistrationJournal("personal")
        st = j.status()

        with patch.object(connect.OrdinaryHoldStore, "inspect_account", side_effect=OrdinaryHoldLockBusyError("busy")):
            self.assertEqual(connect._inspect_status_hold(st), ("busy", "personal"))
        with patch.object(
            connect.OrdinaryHoldStore,
            "inspect_account",
            return_value=_cli_NS(held=True, recoverable=False, reason="damaged_hold"),
        ):
            bucket, line = connect._inspect_status_hold(st)
            self.assertEqual(bucket, "inspection")
            self.assertIn("inspect permissions", line)

        with patch.object(_cli_reg.RegistrationJournal, "read_historical_catalog", side_effect=_cli_reg.RegistrationUnavailable("bad")):
            self.assertEqual(connect._format_ready_line(j, st, st.build_digest), ("inspection", "personal: needs inspection"))

        with patch.object(_cli_reg.RegistrationJournal, "status", side_effect=_cli_reg.RegistrationUnavailable("bad")):
            self.assertEqual(connect._classify_label("personal", "0" * 64), ("inspection", "personal: needs inspection", None))
        with patch.object(_cli_reg.RegistrationJournal, "status", return_value=None):
            self.assertEqual(connect._classify_label("personal", "0" * 64), ("absent", None, None))

        inv = _cli_reg.LabelInventory(valid=("vanished",), unsafe_positions=(), resumable_disconnects=("halfdone",))
        with patch.object(connect, "_classify_label", return_value=("absent", None, None)):
            buckets, refs = connect._collect_status_buckets(inv, "0" * 64)
        self.assertEqual(refs, set())
        self.assertIn("interrupted disconnect", buckets["inspection"][0])

        warn_out = _cli_io.StringIO()
        wrote = connect._render_status_warnings(
            warn_out, _cli_reg.OrphanProfileReport((), (2,)), (), self.runtime, [], ()
        )
        self.assertTrue(wrote)
        self.assertIn("Unsafe entries in profiles/", warn_out.getvalue())

        sec_out = _cli_io.StringIO()
        self.assertTrue(
            connect._render_status_sections(
                sec_out,
                {"ready": [], "held": [], "mismatch": [], "busy": [], "incomplete": [], "inspection": ["x: needs inspection"]},
                [],
            )
        )
        self.assertIn("x: needs inspection", sec_out.getvalue())

        empty_home = self.home.parent / "empty-home"
        empty_home.mkdir(mode=0o700)
        empty_out = _cli_io.StringIO()
        with (
            patch.object(_cli_reg, "_account_home", return_value=empty_home),
            patch.object(connect, "_account_home", return_value=empty_home),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(None, None)),
        ):
            self.assertEqual(connect.status_report(stream=empty_out, runtime_parent=self.runtime / "none"), 0)
        self.assertIn("No Google registrations found.", empty_out.getvalue())

        # Verified build store cleanup notice in status_report
        vb = empty_home / ".local" / "state" / "oc-sandbox" / "google" / "verified-builds"
        vb.mkdir(parents=True, mode=0o700)
        (empty_home / ".local" / "state" / "oc-sandbox" / "google").chmod(0o700)
        (vb / ("0" * 64)).mkdir(mode=0o500)
        vb_out = _cli_io.StringIO()
        with (
            patch.object(_cli_reg, "_account_home", return_value=empty_home),
            patch.object(connect, "_account_home", return_value=empty_home),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(None, None)),
        ):
            self.assertEqual(connect.status_report(stream=vb_out, runtime_parent=self.runtime / "none"), 0)
        self.assertIn("Verified build store cleanup pending", vb_out.getvalue())

        with (
            patch.object(connect, "_require_local_not_container"),
            patch.object(connect, "host", return_value=_cli_NS(returncode=4, stdout=b"")),
            self.assertRaisesRegex(connect.RegistrationUnavailable, "systemctl exit 4"),
        ):
            connect._check_unit_inactive("oc-google-acp-" + "a" * 24 + ".service")

        prompt = connect._format_disconnect_prompt(
            _cli_NS(
                label="personal",
                phase_label="unreadable",
                is_empty_begin_stub=False,
                generation=None,
                label_path=self.home / "reg",
                runtime_targets=(),
            )
        )
        self.assertNotIn("Profile:", prompt)

        with self.assertRaisesRegex(connect.ConnectError, "Invalid Google registration label"):
            connect.disconnect_for("BAD!")

        home = self.home

        class FakeOwner:
            def __init__(self, accept):
                self._accept = accept
                self.written = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def confirm_prompt(self, _text):
                return self._accept

            def write_once(self, text):
                self.written.append(text)

        class FakePlan:
            def __init__(self, executed):
                self._executed = executed
                self.summary = _cli_NS(
                    label="personal",
                    phase_label="ready",
                    is_empty_begin_stub=True,
                    generation=None,
                    label_path=home / "reg",
                    runtime_targets=(),
                )

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, _hook=None):
                return self._executed

        with (
            patch.object(connect, "_attended_owner", return_value=FakeOwner(False)),
            patch.object(_cli_reg.RegistrationJournal, "prepare_disconnect", return_value=FakePlan(True)),
        ):
            self.assertEqual(connect.disconnect_for("personal", runtime_parent=self.runtime), 1)

        owner_noop = FakeOwner(True)
        with (
            patch.object(connect, "_attended_owner", return_value=owner_noop),
            patch.object(_cli_reg.RegistrationJournal, "prepare_disconnect", return_value=FakePlan(False)),
        ):
            self.assertEqual(connect.disconnect_for("personal", runtime_parent=self.runtime), 0)
        self.assertEqual(owner_noop.written, [])

        # _co_affected_google_labels error edges
        with patch.object(_cli_reg.RegistrationJournal, "list_labels", side_effect=_cli_reg.RegistrationUnavailable("err")):
            self.assertEqual(connect._co_affected_google_labels("personal", "a" * 64), ("google/personal",))
        with (
            patch.object(_cli_reg.RegistrationJournal, "list_labels", return_value=_cli_reg.LabelInventory(("personal", "other"), (), ())),
            patch.object(_cli_reg.RegistrationJournal, "status", side_effect=_cli_reg.RegistrationBusy("busy")),
        ):
            self.assertEqual(connect._co_affected_google_labels("personal", "a" * 64), ("google/personal",))

        # _format_google_recovery_prompt with rec=None, dead_pending, corrupt_detail
        rec_prompt = connect._format_google_recovery_prompt(
            _cli_NS(
                affected_labels=("google/personal",),
                reason="corrupt_hold",
                hold_id="h1",
                hold_record=None,
                dead_pending=("p1",),
                corrupt_detail="bad json",
            )
        )
        self.assertIn("Unsettled dead pending send(s): 1", rec_prompt)
        self.assertIn("Damaged hold record detail: bad json", rec_prompt)

        # _resolve_recovery_account_key error/missing/no-key branches
        err_buf = _cli_io.StringIO()
        with patch.object(_cli_reg.RegistrationJournal, "status", side_effect=_cli_reg.RegistrationBusy("busy")):
            self.assertIsNone(connect._resolve_recovery_account_key("personal", err_buf))
        self.assertIn("busy", err_buf.getvalue())

        err_buf = _cli_io.StringIO()
        with patch.object(_cli_reg.RegistrationJournal, "status", return_value=None):
            self.assertIsNone(connect._resolve_recovery_account_key("personal", err_buf))
        self.assertIn("No Google registration found", err_buf.getvalue())

        err_buf = _cli_io.StringIO()
        with patch.object(_cli_reg.RegistrationJournal, "status", return_value=_cli_NS(account_hold_key=None)):
            self.assertIsNone(connect._resolve_recovery_account_key("personal", err_buf))
        self.assertIn("missing its shared account hold key", err_buf.getvalue())

        # _execute_google_recovery decline, OrdinaryHoldError, OSError
        fake_rec_plan = _cli_NS(
            affected_labels=("google/personal",),
            reason="overage_hold",
            hold_id="h1",
            hold_record=None,
            dead_pending=(),
            corrupt_detail=None,
        )
        err_buf = _cli_io.StringIO()
        self.assertEqual(connect._execute_google_recovery(FakeOwner(False), _cli_NS(), fake_rec_plan, err_buf), 1)
        self.assertIn("Cancelled.", err_buf.getvalue())

        err_buf = _cli_io.StringIO()
        bad_store = _cli_NS(execute_recovery=lambda _p: (_ for _ in ()).throw(OrdinaryHoldError("hold_err", "hold failed")))
        self.assertEqual(connect._execute_google_recovery(FakeOwner(True), bad_store, fake_rec_plan, err_buf), 1)
        self.assertIn("hold failed", err_buf.getvalue())

        err_buf = _cli_io.StringIO()
        oserr_store = _cli_NS(execute_recovery=lambda _p: (_ for _ in ()).throw(OSError("disk full")))
        self.assertEqual(connect._execute_google_recovery(FakeOwner(True), oserr_store, fake_rec_plan, err_buf), 1)
        self.assertIn("storage error", err_buf.getvalue())

        # recover_hold_for invalid label, missing account key, prepare OSError, plan is None
        err_buf = _cli_io.StringIO()
        self.assertEqual(connect.recover_hold_for("BAD!", err_stream=err_buf), 2)
        self.assertIn("Invalid Google registration label", err_buf.getvalue())

        err_buf = _cli_io.StringIO()
        with (
            patch.object(connect, "_attended_owner", return_value=FakeOwner(True)),
            patch.object(connect, "_resolve_recovery_account_key", return_value=None),
        ):
            self.assertEqual(connect.recover_hold_for("personal", err_stream=err_buf), 1)

        err_buf = _cli_io.StringIO()
        with (
            patch.object(connect, "_attended_owner", return_value=FakeOwner(True)),
            patch.object(connect, "_resolve_recovery_account_key", return_value="a" * 64),
            patch.object(connect, "_make_google_hold_store", return_value=_cli_NS(prepare_recovery=lambda *_a, **_kw: (_ for _ in ()).throw(OSError("io")))),
        ):
            self.assertEqual(connect.recover_hold_for("personal", err_stream=err_buf), 1)
        self.assertIn("storage error", err_buf.getvalue())

        owner_none = FakeOwner(True)
        with (
            patch.object(connect, "_attended_owner", return_value=owner_none),
            patch.object(connect, "_resolve_recovery_account_key", return_value="a" * 64),
            patch.object(connect, "_make_google_hold_store", return_value=_cli_NS(prepare_recovery=lambda *_a, **_kw: None)),
        ):
            self.assertEqual(connect.recover_hold_for("personal", err_stream=_cli_io.StringIO()), 0)
        self.assertIn("No ordinary hold is active", "".join(owner_none.written))

    def test_connect_and_status_accept_dormant_profile_sets_and_refuse_selected_set(self):
        cfg_dir = self.home / ".config" / "oc-sandbox"
        cfg_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        dormant_toml = (
            "[providers.google.personal]\n"
            "enabled = true\n"
            'auth_mode = "subscription"\n\n'
            "[profile_sets.dev]\n"
            'default_provider = "google/personal"\n'
            'default_model = "gemini-2.5-flash"\n\n'
            "[profile_sets.dev.members]\n"
            '"google/personal" = ["gemini-2.5-flash"]\n'
        )
        selected_toml = '[launch]\nprofile_set = "dev"\n\n' + dormant_toml
        cfg_file = cfg_dir / "providers.toml"
        cfg_file.write_text(dormant_toml, encoding="utf-8")
        cfg_file.chmod(0o600)

        def _load_from_scratch():
            return _cli_provider_config.load_managed_provider_config_with_digest(
                config_dir=cfg_dir,
                sandbox_dir=self.home / "opencode-sandbox",
            )

        out = _cli_io.StringIO()
        with (
            patch.object(_cli_reg, "_account_home", return_value=self.home),
            patch.object(connect, "_account_home", return_value=self.home),
            patch.object(connect, "load_managed_provider_config_with_digest", side_effect=_load_from_scratch),
        ):
            rc = connect.status_report(stream=out, runtime_parent=self.runtime)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("personal: not connected", out.getvalue())

        owner = Mock(consent=Mock(return_value=False))
        with (
            patch.object(connect, "load_managed_provider_config_with_digest", side_effect=_load_from_scratch),
            patch.object(connect, "_attended_owner", return_value=nullcontext(owner)),
            patch.object(connect, "_preflight"),
            patch.object(connect, "_artifacts", return_value=nullcontext(1)),
            patch.object(connect, "verify_standalone_source"),
            self.assertRaisesRegex(connect.ConnectError, "cancelled"),
        ):
            connect.connect_for("personal")
        owner.consent.assert_called_once_with("personal")

        cfg_file.write_text(selected_toml, encoding="utf-8")
        cfg_file.chmod(0o600)
        with (
            patch.object(_cli_reg, "_account_home", return_value=self.home),
            patch.object(connect, "_account_home", return_value=self.home),
            patch.object(connect, "load_managed_provider_config_with_digest", side_effect=_load_from_scratch),
            self.assertRaises(_cli_provider_config.ProviderConfigError) as st_err,
        ):
            connect.status_report(stream=_cli_io.StringIO(), runtime_parent=self.runtime)
        self.assertEqual(st_err.exception.code, "named_profile_set_unavailable")

        with (
            patch.object(connect, "load_managed_provider_config_with_digest", side_effect=_load_from_scratch),
            self.assertRaises(_cli_provider_config.ProviderConfigError) as cn_err,
        ):
            connect.connect_for("personal")
        self.assertEqual(cn_err.exception.code, "named_profile_set_unavailable")

    def test_refresh_cli_dispatch_session_lock_consent_and_status_v2_hint(self):
        from oc_google import cli_entry, registration as _reg
        from oc_google.metadata_workflow import BoundGoogleCatalog
        from oc_providers.config import ProviderConfig
        from oc_providers.contracts import ProviderInstanceSpec

        # 1. cli_entry refresh dispatch & validation.
        with patch.object(connect, "refresh_for", return_value=0) as mock_refresh:
            self.assertEqual(cli_entry._dispatch(connect, "refresh", ["personal"], _cli_io.StringIO(), _cli_io.StringIO()), 0)
        mock_refresh.assert_called_once_with("personal")
        self.assertEqual(cli_entry._dispatch(connect, "refresh", [], _cli_io.StringIO(), _cli_io.StringIO()), 2)
        self.assertEqual(cli_entry._dispatch(connect, "refresh", ["personal", "extra"], _cli_io.StringIO(), _cli_io.StringIO()), 2)
        with self.assertRaisesRegex(connect.ConnectError, "Invalid Google registration label"):
            cli_entry._dispatch(connect, "refresh", ["BAD_LABEL"], _cli_io.StringIO(), _cli_io.StringIO())

        # 2. _validate_refresh_preflight & refresh_for edge cases.
        with self.assertRaisesRegex(connect.ConnectError, "Invalid Google registration label"):
            connect.refresh_for("BAD_LABEL")

        cfg = ProviderConfig(
            instances=(ProviderInstanceSpec(kind="google", label="personal", enabled=True, auth_mode="subscription"),),
            provider_defaults={},
            launch=None,
        )
        empty_cfg = ProviderConfig(instances=(), provider_defaults={}, launch=None)
        with (
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(empty_cfg, "d")),
            self.assertRaisesRegex(connect.ConnectError, "Enable the Google subscription"),
        ):
            connect.refresh_for("personal")

        key = "e" * 64
        digest = connect.pinned_build_digest()
        ready_st = _reg.RegistrationStatus("personal", "r" * 32, "g" * 32, _reg.Phase.COLD_RETIREMENT_OBSERVED, digest, key)
        for bad_st, expected_msg in (
            (None, "not connected"),
            (_reg.RegistrationStatus("personal", "r" * 32, "g" * 32, _reg.Phase.PENDING, digest, key), "incomplete"),
            (_reg.RegistrationStatus("personal", "r" * 32, "g" * 32, _reg.Phase.COLD_RETIREMENT_OBSERVED, digest, None), "missing its shared account hold key"),
            (_reg.RegistrationStatus("personal", "r" * 32, "g" * 32, _reg.Phase.COLD_RETIREMENT_OBSERVED, "0" * 64, key), "build digest does not match"),
        ):
            with (
                patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
                patch.object(_reg.RegistrationJournal, "status", return_value=bad_st),
                self.assertRaisesRegex(connect.ConnectError, expected_msg),
            ):
                connect.refresh_for("personal")

        # Held account or busy/unavailable hold store refused before refresh.
        from oc_providers.ordinary_holds import OrdinaryHoldLockBusyError

        with (
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(_reg.RegistrationJournal, "status", return_value=ready_st),
            patch.object(
                connect, "_make_google_hold_store",
                return_value=Mock(inspect_account=Mock(side_effect=OrdinaryHoldLockBusyError("busy", "locked"))),
            ),
            self.assertRaisesRegex(connect.ConnectError, "busy or unavailable"),
        ):
            connect.refresh_for("personal")
        with (
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(_reg.RegistrationJournal, "status", return_value=ready_st),
            patch.object(
                connect, "_make_google_hold_store",
                return_value=Mock(inspect_account=Mock(return_value=SimpleNamespace(held=True, reason="overage_hold"))),
            ),
            self.assertRaisesRegex(connect.ConnectError, "is held"),
        ):
            connect.refresh_for("personal")

        # Active slot LOCK_SH causes refresh_for and disconnect_for to refuse with AccountSessionBusy -> ConnectError!
        cur_cat = _reg.HistoricalGoogleCatalog(models=("gemini-2.5-flash",), version=2)
        owner = Mock(
            fence=RLock(),
            deadline=time.monotonic() + 60,
            authorized=Mock(return_value=True),
            confirm_prompt=Mock(return_value=True),
            write_once=Mock(),
        )
        with (
            patch.object(_reg, "_account_home", return_value=self.home),
            patch.object(connect, "_account_home", return_value=self.home),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(_reg.RegistrationJournal, "status", return_value=ready_st),
            patch.object(_reg.RegistrationJournal, "peek_disconnect_hold_key", return_value=key),
            patch.object(_reg.RegistrationJournal, "read_historical_catalog", return_value=cur_cat),
            patch.object(connect, "_make_google_hold_store", return_value=Mock(inspect_account=Mock(return_value=SimpleNamespace(held=False)))),
            patch.object(connect, "_attended_owner", return_value=nullcontext(owner)),
            patch.object(connect, "_preflight"),
            _reg.google_account_session_lock(key, shared=True),
        ):
            with self.assertRaisesRegex(connect.ConnectError, "currently in use"):
                connect.refresh_for("personal")
            with self.assertRaisesRegex(connect.ConnectError, "currently in use"):
                connect.disconnect_for("personal", runtime_parent=self.runtime)

        # Consent decline cancels cleanly; consent accept runs refresh_metadata and writes count.
        owner_no = Mock(
            fence=RLock(),
            deadline=time.monotonic() + 60,
            authorized=Mock(return_value=True),
            confirm_prompt=Mock(return_value=False),
            write_once=Mock(),
        )
        with (
            patch.object(_reg, "_account_home", return_value=self.home),
            patch.object(connect, "_account_home", return_value=self.home),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(_reg.RegistrationJournal, "status", return_value=ready_st),
            patch.object(_reg.RegistrationJournal, "read_historical_catalog", return_value=cur_cat),
            patch.object(connect, "_make_google_hold_store", return_value=Mock(inspect_account=Mock(return_value=SimpleNamespace(held=False)))),
            patch.object(connect, "_attended_owner", return_value=nullcontext(owner_no)),
            patch.object(connect, "_preflight"),
            patch.object(connect, "_artifacts", return_value=nullcontext(1)),
            patch.object(connect, "verify_standalone_source"),
            self.assertRaisesRegex(connect.ConnectError, "cancelled"),
        ):
            connect.refresh_for("personal")
        self.assertIn("Refresh", owner_no.confirm_prompt.call_args.args[0])

        bound = BoundGoogleCatalog("google/personal", "r" * 32, "g" * 32, digest, ("gemini-2.5-pro", "gemini-2.5-flash"))
        with (
            patch.object(_reg, "_account_home", return_value=self.home),
            patch.object(connect, "_account_home", return_value=self.home),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(_reg.RegistrationJournal, "status", return_value=ready_st),
            patch.object(_reg.RegistrationJournal, "read_historical_catalog", return_value=cur_cat),
            patch.object(connect, "_make_google_hold_store", return_value=Mock(inspect_account=Mock(return_value=SimpleNamespace(held=False)))),
            patch.object(connect, "_attended_owner", return_value=nullcontext(owner)),
            patch.object(connect, "_preflight"),
            patch.object(connect, "_artifacts", return_value=nullcontext(1)),
            patch.object(connect, "verify_standalone_source"),
            patch.object(connect, "_private_runtime", return_value=nullcontext(SimpleNamespace())),
            patch.object(connect, "_prepare_runtime", return_value=SimpleNamespace()),
            patch.object(connect, "refresh_metadata", return_value=bound) as mock_rm,
        ):
            self.assertEqual(connect.refresh_for("personal"), 0)
        mock_rm.assert_called_once()
        self.assertIn("2 eligible Gemini model(s)", owner.write_once.call_args.args[0])

        # status_report prints v2 legacy hint and truncation hint cleanly.
        inv = _reg.LabelInventory(valid=("personal",), unsafe_positions=(), resumable_disconnects=())
        buf_v2 = _cli_io.StringIO()
        with (
            patch.object(_reg.RegistrationJournal, "list_labels", return_value=inv),
            patch.object(_reg.RegistrationJournal, "scan_orphan_profiles", return_value=_reg.OrphanProfileReport((), ())),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(_reg.RegistrationJournal, "status", return_value=ready_st),
            patch.object(_reg.RegistrationJournal, "read_historical_catalog", return_value=cur_cat),
            patch.object(connect, "_make_google_hold_store", return_value=Mock(inspect_account=Mock(return_value=SimpleNamespace(held=False)))),
        ):
            self.assertEqual(connect.status_report(stream=buf_v2, runtime_parent=self.runtime), 0)
        self.assertIn("legacy 1-model receipt; run 'oc-sandbox google refresh personal'", buf_v2.getvalue())

        trunc_cat = _reg.HistoricalGoogleCatalog(models=("gemini-2.5-pro",), version=3, truncated=True)
        buf_tr = _cli_io.StringIO()
        with (
            patch.object(_reg.RegistrationJournal, "list_labels", return_value=inv),
            patch.object(_reg.RegistrationJournal, "scan_orphan_profiles", return_value=_reg.OrphanProfileReport((), ())),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(_reg.RegistrationJournal, "status", return_value=ready_st),
            patch.object(_reg.RegistrationJournal, "read_historical_catalog", return_value=trunc_cat),
            patch.object(connect, "_make_google_hold_store", return_value=Mock(inspect_account=Mock(return_value=SimpleNamespace(held=False)))),
        ):
            self.assertEqual(connect.status_report(stream=buf_tr, runtime_parent=self.runtime), 0)
        self.assertIn("truncated to 64 models", buf_tr.getvalue())
        self.assertNotIn("legacy 1-model receipt", buf_tr.getvalue())

    def test_r2_refresh_and_disconnect_post_lock_toctou_and_crashed_refresh_custody(self):
        from oc_google import registration as _reg
        from oc_providers.config import ProviderConfig
        from oc_providers.contracts import ProviderInstanceSpec

        cfg = ProviderConfig(
            instances=(ProviderInstanceSpec(kind="google", label="personal", enabled=True, auth_mode="subscription"),),
            provider_defaults={},
            launch=None,
        )
        key = "d" * 64
        digest = connect.pinned_build_digest()
        ready_st = _reg.RegistrationStatus("personal", "r" * 32, "g" * 32, _reg.Phase.COLD_RETIREMENT_OBSERVED, digest, key)
        swapped_st = _reg.RegistrationStatus("personal", "r" * 32, "g" * 32, _reg.Phase.COLD_RETIREMENT_OBSERVED, digest, "e" * 64)
        owner = Mock(
            fence=RLock(),
            deadline=time.monotonic() + 60,
            authorized=Mock(return_value=True),
            confirm_prompt=Mock(return_value=True),
            write_once=Mock(),
        )

        # 1. Ordinary hold latched BETWEEN preflight and LOCK_EX acquisition -> refresh refuses under LOCK_EX!
        hold_calls = [SimpleNamespace(held=False), SimpleNamespace(held=True, reason="overage_hold")]
        with (
            patch.object(_reg, "_account_home", return_value=self.home),
            patch.object(connect, "_account_home", return_value=self.home),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(_reg.RegistrationJournal, "status", return_value=ready_st),
            patch.object(connect, "_make_google_hold_store", return_value=Mock(inspect_account=Mock(side_effect=hold_calls))),
            patch.object(connect, "_attended_owner", return_value=nullcontext(owner)),
            patch.object(connect, "_preflight"),
            self.assertRaisesRegex(connect.ConnectError, "is held"),
        ):
            connect.refresh_for("personal")
        owner.confirm_prompt.assert_not_called()

        # 2. Registration account_hold_key changed BETWEEN preflight and LOCK_EX -> refresh refuses under LOCK_EX!
        with (
            patch.object(_reg, "_account_home", return_value=self.home),
            patch.object(connect, "_account_home", return_value=self.home),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(_reg.RegistrationJournal, "status", side_effect=[ready_st, swapped_st]),
            patch.object(connect, "_make_google_hold_store", return_value=Mock(inspect_account=Mock(return_value=SimpleNamespace(held=False)))),
            patch.object(connect, "_attended_owner", return_value=nullcontext(owner)),
            patch.object(connect, "_preflight"),
            self.assertRaisesRegex(connect.ConnectError, "changed before catalog refresh"),
        ):
            connect.refresh_for("personal")
        owner.confirm_prompt.assert_not_called()

        # 3. Crashed refresh leaving refresh-custody.json on a real on-disk registration:
        #    status() raises RegistrationUnavailable, yet disconnect_for STILL acquires LOCK_EX on account_hold_key
        #    (refusing while another slot holds LOCK_SH) and succeeds once LOCK_SH is released!
        reg_info = _cli_fake_reg(self.home, "crashedref", phase=_reg.Phase.COLD_RETIREMENT_OBSERVED)
        rec_path = reg_info["reg_dir"] / "registration.json"
        rec_data = json.loads(rec_path.read_text(encoding="ascii"))
        rec_data["account_hold_key"] = key
        rec_data["version"] = 2
        rec_data["enrollment_metadata_spent"] = 3
        rec_data["cold_metadata_spent"] = 4
        rec_data["historical_catalog_models"] = ["gemini-2.5-flash"]
        rec_path.write_text(json.dumps(rec_data, sort_keys=True, separators=(",", ":")) + "\n", encoding="ascii")
        rec_path.chmod(0o600)
        unit = f"oc-google-acp-{_cli_secrets.token_hex(12)}.service"
        _cli_write_json(reg_info["reg_dir"], "refresh-custody.json", {"unit": unit})

        with (
            patch.object(_reg, "_account_home", return_value=self.home),
            patch.object(connect, "_account_home", return_value=self.home),
        ):
            with self.assertRaisesRegex(_reg.RegistrationUnavailable, "refresh did not finish cleanly"):
                _reg.RegistrationJournal("crashedref").status()

            # Contended slot lock (RegistrationBusy) is NOT swallowed by disconnect_for!
            fd = os.open(reg_info["lock_path"], os.O_RDWR)
            try:
                _cli_fcntl.flock(fd, _cli_fcntl.LOCK_EX | _cli_fcntl.LOCK_NB)
                with (
                    patch.object(_reg, "_LOCK_TIME", 0.05),
                    patch.object(connect, "_attended_owner", return_value=nullcontext(owner)),
                    self.assertRaises(_reg.RegistrationBusy),
                ):
                    connect.disconnect_for("crashedref", runtime_parent=self.runtime)
            finally:
                os.close(fd)

            # While another slot holds LOCK_SH on account_hold_key, disconnect_for refuses with ConnectError!
            with (
                patch.object(connect, "_attended_owner", return_value=nullcontext(owner)),
                _reg.google_account_session_lock(key, shared=True),
                self.assertRaisesRegex(connect.ConnectError, "currently in use"),
            ):
                connect.disconnect_for("crashedref", runtime_parent=self.runtime)

            # Once LOCK_SH is released, disconnect_for inspects refresh-custody.json unit and cleans up cleanly!
            with (
                patch.object(connect, "_attended_owner", return_value=nullcontext(owner)),
                patch.object(connect, "_check_unit_inactive") as mock_unit,
            ):
                self.assertEqual(connect.disconnect_for("crashedref", runtime_parent=self.runtime), 0)
            mock_unit.assert_called_once_with(unit)
            self.assertFalse(reg_info["reg_dir"].exists())

        # 4. Real on-disk legacy v2 registration WITH cold-custody.json & cold-invocation.json reports ready + v2 hint!
        v2_info = _cli_fake_reg(self.home, "legacyv2", phase=_reg.Phase.COLD_RETIREMENT_OBSERVED)
        v2_rec_path = v2_info["reg_dir"] / "registration.json"
        v2_data = json.loads(v2_rec_path.read_text(encoding="ascii"))
        v2_data["enrollment"]["build_digest"] = digest
        v2_data["account_hold_key"] = key
        v2_data["version"] = 2
        v2_data["enrollment_metadata_spent"] = 3
        v2_data["cold_metadata_spent"] = 4
        v2_data["historical_catalog_models"] = ["gemini-2.5-flash"]
        v2_rec_path.write_text(json.dumps(v2_data, sort_keys=True, separators=(",", ":")) + "\n", encoding="ascii")
        v2_rec_path.chmod(0o600)
        _cli_write_json(v2_info["reg_dir"], "cold-custody.json", {"unit": unit})
        _cli_write_json(v2_info["reg_dir"], "cold-invocation.json", {"unit": unit, "invocation": "1" * 32})
        buf_real_v2 = _cli_io.StringIO()
        with (
            patch.object(_reg, "_account_home", return_value=self.home),
            patch.object(connect, "_account_home", return_value=self.home),
            patch.object(connect, "load_managed_provider_config_with_digest", return_value=(cfg, "d")),
            patch.object(connect, "_make_google_hold_store", return_value=Mock(inspect_account=Mock(return_value=SimpleNamespace(held=False)))),
        ):
            self.assertEqual(connect.status_report(stream=buf_real_v2, runtime_parent=self.runtime), 0)
        self.assertIn("legacyv2: ready", buf_real_v2.getvalue())
        self.assertIn("legacy 1-model receipt; run 'oc-sandbox google refresh legacyv2'", buf_real_v2.getvalue())
