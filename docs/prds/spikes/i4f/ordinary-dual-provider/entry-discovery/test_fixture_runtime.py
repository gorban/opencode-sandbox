"""Exercise the staged causal and retirement checks without starting a fixture."""

from contextlib import ExitStack
from dataclasses import replace
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import socket
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import fixture_client
import fixture_controller
import fixture_loan
import fixture_outside
import fixture_package
from fixture_admission import collect_discovery
from fixture_case import FixtureRefused
from fixture_peer import HeldFixtureClient, fd_layout, status_fields
from fixture_protocol import MAX_CASE_NS, decode_release, make_case
from oc_providers.catalog import DiscoveryBilling
from oc_providers.ordinary_discovery_config import _encode_config
from tests import test_openai_session_admission as existing_admission


def _cutoff():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) + 2_000_000_000


class DescriptorTests(unittest.TestCase):
    def test_status_fields_keep_the_last_value_and_remaining_colons(self):
        self.assertEqual(status_fields("ignored\nName:\tfirst\nName:\tsecond:held\n"), {"Name": "\tsecond:held"})

    def test_self_scan_excludes_both_directory_descriptors(self):
        reader, writer = os.pipe2(os.O_CLOEXEC)
        try:
            expected = fd_layout()
            self.assertIn(reader, expected)
            self.assertIn(writer, expected)
            detached = os.dup(reader)
            try:
                self.assertEqual(fd_layout(), expected | {detached})
            finally:
                os.close(detached)
            self.assertEqual(fd_layout(), expected)
            self.assertTrue(all(os.fstat(descriptor) for descriptor in expected))
        finally:
            os.close(reader)
            os.close(writer)

    def test_bridge_measures_initial_environment_and_null_stdio(self):
        null = os.stat("/dev/null")
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right:
            identity = os.fstat(left.fileno())
            metadata = {0: null, 1: null, 2: null, fixture_client.CLIENT_FD: identity}
            observed = SimpleNamespace(
                stat=Mock(return_value=null), fstat=metadata.__getitem__, makedev=os.makedev,
                path=os.path, environ={"LC_CTYPE": "C.UTF-8"},
            )
            with patch.object(fixture_client, "os", observed), patch.object(
                fixture_client, "fd_layout", return_value=set(metadata),
            ), patch.object(
                fixture_client, "open", side_effect=lambda path, mode: BytesIO(b""), create=True,
            ) as opened:
                expected = identity.st_dev, identity.st_ino
                self.assertEqual(fixture_client._require_fd(SimpleNamespace(cutoff_ns=_cutoff())), expected)
                opened.assert_called_once_with("/proc/self/environ", "rb")
                metadata[2] = identity
                bound = SimpleNamespace(cutoff_ns=_cutoff())
                with self.assertRaises(FixtureRefused):
                    fixture_client._require_fd(bound)
                metadata[2] = null
                opened.side_effect = lambda path, mode: BytesIO(b"ambient=forbidden")
                bound = SimpleNamespace(cutoff_ns=_cutoff())
                with self.assertRaises(FixtureRefused):
                    fixture_client._require_fd(bound)

    def test_peer_retirement_refuses_output_without_unbounded_read(self):
        process = Mock()
        process.wait.return_value = 76
        with ExitStack() as ports:
            descriptors = [os.pipe2(os.O_CLOEXEC) for _ in range(2)]
            for read, write in descriptors:
                ports.callback(os.close, read)
                try:
                    if read == descriptors[1][0]:
                        os.write(write, b"unexpected")
                finally:
                    os.close(write)
            process.stdout.fileno.return_value = descriptors[0][0]
            process.stderr.fileno.return_value = descriptors[1][0]
            peer = HeldFixtureClient(process, 60, (1, 2), _cutoff())
            with patch.object(peer, "resume"), patch("fixture_peer.poll_now", return_value=[(60, 1)]):
                with self.assertRaises(FixtureRefused):
                    peer.finish()
            process.communicate.assert_not_called()


class ReleaseTests(unittest.TestCase):
    def release(self, fault=None):
        names = ("user", "pid", "mnt", "net")
        outside = tuple(zip(names, range(10, 14), strict=True))
        inside = tuple(zip(names, range(20, 24), strict=True))
        operations = []
        sent = []
        cutoff = _cutoff()

        def mark(event, response=None):
            def record(*args, **kwargs):
                operations.append(event)
                return response
            return record

        def root(*args, installed):
            operations.append(("root", installed))
            return outside if fault == "root" and not installed else inside

        def capabilities(status):
            operations.append("privileges")
            if fault == "privileges":
                raise FixtureRefused()

        def send(gate, raw, deadline):
            sent.append(raw)
            operations.append("send")

        with ExitStack() as controls:
            for name, effect in (
                ("_namespaces", lambda path: outside if path == Path("/proc/self") else inside),
                ("_readiness", lambda r, pd, stage, end: operations.append(stage)),
                ("_require_held", mark("held", "trusted status")),
                ("_map_child", mark("mapped")),
                ("_require_network_empty", mark("no network")),
                ("_require_root", root),
                ("require_restricted_status", capabilities),
                ("_send", send),
            ):
                controls.enter_context(patch.object(fixture_outside, name, side_effect=effect))
            controls.enter_context(patch.object(fixture_outside.os, "fstat", return_value=SimpleNamespace(st_dev=2, st_ino=3)))
            args = (3, 41, 4, 5, 6, 7, 8, "full", "fixture-attempt", cutoff)
            if fault:
                with self.assertRaises(FixtureRefused):
                    fixture_outside._release(*args)
            else:
                fixture_outside._release(*args)
        return operations, sent

    def test_both_mount_phases_and_capability_retirement_precede_final_release(self):
        operations, sent = self.release()
        self.assertEqual(operations, [
            b"H", "held", "mapped", "no network", "send",
            b"P", "held", ("root", False), "no network", "send",
            b"C", "held", "privileges", ("root", True), "no network", "send",
        ])
        self.assertEqual(sent[:2], [b"R", b"M"])
        inputs, pins, _, status = decode_release(sent[-1])
        self.assertEqual(inputs.expected.attempt, "fixture-attempt")
        self.assertEqual((pins.libexec_device, pins.libexec_inode, status), (2, 3, 0))

    def test_failed_skeleton_and_failed_privilege_retirement_withhold_the_next_byte(self):
        self.assertEqual(self.release("root")[1], [b"R"])
        self.assertEqual(self.release("privileges")[1], [b"R", b"M"])


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.package = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.deadline = _cutoff()
        self.call = ("full", "fixture-attempt", self.deadline)
        _, bootstrap, _ = make_case(*self.call)
        for relative in ("root", "root/fixture", "root/fixture/client-source"):
            (self.package / relative).mkdir(mode=0o700)
        self.boot = self.package / "root/fixture/client-intent.json"
        self.boot.write_bytes(bootstrap)
        self.boot.chmod(0o400)
        native = self.package / "bootstrap.so"
        native.write_bytes(b"reviewed native bytes for the stand-in")
        native.chmod(0o400)
        manifest = [1, [
            ["bootstrap.so", 0o400, hashlib.sha256(native.read_bytes()).hexdigest()],
            ["root", 0o700, None],
            ["root/fixture", 0o700, None],
            ["root/fixture/client-source", 0o700, None],
        ]]
        raw = json.dumps(manifest, separators=(",", ":")).encode("ascii")
        self.pin = hashlib.sha256(raw).hexdigest()
        declared = self.package / "manifest.json"
        declared.write_bytes(raw)
        declared.chmod(0o400)
        self.runner = self.enterContext(patch.object(fixture_package, "run_prepared_case"))

    def test_exact_bytes_and_descriptors_pass_to_runner(self):
        def checked(*, native, root, libexec, **request):
            self.assertTrue(os.path.samestat(os.fstat(root), (self.package / "root").stat()))
            self.assertTrue(os.path.samestat(os.fstat(libexec), (self.package / "root/fixture/client-source").stat()))
            self.assertEqual(os.pread(native, 200, 0), b"reviewed native bytes for the stand-in")
            self.assertEqual(tuple(request.values()), self.call)
            return "passed"
        self.runner.side_effect = checked
        self.assertEqual(fixture_package.run_owned_package(self.package, self.pin, *self.call), "passed")
        self.runner.assert_called_once()

    def test_missing_or_substituted_bootstrap_cannot_reach_runner(self):
        self.boot.unlink()
        with self.assertRaises(FixtureRefused):
            fixture_package.run_owned_package(self.package, self.pin, *self.call)
        self.boot.symlink_to(self.package / "manifest.json")
        with self.assertRaises(FixtureRefused):
            fixture_package.run_owned_package(self.package, self.pin, *self.call)
        self.runner.assert_not_called()

    def test_pin_extra_and_modified_file_cannot_reach_runner(self):
        with self.assertRaises(FixtureRefused):
            fixture_package.run_owned_package(self.package, "0" * 64, *self.call)
        extra = self.package / "root/fixture/client-source/unreviewed"
        extra.write_bytes(b"ambient")
        with self.assertRaises(FixtureRefused):
            fixture_package.run_owned_package(self.package, self.pin, *self.call)
        extra.unlink()
        native = self.package / "bootstrap.so"
        native.chmod(0o600)
        native.write_bytes(b"changed")
        native.chmod(0o400)
        with self.assertRaises(FixtureRefused):
            fixture_package.run_owned_package(self.package, self.pin, *self.call)
        self.runner.assert_not_called()

    def test_expired_and_unbounded_case_deadlines_refuse_before_package_open(self):
        with patch("fixture_protocol.time.clock_gettime_ns", return_value=100), patch.object(
            fixture_package.os, "open",
        ) as open_package:
            for cutoff in (1, 100, MAX_CASE_NS + 101):
                with self.assertRaises(FixtureRefused):
                    fixture_package.run_owned_package(self.package, self.pin, *self.call[:2], cutoff)
        open_package.assert_not_called()
        self.runner.assert_not_called()


class LoanTests(unittest.TestCase):
    def test_child_setup_control_exception_exits_without_unwinding_into_controller(self):
        for interrupted in (KeyboardInterrupt(), SystemExit(72)):
            with self.subTest(interruption=type(interrupted).__name__):
                exit_signal = SystemExit(81)
                with patch.object(fixture_loan, "fd_layout", side_effect=interrupted), patch.object(
                    fixture_loan, "AdmissionChannel",
                ) as channel, patch.object(fixture_loan.os, "_exit", side_effect=exit_signal) as child_exit:
                    with self.assertRaises(SystemExit) as caught:
                        fixture_loan._child(None, 80, 3, 4, 5)
                self.assertIs(caught.exception, exit_signal)
                child_exit.assert_called_once_with(1)
                channel.assert_not_called()

    def test_callback_failure_revokes_before_returning_any_result(self):
        with existing_admission.make_channel() as (channel, _, _), patch(
            "fixture_admission.HeldOrdinaryReservation",
        ) as reservation, patch("fixture_admission.ReservationOrdinaryAdmissionOwner") as owner:
            owner.return_value.run.side_effect = FixtureRefused()
            with self.assertRaises(FixtureRefused):
                collect_discovery(None, channel, controller_pid=os.getppid())
            reservation.return_value.revoke.assert_called_once_with()

    def test_read_loss_closes_admission_writer_before_owned_retirement(self):
        case = Mock()
        writes = []
        pidfd, hold = os.pipe2(os.O_CLOEXEC)
        self.addCleanup(os.close, hold)

        def recorded(fd, frame):
            writes.append(fd)
            return len(frame)

        def reap(pid, observed):
            case.invalidate.assert_called_once_with()
            self.assertEqual((pid, observed), (80, pidfd))
            with self.assertRaises(OSError):
                os.fstat(writes[0])

        with ExitStack() as calls:
            for name, result in (("getpid", 1), ("fork", 80), ("pidfd_open", pidfd)):
                calls.enter_context(patch.object(fixture_loan.os, name, return_value=result))
            calls.enter_context(patch.object(fixture_loan.os, "write", side_effect=recorded))
            calls.enter_context(patch.object(fixture_loan, "live_and_empty", return_value=True))
            calls.enter_context(patch.object(fixture_loan, "_read_display", side_effect=FixtureRefused()))
            retirement = calls.enter_context(patch.object(fixture_loan, "_reap_failure", side_effect=reap))
            cutoff = _cutoff()
            with self.assertRaises(FixtureRefused):
                fixture_loan.run_loan(None, {"instance": "default"}, case=case, endpoint=None,
                                      peer_pidfd=90, cutoff_ns=cutoff)
        retirement.assert_called_once_with(80, pidfd)

    def test_cleanup_false_is_not_silently_discarded(self):
        fixture = fixture_controller._ProtectedFixture()
        fixture.addCleanup(lambda: False)
        self.assertFalse(fixture.doCleanups())

    def _collect(self, name):
        inputs, _, _ = make_case(name, "fixture-attempt", _cutoff())
        source = fixture_controller._ProtectedFixture()
        try:
            binding, intent = fixture_controller._binding(source, inputs.expected, inputs.approved_argv)
            with existing_admission.make_channel() as (channel, send, _):
                existing_admission.send_frame(send, intent)
                return inputs, collect_discovery(binding, channel, controller_pid=os.getppid())
        finally:
            self.assertTrue(source.doCleanups())

    def test_exact_full_mini_and_scope_results_from_real_admission(self):
        for name in ("full", "mini", "scoped"):
            with self.subTest(name=name):
                inputs, result = self._collect(name)
                fixture_controller._assert_result(result, inputs)

    def test_result_refuses_additional_model_in_catalog_and_config(self):
        inputs, result = self._collect("scoped")
        row, = result.catalog.rows
        extra = replace(row, target=replace(row.target, model="extra-model"), display_label="extra-model - personal")
        catalog = replace(result.catalog, rows=(row, extra))
        altered = replace(result, catalog=catalog, config_bytes=_encode_config(catalog))
        with self.assertRaises(FixtureRefused):
            fixture_controller._assert_result(altered, inputs)

    def test_result_refuses_changed_catalog_billing_with_identical_config(self):
        inputs, result = self._collect("scoped")
        row, = result.catalog.rows
        catalog = replace(result.catalog, rows=(replace(row, credit=DiscoveryBilling.KNOWN_CHARGE),))
        self.assertEqual(_encode_config(catalog), result.config_bytes)
        with self.assertRaises(FixtureRefused):
            fixture_controller._assert_result(replace(result, catalog=catalog), inputs)
