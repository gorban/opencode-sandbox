"""Verify cross-process retirement using the relay's worker-socket fence."""

from contextlib import contextmanager
from dataclasses import replace
import os
from pathlib import Path
import pwd
import socket
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import mock_open, patch

from oc_openai.connection import Connection, ConnectionError
from oc_openai import connection_job, live
from oc_openai.connection_job import PhysicalHost, WorkerLease
from oc_openai.managed.runtime import JobRuntimeError
from oc_openai.managed.relay import Lease, deliver, grant_record, take_fence
from oc_orchestrator.runtime import configure_host_mode, get_host_mode
from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier


_DISCONNECT = """
import os
from pathlib import Path
import sys
from oc_openai.connection import Connection, ConnectionError
from oc_openai.connection_job import PhysicalHost
from test_openai_connection import FixtureTransport

connection = Connection(Path(sys.argv[1]), transport=FixtureTransport(),
                        host_probe=lambda: PhysicalHost(sys.argv[3], sys.argv[4]))
if sys.argv[2] == "crash":
    original = connection._store.write
    def crash_before_commit(directory, record):
        if "retiring" in record and "worker_retiring" not in record:
            os._exit(91)
        original(directory, record)
    connection._store.write = crash_before_commit
try:
    print(connection.disconnect())
except ConnectionError as error:
    print(error.code)
"""

_HOST = PhysicalHost("b" * 64, "5c8257d9-c0a9-4e1d-ad25-63259528c1cf")
_OTHER_BOOT = "0200edee-dfa1-4f4a-9aa7-d2d0fb91cd71"


class WorkerLeaseTests(unittest.TestCase):
    def setUp(self):
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-i4a-retire-", dir=home)))
        self.connection = Connection(self.state, browser=FixtureBrowser(),
                                     verifier=FixtureVerifier(), transport=FixtureTransport(),
                                     host_probe=lambda: _HOST)
        self.binding = self.connection.connect()
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-i4a-", dir="/tmp")))
        grant = root / "grant"
        grant.mkdir(mode=0o700)
        self.marker = grant / "state"
        self.lock = grant / "lock"
        lifetime_path = grant / "lifetime"
        for path in (self.marker, self.lock, lifetime_path):
            path.touch(mode=0o600)
        self.marker.write_bytes(b"pending\n")
        self.lifetime = self.enterContext(lifetime_path.open("rb"))
        take_fence(self.lifetime.fileno())
        self.job = SimpleNamespace(root=root, incarnation="inc_" + "a" * 32, generation=7)
        self.active = grant_record(self.job.incarnation, self.job.generation, True)
        self.terminal = grant_record(self.job.incarnation, self.job.generation, False)
        self.lease = Lease(grant, self.active, time.monotonic_ns() + 15 * 10**9)

    def disconnect(self, mode="normal"):
        root = Path(__file__).resolve().parents[1]
        return subprocess.run(
            [sys.executable, "-B", "-c", _DISCONNECT, str(self.state), mode, _HOST.machine, _HOST.boot],
            cwd=root, env={**os.environ, "PYTHONPATH": str(root / "tests")},
            capture_output=True, text=True, timeout=5,
        )

    @contextmanager
    def running(self):
        with self.connection.worker_lease(self.binding, self.job):
            with self.lease.fence():
                self.marker.write_bytes(self.active)
            yield

    def test_buffered_output_is_fenced_after_retirement(self):
        client, relay = socket.socketpair()
        with client, relay, self.running():
            client.settimeout(0.1)
            relay.setblocking(False)
            self.assertEqual(deliver(self.lease, relay, b"before"), len(b"before"))
            self.assertEqual(client.recv(12), b"before")
            result = self.disconnect()
            self.assertEqual((result.returncode, result.stdout.strip()), (0, "True"), result.stderr)
            self.assertEqual(self.marker.read_bytes(), self.terminal)
            self.assertEqual(deliver(self.lease, relay, b"buffered"), 0)
            with self.assertRaises(TimeoutError):
                client.recv(1)

    def test_incomplete_retirement_blocks_admission_and_allows_retry(self):
        with self.running():
            with self.lock.open("rb") as blocker:
                take_fence(blocker.fileno())
                result = self.disconnect()
                self.assertEqual((result.returncode, result.stdout.strip()), (0, "managed_retirement_incomplete"))
                self.assertEqual(self.marker.read_bytes(), self.active)
                with self.assertRaisesRegex(ConnectionError, "connection_retired"):
                    self.connection.require_active(self.binding)
            result = self.disconnect()
            self.assertEqual((result.returncode, result.stdout.strip()), (0, "True"), result.stderr)
            self.assertEqual(self.marker.read_bytes(), self.terminal)

    def test_crash_after_terminal_publication_keeps_retirement_recoverable(self):
        with self.running():
            crashed = self.disconnect("crash")
            self.assertEqual(crashed.returncode, 91, crashed.stderr)
            self.assertEqual(self.marker.read_bytes(), self.terminal)
        # The original owner may finish exact terminal cleanup before retry.
        with self.assertRaisesRegex(ConnectionError, "connection_retired"):
            self.connection.require_active(self.binding)
        result = self.disconnect()
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "True"), result.stderr)

    def test_old_boot_is_inert_after_tmpfs_loss(self):
        reference = WorkerLease.capture(self.job, _HOST)
        changed = replace(_HOST, boot=_OTHER_BOOT)
        replace(reference, root="oc-i4a-missing0").terminal(changed)

    def test_foreign_view_does_not_retire_live_original_relay(self):
        client, relay = socket.socketpair()
        with client, relay, self.running():
            foreign = Connection(self.state, transport=FixtureTransport(),
                                 host_probe=lambda: PhysicalHost("c" * 64, _OTHER_BOOT))
            with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                foreign.disconnect()
            with self.assertRaisesRegex(ConnectionError, "connection_retired"):
                self.connection.require_active(self.binding)
            self.assertEqual(self.marker.read_bytes(), self.active)
            relay.setblocking(False)
            self.assertEqual(deliver(self.lease, relay, b"origin"), 6)
            self.assertEqual(client.recv(6), b"origin")
            self.assertTrue(self.connection.disconnect())

    def test_rejects_lease_replacement_during_physical_probe(self):
        with self.running():
            def changed_during_probe():
                # This can take the store lock because the host probe holds none.
                with self.connection._store.locked() as directory:
                    state = self.connection._store.read(directory)
                    state["worker_lease"]["generation"] += 1
                    self.connection._store.write(directory, state)
                return replace(_HOST, boot=_OTHER_BOOT)

            replacement = Connection(self.state, transport=FixtureTransport(),
                                     host_probe=changed_during_probe)
            proof = replacement.physical_host_for_retirement()
            with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                replacement.begin_disconnect(physical_host=proof)
            self.assertEqual(self.marker.read_bytes(), self.active)

    def test_physical_host_proof_requires_current_boot_agreement(self):
        machine = b"a" * 32
        with (patch("oc_openai.connection_job.check_devbox"),
              patch("oc_openai.connection_job._boot", return_value=_OTHER_BOOT),
              patch("oc_openai.connection_job.host_output") as host):
            host.return_value = machine + b"\n" + _HOST.boot.encode("ascii") + b"\n"
            self.assertIsNone(PhysicalHost.observe())
            host.return_value = machine + b"\n" + _OTHER_BOOT.encode("ascii") + b"\n"
            proof = PhysicalHost.observe()
            self.assertEqual(proof.boot, _OTHER_BOOT)
            self.assertNotEqual(proof.machine, machine.decode("ascii"))
            self.assertEqual(proof, PhysicalHost.observe())
            host.assert_called_with(
                "python3", "-IBS", "-c", connection_job._HOST_ID_READER,
                "/etc/machine-id", "/proc/sys/kernel/random/boot_id",
            )

    def test_missing_marker_is_not_proof_until_exact_owner_lifetime_is_gone(self):
        reference = WorkerLease.capture(self.job, _HOST)
        self.marker.unlink()
        with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
            reference.terminal(_HOST)
        self.lifetime.close()
        reference.terminal(_HOST)
        self.assertEqual(self.marker.read_bytes(), self.terminal)

    def test_a_physical_host_is_never_proven_from_partial_or_failed_evidence(self):
        boot = connection_job._boot()
        machine = b"a" * 32
        outputs = (
            machine + b"\n",
            b"0" * 32 + b"\n" + boot.encode("ascii") + b"\n",
            b"A" * 32 + b"\n" + boot.encode("ascii") + b"\n",
            machine + b"\n" + _OTHER_BOOT.encode("ascii") + b"\n",
        )
        with patch.object(connection_job, "check_devbox"), patch.object(connection_job, "host_output") as host:
            for output in outputs:
                with self.subTest(output=output):
                    host.return_value = output
                    self.assertIsNone(PhysicalHost.observe())
            host.return_value = machine + b"\n" + boot.encode("ascii") + b"\n"
            self.assertEqual(PhysicalHost.observe().boot, boot)
            host.side_effect = JobRuntimeError("bridge unavailable")
            self.assertIsNone(PhysicalHost.observe())
        with patch.object(connection_job, "check_devbox", side_effect=JobRuntimeError("not the devbox")):
            self.assertIsNone(PhysicalHost.observe())
        for value in (b"", b"not-a-boot-id", boot.upper().encode("ascii"), boot.encode("ascii")):
            with self.subTest(boot=value), patch.object(connection_job, "open", mock_open(read_data=value), create=True):
                with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                    connection_job._boot()

    def test_native_host_rejects_unsafe_tmp_and_nonhost_process_identity(self):
        self.addCleanup(configure_host_mode, get_host_mode())
        configure_host_mode("local")
        context = b"unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\x00"
        user_map = b"         0          0 4294967295\n"
        tmp_mode = stat.S_IFDIR | stat.S_ISVTX | 0o777
        boot = _HOST.boot
        cases = (
            {"uid": 0, "euid": 0},
            {"euid": 0},
            {"context": b"system_u:system_r:initrc_t:s0\n"},
            {"context": b"unconfined_u:unconfined_r:unconfined_t:s0\x00"},
            {"mapping": b"0 1000 1\n1 100000 65536\n"},
            {"marker": True},
            {"virtual": b"podman\n"},
            {"owner": 65534},
            {"mode": stat.S_IFDIR | 0o777},
            {"mode": stat.S_IFLNK | stat.S_ISVTX},
            {"mount": b"btrfs /\n"},
            {"mount": b"tmpfs /systemd-private-example/tmp\n"},
        )
        for overrides in ({}, *cases):
            with self.subTest(overrides=overrides):
                def fake_lstat(path):
                    if path == "/tmp":
                        return SimpleNamespace(
                            st_uid=overrides.get("owner", 0), st_mode=overrides.get("mode", tmp_mode),
                        )
                    if overrides.get("marker"):
                        return SimpleNamespace()
                    raise FileNotFoundError

                with (
                    patch.object(connection_job.os, "getuid", return_value=overrides.get("uid", 1000)),
                    patch.object(connection_job.os, "geteuid", return_value=overrides.get("euid", 1000)),
                    patch.object(connection_job.os, "lstat", side_effect=fake_lstat),
                    patch.object(connection_job, "open", create=True, side_effect=[
                        mock_open(read_data=overrides.get("context", context)).return_value,
                        mock_open(read_data=overrides.get("mapping", user_map)).return_value,
                    ]),
                    patch.object(connection_job, "_boot", return_value=boot),
                    patch.object(connection_job, "_read_native_machine_id", return_value=b"a" * 32 + b"\n"),
                    patch.object(connection_job, "_direct_host_command", side_effect=[
                        SimpleNamespace(
                            returncode=0 if "virtual" in overrides else 1,
                            stdout=overrides.get("virtual", b"none\n"), stderr=b"",
                        ),
                        SimpleNamespace(returncode=0, stdout=overrides.get("mount", b"tmpfs /\n"), stderr=b""),
                    ]),
                ):
                    proof = PhysicalHost.observe()
                self.assertEqual(proof is not None, not overrides)

    def test_native_refuses_linked_or_malformed_machine_id_and_changed_boot(self):
        self.addCleanup(configure_host_mode, get_host_mode())
        configure_host_mode("local")
        target = self.state / "synthetic-machine-id"
        link = self.state / "linked-machine-id"
        target.write_bytes(b"a" * 32 + b"\n")
        link.symlink_to(target)
        fake_file = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644)
        with (
            patch.object(connection_job, "_MACHINE_PATH", str(link)),
            patch.object(connection_job, "_check_direct_host"),
            patch.object(connection_job, "_boot", return_value=_HOST.boot),
        ):
            self.assertIsNone(PhysicalHost.observe())
        for raw in (b"", b"A" * 32 + b"\n", b"a" * 32, b"a" * 32 + b"\n\n",
                    b"0" * 32 + b"\n", b"uninitialized\n"):
            with self.subTest(raw=raw):
                target.write_bytes(raw)
                with (
                    patch.object(connection_job, "_MACHINE_PATH", str(target)),
                    patch.object(connection_job.os, "fstat", return_value=fake_file),
                    patch.object(connection_job, "_check_direct_host"),
                    patch.object(connection_job, "_boot", return_value=_HOST.boot),
                ):
                    self.assertIsNone(PhysicalHost.observe())
        with (
            patch.object(connection_job, "_check_direct_host"),
            patch.object(connection_job, "_read_native_machine_id", return_value=b"a" * 32 + b"\n"),
            patch.object(connection_job, "_boot", side_effect=[_HOST.boot, _OTHER_BOOT]),
        ):
            self.assertIsNone(PhysicalHost.observe())

    def test_failed_devbox_proof_never_uses_direct_host_path(self):
        self.addCleanup(configure_host_mode, get_host_mode())
        configure_host_mode("distrobox")
        with (
            patch.object(connection_job, "check_devbox", side_effect=JobRuntimeError("bridge unavailable")),
            patch.object(connection_job, "_check_direct_host") as direct,
        ):
            self.assertIsNone(PhysicalHost.observe())
        direct.assert_not_called()

    def test_direct_host_command_uses_a_fixed_executable_and_clean_environment(self):
        reply = subprocess.CompletedProcess([], 1, b"none\n", b"")
        with patch.object(connection_job.subprocess, "run", return_value=reply) as run:
            self.assertIs(connection_job._direct_host_command("systemd-detect-virt", "--container"), reply)
        run.assert_called_once_with(
            ["/usr/bin/systemd-detect-virt", "--container"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=4,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=False,
        )

    def test_native_machine_id_requires_root_regular_file_without_shared_write(self):
        machine = self.state / "machine-id"
        raw = b"a" * 32 + b"\n"
        machine.write_bytes(raw)
        for uid, mode, accepted in (
            (0, stat.S_IFREG | 0o644, True),
            (1000, stat.S_IFREG | 0o644, False),
            (0, stat.S_IFREG | 0o664, False),
            (0, stat.S_IFIFO | 0o644, False),
        ):
            with (
                self.subTest(uid=uid, mode=mode),
                patch.object(connection_job, "_MACHINE_PATH", str(machine)),
                patch.object(connection_job.os, "fstat", return_value=SimpleNamespace(st_uid=uid, st_mode=mode)),
            ):
                if accepted:
                    self.assertEqual(connection_job._read_native_machine_id(), raw)
                else:
                    with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                        connection_job._read_native_machine_id()

    def test_explicit_mode_reaches_backend_probe_without_a_host_bridge(self):
        with (
            patch.object(live, "_state_directory", return_value=self.state),
            patch.object(PhysicalHost, "observe", return_value=_HOST) as observe,
        ):
            backend = live.make_backend(host_mode="local")
            connection = backend._connection(self.state)
            self.assertIs(connection._host_probe(), _HOST)
        observe.assert_called_once_with("local")

    def test_unknown_explicit_host_mode_never_probes(self):
        with (
            patch.object(connection_job, "check_devbox") as devbox,
            patch.object(connection_job, "_check_direct_host") as direct,
        ):
            self.assertIsNone(PhysicalHost.observe("unknown"))
        devbox.assert_not_called()
        direct.assert_not_called()

    def test_a_lease_record_outside_its_exact_shape_is_refused(self):
        record = WorkerLease.capture(self.job, _HOST).record()
        self.assertEqual(WorkerLease.parse(record).record(), record)
        cases = (
            {**record, "extra": 1}, {k: v for k, v in record.items() if k != "boot"},
            {**record, "root": "oc-i4a-../tmp0"}, {**record, "incarnation": "inc_" + "A" * 32},
            {**record, "boot": "boot"}, {**record, "generation": 0}, {**record, "generation": 2**63},
            {**record, "generation": True}, {**record, "machine": "b" * 63}, {**record, "grant_ino": 0},
            {**record, "lifetime_dev": -1}, None,
        )
        for value in cases:
            with self.subTest(value=value):
                with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                    WorkerLease.parse(value)

    def test_capture_needs_a_physical_host_and_a_job_leaf_directly_under_tmp(self):
        cases = (
            (self.job, object()),
            (SimpleNamespace(**{**vars(self.job), "root": Path(self.state) / self.job.root.name}), _HOST),
            (SimpleNamespace(**{**vars(self.job), "root": self.job.root.parent / "oc-other-00000000"}), _HOST),
        )
        for job, host in cases:
            with self.subTest(root=job.root, host=host):
                with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                    WorkerLease.capture(job, host)

    def test_an_already_terminal_grant_is_left_untouched(self):
        lease = WorkerLease.capture(self.job, _HOST)
        self.marker.write_bytes(self.terminal)
        before = self.marker.stat()
        with patch.object(connection_job, "_publish") as publish:
            lease.terminal(_HOST)
            lease.confirm_terminal()
        publish.assert_not_called()
        self.assertEqual((self.marker.stat().st_ino, self.marker.read_bytes()), (before.st_ino, self.terminal))

    def test_a_terminal_publication_that_does_not_read_back_is_refused(self):
        lease = WorkerLease.capture(self.job, _HOST)
        with patch.object(connection_job, "_publish"):
            with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                lease.terminal(_HOST)
        self.assertEqual(self.marker.read_bytes(), b"pending\n")
        with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
            lease.confirm_terminal()

    def test_a_replaced_or_loosened_grant_is_never_retired(self):
        lease = WorkerLease.capture(self.job, _HOST)
        for field in ("grant_ino", "lock_ino", "lifetime_dev"):
            with self.subTest(field=field):
                changed = replace(lease, **{field: getattr(lease, field) + 1})
                for operation in (lambda: changed.terminal(_HOST), changed.confirm_terminal):
                    with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                        operation()
        for path, mode in ((self.lock, 0o644), (self.job.root, 0o750), (self.job.root / "grant", 0o701)):
            with self.subTest(path=path.name, mode=oct(mode)):
                original = path.stat().st_mode & 0o777
                path.chmod(mode)
                try:
                    with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                        lease.terminal(_HOST)
                finally:
                    path.chmod(original)
        linked = self.job.root / "lock-link"
        os.link(self.lock, linked)
        try:
            with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                lease.terminal(_HOST)
        finally:
            linked.unlink()
        self.assertEqual(self.marker.read_bytes(), b"pending\n")

    def test_a_shared_directory_that_is_not_sticky_and_system_owned_is_refused(self):
        lease = WorkerLease.capture(self.job, _HOST)
        # A terminal grant confirms, so only the shared directory checks below can refuse it.
        self.marker.write_bytes(self.terminal)
        lease.confirm_terminal()
        real_fstat = os.fstat
        shared = os.stat(connection_job._TEMP)

        def unsticky(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) != (shared.st_dev, shared.st_ino):
                return info
            fields = list(info)
            fields[0] = info.st_mode & ~0o1000
            fields[4] = 0
            return os.stat_result(fields)

        with patch.object(connection_job.os, "fstat", side_effect=unsticky):
            with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                lease.confirm_terminal()
        loose = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.object(connection_job, "_TEMP", str(loose)):
            with self.assertRaisesRegex(ConnectionError, "managed_retirement_incomplete"):
                lease.confirm_terminal()

    def test_a_worker_lease_left_terminal_is_removed_on_exit(self):
        with self.connection.worker_lease(self.binding, self.job):
            self.marker.write_bytes(self.terminal)
        with self.connection._store.locked() as directory:
            self.assertNotIn("worker_lease", self.connection._store.read(directory))

    def test_a_failed_session_release_is_reported_as_uncertain(self):
        results = []
        with patch.object(Connection, "_release_session_lease_on_exit", side_effect=RuntimeError("commit failed")):
            with self.assertRaisesRegex(RuntimeError, "commit failed"):
                with self.connection.session_lease(self.binding, self.job, on_release_result=results.append):
                    pass
        self.assertEqual(results, ["uncertain_commit_error"])
