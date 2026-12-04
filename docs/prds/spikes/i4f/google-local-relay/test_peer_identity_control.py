"""Offline checks for the diagnostic scope and pidfd negative control."""

from contextlib import nullcontext
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
from secrets import token_hex
import socket
import stat
import subprocess
import struct
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import peer_identity_calibrate as calibration
from peer_identity_calibrate import (
    EvidenceError as CalibrationEvidenceError, _BASE_DIGEST, _hash_regular_file,
    _manifest, _private_directory, _regular_bytes, _source_receipt, _verify_imported_image,
)
from peer_identity_helper import one_exchange
from peer_identity_guest import (
    GuestPodman, PositiveControl, _bounded_run, _open_private_source, _open_scratch_parent,
    _read_pinned_helper, _verify_created_relay,
    _verify_infra_network, _verify_pod_network, _verify_process_placement, _write_pinned_helper,
    calibrate, distinct_task_selfcheck,
)
from peer_identity_control import (
    EvidenceError, PID_FS_MAGIC, PidfsEvidenceError, ProcessPin,
    observe_peer, parse_start_ticks, pidfs_identity,
    require_distinct_live_tasks,
)


# RFC 5737 TEST-NET-1 values used only in synthetic inspect output.
_TEST_NET_ADDRESS = str(IPv4Address(bytes((192, 0, 2, 5))))
_TEST_NET_GATEWAY = str(IPv4Address(bytes((192, 0, 2, 1))))


class PidfdSelfCheckTests(unittest.TestCase):
    def test_pidfs_fstat_can_have_no_file_type_bits(self):
        class Call:
            argtypes = None
            restype = None

            def __call__(self, _fd, pointer):
                pointer._obj.f_type = PID_FS_MAGIC
                return 0

        with patch("peer_identity_control.ctypes.CDLL", return_value=SimpleNamespace(fstatfs=Call())), \
                patch("peer_identity_control.os.uname", return_value=SimpleNamespace(machine="x86_64")), \
                patch("peer_identity_control.os.fstat",
                      return_value=SimpleNamespace(st_dev=7, st_ino=23, st_mode=0)):
            self.assertEqual(pidfs_identity(9), (7, 23))

    def test_distinct_live_pidfs_inodes_are_required(self):
        with patch("peer_identity_control.pidfs_identity", side_effect=((1, 11), (1, 12))), \
                patch("peer_identity_control.pidfd_live", return_value=True):
            self.assertEqual(require_distinct_live_tasks(3, 4), ((1, 11), (1, 12)))
        with patch("peer_identity_control.pidfs_identity", return_value=(1, 11)), \
                patch("peer_identity_control.pidfd_live", return_value=True), \
                self.assertRaises(EvidenceError):
            require_distinct_live_tasks(3, 4)
        with patch("peer_identity_control.pidfs_identity", side_effect=((1, 11), (1, 12))), \
                patch("peer_identity_control.pidfd_live", side_effect=(True, False)), \
                self.assertRaises(EvidenceError):
            require_distinct_live_tasks(3, 4)

    def test_peer_observation_retains_other_fields_when_pidfs_is_unavailable(self):
        class SyntheticSocket:
            family = socket.AF_UNIX
            type = socket.SOCK_STREAM

            def getsockopt(self, _level, option, _size):
                if option == socket.SO_PEERCRED:
                    return struct.pack("=3i", 7, 8, 9)
                if option == getattr(socket, "SO_PEERPIDFD", 77):
                    return struct.pack("=i", 42)
                return b"label"

            def fileno(self):
                return 100

            def getsockname(self):
                return "/provider/provider.sock"

            def getpeername(self):
                return ""

        with patch("peer_identity_control.pidfs_identity", side_effect=PidfsEvidenceError("anon_inodefs")), \
                patch("peer_identity_control.os.fstat",
                      return_value=SimpleNamespace(st_mode=stat.S_IFSOCK, st_dev=3, st_ino=4)), \
                patch("peer_identity_control.os.close"):
            record = observe_peer(SyntheticSocket())
        self.assertEqual(record["peercred"], {"pid": 7, "uid": 8, "gid": 9})
        self.assertIsNone(record["peerpidfd"]["pidfs"])
        self.assertEqual(record["peerpidfd"]["fs_type"], "anon_inodefs")
        self.assertEqual(record["local_name"]["kind"], "pathname")
        self.assertEqual(record["peer_name"]["kind"], "anonymous")
        self.assertIn("pid", record["receiver_namespaces"])


class ProcessStatTests(unittest.TestCase):
    def test_start_ticks_uses_last_command_delimiter(self):
        fields = [b"S"] + [b"0"] * 18 + [b"12345"]
        self.assertEqual(parse_start_ticks(b"42 (a ) tricky name) " + b" ".join(fields)), 12345)
        with self.assertRaises(EvidenceError):
            parse_start_ticks(b"42 (name) S 0")
        invalid_ticks = b"42 (name) " + b" ".join(fields[:-1] + [b"-1"])
        with self.assertRaises(EvidenceError):
            parse_start_ticks(invalid_ticks)

    def test_live_namespace_link_drift_is_detected(self):
        with ProcessPin(os.getpid()) as pin:
            real_stat = os.stat
            def changed_live_link(path, **kwargs):
                result = real_stat(path, **kwargs)
                if path == "ns/user":
                    return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino + 1)
                return result
            with patch("peer_identity_control.os.stat", side_effect=changed_live_link), \
                    self.assertRaises(EvidenceError):
                pin.recheck()


class _Channel:
    def __init__(self, data):
        self.data = bytearray(data)
        self.sent = bytearray()
        self.timeouts = []

    def recv(self, count):
        part = self.data[:count]
        del self.data[:count]
        return bytes(part)

    def sendall(self, data):
        self.sent.extend(data)

    def settimeout(self, seconds):
        self.timeouts.append(seconds)


class HelperFrameTests(unittest.TestCase):
    def test_helper_deadline_is_not_reset_by_partial_reads(self):
        class SlowChannel(_Channel):
            def recv(self, _count):
                return super().recv(1)

        channel = SlowChannel(b"N" * 32)
        with patch("peer_identity_helper.observe_peer", return_value={}), \
                patch("peer_identity_helper.time.monotonic", side_effect=(0.0, 0.5, 2.0)), \
                self.assertRaises(EvidenceError):
            one_exchange(channel, deadline=1.0)
        self.assertEqual(channel.timeouts, [1.0, 0.5])

    def test_one_bounded_nonce_after_local_observation(self):
        channel = _Channel(b"N" * 32)
        with patch("peer_identity_helper.observe_peer", return_value={"peercred": {"pid": 1}}) as observe:
            result = one_exchange(channel)
        observe.assert_called_once_with(channel)
        length, = struct.unpack("!I", channel.sent[:4])
        self.assertEqual(length, len(channel.sent) - 4)
        self.assertEqual(json.loads(channel.sent[4:]), result)
        self.assertEqual(result["production_verdict"], "UNQUALIFIED")
        self.assertEqual(result["nonce_hex"], (b"N" * 32).hex())

    def test_truncated_or_extra_input_fails_closed(self):
        for data in (b"N" * 31, b"N" * 33):
            channel = _Channel(data)
            with self.subTest(length=len(data)), \
                    patch("peer_identity_helper.observe_peer", return_value={}), \
                    self.assertRaises(EvidenceError):
                one_exchange(channel)


class CalibrationTests(unittest.TestCase):
    def test_staged_helper_is_owner_read_only_independent_of_umask(self):
        body = b"synthetic helper\n"
        with tempfile.TemporaryDirectory(prefix="oc-peer-stage-mode-") as root:
            directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                owner = os.fstat(directory_fd).st_uid
                for mask in (0, 0o777):
                    with self.subTest(umask=oct(mask)):
                        name = f"helper-{mask}.py"
                        previous = os.umask(mask)
                        try:
                            _write_pinned_helper(directory_fd, name, body)
                        finally:
                            os.umask(previous)
                        info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                        self.assertEqual(stat.S_IMODE(info.st_mode), 0o400)
                        self.assertEqual(info.st_uid, owner)
                        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
                        with os.fdopen(fd, "rb") as helper:
                            self.assertEqual(helper.read(), body)
            finally:
                os.close(directory_fd)

    def test_scratch_parent_closes_child_when_intermediate_close_fails(self):
        failure = OSError(5, "synthetic intermediate close")
        with (patch("peer_identity_guest.os.open", side_effect=(41, 42)),
              patch("peer_identity_guest.os.close", side_effect=(failure, None)) as close,
              self.assertRaises(OSError) as caught):
            _open_scratch_parent()
        self.assertIs(caught.exception, failure)
        self.assertEqual([args for args, _ in close.call_args_list], [(41,), (42,)])

    def test_failed_directory_close_cannot_retry_the_previous_number(self):
        control = PositiveControl.__new__(PositiveControl)
        control.source_fd = 41
        control.provider_fd = 42
        with patch("peer_identity_guest.os.close", side_effect=(OSError(5, "synthetic"), None)) as close:
            self.assertEqual(control._release_dirfds(), ["source_fd"])
            self.assertEqual(control._release_dirfds(), [])
        self.assertEqual([args for args, _ in close.call_args_list], [(41,), (42,)])

    def test_isolated_entrypoint_starts_without_unverified_sibling_imports(self):
        script = Path(__file__).with_name("peer_identity_calibrate.py")
        result = subprocess.run(("/usr/bin/python3", "-I", "-B", str(script), "--help"),
                                capture_output=True, check=False, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"--manifest", result.stdout)

    def test_verified_modules_load_under_isolated_python(self):
        names = ("peer_identity_control.py", "peer_identity_helper.py",
                 "peer_identity_guest.py", "peer_identity_calibrate.py")
        with tempfile.TemporaryDirectory(prefix="oc-peer-modules-") as root:
            source = Path(__file__).parent
            staging = Path(root)
            for name in names:
                (staging / name).write_bytes((source / name).read_bytes())
            program = (
                "import hashlib, pathlib, runpy, sys\n"
                "p=pathlib.Path(sys.argv[1]); n=runpy.run_path(str(p/'peer_identity_calibrate.py'))\n"
                "h={x:hashlib.sha256((p/x).read_bytes()).hexdigest() for x in "
                "('peer_identity_control.py','peer_identity_helper.py',"
                "'peer_identity_guest.py','peer_identity_calibrate.py')}\n"
                "source,bodies=n['_check_sources'](h)\n"
                "n['_load_verified']('peer_identity_control',bodies['peer_identity_control.py'])\n"
                "guest=n['_load_verified']('peer_identity_guest',bodies['peer_identity_guest.py'])\n"
                "assert guest.GuestPodman.__name__ == 'GuestPodman'\n"
            )
            result = subprocess.run(("/usr/bin/python3", "-I", "-B", "-c", program, root),
                                    capture_output=True, check=False, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def test_bad_helper_hash_cleans_initial_owned_scratch(self):
        with tempfile.TemporaryDirectory(prefix="oc-peer-init-", dir="/var/tmp") as root:
            parent = Path(root)
            source = parent / "input"
            source.mkdir(mode=0o700)
            names = ("peer_identity_control.py", "peer_identity_helper.py")
            for name in names:
                (source / name).write_bytes(b"synthetic helper\n")
            suffix = token_hex(16)
            case = parent / f"oc-google-peer-{suffix}"
            self.assertFalse(os.path.lexists(case))
            podman = object()
            source_hashes = dict.fromkeys(names, "0" * 64)
            real_fstat = os.fstat
            parent_stat = parent.stat()

            def scratch_parent_stat(descriptor):
                info = real_fstat(descriptor)
                if (info.st_dev, info.st_ino) == (parent_stat.st_dev, parent_stat.st_ino):
                    return SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o1777)
                return info

            with patch("peer_identity_guest._SCRATCH_PARENT", parent), \
                    patch("peer_identity_guest.os.fstat", side_effect=scratch_parent_stat), \
                    patch("peer_identity_guest.secrets.token_hex", return_value=suffix) as allocate, \
                    self.assertRaisesRegex(EvidenceError, "Helper source bytes differ from pin"):
                PositiveControl(podman, image="a" * 64, source_dir=source,
                                source_hashes=source_hashes, mcs_level="s0:c1,c2")
            allocate.assert_called_once_with(16)
            self.assertFalse(os.path.lexists(case))

    def test_timed_out_create_uses_only_exact_private_idfile_for_cleanup(self):
        class Podman:
            def __init__(self):
                self.calls = []

            def run(self, *args, **_kwargs):
                self.calls.append(args)
                return SimpleNamespace(returncode=1 if args[:2] == ("pod", "exists") else 0)

        with tempfile.TemporaryDirectory(prefix="oc-peer-source-") as root:
            source = Path(root)
            bodies = {name: (name + "\n").encode() for name in
                      ("peer_identity_control.py", "peer_identity_helper.py")}
            for name, body in bodies.items():
                (source / name).write_bytes(body)
            hashes = {name: hashlib.sha256(body).hexdigest() for name, body in bodies.items()}
            podman = Podman()
            control = PositiveControl(podman, image="a" * 64, source_dir=source,
                                      source_hashes=hashes, mcs_level="s0:c1,c2")
            control.pod_create_attempted = True
            (control.root / "pod.id").write_text("b" * 64 + "\n")
            control.close()
            self.assertIn(("pod", "rm", "--force", "b" * 64), podman.calls)
            self.assertFalse(control.root.exists())

    def test_cleanup_failure_preserves_original_body_exception(self):
        class Podman:
            def run(self, *_args, **_kwargs):
                return SimpleNamespace(returncode=2)

        control = PositiveControl.__new__(PositiveControl)
        control._closed = False
        control.accepted = None
        control.listener = None
        control.container_id = "a" * 64
        control.pod_id = "b" * 64
        control.podman = Podman()
        original = ValueError("original")

        with self.assertRaises(ValueError) as caught, control:
            raise original
        self.assertIs(caught.exception, original)
        self.assertTrue(any("cleanup also failed" in note for note in original.__notes__))

    def test_selfcheck_kills_unpinned_child_without_masking_pidfd_failure(self):
        child = SimpleNamespace(pid=123, kill=Mock(), wait=Mock())
        with patch("peer_identity_guest.subprocess.Popen", return_value=child), \
                patch("peer_identity_guest.os.pidfd_open", side_effect=OSError(5, "synthetic")), \
                self.assertRaises(OSError):
            distinct_task_selfcheck()
        child.kill.assert_called_once_with()
        child.wait.assert_called_once()

    def test_selfcheck_cleanup_does_not_consume_unrelated_caller_exception(self):
        children = [SimpleNamespace(pid=index, wait=Mock()) for index in (101, 102)]
        with patch("peer_identity_guest.subprocess.Popen", side_effect=children), \
                patch("peer_identity_guest.os.pidfd_open", side_effect=(11, 12)), \
                patch("peer_identity_guest.require_distinct_live_tasks",
                      return_value=((1, 11), (1, 12))), \
                patch("peer_identity_guest.pidfd_live", return_value=False), \
                patch("peer_identity_guest.os.close", side_effect=OSError(5, "synthetic")) as close:
            try:
                raise RuntimeError("unrelated caller failure")
            except RuntimeError as outer:
                with self.assertRaisesRegex(EvidenceError, "pidfd-close"):
                    distinct_task_selfcheck()
                self.assertFalse(getattr(outer, "__notes__", []))
        self.assertEqual(close.call_count, 2)

    def test_selfcheck_interrupt_still_closes_every_pidfd(self):
        children = [SimpleNamespace(pid=101, wait=Mock(side_effect=KeyboardInterrupt())),
                    SimpleNamespace(pid=102, wait=Mock())]
        with patch("peer_identity_guest.subprocess.Popen", side_effect=children), \
                patch("peer_identity_guest.os.pidfd_open", side_effect=(11, 12)), \
                patch("peer_identity_guest.require_distinct_live_tasks",
                      return_value=((1, 11), (1, 12))), \
                patch("peer_identity_guest.pidfd_live", return_value=False), \
                patch("peer_identity_guest.os.close") as close, \
                self.assertRaises(KeyboardInterrupt):
            distinct_task_selfcheck()
        self.assertEqual(close.call_count, 2)

    def test_selfcheck_cleanup_interrupt_keeps_primary_as_cause(self):
        children = [SimpleNamespace(pid=101, wait=Mock(side_effect=KeyboardInterrupt())),
                    SimpleNamespace(pid=102, wait=Mock())]
        with patch("peer_identity_guest.subprocess.Popen", side_effect=children), \
                patch("peer_identity_guest.os.pidfd_open", side_effect=(11, 12)), \
                patch("peer_identity_guest.require_distinct_live_tasks",
                      side_effect=RuntimeError("primary")), \
                patch("peer_identity_guest.pidfd_live", return_value=False), \
                patch("peer_identity_guest.os.close") as close, \
                self.assertRaises(KeyboardInterrupt) as caught:
            distinct_task_selfcheck()
        self.assertIsInstance(caught.exception.__cause__, RuntimeError)
        self.assertEqual(str(caught.exception.__cause__), "primary")
        self.assertEqual(close.call_count, 2)

    def test_process_cgroup_label_and_namespace_are_bound_to_container(self):
        container_id = "a" * 64
        label = "system_u:system_r:container_t:s0:c1,c2"
        cgroup = f"0::/user.slice/libpod-{container_id}.scope\n".encode()
        expected = SimpleNamespace(pid=123, identity={
            "selinux_label": label,
            "namespaces": {name: (1, number) for number, name in enumerate(
                ("pid", "ipc", "mnt", "net", "cgroup"), 10)},
            "cgroup_hex": cgroup.hex(),
        })
        broker = SimpleNamespace(identity={
            "namespaces": {name: (2, number) for number, name in enumerate(
                ("pid", "ipc", "mnt", "net", "cgroup"), 10)},
        })
        infra = SimpleNamespace(identity={"namespaces": {
            "net": expected.identity["namespaces"]["net"],
        }})
        with tempfile.TemporaryDirectory(prefix="oc-peer-cgroup-") as root:
            location = Path(root) / "user.slice" / f"libpod-{container_id}.scope"
            location.mkdir(parents=True)
            (location / "cgroup.procs").write_text("123\n")
            (location / "cgroup.stat").write_text("nr_descendants 0\nnr_dying_descendants 0\n")
            _verify_process_placement(expected, broker, infra, container_id, label, Path(root))
            for wrong in ("124\n", "123\n124\n"):
                (location / "cgroup.procs").write_text(wrong)
                with self.subTest(wrong=wrong), self.assertRaises(EvidenceError):
                    _verify_process_placement(expected, broker, infra, container_id, label, Path(root))
            (location / "cgroup.procs").write_text("123\n")
            (location / "cgroup.stat").write_text("nr_descendants 1\n")
            with self.assertRaises(EvidenceError):
                _verify_process_placement(expected, broker, infra, container_id, label, Path(root))
            (location / "cgroup.stat").write_text("nr_descendants 0\n")
            broker.identity["namespaces"]["pid"] = expected.identity["namespaces"]["pid"]
            with self.assertRaises(EvidenceError):
                _verify_process_placement(expected, broker, infra, container_id, label, Path(root))
            broker.identity["namespaces"]["pid"] = (2, 10)
            infra.identity["namespaces"]["net"] = (3, 99)
            with self.assertRaises(EvidenceError):
                _verify_process_placement(expected, broker, infra, container_id, label, Path(root))

    def test_each_generation_stages_only_verified_helper_modules(self):
        with tempfile.TemporaryDirectory(prefix="oc-peer-source-") as root:
            source = Path(root)
            source.chmod(0o700)
            bodies = {
                "peer_identity_control.py": b"control bytes\n",
                "peer_identity_helper.py": b"helper bytes\n",
            }
            for name, body in bodies.items():
                (source / name).write_bytes(body)
            (source / "controller-private.py").write_bytes(b"never mounted\n")
            hashes = {name: hashlib.sha256(body).hexdigest() for name, body in bodies.items()}
            with PositiveControl(object(), image="a" * 64, source_dir=source,
                                 source_hashes=hashes, mcs_level="s0:c1,c2") as control:
                self.assertEqual(set(os.listdir(control.source)), set(bodies))
                for name, body in bodies.items():
                    self.assertEqual((control.source / name).read_bytes(), body)
            self.assertFalse(control.root.exists())

    def test_socket_close_failure_still_removes_local_scratch(self):
        with tempfile.TemporaryDirectory(prefix="oc-peer-source-") as root:
            source = Path(root)
            bodies = {name: (name + "\n").encode() for name in
                      ("peer_identity_control.py", "peer_identity_helper.py")}
            for name, body in bodies.items():
                (source / name).write_bytes(body)
            hashes = {name: hashlib.sha256(body).hexdigest() for name, body in bodies.items()}
            control = PositiveControl(object(), image="a" * 64, source_dir=source,
                                      source_hashes=hashes, mcs_level="s0:c1,c2")
            control.listener = SimpleNamespace(close=Mock(side_effect=OSError(5, "synthetic")))
            with self.assertRaises(EvidenceError):
                control.close()
            self.assertFalse(control.root.exists())

    def test_two_generations_never_emit_a_direction_verdict(self):
        first = {
            "pod_id": "a" * 64, "container_id": "b" * 64, "nonce_hex": "01",
            "process_label": "system_u:system_r:container_t:s0:c1,c2",
        }
        second = {
            "pod_id": "c" * 64, "container_id": "d" * 64, "nonce_hex": "02",
            "process_label": "system_u:system_r:container_t:s0:c3,c4",
        }
        class Control:
            def __init__(self, result):
                self.result = result

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def measure(self, _nonce):
                return self.result

        with patch("peer_identity_guest.distinct_task_selfcheck", return_value=[[1, 2], [1, 3]]), \
                patch("peer_identity_guest.PositiveControl", side_effect=(Control(first), Control(second))):
            result = calibrate(object(), image="e" * 64, source_dir="/fixture",
                               source_hashes={})
        self.assertEqual(result["direction_verdicts"], {
            "relay_as_seen_by_broker": "NOT_EVALUATED",
            "broker_as_seen_by_relay": "NOT_EVALUATED",
        })
        self.assertEqual(result["production_verdict"], "UNQUALIFIED")
        self.assertIs(result["production_held_start_qualified"], False)
        self.assertEqual(len(result["cases"]), 2)
        self.assertTrue(all(case["cleanup"]["exact_container_pod_and_scratch_absent"]
                            for case in result["cases"]))

    def test_failed_container_removal_still_attempts_exact_pod_removal(self):
        calls = []
        class Podman:
            def run(self, *args, **_):
                calls.append(args)
                return SimpleNamespace(returncode=2 if args[0] == "rm" else 0)

        control = PositiveControl.__new__(PositiveControl)
        control._closed = False
        control.accepted = None
        control.listener = None
        control.container_id = "a" * 64
        control.pod_id = "b" * 64
        control.podman = Podman()
        with self.assertRaises(EvidenceError):
            control.close()
        self.assertIn(("rm", "--force", "a" * 64), calls)
        self.assertIn(("pod", "rm", "--force", "b" * 64), calls)


class RetainedSourceTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="oc-peer-retained-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.receipt = {
            "schema": "google-peer-retained-source-image-v1",
            "origin_kind": "retained-oci",
            "requested_index_digest": _BASE_DIGEST,
            "selected_registry_manifest_digest":
                "sha256:aa679aa4eed6eb56c1dc6ad3f1b98b7d2d788fd961596779d188fdedad97fb38",
            "archive_manifest_digest":
                "sha256:c6e9205553f78e275255d62be9594f7a4c2f84a36b83d9519c2b23e793b7a9c1",
            "archive_sha256": "268626c64badfe94a64d70d90dc3f73cf3e2d45cab3ce98e3f6ff6a4ae39efd9",
            "archive_size": 18628608,
            "attestation_sha256": "89b68fc199508af9849c600dbaf2e0ba8892edaa426c23983b54d76b011a6816",
            "image_id": "2893cf9f584f34cfa2d0b8dd6ba9e63dfacd1e1105a304bb4f72317b00f89029",
            "os": "linux",
            "architecture": "amd64",
            "ordered_diff_ids": [
                "sha256:34884abbe92863fce933ed7c39c0e045631af0ed86d5cc0dfbdf9fdca426ce3c",
                "sha256:c83582aeaa36eca050f912d75169d201e89677463d58c2ce5a04dd2a562c46ab",
                "sha256:e93d90c70bdffabd4d86fb87571951f5372d4a403138d03305e6eef4fa8be229",
                "sha256:8e5e9a87b99a1854e8092efc0af2e6705f903feee92924e884fe710add465b9d",
            ],
            "raw_registry_manifests_retained": False,
        }
        self.manifest = {
            "schema": "google-peer-calibration-retained-manifest-v1",
            "image_id": self.receipt["image_id"],
            "image_archive_sha256": self.receipt["archive_sha256"],
            "image_archive_size": self.receipt["archive_size"],
            "image_archive_manifest_digest": self.receipt["archive_manifest_digest"],
            "image_archive_path": str(self.root / "image.tar"),
            "source_receipt_path": str(self.root / "receipt.json"),
            "source_sha256": dict.fromkeys(calibration._SOURCES, "a" * 64),
            "guest_kernel": "test-kernel",
            "guest_arch": "x86_64",
            "podman_version": "test-version",
            "home": str(self.root / "home"),
            "runtime_dir": str(self.root / "run"),
        }

    def _write_json(self, path, value):
        payload = json.dumps(value).encode()
        path.write_bytes(payload)
        path.chmod(0o600)
        return hashlib.sha256(payload).hexdigest()

    def _write_package(self):
        receipt_path = Path(self.manifest["source_receipt_path"])
        self.manifest["source_receipt_sha256"] = self._write_json(receipt_path, self.receipt)
        manifest_path = self.root / "manifest.json"
        return str(manifest_path), self._write_json(manifest_path, self.manifest)

    def _use_pull_manifest(self):
        self.manifest["schema"] = "google-peer-calibration-manifest-v1"
        del self.manifest["image_archive_size"]
        del self.manifest["image_archive_manifest_digest"]

    def _use_pull_receipt(self):
        self.receipt = {
            "schema": "google-peer-source-image-v1",
            "requested_digest": _BASE_DIGEST,
            "image_id": self.receipt["image_id"],
            "os": self.receipt["os"],
            "architecture": self.receipt["architecture"],
            "diff_ids": self.receipt["ordered_diff_ids"],
        }

    def test_retained_manifest_and_receipt_are_accepted(self):
        path, digest = self._write_package()
        record = _manifest(path, digest)
        self.assertEqual(record, self.manifest)
        with patch.object(calibration, "_hash_regular_file",
                          return_value=self.receipt["archive_sha256"]) as archive_hash:
            origin, image = calibration._calibration_source(record)
        self.assertEqual(origin, "retained-oci")
        self.assertEqual(image, {
            "image_id": self.receipt["image_id"], "os": "linux", "architecture": "amd64",
            "diff_ids": self.receipt["ordered_diff_ids"],
        })
        archive_hash.assert_called_once_with(record["image_archive_path"], calibration._MAX_ARCHIVE,
                                            expected_size=18628608)

    def test_retained_receipt_rejects_changed_or_conflated_pins(self):
        changes = {
            "origin_kind": "registry-pull",
            "requested_index_digest": "sha256:" + "0" * 64,
            "selected_registry_manifest_digest": self.receipt["archive_manifest_digest"],
            "archive_manifest_digest": self.receipt["selected_registry_manifest_digest"],
            "archive_sha256": "0" * 64,
            "archive_size": float(self.receipt["archive_size"]),
            "attestation_sha256": "0" * 64,
            "image_id": "0" * 64,
            "os": "other",
            "architecture": "arm64",
            "ordered_diff_ids": list(reversed(self.receipt["ordered_diff_ids"])),
            "raw_registry_manifests_retained": 0,
            "requested_digest": _BASE_DIGEST,
        }
        original = self.receipt.copy()
        for field, changed in changes.items():
            with self.subTest(field=field):
                self.receipt = {**original, field: changed}
                path, digest = self._write_package()
                record = _manifest(path, digest)
                with self.assertRaisesRegex(CalibrationEvidenceError, "Retained source image receipt"):
                    calibration._calibration_source(record)
        self.receipt = original
        del self.receipt["attestation_sha256"]
        path, digest = self._write_package()
        record = _manifest(path, digest)
        with self.assertRaisesRegex(CalibrationEvidenceError, "Retained source image receipt"):
            calibration._calibration_source(record)

    def test_retained_manifest_rejects_invalid_archive_pins(self):
        original = self.manifest.copy()
        for field, changed in {
            "image_id": "0" * 64,
            "image_archive_sha256": "0" * 64,
            "image_archive_size": self.receipt["archive_size"] + 1,
            "image_archive_manifest_digest": self.receipt["selected_registry_manifest_digest"],
            "origin_kind": "retained-oci",
        }.items():
            with self.subTest(field=field):
                self.manifest = {**original, field: changed}
                path, digest = self._write_package()
                with self.assertRaises(CalibrationEvidenceError):
                    _manifest(path, digest)

    def test_pull_manifest_refuses_retained_receipt(self):
        self._use_pull_manifest()
        path, digest = self._write_package()
        record = _manifest(path, digest)
        with self.assertRaisesRegex(CalibrationEvidenceError, "Source image receipt shape"):
            calibration._calibration_source(record)

    def test_pull_manifest_refuses_retained_archive_fields(self):
        self.manifest["schema"] = "google-peer-calibration-manifest-v1"
        path, digest = self._write_package()
        with self.assertRaisesRegex(CalibrationEvidenceError, "Calibration manifest shape"):
            _manifest(path, digest)

    def test_retained_manifest_refuses_pull_receipt(self):
        self._use_pull_receipt()
        path, digest = self._write_package()
        record = _manifest(path, digest)
        with self.assertRaisesRegex(CalibrationEvidenceError, "Retained source image receipt"):
            calibration._calibration_source(record)

    def test_retained_archive_bytes_must_match_manifest(self):
        path, digest = self._write_package()
        record = _manifest(path, digest)
        archive = Path(record["image_archive_path"])
        archive.touch(mode=0o600)
        with archive.open("r+b") as stream:
            stream.truncate(record["image_archive_size"] - 1)
        with self.assertRaisesRegex(CalibrationEvidenceError, "Unpinned guest archive"):
            calibration._calibration_source(record)
        with archive.open("r+b") as stream:
            stream.truncate(record["image_archive_size"])
        with self.assertRaisesRegex(CalibrationEvidenceError, "Calibration archive provenance"):
            calibration._calibration_source(record)

    def _run_with_fake_guest(self, inspect_changes=None, *, after_changes=None, output_name="result.json"):
        path, digest = self._write_package()
        output = self.root / output_name
        inventory = {"containers": [], "pods": [], "volumes": []}
        podman = Mock()
        podman.inventory.return_value = inventory
        image = {
            "Id": "sha256:" + self.receipt["image_id"],
            "Os": "linux",
            "Architecture": "amd64",
            "RootFS": {"Layers": self.receipt.get("ordered_diff_ids", self.receipt.get("diff_ids"))},
        }
        podman.run.side_effect = [
            SimpleNamespace(stdout=b"true true"),
            SimpleNamespace(stdout=b"test-version"),
            SimpleNamespace(stdout=json.dumps([{**image, **(inspect_changes or {})}]).encode()),
        ]
        guest = Mock()
        guest.GuestPodman.return_value = podman
        guest.calibrate.return_value = {"production_verdict": "QUALIFIED"}
        retained = self.receipt.get("origin_kind") == "retained-oci"
        if retained:
            def add_after_inspection(*_args, **_kwargs):
                after = {**image, **(after_changes or {})}
                podman.run.side_effect = [SimpleNamespace(stdout=json.dumps([after]).encode())]
                return {"production_verdict": "QUALIFIED"}

            guest.calibrate.side_effect = add_after_inspection
        history = Mock()
        history.attach_mock(podman.run, "run")
        history.attach_mock(guest.calibrate, "calibrate")
        with (
            patch.object(calibration, "sys", SimpleNamespace(
                dont_write_bytecode=True, flags=SimpleNamespace(isolated=1))),
            patch.object(calibration, "_check_guest_isolation"),
            patch.object(calibration, "_check_sources", return_value=(self.root, dict.fromkeys(
                calibration._SOURCES, b""))),
            patch.object(calibration, "_load_verified", side_effect=(None, guest)),
            patch.object(calibration, "_hash_regular_file", side_effect=(
                self.manifest["image_archive_sha256"], self.manifest["image_archive_sha256"],
                self.manifest["source_receipt_sha256"])),
        ):
            result_digest = calibration.run(path, digest, str(output))
        inspect_call = call.run("image", "inspect", self.receipt["image_id"])
        calibration_call = call.calibrate(podman, image=self.receipt["image_id"],
                                          source_dir=self.root,
                                          source_hashes=self.manifest["source_sha256"])
        expected_calls = [inspect_call, calibration_call]
        if retained:
            expected_calls.append(inspect_call)
        if after_changes is None:
            self.assertEqual(history.mock_calls[2:], expected_calls)
        self.assertEqual(result_digest, hashlib.sha256(output.read_bytes()).hexdigest())
        result = json.loads(output.read_bytes())
        self.assertEqual(result["production_verdict"], "UNQUALIFIED")
        return result

    def test_retained_import_refuses_mismatched_config_or_layers(self):
        for changed in (
            {"Id": "sha256:" + "a" * 64},
            {"RootFS": {"Layers": list(reversed(self.receipt["ordered_diff_ids"]))}},
        ):
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(CalibrationEvidenceError, "Imported image differs"):
                    self._run_with_fake_guest(changed)
                self.assertFalse((self.root / "result.json").exists())

    def test_retained_image_change_after_cases_refuses_result(self):
        changes = {
            "Id": "sha256:" + "a" * 64,
            "Os": "other",
            "Architecture": "arm64",
            "RootFS": {"Layers": list(reversed(self.receipt["ordered_diff_ids"]))},
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                after = {field: value}
                output_name = f"result-{field}.json"
                with self.assertRaisesRegex(CalibrationEvidenceError, "Imported image differs"):
                    self._run_with_fake_guest(after_changes=after, output_name=output_name)
                self.assertFalse((self.root / output_name).exists())

    def test_retained_result_reports_retained_origin_and_unqualified_verdict(self):
        self.assertEqual(self._run_with_fake_guest()["origin_kind"], "retained-oci")

    def test_pull_result_reports_pull_origin_and_unqualified_verdict(self):
        self._use_pull_manifest()
        self._use_pull_receipt()
        self.assertEqual(self._run_with_fake_guest()["origin_kind"], "registry-pull")


class PackagePinTests(unittest.TestCase):
    def test_private_directory_walks_close_new_descriptor_after_old_close_error(self):
        def calibration_walk():
            with _private_directory("/fixture"):
                self.fail("Expected a synthetic close failure before directory use")

        def guest_walk():
            _open_private_source(Path("/fixture"))

        for walk in (calibration_walk, guest_walk):
            failure = OSError(5, "synthetic parent close")
            with (self.subTest(walk=walk.__name__),
                  patch.object(os, "open", side_effect=(41, 42)),
                  patch.object(os, "close", side_effect=(failure, None)) as close,
                  self.assertRaises(OSError) as caught):
                walk()
            self.assertIs(caught.exception, failure)
            self.assertEqual([args for args, _ in close.call_args_list], [(41,), (42,)])

    def test_guest_file_readers_refuse_nonregular_input_before_reading(self):
        parent_fd, input_fd = 41, 42
        filename = "synthetic-input"
        control = PositiveControl.__new__(PositiveControl)
        control.root_fd = parent_fd
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        for reader, arguments in (
            (_read_pinned_helper, (parent_fd, filename, "a" * 64)),
            (control._read_idfile, (filename,)),
        ):
            with (
                self.subTest(reader=reader.__name__),
                patch("peer_identity_guest.os.open", return_value=input_fd) as open_input,
                patch("peer_identity_guest.os.fstat", return_value=SimpleNamespace(st_mode=stat.S_IFIFO)),
                patch("peer_identity_guest.os.read", return_value=b"") as read_input,
                patch("peer_identity_guest.os.close") as close_input,
            ):
                with self.assertRaises(EvidenceError):
                    reader(*arguments)
                open_input.assert_called_once_with(filename, flags, dir_fd=parent_fd)
                read_input.assert_not_called()
                close_input.assert_called_once_with(input_fd)

    def test_file_readers_open_nonblocking_before_rejecting_nonregular_input(self):
        parent_fd, input_fd = 41, 42
        filename = "synthetic-archive"
        fifo_info = SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        for reader, arguments in (
            (_regular_bytes, (parent_fd, filename, 1024)),
            (_hash_regular_file, (f"/fixture/{filename}", 1024)),
        ):
            with self.subTest(reader=reader.__name__):
                with (
                    patch("peer_identity_calibrate._private_directory", return_value=nullcontext(parent_fd)),
                    patch("peer_identity_calibrate.os.open", return_value=input_fd) as open_input,
                    patch("peer_identity_calibrate.os.fstat", return_value=fifo_info),
                    patch("peer_identity_calibrate.os.read") as read_input,
                    patch("peer_identity_calibrate.os.close") as close_input,
                    self.assertRaises(CalibrationEvidenceError),
                ):
                    reader(*arguments)
                open_input.assert_called_once_with(filename, flags, dir_fd=parent_fd)
                read_input.assert_not_called()
                close_input.assert_called_once_with(input_fd)

    def test_source_receipt_and_imported_layer_list_must_agree(self):
        receipt = {
            "schema": "google-peer-source-image-v1", "requested_digest": _BASE_DIGEST,
            "image_id": "a" * 64, "os": "linux", "architecture": "amd64",
            "diff_ids": ["sha256:" + "b" * 64],
        }
        with tempfile.TemporaryDirectory(prefix="oc-peer-receipt-") as root:
            path = Path(root) / "receipt.json"
            raw = json.dumps(receipt).encode()
            path.write_bytes(raw)
            path.chmod(0o600)
            receipt_path = str(path)
            digest = hashlib.sha256(raw).hexdigest()
            parsed = _source_receipt(receipt_path, digest)
            self.assertEqual(parsed, receipt)
            with self.assertRaises(CalibrationEvidenceError):
                _source_receipt(receipt_path, "0" * 64)
            path.chmod(0o644)
            with self.assertRaises(CalibrationEvidenceError):
                _source_receipt(receipt_path, digest)
        class Podman:
            def __init__(self, layers):
                self.layers = layers

            def run(self, *_args):
                return SimpleNamespace(stdout=json.dumps([{
                    "Id": receipt["image_id"], "Os": "linux", "Architecture": "amd64",
                    "RootFS": {"Layers": self.layers},
                }]).encode())
        _verify_imported_image(Podman(receipt["diff_ids"]), receipt)
        wrong_layers = Podman(["sha256:" + "c" * 64])
        with self.assertRaises(CalibrationEvidenceError):
            _verify_imported_image(wrong_layers, receipt)

    def test_pod_network_and_membership_are_pinned(self):
        pod_id = "a" * 64
        infra_id = "b" * 64
        relay_id = "c" * 64
        detail = {
            "Id": pod_id, "CreateInfra": True,
            "CreateCommand": ["podman", "pod", "create", "--network=none"],
            "InfraConfig": {"HostNetwork": False, "Networks": [], "PortBindings": []},
            "NumContainers": 2, "InfraContainerID": infra_id,
            "Containers": [{"Id": infra_id}, {"Id": relay_id}],
        }
        self.assertEqual(_verify_pod_network(detail, pod_id, relay_id), infra_id)
        for changed in (
            {"CreateCommand": ["podman", "pod", "create", "--network=host"]},
            {"InfraConfig": {**detail["InfraConfig"], "HostNetwork": True}},
            {"Containers": [{"Id": infra_id}, {"Id": "d" * 64}]},
        ):
            with self.subTest(changed=changed), self.assertRaises(EvidenceError):
                _verify_pod_network({**detail, **changed}, pod_id, relay_id)

    def test_infra_container_must_have_no_network_or_published_port(self):
        pod_id, infra_id = "a" * 64, "b" * 64
        detail = {
            "Id": infra_id, "Pod": pod_id, "IsInfra": True,
            "State": {"Running": True, "Pid": 123},
            "HostConfig": {"NetworkMode": "none", "Privileged": False,
                           "PortBindings": {}},
            "NetworkSettings": {"Ports": {}, "Networks": {}},
        }
        self.assertEqual(_verify_infra_network(detail, pod_id, infra_id,
                                               require_running=True), 123)
        stopped = {**detail, "State": {"Running": False, "Pid": 0}}
        self.assertIsNone(_verify_infra_network(stopped, pod_id, infra_id,
                                                require_running=False))
        with self.assertRaises(EvidenceError):
            _verify_infra_network(stopped, pod_id, infra_id, require_running=True)
        populated = {**detail, "NetworkSettings": {
            "Ports": {}, "Networks": {"none": {"NetworkID": "none", "IPAddress": "",
                                                 "Gateway": "", "MacAddress": ""}},
        }}
        self.assertEqual(_verify_infra_network(populated, pod_id, infra_id,
                                               require_running=True), 123)
        for changed in (
            {"HostConfig": {**detail["HostConfig"], "NetworkMode": "pasta"}},
            {"HostConfig": {**detail["HostConfig"], "PortBindings": {"80/tcp": [{}]}}},
            {"NetworkSettings": {**detail["NetworkSettings"], "Ports": {"80/tcp": [{}]}}},
            {"NetworkSettings": {"Ports": {}, "Networks": {
                "none": {"IPAddress": _TEST_NET_ADDRESS, "Gateway": _TEST_NET_GATEWAY}}}},
        ):
            with self.subTest(changed=changed), self.assertRaises(EvidenceError):
                _verify_infra_network({**detail, **changed}, pod_id, infra_id,
                                      require_running=True)

    def test_new_pod_starts_before_live_infra_process_is_pinned(self):
        pod_id, infra_id, relay_id = "a" * 64, "b" * 64, "c" * 64
        process_label = "system_u:system_r:container_t:s0:c1,c2"
        mount_label = "system_u:object_r:container_file_t:s0:c1,c2"

        class Podman:
            def __init__(self):
                self.started = False
                self.calls = []

            def identifier(self, *args):
                self.calls.append(args[:2])
                name, value = (("--pod-id-file", pod_id) if args[:2] == ("pod", "create")
                               else ("--cidfile", relay_id))
                Path(args[args.index(name) + 1]).write_text(value + "\n")
                return value

            def inspect_pod(self, _identifier):
                return {
                    "Id": pod_id, "CreateInfra": True,
                    "CreateCommand": ["podman", "pod", "create", "--network=none"],
                    "InfraConfig": {"HostNetwork": False, "Networks": [], "PortBindings": []},
                    "NumContainers": 2, "InfraContainerID": infra_id,
                    "Containers": [{"Id": infra_id}, {"Id": relay_id}],
                }

            def inspect(self, identifier):
                self.calls.append(("inspect", identifier, self.started))
                if identifier == infra_id:
                    return {
                        "Id": infra_id, "Pod": pod_id, "IsInfra": True,
                        "State": {"Running": self.started, "Pid": 101 if self.started else 0},
                        "HostConfig": {"NetworkMode": "none", "Privileged": False,
                                       "PortBindings": {}},
                        "NetworkSettings": {"Ports": {}, "Networks": {}},
                    }
                return {"State": {"Running": self.started, "Pid": 102 if self.started else 0},
                        "ProcessLabel": process_label}

            def run(self, *args, **_kwargs):
                self.calls.append(args)
                if args[:2] == ("pod", "start"):
                    self.started = True
                return SimpleNamespace(returncode=1 if "exists" in args else 0)

        def observed(listener, _pathname, provider_fd):
            name = os.stat("provider.sock", dir_fd=provider_fd, follow_symlinks=False)
            descriptor = os.fstat(listener.fileno())
            return {"socket_fd": [descriptor.st_dev, descriptor.st_ino],
                    "socket_cookie": 1, "pathname_vfs": [name.st_dev, name.st_ino],
                    "pathname_label": mount_label}

        with tempfile.TemporaryDirectory(prefix="oc-peer-source-") as root:
            source = Path(root)
            bodies = {name: (name + "\n").encode() for name in
                      ("peer_identity_control.py", "peer_identity_helper.py")}
            for name, body in bodies.items():
                (source / name).write_bytes(body)
            hashes = {name: hashlib.sha256(body).hexdigest() for name, body in bodies.items()}
            podman = Podman()
            with patch("peer_identity_guest._observed_socket", side_effect=observed), \
                    patch("peer_identity_guest._verify_created_relay",
                          return_value=(process_label, mount_label)), \
                    PositiveControl(podman, image="d" * 64, source_dir=source,
                                    source_hashes=hashes, mcs_level="s0:c1,c2") as control:
                self.assertEqual(control._create()[0], 102)
                self.assertEqual(control.infra_pid, 101)
                self.assertLess(podman.calls.index(("inspect", infra_id, False)),
                                podman.calls.index(("pod", "start", pod_id)))
                self.assertLess(podman.calls.index(("pod", "start", pod_id)),
                                podman.calls.index(("inspect", infra_id, True)))

    def test_symlink_archive_is_refused_before_any_podman_call(self):
        with tempfile.TemporaryDirectory(prefix="oc-peer-offline-") as root:
            directory = Path(root)
            archive = directory / "archive.tar"
            archive.write_bytes(b"synthetic archive")
            archive.chmod(0o600)
            (directory / "alias.tar").symlink_to(archive)
            with self.assertRaises(OSError):
                _hash_regular_file(str(directory / "alias.tar"), 1024)

    def test_symlink_ancestor_is_refused_before_archive_read(self):
        with tempfile.TemporaryDirectory(prefix="oc-peer-offline-") as root:
            directory = Path(root)
            private = directory / "private"
            inner = private / "inner"
            inner.mkdir(parents=True)
            inner.chmod(0o700)
            archive = inner / "archive.tar"
            archive.write_bytes(b"synthetic archive")
            archive.chmod(0o600)
            (directory / "alias").symlink_to(private, target_is_directory=True)
            with self.assertRaises(OSError):
                _hash_regular_file(str(directory / "alias" / "inner" / "archive.tar"), 1024)

    def test_duplicate_manifest_key_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="oc-peer-offline-") as root:
            directory = Path(root)
            manifest = directory / "manifest.json"
            manifest.write_bytes(b'{"schema":"one","schema":"two"}')
            manifest.chmod(0o600)
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            with self.assertRaises(CalibrationEvidenceError):
                _manifest(str(manifest), digest)

    def test_podman_invocation_uses_private_environment_and_no_shell(self):
        with tempfile.TemporaryDirectory(prefix="oc-peer-offline-") as root:
            home = Path(root) / "home"
            runtime = Path(root) / "runtime"
            home.mkdir(mode=0o700)
            runtime.mkdir(mode=0o700)
            captured = []
            def invoke(argv, env, timeout):
                captured.append((argv, env, timeout))
                return SimpleNamespace(returncode=0, stdout=b"ok", stderr=b"")
            with patch("peer_identity_guest._bounded_run", side_effect=invoke):
                result = GuestPodman(home=home, runtime_dir=runtime).run("version")
            self.assertEqual(result.stdout, b"ok")
            self.assertEqual(captured[0][0], ("/usr/bin/podman", "version"))
            self.assertEqual(set(captured[0][1]), {"HOME", "XDG_RUNTIME_DIR", "PATH", "LANG"})
            self.assertEqual(captured[0][2], 30)

    def test_fixed_command_output_is_bounded_during_capture(self):
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        result = _bounded_run(
            ("/usr/bin/python3", "-c", "print('ok')"), environment, 5,
        )
        self.assertEqual((result.returncode, result.stdout), (0, b"ok\n"))
        with self.assertRaisesRegex(EvidenceError, "Unbounded Podman diagnostic"):
            _bounded_run(
                ("/usr/bin/python3", "-c", "import sys; sys.stdout.buffer.write(b'x' * 70000)"),
                environment, 5,
            )
        with self.assertRaises(subprocess.TimeoutExpired):
            _bounded_run(("/usr/bin/python3", "-c", "import time; time.sleep(5)"),
                         environment, 0.02)

    def test_relay_inspection_rejects_extra_mount_and_provider_environment(self):
        label = "s0:c1,c2"
        detail = {
            "Pod": "a" * 64, "Image": "b" * 64, "IsInfra": False,
            "EffectiveCaps": [], "NetworkSettings": {"Networks": {"none": {}}},
            "HostConfig": {
                "Privileged": False, "ReadonlyRootfs": True,
                "PidMode": "private", "IpcMode": "private", "CgroupMode": "private",
                "NetworkMode": "container:" + "d" * 64, "Memory": 128 * 1024**2,
                "MemorySwap": 128 * 1024**2, "PidsLimit": 64,
                "CapDrop": ["ALL"], "CapAdd": [],
                "SecurityOpt": ["no-new-privileges", "label=level:s0:c1,c2"],
            },
            "Mounts": [
                {"Destination": "/provider", "Type": "bind", "Source": "/fixture/provider",
                 "RW": False, "Mode": "Z", "Propagation": "rprivate",
                 "Options": ["nosuid", "nodev", "noexec"]},
                {"Destination": "/source", "Type": "bind", "Source": "/fixture/source",
                 "RW": False, "Mode": "Z", "Propagation": "rprivate",
                 "Options": ["nosuid", "nodev", "noexec"]},
            ],
            "Config": {
                "Entrypoint": ["/usr/local/bin/python3"],
                "Cmd": ["-B", "/source/peer_identity_helper.py"], "User": "0:0",
                "Env": ["HOME=/nonexistent", "PYTHON_VERSION=3.12.0"],
            },
            "MountLabel": "system_u:object_r:container_file_t:" + label,
            "ProcessLabel": "system_u:system_r:container_t:" + label,
        }
        arguments = {
            "pod_id": "a" * 64, "image": "b" * 64,
            "infra_id": "d" * 64,
            "provider": "/fixture/provider", "source": "/fixture/source",
            "mcs_level": label,
        }
        self.assertEqual(_verify_created_relay(detail, **arguments)[1], detail["MountLabel"])
        real_shape = {
            **detail, "EffectiveCaps": None,
            "HostConfig": {**detail["HostConfig"], "SecurityOpt": ["no-new-privileges"]},
        }
        self.assertEqual(_verify_created_relay(real_shape, **arguments)[1], detail["MountLabel"])
        expanded_caps = [
            "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
            "CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP",
            "CAP_SETUID", "CAP_SYS_CHROOT",
        ]
        expanded = {**real_shape, "HostConfig": {
            **real_shape["HostConfig"], "CapDrop": expanded_caps,
        }}
        self.assertEqual(_verify_created_relay(expanded, **arguments)[1], detail["MountLabel"])
        extra = {**detail, "Mounts": [*detail["Mounts"], {"Destination": "/home"}]}
        with self.assertRaises(EvidenceError):
            _verify_created_relay(extra, **arguments)
        secret = {**detail, "Config": {**detail["Config"], "Env": [*detail["Config"]["Env"], "OPENAI_API_KEY=x"]}}
        with self.assertRaises(EvidenceError):
            _verify_created_relay(secret, **arguments)
        for changed in (
            {"ProcessLabel": "unconfined_u:unconfined_r:spc_t:s0:c1,c2"},
            {"MountLabel": "system_u:object_r:tmp_t:s0:c1,c2"},
            {"HostConfig": {**detail["HostConfig"], "NetworkMode": "host"}},
            {"HostConfig": {**detail["HostConfig"], "NetworkMode": "ns:/run/netns/other"}},
            {"HostConfig": {**detail["HostConfig"], "NetworkMode": "container:" + "e" * 64}},
            {"NetworkSettings": {"Networks": {}, "Ports": {"80/tcp": [{}]}}},
            {"NetworkSettings": {"Networks": {"none": {"IPAddress": _TEST_NET_ADDRESS}}}},
            {"HostConfig": {**detail["HostConfig"], "CapAdd": ["SYS_ADMIN"]}},
            {"HostConfig": {**detail["HostConfig"], "SecurityOpt": []}},
            {"HostConfig": {**detail["HostConfig"], "Memory": 0}},
            {"HostConfig": {**detail["HostConfig"], "PidsLimit": 0}},
        ):
            with self.subTest(changed=changed), self.assertRaises(EvidenceError):
                _verify_created_relay({**detail, **changed}, **arguments)


if __name__ == "__main__":
    unittest.main()
