"""Offline unit tests for oc_remote.worker (fake Podman, real Unix bridge & Lease parity)."""

from collections.abc import Sequence
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from oc_openai.managed.relay import Lease, grant_record
from oc_remote import worker as worker_mod
from oc_remote.worker import (
    RemoteSessionSupervisor,
    UnixSocketBridge,
    WorkerError,
    allocate_distinct_mcs_levels,
    bind_mcs_unix_listener,
    build_attach_exec_argv,
    cmd_delete_instance,
    cmd_list_instances,
    derive_remote_seccomp_profile,
    dispatch_worker_command,
    grant_record_bytes,
    lookup_active_workspace,
    resolve_short_runtime_root,
    run_command,
    sanitize_ascii,
    serve_session_loop,
    validate_instance_name,
    verify_ssh_in_socket,
)


_SESS_32 = "a" * 32
_IMG_AGENT = "1" * 64
_IMG_RELAY = "2" * 64
_POD_ID = "3" * 64
_RELAY_CID_0 = "4" * 64
_AGENT_CID = "5" * 64
_PROOF_HEX = "6" * 64
_READY_MAC = "7" * 64


def _make_unix_server(path: Path) -> socket.socket:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    path.parent.chmod(0o700)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    path.chmod(0o600)
    srv.listen(4)
    return srv


class FakePodman:
    """Deterministic fake Podman CLI recorder for offline remote worker tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.active_pods: dict[str, dict[str, str]] = {}
        self.ready_paths: dict[str, Path] = {}
        self.write_ready_on_start = True
        self.relay_pid = "4242"

    def __call__(self, podman_bin: str, args: tuple[str, ...]) -> str:
        self.calls.append((podman_bin, *args))
        if args[:2] == ("pod", "ls"):
            inst_filter = next((a.split("oc.instance=", 1)[1] for a in args if "oc.instance=" in a), None)
            matched = [
                (pid, lbls)
                for pid, lbls in self.active_pods.items()
                if inst_filter is None or lbls.get("oc.instance") == inst_filter
            ]
            if "json" in args:
                return json.dumps([{"Id": pid, "Status": "Running", "Labels": lbls} for pid, lbls in matched])
            return "\n".join(pid for pid, _ in matched) + ("\n" if matched else "")
        if args[:2] == ("pod", "create"):
            labels: dict[str, str] = {}
            for i, tok in enumerate(args):
                if tok == "--label" and i + 1 < len(args):
                    k, _, v = args[i + 1].partition("=")
                    labels[k] = v
            self.active_pods[_POD_ID] = labels
            return _POD_ID + "\n"
        if args[:2] == ("pod", "inspect"):
            return json.dumps({"Id": _POD_ID, "HostConfig": {"PortBindings": {}}})
        if args[:2] == ("pod", "rm"):
            self.active_pods.pop(args[-1], None)
            return args[-1] + "\n"
        if args[0] == "create":
            if "oc.role=provider-relay" in args:
                for tok in args:
                    if tok.startswith("path="):
                        self.ready_paths[_RELAY_CID_0] = Path(tok.split("=", 1)[1])
                return _RELAY_CID_0 + "\n"
            return _AGENT_CID + "\n"
        if args[0] == "start":
            cid = args[-1]
            if self.write_ready_on_start and cid in self.ready_paths:
                self.ready_paths[cid].write_text(f"2026-12-24 OC_RELAY_READY {_READY_MAC}\n", encoding="utf-8")
                self.ready_paths[cid].chmod(0o600)
            return cid + "\n"
        if args[:2] == ("container", "inspect"):
            if "{{.State.Pid}}" in args:
                return self.relay_pid + "\n"
            return json.dumps([{"Id": args[-1], "Image": _IMG_RELAY if args[-1] == _RELAY_CID_0 else _IMG_AGENT}])
        if args[0] == "rm":
            return args[-1] + "\n"
        if args[0] == "ps":
            return _AGENT_CID + "\n"
        raise AssertionError(f"Unexpected podman call: {args}")


class RemoteWorkerUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._stack = ExitStack()
        raw_tmp = tempfile.mkdtemp(prefix="oc-rwk-", dir="/tmp")
        self._stack.callback(shutil.rmtree, raw_tmp, True)
        self.root = Path(raw_tmp)
        self.root.chmod(0o700)
        self.rt_base = self.root / "rt"
        self.rt_base.mkdir(mode=0o700)
        self.work_root = self.root / "work"
        self.work_root.mkdir(mode=0o700)
        self.base_seccomp = self.root / "base-seccomp.json"
        self.base_seccomp.write_text(
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ERRNO",
                    "syscalls": [
                        {"names": ["read", "write", "add_key", "keyctl", "request_key", "bpf", "io_uring_setup"], "action": "SCMP_ACT_ALLOW"},
                        {"names": ["ptrace"], "action": "SCMP_ACT_ALLOW"},
                    ],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._stack.close()

    def test_helpers_validation_seccomp_and_runtime_root(self) -> None:
        self.assertEqual(sanitize_ascii("ok\x1b[31m\n"), "ok?[31m?")
        self.assertEqual(validate_instance_name("dev-1_a"), "dev-1_a")
        with self.assertRaises(WorkerError):
            validate_instance_name("Bad!")

        # Runtime root: prefer /run/user/<uid> when 0700 owner-only and short
        run_base = self.root / "ru"
        run_base.mkdir(mode=0o755)
        uid_dir = run_base / str(os.geteuid())
        uid_dir.mkdir(mode=0o700)
        uid_dir.chmod(0o700)
        self.assertEqual(resolve_short_runtime_root(run_user_base=run_base, tmp_base=self.root), uid_dir)

        # Bad run_user_base permissions or overly long path falls back
        loose_ru = self.root / "ru-loose"
        loose_ru.mkdir(mode=0o755)
        loose_ru.chmod(0o777)
        self.assertIsNone(worker_mod._verified_run_user_dir(loose_ru, os.geteuid()))
        long_ru = self.root / ("a" * 35)
        long_ru.mkdir(mode=0o755)
        (long_ru / str(os.geteuid())).mkdir(mode=0o700)
        self.assertIsNone(worker_mod._verified_run_user_dir(long_ru, os.geteuid()))
        loose_uid = self.root / "ru-baduid"
        loose_uid.mkdir(mode=0o755)
        (loose_uid / str(os.geteuid())).mkdir(mode=0o755)
        (loose_uid / str(os.geteuid())).chmod(0o755)
        self.assertIsNone(worker_mod._verified_run_user_dir(loose_uid, os.geteuid()))

        # Fallback to root-owned sticky /tmp/oc-rs-<uid> when /run/user/<uid> is absent (ignores $TMPDIR)
        sticky = self.root / "st"
        sticky.mkdir(mode=0o755)
        sticky.chmod(0o1777)
        real_fstat = os.fstat

        def root_sticky_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if st.st_ino == os.lstat(sticky).st_ino:
                return os.stat_result((
                    stat.S_IFDIR | 0o1777, st.st_ino, st.st_dev, st.st_nlink,
                    0, 0, st.st_size, st.st_atime, st.st_mtime, st.st_ctime,
                ))
            return st

        with mock.patch("os.fstat", side_effect=root_sticky_fstat):
            fb = resolve_short_runtime_root(run_user_base=self.root / "missing", tmp_base=sticky)
            self.assertEqual(fb, sticky / f"oc-rs-{os.geteuid()}")

            # Pre-existing loose 0777 fallback dir MUST fail closed (never silently chmod'd)
            fb.chmod(0o777)
            with self.assertRaises(WorkerError):
                resolve_short_runtime_root(run_user_base=self.root / "missing", tmp_base=sticky)
            fb.chmod(0o700)

        # Non-root-owned sticky tmp fails closed
        with self.assertRaises(WorkerError):
            resolve_short_runtime_root(run_user_base=self.root / "missing", tmp_base=sticky)

        # Missing/symlinked tmp_base fails closed
        with self.assertRaises(WorkerError):
            resolve_short_runtime_root(run_user_base=self.root / "missing", tmp_base=self.root / "no-such-tmp")

        # Default fallback ignores $TMPDIR and uses /tmp
        with mock.patch.dict(os.environ, {"TMPDIR": str(self.root / "poison-tmpdir")}):
            with mock.patch.object(worker_mod, "_DEFAULT_TMP_ROOT", self.root / "missing-default-tmp"):
                with self.assertRaises(WorkerError):
                    resolve_short_runtime_root(run_user_base=self.root / "missing")

        # MCS levels distinct and bounded
        levels = allocate_distinct_mcs_levels(5)
        self.assertEqual(len(set(levels)), 5)
        with self.assertRaises(WorkerError):
            allocate_distinct_mcs_levels(0)
        with mock.patch("secrets.randbelow", side_effect=[10, 10, 10, 10, 5, 2]):
            lvls = allocate_distinct_mcs_levels(2)
            self.assertEqual(lvls, ["s0:c10,c11", "s0:c2,c5"])

        # Seccomp derivation strips every blocked syscall from SCMP_ACT_ALLOW rules and appends SCMP_ACT_ERRNO
        out_sc = self.root / "out-seccomp.json"
        digest = derive_remote_seccomp_profile(out_sc, base_profile_path=self.base_seccomp)
        self.assertEqual(len(digest), 64)
        parsed_sc = json.loads(out_sc.read_text(encoding="utf-8"))
        self.assertEqual(parsed_sc["defaultAction"], "SCMP_ACT_ERRNO")
        allow_names = {
            name
            for rule in parsed_sc["syscalls"]
            if rule["action"] == "SCMP_ACT_ALLOW"
            for name in rule["names"]
        }
        self.assertEqual(allow_names, {"read", "write"})
        self.assertTrue(allow_names.isdisjoint(worker_mod._BLOCKED_SYSCALLS_SET))
        deny_rule = parsed_sc["syscalls"][-1]
        self.assertEqual(deny_rule["action"], "SCMP_ACT_ERRNO")
        self.assertEqual(deny_rule["errnoRet"], 38)
        self.assertIn("add_key", deny_rule["names"])
        self.assertIn("request_key", deny_rule["names"])
        self.assertIn("keyctl", deny_rule["names"])

        # Seccomp failure branches: missing, FIFO, oversized, bad JSON, wrong defaultAction, bad rule
        with self.assertRaises(WorkerError):
            derive_remote_seccomp_profile(out_sc, base_profile_path=self.root / "no-seccomp.json")
        fifo_sc = self.root / "fifo-seccomp.json"
        os.mkfifo(fifo_sc, 0o600)
        with self.assertRaises(WorkerError):
            derive_remote_seccomp_profile(out_sc, base_profile_path=fifo_sc)
        bad_sc = self.root / "bad-sc.json"
        bad_sc.write_text("{bad", encoding="utf-8")
        with self.assertRaises(WorkerError):
            derive_remote_seccomp_profile(out_sc, base_profile_path=bad_sc)
        bad_sc.write_text(json.dumps({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": []}), encoding="utf-8")
        with self.assertRaises(WorkerError):
            derive_remote_seccomp_profile(out_sc, base_profile_path=bad_sc)
        bad_sc.write_text(json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": [1], "action": "SCMP_ACT_ALLOW"}]}), encoding="utf-8")
        with self.assertRaises(WorkerError):
            derive_remote_seccomp_profile(out_sc, base_profile_path=bad_sc)
        with mock.patch.object(worker_mod, "_read_bounded_fd", return_value=None):
            with self.assertRaises(WorkerError):
                derive_remote_seccomp_profile(out_sc, base_profile_path=self.base_seccomp)

        # Grant record exact parity with oc_openai/managed/relay.py
        self.assertEqual(grant_record_bytes("inc1", 2, "pending"), b"pending\n")
        self.assertEqual(grant_record_bytes("inc1", 2, "active"), grant_record("inc1", 2, True))
        self.assertEqual(grant_record_bytes("inc1", 2, "terminal"), grant_record("inc1", 2, False))
        with self.assertRaises(WorkerError):
            grant_record_bytes("inc1", 2, "bogus")

        # _write_all_fd partial writes and zero-byte error, _atomic_write_bytes cleanup on error
        chunks = [2, 3]
        with mock.patch("os.write", side_effect=chunks):
            worker_mod._write_all_fd(1, b"hello")
        with mock.patch("os.write", return_value=0):
            with self.assertRaises(WorkerError):
                worker_mod._write_all_fd(1, b"x")
        with mock.patch.object(worker_mod, "_write_all_fd", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                worker_mod._atomic_write_bytes(self.root / "fail-atomic.txt", b"abc", mode=0o600)

        # _ensure_child_private_dir_fd OSError + _ensure_work_root failures
        with mock.patch("os.mkdir", side_effect=PermissionError("no")):
            with self.assertRaises(WorkerError):
                worker_mod._ensure_child_private_dir_fd(0, "sub")
        with self.assertRaises(WorkerError):
            worker_mod._ensure_work_root(self.root / "missing-parent" / "work")
        loose_parent = self.root / "loose-parent"
        loose_parent.mkdir(mode=0o755)
        loose_parent.chmod(0o777)
        with self.assertRaises(WorkerError):
            worker_mod._ensure_work_root(loose_parent / "work")
        loose_parent.chmod(0o700)

    def test_setsockcreatecon_bind_and_unix_socket_bridge(self) -> None:
        recorded_contexts: list[bytes | None] = []
        sock_dir = self.root / "socks"
        sock_dir.mkdir(mode=0o700)
        p_sock = sock_dir / "p.sock"
        u_sock = sock_dir / "u.sock"
        upstream_srv = _make_unix_server(u_sock)
        self._stack.callback(upstream_srv.close)

        # Verify ssh-in socket check (valid, missing, non-socket, missing O_PATH, loose parent)
        verify_ssh_in_socket(u_sock)
        with self.assertRaises(WorkerError):
            verify_ssh_in_socket(sock_dir / "missing.sock")
        reg = sock_dir / "reg.txt"
        reg.write_text("x", encoding="utf-8")
        with self.assertRaises(WorkerError):
            verify_ssh_in_socket(reg)
        with mock.patch.object(os, "O_PATH", 0):
            with self.assertRaises(WorkerError):
                verify_ssh_in_socket(u_sock)
        sock_dir.chmod(0o755)
        with self.assertRaises(WorkerError):
            verify_ssh_in_socket(u_sock)
        sock_dir.chmod(0o700)

        # Bind listener with mock setsockcreatecon and verify try/finally resets to None
        listener = bind_mcs_unix_listener(p_sock, "s0:c10,c20", set_sock_con=recorded_contexts.append)
        self.assertEqual(recorded_contexts, [b"system_u:system_r:container_t:s0:c10,c20", None])

        # Error during bind still closes socket and resets setsockcreatecon(None)
        err_ctx: list[bytes | None] = []
        with self.assertRaises(OSError):
            bind_mcs_unix_listener(p_sock, "s0:c10,c20", set_sock_con=err_ctx.append)
        self.assertEqual(err_ctx, [b"system_u:system_r:container_t:s0:c10,c20", None])

        # Abstract socket / invalid MCS refused
        with self.assertRaises(WorkerError):
            bind_mcs_unix_listener(Path("\0abstract"), "s0:c10,c20", set_sock_con=err_ctx.append)

        # Default ctypes setsockcreatecon wrapper tested via mock CDLL
        fake_lib = mock.MagicMock()
        fake_lib.setsockcreatecon.return_value = 0
        with mock.patch("ctypes.CDLL", return_value=fake_lib):
            worker_mod._default_setsockcreatecon(b"system_u:system_r:container_t:s0:c1,c2")
            worker_mod._default_setsockcreatecon(None)
        fake_lib.setsockcreatecon.return_value = -1
        with mock.patch("ctypes.CDLL", return_value=fake_lib):
            with self.assertRaises(WorkerError):
                worker_mod._default_setsockcreatecon(b"bad")

        # Live UnixSocketBridge end-to-end echo + thread pruning + concurrency cap
        bridge = UnixSocketBridge(listener, u_sock)
        bridge.start()
        try:
            for msg in (b"hello", b"second"):
                def echo_once() -> None:
                    conn, _ = upstream_srv.accept()
                    with conn:
                        data = conn.recv(64)
                        conn.sendall(b"ECHO:" + data)

                t = threading.Thread(target=echo_once, daemon=True)
                t.start()
                cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                with cli:
                    cli.settimeout(2.0)
                    cli.connect(str(p_sock))
                    cli.sendall(msg)
                    self.assertEqual(cli.recv(64), b"ECHO:" + msg)
                t.join(timeout=2.0)
                for worker_t in list(bridge._threads):
                    worker_t.join(timeout=2.0)
            self.assertLessEqual(len(bridge._threads), 1)

            acquired = [bridge._slots.acquire(blocking=False) for _ in range(worker_mod._BRIDGE_MAX_CONNS)]
            self.assertTrue(all(acquired))
            extra = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            with extra:
                extra.settimeout(1.0)
                extra.connect(str(p_sock))
                self.assertEqual(extra.recv(16), b"")
            for _ in acquired:
                bridge._slots.release()
        finally:
            bridge.close()

        # Bridge upstream connect failure, close-vs-accept race, and _pump_pair error branches
        bad_l = bind_mcs_unix_listener(sock_dir / "p2.sock", "s0:c1,c2", set_sock_con=lambda _c: None)
        b2 = UnixSocketBridge(bad_l, sock_dir / "no-upstream.sock")
        b2.start()
        try:
            c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            with c2:
                c2.settimeout(1.0)
                c2.connect(str(sock_dir / "p2.sock"))
                self.assertEqual(c2.recv(16), b"")
        finally:
            b2.close()

        # Registering after stop returns False (both in _accept_loop and _handle_client)
        ms_a, ms_b = mock.MagicMock(), mock.MagicMock()
        stop_ev = threading.Event()
        stop_ev.set()
        worker_mod._pump_pair(ms_a, ms_b, stop_ev)
        stop_ev.clear()
        ms_a.recv.side_effect = OSError("recv boom")
        with mock.patch("select.select", return_value=([ms_a], [], [])):
            worker_mod._pump_pair(ms_a, ms_b, stop_ev)
        ms_a.recv.side_effect = None
        ms_a.recv.return_value = b"x"
        ms_b.sendall.side_effect = OSError("send boom")
        with mock.patch("select.select", return_value=([ms_a], [], [])):
            worker_mod._pump_pair(ms_a, ms_b, stop_ev)

        fake_listener = mock.MagicMock()
        raced_client = mock.MagicMock()
        b3 = UnixSocketBridge(fake_listener, u_sock)

        accept_calls = 0

        def fake_accept():
            nonlocal accept_calls
            accept_calls += 1
            if accept_calls == 1:
                raise OSError("transient")
            b3._stop.set()
            return (raced_client, "")

        fake_listener.accept.side_effect = fake_accept
        with mock.patch("select.select", side_effect=[([], [], []), ([fake_listener], [], []), ([fake_listener], [], [])]):
            b3._accept_loop()
        raced_client.close.assert_called_once()

        # _handle_client when _stop is already set before upstream registration
        b4 = UnixSocketBridge(mock.MagicMock(), u_sock)
        b4._stop.set()
        b4._slots.acquire()
        up_client = mock.MagicMock()
        b4._handle_client(up_client)
        up_client.close.assert_called_once()

        # _accept_loop select error + close live-socket branch
        b5 = UnixSocketBridge(mock.MagicMock(), u_sock)
        with mock.patch("select.select", side_effect=OSError("closed")):
            b5._accept_loop()
        live_mock = mock.MagicMock()
        b5._active.add(live_mock)
        b5.close()
        live_mock.shutdown.assert_called_once_with(socket.SHUT_RDWR)

    def test_prepare_session_sid12_strict_prefix_and_type_checks(self) -> None:
        base_params: dict[str, object] = {
            "session_id": _SESS_32,
            "instance": "work1",
            "slot_count": 1,
            "ttl_seconds": 3600,
            "push_workspace": False,
            "agent_image_id": _IMG_AGENT,
            "relay_image_id": _IMG_RELAY,
        }
        invalid_cases: tuple[object, ...] = (
            "",
            _SESS_32[:11],
            _SESS_32[:13],
            123456789012,
            None,
            list(_SESS_32[:12]),
            "b" * 12,
        )
        for bad_sid12 in invalid_cases:
            sup_bad = RemoteSessionSupervisor(
                work_root=self.work_root,
                relay_source_files={"session_relay.py": b"# relay\n"},
                podman_run=FakePodman(),
                set_sock_con=lambda _c: None,
                seccomp_builder=lambda p: derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp),
                read_xattr=lambda _p: "system_u:object_r:container_file_t:s0:c10,c20",
                read_proc_label=lambda _pid: "system_u:system_r:container_t:s0:c10,c20",
                runtime_root_resolver=lambda: self.rt_base,
            )
            with self.assertRaises(WorkerError) as cm:
                sup_bad.op_prepare_session({**base_params, "sid12": bad_sid12})
            self.assertEqual(cm.exception.code, "invalid_sid12", f"expected invalid_sid12 for {bad_sid12!r}")

        sup_ok = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files={"session_relay.py": b"# relay\n"},
            podman_run=FakePodman(),
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp),
            read_xattr=lambda _p: "system_u:object_r:container_file_t:s0:c10,c20",
            read_proc_label=lambda _pid: "system_u:system_r:container_t:s0:c10,c20",
            runtime_root_resolver=lambda: self.rt_base,
        )
        prep_ok = sup_ok.op_prepare_session({**base_params, "sid12": _SESS_32[:12]})
        self.assertEqual(prep_ok["pod_id"], _POD_ID)

    def test_full_serve_session_lifecycle_phase_gates_agent_env_and_lease_parity(self) -> None:
        fake_pm = FakePodman()
        sup = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files={"session_relay.py": b"# relay\n", "sub/helper.py": b"# helper\n"},
            podman_run=fake_pm,
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp),
            read_xattr=lambda _p: "system_u:object_r:container_file_t:s0:c10,c20",
            read_proc_label=lambda _pid: "system_u:system_r:container_t:s0:c10,c20",
            runtime_root_resolver=lambda: self.rt_base,
            tunnel_wait_s=0.5,
            ready_wait_s=0.5,
        )

        # 1. prepare-session
        prep = sup.op_prepare_session(
            {
                "session_id": _SESS_32,
                "sid12": _SESS_32[:12],
                "instance": "work1",
                "slot_count": 1,
                "ttl_seconds": 3600,
                "push_workspace": False,
                "agent_image_id": _IMG_AGENT,
                "relay_image_id": _IMG_RELAY,
            }
        )
        self.assertEqual(prep["pod_id"], _POD_ID)
        ssh_in_sock = Path(str(prep["remote_ssh_in_socks"][0]))  # type: ignore[index]
        with self.assertRaises(WorkerError):
            sup.op_prepare_session({"session_id": _SESS_32})

        # Tunnel-ready barrier times out cleanly before ssh-in socket exists
        sup_short = RemoteSessionSupervisor(
            work_root=self.work_root, podman_run=fake_pm, set_sock_con=lambda _c: None,
            runtime_root_resolver=lambda: self.rt_base, tunnel_wait_s=0.05,
        )
        sup_short.session_id = _SESS_32
        sup_short.slot_count = 1
        sup_short.ssh_in_dir = ssh_in_sock.parent
        with self.assertRaises(WorkerError):
            sup_short._wait_for_tunnel_sockets()

        sshd_srv = _make_unix_server(ssh_in_sock)
        self._stack.callback(sshd_srv.close)

        # 2. bind-bridges-and-create-relays
        bound = sup.op_bind_bridges_and_create_relays(
            {
                "slots": [
                    {
                        "index": 0,
                        "port": 8401,
                        "incarnation": "inc-1",
                        "generation": 1,
                        "proof_hex": _PROOF_HEX,
                    }
                ]
            }
        )
        self.assertEqual(bound, {"relay_container_ids": [_RELAY_CID_0]})

        # Phase gate enforcement: Phase B refused before Phase A; Phase C refused before Phase B!
        with self.assertRaises(WorkerError) as err_b:
            sup.op_start_relays_and_verify({})
        self.assertEqual(err_b.exception.code, "invalid_phase")
        with self.assertRaises(WorkerError) as err_c:
            sup.op_start_agent_and_activate_grants({"opencode_json": {"model": "x"}})
        self.assertEqual(err_c.exception.code, "invalid_phase")

        # Verify REAL oc_openai.managed.relay.Lease recognizes pending -> active -> terminal
        grant_dir = sup.slots[0].slot_dir / "grant"
        lease = Lease(grant_dir, grant_record("inc-1", 1, True), time.monotonic_ns() + 60_000_000_000)
        self.assertEqual(lease.status(), "pending")

        # 3. Phase A pre-start inspect
        pre = sup.op_inspect_relays_prestart({})
        self.assertEqual(pre["pod"]["Id"], _POD_ID)  # type: ignore[index]
        self.assertEqual(len(pre["relays"]), 1)  # type: ignore[arg-type]

        # Phase C still refused before Phase B completes
        with self.assertRaises(WorkerError) as err_c2:
            sup.op_start_agent_and_activate_grants({"opencode_json": {"model": "x"}})
        self.assertEqual(err_c2.exception.code, "invalid_phase")

        # 4. Phase B start relays and verify
        post = sup.op_start_relays_and_verify({})
        self.assertEqual(post["relays"][0]["ready_mac_hex"], _READY_MAC)  # type: ignore[index]

        # 5. Phase C start agent and activate grants -> verify all managed OpenCode security env vars & flags!
        agent_res = sup.op_start_agent_and_activate_grants({"opencode_json": {"model": "x"}, "agent_mem": "2g"})
        self.assertTrue(agent_res["grants_active"])
        self.assertEqual(lease.status(), "active")
        agent_create_call = next(c for c in fake_pm.calls if c[1] == "create" and "oc.role=agent" in c)
        for required_tok in (
            "--http-proxy=false",
            "--image-volume=ignore",
            "--restart=no",
            "--memory=2g",
            "--memory-swap=2g",
            "-w",
            "/sandbox",
            "OC_INSTANCE=work1",
            f"PATH={worker_mod._AGENT_PATH}",
            "OPENCODE_CONFIG=/etc/opencode/opencode.json",
            "OPENCODE_CONFIG_PROJECT_DISABLE=true",
            "OPENCODE_DISABLE_MODELS_FETCH=true",
            "OPENCODE_DISABLE_FREE_MODELS=true",
            "OPENCODE_DISABLE_AUTOUPDATE=true",
            "OPENCODE_DISABLE_CLAUDE_CODE=true",
        ):
            self.assertIn(required_tok, agent_create_call)

        # Active workspace metadata discoverable for workspace transfer / list-instances
        meta = lookup_active_workspace(self.work_root, "work1")
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["agent_image_id"], _IMG_AGENT)
        self.assertTrue(Path(meta["seccomp_path"]).is_file())

        # 6. Retire -> Lease flips to "terminal" and LOCK_EX released; seccomp.json kept alongside workspace
        ret = sup.op_retire({"purge_workspace": False})
        self.assertEqual(ret, {"retired": True})
        self.assertEqual(lease.status(), "terminal")
        self.assertTrue((self.work_root / "work1").is_dir())
        self.assertTrue(Path(meta["seccomp_path"]).is_file())
        sup.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)

    def test_rpc_loop_eof_ttl_expiry_and_seccomp_preserved_on_disconnect(self) -> None:
        fake_pm = FakePodman()
        sup = RemoteSessionSupervisor(
            work_root=self.work_root,
            podman_run=fake_pm,
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp),
            runtime_root_resolver=lambda: self.rt_base,
        )
        lines = [
            b"not-json\n",
            json.dumps({"v": 1, "id": 1, "op": "no-such-op", "params": {}}).encode() + b"\n",
            json.dumps(
                {
                    "v": 1,
                    "id": 2,
                    "op": "prepare-session",
                    "params": {
                        "session_id": _SESS_32,
                        "sid12": _SESS_32[:12],
                        "instance": "eof1",
                        "slot_count": 1,
                        "ttl_seconds": 60,
                        "push_workspace": False,
                        "agent_image_id": _IMG_AGENT,
                        "relay_image_id": _IMG_RELAY,
                    },
                }
            ).encode()
            + b"\n",
        ]
        in_buf = io.BytesIO(b"".join(lines))
        out_buf = io.BytesIO()
        serve_session_loop(sup, in_buf, out_buf)
        replies = [json.loads(ln) for ln in out_buf.getvalue().splitlines()]
        self.assertEqual(len(replies), 3)
        self.assertFalse(replies[0]["ok"])
        self.assertFalse(replies[1]["ok"])
        self.assertTrue(replies[2]["ok"])
        self.assertTrue(sup.retired)
        self.assertIn(_POD_ID, fake_pm.active_pods)
        # Disconnecting preserves seccomp.json recorded in active.json for post-disconnect pull-patch/pull-files!
        meta = lookup_active_workspace(self.work_root, "eof1")
        assert meta is not None
        self.assertTrue(Path(meta["seccomp_path"]).is_file())
        assert sup.session_dir is not None
        self.assertFalse(sup.session_dir.exists())

        # Real pipe TTL deadline enforcement WITHOUT EOF!
        fake_pm2 = FakePodman()
        sup_ttl = RemoteSessionSupervisor(
            work_root=self.work_root,
            podman_run=fake_pm2,
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp),
            runtime_root_resolver=lambda: self.rt_base,
        )
        rfd, wfd = os.pipe()
        self._stack.callback(os.close, wfd)
        now = [100.0]

        def fake_clock() -> float:
            return now[0]

        prep_req = json.dumps(
            {
                "v": 1, "id": 1, "op": "prepare-session",
                "params": {
                    "session_id": "b" * 32, "sid12": "b" * 12, "instance": "ttl1",
                    "slot_count": 1, "ttl_seconds": 1, "push_workspace": False,
                    "agent_image_id": _IMG_AGENT, "relay_image_id": _IMG_RELAY,
                },
            }
        ).encode("utf-8") + b"\n"
        os.write(wfd, prep_req)
        out_ttl = io.BytesIO()

        def advance_clock() -> None:
            time.sleep(0.05)
            now[0] = 105.0

        adv = threading.Thread(target=advance_clock, daemon=True)
        adv.start()
        with os.fdopen(rfd, "rb", buffering=0) as in_pipe:
            serve_session_loop(sup_ttl, in_pipe, out_ttl, monotonic=fake_clock)
        adv.join(timeout=1.0)
        self.assertTrue(sup_ttl.retired)
        self.assertTrue(json.loads(out_ttl.getvalue().splitlines()[0])["ok"])

        # Pipe EOF with partial bytes + non-fd BytesIO TTL check
        rfd2, wfd2 = os.pipe()
        os.write(wfd2, b"partial")
        os.close(wfd2)
        with os.fdopen(rfd2, "rb", buffering=0) as p2:
            self.assertEqual(worker_mod._read_fd_line_until_deadline(p2.fileno(), None, monotonic=time.monotonic), b"partial")
            self.assertEqual(worker_mod._read_fd_line_until_deadline(p2.fileno(), None, monotonic=time.monotonic), b"")

        # BytesIO stream with already-expired deadline exits cleanly
        sup_mem_ttl = RemoteSessionSupervisor(work_root=self.work_root, podman_run=FakePodman())
        self.assertIsNone(worker_mod._next_rpc_line(io.BytesIO(b"x\n"), None, 5.0, monotonic=lambda: 10.0))

        # Explicit retire loop exits cleanly
        sup2 = RemoteSessionSupervisor(work_root=self.work_root, podman_run=fake_pm)
        in2 = io.BytesIO(json.dumps({"v": 1, "id": 9, "op": "retire", "params": {"purge_workspace": True}}).encode() + b"\n")
        out2 = io.BytesIO()
        serve_session_loop(sup2, in2, out2)
        self.assertTrue(json.loads(out2.getvalue())["result"]["retired"])

        # _wait_for_ready_mac timeout + symlinked ready.log refused + bad parent dir
        sup3 = RemoteSessionSupervisor(work_root=self.work_root, podman_run=fake_pm, ready_wait_s=0.04)
        with self.assertRaises(WorkerError):
            sup3._wait_for_ready_mac(self.root / "missing-ready.log")
        with self.assertRaises(WorkerError):
            sup3._wait_for_ready_mac(self.root / "no-such-dir" / "ready.log")
        sym_ready = self.root / "sym-ready.log"
        sym_ready.symlink_to(self.base_seccomp)
        with self.assertRaises(WorkerError):
            sup3._wait_for_ready_mac(sym_ready)

        with self.assertRaises(WorkerError):
            worker_mod._parse_rpc_request(b"x" * (worker_mod._MAX_RPC_LINE_BYTES + 1))

    def test_list_delete_run_command_attach_hook_and_sanitized_podman(self) -> None:
        fake_pm = FakePodman()
        ws_live = self.work_root / "live1" / "ws-0123456789ab"
        ws_live.parent.mkdir(mode=0o700)
        ws_live.mkdir(mode=0o700)
        fake_pm.active_pods[_POD_ID] = {
            "oc.sandbox": "1",
            "oc.remote": "1",
            "oc.instance": "live1",
            "oc.session": _SESS_32,
            "oc.workspace": str(ws_live),
            "oc.agent_mcs": "s0:c1,c2",
        }
        # Leftover runtime session dir cleaned up on cmd_delete_instance!
        leftover_rt = self.rt_base / "oc-rs" / _SESS_32[:12]
        leftover_rt.parent.mkdir(mode=0o700, exist_ok=True)
        leftover_rt.mkdir(mode=0o700)

        # Out-of-tree workspace path in pod label or active.json MUST be rejected by list-instances
        fake_pm.active_pods["8" * 64] = {
            "oc.sandbox": "1",
            "oc.remote": "1",
            "oc.instance": "escaped1",
            "oc.workspace": "/etc",
        }
        fake_pm.active_pods["9" * 64] = {"oc.instance": "Bad!"}
        stopped_dir = self.work_root / "stopped1"
        stopped_dir.mkdir(mode=0o700)
        (stopped_dir / "active.json").write_text(json.dumps({"workspace_dir": "/etc"}), encoding="utf-8")
        (stopped_dir / "active.json").chmod(0o600)

        listed = dispatch_worker_command("list-instances", {}, work_root=self.work_root, podman_run=fake_pm)
        by_name = {i["instance"]: i for i in listed["instances"]}  # type: ignore[index]
        self.assertEqual(sorted(by_name), ["escaped1", "live1", "stopped1"])
        self.assertTrue(by_name["live1"]["workspace_present"])
        self.assertFalse(by_name["escaped1"]["workspace_present"])
        self.assertEqual(by_name["escaped1"]["workspace_dir"], "")
        self.assertFalse(by_name["stopped1"]["workspace_present"])

        # Delete cleans up pod + leftover runtime session dir, preserves workspace unless purge=True
        d1 = cmd_delete_instance(
            {"instance": "live1", "purge_workspace": False},
            work_root=self.work_root,
            podman_run=fake_pm,
            runtime_root_resolver=lambda: self.rt_base,
        )
        self.assertEqual(d1, {"removed": True, "workspace_purged": False})
        self.assertTrue((self.work_root / "live1").is_dir())
        self.assertFalse(leftover_rt.exists())
        d2 = cmd_delete_instance(
            {"instance": "live1", "purge_workspace": True},
            work_root=self.work_root,
            podman_run=fake_pm,
            runtime_root_resolver=lambda: self.rt_base,
        )
        self.assertEqual(d2, {"removed": False, "workspace_purged": True})
        self.assertFalse((self.work_root / "live1").exists())

        # _cleanup_runtime_sessions handles unavailable runtime_root, bad sid, and pod without oc.session label
        worker_mod._cleanup_runtime_sessions(
            [_SESS_32],
            lambda: (_ for _ in ()).throw(WorkerError("no_rt", "nope")),
        )
        worker_mod._cleanup_runtime_sessions(["not-hex"], lambda: self.rt_base)
        self.assertEqual(
            cmd_delete_instance(
                {"instance": "live1"},
                work_root=self.work_root,
                podman_run=lambda _b, a: '[{"Id":""},{"Id":"' + ("c" * 64) + '","Labels":{}}]' if a[:2] == ("pod", "ls") else "",
            ),
            {"removed": True, "workspace_purged": False},
        )
        self.assertIsNone(worker_mod._stream_fileno(object()))
        self.assertFalse(worker_mod._is_valid_workspace_child(self.work_root, "live1", ""))
        self.assertFalse(worker_mod._safe_rmtree_child(self.work_root, "missing-child"))

        # run_command: serve-session + one-shot list-instances + payload podman_bin + WorkerError JSON + _extract_relay_sources
        fake_bin = self.root / "fake-podman"
        fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
        fake_bin.chmod(0o700)
        seen_bins: list[str] = []

        def tracking_pm(pb: str, args: Sequence[str]) -> str:
            seen_bins.append(pb)
            return fake_pm(pb, args)

        out_one = io.BytesIO()
        rc = run_command("list-instances", {}, out_stream=out_one, work_root=self.work_root, podman_run=tracking_pm)
        self.assertEqual(rc, 0)
        self.assertIn("instances", json.loads(out_one.getvalue().decode("utf-8")))
        self.assertEqual(seen_bins[-1], "/usr/bin/podman")

        # payload["podman_bin"] is validated and honored when podman_bin kwarg is omitted
        out_custom = io.BytesIO()
        rc_custom = run_command(
            "list-instances",
            {"podman_bin": str(fake_bin)},
            out_stream=out_custom,
            work_root=self.work_root,
            podman_run=tracking_pm,
        )
        self.assertEqual(rc_custom, 0)
        self.assertEqual(seen_bins[-1], str(fake_bin))

        # explicit podman_bin kwarg takes precedence over payload["podman_bin"]
        out_explicit = io.BytesIO()
        rc_explicit = run_command(
            "list-instances",
            {"podman_bin": "/ignored"},
            out_stream=out_explicit,
            podman_bin="/usr/bin/podman",
            work_root=self.work_root,
            podman_run=tracking_pm,
        )
        self.assertEqual(rc_explicit, 0)
        self.assertEqual(seen_bins[-1], "/usr/bin/podman")

        # one-shot WorkerError emits structured JSON error line and returns 1 (no traceback)
        out_bad_bin = io.BytesIO()
        rc_bad_bin = run_command(
            "list-instances",
            {"podman_bin": "relative-podman"},
            out_stream=out_bad_bin,
            work_root=self.work_root,
            podman_run=tracking_pm,
        )
        self.assertEqual(rc_bad_bin, 1)
        err_obj = json.loads(out_bad_bin.getvalue().decode("utf-8"))
        self.assertFalse(err_obj["ok"])
        self.assertEqual(err_obj["error"]["code"], "invalid_podman_bin")

        out_bad_cmd = io.BytesIO()
        rc_bad_cmd = run_command("no-such-cmd", {}, out_stream=out_bad_cmd, work_root=self.work_root, podman_run=fake_pm)
        self.assertEqual(rc_bad_cmd, 1)
        self.assertEqual(json.loads(out_bad_cmd.getvalue().decode("utf-8"))["error"]["code"], "unknown_command")

        out_srv = io.BytesIO()
        in_srv = io.BytesIO(json.dumps({"v": 1, "id": 1, "op": "retire", "params": {}}).encode() + b"\n")
        rc2 = run_command(
            "serve-session",
            {"podman_bin": str(fake_bin)},
            bundle_files={"oc_openai/session_relay.py": b"# s\n", "oc_openai/managed/relay.py": b"# r\n"},
            in_stream=in_srv,
            out_stream=out_srv,
            work_root=self.work_root,
            podman_run=fake_pm,
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(
            worker_mod._extract_relay_sources({"oc_openai/session_relay.py": b"a", "oc_openai/managed/relay.py": b"b"}),
            {"session_relay.py": b"a", "relay.py": b"b"},
        )
        self.assertEqual(worker_mod._extract_relay_sources(None), {})

        # _safe_rmtree_child / purge_workspace handles agent-created 0500/0000 dirs without following symlinks
        outside_dir = self.root / "outside-dir"
        outside_dir.mkdir(mode=0o700)
        outside_sentinel = outside_dir / "outside-sentinel.txt"
        outside_sentinel.write_text("keep", encoding="utf-8")
        ro_inst = self.work_root / "roinst"
        ro_inst.mkdir(mode=0o700)
        ro_ws = ro_inst / "ws-0123456789ab"
        ro_ws.mkdir(mode=0o700)
        dir_0500 = ro_ws / "d0500"
        dir_0500.mkdir(mode=0o700)
        (dir_0500 / "f.txt").write_text("x", encoding="utf-8")
        (dir_0500 / "f.txt").chmod(0o400)
        dir_0500.chmod(0o500)
        dir_0000 = ro_ws / "d0000"
        dir_0000.mkdir(mode=0o700)
        nested_0000 = dir_0000 / "inner"
        nested_0000.mkdir(mode=0o700)
        (nested_0000 / "g.txt").write_text("y", encoding="utf-8")
        nested_0000.chmod(0o000)
        dir_0000.chmod(0o000)
        os.symlink(outside_dir, ro_ws / "escape-dir-link")
        os.symlink(outside_sentinel, ro_ws / "escape-link")
        ro_inst.chmod(0o500)
        d_ro = cmd_delete_instance(
            {"instance": "roinst", "purge_workspace": True},
            work_root=self.work_root,
            podman_run=lambda _b, _a: "",
            runtime_root_resolver=lambda: self.rt_base,
        )
        self.assertEqual(d_ro, {"removed": False, "workspace_purged": True})
        self.assertFalse(ro_inst.exists())
        self.assertEqual(outside_sentinel.read_text(encoding="utf-8"), "keep")

        # Deep nesting (depth 5000) with a 0000 leaf and low RLIMIT_NOFILE in a child process
        def _build_deep_tree(root_dir: Path, depth: int, *, lock_leaf: bool) -> None:
            cur_fd = os.open(root_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                for _ in range(depth):
                    os.mkdir("d", 0o700, dir_fd=cur_fd)
                    nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
                    os.close(cur_fd)
                    cur_fd = nxt
                if lock_leaf:
                    os.mkdir("leaf0", 0o700, dir_fd=cur_fd)
                    lfd = os.open("leaf0", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
                    try:
                        os.fchmod(lfd, 0o000)
                    finally:
                        os.close(lfd)
            finally:
                os.close(cur_fd)

        deep_inst = self.work_root / "deep1"
        deep_inst.mkdir(mode=0o700)
        deep_ws = deep_inst / "ws-0123456789ab"
        deep_ws.mkdir(mode=0o700)
        _build_deep_tree(deep_ws, 5000, lock_leaf=True)
        self.assertEqual(
            cmd_delete_instance(
                {"instance": "deep1", "purge_workspace": True},
                work_root=self.work_root,
                podman_run=lambda _b, _a: "",
                runtime_root_resolver=lambda: self.rt_base,
            ),
            {"removed": False, "workspace_purged": True},
        )
        self.assertFalse(deep_inst.exists())

        # Low RLIMIT_NOFILE child process removes depth-300 tree with bounded open fds
        nofile_inst = self.work_root / "deepnf"
        nofile_inst.mkdir(mode=0o700)
        nofile_ws = nofile_inst / "ws-0123456789ab"
        nofile_ws.mkdir(mode=0o700)
        _build_deep_tree(nofile_ws, 300, lock_leaf=True)
        repo_root = Path(__file__).resolve().parents[1]
        nf_script = (
            "import resource, sys; from pathlib import Path; "
            "soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE); "
            "resource.setrlimit(resource.RLIMIT_NOFILE, (min(32, hard), hard)); "
            "from oc_remote.worker import _safe_rmtree_child; "
            "assert _safe_rmtree_child(Path(sys.argv[1]), sys.argv[2]) is True"
        )
        nf_proc = subprocess.run(
            [sys.executable, "-B", "-c", nf_script, str(self.work_root), "deepnf"],
            env={"PYTHONPATH": str(repo_root), "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(nf_proc.returncode, 0, nf_proc.stderr)
        self.assertFalse(nofile_inst.exists())

        # Unremovable entry (both file unlink and subdir rmdir) returns structured JSON error and exit code 1
        stuck_inst = self.work_root / "stuck1"
        stuck_inst.mkdir(mode=0o700)
        (stuck_inst / "locked.txt").write_text("x", encoding="utf-8")
        stuck_sub = stuck_inst / "sub"
        stuck_sub.mkdir(mode=0o700)
        out_stuck_f = io.BytesIO()
        with mock.patch("os.unlink", side_effect=PermissionError(1, "Operation not permitted")):
            rc_stuck_f = run_command(
                "delete-instance",
                {"instance": "stuck1", "purge_workspace": True},
                out_stream=out_stuck_f,
                work_root=self.work_root,
                podman_run=lambda _b, _a: "",
            )
        self.assertEqual(rc_stuck_f, 1)
        self.assertEqual(json.loads(out_stuck_f.getvalue().decode("utf-8"))["error"]["code"], "workspace_purge_failed")
        stuck_sub.mkdir(mode=0o700, exist_ok=True)
        out_stuck = io.BytesIO()
        with mock.patch("os.rmdir", side_effect=PermissionError(1, "Operation not permitted")):
            rc_stuck = run_command(
                "delete-instance",
                {"instance": "stuck1", "purge_workspace": True},
                out_stream=out_stuck,
                work_root=self.work_root,
                podman_run=lambda _b, _a: "",
            )
        self.assertEqual(rc_stuck, 1)
        stuck_obj = json.loads(out_stuck.getvalue().decode("utf-8"))
        self.assertFalse(stuck_obj["ok"])
        self.assertEqual(stuck_obj["error"]["code"], "workspace_purge_failed")
        self.assertTrue(stuck_inst.exists())
        # Inode mismatch on '..' ascent fails closed with workspace_purge_failed
        sub_fd = os.open(stuck_sub, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with self.assertRaises(WorkerError) as cm_asc:
            worker_mod._ascend_and_rmdir(sub_fd, "sub", (-1, -1))
        self.assertEqual(cm_asc.exception.code, "workspace_purge_failed")
        worker_mod._safe_rmtree_child(self.work_root, "stuck1")
        self.assertFalse(stuck_inst.exists())

        # _run_attach_main hook (with and without OC_ATTACH_* + custom OC_PODMAN_BIN)
        hook_calls: list[tuple[str, str, str]] = []
        self.assertTrue(
            worker_mod._run_attach_main(
                {"OC_ATTACH_SUBCMD": "attach-shell", "OC_ATTACH_TARGET": "live1", "OC_PODMAN_BIN": "/opt/podman"},
                attach_fn=lambda s, t, *, podman_bin: hook_calls.append((s, t, podman_bin)),
            )
        )
        self.assertEqual(hook_calls, [("attach-shell", "live1", "/opt/podman")])
        self.assertFalse(worker_mod._run_attach_main({}, attach_fn=lambda *_a, **_k: None))

        # Executing worker source as __main__ runs _run_attach_main and replaces process via sanitized os.execve
        worker_file = Path(str(worker_mod.__file__))
        worker_src = worker_file.read_text(encoding="utf-8")
        main_exec: list[tuple[str, list[str], dict[str, str]]] = []
        main_ns: dict[str, object] = {
            "__name__": "__main__",
            "__file__": str(worker_file),
            "OC_ATTACH_SUBCMD": "attach-shell",
            "OC_ATTACH_TARGET": "live1",
            "OC_PODMAN_BIN": str(fake_bin),
        }
        with (
            mock.patch.dict(os.environ, {"CONTAINER_HOST": "unix:///evil", "TERM": "xterm-256color"}),
            mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["pm"], 0, f"{_AGENT_CID}\n", "")),
            mock.patch("os.execve", side_effect=lambda p, a, e: main_exec.append((p, list(a), dict(e)))),
        ):
            exec(compile(worker_src, str(worker_file), "exec"), main_ns)  # noqa: S102
        self.assertEqual(len(main_exec), 1)
        self.assertEqual(main_exec[0][1], [str(fake_bin), "exec", "-it", "-w", "/sandbox", _AGENT_CID, "/bin/sh"])
        self.assertEqual(main_exec[0][2].get("TERM"), "xterm-256color")
        self.assertNotIn("CONTAINER_HOST", main_exec[0][2])

        with self.assertRaises(WorkerError):
            dispatch_worker_command("bogus-cmd", {}, work_root=self.work_root, podman_run=fake_pm)

        # list_instances with non-existent work_root and default work_root=None
        with mock.patch("pathlib.Path.home", return_value=self.root / "nohome"):
            self.assertEqual(cmd_list_instances({}, podman_run=lambda _b, _a: ""), {"instances": []})
            self.assertEqual(cmd_delete_instance({"instance": "none1"}, podman_run=lambda _b, _a: ""), {"removed": False, "workspace_purged": False})

        # lookup_active_workspace & _is_valid_workspace_child custody edge cases
        self.assertIsNone(lookup_active_workspace(self.root / "no-work-root", "absent"))
        self.assertIsNone(lookup_active_workspace(self.work_root, "absent"))
        bad_dir = self.work_root / "baddir"
        bad_dir.mkdir(mode=0o700)
        (bad_dir / "active.json").mkdir(mode=0o700)
        self.assertIsNone(lookup_active_workspace(self.work_root, "baddir"))
        fifo_dir = self.work_root / "fifodir"
        fifo_dir.mkdir(mode=0o700)
        os.mkfifo(fifo_dir / "active.json", 0o600)
        self.assertIsNone(lookup_active_workspace(self.work_root, "fifodir"))
        big_dir = self.work_root / "bigdir"
        big_dir.mkdir(mode=0o700)
        (big_dir / "active.json").write_bytes(b"{" + b" " * 17_000 + b"}")
        (big_dir / "active.json").chmod(0o600)
        self.assertIsNone(lookup_active_workspace(self.work_root, "bigdir"))
        bad_json = self.work_root / "badjson"
        bad_json.mkdir(mode=0o700)
        (bad_json / "active.json").write_text("{bad", encoding="utf-8")
        (bad_json / "active.json").chmod(0o600)
        self.assertIsNone(lookup_active_workspace(self.work_root, "badjson"))
        (bad_json / "active.json").write_text("[]", encoding="utf-8")
        self.assertIsNone(lookup_active_workspace(self.work_root, "badjson"))
        with mock.patch("os.read", side_effect=OSError("io")):
            self.assertIsNone(lookup_active_workspace(self.work_root, "badjson"))
        self.assertFalse(worker_mod._is_valid_workspace_child(self.root / "no-root", "x", str(self.root / "no-root" / "x" / "ws-0123456789ab")))
        self.assertFalse(worker_mod._is_valid_workspace_child(self.work_root, "no-inst", str(self.work_root / "no-inst" / "ws-0123456789ab")))
        self.assertFalse(worker_mod._is_valid_workspace_child(self.work_root, "badjson", str(self.work_root / "badjson" / "ws-0123456789ab")))
        self.assertFalse(worker_mod._safe_rmtree_child(self.root / "no-parent", "x"))

        # run_attach_entry validates podman_bin and uses sanitized execve env (preserving safe TERM only)
        exec_calls: list[tuple[str, Sequence[str], Mapping[str, str]]] = []
        with mock.patch.dict(
            os.environ,
            {
                "CONTAINER_HOST": "unix:///evil",
                "CONTAINERS_CONF": "/evil/conf",
                "CONTAINERS_STORAGE_CONF": "/evil/storage.conf",
                "LD_PRELOAD": "/evil.so",
                "TERM": "xterm-256color",
            },
        ):
            worker_mod.run_attach_entry(
                "attach-shell",
                "live1",
                podman_bin=str(fake_bin),
                podman_run=fake_pm,
                exec_fn=lambda p, a, e: exec_calls.append((p, a, dict(e))),
            )
        self.assertEqual(exec_calls[0][1], [str(fake_bin), "exec", "-it", "-w", "/sandbox", _AGENT_CID, "/bin/sh"])
        attach_env = exec_calls[0][2]
        self.assertEqual(attach_env.get("TERM"), "xterm-256color")
        for forbidden in ("CONTAINER_HOST", "CONTAINERS_CONF", "CONTAINERS_STORAGE_CONF", "LD_PRELOAD"):
            self.assertNotIn(forbidden, attach_env)
        with mock.patch.dict(os.environ, {"TERM": "bad\nterm"}):
            self.assertNotIn("TERM", worker_mod._sanitized_attach_env())
        with self.assertRaises(WorkerError):
            worker_mod.run_attach_entry(
                "attach-shell",
                "live1",
                podman_bin="podman",
                podman_run=fake_pm,
                exec_fn=lambda p, a, e: exec_calls.append((p, a, dict(e))),
            )

        sup_fail = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files={"../escape.py": b"x"},
            podman_run=fake_pm,
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp),
            runtime_root_resolver=lambda: self.rt_base,
            tunnel_wait_s=0.5,
        )
        prep_f = sup_fail.op_prepare_session(
            {
                "session_id": _SESS_32, "sid12": _SESS_32[:12], "instance": "fail1",
                "slot_count": 1, "ttl_seconds": 60, "push_workspace": False,
                "agent_image_id": _IMG_AGENT, "relay_image_id": _IMG_RELAY,
            }
        )
        s_in = Path(str(prep_f["remote_ssh_in_socks"][0]))  # type: ignore[index]
        s_srv = _make_unix_server(s_in)
        self._stack.callback(s_srv.close)
        with self.assertRaises(WorkerError):
            sup_fail.op_bind_bridges_and_create_relays(
                {"slots": [{"index": 0, "port": 8401, "incarnation": "i", "generation": 1, "proof_hex": _PROOF_HEX}]}
            )
        sup_fail.relay_source_files = {"session_relay.py": b"# ok\n"}
        (sup_fail.session_dir / "s0" / "grant" / "lifetime").unlink()  # type: ignore[operator]
        sup_fail.podman_run = mock.Mock(side_effect=WorkerError("pm", "create failed"))
        with self.assertRaises(WorkerError):
            sup_fail.op_bind_bridges_and_create_relays(
                {"slots": [{"index": 0, "port": 8401, "incarnation": "i", "generation": 1, "proof_hex": _PROOF_HEX}]}
            )
        sup_fail.revoke_relays_fail_closed(remove_pod=False)

        # attach argv builders
        self.assertEqual(
            build_attach_exec_argv("attach-tui", _SESS_32, podman_run=fake_pm),
            ["/usr/bin/podman", "attach", _AGENT_CID],
        )
        with self.assertRaises(WorkerError):
            build_attach_exec_argv("bad-sub", "live1", podman_run=fake_pm)
        with self.assertRaises(WorkerError):
            build_attach_exec_argv("attach-shell", "live1", podman_run=lambda _b, _a: "")

        # _default_podman_run: validates podman_bin AND passes minimal sanitized env (stripping CONTAINER_HOST/LD_PRELOAD)
        with mock.patch.dict(os.environ, {"CONTAINER_HOST": "unix:///evil", "LD_PRELOAD": "/evil.so"}):
            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["pm"], 0, "ok\n", "")) as mrun:
                self.assertEqual(worker_mod._default_podman_run(str(fake_bin), ("info",)), "ok\n")
                passed_env = mrun.call_args.kwargs["env"]
                self.assertNotIn("CONTAINER_HOST", passed_env)
                self.assertNotIn("LD_PRELOAD", passed_env)
                self.assertEqual(passed_env["PATH"], "/usr/bin:/bin")
        with mock.patch.object(worker_mod, "_verified_run_user_dir", return_value=None):
            self.assertNotIn("XDG_RUNTIME_DIR", worker_mod._sanitized_podman_env())
        with mock.patch.object(worker_mod, "_verified_run_user_dir", return_value=Path("/run/user/1000")):
            self.assertEqual(worker_mod._sanitized_podman_env()["XDG_RUNTIME_DIR"], "/run/user/1000")
        with self.assertRaises(WorkerError):
            worker_mod._default_podman_run("podman", ("info",))
        with self.assertRaises(WorkerError):
            worker_mod._default_podman_run(str(self.root / "no-such-bin"), ("info",))
        fake_bin.chmod(0o777)
        with self.assertRaises(WorkerError):
            worker_mod._default_podman_run(str(fake_bin), ("info",))
        fake_bin.chmod(0o700)
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["pm"], 1, "", "boom")):
            with self.assertRaises(WorkerError):
                worker_mod._default_podman_run(str(fake_bin), ("info",))
        with mock.patch("subprocess.run", side_effect=OSError("missing")):
            with self.assertRaises(WorkerError):
                worker_mod._default_podman_run(str(fake_bin), ("info",))
        with mock.patch("os.getxattr", return_value=b"system_u:object_r:container_file_t:s0\x00"):
            self.assertEqual(worker_mod._default_read_xattr(self.root), "system_u:object_r:container_file_t:s0")
        with mock.patch.object(Path, "read_bytes", return_value=b"system_u:system_r:container_t:s0\n\x00"):
            self.assertEqual(worker_mod._default_read_proc_label(1), "system_u:system_r:container_t:s0")

        # revoke_relays_fail_closed handles purge_workspace=True & missing pod/container errors gracefully
        sup_err = RemoteSessionSupervisor(
            work_root=self.work_root,
            podman_run=mock.Mock(side_effect=WorkerError("pm", "fail")),
        )
        sup_err.instance = "gone"
        sup_err.pod_id = _POD_ID
        gone_inst = self.work_root / "gone"
        gone_inst.mkdir(mode=0o700)
        ws_gone = gone_inst / "ws-111122223333"
        ws_gone.mkdir(mode=0o700)
        sup_err.workspace_dir = ws_gone
        sup_err.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
        self.assertFalse(ws_gone.exists())
        self.assertTrue(gone_inst.is_dir())


if __name__ == "__main__":
    unittest.main()
