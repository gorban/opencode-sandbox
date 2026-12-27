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
        self.agent_state: dict[str, object] = {"Status": "running", "Running": True, "Pid": 5555}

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
            cid = args[-1]
            if cid == _RELAY_CID_0:
                return json.dumps([{"Id": cid, "Image": _IMG_RELAY}])
            return json.dumps([{"Id": cid, "Image": _IMG_AGENT, "State": dict(self.agent_state)}])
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
            sup.op_create_agent_and_inspect({"opencode_json": {"model": "x"}})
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
            sup.op_create_agent_and_inspect({"opencode_json": {"model": "x"}})
        self.assertEqual(err_c2.exception.code, "invalid_phase")

        # 4. Phase B start relays and verify
        post = sup.op_start_relays_and_verify({})
        self.assertEqual(post["relays"][0]["ready_mac_hex"], _READY_MAC)  # type: ignore[index]

        # 5. Phase C-pre create agent and inspect (grants stay inactive until verify-agent-started + activate-grants!)
        agent_res = sup.op_create_agent_and_inspect({"opencode_json": {"model": "x"}, "agent_mem": "2g"})
        self.assertEqual(agent_res["agent_container_id"], _AGENT_CID)
        self.assertTrue(agent_res["opencode_xdg_valid"])
        self.assertTrue(agent_res["opencode_xdg_empty"])
        self.assertEqual(lease.status(), "pending")
        with self.assertRaises(WorkerError) as err_act_early:
            sup.op_activate_grants({})
        self.assertEqual(err_act_early.exception.code, "agent_not_verified")
        # Phase C-post verify started, then activate grants
        ver_res = sup.op_verify_agent_started({})
        self.assertEqual(ver_res["status"], "running")
        self.assertTrue(ver_res["opencode_xdg_valid"])
        self.assertTrue(ver_res["opencode_xdg_empty"])
        self.assertEqual(
            set(ver_res["opencode_xdg_mount_labels"]),  # type: ignore[arg-type]
            {"/etc/opencode-xdg", "/etc/opencode-xdg/opencode", "/etc/opencode-xdg/restore-xdg.sh"},
        )
        act_res = sup.op_activate_grants({})
        self.assertTrue(act_res["grants_active"])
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
        self.assertEqual(tuple(agent_create_call[-2:]), (_IMG_AGENT, "--standalone"))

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

    def test_retire_reports_pod_removal_failure_and_preserves_workspace(self) -> None:
        fake_pm = FakePodman()

        def failing_podman(binary, args):
            if args[:2] == ("pod", "rm"):
                raise WorkerError("podman_error", "synthetic removal failure")
            return fake_pm(binary, args)

        sup = RemoteSessionSupervisor(
            work_root=self.work_root,
            podman_run=failing_podman,
            seccomp_builder=lambda p: derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp),
            runtime_root_resolver=lambda: self.rt_base,
        )
        prep = sup.op_prepare_session({
            "session_id": _SESS_32, "sid12": _SESS_32[:12], "instance": "work1",
            "slot_count": 1, "ttl_seconds": 60, "agent_image_id": _IMG_AGENT, "relay_image_id": _IMG_RELAY,
        })
        workspace = Path(prep["workspace_dir"])
        with self.assertRaisesRegex(WorkerError, "Remote pod removal did not complete") as caught:
            sup.op_retire({"purge_workspace": True})
        self.assertEqual(caught.exception.code, "pod_retire_failed")
        self.assertTrue(sup.retired)
        self.assertTrue(workspace.is_dir())
        self.assertFalse((self.rt_base / "oc-rs" / _SESS_32[:12]).exists())

    def test_failed_retire_keeps_reused_workspace_claimed_until_explicit_delete(self):
        podman = FakePodman()
        fail_removal = False

        def run(binary, args):
            if fail_removal and args[:2] == ("pod", "rm"):
                raise WorkerError("podman_error", "synthetic removal failure")
            return podman(binary, args)

        def supervisor():
            return RemoteSessionSupervisor(
                work_root=self.work_root, podman_run=run, runtime_root_resolver=lambda: self.rt_base,
                seccomp_builder=lambda p: derive_remote_seccomp_profile(p, base_profile_path=self.base_seccomp),
            )

        def prepare(sup, sid, image):
            return sup.op_prepare_session({
                "session_id": sid, "sid12": sid[:12], "instance": "work1", "slot_count": 1,
                "ttl_seconds": 60, "agent_image_id": image, "relay_image_id": _IMG_RELAY,
            })

        first = supervisor()
        workspace = Path(prepare(first, _SESS_32, _IMG_AGENT)["workspace_dir"])
        (workspace / "fixture").write_text("keep me")
        first.op_retire({})
        second = supervisor()
        second_id = "b" * 32
        second_image = "e" * 64
        self.assertTrue(prepare(second, second_id, second_image)["workspace_reused"])
        fail_removal = True
        with self.assertRaisesRegex(WorkerError, "Remote pod removal did not complete"):
            second.op_retire({"purge_workspace": True})
        self.assertFalse(second.revoke_relays_fail_closed(remove_pod=True))
        self.assertEqual(lookup_active_workspace(self.work_root, "work1")["agent_image_id"], second_image)
        with self.assertRaisesRegex(WorkerError, "already has an active pod") as caught:
            prepare(supervisor(), "c" * 32, _IMG_AGENT)
        self.assertEqual(caught.exception.code, "instance_already_active")
        fail_removal = False
        self.assertEqual(cmd_delete_instance(
            {"instance": "work1"}, work_root=self.work_root, podman_run=run,
            runtime_root_resolver=lambda: self.rt_base,
        ), {"removed": True, "workspace_purged": False})
        self.assertEqual((workspace / "fixture").read_text(), "keep me")
        third = supervisor()
        self.assertTrue(prepare(third, "c" * 32, _IMG_AGENT)["workspace_reused"])
        third.op_retire({})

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
        # Deadline set at 100.0 for one second, then one look before it and one at it.
        clock = iter([100.0, 100.9, 101.0])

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
        with os.fdopen(rfd, "rb", buffering=0) as in_pipe:
            serve_session_loop(sup_ttl, in_pipe, out_ttl, monotonic=lambda: next(clock))
        self.assertEqual(list(clock), [])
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
            ["/usr/bin/podman", "start", "-ai", "--sig-proxy=false", "--detach-keys=", _AGENT_CID],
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

        # A failed pod removal keeps the workspace available for explicit recovery.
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
        self.assertFalse(sup_err.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True))
        self.assertTrue(ws_gone.exists())
        self.assertTrue(gone_inst.is_dir())

    def test_claude_t2c_relay_slot_selection_bridge_cap_and_source_isolation(self) -> None:
        fake_pm = FakePodman()
        relay_cids = iter(["4" * 64, "8" * 64])
        orig_call = fake_pm.__call__

        def _multi_pm(podman_bin: str, args: tuple[str, ...]) -> str:
            if args[0] == "create" and "oc.role=provider-relay" in args:
                cid = next(relay_cids)
                fake_pm.calls.append((podman_bin, *args))
                for tok in args:
                    if tok.startswith("path="):
                        fake_pm.ready_paths[cid] = Path(tok.split("=", 1)[1])
                return cid + "\n"
            return orig_call(podman_bin, args)

        bundle_files = {
            "oc_openai/session_relay.py": b"# http relay\n",
            "oc_openai/managed/relay.py": b"# lease helper\n",
            "oc_claude/t2c_relay.py": b"# claude t2c relay\n",
            "oc_claude/t2c_shim.py": b"#!/usr/bin/env python3\n# shim\n",
        }
        extracted = worker_mod._extract_relay_sources(bundle_files)
        self.assertEqual(set(extracted), {"session_relay.py", "relay.py", "t2c_relay.py", "t2c_shim.py"})

        sup = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files=extracted,
            podman_run=_multi_pm,
            set_sock_con=lambda _ctx: None,
            seccomp_builder=lambda p: (p.write_text("{}", encoding="utf-8") and "a" * 64) or "a" * 64,
            read_xattr=lambda _p: "system_u:object_r:container_file_t:s0:c1,c2",
            read_proc_label=lambda _pid: "system_u:system_r:container_t:s0:c1,c2",
            runtime_root_resolver=lambda: self.rt_base,
        )
        prep = sup.op_prepare_session(
            {
                "session_id": _SESS_32,
                "sid12": _SESS_32[:12],
                "instance": "clmix",
                "slot_count": 2,
                "ttl_seconds": 300,
                "agent_image_id": _IMG_AGENT,
                "relay_image_id": _IMG_RELAY,
            }
        )
        servers = [_make_unix_server(Path(p)) for p in prep["remote_ssh_in_socks"]]  # type: ignore[union-attr]
        try:
            # Invalid relay_kind fails closed before creating slots
            with self.assertRaises(WorkerError) as bad_kind:
                sup.op_bind_bridges_and_create_relays(
                    {
                        "slots": [
                            {"index": 0, "port": 8401, "incarnation": "inc0", "generation": 1, "proof_hex": _PROOF_HEX, "relay_kind": "bogus"},
                            {"index": 1, "port": 8402, "incarnation": "inc1", "generation": 1, "proof_hex": _PROOF_HEX, "relay_kind": "claude_t2c"},
                        ]
                    }
                )
            self.assertEqual(bad_kind.exception.code, "invalid_relay_kind")

            # Missing claude relay source fails closed cleanly
            sup_nosrc = RemoteSessionSupervisor(
                work_root=self.work_root,
                relay_source_files={"session_relay.py": b"# only http\n"},
                podman_run=_multi_pm,
                set_sock_con=lambda _ctx: None,
                seccomp_builder=lambda p: (p.write_text("{}", encoding="utf-8") and "a" * 64) or "a" * 64,
                runtime_root_resolver=lambda: self.rt_base,
            )
            sup_nosrc.session_id = _SESS_32
            sup_nosrc.slot_count = 1
            sup_nosrc.session_dir = sup.session_dir
            sup_nosrc.seccomp_path = sup.seccomp_path
            sup_nosrc.relay_mcs_levels = list(sup.relay_mcs_levels)
            with self.assertRaises(WorkerError) as no_src:
                sup_nosrc._populate_slot_source(sup.session_dir / "s0" / "source", relay_kind="claude_t2c")  # type: ignore[operator]
            self.assertEqual(no_src.exception.code, "missing_claude_relay_source")

            # Mixed http (slot 0, port 8401) + claude_t2c (slot 1, port 8402)
            sup.op_bind_bridges_and_create_relays(
                {
                    "slots": [
                        {"index": 0, "port": 8401, "incarnation": "inc0", "generation": 1, "proof_hex": _PROOF_HEX, "relay_kind": "http"},
                        {"index": 1, "port": 8402, "incarnation": "inc1", "generation": 1, "proof_hex": _PROOF_HEX, "relay_kind": "claude_t2c"},
                    ]
                }
            )
            self.assertEqual(sup.slots[0].relay_kind, "http")
            self.assertEqual(sup.slots[0].bridge._max_conns, 8)
            self.assertEqual(sup.slots[1].relay_kind, "claude_t2c")
            self.assertEqual(sup.slots[1].bridge._max_conns, 12)
            self.assertEqual(sorted(os.listdir(sup.slots[0].slot_dir / "source")), ["relay.py", "session_relay.py"])
            self.assertEqual(sorted(os.listdir(sup.slots[1].slot_dir / "source")), ["relay.py", "t2c_relay.py"])

            relay_creates = [c for c in fake_pm.calls if c[1] == "create" and "oc.role=provider-relay" in c]
            self.assertEqual(len(relay_creates), 2)
            for create_cmd in relay_creates:
                self.assertIn(f"--memory={worker_mod.RELAY_MEMORY_LIMIT}", create_cmd)
                self.assertIn(f"--memory-swap={worker_mod.RELAY_MEMORY_LIMIT}", create_cmd)
                self.assertNotIn("--memory=128m", create_cmd)
                self.assertNotIn("--memory-swap=128m", create_cmd)
            self.assertIn("/source/session_relay.py", relay_creates[0])
            self.assertIn("/source/t2c_relay.py", relay_creates[1])
            self.assertIn("-B", relay_creates[1])
            self.assertNotIn("-I", relay_creates[1])
        finally:
            sup.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            for srv in servers:
                srv.close()

    def test_claude_routes_strict_1to1_binding_staging_attestation_and_cleanup(self) -> None:
        import hashlib as _hashlib

        shim_bytes = b"#!/usr/bin/env python3\nprint('ok')\n"
        fake_pm = FakePodman()
        relay_cids = iter(["4" * 64, "8" * 64, "9" * 64])
        orig_call = fake_pm.__call__

        def _multi_pm(podman_bin: str, args: tuple[str, ...]) -> str:
            if args[0] == "create" and "oc.role=provider-relay" in args:
                cid = next(relay_cids)
                fake_pm.calls.append((podman_bin, *args))
                for tok in args:
                    if tok.startswith("path="):
                        fake_pm.ready_paths[cid] = Path(tok.split("=", 1)[1])
                return cid + "\n"
            return orig_call(podman_bin, args)

        # (a) HTTP-only session rejects claude_routes or claude-agent provider
        sup_http = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files={"session_relay.py": b"#h\n", "relay.py": b"#r\n"},
            podman_run=_multi_pm,
            set_sock_con=lambda _ctx: None,
            seccomp_builder=lambda p: (p.write_text("{}", encoding="utf-8") and "a" * 64) or "a" * 64,
            read_xattr=lambda _p: "system_u:object_r:container_file_t:s0:c1,c2",
            read_proc_label=lambda _pid: "system_u:system_r:container_t:s0:c1,c2",
            runtime_root_resolver=lambda: self.rt_base,
        )
        prep_h = sup_http.op_prepare_session(
            {
                "session_id": "b" * 32,
                "sid12": "b" * 12,
                "instance": "httponly",
                "slot_count": 1,
                "ttl_seconds": 300,
                "agent_image_id": _IMG_AGENT,
                "relay_image_id": _IMG_RELAY,
            }
        )
        srv_h = _make_unix_server(Path(prep_h["remote_ssh_in_socks"][0]))  # type: ignore[index]
        try:
            sup_http.op_bind_bridges_and_create_relays(
                {"slots": [{"index": 0, "port": 8401, "incarnation": "i0", "generation": 1, "proof_hex": _PROOF_HEX}]}
            )
            sup_http.op_inspect_relays_prestart({})
            sup_http.op_start_relays_and_verify({})
            with self.assertRaises(WorkerError) as e_forbid:
                sup_http.op_create_agent_and_inspect(
                    {"opencode_json": {"provider": {}}, "claude_routes": {"models": {}, "default_route": {}}}
                )
            self.assertEqual(e_forbid.exception.code, "invalid_claude_routes")
            with self.assertRaises(WorkerError) as e_prov:
                sup_http.op_create_agent_and_inspect(
                    {"opencode_json": {"providers": {"claude-agent": {"models": {}}}}}
                )
            self.assertEqual(e_prov.exception.code, "invalid_claude_routes")
            with self.assertRaises(WorkerError) as e_prov2:
                sup_http.op_create_agent_and_inspect(
                    {"opencode_json": {"provider": {"claude-agent": {"models": {}}}}}
                )
            self.assertEqual(e_prov2.exception.code, "invalid_claude_routes")
            rep_h = sup_http.op_create_agent_and_inspect({"opencode_json": {"providers": {"openai": {}}}})
            self.assertNotIn("claude_mount_labels", rep_h)
            self.assertFalse((sup_http.session_dir / "agent-claude").exists())  # type: ignore[operator]
        finally:
            sup_http.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            srv_h.close()

        # (b) Mixed http (8401) + claude_t2c (8402): strict 1:1 checks, staging, attestation, cleanup
        model_id = "oc-claude-0123456789abcdef"
        tok = "tok_" + "a" * 32
        valid_routes = {
            "models": {model_id: {"port": 8402, "worker_token": tok}},
            "default_route": {"port": 8402, "worker_token": tok},
        }
        valid_oc = {"providers": {"openai": {}, "claude-agent": {"models": {model_id: {"name": "Claude"}}}}}
        sup = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files={
                "session_relay.py": b"#h\n",
                "relay.py": b"#r\n",
                "t2c_relay.py": b"#c\n",
                "t2c_shim.py": shim_bytes,
            },
            podman_run=_multi_pm,
            set_sock_con=lambda _ctx: None,
            seccomp_builder=lambda p: (p.write_text("{}", encoding="utf-8") and "a" * 64) or "a" * 64,
            read_xattr=lambda _p: f"system_u:object_r:container_file_t:{sup.agent_mcs_level}",
            read_proc_label=lambda _pid: "system_u:system_r:container_t:s0:c1,c2",
            runtime_root_resolver=lambda: self.rt_base,
        )
        prep = sup.op_prepare_session(
            {
                "session_id": _SESS_32,
                "sid12": _SESS_32[:12],
                "instance": "clbind",
                "slot_count": 2,
                "ttl_seconds": 300,
                "agent_image_id": _IMG_AGENT,
                "relay_image_id": _IMG_RELAY,
            }
        )
        srvs = [_make_unix_server(Path(p)) for p in prep["remote_ssh_in_socks"]]  # type: ignore[union-attr]
        try:
            sup.op_bind_bridges_and_create_relays(
                {
                    "slots": [
                        {"index": 0, "port": 8401, "incarnation": "i0", "generation": 1, "proof_hex": _PROOF_HEX, "relay_kind": "http"},
                        {"index": 1, "port": 8402, "incarnation": "i1", "generation": 1, "proof_hex": _PROOF_HEX, "relay_kind": "claude_t2c"},
                    ]
                }
            )
            sup.op_inspect_relays_prestart({})
            sup.op_start_relays_and_verify({})

            bad_cases: list[tuple[object, dict[str, object]]] = [
                (None, valid_oc),
                ({"models": {}}, valid_oc),
                ({"models": {model_id: {"port": 8402, "worker_token": tok}}, "default_route": {"port": 8402, "worker_token": float("nan")}}, valid_oc),
                ({"models": {f"oc-claude-{i:016x}": {"port": 8402, "worker_token": "x" * 200} for i in range(400)}, "default_route": {"port": 8402, "worker_token": "x" * 200}}, valid_oc),
                ({"models": {}, "default_route": {"port": 8402, "worker_token": tok}}, valid_oc),
                ({"models": {"claude-sonnet-4-6": {"port": 8402, "worker_token": tok}}, "default_route": {"port": 8402, "worker_token": tok}}, valid_oc),
                ({"models": {model_id: {"port": 8401, "worker_token": tok}}, "default_route": {"port": 8401, "worker_token": tok}}, valid_oc),
                ({"models": {model_id: {"port": 8402, "worker_token": "short"}}, "default_route": {"port": 8402, "worker_token": "short"}}, valid_oc),
                ({"models": {model_id: {"port": 8402, "worker_token": tok}}, "default_route": {"port": 8402, "worker_token": "other_" + "b" * 32}}, valid_oc),
                (valid_routes, {"providers": {"claude-agent": {"models": {"oc-claude-ffffffffffffffff": {}}}}}),
                (valid_routes, {"providers": {}}),
            ]
            for bad_routes, bad_oc in bad_cases:
                with self.assertRaises(WorkerError) as err:
                    sup.op_create_agent_and_inspect({"opencode_json": bad_oc, "claude_routes": bad_routes})
                self.assertEqual(err.exception.code, "invalid_claude_routes")

            # Conflicting worker_token for two models sharing the same claude_t2c port rejected
            model_id2 = "oc-claude-fedcba9876543210"
            tok2 = "tok_" + "b" * 32
            with self.assertRaises(WorkerError) as err_conflict:
                worker_mod._validate_claude_routes(
                    {
                        "models": {
                            model_id: {"port": 8402, "worker_token": tok},
                            model_id2: {"port": 8402, "worker_token": tok2},
                        },
                        "default_route": {"port": 8402, "worker_token": tok},
                    },
                    claude_ports={8402},
                    opencode_json={"providers": {"claude-agent": {"models": {model_id: {}, model_id2: {}}}}},
                )
            self.assertEqual(err_conflict.exception.code, "invalid_claude_routes")

            # Empty relay source bytes for claude_t2c rejected
            sup_empty_rel = RemoteSessionSupervisor(
                work_root=self.work_root,
                relay_source_files={"t2c_relay.py": b"", "relay.py": b"#r\n"},
            )
            with self.assertRaises(WorkerError) as err_empty_rel:
                sup_empty_rel._populate_slot_source(self.root / "empty-rel-src", relay_kind="claude_t2c")
            self.assertEqual(err_empty_rel.exception.code, "missing_claude_relay_source")

            # Orphaned claude_t2c slot (extra claude_t2c port not in claude_routes) rejected
            with self.assertRaises(WorkerError) as err_orphan:
                worker_mod._validate_claude_routes(valid_routes, claude_ports={8402, 8403}, opencode_json=valid_oc)
            self.assertEqual(err_orphan.exception.code, "invalid_claude_routes")

            # Coexisting singular provider.claude-agent is rejected even when claude_ports is non-empty
            with self.assertRaises(WorkerError) as err_singular:
                worker_mod._validate_claude_routes(
                    valid_routes,
                    claude_ports={8402},
                    opencode_json={**valid_oc, "provider": {"claude-agent": {"models": {model_id: {}}}}},
                )
            self.assertEqual(err_singular.exception.code, "invalid_claude_routes")

            # Non-empty empty-config directory fails BEFORE podman create / grant activation
            pre_ec = sup.session_dir / "agent-claude" / "empty-config"  # type: ignore[operator]
            pre_ec.parent.mkdir(mode=0o700, exist_ok=True)
            os.chmod(pre_ec.parent, 0o700)
            pre_ec.mkdir(mode=0o700, exist_ok=True)
            os.chmod(pre_ec, 0o700)
            (pre_ec / "leaked").write_text("x", encoding="utf-8")
            with self.assertRaises(WorkerError) as err_nonempty:
                sup.op_create_agent_and_inspect({"opencode_json": valid_oc, "claude_routes": valid_routes})
            self.assertEqual(err_nonempty.exception.code, "invalid_empty_config")
            self.assertFalse(sup.agent_create_attempted)
            (pre_ec / "leaked").unlink()

            # Missing shim bytes fails closed
            orig_sources = sup.relay_source_files
            sup.relay_source_files = {k: v for k, v in orig_sources.items() if k != "t2c_shim.py"}
            with self.assertRaises(WorkerError) as err_shim:
                sup.op_create_agent_and_inspect({"opencode_json": valid_oc, "claude_routes": valid_routes})
            self.assertEqual(err_shim.exception.code, "missing_claude_shim")
            sup.relay_source_files = orig_sources

            # Valid launch stages exact files, mounts, env, and returns Phase C-post attestation after start
            sup.read_proc_label = lambda _pid: f"system_u:system_r:container_t:{sup.agent_mcs_level}"
            create_reply = sup.op_create_agent_and_inspect({"opencode_json": valid_oc, "claude_routes": valid_routes})
            self.assertEqual(create_reply["agent_container_id"], _AGENT_CID)
            self.assertIn("claude_shim_sha256", create_reply)
            self.assertEqual(create_reply["claude_shim_sha256"], _hashlib.sha256(shim_bytes).hexdigest())
            self.assertTrue(create_reply["claude_empty_config_empty"])
            self.assertFalse(sup.agent_started_verified)
            ver_reply = sup.op_verify_agent_started({})
            self.assertEqual(ver_reply["status"], "running")
            self.assertIn("claude_mount_labels", ver_reply)
            self.assertEqual(ver_reply["claude_shim_sha256"], _hashlib.sha256(shim_bytes).hexdigest())
            self.assertTrue(ver_reply["claude_empty_config_empty"])
            expected_lbl = f"system_u:object_r:container_file_t:{sup.agent_mcs_level}"
            self.assertEqual(
                ver_reply["claude_mount_labels"],
                {
                    "/run/oc-claude/shim": expected_lbl,
                    "/etc/oc-claude/routes.json": expected_lbl,
                    "/run/oc-claude/empty-config": expected_lbl,
                },
            )
            act_reply = sup.op_activate_grants({})
            self.assertTrue(act_reply["grants_active"])
            ac_dir = sup.session_dir / "agent-claude"  # type: ignore[operator]
            self.assertEqual(stat.S_IMODE((ac_dir / "shim").lstat().st_mode), 0o500)
            self.assertEqual(stat.S_IMODE((ac_dir / "routes.json").lstat().st_mode), 0o400)
            self.assertEqual(stat.S_IMODE((ac_dir / "empty-config").lstat().st_mode), 0o500)

            # On-disk shim custody: modifying on-disk shim changes attested hash; bad mode/missing/read-fail refused
            tampered_shim = b"#!/usr/bin/env python3\nprint('tampered')\n"
            os.chmod(ac_dir / "shim", 0o700)
            (ac_dir / "shim").write_bytes(tampered_shim)
            os.chmod(ac_dir / "shim", 0o500)
            att_tampered = sup._collect_claude_attestation(ac_dir / "shim", ac_dir / "routes.json", ac_dir / "empty-config")
            self.assertEqual(att_tampered["claude_shim_sha256"], _hashlib.sha256(tampered_shim).hexdigest())
            os.chmod(ac_dir / "shim", 0o600)
            with self.assertRaises(WorkerError) as err_mode:
                sup._collect_claude_attestation(ac_dir / "shim", ac_dir / "routes.json", ac_dir / "empty-config")
            self.assertEqual(err_mode.exception.code, "invalid_claude_shim_custody")
            os.chmod(ac_dir / "shim", 0o500)
            with mock.patch.object(worker_mod, "_read_bounded_fd", return_value=None):
                with self.assertRaises(WorkerError) as err_read:
                    sup._collect_claude_attestation(ac_dir / "shim", ac_dir / "routes.json", ac_dir / "empty-config")
                self.assertEqual(err_read.exception.code, "invalid_claude_shim_custody")
            (ac_dir / "shim").unlink()
            with self.assertRaises(WorkerError) as err_open:
                sup._collect_claude_attestation(ac_dir / "shim", ac_dir / "routes.json", ac_dir / "empty-config")
            self.assertEqual(err_open.exception.code, "invalid_claude_shim_custody")
            agent_create = [c for c in fake_pm.calls if c[1] == "create" and "oc.role=agent" in c][-1]
            self.assertIn(f"{ac_dir / 'shim'}:/run/oc-claude/shim:ro,Z,nosuid,nodev", agent_create)
            self.assertIn(f"{ac_dir / 'routes.json'}:/etc/oc-claude/routes.json:ro,Z,nosuid,nodev,noexec", agent_create)
            self.assertIn(f"{ac_dir / 'empty-config'}:/run/oc-claude/empty-config:ro,Z,nosuid,nodev,noexec", agent_create)
            self.assertIn("OPENCODE_CLAUDE_PATH=/run/oc-claude/shim", agent_create)
            self.assertIn("CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config", agent_create)

            # Revoke cleans up session_dir including 0500 empty-config and 0400/0500 files
            sdir = sup.session_dir
            sup.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            self.assertFalse(sdir.exists())  # type: ignore[union-attr]
        finally:
            sup.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            for srv in srvs:
                srv.close()

    def test_remote_l3_workspace_competing_credential_scan_fail_closed(self) -> None:
        ws = self.root / "ws-l3"
        ws.mkdir(mode=0o700)
        sub = ws / "sub"
        sub.mkdir(mode=0o700)

        # Clean workspace + clean subdir passes
        self.assertEqual(worker_mod.scan_remote_workspace_claude_credentials(ws), ())
        self.assertEqual(worker_mod.scan_remote_workspace_claude_credentials(ws, agent_cwd="/sandbox/sub"), ())

        # Missing/unopenable root, wrong root uid, missing subdir -> fail closed
        self.assertTrue(worker_mod.scan_remote_workspace_claude_credentials(self.root / "no-such-ws"))
        self.assertTrue(worker_mod.scan_remote_workspace_claude_credentials(ws, expected_uid=os.geteuid() + 1))
        self.assertTrue(worker_mod.scan_remote_workspace_claude_credentials(ws, agent_cwd="/sandbox/missing"))

        # Benign files in all JSON/JSONC candidate slots pass cleanly
        (ws / ".claude").mkdir(mode=0o700)
        (ws / ".claude" / "settings.json").write_text('{"theme": "dark", "env": {"OTHER": "1"}}\n', encoding="utf-8")
        (ws / ".claude" / "settings.local.json").write_text('{"env": "not-dict"}\n', encoding="utf-8")
        (ws / ".claude.json").write_text('{"numStartups": 1}\n', encoding="utf-8")
        (ws / ".local" / "share" / "opencode").mkdir(parents=True, mode=0o700)
        (ws / ".local" / "share" / "opencode" / "auth.json").write_text('{"openai": {"key": "ok"}}\n', encoding="utf-8")
        (ws / ".config" / "opencode").mkdir(parents=True, mode=0o700)
        (ws / ".config" / "opencode" / "opencode.json").write_text(
            '{"provider": {"openai": {"apiKey": "x"}, "anthropic": {"options": {"baseURL": "u"}}}}\n', encoding="utf-8",
        )
        (ws / ".config" / "opencode" / "opencode.jsonc").write_text(
            '// header comment\n/* block comment */\n{"provider": "none", "note": "a\\"b//c"}\n// trailing eof',
            encoding="utf-8",
        )
        self.assertEqual(worker_mod.scan_remote_workspace_claude_credentials(ws), ())
        # Exercise unclosed /* comment (fail closed!), unclosed string, and escaped backslash in JSONC stripper
        self.assertIsNone(worker_mod._l3_parse_bounded_json(b'{"a": 1} /* unclosed', allow_jsonc=True))
        self.assertEqual(worker_mod._l3_strip_jsonc_comments('{"a": "x\\\\"}/*c*/'), '{"a": "x\\\\"}\n')
        self.assertIsNone(worker_mod._l3_parse_bounded_json(b'{"a": "unterminated', allow_jsonc=True))

        # Nested intermediate ancestor directories are scanned along the walk from ws to cwd
        nested_ws = self.root / "ws-nested"
        (nested_ws / "a" / "b").mkdir(parents=True, mode=0o700)
        self.assertEqual(worker_mod.scan_remote_workspace_claude_credentials(nested_ws, agent_cwd="/sandbox/a/b"), ())
        (nested_ws / "a" / ".claude").mkdir(mode=0o700)
        (nested_ws / "a" / ".claude" / ".credentials.json").write_text("{}", encoding="utf-8")
        nested_hits = worker_mod.scan_remote_workspace_claude_credentials(nested_ws, agent_cwd="/sandbox/a/b")
        self.assertIn("competing_cred:cwd_1:claude_credentials_json", nested_hits)
        (nested_ws / "a" / ".claude" / ".credentials.json").unlink()
        # Symlinked intermediate cwd dir and wrong-uid intermediate cwd dir fail closed
        sym_decoy = self.root / "ws-nested-decoy"
        sym_decoy.mkdir(mode=0o700)
        (nested_ws / "sym").symlink_to(sym_decoy)
        self.assertIn(
            "untrusted_cred_candidate:cwd_1:untrusted",
            worker_mod.scan_remote_workspace_claude_credentials(nested_ws, agent_cwd="/sandbox/sym/leaf"),
        )
        real_fstat_cwd = os.fstat
        cwd_fstat_n = [0]

        def _fake_cwd_fstat(fd: int):
            cwd_fstat_n[0] += 1
            st = real_fstat_cwd(fd)
            if cwd_fstat_n[0] == 2:
                return type("St", (), {"st_mode": st.st_mode, "st_uid": os.geteuid() + 1, "st_size": st.st_size})()
            return st

        with mock.patch.object(worker_mod.os, "fstat", side_effect=_fake_cwd_fstat):
            self.assertIn(
                "untrusted_cred_candidate:cwd_1:untrusted",
                worker_mod.scan_remote_workspace_claude_credentials(nested_ws, agent_cwd="/sandbox/a/b"),
            )
        # Direct library calls with non-/sandbox cwd or traversal/empty/NUL segments fail closed
        self.assertIn(
            "untrusted_cred_candidate:cwd:outside_sandbox",
            worker_mod.scan_remote_workspace_claude_credentials(nested_ws, agent_cwd="/etc"),
        )
        for bad_seg_cwd in ("/sandbox/..", "/sandbox/.", "/sandbox/a//b", "/sandbox/a/\x00b"):
            self.assertIn(
                "untrusted_cred_candidate:cwd:invalid_segment",
                worker_mod.scan_remote_workspace_claude_credentials(nested_ws, agent_cwd=bad_seg_cwd),
                msg=repr(bad_seg_cwd),
            )

        # Common hostile-file parity table: BOTH local t2c_preflight and remote worker MUST refuse every entry
        from oc_claude import t2c_preflight as _local_pre

        hostile_table: list[tuple[tuple[str, ...], str]] = [
            ((".claude", ".credentials.json"), "{}"),
            ((".claude", "settings.json"), '{"apiKeyHelper": "/evil", "apiKeyHelper": ""}'),
            ((".claude", "settings.json"), '{"env": {"ANTHROPIC_API_KEY": "sk", "ANTHROPIC_API_KEY": ""}}'),
            ((".claude", "settings.json"), '{"x": NaN}'),
            ((".claude", "settings.local.json"), '{"x": Infinity}'),
            ((".claude.json",), '{"primaryApiKey": "sk", "primaryApiKey": ""}'),
            ((".claude.json",), '{"nested": {"a": 1, "a": 2}}'),
            ((".claude.json",), '{"x": -Infinity}'),
            ((".local", "share", "opencode", "auth.json"), '{"anthropic": {"k": "sk"}, "anthropic": {}}'),
            ((".local", "share", "opencode", "auth.json"), '{"x": NaN}'),
            ((".config", "opencode", "opencode.json"), '{"provider": {"anthropic": {"apiKey": "sk"}, "anthropic": {}}}'),
            ((".config", "opencode", "opencode.json"), '{"a": 1, "a": 2}'),
            ((".config", "opencode", "opencode.jsonc"), '{\n// c\r"provider": {"anthropic": {"options": {"apiKey": "sk"}}}\n}'),
            ((".config", "opencode", "opencode.jsonc"), '{\n// c\u2028"provider": {"anthropic": {"options": {"apiKey": "sk"}}}\n}'),
            ((".config", "opencode", "opencode.jsonc"), '{\n// c\u2029"provider": {"anthropic": {"options": {"apiKey": "sk"}}}\n}'),
            ((".config", "opencode", "opencode.jsonc"), '{} /* unclosed'),
            ((".config", "opencode", "opencode.jsonc"), '// c\n{"provider": {"anthropic": {"apiKey": "sk"}, "anthropic": {}}}\n'),
            ((".config", "opencode", "opencode.jsonc"), '{"x": Infinity}'),
        ]
        for hidx, (rel_parts, body) in enumerate(hostile_table):
            hdir = self.root / f"parity-{hidx}"
            target = hdir.joinpath(*rel_parts)
            target.parent.mkdir(parents=True, mode=0o700)
            target.write_text(body, encoding="utf-8")
            local_hits = _local_pre.scan_competing_credentials(home_dir=hdir)
            remote_hits = worker_mod.scan_remote_workspace_claude_credentials(hdir)
            self.assertTrue(local_hits, msg=f"local scanner missed {rel_parts}: {body!r}")
            self.assertTrue(remote_hits, msg=f"remote scanner missed {rel_parts}: {body!r}")

        # Competing credential detections across all 7 files + <rel_cwd>
        cases = [
            (ws / ".claude" / ".credentials.json", "{}"),
            (ws / ".claude" / "settings.json", '{"apiKeyHelper": "/bin/x"}'),
            (ws / ".claude" / "settings.json", '{"env": {"ANTHROPIC_API_KEY": "sk"}}'),
            (ws / ".claude" / "settings.local.json", '{"env": {"CLAUDE_CODE_OAUTH_TOKEN": "tok"}}'),
            (ws / ".claude.json", '{"oauthAccount": {"id": 1}}'),
            (ws / ".local" / "share" / "opencode" / "auth.json", '{"claude/work": {"t": 1}}'),
            (ws / ".config" / "opencode" / "opencode.json", '{"provider": {"claude-agent": {"apiKey": "k"}}}'),
            (ws / ".config" / "opencode" / "opencode.jsonc", '// c\n{"provider": {"anthropic": {"options": {"headers": {"x": "1"}}}}}'),
            (sub / ".claude" / ".credentials.json", "{}"),
        ]
        for target, body in cases:
            clean_ws = self.root / f"ws-case-{len(os.listdir(self.root))}"
            clean_ws.mkdir(mode=0o700)
            (clean_ws / "sub").mkdir(mode=0o700)
            rel = target.relative_to(ws)
            dst = clean_ws / rel
            dst.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            dst.write_text(body, encoding="utf-8")
            hits = worker_mod.scan_remote_workspace_claude_credentials(clean_ws, agent_cwd="/sandbox/sub")
            self.assertTrue(any(h.startswith("competing_cred:") for h in hits), (rel, hits))

        # Malformed, non-dict, deeply nested, symlink parent/leaf, FIFO, oversized, EACCES, non-owner -> fail closed
        trap_ws = self.root / "ws-traps"
        trap_ws.mkdir(mode=0o700)
        (trap_ws / ".claude.json").write_text("not-json", encoding="utf-8")
        self.assertTrue(any("malformed_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))
        (trap_ws / ".claude.json").write_text("[1, 2]", encoding="utf-8")
        self.assertTrue(any("malformed_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))
        deep = '{"a":' * 35 + '1' + '}' * 35
        (trap_ws / ".claude.json").write_text(deep, encoding="utf-8")
        self.assertTrue(any("malformed_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))
        (trap_ws / ".claude.json").unlink()

        # Symlinked leaf & FIFO & oversized & non-owner parent/leaf & EACCES & read OSError
        (trap_ws / "real.json").write_text("{}", encoding="utf-8")
        (trap_ws / ".claude.json").symlink_to(trap_ws / "real.json")
        self.assertTrue(any("untrusted_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))
        (trap_ws / ".claude.json").unlink()

        os.mkfifo(trap_ws / ".claude.json", 0o600)
        self.assertTrue(any("untrusted_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))
        (trap_ws / ".claude.json").unlink()

        (trap_ws / ".claude.json").write_bytes(b" " * (worker_mod._CLAUDE_L3_MAX_BYTES + 1))
        self.assertTrue(any("untrusted_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))
        (trap_ws / ".claude.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(worker_mod, "_read_bounded_fd", return_value=None):
            self.assertTrue(any("untrusted_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))
        with mock.patch.object(worker_mod, "_read_bounded_fd", side_effect=OSError("io")):
            self.assertTrue(any("untrusted_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))
        (trap_ws / ".claude.json").unlink()

        # Symlinked parent directory (.claude -> target) and non-owner parent directory
        target_d = trap_ws / "real-claude"
        target_d.mkdir(mode=0o700)
        (trap_ws / ".claude").symlink_to(target_d)
        self.assertTrue(any("untrusted_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))
        (trap_ws / ".claude").unlink()
        (trap_ws / ".claude").mkdir(mode=0o700)
        real_fstat = os.fstat
        calls_fstat = [0]

        def _fake_fstat_parent(fd: int):
            calls_fstat[0] += 1
            st = real_fstat(fd)
            if calls_fstat[0] == 2:
                return type("St", (), {"st_mode": st.st_mode, "st_uid": os.geteuid() + 1, "st_size": st.st_size})()
            return st

        with mock.patch.object(worker_mod.os, "fstat", side_effect=_fake_fstat_parent):
            self.assertTrue(any("untrusted_cred_candidate" in h for h in worker_mod.scan_remote_workspace_claude_credentials(trap_ws)))

        # Full op_start_agent_and_activate_grants refuses BEFORE agent_create_attempted when <rel_cwd> has creds
        fake_pm = FakePodman()
        sup = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files={
                "relay.py": b"#r\n",
                "t2c_relay.py": b"#c\n",
                "t2c_shim.py": b"#!/usr/bin/env python3\n",
            },
            podman_run=fake_pm,
            set_sock_con=lambda _ctx: None,
            seccomp_builder=lambda p: (p.write_text("{}", encoding="utf-8") and "a" * 64) or "a" * 64,
            read_xattr=lambda _p: "system_u:object_r:container_file_t:s0:c1,c2",
            read_proc_label=lambda _pid: "system_u:system_r:container_t:s0:c1,c2",
            runtime_root_resolver=lambda: self.rt_base,
        )
        prep = sup.op_prepare_session(
            {
                "session_id": "c" * 32,
                "sid12": "c" * 12,
                "instance": "l3refuse",
                "slot_count": 1,
                "ttl_seconds": 300,
                "agent_image_id": _IMG_AGENT,
                "relay_image_id": _IMG_RELAY,
            }
        )
        srv = _make_unix_server(Path(prep["remote_ssh_in_socks"][0]))  # type: ignore[index]
        try:
            sup.op_bind_bridges_and_create_relays(
                {"slots": [{"index": 0, "port": 8402, "incarnation": "i0", "generation": 1, "proof_hex": _PROOF_HEX, "relay_kind": "claude_t2c"}]}
            )
            sup.op_inspect_relays_prestart({})
            sup.op_start_relays_and_verify({})
            cwd_sub = sup.workspace_dir / "proj"  # type: ignore[operator]
            (cwd_sub / ".claude").mkdir(parents=True, mode=0o700)
            (cwd_sub / ".claude" / ".credentials.json").write_text("{}", encoding="utf-8")
            mid = "oc-claude-0123456789abcdef"
            tok = "tok_" + "a" * 32
            with self.assertRaises(WorkerError) as err_l3:
                sup.op_create_agent_and_inspect(
                    {
                        "cwd": "/sandbox/proj",
                        "opencode_json": {"providers": {"claude-agent": {"models": {mid: {}}}}},
                        "claude_routes": {
                            "models": {mid: {"port": 8402, "worker_token": tok}},
                            "default_route": {"port": 8402, "worker_token": tok},
                        },
                    }
                )
            self.assertEqual(err_l3.exception.code, "competing_claude_credentials")
            self.assertFalse(sup.agent_create_attempted)
            self.assertEqual(sup.agent_container_id, "")
            self.assertIn(b"pending", (sup.slots[0].slot_dir / "grant" / "state").read_bytes())
        finally:
            sup.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            srv.close()

    def test_claude_t2c_real_process_chain_shim_relay_bridge_broker(self) -> None:
        import struct as _struct
        from oc_claude import t2c_relay as _t2c_relay_mod

        repo_root = Path(__file__).resolve().parents[1]
        relay_src = (repo_root / "oc_claude" / "t2c_relay.py").read_bytes()
        managed_src = (repo_root / "oc_openai" / "managed" / "relay.py").read_bytes()
        shim_src = (repo_root / "oc_claude" / "t2c_shim.py").read_bytes()

        slot_dir = self.rt_base / "chain-s0"
        for sub in ("source", "p", "grant", "proof", "agent-claude"):
            (slot_dir / sub).mkdir(parents=True, mode=0o700)

        # Populate /source using real RemoteSessionSupervisor._populate_slot_source
        sup = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files={"t2c_relay.py": relay_src, "relay.py": managed_src, "t2c_shim.py": shim_src},
        )
        sup._populate_slot_source(slot_dir / "source", relay_kind="claude_t2c")
        self.assertEqual(sorted(os.listdir(slot_dir / "source")), ["relay.py", "t2c_relay.py"])

        incarnation = "chaininc"
        generation = 1
        proof_bytes = bytes.fromhex(_PROOF_HEX)
        (slot_dir / "proof" / "relay").write_bytes(proof_bytes)
        (slot_dir / "proof" / "relay").chmod(0o600)
        (slot_dir / "grant" / "lock").write_bytes(b"")
        (slot_dir / "grant" / "state").write_bytes(grant_record_bytes(incarnation, generation, "pending"))
        lifetime_fd = os.open(slot_dir / "grant" / "lifetime", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        fcntl_mod = __import__("fcntl")
        fcntl_mod.flock(lifetime_fd, fcntl_mod.LOCK_EX | fcntl_mod.LOCK_NB)

        # Build candidate port list inside 8401..8416 with PID-derived start offset to avoid
        # parallel test contention; only retry with a fresh port when bind hits EADDRINUSE.
        all_ports = list(range(8401, 8417))
        offset = os.getpid() % len(all_ports)
        candidate_ports = all_ports[offset:] + all_ports[:offset]

        ssh_in_sock = self.rt_base / "chain-ssh-in.sock"
        broker_srv = _make_unix_server(ssh_in_sock)
        broker_events: dict[str, object] = {}

        def _recv_exact(conn: socket.socket, n: int) -> bytes:
            buf = bytearray()
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    raise EOFError("short read")
                buf.extend(chunk)
            return bytes(buf)

        def _broker_worker() -> None:
            broker_srv.settimeout(8.0)
            conn, _ = broker_srv.accept()
            with conn:
                conn.settimeout(8.0)
                preface = _recv_exact(conn, len(_t2c_relay_mod.PROOF_PREFIX) + 32)
                broker_events["proof_ok"] = preface == (_t2c_relay_mod.PROOF_PREFIX + proof_bytes)
                open_len = _struct.unpack("!I", _recv_exact(conn, 4))[0]
                broker_events["open"] = json.loads(_recv_exact(conn, open_len).decode("utf-8"))
                # Send a tool call control_request to the sandbox shim
                req_line = b'{"type":"control_request","request_id":"req-1","request":{"subtype":"mcp_message","server_name":"opencode","message":{"method":"tools/call","params":{"name":"mcp__opencode__read"}}}}\n'
                conn.sendall(_struct.pack("!I", len(req_line)) + req_line)
                # Read control_response from sandbox shim
                resp_len = _struct.unpack("!I", _recv_exact(conn, 4))[0]
                broker_events["tool_resp"] = json.loads(_recv_exact(conn, resp_len).decode("utf-8"))
                # Send final result and close
                res_line = b'{"type":"result","subtype":"success","result":"done"}\n'
                conn.sendall(_struct.pack("!I", len(res_line)) + res_line)

        broker_thread = threading.Thread(target=_broker_worker, daemon=True)
        broker_thread.start()

        listener = bind_mcs_unix_listener(
            slot_dir / "p" / "provider.sock", "s0:c10,c20", set_sock_con=lambda _ctx: None, backlog=12,
        )
        bridge = UnixSocketBridge(listener, ssh_in_sock, max_conns=12)
        bridge.start()

        fake_attr = slot_dir / "proc_attr"
        proc_label = b"system_u:system_r:container_t:s0:c10,c20"
        fake_attr.write_bytes(proc_label + b"\x00")
        deadline_ns = time.monotonic_ns() + 30_000_000_000

        # Launch REAL standalone t2c_relay.py in a separate child process (verifying python3 -B imports /source/relay.py)
        relay_code = "\n".join((
            "import pathlib, sys",
            "sys.path.insert(0, sys.argv[1])",
            "import t2c_relay",
            "raise SystemExit(t2c_relay.main(",
            "    ['t2c_relay.py', sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], '--verify-ready'],",
            "    grant_dir=pathlib.Path(sys.argv[6]),",
            "    proof_path=pathlib.Path(sys.argv[7]),",
            "    provider_socket=sys.argv[8],",
            "    attr_path=pathlib.Path(sys.argv[9]),",
            "))",
        ))
        relay_proc: subprocess.Popen[bytes] | None = None
        free_port = candidate_ports[0]
        ready_line = ""
        last_err = ""
        for cand in candidate_ports:
            free_port = cand
            proc = subprocess.Popen(
                [
                    sys.executable, "-B", "-c", relay_code,
                    str(slot_dir / "source"),
                    incarnation, str(generation), str(deadline_ns), str(free_port),
                    str(slot_dir / "grant"), str(slot_dir / "proof" / "relay"),
                    str(slot_dir / "p" / "provider.sock"), str(fake_attr),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            assert proc.stdout is not None and proc.stderr is not None
            ready_line = proc.stdout.readline().decode("ascii", errors="replace").strip()
            if ready_line:
                relay_proc = proc
                break
            err_txt = proc.stderr.read().decode("utf-8", errors="replace").strip()
            proc_rc = proc.wait(timeout=2)
            proc.stdout.close()
            proc.stderr.close()
            last_err = f"rc={proc_rc} port={free_port} stderr={err_txt!r}"
            if "address already in use" in err_txt.lower() or "eaddrinuse" in err_txt.lower():
                continue
            self.fail(f"t2c_relay exited early before readiness: {last_err}")
        if relay_proc is None:
            self.fail(f"t2c_relay could not bind any port in 8401..8416: {last_err}")
        try:
            expected_mac = _t2c_relay_mod.readiness_mac(
                proof_bytes, grant_record_bytes(incarnation, generation, "active"), free_port, proc_label,
            ).hex()
            self.assertEqual(ready_line, f"OC_RELAY_READY {expected_mac}")

            # Activate grant atomically (matching production worker.py) and wait one poll tick
            worker_mod._atomic_write_bytes(
                slot_dir / "grant" / "state", grant_record_bytes(incarnation, generation, "active"), mode=0o400,
            )
            time.sleep(0.12)

            # Stage shim & routes.json and run REAL standalone t2c_shim.py in a separate child process
            staged_shim = slot_dir / "agent-claude" / "shim"
            staged_shim.write_bytes(shim_src)
            staged_shim.chmod(0o500)
            mid = "oc-claude-0123456789abcdef"
            tok = "tok_" + "z" * 32
            staged_routes = slot_dir / "agent-claude" / "routes.json"
            staged_routes.write_text(
                json.dumps({"models": {mid: {"port": free_port, "worker_token": tok}}, "default_route": {"port": free_port, "worker_token": tok}}),
                encoding="utf-8",
            )
            staged_routes.chmod(0o400)

            shim_proc = subprocess.Popen(
                [
                    sys.executable, "-B", "-c",
                    "\n".join((
                        "import importlib.machinery, importlib.util, sys",
                        "loader = importlib.machinery.SourceFileLoader('oc_shim', sys.argv[1])",
                        "spec = importlib.util.spec_from_loader('oc_shim', loader)",
                        "mod = importlib.util.module_from_spec(spec)",
                        "loader.exec_module(mod)",
                        "raise SystemExit(mod.main(['claude', '--model', sys.argv[3], '--output-format', 'stream-json'], routes_path=sys.argv[2]))",
                    )),
                    str(staged_shim), str(staged_routes), mid,
                ],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                assert shim_proc.stdin is not None and shim_proc.stdout is not None
                raw_line1 = shim_proc.stdout.readline().decode("utf-8")
                if not raw_line1:
                    self.fail(f"shim stderr={shim_proc.stderr.read() if shim_proc.stderr else b''!r}")
                line1 = json.loads(raw_line1)
                self.assertEqual(line1["type"], "control_request")
                self.assertEqual(line1["request_id"], "req-1")
                shim_proc.stdin.write(b'{"type":"control_response","response":{"subtype":"success","request_id":"req-1","response":{"content":"file-data"}}}\n')
                shim_proc.stdin.flush()
                shim_proc.stdin.close()
                line2 = json.loads(shim_proc.stdout.readline().decode("utf-8"))
                self.assertEqual(line2["type"], "result")
                self.assertEqual(shim_proc.wait(timeout=5.0), 0)
            finally:
                if shim_proc.poll() is None:
                    shim_proc.kill()
                    shim_proc.wait(timeout=2.0)
                for s in (shim_proc.stdin, shim_proc.stdout, shim_proc.stderr):
                    if s is not None:
                        s.close()

            broker_thread.join(timeout=5.0)
            self.assertTrue(broker_events.get("proof_ok"))
            self.assertEqual(broker_events["open"]["worker_token"], tok)  # type: ignore[index]
            self.assertEqual(broker_events["tool_resp"]["response"]["request_id"], "req-1")  # type: ignore[index]

            # Revoking grant atomically cuts relay promptly
            worker_mod._atomic_write_bytes(
                slot_dir / "grant" / "state", grant_record_bytes(incarnation, generation, "terminal"), mode=0o400,
            )
            self.assertEqual(relay_proc.wait(timeout=5.0), 0)
        finally:
            bridge.close()
            broker_srv.close()
            if relay_proc.poll() is None:
                relay_proc.kill()
                relay_proc.wait(timeout=2.0)
            for s in (relay_proc.stdout, relay_proc.stderr):
                if s is not None:
                    s.close()
            with os.fdopen(lifetime_fd, "rb") as _fh:
                pass

    def test_remote_start_gate2_term_xdg_and_two_phase_verify_start(self) -> None:
        """Gate 2: TERM validation, opencode-xdg dir_fd custody, attach-tui vs attach-shell, and verify-agent-started edges."""
        # 1. _validate_agent_term strict regex
        for good_term in ("xterm-256color", "tmux-256color", "vt100", "screen.xterm-256color", "alacritty+256color"):
            self.assertEqual(worker_mod._validate_agent_term(good_term), good_term)
        self.assertEqual(worker_mod._validate_agent_term(None), "xterm-256color")
        for bad_term in ("", "-lead", ".lead", "xterm;id", "bad space", "a" * 65, 123):
            with self.assertRaises(WorkerError) as e_t:
                worker_mod._validate_agent_term(bad_term)
            self.assertEqual(e_t.exception.code, "invalid_term")

        # 2. _stage_opencode_xdg_dir and _verify_opencode_xdg_dir_fd tampering rejection
        sdir = self.root / "xdg-sess"
        sdir.mkdir(mode=0o700)
        sup_xdg = RemoteSessionSupervisor(work_root=self.work_root, relay_source_files={})
        sup_xdg.session_dir = sdir
        xdg_dir = sup_xdg._stage_opencode_xdg_dir()
        self.assertEqual(stat.S_IMODE(xdg_dir.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((xdg_dir / "opencode").lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((xdg_dir / "restore-xdg.sh").lstat().st_mode), 0o400)
        worker_mod._verify_opencode_xdg_dir_fd(xdg_dir)

        # Tamper cases: extra entry, non-empty opencode/, bad mode on restore-xdg.sh, tampered contents, symlink
        extra = xdg_dir / "sneaky"
        extra.write_text("x", encoding="utf-8")
        with self.assertRaises(WorkerError):
            worker_mod._verify_opencode_xdg_dir_fd(xdg_dir)
        extra.unlink()

        (xdg_dir / "opencode" / "evil.json").write_text("{}", encoding="utf-8")
        self.assertEqual(worker_mod._verify_opencode_xdg_dir_fd(xdg_dir), (True, False))
        (xdg_dir / "opencode" / "evil.json").unlink()

        (xdg_dir / "restore-xdg.sh").chmod(0o600)
        with self.assertRaises(WorkerError):
            worker_mod._verify_opencode_xdg_dir_fd(xdg_dir)
        (xdg_dir / "restore-xdg.sh").write_bytes(b"evil\n")
        (xdg_dir / "restore-xdg.sh").chmod(0o400)
        with self.assertRaises(WorkerError):
            worker_mod._verify_opencode_xdg_dir_fd(xdg_dir)
        (xdg_dir / "restore-xdg.sh").unlink()
        (xdg_dir / "restore-xdg.sh").symlink_to(self.base_seccomp)
        with self.assertRaises(WorkerError):
            worker_mod._verify_opencode_xdg_dir_fd(xdg_dir)

        sym_xdg = self.root / "sym-xdg"
        sym_xdg.symlink_to(xdg_dir)
        with self.assertRaises(WorkerError):
            worker_mod._verify_opencode_xdg_dir_fd(sym_xdg)

        # 3. build_attach_exec_argv: attach-tui queries created+running and uses start -ai --sig-proxy=false --detach-keys=; attach-shell keeps running-only exec
        ps_calls: list[tuple[str, ...]] = []

        def _rec_pm(_bin: str, args: tuple[str, ...]) -> str:
            ps_calls.append(args)
            return _AGENT_CID + "\n"

        tui_argv = build_attach_exec_argv("attach-tui", _SESS_32, podman_run=_rec_pm)
        self.assertEqual(tui_argv, ["/usr/bin/podman", "start", "-ai", "--sig-proxy=false", "--detach-keys=", _AGENT_CID])
        self.assertIn("-a", ps_calls[-1])
        self.assertIn("status=created", ps_calls[-1])

        sh_argv = build_attach_exec_argv("attach-shell", "dev1", podman_run=_rec_pm)
        self.assertEqual(sh_argv[:3], ["/usr/bin/podman", "exec", "-it"])
        self.assertNotIn("-a", ps_calls[-1])

        # 4. op_verify_agent_started single-shot states: created -> poll, exited/stopped/dead -> fail-fast, wrong image -> fail, bad pid -> fail, running -> verified
        fake_pm = FakePodman()
        sup = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files={"session_relay.py": b"#h\n", "relay.py": b"#r\n"},
            podman_run=fake_pm,
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: (p.write_text("{}", encoding="utf-8") and "a" * 64) or "a" * 64,
            read_xattr=lambda _p: f"system_u:object_r:container_file_t:{sup.agent_mcs_level}",
            read_proc_label=lambda _pid: f"system_u:system_r:container_t:{sup.agent_mcs_level}",
            runtime_root_resolver=lambda: self.rt_base,
        )
        prep = sup.op_prepare_session(
            {
                "session_id": _SESS_32, "sid12": _SESS_32[:12], "instance": "g2phase",
                "slot_count": 1, "ttl_seconds": 300, "agent_image_id": _IMG_AGENT, "relay_image_id": _IMG_RELAY,
            }
        )
        srv = _make_unix_server(Path(prep["remote_ssh_in_socks"][0]))  # type: ignore[index]
        try:
            sup.op_bind_bridges_and_create_relays(
                {"slots": [{"index": 0, "port": 8401, "incarnation": "i0", "generation": 1, "proof_hex": _PROOF_HEX}]}
            )
            sup.op_inspect_relays_prestart({})
            sup.op_start_relays_and_verify({})
            with self.assertRaises(WorkerError) as e_pre:
                sup.op_verify_agent_started({})
            self.assertEqual(e_pre.exception.code, "invalid_phase")

            fake_pm.agent_state = {"Status": "created", "Running": False, "Pid": 0}
            sup.op_create_agent_and_inspect({"opencode_json": {"providers": {"openai": {}}}, "term": "tmux-256color"})
            agent_create = [c for c in fake_pm.calls if c[1] == "create" and "oc.role=agent" in c][-1]
            self.assertIn("TERM=tmux-256color", agent_create)
            self.assertIn("XDG_CONFIG_HOME=/etc/opencode-xdg", agent_create)
            self.assertIn("BASH_ENV=/etc/opencode-xdg/restore-xdg.sh", agent_create)
            self.assertIn("ENV=/etc/opencode-xdg/restore-xdg.sh", agent_create)
            self.assertFalse(any(t.startswith("OPENCODE_CONFIG_DIR=") for t in agent_create))

            # Single-shot "created" reply
            self.assertEqual(sup.op_verify_agent_started({}), {"status": "created", "agent_container_id": _AGENT_CID})
            self.assertFalse(sup.agent_started_verified)

            # Fail-fast on dead statuses
            for dead_st in ("exited", "stopped", "dead"):
                fake_pm.agent_state = {"Status": dead_st, "Running": False, "Pid": 0}
                with self.assertRaises(WorkerError) as e_dead:
                    sup.op_verify_agent_started({})
                self.assertEqual(e_dead.exception.code, "agent_exited_before_start")

            # Bad PID rejected
            fake_pm.agent_state = {"Status": "running", "Running": True, "Pid": 0}
            with self.assertRaises(WorkerError) as e_pid:
                sup.op_verify_agent_started({})
            self.assertEqual(e_pid.exception.code, "invalid_agent_pid")

            # Image mismatch rejected
            orig_pm = sup.podman_run
            sup.podman_run = lambda _b, _a: json.dumps([{"Id": _AGENT_CID, "Image": "f" * 64, "State": {"Status": "running", "Running": True, "Pid": 5555}}])
            with self.assertRaises(WorkerError) as e_img:
                sup.op_verify_agent_started({})
            self.assertEqual(e_img.exception.code, "agent_image_mismatch")
            sup.podman_run = orig_pm

            # Running + valid PID -> verified; mismatched agent_container_id on activate-grants rejected, matching succeeds
            fake_pm.agent_state = {"Status": "running", "Running": True, "Pid": 5555}
            v_ok = sup.op_verify_agent_started({})
            self.assertEqual(v_ok["status"], "running")
            self.assertTrue(sup.agent_started_verified)
            with self.assertRaises(WorkerError) as e_cid:
                sup.op_activate_grants({"agent_container_id": "0" * 64})
            self.assertEqual(e_cid.exception.code, "invalid_phase")
            a_ok = sup.op_activate_grants({"agent_container_id": _AGENT_CID})
            self.assertTrue(a_ok["grants_active"])
        finally:
            sup.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            srv.close()

    def test_remote_start_gate2_r2_verify_atomicity_and_inspect_timeout(self) -> None:
        """Gate 2 r2: atomic promotion (Claude attestation & xdg_empty) + bounded :Z inspect timeout."""
        # 1. _default_podman_run converts subprocess.TimeoutExpired into WorkerError("podman_timeout")
        fake_bin = self.root / "fake-pm-to"
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_bin.chmod(0o700)
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["pm"], 3.0)):
            with self.assertRaises(WorkerError) as e_to:
                worker_mod._default_podman_run(str(fake_bin), ("container", "inspect", _AGENT_CID), timeout_s=3.0)
        self.assertEqual(e_to.exception.code, "podman_timeout")

        # 2. Failed Claude attestation or non-empty opencode-xdg/opencode must NOT promote agent_started_verified
        shim_bytes = b"#!/usr/bin/env python3\nprint('ok')\n"
        fake_pm = FakePodman()
        relay_cids = iter(["4" * 64, "8" * 64])
        orig_call = fake_pm.__call__

        def _pm_wrap(podman_bin: str, args: tuple[str, ...]) -> str:
            if args[0] == "create" and "oc.role=provider-relay" in args:
                cid = next(relay_cids)
                for tok in args:
                    if tok.startswith("path="):
                        fake_pm.ready_paths[cid] = Path(tok.split("=", 1)[1])
                return cid + "\n"
            return orig_call(podman_bin, args)

        sup = RemoteSessionSupervisor(
            work_root=self.work_root,
            relay_source_files={
                "session_relay.py": b"#h\n",
                "relay.py": b"#r\n",
                "t2c_relay.py": b"#c\n",
                "t2c_shim.py": shim_bytes,
            },
            podman_run=_pm_wrap,
            set_sock_con=lambda _c: None,
            seccomp_builder=lambda p: (p.write_text("{}", encoding="utf-8") and "a" * 64) or "a" * 64,
            read_xattr=lambda _p: f"system_u:object_r:container_file_t:{sup.agent_mcs_level}",
            read_proc_label=lambda _pid: f"system_u:system_r:container_t:{sup.agent_mcs_level}",
            runtime_root_resolver=lambda: self.rt_base,
        )
        prep = sup.op_prepare_session(
            {
                "session_id": _SESS_32, "sid12": _SESS_32[:12], "instance": "r2atom",
                "slot_count": 1, "ttl_seconds": 300, "agent_image_id": _IMG_AGENT, "relay_image_id": _IMG_RELAY,
            }
        )
        srv = _make_unix_server(Path(prep["remote_ssh_in_socks"][0]))  # type: ignore[index]
        try:
            sup.op_bind_bridges_and_create_relays(
                {"slots": [{"index": 0, "port": 8402, "incarnation": "i0", "generation": 1, "proof_hex": _PROOF_HEX, "relay_kind": "claude_t2c"}]}
            )
            sup.op_inspect_relays_prestart({})
            sup.op_start_relays_and_verify({})
            mid = "oc-claude-0123456789abcdef"
            tok = "tok_" + "a" * 32
            sup.op_create_agent_and_inspect(
                {
                    "opencode_json": {"providers": {"claude-agent": {"models": {mid: {}}}}},
                    "claude_routes": {"models": {mid: {"port": 8402, "worker_token": tok}}, "default_route": {"port": 8402, "worker_token": tok}},
                }
            )
            # (a) Inspect timeout during :Z relabeling returns created+busy without failing
            orig_run = sup.podman_run
            sup.podman_run = lambda _b, _a: (_ for _ in ()).throw(WorkerError("podman_timeout", "timed out"))
            self.assertEqual(
                sup.op_verify_agent_started({}),
                {"status": "created", "busy": True, "agent_container_id": _AGENT_CID},
            )
            self.assertFalse(sup.agent_started_verified)
            # Default podman_run path also passes bounded verify_inspect_timeout_s
            sup.podman_run = worker_mod._default_podman_run
            sup.podman_bin = str(fake_bin)
            with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["pm"], 3.0)) as mrun:
                self.assertEqual(
                    sup.op_verify_agent_started({}),
                    {"status": "created", "busy": True, "agent_container_id": _AGENT_CID},
                )
            self.assertEqual(mrun.call_args.kwargs["timeout"], worker_mod._VERIFY_INSPECT_TIMEOUT_S)
            # Non-timeout inspect error still raises WorkerError
            sup.podman_run = lambda _b, _a: (_ for _ in ()).throw(WorkerError("podman_error", "daemon dead"))
            with self.assertRaises(WorkerError) as e_pe:
                sup.op_verify_agent_started({})
            self.assertEqual(e_pe.exception.code, "podman_error")
            sup.podman_run = orig_run

            # (b) Non-empty opencode-xdg/opencode fails closed without promoting
            fake_pm.agent_state = {"Status": "running", "Running": True, "Pid": 5555}
            assert sup.opencode_xdg_dir is not None
            leaked_xdg = sup.opencode_xdg_dir / "opencode" / "leaked.json"
            leaked_xdg.write_text("{}", encoding="utf-8")
            with self.assertRaises(WorkerError) as e_xdg:
                sup.op_verify_agent_started({})
            self.assertEqual(e_xdg.exception.code, "invalid_opencode_xdg")
            self.assertFalse(sup.agent_started_verified)
            self.assertEqual(sup.agent_container_id, "")
            with self.assertRaises(WorkerError) as e_act1:
                sup.op_activate_grants({"agent_container_id": _AGENT_CID})
            self.assertEqual(e_act1.exception.code, "agent_not_verified")
            leaked_xdg.unlink()

            # (c) Tampered Claude shim fails _collect_claude_attestation WITHOUT promoting agent_started_verified!
            assert sup.claude_staged_paths is not None
            shim_path = sup.claude_staged_paths[0]
            os.chmod(shim_path, 0o600)
            with self.assertRaises(WorkerError) as e_sh:
                sup.op_verify_agent_started({})
            self.assertEqual(e_sh.exception.code, "invalid_claude_shim_custody")
            self.assertFalse(sup.agent_started_verified)
            self.assertEqual(sup.agent_container_id, "")
            with self.assertRaises(WorkerError) as e_act2:
                sup.op_activate_grants({"agent_container_id": _AGENT_CID})
            self.assertEqual(e_act2.exception.code, "agent_not_verified")

            # (d) Restoring valid shim mode -> op_verify_agent_started succeeds, includes agent_image_id, and promotes
            os.chmod(shim_path, 0o500)
            rep_ok = sup.op_verify_agent_started({})
            self.assertEqual(rep_ok["status"], "running")
            self.assertEqual(rep_ok["agent_image_id"], _IMG_AGENT)
            self.assertTrue(sup.agent_started_verified)
            self.assertEqual(sup.agent_container_id, _AGENT_CID)
            self.assertTrue(sup.op_activate_grants({"agent_container_id": _AGENT_CID})["grants_active"])
        finally:
            sup.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            srv.close()

    def test_remote_relay_uses_shared_256m_limit_and_bridges_4_to_8_mib_requests(self) -> None:
        import hashlib

        from oc_openai import session_broker, session_relay
        from oc_remote import bundle as bundle_mod

        self.assertEqual(worker_mod.RELAY_MEMORY_LIMIT, session_relay.RELAY_MEMORY_LIMIT)
        self.assertEqual(worker_mod.RELAY_MEMORY_LIMIT, "256m")

        # Verify in-memory bundle bootstrap loads oc_remote.worker with shared RELAY_MEMORY_LIMIT
        # without any repository PYTHONPATH.
        repo_root = Path(__file__).resolve().parent.parent
        built = bundle_mod.build_remote_bundle(repo_root)
        iso_home = self.root / "iso-home"
        iso_home.mkdir(mode=0o700)
        (iso_home / ".local/share").mkdir(parents=True, mode=0o755)
        install_boot = bundle_mod.build_stdin_bootstrap(
            bundle_hash=built.bundle_hash,
            command="install-bundle",
            payload={},
            tar_bytes=built.tar_bytes,
        )
        iso_env = {"HOME": str(iso_home), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        res_install = subprocess.run(
            [sys.executable, "-IBS", "-"],
            input=install_boot,
            capture_output=True,
            env=iso_env,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_install.returncode, 0, res_install.stderr.decode("utf-8", errors="replace"))
        stub_pm = iso_home / "fake-podman"
        stub_pm.write_text("#!/bin/sh\nprintf '[]\\n'\n", encoding="utf-8")
        stub_pm.chmod(0o755)
        list_boot = bundle_mod.build_stdin_bootstrap(
            bundle_hash=built.bundle_hash,
            command="list-instances",
            payload={"podman_bin": str(stub_pm)},
        )
        res_list = subprocess.run(
            [sys.executable, "-IBS", "-c", "import sys;exec(sys.stdin.buffer.raw.readline(131072))"],
            input=list_boot,
            capture_output=True,
            env=iso_env,
            timeout=15,
            check=False,
        )
        self.assertEqual(
            res_list.returncode,
            0,
            res_list.stderr.decode("utf-8", errors="replace") + res_list.stdout.decode("utf-8", errors="replace"),
        )
        self.assertEqual(json.loads(res_list.stdout.decode("utf-8")).get("instances"), [])

        # Verify real session_relay -> UnixSocketBridge -> upstream socket forwards 4-8 MiB
        # requests (including exact 8 MiB MAX_BODY) intact and refuses >8 MiB with HTTP 413 + /compact.
        sock_dir = self.root / "bridge-8m"
        sock_dir.mkdir(mode=0o700)
        upstream_path = sock_dir / "ssh-in.sock"
        listener_path = sock_dir / "provider.sock"

        upstream_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream_srv.bind(str(upstream_path))
        upstream_srv.listen(4)
        upstream_srv.settimeout(5.0)

        listener_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener_srv.bind(str(listener_path))
        listener_srv.listen(4)
        listener_srv.setblocking(False)

        bridge = UnixSocketBridge(listener_srv, upstream_path, max_conns=4)
        bridge.start()
        proof = b"p" * session_relay.relay.PROOF_SIZE
        lease = mock.MagicMock()
        lease.active.return_value = True

        def _recv_exact(sock: socket.socket, count: int) -> bytes:
            chunks = bytearray()
            while len(chunks) < count:
                part = sock.recv(min(65_536, count - len(chunks)))
                if not part:
                    break
                chunks.extend(part)
            return bytes(chunks)

        try:
            for body_size in (5 * 1024 * 1024, session_relay.MAX_BODY):
                with self.subTest(body_size=body_size):
                    received: dict[str, object] = {}

                    def _upstream_worker() -> None:
                        conn, _ = upstream_srv.accept()
                        try:
                            conn.settimeout(10.0)
                            prefix_len = len(session_relay.relay.PROOF_PREFIX) + len(proof)
                            got_prefix = _recv_exact(conn, prefix_len)
                            raw_len = _recv_exact(conn, session_relay.REQUEST_LENGTH.size)
                            frame_len, = session_relay.REQUEST_LENGTH.unpack(raw_len)
                            payload = _recv_exact(conn, frame_len)
                            received["prefix_ok"] = got_prefix == session_relay.relay.PROOF_PREFIX + proof
                            received["frame_len"] = frame_len
                            received["payload_sha"] = hashlib.sha256(payload).hexdigest()
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        finally:
                            conn.close()

                    up_thread = threading.Thread(target=_upstream_worker, daemon=True)
                    up_thread.start()

                    body = b"x" * body_size
                    req_bytes = (
                        f"POST /v1/responses HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:8401\r\n"
                        f"Content-Length: {body_size}\r\n\r\n"
                    ).encode("ascii") + body
                    expected_sha = hashlib.sha256(req_bytes).hexdigest()

                    w_client, w_relay = socket.socketpair()
                    b_relay = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    b_relay.connect(str(listener_path))
                    try:
                        def _send_req() -> None:
                            w_client.sendall(req_bytes)

                        sender = threading.Thread(target=_send_req, daemon=True)
                        sender.start()
                        with mock.patch.object(
                            session_relay.relay,
                            "deliver",
                            side_effect=lambda _lease, sock, view: sock.send(view),
                        ):
                            session_relay.forward_stream(w_relay, b_relay, lease, proof, time.monotonic() + 15.0)
                        w_relay.close()
                        sender.join(timeout=5.0)
                        up_thread.join(timeout=10.0)
                        w_client.settimeout(2.0)
                        reply = b""
                        while True:
                            chunk = w_client.recv(4096)
                            if not chunk:
                                break
                            reply += chunk
                    finally:
                        w_client.close()
                        w_relay.close()
                        b_relay.close()

                    self.assertTrue(received.get("prefix_ok"))
                    frame_len = int(received["frame_len"])  # type: ignore[arg-type]
                    self.assertEqual(frame_len, len(req_bytes))
                    self.assertLessEqual(frame_len, session_broker.MAX_REQUEST_FRAME)
                    self.assertEqual(received.get("payload_sha"), expected_sha)
                    self.assertTrue(reply.endswith(b"\r\n\r\nok"))

            # Oversized (> 8 MiB) request is refused with HTTP 413 naming /compact and never forwarded.
            upstream_srv.settimeout(2.0)
            forwarded_over: list[bytes] = []

            def _drain_oversized_upstream() -> None:
                try:
                    conn, _ = upstream_srv.accept()
                except TimeoutError:
                    return
                try:
                    conn.settimeout(2.0)
                    forwarded_over.append(conn.recv(64))
                finally:
                    conn.close()

            over_thread = threading.Thread(target=_drain_oversized_upstream, daemon=True)
            over_thread.start()
            w_client, w_relay = socket.socketpair()
            b_relay = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            b_relay.connect(str(listener_path))
            try:
                oversized_hdr = (
                    f"POST /v1/responses HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:8401\r\n"
                    f"Content-Length: {session_relay.MAX_BODY + 1}\r\n\r\n"
                ).encode("ascii")
                w_client.sendall(oversized_hdr)
                with mock.patch.object(
                    session_relay.relay,
                    "deliver",
                    side_effect=lambda _lease, sock, view: sock.send(view),
                ):
                    session_relay.forward_stream(w_relay, b_relay, lease, proof, time.monotonic() + 5.0)
                w_client.settimeout(2.0)
                resp = w_client.recv(4096)
            finally:
                w_client.close()
                w_relay.close()
                b_relay.close()

            over_thread.join(timeout=3.0)
            self.assertIn(b"HTTP/1.1 413 Payload Too Large", resp)
            self.assertIn(b"request_too_large", resp)
            self.assertIn(b"/compact", resp)
            self.assertEqual(b"".join(forwarded_over), b"")
        finally:
            bridge.close()
            upstream_srv.close()


if __name__ == "__main__":
    unittest.main()
