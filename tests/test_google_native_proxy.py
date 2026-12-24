"""Exercise the native proxy with a local socket and no external destination."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import sys
from threading import Event
from types import SimpleNamespace
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from oc_google import native_proxy
from oc_google.native_proxy import (
    NativeProxyError, open_loopback_proxy, relay_connection, verify_namespace_isolation,
)


class NativeProxyTest(unittest.TestCase):
    def test_fixed_unix_connector_preserves_both_halves_and_eof(self):
        with tempfile.TemporaryDirectory() as temporary, open_loopback_proxy() as loopback, \
                socket.socket(socket.AF_UNIX) as unix, ThreadPoolExecutor(max_workers=1) as pool:
            self.assertEqual(loopback.getsockname()[0], "127.0.0.1")
            connector = Path(temporary) / "metadata.sock"
            unix.bind(str(connector))
            unix.listen(1)
            unix.settimeout(2)
            result = pool.submit(relay_connection, loopback, connector, time.monotonic() + 2)
            with socket.create_connection(loopback.getsockname(), timeout=2) as client, unix.accept()[0] as broker:
                broker.settimeout(2)
                client.sendall(b"native")
                client.shutdown(socket.SHUT_WR)
                with broker.makefile("rb") as stream:
                    self.assertEqual(stream.read(20), b"native")
                broker.sendall(b"metadata")
                broker.shutdown(socket.SHUT_WR)
                with client.makefile("rb") as stream:
                    self.assertEqual(stream.read(20), b"metadata")
            result.result(timeout=2)

    def test_extra_bytes_do_not_pass_the_wire_bound(self):
        with tempfile.TemporaryDirectory() as temporary, open_loopback_proxy() as loopback, \
                socket.socket(socket.AF_UNIX) as unix, ThreadPoolExecutor(max_workers=1) as pool:
            connector = Path(temporary) / "metadata.sock"
            unix.bind(str(connector))
            unix.listen(1)
            unix.settimeout(2)
            with patch("oc_google.native_proxy._WIRE_LIMIT", 1):
                result = pool.submit(relay_connection, loopback, connector, time.monotonic() + 2)
                with socket.create_connection(loopback.getsockname(), timeout=2) as client, unix.accept()[0] as broker:
                    broker.settimeout(2)
                    client.sendall(b"ab")
                    client.shutdown(socket.SHUT_WR)
                    with self.assertRaises(NativeProxyError):
                        result.result(timeout=2)
                    self.assertEqual(broker.recv(20), b"")

    def test_namespace_isolation_self_check_refuses_capabilities_interfaces_and_routes(self):
        clean_status = "Name:\tpython3\nCapEff:\t0000000000000000\n"
        clean_dev = "Inter-| Receive\n face | bytes\n    lo: 0 0 0 0\n"
        clean_route = "Iface\tDestination\tGateway\tFlags\n"

        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            (proc / "self").mkdir()
            (proc / "net").mkdir()
            (proc / "self" / "status").write_text(clean_status, encoding="ascii")
            (proc / "net" / "dev").write_text(clean_dev, encoding="ascii")
            (proc / "net" / "route").write_text(clean_route, encoding="ascii")

            verify_namespace_isolation(proc_root=proc)

            for label, rel_path, bad_text in (
                ("retained_caps", Path("self/status"), "Name:\tpython3\nCapEff:\t0000000000000001\n"),
                ("missing_caps", Path("self/status"), "Name:\tpython3\n"),
                ("extra_iface", Path("net/dev"), clean_dev + "  eth0: 0 0 0 0\n"),
                ("missing_route_header", Path("net/route"), ""),
                ("active_route", Path("net/route"), clean_route + "eth0\t00000000\t0100000A\t0003\n"),
            ):
                with self.subTest(case=label):
                    orig = (proc / rel_path).read_text(encoding="ascii")
                    try:
                        (proc / rel_path).write_text(bad_text, encoding="ascii")
                        with self.assertRaises(NativeProxyError):
                            verify_namespace_isolation(proc_root=proc)
                    finally:
                        (proc / rel_path).write_text(orig, encoding="ascii")


class NativeProxyRefusalTest(unittest.TestCase):
    def test_unreadable_capability_and_interface_tables_are_refused(self):
        for status in ("CapEff:\t\n", "CapEff:\tzz\n"):
            with self.subTest(status=status), self.assertRaisesRegex(NativeProxyError, "capability"):
                native_proxy._parse_cap_eff(status)
        for table, message in (("header only\n", "unreadable"), ("a\nb\n  lo 0 0\n", "malformed")):
            with self.subTest(table=table), self.assertRaisesRegex(NativeProxyError, message):
                native_proxy._parse_net_interfaces(table)
        with tempfile.TemporaryDirectory() as temporary, self.assertRaisesRegex(NativeProxyError, "procfs"):
            verify_namespace_isolation(proc_root=Path(temporary))

    def test_an_expired_deadline_and_an_unbindable_loopback_are_refused(self):
        with self.assertRaisesRegex(NativeProxyError, "deadline"):
            native_proxy._time_left(time.monotonic() - 1)
        with patch.object(native_proxy.socket.socket, "bind", side_effect=OSError("no loopback")), \
                self.assertRaisesRegex(NativeProxyError, "unavailable"):
            open_loopback_proxy()

    def test_a_missing_connector_fails_the_relay_and_marks_the_server_failed(self):
        with open_loopback_proxy() as loopback, tempfile.TemporaryDirectory() as temporary:
            client = socket.create_connection(loopback.getsockname(), timeout=2)
            self.addCleanup(client.close)
            failed = Event()
            with patch.object(native_proxy, "_CONNECTOR", str(Path(temporary) / "missing.sock")):
                native_proxy._serve_loopback(loopback, time.monotonic() + 2, 1, failed)
            self.assertTrue(failed.is_set())

    def process(self, *polls):
        answers = iter(polls)
        return SimpleNamespace(poll=lambda: next(answers), returncode=0, kill=Mock(), wait=Mock())

    def test_metadata_mode_returns_the_child_status_or_stops_it_when_the_relay_fails(self):
        def served(_listener, _deadline, exchanges, _failed):
            self.assertEqual(exchanges, 2)

        with patch.object(native_proxy, "verify_namespace_isolation"), \
                patch.object(native_proxy, "_serve_loopback", side_effect=served), \
                patch.object(native_proxy.subprocess, "Popen", return_value=self.process(None, 0, 0)) as popen:
            self.assertEqual(native_proxy._run_metadata("enroll"), 0)
        environment = popen.call_args.kwargs["env"]
        self.assertTrue(environment["HTTPS_PROXY"].startswith("http://127.0.0.1:"))

        def fail(_listener, _deadline, _exchanges, failed):
            failed.set()

        child = self.process(None, None, None)
        with patch.object(native_proxy, "verify_namespace_isolation"), \
                patch.object(native_proxy, "_serve_loopback", side_effect=fail), \
                patch.object(native_proxy.subprocess, "Popen", return_value=child), \
                self.assertRaisesRegex(NativeProxyError, "retired early"):
            native_proxy._run_metadata("cold")
        child.kill.assert_called_once_with()

    def test_signed_out_mode_verifies_isolation_before_replacing_itself(self):
        order = []
        with patch.object(native_proxy, "verify_namespace_isolation", side_effect=lambda: order.append("verify")), \
                patch.object(native_proxy.os, "execv", side_effect=lambda *args: order.append(args)):
            native_proxy._run_signed_out()
        self.assertEqual(order, ["verify", (native_proxy._ENTRYPOINT, [native_proxy._ENTRYPOINT, "--uid="])])

    def test_the_script_exits_nonzero_for_any_mode_it_cannot_complete(self):
        # Outside its namespace, isolation or the vendor binary is missing, so every mode exits 1.
        for argv in (["metadata-proxy.py", "cold"], ["/run/oc-native/metadata-proxy.py", "signed-out"],
                     ["/run/oc-native/metadata-proxy.py", "cold"]):
            # run_path would replace argv[0] with the file path, so run the source as the script itself.
            code = compile(Path(native_proxy.__file__).read_text(), native_proxy.__file__, "exec")
            with self.subTest(argv=argv), patch.object(sys, "argv", argv), \
                    self.assertRaises(SystemExit) as exited:
                exec(code, {"__name__": "__main__", "__file__": native_proxy.__file__})
            self.assertEqual(exited.exception.code, 1)

    def test_the_server_relays_each_expected_exchange(self):
        failed = Event()
        with patch.object(native_proxy, "relay_connection") as relay:
            native_proxy._serve_loopback("listener", 5.0, 3, failed)
        self.assertEqual((relay.call_count, failed.is_set()), (3, False))


class InferenceLifelineProxyTest(unittest.TestCase):
    def test_unix_socket_lifeline_eof_triggers_immediate_kill_callback(self):
        from threading import Thread

        broker_end, proxy_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        self.addCleanup(proxy_end.close)
        self.addCleanup(broker_end.close)
        triggered = Event()
        stop = Event()
        worker = Thread(
            target=native_proxy.monitor_lifeline,
            args=(proxy_end, triggered.set, stop),
            daemon=True,
        )
        worker.start()
        self.assertFalse(triggered.wait(0.05))
        broker_end.close()
        self.assertTrue(triggered.wait(1.0))
        worker.join(timeout=1.0)
        self.assertFalse(worker.is_alive())

    def test_inference_mode_entrypoint_and_wire_limit_validation(self):
        self.assertTrue(native_proxy._valid_invocation("/run/oc-transport/metadata-proxy.py", "inference"))
        self.assertFalse(native_proxy._valid_invocation("/run/oc-native/metadata-proxy.py", "inference"))
        self.assertFalse(native_proxy._valid_invocation("/run/oc-transport/metadata-proxy.py", "cold"))
        self.assertTrue(native_proxy._valid_invocation("/run/oc-native/metadata-proxy.py", "cold"))
        self.assertGreaterEqual(native_proxy._INFERENCE_WIRE_LIMIT, 4 * 1024 * 1024 + 524_288)


class InferenceProxyRuntimeCoverageTests(unittest.TestCase):
    def test_monitor_lifeline_covers_timeout_non_hup_data_eof_and_recv_oserror(self):
        import select as sel

        # 1. Idle poll timeout then stop_event exits cleanly without disconnect.
        triggered = []
        stop = Event()
        poll_stub = Mock()

        def _poll_timeout(_ms):
            stop.set()
            return []

        poll_stub.poll.side_effect = _poll_timeout
        sock_stub = Mock()
        sock_stub.fileno.return_value = 99
        with patch.object(native_proxy.select, "poll", return_value=poll_stub):
            native_proxy.monitor_lifeline(sock_stub, lambda: triggered.append("drop"), stop)
        self.assertEqual(triggered, [])

        # 2. Spurious non-HUP/non-IN event, then POLLIN with data, then POLLIN with EOF triggers disconnect.
        triggered2 = []
        stop2 = Event()
        poll_stub2 = Mock()
        poll_stub2.poll.side_effect = [
            [(99, sel.POLLOUT)],
            [(99, sel.POLLIN)],
            [(99, sel.POLLIN)],
        ]
        sock_stub2 = Mock()
        sock_stub2.fileno.return_value = 99
        sock_stub2.recv.side_effect = [b"x", b""]
        with patch.object(native_proxy.select, "poll", return_value=poll_stub2):
            native_proxy.monitor_lifeline(sock_stub2, lambda: triggered2.append("eof"), stop2)
        self.assertEqual(triggered2, ["eof"])

        # 3. POLLIN where recv raises OSError treats peer as disconnected.
        triggered3 = []
        poll_stub3 = Mock()
        poll_stub3.poll.side_effect = [[(99, sel.POLLIN)]]
        sock_stub3 = Mock()
        sock_stub3.fileno.return_value = 99
        sock_stub3.recv.side_effect = OSError("reset")
        with patch.object(native_proxy.select, "poll", return_value=poll_stub3):
            native_proxy.monitor_lifeline(sock_stub3, lambda: triggered3.append("err"), Event())
        self.assertEqual(triggered3, ["err"])

    def test_serve_inference_loopback_handles_timeout_accept_error_relay_and_broker_error(self):
        from threading import Thread

        # 1. TimeoutError loops until stop_event is set.
        stop1 = Event()
        failed1 = Event()
        listener1 = Mock()

        def _timeout_then_stop():
            stop1.set()
            raise TimeoutError()

        listener1.accept.side_effect = _timeout_then_stop
        native_proxy._serve_inference_loopback(listener1, stop1, failed1)
        self.assertFalse(failed1.is_set())

        # 2. accept() OSError sets failed when stop_event is clear, and does not when stop_event is set.
        failed2 = Event()
        listener2 = Mock()
        listener2.accept.side_effect = OSError("closed")
        native_proxy._serve_inference_loopback(listener2, Event(), failed2)
        self.assertTrue(failed2.is_set())

        stop2b = Event()
        failed2b = Event()
        listener2b = Mock()

        def _set_stop_and_raise():
            stop2b.set()
            raise OSError("stopped")

        listener2b.accept.side_effect = _set_stop_and_raise
        native_proxy._serve_inference_loopback(listener2b, stop2b, failed2b)
        self.assertFalse(failed2b.is_set())

        # 3. Successful loopback connection forwards bytes to patched _CONNECTOR and stops at connection limit.
        with tempfile.TemporaryDirectory(prefix="oc-np-srv-") as td:
            conn_path = Path(td) / "metadata.sock"
            broker_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            self.addCleanup(broker_srv.close)
            broker_srv.bind(str(conn_path))
            broker_srv.listen(4)
            received = []

            def _echo_broker():
                peer, _ = broker_srv.accept()
                with peer:
                    data = peer.recv(64)
                    received.append(data)
                    peer.sendall(b"PONG")

            broker_t = Thread(target=_echo_broker, daemon=True)
            broker_t.start()
            with native_proxy.open_loopback_proxy(backlog=4) as listener:
                port = listener.getsockname()[1]
                stop3 = Event()
                failed3 = Event()
                with patch.object(native_proxy, "_CONNECTOR", str(conn_path)), \
                        patch.object(native_proxy, "_MAX_INFERENCE_CONNECTIONS", 1):
                    srv_t = Thread(
                        target=native_proxy._serve_inference_loopback,
                        args=(listener, stop3, failed3),
                        daemon=True,
                    )
                    srv_t.start()
                    with socket.create_connection(("127.0.0.1", port), timeout=2.0) as cli:
                        cli.sendall(b"PING")
                        cli.shutdown(socket.SHUT_WR)
                        reply = cli.recv(64)
                    srv_t.join(timeout=2.0)
            broker_t.join(timeout=2.0)
            self.assertFalse(failed3.is_set())
            self.assertEqual(received, [b"PING"])
            self.assertEqual(reply, b"PONG")

        # 4. Broker connect failure sets failed when running, and does not when stop_event is already set.
        for already_stopped in (False, True):
            with tempfile.TemporaryDirectory(prefix="oc-np-fail-") as td:
                missing_sock = str(Path(td) / "missing.sock")
                with native_proxy.open_loopback_proxy(backlog=4) as listener:
                    port = listener.getsockname()[1]
                    stop4 = Event()
                    failed4 = Event()

                    class _StoppingListener:
                        def __init__(self, inner):
                            self._inner = inner

                        def settimeout(self, t):
                            return self._inner.settimeout(t)

                        def accept(self):
                            res = self._inner.accept()
                            if already_stopped:
                                stop4.set()
                            return res

                    with patch.object(native_proxy, "_CONNECTOR", missing_sock):
                        srv_t = Thread(
                            target=native_proxy._serve_inference_loopback,
                            args=(_StoppingListener(listener), stop4, failed4),
                            daemon=True,
                        )
                        srv_t.start()
                        with socket.create_connection(("127.0.0.1", port), timeout=2.0):
                            pass
                        srv_t.join(timeout=2.0)
                    self.assertEqual(failed4.is_set(), not already_stopped)

    def test_run_inference_normal_exit_lifeline_kill_and_main_dispatch(self):
        import os
        import runpy
        import subprocess
        from threading import Thread

        # 1. Normal exit after one poll wait iteration (covers failed.wait False + clean returncode).
        with tempfile.TemporaryDirectory(prefix="oc-np-run-") as td:
            life_path = Path(td) / "lifeline.sock"
            life_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            self.addCleanup(life_srv.close)
            life_srv.bind(str(life_path))
            life_srv.listen(2)
            accepted = []

            def _hold_lifeline():
                conn, _ = life_srv.accept()
                accepted.append(conn)

            t_life = Thread(target=_hold_lifeline, daemon=True)
            t_life.start()
            poll_count = [0]
            fake_proc = Mock()
            fake_proc.poll.side_effect = lambda: (None if (poll_count.__setitem__(0, poll_count[0] + 1) or poll_count[0] <= 2) else 0)
            fake_proc.returncode = 0
            with patch.object(native_proxy, "verify_namespace_isolation"), \
                    patch.object(native_proxy, "_LIFELINE", str(life_path)), \
                    patch.object(native_proxy.subprocess, "Popen", return_value=fake_proc):
                rc = native_proxy._run_inference()
            t_life.join(timeout=2.0)
            for c in accepted:
                c.close()
            self.assertEqual(rc, 0)
            fake_proc.kill.assert_not_called()

        # 2. Lifeline drop while child is alive kills child and raises NativeProxyError.
        with tempfile.TemporaryDirectory(prefix="oc-np-drop-") as td:
            life_path = Path(td) / "lifeline.sock"
            life_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            self.addCleanup(life_srv.close)
            life_srv.bind(str(life_path))
            life_srv.listen(2)

            def _drop_lifeline():
                conn, _ = life_srv.accept()
                conn.close()

            t_drop = Thread(target=_drop_lifeline, daemon=True)
            t_drop.start()
            fake_proc2 = Mock()
            fake_proc2.poll.return_value = None
            with patch.object(native_proxy, "verify_namespace_isolation"), \
                    patch.object(native_proxy, "_LIFELINE", str(life_path)), \
                    patch.object(native_proxy.subprocess, "Popen", return_value=fake_proc2):
                with self.assertRaisesRegex(NativeProxyError, "inference relay retired"):
                    native_proxy._run_inference()
            t_drop.join(timeout=2.0)
            self.assertGreaterEqual(fake_proc2.kill.call_count, 1)
            fake_proc2.wait.assert_called_once_with(timeout=2)

        # 3. Lifeline drop after child already exited does not call kill.
        with tempfile.TemporaryDirectory(prefix="oc-np-exited-") as td:
            life_path = Path(td) / "lifeline.sock"
            life_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            self.addCleanup(life_srv.close)
            life_srv.bind(str(life_path))
            life_srv.listen(2)
            dropped = Event()

            def _drop_after_start():
                conn, _ = life_srv.accept()
                conn.close()
                dropped.set()

            t_drop2 = Thread(target=_drop_after_start, daemon=True)
            t_drop2.start()
            fake_proc3 = Mock()
            fake_proc3.poll.side_effect = lambda: (dropped.wait(1.0), 0)[1]
            fake_proc3.returncode = 0
            with patch.object(native_proxy, "verify_namespace_isolation"), \
                    patch.object(native_proxy, "_LIFELINE", str(life_path)), \
                    patch.object(native_proxy.subprocess, "Popen", return_value=fake_proc3):
                rc3 = native_proxy._run_inference()
            t_drop2.join(timeout=2.0)
            self.assertIn(rc3, (0, 1))
            fake_proc3.kill.assert_not_called()

        # 4. __main__ inference mode dispatch enters _run_inference() and exits 1 outside namespace.
        code = compile(Path(native_proxy.__file__).read_text(), native_proxy.__file__, "exec")
        with patch.object(sys, "argv", [native_proxy._INFERENCE_SHIM, "inference"]), \
                self.assertRaises(SystemExit) as exited:
            exec(code, {"__name__": "__main__", "__file__": native_proxy.__file__})
        self.assertEqual(exited.exception.code, 1)

    def test_mcp_loopback_relay_stop_aware_pump_and_lifeline_port_handoff(self):
        from threading import Semaphore, Thread

        # 1. _pump exits immediately when stop_event is set.
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        stop_now = Event()
        stop_now.set()
        native_proxy._pump(a, b, time.monotonic() + 5.0, stop_event=stop_now)

        # 2. _serve_mcp_loopback covers TimeoutError, OSError, slot saturation, and clean per-conn relay/cancel.
        stop_to = Event()
        ln_to = Mock()
        ln_to.accept.side_effect = lambda: (stop_to.set(), (_ for _ in ()).throw(TimeoutError()))[1]
        native_proxy._serve_mcp_loopback(ln_to, stop_to)

        ln_err = Mock()
        ln_err.accept.side_effect = OSError("closed")
        native_proxy._serve_mcp_loopback(ln_err, Event())

        # Concurrency slot saturation closes incoming socket cleanly without spawning a thread.
        stop_sat = Event()
        sat_sock = Mock()
        ln_sat = Mock()
        ln_sat.accept.side_effect = lambda: (stop_sat.set(), (sat_sock, ("127.0.0.1", 12345)))[1]
        with patch.object(native_proxy, "_MAX_MCP_CONCURRENT", 0):
            native_proxy._serve_mcp_loopback(ln_sat, stop_sat)
        sat_sock.close.assert_called_once()

        # _relay_mcp_one handles connect OSError cleanly (does not raise) and releases slot.
        sem = Semaphore(1)
        sem.acquire()
        c1, c2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        self.addCleanup(c2.close)
        with patch.object(native_proxy, "_MCP_CONNECTOR", "/nonexistent/mcp.sock"):
            native_proxy._relay_mcp_one(c1, Event(), sem)
        self.assertTrue(sem.acquire(blocking=False))

        # Successful MCP relay forwards bytes and tolerates client abort cleanly.
        with tempfile.TemporaryDirectory(prefix="oc-np-mcp-") as td:
            mcp_path = Path(td) / "mcp.sock"
            mcp_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            self.addCleanup(mcp_srv.close)
            mcp_srv.bind(str(mcp_path))
            mcp_srv.listen(4)
            seen = []

            def _mcp_echo():
                peer, _ = mcp_srv.accept()
                with peer:
                    data = peer.recv(64)
                    seen.append(data)
                    peer.sendall(b"MCP_OK")

            mt = Thread(target=_mcp_echo, daemon=True)
            mt.start()
            with native_proxy.open_loopback_proxy(backlog=4) as mcp_ln:
                mport = mcp_ln.getsockname()[1]
                mstop = Event()
                with patch.object(native_proxy, "_MCP_CONNECTOR", str(mcp_path)), \
                        patch.object(native_proxy, "_MAX_MCP_CONNECTIONS", 1):
                    st = Thread(target=native_proxy._serve_mcp_loopback, args=(mcp_ln, mstop), daemon=True)
                    st.start()
                    with socket.create_connection(("127.0.0.1", mport), timeout=2.0) as cli:
                        cli.sendall(b"HI_MCP")
                        cli.shutdown(socket.SHUT_WR)
                        reply = cli.recv(64)
                    st.join(timeout=2.0)
            mt.join(timeout=2.0)
            self.assertEqual(seen, [b"HI_MCP"])
            self.assertEqual(reply, b"MCP_OK")

        # 3. _start_optional_mcp_relay failure on lifeline send raises NativeProxyError and closes listener.
        with tempfile.TemporaryDirectory(prefix="oc-np-handoff-") as td:
            mcp_file = Path(td) / "mcp.sock"
            mcp_file.write_bytes(b"")
            bad_life = Mock()
            bad_life.sendall.side_effect = OSError("broken pipe")
            with patch.object(native_proxy, "_MCP_CONNECTOR", str(mcp_file)), \
                    self.assertRaisesRegex(NativeProxyError, "MCP port handoff failed"):
                native_proxy._start_optional_mcp_relay(bad_life, Event())

        # 4. _run_inference with mounted mcp.sock hands off ephemeral port on lifeline and sets NO_PROXY/no_proxy.
        with tempfile.TemporaryDirectory(prefix="oc-np-runmcp-") as td:
            life_path = Path(td) / "lifeline.sock"
            mcp_path = Path(td) / "mcp.sock"
            mcp_path.write_bytes(b"")
            life_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            self.addCleanup(life_srv.close)
            life_srv.bind(str(life_path))
            life_srv.listen(2)
            handed_port = []
            held = []

            def _read_port():
                conn, _ = life_srv.accept()
                held.append(conn)
                handed_port.append(conn.recv(32))

            tl = Thread(target=_read_port, daemon=True)
            tl.start()
            fake_proc = Mock()
            fake_proc.poll.return_value = 0
            fake_proc.returncode = 0
            with patch.object(native_proxy, "verify_namespace_isolation"), \
                    patch.object(native_proxy, "_LIFELINE", str(life_path)), \
                    patch.object(native_proxy, "_MCP_CONNECTOR", str(mcp_path)), \
                    patch.object(native_proxy.subprocess, "Popen", return_value=fake_proc) as popen:
                rc = native_proxy._run_inference()
            tl.join(timeout=2.0)
            for c in held:
                c.close()
            self.assertEqual(rc, 0)
            self.assertTrue(handed_port and handed_port[0].endswith(b"\n"))
            port_num = int(handed_port[0].decode("ascii").strip())
            self.assertTrue(1024 <= port_num <= 65535)
            env = popen.call_args.kwargs["env"]
            self.assertEqual(env["NO_PROXY"], "127.0.0.1,localhost")
            self.assertEqual(env["no_proxy"], "127.0.0.1,localhost")
