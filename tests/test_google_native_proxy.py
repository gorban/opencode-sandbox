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
