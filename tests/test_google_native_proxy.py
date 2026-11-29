"""Exercise the native proxy with a local socket and no external destination."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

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
