#!/usr/bin/env python3
"""Unit tests for PRD D2 unprivileged DNS responder and fail-closed FDStore split-DNS route."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from tools import oc_dns, oc_dns_route


def _build_query(
    qname: str,
    *,
    txid: int = 0x1234,
    flags: int = 0x0100,
    qtype: int = 1,
    qclass: int = 1,
    qdcount: int = 1,
    ancount: int = 0,
    nscount: int = 0,
    arcount: int = 0,
    extra: bytes = b"",
) -> bytes:
    header = struct.pack("!HHHHHH", txid, flags, qdcount, ancount, nscount, arcount)
    return header + oc_dns.encode_qname(qname) + struct.pack("!HH", qtype, qclass) + extra


def _opt_rr(rddata: bytes = b"") -> bytes:
    return b"\x00" + struct.pack("!HHIH", 41, 512, 0, len(rddata)) + rddata


def _cp(stdout: bytes = b"", stderr: bytes = b"", rc: int = 0) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(args=["stub"], returncode=rc, stdout=stdout, stderr=stderr)


def _managed_link_json(name: str = "oc-dns0", kind: str = "dummy", alias: str = "oc-sandbox-dns") -> bytes:
    return json.dumps([{"ifname": name, "ifalias": alias, "linkinfo": {"info_kind": kind}}]).encode("utf-8")


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_fake_proc(
    proc_root: Path,
    pid: int,
    *,
    euid: int,
    cgroup: str,
    exe: str,
    cmdline: list[str] | None = None,
    starttime: int = 12345,
) -> Path:
    pdir = proc_root / str(pid)
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "status").write_text(f"Name:\ttest\nUid:\t{euid}\t{euid}\t{euid}\t{euid}\n", encoding="ascii")
    stat_fields = ["0"] * 19 + [str(starttime)]
    (pdir / "stat").write_text(f"{pid} (python3) S " + " ".join(stat_fields) + "\n", encoding="ascii")
    (pdir / "cgroup").write_text(cgroup + "\n", encoding="utf-8")
    os.symlink(exe, pdir / "exe")
    if cmdline is not None:
        (pdir / "cmdline").write_bytes(b"\x00".join(c.encode("utf-8") for c in cmdline) + b"\x00")
    return pdir


class _MockNotifyServer:
    """Real local AF_UNIX SOCK_DGRAM listener simulating systemd NOTIFY_SOCKET + BARRIER=1."""

    def __init__(self, path: Path, *, answer_barrier: bool = True) -> None:
        self.path = path
        self.answer_barrier = answer_barrier
        self.messages: list[tuple[str, int]] = []
        self.received_fds: list[int] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._sock.bind(str(path))
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        cmsg_size = socket.CMSG_SPACE(struct.calcsize("4i"))
        while not self._stop.is_set():
            try:
                data, ancdata, _flags, _addr = self._sock.recvmsg(4096, cmsg_size)
            except TimeoutError:
                continue
            except OSError:
                break
            fds: list[int] = []
            for level, ctype, cdata in ancdata:
                if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
                    count = len(cdata) // struct.calcsize("i")
                    fds.extend(struct.unpack(f"{count}i", cdata[: count * struct.calcsize("i")]))
            text = data.decode("utf-8", "replace")
            self.messages.append((text, len(fds)))
            if "BARRIER=1" in text and self.answer_barrier:
                for fd in fds:
                    os.close(fd)
            else:
                self.received_fds.extend(fds)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()
        for fd in self.received_fds:
            try:
                os.close(fd)
            except OSError:
                pass


class TestDnsProtocolAndInventory(unittest.TestCase):
    def test_instance_and_address_validation(self) -> None:
        self.assertTrue(oc_dns.is_valid_named_instance("work-1"))
        self.assertFalse(oc_dns.is_valid_named_instance("default"))
        self.assertFalse(oc_dns.is_valid_named_instance("postgres"))
        self.assertFalse(oc_dns.is_valid_named_instance("relay-1"))
        self.assertFalse(oc_dns.is_valid_named_instance("Bad_Name"))
        self.assertFalse(oc_dns.is_valid_named_instance("a" * 25))
        self.assertFalse(oc_dns.is_valid_named_instance(123))  # type: ignore[arg-type]
        oc_dns.validate_pod_and_instance("oc", "default")
        oc_dns.validate_pod_and_instance("oc-web", "web")
        with self.assertRaises(oc_dns.InventoryError):
            oc_dns.validate_pod_and_instance("oc-wrong", "default")
        with self.assertRaises(oc_dns.InventoryError):
            oc_dns.validate_pod_and_instance("oc-other", "web")
        self.assertIsNone(oc_dns.RELAY_NAME_RE.match("relay-\u0661"))
        self.assertTrue(oc_dns.is_valid_loopback_addr("127.0.1.2"))
        self.assertTrue(oc_dns.is_valid_loopback_addr("127.0.1.254"))
        self.assertFalse(oc_dns.is_valid_loopback_addr("127.0.1.1"))
        self.assertFalse(oc_dns.is_valid_loopback_addr("127.0.1.255"))
        self.assertFalse(oc_dns.is_valid_loopback_addr("127.0.0.1"))
        self.assertFalse(oc_dns.is_valid_loopback_addr("127.0.1.\u0661\u0660"))
        self.assertFalse(oc_dns.is_valid_loopback_addr("127.0.1.1\u0660"))

    def test_unique_json_loads(self) -> None:
        self.assertEqual(oc_dns.unique_json_loads('{"a": 1}'), {"a": 1})
        with self.assertRaises(ValueError):
            oc_dns.unique_json_loads('{"a": 1, "a": 2}')

    def test_parse_query_edges(self) -> None:
        self.assertIsInstance(oc_dns.parse_query(b"short"), oc_dns.IgnorePacket)
        self.assertIsInstance(oc_dns.parse_query(b"\x00" * 513), oc_dns.IgnorePacket)
        # QR=1 ignored
        self.assertIsInstance(oc_dns.parse_query(_build_query("oc-sandbox.internal", flags=0x8100)), oc_dns.IgnorePacket)
        # Non-QUERY opcode -> NOTIMP (rcode 4), 12-byte zero-question
        notimp = oc_dns.parse_query(_build_query("oc-sandbox.internal", flags=0x0800))
        self.assertIsInstance(notimp, bytes)
        self.assertEqual(len(notimp), 12)
        self.assertEqual(struct.unpack("!HHHHHH", notimp)[1] & 0xF, 4)
        # Bad counts -> FORMERR (rcode 1)
        for bad in (
            _build_query("oc-sandbox.internal", qdcount=2),
            _build_query("oc-sandbox.internal", ancount=1),
            _build_query("oc-sandbox.internal", nscount=1),
            _build_query("oc-sandbox.internal", arcount=2),
        ):
            res = oc_dns.parse_query(bad)
            self.assertEqual(len(res), 12)
            self.assertEqual(struct.unpack("!HHHHHH", res)[1] & 0xF, 1)
        # Compression pointer, reserved flag, non-ASCII, truncated QNAME, >255 wire name, truncated qtype
        hdr = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0)
        for bad_q in (
            hdr + b"\xc0\x0c\x00\x01\x00\x01",
            hdr + b"\x40abc\x00\x00\x01\x00\x01",
            hdr + b"\x02\xff\xfe\x00\x00\x01\x00\x01",
            hdr + b"\x05abc",
            hdr + (b"\x3f" + b"a" * 63) * 4 + b"\x03abc\x00\x00\x01\x00\x01",
            hdr + b"\x03abc\x00\x00\x01",
            _build_query("oc-sandbox.internal", extra=b"\x00"),
            _build_query("oc-sandbox.internal", arcount=1, extra=b"\x00\x01"),
            _build_query("oc-sandbox.internal", arcount=1, extra=b"\x01a\x00" + struct.pack("!HHIH", 41, 512, 0, 0)),
            _build_query("oc-sandbox.internal", arcount=1, extra=b"\x00" + struct.pack("!HHIH", 16, 512, 0, 0)),
            _build_query("oc-sandbox.internal", arcount=1, extra=_opt_rr(b"ab") + b"\x00"),
        ):
            res = oc_dns.parse_query(bad_q)
            self.assertEqual(struct.unpack("!HHHHHH", res)[1] & 0xF, 1)
        # Valid wire_len == 255 vs wire_len > 255 (label hits 255 exact before root 0)
        self.assertIsNone(oc_dns.decode_qname_strict(b"\x00" * 12 + (b"\x3f" + b"a" * 63) * 4 + b"\x00"))
        self.assertIsNone(oc_dns.decode_qname_strict(b"\x00" * 12 + b"\x02ab"))
        # Valid EDNS0 OPT accepted
        valid_opt = oc_dns.parse_query(_build_query("oc-sandbox.internal", arcount=1, extra=_opt_rr(b"\x00\x01")))
        self.assertIsInstance(valid_opt, oc_dns.DnsQuery)
        # Non-IN class -> REFUSED (rcode 5)
        refused = oc_dns.parse_query(_build_query("oc-sandbox.internal", qclass=3))
        self.assertEqual(struct.unpack("!HHHHHH", refused[:12])[1] & 0xF, 5)
        # Oversized reply fallback to header FORMERR
        oversized = oc_dns.build_reply_raw(1, 0, b"x" * 500, rcode=0, authoritative=True, include_soa=True)
        self.assertEqual(len(oversized), 12)
        self.assertEqual(struct.unpack("!HHHHHH", oversized)[1] & 0xF, 1)

    def test_resolve_and_handle_packet(self) -> None:
        inv = oc_dns.PodInventory(lambda: {"default": "127.0.1.2", "web": "127.0.1.3"})
        # Default A query
        ans = oc_dns.handle_packet(_build_query("OC-SANDBOX.INTERNAL"), inv)
        self.assertIsNotNone(ans)
        txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", ans[:12])
        self.assertEqual((txid, qd, an, ns, ar), (0x1234, 1, 1, 0, 0))
        self.assertEqual(flags & 0x848F, 0x8400)  # QR=1, AA=1, RA=0, RCODE=0
        self.assertEqual(socket.inet_ntoa(ans[-4:]), "127.0.1.2")
        # Named A query
        ans2 = oc_dns.handle_packet(_build_query("web.oc-sandbox.internal"), inv)
        self.assertEqual(socket.inet_ntoa(ans2[-4:]), "127.0.1.3")
        # AAAA on existing instance -> NOERROR NODATA + SOA
        nodata = oc_dns.handle_packet(_build_query("web.oc-sandbox.internal", qtype=28), inv)
        _, flags, _, an, ns, _ = struct.unpack("!HHHHHH", nodata[:12])
        self.assertEqual((flags & 0xF, an, ns), (0, 0, 1))
        # Out-of-zone -> REFUSED, RA=0, AA=0
        ref = oc_dns.handle_packet(_build_query("example.com"), inv)
        _, flags, _, an, ns, _ = struct.unpack("!HHHHHH", ref[:12])
        self.assertEqual((flags & 0x848F, an, ns), (0x8005, 0, 0))
        # Invalid/reserved/multi-label/default subdomain -> NXDOMAIN + SOA
        for bad_name in (
            "default.oc-sandbox.internal",
            "postgres.oc-sandbox.internal",
            "a.b.oc-sandbox.internal",
            "missing.oc-sandbox.internal",
        ):
            nx = oc_dns.handle_packet(_build_query(bad_name), inv)
            _, flags, _, an, ns, _ = struct.unpack("!HHHHHH", nx[:12])
            self.assertEqual((flags & 0xF, an, ns), (3, 0, 1))
        # IgnorePacket returns None, FORMERR returns bytes directly
        self.assertIsNone(oc_dns.handle_packet(_build_query("oc-sandbox.internal", flags=0x8000), inv))
        self.assertEqual(len(oc_dns.handle_packet(_build_query("oc-sandbox.internal", qdcount=0), inv)), 12)
        # InventoryError -> SERVFAIL
        bad_inv = oc_dns.PodInventory(lambda: (_ for _ in ()).throw(oc_dns.InventoryError("boom")))
        sf = oc_dns.handle_packet(_build_query("oc-sandbox.internal"), bad_inv)
        self.assertEqual(struct.unpack("!HHHHHH", sf[:12])[1] & 0xF, 2)

    def test_query_running_pods_and_cache(self) -> None:
        sample = [
            {"Name": "oc", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.addr": "127.0.1.2", "oc.podcfg": "v2|addr=127.0.1.2"}},
            {"Name": "oc-legacy", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "legacy", "oc.podcfg": "v1|x"}},
            {"Name": "oc-stopped", "Status": "Exited", "Labels": {"oc.sandbox": "1", "oc.instance": "stopped", "oc.addr": "127.0.1.9"}},
            {"Name": "other", "Status": "Running", "Labels": {"oc.sandbox": "0"}},
        ]
        got = oc_dns.query_running_pods(
            runner=lambda *a, **k: _cp(json.dumps(sample).encode("utf-8")),
            base_env={"HOME": "/tmp", "XDG_RUNTIME_DIR": "/run/user/1000"},
        )
        self.assertEqual(got, {"default": "127.0.1.2"})
        self.assertEqual(oc_dns.query_running_pods(runner=lambda *a, **k: _cp(b"   ")), {})
        # Error cases
        for bad_runner in (
            lambda *a, **k: (_ for _ in ()).throw(OSError("no podman")),
            lambda *a, **k: _cp(rc=1),
            lambda *a, **k: _cp(b"x" * (oc_dns.PODMAN_STDOUT_LIMIT + 1)),
            lambda *a, **k: _cp(b"not-json"),
            lambda *a, **k: _cp(b'{"a":1}'),
            lambda *a, **k: _cp(b"[123]"),
            lambda *a, **k: _cp(json.dumps([{"Name": 1, "Status": "Running", "Labels": {"oc.sandbox": "1"}}]).encode()),
            lambda *a, **k: _cp(json.dumps([{"Name": "oc-v2", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "v2", "oc.podcfg": "v2|addr=127.0.1.2"}}]).encode()),
            lambda *a, **k: _cp(json.dumps([{"Name": "oc-bad", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "bad", "oc.addr": "10.0.0.1"}}]).encode()),
            lambda *a, **k: _cp(json.dumps([
                {"Name": "oc-a", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "a", "oc.addr": "127.0.1.2"}},
                {"Name": "oc-b", "Status": "Running", "Labels": {"oc.sandbox": "1", "oc.instance": "b", "oc.addr": "127.0.1.2"}},
            ]).encode()),
        ):
            with self.assertRaises(oc_dns.InventoryError):
                oc_dns.query_running_pods(runner=bad_runner)
        # Cache timing & error clearing
        now = [10.0]
        calls = [0]
        data = [{"default": "127.0.1.2"}]

        def _fetch() -> dict[str, str]:
            calls[0] += 1
            return dict(data[0])

        inv = oc_dns.PodInventory(_fetch, clock=lambda: now[0])
        self.assertEqual(inv.lookup("default"), "127.0.1.2")
        self.assertEqual(calls[0], 1)
        now[0] = 10.1
        self.assertEqual(inv.lookup("default"), "127.0.1.2")
        self.assertEqual(calls[0], 1)
        # Miss within MIN_REFRESH_INTERVAL does not refetch
        self.assertIsNone(inv.lookup("web"))
        self.assertEqual(calls[0], 1)
        # Miss after MIN_REFRESH_INTERVAL refetches
        now[0] = 10.3
        data[0]["web"] = "127.0.1.3"
        self.assertEqual(inv.lookup("web"), "127.0.1.3")
        self.assertEqual(calls[0], 2)
        # Non-InventoryError wrapped and clears cache
        now[0] = 12.0
        inv2 = oc_dns.PodInventory(lambda: (_ for _ in ()).throw(RuntimeError("oops")), clock=lambda: now[0])
        with self.assertRaises(oc_dns.InventoryError):
            inv2.lookup("default")
        # _entries None while can_refresh False branch
        inv3 = oc_dns.PodInventory(lambda: {}, clock=lambda: 0.0, cache_ttl=10.0, min_refresh_interval=10.0)
        inv3._last_fetch = 0.0
        inv3._entries = None
        with self.assertRaises(oc_dns.InventoryError):
            with mock.patch.object(inv3, "_refresh_locked", lambda _now: None):
                inv3.lookup("default")


class TestDnsServersAndSelfCheck(unittest.TestCase):
    def test_framed_stream_and_unix_server(self) -> None:
        inv = oc_dns.PodInventory(lambda: {"default": "127.0.1.2"})
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "oc-dns.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(8)
            stop = threading.Event()
            t = threading.Thread(
                target=oc_dns.serve_unix_socket,
                args=(srv, inv),
                kwargs={"stop_event": stop, "allowed_uids": (os.geteuid(),)},
                daemon=True,
            )
            t.start()
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                    c.connect(str(sock_path))
                    # Normal query + QR=1 drop sentinel (\x00\x00)
                    q = _build_query("oc-sandbox.internal")
                    c.sendall(struct.pack("!H", len(q)) + q)
                    rlen = struct.unpack("!H", c.recv(2))[0]
                    reply = c.recv(rlen)
                    self.assertEqual(socket.inet_ntoa(reply[-4:]), "127.0.1.2")
                    qr1 = _build_query("oc-sandbox.internal", flags=0x8000)
                    c.sendall(struct.pack("!H", len(qr1)) + qr1)
                    self.assertEqual(c.recv(2), b"\x00\x00")
                    # Oversized frame closes cleanly
                    c.sendall(struct.pack("!H", 600))
                # Truncated payload closes cleanly
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c2:
                    c2.connect(str(sock_path))
                    c2.sendall(struct.pack("!H", 20) + b"short")
                # Peercred rejection + OSError + semaphore saturation
                c_a, c_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                oc_dns.handle_framed_stream(c_a, inv, emit_drop_sentinel=True, check_peercred=True, allowed_uids=(99999,))
                c_b.close()
                c_a2, c_b2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                c_b2.sendall(struct.pack("!H", len(qr1)) + qr1)
                c_b2.close()
                oc_dns.handle_framed_stream(c_a2, inv, emit_drop_sentinel=False)
                # Send MAX_TCP_REQUESTS_PER_CONN requests on one connection (natural loop exit)
                c_m1, c_m2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                q_one = _build_query("oc-sandbox.internal")
                for _ in range(oc_dns.MAX_TCP_REQUESTS_PER_CONN):
                    c_m2.sendall(struct.pack("!H", len(q_one)) + q_one)
                oc_dns.handle_framed_stream(c_m1, inv, emit_drop_sentinel=False)
                c_m2.close()
                # OSError during recv
                bad_conn = mock.MagicMock()
                bad_conn.fileno.side_effect = OSError("bad fd")
                oc_dns.handle_framed_stream(bad_conn, inv, emit_drop_sentinel=False)
            finally:
                stop.set()
                t.join(timeout=2.0)
                srv.close()

    def test_serve_unix_semaphore_drop_and_adopt(self) -> None:
        inv = oc_dns.PodInventory(lambda: {"default": "127.0.1.2"})
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "oc-dns.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(4)
            try:
                stop = threading.Event()
                fake_sem = mock.MagicMock()
                fake_sem.acquire.return_value = False
                with mock.patch("threading.BoundedSemaphore", return_value=fake_sem):
                    t = threading.Thread(target=oc_dns.serve_unix_socket, args=(srv, inv), kwargs={"stop_event": stop}, daemon=True)
                    t.start()
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
                        c.connect(str(sock_path))
                        self.assertEqual(c.recv(1), b"")
                    stop.set()
                    t.join(timeout=2.0)
                # adopt_unix_listen_socket errors & success
                with self.assertRaises(oc_dns.DnsError):
                    oc_dns.adopt_unix_listen_socket(sock_path, env={})
                dup_fd = os.dup(srv.fileno())
                try:
                    with mock.patch("socket.socket", return_value=socket.socket(fileno=dup_fd)):
                        adopted = oc_dns.adopt_unix_listen_socket(
                            sock_path, env={"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}
                        )
                        self.assertFalse(os.get_inheritable(adopted.fileno()))
                        adopted.close()
                except BaseException:
                    try:
                        os.close(dup_fd)
                    except OSError:
                        pass
                    raise
                # Wrong path
                dup_fd2 = os.dup(srv.fileno())
                with mock.patch("socket.socket", return_value=socket.socket(fileno=dup_fd2)):
                    with self.assertRaises(oc_dns.DnsError):
                        oc_dns.adopt_unix_listen_socket(
                            Path("/wrong/path"), env={"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}
                        )
                # Wrong family
                tcp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                with mock.patch("socket.socket", return_value=tcp_s):
                    with self.assertRaises(oc_dns.DnsError):
                        oc_dns.adopt_unix_listen_socket(
                            sock_path, env={"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}
                        )
            finally:
                srv.close()

    def test_serve_loopback_udp_and_tcp(self) -> None:
        inv = oc_dns.PodInventory(lambda: {"default": "127.0.1.2"})
        with self.assertRaises(oc_dns.DnsError):
            oc_dns._bind_loopback_sockets("0.0.0.0", 15353)
        with self.assertRaises(oc_dns.DnsError):
            oc_dns._bind_loopback_sockets("127.0.0.1", 53)
        port = _free_loopback_port()
        # Bind failure when port occupied
        blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        blocker.bind(("127.0.0.1", port))
        try:
            with self.assertRaises(oc_dns.DnsError):
                oc_dns._bind_loopback_sockets("127.0.0.1", port)
        finally:
            blocker.close()
        port = _free_loopback_port()
        stop = threading.Event()
        t = threading.Thread(target=oc_dns.serve_loopback, args=("127.0.0.1", port, inv), kwargs={"stop_event": stop}, daemon=True)
        t.start()
        time.sleep(0.05)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(2.0)
                u.sendto(_build_query("oc-sandbox.internal"), ("127.0.0.1", port))
                resp, _ = u.recvfrom(512)
                self.assertEqual(socket.inet_ntoa(resp[-4:]), "127.0.1.2")
                # QR=1 silently ignored
                u.sendto(_build_query("oc-sandbox.internal", flags=0x8000), ("127.0.0.1", port))
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c:
                c.settimeout(2.0)
                c.connect(("127.0.0.1", port))
                q = _build_query("oc-sandbox.internal")
                c.sendall(struct.pack("!H", len(q)) + q)
                rlen = struct.unpack("!H", c.recv(2))[0]
                self.assertEqual(socket.inet_ntoa(c.recv(rlen)[-4:]), "127.0.1.2")
        finally:
            stop.set()
            t.join(timeout=2.0)
        # Semaphore drop + UDP sendto OSError coverage
        port2 = _free_loopback_port()
        stop2 = threading.Event()
        fake_sem = mock.MagicMock()
        fake_sem.acquire.return_value = False
        with mock.patch("threading.BoundedSemaphore", return_value=fake_sem):
            t2 = threading.Thread(target=oc_dns.serve_loopback, args=("127.0.0.1", port2, inv), kwargs={"stop_event": stop2}, daemon=True)
            t2.start()
            time.sleep(0.05)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u2:
                u2.sendto(_build_query("oc-sandbox.internal"), ("127.0.0.1", port2))
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c2:
                c2.connect(("127.0.0.1", port2))
                self.assertEqual(c2.recv(1), b"")
            stop2.set()
            t2.join(timeout=2.0)
        # UDP sendto OSError inside worker
        port3 = _free_loopback_port()
        stop3 = threading.Event()
        orig_bind = oc_dns._bind_loopback_sockets

        def _bad_udp_bind(h: str, p: int) -> tuple[socket.socket, socket.socket]:
            u, tc = orig_bind(h, p)
            wrapped = mock.MagicMock(wraps=u)
            wrapped.fileno.side_effect = u.fileno
            wrapped.recvfrom.side_effect = u.recvfrom
            wrapped.sendto.side_effect = OSError("send fail")
            wrapped.close.side_effect = u.close
            return wrapped, tc

        with mock.patch.object(oc_dns, "_bind_loopback_sockets", side_effect=_bad_udp_bind):
            t3 = threading.Thread(target=oc_dns.serve_loopback, args=("127.0.0.1", port3, inv), kwargs={"stop_event": stop3}, daemon=True)
            t3.start()
            time.sleep(0.05)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u3:
                u3.sendto(_build_query("oc-sandbox.internal"), ("127.0.0.1", port3))
            time.sleep(0.05)
            stop3.set()
            t3.join(timeout=2.0)

    def test_user_units_and_verify_user_responder(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            src = Path(oc_dns.__file__).resolve()
            oc_dns.install_user_units(home, sb, src)
            bin_p = home / ".local" / "bin" / "oc-dns"
            self.assertEqual(bin_p.stat().st_mode & 0o777, 0o755)
            self.assertIn("DirectoryMode=0700", (home / ".config/systemd/user/oc-dns.socket").read_text())
            self.assertIn("TimeoutStopSec=5", (home / ".config/systemd/user/oc-dns.service").read_text())
            # Sandbox & non-regular refusals
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._ensure_outside_sandbox(sb / "x", sb)
            lnk = root / "lnk"
            os.symlink(home, lnk)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._ensure_trusted_dir(lnk, sb)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._atomic_write_file(lnk, b"x", 0o600, sb)
            with mock.patch("os.replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    oc_dns._atomic_write_file(root / "fail.txt", b"x", 0o600, sb)
            with mock.patch("os.write", side_effect=OSError("write fail")):
                with self.assertRaises(OSError):
                    oc_dns._atomic_write_file(root / "fail2.txt", b"x", 0o600, sb)
            with mock.patch("os.unlink", side_effect=OSError("unlink fail")), mock.patch("os.replace", side_effect=OSError("r")):
                with self.assertRaises(OSError):
                    oc_dns._atomic_write_file(root / "fail3.txt", b"x", 0o600, sb)

            # Set up real Unix socket + fake /proc for verify_user_responder
            run_root = root / "run_user"
            rt = run_root / str(uid)
            rt.mkdir(parents=True, mode=0o700)
            os.chmod(rt, 0o700)
            sub = rt / "oc-sandbox"
            sub.mkdir(mode=0o700)
            os.chmod(sub, 0o700)
            sock_path = sub / "oc-dns.sock"
            proc_root = root / "proc"
            real_py = os.path.realpath(oc_dns.PYTHON_BIN)
            _make_fake_proc(
                proc_root,
                os.getpid(),
                euid=uid,
                cgroup=f"0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/oc-dns.service",
                exe=real_py,
                cmdline=[oc_dns.PYTHON_BIN, "-I", str(bin_p)],
            )
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(8)
            inv = oc_dns.PodInventory(lambda: {"default": "127.0.1.2"})
            stop = threading.Event()
            t = threading.Thread(target=oc_dns.serve_unix_socket, args=(srv, inv), kwargs={"stop_event": stop}, daemon=True)
            t.start()
            try:
                cfg = oc_dns.UserVerifyConfig(owner_uid=uid, home=home, sandbox_home=sb, run_user_root=run_root, proc_root=proc_root)
                active_runner = lambda *a, **k: _cp(b"active\n")
                oc_dns.verify_user_responder(cfg, runner=active_runner)
                # Inactive socket refused
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.verify_user_responder(cfg, runner=lambda *a, **k: _cp(b"inactive\n", rc=3))
                # Bad socket perms refused
                os.chmod(sock_path, 0o644)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.verify_user_responder(cfg, runner=active_runner)
                os.chmod(sock_path, 0o600)
                os.chmod(sub, 0o755)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.verify_user_responder(cfg, runner=active_runner)
                os.chmod(sub, 0o700)
                os.chmod(rt, 0o755)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.verify_user_responder(cfg, runner=active_runner)
                os.chmod(rt, 0o700)
                # Responder verification failure paths
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(1, cfg)
                bad_proc = root / "bad_proc"
                _make_fake_proc(bad_proc, os.getpid(), euid=uid, cgroup="0::/bad.service", exe=real_py, cmdline=[oc_dns.PYTHON_BIN, "-I", str(bin_p)])
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(os.getpid(), oc_dns.UserVerifyConfig(uid, home, sb, run_root, bad_proc))
                bad_proc2 = root / "bad_proc2"
                _make_fake_proc(bad_proc2, os.getpid(), euid=uid, cgroup=f"0::/user@{uid}.service/oc-dns.service", exe="/bin/sh", cmdline=[oc_dns.PYTHON_BIN, "-I", str(bin_p)])
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(os.getpid(), oc_dns.UserVerifyConfig(uid, home, sb, run_root, bad_proc2))
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(os.getpid(), oc_dns.UserVerifyConfig(uid, home, sb, run_root, proc_root, python_exe_uid=99999))
                bad_proc3 = root / "bad_proc3"
                _make_fake_proc(bad_proc3, os.getpid(), euid=uid, cgroup=f"0::/user@{uid}.service/oc-dns.service", exe=real_py, cmdline=["/usr/bin/python3", "/tmp/evil.py"])
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(os.getpid(), oc_dns.UserVerifyConfig(uid, home, sb, run_root, bad_proc3))
                # Exited pidfd
                r_fd, w_fd = os.pipe()
                os.write(w_fd, b"x")
                os.close(w_fd)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(os.getpid(), cfg, pidfd_opener=lambda _p, _f: r_fd)
                # OSError in proc read
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(os.getpid(), oc_dns.UserVerifyConfig(uid, home, sb, run_root, root / "missing_proc"))
                # Trusted home ancestor checks
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_trusted_oc_dns_script(Path("relative"), uid, sb)
                user_lnk = root / "user_lnk"
                os.symlink(home, user_lnk)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_trusted_oc_dns_script(user_lnk, uid, sb)
                # Root-owned symlink (mocked lstat uid=0)
                orig_lstat = os.lstat

                def _root_symlink_lstat(p: os.PathLike[str] | str) -> os.stat_result:
                    st = orig_lstat(p)
                    if Path(p) == user_lnk:
                        vals = list(st)
                        vals[4] = 0
                        return os.stat_result(vals)
                    return st

                with mock.patch("os.lstat", side_effect=_root_symlink_lstat):
                    oc_dns._verify_trusted_oc_dns_script(user_lnk, uid, sb)
                # Relative root-owned symlink
                rel_lnk = root / "rel_lnk"
                os.symlink("home", rel_lnk)
                with mock.patch("os.lstat", side_effect=lambda p: os.stat_result([*list(orig_lstat(p))[:4], 0, *list(orig_lstat(p))[5:]]) if Path(p) == rel_lnk else orig_lstat(p)):
                    oc_dns._verify_trusted_oc_dns_script(rel_lnk, uid, sb)
                # Ancestor checks: non-dir, bad owner, world-writable
                f_anc = root / "not_a_dir"
                f_anc.write_text("x")
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._check_home_ancestor(f_anc, uid, False)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._check_home_ancestor(home, 99999, False)
                ww = root / "ww"
                ww.mkdir(mode=0o777)
                os.chmod(ww, 0o777)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._check_home_ancestor(ww, uid, False)
                # Unsafe leaf script mode
                os.chmod(bin_p, 0o777)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_trusted_oc_dns_script(home, uid, sb)
                os.chmod(bin_p, 0o755)
            finally:
                stop.set()
                t.join(timeout=2.0)
                srv.close()
            # Self-check socket edge cases (connect fail, bad reply len, txid mismatch, closed stream, missing/bad cred)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.verify_user_responder(cfg, runner=lambda *a, **k: _cp(b"active\n"))
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._extract_cred([(0, 0, b"")])
            fake_sock = mock.MagicMock()
            fake_sock.recvmsg.return_value = (b"", [], 0, None)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._recv_exact_cred(fake_sock, 2, uid)
            fake_sock.recvmsg.return_value = (b"ab", [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack("3i", 10, 99999, 0))], 0, None)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._recv_exact_cred(fake_sock, 2, uid)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._recv_exact_cred(fake_sock, 0, uid)
            # Bad reply len & txid mismatch & OSError on custom Unix responder
            for payload in (struct.pack("!H", 4), struct.pack("!H", 12) + b"\x99\x99" + b"\x00" * 10):
                sock_path.unlink(missing_ok=True)
                s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s2.bind(str(sock_path))
                os.chmod(sock_path, 0o600)
                s2.listen(1)

                def _once(s: socket.socket = s2, p: bytes = payload) -> None:
                    c, _ = s.accept()
                    c.recv(64)
                    c.sendall(p)
                    c.close()

                th = threading.Thread(target=_once, daemon=True)
                th.start()
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.verify_user_responder(cfg, runner=lambda *a, **k: _cp(b"active\n"))
                th.join(timeout=2.0)
                s2.close()
            # OSError during sendall
            sock_path.unlink(missing_ok=True)
            s3 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s3.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            s3.listen(1)
            with mock.patch("socket.socket.sendall", side_effect=OSError("broken")):
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.verify_user_responder(cfg, runner=lambda *a, **k: _cp(b"active\n"))
            s3.close()


class TestDnsRouteTransactions(unittest.TestCase):
    def _make_env(self, root: Path) -> tuple[Path, Path, Path, oc_dns.RoutePaths, Path]:
        home = root / "home"
        home.mkdir(mode=0o700)
        sb = home / "opencode-sandbox"
        sb.mkdir(mode=0o700)
        state = root / "state"
        state.mkdir(mode=0o700)
        nm_dir = root / "etc_nm"
        nm_dir.mkdir(mode=0o755)
        helper_dst = root / "usr_local_bin" / "oc-sandbox-dns-route"
        helper_dst.parent.mkdir(parents=True, mode=0o755)
        unit_dst = root / "etc_systemd" / "oc-sandbox-dns-route.service"
        unit_dst.parent.mkdir(parents=True, mode=0o755)
        helper_src = root / "src_helper.py"
        helper_src.write_bytes(b"#!/usr/bin/env python3\n# helper v1\n")
        return home, sb, state, oc_dns.RoutePaths(nm_dir, helper_dst, unit_dst), helper_src

    def _make_runner(self, st: dict[str, object]):
        def _runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
            cmd = list(argv)
            st.setdefault("cmds", []).append(cmd)
            if cmd[0] == oc_dns.IP_BIN:
                if st.get("ip_error"):
                    return _cp(stderr=b"netlink error\n", rc=2)
                if st.get("link_present"):
                    return _cp(_managed_link_json(
                        kind=str(st.get("link_kind", "dummy")),
                        alias=str(st.get("link_alias", "oc-sandbox-dns")),
                    ))
                return _cp(stderr=b'Device "oc-dns0" does not exist.\n', rc=1)
            if cmd[0] == oc_dns.RESOLVECTL_BIN:
                if st.get("resolvectl_fail"):
                    return _cp(b"bad\n", rc=1)
                return _cp(b"Default Route: no\nDNS Domain: ~oc-sandbox.internal\nDNS Servers: 127.0.0.1:15353\n")
            if cmd[0] in (oc_dns.PKEXEC_BIN, oc_dns.SUDO_BIN):
                if st.get("start_fail"):
                    return _cp(rc=1)
                if "start" in cmd:
                    st["active"] = True
                    st["fdstore"] = 2
                    st["link_present"] = True
                    return _cp()
                if st.get("elevated_fail"):
                    return _cp(stderr=b"auth denied\n", rc=126)
                return _cp()
            if cmd[0] == oc_dns.SYSTEMCTL_BIN:
                if "--user" in cmd:
                    return _cp(b"active\n")
                if "is-active" in cmd and "NetworkManager.service" in cmd:
                    return _cp(b"active\n" if st.get("nm_active", True) else b"inactive\n")
                if "is-active" in cmd:
                    return _cp(b"active\n" if st.get("active") else b"inactive\n", rc=0 if st.get("active") else 3)
                if "NFileDescriptorStore" in cmd:
                    return _cp(f"{st.get('fdstore', 0)}\n".encode("ascii")) if not st.get("fdstore_rc_err") else _cp(rc=1)
                if "daemon-reload" in cmd:
                    return _cp(rc=1 if st.get("daemon_reload_fail") else 0)
                if "enable" in cmd:
                    if st.get("enable_fail"):
                        return _cp(rc=1)
                    st["active"] = True
                    st["fdstore"] = 2
                    st["link_present"] = True
                    return _cp()
                if "stop" in cmd:
                    st["active"] = False
                    if not st.get("link_stuck"):
                        st["link_present"] = False
                    if not st.get("fdstore_stuck") and not st.get("link_stuck"):
                        st["fdstore"] = 0
                    return _cp()
                if "clean" in cmd:
                    if st.get("clean_fail"):
                        return _cp(rc=1)
                    st["fdstore"] = 0
                    return _cp()
                return _cp()
            return _cp()

        return _runner

    def test_fresh_install_fastpath_reactivate_update_rollback_and_teardown(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home, sb, state, rpaths, helper_src = self._make_env(root)
            cfg = oc_dns.UserVerifyConfig(owner_uid=uid, home=home, sandbox_home=sb)
            opts = oc_dns.RouteOptions(route_paths=rpaths)
            st: dict[str, object] = {"active": False, "fdstore": 0, "link_present": False}
            runner = self._make_runner(st)

            def _elevate(action: str, payload: dict[str, object]) -> None:
                if action == "apply":
                    oc_dns.privileged_apply_payload(payload, runner=runner)
                else:
                    oc_dns.privileged_teardown_payload(payload, runner=runner)

            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                # 1. Fresh install
                res = oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_elevate)
                self.assertEqual(res, "installed")
                receipt_p = state / "dns" / oc_dns.RECEIPT_FILENAME
                backup_d = state / "dns" / oc_dns.BACKUP_DIRNAME
                self.assertFalse(backup_d.exists())
                rec = oc_dns.load_receipt(receipt_p, sb)
                self.assertEqual(rec["state"], "installed")
                self.assertTrue(rpaths.helper_path.is_file())
                # 2. Fast-path already-active
                self.assertEqual(
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_elevate),
                    "already-active",
                )
                # 3. Inactive service reactivated
                st["active"] = False
                st["link_present"] = False
                st["fdstore"] = 0
                self.assertEqual(
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_elevate),
                    "reactivated",
                )
                st["active"] = False
                st["start_fail"] = True
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_elevate)
                st["start_fail"] = False
                st["active"] = True
                # 4. Failed update rolls back to exact v1 bytes & restores installed receipt
                v1_bytes = helper_src.read_bytes()
                helper_src.write_bytes(b"#!/usr/bin/env python3\n# helper v2\n")
                st["resolvectl_fail"] = True
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_elevate)
                st["resolvectl_fail"] = False
                self.assertEqual(rpaths.helper_path.read_bytes(), v1_bytes)
                self.assertEqual(oc_dns.load_receipt(receipt_p, sb)["state"], "installed")
                self.assertFalse(backup_d.exists())
                # 5. Mid-stage crash (A -> B crash leaving mixed files -> C retry succeeds)
                def _crash_halfway(_act: str, pl: dict[str, object]) -> None:
                    rpaths.helper_path.write_bytes(base64.b64decode(pl["targets_b64"]["helper"]))
                    raise oc_dns.RouteTransactionError("simulated crash")

                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_crash_halfway)
                pend = oc_dns.load_receipt(receipt_p, sb)
                self.assertEqual(pend["state"], "pending")
                self.assertTrue((backup_d / "helper").is_file())
                # Now retry with v3 (A -> B -> C) and succeed!
                helper_src.write_bytes(b"#!/usr/bin/env python3\n# helper v3\n")
                self.assertEqual(
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_elevate),
                    "installed",
                )
                self.assertEqual(rpaths.helper_path.read_bytes(), b"#!/usr/bin/env python3\n# helper v3\n")
                self.assertFalse(backup_d.exists())
                # 6. Teardown refuses externally modified file (retaining receipt)
                rpaths.unit_path.write_bytes(b"tampered")
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner, elevate_fn=_elevate)
                self.assertTrue(receipt_p.is_file())
                # Restore valid bytes and complete teardown
                rpaths.unit_path.write_bytes(oc_dns.render_system_unit(uid, helper_path=rpaths.helper_path))
                oc_dns.install_user_units(home, sb, Path(oc_dns.__file__).resolve())
                self.assertEqual(
                    oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner, elevate_fn=_elevate),
                    "removed",
                )
                self.assertFalse(receipt_p.exists())
                self.assertFalse(rpaths.helper_path.exists())
                self.assertFalse((home / ".local/bin/oc-dns").exists())
                # 7. Absent teardown succeeds when clean
                self.assertEqual(
                    oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner, elevate_fn=_elevate),
                    "absent",
                )

    def test_null_to_nonnull_nm_conf_and_transaction_edges(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home, sb, state, rpaths, helper_src = self._make_env(root)
            # Start WITHOUT NetworkManager conf.d (nm_conf = null)
            rpaths.nm_conf_dir.rmdir()
            cfg = oc_dns.UserVerifyConfig(owner_uid=uid, home=home, sandbox_home=sb)
            opts = oc_dns.RouteOptions(route_paths=rpaths)
            st: dict[str, object] = {"active": False, "fdstore": 0, "link_present": False, "nm_active": False}
            runner = self._make_runner(st)
            elevate = lambda act, pl: oc_dns.privileged_apply_payload(pl, runner=runner) if act == "apply" else oc_dns.privileged_teardown_payload(pl, runner=runner)
            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                self.assertEqual(oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=elevate), "installed")
                # Fast-path with nm_conf path=None
                self.assertEqual(oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=elevate), "already-active")
                rec = oc_dns.load_receipt(state / "dns" / oc_dns.RECEIPT_FILENAME, sb)
                self.assertIsNone(rec["artifacts"]["nm_conf"]["path"])
                self.assertEqual(oc_dns.owned_hashes_for_key(rec, "nm_conf"), set())
                # Fresh install rollback when nm_conf is None + update rollback when both prev & intended nm_conf are None
                oc_dns._priv_restore_one_artifact("nm_conf", {"path": None, "sha256": None, "existed": False}, {"path": None}, set(), {})
                int_no_nm, bm_no_nm = oc_dns.compute_intended_artifacts(uid, helper_src.read_bytes(), route_paths=rpaths)
                oc_dns._priv_rollback_apply(
                    {
                        "previous_artifacts": None,
                        "intended_artifacts": int_no_nm,
                        "owned_hashes": {k: [int_no_nm[k]["sha256"]] if int_no_nm[k]["sha256"] else [] for k in oc_dns.ARTIFACT_KEYS},
                        "backups_b64": {},
                    },
                    runner,
                )
                # Re-install fresh after rollback so rest of test continues cleanly
                (state / "dns" / oc_dns.RECEIPT_FILENAME).unlink()
                self.assertEqual(oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=elevate), "installed")
                # Now NM conf.d appears, update creates nm_conf then crashes -> retry fails -> pending retained!
                rpaths.nm_conf_dir.mkdir(mode=0o755)
                nm_file = rpaths.nm_conf_dir / oc_dns.NM_CONF_FILENAME
                # Untracked nm_conf present refused before mutation
                nm_file.write_bytes(b"foreign")
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=elevate)
                nm_file.unlink()
                helper_src.write_bytes(b"#!/usr/bin/env python3\n# v2\n")

                def _write_nm_and_crash(_act: str, pl: dict[str, object]) -> None:
                    nm_file.write_bytes(base64.b64decode(pl["targets_b64"]["nm_conf"]))
                    raise oc_dns.RouteTransactionError("crash after stage 1")

                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_write_nm_and_crash)
                self.assertEqual(oc_dns.load_receipt(state / "dns" / oc_dns.RECEIPT_FILENAME, sb)["state"], "pending")
                # Retry with v3 and fail in Stage 3 -> rollback deletes newly created nm_conf and restores v1!
                helper_src.write_bytes(b"#!/usr/bin/env python3\n# v3\n")
                st["enable_fail"] = True
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=elevate)
                st["enable_fail"] = False
                self.assertFalse(nm_file.exists())
                self.assertEqual(oc_dns.load_receipt(state / "dns" / oc_dns.RECEIPT_FILENAME, sb)["state"], "installed")
                # Teardown on pending receipt works too
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_write_nm_and_crash)
                self.assertEqual(oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner, elevate_fn=elevate), "removed")
                self.assertFalse(nm_file.exists())

    def test_receipt_validation_and_failure_branches(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home, sb, state, rpaths, helper_src = self._make_env(root)
            rec_p = state / "dns" / oc_dns.RECEIPT_FILENAME
            bak_d = state / "dns" / oc_dns.BACKUP_DIRNAME
            # Corrupt receipt cases
            for bad in (
                "[]",
                json.dumps({"version": 1}),
                json.dumps({"version": 2, "state": "bogus"}),
                json.dumps({"version": 2, "state": "installed", "artifacts": {}}),
                json.dumps({"version": 2, "state": "installed", "artifacts": {"nm_conf": 1, "helper": {}, "unit": {}}}),
                json.dumps({"version": 2, "state": "installed", "artifacts": {"nm_conf": {"path": None, "sha256": None, "existed": "no"}, "helper": {}, "unit": {}}}),
                json.dumps({"version": 2, "state": "installed", "artifacts": {"nm_conf": {"path": None, "sha256": None, "existed": False}, "helper": {"path": "rel", "sha256": "x", "existed": True}, "unit": {"path": "/u", "sha256": "a" * 64, "existed": True}}}),
                json.dumps({"version": 2, "state": "pending", "operation": "bad"}),
                json.dumps({"version": 2, "state": "pending", "operation": "install", "previous_artifacts": {}}),
                json.dumps({"version": 2, "state": "pending", "operation": "install", "previous_artifacts": None, "intended_artifacts": {}}),
                json.dumps({"version": 2, "state": "pending", "operation": "install", "previous_artifacts": None, "intended_artifacts": {"nm_conf": {"path": None, "sha256": None, "existed_before": False}, "helper": {"path": "/h", "sha256": "a" * 64, "existed_before": False}, "unit": {"path": "/u", "sha256": "a" * 64, "existed_before": False}}, "retained_hashes": []}),
            ):
                oc_dns._atomic_write_file(rec_p, bad.encode("utf-8"), 0o600, sb)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.load_receipt(rec_p, sb)
            # Corrupt JSON syntax & symlink receipt
            oc_dns._atomic_write_file(rec_p, b"{bad", 0o600, sb)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_receipt(rec_p, sb)
            rec_p.unlink()
            os.symlink("/etc/hosts", rec_p)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_receipt(rec_p, sb)
            rec_p.unlink()
            # Fresh install refusals: pre-existing file & pre-existing link
            intended, byte_map = oc_dns.compute_intended_artifacts(uid, helper_src.read_bytes(), route_paths=rpaths)
            rpaths.helper_path.write_bytes(b"pre")
            st: dict[str, object] = {"active": False, "fdstore": 0, "link_present": False}
            runner = self._make_runner(st)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, runner=runner)
            rpaths.helper_path.unlink()
            st["link_present"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, runner=runner)
            st["link_present"] = False
            # Fresh install failure + clean rollback vs retained pending
            pend = oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, runner=runner)
            self.assertTrue(oc_dns.reconcile_failed_transaction(rec_p, bak_d, pend, sb, runner=runner))
            self.assertFalse(rec_p.exists())
            # Unlink when receipt already gone
            self.assertTrue(oc_dns.reconcile_failed_transaction(rec_p, bak_d, pend, sb, runner=runner))
            # Leftover file retains pending
            oc_dns.save_receipt(rec_p, pend, sb)
            rpaths.helper_path.write_bytes(b"leftover")
            self.assertFalse(oc_dns.reconcile_failed_transaction(rec_p, bak_d, pend, sb, runner=runner))
            self.assertTrue(rec_p.is_file())
            rpaths.helper_path.unlink()
            # Pending resume with external tamper refused
            rpaths.unit_path.write_bytes(b"foreign")
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, runner=runner)
            rpaths.unit_path.unlink()
            # Pending resume fresh install succeeds
            oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, runner=runner)
            rec_p.unlink()
            # _snapshot_one_backup error branches
            bad_prev = {
                "nm_conf": {"path": str(rpaths.nm_conf_dir / "x"), "sha256": "a" * 64, "existed": False},
                "helper": {"path": str(rpaths.helper_path), "sha256": "a" * 64, "existed": True},
                "unit": {"path": None, "sha256": None, "existed": False},
            }
            (rpaths.nm_conf_dir / "x").write_bytes(b"unexpected")
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._snapshot_prior_backups(bad_prev, bak_d, sb)
            (rpaths.nm_conf_dir / "x").unlink()
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._snapshot_prior_backups(bad_prev, bak_d, sb)
            # Backup verify sha mismatch
            rpaths.helper_path.write_bytes(b"ok")
            bad_prev["helper"]["sha256"] = oc_dns.sha256_bytes(b"ok")
            with mock.patch.object(oc_dns, "sha256_bytes", side_effect=[bad_prev["helper"]["sha256"], "mismatch"]):
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._snapshot_prior_backups(bad_prev, bak_d, sb)
            # _load_verified_backups skips missing/symlink/bad-hash
            self.assertEqual(oc_dns._load_verified_backups(None, bak_d), {})
            (bak_d / "helper").unlink(missing_ok=True)
            self.assertEqual(oc_dns._load_verified_backups(bad_prev, bak_d), {})
            (bak_d / "helper").write_bytes(b"wrong")
            self.assertEqual(oc_dns._load_verified_backups(bad_prev, bak_d), {})
            rpaths.helper_path.unlink()
            # _check_regular_file_sha symlink refusal
            sym = root / "sym_f"
            os.symlink("/etc/hosts", sym)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._check_regular_file_sha(sym)
            # _priv_atomic_write / _priv_remove_owned error branches
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_atomic_write(sym, b"x", 0o644, set())
            reg = root / "reg_f"
            reg.write_bytes(b"foreign")
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_atomic_write(reg, b"x", 0o644, set())
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_remove_owned(sym, set())
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_remove_owned(reg, set())
            oc_dns._priv_remove_owned(root / "missing_f", set())
            with mock.patch("os.replace", side_effect=OSError("r")), mock.patch("os.unlink", side_effect=OSError("u")):
                with self.assertRaises(OSError):
                    oc_dns._priv_atomic_write(root / "wfail", b"x", 0o644, set())
            with mock.patch("os.write", side_effect=OSError("w")):
                with self.assertRaises(OSError):
                    oc_dns._priv_atomic_write(root / "wfail2", b"x", 0o644, set())
            # _priv_stop_and_clear_fdstore & stage4 & ip/fdstore errors
            st["ip_error"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._inspect_link_absent(runner)
            st["ip_error"] = False
            st["fdstore_rc_err"] = True
            self.assertEqual(oc_dns._get_fdstore_count(runner), 0)
            st["fdstore_rc_err"] = False
            st["active"] = True
            st["fdstore"] = 1
            self.assertFalse(oc_dns._verify_live_route_stage4("127.0.0.1", 15353, runner=runner))
            st["fdstore"] = 2
            st["link_present"] = False
            self.assertFalse(oc_dns._verify_live_route_stage4("127.0.0.1", 15353, runner=runner))
            st["link_present"] = True
            st["link_kind"] = "bridge"
            self.assertFalse(oc_dns._verify_live_route_stage4("127.0.0.1", 15353, runner=runner))
            st["link_kind"] = "dummy"
            self.assertFalse(oc_dns._verify_live_route_stage4("127.0.0.1", 15353, runner=lambda argv, **k: _cp(b"active\n") if "is-active" in argv else (_cp(b"2\n") if "NFileDescriptorStore" in argv else _cp(b"not-json"))))
            self.assertFalse(oc_dns._verify_live_route_stage4("127.0.0.1", 15353, runner=lambda argv, **k: _cp(b"active\n") if "is-active" in argv else (_cp(b"2\n") if "NFileDescriptorStore" in argv else _cp(b"[]"))))
            # _priv_stop_and_clear_fdstore link stuck & clean fail & clean success
            st["link_stuck"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_stop_and_clear_fdstore(runner, clear_fdstore=True)
            st["link_stuck"] = False
            st["fdstore"] = 2
            st["fdstore_stuck"] = True
            st["clean_fail"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_stop_and_clear_fdstore(runner, clear_fdstore=True)
            st["clean_fail"] = False
            oc_dns._priv_stop_and_clear_fdstore(runner, clear_fdstore=True)
            st["fdstore_stuck"] = False
            # _priv_restore_one_artifact missing backup & digest mismatch
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_restore_one_artifact("helper", {"path": "/h", "sha256": "a" * 64, "existed": True}, {"path": "/h"}, set(), {})
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_restore_one_artifact("helper", {"path": "/h", "sha256": "a" * 64, "existed": True}, {"path": "/h"}, set(), {"helper": base64.b64encode(b"bad").decode()})
            # privileged_apply_payload daemon-reload fail & non-RouteTransactionError wrap & fresh rollback
            pl_fresh = {
                "previous_artifacts": None,
                "intended_artifacts": intended,
                "owned_hashes": {k: [intended[k]["sha256"]] if intended[k]["sha256"] else [] for k in oc_dns.ARTIFACT_KEYS},
                "targets_b64": {k: base64.b64encode(v).decode() for k, v in byte_map.items()},
                "backups_b64": {},
                "bind_addr": "127.0.0.1",
                "bind_port": 15353,
                "bind_changed": False,
            }
            st["daemon_reload_fail"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.privileged_apply_payload(pl_fresh, runner=runner)
            st["daemon_reload_fail"] = False
            # Non-RouteTransactionError + rollback exception swallowed
            with mock.patch.object(oc_dns, "_priv_atomic_write", side_effect=OSError("io")), mock.patch.object(oc_dns, "_priv_rollback_apply", side_effect=OSError("rb")):
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.privileged_apply_payload(pl_fresh, runner=runner)
            # _one_artifact_matches_prev & _installed_matches_intended false branches
            f_prev = root / "prev_f"
            f_prev.write_bytes(b"v1")
            self.assertFalse(oc_dns._one_artifact_matches_prev({"path": str(f_prev), "sha256": "0" * 64, "existed": True}, {"path": str(f_prev), "existed_before": True}))
            self.assertFalse(oc_dns._one_artifact_matches_prev({"path": str(f_prev), "sha256": "0" * 64, "existed": False}, {"path": str(f_prev), "existed_before": False}))
            self.assertTrue(oc_dns._one_artifact_matches_prev({"path": str(root / "no_such_prev"), "sha256": "0" * 64, "existed": False}, {"path": None, "existed_before": False}))
            self.assertFalse(oc_dns._one_artifact_matches_prev({"path": None, "sha256": None, "existed": False}, {"path": str(f_prev), "existed_before": False}))
            self.assertFalse(oc_dns._installed_matches_intended({"state": "pending"}, intended))
            self.assertFalse(oc_dns._installed_matches_intended({"state": "installed", "artifacts": {k: {"path": "/diff", "sha256": "0" * 64, "existed": True} for k in oc_dns.ARTIFACT_KEYS}}, intended))
            # Match path+hash but missing file on disk
            fake_inst = {"state": "installed", "artifacts": {k: {"path": intended[k]["path"], "sha256": intended[k]["sha256"], "existed": True} for k in oc_dns.ARTIFACT_KEYS}}
            self.assertFalse(oc_dns._installed_matches_intended(fake_inst, intended))
            # _select_elevator & _run_elevated_python & teardown errors
            with mock.patch("pathlib.Path.is_file", return_value=False):
                self.assertEqual(oc_dns._select_elevator(), [oc_dns.SUDO_BIN])
            with mock.patch("pathlib.Path.is_file", return_value=True):
                self.assertEqual(oc_dns._select_elevator(), [oc_dns.PKEXEC_BIN])
            oc_dns._run_elevated_python("apply", {}, runner=runner, elevator=[oc_dns.PKEXEC_BIN])
            st["elevated_fail"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._run_elevated_python("teardown", {}, runner=runner, elevator=[oc_dns.PKEXEC_BIN])
            st["elevated_fail"] = False
            # _run_cmd OSError
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._run_cmd(["/nope"], runner=lambda *a, **k: (_ for _ in ()).throw(OSError("no")))
            # teardown absent errors
            rpaths.helper_path.write_bytes(b"untracked")
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner)
            rpaths.helper_path.unlink()
            st["link_present"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner)
            st["link_present"] = False
            # teardown leftover artifact / link still present / receipt already unlinked
            oc_dns.save_receipt(rec_p, {"version": 2, "state": "installed", "owner_uid": uid, "bind_addr": "127.0.0.1", "bind_port": 15353, "link_name": "oc-dns0", "link_alias": "oc-sandbox-dns", "artifacts": {k: {"path": intended[k]["path"], "sha256": intended[k]["sha256"], "existed": True} for k in oc_dns.ARTIFACT_KEYS}}, sb)
            rpaths.helper_path.write_bytes(byte_map["helper"])
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner, elevate_fn=lambda _a, _p: None)
            rpaths.helper_path.unlink()
            st["link_present"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner, elevate_fn=lambda _a, _p: None)
            st["link_present"] = False
            # Unlink FileNotFoundError inside teardown_route + default elevate_fn path
            with mock.patch.object(oc_dns, "_run_elevated_python", side_effect=lambda _a, _p, runner=None: rec_p.unlink()):
                self.assertEqual(oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner), "removed")
            # Also cover default elevate_fn path inside ensure_route & _remove_user_dns_units symlink skip
            (home / ".local/bin").mkdir(parents=True, exist_ok=True)
            os.symlink("/bin/true", home / ".local/bin/oc-dns")
            oc_dns._remove_user_dns_units(home, sb, runner=runner)
            (home / ".local/bin/oc-dns").unlink()
            cfg = oc_dns.UserVerifyConfig(owner_uid=uid, home=home, sandbox_home=sb)
            opts = oc_dns.RouteOptions(route_paths=rpaths)
            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None), mock.patch.object(oc_dns, "_run_elevated_python", return_value=None):
                self.assertEqual(oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner), "installed")
            # owned_hashes_for_key retained_hashes branch
            hset = oc_dns.owned_hashes_for_key(
                {
                    "state": "pending",
                    "previous_artifacts": {"nm_conf": {"sha256": "a" * 64}},
                    "intended_artifacts": {"nm_conf": {"sha256": "b" * 64}},
                    "retained_hashes": {"nm_conf": ["c" * 64, 123]},
                },
                "nm_conf",
            )
            self.assertEqual(hset, {"a" * 64, "b" * 64, "c" * 64})
            # _collect_teardown_removals with pending (both previous_artifacts=None and non-None) + _verify_resume_disk_state with None hash
            rems_fresh = oc_dns._collect_teardown_removals(
                {
                    "state": "pending",
                    "previous_artifacts": None,
                    "intended_artifacts": {k: {"path": intended[k]["path"], "sha256": intended[k]["sha256"], "existed_before": False} for k in oc_dns.ARTIFACT_KEYS},
                    "retained_hashes": {k: [] for k in oc_dns.ARTIFACT_KEYS},
                }
            )
            self.assertEqual(len(rems_fresh), 3)
            ret_none = oc_dns._verify_resume_disk_state(
                {
                    "state": "pending",
                    "previous_artifacts": None,
                    "intended_artifacts": {
                        "nm_conf": {"path": None, "sha256": None, "existed_before": False},
                        "helper": {"path": str(rpaths.helper_path), "sha256": "a" * 64, "existed_before": False},
                        "unit": {"path": str(rpaths.unit_path), "sha256": "b" * 64, "existed_before": False},
                    },
                    "retained_hashes": {"nm_conf": [], "helper": ["a" * 64], "unit": []},
                },
                intended,
            )
            self.assertEqual(ret_none["nm_conf"], [])
            rems = oc_dns._collect_teardown_removals(
                {
                    "state": "pending",
                    "previous_artifacts": {k: {"path": None, "sha256": None, "existed": False} for k in oc_dns.ARTIFACT_KEYS},
                    "intended_artifacts": {k: {"path": intended[k]["path"], "sha256": intended[k]["sha256"], "existed_before": False} for k in oc_dns.ARTIFACT_KEYS},
                    "retained_hashes": {k: [] for k in oc_dns.ARTIFACT_KEYS},
                }
            )
            self.assertEqual(len(rems), 3)

    def test_oc_dns_cli_main(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir()
            sb = home / "opencode-sandbox"
            sb.mkdir()
            state = root / "state"
            state.mkdir()
            self.assertEqual(
                oc_dns.main(["install-user-units", "--home", str(home), "--sandbox-home", str(sb), "--script-src", oc_dns.__file__]),
                0,
            )
            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                self.assertEqual(oc_dns.main(["verify-user-responder", "--home", str(home), "--sandbox-home", str(sb)]), 0)
            with mock.patch.object(oc_dns, "ensure_route", return_value="installed"):
                self.assertEqual(
                    oc_dns.main(["ensure-route", "--state-dir", str(state), "--home", str(home), "--sandbox-home", str(sb), "--helper-src", oc_dns.__file__]),
                    0,
                )
            with mock.patch.object(oc_dns, "teardown_route", return_value="removed"):
                self.assertEqual(
                    oc_dns.main(["teardown-route", "--state-dir", str(state), "--home", str(home), "--sandbox-home", str(sb)]),
                    0,
                )
            self.assertEqual(oc_dns.main(["unknown", "--state-dir", str(state), "--home", str(home), "--sandbox-home", str(sb)]), 1)
            self.assertEqual(oc_dns.main(["install-user-units", "badflag"]), 1)
            with mock.patch("sys.argv", ["oc_dns.py", "bad"]), self.assertRaises(SystemExit) as cm:
                runpy.run_path(oc_dns.__file__, run_name="__main__")
            self.assertEqual(cm.exception.code, 1)
            # serve unix & serve loopback via main
            fake_sock = mock.MagicMock()

            def _fire_sig(s: object, _inv: object, *, stop_event: threading.Event | None = None) -> None:
                os.kill(os.getpid(), signal.SIGTERM)

            with mock.patch.object(oc_dns, "adopt_unix_listen_socket", return_value=fake_sock), mock.patch.object(oc_dns, "serve_unix_socket", side_effect=_fire_sig):
                self.assertEqual(oc_dns.main([]), 0)
            with mock.patch.object(oc_dns, "serve_loopback", return_value=None):
                self.assertEqual(oc_dns.main(["serve", "--bind", "127.0.0.1", "--port", "15353"]), 0)


class TestDnsRouteHelper(unittest.TestCase):
    def test_link_json_notify_and_fdstore_release(self) -> None:
        # inspect_link_json & verify_managed_link_json
        self.assertIsNone(oc_dns_route.inspect_link_json(runner=lambda *a, **k: _cp(stderr=b"Device does not exist\n", rc=1)))
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.inspect_link_json(runner=lambda *a, **k: _cp(stderr=b"perm denied\n", rc=2))
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.inspect_link_json(runner=lambda *a, **k: _cp(b"not-json"))
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.inspect_link_json(runner=lambda *a, **k: _cp(b'{"a":1}'))
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route._run_cmd(["/x"], runner=lambda *a, **k: (_ for _ in ()).throw(OSError("no")))
        valid = json.loads(_managed_link_json().decode())
        oc_dns_route.verify_managed_link_json(valid)
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.verify_managed_link_json([])
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.verify_managed_link_json([{"ifname": "oc-dns0", "ifalias": "other", "linkinfo": {"info_kind": "dummy"}}])
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.ensure_link_absent(runner=lambda *a, **k: _cp(_managed_link_json()))
        # cleanup_link: absent, delete fail, delete succeeds
        oc_dns_route.cleanup_link(runner=lambda *a, **k: _cp(stderr=b"cannot find device\n", rc=1))
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.cleanup_link(runner=lambda argv, **k: _cp(_managed_link_json()) if "show" in argv else _cp(stderr=b"eperm", rc=1))
        deleted = [False]

        def _del_runner(argv: list[str], **k: object) -> subprocess.CompletedProcess[bytes]:
            if "del" in argv:
                deleted[0] = True
                return _cp()
            return _cp(stderr=b"does not exist\n", rc=1) if deleted[0] else _cp(_managed_link_json())

        oc_dns_route.cleanup_link(runner=_del_runner)

        # Real NOTIFY_SOCKET + BARRIER=1 + FDSTOREREMOVE=1
        with tempfile.TemporaryDirectory() as td:
            npath = Path(td) / "notify.sock"
            nsrv = _MockNotifyServer(npath)
            try:
                oc_dns_route.send_sd_notify(None, "READY=1\n")
                oc_dns_route.send_sd_barrier(None)
                self.assertEqual(oc_dns_route._notify_addr("@abs"), b"\x00abs")
                deleted[0] = False
                oc_dns_route.release_fdstore_if_link_absent(str(npath), runner=_del_runner)
                texts = [m for m, _ in nsrv.messages]
                self.assertTrue(any("FDSTOREREMOVE=1\nFDNAME=oc-dns-udp\n" == t for t in texts))
                self.assertTrue(any("FDSTOREREMOVE=1\nFDNAME=oc-dns-tcp\n" == t for t in texts))
                self.assertTrue(any("BARRIER=1\n" == t for t in texts))
                # Refusal: unrecognized oc-dns0 NEVER sends FDSTOREREMOVE=1!
                before_cnt = len(nsrv.messages)
                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.release_fdstore_if_link_absent(
                        str(npath),
                        runner=lambda *a, **k: _cp(_managed_link_json(alias="foreign")),
                    )
                self.assertEqual(len(nsrv.messages), before_cnt)
            finally:
                nsrv.close()
            # Timeout waiting for BARRIER=1 & notify send OSError
            npath2 = Path(td) / "notify_hang.sock"
            nsrv2 = _MockNotifyServer(npath2, answer_barrier=False)
            try:
                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.send_sd_barrier(str(npath2), timeout=0.05)
            finally:
                nsrv2.close()
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.send_sd_notify(str(Path(td) / "missing.sock"), "READY=1\n")
            with mock.patch.object(oc_dns_route, "send_sd_notify", side_effect=oc_dns_route.RouteError("fail")):
                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.send_sd_barrier(str(npath))

    def test_proc_parsers_user_manager_and_responder_verification(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc_root = root / "proc"
            home = root / "home"
            home.mkdir(mode=0o700)
            (home / "opencode-sandbox").mkdir(mode=0o700)
            script = home / ".local" / "bin" / "oc-dns"
            script.parent.mkdir(parents=True, mode=0o755)
            script.write_text("#!/usr/bin/env python3\n")
            script.chmod(0o755)
            real_py = os.path.realpath(oc_dns_route.PYTHON_BIN)

            # Proc parser error cases
            for fn in (oc_dns_route.read_proc_euid, oc_dns_route.read_proc_starttime, oc_dns_route.read_proc_cgroup, oc_dns_route.read_proc_cmdline):
                with self.assertRaises(oc_dns_route.RouteError):
                    fn(root / "missing")
            bad_s = root / "bad_status"
            bad_s.write_text("Uid: notnum\n", encoding="ascii")
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.read_proc_euid(bad_s)
            bad_s.write_text("NoUid: 1\n", encoding="ascii")
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.read_proc_euid(bad_s)
            bad_st = root / "bad_stat"
            bad_st.write_text("malformed", encoding="ascii")
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.read_proc_starttime(bad_st)
            bad_st.write_text("1 (a) S 1 2 3\n", encoding="ascii")
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.read_proc_starttime(bad_st)
            empty_c = root / "empty_cmd"
            empty_c.write_bytes(b"")
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.read_proc_cmdline(empty_c)
            # resolve_owner_home
            self.assertEqual(oc_dns_route.resolve_owner_home(uid), Path(os.path.expanduser(f"~{os.environ.get('USER', '')}")) if os.environ.get("USER") else oc_dns_route.resolve_owner_home(uid))
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.resolve_owner_home(99999999)

            # verify_user_manager
            pid = os.getpid()
            _make_fake_proc(proc_root, pid, euid=uid, cgroup=f"0::/user@{uid}.service/init.scope", exe=oc_dns_route.SYSTEMD_EXE)
            mpid, mfd = oc_dns_route.verify_user_manager(uid, proc_root=proc_root, runner=lambda *a, **k: _cp(f"{pid}\n".encode()))
            self.assertEqual(mpid, pid)
            os.close(mfd)
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=proc_root, runner=lambda *a, **k: _cp(rc=1))
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=proc_root, runner=lambda *a, **k: _cp(b"0\n"))
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=proc_root, runner=lambda *a, **k: _cp(f"{pid}\n".encode()), expected_exe="/other")
            # Wrong euid, wrong cgroup, missing exe, exited pidfd
            p2 = root / "proc2"
            _make_fake_proc(p2, pid, euid=uid + 1, cgroup=f"0::/user@{uid}.service/init.scope", exe=oc_dns_route.SYSTEMD_EXE)
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=p2, runner=lambda *a, **k: _cp(f"{pid}\n".encode()))
            p3 = root / "proc3"
            _make_fake_proc(p3, pid, euid=uid, cgroup="0::/bad", exe=oc_dns_route.SYSTEMD_EXE)
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=p3, runner=lambda *a, **k: _cp(f"{pid}\n".encode()))
            (p3 / str(pid) / "cgroup").write_text(f"0::/user@{uid}.service/init.scope\n")
            (p3 / str(pid) / "exe").unlink()
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=p3, runner=lambda *a, **k: _cp(f"{pid}\n".encode()))
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b"x")
            os.close(w_fd)
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=proc_root, runner=lambda *a, **k: _cp(f"{pid}\n".encode()), pidfd_opener=lambda _p, _f: r_fd)

            # verify_responder_pid (fresh + cache hit + all failure paths)
            rproc = root / "rproc"
            _make_fake_proc(rproc, pid, euid=uid, cgroup=f"0::/user@{uid}.service/app.slice/oc-dns.service", exe=real_py, cmdline=[oc_dns_route.PYTHON_BIN, "-I", str(script)])
            cfg = oc_dns_route.RouteConfig(owner_uid=uid, proc_root=rproc, owner_home=home)
            c1 = oc_dns_route.verify_responder_pid(pid, uid, cfg)
            c2 = oc_dns_route.verify_responder_pid(pid, uid, cfg, cache=c1)
            self.assertIs(c1, c2)
            os.close(c1.pidfd)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(1, uid, cfg)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg, pidfd_opener=lambda _p, _f: (_ for _ in ()).throw(OSError("esrch")))
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg, python_exe_uid=99999)
            rproc_euid = root / "rproc_euid"
            _make_fake_proc(rproc_euid, pid, euid=uid + 1, cgroup=f"0::/user@{uid}.service/oc-dns.service", exe=real_py, cmdline=[oc_dns_route.PYTHON_BIN, "-I", str(script)])
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, oc_dns_route.RouteConfig(owner_uid=uid, proc_root=rproc_euid, owner_home=home))
            rproc_cg = root / "rproc_cg"
            _make_fake_proc(rproc_cg, pid, euid=uid, cgroup="0::/bad.service", exe=real_py, cmdline=[oc_dns_route.PYTHON_BIN, "-I", str(script)])
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, oc_dns_route.RouteConfig(owner_uid=uid, proc_root=rproc_cg, owner_home=home))
            (rproc_cg / str(pid) / "cgroup").write_text(f"0::/user@{uid}.service/oc-dns.service\n")
            (rproc_cg / str(pid) / "exe").unlink()
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, oc_dns_route.RouteConfig(owner_uid=uid, proc_root=rproc_cg, owner_home=home))
            os.symlink("/bin/sh", rproc_cg / str(pid) / "exe")
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, oc_dns_route.RouteConfig(owner_uid=uid, proc_root=rproc_cg, owner_home=home))
            (rproc_cg / str(pid) / "exe").unlink()
            os.symlink(real_py, rproc_cg / str(pid) / "exe")
            (rproc_cg / str(pid) / "cmdline").write_bytes(b"/usr/bin/python3\x00/tmp/bad\x00")
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, oc_dns_route.RouteConfig(owner_uid=uid, proc_root=rproc_cg, owner_home=home))
            r_fd2, w_fd2 = os.pipe()
            os.write(w_fd2, b"x")
            os.close(w_fd2)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg, pidfd_opener=lambda _p, _f: r_fd2)
            # _resolve_root_owned_home & _verify_trusted_script branches
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._resolve_root_owned_home(Path("rel"), uid)
            ulnk = root / "ulnk"
            os.symlink(home, ulnk)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._resolve_root_owned_home(ulnk, uid)
            orig_lstat = os.lstat
            with mock.patch("os.lstat", side_effect=lambda p: os.stat_result([*list(orig_lstat(p))[:4], 0, *list(orig_lstat(p))[5:]]) if Path(p) == ulnk else orig_lstat(p)):
                self.assertEqual(oc_dns_route._resolve_root_owned_home(ulnk, uid), home)
            rlnk = root / "rlnk"
            os.symlink("home", rlnk)
            with mock.patch("os.lstat", side_effect=lambda p: os.stat_result([*list(orig_lstat(p))[:4], 0, *list(orig_lstat(p))[5:]]) if Path(p) == rlnk else orig_lstat(p)):
                self.assertEqual(oc_dns_route._resolve_root_owned_home(rlnk, uid), home)
            # Sandbox collision, non-dir ancestor, bad owner, world-writable ancestor, bad leaf
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._verify_trusted_script(home, uid, home)
            nf = root / "nf"
            nf.write_text("x")
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._check_ancestor_dir(nf, uid, False)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._check_ancestor_dir(home, uid + 1, False)
            ww = root / "ww"
            ww.mkdir(mode=0o777)
            os.chmod(ww, 0o777)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._check_ancestor_dir(ww, uid, False)
            script.chmod(0o777)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._verify_trusted_script(home, uid, home / "opencode-sandbox")

    def test_upstream_exchange_sockets_relay_and_service(self) -> None:
        uid = os.geteuid()
        pid = os.getpid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            (home / "opencode-sandbox").mkdir(mode=0o700)
            script = home / ".local" / "bin" / "oc-dns"
            script.parent.mkdir(parents=True, mode=0o755)
            script.write_text("#!/usr/bin/env python3\n")
            script.chmod(0o755)
            run_root = root / "run_user"
            rt = run_root / str(uid)
            rt.mkdir(parents=True, mode=0o700)
            os.chmod(rt, 0o700)
            sub = rt / "oc-sandbox"
            sub.mkdir(mode=0o700)
            os.chmod(sub, 0o700)
            sock_path = sub / "oc-dns.sock"
            proc_root = root / "proc"
            real_py = os.path.realpath(oc_dns_route.PYTHON_BIN)
            _make_fake_proc(proc_root, pid, euid=uid, cgroup=f"0::/user@{uid}.service/oc-dns.service", exe=real_py, cmdline=[oc_dns_route.PYTHON_BIN, "-I", str(script)])
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(16)
            inv = oc_dns.PodInventory(lambda: {"default": "127.0.1.2"})
            stop_dns = threading.Event()
            dns_t = threading.Thread(target=oc_dns.serve_unix_socket, args=(srv, inv), kwargs={"stop_event": stop_dns}, daemon=True)
            dns_t.start()
            cfg = oc_dns_route.RouteConfig(owner_uid=uid, run_user_root=run_root, proc_root=proc_root, owner_home=home)
            try:
                # Normal exchange + \x00\x00 silent drop sentinel
                q = _build_query("oc-sandbox.internal")
                reply, cached = oc_dns_route.connect_and_exchange_upstream(q, cfg, pid)
                self.assertEqual(socket.inet_ntoa(reply[-4:]), "127.0.1.2")
                qr1 = _build_query("oc-sandbox.internal", flags=0x8000)
                dropped, cached2 = oc_dns_route.connect_and_exchange_upstream(qr1, cfg, pid, cache=cached)
                self.assertIsNone(dropped)
                self.assertIs(cached2, cached)
                os.close(cached.pidfd)
                # Payload out of bounds & SO_PEERCRED mgr_pid mismatch
                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.connect_and_exchange_upstream(b"short", cfg, pid)
                with self.assertRaises(oc_dns_route.UpstreamAuthError):
                    oc_dns_route.connect_and_exchange_upstream(q, cfg, pid + 9999)
                # Unsafe dirs / sock mode
                os.chmod(sock_path, 0o644)
                with self.assertRaises(oc_dns_route.UpstreamAuthError):
                    oc_dns_route.open_pinned_upstream_sock_path_fd(uid, run_user_root=run_root)
                os.chmod(sock_path, 0o600)
                os.chmod(sub, 0o755)
                with self.assertRaises(oc_dns_route.UpstreamAuthError):
                    oc_dns_route.open_pinned_upstream_sock_path_fd(uid, run_user_root=run_root)
                os.chmod(sub, 0o700)
                os.chmod(rt, 0o755)
                with self.assertRaises(oc_dns_route.UpstreamAuthError):
                    oc_dns_route.open_pinned_upstream_sock_path_fd(uid, run_user_root=run_root)
                os.chmod(rt, 0o700)
                # wait_for_verified_upstream success + retry + timeout
                c_wait = oc_dns_route.wait_for_verified_upstream(cfg, pid, deadline_sec=1.0)
                os.close(c_wait.pidfd)
                attempts = [0]

                def _flaky(_q: bytes, _c: object, _m: int):
                    attempts[0] += 1
                    if attempts[0] == 1:
                        return b"\x00" * 12, None
                    raise oc_dns_route.RouteError("down")

                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.wait_for_verified_upstream(cfg, pid, deadline_sec=0.05, sleep_fn=lambda _s: None, exchange_fn=_flaky)

                # Full run_service + live UDP/TCP relay + SIGTERM clean shutdown!
                npath = root / "notify.sock"
                nsrv = _MockNotifyServer(npath)
                port = _free_loopback_port()
                mgr_pid = pid + 100000
                _make_fake_proc(proc_root, mgr_pid, euid=uid, cgroup=f"0::/user@{uid}.service/init.scope", exe=oc_dns_route.SYSTEMD_EXE)
                # Use our own pid as mgr_pid in separate proc root so SO_PEERCRED matches os.getpid()
                svc_proc = root / "svc_proc"
                _make_fake_proc(svc_proc, pid, euid=uid, cgroup=f"0::/user@{uid}.service/init.scope", exe=oc_dns_route.SYSTEMD_EXE)
                svc_cfg = oc_dns_route.RouteConfig(
                    owner_uid=uid,
                    bind_addr="127.0.0.1",
                    bind_port=port,
                    run_user_root=run_root,
                    proc_root=svc_proc,
                    owner_home=home,
                    notify_socket=str(npath),
                )
                link_state = {"exists": False}

                def _svc_runner(argv: list[str], **k: object) -> subprocess.CompletedProcess[bytes]:
                    if "MainPID" in argv:
                        return _cp(f"{pid}\n".encode())
                    if "NFileDescriptorStore" in argv:
                        return _cp(b"2\n")
                    if argv[0] == oc_dns_route.IP_BIN:
                        if "add" in argv:
                            link_state["exists"] = True
                            return _cp()
                        if "del" in argv:
                            link_state["exists"] = False
                            return _cp()
                        if "show" in argv:
                            return _cp(_managed_link_json()) if link_state["exists"] else _cp(stderr=b"does not exist\n", rc=1)
                        return _cp()
                    if argv[0] == oc_dns_route.RESOLVECTL_BIN:
                        return _cp(f"Default Route: no\n~oc-sandbox.internal\n127.0.0.1:{port}\n".encode())
                    return _cp()

                # Switch fake proc cgroup after verify_user_manager so verify_responder_pid sees oc-dns.service
                orig_vum = oc_dns_route.verify_user_manager

                def _vum_and_switch(*a: object, **k: object) -> tuple[int, int]:
                    res = orig_vum(*a, **k)
                    (svc_proc / str(pid) / "cgroup").write_text(f"0::/user@{uid}.service/oc-dns.service\n")
                    (svc_proc / str(pid) / "exe").unlink()
                    os.symlink(real_py, svc_proc / str(pid) / "exe")
                    (svc_proc / str(pid) / "cmdline").write_bytes(f"{oc_dns_route.PYTHON_BIN}\x00-I\x00{script}\x00".encode())
                    return res

                with mock.patch.object(oc_dns_route, "verify_user_manager", side_effect=_vum_and_switch):
                    orig_sigterm = signal.getsignal(signal.SIGTERM)
                    orig_sigint = signal.getsignal(signal.SIGINT)
                    svc_rc: list[int] = []

                    def _send_queries_and_stop() -> None:
                        time.sleep(0.15)
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                            u.settimeout(2.0)
                            u.sendto(q, ("127.0.0.1", port))
                            resp, _ = u.recvfrom(512)
                            self.assertEqual(socket.inet_ntoa(resp[-4:]), "127.0.1.2")
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c:
                            c.settimeout(2.0)
                            c.connect(("127.0.0.1", port))
                            c.sendall(struct.pack("!H", len(q)) + q)
                            rl = struct.unpack("!H", c.recv(2))[0]
                            self.assertEqual(socket.inet_ntoa(c.recv(rl)[-4:]), "127.0.1.2")
                        os.kill(os.getpid(), signal.SIGTERM)

                    client_t = threading.Thread(target=_send_queries_and_stop, daemon=True)
                    client_t.start()
                    try:
                        svc_rc.append(oc_dns_route.run_service(svc_cfg, runner=_svc_runner))
                    finally:
                        signal.signal(signal.SIGTERM, orig_sigterm)
                        signal.signal(signal.SIGINT, orig_sigint)
                    client_t.join(timeout=3.0)
                    self.assertEqual(svc_rc, [0])
                    self.assertFalse(link_state["exists"])
                nsrv.close()
            finally:
                stop_dns.set()
                dns_t.join(timeout=2.0)
                srv.close()

    def test_route_socket_and_relay_edge_branches(self) -> None:
        # build_udp_servfail_if_query
        self.assertIsNone(oc_dns_route.build_udp_servfail_if_query(b"short"))
        self.assertIsNone(oc_dns_route.build_udp_servfail_if_query(_build_query("oc-sandbox.internal", flags=0x8000)))
        sf = oc_dns_route.build_udp_servfail_if_query(_build_query("oc-sandbox.internal"))
        self.assertEqual(len(sf), 12)
        self.assertEqual(struct.unpack("!HHHHHH", sf)[1] & 0xF, 2)
        # _recv_exact_with_creds edge errors
        with self.assertRaises(oc_dns_route.UpstreamAuthError):
            oc_dns_route._extract_scm_cred([(0, 0, b"")])
        fs = mock.MagicMock()
        fs.recvmsg.return_value = (b"", [], 0, None)
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route._recv_exact_with_creds(fs, 2, expected_uid=1000)
        fs.recvmsg.return_value = (b"a", [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack("3i", 10, 999, 0))], 0, None)
        with self.assertRaises(oc_dns_route.UpstreamAuthError):
            oc_dns_route._recv_exact_with_creds(fs, 2, expected_uid=1000)
        fs.recvmsg.side_effect = [
            (b"a", [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack("3i", 10, 1000, 0))], 0, None),
            (b"b", [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack("3i", 11, 1000, 0))], 0, None),
        ]
        with self.assertRaises(oc_dns_route.UpstreamAuthError):
            oc_dns_route._recv_exact_with_creds(fs, 2, expected_uid=1000)
        with self.assertRaises(oc_dns_route.UpstreamAuthError):
            oc_dns_route._recv_exact_with_creds(fs, 0, expected_uid=1000)
        # connect_and_exchange_upstream connect error & bad reply length
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rt = root / str(uid)
            rt.mkdir(mode=0o700)
            os.chmod(rt, 0o700)
            sub = rt / "oc-sandbox"
            sub.mkdir(mode=0o700)
            os.chmod(sub, 0o700)
            sp = sub / "oc-dns.sock"
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(str(sp))
            os.chmod(sp, 0o600)
            s.close()  # dead socket -> connect fails
            cfg = oc_dns_route.RouteConfig(owner_uid=uid, run_user_root=root)
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.connect_and_exchange_upstream(_build_query("oc-sandbox.internal"), cfg, os.getpid())
            sp.unlink()
            s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s2.bind(str(sp))
            os.chmod(sp, 0o600)
            s2.listen(1)

            def _bad_len() -> None:
                c, _ = s2.accept()
                c.recv(64)
                c.sendall(struct.pack("!H", 4))
                c.close()

            th = threading.Thread(target=_bad_len, daemon=True)
            th.start()
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.connect_and_exchange_upstream(_build_query("oc-sandbox.internal"), cfg, os.getpid())
            th.join(timeout=2.0)
            s2.close()
        # acquire_or_bind_sockets inherited + errors
        port = _free_loopback_port()
        udp, tcp, adopted = oc_dns_route.acquire_or_bind_sockets("127.0.0.1", port, env={})
        self.assertFalse(adopted)
        # Port already bound fails
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.acquire_or_bind_sockets("127.0.0.1", port, env={})
        # Inherited bad count / bad names / bad family / bad addr / bad SO_REUSEPORT / valid inherit
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.acquire_or_bind_sockets("127.0.0.1", port, env={"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"})
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.acquire_or_bind_sockets("127.0.0.1", port, env={"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "a:b"})
        u_dup, t_dup = os.dup(udp.fileno()), os.dup(tcp.fileno())
        with mock.patch("socket.socket", side_effect=[socket.socket(fileno=u_dup), socket.socket(fileno=t_dup)]):
            au, at, is_ad = oc_dns_route.acquire_or_bind_sockets(
                "127.0.0.1",
                port,
                env={"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "oc-dns-udp:oc-dns-tcp"},
            )
            self.assertTrue(is_ad)
            au.close()
            at.close()
        u_dup2, t_dup2 = os.dup(udp.fileno()), os.dup(tcp.fileno())
        with mock.patch("socket.socket", side_effect=[socket.socket(fileno=u_dup2), socket.socket(fileno=t_dup2)]):
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.acquire_or_bind_sockets(
                    "127.0.0.1",
                    port + 1,
                    env={"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "oc-dns-udp:oc-dns-tcp"},
                )
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route._validate_bound_socket(udp, "127.0.0.1", port, socket.SOCK_STREAM)
        rp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        rp_sock.bind(("127.0.0.1", 0))
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route._validate_bound_socket(rp_sock, "127.0.0.1", rp_sock.getsockname()[1], socket.SOCK_DGRAM)
        rp_sock.close()
        # store_sockets_in_fdstore errors
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.store_sockets_in_fdstore(udp, tcp, None)
        with tempfile.TemporaryDirectory() as td:
            np = Path(td) / "n.sock"
            ns = _MockNotifyServer(np)
            try:
                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.store_sockets_in_fdstore(udp, tcp, str(np), runner=lambda *a, **k: _cp(b"1\n"))
            finally:
                ns.close()
        udp.close()
        tcp.close()

        # configure_route_link edge errors
        oc_dns_route.configure_route_link(
            "127.0.0.1",
            15353,
            runner=lambda argv, **k: _cp(_managed_link_json()) if "show" in argv else _cp(b"Default Route: no\n~oc-sandbox.internal\n127.0.0.1:15353\n"),
        )
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.configure_route_link("127.0.0.1", 15353, runner=lambda argv, **k: _cp(stderr=b"does not exist\n", rc=1) if "show" in argv else _cp(rc=1))
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.configure_route_link("127.0.0.1", 15353, runner=lambda argv, **k: _cp(_managed_link_json()) if "show" in argv else _cp(rc=1))
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.configure_route_link("127.0.0.1", 15353, runner=lambda argv, **k: _cp(_managed_link_json()) if "show" in argv else _cp(b"bad"))

        # TCP/UDP relay edge handlers
        c1, c2 = socket.socketpair()
        c2.close()
        oc_dns_route.handle_tcp_relay_client(c1, lambda _p: None)
        c3, c4 = socket.socketpair()
        c4.sendall(struct.pack("!H", 5))
        c4.close()
        oc_dns_route.handle_tcp_relay_client(c3, lambda _p: None)
        c5, c6 = socket.socketpair()
        c6.sendall(struct.pack("!H", 20) + b"short")
        c6.close()
        oc_dns_route.handle_tcp_relay_client(c5, lambda _p: None)
        c7, c8 = socket.socketpair()
        q = _build_query("oc-sandbox.internal")
        c8.sendall(struct.pack("!H", len(q)) + q)
        c8.close()
        oc_dns_route.handle_tcp_relay_client(c7, lambda _p: None)
        c9, c10 = socket.socketpair()
        c10.sendall(struct.pack("!H", len(q)) + q)
        c10.close()
        oc_dns_route.handle_tcp_relay_client(c9, lambda _p: (_ for _ in ()).throw(oc_dns_route.RouteError("err")))
        # Natural loop exit after MAX_TCP_REQUESTS_PER_CONN
        c11, c12 = socket.socketpair()
        for _ in range(oc_dns_route.MAX_TCP_REQUESTS_PER_CONN):
            c12.sendall(struct.pack("!H", len(q)) + q)
        oc_dns_route.handle_tcp_relay_client(c11, lambda _p: None)
        c12.close()
        # UDP handler: short, None drop sentinel, UpstreamAuthError, RouteError SERVFAIL, sendto OSError
        fake_u = mock.MagicMock()
        oc_dns_route.handle_udp_relay_datagram(fake_u, b"short", ("127.0.0.1", 9), lambda _p: None)
        oc_dns_route.handle_udp_relay_datagram(fake_u, q, ("127.0.0.1", 9), lambda _p: None)
        fake_u.sendto.assert_not_called()
        oc_dns_route.handle_udp_relay_datagram(fake_u, q, ("127.0.0.1", 9), lambda _p: (_ for _ in ()).throw(oc_dns_route.UpstreamAuthError("auth")))
        fake_u.sendto.assert_not_called()
        oc_dns_route.handle_udp_relay_datagram(fake_u, q, ("127.0.0.1", 9), lambda _p: (_ for _ in ()).throw(oc_dns_route.RouteError("down")))
        fake_u.sendto.assert_called_once()
        fake_u.sendto.side_effect = OSError("fail")
        oc_dns_route.handle_udp_relay_datagram(fake_u, q, ("127.0.0.1", 9), lambda _p: b"\x00" * 12)
        # _signal_stop_fd OSError + _check_upstream_socket_present False
        oc_dns_route._signal_stop_fd(-1)
        self.assertFalse(oc_dns_route._check_upstream_socket_present(oc_dns_route.RouteConfig(owner_uid=uid, run_user_root=Path("/nonexistent_xyz"))))

        # _run_relay_loop: responder rotation, UpstreamAuthError stop, upstream socket lost, semaphore drop, configure fail closes cached pidfd
        r1, w1 = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        r2, w2 = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        r3, w3 = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        p_lo = _free_loopback_port()
        u_s, t_s, _ = oc_dns_route.acquire_or_bind_sockets("127.0.0.1", p_lo, env={})
        handles = oc_dns_route._RelayHandles(udp=u_s, tcp=t_s, mgr_pidfd=r1, stop_r=r2, stop_w=w2)
        cfg_empty = oc_dns_route.RouteConfig(owner_uid=uid, run_user_root=Path("/nonexistent_xyz"))
        # Upstream missing triggers immediate loop exit
        with mock.patch.object(oc_dns_route, "POLL_INTERVAL_SEC", 0.01):
            oc_dns_route._run_relay_loop(handles, cfg_empty, os.getpid(), oc_dns_route.CachedResponder(10, 1, r3))
        os.close(w3)
        # Cache rotation + concurrent loser close + UpstreamAuthError stop
        r3a, w3a = os.pipe2(os.O_CLOEXEC)
        r3b, w3b = os.pipe2(os.O_CLOEXEC)
        r3c, w3c = os.pipe2(os.O_CLOEXEC)
        calls = [0]

        def _rot_exchange(_p: bytes, _c: object, _m: int, cache: oc_dns_route.CachedResponder | None = None):
            calls[0] += 1
            if calls[0] == 1:
                return b"\x00" * 12, oc_dns_route.CachedResponder(20, 2, r3b)
            if calls[0] == 2:
                return b"\x00" * 12, oc_dns_route.CachedResponder(30, 3, r3c)
            raise oc_dns_route.UpstreamAuthError("compromised")

        with (
            mock.patch.object(oc_dns_route, "_check_upstream_socket_present", return_value=True),
            mock.patch.object(oc_dns_route, "connect_and_exchange_upstream", side_effect=_rot_exchange),
        ):
            def _drive() -> None:
                time.sleep(0.05)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
                    for _ in range(3):
                        cli.sendto(q, ("127.0.0.1", p_lo))
                        time.sleep(0.03)

            dt = threading.Thread(target=_drive, daemon=True)
            dt.start()
            oc_dns_route._run_relay_loop(handles, cfg_empty, os.getpid(), oc_dns_route.CachedResponder(10, 1, r3a))
            dt.join(timeout=2.0)
        for fd in (r1, w1, r2, w2, w3a, w3b, w3c):
            os.close(fd)
        # _dispatch_relay_events UDP & TCP semaphore saturated branches
        fake_sem = mock.MagicMock()
        fake_sem.acquire.return_value = False
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u_cli:
            u_cli.sendto(q, ("127.0.0.1", p_lo))
        oc_dns_route._dispatch_relay_events({u_s.fileno()}, handles, mock.MagicMock(), mock.MagicMock(), (fake_sem, fake_sem), lambda _p: None)
        c_cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        c_cli.connect(("127.0.0.1", p_lo))
        oc_dns_route._dispatch_relay_events({t_s.fileno()}, handles, mock.MagicMock(), mock.MagicMock(), (fake_sem, fake_sem), lambda _p: None)
        self.assertEqual(c_cli.recv(1), b"")
        c_cli.close()
        u_s.close()
        t_s.close()
        # run_service early failure (mgr_pidfd == -1 in finally)
        p_lo_early = _free_loopback_port()
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.run_service(oc_dns_route.RouteConfig(owner_uid=uid, bind_port=p_lo_early, notify_socket=""))
        # run_service configure_route_link exception closes cached pidfd & adopted skips store
        p_lo2 = _free_loopback_port()
        u2, t2, _ = oc_dns_route.acquire_or_bind_sockets("127.0.0.1", p_lo2, env={})
        c_r, c_w = os.pipe2(os.O_CLOEXEC)
        m_r, m_w = os.pipe2(os.O_CLOEXEC)
        with (
            mock.patch.object(oc_dns_route, "acquire_or_bind_sockets", return_value=(u2, t2, True)),
            mock.patch.object(oc_dns_route, "verify_user_manager", return_value=(os.getpid(), m_r)),
            mock.patch.object(oc_dns_route, "wait_for_verified_upstream", return_value=oc_dns_route.CachedResponder(10, 1, c_r)),
            mock.patch.object(oc_dns_route, "configure_route_link", side_effect=oc_dns_route.RouteError("cfg fail")),
        ):
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.run_service(oc_dns_route.RouteConfig(owner_uid=uid, bind_port=p_lo2))
        os.close(c_w)
        os.close(m_w)
        # Also cover concurrent exchange race branch (prev is not cur -> close verified.pidfd)
        r_m, w_m = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        r_s, w_s = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        r_i, w_i = os.pipe2(os.O_CLOEXEC)
        r_v1, w_v1 = os.pipe2(os.O_CLOEXEC)
        r_v2, w_v2 = os.pipe2(os.O_CLOEXEC)
        p_lo3 = _free_loopback_port()
        u3, t3, _ = oc_dns_route.acquire_or_bind_sockets("127.0.0.1", p_lo3, env={})
        h3 = oc_dns_route._RelayHandles(udp=u3, tcp=t3, mgr_pidfd=r_m, stop_r=r_s, stop_w=w_s)
        barrier = threading.Barrier(2)
        new_fds = [r_v1, r_v2]
        nlock = threading.Lock()

        def _race_exchange(_p: bytes, _c: object, _m: int, cache: oc_dns_route.CachedResponder | None = None):
            barrier.wait(timeout=2.0)
            with nlock:
                fd = new_fds.pop(0)
            return b"\x00" * 12, oc_dns_route.CachedResponder(99, 9, fd)

        with (
            mock.patch.object(oc_dns_route, "_check_upstream_socket_present", return_value=True),
            mock.patch.object(oc_dns_route, "connect_and_exchange_upstream", side_effect=_race_exchange),
        ):
            def _race_drive() -> None:
                time.sleep(0.05)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
                    cli.sendto(q, ("127.0.0.1", p_lo3))
                    cli.sendto(q, ("127.0.0.1", p_lo3))
                time.sleep(0.15)
                os.write(w_s, b"x")

            rt_race = threading.Thread(target=_race_drive, daemon=True)
            rt_race.start()
            oc_dns_route._run_relay_loop(h3, cfg_empty, os.getpid(), oc_dns_route.CachedResponder(10, 1, r_i))
            rt_race.join(timeout=2.0)
        for fd in (r_m, w_m, r_s, w_s, w_i, w_v1, w_v2):
            os.close(fd)
        u3.close()
        t3.close()

    def test_route_cli_main_and_arg_parsing(self) -> None:
        self.assertEqual(oc_dns_route.main([]), 2)
        with mock.patch("sys.argv", ["oc_dns_route.py"]), self.assertRaises(SystemExit) as cm:
            runpy.run_path(oc_dns_route.__file__, run_name="__main__")
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(oc_dns_route.main(["unknown"]), 1)
        self.assertEqual(oc_dns_route.main(["cleanup", "--bad"]), 1)
        with mock.patch.object(oc_dns_route, "cleanup_link", return_value=None):
            self.assertEqual(oc_dns_route.main(["cleanup"]), 0)
        with mock.patch.object(oc_dns_route, "release_fdstore_if_link_absent", return_value=None):
            self.assertEqual(oc_dns_route.main(["cleanup", "--release-fdstore"]), 0)
        with mock.patch.object(oc_dns_route, "run_service", return_value=0):
            self.assertEqual(
                oc_dns_route.main([
                    "run",
                    "--owner-uid", "1000",
                    "--bind-addr", "127.0.0.1",
                    "--bind-port", "15353",
                    "--upstream-sock", "/run/user/1000/oc-sandbox/oc-dns.sock",
                ]),
                0,
            )
        for bad_args in (
            ["--owner-uid"],
            ["--bogus", "1"],
            ["--bind-addr", "127.0.0.1"],
            ["--owner-uid", "0"],
            ["--owner-uid", "1000", "--bind-addr", "0.0.0.0"],
            ["--owner-uid", "1000", "--bind-port", "53"],
            ["--owner-uid", "1000", "--upstream-sock", "/tmp/evil.sock"],
        ):
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route._parse_run_args(bad_args)


if __name__ == "__main__":
    unittest.main()
