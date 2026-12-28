#!/usr/bin/env python3
"""Unit tests for PRD D2 unprivileged DNS responder and fail-closed FDStore split-DNS route."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import errno
import io
import json
import os
from pathlib import Path
import runpy
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from tools import oc_dns, oc_dns_route, oc_elevate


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


def _free_loopback_port(*, max_probes: int = 64) -> int:
    """Return a loopback port verified free on both UDP and TCP.

    Linux maintains separate UDP and TCP port tables; probing only UDP can
    return a port already bound on TCP, causing dual-bind callers to hit
    EADDRINUSE. Rejected UDP sockets stay open during probing so the kernel
    does not hand back the same TCP-occupied port twice.
    """
    held: list[socket.socket] = []
    try:
        for _ in range(max_probes):
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            held.append(udp)
            udp.bind(("127.0.0.1", 0))
            port = int(udp.getsockname()[1])
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
                try:
                    tcp.bind(("127.0.0.1", port))
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        continue
                    raise
                return port
        raise RuntimeError(f"could not find a free UDP+TCP loopback port in {max_probes} probes")
    finally:
        for sock in held:
            sock.close()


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
        with mock.patch.object(inv3, "_refresh_locked", lambda _now: None):
            with self.assertRaises(oc_dns.InventoryError):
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
                wrong_p = Path("/wrong/path")
                listen_env = {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}
                with mock.patch("socket.socket", return_value=socket.socket(fileno=dup_fd2)):
                    with self.assertRaises(oc_dns.DnsError):
                        oc_dns.adopt_unix_listen_socket(wrong_p, env=listen_env)
                # Wrong family
                tcp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                with mock.patch("socket.socket", return_value=tcp_s):
                    with self.assertRaises(oc_dns.DnsError):
                        oc_dns.adopt_unix_listen_socket(sock_path, env=listen_env)
            finally:
                srv.close()

    def _bind_tcp_only_port(self) -> tuple[socket.socket, int]:
        """Bind a listening TCP loopback socket on a port verified free on UDP."""
        for _ in range(32):
            cand = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                cand.bind(("127.0.0.1", 0))
                cand.listen(1)
                cport = int(cand.getsockname()[1])
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_check:
                    try:
                        udp_check.bind(("127.0.0.1", cport))
                    except OSError:
                        cand.close()
                        continue
                return cand, cport
            except BaseException:
                cand.close()
                raise
        self.fail("could not find a TCP-occupied, UDP-free loopback port in 32 probes")

    def test_free_loopback_port_skips_tcp_occupied_port(self) -> None:
        # Deterministic regression (old-red / new-green): force the first UDP
        # ephemeral probe onto a port already bound on TCP, while keeping UDP
        # free on that port. Old _free_loopback_port() returns the TCP-busy port
        # and _bind_loopback_sockets() fails with DnsError(EADDRINUSE).
        tcp_blocker, busy_tcp_port = self._bind_tcp_only_port()
        with tcp_blocker:
            # Confirm production bind still fails closed on TCP EADDRINUSE.
            with self.assertRaises(oc_dns.DnsError):
                oc_dns._bind_loopback_sockets("127.0.0.1", busy_tcp_port)

            real_socket = socket.socket
            udp_probes = 0

            class _FirstUdpHitsBusyTcp(real_socket):
                def bind(self, address: object) -> None:
                    nonlocal udp_probes
                    if self.type == socket.SOCK_DGRAM and address == ("127.0.0.1", 0):
                        udp_probes += 1
                        if udp_probes == 1:
                            super().bind(("127.0.0.1", busy_tcp_port))
                            return
                    super().bind(address)

            with mock.patch("socket.socket", _FirstUdpHitsBusyTcp):
                port = _free_loopback_port()

            self.assertNotEqual(port, busy_tcp_port)
            self.assertGreaterEqual(udp_probes, 2)
            udp, tcp = oc_dns._bind_loopback_sockets("127.0.0.1", port)
            udp.close()
            tcp.close()

    def test_serve_loopback_udp_and_tcp(self) -> None:
        inv = oc_dns.PodInventory(lambda: {"default": "127.0.1.2"})
        with self.assertRaises(oc_dns.DnsError):
            oc_dns._bind_loopback_sockets("0.0.0.0", 15353)
        with self.assertRaises(oc_dns.DnsError):
            oc_dns._bind_loopback_sockets("127.0.0.1", 53)
        # Bind failure when UDP or TCP port is occupied (no probe-close race)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_blocker:
            udp_blocker.bind(("127.0.0.1", 0))
            with self.assertRaises(oc_dns.DnsError):
                oc_dns._bind_loopback_sockets("127.0.0.1", int(udp_blocker.getsockname()[1]))
        tcp_blocker, busy_tcp_port = self._bind_tcp_only_port()
        with tcp_blocker:
            with self.assertRaises(oc_dns.DnsError):
                oc_dns._bind_loopback_sockets("127.0.0.1", busy_tcp_port)

        orig_bind = oc_dns._bind_loopback_sockets

        def _start_loopback(
            bind_port: int,
            *,
            bind_wrapper=None,
        ) -> tuple[threading.Thread, threading.Event, list[BaseException]]:
            stop_ev = threading.Event()
            ready_ev = threading.Event()
            errors: list[BaseException] = []

            def _wrapped_bind(h: str, p: int) -> tuple[socket.socket, socket.socket]:
                result = bind_wrapper(h, p) if bind_wrapper is not None else orig_bind(h, p)
                ready_ev.set()
                return result

            def _runner() -> None:
                try:
                    with mock.patch.object(oc_dns, "_bind_loopback_sockets", side_effect=_wrapped_bind):
                        oc_dns.serve_loopback("127.0.0.1", bind_port, inv, stop_event=stop_ev)
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    ready_ev.set()

            thr = threading.Thread(target=_runner, daemon=True)
            thr.start()
            self.assertTrue(ready_ev.wait(timeout=2.0), "serve_loopback did not finish binding in time")
            if errors:
                thr.join(timeout=2.0)
                self.assertFalse(thr.is_alive())
                raise errors[0]
            return thr, stop_ev, errors

        port = _free_loopback_port()
        t, stop, errors = _start_loopback(port)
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
        self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        # Semaphore drop + UDP sendto OSError coverage
        port2 = _free_loopback_port()
        fake_sem = mock.MagicMock()
        fake_sem.acquire.return_value = False
        with mock.patch("threading.BoundedSemaphore", return_value=fake_sem):
            t2, stop2, errors2 = _start_loopback(port2)
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u2:
                    u2.sendto(_build_query("oc-sandbox.internal"), ("127.0.0.1", port2))
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as c2:
                    c2.settimeout(2.0)
                    c2.connect(("127.0.0.1", port2))
                    self.assertEqual(c2.recv(1), b"")
            finally:
                stop2.set()
                t2.join(timeout=2.0)
        self.assertFalse(t2.is_alive())
        self.assertEqual(errors2, [])
        # UDP sendto OSError inside worker
        port3 = _free_loopback_port()
        sendto_called = threading.Event()

        def _fail_sendto(*_a: object, **_k: object) -> int:
            sendto_called.set()
            raise OSError("send fail")

        def _bad_udp_bind(h: str, p: int) -> tuple[socket.socket, socket.socket]:
            u, tc = orig_bind(h, p)
            wrapped = mock.MagicMock(wraps=u)
            wrapped.fileno.side_effect = u.fileno
            wrapped.recvfrom.side_effect = u.recvfrom
            wrapped.sendto.side_effect = _fail_sendto
            wrapped.close.side_effect = u.close
            return wrapped, tc

        t3, stop3, errors3 = _start_loopback(port3, bind_wrapper=_bad_udp_bind)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u3:
                u3.sendto(_build_query("oc-sandbox.internal"), ("127.0.0.1", port3))
            self.assertTrue(sendto_called.wait(timeout=2.0), "UDP worker did not invoke sendto")
        finally:
            stop3.set()
            t3.join(timeout=2.0)
        self.assertFalse(t3.is_alive())
        self.assertEqual(errors3, [])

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
                cmdline=[oc_dns.PYTHON_BIN, "-IB", str(bin_p)],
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
                inactive_runner = lambda *a, **k: _cp(b"inactive\n", rc=3)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.verify_user_responder(cfg, runner=inactive_runner)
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
                self_pid = os.getpid()
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(1, cfg)
                bad_proc = root / "bad_proc"
                _make_fake_proc(bad_proc, self_pid, euid=uid, cgroup="0::/bad.service", exe=real_py, cmdline=[oc_dns.PYTHON_BIN, "-IB", str(bin_p)])
                bad_cfg1 = oc_dns.UserVerifyConfig(uid, home, sb, run_root, bad_proc)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(self_pid, bad_cfg1)
                bad_proc2 = root / "bad_proc2"
                _make_fake_proc(bad_proc2, self_pid, euid=uid, cgroup=f"0::/user@{uid}.service/oc-dns.service", exe="/bin/sh", cmdline=[oc_dns.PYTHON_BIN, "-IB", str(bin_p)])
                bad_cfg2 = oc_dns.UserVerifyConfig(uid, home, sb, run_root, bad_proc2)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(self_pid, bad_cfg2)
                bad_cfg_uid = oc_dns.UserVerifyConfig(uid, home, sb, run_root, proc_root, python_exe_uid=99999)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(self_pid, bad_cfg_uid)
                bad_proc3 = root / "bad_proc3"
                _make_fake_proc(bad_proc3, self_pid, euid=uid, cgroup=f"0::/user@{uid}.service/oc-dns.service", exe=real_py, cmdline=["/usr/bin/python3", "/tmp/evil.py"])
                bad_cfg3 = oc_dns.UserVerifyConfig(uid, home, sb, run_root, bad_proc3)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(self_pid, bad_cfg3)
                # Exited pidfd
                r_fd, w_fd = os.pipe()
                os.write(w_fd, b"x")
                os.close(w_fd)
                exited_opener = lambda _p, _f: r_fd
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(self_pid, cfg, pidfd_opener=exited_opener)
                # OSError in proc read
                missing_cfg = oc_dns.UserVerifyConfig(uid, home, sb, run_root, root / "missing_proc")
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_responder_proc(self_pid, missing_cfg)
                # Trusted home ancestor checks
                rel_p = Path("relative")
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_trusted_oc_dns_script(rel_p, uid, sb)
                user_lnk = root / "user_lnk"
                os.symlink(home, user_lnk)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_trusted_oc_dns_script(user_lnk, uid, sb)
                # Root-owned OS ancestor symlink (OSTree /home -> /var/home model)
                var_root = root / "var_home"
                var_root.mkdir(mode=0o755)
                os.chmod(var_root, 0o755)
                var_user = var_root / "u"
                var_user.mkdir(mode=0o700)
                oc_dns.install_user_units(var_user, sb, src)
                abs_parent_lnk = root / "abs_home"
                os.symlink(var_root, abs_parent_lnk)
                rel_parent_lnk = root / "rel_home"
                os.symlink("var_home", rel_parent_lnk)
                orig_lstat = os.lstat

                def _ostree_lstat(p: os.PathLike[str] | str) -> os.stat_result:
                    st = orig_lstat(p)
                    pp = Path(p)
                    if pp in (root, abs_parent_lnk, rel_parent_lnk):
                        vals = list(st)
                        vals[4] = 0
                        if pp == root:
                            vals[0] = (vals[0] & ~0o777) | 0o755
                        return os.stat_result(vals)
                    return st

                with mock.patch("os.lstat", side_effect=_ostree_lstat):
                    self.assertEqual(
                        oc_dns._verify_trusted_oc_dns_script(abs_parent_lnk / "u", uid, sb),
                        var_user,
                    )
                    self.assertEqual(
                        oc_dns._verify_trusted_oc_dns_script(rel_parent_lnk / "u", uid, sb),
                        var_user,
                    )
                # Ancestor checks: non-dir, bad owner, world-writable
                f_anc = root / "not_a_dir"
                f_anc.write_text("x")
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._check_home_ancestor(f_anc, uid, False)
                bad_owner_st = os.stat_result([*list(orig_lstat(home))[:4], 88888, *list(orig_lstat(home))[5:]])
                with mock.patch("os.lstat", return_value=bad_owner_st):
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
                oc_dns.verify_user_responder(cfg, runner=active_runner)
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
                    oc_dns.verify_user_responder(cfg, runner=active_runner)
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
                    oc_dns.verify_user_responder(cfg, runner=active_runner)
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
                if st.get("resolvectl_fail_once"):
                    st["resolvectl_fail_once"] = False
                    return _cp(b"bad\n", rc=1)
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
                    if "disable" in cmd or "stop" in cmd:
                        st["user_stopped"] = True
                        return _cp()
                    if "is-active" in cmd:
                        return _cp(b"inactive\n", rc=3) if st.get("user_stopped") else _cp(b"active\n", rc=0)
                    if "is-enabled" in cmd:
                        return _cp(b"not-found\n", rc=4) if st.get("user_stopped") else _cp(b"enabled\n", rc=0)
                    return _cp()
                if "is-active" in cmd and "NetworkManager.service" in cmd:
                    return _cp(b"active\n", rc=0) if st.get("nm_active", True) else _cp(b"inactive\n", rc=3)
                if "is-active" in cmd:
                    return _cp(b"active\n" if st.get("active") else b"inactive\n", rc=0 if st.get("active") else 3)
                if "is-enabled" in cmd:
                    return _cp(b"enabled\n", rc=0) if st.get("enabled") else _cp(b"not-found\n", rc=4)
                if "NFileDescriptorStore" in cmd:
                    return _cp(f"{st.get('fdstore', 0)}\n".encode("ascii")) if not st.get("fdstore_rc_err") else _cp(rc=1)
                if "daemon-reload" in cmd:
                    return _cp(rc=1 if st.get("daemon_reload_fail") else 0)
                if "enable" in cmd:
                    if st.get("enable_fail_once"):
                        st["enable_fail_once"] = False
                        return _cp(rc=1)
                    if st.get("enable_fail"):
                        return _cp(rc=1)
                    st["active"] = True
                    st["enabled"] = True
                    st["fdstore"] = 2
                    st["link_present"] = True
                    return _cp()
                if "disable" in cmd:
                    st["enabled"] = False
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
                    oc_dns.privileged_apply_payload(payload, route_paths=rpaths, runner=runner)
                else:
                    oc_dns.privileged_teardown_payload(payload, route_paths=rpaths, runner=runner)

            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                # 1. Fresh install
                res = oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_elevate)
                self.assertEqual(res, "installed")
                receipt_p = state / "dns" / oc_dns.RECEIPT_FILENAME
                backup_d = state / "dns" / oc_dns.BACKUP_DIRNAME
                self.assertFalse(backup_d.exists())
                rec = oc_dns.load_receipt(receipt_p, sb, route_paths=rpaths)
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
                    oc_dns.ensure_route(
                        state,
                        cfg,
                        helper_src,
                        options=opts,
                        runner=runner,
                        elevate_fn=_elevate,
                        input_fn=lambda _: "y",
                        stream=io.StringIO(),
                    ),
                    "reactivated",
                )
                st["active"] = False
                st["start_fail"] = True
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(
                        state,
                        cfg,
                        helper_src,
                        options=opts,
                        runner=runner,
                        elevate_fn=_elevate,
                        input_fn=lambda _: "y",
                        stream=io.StringIO(),
                    )
                st["start_fail"] = False
                st["active"] = True
                # 4. Failed update rolls back to exact v1 bytes & restores installed receipt
                v1_bytes = helper_src.read_bytes()
                helper_src.write_bytes(b"#!/usr/bin/env python3\n# helper v2\n")
                st["resolvectl_fail_once"] = True
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_elevate)
                self.assertEqual(rpaths.helper_path.read_bytes(), v1_bytes)
                self.assertEqual(oc_dns.load_receipt(receipt_p, sb, route_paths=rpaths)["state"], "installed")
                self.assertFalse(backup_d.exists())
                # 5. Mid-stage crash (A -> B crash leaving mixed files -> C retry succeeds)
                def _crash_halfway(_act: str, pl: dict[str, object]) -> None:
                    rpaths.helper_path.write_bytes(base64.b64decode(pl["targets_b64"]["helper"]))
                    raise oc_dns.RouteTransactionError("simulated crash")

                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=_crash_halfway)
                pend = oc_dns.load_receipt(receipt_p, sb, route_paths=rpaths)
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
                oc_dns.install_user_units(home, sb, Path(oc_dns.__file__).resolve(), state_dir=state)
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
            elevate = (
                lambda act, pl: oc_dns.privileged_apply_payload(pl, route_paths=rpaths, runner=runner)
                if act == "apply"
                else oc_dns.privileged_teardown_payload(pl, route_paths=rpaths, runner=runner)
            )
            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                self.assertEqual(oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=elevate), "installed")
                # Fast-path with nm_conf path=None
                self.assertEqual(oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=elevate), "already-active")
                rec = oc_dns.load_receipt(state / "dns" / oc_dns.RECEIPT_FILENAME, sb, route_paths=rpaths)
                self.assertIsNone(rec["artifacts"]["nm_conf"]["path"])
                self.assertEqual(oc_dns.owned_hashes_for_key(rec, "nm_conf"), set())
                # Fresh install rollback when nm_conf is None + update rollback when both prev & intended nm_conf are None
                oc_dns._priv_restore_one_artifact(
                    "nm_conf",
                    {"path": None, "sha256": None, "existed": False},
                    {"path": None},
                    set(),
                    {},
                    allowed_paths={str(rpaths.nm_conf_dir / oc_dns.NM_CONF_FILENAME)},
                )
                int_no_nm, bm_no_nm = oc_dns.compute_intended_artifacts(uid, helper_src.read_bytes(), route_paths=rpaths)
                oc_dns._priv_rollback_apply(
                    {
                        "previous_artifacts": None,
                        "intended_artifacts": int_no_nm,
                        "owned_hashes": {k: [int_no_nm[k]["sha256"]] if int_no_nm[k]["sha256"] else [] for k in oc_dns.ARTIFACT_KEYS},
                        "backups_b64": {},
                    },
                    runner,
                    route_paths=rpaths,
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
                self.assertEqual(oc_dns.load_receipt(state / "dns" / oc_dns.RECEIPT_FILENAME, sb, route_paths=rpaths)["state"], "pending")
                # Retry with v3 and fail in Stage 3 -> rollback deletes newly created nm_conf and restores v1!
                helper_src.write_bytes(b"#!/usr/bin/env python3\n# v3\n")
                st["enable_fail_once"] = True
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts, runner=runner, elevate_fn=elevate)
                self.assertFalse(nm_file.exists())
                self.assertEqual(oc_dns.load_receipt(state / "dns" / oc_dns.RECEIPT_FILENAME, sb, route_paths=rpaths)["state"], "installed")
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
            opts = oc_dns.RouteOptions(route_paths=rpaths)
            rpaths.helper_path.write_bytes(b"pre")
            st: dict[str, object] = {"active": False, "fdstore": 0, "link_present": False}
            runner = self._make_runner(st)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, options=opts, runner=runner)
            rpaths.helper_path.unlink()
            st["link_present"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, options=opts, runner=runner)
            st["link_present"] = False
            # Fresh install failure + clean rollback vs retained pending
            pend = oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, options=opts, runner=runner)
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
                oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, options=opts, runner=runner)
            rpaths.unit_path.unlink()
            # Pending resume fresh install succeeds
            oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, options=opts, runner=runner)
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
            no_hashes: set[str] = set()
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_atomic_write(sym, b"x", 0o644, no_hashes)
            reg = root / "reg_f"
            reg.write_bytes(b"foreign")
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_atomic_write(reg, b"x", 0o644, no_hashes)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_remove_owned(sym, no_hashes)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_remove_owned(reg, no_hashes)
            oc_dns._priv_remove_owned(root / "missing_f", no_hashes)
            wfail = root / "wfail"
            with mock.patch("os.replace", side_effect=OSError("r")), mock.patch("os.unlink", side_effect=OSError("u")):
                with self.assertRaises(OSError):
                    oc_dns._priv_atomic_write(wfail, b"x", 0o644, no_hashes)
            wfail2 = root / "wfail2"
            with mock.patch("os.write", side_effect=OSError("w")):
                with self.assertRaises(OSError):
                    oc_dns._priv_atomic_write(wfail2, b"x", 0o644, no_hashes)
            # _priv_stop_and_clear_fdstore & stage4 & ip/fdstore errors
            st["ip_error"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._inspect_link_absent(runner)
            st["ip_error"] = False
            st["fdstore_rc_err"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._get_fdstore_count(runner)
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
            h_entry = {"path": "/h", "sha256": "a" * 64, "existed": True}
            h_i = {"path": "/h"}
            bad_bak = {"helper": base64.b64encode(b"bad").decode()}
            empty_set: set[str] = set()
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_restore_one_artifact("helper", h_entry, h_i, empty_set, {}, allowed_paths={"/h"})
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_restore_one_artifact("helper", h_entry, h_i, empty_set, bad_bak, allowed_paths={"/h"})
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
                oc_dns.privileged_apply_payload(pl_fresh, route_paths=rpaths, runner=runner)
            st["daemon_reload_fail"] = False
            # Non-RouteTransactionError + rollback exception swallowed
            with mock.patch.object(oc_dns, "_priv_atomic_write", side_effect=OSError("io")), mock.patch.object(oc_dns, "_priv_rollback_apply", side_effect=OSError("rb")):
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.privileged_apply_payload(pl_fresh, route_paths=rpaths, runner=runner)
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
            with (
                mock.patch("pathlib.Path.is_file", return_value=False),
                mock.patch("pathlib.Path.exists", return_value=False),
                mock.patch("pathlib.Path.is_symlink", return_value=False),
            ):
                self.assertEqual(oc_dns._select_elevator(), [oc_dns.SUDO_BIN])
            with mock.patch("pathlib.Path.is_file", return_value=True), mock.patch("os.access", return_value=True):
                self.assertEqual(oc_dns._select_elevator(), [oc_dns.PKEXEC_BIN])
            oc_dns._run_elevated_python(
                "apply",
                {},
                runner=runner,
                elevator=[oc_dns.PKEXEC_BIN],
                input_fn=lambda _: "y",
                stream=io.StringIO(),
            )
            st["elevated_fail"] = True
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._run_elevated_python(
                    "teardown",
                    {},
                    runner=runner,
                    elevator=[oc_dns.PKEXEC_BIN],
                    input_fn=lambda _: "y",
                    stream=io.StringIO(),
                )
            st["elevated_fail"] = False
            # _run_cmd OSError
            oserr_runner = lambda *a, **k: (_ for _ in ()).throw(OSError("no"))
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._run_cmd(["/nope"], runner=oserr_runner)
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
            with mock.patch.object(oc_dns, "_run_elevated_python", side_effect=lambda _a, _p, **_k: rec_p.unlink()):
                self.assertEqual(oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=runner), "removed")
            # Also cover default elevate_fn path inside ensure_route & _remove_user_dns_units untracked symlink refusal
            (home / ".local/bin").mkdir(parents=True, exist_ok=True)
            os.symlink("/bin/true", home / ".local/bin/oc-dns")
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._remove_user_dns_units(state, home, sb, runner=runner)
            (home / ".local/bin/oc-dns").unlink()
            cfg = oc_dns.UserVerifyConfig(owner_uid=uid, home=home, sandbox_home=sb)
            opts = oc_dns.RouteOptions(route_paths=rpaths)
            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None), mock.patch.object(
                oc_dns, "_run_elevated_python", return_value=None
            ):
                self.assertEqual(
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=runner, input_fn=lambda _: "y", stream=io.StringIO()
                    ),
                    "installed",
                )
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
                },
                route_paths=rpaths,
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
                },
                route_paths=rpaths,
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
                self.assertIsNone(oc_dns._cmd_serve(()))
            with mock.patch.object(oc_dns, "serve_loopback", return_value=None):
                self.assertEqual(oc_dns.main(["serve", "--bind", "127.0.0.1", "--port", "15353"]), 0)
                self.assertIsNone(oc_dns._cmd_serve(["--bind", "127.0.0.1", "--port", "15353"]))


class TestDnsRouteHelper(unittest.TestCase):
    def test_link_json_notify_and_fdstore_release(self) -> None:
        # inspect_link_json & verify_managed_link_json
        self.assertIsNone(oc_dns_route.inspect_link_json(runner=lambda *a, **k: _cp(stderr=b"Device does not exist\n", rc=1)))
        r_perm = lambda *a, **k: _cp(stderr=b"perm denied\n", rc=2)
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.inspect_link_json(runner=r_perm)
        r_badjson = lambda *a, **k: _cp(b"not-json")
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.inspect_link_json(runner=r_badjson)
        r_notlist = lambda *a, **k: _cp(b'{"a":1}')
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.inspect_link_json(runner=r_notlist)
        r_oserr = lambda *a, **k: (_ for _ in ()).throw(OSError("no"))
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route._run_cmd(["/x"], runner=r_oserr)
        valid = json.loads(_managed_link_json().decode())
        oc_dns_route.verify_managed_link_json(valid)
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.verify_managed_link_json([])
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.verify_managed_link_json([{"ifname": "oc-dns0", "ifalias": "other", "linkinfo": {"info_kind": "dummy"}}])
        r_present = lambda *a, **k: _cp(_managed_link_json())
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.ensure_link_absent(runner=r_present)
        # cleanup_link: absent, delete fail, delete succeeds
        oc_dns_route.cleanup_link(runner=lambda *a, **k: _cp(stderr=b"cannot find device\n", rc=1))
        r_eperm = lambda argv, **k: _cp(_managed_link_json()) if "show" in argv else _cp(stderr=b"eperm", rc=1)
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.cleanup_link(runner=r_eperm)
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
            npath_s = str(npath)
            nsrv = _MockNotifyServer(npath)
            try:
                oc_dns_route.send_sd_notify(None, "READY=1\n")
                oc_dns_route.send_sd_barrier(None)
                self.assertEqual(oc_dns_route._notify_addr("@abs"), b"\x00abs")
                deleted[0] = False
                oc_dns_route.release_fdstore_if_link_absent(npath_s, runner=_del_runner)
                texts = [m for m, _ in nsrv.messages]
                self.assertTrue(any("FDSTOREREMOVE=1\nFDNAME=oc-dns-udp\n" == t for t in texts))
                self.assertTrue(any("FDSTOREREMOVE=1\nFDNAME=oc-dns-tcp\n" == t for t in texts))
                self.assertTrue(any("BARRIER=1\n" == t for t in texts))
                # Refusal: unrecognized oc-dns0 NEVER sends FDSTOREREMOVE=1!
                before_cnt = len(nsrv.messages)
                r_foreign = lambda *a, **k: _cp(_managed_link_json(alias="foreign"))
                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.release_fdstore_if_link_absent(npath_s, runner=r_foreign)
                self.assertEqual(len(nsrv.messages), before_cnt)
            finally:
                nsrv.close()
            # Timeout waiting for BARRIER=1 & notify send OSError
            npath2 = Path(td) / "notify_hang.sock"
            npath2_s = str(npath2)
            nsrv2 = _MockNotifyServer(npath2, answer_barrier=False)
            try:
                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.send_sd_barrier(npath2_s, timeout=0.05)
            finally:
                nsrv2.close()
            missing_sock_s = str(Path(td) / "missing.sock")
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.send_sd_notify(missing_sock_s, "READY=1\n")
            with mock.patch.object(oc_dns_route, "send_sd_notify", side_effect=oc_dns_route.RouteError("fail")):
                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.send_sd_barrier(npath_s)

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
            systemd_exe = (
                oc_dns_route.SYSTEMD_EXE
                if Path(oc_dns_route.SYSTEMD_EXE).exists()
                else real_py
            )
            _make_fake_proc(proc_root, pid, euid=uid, cgroup=f"0::/user@{uid}.service/init.scope", exe=systemd_exe)
            pid_runner = lambda *a, **k: _cp(f"{pid}\n".encode())
            mpid, mfd = oc_dns_route.verify_user_manager(
                uid,
                proc_root=proc_root,
                expected_exe=systemd_exe,
                runner=pid_runner,
            )
            self.assertEqual(mpid, pid)
            os.close(mfd)
            rc1_runner = lambda *a, **k: _cp(rc=1)
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=proc_root, expected_exe=systemd_exe, runner=rc1_runner)
            zero_runner = lambda *a, **k: _cp(b"0\n")
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=proc_root, expected_exe=systemd_exe, runner=zero_runner)
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=proc_root, runner=pid_runner, expected_exe="/other")
            # Wrong euid, wrong cgroup, missing exe, exited pidfd
            p2 = root / "proc2"
            _make_fake_proc(p2, pid, euid=uid + 1, cgroup=f"0::/user@{uid}.service/init.scope", exe=systemd_exe)
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=p2, expected_exe=systemd_exe, runner=pid_runner)
            p3 = root / "proc3"
            _make_fake_proc(p3, pid, euid=uid, cgroup="0::/bad", exe=systemd_exe)
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=p3, expected_exe=systemd_exe, runner=pid_runner)
            (p3 / str(pid) / "cgroup").write_text(f"0::/user@{uid}.service/init.scope\n")
            (p3 / str(pid) / "exe").unlink()
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=p3, expected_exe=systemd_exe, runner=pid_runner)
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b"x")
            os.close(w_fd)
            exited_mgr_opener = lambda _p, _f: r_fd
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.verify_user_manager(uid, proc_root=proc_root, expected_exe=systemd_exe, runner=pid_runner, pidfd_opener=exited_mgr_opener)

            # verify_responder_pid (fresh + cache hit + all failure paths)
            rproc = root / "rproc"
            _make_fake_proc(rproc, pid, euid=uid, cgroup=f"0::/user@{uid}.service/app.slice/oc-dns.service", exe=real_py, cmdline=[oc_dns_route.PYTHON_BIN, "-IB", str(script)])
            cfg = oc_dns_route.RouteConfig(owner_uid=uid, proc_root=rproc, owner_home=home)
            c1 = oc_dns_route.verify_responder_pid(pid, uid, cfg)
            c2 = oc_dns_route.verify_responder_pid(pid, uid, cfg, cache=c1)
            self.assertIs(c1, c2)
            os.close(c1.pidfd)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(1, uid, cfg)
            esrch_opener = lambda _p, _f: (_ for _ in ()).throw(OSError("esrch"))
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg, pidfd_opener=esrch_opener)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg, python_exe_uid=99999)
            rproc_euid = root / "rproc_euid"
            _make_fake_proc(rproc_euid, pid, euid=uid + 1, cgroup=f"0::/user@{uid}.service/oc-dns.service", exe=real_py, cmdline=[oc_dns_route.PYTHON_BIN, "-IB", str(script)])
            cfg_euid = oc_dns_route.RouteConfig(owner_uid=uid, proc_root=rproc_euid, owner_home=home)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg_euid)
            rproc_cg = root / "rproc_cg"
            _make_fake_proc(rproc_cg, pid, euid=uid, cgroup="0::/bad.service", exe=real_py, cmdline=[oc_dns_route.PYTHON_BIN, "-IB", str(script)])
            cfg_cg = oc_dns_route.RouteConfig(owner_uid=uid, proc_root=rproc_cg, owner_home=home)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg_cg)
            (rproc_cg / str(pid) / "cgroup").write_text(f"0::/user@{uid}.service/oc-dns.service\n")
            (rproc_cg / str(pid) / "exe").unlink()
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg_cg)
            os.symlink("/bin/sh", rproc_cg / str(pid) / "exe")
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg_cg)
            (rproc_cg / str(pid) / "exe").unlink()
            os.symlink(real_py, rproc_cg / str(pid) / "exe")
            (rproc_cg / str(pid) / "cmdline").write_bytes(b"/usr/bin/python3\x00/tmp/bad\x00")
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg_cg)
            r_fd2, w_fd2 = os.pipe()
            os.write(w_fd2, b"x")
            os.close(w_fd2)
            exited_resp_opener = lambda _p, _f: r_fd2
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg, pidfd_opener=exited_resp_opener)
            # _resolve_root_owned_home & _verify_trusted_script branches
            rel_home = Path("rel")
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._resolve_root_owned_home(rel_home, uid)
            ulnk = root / "ulnk"
            os.symlink(home, ulnk)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._resolve_root_owned_home(ulnk, uid)
            var_h = root / "var_h"
            var_h.mkdir(mode=0o755)
            os.chmod(var_h, 0o755)
            var_u = var_h / "u"
            var_u.mkdir(mode=0o700)
            abs_h_lnk = root / "abs_h_lnk"
            os.symlink(var_h, abs_h_lnk)
            rel_h_lnk = root / "rel_h_lnk"
            os.symlink("var_h", rel_h_lnk)
            orig_lstat = os.lstat

            def _ostree_route_lstat(p: os.PathLike[str] | str) -> os.stat_result:
                st = orig_lstat(p)
                pp = Path(p)
                if pp in (root, abs_h_lnk, rel_h_lnk):
                    vals = list(st)
                    vals[4] = 0
                    if pp == root:
                        vals[0] = (vals[0] & ~0o777) | 0o755
                    return os.stat_result(vals)
                return st

            with mock.patch("os.lstat", side_effect=_ostree_route_lstat):
                self.assertEqual(oc_dns_route._resolve_root_owned_home(abs_h_lnk / "u", uid), var_u)
                self.assertEqual(oc_dns_route._resolve_root_owned_home(rel_h_lnk / "u", uid), var_u)
            # Sandbox collision, non-dir ancestor, bad owner, world-writable ancestor, bad leaf
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._verify_trusted_script(home, uid, home)
            nf = root / "nf"
            nf.write_text("x")
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._check_ancestor_dir(nf, uid, False)
            bad_owner_st2 = os.stat_result([*list(orig_lstat(home))[:4], 88888, *list(orig_lstat(home))[5:]])
            with mock.patch("os.lstat", return_value=bad_owner_st2):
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
            _make_fake_proc(proc_root, pid, euid=uid, cgroup=f"0::/user@{uid}.service/oc-dns.service", exe=real_py, cmdline=[oc_dns_route.PYTHON_BIN, "-IB", str(script)])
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
                leak_r, leak_w = os.pipe()

                def _flaky(_q: bytes, _c: object, _m: int):
                    attempts[0] += 1
                    if attempts[0] == 1:
                        return b"\x00" * 12, oc_dns_route.CachedResponder(pid, 1, leak_r)
                    if attempts[0] == 2:
                        return b"\x00" * 12, oc_dns_route.CachedResponder(pid, 1, -1)
                    raise oc_dns_route.RouteError("down")

                try:
                    with self.assertRaises(oc_dns_route.RouteError):
                        oc_dns_route.wait_for_verified_upstream(cfg, pid, deadline_sec=0.05, sleep_fn=lambda _s: None, exchange_fn=_flaky)
                    with self.assertRaises(OSError):
                        os.fstat(leak_r)
                finally:
                    os.close(leak_w)

                # Full run_service + live UDP/TCP relay + SIGTERM clean shutdown!
                npath = root / "notify.sock"
                nsrv = _MockNotifyServer(npath)
                port = _free_loopback_port()
                systemd_exe = (
                    oc_dns_route.SYSTEMD_EXE
                    if Path(oc_dns_route.SYSTEMD_EXE).exists()
                    else real_py
                )
                mgr_pid = pid + 100000
                _make_fake_proc(proc_root, mgr_pid, euid=uid, cgroup=f"0::/user@{uid}.service/init.scope", exe=systemd_exe)
                # Use our own pid as mgr_pid in separate proc root so SO_PEERCRED matches os.getpid()
                svc_proc = root / "svc_proc"
                _make_fake_proc(svc_proc, pid, euid=uid, cgroup=f"0::/user@{uid}.service/init.scope", exe=systemd_exe)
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
                    k.setdefault("expected_exe", systemd_exe)
                    res = orig_vum(*a, **k)
                    (svc_proc / str(pid) / "cgroup").write_text(f"0::/user@{uid}.service/oc-dns.service\n")
                    (svc_proc / str(pid) / "exe").unlink()
                    os.symlink(real_py, svc_proc / str(pid) / "exe")
                    (svc_proc / str(pid) / "cmdline").write_bytes(f"{oc_dns_route.PYTHON_BIN}\x00-IB\x00{script}\x00".encode())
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
            sample_q = _build_query("oc-sandbox.internal")
            my_pid = os.getpid()
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.connect_and_exchange_upstream(sample_q, cfg, my_pid)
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
                oc_dns_route.connect_and_exchange_upstream(sample_q, cfg, my_pid)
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
        env_bad_cnt = {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}
        env_bad_names = {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "a:b"}
        env_ok = {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "oc-dns-udp:oc-dns-tcp"}
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.acquire_or_bind_sockets("127.0.0.1", port, env=env_bad_cnt)
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.acquire_or_bind_sockets("127.0.0.1", port, env=env_bad_names)
        u_dup, t_dup = os.dup(udp.fileno()), os.dup(tcp.fileno())
        with mock.patch("socket.socket", side_effect=[socket.socket(fileno=u_dup), socket.socket(fileno=t_dup)]):
            au, at, is_ad = oc_dns_route.acquire_or_bind_sockets("127.0.0.1", port, env=env_ok)
            self.assertTrue(is_ad)
            au.close()
            at.close()
        u_dup2, t_dup2 = os.dup(udp.fileno()), os.dup(tcp.fileno())
        with mock.patch("socket.socket", side_effect=[socket.socket(fileno=u_dup2), socket.socket(fileno=t_dup2)]):
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.acquire_or_bind_sockets("127.0.0.1", port + 1, env=env_ok)
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route._validate_bound_socket(udp, "127.0.0.1", port, socket.SOCK_STREAM)
        rp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        rp_sock.bind(("127.0.0.1", 0))
        rp_port = rp_sock.getsockname()[1]
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route._validate_bound_socket(rp_sock, "127.0.0.1", rp_port, socket.SOCK_DGRAM)
        rp_sock.close()
        # store_sockets_in_fdstore errors
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.store_sockets_in_fdstore(udp, tcp, None)
        with tempfile.TemporaryDirectory() as td:
            np = Path(td) / "n.sock"
            np_s = str(np)
            ns = _MockNotifyServer(np)
            one_fd_runner = lambda *a, **k: _cp(b"1\n")
            try:
                with self.assertRaises(oc_dns_route.RouteError):
                    oc_dns_route.store_sockets_in_fdstore(udp, tcp, np_s, runner=one_fd_runner)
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
        r_cfg_fail1 = lambda argv, **k: _cp(stderr=b"does not exist\n", rc=1) if "show" in argv else _cp(rc=1)
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.configure_route_link("127.0.0.1", 15353, runner=r_cfg_fail1)
        r_cfg_fail2 = lambda argv, **k: _cp(_managed_link_json()) if "show" in argv else _cp(rc=1)
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.configure_route_link("127.0.0.1", 15353, runner=r_cfg_fail2)
        r_cfg_bad = lambda argv, **k: _cp(_managed_link_json()) if "show" in argv else _cp(b"bad")
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.configure_route_link("127.0.0.1", 15353, runner=r_cfg_bad)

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

        def _rot_exchange(_p: bytes, _c: object, _m: int, cache: oc_dns_route.ResponderCache | None = None):
            calls[0] += 1
            if calls[0] == 1:
                fresh = oc_dns_route.CachedResponder(20, 2, r3b)
                if cache is not None:
                    cache.update(fresh)
                return b"\x00" * 12, oc_dns_route.CachedResponder(20, 2, -1)
            if calls[0] == 2:
                fresh = oc_dns_route.CachedResponder(30, 3, r3c)
                if cache is not None:
                    cache.update(fresh)
                return b"\x00" * 12, oc_dns_route.CachedResponder(30, 3, -1)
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
        cfg_early = oc_dns_route.RouteConfig(owner_uid=uid, bind_port=p_lo_early, notify_socket="")
        with self.assertRaises(oc_dns_route.RouteError):
            oc_dns_route.run_service(cfg_early)
        # run_service configure_route_link exception closes cached pidfd & adopted skips store
        p_lo2 = _free_loopback_port()
        u2, t2, _ = oc_dns_route.acquire_or_bind_sockets("127.0.0.1", p_lo2, env={})
        c_r, c_w = os.pipe2(os.O_CLOEXEC)
        m_r, m_w = os.pipe2(os.O_CLOEXEC)
        cfg_lo2 = oc_dns_route.RouteConfig(owner_uid=uid, bind_port=p_lo2)
        with (
            mock.patch.object(oc_dns_route, "acquire_or_bind_sockets", return_value=(u2, t2, True)),
            mock.patch.object(oc_dns_route, "verify_user_manager", return_value=(os.getpid(), m_r)),
            mock.patch.object(oc_dns_route, "wait_for_verified_upstream", return_value=oc_dns_route.CachedResponder(10, 1, c_r)),
            mock.patch.object(oc_dns_route, "configure_route_link", side_effect=oc_dns_route.RouteError("cfg fail")),
        ):
            with self.assertRaises(oc_dns_route.RouteError):
                oc_dns_route.run_service(cfg_lo2)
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

        def _race_exchange(_p: bytes, _c: object, _m: int, cache: oc_dns_route.ResponderCache | None = None):
            barrier.wait(timeout=2.0)
            with nlock:
                fd = new_fds.pop(0)
            fresh = oc_dns_route.CachedResponder(99, 9, fd)
            if cache is not None:
                cache.update(fresh)
            return b"\x00" * 12, oc_dns_route.CachedResponder(99, 9, -1)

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


class TestDnsHardeningRegressions(unittest.TestCase):
    def test_responder_cache_thread_safety_and_lifecycle(self) -> None:
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        r3, w3 = os.pipe()
        r4, w4 = os.pipe()
        r5, w5 = os.pipe()
        r6, w6 = os.pipe()
        r_reused, w_reused = -1, -1
        try:
            c1 = oc_dns_route.CachedResponder(100, 10, r1)
            cache = oc_dns_route.ResponderCache(c1)
            hit1 = cache.matches_alive(100)
            self.assertEqual(hit1, oc_dns_route.CachedResponder(100, 10, -1))
            self.assertIsNone(cache.matches_alive(999))
            # Updating with the exact same instance or a non-owning hit handle is a no-op
            cache.update(c1)
            if hit1 is None:
                self.fail("expected cache hit")
            cache.update(hit1)
            self.assertEqual(cache.matches_alive(100), oc_dns_route.CachedResponder(100, 10, -1))
            # Duplicate live PID closes the redundant pidfd cleanly
            c_dup = oc_dns_route.CachedResponder(100, 10, r2)
            cache.update(c_dup)
            with self.assertRaises(OSError):
                os.fstat(r2)
            self.assertEqual(cache.matches_alive(100), oc_dns_route.CachedResponder(100, 10, -1))
            # Concurrent swap to a new PID closes the previous pidfd safely under lock
            c_new = oc_dns_route.CachedResponder(200, 20, r3)
            errors: list[BaseException] = []

            def _poller() -> None:
                try:
                    for _ in range(50):
                        cache.matches_alive(100)
                        cache.matches_alive(200)
                except BaseException as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_poller) for _ in range(4)]
            for th in threads:
                th.start()
            cache.update(c_new)
            for th in threads:
                th.join(timeout=3.0)
            self.assertEqual(errors, [])
            with self.assertRaises(OSError):
                os.fstat(r1)
            # Reassign the freed fd slot and replay stale hit1: MUST NOT overwrite c_new or touch reused fd
            r_reused, w_reused = os.pipe()
            cache.update(hit1)
            self.assertEqual(cache.matches_alive(200), oc_dns_route.CachedResponder(200, 20, -1))
            os.fstat(r3)
            os.fstat(r_reused)
            # Dead cache miss (write end closed -> POLLHUP) MUST close its pidfd and NOT overwrite live c_new
            os.close(w5)
            w5 = -1
            c_dead = oc_dns_route.CachedResponder(150, 30, r5)
            cache.update(c_dead)
            with self.assertRaises(OSError):
                os.fstat(r5)
            self.assertEqual(cache.matches_alive(200), oc_dns_route.CachedResponder(200, 20, -1))
            # Older-starttime live miss MUST close its pidfd and NOT roll back live newer c_new
            c_older = oc_dns_route.CachedResponder(150, 15, r6)
            cache.update(c_older)
            with self.assertRaises(OSError):
                os.fstat(r6)
            self.assertEqual(cache.matches_alive(200), oc_dns_route.CachedResponder(200, 20, -1))
            # Closing twice is idempotent and late updates after close do not leak fds
            cache.close()
            cache.close()
            self.assertIsNone(cache.matches_alive(200))
            c_late = oc_dns_route.CachedResponder(300, 30, r4)
            cache.update(c_late)
            with self.assertRaises(OSError):
                os.fstat(r4)
        finally:
            for fd in (w1, w2, w3, w4, w5, w6, r_reused, w_reused):
                if fd >= 0:
                    os.close(fd)

    def test_privileged_path_allowlist_and_digest_validation(self) -> None:
        allowed = {"/etc/systemd/system/oc-sandbox-dns-route.service"}
        for bad_path in (123, "relative/path", "/etc/../etc/shadow"):
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._require_allowed_target_path(bad_path, allowed, "test")
        with self.assertRaises(oc_dns.RouteTransactionError):
            oc_dns._require_allowed_target_path("/etc/shadow", allowed, "test")

        with self.assertRaises(oc_dns.RouteTransactionError):
            oc_dns._require_valid_hex_digests("not-a-list", "test")
        for bad_digest in (123, "short", "A" * 64, "a" * 63 + "\u0660"):
            bad_list = [bad_digest]
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._require_valid_hex_digests(bad_list, "test")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            valid_intended = {
                "nm_conf": {"path": None, "sha256": None, "existed_before": False},
                "helper": {"path": str(rpaths.helper_path), "sha256": "a" * 64, "existed_before": False},
                "unit": {"path": str(rpaths.unit_path), "sha256": "b" * 64, "existed_before": False},
            }
            rec_p = root / "dns" / oc_dns.RECEIPT_FILENAME
            bad_ret_type = json.dumps({
                "version": 2,
                "state": "pending",
                "operation": "install",
                "previous_artifacts": None,
                "intended_artifacts": valid_intended,
                "retained_hashes": [],
            }).encode("utf-8")
            oc_dns._atomic_write_file(rec_p, bad_ret_type, 0o600, sb)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_receipt(rec_p, sb, route_paths=rpaths)
            bad_ret_key = json.dumps({
                "version": 2,
                "state": "pending",
                "operation": "install",
                "previous_artifacts": None,
                "intended_artifacts": valid_intended,
                "retained_hashes": {"bogus": []},
            }).encode("utf-8")
            oc_dns._atomic_write_file(rec_p, bad_ret_key, 0o600, sb)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_receipt(rec_p, sb, route_paths=rpaths)

            # privileged_apply_payload & privileged_teardown_payload schema/allowlist rejections
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.privileged_apply_payload("not-a-dict", route_paths=rpaths)  # type: ignore[arg-type]
            bad_owned_payload = {
                "intended_artifacts": valid_intended,
                "previous_artifacts": None,
                "owned_hashes": {"nm_conf": []},
            }
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.privileged_apply_payload(bad_owned_payload, route_paths=rpaths)
            evil_apply = {
                "intended_artifacts": {
                    "nm_conf": {"path": None, "sha256": None, "existed_before": False},
                    "helper": {"path": "/etc/shadow", "sha256": "a" * 64, "existed_before": False},
                    "unit": {"path": str(rpaths.unit_path), "sha256": "b" * 64, "existed_before": False},
                },
                "previous_artifacts": None,
                "owned_hashes": {"nm_conf": [], "helper": [], "unit": []},
            }
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.privileged_apply_payload(evil_apply, route_paths=rpaths)

            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.privileged_teardown_payload("not-a-dict", route_paths=rpaths)  # type: ignore[arg-type]
            bad_td_entry = {"removals": ["not-a-dict"]}
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.privileged_teardown_payload(bad_td_entry, route_paths=rpaths)
            evil_td = {"removals": [{"path": "/etc/shadow", "owned_hashes": ["a" * 64]}]}
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.privileged_teardown_payload(evil_td, route_paths=rpaths)

            # _priv_atomic_write / _priv_remove_owned unsafe or missing parent dir
            not_dir = root / "not_a_dir"
            not_dir.write_bytes(b"file")
            bad_child = not_dir / "child"
            empty_set: set[str] = set()
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_atomic_write(bad_child, b"x", 0o644, empty_set)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_remove_owned(bad_child, empty_set)
            # Missing parent dir on _priv_remove_owned returns cleanly
            oc_dns._priv_remove_owned(root / "nonexistent_dir" / "file", empty_set)

    def test_proc_exe_inode_verification_and_ostree_alias(self) -> None:
        uid = os.geteuid()
        pid = os.getpid()
        real_py = Path(os.path.realpath(oc_dns.PYTHON_BIN))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "proc" / str(pid)
            pdir.mkdir(parents=True)
            # Missing /proc/<pid>/exe triggers OSError path in _verify_proc_exe_inode
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route._verify_proc_exe_inode(pdir, real_py)
            # Different regular file inode triggers inode mismatch in both modules
            fake_exe = root / "fake_python3"
            fake_exe.write_bytes(b"#!/bin/sh\n")
            os.chmod(fake_exe, 0o755)
            os.symlink(fake_exe, pdir / "exe")
            real_st = os.stat(real_py)
            fake_st = os.stat(fake_exe)
            # Match uid=0/mode=0755 on fake_st while keeping distinct st_ino so mismatch check runs
            fake_root_st = os.stat_result([
                real_st.st_mode,
                fake_st.st_ino,
                fake_st.st_dev,
                fake_st.st_nlink,
                0,
                0,
                fake_st.st_size,
                fake_st.st_atime,
                fake_st.st_mtime,
                fake_st.st_ctime,
            ])
            orig_stat = os.stat

            def _inode_mismatch_stat(p: os.PathLike[str] | str, *a: object, **k: object) -> os.stat_result:
                if Path(p) == pdir / "exe":
                    return fake_root_st
                return orig_stat(p, *a, **k)

            with mock.patch("os.stat", side_effect=_inode_mismatch_stat):
                with self.assertRaises(oc_dns_route.UpstreamAuthError):
                    oc_dns_route._verify_proc_exe_inode(pdir, real_py)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._verify_selfcheck_exe_inode(pdir, real_py, expected_uid=0)

            # OSTree /home -> /var/home cmdline alias accepted in both selfcheck and route helper
            var_home = root / "var_home"
            var_home.mkdir(mode=0o755)
            os.chmod(var_home, 0o755)
            var_user = var_home / "u"
            var_user.mkdir(mode=0o700)
            sb = var_user / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            oc_dns.install_user_units(var_user, sb, Path(oc_dns.__file__).resolve())
            alias_parent = root / "home_alias"
            os.symlink(var_home, alias_parent)
            alias_home = alias_parent / "u"
            alias_script = alias_home / ".local" / "bin" / "oc-dns"
            ostree_proc = root / "ostree_proc"
            _make_fake_proc(
                ostree_proc,
                pid,
                euid=uid,
                cgroup=f"0::/user@{uid}.service/app.slice/oc-dns.service",
                exe=str(real_py),
                cmdline=[oc_dns.PYTHON_BIN, "-IB", str(alias_script)],
            )
            orig_lstat = os.lstat

            def _ostree_lstat(p: os.PathLike[str] | str) -> os.stat_result:
                st = orig_lstat(p)
                pp = Path(p)
                if pp in (root, alias_parent):
                    vals = list(st)
                    vals[4] = 0
                    if pp == root:
                        vals[0] = (vals[0] & ~0o777) | 0o755
                    return os.stat_result(vals)
                return st

            with mock.patch("os.lstat", side_effect=_ostree_lstat):
                cfg_sc = oc_dns.UserVerifyConfig(uid, alias_home, sb, root / "run", ostree_proc)
                oc_dns._verify_selfcheck_responder_proc(pid, cfg_sc)
                cfg_rt = oc_dns_route.RouteConfig(owner_uid=uid, proc_root=ostree_proc, owner_home=alias_home)
                cached = oc_dns_route.verify_responder_pid(pid, uid, cfg_rt)
                os.close(cached.pidfd)
                # Reverse direction: canonical home with aliased cmdline[2] also accepted!
                cfg_sc_canon = oc_dns.UserVerifyConfig(uid, var_user, sb, root / "run", ostree_proc)
                oc_dns._verify_selfcheck_responder_proc(pid, cfg_sc_canon)
                cfg_rt_canon = oc_dns_route.RouteConfig(owner_uid=uid, proc_root=ostree_proc, owner_home=var_user)
                r_init, w_init = os.pipe()
                try:
                    rcache = oc_dns_route.ResponderCache(oc_dns_route.CachedResponder(999999, 0, r_init))
                    hit_miss = oc_dns_route.verify_responder_pid(pid, uid, cfg_rt_canon, cache=rcache)
                    self.assertEqual(hit_miss.pidfd, -1)
                    hit_cached = oc_dns_route.verify_responder_pid(pid, uid, cfg_rt_canon, cache=rcache)
                    self.assertEqual(hit_cached.pidfd, -1)
                    rcache.close()
                finally:
                    os.close(w_init)
            # Without root-owned alias, user-owned alias in cmdline[2] is rejected in both modules!
            cfg_sc_bad = oc_dns.UserVerifyConfig(uid, var_user, sb, root / "run", ostree_proc)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._verify_selfcheck_responder_proc(pid, cfg_sc_bad)
            cfg_rt_bad = oc_dns_route.RouteConfig(owner_uid=uid, proc_root=ostree_proc, owner_home=var_user)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg_rt_bad)
            # Non-existent script path in cmdline[2] rejected cleanly in both modules
            (ostree_proc / str(pid) / "cmdline").write_bytes(
                b"\x00".join(p.encode("utf-8") for p in (oc_dns.PYTHON_BIN, "-IB", str(root / "missing" / "oc-dns")))
                + b"\x00"
            )
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._verify_selfcheck_responder_proc(pid, cfg_sc_bad)
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg_rt_bad)
            # Non-matching existing script path in cmdline[2] rejected cleanly in route helper
            other_script = var_user / ".local" / "bin" / "other"
            other_script.write_bytes(b"#!/bin/sh\n")
            (ostree_proc / str(pid) / "cmdline").write_bytes(
                b"\x00".join(p.encode("utf-8") for p in (oc_dns.PYTHON_BIN, "-IB", str(other_script))) + b"\x00"
            )
            with self.assertRaises(oc_dns_route.UpstreamAuthError):
                oc_dns_route.verify_responder_pid(pid, uid, cfg_rt_bad)

    def test_nonblocking_socket_oserror_and_throttled_upstream_poll(self) -> None:
        # oc_dns._dispatch_loopback_udp / _dispatch_loopback_tcp survive OSError
        class _ErrSock:
            def recvfrom(self, _n: int) -> tuple[bytes, object]:
                raise BlockingIOError("EAGAIN")

            def accept(self) -> tuple[object, object]:
                raise ConnectionAbortedError("ECONNABORTED")

        sem = threading.BoundedSemaphore(1)
        with ThreadPoolExecutor(max_workers=1) as pool:
            oc_dns._dispatch_loopback_udp(_ErrSock(), sem, pool, lambda _d, _p: None)  # type: ignore[arg-type]
            oc_dns._dispatch_loopback_tcp(_ErrSock(), sem, pool, lambda _c: None)  # type: ignore[arg-type]

        # oc_dns.serve_unix_socket survives transient accept() OSError
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sp = root / "err.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sp))
            srv.listen(4)
            stop = threading.Event()
            accept_calls = [0]

            class _FlakyAcceptSock:
                def fileno(self) -> int:
                    return srv.fileno()

                def setblocking(self, flag: bool) -> None:
                    srv.setblocking(flag)

                def accept(self):
                    accept_calls[0] += 1
                    stop.set()
                    raise ConnectionAbortedError("transient")

            def _poke() -> None:
                time.sleep(0.05)
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                        cli.connect(str(sp))
                except OSError:
                    pass

            pt = threading.Thread(target=_poke, daemon=True)
            pt.start()
            try:
                oc_dns.serve_unix_socket(_FlakyAcceptSock(), root / "state", stop_event=stop)  # type: ignore[arg-type]
            finally:
                pt.join(timeout=2.0)
                srv.close()
            self.assertGreaterEqual(accept_calls[0], 1)

            # oc_dns_route._try_accept_udp / _try_accept_tcp survive OSError
            h_err = oc_dns_route._RelayHandles(
                udp=_ErrSock(),  # type: ignore[arg-type]
                tcp=_ErrSock(),  # type: ignore[arg-type]
                mgr_pidfd=-1,
                stop_r=-1,
                stop_w=-1,
            )
            with ThreadPoolExecutor(max_workers=1) as pool:
                oc_dns_route._try_accept_udp(h_err, pool, sem, lambda _b: None)
                oc_dns_route._try_accept_tcp(h_err, pool, sem, lambda _b: None)

            # _check_upstream_socket_present returns True on valid pinned socket and False when missing
            uid = os.geteuid()
            run_root = root / "run_user"
            sub = run_root / str(uid) / "oc-sandbox"
            sub.mkdir(parents=True, mode=0o700)
            os.chmod(run_root / str(uid), 0o700)
            os.chmod(sub, 0o700)
            up_sock_path = sub / "oc-dns.sock"
            up_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            up_srv.bind(str(up_sock_path))
            os.chmod(up_sock_path, 0o600)
            cfg_up = oc_dns_route.RouteConfig(owner_uid=uid, run_user_root=run_root)
            try:
                self.assertTrue(oc_dns_route._check_upstream_socket_present(cfg_up))
            finally:
                up_srv.close()
            up_sock_path.unlink()
            self.assertFalse(oc_dns_route._check_upstream_socket_present(cfg_up))

            # Throttled upstream poll inside _run_relay_loop skips poll until POLL_INTERVAL_SEC elapses
            r_m, w_m = os.pipe()
            r_s, w_s = os.pipe()
            r_i, w_i = os.pipe()
            p_lo = _free_loopback_port()
            u_sock, t_sock, _ = oc_dns_route.acquire_or_bind_sockets("127.0.0.1", p_lo, env={})
            h_thr = oc_dns_route._RelayHandles(udp=u_sock, tcp=t_sock, mgr_pidfd=r_m, stop_r=r_s, stop_w=w_s)
            check_calls = [0]
            mono_vals = iter([10.0, 10.01, 10.02, 20.0])

            def _counted_check(_cfg: object) -> bool:
                check_calls[0] += 1
                os.write(w_s, b"x")
                return True

            with (
                mock.patch.object(oc_dns_route.time, "monotonic", side_effect=lambda: next(mono_vals, 20.0)),
                mock.patch.object(oc_dns_route, "_check_upstream_socket_present", side_effect=_counted_check),
            ):
                oc_dns_route._run_relay_loop(h_thr, cfg_up, os.getpid(), oc_dns_route.CachedResponder(10, 1, r_i))
            self.assertEqual(check_calls[0], 1)
            for fd in (r_m, w_m, r_s, w_s, w_i):
                os.close(fd)
            u_sock.close()
            t_sock.close()

    def test_pinned_dir_fd_and_bounded_nofollow_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sb = root / "sb"
            sb.mkdir(mode=0o700)
            # Unsafe directory owner rejected by _open_pinned_dir_fd
            sub = root / "sub"
            sub.mkdir(mode=0o700)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._open_pinned_dir_fd(sub, create=False, mode=None, expected_uids=(99999,))
            # _read_bounded_regular_nofollow: missing, oversized stat, and oversized stream read
            missing_f = root / "missing.txt"
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._read_bounded_regular_nofollow(missing_f)
            big_f = root / "big.txt"
            big_f.write_bytes(b"x" * 16)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._read_bounded_regular_nofollow(big_f, max_bytes=8)
            orig_fstat = os.fstat
            zero_st = os.stat_result([*list(orig_fstat(0))[:6], 0, *list(orig_fstat(0))[7:]])
            with mock.patch("os.fstat", side_effect=lambda fd: os.stat_result([orig_fstat(fd).st_mode, *list(zero_st)[1:]])):
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._read_bounded_regular_nofollow(big_f, max_bytes=8)
            # _ensure_trusted_dir / _atomic_write_file / _unlink_regular_pinned handle NotADirectoryError
            blocker = root / "blocker"
            blocker.write_bytes(b"x")
            under_blocker = blocker / "child"
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._ensure_trusted_dir(under_blocker, sb)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._atomic_write_file(under_blocker, b"x", 0o600, sb)
            no_hashes: set[str] = set()
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._unlink_owned_regular_pinned(under_blocker, no_hashes, sb)

    def test_elevated_subcommand_real_subprocess_and_elevator_fallback(self) -> None:
        script = str(Path(oc_dns.__file__).resolve())
        # Real non-mocked subprocess test proving --internal-priv-apply / --internal-priv-teardown dispatch
        evil_apply_json = json.dumps({
            "intended_artifacts": {
                "nm_conf": {"path": None, "sha256": None, "existed_before": False},
                "helper": {"path": "/etc/shadow", "sha256": "a" * 64, "existed_before": False},
                "unit": {"path": str(oc_dns.RoutePaths().unit_path), "sha256": "b" * 64, "existed_before": False},
            },
            "previous_artifacts": None,
            "owned_hashes": {"nm_conf": [], "helper": [], "unit": []},
        }).encode("utf-8")
        proc_apply = subprocess.run(
            [sys.executable, "-IB", script, oc_dns._CMD_PRIV_APPLY],
            input=evil_apply_json,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc_apply.returncode, 1)
        self.assertIn(b"corrupt receipt path/hash", proc_apply.stderr)

        evil_td_json = json.dumps({
            "removals": [{"path": "/etc/shadow", "owned_hashes": ["a" * 64]}]
        }).encode("utf-8")
        proc_td = subprocess.run(
            [sys.executable, "-IB", script, oc_dns._CMD_PRIV_TEARDOWN],
            input=evil_td_json,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc_td.returncode, 1)
        self.assertIn(b"refusing disallowed route target path", proc_td.stderr)

        # In-process main() dispatch & stdin size cap coverage
        self.assertEqual(oc_dns.main([oc_dns._CMD_PRIV_APPLY, "--extra"]), 1)
        with (
            mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"{}"))),
            mock.patch.object(oc_dns, "privileged_apply_payload") as m_apply,
        ):
            self.assertEqual(oc_dns.main([oc_dns._CMD_PRIV_APPLY]), 0)
            m_apply.assert_called_once_with({})
        with (
            mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"{}"))),
            mock.patch.object(oc_dns, "privileged_teardown_payload") as m_td,
        ):
            self.assertEqual(oc_dns.main([oc_dns._CMD_PRIV_TEARDOWN]), 0)
            m_td.assert_called_once_with({})
        oversized = b"x" * (oc_dns._MAX_SOURCE_BYTES + 1)
        with mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(oversized))):
            self.assertEqual(oc_dns.main([oc_dns._CMD_PRIV_APPLY]), 1)

        # _select_elevators all branches + pkexec->sudo fallback in _run_elevated_python
        with mock.patch.object(Path, "is_file", side_effect=[True, True]), mock.patch("os.access", return_value=True):
            self.assertEqual(oc_dns._select_elevators(), [[oc_dns.PKEXEC_BIN], [oc_dns.SUDO_BIN]])
        with mock.patch.object(Path, "is_file", side_effect=[True, False]), mock.patch("os.access", return_value=True):
            self.assertEqual(oc_dns._select_elevators(), [[oc_dns.PKEXEC_BIN]])
        with (
            mock.patch.object(Path, "is_file", return_value=False),
            mock.patch.object(Path, "exists", return_value=False),
            mock.patch.object(Path, "is_symlink", return_value=False),
        ):
            self.assertEqual(oc_dns._select_elevators(), [[oc_dns.SUDO_BIN]])

        seen_cmds: list[list[str]] = []

        def _fallback_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            seen_cmds.append(list(argv))
            if argv[0] == oc_dns.PKEXEC_BIN:
                raise FileNotFoundError("pkexec missing")
            return _cp(rc=0)

        with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN], [oc_dns.SUDO_BIN]]):
            oc_dns._run_elevated_python(
                "apply",
                {"ok": True},
                runner=_fallback_runner,
                input_fn=lambda _: "y",
                stream=io.StringIO(),
            )
        self.assertEqual([c[0] for c in seen_cmds], [oc_dns.PKEXEC_BIN, oc_dns.SUDO_BIN])
        self.assertEqual(seen_cmds[1][-1], oc_dns._CMD_PRIV_APPLY)

    def test_port_change_rollback_and_bind_preservation(self) -> None:
        self.assertIsNone(oc_dns._extract_prev_bind({"state": "installed"}))
        self.assertIsNone(oc_dns._extract_prev_bind({"state": "pending"}))
        self.assertEqual(
            oc_dns._extract_prev_bind({"state": "pending", "previous_bind_addr": "127.0.0.1", "previous_bind_port": 15353}),
            ("127.0.0.1", 15353),
        )
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            helper_src = root / "helper_src.py"
            helper_src.write_bytes(b"#!/usr/bin/env python3\n# v1\n")
            st: dict[str, object] = {"active": False, "fdstore": 0, "link_present": False, "enable_fail_once": False}

            def _runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                if argv[0] == oc_dns.SYSTEMCTL_BIN:
                    if "is-active" in argv and "NetworkManager.service" in argv:
                        return _cp(b"inactive\n", rc=3)
                    if "is-active" in argv:
                        return _cp(b"active\n" if st["active"] else b"inactive\n", rc=0 if st["active"] else 3)
                    if "show" in argv:
                        return _cp(f"{st['fdstore']}\n".encode())
                    if "enable" in argv:
                        if st["enable_fail_once"]:
                            st["enable_fail_once"] = False
                            return _cp(stderr=b"enable fail\n", rc=1)
                        st["active"] = True
                        st["fdstore"] = 2
                        st["link_present"] = True
                        return _cp()
                    if "stop" in argv or "clean" in argv:
                        st["active"] = False
                        st["fdstore"] = 0
                        st["link_present"] = False
                        return _cp()
                    return _cp()
                if argv[0] == oc_dns.IP_BIN:
                    return _cp(_managed_link_json()) if st["link_present"] else _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.RESOLVECTL_BIN:
                    return _cp(b"Default Route: no\n~oc-sandbox.internal\n127.0.0.1:15353\n")
                return _cp()

            def _elevate(act: str, pl: dict[str, object]) -> None:
                if act == "apply":
                    oc_dns.privileged_apply_payload(pl, route_paths=rpaths, runner=_runner)
                else:
                    oc_dns.privileged_teardown_payload(pl, route_paths=rpaths, runner=_runner)

            cfg = oc_dns.UserVerifyConfig(uid, home, sb, root / "run", root / "proc")
            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                opts1 = oc_dns.RouteOptions(bind_addr="127.0.0.1", bind_port=15353, route_paths=rpaths)
                self.assertEqual(
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts1, runner=_runner, elevate_fn=_elevate),
                    "installed",
                )
                # Port-changing update fails in Stage 3 -> rollback restores 15353 and live Stage 4 in committed receipt
                st["enable_fail_once"] = True
                opts2 = oc_dns.RouteOptions(bind_addr="127.0.0.1", bind_port=15354, route_paths=rpaths)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts2, runner=_runner, elevate_fn=_elevate)
                rec = oc_dns.load_receipt(state / "dns" / oc_dns.RECEIPT_FILENAME, sb, route_paths=rpaths)
                if rec is None:
                    self.fail("expected installed receipt after rollback")
                self.assertEqual(rec["state"], "installed")
                self.assertEqual(rec["bind_port"], 15353)

    def test_fdstore_inspection_failure_retains_receipt_and_blocks_teardown(self) -> None:
        uid = os.geteuid()
        # Non-zero exit or malformed/non-ASCII-digit stdout fails closed
        rc_fail = lambda *a, **k: _cp(stderr=b"bus error\n", rc=1)
        with self.assertRaises(oc_dns.RouteTransactionError):
            oc_dns._get_fdstore_count(rc_fail)
        for bad_out in (b"", b"not-a-number\n", b"-1\n", "0\u0660\n".encode("utf-8")):
            bad_runner = lambda *a, _b=bad_out, **k: _cp(_b, rc=0)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._get_fdstore_count(bad_runner)
        # Stage 4 treats fdstore inspection error as verification failure (False)
        stage4_bad = lambda argv, **k: _cp(b"active\n") if "is-active" in argv else _cp(b"bad\n", rc=1)
        self.assertFalse(oc_dns._verify_live_route_stage4("127.0.0.1", 15353, runner=stage4_bad))
        # Teardown & rollback retain pending/installed receipt when fdstore inspection fails
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            helper_src = root / "helper.py"
            helper_src.write_bytes(b"#!/usr/bin/env python3\n# v1\n")
            intended, _ = oc_dns.compute_intended_artifacts(uid, helper_src.read_bytes(), route_paths=rpaths)
            rec_p = state / "dns" / oc_dns.RECEIPT_FILENAME
            bak_d = state / "dns" / oc_dns.BACKUP_DIRNAME
            absent_runner = lambda argv, **k: (
                _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.IP_BIN
                else (
                    _cp(b"not-found\n", rc=4)
                    if "is-enabled" in argv
                    else (_cp(b"inactive\n", rc=3) if "is-active" in argv else _cp(b"0\n"))
                )
            )
            opts = oc_dns.RouteOptions(route_paths=rpaths)
            pend = oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, options=opts, runner=absent_runner)
            fdstore_broken = lambda argv, **k: (
                _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.IP_BIN
                else (_cp(stderr=b"dbus down\n", rc=1) if "NFileDescriptorStore" in argv else _cp())
            )
            # Rollback reconciliation MUST NOT unlink pending receipt on unreadable fdstore!
            self.assertFalse(oc_dns.reconcile_failed_transaction(rec_p, bak_d, pend, sb, runner=fdstore_broken))
            self.assertTrue(rec_p.is_file())
            # Teardown with receipt MUST fail and retain receipt when fdstore count is unreadable!
            noop_elevate = lambda _a, _p: None
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=fdstore_broken, elevate_fn=noop_elevate)
            self.assertTrue(rec_p.is_file())
            # Absent-receipt teardown MUST also refuse when fdstore count is unreadable!
            rec_p.unlink()
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=fdstore_broken, elevate_fn=noop_elevate)

    def test_user_unit_ownership_foreign_file_and_teardown_order(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            script_src = Path(oc_dns.__file__).resolve()
            # 1. Preexisting foreign ~/.local/bin/oc-dns refused by install_user_units and absent teardown!
            bin_p = home / ".local" / "bin" / "oc-dns"
            bin_p.parent.mkdir(parents=True, mode=0o700)
            bin_p.write_bytes(b"#!/bin/sh\necho user-tool\n")
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.install_user_units(home, sb, script_src, state_dir=state)
            self.assertEqual(bin_p.read_bytes(), b"#!/bin/sh\necho user-tool\n")
            absent_runner = lambda argv, **k: (
                _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.IP_BIN
                else (
                    _cp(b"not-found\n", rc=4)
                    if "is-enabled" in argv
                    else (_cp(b"inactive\n", rc=3) if "is-active" in argv else _cp(b"0\n"))
                )
            )
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=absent_runner)
            self.assertEqual(bin_p.read_bytes(), b"#!/bin/sh\necho user-tool\n")
            bin_p.unlink()

            # 2. Corrupt user-units.json receipts refused
            urec = state / "dns" / oc_dns.USER_RECEIPT_FILENAME
            for bad_raw in (
                b"{bad",
                b"[]",
                json.dumps({"version": 1, "files": {}}).encode("utf-8"),
                json.dumps({"version": 2, "files": {"bin": ["a" * 64]}}).encode("utf-8"),
                json.dumps({"version": 2, "files": {"bin": [], "socket": ["a" * 64], "service": ["a" * 64]}}).encode("utf-8"),
            ):
                oc_dns._atomic_write_file(urec, bad_raw, 0o600, sb)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._load_user_units_receipt(urec, sb)
            urec.unlink()

            # 3. Clean install records user-units.json and allows idempotent upgrade
            oc_dns.install_user_units(home, sb, script_src, state_dir=state)
            self.assertTrue(urec.is_file())
            oc_dns.install_user_units(home, sb, script_src, state_dir=state)

            # 4. External modification of installed user file blocks teardown & retains route receipt!
            rec_p = state / "dns" / oc_dns.RECEIPT_FILENAME
            helper_src = root / "helper.py"
            helper_src.write_bytes(b"#!/usr/bin/env python3\n# v1\n")
            intended, _ = oc_dns.compute_intended_artifacts(uid, helper_src.read_bytes(), route_paths=rpaths)
            bak_d = state / "dns" / oc_dns.BACKUP_DIRNAME
            opts = oc_dns.RouteOptions(route_paths=rpaths)
            oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, options=opts, runner=absent_runner)
            orig_bin = bin_p.read_bytes()
            bin_p.write_bytes(b"user modified")
            noop_elevate = lambda _a, _p: None
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=absent_runner, elevate_fn=noop_elevate)
            self.assertTrue(rec_p.is_file())
            self.assertTrue(urec.is_file())
            self.assertEqual(bin_p.read_bytes(), b"user modified")

            # 5. _unlink_owned_regular_pinned direct edge checks (missing parent, missing leaf, symlink, hash mismatch)
            owned_bin = {oc_dns.sha256_bytes(orig_bin)}
            oc_dns._unlink_owned_regular_pinned(root / "no_parent" / "x", owned_bin, sb)
            oc_dns._unlink_owned_regular_pinned(home / ".local" / "bin" / "no_leaf", owned_bin, sb)
            sym_u = home / ".local" / "bin" / "sym_u"
            os.symlink("/etc/hosts", sym_u)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._unlink_owned_regular_pinned(sym_u, owned_bin, sb)
            sym_u.unlink()
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._unlink_owned_regular_pinned(bin_p, owned_bin, sb)

            # 6. Failing systemctl --user stop/disable/daemon-reload retains route receipt!
            bin_p.write_bytes(orig_bin)
            sc_fail = lambda argv, **k: (
                _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.IP_BIN
                else (
                    _cp(b"not-found\n", rc=4)
                    if "is-enabled" in argv
                    else (_cp(stderr=b"bus failed\n", rc=1) if "--user" in argv else _cp(b"0\n"))
                )
            )
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=sc_fail, elevate_fn=noop_elevate)
            self.assertTrue(rec_p.is_file())
            self.assertTrue(urec.is_file())
            # Not-loaded / does-not-exist on disable/stop is tolerated, but daemon-reload failure still fails
            reload_fail = lambda argv, **k: (
                _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.IP_BIN
                else (
                    _cp(b"not-found\n", rc=4)
                    if "is-enabled" in argv
                    else (
                        _cp(b"inactive\n", rc=4)
                        if "is-active" in argv
                        else (
                            _cp(stderr=f"Unit file {argv[-1]} does not exist.\n".encode("utf-8"), rc=1)
                            if ("--user" in argv and ("disable" in argv or "stop" in argv))
                            else (
                                _cp(stderr=b"reload err\n", rc=1)
                                if ("--user" in argv and "daemon-reload" in argv)
                                else _cp(b"0\n")
                            )
                        )
                    )
                )
            )
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=reload_fail, elevate_fn=noop_elevate)
            self.assertTrue(rec_p.is_file())
            self.assertTrue(urec.is_file())

            # 7. Succeeds cleanly once systemctl --user succeeds, removing user units, user receipt, and route receipt
            self.assertEqual(
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=absent_runner, elevate_fn=noop_elevate),
                "removed",
            )
            self.assertFalse(rec_p.exists())
            self.assertFalse(urec.exists())
            # Teardown when only user-units.json exists (no route receipt) cleans owned user units and returns "removed"
            oc_dns.install_user_units(home, sb, script_src, state_dir=state)
            self.assertEqual(
                oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=absent_runner, elevate_fn=noop_elevate),
                "removed",
            )
            self.assertFalse(urec.exists())
            self.assertFalse(bin_p.exists())
            # Unlink-missing branch on urec_path
            oc_dns.install_user_units(home, sb, script_src, state_dir=state)
            orig_unlink = Path.unlink

            def _vanish_urec(p: Path, *a: object, **k: object) -> None:
                if p == urec:
                    orig_unlink(p, *a, **k)
                    raise FileNotFoundError("already unlinked")
                orig_unlink(p, *a, **k)

            with mock.patch.object(Path, "unlink", _vanish_urec):
                self.assertTrue(oc_dns._remove_user_dns_units(state, home, sb, runner=absent_runner))

    def test_elevated_cmd_fallback_gating_and_stderr_preservation(self) -> None:
        notice = oc_dns._reactivate_route_notice()
        # pkexec rc=1 MUST NOT invoke sudo and MUST preserve stderr
        calls_1: list[list[str]] = []

        def _rc1_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            calls_1.append(list(argv))
            return _cp(stderr=b"stage 4 verification failed\n", rc=1)

        with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN], [oc_dns.SUDO_BIN]]):
            res = oc_dns._run_elevated_cmd(
                ["/bin/true"],
                notice=notice,
                runner=_rc1_runner,
                input_fn=lambda _: "y",
                stream=io.StringIO(),
            )
        self.assertEqual([c[0] for c in calls_1], [oc_dns.PKEXEC_BIN])
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stderr, b"stage 4 verification failed\n")

        # pkexec rc=127 maps to ElevationNoAgentError (with agent stderr) or ElevationAuthFailedError and MUST NOT invoke sudo
        for err_msg, exc_cls in (
            (b"Error executing command as another user: No authentication agent found.\n", oc_dns.ElevationNoAgentError),
            (b"Error executing command as another user: Not authorized\n", oc_dns.ElevationAuthFailedError),
        ):
            calls_127: list[list[str]] = []

            def _rc127_runner(
                argv: list[str], _err: bytes = err_msg, **kwargs: object
            ) -> subprocess.CompletedProcess[bytes]:
                calls_127.append(list(argv))
                return _cp(stderr=_err, rc=127)

            with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN], [oc_dns.SUDO_BIN]]):
                with self.assertRaises(exc_cls):
                    oc_dns._run_elevated_cmd(
                        ["/bin/true"],
                        notice=notice,
                        runner=_rc127_runner,
                        input_fn=lambda _: "y",
                        stream=io.StringIO(),
                    )
            self.assertEqual([c[0] for c in calls_127], [oc_dns.PKEXEC_BIN])

        # pkexec rc=126 maps to ElevationDeclinedError and MUST NOT invoke sudo
        calls_126: list[list[str]] = []

        def _dismissed_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            calls_126.append(list(argv))
            return _cp(stderr=b"dismissed by user\n", rc=126)

        with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN], [oc_dns.SUDO_BIN]]):
            with self.assertRaises(oc_dns.ElevationDeclinedError):
                oc_dns._run_elevated_cmd(
                    ["/bin/true"],
                    notice=notice,
                    runner=_dismissed_runner,
                    input_fn=lambda _: "y",
                    stream=io.StringIO(),
                )
        self.assertEqual([c[0] for c in calls_126], [oc_dns.PKEXEC_BIN])

        # pkexec FileNotFoundError falls back to sudo; single-elevator FileNotFoundError returns rc=127
        fnf_calls: list[list[str]] = []

        def _fnf_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            fnf_calls.append(list(argv))
            if argv[0] == oc_dns.PKEXEC_BIN:
                raise FileNotFoundError("pkexec vanished")
            return _cp(rc=0)

        with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN], [oc_dns.SUDO_BIN]]):
            res_ok = oc_dns._run_elevated_cmd(
                ["/bin/true"],
                notice=notice,
                runner=_fnf_runner,
                input_fn=lambda _: "y",
                stream=io.StringIO(),
            )
        self.assertEqual(res_ok.returncode, 0)
        self.assertEqual([c[0] for c in fnf_calls], [oc_dns.PKEXEC_BIN, oc_dns.SUDO_BIN])

        res_fnf = oc_dns._run_elevated_cmd(
            ["/bin/true"],
            notice=notice,
            runner=_fnf_runner,
            elevator=[oc_dns.PKEXEC_BIN],
            input_fn=lambda _: "y",
            stream=io.StringIO(),
        )
        self.assertEqual(res_fnf.returncode, 127)
        self.assertIn(b"elevator not found", res_fnf.stderr)

        # Single-elevator pkexec rc=127 raises ElevationAuthFailedError cleanly
        with self.assertRaises(oc_dns.ElevationAuthFailedError):
            oc_dns._run_elevated_cmd(
                ["/bin/true"],
                notice=notice,
                runner=lambda argv, **k: _cp(stderr=b"Not authorized\n", rc=127),
                elevator=[oc_dns.PKEXEC_BIN],
                input_fn=lambda _: "y",
                stream=io.StringIO(),
            )

    def test_privileged_apply_target_digest_and_pinned_dir_hardening(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            intended, byte_map = oc_dns.compute_intended_artifacts(uid, b"#!/usr/bin/env python3\n# v1\n", route_paths=rpaths)
            owned = {k: ([intended[k]["sha256"]] if intended[k]["sha256"] else []) for k in oc_dns.ARTIFACT_KEYS}
            bad_payload = {
                "previous_artifacts": None,
                "intended_artifacts": intended,
                "owned_hashes": owned,
                "targets_b64": {
                    "helper": base64.b64encode(b"tampered-helper-bytes").decode("ascii"),
                    "unit": base64.b64encode(byte_map["unit"]).decode("ascii"),
                },
                "backups_b64": {},
                "bind_addr": "127.0.0.1",
                "bind_port": 15353,
                "bind_changed": False,
            }
            noop_runner = lambda *a, **k: _cp()
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.privileged_apply_payload(bad_payload, route_paths=rpaths, runner=noop_runner)
            self.assertFalse(rpaths.helper_path.exists())
            missing_payload = dict(bad_payload, targets_b64={})
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.privileged_apply_payload(missing_payload, route_paths=rpaths, runner=noop_runner)

            # _open_pinned_dir_fd refuses wrong owner, group/world-writable target (mode=None), and writable ancestor
            usr_dir = Path("/usr")
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._open_pinned_dir_fd(usr_dir, create=False, mode=None, expected_uids=(99999,))
            writable_target = root / "writable_target"
            writable_target.mkdir(mode=0o700)
            os.chmod(writable_target, 0o775)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._open_pinned_dir_fd(writable_target, create=False, mode=None, expected_uids=(uid,))
            nested_in_writable = writable_target / "child"
            nested_in_writable.mkdir(mode=0o700)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._open_pinned_dir_fd(nested_in_writable, create=False, mode=0o700, expected_uids=(uid,))
            os.chmod(writable_target, 0o700)

            # _create_pinned_temp retries on FileExistsError and raises after 16 collisions
            good_dir = root / "good_dir"
            good_dir.mkdir(mode=0o700)
            pfd, _ = oc_dns._open_pinned_dir_fd(good_dir, create=False, mode=0o700, expected_uids=(uid,))
            try:
                orig_open = os.open
                open_calls = [0]

                def _once_exists(path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
                    open_calls[0] += 1
                    if open_calls[0] == 1:
                        raise FileExistsError("collision")
                    return orig_open(path, flags, mode, dir_fd=dir_fd)

                with mock.patch("os.open", side_effect=_once_exists):
                    tfd, tname = oc_dns._create_pinned_temp(pfd, "leaf", 0o600)
                os.close(tfd)
                os.unlink(tname, dir_fd=pfd)
                self.assertEqual(open_calls[0], 2)

                with mock.patch("os.open", side_effect=FileExistsError("always")):
                    with self.assertRaises(oc_dns.RouteTransactionError):
                        oc_dns._create_pinned_temp(pfd, "leaf", 0o600)
            finally:
                os.close(pfd)

    def test_resumed_port_change_bind_changed_rollback_and_unit_change_status(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            script_src = root / "oc_dns_src.py"
            script_src.write_bytes(b"#!/usr/bin/env python3\n# v1\n")
            # install_user_units returns True on create/modify and False when unchanged
            self.assertTrue(oc_dns.install_user_units(home, sb, script_src, state_dir=state))
            self.assertFalse(oc_dns.install_user_units(home, sb, script_src, state_dir=state))
            script_src.write_bytes(b"#!/usr/bin/env python3\n# v2\n")
            self.assertTrue(oc_dns.install_user_units(home, sb, script_src, state_dir=state))

            # Resumed pending port-change receipt sets bind_changed=True and rollback clears fdstore
            helper_src = root / "helper.py"
            helper_src.write_bytes(b"#!/usr/bin/env python3\n# h1\n")
            st: dict[str, int | bool] = {"fdstore": 2, "clean_count": 0, "link_present": False, "active": False}
            seen_payloads: list[dict[str, object]] = []

            def _runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                if argv[0] == oc_dns.SYSTEMCTL_BIN:
                    if "NFileDescriptorStore" in argv:
                        return _cp(f"{st['fdstore']}\n".encode("ascii"))
                    if "stop" in argv:
                        st["link_present"] = False
                        st["active"] = False
                        return _cp()
                    if "clean" in argv:
                        st["clean_count"] = int(st["clean_count"]) + 1
                        st["fdstore"] = 0
                        return _cp()
                    if "enable" in argv:
                        st["link_present"] = True
                        st["fdstore"] = 2
                        st["active"] = True
                        return _cp()
                    if "is-active" in argv and "NetworkManager.service" in argv:
                        return _cp(b"inactive\n", rc=3)
                    if "is-active" in argv:
                        return _cp(b"active\n", rc=0) if st["active"] else _cp(b"inactive\n", rc=3)
                    return _cp()
                if argv[0] == oc_dns.IP_BIN:
                    return _cp(_managed_link_json()) if st["link_present"] else _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.RESOLVECTL_BIN:
                    return _cp(b"Default Route: no\n~oc-sandbox.internal\n127.0.0.1:15353\n")
                return _cp()

            def _capturing_elevate(act: str, pl: dict[str, object]) -> None:
                seen_payloads.append(pl)
                if act == "apply":
                    oc_dns.privileged_apply_payload(pl, route_paths=rpaths, runner=_runner)

            cfg = oc_dns.UserVerifyConfig(uid, home, sb, root / "run", root / "proc")
            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                opts1 = oc_dns.RouteOptions(bind_addr="127.0.0.1", bind_port=15353, route_paths=rpaths)
                self.assertEqual(
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts1, runner=_runner, elevate_fn=_capturing_elevate),
                    "installed",
                )
                # Simulate interrupted port-change leaving pending receipt (15353 -> 15354)
                intended2, _ = oc_dns.compute_intended_artifacts(
                    uid, helper_src.read_bytes(), bind_addr="127.0.0.1", bind_port=15354, route_paths=rpaths
                )
                opts2 = oc_dns.RouteOptions(bind_addr="127.0.0.1", bind_port=15354, route_paths=rpaths)
                oc_dns.prepare_pending_transaction(
                    state / "dns" / oc_dns.RECEIPT_FILENAME,
                    state / "dns" / oc_dns.BACKUP_DIRNAME,
                    intended2,
                    uid,
                    sb,
                    options=opts2,
                    runner=_runner,
                )
                # Resume port-change and force Stage 4 failure (resolvectl still reports 15353) -> forward AND rollback clear fdstore!
                st["fdstore"] = 2
                st["clean_count"] = 0
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts2, runner=_runner, elevate_fn=_capturing_elevate)
                self.assertTrue(seen_payloads[-1]["bind_changed"])
                self.assertEqual(st["clean_count"], 2)
                # Resuming an interrupted port change (15353 -> 15354) back to prev_bind (15353) MUST also set bind_changed=True!
                oc_dns.prepare_pending_transaction(
                    state / "dns" / oc_dns.RECEIPT_FILENAME,
                    state / "dns" / oc_dns.BACKUP_DIRNAME,
                    intended2,
                    uid,
                    sb,
                    options=opts2,
                    runner=_runner,
                )
                st["fdstore"] = 2
                st["clean_count"] = 0
                self.assertEqual(
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts1, runner=_runner, elevate_fn=_capturing_elevate),
                    "installed",
                )
                self.assertTrue(seen_payloads[-1]["bind_changed"])
                self.assertEqual(st["clean_count"], 1)

    def test_privileged_teardown_checks_command_exit_and_disabled_state(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            helper_bytes = b"#!/usr/bin/env python3\n# h1\n"
            intended, byte_map = oc_dns.compute_intended_artifacts(uid, helper_bytes, route_paths=rpaths)
            rec_p = state / "dns" / oc_dns.RECEIPT_FILENAME
            installed_rec = {
                "version": 2,
                "state": "installed",
                "owner_uid": uid,
                "bind_addr": "127.0.0.1",
                "bind_port": 15353,
                "link_name": "oc-dns0",
                "link_alias": "oc-sandbox-dns",
                "artifacts": {
                    k: {"path": intended[k]["path"], "sha256": intended[k]["sha256"], "existed": intended[k]["path"] is not None}
                    for k in oc_dns.ARTIFACT_KEYS
                },
            }
            # Every failure mode below reports link & fdstore absent, yet teardown MUST fail and retain receipt!
            for fail_mode in ("stop", "still-active", "disable", "daemon-reload", "nm-reload", "still-enabled", "is-enabled-err"):
                oc_dns.save_receipt(rec_p, installed_rec, sb)
                rpaths.helper_path.write_bytes(byte_map["helper"])
                rpaths.unit_path.write_bytes(byte_map["unit"])

                def _fail_runner(
                    argv: list[str], _mode: str = fail_mode, **kwargs: object
                ) -> subprocess.CompletedProcess[bytes]:
                    if argv[0] == oc_dns.IP_BIN:
                        return _cp(stderr=b"does not exist\n", rc=1)
                    if "NFileDescriptorStore" in argv:
                        return _cp(b"0\n")
                    if "is-active" in argv and "NetworkManager.service" in argv:
                        return _cp(b"active\n", rc=0)
                    if "is-active" in argv:
                        return _cp(b"active\n", rc=0) if _mode == "still-active" else _cp(b"inactive\n", rc=3)
                    if "reload" in argv and "NetworkManager.service" in argv:
                        return _cp(stderr=b"nm reload failed\n", rc=1) if _mode == "nm-reload" else _cp()
                    if "stop" in argv:
                        return _cp(stderr=b"bus error\n", rc=1) if _mode == "stop" else _cp()
                    if "disable" in argv:
                        return _cp(stderr=b"bus error\n", rc=1) if _mode == "disable" else _cp()
                    if "daemon-reload" in argv:
                        return _cp(stderr=b"reload failed\n", rc=1) if _mode == "daemon-reload" else _cp()
                    if "is-enabled" in argv:
                        if _mode == "still-enabled":
                            return _cp(b"enabled\n", rc=0)
                        if _mode == "is-enabled-err":
                            return _cp(stderr=b"dbus refused\n", rc=1)
                        return _cp(b"disabled\n", rc=1)
                    return _cp()

                def _priv_elev(act: str, pl: dict[str, object], _r: object = _fail_runner) -> None:
                    oc_dns.privileged_teardown_payload(pl, route_paths=rpaths, runner=_r)  # type: ignore[arg-type]

                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=_fail_runner, elevate_fn=_priv_elev)
                self.assertTrue(rec_p.is_file(), f"receipt deleted despite {fail_mode} failure")

            # Absent-unit stop/disable errors + not-found is-enabled stderr are tolerated cleanly
            oc_dns.save_receipt(rec_p, installed_rec, sb)
            rpaths.helper_path.write_bytes(byte_map["helper"])
            rpaths.unit_path.write_bytes(byte_map["unit"])

            def _absent_ok_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                if argv[0] == oc_dns.IP_BIN:
                    return _cp(stderr=b"does not exist\n", rc=1)
                if "NFileDescriptorStore" in argv:
                    return _cp(b"0\n")
                if "is-active" in argv:
                    return _cp(b"inactive\n", rc=3)
                if "stop" in argv or "disable" in argv:
                    return _cp(stderr=b"Unit oc-sandbox-dns-route.service not loaded.\n", rc=5)
                if "is-enabled" in argv:
                    return _cp(
                        stderr=b"Failed to get unit file state for oc-sandbox-dns-route.service: No such file or directory\n",
                        rc=1,
                    )
                return _cp()

            self.assertEqual(
                oc_dns.teardown_route(
                    state,
                    home,
                    sb,
                    route_paths=rpaths,
                    runner=_absent_ok_runner,
                    elevate_fn=lambda _a, pl: oc_dns.privileged_teardown_payload(
                        pl, route_paths=rpaths, runner=_absent_ok_runner
                    ),
                ),
                "removed",
            )
            self.assertFalse(rec_p.exists())

    def test_missing_bus_errors_never_treated_as_absent_and_nm_rollback_guards(self) -> None:
        uid = os.geteuid()
        bus_errors = (
            "Failed to connect to bus: No such file or directory",
            "Failed to connect to user scope bus via local transport: No such file or directory",
            "System has not been booted with systemd as init system (PID 1). Can't operate.",
            "No such file or directory",
        )
        for msg in bus_errors:
            self.assertFalse(oc_dns._is_absent_unit_error(msg, oc_dns.UNIT_NAME), msg)
        for ok_msg, ok_unit in (
            ("Unit oc-sandbox-dns-route.service not loaded.", oc_dns.UNIT_NAME),
            ("Unit oc-sandbox-dns-route.service could not be found.", oc_dns.UNIT_NAME),
            ("Unit file oc-dns.socket does not exist.", oc_dns.USER_SOCKET_NAME),
            ("Failed to disable unit: Unit oc-dns.socket does not exist", oc_dns.USER_SOCKET_NAME),
            ("Failed to get unit file state for oc-sandbox-dns-route.service: No such file or directory", oc_dns.UNIT_NAME),
        ):
            self.assertTrue(oc_dns._is_absent_unit_error(ok_msg, ok_unit), ok_msg)

        # _verify_unit_disabled_or_absent rejects "static" and every missing-bus error
        static_runner = lambda *a, **k: _cp(b"static\n", rc=1)
        with self.assertRaises(oc_dns.RouteTransactionError):
            oc_dns._verify_unit_disabled_or_absent(static_runner)
        for msg in bus_errors:
            bus_runner = lambda *a, _m=msg.encode("utf-8"), **k: _cp(stderr=_m, rc=1)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._verify_unit_disabled_or_absent(bus_runner)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_stop_and_clear_fdstore(bus_runner, clear_fdstore=True)

        # _priv_reload_nm_if_active accepts inactive/failed (rc=3) and inactive/unknown/not-found (rc=4)
        for ok_state, ok_rc in (
            (b"inactive\n", 3),
            (b"failed\n", 3),
            (b"inactive\n", 4),
            (b"unknown\n", 4),
            (b"not-found\n", 4),
        ):
            oc_dns._priv_reload_nm_if_active(lambda *a, _s=ok_state, _rc=ok_rc, **k: _cp(_s, rc=_rc))
        for bad_res in (
            _cp(b"reloading\n", rc=3),
            _cp(b"inactive\n", rc=0),
            _cp(stderr=b"Failed to connect to bus: No such file or directory\n", rc=1),
        ):
            bad_nm_runner = lambda *a, _r=bad_res, **k: _r
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_reload_nm_if_active(bad_nm_runner)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            script_src = Path(oc_dns.__file__).resolve()
            oc_dns.install_user_units(home, sb, script_src, state_dir=state)
            # Missing user-scope bus during _remove_user_dns_units MUST fail BEFORE unlinking any unit file!
            user_bus_runner = lambda *a, **k: _cp(
                stderr=b"Failed to connect to user scope bus via local transport: No such file or directory\n",
                rc=1,
            )
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._remove_user_dns_units(state, home, sb, runner=user_bus_runner)
            self.assertTrue((home / ".local" / "bin" / "oc-dns").is_file())
            self.assertTrue((home / ".config" / "systemd" / "user" / "oc-dns.socket").is_file())
            self.assertTrue((home / ".config" / "systemd" / "user" / "oc-dns.service").is_file())
            self.assertTrue((state / "dns" / oc_dns.USER_RECEIPT_FILENAME).is_file())

            # Fresh-install rollback reconciliation retains pending receipt when unit is still enabled or bus fails
            helper_bytes = b"#!/usr/bin/env python3\n# h1\n"
            intended, _ = oc_dns.compute_intended_artifacts(uid, helper_bytes, route_paths=rpaths)
            rec_p = state / "dns" / oc_dns.RECEIPT_FILENAME
            bak_d = state / "dns" / oc_dns.BACKUP_DIRNAME
            absent_ip = lambda argv, **k: (
                _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.IP_BIN
                else (_cp(b"enabled\n", rc=0) if "is-enabled" in argv else _cp(b"0\n"))
            )
            pend = oc_dns.prepare_pending_transaction(
                rec_p, bak_d, intended, uid, sb, options=oc_dns.RouteOptions(route_paths=rpaths), runner=absent_ip
            )
            self.assertFalse(oc_dns.reconcile_failed_transaction(rec_p, bak_d, pend, sb, runner=absent_ip))
            self.assertTrue(rec_p.is_file())

            # Repeated pending resume back to prev_bind still sets _is_bind_changed() == True
            self.assertTrue(
                oc_dns._is_bind_changed(
                    {"state": "pending", "bind_addr": "127.0.0.1", "bind_port": 15353, "previous_bind_addr": "127.0.0.1", "previous_bind_port": 15353},
                    ("127.0.0.1", 15353),
                )
            )

    def test_update_rollback_restart_and_strict_unit_state_verification(self) -> None:
        uid = os.geteuid()
        # 1. Exact unit-bound absence parsing: rejects wrong unit, multi-line, empty, and bus errors;
        # accepts word-bounded unit names containing "bus" without misclassifying as bus errors.
        self.assertFalse(oc_dns._is_absent_unit_error("", oc_dns.UNIT_NAME))
        self.assertFalse(oc_dns._is_absent_unit_error("Unit other.service not loaded.", oc_dns.UNIT_NAME))
        self.assertFalse(
            oc_dns._is_absent_unit_error("Unit file oc-dns.service does not exist.", oc_dns.USER_SOCKET_NAME)
        )
        self.assertFalse(
            oc_dns._is_absent_unit_error(
                "Unit oc-dns.socket not loaded.\nFailed to connect to bus: No such file or directory",
                oc_dns.USER_SOCKET_NAME,
            )
        )
        self.assertFalse(oc_dns._is_bus_error("Unit oc-bus-test.service not loaded."))
        self.assertTrue(oc_dns._is_absent_unit_error("Unit oc-bus-test.service not loaded.", "oc-bus-test.service"))

        # 2. Combined stdout + stderr / bus-error rejection across is-enabled, is-active, and NM reload
        mixed_disabled = (
            _cp(b"disabled\n", b"Failed to connect to bus: No such file or directory\n", rc=1),
            _cp(b"disabled\n", b"Permission denied\n", rc=1),
            _cp(b"not-found\n", b"Warning: unexpected stderr\n", rc=4),
        )
        for bad_res in mixed_disabled:
            bad_r = lambda *a, _r=bad_res, **k: _r
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._verify_unit_disabled_or_absent(bad_r)
        mixed_inactive = (
            _cp(b"inactive\n", b"Failed to connect to bus: No such file or directory\n", rc=3),
            _cp(b"inactive\n", b"Permission denied\n", rc=3),
            _cp(b"active\n", b"Permission denied\n", rc=0),
        )
        for bad_res in mixed_inactive:
            bad_r = lambda *a, _r=bad_res, **k: _r
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._verify_unit_inactive_or_absent(bad_r, unit=oc_dns.UNIT_NAME)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns._priv_reload_nm_if_active(bad_r)
        active_r = lambda *a, **k: _cp(b"active\n", rc=0)
        with self.assertRaises(oc_dns.RouteTransactionError):
            oc_dns._verify_unit_inactive_or_absent(active_r, unit=oc_dns.UNIT_NAME)
        # Clean unit-specific absent stderr with empty stdout is accepted for is-active and NM inspect
        oc_dns._verify_unit_inactive_or_absent(
            lambda *a, **k: _cp(b"", b"Unit oc-dns.service could not be found.\n", rc=4),
            unit=oc_dns.USER_SERVICE_NAME,
            user=True,
        )
        oc_dns._priv_reload_nm_if_active(
            lambda *a, **k: _cp(b"", b"Unit NetworkManager.service could not be found.\n", rc=4)
        )

        # 3. Update rollback failure leaves pending receipt AND backup_dir intact (files match, Stage 4 fails)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            helper_src = root / "helper.py"
            helper_src.write_bytes(b"#!/usr/bin/env python3\n# v1\n")
            st: dict[str, object] = {
                "active": False,
                "fdstore": 0,
                "link_present": False,
                "enable_fail": False,
                "daemon_reload_fail": False,
            }

            def _rb_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                if argv[0] == oc_dns.SYSTEMCTL_BIN:
                    if "is-active" in argv and "NetworkManager.service" in argv:
                        return _cp(b"inactive\n", rc=3)
                    if "is-active" in argv:
                        return _cp(b"active\n", rc=0) if st["active"] else _cp(b"inactive\n", rc=3)
                    if "show" in argv:
                        return _cp(f"{st['fdstore']}\n".encode("ascii"))
                    if "daemon-reload" in argv:
                        return _cp(stderr=b"daemon-reload failed\n", rc=1) if st["daemon_reload_fail"] else _cp()
                    if "enable" in argv:
                        if st["enable_fail"]:
                            return _cp(stderr=b"enable failed\n", rc=1)
                        st["active"] = True
                        st["fdstore"] = 2
                        st["link_present"] = True
                        return _cp()
                    if "stop" in argv or "clean" in argv:
                        st["active"] = False
                        st["fdstore"] = 0
                        st["link_present"] = False
                        return _cp()
                    return _cp()
                if argv[0] == oc_dns.IP_BIN:
                    return _cp(_managed_link_json()) if st["link_present"] else _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.RESOLVECTL_BIN:
                    return _cp(b"Default Route: no\n~oc-sandbox.internal\n127.0.0.1:15353\n")
                return _cp()

            def _rb_elevate(act: str, pl: dict[str, object]) -> None:
                if act == "apply":
                    oc_dns.privileged_apply_payload(pl, route_paths=rpaths, runner=_rb_runner)

            cfg = oc_dns.UserVerifyConfig(uid, home, sb, root / "run", root / "proc")
            opts1 = oc_dns.RouteOptions(bind_addr="127.0.0.1", bind_port=15353, route_paths=rpaths)
            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                self.assertEqual(
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts1, runner=_rb_runner, elevate_fn=_rb_elevate),
                    "installed",
                )
                # Update fails in Stage 3 AND rollback's enable --now also fails -> files restored to v1,
                # but service stays inactive so Stage 4 fails -> receipt MUST remain pending AND backups kept!
                helper_src.write_bytes(b"#!/usr/bin/env python3\n# v2\n")
                st["enable_fail"] = True
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.ensure_route(state, cfg, helper_src, options=opts1, runner=_rb_runner, elevate_fn=_rb_elevate)
                rec_p = state / "dns" / oc_dns.RECEIPT_FILENAME
                bak_d = state / "dns" / oc_dns.BACKUP_DIRNAME
                pend = oc_dns.load_receipt(rec_p, sb, route_paths=rpaths)
                if pend is None:
                    self.fail("expected pending receipt when rollback restart failed")
                self.assertEqual(pend["state"], "pending")
                self.assertTrue((bak_d / "helper").is_file())
                # Direct _priv_rollback_apply also raises on rollback enable --now or daemon-reload failure!
                prev_map = pend["previous_artifacts"]
                rb_payload = {
                    "previous_artifacts": prev_map,
                    "intended_artifacts": pend["intended_artifacts"],
                    "owned_hashes": {k: sorted(oc_dns.owned_hashes_for_key(pend, k)) for k in oc_dns.ARTIFACT_KEYS},
                    "backups_b64": oc_dns._load_verified_backups(prev_map, bak_d),
                    "bind_changed": False,
                }
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._priv_rollback_apply(rb_payload, _rb_runner, route_paths=rpaths)
                st["enable_fail"] = False
                st["daemon_reload_fail"] = True
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._priv_rollback_apply(rb_payload, _rb_runner, route_paths=rpaths)
                st["daemon_reload_fail"] = False

            # 4. _remove_user_dns_units verifies socket/service inactive + socket disabled BEFORE unlinking!
            script_src = Path(oc_dns.__file__).resolve()
            oc_dns.install_user_units(home, sb, script_src, state_dir=state)
            for stuck_case in ("socket-active", "socket-enabled", "service-active"):
                def _stuck_user_runner(
                    argv: list[str], _case: str = stuck_case, **kwargs: object
                ) -> subprocess.CompletedProcess[bytes]:
                    if "is-active" in argv and oc_dns.USER_SOCKET_NAME in argv:
                        return _cp(b"active\n", rc=0) if _case == "socket-active" else _cp(b"inactive\n", rc=3)
                    if "is-enabled" in argv and oc_dns.USER_SOCKET_NAME in argv:
                        return _cp(b"enabled\n", rc=0) if _case == "socket-enabled" else _cp(b"disabled\n", rc=1)
                    if "is-active" in argv and oc_dns.USER_SERVICE_NAME in argv:
                        return _cp(b"active\n", rc=0) if _case == "service-active" else _cp(b"inactive\n", rc=3)
                    return _cp()

                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._remove_user_dns_units(state, home, sb, runner=_stuck_user_runner)
                self.assertTrue((home / ".local" / "bin" / "oc-dns").is_file(), stuck_case)
                self.assertTrue((home / ".config" / "systemd" / "user" / "oc-dns.socket").is_file(), stuck_case)
                self.assertTrue((home / ".config" / "systemd" / "user" / "oc-dns.service").is_file(), stuck_case)
                self.assertTrue((state / "dns" / oc_dns.USER_RECEIPT_FILENAME).is_file(), stuck_case)

    def test_reconcile_and_teardown_require_inactive_unit_and_exact_errors(self) -> None:
        uid = os.geteuid()
        # 1. Exact absence line matching (no trailing text after period) + dotted/hyphenated dbus detection
        self.assertFalse(
            oc_dns._is_absent_unit_error("Unit oc-dns.socket not loaded. extra error", oc_dns.USER_SOCKET_NAME)
        )
        self.assertTrue(oc_dns._is_bus_error("org.freedesktop.DBus.Error.NoReply: timeout"))
        self.assertTrue(oc_dns._is_bus_error("dbus-broker unavailable"))
        self.assertFalse(oc_dns._is_bus_error("Unit oc-bus-test.service not loaded."))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            helper_bytes = b"#!/usr/bin/env python3\n# h1\n"
            intended, _ = oc_dns.compute_intended_artifacts(uid, helper_bytes, route_paths=rpaths)
            rec_p = state / "dns" / oc_dns.RECEIPT_FILENAME
            bak_d = state / "dns" / oc_dns.BACKUP_DIRNAME
            opts = oc_dns.RouteOptions(route_paths=rpaths)
            clean_absent = lambda argv, **k: (
                _cp(stderr=b"does not exist\n", rc=1)
                if argv[0] == oc_dns.IP_BIN
                else (
                    _cp(b"disabled\n", rc=1)
                    if "is-enabled" in argv
                    else (_cp(b"inactive\n", rc=3) if "is-active" in argv else _cp(b"0\n"))
                )
            )
            pend = oc_dns.prepare_pending_transaction(rec_p, bak_d, intended, uid, sb, options=opts, runner=clean_absent)

            # 2. Files/link/fdstore absent + disabled, yet is-active reports active or bus error:
            # fresh-install reconciliation MUST retain pending receipt, and teardown (with or without receipt) MUST refuse!
            for active_res in (
                _cp(b"active\n", rc=0),
                _cp(stderr=b"Failed to connect to bus: No such file or directory\n", rc=1),
            ):
                active_disabled = lambda argv, _ar=active_res, **k: (
                    _cp(stderr=b"does not exist\n", rc=1)
                    if argv[0] == oc_dns.IP_BIN
                    else (
                        _cp(b"disabled\n", rc=1)
                        if "is-enabled" in argv
                        else (_ar if "is-active" in argv else _cp(b"0\n"))
                    )
                )
                self.assertFalse(oc_dns.reconcile_failed_transaction(rec_p, bak_d, pend, sb, runner=active_disabled))
                self.assertTrue(rec_p.is_file())
                noop_elev = lambda _a, _p: None
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=active_disabled, elevate_fn=noop_elev)
                self.assertTrue(rec_p.is_file())

            # No-receipt teardown MUST also refuse "absent" when unit is still active or bus fails!
            rec_p.unlink()
            for active_res in (
                _cp(b"active\n", rc=0),
                _cp(stderr=b"Failed to connect to bus: No such file or directory\n", rc=1),
            ):
                active_disabled = lambda argv, _ar=active_res, **k: (
                    _cp(stderr=b"does not exist\n", rc=1)
                    if argv[0] == oc_dns.IP_BIN
                    else (
                        _cp(b"disabled\n", rc=1)
                        if "is-enabled" in argv
                        else (_ar if "is-active" in argv else _cp(b"0\n"))
                    )
                )
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns.teardown_route(state, home, sb, route_paths=rpaths, runner=active_disabled)

            # 3. Update-rollback reconciliation catches RouteTransactionError from Stage 4 probe and returns False
            # without masking the original failure or deleting pending/backups.
            update_pend = dict(pend)
            update_pend["operation"] = "update"
            update_pend["previous_artifacts"] = {
                k: {"path": intended[k]["path"], "sha256": intended[k]["sha256"], "existed": intended[k]["path"] is not None}
                for k in oc_dns.ARTIFACT_KEYS
            }
            update_pend["intended_artifacts"] = {
                k: dict(intended[k], existed_before=intended[k]["path"] is not None)
                for k in oc_dns.ARTIFACT_KEYS
            }
            oc_dns.save_receipt(rec_p, update_pend, sb)
            bak_d.mkdir(parents=True, mode=0o700, exist_ok=True)
            (bak_d / "helper").write_bytes(helper_bytes)
            rpaths.helper_path.write_bytes(helper_bytes)
            rpaths.unit_path.write_bytes(oc_dns.render_system_unit(uid, helper_path=rpaths.helper_path))
            self.assertTrue(oc_dns._matches_previous_state(update_pend))
            oserr_runner = lambda *a, **k: (_ for _ in ()).throw(OSError("probe timeout"))
            self.assertFalse(oc_dns.reconcile_failed_transaction(rec_p, bak_d, update_pend, sb, runner=oserr_runner))
            self.assertTrue(rec_p.is_file())
            self.assertTrue((bak_d / "helper").is_file())

    def test_rendered_user_service_unit_execstart_passes_both_responder_verifiers(self) -> None:
        """ExecStart parsed from render_user_service_unit() must pass both oc_dns and oc_dns_route checks."""
        unit_text = oc_dns.render_user_service_unit()
        exec_lines = [
            line.removeprefix("ExecStart=")
            for line in unit_text.splitlines()
            if line.startswith("ExecStart=")
        ]
        self.assertEqual(len(exec_lines), 1, unit_text)

        uid = os.getuid()
        real_py = os.path.realpath(oc_dns.PYTHON_BIN)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            src = Path(oc_dns.__file__).resolve()
            oc_dns.install_user_units(home, sb, src)

            rendered_cmdline = shlex.split(exec_lines[0].replace("%h", str(home)))
            pid = os.getpid()
            proc_root = root / "proc"
            _make_fake_proc(
                proc_root,
                pid,
                euid=uid,
                cgroup=f"0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/oc-dns.service",
                exe=real_py,
                cmdline=rendered_cmdline,
            )
            dns_cfg = oc_dns.UserVerifyConfig(uid, home, sb, root / "run", proc_root)
            with self.subTest(verifier="oc_dns"):
                oc_dns._verify_selfcheck_responder_proc(pid, dns_cfg)

            route_cfg = oc_dns_route.RouteConfig(owner_uid=uid, proc_root=proc_root, owner_home=home)
            with self.subTest(verifier="oc_dns_route"):
                cached = oc_dns_route.verify_responder_pid(pid, uid, route_cfg)
                os.close(cached.pidfd)

            bin_p = home / ".local" / "bin" / "oc-dns"
            # Exact legacy [PYTHON_BIN, "-I", <expected script>] is still refused, with a restart hint.
            (proc_root / str(pid) / "cmdline").write_bytes(
                b"\x00".join(p.encode("utf-8") for p in (oc_dns.PYTHON_BIN, "-I", str(bin_p))) + b"\x00"
            )
            with self.subTest(legacy_hint="oc_dns"):
                with self.assertRaises(oc_dns.RouteTransactionError) as dns_exc:
                    oc_dns._verify_selfcheck_responder_proc(pid, dns_cfg)
                self.assertIn("systemctl --user restart oc-dns.service", str(dns_exc.exception))
            with self.subTest(legacy_hint="oc_dns_route"):
                with self.assertRaises(oc_dns_route.UpstreamAuthError) as rt_exc:
                    oc_dns_route.verify_responder_pid(pid, uid, route_cfg)
                self.assertIn("systemctl --user restart oc-dns.service", str(rt_exc.exception))

            # Wrong script even with "-I", or any non-exact flag/arg shape, is refused WITHOUT restart hint.
            other_script = home / ".local" / "bin" / "other-dns"
            other_script.write_bytes(b"#!/usr/bin/env python3\n")
            other_script.chmod(0o755)
            for bad_cmdline in (
                [oc_dns.PYTHON_BIN, "-I", str(other_script)],
                ["/usr/bin/env", "-IB", str(bin_p)],
                [oc_dns.PYTHON_BIN, "-B", str(bin_p)],
                [oc_dns.PYTHON_BIN, "-IBx", str(bin_p)],
                [oc_dns.PYTHON_BIN, "-I", "-B", str(bin_p)],
                [oc_dns.PYTHON_BIN, "-IB", str(bin_p), "--extra"],
            ):
                with self.subTest(bad_cmdline=bad_cmdline):
                    (proc_root / str(pid) / "cmdline").write_bytes(
                        b"\x00".join(p.encode("utf-8") for p in bad_cmdline) + b"\x00"
                    )
                    with self.assertRaises(oc_dns.RouteTransactionError) as dns_bad:
                        oc_dns._verify_selfcheck_responder_proc(pid, dns_cfg)
                    self.assertNotIn("systemctl --user restart", str(dns_bad.exception))
                    with self.assertRaises(oc_dns_route.UpstreamAuthError) as rt_bad:
                        oc_dns_route.verify_responder_pid(pid, uid, route_cfg)
                    self.assertNotIn("systemctl --user restart", str(rt_bad.exception))

    def test_run_elevated_python_passes_IB_flag(self) -> None:
        """Privileged oc_dns helper runs as root must pass -IB so root never writes __pycache__."""
        seen: list[list[str]] = []

        def capture(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            del kwargs
            seen.append(list(argv))
            return _cp()

        script = Path(oc_dns.__file__).resolve()
        oc_dns._run_elevated_python(
            "apply",
            {"ok": True},
            runner=capture,
            elevator=[oc_dns.PKEXEC_BIN],
            script_path=script,
            input_fn=lambda _: "y",
            stream=io.StringIO(),
        )
        oc_dns._run_elevated_python(
            "teardown",
            {"ok": True},
            runner=capture,
            elevator=[oc_dns.SUDO_BIN],
            script_path=script,
            input_fn=lambda _: "y",
            stream=io.StringIO(),
        )
        self.assertEqual(
            seen,
            [
                [oc_dns.PKEXEC_BIN, oc_dns.PYTHON_BIN, "-IB", str(script), oc_dns._CMD_PRIV_APPLY],
                [oc_dns.SUDO_BIN, oc_dns.PYTHON_BIN, "-IB", str(script), oc_dns._CMD_PRIV_TEARDOWN],
            ],
        )
        with self.assertRaisesRegex(oc_dns.RouteTransactionError, r"privileged apply failed \(rc=1\): boom"):
            oc_dns._run_elevated_python(
                "apply",
                {"ok": True},
                runner=lambda argv, **k: _cp(stderr=b"boom\n", rc=1),
                elevator=[oc_dns.PKEXEC_BIN],
                script_path=script,
                input_fn=lambda _: "y",
                stream=io.StringIO(),
            )

    def test_declined_marker_validation_and_pinned_io(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sb = root / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            dns_dir = root / "state" / "dns"
            # Missing directory returns None and clear is a no-op
            self.assertIsNone(oc_dns.load_declined(dns_dir, sb))
            oc_dns.clear_declined(dns_dir, sb)

            # Save + load roundtrip for both initial and update (with intended_sha256) writes 0600 file
            oc_dns.save_declined(dns_dir, sb, kind="initial", now=1700000000)
            dec_path = dns_dir / oc_dns.DECLINED_FILENAME
            self.assertEqual(stat.S_IMODE(dec_path.stat().st_mode), 0o600)
            self.assertEqual(
                oc_dns.load_declined(dns_dir, sb),
                {"version": 1, "kind": "initial", "declined_at_unix": 1700000000},
            )
            good_sha = "a" * 64
            oc_dns.save_declined(dns_dir, sb, kind="update", intended_sha256=good_sha, now=1700000001)
            self.assertEqual(
                oc_dns.load_declined(dns_dir, sb),
                {"version": 1, "kind": "update", "intended_sha256": good_sha, "declined_at_unix": 1700000001},
            )

            # Clear removes file cleanly; second clear on absent file is a no-op
            oc_dns.clear_declined(dns_dir, sb)
            self.assertFalse(dec_path.exists())
            self.assertIsNone(oc_dns.load_declined(dns_dir, sb))
            oc_dns.clear_declined(dns_dir, sb)

            # Schema validation errors (bool, unknown kind, extra key, bad version, bad ts, bad digest)
            for bad in (
                [],
                {"version": 1, "kind": "other", "declined_at_unix": 1},
                {"version": 1, "kind": "initial"},
                {"version": 1, "kind": "initial", "declined_at_unix": 1, "extra": 2},
                {"version": True, "kind": "initial", "declined_at_unix": 1},
                {"version": 2, "kind": "initial", "declined_at_unix": 1},
                {"version": 1, "kind": "initial", "declined_at_unix": True},
                {"version": 1, "kind": "initial", "declined_at_unix": 0},
                {"version": 1, "kind": "update", "declined_at_unix": 1},
                {"version": 1, "kind": "update", "intended_sha256": "not-hex", "declined_at_unix": 1},
                {"version": 1, "kind": "update", "intended_sha256": 123, "declined_at_unix": 1},
            ):
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._validate_declined_record(bad)

            # Corrupt JSON, oversized, bad mode, hardlink, symlink on load_declined
            dec_path.write_text("{bad json", encoding="utf-8")
            dec_path.chmod(0o600)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_declined(dns_dir, sb)

            dec_path.write_bytes(b"{" + b" " * 4100 + b"}")
            dec_path.chmod(0o600)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_declined(dns_dir, sb)

            dec_path.write_text('{"version": 1, "kind": "initial", "declined_at_unix": 1}\n', encoding="utf-8")
            dec_path.chmod(0o644)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_declined(dns_dir, sb)
            dec_path.chmod(0o600)

            hl = dns_dir / "hardlink"
            os.link(dec_path, hl)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_declined(dns_dir, sb)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.clear_declined(dns_dir, sb)
            hl.unlink()

            dec_path.unlink()
            os.symlink("/etc/passwd", dec_path)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_declined(dns_dir, sb)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.clear_declined(dns_dir, sb)
            dec_path.unlink()

            # Unsafe directory symlink rejected by load_declined and clear_declined
            bad_dir = root / "bad_dns_link"
            os.symlink(dns_dir, bad_dir)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.load_declined(bad_dir, sb)
            with self.assertRaises(oc_dns.RouteTransactionError):
                oc_dns.clear_declined(bad_dir, sb)

            # Inside sandbox refused
            with self.assertRaises(oc_dns.DnsError):
                oc_dns.save_declined(sb / "dns", sb, now=1700000000)

    def test_ensure_route_point1_non_decision_update_hash_and_cli_flags(self) -> None:
        uid = os.geteuid()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            home.mkdir(mode=0o700)
            sb = home / "opencode-sandbox"
            sb.mkdir(mode=0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            helper_src = root / "oc_dns_route.py"
            helper_src.write_bytes(b"#!/usr/bin/env python3\n# v1\n")
            (root / "libexec").mkdir(mode=0o755)
            (root / "etc_systemd").mkdir(mode=0o755)
            rpaths = oc_dns.RoutePaths(
                nm_conf_dir=root / "etc_nm",
                helper_path=root / "libexec" / "oc-sandbox-dns-route",
                unit_path=root / "etc_systemd" / oc_dns.UNIT_NAME,
            )
            cfg = oc_dns.UserVerifyConfig(owner_uid=uid, home=home, sandbox_home=sb)
            opts = oc_dns.RouteOptions(route_paths=rpaths, prog="./oc-sandbox")
            dns_dir = state / "dns"
            dec_path = dns_dir / oc_dns.DECLINED_FILENAME
            rec_path = dns_dir / oc_dns.RECEIPT_FILENAME

            def _base_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                del kwargs
                if argv[0] == oc_dns.IP_BIN:
                    return _cp(stderr=b"does not exist\n", rc=1)
                if "is-active" in argv:
                    return _cp(b"inactive\n", rc=3)
                if "is-enabled" in argv:
                    return _cp(b"not-found\n", rc=4)
                return _cp(b"0\n", rc=0)

            def _timeout_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                if argv[0] in (oc_dns.PKEXEC_BIN, oc_dns.SUDO_BIN):
                    raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 120))  # type: ignore[arg-type]
                return _base_runner(argv, **kwargs)

            def _eof_prompt(_p: str) -> str:
                raise EOFError

            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                # Point 1: Timeout, no terminal, EOF, and pkexec rc=127 NEVER write route-declined.json!
                self.assertTrue(oc_dns.route_needs_elevation(state, uid, sb, helper_src, options=opts, runner=_base_runner))
                # 1a. Missing TTY -> no-tty, zero marker, next start still needs elevation
                res_notty = oc_dns.ensure_route(
                    state, cfg, helper_src, options=opts, runner=_base_runner,
                    allow_decline=True, tty_path=str(root / "no_such_tty"), stream=io.StringIO(),
                )
                self.assertEqual(res_notty, "no-tty")
                self.assertFalse(dec_path.exists())
                self.assertTrue(oc_dns.route_needs_elevation(state, uid, sb, helper_src, options=opts, runner=_base_runner))
                with self.assertRaises(oc_dns.ElevationNoTtyError):
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=False, tty_path=str(root / "no_such_tty"), stream=io.StringIO(),
                    )
                # 1b. EOF -> no-tty, zero marker
                res_eof = oc_dns.ensure_route(
                    state, cfg, helper_src, options=opts, runner=_base_runner,
                    allow_decline=True, input_fn=_eof_prompt, stream=io.StringIO(),
                )
                self.assertEqual(res_eof, "no-tty")
                self.assertFalse(dec_path.exists())
                # 1c. Timeout -> timed-out, zero marker, next start asks again
                with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN]]):
                    res_to = oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_timeout_runner,
                        allow_decline=True, input_fn=lambda _: "y", stream=io.StringIO(),
                    )
                self.assertEqual(res_to, "timed-out")
                self.assertFalse(dec_path.exists())
                self.assertFalse(rec_path.exists())
                with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN]]):
                    with self.assertRaises(oc_dns.ElevationTimedOutError):
                        oc_dns.ensure_route(
                            state, cfg, helper_src, options=opts, runner=_timeout_runner,
                            allow_decline=False, input_fn=lambda _: "y", stream=io.StringIO(),
                        )
                # 1d. Scene (h): pkexec rc=127 (no auth agent & auth failed) and sudo auth failure NEVER write route-declined.json!
                with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN]]):
                    res_no_agent = oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts,
                        runner=lambda a, **k: _cp(stderr=b"No authentication agent found\n", rc=127) if a[0] == oc_dns.PKEXEC_BIN else _base_runner(a, **k),
                        allow_decline=True, input_fn=lambda _: "y", stream=io.StringIO(),
                    )
                    self.assertEqual(res_no_agent, "no-agent")
                    self.assertFalse(dec_path.exists())
                    with self.assertRaises(oc_dns.ElevationNoAgentError):
                        oc_dns.ensure_route(
                            state, cfg, helper_src, options=opts,
                            runner=lambda a, **k: _cp(stderr=b"No authentication agent found\n", rc=127) if a[0] == oc_dns.PKEXEC_BIN else _base_runner(a, **k),
                            allow_decline=False, input_fn=lambda _: "y", stream=io.StringIO(),
                        )
                    res_auth_fail = oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts,
                        runner=lambda a, **k: _cp(stderr=b"Not authorized\n", rc=127) if a[0] == oc_dns.PKEXEC_BIN else _base_runner(a, **k),
                        allow_decline=True, input_fn=lambda _: "y", stream=io.StringIO(),
                    )
                    self.assertEqual(res_auth_fail, "auth-failed")
                    self.assertFalse(dec_path.exists())
                    with self.assertRaises(oc_dns.ElevationAuthFailedError):
                        oc_dns.ensure_route(
                            state, cfg, helper_src, options=opts,
                            runner=lambda a, **k: _cp(stderr=b"Not authorized\n", rc=127) if a[0] == oc_dns.PKEXEC_BIN else _base_runner(a, **k),
                            allow_decline=False, input_fn=lambda _: "y", stream=io.StringIO(),
                        )
                self.assertFalse(dec_path.exists())

                # 2. Explicit 'n' with allow_decline=False raises without writing marker
                with self.assertRaises(oc_dns.ElevationDeclinedError):
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=False, input_fn=lambda _: "n", stream=io.StringIO(),
                    )
                self.assertFalse(dec_path.exists())

                # 3. Explicit 'n' with allow_decline=True writes kind='initial' BEFORE prepare_pending_transaction
                with mock.patch.object(oc_dns, "prepare_pending_transaction", side_effect=AssertionError("must not run")):
                    res_dec = oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=True, input_fn=lambda _: "n", stream=io.StringIO(),
                    )
                self.assertEqual(res_dec, "declined")
                self.assertEqual(oc_dns.load_declined(dns_dir, sb)["kind"], "initial")
                self.assertFalse(oc_dns.route_needs_elevation(state, uid, sb, helper_src, options=opts, runner=_base_runner))

                # 4. Remembered initial decline skips prompt completely
                res_rem = oc_dns.ensure_route(
                    state, cfg, helper_src, options=opts, runner=_base_runner,
                    allow_decline=True, input_fn=lambda _: (_ for _ in ()).throw(AssertionError("must not prompt")),
                    stream=io.StringIO(),
                )
                self.assertEqual(res_rem, "declined-remembered")

                # 5. pkexec rc=126 (closed dialog) counts as real 'no' and writes route-declined.json
                oc_dns.clear_declined(dns_dir, sb)
                with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN]]):
                    res_126 = oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts,
                        runner=lambda a, **k: _cp(stderr=b"dismissed\n", rc=126) if a[0] == oc_dns.PKEXEC_BIN else _base_runner(a, **k),
                        allow_decline=True, input_fn=lambda _: "y", stream=io.StringIO(),
                    )
                self.assertEqual(res_126, "declined")
                self.assertEqual(oc_dns.load_declined(dns_dir, sb)["kind"], "initial")

                # 6. Successful install via --force-prompt clears route-declined.json ONLY after success
                def _apply_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                    if argv[0] == oc_dns.PKEXEC_BIN:
                        payload = json.loads(kwargs["input"].decode("utf-8"))  # type: ignore[union-attr]
                        for key, item in payload["intended_artifacts"].items():
                            p = item["path"]
                            if p is not None:
                                Path(p).parent.mkdir(parents=True, exist_ok=True)
                                Path(p).write_bytes(base64.b64decode(payload["targets_b64"][key]))
                        return _cp(rc=0)
                    return _base_runner(argv, **kwargs)

                with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN]]):
                    res_ok = oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_apply_runner,
                        allow_decline=True, ignore_declined_cache=True, input_fn=lambda _: "y", stream=io.StringIO(),
                    )
                self.assertEqual(res_ok, "installed")
                self.assertFalse(dec_path.exists())
                self.assertTrue(rec_path.is_file())
                # Installed & active needs no elevation; installed & stopped needs elevation (reactivation)
                with mock.patch.object(oc_dns, "_verify_live_route_stage4", return_value=True):
                    self.assertFalse(oc_dns.route_needs_elevation(state, uid, sb, helper_src, options=opts, runner=_base_runner))
                self.assertTrue(oc_dns.route_needs_elevation(state, uid, sb, helper_src, options=opts, runner=_base_runner))

                # 7. Reactivation decline persists kind='update' + intended_sha256 so next start stays silent
                #    and changed files ask again (Security P3-2 regression)
                self.assertEqual(
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=True, input_fn=lambda _: "n", stream=io.StringIO(),
                    ),
                    "update-declined",
                )
                react_dec = oc_dns.load_declined(dns_dir, sb)
                assert react_dec is not None
                self.assertEqual(react_dec["kind"], "update")
                self.assertFalse(oc_dns.route_needs_elevation(state, uid, sb, helper_src, options=opts, runner=_base_runner))
                self.assertEqual(
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=True,
                        input_fn=lambda _: (_ for _ in ()).throw(AssertionError("must not prompt after reactivation decline")),
                        stream=io.StringIO(),
                    ),
                    "update-declined-remembered",
                )
                # Changed helper files invalidate the remembered reactivation decline and ask again
                orig_helper_bytes = helper_src.read_bytes()
                helper_src.write_bytes(orig_helper_bytes + b"\n# updated after reactivation decline\n")
                self.assertTrue(oc_dns.route_needs_elevation(state, uid, sb, helper_src, options=opts, runner=_base_runner))
                helper_src.write_bytes(orig_helper_bytes)
                oc_dns.clear_declined(dns_dir, sb)
                self.assertEqual(
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=True, input_fn=_eof_prompt, stream=io.StringIO(),
                    ),
                    "no-tty",
                )
                self.assertFalse(dec_path.exists())
                with self.assertRaises(oc_dns.ElevationNoTtyError):
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=False, input_fn=_eof_prompt, stream=io.StringIO(),
                    )
                with self.assertRaises(oc_dns.ElevationDeclinedError):
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=False, input_fn=lambda _: "n", stream=io.StringIO(),
                    )
                with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_dns.PKEXEC_BIN]]):
                    self.assertEqual(
                        oc_dns.ensure_route(
                            state, cfg, helper_src, options=opts, runner=_timeout_runner,
                            allow_decline=True, input_fn=lambda _: "y", stream=io.StringIO(),
                        ),
                        "timed-out",
                    )
                    with self.assertRaises(oc_dns.ElevationTimedOutError):
                        oc_dns.ensure_route(
                            state, cfg, helper_src, options=opts, runner=_timeout_runner,
                            allow_decline=False, input_fn=lambda _: "y", stream=io.StringIO(),
                        )
                self.assertFalse(dec_path.exists())

                # 8. Update decline (helper v2) stores kind='update' + intended_sha256 without touching route-installed.json,
                #    skips prompt on next launch for v2, and asks again automatically when helper changes to v3!
                receipt_before = rec_path.read_bytes()
                helper_src.write_bytes(b"#!/usr/bin/env python3\n# v2\n")
                self.assertEqual(
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=True, input_fn=lambda _: "n", stream=io.StringIO(),
                    ),
                    "update-declined",
                )
                self.assertEqual(rec_path.read_bytes(), receipt_before)
                dec_v2 = oc_dns.load_declined(dns_dir, sb)
                self.assertEqual(dec_v2["kind"], "update")
                self.assertFalse(oc_dns.route_needs_elevation(state, uid, sb, helper_src, options=opts, runner=_base_runner))
                # Next start with same v2 files is silently skipped
                self.assertEqual(
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=True, input_fn=lambda _: (_ for _ in ()).throw(AssertionError("must not prompt")),
                        stream=io.StringIO(),
                    ),
                    "update-declined-remembered",
                )
                # When files change again (v3), route_needs_elevation returns True and ensure_route asks again!
                helper_src.write_bytes(b"#!/usr/bin/env python3\n# v3\n")
                self.assertTrue(oc_dns.route_needs_elevation(state, uid, sb, helper_src, options=opts, runner=_base_runner))
                prompted_v3: list[str] = []
                self.assertEqual(
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        allow_decline=True, input_fn=lambda p: (prompted_v3.append(p) or "n"),  # type: ignore[func-returns-value]
                        stream=io.StringIO(),
                    ),
                    "update-declined",
                )
                self.assertEqual(len(prompted_v3), 1)
                self.assertNotEqual(oc_dns.load_declined(dns_dir, sb)["intended_sha256"], dec_v2["intended_sha256"])

                # 9. Teardown decline / no_tty / timeout are fail-closed and retain receipt
                with self.assertRaises(oc_dns.ElevationDeclinedError):
                    oc_dns.teardown_route(
                        state, home, sb, route_paths=rpaths, runner=_base_runner,
                        input_fn=lambda _: "n", stream=io.StringIO(), prog="./oc-sandbox",
                    )
                self.assertTrue(rec_path.is_file())

            # 10. CLI subcommands route-needs-elevation + ensure-route --prog --step + teardown-route --prog
            with mock.patch.object(oc_dns, "route_needs_elevation", return_value=True) as m_need:
                self.assertEqual(
                    oc_dns.main([
                        "route-needs-elevation",
                        "--home", str(home), "--sandbox-home", str(sb),
                        "--state-dir", str(state), "--helper-src", str(helper_src), "--allow-decline",
                    ]),
                    0,
                )
                self.assertTrue(m_need.called)
            with mock.patch.object(oc_dns, "ensure_route", return_value="declined") as m_ens:
                rc_cli = oc_dns.main([
                    "ensure-route",
                    "--home", str(home), "--sandbox-home", str(sb),
                    "--state-dir", str(state), "--helper-src", str(helper_src),
                    "--prog", "./oc-sandbox", "--step", "1/2", "--allow-decline",
                ])
            self.assertEqual(rc_cli, 0)
            self.assertEqual(m_ens.call_args.kwargs["options"].prog, "./oc-sandbox")
            self.assertEqual(m_ens.call_args.kwargs["options"].step, (1, 2))
            self.assertTrue(m_ens.call_args.kwargs["allow_decline"])
            self.assertFalse(m_ens.call_args.kwargs["ignore_declined_cache"])

            # Direct ElevationNoTtyError raised inside run_priv during apply
            with mock.patch.object(oc_dns, "verify_user_responder", return_value=None):
                self.assertEqual(
                    oc_dns.ensure_route(
                        state, cfg, helper_src, options=opts, runner=_base_runner,
                        elevate_fn=lambda _a, _p: (_ for _ in ()).throw(oc_dns.ElevationNoTtyError("no tty")),
                        allow_decline=True, ignore_declined_cache=True,
                    ),
                    "no-tty",
                )

            # 11. Standalone -IB script execution: loads sibling oc_elevate lazily AND works alone as ~/.local/bin/oc-dns
            spec_out = subprocess.run(
                [
                    sys.executable,
                    "-IB",
                    "-c",
                    (
                        "import importlib.util, sys; "
                        "s=importlib.util.spec_from_file_location('s_dns', 'tools/oc_dns.py'); "
                        "m=importlib.util.module_from_spec(s); sys.modules['s_dns']=m; s.loader.exec_module(m); "
                        "assert m.oc_elevate is None; "
                        "assert m._require_oc_elevate().PKEXEC_BIN == '/usr/bin/pkexec'"
                    ),
                ],
                cwd=str(Path(oc_dns.__file__).resolve().parents[1]),
                capture_output=True,
                check=False,
            )
            self.assertEqual(spec_out.returncode, 0, spec_out.stderr.decode("utf-8", "replace"))
            standalone_dir = root / "standalone_bin"
            standalone_dir.mkdir(mode=0o700)
            standalone_copy = standalone_dir / "oc-dns"
            standalone_copy.write_bytes(Path(oc_dns.__file__).read_bytes())
            standalone_copy.chmod(0o755)
            solo_out = subprocess.run(
                [
                    sys.executable, "-IB", str(standalone_copy), "unknown",
                    "--home", str(home), "--sandbox-home", str(sb), "--state-dir", str(state),
                ],
                capture_output=True,
                check=False,
            )
            self.assertEqual(solo_out.returncode, 1)
            self.assertIn(b"unknown subcommand", solo_out.stderr)
            with mock.patch.object(oc_dns, "oc_elevate", None):
                self.assertIs(oc_dns._require_oc_elevate().__name__, "_oc_elevate_sibling")
            with mock.patch.object(oc_dns, "oc_elevate", None), mock.patch.object(oc_dns, "__file__", str(standalone_copy)):
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._require_oc_elevate()
                bad_sib = standalone_dir / "oc_elevate.py"
                bad_sib.write_text("# bad\n", encoding="utf-8")
                bad_sib.chmod(0o666)
                with self.assertRaises(oc_dns.RouteTransactionError):
                    oc_dns._require_oc_elevate()
                bad_sib.chmod(0o600)
                with mock.patch("importlib.util.spec_from_file_location", return_value=None):
                    with self.assertRaises(oc_dns.RouteTransactionError):
                        oc_dns._require_oc_elevate()


class TestOcElevateAndLaunchMessages(unittest.TestCase):
    """Full statement/branch coverage of tools/oc_elevate.py, scenarios (a)-(g) text checks, and static/runtime elevation audit."""

    @staticmethod
    def _sample_notice(
        *,
        timeout_seconds: int = oc_elevate.ELEVATED_TIMEOUT_SECONDS,
        step_index: int | None = None,
        step_total: int | None = None,
    ) -> oc_elevate.ElevationNotice:
        return oc_elevate.ElevationNotice(
            headline="Your password is needed: names for your sandboxes",
            purpose="With this, your browser finds a sandbox by its name.",
            reason="It needs administrator rights because it changes the network settings of this computer:",
            artifacts=("/etc/NetworkManager/conf.d/50-oc-sandbox-dns.conf",),
            decline_effect="Without it, everything else works.",
            timeout_seconds=timeout_seconds,
            step_index=step_index,
            step_total=step_total,
        )

    def test_notice_validation_sanitize_prog_step_and_format_window_vs_sudo_terminal(self) -> None:
        self.assertEqual(oc_elevate.sanitize_prog("./oc-sandbox"), "./oc-sandbox")
        self.assertEqual(oc_elevate.sanitize_prog("/my dir/oc-sandbox"), "'/my dir/oc-sandbox'")
        for bad_prog in (None, "", "-bad", "oc\x1b[31m", "oc\nsandbox", "oc\x9b31m", 123):
            self.assertEqual(oc_elevate.sanitize_prog(bad_prog), "oc-sandbox")  # type: ignore[arg-type]

        self.assertEqual(oc_elevate.parse_step_arg(None), (None, None))
        self.assertEqual(oc_elevate.parse_step_arg("1/2"), (1, 2))
        self.assertEqual(oc_elevate.parse_step_arg("2/2"), (2, 2))
        for bad_step in ("", "0/2", "3/2", "1/0", "a/b"):
            with self.assertRaises(oc_elevate.ElevationError):
                oc_elevate.parse_step_arg(bad_step)

        # format_step_headline covers single/multi-step initial & update headlines (never "needed once")
        self.assertEqual(
            oc_elevate.format_step_headline("names for your sandboxes"),
            "Your password is needed: names for your sandboxes",
        )
        self.assertEqual(
            oc_elevate.format_step_headline("names for your sandboxes", is_update=True),
            "Your password is needed again, because the files have changed: names for your sandboxes",
        )
        self.assertEqual(
            oc_elevate.format_step_headline("names for your sandboxes", step=(1, 2)),
            "Step 1 of 2 needs your password: names for your sandboxes",
        )
        self.assertEqual(
            oc_elevate.format_step_headline("permission for the sandbox browser", step=(2, 2)),
            "Step 2 of 2 needs your password: permission for the sandbox browser",
        )
        self.assertEqual(
            oc_elevate.format_step_headline("permission for the sandbox browser", is_update=True, step=(2, 2)),
            "Step 2 of 2 needs your password again, because the files have changed: permission for the sandbox browser",
        )

        # Graphical pkexec window text vs sudo terminal text + custom timeout
        n_two_1 = self._sample_notice(step_index=1, step_total=2)
        rendered_gui = oc_elevate.format_notice(n_two_1, graphical=True)
        self.assertTrue(rendered_gui.startswith("Your password is needed: names for your sandboxes\n"))
        self.assertIn("A password window of your system opens next. It can be hidden behind other windows and closes after 2 minutes.", rendered_gui)

        n_two_2 = self._sample_notice(timeout_seconds=90, step_index=2, step_total=2)
        rendered_sudo = oc_elevate.format_notice(n_two_2, graphical=False)
        self.assertIn("Your administrator password will be asked here in this terminal (closes after 90 seconds).", rendered_sudo)

        # Validation errors
        base = {
            "headline": "H",
            "purpose": "P",
            "reason": "R",
            "artifacts": ("/etc/a",),
            "decline_effect": "D",
            "timeout_seconds": 120,
        }
        for key in ("headline", "purpose", "reason", "decline_effect"):
            for bad in ("", "  ", 123):
                kw = dict(base)
                kw[key] = bad
                with self.assertRaises(oc_elevate.ElevationError):
                    oc_elevate.ElevationNotice(**kw)  # type: ignore[arg-type]
        for bad_art in ((), ["/etc/a"], ("",), (123,)):
            kw = dict(base)
            kw["artifacts"] = bad_art
            with self.assertRaises(oc_elevate.ElevationError):
                oc_elevate.ElevationNotice(**kw)  # type: ignore[arg-type]
        for bad_to in (0, 301, True, "120"):
            kw = dict(base)
            kw["timeout_seconds"] = bad_to
            with self.assertRaises(oc_elevate.ElevationError):
                oc_elevate.ElevationNotice(**kw)  # type: ignore[arg-type]
        for bad_st in ((1, None), (None, 2), (0, 2), (3, 2), (True, 2)):
            kw = dict(base)
            kw["step_index"], kw["step_total"] = bad_st
            with self.assertRaises(oc_elevate.ElevationError):
                oc_elevate.ElevationNotice(**kw)  # type: ignore[arg-type]
        with self.assertRaises(oc_elevate.ElevationError):
            oc_elevate.format_notice("not-a-notice")  # type: ignore[arg-type]

    def test_pty_prompt_tcflush_eof_no_tty_and_sudo_terminal_waiting(self) -> None:
        import pty
        import termios

        notice = self._sample_notice()
        # Real PTY: pre-buffered 'y\n' typeahead flushed by tcflush before reading 'n\n'
        master_fd, slave_fd = pty.openpty()
        try:
            slave_path = os.ttyname(slave_fd)
            os.write(master_fd, b"y\n")
            buf = io.StringIO()
            res: list[str] = []

            def _worker() -> None:
                res.append(oc_elevate.prompt_elevation_decision(notice, tty_path=slave_path, stream=buf))

            th = threading.Thread(target=_worker)
            th.start()
            seen = b""
            while b"[Y/n] " not in seen:
                seen += os.read(master_fd, 256)
            os.write(master_fd, b"n\n")
            th.join(timeout=5.0)
            self.assertEqual(res, ["declined"])
        finally:
            os.close(slave_fd)
            os.close(master_fd)

        # Empty Enter accepts default [Y/n]
        master_fd, slave_fd = pty.openpty()
        try:
            slave_path = os.ttyname(slave_fd)
            res = []
            th = threading.Thread(
                target=lambda: res.append(oc_elevate.prompt_elevation_decision(notice, tty_path=slave_path, stream=io.StringIO()))
            )
            th.start()
            seen = b""
            while b"[Y/n] " not in seen:
                seen += os.read(master_fd, 256)
            os.write(master_fd, b"\n")
            th.join(timeout=5.0)
            self.assertEqual(res, ["approved"])
        finally:
            os.close(slave_fd)
            os.close(master_fd)

        with tempfile.TemporaryDirectory() as td:
            # Empty file -> EOF -> no_tty (distinct from declined!)
            eof_file = Path(td) / "eof_tty"
            eof_file.write_bytes(b"")
            err = io.StringIO()
            with mock.patch("os.write", return_value=1):
                self.assertEqual(oc_elevate.prompt_elevation_decision(notice, tty_path=str(eof_file), stream=err), "no_tty")
            self.assertIn(oc_elevate._EOF_TEXT, err.getvalue())

            # Partial bytes + EOF -> line
            short_f = Path(td) / "short_tty"
            short_f.write_bytes(b"y")
            with mock.patch("os.write", return_value=1):
                self.assertEqual(oc_elevate._read_tty_line(str(short_f), "p> "), ("line", "y"))

            # Max-length input without newline -> bounded line
            long_f = Path(td) / "long_tty"
            long_f.write_bytes(b"x" * (oc_elevate._MAX_TTY_LINE + 5))
            with mock.patch("os.write", return_value=1):
                self.assertEqual(oc_elevate._read_tty_line(str(long_f), "p> "), ("line", "x" * oc_elevate._MAX_TTY_LINE))

            # Missing TTY -> no_tty with message
            err2 = io.StringIO()
            self.assertEqual(
                oc_elevate.prompt_elevation_decision(notice, tty_path=str(Path(td) / "absent"), stream=err2),
                "no_tty",
            )
            self.assertIn(oc_elevate._NO_TTY_TEXT, err2.getvalue())

            # termios.error swallowed cleanly
            fake_tty = Path(td) / "fake_tty"
            fake_tty.write_bytes(b"yes\n")
            with mock.patch("termios.tcflush", side_effect=termios.error("not tty")), mock.patch("os.write", return_value=1):
                self.assertEqual(oc_elevate._read_tty_line(str(fake_tty), "p> "), ("line", "yes\n"))

        # request_elevation_consent approved & declined & graphical=False explicit
        dec_ok, grant = oc_elevate.request_elevation_consent(notice, graphical=False, stream=io.StringIO(), input_fn=lambda _: "yes")
        self.assertEqual(dec_ok, "approved")
        self.assertEqual(grant, oc_elevate.ConsentGrant(notice=notice, graphical=False))
        dec_no, no_grant = oc_elevate.request_elevation_consent(notice, stream=io.StringIO(), input_fn=lambda _: "n")
        self.assertEqual((dec_no, no_grant), ("declined", None))

    def test_run_elevated_outcomes_sudo_fallback_and_semodule_cli(self) -> None:
        notice = self._sample_notice()
        with self.assertRaises(oc_elevate.ElevationError):
            oc_elevate.run_elevated(["/bin/true"], "bad")  # type: ignore[arg-type]
        for bad_argv in ([], [""], [123]):
            with self.assertRaises(oc_elevate.ElevationError):
                oc_elevate.run_elevated(bad_argv, notice)  # type: ignore[arg-type]
        for bad_el in ([], [""], [123]):
            with self.assertRaises(oc_elevate.ElevationError):
                oc_elevate.run_elevated(["/bin/true"], notice, elevator=bad_el)  # type: ignore[arg-type]
        other = self._sample_notice(timeout_seconds=60)
        with self.assertRaises(oc_elevate.ElevationError):
            oc_elevate.run_elevated(["/bin/true"], notice, consent=oc_elevate.ConsentGrant(notice=other), stream=io.StringIO())
        with self.assertRaises(oc_elevate.ElevationError):
            oc_elevate.run_elevated(["/bin/true"], notice, consent="bad", stream=io.StringIO())  # type: ignore[arg-type]

        # select_elevators & uses_graphical_prompt & find_semodule
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pk = root / "pkexec"
            su = root / "sudo"
            self.assertEqual(oc_elevate.select_elevators(pkexec_bin=str(pk), sudo_bin=str(su)), [[str(su)]])
            self.assertFalse(oc_elevate.uses_graphical_prompt(pkexec_bin=str(pk), sudo_bin=str(su)))

            # General P3-1: existing non-executable pkexec MUST NOT silently switch to sudo;
            # it stays on pkexec and maps to no_agent (rc=12: "no password window could be shown").
            su.write_text("#!/bin/sh\n", encoding="utf-8")
            su.chmod(0o755)
            pk.write_text("#!/bin/sh\n", encoding="utf-8")
            pk.chmod(0o644)
            self.assertEqual(oc_elevate.select_elevators(pkexec_bin=str(pk), sudo_bin=str(su)), [[str(pk)]])
            self.assertTrue(oc_elevate.uses_graphical_prompt(pkexec_bin=str(pk), sudo_bin=str(su)))
            nonexec_calls: list[list[str]] = []
            res_nonexec = oc_elevate.run_elevated(
                ["/bin/true"],
                notice,
                runner=lambda a, **k: (nonexec_calls.append(a) or _cp()),  # type: ignore[func-returns-value]
                stream=io.StringIO(),
                input_fn=lambda _: "y",
                pkexec_bin=str(pk),
                sudo_bin=str(su),
            )
            self.assertEqual((res_nonexec.outcome, res_nonexec.returncode, nonexec_calls), ("no_agent", 12, []))

            # Executable pkexec with non-executable sudo vs executable sudo
            pk.chmod(0o755)
            su.chmod(0o644)
            self.assertEqual(oc_elevate.select_elevators(pkexec_bin=str(pk), sudo_bin=str(su)), [[str(pk)]])
            self.assertTrue(oc_elevate.uses_graphical_prompt(pkexec_bin=str(pk), sudo_bin=str(su)))
            su.chmod(0o755)
            self.assertEqual(oc_elevate.select_elevators(pkexec_bin=str(pk), sudo_bin=str(su)), [[str(pk)], [str(su)]])

            # PermissionError raised by runner: pkexec -> no_agent (12), sudo -> failed (126)
            res_pk_perm = oc_elevate.run_elevated(
                ["/bin/true"],
                notice,
                runner=lambda a, **k: (_ for _ in ()).throw(PermissionError("denied")),
                stream=io.StringIO(),
                input_fn=lambda _: "y",
                pkexec_bin=str(pk),
                sudo_bin=str(su),
            )
            self.assertEqual((res_pk_perm.outcome, res_pk_perm.returncode), ("no_agent", 12))
            res_su_perm = oc_elevate.run_elevated(
                ["/bin/true"],
                notice,
                runner=lambda a, **k: (_ for _ in ()).throw(PermissionError("denied")),
                stream=io.StringIO(),
                input_fn=lambda _: "y",
                elevator=[str(su)],
                pkexec_bin=str(pk),
                sudo_bin=str(su),
            )
            self.assertEqual((res_su_perm.outcome, res_su_perm.returncode), ("failed", 126))

            d1, d2 = root / "d1", root / "d2"
            d1.mkdir()
            d2.mkdir()
            (d1 / "semodule").write_text("#!/bin/sh\n", encoding="utf-8")
            (d1 / "semodule").chmod(0o644)
            with self.assertRaises(FileNotFoundError):
                oc_elevate.find_semodule(search_dirs=(str(d1), str(d2)))
            sem = d2 / "semodule"
            sem.write_text("#!/bin/sh\n", encoding="utf-8")
            sem.chmod(0o755)
            self.assertEqual(oc_elevate.find_semodule(search_dirs=(str(d1), str(d2))), str(sem))

            # run_elevated declined, no_tty, timed_out, pkexec 126, pkexec 127 (no sudo fallback), ENOENT->sudo fallback, capture_output=False
            called: list[list[str]] = []
            res_dec = oc_elevate.run_elevated(
                ["/bin/true"], notice, runner=lambda a, **k: (called.append(a) or _cp()),  # type: ignore[func-returns-value]
                stream=io.StringIO(), input_fn=lambda _: "n", elevator=[oc_elevate.PKEXEC_BIN],
            )
            self.assertEqual((res_dec.outcome, res_dec.returncode, called), ("declined", 10, []))

            def _eof(_p: str) -> str:
                raise EOFError

            res_nt = oc_elevate.run_elevated(
                ["/bin/true"], notice, runner=lambda a, **k: (called.append(a) or _cp()),  # type: ignore[func-returns-value]
                stream=io.StringIO(), input_fn=_eof, elevator=[oc_elevate.PKEXEC_BIN],
            )
            self.assertEqual((res_nt.outcome, res_nt.returncode, called), ("no_tty", 11, []))

            # Custom waiting timeout phrase on both graphical (pkexec) and terminal (sudo) paths
            buf_gui = io.StringIO()
            res_g = oc_elevate.run_elevated(
                ["/bin/true"], other, stdin_bytes=b"x", runner=lambda a, **k: _cp(stdout=b"o", stderr=b"e"),
                stream=buf_gui, input_fn=lambda _: "y", elevator=[oc_elevate.PKEXEC_BIN],
            )
            self.assertEqual(res_g, oc_elevate.ElevationResult("ok", 0, b"o", b"e"))
            self.assertIn("Waiting for the password window (up to 60 seconds)...", buf_gui.getvalue())

            buf_sudo = io.StringIO()
            res_s = oc_elevate.run_elevated(
                ["/bin/true"], other, capture_output=False,
                runner=lambda a, **k: subprocess.CompletedProcess(a, 0, None, None),  # type: ignore[arg-type]
                stream=buf_sudo, input_fn=lambda _: "y", elevator=[oc_elevate.SUDO_BIN],
            )
            self.assertEqual(res_s, oc_elevate.ElevationResult("ok", 0, b"", b""))
            self.assertIn("Waiting for administrator authentication in this terminal (up to 60 seconds)...", buf_sudo.getvalue())
            self.assertIn("Continue to the password prompt now? [Y/n] ", oc_elevate._TERMINAL_PROMPT_TEXT)

            # Default 120s waiting text + default stream=None -> sys.stderr
            fake_err = io.StringIO()
            with mock.patch.object(sys, "stderr", fake_err):
                oc_elevate.run_elevated(
                    ["/bin/true"], notice, runner=lambda a, **k: _cp(), input_fn=lambda _: "y", elevator=[oc_elevate.SUDO_BIN],
                )
            self.assertIn(oc_elevate._TERMINAL_WAITING_TEXT, fake_err.getvalue())

            # pkexec 126 -> declined, pkexec 127 -> failed (NO sudo fallback), FileNotFoundError -> sudo fallback, TimeoutExpired -> timed_out
            _, grant = oc_elevate.request_elevation_consent(notice, stream=io.StringIO(), input_fn=lambda _: "y")
            assert grant is not None
            with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_elevate.PKEXEC_BIN], [oc_elevate.SUDO_BIN]]):
                seen_bins: list[str] = []
                r126 = oc_elevate.run_elevated(
                    ["/bin/true"], notice, runner=lambda a, **k: (seen_bins.append(a[0]) or _cp(rc=126)),  # type: ignore[func-returns-value]
                    stream=io.StringIO(), consent=grant,
                )
                self.assertEqual((r126.outcome, seen_bins), ("declined", [oc_elevate.PKEXEC_BIN]))
                seen_bins.clear()
                # pkexec 127: distinguishes no authentication agent (rc=12) vs auth failed (rc=13), NEVER falls back to sudo
                r127_agent = oc_elevate.run_elevated(
                    ["/bin/true"], notice,
                    runner=lambda a, **k: (seen_bins.append(a[0]) or _cp(stderr=b"No authentication agent found\n", rc=127)),  # type: ignore[func-returns-value]
                    stream=io.StringIO(), consent=grant,
                )
                self.assertEqual((r127_agent.outcome, r127_agent.returncode, seen_bins), ("no_agent", 12, [oc_elevate.PKEXEC_BIN]))
                seen_bins.clear()
                r127_auth = oc_elevate.run_elevated(
                    ["/bin/true"], notice,
                    runner=lambda a, **k: (seen_bins.append(a[0]) or _cp(stderr=b"Not authorized\n", rc=127)),  # type: ignore[func-returns-value]
                    stream=io.StringIO(), consent=grant,
                )
                self.assertEqual((r127_auth.outcome, r127_auth.returncode, seen_bins), ("auth_failed", 13, [oc_elevate.PKEXEC_BIN]))
                seen_bins.clear()

                # sudo rc=1 with auth failure -> auth_failed (rc=13); sudo rc=1 with other command error -> failed (rc=1)
                r_sudo_auth = oc_elevate.run_elevated(
                    ["/bin/true"], notice,
                    runner=lambda a, **k: _cp(stderr=b"Sorry, try again.\nsudo: 3 incorrect password attempts\n", rc=1),
                    stream=io.StringIO(), elevator=[oc_elevate.SUDO_BIN], consent=grant,
                )
                self.assertEqual((r_sudo_auth.outcome, r_sudo_auth.returncode), ("auth_failed", 13))
                r_sudo_cmd = oc_elevate.run_elevated(
                    ["/bin/true"], notice,
                    runner=lambda a, **k: _cp(stderr=b"semodule: failed to load\n", rc=1),
                    stream=io.StringIO(), elevator=[oc_elevate.SUDO_BIN], consent=grant,
                )
                self.assertEqual((r_sudo_cmd.outcome, r_sudo_cmd.returncode), ("failed", 1))

                def _fnf_fb(a: list[str], **k: object) -> subprocess.CompletedProcess[bytes]:
                    del k
                    seen_bins.append(a[0])
                    if a[0] == oc_elevate.PKEXEC_BIN:
                        raise FileNotFoundError("no pkexec")
                    return _cp(rc=0)

                rfb = oc_elevate.run_elevated(["/bin/true"], notice, runner=_fnf_fb, stream=io.StringIO(), consent=grant)
                self.assertEqual((rfb.outcome, seen_bins), ("ok", [oc_elevate.PKEXEC_BIN, oc_elevate.SUDO_BIN]))

            rfnf = oc_elevate.run_elevated(
                ["/bin/true"], notice, runner=lambda a, **k: (_ for _ in ()).throw(FileNotFoundError("gone")),
                stream=io.StringIO(), elevator=[oc_elevate.PKEXEC_BIN], consent=grant,
            )
            self.assertEqual((rfnf.outcome, rfnf.returncode), ("failed", 127))
            rto = oc_elevate.run_elevated(
                ["/bin/true"], notice, runner=lambda a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired(a, 120)),
                stream=io.StringIO(), elevator=[oc_elevate.PKEXEC_BIN], consent=grant,
            )
            self.assertEqual((rto.outcome, rto.returncode), ("timed_out", 124))

            # CLI subcommands: semodule-install (--prog, --step, --update), semodule-list, semodule-remove + validation errors + __main__
            cil = root / "oc_chromium.cil"
            cil.write_text("(block oc_chromium)\n", encoding="utf-8")
            self.assertEqual(oc_elevate.main([], stream=io.StringIO()), 2)
            for bad_cli in (
                ["bogus"],
                ["semodule-install"],
                ["semodule-install", "--prog"],
                ["semodule-install", "--step"],
                ["semodule-install", "--unknown", str(cil)],
                ["semodule-install", "rel.cil"],
                ["semodule-install", "/tmp/bad.txt"],
                ["semodule-install", "/tmp/a\n.cil"],
                ["semodule-install", "/tmp/a\x1b[31m.cil"],
                ["semodule-install", "/tmp/a\x9b.cil"],
                ["semodule-install", "/tmp/a\x00.cil"],
                ["semodule-install", "/tmp/a\x7f.cil"],
                ["semodule-install", "/tmp/../a.cil"],
                ["semodule-install", "/tmp/./a.cil"],
                ["semodule-install", "/tmp/.."],
                ["semodule-install", "/tmp/other.cil"],
                ["semodule-install", "/tmp/bad;dir/oc_chromium.cil"],
                ["semodule-install", "/tmp/bad$dir/oc_chromium.cil"],
                ["semodule-list", "extra"],
                ["semodule-list", "--update"],
                ["semodule-remove", "extra"],
                ["semodule-remove", "--step", "1/2"],
            ):
                self.assertEqual(oc_elevate.main(bad_cli, stream=io.StringIO(), search_dirs=(str(d2),)), 2, f"failed on {bad_cli}")
            self.assertEqual(oc_elevate.main(["semodule-list"], stream=io.StringIO(), search_dirs=(str(d1),)), 2)

            cli_seen: list[list[str]] = []

            def _cli_runner(a: list[str], **k: object) -> subprocess.CompletedProcess[bytes]:
                del k
                cli_seen.append(a)
                return _cp(stdout=b"400 oc_chromium cil\n", rc=0) if "-lfull" in a else _cp(rc=0)

            with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_elevate.PKEXEC_BIN]]):
                err_inst = io.StringIO()
                self.assertEqual(
                    oc_elevate.main(
                        [
                            "semodule-install", "--prog", "./oc-sandbox", "--step", "2/2", "--update",
                            str(cil),
                            "/usr/share/udica/templates/base_container.cil",
                            "/usr/share/udica/templates/net_container.cil",
                        ],
                        runner=_cli_runner, stream=err_inst, input_fn=lambda _: "y", search_dirs=(str(d2),),
                    ),
                    0,
                )
                self.assertEqual(
                    cli_seen[-1][-3:],
                    [
                        str(cil),
                        "/usr/share/udica/templates/base_container.cil",
                        "/usr/share/udica/templates/net_container.cil",
                    ],
                )
                self.assertIn("Step 2 of 2 needs your password again, because the files have changed: permission for the sandbox browser", err_inst.getvalue())
                self.assertIn("open a window on your desktop", err_inst.getvalue())
                self.assertIn("FIDO security key", err_inst.getvalue())
                self.assertIn("The rule is only for the browser container; the container with the agent does not get it.", err_inst.getvalue())
                self.assertIn("Changes: SELinux module oc_chromium (priority 400, type oc_chromium.process, container-local dac_override):", err_inst.getvalue())

                out_b = io.BytesIO()
                self.assertEqual(
                    oc_elevate.main(
                        ["semodule-list", "--prog", "./oc-sandbox"],
                        runner=_cli_runner, stream=io.StringIO(), input_fn=lambda _: "y",
                        search_dirs=(str(d2),), stdout_buffer=out_b,
                    ),
                    0,
                )
                self.assertEqual(out_b.getvalue(), b"400 oc_chromium cil\n")

                self.assertEqual(
                    oc_elevate.main(
                        ["semodule-remove", "--prog", "./oc-sandbox"],
                        runner=_cli_runner, stream=io.StringIO(), input_fn=lambda _: "y", search_dirs=(str(d2),),
                    ),
                    0,
                )
                err_f = io.StringIO()
                self.assertEqual(
                    oc_elevate.main(
                        ["semodule-remove"],
                        runner=lambda a, **k: _cp(stderr=b"semodule \x1b[31merr\x1b[0m\xc2\x9b!\n", rc=1),
                        stream=err_f, input_fn=lambda _: "y", search_dirs=(str(d2),),
                    ),
                    1,
                )
                self.assertIn("semodule \\x1b[31merr\\x1b[0m\\x9b!", err_f.getvalue())
                self.assertNotIn("\x1b", err_f.getvalue())
                self.assertNotIn("\x9b", err_f.getvalue())

                # Security P3-1: plain semodule failure whose raw exit code matches any sentinel (10/11/12/13/124)
                # MUST remap to FAILED_EXIT_CODE (1), and empty stderr on failed skips write cleanly.
                for colliding_rc in (10, 11, 12, 13, 124):
                    self.assertEqual(
                        oc_elevate.main(
                            ["semodule-remove"],
                            runner=lambda a, _rc=colliding_rc, **k: _cp(stderr=b"", rc=_rc),
                            stream=io.StringIO(), input_fn=lambda _: "y", search_dirs=(str(d2),),
                        ),
                        oc_elevate.FAILED_EXIT_CODE,
                        f"raw semodule rc={colliding_rc} must not collide with sentinel exit codes",
                    )

                # Sentinel outcomes (e.g. pkexec 126/127) preserve their sentinel exit code and do not dump raw stderr.
                err_sent = io.StringIO()
                self.assertEqual(
                    oc_elevate.main(
                        ["semodule-remove"],
                        runner=lambda a, **k: _cp(stderr=b"RAW_PKEXEC_SECRET\x1b[31m\n", rc=127),
                        stream=err_sent, input_fn=lambda _: "y", search_dirs=(str(d2),),
                    ),
                    oc_elevate.AUTH_FAILED_EXIT_CODE,
                )
                self.assertNotIn("RAW_PKEXEC_SECRET", err_sent.getvalue())

                # User declining the CLI confirmation returns DECLINED_EXIT_CODE (10) without invoking semodule.
                err_decl = io.StringIO()
                self.assertEqual(
                    oc_elevate.main(
                        ["semodule-install", "--prog", "./oc-sandbox", str(cil)],
                        runner=lambda a, **k: self.fail("must not run semodule when declined"),
                        stream=err_decl, input_fn=lambda _: "n", search_dirs=(str(d2),),
                    ),
                    oc_elevate.DECLINED_EXIT_CODE,
                )
                self.assertIn("Your password is needed: permission for the sandbox browser", err_decl.getvalue())

                # Direct _run_semodule_cli default sys.stdout.buffer / sys.stderr fallback
                fake_out, fake_err2 = io.BytesIO(), io.StringIO()
                with mock.patch.object(sys, "stdout", mock.Mock(buffer=fake_out)), mock.patch.object(sys, "stderr", fake_err2):
                    self.assertEqual(
                        oc_elevate._run_semodule_cli("semodule-list", [], runner=_cli_runner, input_fn=lambda _: "y", search_dirs=(str(d2),)),
                        0,
                    )
                    self.assertEqual(fake_out.getvalue(), b"400 oc_chromium cil\n")
                    self.assertEqual(
                        oc_elevate._run_semodule_cli(
                            "semodule-remove", [], runner=lambda a, **k: _cp(stderr=b"err2\n", rc=1),
                            input_fn=lambda _: "y", search_dirs=(str(d2),),
                        ),
                        1,
                    )
                    self.assertIn("err2", fake_err2.getvalue())

        # __main__ entrypoint
        fake_e = io.StringIO()
        with mock.patch.object(sys, "argv", ["oc_elevate.py"]), mock.patch.object(sys, "stderr", fake_e):
            with self.assertRaises(SystemExit) as cm:
                runpy.run_module("tools.oc_elevate", run_name="__main__")
        self.assertEqual(cm.exception.code, 2)

    def test_exact_texts_for_all_scenarios_a_through_h(self) -> None:
        rpaths = oc_dns.RoutePaths()
        # (a) First start (2 steps: DNS 1 of 2 + SELinux 2 of 2, pkexec window, real instance name)
        dns_notice = oc_dns._apply_route_notice(
            rpaths, is_update=False, prog="./oc-sandbox", step=(1, 2), instance="default"
        )
        dns_text = oc_elevate.format_notice(dns_notice, graphical=True)
        self.assertEqual(
            dns_text,
            "Step 1 of 2 needs your password: names for your sandboxes\n"
            "  With this, your browser finds a sandbox by its name, for example default.oc-sandbox.internal.\n"
            "  Once set up, this question comes back only when these files change.\n"
            "  It needs administrator rights because it changes the network settings of this computer:\n"
            "    /etc/NetworkManager/conf.d/50-oc-sandbox-dns.conf\n"
            "    /usr/local/bin/oc-sandbox-dns-route\n"
            "    /etc/systemd/system/oc-sandbox-dns-route.service\n"
            "  A password window of your system opens next. It can be hidden behind other windows and closes after 2 minutes.\n"
            "  Without it, everything else works. You then use http://127.0.0.1:<port>. If you say no, later starts do not ask again; set it up later with: ./oc-sandbox dns setup\n",
        )
        # Named instance substitutes its real hostname, and invalid instance falls back safely to default.
        work_text = oc_elevate.format_notice(
            oc_dns._apply_route_notice(rpaths, is_update=False, prog="./oc-sandbox", instance="work"), graphical=True
        )
        self.assertIn("Your password is needed: names for your sandboxes\n", work_text)
        self.assertIn("for example work.oc-sandbox.internal.", work_text)
        self.assertEqual(oc_dns._sanitize_instance("BAD\nNAME"), "default")

        sel_notice = oc_elevate._semodule_install_notice(
            (
                "/state/policy/oc_chromium.cil",
                "/usr/share/udica/templates/base_container.cil",
                "/usr/share/udica/templates/net_container.cil",
            ),
            prog="./oc-sandbox",
            is_update=False,
            step=(2, 2),
        )
        sel_text = oc_elevate.format_notice(sel_notice, graphical=True)
        self.assertEqual(
            sel_text,
            "Step 2 of 2 needs your password: permission for the sandbox browser\n"
            "  The browser runs in its own container and needs to open a window on your desktop.\n"
            "  SELinux, the access control of this computer, blocks that until a rule allows it.\n"
            "  The rule is only for the browser container; the container with the agent does not get it.\n"
            "  It also allows the browser container to use a plugged-in FIDO security key when you pass one.\n"
            "  Once allowed, this question comes back only when the rule changes.\n"
            "  Changes: SELinux module oc_chromium (priority 400, type oc_chromium.process, container-local dac_override):\n"
            "    /state/policy/oc_chromium.cil\n"
            "    /usr/share/udica/templates/base_container.cil\n"
            "    /usr/share/udica/templates/net_container.cil\n"
            "  A password window of your system opens next. It can be hidden behind other windows and closes after 2 minutes.\n"
            "  If you say no, this launch stops here and nothing is changed. Start again with ./oc-sandbox to be asked again.\n",
        )

        # (b) Second start / update text says "again, because the files have changed"
        upd_text = oc_elevate.format_notice(
            oc_dns._apply_route_notice(rpaths, is_update=True, prog="./oc-sandbox", instance="work"), graphical=False
        )
        self.assertIn("Your password is needed again, because the files have changed: names for your sandboxes", upd_text)
        self.assertIn("for example work.oc-sandbox.internal.", upd_text)
        self.assertIn("Your administrator password will be asked here in this terminal (closes after 2 minutes).", upd_text)

        # (c)/(d)/(e)/(f)/(h) runtime outcomes & exact prompt/waiting/no-tty/eof texts
        self.assertEqual(oc_elevate._WINDOW_PROMPT_TEXT, "Open the password window now? [Y/n] ")
        self.assertEqual(oc_elevate._WINDOW_WAITING_TEXT, "Waiting for the password window (up to 2 minutes)...")
        self.assertEqual(oc_elevate._TERMINAL_PROMPT_TEXT, "Continue to the password prompt now? [Y/n] ")
        self.assertEqual(oc_elevate._NO_TTY_TEXT, "No interactive terminal is available to confirm this administrator step; skipping.")
        self.assertEqual(oc_elevate._EOF_TEXT, "Input ended before this administrator step was confirmed; skipping.")
        self.assertEqual(oc_elevate.NO_AGENT_EXIT_CODE, 12)
        self.assertEqual(oc_elevate.AUTH_FAILED_EXIT_CODE, 13)

    def test_every_elevated_call_prints_explanation_before_spawning_and_repo_static_audit(self) -> None:
        import ast
        import re

        repo_root = Path(__file__).resolve().parent.parent
        # 1. Runtime audit: every elevated operation (DNS apply/reactivate/teardown + SELinux install/list/remove)
        #    MUST write its explanation to stderr BEFORE runner is invoked!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sem = root / "semodule"
            sem.write_text("#!/bin/sh\n", encoding="utf-8")
            sem.chmod(0o755)
            cil = root / "oc_chromium.cil"
            cil.write_text("(block oc_chromium)\n", encoding="utf-8")

            for subcmd_args in (
                ["semodule-install", str(cil)],
                ["semodule-list"],
                ["semodule-remove"],
            ):
                stream = io.StringIO()
                seen_before_spawn: list[str] = []

                def _audit_runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
                    del argv, kwargs
                    seen_before_spawn.append(stream.getvalue())
                    return _cp(rc=0)

                with mock.patch.object(oc_elevate, "select_elevators", return_value=[[oc_elevate.PKEXEC_BIN]]):
                    rc = oc_elevate.main(
                        subcmd_args, runner=_audit_runner, stream=stream, input_fn=lambda _: "y", search_dirs=(str(root),)
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(len(seen_before_spawn), 1)
                self.assertIn("Your password is needed", seen_before_spawn[0])
                self.assertTrue(
                    "It needs administrator rights" in seen_before_spawn[0]
                    or "Changes: SELinux module oc_chromium" in seen_before_spawn[0]
                )

            # Same runtime check for oc_dns._run_elevated_python (apply + teardown) and _run_elevated_cmd (reactivate)
            for action in ("apply", "teardown"):
                stream = io.StringIO()
                seen_dns: list[str] = []
                oc_dns._run_elevated_python(
                    action,
                    {"removals": [{"path": "/etc/systemd/system/oc-sandbox-dns-route.service"}]},
                    runner=lambda a, **k: (seen_dns.append(stream.getvalue()) or _cp(rc=0)),  # type: ignore[func-returns-value]
                    elevator=[oc_dns.PKEXEC_BIN],
                    input_fn=lambda _: "y",
                    stream=stream,
                )
                self.assertEqual(len(seen_dns), 1)
                self.assertIn("Your password is needed", seen_dns[0])

        # 2. Static audit on oc-sandbox: zero direct pkexec/sudo calls and zero unmediated semodule modifications
        #    (explicitly covering pk4w lines 2478, 2491, 3180-3181)
        script = (repo_root / "oc-sandbox").read_text(encoding="utf-8")
        for lineno, raw_line in enumerate(script.splitlines(), 1):
            code = raw_line.split("#", 1)[0]
            if not code.strip() or "sudo ausearch" in code:
                continue
            self.assertNotRegex(
                code,
                r"(^|[^A-Za-z0-9_])(/usr/bin/)?(pkexec|sudo)\b",
                f"oc-sandbox:{lineno} must not invoke pkexec/sudo directly: {raw_line.strip()}",
            )
            if re.search(r"(?<![A-Za-z0-9_-])semodule(?![A-Za-z0-9_-])", code):
                self.assertIn(
                    "semodule -lfull",
                    code,
                    f"oc-sandbox:{lineno} must route semodule through oc_elevate_run: {raw_line.strip()}",
                )

        # 3. Static AST audit across all production .py files outside tools/oc_elevate.py
        skip_dirs = {"tests", "docs", ".git", "__pycache__"}
        allowed_files = {(repo_root / "tools" / "oc_elevate.py").resolve()}
        elev_tokens = ("pkexec", "sudo", "/usr/bin/pkexec", "/usr/bin/sudo", "semodule")
        offenders: list[str] = []
        for py_path in sorted(repo_root.rglob("*.py")):
            if any(part in skip_dirs for part in py_path.parts):
                continue
            if py_path.resolve() in allowed_files:
                continue
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            forbidden_nodes: set[int] = set()
            if py_path.relative_to(repo_root) == Path("tools/dashboard/box.py"):
                for stmt in tree.body:
                    if (
                        isinstance(stmt, ast.Assign)
                        and len(stmt.targets) == 1
                        and isinstance(stmt.targets[0], ast.Name)
                        and stmt.targets[0].id == "_FORBIDDEN_PROGRAMS"
                    ):
                        forbidden_nodes.update(id(n) for n in ast.walk(stmt.value))
            for node in ast.walk(tree):
                if id(node) in forbidden_nodes:
                    continue
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.strip() in elev_tokens:
                    offenders.append(f"{py_path.relative_to(repo_root)}:{node.lineno}: {node.value!r}")
        self.assertEqual(offenders, [], f"Direct elevation binaries outside tools/oc_elevate.py: {offenders}")


if __name__ == "__main__":
    unittest.main()
