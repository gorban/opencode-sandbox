"""Unit and adversarial tests for oc_egress.tls_inspect, oc_egress.relay, and oc_egress.shim."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from oc_egress.config import (
    EgressPolicy,
    HostSnapshot,
    IntranetPermit,
    RelayLimits,
    RouteLookupResult,
    StepAllowlist,
)
from oc_egress.relay import (
    CONNECT_ESTABLISHED_RESPONSE,
    UNIFORM_REFUSAL_RESPONSE,
    ActiveStreamRegistry,
    RelayServer,
    _SubprocessDnsResolver,
    _default_audit_sink,
    _is_redirect_status,
    _parse_dns_reply_line,
    _read_dns_reply_line,
    _read_response_status_chunk,
    default_dns_resolver,
    parse_strict_authority,
    parse_strict_http11_head,
    parse_strict_http_get_target,
    splice_bounded_bidirectional,
)
from oc_egress.shim import LoopbackUdsShim, _splice_pair, sendall_bounded
from oc_egress.tls_inspect import (
    connect_pinned_ip,
    parse_client_hello_sni,
    read_and_validate_client_hello,
    verify_upstream_tls,
)


def _build_sni_ext(names: list[tuple[int, bytes]]) -> bytes:
    entries = b"".join(struct.pack("!BH", ntype, len(raw)) + raw for ntype, raw in names)
    body = struct.pack("!H", len(entries)) + entries
    return struct.pack("!HH", 0x0000, len(body)) + body


def _build_client_hello_handshake(
    sni: str | None = "registry.npmjs.org",
    extra_exts: list[tuple[int, bytes]] | None = None,
    raw_extensions: bytes | None = None,
    include_extensions: bool = True,
    padding_len: int = 0,
) -> bytes:
    body = bytearray()
    body.extend(b"\x03\x03")  # client_version
    body.extend(b"\x11" * 32)  # random
    body.append(0)  # session_id len
    body.extend(struct.pack("!HH", 2, 0x1301))  # cipher suites
    body.extend(b"\x01\x00")  # compression methods
    if include_extensions:
        if raw_extensions is not None:
            exts = raw_extensions
        else:
            ext_parts: list[bytes] = []
            if sni is not None:
                ext_parts.append(_build_sni_ext([(0x00, sni.encode("ascii"))]))
            if padding_len > 0:
                ext_parts.append(struct.pack("!HH", 0x0015, padding_len) + b"\x00" * padding_len)
            for etype, edata in extra_exts or []:
                ext_parts.append(struct.pack("!HH", etype, len(edata)) + edata)
            exts = b"".join(ext_parts)
        body.extend(struct.pack("!H", len(exts)) + exts)
    return b"\x01" + len(body).to_bytes(3, "big") + bytes(body)


def _wrap_tls_records(payload: bytes, chunk_size: int = 16384, version: bytes = b"\x03\x01") -> bytes:
    records = bytearray()
    for i in range(0, len(payload), chunk_size):
        chunk = payload[i : i + chunk_size]
        records.extend(b"\x16" + version + struct.pack("!H", len(chunk)) + chunk)
    return bytes(records)


def _generate_test_cert(tmp: Path, cn: str) -> tuple[Path, Path]:
    cert = tmp / f"{cn}.crt"
    key = tmp / f"{cn}.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            os.fspath(key),
            "-out",
            os.fspath(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            f"/CN={cn}",
            "-addext",
            f"subjectAltName=DNS:{cn}",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class _LoopbackTlsServer:
    """Real TLSv1.2+ loopback server for Phase 1 cert verification, CONNECT echo, and HTTPS upgrade."""

    def __init__(self, cert: Path, key: Path, response_bytes: bytes | None = None) -> None:
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._ctx.load_cert_chain(certfile=os.fspath(cert), keyfile=os.fspath(key))
        self._response_bytes = response_bytes
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(16)
        self._srv.settimeout(0.2)
        self.port = int(self._srv.getsockname()[1])
        self._stop = threading.Event()
        self.received_requests: list[bytes] = []
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                raw, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(raw,), daemon=True).start()

    def _handle(self, raw: socket.socket) -> None:
        try:
            with raw, self._ctx.wrap_socket(raw, server_side=True) as tls:
                tls.settimeout(2.0)
                data = tls.recv(8192)
                if not data:
                    return
                self.received_requests.append(data)
                if self._response_bytes is not None:
                    tls.sendall(self._response_bytes)
                else:
                    tls.sendall(b"ECHO:" + data)
        except OSError:
            return

    def close(self) -> None:
        self._stop.set()
        self._srv.close()
        self._thread.join(timeout=2.0)


def _stub_snapshot(now: float = 100.0) -> HostSnapshot:
    r4 = RouteLookupResult(4, "UNICAST", 0, 0, 254, "192.0.2.1", 2, None)
    r6 = RouteLookupResult(6, "UNICAST", 0, 0, 254, "fe80::1", 2, None)
    return HostSnapshot(
        captured_at=now,
        host_ips=frozenset(),
        host_and_onlink_prefixes=(),
        ipv6_only_nat64=False,
        network_specific_pref64s=(),
        ref_v4_low=r4,
        ref_v4_high=r4,
        ref_v6_low=r6,
        ref_v6_high=r6,
    )


class _AllowRouteChecker:
    def check_route(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> RouteLookupResult | None:
        return RouteLookupResult(
            ip.version,
            "UNICAST",
            0,
            0,
            254,
            "192.0.2.1" if ip.version == 4 else "fe80::1",
            2,
            None,
        )


class TlsInspectTests(unittest.TestCase):
    def test_parse_client_hello_sni_valid_and_adversarial(self) -> None:
        # Valid single-record and large PQ hybrid ClientHello
        hs_pq = _build_client_hello_handshake("Registry.NPMJS.org", padding_len=2500)
        self.assertEqual(parse_client_hello_sni(hs_pq), ("registry.npmjs.org", None))

        # ECH 0xfe0d and 0xfe0e rejected!
        for ech_type in (0xFE0D, 0xFE0E):
            hs_ech = _build_client_hello_handshake("registry.npmjs.org", extra_exts=[(ech_type, b"\x00\x01")])
            self.assertEqual(parse_client_hello_sni(hs_ech), (None, "ech_extension_rejected"))

        # Duplicate TLS extension rejected
        hs_dup = _build_client_hello_handshake("registry.npmjs.org", extra_exts=[(0x0010, b""), (0x0010, b"")])
        self.assertEqual(parse_client_hello_sni(hs_dup), (None, "duplicate_tls_extension"))

        # Missing extensions / missing SNI
        self.assertEqual(
            parse_client_hello_sni(_build_client_hello_handshake(include_extensions=False)),
            (None, "sni_missing"),
        )
        self.assertEqual(parse_client_hello_sni(_build_client_hello_handshake(sni=None)), (None, "sni_missing"))

        # Trailing unparsed bytes rejected
        hs_good = _build_client_hello_handshake("registry.npmjs.org")
        bad_trailing = b"\x01" + (len(hs_good) - 4 + 1).to_bytes(3, "big") + hs_good[4:] + b"\x00"
        self.assertEqual(parse_client_hello_sni(bad_trailing), (None, "client_hello_trailing_bytes"))

        # Bad SNI shapes: empty list, wrong name_type, non-ascii, IP literal, multiple entries
        for raw_ext, expected_err in (
            (struct.pack("!HHH", 0x0000, 2, 0), "sni_invalid_list_length"),
            (_build_sni_ext([(0x01, b"registry.npmjs.org")]), "sni_unsupported_name_type"),
            (_build_sni_ext([(0x00, b"\xff\xfe")]), "sni_non_ascii"),
            (_build_sni_ext([(0x00, b"1.1.1.1")]), "sni_invalid_hostname"),
            (_build_sni_ext([(0x00, b"a.example"), (0x00, b"b.example")]), "sni_multiple_entries"),
        ):
            hs_bad_sni = _build_client_hello_handshake(raw_extensions=raw_ext)
            self.assertEqual(parse_client_hello_sni(hs_bad_sni), (None, expected_err))

        # Truncated / wrong type / length mismatch / TLS 1.0 downgrade / bad cipher suites / bad compression
        self.assertEqual(parse_client_hello_sni(b"\x01\x00"), (None, "client_hello_truncated"))
        self.assertEqual(parse_client_hello_sni(b"\x02" + hs_good[1:]), (None, "not_client_hello"))
        self.assertEqual(parse_client_hello_sni(hs_good + b"\x00"), (None, "handshake_length_mismatch"))
        downgraded = hs_good[:4] + b"\x03\x01" + hs_good[6:]
        self.assertEqual(parse_client_hello_sni(downgraded), (None, "unsupported_client_hello_version"))

        bad_cs = b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 3) + b"\x00\x01\x02" + b"\x01\x00"
        self.assertEqual(parse_client_hello_sni(b"\x01" + len(bad_cs).to_bytes(3, "big") + bad_cs), (None, "invalid_cipher_suites"))
        bad_comp = b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x00"
        self.assertEqual(parse_client_hello_sni(b"\x01" + len(bad_comp).to_bytes(3, "big") + bad_comp), (None, "invalid_compression_methods"))
        # Truncated inside session_id / u16 / u8
        trunc_sid = b"\x03\x03" + b"\x00" * 32 + b"\x05\x01"
        self.assertEqual(parse_client_hello_sni(b"\x01" + len(trunc_sid).to_bytes(3, "big") + trunc_sid), (None, "client_hello_truncated"))
        trunc_u16 = b"\x03\x03" + b"\x00" * 32 + b"\x00\x00"
        self.assertEqual(parse_client_hello_sni(b"\x01" + len(trunc_u16).to_bytes(3, "big") + trunc_u16), (None, "client_hello_truncated"))
        trunc_u8 = b"\x03\x03" + b"\x00" * 32
        self.assertEqual(parse_client_hello_sni(b"\x01" + len(trunc_u8).to_bytes(3, "big") + trunc_u8), (None, "client_hello_truncated"))

    def test_read_and_validate_fragmented_client_hello_and_rejections(self) -> None:
        # Fragmented multi-record PQ hybrid ClientHello succeeds
        hs_pq = _build_client_hello_handshake("registry.npmjs.org", padding_len=2400)
        wire = _wrap_tls_records(hs_pq, chunk_size=500, version=b"\x03\x03")
        s1, s2 = socket.socketpair()
        try:
            s2.sendall(wire)
            raw, err = read_and_validate_client_hello(s1, "registry.npmjs.org", max_bytes=16384, timeout_s=2.0)
            self.assertIsNone(err)
            self.assertEqual(raw, wire)
        finally:
            s1.close()
            s2.close()

        # Fragmented across tiny 2-byte first record so expected_hs_total computes on 2nd record
        hs_small = _build_client_hello_handshake("registry.npmjs.org")
        wire_tiny = _wrap_tls_records(hs_small, chunk_size=2)
        s1, s2 = socket.socketpair()
        try:
            s2.sendall(wire_tiny)
            raw, err = read_and_validate_client_hello(s1, "registry.npmjs.org", max_bytes=16384, timeout_s=2.0)
            self.assertIsNone(err)
            self.assertEqual(raw, wire_tiny)
        finally:
            s1.close()
            s2.close()

        # Pipelined post-ClientHello bytes rejected
        s1, s2 = socket.socketpair()
        try:
            s2.sendall(_wrap_tls_records(hs_small) + b"EXTRA")
            raw, err = read_and_validate_client_hello(s1, "registry.npmjs.org", timeout_s=1.0)
            self.assertIsNone(raw)
            self.assertEqual(err, "pipelined_post_client_hello_bytes")
        finally:
            s1.close()
            s2.close()

        # Mismatched SNI & ECH rejected
        for payload, exp_err in (
            (_wrap_tls_records(_build_client_hello_handshake("evil.example")), "sni_mismatch"),
            (_wrap_tls_records(_build_client_hello_handshake("registry.npmjs.org", extra_exts=[(0xFE0D, b"\x00")])), "ech_extension_rejected"),
            (b"\x17\x03\x03\x00\x02hi", "non_handshake_record"),
            (b"\x16\x03\x00\x00\x02hi", "unsupported_tls_record_version"),
            (b"\x16\x03\x03\x00\x00", "client_hello_malformed"),
            (b"\x16\x03\x03\x00\x04\x02\x00\x00\x00", "not_client_hello"),
            (b"\x16\x03\x03\x00\x05\x01\x00\x00\x00\x99", "client_hello_trailing_bytes"),
            (b"\x16\x03\x03\x00\x04\x01\x01\x00\x00", "client_hello_too_large"),
            (b"\x16\x03\x03\x05\x00", "client_hello_too_large"),
        ):
            s1, s2 = socket.socketpair()
            try:
                s2.sendall(payload)
                raw, err = read_and_validate_client_hello(s1, "registry.npmjs.org", max_bytes=1024, timeout_s=1.0)
                self.assertIsNone(raw)
                self.assertEqual(err, exp_err)
            finally:
                s1.close()
                s2.close()

        # max_bytes < 5, rec_len > max_bytes, EOF, and timeout
        s1, s2 = socket.socketpair()
        try:
            self.assertEqual(read_and_validate_client_hello(s1, "a.example", max_bytes=4, timeout_s=0.1), (None, "client_hello_too_large"))
            self.assertEqual(read_and_validate_client_hello(s1, "a.example", timeout_s=0.02), (None, "client_hello_timeout"))
            self.assertEqual(read_and_validate_client_hello(s1, "a.example", timeout_s=0.0), (None, "client_hello_timeout"))
            s2.close()
            self.assertEqual(read_and_validate_client_hello(s1, "a.example", timeout_s=0.5), (None, "client_hello_truncated"))
        finally:
            s1.close()

    def test_connect_pinned_ip_and_verify_upstream_tls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            cert, key = _generate_test_cert(Path(tmp), "registry.npmjs.org")
            srv = _LoopbackTlsServer(cert, key)
            try:
                # Valid host CA + matching hostname -> OK
                self.assertEqual(
                    verify_upstream_tls(
                        ipaddress.IPv4Address("127.0.0.1"),
                        srv.port,
                        "registry.npmjs.org",
                        timeout_s=2.0,
                        cafile=os.fspath(cert),
                    ),
                    "OK",
                )
                # Mismatched hostname -> TLS_CERT_ERROR
                self.assertEqual(
                    verify_upstream_tls(
                        ipaddress.IPv4Address("127.0.0.1"),
                        srv.port,
                        "other.example",
                        timeout_s=2.0,
                        cafile=os.fspath(cert),
                    ),
                    "TLS_CERT_ERROR",
                )
                # Untrusted self-signed cert (default host CA) -> TLS_CERT_ERROR
                self.assertEqual(
                    verify_upstream_tls(
                        ipaddress.IPv4Address("127.0.0.1"),
                        srv.port,
                        "registry.npmjs.org",
                        timeout_s=2.0,
                    ),
                    "TLS_CERT_ERROR",
                )
                # Non-TLS TCP server closing immediately -> UNREACHABLE
                plain_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                plain_srv.bind(("127.0.0.1", 0))
                plain_srv.listen(1)
                plain_port = int(plain_srv.getsockname()[1])

                def close_peer() -> None:
                    c, _ = plain_srv.accept()
                    c.close()

                t_p = threading.Thread(target=close_peer, daemon=True)
                t_p.start()
                try:
                    res = verify_upstream_tls(
                        ipaddress.IPv4Address("127.0.0.1"),
                        plain_port,
                        "registry.npmjs.org",
                        timeout_s=1.0,
                        cafile=os.fspath(cert),
                    )
                    self.assertIn(res, ("TLS_CERT_ERROR", "UNREACHABLE"))
                finally:
                    t_p.join(timeout=1.0)
                    plain_srv.close()

                # Unreachable port -> UNREACHABLE
                self.assertEqual(
                    verify_upstream_tls(
                        ipaddress.IPv4Address("127.0.0.1"),
                        1,
                        "registry.npmjs.org",
                        timeout_s=0.2,
                    ),
                    "UNREACHABLE",
                )
                # IPv6 IPV6_V6ONLY path exercised cleanly (unreachable port -> None)
                self.assertIsNone(connect_pinned_ip(ipaddress.IPv6Address("::1"), 1, timeout_s=0.2))
                # OSError during wrap/handshake returns UNREACHABLE
                with patch("oc_egress.tls_inspect.ssl.SSLContext.wrap_socket", side_effect=OSError("reset")):
                    self.assertEqual(
                        verify_upstream_tls(
                            ipaddress.IPv4Address("127.0.0.1"),
                            srv.port,
                            "registry.npmjs.org",
                            timeout_s=1.0,
                            cafile=os.fspath(cert),
                        ),
                        "UNREACHABLE",
                    )
            finally:
                srv.close()


class HttpParserAndHelpersTests(unittest.TestCase):
    def test_strict_http11_head_parser_corpus(self) -> None:
        limits = RelayLimits(max_request_line=64, max_header_bytes=256, max_header_count=4, head_timeout_s=0.2, refusal_floor_s=0.0)

        def parse_bytes(raw: bytes) -> object:
            s1, s2 = socket.socketpair()
            try:
                if raw:
                    s2.sendall(raw)
                s2.close()
                return parse_strict_http11_head(s1, limits)
            finally:
                s1.close()

        ok = parse_bytes(b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n")
        self.assertIsNone(ok.error)  # type: ignore[attr-defined]

        bad_cases = (
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\nEXTRA", "http_pipelined_bytes_rejected"),
            (b"CONNECT " + b"a" * 70 + b":443 HTTP/1.1\r\nHost: a\r\n\r\n", "http_request_line_invalid"),
            (b"CONNECT a:443 HTTP/1.1\x01\r\nHost: a:443\r\n\r\n", "http_malformed_request"),
            (b"ONLYTWO HTTP/1.1\r\nHost: a\r\n\r\n", "http_malformed_request"),
            (b"CONNECT \xff HTTP/1.1\r\nHost: a\r\n\r\n", "http_malformed_request"),
            (b"CONNECT a:443 HTTP/1.0\r\nHost: a:443\r\n\r\n", "http_version_rejected"),
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\nX-A: " + b"x" * 260 + b"\r\n\r\n", "http_headers_too_large"),
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n", "http_too_many_headers"),
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\n folded: 1\r\n\r\n", "http_obs_fold_rejected"),
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a\nX: 1\r\n\r\n", "http_malformed_request"),
            (b"CONNECT a:443 HTTP/1.1\r\nNoColon\r\n\r\n", "http_malformed_request"),
            (b"CONNECT a:443 HTTP/1.1\r\n\xff: val\r\n\r\n", "http_malformed_request"),
            (b"CONNECT a:443 HTTP/1.1\r\nBad Name: val\r\n\r\n", "http_malformed_request"),
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n", "http_upgrade_rejected"),
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n", "http_duplicate_host"),
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n", "http_duplicate_content_length"),
            (b"CONNECT a:443 HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n", "http_cl_te_rejected"),
            (b"CONNECT a:443 HTTP/1.1\r\nX-Only: 1\r\n\r\n", "http_missing_host"),
            (b"CONNECT a:443 HTTP/1.1\r\n", "http_eof_in_head"),
            (b"A" * 400, "http_head_too_large"),
        )
        for raw, exp_err in bad_cases:
            res = parse_bytes(raw)
            self.assertEqual(res.error, exp_err, f"case {raw!r}")  # type: ignore[attr-defined]

        # Head timeout path (wait > 0 and left <= 0)
        s1, s2 = socket.socketpair()
        try:
            res_to = parse_strict_http11_head(s1, RelayLimits(head_timeout_s=0.02, refusal_floor_s=0.0))
            self.assertEqual(res_to.error, "http_head_timeout")
            with patch("oc_egress.relay.time.monotonic", side_effect=[10.0, 20.0]):
                res_to2 = parse_strict_http11_head(s1, RelayLimits(head_timeout_s=1.0, refusal_floor_s=0.0))
                self.assertEqual(res_to2.error, "http_head_timeout")
        finally:
            s1.close()
            s2.close()

    def test_authority_and_http_get_target_parsers(self) -> None:
        self.assertEqual(parse_strict_authority("Registry.NPMJS.org:443", "registry.npmjs.org"), ("registry.npmjs.org", 443))
        self.assertEqual(parse_strict_authority("registry.npmjs.org:8443", "registry.npmjs.org:8443"), ("registry.npmjs.org", 8443))
        for target, host_hdr in (
            ("registry.npmjs.org/path:443", "registry.npmjs.org:443"),
            ("registry.npmjs.org", "registry.npmjs.org"),
            ("1.1.1.1:443", "1.1.1.1:443"),
            ("registry.npmjs.org:0443", "registry.npmjs.org:443"),
            ("registry.npmjs.org:99999", "registry.npmjs.org:99999"),
            ("registry.npmjs.org:abc", "registry.npmjs.org:abc"),
            ("registry.npmjs.org:443", "other.example:443"),
            ("registry.npmjs.org:8443", "registry.npmjs.org"),
        ):
            self.assertEqual(parse_strict_authority(target, host_hdr), (None, None))

        self.assertEqual(
            parse_strict_http_get_target("http://registry.npmjs.org/pkg?x=1", "registry.npmjs.org"),
            ("registry.npmjs.org", "/pkg?x=1"),
        )
        self.assertEqual(
            parse_strict_http_get_target("http://registry.npmjs.org:80", "registry.npmjs.org:80"),
            ("registry.npmjs.org", "/"),
        )
        for target, host_hdr in (
            ("https://registry.npmjs.org/pkg", "registry.npmjs.org"),
            ("http://registry.npmjs.org/pkg#frag", "registry.npmjs.org"),
            ("http://user:pass@registry.npmjs.org/pkg", "registry.npmjs.org"),
            ("http://[::1]/pkg", "[::1]"),
            ("http://1.1.1.1/pkg", "1.1.1.1"),
            ("http://registry.npmjs.org:/pkg", "registry.npmjs.org"),
            ("http://registry.npmjs.org:080/pkg", "registry.npmjs.org:80"),
            ("http://registry.npmjs.org:bad/pkg", "registry.npmjs.org"),
            ("http://registry.npmjs.org:8080/pkg", "registry.npmjs.org:8080"),
            ("http://registry.npmjs.org/pkg", "other.example"),
        ):
            self.assertEqual(parse_strict_http_get_target(target, host_hdr), (None, None))

        # Path not starting with /
        fake_split = MagicMock(scheme="http", username=None, password=None, netloc="registry.npmjs.org", hostname="registry.npmjs.org", port=None, path="rel", query="")
        with patch("oc_egress.relay.urlsplit", return_value=fake_split):
            self.assertEqual(parse_strict_http_get_target("http://registry.npmjs.org/x", "registry.npmjs.org"), (None, None))

        # Misc helpers: _is_redirect_status (1xx + 3xx + missing CRLF + non-HTTP/1.x), _read_response_status_chunk deadline
        self.assertTrue(_is_redirect_status(b"HTTP/1.1 302 Found\r\n"))
        self.assertTrue(_is_redirect_status(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 302 Found\r\n"))
        self.assertTrue(_is_redirect_status(b"HTTP/1.1 103 Early Hints\r\nLink: </a.js>\r\n\r\nHTTP/1.1 302 Found\r\n"))
        self.assertTrue(_is_redirect_status(b"HTTP/1.1 200 OK"))
        self.assertTrue(_is_redirect_status(b"HTTP/2 200 OK\r\n"))
        self.assertTrue(_is_redirect_status(b"HTTP/1.1 20 OK\r\n"))
        self.assertTrue(_is_redirect_status(b"MALFORMED\r\n"))
        self.assertFalse(_is_redirect_status(b"HTTP/1.1 200 OK\r\n"))

        fake_slow_tls = MagicMock()
        fake_slow_tls.recv.side_effect = [b"HTTP/1.1 ", TimeoutError()]
        self.assertIsNone(_read_response_status_chunk(fake_slow_tls, timeout_s=0.1))
        fake_expired_tls = MagicMock()
        self.assertIsNone(_read_response_status_chunk(fake_expired_tls, timeout_s=0.0))

        with patch("oc_egress.relay.socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]):
            self.assertEqual(default_dns_resolver("registry.npmjs.org", 443), [ipaddress.IPv4Address("1.1.1.1")])
        with patch("oc_egress.relay.sys.stderr") as fake_err:
            _default_audit_sink({"verdict": "deny"})
            fake_err.write.assert_called_once()

        # ActiveStreamRegistry revoke_all & revoke_disallowed shutdown WITHOUT closing FD (owning thread closes!)
        reg = ActiveStreamRegistry()
        sa, sb = socket.socketpair()
        sc, sd = socket.socketpair()
        reg.register(sa, pinned_ip=ipaddress.IPv4Address("1.1.1.1"), hostname="a.example", port=443)
        reg.register(sc, pinned_ip=ipaddress.IPv4Address("9.9.9.9"), hostname="b.example", port=8443)
        self.assertEqual(reg.revoke_disallowed(lambda ip, host, port: (str(ip), host, port) == ("1.1.1.1", "a.example", 443)), 1)
        self.assertNotEqual(sc.fileno(), -1)  # Shut down only; owner still closes FD
        self.assertEqual(reg.revoke_all(), 2)
        self.assertNotEqual(sa.fileno(), -1)
        reg.unregister_and_close(sa)
        reg.unregister_and_close(sc)
        self.assertEqual(sa.fileno(), -1)
        self.assertEqual(sc.fileno(), -1)
        sb.close()
        sd.close()

        # sendall_bounded edge cases (deadline expired, not writable, send==0)
        stop_ev = threading.Event()
        fake_dst = MagicMock()
        self.assertFalse(sendall_bounded(fake_dst, b"abc", idle_timeout_s=0.0, stop_event=stop_ev))
        with (
            patch("oc_egress.shim.select.select", side_effect=[([], [], []), ([], [fake_dst], [])]),
            patch.object(fake_dst, "send", return_value=0),
        ):
            self.assertFalse(sendall_bounded(fake_dst, b"abc", idle_timeout_s=1.0, stop_event=stop_ev))

        # Splice byte cap & idle timeout & stop_event
        s1, s2 = socket.socketpair()
        s3, s4 = socket.socketpair()
        try:
            s2.sendall(b"0123456789")
            stop = threading.Event()
            copied = splice_bounded_bidirectional(s1, s3, idle_timeout_s=1.0, max_bytes=5, stop_event=stop)
            self.assertEqual(copied, 5)
            self.assertEqual(s4.recv(16), b"01234")
            self.assertEqual(s1.recv(16), b"56789")
            # Idle timeout exit
            self.assertEqual(splice_bounded_bidirectional(s1, s3, idle_timeout_s=0.05, max_bytes=100, stop_event=stop), 0)
            # Zero max_bytes exit when ready
            s2.sendall(b"x")
            self.assertEqual(splice_bounded_bidirectional(s1, s3, idle_timeout_s=1.0, max_bytes=0, stop_event=stop), 0)
            # Stop event immediate exit
            stop.set()
            self.assertEqual(splice_bounded_bidirectional(s1, s3, idle_timeout_s=1.0, max_bytes=100, stop_event=stop), 0)
            stop.clear()
            # Established tunnel exits immediately when relay-local snapshot expiry flips is_active() to False!
            self.assertEqual(
                splice_bounded_bidirectional(
                    s1, s3, idle_timeout_s=5.0, max_bytes=100, stop_event=stop, is_active=lambda: False
                ),
                0,
            )
        finally:
            for s in (s1, s2, s3, s4):
                s.close()


class RelayAndShimEndToEndTests(unittest.TestCase):
    def test_connect_full_flow_shim_sni_ech_and_revocation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            root = Path(tmp)
            cert, key = _generate_test_cert(root, "registry.npmjs.org")
            upstream = _LoopbackTlsServer(cert, key)
            audits: list[dict[str, object]] = []
            sleeps: list[float] = []
            revoked = threading.Event()
            snap = _stub_snapshot(100.0)
            policy = EgressPolicy(
                mode="registries-only",
                allowlist=StepAllowlist("resolve", frozenset({"registry.npmjs.org"}), frozenset({upstream.port})),
            )
            limits = RelayLimits(
                max_concurrent_conns=2,
                refusal_floor_s=0.025,
                idle_timeout_s=2.0,
                head_timeout_s=1.0,
                upstream_timeout_s=2.0,
            )
            relay_sock = root / "relay.sock"
            relay_sock.write_text("stale", encoding="ascii")
            relay = RelayServer(
                listen_sock_path=relay_sock,
                instance_id="inst-1",
                policy=policy,
                get_snapshot=lambda: snap,
                route_checker=_AllowRouteChecker(),
                revoked_event=revoked,
                limits=limits,
                resolver=lambda _h, _p: [ipaddress.IPv4Address("1.1.1.1")],
                cafile=os.fspath(cert),
                audit_sink=audits.append,
                clock=lambda: 101.0,
                sleeper=sleeps.append,
            )

            # Patch connect_pinned_ip in relay & tls_inspect so synthetic global 1.1.1.1 connects to loopback TLS server
            real_connect = connect_pinned_ip

            def redirect_connect(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int, timeout_s: float = 5.0) -> socket.socket | None:
                if str(ip) == "1.1.1.1":
                    return real_connect(ipaddress.IPv4Address("127.0.0.1"), upstream.port, timeout_s=timeout_s)
                return None

            shim = LoopbackUdsShim(relay_sock, max_conns=4, idle_timeout_s=2.0)
            try:
                relay.start()
                shim_port = shim.start()
                with (
                    patch("oc_egress.relay.connect_pinned_ip", side_effect=redirect_connect),
                    patch("oc_egress.tls_inspect.connect_pinned_ip", side_effect=redirect_connect),
                ):
                    # 1. Valid CONNECT via LoopbackUdsShim + real TLS handshake + payload echo
                    ctx = ssl.create_default_context(cafile=os.fspath(cert))
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    with socket.create_connection(("127.0.0.1", shim_port), timeout=2.0) as cli:
                        cli.sendall(
                            f"CONNECT registry.npmjs.org:{upstream.port} HTTP/1.1\r\n"
                            f"Host: registry.npmjs.org:{upstream.port}\r\n\r\n".encode("ascii")
                        )
                        self.assertEqual(cli.recv(1024), CONNECT_ESTABLISHED_RESPONSE)
                        with ctx.wrap_socket(cli, server_hostname="registry.npmjs.org") as tls_cli:
                            tls_cli.sendall(b"hello-registry")
                            self.assertEqual(tls_cli.recv(1024), b"ECHO:hello-registry")

                    # 2. Disallowed host returns uniform 403 + post-slot 25ms timing floor
                    sleeps.clear()
                    with socket.create_connection(("127.0.0.1", shim_port), timeout=2.0) as cli:
                        cli.sendall(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
                        self.assertEqual(cli.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                    self.assertEqual(sleeps, [0.025])

                    # 3. Phase 2 ECH 0xfe0d rejected with ZERO bytes sent upstream!
                    upstream.received_requests.clear()
                    with socket.create_connection(("127.0.0.1", shim_port), timeout=2.0) as cli:
                        cli.sendall(
                            f"CONNECT registry.npmjs.org:{upstream.port} HTTP/1.1\r\n"
                            f"Host: registry.npmjs.org:{upstream.port}\r\n\r\n".encode("ascii")
                        )
                        self.assertEqual(cli.recv(1024), CONNECT_ESTABLISHED_RESPONSE)
                        ech_hello = _wrap_tls_records(
                            _build_client_hello_handshake("registry.npmjs.org", extra_exts=[(0xFE0D, b"\x00")])
                        )
                        cli.sendall(ech_hello)
                        self.assertEqual(cli.recv(1024), b"")
                    self.assertEqual(upstream.received_requests, [])

                    # 4. Verify payload-free audit log keys
                    for entry in audits:
                        self.assertEqual(set(entry.keys()), {"instance", "policy", "host", "port", "verdict", "reason"})

                    # 5. Live network-change snapshot update preserves IntranetPermit tunnels and revokes disallowed ones
                    permit_policy = EgressPolicy(
                        mode="registries-only",
                        allowlist=StepAllowlist("resolve", frozenset({"git.corp.internal", "registry.npmjs.org"}), frozenset({443, 8443})),
                        intranet_permits=(
                            IntranetPermit(
                                hostname="git.corp.internal",
                                cidrs=(ipaddress.ip_network("10.20.0.0/16"),),
                                ports=frozenset({8443}),
                                expires_at=200.0,
                            ),
                        ),
                    )
                    relay._policy = permit_policy
                    s_x, s_y = socket.socketpair()
                    s_p1, s_p2 = socket.socketpair()
                    relay.streams.register(s_x, pinned_ip=ipaddress.IPv4Address("1.1.1.1"), hostname="registry.npmjs.org", port=443)
                    relay.streams.register(s_p1, pinned_ip=ipaddress.IPv4Address("10.20.1.5"), hostname="git.corp.internal", port=8443)
                    bad_snap = HostSnapshot(
                        captured_at=101.0,
                        host_ips=frozenset({ipaddress.IPv4Address("1.1.1.1")}),
                        host_and_onlink_prefixes=(),
                        ipv6_only_nat64=False,
                        network_specific_pref64s=(),
                        ref_v4_low=snap.ref_v4_low,
                        ref_v4_high=snap.ref_v4_high,
                        ref_v6_low=snap.ref_v6_low,
                        ref_v6_high=snap.ref_v6_high,
                    )
                    # Only 1.1.1.1 is revoked; permitted intranet tunnel (10.20.1.5, git.corp.internal, 8443) stays open!
                    self.assertEqual(relay.on_snapshot_updated(bad_snap), 1)
                    relay.streams.unregister_and_close(s_x)
                    relay.streams.unregister_and_close(s_p1)
                    s_y.close()
                    s_p2.close()
            finally:
                shim.stop()
                relay.stop()
                upstream.close()

    def test_https_only_upgrade_strips_sensitive_headers_and_blocks_redirects(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            root = Path(tmp)
            cert, key = _generate_test_cert(root, "registry.npmjs.org")
            ok_srv = _LoopbackTlsServer(cert, key, response_bytes=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            redir_srv = _LoopbackTlsServer(cert, key, response_bytes=b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\n\r\n")
            audits: list[dict[str, object]] = []
            revoked = threading.Event()
            snap = _stub_snapshot(100.0)
            policy = EgressPolicy(
                mode="registries-only",
                allowlist=StepAllowlist("resolve", frozenset({"registry.npmjs.org"}), frozenset({443})),
                allow_http_get_upgrade=True,
            )
            limits = RelayLimits(refusal_floor_s=0.0, head_timeout_s=1.0, upstream_timeout_s=2.0, idle_timeout_s=1.0)
            relay = RelayServer(
                listen_sock_path=root / "r.sock",
                instance_id="inst-2",
                policy=policy,
                get_snapshot=lambda: snap,
                route_checker=_AllowRouteChecker(),
                revoked_event=revoked,
                limits=limits,
                resolver=lambda _h, _p: [ipaddress.IPv4Address("1.1.1.1")],
                cafile=os.fspath(cert),
                audit_sink=audits.append,
                clock=lambda: 101.0,
            )
            real_connect = connect_pinned_ip
            target_port = [ok_srv.port]

            def redirect_connect(_ip: object, _port: int, timeout_s: float = 5.0) -> socket.socket | None:
                return real_connect(ipaddress.IPv4Address("127.0.0.1"), target_port[0], timeout_s=timeout_s)

            try:
                with patch("oc_egress.relay.connect_pinned_ip", side_effect=redirect_connect):
                    # 1. Valid GET upgrades to HTTPS, strips Authorization/Cookie/Proxy-Authorization/Expect, keeps Accept
                    s1, s2 = socket.socketpair()
                    s2.sendall(
                        b"GET http://registry.npmjs.org/pkg HTTP/1.1\r\n"
                        b"Host: registry.npmjs.org\r\n"
                        b"Authorization: Bearer SECRET\r\n"
                        b"Cookie: sid=SECRET\r\n"
                        b"Proxy-Authorization: Basic SECRET\r\n"
                        b"Expect: 100-continue\r\n"
                        b"Accept: application/json\r\n\r\n"
                    )
                    relay.handle_client_conn(s1)
                    resp = s2.recv(4096)
                    s2.close()
                    self.assertIn(b"200 OK", resp)
                    self.assertIn(b"Accept: application/json", ok_srv.received_requests[0])
                    self.assertNotIn(b"SECRET", ok_srv.received_requests[0])
                    self.assertNotIn(b"Expect:", ok_srv.received_requests[0])

                    # 2. 302 redirect from upstream -> uniform 403!
                    target_port[0] = redir_srv.port
                    s1, s2 = socket.socketpair()
                    s2.sendall(b"HEAD http://registry.npmjs.org/redir HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n")
                    relay.handle_client_conn(s1)
                    self.assertEqual(s2.recv(4096), UNIFORM_REFUSAL_RESPONSE)
                    s2.close()

                    # 3. Upgrade rejects body headers, disallowed host, DNS error, TLS cert error, unreachable
                    s1, s2 = socket.socketpair()
                    s2.sendall(b"GET http://registry.npmjs.org/x HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Length: 5\r\n\r\n")
                    relay.handle_client_conn(s1)
                    self.assertEqual(s2.recv(4096), UNIFORM_REFUSAL_RESPONSE)
                    s2.close()

                    s1, s2 = socket.socketpair()
                    s2.sendall(b"GET http://evil.example/x HTTP/1.1\r\nHost: evil.example\r\n\r\n")
                    relay.handle_client_conn(s1)
                    self.assertEqual(s2.recv(4096), UNIFORM_REFUSAL_RESPONSE)
                    s2.close()

                    # Cert failure on upgrade
                    relay._cafile = None
                    s1, s2 = socket.socketpair()
                    s2.sendall(b"GET http://registry.npmjs.org/x HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n")
                    relay.handle_client_conn(s1)
                    self.assertEqual(s2.recv(4096), UNIFORM_REFUSAL_RESPONSE)
                    s2.close()
            finally:
                relay.stop()
                ok_srv.close()
                redir_srv.close()

    def test_relay_and_shim_edge_and_refusal_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            root = Path(tmp)
            audits: list[dict[str, object]] = []
            sleeps: list[float] = []
            revoked = threading.Event()
            snap: list[HostSnapshot | None] = [_stub_snapshot(100.0)]
            policy = EgressPolicy(
                mode="registries-only",
                allowlist=StepAllowlist("resolve", frozenset({"registry.npmjs.org"}), frozenset({443})),
                allow_http_get_upgrade=True,
            )
            limits = RelayLimits(max_concurrent_conns=1, refusal_floor_s=0.05, head_timeout_s=0.5, upstream_timeout_s=0.5)
            relay = RelayServer(
                listen_sock_path=root / "e.sock",
                instance_id="inst-edge",
                policy=policy,
                get_snapshot=lambda: snap[0],
                route_checker=_AllowRouteChecker(),
                revoked_event=revoked,
                limits=limits,
                resolver=lambda _h, _p: [ipaddress.IPv4Address("1.1.1.1")],
                audit_sink=audits.append,
                clock=lambda: 101.0,
                sleeper=sleeps.append,
            )

            # 1. conn_limit closes IMMEDIATELY without sleeping!
            relay._slots.acquire()
            s1, s2 = socket.socketpair()
            relay.handle_client_conn(s1)
            self.assertEqual(s2.recv(64), b"")
            self.assertEqual(sleeps, [])
            self.assertEqual(audits[-1]["reason"], "conn_limit")
            s2.close()
            relay._slots.release()

            # 2. Inactive relay (revoked / stale snapshot) -> uniform 403
            revoked.set()
            s1, s2 = socket.socketpair()
            relay.handle_client_conn(s1)
            self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
            s2.close()
            revoked.clear()

            # 3. Malformed HTTP head & denied method (POST) & CONNECT with body header
            for payload in (
                b"BAD\r\n\r\n",
                b"POST / HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n",
                b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\nContent-Length: 0\r\n\r\n",
            ):
                s1, s2 = socket.socketpair()
                s2.sendall(payload)
                relay.handle_client_conn(s1)
                self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                s2.close()

            # 4. DNS lookup failure (both CONNECT and GET upgrade)
            relay._resolver = MagicMock(side_effect=OSError("nxdomain"))
            for payload in (
                b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n",
                b"GET http://registry.npmjs.org/x HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n",
            ):
                s1, s2 = socket.socketpair()
                s2.sendall(payload)
                relay.handle_client_conn(s1)
                self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                s2.close()

            # 5. CONNECT Phase 1 TLS_CERT_ERROR fails immediately without retry; UNREACHABLE exhausts attempts;
            #    mid-flight inactive check & connect_pinned_ip failure & tunnel OSError
            relay._resolver = lambda _h, _p: [ipaddress.IPv4Address("1.1.1.1"), ipaddress.IPv4Address("8.8.8.8")]
            with patch("oc_egress.relay.verify_upstream_tls", return_value="TLS_CERT_ERROR") as m_tls:
                s1, s2 = socket.socketpair()
                s2.sendall(b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n")
                relay.handle_client_conn(s1)
                self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                self.assertEqual(m_tls.call_count, 1)  # Zero retry on TLS cert error!
                s2.close()

            with patch("oc_egress.relay.verify_upstream_tls", return_value="UNREACHABLE") as m_tls:
                s1, s2 = socket.socketpair()
                s2.sendall(b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n")
                relay.handle_client_conn(s1)
                self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                self.assertEqual(m_tls.call_count, 2)
                s2.close()

            with (
                patch("oc_egress.relay.verify_upstream_tls", return_value="OK"),
                patch.object(relay, "is_active", side_effect=[True, True, False]),
            ):
                s1, s2 = socket.socketpair()
                s2.sendall(b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n")
                relay.handle_client_conn(s1)
                self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                s2.close()

            with (
                patch("oc_egress.relay.verify_upstream_tls", return_value="OK"),
                patch("oc_egress.relay.connect_pinned_ip", return_value=None),
            ):
                s1, s2 = socket.socketpair()
                s2.sendall(b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n")
                relay.handle_client_conn(s1)
                self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                s2.close()

            # Tunnel post-connect revocation, bounded send failures, and OSError covered cleanly
            s_c1, s_c2 = socket.socketpair()
            s_u1, s_u2 = socket.socketpair()
            revoked.set()
            relay._run_connect_tunnel(s_c1, s_u1, "registry.npmjs.org", 443, ipaddress.IPv4Address("1.1.1.1"))
            self.assertEqual(audits[-1]["reason"], "target_revoked_post_connect")
            revoked.clear()
            s_c1.close()
            s_c2.close()
            s_u2.close()

            s_c1, s_c2 = socket.socketpair()
            s_u1, s_u2 = socket.socketpair()
            with patch("oc_egress.relay.sendall_bounded", return_value=False):
                relay._run_connect_tunnel(s_c1, s_u1, "registry.npmjs.org", 443, ipaddress.IPv4Address("1.1.1.1"))
            s_c1.close()
            s_c2.close()
            s_u2.close()

            s_c1, s_c2 = socket.socketpair()
            s_u1, s_u2 = socket.socketpair()
            with (
                patch("oc_egress.relay.sendall_bounded", side_effect=[True, False]),
                patch("oc_egress.relay.read_and_validate_client_hello", return_value=(b"hello", None)),
            ):
                relay._run_connect_tunnel(s_c1, s_u1, "registry.npmjs.org", 443, ipaddress.IPv4Address("1.1.1.1"))
            s_c1.close()
            s_c2.close()
            s_u2.close()

            s_c1, s_c2 = socket.socketpair()
            s_u1, s_u2 = socket.socketpair()
            with patch("oc_egress.relay.sendall_bounded", side_effect=OSError("broken")):
                relay._run_connect_tunnel(s_c1, s_u1, "registry.npmjs.org", 443, ipaddress.IPv4Address("1.1.1.1"))
            s_c1.close()
            s_c2.close()
            s_u2.close()

            # Upgrade unreachable, OSError during wrap, empty response, max_bytes exceeded, streaming timeout/idle
            with patch("oc_egress.relay.connect_pinned_ip", return_value=None):
                s1, s2 = socket.socketpair()
                s2.sendall(b"GET http://registry.npmjs.org/x HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n")
                relay.handle_client_conn(s1)
                self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                s2.close()

            fake_raw = MagicMock()
            with (
                patch("oc_egress.relay.connect_pinned_ip", return_value=fake_raw),
                patch("oc_egress.relay.ssl.SSLContext.wrap_socket", side_effect=OSError("reset")),
            ):
                s1, s2 = socket.socketpair()
                s2.sendall(b"GET http://registry.npmjs.org/x HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n")
                relay.handle_client_conn(s1)
                self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                s2.close()

            # _forward_upgrade_response post-connect revocation, bounded send failure, empty response, oversized first chunk, OSError
            fake_tls_rev = MagicMock()
            s1, s2 = socket.socketpair()
            req_parsed = MagicMock(method="GET", headers=())
            revoked.set()
            relay._forward_upgrade_response(s1, fake_tls_rev, "registry.npmjs.org", "/", req_parsed, ipaddress.IPv4Address("1.1.1.1"), 101.0)
            revoked.clear()
            s1.close()
            s2.close()

            fake_tls_stalled = MagicMock()
            fake_tls_stalled.recv.return_value = b"HTTP/1.1 200 OK\r\n\r\n"
            s1, s2 = socket.socketpair()
            with patch("oc_egress.relay.sendall_bounded", return_value=False):
                relay._forward_upgrade_response(s1, fake_tls_stalled, "registry.npmjs.org", "/", req_parsed, ipaddress.IPv4Address("1.1.1.1"), 101.0)
            s1.close()
            s2.close()

            fake_tls = MagicMock()
            fake_tls.recv.return_value = b""
            s1, s2 = socket.socketpair()
            relay._forward_upgrade_response(s1, fake_tls, "registry.npmjs.org", "/", req_parsed, ipaddress.IPv4Address("1.1.1.1"), 101.0)
            self.assertEqual(s2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
            s1.close()
            s2.close()

            fake_tls2 = MagicMock()
            fake_tls2.sendall.side_effect = OSError("broken")
            s1, s2 = socket.socketpair()
            relay._forward_upgrade_response(s1, fake_tls2, "registry.npmjs.org", "/", req_parsed, ipaddress.IPv4Address("1.1.1.1"), 101.0)
            s1.close()
            s2.close()

            # Oversized first chunk exits without sending
            relay_tiny = RelayServer(
                listen_sock_path=root / "tiny.sock",
                instance_id="inst-tiny",
                policy=policy,
                get_snapshot=lambda: snap[0],
                route_checker=_AllowRouteChecker(),
                revoked_event=revoked,
                limits=RelayLimits(max_bytes_per_conn=5, refusal_floor_s=0.0, idle_timeout_s=0.05),
                audit_sink=audits.append,
                clock=lambda: 101.0,
            )
            fake_tls3 = MagicMock()
            fake_tls3.recv.return_value = b"HTTP/1.1 200 OK\r\n\r\n"
            s1, s2 = socket.socketpair()
            try:
                relay_tiny._forward_upgrade_response(s1, fake_tls3, "registry.npmjs.org", "/", req_parsed, ipaddress.IPv4Address("1.1.1.1"), 101.0)
            finally:
                relay_tiny.stop()
                s1.close()
                s2.close()

            # Multi-chunk stream with TimeoutError then idle exit + active-snapshot expiry teardown in _stream_remaining_tls
            revoked.clear()
            relay_idle = RelayServer(
                listen_sock_path=root / "idle.sock",
                instance_id="inst-idle",
                policy=policy,
                get_snapshot=lambda: snap[0],
                route_checker=_AllowRouteChecker(),
                revoked_event=revoked,
                limits=RelayLimits(max_bytes_per_conn=100, refusal_floor_s=0.0, idle_timeout_s=0.05),
                audit_sink=audits.append,
                clock=lambda: 101.0,
            )
            fake_tls4 = MagicMock()
            fake_tls4.recv.side_effect = [b"HTTP/1.1 200 OK\r\n\r\n", b"part1", TimeoutError(), TimeoutError(), TimeoutError()]
            s1, s2 = socket.socketpair()
            ticks = [0.0, 0.0, 0.0, 0.0, 0.0, 0.01, 0.01, 0.01, 0.02, 0.02, 1.0, 1.0]
            try:
                with patch("oc_egress.relay.time.monotonic", side_effect=lambda: ticks.pop(0) if ticks else 1.0):
                    relay_idle._forward_upgrade_response(s1, fake_tls4, "registry.npmjs.org", "/", req_parsed, ipaddress.IPv4Address("1.1.1.1"), 101.0)
                self.assertIn(b"part1", s2.recv(1024))
                # _stream_remaining_tls exits immediately when is_active() becomes False (snapshot expired while open)
                fake_tls_exp = MagicMock()
                fake_tls_exp.recv.side_effect = [b"HTTP/1.1 200 OK\r\n\r\n", b"should-not-stream"]
                s_e1, s_e2 = socket.socketpair()
                try:
                    with patch.object(relay_idle, "is_active", return_value=False):
                        relay_idle._forward_upgrade_response(s_e1, fake_tls_exp, "registry.npmjs.org", "/", req_parsed, ipaddress.IPv4Address("1.1.1.1"), 101.0)
                    self.assertEqual(s_e2.recv(1024), b"HTTP/1.1 200 OK\r\n\r\n")
                finally:
                    s_e1.close()
                    s_e2.close()
            finally:
                relay_idle.stop()
                s1.close()
                s2.close()

            # Bounded isolated DNS resolution: stalled lookup retires without starving healthy lookups,
            # hard retirement cap fails closed (dns_resolver_saturated), worker.start() failure releases slot,
            # revocation aborts wait, and closed resolver fails closed!
            revoked.clear()
            dns_release = threading.Event()

            def mixed_resolver(host: str, _p: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
                if host == "registry.npmjs.org":
                    dns_release.wait(timeout=2.0)
                return [ipaddress.IPv4Address("1.1.1.1")]

            relay_dns = RelayServer(
                listen_sock_path=root / "dns.sock",
                instance_id="inst-dns",
                policy=policy,
                get_snapshot=lambda: snap[0],
                route_checker=_AllowRouteChecker(),
                revoked_event=revoked,
                limits=RelayLimits(max_concurrent_conns=1, refusal_floor_s=0.0, upstream_timeout_s=0.12),
                resolver=mixed_resolver,
                audit_sink=audits.append,
                clock=lambda: 101.0,
            )
            try:
                # 1. Stalled lookup times out and releases client connection slot
                s_d1, s_d2 = socket.socketpair()
                s_d2.sendall(b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n")
                relay_dns.handle_client_conn(s_d1)
                self.assertEqual(s_d2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                self.assertEqual(audits[-1]["reason"], "dns_lookup_timeout")
                s_d2.close()
                self.assertTrue(relay_dns._slots.acquire(blocking=False))
                relay_dns._slots.release()

                # 2. Healthy lookup STILL SUCCEEDS immediately even while stalled worker #1 is still blocked!
                self.assertEqual(
                    relay_dns._resolve_with_deadline("healthy.example", 443),
                    ([ipaddress.IPv4Address("1.1.1.1")], None),
                )

                # 3. Exhaust remaining retired worker slots (4 total for max_concurrent_conns=1) -> dns_resolver_saturated!
                for _ in range(3):
                    self.assertEqual(
                        relay_dns._resolve_with_deadline("registry.npmjs.org", 443),
                        ([], "dns_lookup_timeout"),
                    )
                self.assertEqual(
                    relay_dns._resolve_with_deadline("healthy.example", 443),
                    ([], "dns_resolver_saturated"),
                )

                # Release stalled workers and wait for worker slots to be reclaimed
                dns_release.set()
                reclaim_deadline = time.monotonic() + 2.0
                while time.monotonic() < reclaim_deadline:
                    ips_ok, err_ok = relay_dns._resolve_with_deadline("healthy.example", 443)
                    if err_ok is None:
                        self.assertEqual(ips_ok, [ipaddress.IPv4Address("1.1.1.1")])
                        break
                    time.sleep(0.02)
                else:
                    self.fail("DNS worker slots were not reclaimed after stalled lookups finished")

                # 4. Thread.start failure inside _BoundedDnsResolver routes through uniform 403 + denial audit & releases slots!
                s_st1, s_st2 = socket.socketpair()
                s_st2.sendall(b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n")
                with patch("oc_egress.relay.threading.Thread.start", side_effect=RuntimeError("no threads")):
                    relay_dns.handle_client_conn(s_st1)
                self.assertEqual(s_st2.recv(1024), UNIFORM_REFUSAL_RESPONSE)
                self.assertEqual(audits[-1]["reason"], "dns_lookup_failed")
                s_st2.close()
                self.assertTrue(relay_dns._slots.acquire(blocking=False))
                relay_dns._slots.release()

                # 5. Revocation aborts in-flight DNS wait immediately
                revoked.set()
                ips_rev, err_rev = relay_dns._resolve_with_deadline("healthy.example", 443)
                self.assertEqual((ips_rev, err_rev), ([], "relay_inactive"))
                revoked.clear()

                # 6. Lookup that stays blocked PAST relay.stop() does not hang shutdown!
                stuck_forever = threading.Event()
                relay_dns._resolver = lambda _h, _p: (stuck_forever.wait(timeout=5.0), [ipaddress.IPv4Address("1.1.1.1")])[1]
                self.assertEqual(
                    relay_dns._resolve_with_deadline("registry.npmjs.org", 443),
                    ([], "dns_lookup_timeout"),
                )
            finally:
                relay_dns.stop()
                dns_release.set()
            # Unblock background daemon thread only AFTER stop() has already returned cleanly
            stuck_forever.set()
            # 7. Closed DNS runner fails closed without raising
            self.assertEqual(relay_dns._resolve_with_deadline("registry.npmjs.org", 443), ([], "dns_resolver_closed"))
            revoked.clear()

            # 8. Production default_dns_resolver uses recyclable subprocess workers that KILL stalled lookups & reclaim 100% of slots!
            relay_default_dns = RelayServer(
                listen_sock_path=root / "subproc_dns.sock",
                instance_id="inst-subproc",
                policy=policy,
                get_snapshot=lambda: snap[0],
                route_checker=_AllowRouteChecker(),
                revoked_event=revoked,
                limits=RelayLimits(max_concurrent_conns=1, refusal_floor_s=0.0, upstream_timeout_s=2.0),
                audit_sink=audits.append,
                clock=lambda: 101.0,
            )
            try:
                # Default resolver resolves numeric 127.0.0.1 in --network=none via recyclable subprocess & reuses idle worker
                ips_sub, err_sub = relay_default_dns._resolve_with_deadline("127.0.0.1", 443)
                self.assertEqual((ips_sub, err_sub), ([ipaddress.IPv4Address("127.0.0.1")], None))
                ips_sub2, err_sub2 = relay_default_dns._resolve_with_deadline("127.0.0.1", 443)
                self.assertEqual((ips_sub2, err_sub2), ([ipaddress.IPv4Address("127.0.0.1")], None))
            finally:
                relay_default_dns.stop()

            # Subprocess DNS recycling under repeated stalls (max_workers=1!) & kill-on-close while blocked
            stall_worker_script = (
                "import json,sys,time\n"
                "for line in sys.stdin:\n"
                " req=json.loads(line)\n"
                " if req['host']=='stalled.example':\n"
                "  time.sleep(60)\n"
                " elif req['host']=='err.example':\n"
                "  sys.stdout.write(json.dumps({'err':'dns_lookup_failed'})+'\\n')\n"
                "  sys.stdout.flush()\n"
                " elif req['host']=='eof.example':\n"
                "  break\n"
                " else:\n"
                "  sys.stdout.write(json.dumps({'ips':['1.1.1.1']})+'\\n')\n"
                "  sys.stdout.flush()\n"
            )
            sub_dns = _SubprocessDnsResolver(max_workers=1, worker_script=stall_worker_script)
            try:
                # 3 consecutive stalled lookups with max_workers=1 are each killed & recycled -> 4th healthy lookup SUCCEEDS!
                for _ in range(3):
                    self.assertEqual(
                        sub_dns.resolve("stalled.example", 443, 0.12, lambda: True),
                        ([], "dns_lookup_timeout"),
                    )
                self.assertEqual(
                    sub_dns.resolve("healthy.example", 443, 2.0, lambda: True),
                    ([ipaddress.IPv4Address("1.1.1.1")], None),
                )
                # Valid error reply keeps worker healthy; EOF kills & cleans up worker
                self.assertEqual(sub_dns.resolve("err.example", 443, 2.0, lambda: True), ([], "dns_lookup_failed"))
                self.assertEqual(sub_dns.resolve("eof.example", 443, 2.0, lambda: True), ([], "dns_lookup_failed"))

                # Dead idle worker is cleaned up and replaced cleanly on next checkout
                dead_proc = MagicMock()
                dead_proc.poll.return_value = 1
                sub_dns._idle.append(dead_proc)
                self.assertEqual(
                    sub_dns.resolve("healthy.example", 443, 2.0, lambda: True),
                    ([ipaddress.IPv4Address("1.1.1.1")], None),
                )

                # Saturation & Popen OSError & broken stdin pipe paths
                sub_dns._slots.acquire()
                self.assertEqual(sub_dns.resolve("healthy.example", 443, 1.0, lambda: True), ([], "dns_resolver_saturated"))
                sub_dns._slots.release()

                sub_popen_err = _SubprocessDnsResolver(max_workers=1, worker_script=stall_worker_script)
                with patch("oc_egress.relay.subprocess.Popen", side_effect=OSError("emfile")):
                    self.assertEqual(sub_popen_err.resolve("healthy.example", 443, 1.0, lambda: True), ([], "dns_lookup_failed"))
                sub_popen_err.close()

                broken_proc = MagicMock()
                broken_proc.poll.return_value = None
                broken_proc.stdin.write.side_effect = OSError("epipe")
                sub_dns._idle.append(broken_proc)
                self.assertEqual(sub_dns.resolve("healthy.example", 443, 1.0, lambda: True), ([], "dns_lookup_failed"))

                # Blocked subprocess lookup killed immediately when close() is called WITHOUT closing active streams cross-thread!
                blocked_res: list[tuple[list[object], str | None]] = []
                t_blk = threading.Thread(
                    target=lambda: blocked_res.append(sub_dns.resolve("stalled.example", 443, 30.0, lambda: True)),
                    daemon=True,
                )
                t_blk.start()
                wait_act = time.monotonic() + 2.0
                while not sub_dns._active and time.monotonic() < wait_act:
                    time.sleep(0.01)
                time.sleep(0.05)
                active_proc = next(iter(sub_dns._active))
                # Verify close() sends SIGKILL while leaving stream closing & reaping exclusively to resolve()'s owner thread!
                from oc_egress import relay as _relay_mod
                real_term = _relay_mod._terminate_dns_proc
                term_callers: list[tuple[int, object]] = []

                def track_term(p: object) -> None:
                    term_callers.append((threading.get_ident(), p))
                    real_term(p)  # type: ignore[arg-type]

                main_tid = threading.get_ident()
                with patch("oc_egress.relay._terminate_dns_proc", side_effect=track_term):
                    sub_dns.close()
                    t_blk.join(timeout=2.0)
                self.assertFalse(t_blk.is_alive())
                self.assertEqual(blocked_res, [([], "relay_inactive")])
                # close() (main_tid) NEVER closed/reaped active_proc; ONLY resolve()'s owner thread (t_blk) did!
                self.assertFalse(any(tid == main_tid and p is active_proc for tid, p in term_callers))
                self.assertTrue(any(tid != main_tid and p is active_proc for tid, p in term_callers))
                # Owner thread (_release_worker) closed streams & reaped active_proc cleanly!
                assert active_proc.stdout is not None and active_proc.stdin is not None
                self.assertTrue(active_proc.stdout.closed)
                self.assertTrue(active_proc.stdin.closed)
                self.assertIsNotNone(active_proc.returncode)
            finally:
                sub_dns.close()
            self.assertEqual(sub_dns.resolve("healthy.example", 443, 1.0, lambda: True), ([], "dns_resolver_closed"))

            # Checkout passes minimal allowlisted env (never leaks parent secrets) & racing close() terminates worker outside lock
            sub_race = _SubprocessDnsResolver(max_workers=1, worker_script=stall_worker_script)
            real_popen = subprocess.Popen
            seen_envs: list[dict[str, str]] = []

            def popen_then_close(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
                seen_envs.append(dict(kwargs.get("env") or {}))  # type: ignore[arg-type]
                p = real_popen(*args, **kwargs)  # type: ignore[call-overload]
                sub_race._closed.set()
                return p

            with (
                patch.dict(os.environ, {"OC_TEST_SECRET_TOKEN": "top-secret"}),
                patch("oc_egress.relay.subprocess.Popen", side_effect=popen_then_close),
            ):
                self.assertIsNone(sub_race._checkout_worker())
            self.assertEqual(len(seen_envs), 1)
            self.assertEqual(set(seen_envs[0].keys()), {"PATH", "LC_ALL"})
            self.assertNotIn("OC_TEST_SECRET_TOKEN", seen_envs[0])
            sub_race.close()

            # _read_dns_reply_line multi-chunk, trailing-bytes, reply-during-revoke, oversized, and inactive paths
            r_fd, w_fd = os.pipe()
            try:
                os.write(w_fd, b"part1")
                t_part2 = threading.Timer(0.02, lambda: os.write(w_fd, b"part2\n"))
                t_part2.start()
                self.assertEqual(
                    _read_dns_reply_line(r_fd, time.monotonic() + 2.0, threading.Event(), lambda: True),
                    (b"part1part2", None),
                )
                t_part2.join(timeout=2.0)
                # Unexpected trailing bytes after '\n' rejected!
                os.write(w_fd, b'{"ips":["1.1.1.1"]}\nextra')
                self.assertEqual(
                    _read_dns_reply_line(r_fd, time.monotonic() + 2.0, threading.Event(), lambda: True),
                    (None, "dns_lookup_failed"),
                )
                # Reply arriving concurrently with revocation fails closed as relay_inactive!
                os.write(w_fd, b'{"ips":["1.1.1.1"]}\n')
                active_ticks = [True, False]
                self.assertEqual(
                    _read_dns_reply_line(
                        r_fd, time.monotonic() + 2.0, threading.Event(), lambda: active_ticks.pop(0) if active_ticks else False
                    ),
                    (None, "relay_inactive"),
                )
                # Boundary checks for _MAX_DNS_REPLY_BYTES: exact limit accepted; limit+1 complete frame rejected and bounded read!
                exact_frame = b"a" * 15 + b"\n"  # 16 bytes == limit
                os.write(w_fd, exact_frame)
                with patch("oc_egress.relay._MAX_DNS_REPLY_BYTES", 16):
                    self.assertEqual(
                        _read_dns_reply_line(r_fd, time.monotonic() + 2.0, threading.Event(), lambda: True),
                        (b"a" * 15, None),
                    )
                over_frame = b"b" * 16 + b"\n"  # 17 bytes == limit + 1 (complete frame!)
                os.write(w_fd, over_frame + b"TRAILING")
                read_sizes: list[int] = []
                real_os_read = os.read

                def spy_read(fd_arg: int, n_arg: int) -> bytes:
                    read_sizes.append(n_arg)
                    return real_os_read(fd_arg, n_arg)

                with (
                    patch("oc_egress.relay._MAX_DNS_REPLY_BYTES", 16),
                    patch("oc_egress.relay.os.read", side_effect=spy_read),
                ):
                    self.assertEqual(
                        _read_dns_reply_line(r_fd, time.monotonic() + 2.0, threading.Event(), lambda: True),
                        (None, "dns_lookup_failed"),
                    )
                # Read was bounded to remaining allowance (17 bytes), leaving TRAILING untouched on pipe!
                self.assertEqual(read_sizes, [17])
                self.assertEqual(os.read(r_fd, 64), b"TRAILING")

                os.write(w_fd, b"x" * 32)
                with patch("oc_egress.relay._MAX_DNS_REPLY_BYTES", 16):
                    self.assertEqual(
                        _read_dns_reply_line(r_fd, time.monotonic() + 2.0, threading.Event(), lambda: True),
                        (None, "dns_lookup_failed"),
                    )
                os.read(r_fd, 64)
                self.assertEqual(
                    _read_dns_reply_line(r_fd, time.monotonic() + 2.0, threading.Event(), lambda: False),
                    (None, "relay_inactive"),
                )
            finally:
                os.close(r_fd)
                os.close(w_fd)
            self.assertEqual(_parse_dns_reply_line(b"not-json"), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b"[]"), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b"{}"), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b'{"err":"dns_lookup_failed"}'), ([], "dns_lookup_failed", True))
            self.assertEqual(_parse_dns_reply_line(b'{"err":"unexpected"}'), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b'{"err":"dns_lookup_failed","extra":1}'), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b'{"ips":["1.1.1.1"],"extra":1}'), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b'{"ips":["1.1.1.1"],"ips":["2.2.2.2"]}'), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b'{"err":"bad","err":"dns_lookup_failed"}'), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b'{"ips":"bad"}'), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b'{"ips":[2130706433]}'), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b'{"ips":[true]}'), ([], "dns_lookup_failed", False))
            self.assertEqual(_parse_dns_reply_line(b'{"ips":["not-an-ip"]}'), ([], "dns_lookup_failed", False))

            # Malformed-envelope and duplicate-key worker replies retire (kill) worker instead of returning it to _idle!
            for bad_reply in (
                '{"err":"unexpected"}',
                '{"ips":["1.1.1.1"],"ips":["2.2.2.2"]}',
            ):
                malformed_script = (
                    "import sys\n"
                    "for _ in sys.stdin:\n"
                    f" sys.stdout.write({bad_reply + chr(10)!r})\n"
                    " sys.stdout.flush()\n"
                )
                sub_mal = _SubprocessDnsResolver(max_workers=1, worker_script=malformed_script)
                try:
                    self.assertEqual(sub_mal.resolve("healthy.example", 443, 2.0, lambda: True), ([], "dns_lookup_failed"))
                    self.assertEqual(sub_mal._idle, [])
                finally:
                    sub_mal.close()

            # Relay start chmod failure, unstarted stop, accept timeout + clean stop, _accept_loop None guard
            with patch("oc_egress.relay.os.chmod", side_effect=OSError("chmod")):
                with self.assertRaises(OSError):
                    relay.start()
            relay._accept_loop()
            relay.stop()  # unstarted stop covers _srv is None and _thread is None
            revoked.clear()
            relay.start()
            # Exhaust single slot before connecting -> _accept_loop closes immediately without spawning a thread!
            relay._slots.acquire()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as flood_cli:
                flood_cli.connect(os.fspath(root / "e.sock"))
                self.assertEqual(flood_cli.recv(64), b"")
            relay._slots.release()
            time.sleep(0.25)  # hits accept TimeoutError and loops cleanly
            relay.stop()
            # _accept_loop releases slot & closes socket if worker.start() raises RuntimeError
            s_acc1, s_acc2 = socket.socketpair()
            fake_srv = MagicMock()
            fake_srv.accept.return_value = (s_acc1, "")
            relay._srv = fake_srv
            revoked.clear()
            with (
                patch("oc_egress.relay.threading.Thread.start", side_effect=RuntimeError("no threads")),
                self.assertRaises(RuntimeError),
            ):
                relay._accept_loop()
            relay._srv = None
            self.assertEqual(s_acc1.fileno(), -1)
            self.assertTrue(relay._slots.acquire(blocking=False))
            relay._slots.release()
            s_acc2.close()

            # _accept_loop with _srv set and _revoked_event already set exits loop immediately
            revoked.set()
            relay._srv = MagicMock()
            relay._accept_loop()
            relay._srv = None

            # _stream_remaining_tls exact byte-cap exit (left == 0)
            revoked.clear()
            relay_cap = RelayServer(
                listen_sock_path=root / "cap.sock",
                instance_id="inst-cap",
                policy=policy,
                get_snapshot=lambda: snap[0],
                route_checker=_AllowRouteChecker(),
                revoked_event=revoked,
                limits=RelayLimits(max_bytes_per_conn=24, refusal_floor_s=0.0, idle_timeout_s=1.0),
                audit_sink=audits.append,
                clock=lambda: 101.0,
            )
            fake_tls5 = MagicMock()
            fake_tls5.recv.side_effect = [b"HTTP/1.1 200 OK\r\n\r\n", b"12345"]
            s1, s2 = socket.socketpair()
            try:
                relay_cap._forward_upgrade_response(s1, fake_tls5, "registry.npmjs.org", "/", req_parsed, ipaddress.IPv4Address("1.1.1.1"), 101.0)
                self.assertEqual(s2.recv(1024), b"HTTP/1.1 200 OK\r\n\r\n12345")
            finally:
                relay_cap.stop()
                s1.close()
                s2.close()

            # Shim validation, unstarted bound_port/stop, connect failure, slot full, idle timeout, active-stop
            with self.assertRaises(ValueError):
                LoopbackUdsShim(root / "missing.sock", max_conns=0)
            with self.assertRaises(ValueError):
                LoopbackUdsShim(root / "missing.sock", idle_timeout_s=0.0)
            shim_unstarted = LoopbackUdsShim(root / "missing.sock", max_conns=1, idle_timeout_s=0.05)
            shim_unstarted.stop()
            # Regression: LoopbackUdsShim.start() bind failure or Thread.start() failure closes listener, clears handles, and keeps stop() safe
            shim_bind_fail = LoopbackUdsShim(
                root / "missing.sock", listen_host="192.0.2.1", max_conns=1, idle_timeout_s=0.05
            )
            shim_socks: list[socket.socket] = []
            real_shim_sock = socket.socket

            def _track_shim_sock(*args: object, **kwargs: object) -> socket.socket:
                s = real_shim_sock(*args, **kwargs)  # type: ignore[arg-type]
                shim_socks.append(s)
                return s

            with (
                patch("oc_egress.shim.socket.socket", side_effect=_track_shim_sock),
                self.assertRaises(OSError),
            ):
                shim_bind_fail.start()
            self.assertEqual(shim_socks[-1].fileno(), -1)
            self.assertIsNone(shim_bind_fail._srv)
            self.assertIsNone(shim_bind_fail._thread)
            shim_bind_fail.stop()

            shim_tfail = LoopbackUdsShim(root / "missing.sock", max_conns=1, idle_timeout_s=0.05)
            with (
                patch("oc_egress.shim.socket.socket", side_effect=_track_shim_sock),
                patch("oc_egress.shim.threading.Thread.start", side_effect=RuntimeError("no threads")),
                self.assertRaises(RuntimeError),
            ):
                shim_tfail.start()
            self.assertEqual(shim_socks[-1].fileno(), -1)
            self.assertIsNone(shim_tfail._srv)
            self.assertIsNone(shim_tfail._thread)
            shim_tfail.stop()
            # Shim _accept_loop releases slot & closes socket if worker.start() raises RuntimeError
            s_sh1, s_sh2 = socket.socketpair()
            fake_shim_srv = MagicMock()
            fake_shim_srv.accept.return_value = (s_sh1, "")
            shim_unstarted._stop.clear()
            shim_unstarted._srv = fake_shim_srv
            with (
                patch("oc_egress.shim.threading.Thread.start", side_effect=RuntimeError("no threads")),
                self.assertRaises(RuntimeError),
            ):
                shim_unstarted._accept_loop()
            shim_unstarted._srv = None
            self.assertEqual(s_sh1.fileno(), -1)
            self.assertTrue(shim_unstarted._slots.acquire(blocking=False))
            shim_unstarted._slots.release()
            s_sh2.close()
            shim_unstarted._stop.set()
            shim_unstarted._srv = MagicMock()
            shim_unstarted._accept_loop()
            shim_unstarted._srv = None
            pre_stop = threading.Event()
            pre_stop.set()
            sp1, sp2 = socket.socketpair()
            _splice_pair(sp1, sp2, idle_timeout_s=1.0, stop_event=pre_stop)
            sp1.close()
            sp2.close()
            shim_bad = LoopbackUdsShim(root / "missing.sock", max_conns=1, idle_timeout_s=0.05)
            with self.assertRaises(RuntimeError):
                _ = shim_bad.bound_port
            shim_bad._accept_loop()
            port = shim_bad.start()
            try:
                # Connect to missing relay UDS closes cleanly
                with socket.create_connection(("127.0.0.1", port), timeout=1.0) as c:
                    self.assertEqual(c.recv(16), b"")
                # Exhaust single slot -> second connection immediately closed
                shim_bad._slots.acquire()
                with socket.create_connection(("127.0.0.1", port), timeout=1.0) as c:
                    self.assertEqual(c.recv(16), b"")
                shim_bad._slots.release()
                # Wait > 0.2s so shim accept hits TimeoutError, then stop cleanly
                time.sleep(0.25)
                # Splice idle timeout + stop while active inside shim
                shim_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                shim_sock = root / "idle_shim.sock"
                shim_srv.bind(os.fspath(shim_sock))
                shim_srv.listen(4)
                shim_idle = LoopbackUdsShim(shim_sock, max_conns=2, idle_timeout_s=0.05)
                p_idle = shim_idle.start()
                try:
                    c_idle = socket.create_connection(("127.0.0.1", p_idle), timeout=1.0)
                    u_peer, _ = shim_srv.accept()
                    time.sleep(0.15)
                    self.assertEqual(c_idle.recv(16), b"")
                    c_idle.close()
                    u_peer.close()
                finally:
                    shim_idle.stop()
                # Stop shim while a connection is actively spliced (covers active socket teardown & stop_event)
                shim_active = LoopbackUdsShim(shim_sock, max_conns=2, idle_timeout_s=5.0)
                p_act = shim_active.start()
                c_act = socket.create_connection(("127.0.0.1", p_act), timeout=1.0)
                u_act, _ = shim_srv.accept()
                time.sleep(0.05)
                shim_active.stop()
                c_act.close()
                u_act.close()
                shim_srv.close()
            finally:
                shim_bad.stop()


class Slice2LoopbackSplicerTests(unittest.TestCase):
    """Full unit and branch tests for oc_egress.loopback_splicer (in-pod splicer + host -P / PRD D forwarder)."""

    def test_port_policy_and_proc_net_tcp_parser(self) -> None:
        from oc_egress.loopback_splicer import (
            CHROMIUM_DEVTOOLS_PORT,
            POSTGRES_PORT,
            SplicePortPolicy,
            effective_sensitive_ports,
            parse_proc_net_tcp_listening_ports,
            scan_pod_listening_ports,
        )

        # Sensitive-port denylist with and without Postgres
        denied_default = effective_sensitive_ports()
        self.assertIn(CHROMIUM_DEVTOOLS_PORT, denied_default)
        self.assertIn(8401, denied_default)
        self.assertIn(8416, denied_default)
        self.assertIn(POSTGRES_PORT, denied_default)
        denied_pg_ok = effective_sensitive_ports(allow_postgres=True, extra_denied_ports=frozenset({2375}))
        self.assertNotIn(POSTGRES_PORT, denied_pg_ok)
        self.assertIn(2375, denied_pg_ok)
        with self.assertRaises(ValueError):
            effective_sensitive_ports(extra_denied_ports=frozenset({0}))

        # SplicePortPolicy validation and evaluation
        with self.assertRaises(ValueError):
            SplicePortPolicy(static_ports=frozenset({9222}))
        with self.assertRaises(ValueError):
            SplicePortPolicy(static_ports=frozenset({True}))  # type: ignore[arg-type]

        pol_static = SplicePortPolicy(static_ports=frozenset({80, 3000}))
        self.assertTrue(pol_static.is_port_allowed(80))
        self.assertTrue(pol_static.is_port_allowed(3000))
        self.assertFalse(pol_static.is_port_allowed(4000))
        self.assertFalse(pol_static.is_port_allowed(9222))
        self.assertFalse(pol_static.is_port_allowed(True))
        self.assertFalse(pol_static.is_port_allowed(0))

        pol_dyn = SplicePortPolicy(allow_dynamic_unprivileged=True)
        self.assertTrue(pol_dyn.is_port_allowed(3000))
        self.assertFalse(pol_dyn.is_port_allowed(80))
        self.assertFalse(pol_dyn.is_port_allowed(5432))
        self.assertFalse(pol_dyn.is_port_allowed(8405))
        self.assertFalse(pol_dyn.is_port_allowed(9222))

        # /proc/<pid>/net/tcp{,6} parsing
        sample_tcp = "\n".join(
            [
                "  sl  local_address rem_address   st tx_queue rx_queue",
                "   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000",  # 3000 LISTEN
                "   1: 0100007F:1F90 0100007F:9999 01 00000000:00000000",  # 8080 ESTABLISHED (ignored)
                "   2: badfield",
                "   3: NOSEP 00000000:0000 0A 00",
                "   4: 0100007F:ZZZZ 00000000:0000 0A 00",
                "   5: 0100007F:0000 00000000:0000 0A 00",  # port 0 ignored
            ]
        )
        self.assertEqual(parse_proc_net_tcp_listening_ports(sample_tcp), frozenset({3000}))

        with tempfile.TemporaryDirectory() as td:
            proc_root = Path(td)
            net_dir = proc_root / "4242" / "net"
            net_dir.mkdir(parents=True)
            (net_dir / "tcp").write_text(sample_tcp + "\n", encoding="ascii")
            # tcp6 missing -> gracefully skipped
            self.assertEqual(scan_pod_listening_ports(4242, proc_root=proc_root), (3000,))
            with self.assertRaises(ValueError):
                scan_pod_listening_ports(0, proc_root=proc_root)

    def test_in_pod_splicer_and_host_forwarder_end_to_end_static_and_dynamic(self) -> None:
        from oc_egress.loopback_splicer import (
            HostLoopbackForwarder,
            InPodLoopbackSplicer,
            SplicePortPolicy,
        )

        nonce = "12" * 32

        # Start two mock 127.0.0.1-only agent echo servers
        def _start_echo() -> tuple[socket.socket, int, threading.Thread, threading.Event]:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(8)
            srv.settimeout(0.2)
            stop = threading.Event()
            port = int(srv.getsockname()[1])

            def _serve() -> None:
                while not stop.is_set():
                    try:
                        c, _ = srv.accept()
                    except TimeoutError:
                        continue
                    except OSError:
                        break
                    try:
                        data = c.recv(1024)
                        c.sendall(b"ECHO:" + data)
                    except OSError:
                        pass
                    finally:
                        c.close()

            th = threading.Thread(target=_serve, daemon=True)
            th.start()
            return srv, port, th, stop

        echo1_srv, echo1_port, echo1_th, echo1_stop = _start_echo()
        echo2_srv, echo2_port, echo2_th, echo2_stop = _start_echo()

        try:
            with tempfile.TemporaryDirectory() as td:
                splice_dir = Path(td)
                sock_path = splice_dir / "splice.sock"
                policy = SplicePortPolicy(static_ports=frozenset({echo1_port}), allow_dynamic_unprivileged=True)

                # Constructor validation branches
                with self.assertRaises(ValueError):
                    InPodLoopbackSplicer(sock_path, nonce, policy, expected_peer_uid=-1)
                with self.assertRaises(ValueError):
                    InPodLoopbackSplicer(sock_path, nonce, policy, max_conns=0)
                with self.assertRaises(ValueError):
                    InPodLoopbackSplicer(sock_path, nonce, policy, header_timeout_s=0)
                with self.assertRaises(ValueError):
                    HostLoopbackForwarder(splice_dir, os.getpid(), nonce, policy, static_bind_ip="0.0.0.0")
                with self.assertRaises(ValueError):
                    HostLoopbackForwarder(splice_dir, os.getpid(), nonce, policy, static_bind_ip="not-an-ip")
                with self.assertRaises(ValueError):
                    HostLoopbackForwarder(splice_dir, os.getpid(), nonce, policy, static_bindings={-1: echo1_port})
                with self.assertRaises(ValueError):
                    HostLoopbackForwarder(
                        splice_dir,
                        os.getpid(),
                        nonce,
                        SplicePortPolicy(static_ports=frozenset({echo1_port})),
                        static_bindings={0: echo2_port},
                    )

                splicer = InPodLoopbackSplicer(sock_path, nonce, policy, max_conns=4, header_timeout_s=1.0)
                splicer.start()

                # Direct UDS negative auth/policy/dial/header checks on InPodLoopbackSplicer
                def _raw_splice_req(raw: bytes | None) -> bytes:
                    cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    cli.settimeout(2.0)
                    cli.connect(os.fspath(sock_path))
                    try:
                        if raw is not None:
                            cli.sendall(raw)
                        else:
                            cli.shutdown(socket.SHUT_WR)
                        return cli.recv(1024)
                    finally:
                        cli.close()

                self.assertIn(b'"ok":false', _raw_splice_req(None))
                self.assertIn(b'"invalid_json"', _raw_splice_req(b"{bad\n"))
                self.assertIn(b'"invalid_json"', _raw_splice_req(b'{"nonce":"a","nonce":"b"}\n'))
                self.assertIn(b'"invalid_header"', _raw_splice_req(b'{"nonce":"' + nonce.encode() + b'"}\n'))
                self.assertIn(b'"invalid_nonce"', _raw_splice_req(b'{"nonce":"short","port":80}\n'))
                self.assertIn(b'"invalid_port"', _raw_splice_req(b'{"nonce":"' + nonce.encode() + b'","port":true}\n'))
                self.assertIn(
                    b'"nonce_mismatch"',
                    _raw_splice_req(b'{"nonce":"' + ("34" * 32).encode() + b'","port":' + str(echo1_port).encode() + b"}\n"),
                )
                self.assertIn(
                    b'"port_denied"',
                    _raw_splice_req(b'{"nonce":"' + nonce.encode() + b'","port":9222}\n'),
                )
                # Dial failure to closed unused port
                closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                closed_sock.bind(("127.0.0.1", 0))
                closed_port = int(closed_sock.getsockname()[1])
                closed_sock.close()
                self.assertIn(
                    b'"dial_failed"',
                    _raw_splice_req(b'{"nonce":"' + nonce.encode() + b'","port":' + str(closed_port).encode() + b"}\n"),
                )
                # Pipelined payload arriving in same buffer after header is forwarded cleanly
                pipe_cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                pipe_cli.settimeout(2.0)
                pipe_cli.connect(os.fspath(sock_path))
                try:
                    hdr = f'{{"nonce":"{nonce}","port":{echo1_port}}}\n'.encode()
                    pipe_cli.sendall(hdr + b"PIPELINED")
                    resp_data = pipe_cli.recv(1024)
                    while b"ECHO:PIPELINED" not in resp_data:
                        resp_data += pipe_cli.recv(1024)
                    self.assertIn(b'{"ok":true}\n', resp_data)
                finally:
                    pipe_cli.close()

                # Host forwarder: static -P + PRD D dynamic 127.0.1.7 binding, cap, and unbinding
                from oc_egress.loopback_splicer import ForwarderLimits

                live_ports: list[int] = [echo2_port, 9222, 8401, 5432, 60001, 60002]
                fwd = HostLoopbackForwarder(
                    splice_dir,
                    os.getpid(),
                    nonce,
                    policy,
                    static_bindings={0: echo1_port},
                    dynamic_bind_ip="127.0.1.7",
                    dynamic_scanner=lambda: tuple(live_ports),
                    limits=ForwarderLimits(
                        max_dynamic_ports=2,
                        dynamic_poll_interval_s=0.05,
                        max_conns=4,
                        header_timeout_s=1.0,
                    ),
                )
                fwd.start()
                try:
                    # Static -P forwarding round-trip AND TCP half-close (HTTP/1.0 SHUT_WR)
                    static_host_port = next(iter(fwd.bound_static_ports.keys()))
                    with socket.create_connection(("127.0.0.1", static_host_port), timeout=2.0) as c1:
                        c1.sendall(b"STATIC-OK")
                        c1.shutdown(socket.SHUT_WR)
                        chunks: list[bytes] = []
                        while True:
                            part = c1.recv(64)
                            if not part:
                                break
                            chunks.append(part)
                        self.assertEqual(b"".join(chunks), b"ECHO:STATIC-OK")

                    # PRD D dynamic binding: sensitive ports skipped, capped at max_dynamic_ports=2
                    self.assertNotIn(9222, fwd.bound_dynamic_ports)
                    self.assertNotIn(8401, fwd.bound_dynamic_ports)
                    self.assertNotIn(5432, fwd.bound_dynamic_ports)
                    self.assertLessEqual(len(fwd.bound_dynamic_ports), 2)
                    self.assertGreaterEqual(fwd.dynamic_cap_ignored_count, 1)
                    if echo2_port in fwd.bound_dynamic_ports:
                        with socket.create_connection(("127.0.1.7", echo2_port), timeout=2.0) as c2:
                            c2.sendall(b"DYNAMIC-OK")
                            self.assertEqual(c2.recv(64), b"ECHO:DYNAMIC-OK")

                    # Dynamic unbinding when pod listener closes
                    live_ports[:] = []
                    self.assertEqual(fwd.sync_dynamic_listeners(), ())
                finally:
                    fwd.stop()

                # No-dynamic forwarder sync_dynamic_listeners returns ()
                fwd_nod = HostLoopbackForwarder(splice_dir, os.getpid(), nonce, policy)
                self.assertEqual(fwd_nod.sync_dynamic_listeners(), ())
                fwd_nod.stop()

                # Start error rolls back cleanly (binding invalid duplicate path)
                with self.assertRaises(OSError):
                    splicer_dup = InPodLoopbackSplicer(sock_path, nonce, policy)
                    splicer_dup.start()

                # Splicer peer_uid mismatch rejection
                splicer_uid = InPodLoopbackSplicer(
                    splice_dir / "uid.sock", nonce, policy, expected_peer_uid=os.getuid() + 1
                )
                splicer_uid.start()
                try:
                    c_uid = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    c_uid.settimeout(2.0)
                    c_uid.connect(os.fspath(splice_dir / "uid.sock"))
                    try:
                        self.assertIn(b"peer_uid_mismatch", c_uid.recv(256))
                    finally:
                        c_uid.close()
                finally:
                    splicer_uid.stop()

                splicer.stop()
        finally:
            echo1_stop.set()
            echo2_stop.set()
            echo1_srv.close()
            echo2_srv.close()
            echo1_th.join(timeout=2.0)
            echo2_th.join(timeout=2.0)

    def test_loopback_splicer_edge_branches_and_cli_entrypoint(self) -> None:
        import contextlib
        import io
        import runpy
        import signal
        import sys
        from oc_egress import loopback_splicer as ls
        from oc_egress import shim as shim_mod

        nonce = "56" * 32
        policy = ls.SplicePortPolicy(static_ports=frozenset({3000}), allow_dynamic_unprivileged=True)

        # Float NaN/Inf, dial_host loopback validation, sock_name/uid validation, and dynamic policy enforcement
        fake_sock_path = Path("/run/oc-egress-test/x.sock")
        fake_dir_path = Path("/run/oc-egress-test")
        with self.assertRaises(ValueError):
            ls.InPodLoopbackSplicer(fake_sock_path, nonce, policy, header_timeout_s=float("nan"))
        with self.assertRaises(ValueError):
            ls.InPodLoopbackSplicer(fake_sock_path, nonce, policy, dial_host="not-an-ip")
        with self.assertRaises(ValueError):
            ls.InPodLoopbackSplicer(fake_sock_path, nonce, policy, dial_host="10.0.0.1")
        with self.assertRaises(ValueError):
            ls.HostLoopbackForwarder(fake_dir_path, os.getpid(), nonce, policy, sock_name="../escape")
        with self.assertRaises(ValueError):
            ls.HostLoopbackForwarder(fake_dir_path, os.getpid(), nonce, policy, expected_splicer_uid=-1)
        with self.assertRaises(ValueError):
            ls.HostLoopbackForwarder(fake_dir_path, os.getpid(), nonce, policy, dynamic_bind_ip="127.0.1.7")
        with self.assertRaises(ValueError):
            ls.HostLoopbackForwarder(fake_dir_path, os.getpid(), nonce, policy, dynamic_scanner=lambda: ())

        # Regression: static-only policy must not allow dynamic forwarding or privileged port 80
        pol_static_only = ls.SplicePortPolicy(static_ports=frozenset({45123}), allow_dynamic_unprivileged=False)
        self.assertFalse(pol_static_only.is_dynamic_port_allowed(45123))
        with self.assertRaises(ValueError):
            ls.HostLoopbackForwarder(
                fake_dir_path,
                os.getpid(),
                nonce,
                pol_static_only,
                dynamic_bind_ip="127.0.1.7",
                dynamic_scanner=lambda: (45123,),
            )
        pol_priv_static = ls.SplicePortPolicy(static_ports=frozenset({80}), allow_dynamic_unprivileged=True)
        self.assertFalse(pol_priv_static.is_dynamic_port_allowed(80))
        self.assertFalse(pol_priv_static.is_dynamic_port_allowed(True))
        self.assertTrue(pol_priv_static.is_dynamic_port_allowed(45124))
        bound_attempts: list[int] = []
        fwd_priv = ls.HostLoopbackForwarder(
            fake_dir_path,
            os.getpid(),
            nonce,
            pol_priv_static,
            dynamic_bind_ip="127.0.1.9",
            dynamic_scanner=lambda: (80, 80, 45124, 45124),
        )
        try:
            real_bind_priv = fwd_priv._bind_listener

            def _record_bind(bind_ip: str, host_port: int, pod_port: int) -> ls._BoundListener:
                bound_attempts.append(host_port)
                return real_bind_priv(bind_ip, host_port, pod_port)

            with patch.object(fwd_priv, "_bind_listener", side_effect=_record_bind):
                self.assertEqual(fwd_priv.sync_dynamic_listeners(), (45124,))
            self.assertEqual(bound_attempts, [45124])
        finally:
            fwd_priv.stop()

        # _dial_pod_loopback IPv6 fallback + explicit ::1 failure path
        with patch(
            "oc_egress.loopback_splicer.socket.create_connection",
            side_effect=[OSError("v4 refused"), MagicMock()],
        ) as m_conn:
            ls._dial_pod_loopback("127.0.0.1", 3000, 1.0)
            self.assertEqual(m_conn.call_count, 2)
        with (
            patch("oc_egress.loopback_splicer.socket.create_connection", side_effect=OSError("v6 refused")),
            self.assertRaises(OSError),
        ):
            ls._dial_pod_loopback("::1", 3000, 1.0)

        # _spawn_bounded_worker slot exhaustion and thread-start failure release slot
        sem = threading.BoundedSemaphore(1)
        sem.acquire()
        s_drop = MagicMock()
        self.assertFalse(ls._spawn_bounded_worker(sem, s_drop, lambda: None, (), "t"))
        s_drop.close.assert_called_once()
        sem.release()

        s_fail = MagicMock()
        with (
            patch("oc_egress.loopback_splicer.threading.Thread.start", side_effect=RuntimeError("no thread")),
            self.assertRaises(RuntimeError),
        ):
            ls._spawn_bounded_worker(sem, s_fail, lambda: None, (), "t")
        s_fail.close.assert_called_once()
        self.assertTrue(sem.acquire(blocking=False))
        sem.release()

        # Regression: sendall_bounded BlockingIOError + splice_streams full-duplex 2 MiB + half-close
        stop_none = threading.Event()
        fake_nb = MagicMock()
        fake_nb.gettimeout.return_value = None
        fake_nb.send.side_effect = [BlockingIOError(), 3]
        with patch("oc_egress.shim.select.select", return_value=([], [fake_nb], [])):
            self.assertTrue(shim_mod.sendall_bounded(fake_nb, b"abc", 1.0, stop_none))

        # Direct unit tests for _splice_read/_splice_write BlockingIOError and written<=0
        ro, wo = [True, True], [True, True]
        buf_test = bytearray()
        nb_src = MagicMock()
        nb_src.recv.side_effect = BlockingIOError()
        self.assertFalse(shim_mod._splice_read(nb_src, MagicMock(), buf_test, ro, wo, 0))
        nb_dst = MagicMock()
        nb_dst.send.side_effect = [BlockingIOError(), 0]
        buf_w = bytearray(b"xy")
        self.assertFalse(shim_mod._splice_write(nb_dst, buf_w, ro, wo, 0))
        self.assertFalse(shim_mod._splice_write(nb_dst, buf_w, ro, wo, 0))
        self.assertFalse(wo[0])

        # Spurious readiness (BlockingIOError inside splice_streams) does not reset idle timer
        spurious_stop = threading.Event()
        sp_a, sp_b = MagicMock(), MagicMock()
        sp_a.recv.side_effect = BlockingIOError()

        def _spurious_select(*_args: object) -> tuple[list[object], list[object], list[object]]:
            spurious_stop.set()
            return ([sp_a], [], [])

        with patch("oc_egress.shim.select.select", side_effect=_spurious_select):
            shim_mod.splice_streams(sp_a, sp_b, 1.0, spurious_stop)

        # Half-close with pending initial buffer drains before SHUT_WR
        hc_a, hc_b = socket.socketpair()
        hc_c, hc_d = socket.socketpair()
        try:
            hc_a.shutdown(socket.SHUT_WR)
            t_hc = threading.Thread(
                target=shim_mod.splice_streams,
                args=(hc_b, hc_c, 2.0, threading.Event()),
                kwargs={"initial_a_to_b": b"PENDING"},
                daemon=True,
            )
            t_hc.start()
            got_req = bytearray()
            while True:
                p = hc_d.recv(64)
                if not p:
                    break
                got_req.extend(p)
            self.assertEqual(bytes(got_req), b"PENDING")
            hc_d.sendall(b"HTTP-RESP")
            hc_d.shutdown(socket.SHUT_WR)
            got_resp = bytearray()
            while True:
                p = hc_a.recv(64)
                if not p:
                    break
                got_resp.extend(p)
            t_hc.join(timeout=2.0)
            self.assertEqual(bytes(got_resp), b"HTTP-RESP")
        finally:
            for s in (hc_a, hc_b, hc_c, hc_d):
                s.close()

        # Simultaneous 2 MiB <-> 2 MiB full-duplex transfer completes with zero deadlock
        payload_a = b"A" * (2 * 1024 * 1024)
        payload_b = b"B" * (2 * 1024 * 1024)
        fd_a1, fd_a2 = socket.socketpair()
        fd_b1, fd_b2 = socket.socketpair()
        recvd_at_a: list[bytes] = []
        recvd_at_b: list[bytes] = []
        try:
            def _drive_peer(sock: socket.socket, send_data: bytes, out: list[bytes]) -> None:
                def _sender() -> None:
                    sock.sendall(send_data)
                    sock.shutdown(socket.SHUT_WR)

                st_th = threading.Thread(target=_sender, daemon=True)
                st_th.start()
                buf = bytearray()
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
                st_th.join(timeout=5.0)
                out.append(bytes(buf))

            t_sp = threading.Thread(
                target=shim_mod.splice_streams,
                args=(fd_a2, fd_b1, 5.0, threading.Event()),
                daemon=True,
            )
            t_pa = threading.Thread(target=_drive_peer, args=(fd_a1, payload_a, recvd_at_a), daemon=True)
            t_pb = threading.Thread(target=_drive_peer, args=(fd_b2, payload_b, recvd_at_b), daemon=True)
            t_sp.start()
            t_pa.start()
            t_pb.start()
            t_pa.join(timeout=10.0)
            t_pb.join(timeout=10.0)
            t_sp.join(timeout=5.0)
            self.assertEqual(len(recvd_at_a[0]), len(payload_b))
            self.assertEqual(len(recvd_at_b[0]), len(payload_a))
        finally:
            for s in (fd_a1, fd_a2, fd_b1, fd_b2):
                s.close()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Symlink sock_path rejected before bind
            sym_sock = root / "sym.sock"
            sym_sock.symlink_to(root / "target.sock")
            with self.assertRaises(PermissionError):
                ls.InPodLoopbackSplicer(sym_sock, nonce, policy).start()

            # Regression: startup failure after bind (listen or Thread.start) closes listener and unlinks owned socket
            fail_sock = root / "fail_after_bind.sock"
            sp_fail = ls.InPodLoopbackSplicer(fail_sock, nonce, policy)
            with (
                patch.object(socket.socket, "listen", side_effect=OSError("listen failed")),
                self.assertRaises(OSError),
            ):
                sp_fail.start()
            self.assertFalse(fail_sock.exists())

            thread_fail_sock = root / "fail_thread_start.sock"
            sp_tfail = ls.InPodLoopbackSplicer(thread_fail_sock, nonce, policy)
            created_socks: list[socket.socket] = []
            real_sock_cls = socket.socket

            def _track_sock(*args: object, **kwargs: object) -> socket.socket:
                s = real_sock_cls(*args, **kwargs)  # type: ignore[arg-type]
                created_socks.append(s)
                return s

            with (
                patch("oc_egress.loopback_splicer.socket.socket", side_effect=_track_sock),
                patch("oc_egress.loopback_splicer.threading.Thread.start", side_effect=RuntimeError("no thread")),
                self.assertRaises(RuntimeError),
            ):
                sp_tfail.start()
            self.assertFalse(thread_fail_sock.exists())
            self.assertIsNone(sp_tfail._srv)
            self.assertIsNone(sp_tfail._thread)
            self.assertEqual(created_socks[-1].fileno(), -1)

            # HostLoopbackForwarder _bind_listener and watcher Thread.start failure close sockets cleanly
            fwd_tfail = ls.HostLoopbackForwarder(root, os.getpid(), nonce, policy, static_bindings={0: 3000})
            fwd_socks: list[socket.socket] = []

            def _track_fwd_sock(*args: object, **kwargs: object) -> socket.socket:
                s = real_sock_cls(*args, **kwargs)  # type: ignore[arg-type]
                fwd_socks.append(s)
                return s

            with (
                patch("oc_egress.loopback_splicer.socket.socket", side_effect=_track_fwd_sock),
                patch("oc_egress.loopback_splicer.threading.Thread.start", side_effect=RuntimeError("no thread")),
                self.assertRaises(RuntimeError),
            ):
                fwd_tfail.start()
            self.assertEqual(fwd_socks[-1].fileno(), -1)
            self.assertEqual(fwd_tfail.bound_static_ports, {})

            # Watcher thread start failure rolls back static listener without joining an unstarted watcher thread
            fwd_wfail = ls.HostLoopbackForwarder(
                root,
                os.getpid(),
                nonce,
                policy,
                static_bindings={0: 3000},
                dynamic_bind_ip="127.0.1.9",
                dynamic_scanner=lambda: (),
            )
            real_tstart = threading.Thread.start

            def _fail_watcher_start(self_t: threading.Thread) -> None:
                if self_t.name == "oc-egress-dyn-watch":
                    raise RuntimeError("watcher thread failed")
                real_tstart(self_t)

            with (
                patch.object(threading.Thread, "start", _fail_watcher_start),
                self.assertRaises(RuntimeError),
            ):
                fwd_wfail.start()
            self.assertEqual(fwd_wfail.bound_static_ports, {})
            self.assertIsNone(fwd_wfail._watcher_thread)

            restart_sock = root / "restart.sock"
            sp_r1 = ls.InPodLoopbackSplicer(restart_sock, nonce, policy)
            sp_r1.start()
            self.assertTrue(restart_sock.exists())
            sp_r1.stop()
            self.assertFalse(restart_sock.exists())
            # Restart on identical path succeeds cleanly
            sp_r2 = ls.InPodLoopbackSplicer(restart_sock, nonce, policy)
            sp_r2.start()
            # Swap in a foreign regular file before stop -> stop MUST NOT unlink foreign inode!
            restart_sock.unlink()
            restart_sock.write_text("foreign", encoding="ascii")
            sp_r2.stop()
            self.assertTrue(restart_sock.exists())
            self.assertEqual(restart_sock.read_text(encoding="ascii"), "foreign")

            # InPodLoopbackSplicer splice OSError, active stop, double stop
            sp = ls.InPodLoopbackSplicer(root / "sp.sock", nonce, policy, max_conns=2)
            s_c, s_d = socket.socketpair()
            try:
                sp._slots.acquire()
                fake_up2 = MagicMock()
                s_d.sendall(f'{{"nonce":"{nonce}","port":3000}}\n'.encode())
                with (
                    patch("oc_egress.loopback_splicer._dial_pod_loopback", return_value=fake_up2),
                    patch("oc_egress.loopback_splicer.splice_streams", side_effect=OSError("reset")),
                ):
                    sp._handle_conn(s_c)
            finally:
                s_d.close()

            # Active socket shutdown during stop() + idempotent second stop() + stopped _accept_loop exit
            active_s = MagicMock()
            sp._register(active_s)
            sp.stop()
            active_s.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            sp._accept_loop(MagicMock())
            sp.stop()

            # HostLoopbackForwarder edge branches: static-only start, bind error rollback, dynamic preserve/OSError/stop race
            fwd_static = ls.HostLoopbackForwarder(root, os.getpid(), nonce, policy, static_bindings={0: 3000})
            fwd_static.start()
            try:
                self.assertEqual(len(fwd_static.bound_static_ports), 1)
                busy_port = next(iter(fwd_static.bound_static_ports.keys()))
                fwd_busy = ls.HostLoopbackForwarder(root, os.getpid(), nonce, policy, static_bindings={busy_port: 3000})
                with (
                    patch("oc_egress.loopback_splicer.socket.socket.bind", side_effect=OSError("in use")),
                    self.assertRaises(OSError),
                ):
                    fwd_busy.start()
            finally:
                active_f = MagicMock()
                fwd_static._register(active_f)
                fwd_static.stop()
                active_f.shutdown.assert_called_once_with(socket.SHUT_RDWR)

            # Dynamic preserve already-bound port, skip OSError port, and close aborted listener on stop race
            dyn_ports = [45001, 45002]
            fwd_dyn = ls.HostLoopbackForwarder(
                root,
                os.getpid(),
                nonce,
                policy,
                dynamic_bind_ip="127.0.1.8",
                dynamic_scanner=lambda: tuple(dyn_ports),
            )
            try:
                real_bind = fwd_dyn._bind_listener

                def _selective_bind(bind_ip: str, host_port: int, pod_port: int) -> ls._BoundListener:
                    if host_port == 45002:
                        raise OSError("busy")
                    return real_bind(bind_ip, host_port, pod_port)

                with patch.object(fwd_dyn, "_bind_listener", side_effect=_selective_bind):
                    bound1 = fwd_dyn.sync_dynamic_listeners()
                self.assertEqual(bound1, (45001,))
                dyn_ports[:] = [45001]
                self.assertEqual(fwd_dyn.sync_dynamic_listeners(), (45001,))
                dyn_ports[:] = [45001, 45003]
                fwd_dyn._stop.set()
                fwd_dyn.sync_dynamic_listeners()
                self.assertNotIn(45003, fwd_dyn.bound_dynamic_ports)
            finally:
                fwd_dyn.stop()

            # _open_spliced_uds EOF, refused reply, non-bool {"ok": 1} rejection, and _handle_client error branches
            fwd_cli = ls.HostLoopbackForwarder(root, os.getpid(), nonce, policy, limits=ls.ForwarderLimits(max_conns=2))
            u1, u2 = socket.socketpair()
            u2.shutdown(socket.SHUT_WR)
            try:
                with (
                    patch("oc_egress.loopback_splicer.connect_control_uds_safe", return_value=u1),
                    self.assertRaises(PermissionError),
                ):
                    fwd_cli._open_spliced_uds(3000)
            finally:
                u2.close()

            for bad_reply in (b'{"ok":false,"err":"port_denied"}\n', b'{"ok":1}\n', b'["ok"]\n'):
                u3, u4 = socket.socketpair()
                u4.sendall(bad_reply)
                with (
                    patch("oc_egress.loopback_splicer.connect_control_uds_safe", return_value=u3),
                    self.assertRaises(PermissionError),
                ):
                    fwd_cli._open_spliced_uds(3000)
                u4.close()

            c1, c2 = socket.socketpair()
            fwd_cli._slots.acquire()
            with patch.object(fwd_cli, "_open_spliced_uds", side_effect=PermissionError("denied")):
                fwd_cli._handle_client(c1, 3000)
            c2.close()

            from collections.abc import Callable

            # run_splicer_cli (signal install + stop_event + direct script __main__ bootstrap)
            nonce_file = root / "splice.nonce"
            nonce_file.write_text(nonce + "\n", encoding="ascii")
            cli_sock = root / "cli.sock"
            installed: dict[int, Callable[[int, object], None]] = {}

            def _capture_sig(sig: int, handler: Callable[[int, object], None]) -> None:
                installed[sig] = handler

            stop_evt = threading.Event()
            stop_evt.set()
            rc_nosig = ls.run_splicer_cli(
                ["--static-port", "3000", "--allow-dynamic-unprivileged"],
                sock_path=cli_sock,
                nonce_path=nonce_file,
                stop_event=stop_evt,
                install_signals=False,
            )
            self.assertEqual(rc_nosig, 0)

            cli_sock2 = root / "cli2.sock"
            stopper2 = threading.Event()

            def _trigger_sigterm() -> None:
                while signal.SIGTERM not in installed:
                    threading.Event().wait(0.01)
                installed[signal.SIGTERM](signal.SIGTERM, None)

            t_sig = threading.Thread(target=_trigger_sigterm, daemon=True)
            t_sig.start()
            with patch("oc_egress.loopback_splicer.signal.signal", side_effect=_capture_sig):
                rc_sig = ls.run_splicer_cli(
                    [],
                    sock_path=cli_sock2,
                    nonce_path=nonce_file,
                    stop_event=stopper2,
                    install_signals=True,
                )
            t_sig.join(timeout=2.0)
            self.assertEqual(rc_sig, 0)
            self.assertTrue(stopper2.is_set())

            assert ls.__file__ is not None
            orig_path = list(sys.path)
            try:
                with (
                    patch.object(sys, "argv", [ls.__file__, "--help"]),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    with self.assertRaises(SystemExit) as cm:
                        runpy.run_path(ls.__file__, run_name="__main__")
                    self.assertEqual(cm.exception.code, 0)
            finally:
                sys.path[:] = orig_path


class Slice1RelayAndShimCliTests(unittest.TestCase):
    """CLI entrypoint tests covering oc_egress.relay.main and oc_egress.shim.main."""

    def test_relay_cli_main_handshake_snapshot_revoke_and_signal(self) -> None:
        import contextlib
        import io
        import runpy
        import signal
        import sys
        from typing import Any, Callable
        from oc_egress import relay as relay_mod
        from oc_egress.control_ipc import encode_control_frame, read_control_line
        from oc_egress.launcher import write_launch_nonce

        with tempfile.TemporaryDirectory(prefix="oc-egress-rcli-") as tmp:
            root = Path(tmp)
            nonce_dir = root / "nonce"
            nonce = write_launch_nonce(nonce_dir)
            egress_sock = root / "relay.sock"
            ctrl_sock = root / "hostview.sock"

            # Run 1: authenticate, push snapshot, send revoke frame (exercises on_snapshot & on_revoke)
            def _host_client() -> None:
                deadline = time.monotonic() + 5.0
                while not ctrl_sock.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(3.0)
                    s.connect(os.fspath(ctrl_sock))
                    s.sendall(encode_control_frame({"op": "hello", "nonce": nonce}))
                    reply = read_control_line(s, bytearray(), timeout_s=2.0)
                    self.assertIsNotNone(reply)
                    snap = HostSnapshot(
                        host_ips=frozenset({ipaddress.IPv4Address("192.0.2.10")}),
                        host_and_onlink_prefixes=(),
                        ipv6_only_nat64=False,
                        network_specific_pref64s=(),
                        ref_v4_low=None,
                        ref_v4_high=None,
                        ref_v6_low=None,
                        ref_v6_high=None,
                        captured_at=time.monotonic(),
                    )
                    s.sendall(encode_control_frame({"op": "snapshot", "snapshot": snap.to_dict()}))
                    time.sleep(0.05)
                    s.sendall(encode_control_frame({"op": "revoke"}))

            t_client = threading.Thread(target=_host_client, daemon=True)
            t_client.start()
            rc = relay_mod.main(
                [
                    "--instance-id",
                    "inst-cli",
                    "--egress-sock",
                    os.fspath(egress_sock),
                    "--ctrl-sock",
                    os.fspath(ctrl_sock),
                    "--nonce-file",
                    os.fspath(nonce_dir / "control.nonce"),
                    "--step",
                    "resolve",
                    "--allow-host",
                    "registry.npmjs.org",
                    "--auth-timeout",
                    "5.0",
                ],
                nonce_dir=nonce_dir,
            )
            t_client.join(timeout=3.0)
            self.assertEqual(rc, 0)

            # Run 2: explicit --allow-port and SIGTERM handler wakeup during wait loop
            installed: dict[int, Callable[[int, object], None]] = {}

            def _capture_sig(sig: int, handler: Callable[[int, object], None]) -> Any:
                installed[int(sig)] = handler
                return signal.SIG_DFL

            egress_sock2 = root / "relay2.sock"
            ctrl_sock2 = root / "hostview2.sock"

            def _host_client_sig() -> None:
                deadline = time.monotonic() + 5.0
                while not ctrl_sock2.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(3.0)
                    s.connect(os.fspath(ctrl_sock2))
                    s.sendall(encode_control_frame({"op": "hello", "nonce": nonce}))
                    read_control_line(s, bytearray(), timeout_s=2.0)
                    time.sleep(0.05)
                    installed[int(signal.SIGTERM)](signal.SIGTERM, None)
                    time.sleep(0.1)

            t_sig = threading.Thread(target=_host_client_sig, daemon=True)
            t_sig.start()
            with patch("oc_egress.relay.signal.signal", side_effect=_capture_sig):
                rc2 = relay_mod.main(
                    [
                        "--instance-id",
                        "inst-cli2",
                        "--egress-sock",
                        os.fspath(egress_sock2),
                        "--ctrl-sock",
                        os.fspath(ctrl_sock2),
                        "--nonce-file",
                        os.fspath(nonce_dir / "control.nonce"),
                        "--step",
                        "resolve",
                        "--allow-host",
                        "registry.npmjs.org",
                        "--allow-port",
                        "443",
                        "--auth-timeout",
                        "5.0",
                    ],
                    nonce_dir=nonce_dir,
                )
            t_sig.join(timeout=3.0)
            self.assertEqual(rc2, 0)

            other_nonce = nonce_dir / "other"
            other_nonce.write_text(f"{nonce}\n", encoding="ascii")
            alt_nonce_dir = root / "alt-nonce"
            alt_nonce_dir.mkdir(mode=0o700)
            alt_nonce = alt_nonce_dir / "control.nonce"
            alt_nonce.write_text(f"{nonce}\n", encoding="ascii")
            egress_sock2_str = os.fspath(egress_sock2)
            ctrl_sock2_str = os.fspath(ctrl_sock2)
            traversal_nonce = os.fspath(nonce_dir / ".." / nonce_dir.name / "control.nonce")
            with patch("oc_egress.relay.read_launch_nonce", wraps=relay_mod.read_launch_nonce) as read_spy:
                for bad_nonce in (os.fspath(other_nonce), os.fspath(alt_nonce), traversal_nonce):
                    bad_nonce_argv = [
                        "--instance-id", "inst-bad-nonce", "--egress-sock", egress_sock2_str,
                        "--ctrl-sock", ctrl_sock2_str, "--nonce-file", bad_nonce,
                        "--step", "resolve", "--allow-host", "registry.npmjs.org",
                    ]
                    with self.assertRaisesRegex(ValueError, r"nonce-file must be "):
                        relay_mod.main(bad_nonce_argv)
                    with self.assertRaisesRegex(ValueError, r"nonce-file must be "):
                        relay_mod.main(bad_nonce_argv, nonce_dir=nonce_dir)
                read_spy.assert_not_called()

            for bad_timeout in ("0", "-1", "nan", "inf"):
                bad_relay_argv = [
                    "--instance-id", "inst-bad", "--egress-sock", os.fspath(egress_sock2),
                    "--ctrl-sock", os.fspath(ctrl_sock2), "--nonce-file", os.fspath(nonce_dir / "control.nonce"),
                    "--step", "resolve", "--allow-host", "registry.npmjs.org", "--auth-timeout", bad_timeout,
                ]
                with self.assertRaises(ValueError):
                    relay_mod.main(bad_relay_argv)

        with (
            patch.object(sys, "argv", ["oc_egress.relay", "--help"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as cm:
                runpy.run_module("oc_egress.relay", run_name="__main__")
            self.assertEqual(cm.exception.code, 0)

    def test_shim_cli_main_prints_ready_and_stops_on_signal(self) -> None:
        import contextlib
        import io
        import runpy
        import signal
        import sys
        from typing import Any, Callable
        from oc_egress import shim as shim_mod

        with tempfile.TemporaryDirectory(prefix="oc-egress-scli-") as tmp:
            relay_sock = Path(tmp) / "relay.sock"
            installed: dict[int, Callable[[int, object], None]] = {}

            def _capture_sig(sig: int, handler: Callable[[int, object], None]) -> Any:
                installed[int(sig)] = handler
                return signal.SIG_DFL

            buf = io.StringIO()

            def _trigger() -> None:
                deadline = time.monotonic() + 3.0
                while "READY port=" not in buf.getvalue() and time.monotonic() < deadline:
                    time.sleep(0.01)
                installed[int(signal.SIGTERM)](signal.SIGTERM, None)

            t = threading.Thread(target=_trigger, daemon=True)
            t.start()
            ready_file = Path(tmp) / "ready"
            with (
                patch("oc_egress.shim.signal.signal", side_effect=_capture_sig),
                contextlib.redirect_stdout(buf),
            ):
                rc = shim_mod.main(
                    ["--relay-sock", os.fspath(relay_sock), "--listen-port", "0", "--ready-file", os.fspath(ready_file)],
                    ready_dir=Path(tmp),
                )
            t.join(timeout=3.0)
            self.assertEqual(rc, 0)
            self.assertRegex(buf.getvalue().strip(), r"^READY port=[1-9]\d*$")
            self.assertEqual(ready_file.read_text(encoding="ascii").strip(), buf.getvalue().strip().split("=", 1)[1])

            # Arbitrary/traversal --ready-file paths are rejected before touching the filesystem.
            tmp_dir = Path(tmp)
            relay_sock_str = os.fspath(relay_sock)
            for bad_ready in (os.fspath(tmp_dir / "other"), "/etc/passwd", "/run/shim-ready/../ready"):
                bad_ready_argv = ["--relay-sock", relay_sock_str, "--listen-port", "0", "--ready-file", bad_ready]
                with self.assertRaises(ValueError):
                    shim_mod.main(bad_ready_argv, ready_dir=tmp_dir)

            # Without --ready-file also works, and invalid ports / ready-file write errors fail closed.
            buf2 = io.StringIO()
            t2 = threading.Thread(
                target=lambda: (time.sleep(0.05), installed[int(signal.SIGTERM)](signal.SIGTERM, None)),
                daemon=True,
            )
            t2.start()
            with (
                patch("oc_egress.shim.signal.signal", side_effect=_capture_sig),
                contextlib.redirect_stdout(buf2),
            ):
                self.assertEqual(shim_mod.main(["--relay-sock", os.fspath(relay_sock), "--listen-port", "0"]), 0)
            t2.join(timeout=3.0)

            for bad_port in ("-1", "65536"):
                bad_shim_argv = ["--relay-sock", os.fspath(relay_sock), "--listen-port", bad_port]
                with self.assertRaises(ValueError):
                    shim_mod.main(bad_shim_argv)
            fail_ready_dir = Path(tmp) / "fail-ready-dir"
            fail_ready_dir.mkdir(mode=0o700)
            with patch("oc_egress.shim.os.fdopen", side_effect=OSError("fdopen failed")):
                with self.assertRaises(OSError):
                    shim_mod._write_ready_file(fail_ready_dir, 18080)
            self.assertEqual(list(fail_ready_dir.iterdir()), [])
            with patch("oc_egress.shim.os.fsync", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    shim_mod._write_ready_file(fail_ready_dir, 18080)
            self.assertEqual(list(fail_ready_dir.iterdir()), [])
            with patch("oc_egress.shim.os.replace", side_effect=OSError("rename failed")):
                with self.assertRaises(OSError):
                    shim_mod._write_ready_file(fail_ready_dir, 18080)
            self.assertEqual(list(fail_ready_dir.iterdir()), [])
            unowned_tmp = fail_ready_dir / f".ready.tmp.{os.getpid()}.0011223344556677"
            unowned_tmp.write_text("keep\n", encoding="ascii")
            with patch("oc_egress.shim.secrets.token_hex", return_value="0011223344556677"):
                with self.assertRaises(FileExistsError):
                    shim_mod._write_ready_file(fail_ready_dir, 18080)
            self.assertEqual(unowned_tmp.read_text(encoding="ascii"), "keep\n")

        with (
            patch.object(sys, "argv", ["oc_egress.shim", "--help"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as cm:
                runpy.run_module("oc_egress.shim", run_name="__main__")
            self.assertEqual(cm.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
