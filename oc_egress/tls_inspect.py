"""Fragmented TLS ClientHello SNI/no-ECH inspection and Phase 1 pinned-IP verifier."""

from __future__ import annotations

import ipaddress
import select
import socket
import ssl
import struct
import time

from .config import IPAddress, normalize_hostname

TLS_CONTENT_TYPE_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01
TLS_VALID_RECORD_VERSIONS: frozenset[bytes] = frozenset({b"\x03\x01", b"\x03\x03"})
TLS_EXT_SERVER_NAME = 0x0000
TLS_EXT_ALPN = 0x0010
ECH_EXTENSION_TYPES: frozenset[int] = frozenset({0xFE0D, 0xFE0E})

_ERR_TRUNCATED = "client_hello_truncated"
_ERR_MALFORMED = "client_hello_malformed"
_ERR_TOO_LARGE = "client_hello_too_large"
_ERR_TIMEOUT = "client_hello_timeout"
_ERR_TRAILING = "client_hello_trailing_bytes"


def _read_u8(buf: bytes, offset: int) -> tuple[int, int]:
    if offset + 1 > len(buf):
        raise ValueError(_ERR_TRUNCATED)
    return buf[offset], offset + 1


def _read_u16(buf: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(buf):
        raise ValueError(_ERR_TRUNCATED)
    return struct.unpack_from("!H", buf, offset)[0], offset + 2


def _read_vec(buf: bytes, offset: int, length: int) -> tuple[bytes, int]:
    end = offset + length
    if end > len(buf):
        raise ValueError(_ERR_TRUNCATED)
    return buf[offset:end], end


def _parse_sni_extension(ext_data: bytes) -> str:
    list_len, offset = _read_u16(ext_data, 0)
    if offset + list_len != len(ext_data) or list_len == 0:
        raise ValueError("sni_invalid_list_length")
    entries: list[str] = []
    while offset < len(ext_data):
        name_type, offset = _read_u8(ext_data, offset)
        name_len, offset = _read_u16(ext_data, offset)
        name_raw, offset = _read_vec(ext_data, offset, name_len)
        if name_type != 0x00:
            raise ValueError("sni_unsupported_name_type")
        try:
            decoded = name_raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("sni_non_ascii") from exc
        normalized = normalize_hostname(decoded)
        if normalized is None:
            raise ValueError("sni_invalid_hostname")
        entries.append(normalized)
    if len(entries) != 1:
        raise ValueError("sni_multiple_entries")
    return entries[0]


def _parse_extensions(ext_block: bytes, *, http11_only: bool) -> str:
    offset = 0
    seen_types: set[int] = set()
    sni_host: str | None = None
    while offset < len(ext_block):
        ext_type, offset = _read_u16(ext_block, offset)
        ext_len, offset = _read_u16(ext_block, offset)
        ext_data, offset = _read_vec(ext_block, offset, ext_len)
        if ext_type in seen_types:
            raise ValueError("duplicate_tls_extension")
        seen_types.add(ext_type)
        if ext_type in ECH_EXTENSION_TYPES:
            raise ValueError("ech_extension_rejected")
        if ext_type == TLS_EXT_SERVER_NAME:
            sni_host = _parse_sni_extension(ext_data)
        if http11_only and ext_type == TLS_EXT_ALPN and ext_data != b"\x00\x09\x08http/1.1":
            raise ValueError("alpn_not_http11")
    if sni_host is None:
        raise ValueError("sni_missing")
    return sni_host


def _skip_client_hello_body_prefix(payload: bytes) -> int:
    # 4-byte handshake header + 2-byte version + 32-byte random = 38 bytes
    if len(payload) < 38:
        raise ValueError(_ERR_TRUNCATED)
    if payload[0] != TLS_HANDSHAKE_CLIENT_HELLO:
        raise ValueError("not_client_hello")
    hs_len = int.from_bytes(payload[1:4], "big")
    if 4 + hs_len != len(payload):
        raise ValueError("handshake_length_mismatch")
    if payload[4:6] != b"\x03\x03":
        raise ValueError("unsupported_client_hello_version")
    offset = 38
    sid_len, offset = _read_u8(payload, offset)
    _, offset = _read_vec(payload, offset, sid_len)
    cs_len, offset = _read_u16(payload, offset)
    if cs_len < 2 or cs_len % 2 != 0:
        raise ValueError("invalid_cipher_suites")
    _, offset = _read_vec(payload, offset, cs_len)
    comp_len, offset = _read_u8(payload, offset)
    if comp_len < 1:
        raise ValueError("invalid_compression_methods")
    _, offset = _read_vec(payload, offset, comp_len)
    return offset


def parse_client_hello_sni(
    handshake_payload: bytes, *, http11_only: bool = False,
) -> tuple[str | None, str | None]:
    """Parse a complete TLS ClientHello handshake message and return (sni_lower, error_reason)."""
    try:
        offset = _skip_client_hello_body_prefix(handshake_payload)
        if offset == len(handshake_payload):
            return None, "sni_missing"
        ext_total_len, offset = _read_u16(handshake_payload, offset)
        ext_block, offset = _read_vec(handshake_payload, offset, ext_total_len)
        if offset != len(handshake_payload):
            return None, _ERR_TRAILING
        return _parse_extensions(ext_block, http11_only=http11_only), None
    except ValueError as exc:
        return None, str(exc)


def _recv_exact_deadline(sock: socket.socket, count: int, deadline: float) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError(_ERR_TIMEOUT)
        ready, _, _ = select.select([sock], [], [], left)
        if not ready:
            raise TimeoutError(_ERR_TIMEOUT)
        data = sock.recv(remaining)
        if not data:
            raise ValueError(_ERR_TRUNCATED)
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _has_pipelined_data(sock: socket.socket) -> bool:
    ready, _, _ = select.select([sock], [], [], 0.0)
    return bool(ready)


def _read_one_tls_record(
    sock: socket.socket,
    remaining_budget: int,
    deadline: float,
) -> tuple[bytes, bytes]:
    if remaining_budget < 5:
        raise ValueError(_ERR_TOO_LARGE)
    header = _recv_exact_deadline(sock, 5, deadline)
    if header[0] != TLS_CONTENT_TYPE_HANDSHAKE:
        raise ValueError("non_handshake_record")
    if header[1:3] not in TLS_VALID_RECORD_VERSIONS:
        raise ValueError("unsupported_tls_record_version")
    rec_len = struct.unpack_from("!H", header, 3)[0]
    if rec_len == 0:
        raise ValueError(_ERR_MALFORMED)
    if 5 + rec_len > remaining_budget:
        raise ValueError(_ERR_TOO_LARGE)
    return header, _recv_exact_deadline(sock, rec_len, deadline)


def _handshake_expected_total(handshake: bytearray, max_bytes: int) -> int | None:
    if len(handshake) < 4:
        return None
    if handshake[0] != TLS_HANDSHAKE_CLIENT_HELLO:
        raise ValueError("not_client_hello")
    total = 4 + int.from_bytes(handshake[1:4], "big")
    if total > max_bytes:
        raise ValueError(_ERR_TOO_LARGE)
    return total


def _read_handshake_records(
    sock: socket.socket,
    max_bytes: int,
    deadline: float,
) -> tuple[bytes, bytes]:
    raw_records = bytearray()
    handshake = bytearray()
    expected_hs_total: int | None = None
    while True:
        header, fragment = _read_one_tls_record(sock, max_bytes - len(raw_records), deadline)
        raw_records.extend(header)
        raw_records.extend(fragment)
        handshake.extend(fragment)
        if expected_hs_total is None:
            expected_hs_total = _handshake_expected_total(handshake, max_bytes)
        if expected_hs_total is None:
            continue
        if len(handshake) > expected_hs_total:
            raise ValueError(_ERR_TRAILING)
        if len(handshake) == expected_hs_total:
            return bytes(raw_records), bytes(handshake)


def read_and_validate_client_hello(
    sock: socket.socket,
    expected_host: str,
    max_bytes: int = 16384,
    timeout_s: float = 5.0,
    *,
    http11_only: bool = False,
) -> tuple[bytes | None, str | None]:
    """Read fragmented TLS ClientHello records, validate SNI & no-ECH, return exact wire bytes."""
    deadline = time.monotonic() + timeout_s
    try:
        raw_records, handshake = _read_handshake_records(sock, max_bytes, deadline)
    except TimeoutError:
        return None, _ERR_TIMEOUT
    except (OSError, ValueError) as exc:
        return None, str(exc) or _ERR_MALFORMED
    if _has_pipelined_data(sock):
        return None, "pipelined_post_client_hello_bytes"
    sni, err = parse_client_hello_sni(handshake, http11_only=http11_only)
    if err is not None:
        return None, err
    if sni != expected_host.lower():
        return None, "sni_mismatch"
    return raw_records, None


def connect_pinned_ip(ip: IPAddress, port: int, timeout_s: float = 5.0) -> socket.socket | None:
    """Open a TCP socket directly to a validated pinned IP (IPV6_V6ONLY=1 for IPv6)."""
    family = socket.AF_INET6 if isinstance(ip, ipaddress.IPv6Address) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.settimeout(timeout_s)
        sock.connect((str(ip), port))
        return sock
    except OSError:
        sock.close()
        return None


def verify_upstream_tls(
    ip: IPAddress,
    port: int,
    server_hostname: str,
    timeout_s: float = 5.0,
    cafile: str | None = None,
) -> str:
    """Phase 1 Host-CA TLSv1.2+ certificate and hostname proof to a pinned IP."""
    raw_sock = connect_pinned_ip(ip, port, timeout_s=timeout_s)
    if raw_sock is None:
        return "UNREACHABLE"
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    try:
        with raw_sock, ctx.wrap_socket(
            raw_sock,
            server_hostname=server_hostname,
            do_handshake_on_connect=False,
        ) as tls_sock:
            tls_sock.settimeout(timeout_s)
            tls_sock.do_handshake()
        return "OK"
    except ssl.SSLError:
        return "TLS_CERT_ERROR"
    except OSError:
        return "UNREACHABLE"
