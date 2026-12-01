"""Single-connection opaque CONNECT policy for a credential-free OCI pull.

The guest package owns the loopback listener, firewall, service lifetime and
origin pins. The caller's TLS client owns server authentication.
"""

from collections.abc import Mapping
import ipaddress
import re
import selectors
import socket
import time
from types import MappingProxyType


class ProxyPolicyError(ValueError):
    """A CONNECT request or frozen origin map violated the acquisition policy."""


class ProxyRequestDenied(ProxyPolicyError):
    """The outer CONNECT request failed framing or authority policy."""


_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_MAX_HEADER = 8192
_MAX_LINES = 32
_MAX_LINE = 1024
_HANDSHAKE_SECONDS = 5
_MAX_TOTAL_SECONDS = 300
_MAX_IDLE_SECONDS = 30
_MAX_DIRECTION_BYTES = 1024**3
_BUFFER_BYTES = 65536
_GLOBAL_UNICAST_V6 = ipaddress.IPv6Network("2000::/3")
_CONNECT_HEADERS = {"host", "user-agent"}


def _canonical_hostname(host):
    if type(host) is not str or not 1 < len(host) <= 253:
        return False
    labels = host.split(".")
    return (len(labels) >= 2 and labels[-1][:1].isalpha()
            and all(_HOST_LABEL.fullmatch(label) for label in labels))


def _public_address(address):
    if type(address) is not str or "%" in address or len(address) > 39:
        raise ProxyPolicyError("Invalid frozen address")
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        raise ProxyPolicyError("Invalid frozen address") from None
    if str(parsed) != address:
        raise ProxyPolicyError("Noncanonical frozen address")
    if (not parsed.is_global or parsed.is_multicast or parsed.is_reserved
            or (isinstance(parsed, ipaddress.IPv6Address)
                and (parsed not in _GLOBAL_UNICAST_V6 or parsed.sixtofour is not None
                     or parsed.teredo is not None))):
        raise ProxyPolicyError("Nonpublic frozen address")
    return parsed


def _bounded_seconds(value, maximum):
    if type(value) not in (int, float) or not 0 < value <= maximum:
        raise ProxyPolicyError("Invalid CONNECT time bound")
    return value


def _close_origins(mapping):
    """Close a pre-reviewed host-to-IP map without resolving any hostname."""
    if type(mapping) is not dict or not 1 <= len(mapping) <= 16:
        raise ProxyPolicyError("Invalid frozen origin count")
    closed = {}
    for host, addresses in mapping.items():
        if (not _canonical_hostname(host) or type(addresses) is not list
                or not 1 <= len(addresses) <= 8):
            raise ProxyPolicyError("Invalid frozen origin")
        pins = []
        for address in addresses:
            _public_address(address)
            if address in pins:
                raise ProxyPolicyError("Repeated frozen address")
            pins.append(address)
        closed[host] = tuple(pins)
    return MappingProxyType(closed)


class ValidatedOrigins(Mapping[str, tuple[str, ...]]):
    """Read-only origin map constructed from plain validated data."""

    __slots__ = ("_addresses",)

    def __new__(cls, mapping):
        instance = super().__new__(cls)
        object.__setattr__(instance, "_addresses", _close_origins(mapping))
        return instance

    def __getitem__(self, key):
        return self._addresses[key]

    def __iter__(self):
        return iter(self._addresses)

    def __len__(self):
        return len(self._addresses)

    def __setattr__(self, _name, _value):
        raise AttributeError("Validated origins are immutable")

    def __delattr__(self, _name):
        raise AttributeError("Validated origins are immutable")


def validate_origins(mapping):
    """Close a pre-reviewed host-to-IP map without resolving any hostname."""
    return ValidatedOrigins(mapping)


def parse_connect(raw, origins):
    """Parse one bounded HTTP/1.1 CONNECT header in the default Go client shape."""
    if (type(raw) is not bytes or not 0 < len(raw) <= _MAX_HEADER
            or not raw.endswith(b"\r\n\r\n") or raw.count(b"\r\n\r\n") != 1):
        raise ProxyRequestDenied("Invalid CONNECT framing or pipelined bytes")
    try:
        lines = raw[:-4].decode("ascii").split("\r\n")
    except UnicodeDecodeError as error:
        raise ProxyRequestDenied("Non-ASCII CONNECT header") from error
    if (not 2 <= len(lines) <= _MAX_LINES
            or any(not line or len(line) > _MAX_LINE for line in lines)):
        raise ProxyRequestDenied("Invalid CONNECT line count or length")
    request = lines[0].split(" ")
    if len(request) != 3 or request[0] != "CONNECT" or request[2] != "HTTP/1.1":
        raise ProxyRequestDenied("Unsupported proxy request")
    authority = request[1]
    host, sep, port = authority.rpartition(":")
    if sep != ":" or port != "443" or not _canonical_hostname(host) or host not in origins:
        raise ProxyRequestDenied("CONNECT authority not in frozen map")
    seen = set()
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        key = name.lower()
        if (sep != ":" or key not in _CONNECT_HEADERS
                or key in seen or not value.startswith(" ")
                or value.strip() != value[1:]
                or any(ord(char) < 32 or ord(char) == 127 for char in value)):
            raise ProxyRequestDenied("Malformed, forbidden or repeated CONNECT header")
        seen.add(key)
        if key == "host" and value != " " + authority:
            raise ProxyRequestDenied("CONNECT Host differs from authority")
    if "host" not in seen:
        raise ProxyRequestDenied("Missing CONNECT Host")
    return host


def read_connect(client):
    """Read one header, refusing bytes received after its terminator."""
    deadline = time.monotonic() + _HANDSHAKE_SECONDS
    data = bytearray()
    while len(data) <= _MAX_HEADER:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProxyPolicyError("CONNECT header exceeded its total deadline")
        client.settimeout(remaining)
        part = client.recv(min(1024, _MAX_HEADER + 1 - len(data)))
        if not part:
            raise ProxyPolicyError("CONNECT closed before header")
        data.extend(part)
        terminator = data.find(b"\r\n\r\n")
        if terminator >= 0:
            if terminator + 4 != len(data) or len(data) > _MAX_HEADER:
                raise ProxyRequestDenied("Invalid CONNECT framing or pipelined bytes")
            if time.monotonic() >= deadline:
                raise ProxyPolicyError("CONNECT header exceeded its total deadline")
            return bytes(data)
    raise ProxyRequestDenied("CONNECT header exceeded bound")


def connect_pinned(host, origins, deadline_seconds=_HANDSHAKE_SECONDS):
    """Try only frozen numeric TCP/443 destinations; perform no DNS lookup."""
    if not _canonical_hostname(host) or host not in origins:
        raise ProxyPolicyError("Unknown pinned origin")
    addresses = origins[host]
    if type(addresses) is not tuple or not 1 <= len(addresses) <= 8:
        raise ProxyPolicyError("Invalid frozen addresses")
    pins = [_public_address(address) for address in addresses]
    deadline = time.monotonic() + _bounded_seconds(deadline_seconds, _HANDSHAKE_SECONDS)
    last_error = None
    for address in pins:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProxyPolicyError("Pinned origin connect exceeded its total deadline") from last_error
        numeric = str(address)
        if address.version == 6:
            family, destination = socket.AF_INET6, (numeric, 443, 0, 0)
        else:
            family, destination = socket.AF_INET, (numeric, 443)
        upstream = socket.socket(family, socket.SOCK_STREAM)
        transferred = False
        try:
            upstream.settimeout(remaining)
            upstream.connect(destination)
            if time.monotonic() >= deadline:
                raise ProxyPolicyError("Pinned origin connect exceeded its total deadline")
            transferred = True
            return upstream
        except OSError as error:
            last_error = error
        finally:
            if not transferred:
                upstream.close()
    raise ProxyPolicyError("Every pinned origin address failed") from last_error


def _tunnel_remaining(deadline, idle_deadline):
    now = time.monotonic()
    if now >= deadline:
        raise ProxyPolicyError("Opaque CONNECT tunnel exceeded its total deadline")
    if now >= idle_deadline:
        raise ProxyPolicyError("Opaque CONNECT tunnel exceeded its idle deadline")
    return min(deadline, idle_deadline) - now


def tunnel_opaque(client, upstream, *, total_seconds=_MAX_TOTAL_SECONDS,
                  idle_seconds=_MAX_IDLE_SECONDS, max_bytes=_MAX_DIRECTION_BYTES):
    """Pass TLS bytes without inspecting them, with bounded buffering and lifetime."""
    total_seconds = _bounded_seconds(total_seconds, _MAX_TOTAL_SECONDS)
    idle_seconds = _bounded_seconds(idle_seconds, _MAX_IDLE_SECONDS)
    if type(max_bytes) is not int or not 0 < max_bytes <= _MAX_DIRECTION_BYTES:
        raise ProxyPolicyError("Invalid opaque CONNECT byte bound")
    started = time.monotonic()
    deadline = started + total_seconds
    idle_deadline = started + idle_seconds
    sockets = (client, upstream)
    read_open = {client: True, upstream: True}
    pending = {client: bytearray(), upstream: bytearray()}
    received = {client: 0, upstream: 0}
    half_closed = {client: False, upstream: False}
    for endpoint in sockets:
        endpoint.setblocking(False)
    with selectors.DefaultSelector() as selector:
        while True:
            _tunnel_remaining(deadline, idle_deadline)
            for endpoint, peer in ((client, upstream), (upstream, client)):
                if not read_open[peer] and not pending[endpoint] and not half_closed[endpoint]:
                    endpoint.shutdown(socket.SHUT_WR)
                    half_closed[endpoint] = True
                events = 0
                if read_open[endpoint] and len(pending[peer]) < _BUFFER_BYTES:
                    events |= selectors.EVENT_READ
                if pending[endpoint]:
                    events |= selectors.EVENT_WRITE
                try:
                    selector.unregister(endpoint)
                except KeyError:
                    pass
                if events:
                    selector.register(endpoint, events)
            if not any(read_open.values()) and not any(pending.values()):
                return received[client], received[upstream]
            for key, mask in selector.select(_tunnel_remaining(deadline, idle_deadline)):
                _tunnel_remaining(deadline, idle_deadline)
                endpoint = key.fileobj
                peer = upstream if endpoint is client else client
                if mask & selectors.EVENT_READ:
                    try:
                        body = endpoint.recv(min(_BUFFER_BYTES - len(pending[peer]),
                                                 max_bytes - received[endpoint] + 1))
                    except BlockingIOError:
                        body = None
                    if body:
                        idle_deadline = time.monotonic() + idle_seconds
                        received[endpoint] += len(body)
                        if received[endpoint] > max_bytes:
                            raise ProxyPolicyError("Opaque CONNECT bytes exceeded bound")
                        pending[peer].extend(body)
                    elif body == b"":
                        read_open[endpoint] = False
                if mask & selectors.EVENT_WRITE and pending[endpoint]:
                    try:
                        sent = endpoint.send(pending[endpoint])
                    except BlockingIOError:
                        continue
                    if sent <= 0:
                        raise ProxyPolicyError("Opaque CONNECT write made no progress")
                    idle_deadline = time.monotonic() + idle_seconds
                    del pending[endpoint][:sent]


def _require_empty_client_queue(client):
    # A nonblocking peek catches already queued bytes without consuming them.
    # It cannot establish when a later TCP segment was sent.
    client.setblocking(False)
    try:
        early = client.recv(1, socket.MSG_PEEK)
    except BlockingIOError:
        return
    if early:
        raise ProxyRequestDenied("Pipelined bytes before CONNECT response")
    raise ProxyPolicyError("CONNECT client closed before response")


def handle_one(client, origins, *, upstream_factory=connect_pinned):
    """Handle one pre-authorized loopback client; the caller owns accept and firewall."""
    upstream = None
    try:
        host = parse_connect(read_connect(client), origins)
        upstream = upstream_factory(host, origins)
        _require_empty_client_queue(client)
        client.settimeout(_HANDSHAKE_SECONDS)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        return tunnel_opaque(client, upstream)
    finally:
        try:
            if upstream is not None:
                upstream.close()
        finally:
            client.close()
