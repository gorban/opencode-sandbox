"""Confined L7 registries-only HTTP/1.1 CONNECT and HTTPS-only upgrade relay."""

from __future__ import annotations

import argparse
from contextlib import suppress
from dataclasses import dataclass
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import select
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Sequence
from urllib.parse import urlsplit

from .config import (
    EgressPolicy,
    HostSnapshot,
    IPAddress,
    RelayLimits,
    StepAllowlist,
    normalize_hostname,
)
from .control_ipc import RelayControlChannel, read_launch_nonce
from .policy import RouteChecker, classify_ip, filter_dns_answers
from .shim import sendall_bounded
from .tls_inspect import (
    connect_pinned_ip,
    read_and_validate_client_hello,
    verify_upstream_tls,
)

UNIFORM_REFUSAL_RESPONSE = (
    b"HTTP/1.1 403 Forbidden\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n"
    b"Content-Length: 14\r\n"
    b"Connection: close\r\n\r\n"
    b"egress denied\n"
)
CONNECT_ESTABLISHED_RESPONSE = b"HTTP/1.1 200 Connection Established\r\n\r\n"

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HDR_TRANSFER_ENCODING = "transfer-encoding"
_HDR_CONTENT_LENGTH = "content-length"
_ENC_ASCII = "ascii"
_ERR_HEAD_TIMEOUT = "http_head_timeout"
_ERR_UPSTREAM_UNREACHABLE = "upstream_tls_unreachable"
_STRIPPED_UPGRADE_HEADERS: frozenset[str] = frozenset({
    "authorization",
    "connection",
    "cookie",
    "expect",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    _HDR_TRANSFER_ENCODING,
    "upgrade",
    "x-access-token",
    "x-api-key",
    "x-auth-token",
})
_ERR_MALFORMED_HTTP = "http_malformed_request"
_ERR_DNS_FAILED = "dns_lookup_failed"
_ERR_DNS_TIMEOUT = "dns_lookup_timeout"
_ERR_DNS_CLOSED = "dns_resolver_closed"
_ERR_DNS_SATURATED = "dns_resolver_saturated"
_ERR_RELAY_INACTIVE = "relay_inactive"
_MAX_DNS_REPLY_BYTES = 65536
_DNS_WORKER_SCRIPT = (
    "import json,socket,sys\n"
    "for line in sys.stdin:\n"
    " req=json.loads(line)\n"
    " try:\n"
    "  infos=socket.getaddrinfo(req['host'],req['port'],0,socket.SOCK_STREAM)\n"
    "  out={'ips':[info[4][0] for info in infos]}\n"
    " except OSError:\n"
    "  out={'err':'dns_lookup_failed'}\n"
    " sys.stdout.write(json.dumps(out)+'\\n')\n"
    " sys.stdout.flush()\n"
)


@dataclass(frozen=True)
class ParsedHttpRequest:
    """Strictly parsed HTTP/1.1 request head."""

    method: str = ""
    target: str = ""
    host_header: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    error: str | None = None


def _has_ctl_chars(text: bytes, allow_htab: bool = False) -> bool:
    for b in text:
        if b == 0x7F or (b < 0x20 and not (allow_htab and b == 0x09)):
            return True
    return False


def _read_http_head_bytes(
    sock: socket.socket,
    max_total: int,
    timeout_s: float,
) -> tuple[bytes, bytes]:
    deadline = time.monotonic() + timeout_s
    buf = bytearray()
    while True:
        marker = buf.find(b"\r\n\r\n")
        if marker != -1:
            return bytes(buf[:marker]), bytes(buf[marker + 4 :])
        if len(buf) >= max_total:
            raise ValueError("http_head_too_large")
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError(_ERR_HEAD_TIMEOUT)
        ready, _, _ = select.select([sock], [], [], left)
        if not ready:
            raise TimeoutError(_ERR_HEAD_TIMEOUT)
        chunk = sock.recv(min(4096, max_total - len(buf)))
        if not chunk:
            raise ValueError("http_eof_in_head")
        buf.extend(chunk)


def _parse_single_header_line(raw_line: bytes) -> tuple[tuple[str, str] | None, str | None]:
    if not raw_line or raw_line[0] in (0x20, 0x09):
        return None, "http_obs_fold_rejected"
    if b"\r" in raw_line or b"\n" in raw_line or _has_ctl_chars(raw_line, allow_htab=True):
        return None, _ERR_MALFORMED_HTTP
    colon = raw_line.find(b":")
    if colon <= 0:
        return None, _ERR_MALFORMED_HTTP
    try:
        name = raw_line[:colon].decode(_ENC_ASCII)
        value = raw_line[colon + 1 :].decode("latin-1").strip(" \t")
    except UnicodeDecodeError:
        return None, _ERR_MALFORMED_HTTP
    if not _HEADER_NAME_RE.match(name):
        return None, _ERR_MALFORMED_HTTP
    return (name, value), None


@dataclass
class _HeaderParseState:
    host: str = ""
    has_cl: bool = False
    has_te: bool = False


def _record_header_semantics(
    name: str,
    value: str,
    state: _HeaderParseState,
) -> str | None:
    lower = name.lower()
    if lower == "upgrade":
        return "http_upgrade_rejected"
    if lower == "host":
        if state.host:
            return "http_duplicate_host"
        state.host = value
    elif lower == _HDR_CONTENT_LENGTH:
        if state.has_cl:
            return "http_duplicate_content_length"
        state.has_cl = True
    elif lower == _HDR_TRANSFER_ENCODING:
        state.has_te = True
    return None


def _parse_header_lines(
    raw_lines: list[bytes],
    max_header_count: int,
) -> tuple[list[tuple[str, str]], str, str | None]:
    if len(raw_lines) > max_header_count:
        return [], "", "http_too_many_headers"
    headers: list[tuple[str, str]] = []
    state = _HeaderParseState()
    for raw_line in raw_lines:
        parsed, err = _parse_single_header_line(raw_line)
        if err is not None or parsed is None:
            return [], "", err or _ERR_MALFORMED_HTTP
        name, value = parsed
        sem_err = _record_header_semantics(name, value, state)
        if sem_err is not None:
            return [], "", sem_err
        headers.append((name, value))
    if state.has_cl and state.has_te:
        return [], "", "http_cl_te_rejected"
    if not state.host:
        return [], "", "http_missing_host"
    return headers, state.host, None


def parse_strict_http11_head(sock: socket.socket, limits: RelayLimits) -> ParsedHttpRequest:
    """Read and strictly validate an HTTP/1.1 request head from client_sock."""
    max_total = limits.max_request_line + limits.max_header_bytes + 4
    try:
        head_bytes, trailing = _read_http_head_bytes(sock, max_total, limits.head_timeout_s)
    except TimeoutError:
        return ParsedHttpRequest(error=_ERR_HEAD_TIMEOUT)
    except (OSError, ValueError) as exc:
        return ParsedHttpRequest(error=str(exc) or _ERR_MALFORMED_HTTP)
    if trailing:
        return ParsedHttpRequest(error="http_pipelined_bytes_rejected")
    lines = head_bytes.split(b"\r\n")
    req_line = lines[0]
    if len(req_line) > limits.max_request_line or b"\r" in req_line or b"\n" in req_line:
        return ParsedHttpRequest(error="http_request_line_invalid")
    if _has_ctl_chars(req_line, allow_htab=False):
        return ParsedHttpRequest(error=_ERR_MALFORMED_HTTP)
    parts = req_line.split(b" ")
    if len(parts) != 3:
        return ParsedHttpRequest(error=_ERR_MALFORMED_HTTP)
    try:
        method = parts[0].decode(_ENC_ASCII)
        target = parts[1].decode(_ENC_ASCII)
        version = parts[2].decode(_ENC_ASCII)
    except UnicodeDecodeError:
        return ParsedHttpRequest(error=_ERR_MALFORMED_HTTP)
    if version != "HTTP/1.1":
        return ParsedHttpRequest(error="http_version_rejected")
    if len(head_bytes) - len(req_line) > limits.max_header_bytes:
        return ParsedHttpRequest(error="http_headers_too_large")
    headers, host_header, hdr_err = _parse_header_lines(lines[1:], limits.max_header_count)
    if hdr_err is not None:
        return ParsedHttpRequest(error=hdr_err)
    return ParsedHttpRequest(method=method, target=target, host_header=host_header, headers=tuple(headers))


def _parse_port_str(port_text: str) -> int | None:
    if not port_text or not port_text.isdigit():
        return None
    if len(port_text) > 1 and port_text.startswith("0"):
        return None
    port = int(port_text)
    if not (1 <= port <= 65535):
        return None
    return port


def parse_strict_authority(target: str, host_header: str) -> tuple[str | None, int | None]:
    """Parse CONNECT authority-form host:port and verify exact Host header match."""
    if not target or any(ch in target for ch in ("/", "?", "#", "@", "[", "]", " ", "\t")):
        return None, None
    if target.count(":") != 1:
        return None, None
    raw_host, raw_port = target.split(":", 1)
    host = normalize_hostname(raw_host)
    port = _parse_port_str(raw_port)
    if host is None or port is None:
        return None, None
    hdr = host_header.lower()
    allowed_hdrs = {f"{host}:{port}"}
    if port in (80, 443):
        allowed_hdrs.add(host)
    if hdr not in allowed_hdrs:
        return None, None
    return host, port


def _extract_http_upgrade_host(parsed: Any, host_header: str) -> str | None:
    if parsed.scheme.lower() != "http" or parsed.username is not None or parsed.password is not None:
        return None
    if not parsed.netloc or "[" in parsed.netloc or "]" in parsed.netloc:
        return None
    host = normalize_hostname(parsed.hostname or "")
    if host is None:
        return None
    if parsed.netloc.lower() not in (host, f"{host}:80"):
        return None
    if host_header.lower() not in (host, f"{host}:80"):
        return None
    return host


def parse_strict_http_get_target(target: str, host_header: str) -> tuple[str | None, str | None]:
    """Parse absolute-form http://host[:80]/path[?query] for HTTPS-only upgrade."""
    if not target.lower().startswith("http://") or "#" in target:
        return None, None
    parsed = urlsplit(target)
    host = _extract_http_upgrade_host(parsed, host_header)
    if host is None:
        return None, None
    path = parsed.path or "/"
    if not path.startswith("/"):
        return None, None
    req_path = f"{path}?{parsed.query}" if parsed.query else path
    return host, req_path


def default_dns_resolver(host: str, port: int) -> list[IPAddress]:
    """Resolve A/AAAA answers for host via OS getaddrinfo (SOCK_STREAM)."""
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    return [ipaddress.ip_address(info[4][0]) for info in infos]


@dataclass(frozen=True)
class _TrackedStream:
    pinned_ip: IPAddress | None = None
    hostname: str = ""
    port: int = 0


class ActiveStreamRegistry:
    """Tracks active client/upstream sockets for <1s lease revocation and network-change teardown."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._streams: dict[socket.socket, _TrackedStream] = {}

    def register(
        self,
        sock: socket.socket,
        pinned_ip: IPAddress | None = None,
        hostname: str = "",
        port: int = 0,
    ) -> None:
        """Track a live socket with its optional pinned upstream target metadata."""
        with self._lock:
            self._streams[sock] = _TrackedStream(pinned_ip=pinned_ip, hostname=hostname, port=port)

    def unregister_and_close(self, sock: socket.socket) -> None:
        """Remove sock from registry and close it cleanly (exclusively from owning thread)."""
        with self._lock:
            self._streams.pop(sock, None)
        with suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        with suppress(OSError):
            sock.close()

    def revoke_all(self) -> int:
        """Shut down all tracked sockets immediately (<1s); owning threads close their FDs."""
        with self._lock:
            socks = list(self._streams.keys())
        for sock in socks:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        return len(socks)

    def revoke_disallowed(
        self,
        is_allowed: Callable[[IPAddress, str, int], bool],
    ) -> int:
        """Shut down any active upstream socket whose target is no longer allowed."""
        to_shutdown: list[socket.socket] = []
        with self._lock:
            for sock, meta in self._streams.items():
                if meta.pinned_ip is not None and not is_allowed(meta.pinned_ip, meta.hostname, meta.port):
                    to_shutdown.append(sock)
        for sock in to_shutdown:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        return len(to_shutdown)


def _forward_one_chunk(
    src: socket.socket,
    dst: socket.socket,
    remaining: int,
    idle_timeout_s: float,
    stop_event: threading.Event,
) -> int:
    data = src.recv(min(65536, remaining))
    if not data or not sendall_bounded(dst, data, idle_timeout_s, stop_event):
        return 0
    return len(data)


def _splice_ready_sockets(
    ready: list[socket.socket],
    client_sock: socket.socket,
    up_sock: socket.socket,
    remaining: int,
    idle_timeout_s: float,
    stop_event: threading.Event,
) -> tuple[int, bool]:
    moved_total = 0
    for src in ready:
        dst = up_sock if src is client_sock else client_sock
        moved = _forward_one_chunk(src, dst, remaining - moved_total, idle_timeout_s, stop_event)
        if moved == 0:
            return moved_total, True
        moved_total += moved
        if moved_total >= remaining:
            return moved_total, True
    return moved_total, False


def splice_bounded_bidirectional(
    client_sock: socket.socket,
    up_sock: socket.socket,
    idle_timeout_s: float,
    max_bytes: int,
    stop_event: threading.Event,
    is_active: Callable[[], bool] | None = None,
) -> int:
    """Splice bytes bidirectionally until EOF, idle timeout, byte cap, stop_event, or snapshot expiry."""
    total_bytes = 0
    last_activity = time.monotonic()
    sockets = [client_sock, up_sock]
    while not stop_event.is_set() and total_bytes < max_bytes:
        if is_active is not None and not is_active():
            return total_bytes
        if time.monotonic() - last_activity > idle_timeout_s:
            return total_bytes
        ready, _, _ = select.select(sockets, [], [], 0.1)
        if not ready:
            continue
        moved, done = _splice_ready_sockets(
            ready,
            client_sock,
            up_sock,
            max_bytes - total_bytes,
            idle_timeout_s,
            stop_event,
        )
        total_bytes += moved
        if moved > 0:
            last_activity = time.monotonic()
        if done:
            return total_bytes
    return total_bytes


def _default_audit_sink(record: dict[str, Any]) -> None:
    sys.stderr.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stderr.flush()


def _terminate_dns_proc(proc: subprocess.Popen[bytes]) -> None:
    with suppress(OSError):
        proc.kill()
    for stream in (proc.stdin, proc.stdout):
        with suppress(AttributeError, OSError):
            stream.close()
    with suppress(subprocess.SubprocessError, OSError):
        proc.wait(timeout=1.0)


def _dns_eof_error(closed: threading.Event, is_active: Callable[[], bool]) -> str:
    return _ERR_RELAY_INACTIVE if (closed.is_set() or not is_active()) else _ERR_DNS_FAILED


def _finish_dns_reply_line(
    buf: bytearray,
    nl: int,
    closed: threading.Event,
    is_active: Callable[[], bool],
) -> tuple[bytes | None, str | None]:
    if nl != len(buf) - 1:
        return None, _ERR_DNS_FAILED
    if closed.is_set() or not is_active():
        return None, _ERR_RELAY_INACTIVE
    return bytes(buf[:nl]), None


def _read_dns_reply_line(
    fd: int,
    deadline: float,
    closed: threading.Event,
    is_active: Callable[[], bool],
) -> tuple[bytes | None, str | None]:
    buf = bytearray()
    while not closed.is_set() and is_active():
        left = deadline - time.monotonic()
        if left <= 0:
            return None, _ERR_DNS_TIMEOUT
        ready, _, _ = select.select([fd], [], [], min(0.1, left))
        if not ready:
            continue
        remaining = (_MAX_DNS_REPLY_BYTES + 1) - len(buf)
        chunk = os.read(fd, min(4096, remaining))
        if not chunk:
            return None, _dns_eof_error(closed, is_active)
        buf.extend(chunk)
        if len(buf) > _MAX_DNS_REPLY_BYTES:
            return None, _ERR_DNS_FAILED
        nl = buf.find(b"\n")
        if nl != -1:
            return _finish_dns_reply_line(buf, nl, closed, is_active)
    return None, _ERR_RELAY_INACTIVE


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _parse_dns_reply_line(line: bytes) -> tuple[list[IPAddress], str | None, bool]:
    try:
        payload = json.loads(line.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
    except ValueError:
        return [], _ERR_DNS_FAILED, False
    if not isinstance(payload, dict):
        return [], _ERR_DNS_FAILED, False
    keys = set(payload.keys())
    if keys == {"err"}:
        return [], _ERR_DNS_FAILED, payload["err"] == _ERR_DNS_FAILED
    if keys != {"ips"}:
        return [], _ERR_DNS_FAILED, False
    raw_ips = payload["ips"]
    if not isinstance(raw_ips, list) or not all(isinstance(item, str) for item in raw_ips):
        return [], _ERR_DNS_FAILED, False
    try:
        return [ipaddress.ip_address(item) for item in raw_ips], None, True
    except ValueError:
        return [], _ERR_DNS_FAILED, False


class _SubprocessDnsResolver:
    """Recyclable isolated subprocess DNS runner so stalled getaddrinfo() calls are killed and reclaimed."""

    def __init__(self, max_workers: int, worker_script: str = _DNS_WORKER_SCRIPT) -> None:
        self._slots = threading.BoundedSemaphore(max_workers)
        self._worker_script = worker_script
        self._lock = threading.Lock()
        self._idle: list[subprocess.Popen[bytes]] = []
        self._active: set[subprocess.Popen[bytes]] = set()
        self._closed = threading.Event()

    def close(self) -> None:
        self._closed.set()
        with self._lock:
            idle_procs = [*self._idle]
            self._idle.clear()
            # Kill active workers while holding _lock (never closing streams or reaping cross-thread!)
            for proc in self._active:
                with suppress(OSError):
                    proc.kill()
        for proc in idle_procs:
            _terminate_dns_proc(proc)

    def _checkout_worker(self) -> subprocess.Popen[bytes] | None:
        dead_idle: list[subprocess.Popen[bytes]] = []
        chosen: subprocess.Popen[bytes] | None = None
        with self._lock:
            while self._idle:
                proc = self._idle.pop()
                if proc.poll() is None:
                    self._active.add(proc)
                    chosen = proc
                    break
                dead_idle.append(proc)
        for dead in dead_idle:
            _terminate_dns_proc(dead)
        if chosen is not None:
            return chosen
        worker_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
        try:
            proc = subprocess.Popen(
                [sys.executable, "-IB", "-c", self._worker_script],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=worker_env,
                close_fds=True,
            )
        except OSError:
            return None
        with self._lock:
            if self._closed.is_set():
                abort = True
            else:
                self._active.add(proc)
                abort = False
        if abort:
            _terminate_dns_proc(proc)
            return None
        return proc

    def _release_worker(self, proc: subprocess.Popen[bytes], healthy: bool) -> None:
        with self._lock:
            self._active.discard(proc)
            reuse = healthy and not self._closed.is_set() and proc.poll() is None
            if reuse:
                self._idle.append(proc)
        if not reuse:
            _terminate_dns_proc(proc)

    def resolve(
        self,
        host: str,
        port: int,
        timeout_s: float,
        is_active: Callable[[], bool],
    ) -> tuple[list[IPAddress], str | None]:
        if self._closed.is_set():
            return [], _ERR_DNS_CLOSED
        if not self._slots.acquire(blocking=False):
            return [], _ERR_DNS_SATURATED
        try:
            proc = self._checkout_worker()
            if proc is None:
                return [], _ERR_DNS_CLOSED if self._closed.is_set() else _ERR_DNS_FAILED
            healthy = False
            try:
                req = (json.dumps({"host": host, "port": port}) + "\n").encode("utf-8")
                proc.stdin.write(req)  # type: ignore[union-attr]
                proc.stdin.flush()  # type: ignore[union-attr]
                line, err = _read_dns_reply_line(
                    proc.stdout.fileno(),  # type: ignore[union-attr]
                    time.monotonic() + timeout_s,
                    self._closed,
                    is_active,
                )
                if err is not None:
                    return [], err
                ips, parse_err, healthy = _parse_dns_reply_line(line)  # type: ignore[arg-type]
                return ips, parse_err
            except (OSError, ValueError):
                return [], _ERR_RELAY_INACTIVE if self._closed.is_set() else _ERR_DNS_FAILED
            finally:
                self._release_worker(proc, healthy)
        finally:
            self._slots.release()


class _BoundedDnsResolver:
    """Isolated per-lookup thread DNS runner for custom callables with bounded worker retirement."""

    def __init__(
        self,
        resolver: Callable[[str, int], list[IPAddress]],
        max_workers: int,
    ) -> None:
        self._resolver = resolver
        self._worker_slots = threading.BoundedSemaphore(max_workers)
        self._closed = threading.Event()

    def close(self) -> None:
        self._closed.set()

    def _run_lookup(
        self,
        host: str,
        port: int,
        outcome: list[object],
        done: threading.Event,
    ) -> None:
        try:
            outcome[0] = self._resolver(host, port)
        except Exception:
            outcome[1] = _ERR_DNS_FAILED
        finally:
            done.set()
            self._worker_slots.release()

    def resolve(
        self,
        host: str,
        port: int,
        timeout_s: float,
        is_active: Callable[[], bool],
    ) -> tuple[list[IPAddress], str | None]:
        if self._closed.is_set():
            return [], _ERR_DNS_CLOSED
        if not self._worker_slots.acquire(blocking=False):
            return [], _ERR_DNS_SATURATED
        outcome: list[object] = [[], None]
        done = threading.Event()
        worker = threading.Thread(
            target=self._run_lookup,
            args=(host, port, outcome, done),
            name="oc-egress-dns",
            daemon=True,
        )
        try:
            worker.start()
        except (RuntimeError, OSError):
            self._worker_slots.release()
            return [], _ERR_DNS_FAILED
        return self._wait_for_outcome(outcome, done, timeout_s, is_active)

    def _wait_for_outcome(
        self,
        outcome: list[object],
        done: threading.Event,
        timeout_s: float,
        is_active: Callable[[], bool],
    ) -> tuple[list[IPAddress], str | None]:
        deadline = time.monotonic() + timeout_s
        while not self._closed.is_set() and is_active():
            left = deadline - time.monotonic()
            if left <= 0:
                return [], _ERR_DNS_TIMEOUT
            if done.wait(timeout=min(0.1, left)):
                return outcome[0], outcome[1]  # type: ignore[return-value]
        return [], _ERR_RELAY_INACTIVE


class RelayServer:
    """Confined L7 registries-only proxy server bound to a Unix domain socket."""

    def __init__(
        self,
        listen_sock_path: Path,
        instance_id: str,
        policy: EgressPolicy,
        get_snapshot: Callable[[], HostSnapshot | None],
        route_checker: RouteChecker,
        revoked_event: threading.Event,
        limits: RelayLimits | None = None,
        resolver: Callable[[str, int], list[IPAddress]] = default_dns_resolver,
        cafile: str | None = None,
        audit_sink: Callable[[dict[str, Any]], None] = _default_audit_sink,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._listen_sock_path = listen_sock_path
        self._instance_id = instance_id
        self._policy = policy
        self._get_snapshot = get_snapshot
        self._route_checker = route_checker
        self._revoked_event = revoked_event
        self._limits = RelayLimits() if limits is None else limits
        self._resolver = resolver
        self._cafile = cafile
        self._audit_sink = audit_sink
        self._clock = clock
        self._sleeper = sleeper
        self._slots = threading.BoundedSemaphore(self._limits.max_concurrent_conns)
        self._streams = ActiveStreamRegistry()
        self._subprocess_dns = _SubprocessDnsResolver(
            max_workers=min(16, self._limits.max_concurrent_conns),
        )
        self._dns_runner = _BoundedDnsResolver(
            lambda host, port: self._resolver(host, port),
            max_workers=max(4, min(32, self._limits.max_concurrent_conns * 2)),
        )
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None

    @property
    def streams(self) -> ActiveStreamRegistry:
        """Expose ActiveStreamRegistry for revocation and live network-change hooks."""
        return self._streams

    def audit(self, host: str, port: int, verdict: str, reason: str) -> None:
        """Emit a structured, payload-free audit record."""
        self._audit_sink({
            "instance": self._instance_id,
            "policy": self._policy.mode,
            "host": host,
            "port": port,
            "verdict": verdict,
            "reason": reason,
        })

    def is_active(self) -> bool:
        """Return True iff relay is not revoked and has a fresh HostSnapshot."""
        if self._revoked_event.is_set():
            return False
        snap = self._get_snapshot()
        return snap is not None and not snap.is_stale(self._clock(), self._policy.max_snapshot_age_s)

    def on_snapshot_updated(self, snapshot: HostSnapshot) -> int:
        """Re-check all active upstream tunnels against a newly received HostSnapshot."""
        now = self._clock()
        return self._streams.revoke_disallowed(
            lambda ip, host, port: classify_ip(
                ip,
                snapshot,
                self._route_checker,
                self._policy,
                hostname=host,
                port=port,
                now=now,
            ).allow
        )

    def start(self) -> None:
        """Bind the sandbox-facing Unix socket (0660) and start serving connections."""
        if self._listen_sock_path.exists() or self._listen_sock_path.is_symlink():
            self._listen_sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o117)
        try:
            srv.bind(os.fspath(self._listen_sock_path))
            os.chmod(self._listen_sock_path, 0o660)
            srv.listen(64)
            srv.settimeout(0.2)
        except BaseException:
            srv.close()
            raise
        finally:
            os.umask(old_umask)
        self._srv = srv
        self._thread = threading.Thread(target=self._accept_loop, name="oc-egress-relay", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop accepting, revoke all active streams, cancel queued DNS, and join accept thread."""
        self._revoked_event.set()
        if self._srv is not None:
            with suppress(OSError):
                self._srv.close()
            self._srv = None
        self._streams.revoke_all()
        self._subprocess_dns.close()
        self._dns_runner.close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _accept_loop(self) -> None:
        srv = self._srv
        if srv is None:
            return
        while not self._revoked_event.is_set():
            try:
                client_sock, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):
                self.audit(host="", port=0, verdict="deny", reason="conn_limit")
                with suppress(OSError):
                    client_sock.close()
                continue
            worker = threading.Thread(
                target=self.handle_client_conn,
                args=(client_sock,),
                kwargs={"_slot_acquired": True},
                name="oc-egress-relay-conn",
                daemon=True,
            )
            try:
                worker.start()
            except BaseException:
                with suppress(OSError):
                    client_sock.close()
                self._slots.release()
                raise

    def _send_uniform_refusal(
        self,
        client_sock: socket.socket,
        started_at: float,
        reason: str,
        host: str = "",
        port: int = 0,
    ) -> None:
        self.audit(host=host, port=port, verdict="deny", reason=reason)
        remaining = self._limits.refusal_floor_s - (self._clock() - started_at)
        if remaining > 0:
            self._sleeper(remaining)
        with suppress(OSError):
            client_sock.settimeout(self._limits.head_timeout_s)
            client_sock.sendall(UNIFORM_REFUSAL_RESPONSE)

    def handle_client_conn(self, client_sock: socket.socket, *, _slot_acquired: bool = False) -> None:
        """Handle one client connection with strict slot enforcement and uniform refusal."""
        if not _slot_acquired and not self._slots.acquire(blocking=False):
            self.audit(host="", port=0, verdict="deny", reason="conn_limit")
            with suppress(OSError):
                client_sock.close()
            return
        started_at = self._clock()
        self._streams.register(client_sock)
        try:
            client_sock.settimeout(self._limits.head_timeout_s)
            if not self.is_active():
                self._send_uniform_refusal(client_sock, started_at, reason=_ERR_RELAY_INACTIVE)
                return
            req = parse_strict_http11_head(client_sock, self._limits)
            if req.error is not None:
                self._send_uniform_refusal(client_sock, started_at, reason=req.error)
                return
            if req.method == "CONNECT":
                self._handle_connect(client_sock, req, started_at)
            elif req.method in ("GET", "HEAD") and self._policy.allow_http_get_upgrade:
                self._handle_https_upgrade_fetch(client_sock, req, started_at)
            else:
                self._send_uniform_refusal(client_sock, started_at, reason="method_denied")
        finally:
            self._streams.unregister_and_close(client_sock)
            self._slots.release()

    def _resolve_with_deadline(self, host: str, port: int) -> tuple[list[IPAddress], str | None]:
        runner: _SubprocessDnsResolver | _BoundedDnsResolver = (
            self._subprocess_dns if self._resolver is default_dns_resolver else self._dns_runner
        )
        return runner.resolve(host, port, self._limits.upstream_timeout_s, self.is_active)

    def _resolve_and_filter(self, host: str, port: int) -> tuple[list[IPAddress], str | None]:
        snap = self._get_snapshot()
        resolved, err = self._resolve_with_deadline(host, port)
        if err is not None:
            return [], err
        return filter_dns_answers(
            resolved,
            snap,
            self._route_checker,
            self._policy,
            hostname=host,
            port=port,
            now=self._clock(),
            max_answers=self._limits.max_dns_answers,
        )

    @staticmethod
    def _has_body_headers(req: ParsedHttpRequest) -> bool:
        return any(name.lower() in (_HDR_CONTENT_LENGTH, _HDR_TRANSFER_ENCODING) for name, _ in req.headers)

    def _select_verified_ip(
        self,
        passing_ips: list[IPAddress],
        host: str,
        port: int,
    ) -> tuple[IPAddress | None, str | None]:
        for candidate in passing_ips[: self._limits.max_connect_attempts]:
            probe = verify_upstream_tls(
                candidate,
                port,
                server_hostname=host,
                timeout_s=self._limits.upstream_timeout_s,
                cafile=self._cafile,
            )
            if probe == "TLS_CERT_ERROR":
                return None, "upstream_tls_cert_failed"
            if probe == "OK":
                return candidate, None
        return None, _ERR_UPSTREAM_UNREACHABLE

    def _handle_connect(
        self,
        client_sock: socket.socket,
        req: ParsedHttpRequest,
        started_at: float,
    ) -> None:
        if self._has_body_headers(req):
            self._send_uniform_refusal(client_sock, started_at, reason="connect_body_rejected")
            return
        host, port = parse_strict_authority(req.target, req.host_header)
        if host is None or port is None or not self._policy.is_allowed_host_port(host, port):
            self._send_uniform_refusal(
                client_sock,
                started_at,
                reason="host_or_port_denied",
                host=host or "",
                port=port or 0,
            )
            return
        passing_ips, deny_reason = self._resolve_and_filter(host, port)
        if not passing_ips:
            self._send_uniform_refusal(
                client_sock,
                started_at,
                reason=deny_reason or "address_or_route_denied",
                host=host,
                port=port,
            )
            return
        selected_ip, tls_err = self._select_verified_ip(passing_ips, host, port)
        if selected_ip is None:
            self._send_uniform_refusal(
                client_sock,
                started_at,
                reason=tls_err or _ERR_UPSTREAM_UNREACHABLE,
                host=host,
                port=port,
            )
            return
        if not self.is_active():
            self._send_uniform_refusal(client_sock, started_at, reason=_ERR_RELAY_INACTIVE, host=host, port=port)
            return
        up_sock = connect_pinned_ip(selected_ip, port, timeout_s=self._limits.upstream_timeout_s)
        if up_sock is None:
            self._send_uniform_refusal(client_sock, started_at, reason="upstream_connect_failed", host=host, port=port)
            return
        self._run_connect_tunnel(client_sock, up_sock, host, port, selected_ip)

    def _reverify_pinned_target(self, pinned_ip: IPAddress, host: str, port: int) -> bool:
        if self._revoked_event.is_set():
            return False
        snap = self._get_snapshot()
        return classify_ip(
            pinned_ip,
            snap,
            self._route_checker,
            self._policy,
            hostname=host,
            port=port,
            now=self._clock(),
        ).allow

    def _run_connect_tunnel(
        self,
        client_sock: socket.socket,
        up_sock: socket.socket,
        host: str,
        port: int,
        pinned_ip: IPAddress,
    ) -> None:
        self._streams.register(up_sock, pinned_ip=pinned_ip, hostname=host, port=port)
        try:
            if not self._reverify_pinned_target(pinned_ip, host, port):
                self.audit(host=host, port=port, verdict="deny", reason="target_revoked_post_connect")
                return
            if not sendall_bounded(
                client_sock,
                CONNECT_ESTABLISHED_RESPONSE,
                self._limits.head_timeout_s,
                self._revoked_event,
            ):
                return
            hello_bytes, hello_err = read_and_validate_client_hello(
                client_sock,
                expected_host=host,
                max_bytes=self._limits.max_client_hello_bytes,
                timeout_s=self._limits.head_timeout_s,
            )
            if hello_bytes is None:
                self.audit(host=host, port=port, verdict="deny", reason=hello_err or "client_hello_rejected")
                return
            self.audit(host=host, port=port, verdict="allow", reason="connect_sni_verified")
            if not sendall_bounded(
                up_sock,
                hello_bytes,
                self._limits.upstream_timeout_s,
                self._revoked_event,
            ):
                return
            splice_bounded_bidirectional(
                client_sock,
                up_sock,
                idle_timeout_s=self._limits.idle_timeout_s,
                max_bytes=self._limits.max_bytes_per_conn,
                stop_event=self._revoked_event,
                is_active=self.is_active,
            )
        except OSError:
            return
        finally:
            self._streams.unregister_and_close(up_sock)

    def _open_verified_tls_for_upgrade(
        self,
        passing_ips: list[IPAddress],
        host: str,
    ) -> tuple[ssl.SSLSocket | None, IPAddress | None, str | None]:
        ctx = ssl.create_default_context(cafile=self._cafile)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        for candidate in passing_ips[: self._limits.max_connect_attempts]:
            raw_sock = connect_pinned_ip(candidate, 443, timeout_s=self._limits.upstream_timeout_s)
            if raw_sock is None:
                continue
            tls_sock: ssl.SSLSocket | None = None
            try:
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host, do_handshake_on_connect=False)
                tls_sock.settimeout(self._limits.upstream_timeout_s)
                tls_sock.do_handshake()
                return tls_sock, candidate, None
            except ssl.SSLError:
                (raw_sock if tls_sock is None else tls_sock).close()
                return None, None, "upstream_tls_cert_failed"
            except OSError:
                (raw_sock if tls_sock is None else tls_sock).close()
        return None, None, _ERR_UPSTREAM_UNREACHABLE

    def _build_upgrade_request(self, method: str, req_path: str, host: str, req: ParsedHttpRequest) -> bytes:
        lines = [f"{method} {req_path} HTTP/1.1", f"Host: {host}", "Connection: close"]
        for name, value in req.headers:
            if name.lower() not in _STRIPPED_UPGRADE_HEADERS:
                lines.append(f"{name}: {value}")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")

    def _handle_https_upgrade_fetch(
        self,
        client_sock: socket.socket,
        req: ParsedHttpRequest,
        started_at: float,
    ) -> None:
        if self._has_body_headers(req):
            self._send_uniform_refusal(client_sock, started_at, reason="upgrade_body_rejected")
            return
        host, req_path = parse_strict_http_get_target(req.target, req.host_header)
        if host is None or req_path is None or not self._policy.is_allowed_host_port(host, 443):
            self._send_uniform_refusal(client_sock, started_at, reason="host_or_port_denied", host=host or "", port=443)
            return
        passing_ips, deny_reason = self._resolve_and_filter(host, 443)
        if not passing_ips:
            self._send_uniform_refusal(
                client_sock,
                started_at,
                reason=deny_reason or "address_or_route_denied",
                host=host,
                port=443,
            )
            return
        tls_sock, pinned_ip, err = self._open_verified_tls_for_upgrade(passing_ips, host)
        if tls_sock is None or pinned_ip is None:
            self._send_uniform_refusal(client_sock, started_at, reason=err or _ERR_UPSTREAM_UNREACHABLE, host=host, port=443)
            return
        self._forward_upgrade_response(client_sock, tls_sock, host, req_path, req, pinned_ip, started_at)

    def _forward_upgrade_response(
        self,
        client_sock: socket.socket,
        tls_sock: ssl.SSLSocket,
        host: str,
        req_path: str,
        req: ParsedHttpRequest,
        pinned_ip: IPAddress,
        started_at: float,
    ) -> None:
        self._streams.register(tls_sock, pinned_ip=pinned_ip, hostname=host, port=443)
        try:
            if not self._reverify_pinned_target(pinned_ip, host, 443):
                self._send_uniform_refusal(client_sock, started_at, reason="target_revoked_post_connect", host=host, port=443)
                return
            tls_sock.sendall(self._build_upgrade_request(req.method, req_path, host, req))
            first = _read_response_status_chunk(tls_sock, self._limits.upstream_timeout_s)
            if first is None or _is_redirect_status(first):
                reason = "upstream_redirect_blocked" if first is not None else "upstream_empty_response"
                self._send_uniform_refusal(client_sock, started_at, reason=reason, host=host, port=443)
                return
            self.audit(host=host, port=443, verdict="allow", reason="https_upgrade_fetch")
            total = len(first)
            if total > self._limits.max_bytes_per_conn:
                return
            if not sendall_bounded(client_sock, first, self._limits.idle_timeout_s, self._revoked_event):
                return
            _stream_remaining_tls(
                tls_sock,
                client_sock,
                self._limits.max_bytes_per_conn - total,
                self._limits.idle_timeout_s,
                self._revoked_event,
                is_active=self.is_active,
            )
        except OSError:
            return
        finally:
            self._streams.unregister_and_close(tls_sock)


def _read_response_status_chunk(tls_sock: ssl.SSLSocket, timeout_s: float) -> bytes | None:
    deadline = time.monotonic() + timeout_s
    buf = bytearray()
    while b"\r\n" not in buf and len(buf) < 8192:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        tls_sock.settimeout(left)
        try:
            chunk = tls_sock.recv(4096)
        except TimeoutError:
            return None
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf) if buf else None


def _is_redirect_status(head_chunk: bytes) -> bool:
    if b"\r\n" not in head_chunk:
        return True
    first_line = head_chunk.split(b"\r\n", 1)[0]
    parts = first_line.split(b" ", 2)
    if len(parts) < 2 or parts[0] not in (b"HTTP/1.0", b"HTTP/1.1"):
        return True
    if len(parts[1]) != 3 or not parts[1].isdigit():
        return True
    code = int(parts[1])
    return (100 <= code <= 199) or (300 <= code <= 399)


def _stream_remaining_tls(
    tls_sock: ssl.SSLSocket,
    client_sock: socket.socket,
    remaining_bytes: int,
    idle_timeout_s: float,
    stop_event: threading.Event,
    is_active: Callable[[], bool] | None = None,
) -> None:
    tls_sock.settimeout(0.2)
    last_activity = time.monotonic()
    left = remaining_bytes
    while left > 0 and not stop_event.is_set():
        if is_active is not None and not is_active():
            return
        if time.monotonic() - last_activity > idle_timeout_s:
            return
        try:
            chunk = tls_sock.recv(min(65536, left))
        except TimeoutError:
            continue
        if not chunk or not sendall_bounded(client_sock, chunk, idle_timeout_s, stop_event):
            return
        left -= len(chunk)
        last_activity = time.monotonic()


def _build_relay_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="oc_egress.relay")
    parser.add_argument("--instance-id", required=True)
    parser.add_argument("--egress-sock", required=True)
    parser.add_argument("--ctrl-sock", required=True)
    parser.add_argument("--nonce-file", required=True)
    parser.add_argument("--step", required=True)
    parser.add_argument("--allow-host", action="append", required=True)
    parser.add_argument("--allow-port", action="append", type=int)
    parser.add_argument("--allow-http-get-upgrade", action="store_true")
    parser.add_argument("--cafile", default=None)
    parser.add_argument("--auth-timeout", type=float, default=30.0)
    parser.add_argument("--tier", choices=("dashboard", "managed"), default="dashboard")
    return parser


def _install_stop_signals(stop_event: threading.Event) -> dict[int, Any]:
    previous: dict[int, Any] = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        previous[int(sig)] = signal.signal(sig, lambda _signum, _frame: stop_event.set())
    return previous


def _restore_signals(previous: dict[int, Any]) -> None:
    for sig, handler in previous.items():
        signal.signal(sig, handler)


NONCE_DIR = Path("/run/egress-nonce")
NONCE_FILENAME = "control.nonce"


def main(argv: Sequence[str] | None = None, *, nonce_dir: Path | None = None) -> int:
    """Run the confined Placement 4-D registries-only L7 relay server until revoked or signalled."""
    args = _build_relay_arg_parser().parse_args(argv)
    if not (math.isfinite(args.auth_timeout) and args.auth_timeout > 0):
        raise ValueError("auth-timeout must be a finite positive number")
    target_nonce_dir = NONCE_DIR if nonce_dir is None else nonce_dir
    expected_nonce_path = target_nonce_dir / NONCE_FILENAME
    if args.nonce_file != os.fspath(expected_nonce_path):
        raise ValueError(f"nonce-file must be {os.fspath(expected_nonce_path)!r}")
    nonce = read_launch_nonce(expected_nonce_path)
    ports = frozenset(args.allow_port) if args.allow_port else frozenset({443})
    allowlist = StepAllowlist(
        step_name=args.step,
        hosts=frozenset(args.allow_host),
        ports=ports,
    )
    policy = EgressPolicy(
        mode="registries-only",
        tier=args.tier,
        allowlist=allowlist,
        allow_http_get_upgrade=bool(args.allow_http_get_upgrade),
        cache_mode="disabled",
    )
    relay_ref: list[RelayServer] = []
    ctrl = RelayControlChannel(
        Path(args.ctrl_sock),
        expected_nonce=nonce,
        expected_peer_uid=os.getuid(),
        on_snapshot=lambda snap: relay_ref[0].on_snapshot_updated(snap),
        on_revoke=lambda _reason: relay_ref[0].streams.revoke_all(),
    )
    relay = RelayServer(
        Path(args.egress_sock),
        args.instance_id,
        policy,
        get_snapshot=ctrl.latest_snapshot,
        route_checker=ctrl,
        revoked_event=ctrl.revoked_event,
        cafile=args.cafile,
    )
    relay_ref.append(relay)
    previous = _install_stop_signals(ctrl.revoked_event)
    try:
        try:
            try:
                ctrl.bind()
                relay.start()
                ctrl.accept_once_and_authenticate(timeout_s=args.auth_timeout)
                while not ctrl.revoked_event.is_set():
                    ctrl.revoked_event.wait(timeout=0.5)
            finally:
                relay.stop()
        finally:
            ctrl.close()
    finally:
        _restore_signals(previous)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
