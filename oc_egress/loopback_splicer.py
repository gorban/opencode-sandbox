"""Trusted in-pod loopback splicer and host -P / PRD D 127.0.1.N forwarder for PRD L1a Slice 2."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import signal
import socket
import stat
import sys
import threading

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from oc_egress.control_ipc import (
    get_peer_cred,
    read_control_line,
    read_launch_nonce,
    reject_duplicate_json_keys,
    validate_nonce_hex,
)
from oc_egress.host_view import connect_control_uds_safe
from oc_egress.shim import splice_streams

SPLICE_SOCK_NAME = "splice.sock"
SPLICE_NONCE_FILENAME = "splice.nonce"

DEFAULT_SPLICE_MAX_CONNS = 64
DEFAULT_SPLICE_HEADER_TIMEOUT_S = 2.0
DEFAULT_SPLICE_IDLE_TIMEOUT_S = 60.0
DEFAULT_MAX_DYNAMIC_PORTS = 32
DEFAULT_DYNAMIC_POLL_INTERVAL_S = 0.25

POSTGRES_PORT = 5432
CHROMIUM_DEVTOOLS_PORT = 9222
PROVIDER_RELAY_PORTS: frozenset[int] = frozenset(range(8401, 8417))
BASE_SENSITIVE_PORTS: frozenset[int] = frozenset({CHROMIUM_DEVTOOLS_PORT}) | PROVIDER_RELAY_PORTS

_TCP_LISTEN_STATE = "0A"
_UNPRIVILEGED_PORT_MIN = 1024
_PORT_MAX = 65535
_LOOPBACK_V4 = "127.0.0.1"
_LOOPBACK_V6 = "::1"
_UTF8 = "utf-8"
_KEY_NONCE = "nonce"
_KEY_PORT = "port"


def _validate_port(port: object, label: str = "port") -> int:
    if not isinstance(port, int) or isinstance(port, bool) or port < 1 or port > _PORT_MAX:
        raise ValueError(f"{label} must be an integer in 1..65535, got {port!r}")
    return port


def effective_sensitive_ports(
    *,
    allow_postgres: bool = False,
    extra_denied_ports: frozenset[int] = frozenset(),
) -> frozenset[int]:
    """Return the shared sensitive-port denylist enforced on both host and in-pod splicer."""
    validated_extra = frozenset(_validate_port(p, "extra_denied_port") for p in extra_denied_ports)
    denied = set(BASE_SENSITIVE_PORTS) | set(validated_extra)
    if not allow_postgres:
        denied.add(POSTGRES_PORT)
    return frozenset(denied)


@dataclass(frozen=True)
class SplicePortPolicy:
    """Shared inbound port allow/deny policy enforced identically by host forwarder and in-pod splicer."""

    static_ports: frozenset[int] = frozenset()
    allow_dynamic_unprivileged: bool = False
    allow_postgres: bool = False
    extra_denied_ports: frozenset[int] = frozenset()

    def __post_init__(self) -> None:
        validated_static = frozenset(_validate_port(p, "static_port") for p in self.static_ports)
        denied = effective_sensitive_ports(
            allow_postgres=self.allow_postgres,
            extra_denied_ports=self.extra_denied_ports,
        )
        blocked = validated_static & denied
        if blocked:
            raise ValueError(f"static_ports includes denied sensitive ports: {sorted(blocked)}")
        object.__setattr__(self, "static_ports", validated_static)
        object.__setattr__(
            self,
            "extra_denied_ports",
            frozenset(_validate_port(p, "extra_denied_port") for p in self.extra_denied_ports),
        )

    @property
    def sensitive_ports(self) -> frozenset[int]:
        """Effective sensitive-port denylist for this policy."""
        return effective_sensitive_ports(
            allow_postgres=self.allow_postgres,
            extra_denied_ports=self.extra_denied_ports,
        )

    def is_dynamic_port_allowed(self, port: object) -> bool:
        """Return True iff port is eligible for PRD D dynamic unprivileged binding."""
        if not self.allow_dynamic_unprivileged:
            return False
        if not isinstance(port, int) or isinstance(port, bool) or port < _UNPRIVILEGED_PORT_MIN or port > _PORT_MAX:
            return False
        return port not in self.sensitive_ports

    def is_port_allowed(self, port: object) -> bool:
        """Return True iff port is valid, not sensitive, and permitted by static or dynamic rules."""
        if not isinstance(port, int) or isinstance(port, bool) or port < 1 or port > _PORT_MAX:
            return False
        if port in self.sensitive_ports:
            return False
        if port in self.static_ports:
            return True
        return self.is_dynamic_port_allowed(port)


def parse_proc_net_tcp_listening_ports(text: str) -> frozenset[int]:
    """Extract listening TCP ports (state 0A) from Linux /proc/<pid>/net/tcp{,6} content."""
    ports: set[int] = set()
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4 or fields[3].upper() != _TCP_LISTEN_STATE:
            continue
        _, sep, port_hex = fields[1].partition(":")
        if not sep:
            continue
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        if 1 <= port <= _PORT_MAX:
            ports.add(port)
    return frozenset(ports)


def scan_pod_listening_ports(
    infra_pid: int,
    *,
    proc_root: Path = Path("/proc"),
) -> tuple[int, ...]:
    """Read /proc/<infra_pid>/net/tcp and tcp6 directly from host (zero process forks)."""
    if not isinstance(infra_pid, int) or isinstance(infra_pid, bool) or infra_pid <= 0:
        raise ValueError("infra_pid must be a positive integer")
    net_dir = proc_root / str(infra_pid) / "net"
    found: set[int] = set()
    for table_name in ("tcp", "tcp6"):
        table_path = net_dir / table_name
        try:
            content = table_path.read_text(encoding="ascii")
        except OSError:
            continue
        found.update(parse_proc_net_tcp_listening_ports(content))
    return tuple(sorted(found))


def _parse_splice_header(raw_line: bytes) -> tuple[str, int]:
    try:
        frame = json.loads(raw_line.decode(_UTF8), object_pairs_hook=reject_duplicate_json_keys)
    except ValueError as exc:
        raise ValueError("invalid_json") from exc
    if not isinstance(frame, dict) or set(frame.keys()) != {_KEY_NONCE, _KEY_PORT}:
        raise ValueError("invalid_header")
    nonce = frame[_KEY_NONCE]
    port = frame[_KEY_PORT]
    try:
        norm_nonce = validate_nonce_hex(nonce)  # type: ignore[arg-type]
    except ValueError as exc:
        raise ValueError("invalid_nonce") from exc
    if not isinstance(port, int) or isinstance(port, bool) or port < 1 or port > _PORT_MAX:
        raise ValueError("invalid_port")
    return norm_nonce, port


def _send_json_line(sock: socket.socket, payload: dict[str, object]) -> None:
    raw = (json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n").encode(_UTF8)
    sock.sendall(raw)


def _validate_positive_float(value: float, label: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{label} must be positive")
    return float(value)


def _validate_positive_count(value: int, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _validate_loopback_ip(host: str) -> str:
    try:
        addr = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"dial_host must be a loopback IP address: {host!r}") from exc
    if not addr.is_loopback:
        raise ValueError(f"refusing non-loopback dial_host: {host!r}")
    return str(addr)


def _dial_pod_loopback(dial_host: str, port: int, timeout_s: float) -> socket.socket:
    try:
        return socket.create_connection((dial_host, port), timeout=timeout_s)
    except OSError:
        if dial_host != _LOOPBACK_V4:
            raise
        return socket.create_connection((_LOOPBACK_V6, port), timeout=timeout_s)


def _spawn_bounded_worker(
    slots: threading.BoundedSemaphore,
    conn: socket.socket,
    target: Callable[..., None],
    args: tuple[object, ...],
    name: str,
) -> bool:
    if not slots.acquire(blocking=False):
        with suppress(OSError):
            conn.close()
        return False
    worker = threading.Thread(target=target, args=args, name=name, daemon=True)
    try:
        worker.start()
    except BaseException:
        with suppress(OSError):
            conn.close()
        slots.release()
        raise
    return True


class InPodLoopbackSplicer:
    """Trusted in-pod splicer accepting authenticated UDS requests and dialing 127.0.0.1:<port>."""

    def __init__(
        self,
        sock_path: Path,
        nonce: str,
        policy: SplicePortPolicy,
        *,
        expected_peer_uid: int | None = None,
        max_conns: int = DEFAULT_SPLICE_MAX_CONNS,
        header_timeout_s: float = DEFAULT_SPLICE_HEADER_TIMEOUT_S,
        idle_timeout_s: float = DEFAULT_SPLICE_IDLE_TIMEOUT_S,
        dial_host: str = _LOOPBACK_V4,
    ) -> None:
        self._sock_path = sock_path
        self._nonce = validate_nonce_hex(nonce)
        self._policy = policy
        self._expected_peer_uid = os.getuid() if expected_peer_uid is None else expected_peer_uid
        if (
            not isinstance(self._expected_peer_uid, int)
            or isinstance(self._expected_peer_uid, bool)
            or self._expected_peer_uid < 0
        ):
            raise ValueError("expected_peer_uid must be a non-negative integer")
        self._max_conns = _validate_positive_count(max_conns, "max_conns")
        self._header_timeout_s = _validate_positive_float(header_timeout_s, "header_timeout_s")
        self._idle_timeout_s = _validate_positive_float(idle_timeout_s, "idle_timeout_s")
        self._dial_host = _validate_loopback_ip(dial_host)
        self._slots = threading.BoundedSemaphore(self._max_conns)
        self._stop = threading.Event()
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._owned_sock_id: tuple[int, int] | None = None
        self._active_lock = threading.Lock()
        self._active_socks: set[socket.socket] = set()

    def _unlink_owned_sock(self) -> None:
        owned_id = self._owned_sock_id
        self._owned_sock_id = None
        if owned_id is None:
            return
        with suppress(OSError):
            st = self._sock_path.lstat()
            if stat.S_ISSOCK(st.st_mode) and (st.st_dev, st.st_ino) == owned_id:
                self._sock_path.unlink()

    def start(self) -> Path:
        """Bind 0600 AF_UNIX SOCK_STREAM listener and start accept loop."""
        if self._sock_path.is_symlink():
            raise PermissionError("refusing symlink splice socket path")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o177)
        try:
            try:
                srv.bind(os.fspath(self._sock_path))
                st = self._sock_path.lstat()
                self._owned_sock_id = (st.st_dev, st.st_ino)
            finally:
                os.umask(old_umask)
            os.chmod(self._sock_path, 0o600)
            srv.listen(self._max_conns)
            srv.settimeout(0.2)
            thread = threading.Thread(
                target=self._accept_loop,
                args=(srv,),
                name="oc-egress-splicer",
                daemon=True,
            )
            thread.start()
        except BaseException:
            srv.close()
            self._unlink_owned_sock()
            raise
        self._srv = srv
        self._thread = thread
        return self._sock_path

    def _accept_loop(self, srv: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            _spawn_bounded_worker(
                self._slots,
                conn,
                self._handle_conn,
                (conn,),
                "oc-egress-splicer-conn",
            )

    def _register(self, sock: socket.socket) -> None:
        with self._active_lock:
            self._active_socks.add(sock)

    def _unregister_and_close(self, sock: socket.socket) -> None:
        with self._active_lock:
            self._active_socks.discard(sock)
        with suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        with suppress(OSError):
            sock.close()

    def _authorize_request(self, conn: socket.socket, buf: bytearray) -> int:
        _, peer_uid, _ = get_peer_cred(conn)
        if peer_uid != self._expected_peer_uid:
            raise PermissionError("peer_uid_mismatch")
        line = read_control_line(conn, buf, timeout_s=self._header_timeout_s)
        if line is None:
            raise ValueError("eof_before_header")
        supplied_nonce, port = _parse_splice_header(line)
        if not hmac.compare_digest(supplied_nonce, self._nonce):
            raise PermissionError("nonce_mismatch")
        if not self._policy.is_port_allowed(port):
            raise PermissionError("port_denied")
        return port

    def _handle_conn(self, conn: socket.socket) -> None:
        upstream: socket.socket | None = None
        self._register(conn)
        try:
            buf = bytearray()
            try:
                port = self._authorize_request(conn, buf)
            except (OSError, ValueError) as exc:
                with suppress(OSError):
                    _send_json_line(conn, {"err": str(exc) or "denied", "ok": False})
                return
            try:
                upstream = _dial_pod_loopback(self._dial_host, port, self._header_timeout_s)
            except OSError:
                with suppress(OSError):
                    _send_json_line(conn, {"err": "dial_failed", "ok": False})
                return
            self._register(upstream)
            _send_json_line(conn, {"ok": True})
            splice_streams(
                conn,
                upstream,
                self._idle_timeout_s,
                self._stop,
                initial_a_to_b=bytes(buf),
            )
        except OSError:
            return
        finally:
            if upstream is not None:
                self._unregister_and_close(upstream)
            self._unregister_and_close(conn)
            self._slots.release()

    def stop(self) -> None:
        """Stop accepting, shut down active spliced streams, and remove owned socket."""
        self._stop.set()
        if self._srv is not None:
            with suppress(OSError):
                self._srv.close()
            self._srv = None
        with self._active_lock:
            socks = list(self._active_socks)
        for sock in socks:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._unlink_owned_sock()


def _validate_loopback_bind_ip(bind_ip: str) -> str:
    try:
        addr = ipaddress.IPv4Address(bind_ip)
    except ValueError as exc:
        raise ValueError(f"bind IP must be an IPv4 loopback address: {bind_ip!r}") from exc
    if not addr.is_loopback:
        raise ValueError(f"refusing non-loopback host bind IP: {bind_ip!r}")
    return str(addr)


@dataclass(frozen=True)
class ForwarderLimits:
    """Bounded concurrency, polling, and timeout settings for HostLoopbackForwarder."""

    max_dynamic_ports: int = DEFAULT_MAX_DYNAMIC_PORTS
    dynamic_poll_interval_s: float = DEFAULT_DYNAMIC_POLL_INTERVAL_S
    max_conns: int = DEFAULT_SPLICE_MAX_CONNS
    header_timeout_s: float = DEFAULT_SPLICE_HEADER_TIMEOUT_S
    idle_timeout_s: float = DEFAULT_SPLICE_IDLE_TIMEOUT_S

    def __post_init__(self) -> None:
        _validate_positive_count(self.max_dynamic_ports, "max_dynamic_ports")
        _validate_positive_float(self.dynamic_poll_interval_s, "dynamic_poll_interval_s")
        _validate_positive_count(self.max_conns, "max_conns")
        _validate_positive_float(self.header_timeout_s, "header_timeout_s")
        _validate_positive_float(self.idle_timeout_s, "idle_timeout_s")


@dataclass(frozen=True)
class _BoundListener:
    bind_ip: str
    host_port: int
    pod_port: int
    sock: socket.socket
    thread: threading.Thread
    stop_event: threading.Event


class HostLoopbackForwarder:
    """Host-side -P static and PRD D 127.0.1.N dynamic forwarder over authenticated splice.sock."""

    def __init__(
        self,
        splice_dir: Path,
        splicer_pid: int,
        nonce: str,
        policy: SplicePortPolicy,
        *,
        static_bindings: Mapping[int, int] | None = None,
        expected_splicer_uid: int | None = None,
        sock_name: str = SPLICE_SOCK_NAME,
        dynamic_bind_ip: str | None = None,
        dynamic_scanner: Callable[[], tuple[int, ...]] | None = None,
        limits: ForwarderLimits | None = None,
        static_bind_ip: str = _LOOPBACK_V4,
    ) -> None:
        self._splice_dir = splice_dir
        if not sock_name or "/" in sock_name or sock_name in (".", ".."):
            raise ValueError(f"sock_name must be a single path segment, got {sock_name!r}")
        self._sock_name = sock_name
        self._splicer_pid = _validate_positive_count(splicer_pid, "splicer_pid")
        if expected_splicer_uid is not None and (
            not isinstance(expected_splicer_uid, int)
            or isinstance(expected_splicer_uid, bool)
            or expected_splicer_uid < 0
        ):
            raise ValueError("expected_splicer_uid must be a non-negative integer")
        self._expected_splicer_uid = expected_splicer_uid
        self._nonce = validate_nonce_hex(nonce)
        self._policy = policy
        self._static_bind_ip = _validate_loopback_bind_ip(static_bind_ip)
        self._static_bindings = self._validate_static_bindings(
            {} if static_bindings is None else dict(static_bindings)
        )
        if (dynamic_bind_ip is None) != (dynamic_scanner is None):
            raise ValueError("dynamic_bind_ip and dynamic_scanner must both be set or both omitted")
        if dynamic_bind_ip is not None and not self._policy.allow_dynamic_unprivileged:
            raise ValueError("dynamic forwarding requires SplicePortPolicy(allow_dynamic_unprivileged=True)")
        self._dynamic_bind_ip = None if dynamic_bind_ip is None else _validate_loopback_bind_ip(dynamic_bind_ip)
        self._dynamic_scanner = dynamic_scanner
        cfg = ForwarderLimits() if limits is None else limits
        self._max_dynamic_ports = cfg.max_dynamic_ports
        self._dynamic_poll_interval_s = cfg.dynamic_poll_interval_s
        self._max_conns = cfg.max_conns
        self._header_timeout_s = cfg.header_timeout_s
        self._idle_timeout_s = cfg.idle_timeout_s
        self._slots = threading.BoundedSemaphore(self._max_conns)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._static_listeners: dict[int, _BoundListener] = {}
        self._dynamic_listeners: dict[int, _BoundListener] = {}
        self._active_socks: set[socket.socket] = set()
        self._watcher_thread: threading.Thread | None = None
        self._dynamic_cap_ignored_count = 0

    @property
    def dynamic_cap_ignored_count(self) -> int:
        """Cumulative count of eligible dynamic ports ignored due to max_dynamic_ports."""
        with self._lock:
            return self._dynamic_cap_ignored_count

    def _validate_static_bindings(self, bindings: dict[int, int]) -> dict[int, int]:
        cleaned: dict[int, int] = {}
        for host_port, pod_port in bindings.items():
            if not isinstance(host_port, int) or isinstance(host_port, bool) or host_port < 0 or host_port > _PORT_MAX:
                raise ValueError(f"host_port must be 0..65535, got {host_port!r}")
            valid_pod = _validate_port(pod_port, "pod_port")
            if not self._policy.is_port_allowed(valid_pod):
                raise ValueError(f"pod_port {valid_pod} is denied by SplicePortPolicy")
            cleaned[host_port] = valid_pod
        return cleaned

    @property
    def bound_static_ports(self) -> dict[int, int]:
        """Return {bound_host_port: pod_port} for all active static listeners."""
        with self._lock:
            return {listener.host_port: listener.pod_port for listener in self._static_listeners.values()}

    @property
    def bound_dynamic_ports(self) -> tuple[int, ...]:
        """Return sorted pod/host ports currently bound by the PRD D dynamic watcher."""
        with self._lock:
            return tuple(sorted(self._dynamic_listeners.keys()))

    def _bind_listener(self, bind_ip: str, host_port: int, pod_port: int) -> _BoundListener:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((bind_ip, host_port))
            srv.listen(self._max_conns)
            srv.settimeout(0.2)
            actual_port = int(srv.getsockname()[1])
            stop_evt = threading.Event()
            thread = threading.Thread(
                target=self._accept_loop,
                args=(srv, pod_port, stop_evt),
                name=f"oc-egress-fwd-{actual_port}",
                daemon=True,
            )
            thread.start()
        except BaseException:
            srv.close()
            raise
        return _BoundListener(bind_ip, actual_port, pod_port, srv, thread, stop_evt)

    def _close_listener(self, listener: _BoundListener) -> None:
        listener.stop_event.set()
        with suppress(OSError):
            listener.sock.close()
        listener.thread.join(timeout=2.0)

    def start(self) -> None:
        """Bind static -P listeners and start optional PRD D dynamic watcher."""
        try:
            for host_port, pod_port in self._static_bindings.items():
                listener = self._bind_listener(self._static_bind_ip, host_port, pod_port)
                with self._lock:
                    self._static_listeners[listener.host_port] = listener
            if self._dynamic_bind_ip is not None and self._dynamic_scanner is not None:
                self.sync_dynamic_listeners()
                watcher = threading.Thread(
                    target=self._watcher_loop, name="oc-egress-dyn-watch", daemon=True
                )
                watcher.start()
                self._watcher_thread = watcher
        except BaseException:
            self.stop()
            raise

    def _pop_removed_dynamic(self, desired: set[int]) -> tuple[list[_BoundListener], set[int]]:
        removed: list[_BoundListener] = []
        with self._lock:
            stale = [port for port in self._dynamic_listeners if port not in desired]
            for port in stale:
                removed.append(self._dynamic_listeners.pop(port))
            already_bound = set(self._dynamic_listeners)
        return removed, already_bound

    def _bind_new_dynamic(self, bind_ip: str, ports: list[int]) -> list[_BoundListener]:
        aborted: list[_BoundListener] = []
        for port in ports:
            try:
                listener = self._bind_listener(bind_ip, port, port)
            except OSError:
                continue
            with self._lock:
                if self._stop.is_set():
                    aborted.append(listener)
                else:
                    self._dynamic_listeners[port] = listener
        return aborted

    def sync_dynamic_listeners(self) -> tuple[int, ...]:
        """Reconcile PRD D dynamic bindings against live pod listening ports (capped at max_dynamic_ports)."""
        if self._dynamic_bind_ip is None or self._dynamic_scanner is None:
            return ()
        eligible = sorted(
            {port for port in self._dynamic_scanner() if self._policy.is_dynamic_port_allowed(port)}
        )
        desired = set(eligible[: self._max_dynamic_ports])
        if len(eligible) > self._max_dynamic_ports:
            with self._lock:
                self._dynamic_cap_ignored_count += len(eligible) - self._max_dynamic_ports
        removed, already_bound = self._pop_removed_dynamic(desired)
        for listener in removed:
            self._close_listener(listener)
        aborted = self._bind_new_dynamic(self._dynamic_bind_ip, sorted(desired - already_bound))
        for listener in aborted:
            self._close_listener(listener)
        return self.bound_dynamic_ports

    def _watcher_loop(self) -> None:
        while not self._stop.wait(self._dynamic_poll_interval_s):
            self.sync_dynamic_listeners()

    def _accept_loop(
        self,
        srv: socket.socket,
        pod_port: int,
        listener_stop: threading.Event,
    ) -> None:
        while not self._stop.is_set() and not listener_stop.is_set():
            try:
                client_sock, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            _spawn_bounded_worker(
                self._slots,
                client_sock,
                self._handle_client,
                (client_sock, pod_port),
                "oc-egress-fwd-conn",
            )

    def _register(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_socks.add(sock)

    def _unregister_and_close(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_socks.discard(sock)
        with suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        with suppress(OSError):
            sock.close()

    def _open_spliced_uds(self, pod_port: int) -> tuple[socket.socket, bytes]:
        uds = connect_control_uds_safe(
            self._splice_dir,
            self._sock_name,
            expected_relay_pid=self._splicer_pid,
            expected_uid=self._expected_splicer_uid,
            timeout_s=self._header_timeout_s,
            sock_type=socket.SOCK_STREAM,
        )
        try:
            _send_json_line(uds, {_KEY_NONCE: self._nonce, _KEY_PORT: pod_port})
            buf = bytearray()
            line = read_control_line(uds, buf, timeout_s=self._header_timeout_s)
            if line is None:
                raise PermissionError("splicer closed before reply")
            reply = json.loads(line.decode(_UTF8), object_pairs_hook=reject_duplicate_json_keys)
            if not isinstance(reply, dict) or set(reply.keys()) != {"ok"} or reply["ok"] is not True:
                raise PermissionError("splicer refused port")
            return uds, bytes(buf)
        except BaseException:
            uds.close()
            raise

    def _handle_client(self, client_sock: socket.socket, pod_port: int) -> None:
        uds_sock: socket.socket | None = None
        self._register(client_sock)
        try:
            uds_sock, leftover = self._open_spliced_uds(pod_port)
            self._register(uds_sock)
            splice_streams(
                client_sock,
                uds_sock,
                self._idle_timeout_s,
                self._stop,
                initial_b_to_a=leftover,
            )
        except (OSError, ValueError):
            return
        finally:
            if uds_sock is not None:
                self._unregister_and_close(uds_sock)
            self._unregister_and_close(client_sock)
            self._slots.release()

    def stop(self) -> None:
        """Stop watcher, unbind all static/dynamic listeners, and shut down active streams."""
        self._stop.set()
        if self._watcher_thread is not None:
            self._watcher_thread.join(timeout=2.0)
            self._watcher_thread = None
        with self._lock:
            listeners = list(self._static_listeners.values()) + list(self._dynamic_listeners.values())
            self._static_listeners.clear()
            self._dynamic_listeners.clear()
            active = list(self._active_socks)
        for listener in listeners:
            self._close_listener(listener)
        for sock in active:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)


_DEFAULT_SPLICER_SOCK_PATH = Path("/run/egress-splice") / SPLICE_SOCK_NAME
_DEFAULT_SPLICER_NONCE_PATH = Path("/run/egress-splice-nonce") / SPLICE_NONCE_FILENAME


def parse_splicer_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the trusted in-pod loopback splicer container."""
    parser = argparse.ArgumentParser(prog="oc_egress.loopback_splicer")
    parser.add_argument("--expected-peer-uid", type=int, default=None)
    parser.add_argument("--static-port", type=int, action="append", default=[])
    parser.add_argument("--allow-dynamic-unprivileged", action="store_true")
    parser.add_argument("--allow-postgres", action="store_true")
    parser.add_argument("--extra-denied-port", type=int, action="append", default=[])
    parser.add_argument("--max-conns", type=int, default=DEFAULT_SPLICE_MAX_CONNS)
    parser.add_argument("--header-timeout", type=float, default=DEFAULT_SPLICE_HEADER_TIMEOUT_S)
    parser.add_argument("--idle-timeout", type=float, default=DEFAULT_SPLICE_IDLE_TIMEOUT_S)
    return parser.parse_args(argv)


def run_splicer_cli(
    argv: Sequence[str] | None = None,
    *,
    sock_path: Path = _DEFAULT_SPLICER_SOCK_PATH,
    nonce_path: Path = _DEFAULT_SPLICER_NONCE_PATH,
    stop_event: threading.Event | None = None,
    install_signals: bool = True,
) -> int:
    """Run the trusted in-pod loopback splicer on fixed container mount paths until signaled."""
    args = parse_splicer_args(argv)
    nonce = read_launch_nonce(nonce_path)
    policy = SplicePortPolicy(
        static_ports=frozenset(args.static_port),
        allow_dynamic_unprivileged=args.allow_dynamic_unprivileged,
        allow_postgres=args.allow_postgres,
        extra_denied_ports=frozenset(args.extra_denied_port),
    )
    stopper = threading.Event() if stop_event is None else stop_event
    if install_signals:
        def _stop_handler(_signum: int, _frame: object) -> None:
            stopper.set()

        signal.signal(signal.SIGTERM, _stop_handler)
        signal.signal(signal.SIGINT, _stop_handler)
    splicer = InPodLoopbackSplicer(
        sock_path,
        nonce,
        policy,
        expected_peer_uid=args.expected_peer_uid,
        max_conns=args.max_conns,
        header_timeout_s=args.header_timeout,
        idle_timeout_s=args.idle_timeout,
    )
    splicer.start()
    try:
        stopper.wait()
    finally:
        splicer.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_splicer_cli())
