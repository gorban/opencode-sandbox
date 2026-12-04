"""Bounded newline-delimited JSON control IPC for Placement 4-D relay <-> host view."""

from __future__ import annotations

from contextlib import suppress
import hmac
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import select
import socket
import stat
import struct
import threading
import time
from typing import Any, Callable

from .config import (
    CONTROL_RPC_TIMEOUT_S,
    MAX_SNAPSHOT_AGE_S,
    HostSnapshot,
    IPAddress,
    RouteLookupResult,
)

MAX_CONTROL_LINE_BYTES = 65536
NONCE_HEX_LENGTH = 64
_NONCE_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)

_OP_HELLO = "hello"
_OP_HELLO_OK = "hello_ok"
_OP_SNAPSHOT = "snapshot"
_OP_ROUTE_QUERY = "route_query"
_OP_ROUTE_RESULT = "route_result"
_OP_REVOKE = "revoke"

_ERR_LINE_TOO_LONG = "control_line_too_long"
_ERR_INVALID_JSON = "control_invalid_json"


def encode_control_frame(frame: dict[str, Any]) -> bytes:
    """Serialize a control frame to bounded UTF-8 newline-delimited JSON."""
    encoded = (json.dumps(frame, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    if len(encoded) > MAX_CONTROL_LINE_BYTES:
        raise ValueError(_ERR_LINE_TOO_LONG)
    return encoded


def decode_control_frame(raw_line: bytes) -> dict[str, Any]:
    """Decode a bounded UTF-8 JSON line into a dict."""
    if len(raw_line) > MAX_CONTROL_LINE_BYTES:
        raise ValueError(_ERR_LINE_TOO_LONG)
    try:
        parsed = json.loads(raw_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(_ERR_INVALID_JSON) from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("op"), str):
        raise ValueError(_ERR_INVALID_JSON)
    return parsed


def _pop_buffered_line(buf: bytearray) -> bytes | None:
    nl = buf.find(b"\n")
    if nl == -1:
        if len(buf) >= MAX_CONTROL_LINE_BYTES:
            raise ValueError(_ERR_LINE_TOO_LONG)
        return None
    line = bytes(buf[: nl + 1])
    del buf[: nl + 1]
    if len(line) > MAX_CONTROL_LINE_BYTES:
        raise ValueError(_ERR_LINE_TOO_LONG)
    return line


def _wait_readable(sock: socket.socket, deadline: float | None) -> None:
    wait = None if deadline is None else max(0.0, deadline - time.monotonic())
    if deadline is not None and wait <= 0.0:
        raise TimeoutError("control_read_timeout")
    ready, _, _ = select.select([sock], [], [], wait)
    if not ready:
        raise TimeoutError("control_read_timeout")


def read_control_line(
    sock: socket.socket,
    buf: bytearray,
    timeout_s: float | None = None,
) -> bytes | None:
    """Read one newline-terminated control frame (returns None on clean EOF)."""
    deadline = None if timeout_s is None else time.monotonic() + timeout_s
    while True:
        line = _pop_buffered_line(buf)
        if line is not None:
            return line
        _wait_readable(sock, deadline)
        chunk = sock.recv(min(4096, MAX_CONTROL_LINE_BYTES - len(buf)))
        if not chunk:
            if buf:
                raise ValueError("control_truncated_eof")
            return None
        buf.extend(chunk)


def get_peer_cred(sock: socket.socket) -> tuple[int, int, int]:
    """Return (pid, uid, gid) via Linux SO_PEERCRED."""
    raw = sock.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    return pid, uid, gid


def reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """object_pairs_hook rejecting duplicate JSON object keys."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def validate_nonce_hex(text: str) -> str:
    """Validate and normalize a 64-character hexadecimal launch nonce."""
    if not isinstance(text, str) or _NONCE_HEX_RE.fullmatch(text) is None:
        raise ValueError("launch nonce must be 64 hexadecimal characters")
    return text.lower()


def _validate_nonce_hex(text: str) -> str:
    return validate_nonce_hex(text)


def read_launch_nonce(nonce_path: Path) -> str:
    """Read and validate the 256-bit hex launch nonce from a regular file without following links."""
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(nonce_path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("launch nonce must be a regular file")
        raw = os.read(fd, 256)
    finally:
        os.close(fd)
    return _validate_nonce_hex(raw.decode("ascii").strip())


class RelayControlChannel:
    """Relay-side Placement 4-D control UDS server (single authenticated host client)."""

    def __init__(
        self,
        sock_path: Path,
        expected_nonce: str,
        expected_peer_uid: int = 0,
        rpc_timeout_s: float = CONTROL_RPC_TIMEOUT_S,
        max_snapshot_age_s: float = MAX_SNAPSHOT_AGE_S,
        on_snapshot: Callable[[HostSnapshot], None] | None = None,
        on_revoke: Callable[[str], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._sock_path = sock_path
        self._expected_nonce = _validate_nonce_hex(expected_nonce)
        self._expected_peer_uid = expected_peer_uid
        self._rpc_timeout_s = rpc_timeout_s
        if max_snapshot_age_s <= 0:
            raise ValueError("max_snapshot_age_s must be positive")
        self._max_snapshot_age_s = max_snapshot_age_s
        self._on_snapshot = on_snapshot
        self._on_revoke = on_revoke
        self._clock = clock
        self._listen_sock: socket.socket | None = None
        self._conn: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._snapshot: HostSnapshot | None = None
        self._snapshot_received_at: float | None = None
        self._authenticated = False
        self._revoked = threading.Event()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, queue.Queue[RouteLookupResult | None]] = {}
        self._next_req_id = 1
        self._reader_thread: threading.Thread | None = None
        self._snapshot_dispatch_lock = threading.Lock()
        self._pending_snapshot: HostSnapshot | None = None
        self._snapshot_dispatch_event = threading.Event()
        self._snapshot_thread: threading.Thread | None = None

    @property
    def revoked_event(self) -> threading.Event:
        """Event set immediately when revoked, disconnected, or failed closed."""
        return self._revoked

    def _is_snapshot_fresh_locked(self) -> bool:
        if self._snapshot_received_at is None:
            return False
        age = self._clock() - self._snapshot_received_at
        return 0.0 <= age <= self._max_snapshot_age_s

    def is_ready(self) -> bool:
        """Return True iff control channel is authenticated, open, not revoked, and snapshot is fresh."""
        with self._state_lock:
            return self._authenticated and not self._revoked.is_set() and self._is_snapshot_fresh_locked()

    def latest_snapshot(self) -> HostSnapshot | None:
        """Return the latest HostSnapshot if authenticated, active, and within relay-local freshness."""
        with self._state_lock:
            if self._revoked.is_set() or not self._authenticated or not self._is_snapshot_fresh_locked():
                return None
            return self._snapshot

    def bind(self) -> None:
        """Create and bind the 0600 control Unix socket."""
        if self._sock_path.exists() or self._sock_path.is_symlink():
            self._sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o177)
        try:
            srv.bind(os.fspath(self._sock_path))
            os.chmod(self._sock_path, 0o600)
            srv.listen(1)
        except BaseException:
            srv.close()
            raise
        finally:
            os.umask(old_umask)
        self._listen_sock = srv

    def accept_once_and_authenticate(self, timeout_s: float = 10.0) -> None:
        """Accept exactly one host connection, close listener, verify SO_PEERCRED + hello nonce."""
        if self._listen_sock is None:
            raise RuntimeError("bind() must be called before accept_once_and_authenticate()")
        srv = self._listen_sock
        self._listen_sock = None
        try:
            srv.settimeout(timeout_s)
            conn, _ = srv.accept()
        finally:
            srv.close()
        self._authenticate_connection(conn)

    def _authenticate_connection(self, conn: socket.socket) -> None:
        try:
            _, peer_uid, _ = get_peer_cred(conn)
            if peer_uid != self._expected_peer_uid:
                raise PermissionError(f"unexpected control peer uid: {peer_uid}")
            buf = bytearray()
            line = read_control_line(conn, buf, timeout_s=self._rpc_timeout_s)
            if line is None:
                raise PermissionError("control peer closed before hello")
            frame = decode_control_frame(line)
            if set(frame.keys()) != {"op", "nonce"} or frame["op"] != _OP_HELLO:
                raise PermissionError("expected hello control frame")
            nonce = frame["nonce"]
            if not isinstance(nonce, str) or not hmac.compare_digest(
                nonce.lower(), self._expected_nonce
            ):
                raise PermissionError("control hello nonce mismatch")
            conn.sendall(encode_control_frame({"op": _OP_HELLO_OK}))
        except BaseException:
            conn.close()
            self._trigger_revoke("control_auth_failed")
            raise
        with self._state_lock:
            self._conn = conn
            self._authenticated = True
        if self._on_snapshot is not None:
            self._snapshot_thread = threading.Thread(
                target=self._snapshot_dispatch_loop,
                args=(self._on_snapshot,),
                name="oc-egress-ctrl-snap",
                daemon=True,
            )
            self._snapshot_thread.start()
        self._reader_thread = threading.Thread(
            target=self._reader_loop,
            args=(conn, buf),
            name="oc-egress-ctrl-reader",
            daemon=True,
        )
        self._reader_thread.start()

    def _snapshot_dispatch_loop(self, callback: Callable[[HostSnapshot], None]) -> None:
        while not self._revoked.is_set():
            self._snapshot_dispatch_event.wait(timeout=0.2)
            self._snapshot_dispatch_event.clear()
            with self._snapshot_dispatch_lock:
                snap = self._pending_snapshot
                self._pending_snapshot = None
            if snap is not None and not self._revoked.is_set():
                try:
                    callback(snap)
                except Exception:
                    self._trigger_revoke("snapshot_callback_error")
                    return

    def _is_snapshot_expired(self) -> bool:
        with self._state_lock:
            if self._snapshot_received_at is None:
                return False
            age = self._clock() - self._snapshot_received_at
            return age < 0.0 or age > self._max_snapshot_age_s

    def _reader_loop(self, conn: socket.socket, buf: bytearray) -> None:
        reason = "control_eof"
        try:
            while not self._revoked.is_set():
                if self._is_snapshot_expired():
                    reason = "control_snapshot_stale"
                    break
                try:
                    line = read_control_line(conn, buf, timeout_s=0.2)
                except TimeoutError:
                    continue
                if line is None:
                    break
                frame = decode_control_frame(line)
                if not self._dispatch_frame(frame):
                    reason = "control_revoked"
                    break
        except (OSError, ValueError):
            reason = "control_protocol_error"
        finally:
            self._trigger_revoke(reason)
            with self._state_lock:
                if self._conn is conn:
                    self._conn = None
            with suppress(OSError):
                conn.close()

    def _handle_snapshot_frame(self, frame: dict[str, Any]) -> None:
        if set(frame.keys()) != {"op", _OP_SNAPSHOT}:
            raise ValueError("invalid snapshot frame keys")
        snap = HostSnapshot.from_dict(frame[_OP_SNAPSHOT])
        now = self._clock()
        with self._state_lock:
            self._snapshot = snap
            self._snapshot_received_at = now
        if self._on_snapshot is not None:
            # Hand off off-thread so _reader_loop stays available to dispatch route_result replies!
            with self._snapshot_dispatch_lock:
                self._pending_snapshot = snap
            self._snapshot_dispatch_event.set()

    def _handle_route_result_frame(self, frame: dict[str, Any]) -> None:
        if set(frame.keys()) != {"op", "id", "result"}:
            raise ValueError("invalid route_result frame keys")
        req_id = frame["id"]
        if not isinstance(req_id, int) or isinstance(req_id, bool):
            raise ValueError("invalid route_result id")
        raw_res = frame["result"]
        parsed = None if raw_res is None else RouteLookupResult.from_dict(raw_res)
        with self._pending_lock:
            waiter = self._pending.pop(req_id, None)
        if waiter is not None:
            waiter.put(parsed)

    def _dispatch_frame(self, frame: dict[str, Any]) -> bool:
        op = frame["op"]
        if op == _OP_SNAPSHOT:
            self._handle_snapshot_frame(frame)
            return True
        if op == _OP_ROUTE_RESULT:
            self._handle_route_result_frame(frame)
            return True
        if op == _OP_REVOKE:
            if set(frame.keys()) != {"op"}:
                raise ValueError("invalid revoke frame keys")
            return False
        raise ValueError(f"unsupported control op: {op!r}")

    def check_route(self, ip: IPAddress) -> RouteLookupResult | None:
        """Query the host-side netlink view for ip's FIB route (fail-closed on timeout/EOF)."""
        with self._state_lock:
            conn = self._conn
            active = self._authenticated and not self._revoked.is_set()
        if not active or conn is None:
            return None
        waiter: queue.Queue[RouteLookupResult | None] = queue.Queue(maxsize=1)
        with self._pending_lock:
            req_id = self._next_req_id
            self._next_req_id += 1
            self._pending[req_id] = waiter
        payload = encode_control_frame({"op": _OP_ROUTE_QUERY, "id": req_id, "ip": str(ip)})
        try:
            with self._send_lock:
                conn.sendall(payload)
        except OSError:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            self._trigger_revoke("control_send_error")
            return None
        try:
            return waiter.get(timeout=self._rpc_timeout_s)
        except queue.Empty:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            self._trigger_revoke("control_rpc_timeout")
            return None

    def _trigger_revoke(self, reason: str) -> None:
        first = not self._revoked.is_set()
        self._revoked.set()
        self._snapshot_dispatch_event.set()
        with self._state_lock:
            conn = self._conn
        if conn is not None:
            # Shutdown only: owning reader thread (or close() after join) closes the FD
            with suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
        with self._pending_lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for waiter in pending:
            with suppress(queue.Full):
                waiter.put_nowait(None)
        if first and self._on_revoke is not None:
            self._on_revoke(reason)

    def close(self) -> None:
        """Close listener and active control socket, failing closed."""
        if self._listen_sock is not None:
            self._listen_sock.close()
            self._listen_sock = None
        self._trigger_revoke("control_closed")
        if self._reader_thread is not None and self._reader_thread is not threading.current_thread():
            self._reader_thread.join(timeout=2.0)
        if self._snapshot_thread is not None and self._snapshot_thread is not threading.current_thread():
            self._snapshot_thread.join(timeout=2.0)
        with self._state_lock:
            conn = self._conn
            self._conn = None
        if conn is not None:
            with suppress(OSError):
                conn.close()


def validate_ip_string(raw: str) -> IPAddress:
    """Strictly parse an IPv4 or IPv6 string."""
    if not isinstance(raw, str):
        raise ValueError("ip must be a string")
    return ipaddress.ip_address(raw)
