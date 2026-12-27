"""Per-host isolated NS_GET_USERNS TLS egress bridge & systemd-run/bwrap starter for Claude T2c."""

from __future__ import annotations

import array
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
import ctypes
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from oc_egress.config import EgressPolicy, IPAddress
from oc_egress.control_ipc import get_peer_cred, read_control_line, validate_nonce_hex
from oc_egress.host_view import HostViewBackend, LinuxNetlinkHostView
from oc_egress.policy import filter_dns_answers
from oc_egress.relay import ActiveStreamRegistry, default_dns_resolver
from oc_egress.tls_inspect import TLS_CONTENT_TYPE_HANDSHAKE, connect_pinned_ip, read_and_validate_client_hello
from oc_providers.contracts import ProviderIntegrityError

from oc_claude.live_route import CLAUDE_UNAVAILABLE_MESSAGE, is_live_route_open
from oc_claude.t2c_egress import (
    ANTHROPIC_ALLOWED_PORT,
    ANTHROPIC_HOST_LOOPBACK_MAP,
    validate_client_hello_for_anthropic,
    validate_egress_target,
)
from oc_claude.t2c_launch import HOST_BWRAP_PATH, T2cRefusal
from oc_claude.t2c_namespace import (
    BWRAP_ALLOWED_SYMLINKS,
    BWRAP_CAP_DROP_VALUE,
    BWRAP_DEV_MOUNT,
    BWRAP_ETC_MOUNT,
    BWRAP_PROC_MOUNT,
    BWRAP_REQUIRED_RO_BIND_DESTS,
    BWRAP_REQUIRED_SINGLETON_FLAGS,
    BWRAP_REQUIRE_EGRESS_BRIDGE_FLAG,
    BWRAP_SYSTEM_RO_IDENTITY_DESTS,
    BWRAP_TRAMPOLINE_PREFIX,
    BWRAP_WRITABLE_BIND_DESTS,
    DEFAULT_RUNTIME_MAX_SEC,
    HOST_PYTHON_PATH,
    PUBLIC_CA_DEST_PATHS,
    T2cNamespacePlan,
    _BIN_MOUNT,
    _HEX64_RE,
    _MANAGED_SETTINGS_MOUNT,
    _is_safe_relpath,
    _is_valid_abs_norm_path,
    _validate_derived_workspace_path,
    _validate_passwd_home,
    build_t2c_holder_seccomp_bpf,
    create_sealed_seccomp_memfd,
    make_unit_stopper,
    prepare_t2c_namespace,
    public_ca_mount_args,
    resolve_trusted_public_ca_bundle,
    systemd_user_bus_env,
    validate_holder_env_for_bwrap,
    verify_trusted_bwrap_binary,
    verify_trusted_python_binary,
)


MAX_CONCURRENT_CONNS = 16
CLIENT_HELLO_MAX_BYTES = 16_384
CLIENT_HELLO_TIMEOUT_S = 5.0
DEFAULT_IDLE_BYTE_LIMIT = 64 * 1024 * 1024
DEFAULT_IDLE_AGE_LIMIT_S = 1800.0
DEFAULT_IDLE_SILENCE_TIMEOUT_S = 1860.0
DEFAULT_PLATFORM_IDLE_TIMEOUT_S = 15.0
_PLATFORM_HOST = "platform.claude.com"
_MESSAGE_HOST = "api.anthropic.com"
_MESSAGE_WIRE_THRESHOLD = 3_072
CLAUDE_MESSAGE_SILENCE_S = 170.0
INFO_FD_MAX_BYTES = 4096
INFO_FD_TIMEOUT_S = 5.0
HELPER_WAIT_TIMEOUT_S = 5.0
SPEC_MAX_BYTES = 64 * 1024
CONTROL_SOCK_NAME = "control.sock"
LAUNCH_SPEC_NAME = "launch-spec.json"
DEFAULT_LAUNCH_SPEC_ROOT = Path("/", "tmp")
HOST_LOOPBACK_BINDINGS: tuple[tuple[str, str, int], ...] = tuple(
    (host, ip, ANTHROPIC_ALLOWED_PORT) for host, ip in sorted(ANTHROPIC_HOST_LOOPBACK_MAP.items())
)
NS_GET_USERNS = 0xB701
CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
_MSG_CMSG_CLOEXEC = getattr(socket, "MSG_CMSG_CLOEXEC", 0x40000000)
_SPLICE_POLL_S = 0.05
_SPLICE_BUF_HIGH_WATER = 256 * 1024
_DIR_HOST = "host"
_MSG_BRIDGE = "egress_bridge"
_REFUSAL_UPSTREAM = "upstream"
_TYPE_AUTH = "auth"
_TYPE_AUTH_OK = "auth_ok"
_TYPE_TURN_BEGIN = "turn_begin"
_TYPE_TURN_END = "turn_end"
_TYPE_REVOKE = "revoke"
_TYPE_EGRESS_REFUSED = "egress_refused"
_TYPE_SNAPSHOT_EGRESS = "snapshot_egress"
_TYPE_REVOKE_AND_SNAPSHOT = "revoke_and_snapshot"
_TYPE_EGRESS_SNAPSHOT = "egress_snapshot"
_TYPE_DISPATCH_BEGIN = "dispatch_begin"
_TYPE_DISPATCH_SNAPSHOT = "dispatch_snapshot"
_TYPE_TOOL_WAIT_DISPATCH_BEGIN = "tool_wait_dispatch_begin"
_KEY_TYPE = "type"
_KEY_NONCE = "nonce"
_KEY_REQ_ID = "req_id"
_SNAPSHOT_TIMEOUT_S = 2.5
_FINAL_SNAPSHOT_GRACE_S = 0.1
_REVOKE_JOIN_TIMEOUT_S = 1.5
_TLS13_CLOSE_NOTIFY_HDR = b"\x17\x03\x03\x00\x13"
_TLS13_CLOSE_NOTIFY_LEN = 24
_TLS_VALID_RECORD_TYPES = frozenset({20, 21, 22, 23})
_TLS_VALID_MINOR_VERSIONS = frozenset({1, 2, 3})
_TLS_MAX_RECORD_PAYLOAD = 16_640


class EgressBridgeError(RuntimeError):
    """Fail-closed starter, control-channel, or namespace injection error."""


def extract_client_hello_handshake(raw_records: bytes) -> bytes:
    """Extract concatenated TLS handshake bytes (0x01...) from raw TLS records for validator parity."""
    if type(raw_records) is not bytes or len(raw_records) < 5:
        raise ValueError("invalid_tls_records")
    offset = 0
    fragments: list[bytes] = []
    while offset < len(raw_records):
        if offset + 5 > len(raw_records):
            raise ValueError("truncated_tls_record_header")
        rec_type = raw_records[offset]
        rec_len = struct.unpack_from("!H", raw_records, offset + 3)[0]
        if rec_type != TLS_CONTENT_TYPE_HANDSHAKE or rec_len == 0 or offset + 5 + rec_len > len(raw_records):
            raise ValueError("invalid_tls_record")
        fragments.append(raw_records[offset + 5 : offset + 5 + rec_len])
        offset += 5 + rec_len
    return b"".join(fragments)


def _authorize_egress_ip(hostname: str, resolved_ip: str, handshake_payload: bytes) -> tuple[str, str]:
    """Enforce validate_egress_target + validate_client_hello_for_anthropic (parity with adapter)."""
    try:
        ip = validate_egress_target(hostname, ANTHROPIC_ALLOWED_PORT, resolved_ip)
        sni = validate_client_hello_for_anthropic(handshake_payload, expected_host=hostname)
    except T2cRefusal as ref:
        raise ProviderIntegrityError(f"claude_egress_{ref.code}", f"Claude outbound connection refused ({ref.code}).") from None
    return sni, str(ip)


def _send_json_line(sock: socket.socket, payload: Mapping[str, object]) -> None:
    raw = (json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    sock.sendall(raw)


def _parse_json_line(raw_line: bytes) -> dict[str, object]:
    obj = json.loads(raw_line.decode("ascii"))
    if type(obj) is not dict:
        raise ValueError("non_object_control_frame")
    return obj


def _verify_peer_uid(sock: socket.socket, expected_uid: int) -> None:
    _pid, uid, _gid = get_peer_cred(sock)
    if uid != expected_uid:
        raise PermissionError(f"unexpected peer uid {uid}")


def _write_private_spec(path: Path, payload: Mapping[str, object]) -> str:
    raw = (json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    return hashlib.sha256(raw).hexdigest()


def _resolve_launch_spec_path(candidate: Path, allowed_root: Path) -> Path:
    if (
        not isinstance(candidate, Path)
        or not candidate.is_absolute()
        or ".." in candidate.parts
        or candidate.name != LAUNCH_SPEC_NAME
        or candidate.is_symlink()
    ):
        raise EgressBridgeError("launch_spec_path_invalid")
    root_real = os.path.realpath(os.fspath(allowed_root))
    parent_real = os.path.realpath(os.fspath(candidate.parent))
    resolved = os.path.normpath(os.path.join(parent_real, candidate.name))
    if not resolved.startswith(root_real + os.sep):
        raise EgressBridgeError("launch_spec_outside_root")
    return Path(resolved)


def load_verified_launch_spec(
    spec_path: Path,
    expected_sha256: str,
    *,
    allowed_root: Path = DEFAULT_LAUNCH_SPEC_ROOT,
) -> dict[str, object]:
    """Open 0600 launch spec under allowed_root with O_NOFOLLOW and verify owner, nlink==1, mode, and SHA-256."""
    safe_path = _resolve_launch_spec_path(spec_path, allowed_root)
    try:
        fd = os.open(safe_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        raise EgressBridgeError("launch_spec_unreadable") from None
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > SPEC_MAX_BYTES
        ):
            raise EgressBridgeError("launch_spec_untrusted")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > SPEC_MAX_BYTES:
                raise EgressBridgeError("launch_spec_too_large")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, expected_sha256):
        raise EgressBridgeError("launch_spec_digest_mismatch")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise EgressBridgeError("launch_spec_invalid_json") from None
    if type(parsed) is not dict or not {"bwrap_argv", "control_sock", "control_nonce"}.issubset(parsed):
        raise EgressBridgeError("launch_spec_invalid_shape")
    return parsed


def _drain_nonblocking_send(sock: socket.socket, buf: bytearray) -> tuple[bool, int]:
    try:
        sent = sock.send(buf)
    except BlockingIOError:
        return True, 0
    except OSError:
        buf.clear()
        return False, 0
    del buf[:sent]
    return True, sent


def _drain_nonblocking_recv_eof(sock: socket.socket, out_buf: bytearray) -> tuple[bool, int, bool]:
    """Read once non-blocking. Returns (still_open, bytes_read, clean_eof)."""
    try:
        chunk = sock.recv(65_536)
    except BlockingIOError:
        return True, 0, False
    except OSError:
        return False, 0, False
    if not chunk:
        return False, 0, True
    out_buf.extend(chunk)
    return True, len(chunk), False


def _drain_nonblocking_recv(sock: socket.socket, out_buf: bytearray) -> tuple[bool, int]:
    still_open, n_read, _eof = _drain_nonblocking_recv_eof(sock, out_buf)
    return still_open, n_read


@dataclass(slots=True)
class _TlsRecordBoundaryTracker:
    """Track exact TLS record boundaries on upstream->client bytes from byte 0."""

    framing_ok: bool = True
    total_bytes: int = 0
    hdr_buf: bytearray = field(default_factory=bytearray)
    record_rem: int = 0
    cur_hdr: bytes = b""
    last_hdr: bytes = b""
    last_end_offset: int = 0

    def _consume_header(self, data: bytes, pos: int) -> int:
        take = min(5 - len(self.hdr_buf), len(data) - pos)
        self.hdr_buf.extend(data[pos : pos + take])
        self.total_bytes += take
        if len(self.hdr_buf) == 5:
            rec_len = struct.unpack_from("!H", self.hdr_buf, 3)[0]
            if (
                self.hdr_buf[0] not in _TLS_VALID_RECORD_TYPES
                or self.hdr_buf[1] != 3
                or self.hdr_buf[2] not in _TLS_VALID_MINOR_VERSIONS
                or rec_len == 0
                or rec_len > _TLS_MAX_RECORD_PAYLOAD
            ):
                self.framing_ok = False
                return len(data)
            self.cur_hdr = bytes(self.hdr_buf)
            self.hdr_buf.clear()
            self.record_rem = rec_len
        return pos + take

    def feed(self, data: bytes) -> None:
        pos = 0
        n = len(data)
        while self.framing_ok and pos < n:
            if self.record_rem > 0:
                take = min(self.record_rem, n - pos)
                self.record_rem -= take
                pos += take
                self.total_bytes += take
                if self.record_rem == 0:
                    self.last_hdr = self.cur_hdr
                    self.last_end_offset = self.total_bytes
            else:
                pos = self._consume_header(data, pos)

    @property
    def on_boundary(self) -> bool:
        return self.framing_ok and self.record_rem == 0 and not self.hdr_buf


@dataclass(frozen=True, slots=True)
class EgressActivitySnapshot:
    """Host-proven snapshot of egress bridge counters and pending buffers.

    Comparing two snapshots proves that no new connections/handshakes started and
    zero client bytes reached any provider socket between step completion and
    post-revoke worker drain (optionally allowing a single server-initiated
    24-byte TLS 1.3 close_notify record right before genuine server EOF on an
    already-idle boundary-aligned connection); it does not inspect encrypted TLS
    payloads for pre-existing multiplexed HTTP/2 streams on an already-open socket.
    A frozen snapshot can still show a handshake whose worker was stopped before
    it acquired permission to send.
    """

    conns_started_seq: int
    c2u_bytes: int
    u2c_bytes: int
    active_handshakes: int
    pending_to_upstream: int
    awaiting_reply_conns: int
    pending_to_client: int = 0
    c2u_discarded_bytes: int = 0
    baseline_seq: int = 0
    server_close_notify_exempt_u2c: int = 0
    workers_drained: bool = False
    dispatch_fresh_bytes: int | None = None
    dispatch_reused_bytes: int | None = None
    tool_wait_dispatch_seq: int | None = None
    tool_wait_fresh_bytes: int | None = None
    tool_wait_reused_bytes: int | None = None
    message_connections: int | None = None
    message_connection_stalled: bool = False

    def is_idle(self) -> bool:
        return (
            self.active_handshakes == 0
            and self.pending_to_upstream == 0
            and self.pending_to_client == 0
            and self.awaiting_reply_conns == 0
        )

    def matches_unchanged_idle(self, after: EgressActivitySnapshot) -> bool:
        return (
            self.is_idle()
            and self.server_close_notify_exempt_u2c == 0
            and after.workers_drained
            and after.is_idle()
            and after.conns_started_seq == self.conns_started_seq
            and after.c2u_bytes == self.c2u_bytes
            and after.baseline_seq == self.baseline_seq
            and after.u2c_bytes >= self.u2c_bytes
            and (after.u2c_bytes - self.u2c_bytes) == after.server_close_notify_exempt_u2c
        )

    def to_dict(self) -> dict[str, object]:
        data = {
            "conns_started_seq": self.conns_started_seq,
            "c2u_bytes": self.c2u_bytes,
            "u2c_bytes": self.u2c_bytes,
            "active_handshakes": self.active_handshakes,
            "pending_to_upstream": self.pending_to_upstream,
            "pending_to_client": self.pending_to_client,
            "awaiting_reply_conns": self.awaiting_reply_conns,
            "c2u_discarded_bytes": self.c2u_discarded_bytes,
            "baseline_seq": self.baseline_seq,
            "server_close_notify_exempt_u2c": self.server_close_notify_exempt_u2c,
            "workers_drained": self.workers_drained,
        }
        if self.dispatch_fresh_bytes is not None and self.dispatch_reused_bytes is not None:
            data.update(dispatch_fresh_bytes=self.dispatch_fresh_bytes, dispatch_reused_bytes=self.dispatch_reused_bytes)
        if self.tool_wait_dispatch_seq is not None and self.tool_wait_fresh_bytes is not None and self.tool_wait_reused_bytes is not None:
            data.update(tool_wait_dispatch_seq=self.tool_wait_dispatch_seq, tool_wait_fresh_bytes=self.tool_wait_fresh_bytes,
                        tool_wait_reused_bytes=self.tool_wait_reused_bytes)
        if self.message_connections is not None:
            data.update(message_connections=self.message_connections, message_connection_stalled=self.message_connection_stalled)
        return data

    @classmethod
    def from_dict(cls, raw: object) -> EgressActivitySnapshot | None:
        if not isinstance(raw, dict):
            return None
        int_keys = (
            "conns_started_seq",
            "c2u_bytes",
            "u2c_bytes",
            "active_handshakes",
            "pending_to_upstream",
            "pending_to_client",
            "awaiting_reply_conns",
            "c2u_discarded_bytes",
            "baseline_seq",
            "server_close_notify_exempt_u2c",
        )
        dispatch_keys = ("dispatch_fresh_bytes", "dispatch_reused_bytes")
        if all(key in raw for key in dispatch_keys):
            int_keys += dispatch_keys
        tool_wait_keys = ("tool_wait_dispatch_seq", "tool_wait_fresh_bytes", "tool_wait_reused_bytes")
        if all(key in raw for key in tool_wait_keys):
            int_keys += tool_wait_keys
        bool_keys = ("workers_drained",)
        if "message_connections" in raw:
            int_keys += ("message_connections",)
            bool_keys += ("message_connection_stalled",)
        if set(raw) != {*int_keys, *bool_keys}:
            return None
        vals: dict[str, int] = {}
        for key in int_keys:
            val = raw[key]
            if type(val) is not int or val < 0:
                return None
            vals[key] = val
        if any(type(raw[key]) is not bool for key in bool_keys):
            return None
        return cls(
            conns_started_seq=vals["conns_started_seq"],
            c2u_bytes=vals["c2u_bytes"],
            u2c_bytes=vals["u2c_bytes"],
            active_handshakes=vals["active_handshakes"],
            pending_to_upstream=vals["pending_to_upstream"],
            pending_to_client=vals["pending_to_client"],
            awaiting_reply_conns=vals["awaiting_reply_conns"],
            c2u_discarded_bytes=vals["c2u_discarded_bytes"],
            baseline_seq=vals["baseline_seq"],
            server_close_notify_exempt_u2c=vals["server_close_notify_exempt_u2c"],
            workers_drained=raw["workers_drained"],
            dispatch_fresh_bytes=vals.get("dispatch_fresh_bytes"),
            dispatch_reused_bytes=vals.get("dispatch_reused_bytes"),
            tool_wait_dispatch_seq=vals.get("tool_wait_dispatch_seq"),
            tool_wait_fresh_bytes=vals.get("tool_wait_fresh_bytes"),
            tool_wait_reused_bytes=vals.get("tool_wait_reused_bytes"),
            message_connections=vals.get("message_connections"),
            message_connection_stalled=raw.get("message_connection_stalled", False),
        )


@dataclass(slots=True)
class _DispatchConnection:
    sent: int = 0
    waiting: int = 0
    opening_sent: int | None = None
    tool_wait_sent: int | None = None


@dataclass(slots=True)
class _SpliceState:
    to_upstream: bytearray
    to_client: bytearray
    c_open: bool = True
    u_open: bool = True
    c_wr_shut: bool = False
    u_wr_shut: bool = False
    total_bytes: int = 0
    started_at: float = 0.0
    last_activity_at: float = 0.0
    awaiting_reply: bool = True
    pending_c2u: int = 0
    pending_u2c: int = 0
    u_eof_clean: bool = False
    u2c_tracker: _TlsRecordBoundaryTracker = field(default_factory=_TlsRecordBoundaryTracker)
    baseline_seq: int = 0
    baseline_eligible: bool = False
    post_baseline_c2u: int = 0
    post_baseline_u2c: bytearray = field(default_factory=bytearray)
    post_baseline_u2c_overflow: bool = False
    close_notify_credited: bool = False
    sent_c2u: int = 0
    uncertain_c2u: int = 0
    message_counted: bool = False

    def record_post_baseline_u2c(self, chunk: bytes) -> None:
        if self.baseline_seq == 0 or self.post_baseline_u2c_overflow:
            return
        if len(self.post_baseline_u2c) + len(chunk) > _TLS13_CLOSE_NOTIFY_LEN:
            self.post_baseline_u2c_overflow = True
            self.post_baseline_u2c.clear()
        else:
            self.post_baseline_u2c.extend(chunk)


def _maybe_half_close(sock: socket.socket, *, peer_open: bool, out_buf: bytearray, already_shut: bool) -> bool:
    if not peer_open and not out_buf and not already_shut:
        with suppress(OSError):
            sock.shutdown(socket.SHUT_WR)
        return True
    return already_shut


class ClaudeEgressBridge:
    """Host-side per-host isolated TLS bridge enforcing allowlist, SNI parity, host-view FIB, and idle-only limits."""

    def __init__(
        self,
        *,
        host_view: HostViewBackend | None = None,
        dns_resolver: Callable[[str, int], list[IPAddress]] = default_dns_resolver,
        dial_fn: Callable[[IPAddress, int, float], socket.socket | None] = connect_pinned_ip,
        on_egress_refusal: Callable[[str, str], None] | None = None,
        idle_byte_limit: int = DEFAULT_IDLE_BYTE_LIMIT,
        idle_age_limit_s: float = DEFAULT_IDLE_AGE_LIMIT_S,
        idle_silence_timeout_s: float = DEFAULT_IDLE_SILENCE_TIMEOUT_S,
        platform_idle_timeout_s: float = DEFAULT_PLATFORM_IDLE_TIMEOUT_S,
        client_hello_timeout_s: float = CLIENT_HELLO_TIMEOUT_S,
        connect_timeout_s: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
        authorize_fn: Callable[[str, str, bytes], tuple[str, str]] = _authorize_egress_ip,
        filter_dns_fn: Callable[..., tuple[list[IPAddress], str | None]] = filter_dns_answers,
    ) -> None:
        self._owns_host_view = host_view is None
        self._host_view: HostViewBackend = LinuxNetlinkHostView() if host_view is None else host_view
        self._dns_resolver = dns_resolver
        self._dial_fn = dial_fn
        self._on_egress_refusal = on_egress_refusal
        self._idle_byte_limit = idle_byte_limit
        self._idle_age_limit_s = idle_age_limit_s
        self._idle_silence_timeout_s = idle_silence_timeout_s
        self._platform_idle_timeout_s = platform_idle_timeout_s
        self._client_hello_timeout_s = client_hello_timeout_s
        self._connect_timeout_s = connect_timeout_s
        self._clock = clock
        self._authorize_fn = authorize_fn
        self._filter_dns_fn = filter_dns_fn
        self._policy = EgressPolicy(mode="none")
        self._registry = ActiveStreamRegistry()
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT_CONNS)
        self._stop = threading.Event()
        self._turn_lock = threading.Lock()
        self._active_turns = 0
        self._accept_threads: list[threading.Thread] = []
        self._conn_threads_lock = threading.Lock()
        self._conn_threads: set[threading.Thread] = set()
        self._listeners: list[socket.socket] = []
        self._activity_lock = threading.RLock()
        self._dispatch_drained = threading.Condition(self._activity_lock)
        self._cut_during_first_write = False
        self._conns_started_seq = 0
        self._c2u_bytes = 0
        self._c2u_discarded_bytes = 0
        self._u2c_bytes = 0
        self._baseline_seq = 0
        self._server_close_notify_exempt_u2c = 0
        self._active_handshakes = 0
        self._next_splice_id = 0
        self._active_splices: dict[int, _SpliceState] = {}
        self._message_connections = 0
        self._dispatch_connections: dict[socket.socket, _DispatchConnection] = {}
        self._dispatch_fresh_bytes = 0
        self._dispatch_reused_bytes = 0
        self._dispatch_accounting_started = False
        self._dispatch_unknown_write = False
        self._tool_wait_dispatch_seq = 0
        self._tool_wait_fresh_bytes = 0
        self._tool_wait_reused_bytes = 0
        self._tool_wait_unknown_write = False

    def _retain_dispatch_progress_locked(self, connection: _DispatchConnection) -> None:
        transferred = connection.sent + connection.waiting
        if connection.opening_sent is None:
            self._dispatch_fresh_bytes = max(self._dispatch_fresh_bytes, transferred)
        else:
            self._dispatch_reused_bytes = max(self._dispatch_reused_bytes, transferred - connection.opening_sent)
        if connection.tool_wait_sent is None:
            self._tool_wait_fresh_bytes = max(self._tool_wait_fresh_bytes, transferred)
        else:
            self._tool_wait_reused_bytes = max(self._tool_wait_reused_bytes, transferred - connection.tool_wait_sent)

    def begin_tool_wait_dispatch(self) -> EgressActivitySnapshot:
        with self._activity_lock:
            self._tool_wait_dispatch_seq += 1
            self._tool_wait_fresh_bytes = 0
            self._tool_wait_reused_bytes = 0
            self._tool_wait_unknown_write = False
            for connection in self._dispatch_connections.values():
                connection.tool_wait_sent = connection.sent
                self._tool_wait_reused_bytes = max(self._tool_wait_reused_bytes, connection.waiting)
            return self.snapshot_egress_activity()

    def snapshot_dispatch_egress(self, *, begin: bool, workers_drained: bool = False) -> EgressActivitySnapshot:
        """Snapshot the largest per-connection byte counts since the claim opened."""
        with self._activity_lock:
            if begin:
                self._dispatch_fresh_bytes = 0
                self._dispatch_reused_bytes = 0
                self._dispatch_accounting_started = True
                self._dispatch_unknown_write = False
                for connection in self._dispatch_connections.values():
                    connection.opening_sent = connection.sent
                    self._retain_dispatch_progress_locked(connection)
            return self.snapshot_egress_activity(workers_drained=workers_drained, include_dispatch=True)

    def _stamp_baseline_locked(self) -> None:
        self._baseline_seq += 1
        self._server_close_notify_exempt_u2c = 0
        for state in self._active_splices.values():
            state.baseline_seq = self._baseline_seq
            state.baseline_eligible = (
                not state.awaiting_reply
                and state.pending_c2u == 0
                and state.pending_u2c == 0
                and state.u2c_tracker.on_boundary
            )
            state.post_baseline_c2u = 0
            state.post_baseline_u2c.clear()
            state.post_baseline_u2c_overflow = False
            state.close_notify_credited = False

    def snapshot_egress_activity(
        self, *, workers_drained: bool = False, mark_baseline: bool = False, include_dispatch: bool = False,
    ) -> EgressActivitySnapshot:
        with self._activity_lock:
            if mark_baseline:
                self._stamp_baseline_locked()
            pending_c2u = sum(s.pending_c2u for s in self._active_splices.values())
            pending_u2c = sum(s.pending_u2c for s in self._active_splices.values())
            awaiting = sum(1 for s in self._active_splices.values() if s.awaiting_reply or s.pending_c2u > 0)
            tool_wait_valid = self._tool_wait_dispatch_seq > 0 and not self._tool_wait_unknown_write
            dispatch_valid = include_dispatch and self._dispatch_accounting_started and not self._dispatch_unknown_write
            now = self._clock()
            return EgressActivitySnapshot(
                conns_started_seq=self._conns_started_seq,
                c2u_bytes=self._c2u_bytes,
                u2c_bytes=self._u2c_bytes,
                active_handshakes=self._active_handshakes,
                pending_to_upstream=pending_c2u,
                pending_to_client=pending_u2c,
                awaiting_reply_conns=awaiting,
                c2u_discarded_bytes=self._c2u_discarded_bytes,
                baseline_seq=self._baseline_seq,
                server_close_notify_exempt_u2c=self._server_close_notify_exempt_u2c,
                workers_drained=workers_drained,
                dispatch_fresh_bytes=self._dispatch_fresh_bytes if dispatch_valid else None,
                dispatch_reused_bytes=self._dispatch_reused_bytes if dispatch_valid else None,
                tool_wait_dispatch_seq=self._tool_wait_dispatch_seq if tool_wait_valid else None,
                tool_wait_fresh_bytes=self._tool_wait_fresh_bytes if tool_wait_valid else None,
                tool_wait_reused_bytes=self._tool_wait_reused_bytes if tool_wait_valid else None,
                message_connections=self._message_connections,
                message_connection_stalled=any(
                    state.message_counted and state.c_open and state.u_open
                    and now - state.last_activity_at >= CLAUDE_MESSAGE_SILENCE_S
                    for state in self._active_splices.values()
                ),
            )

    def revoke_and_snapshot(self, *, join_timeout_s: float = _REVOKE_JOIN_TIMEOUT_S) -> EgressActivitySnapshot:
        """Cut egress and wait only for acceptors and connections able to affect the frozen counters."""
        deadline = time.monotonic() + join_timeout_s
        self.revoke_all()
        for thread in self._accept_threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._dispatch_drained:
            sends_drained = self._dispatch_drained.wait_for(
                lambda: not self._dispatch_connections, timeout=max(0.0, deadline - time.monotonic()),
            )
            drained = (
                sends_drained and not self._cut_during_first_write
                and all(not thread.is_alive() for thread in self._accept_threads)
            )
            return self.snapshot_dispatch_egress(begin=False, workers_drained=drained)

    def begin_turn(self) -> None:
        with self._turn_lock:
            self._active_turns += 1

    def end_turn(self) -> None:
        with self._turn_lock:
            if self._active_turns > 0:
                self._active_turns -= 1

    def is_turn_active(self) -> bool:
        with self._turn_lock:
            return self._active_turns > 0

    def _record_refusal(self, host: str, reason: str) -> None:
        if self._on_egress_refusal is not None:
            with suppress(Exception):
                self._on_egress_refusal(host, reason)

    def start_listeners(self, listener_pairs: Sequence[tuple[str, socket.socket]]) -> None:
        for expected_host, sock in listener_pairs:
            sock.settimeout(0.1)
            self._listeners.append(sock)
            thread = threading.Thread(
                target=self._accept_loop,
                args=(expected_host, sock),
                name=f"oc-claude-egress-{expected_host}",
                daemon=True,
            )
            self._accept_threads.append(thread)
            thread.start()

    def revoke_all(self) -> None:
        with self._activity_lock:
            self._stop.set()
            if any(dispatch.sent == 0 for dispatch in self._dispatch_connections.values()):
                # A first write admitted before the cut can race socket shutdown.
                self._cut_during_first_write = True
        self._registry.revoke_all()

    def close(self) -> None:
        self.revoke_all()
        for thread in self._accept_threads:
            thread.join(timeout=2.0)
        for sock in self._listeners:
            with suppress(OSError):
                sock.close()
        self._listeners.clear()
        with self._conn_threads_lock:
            workers = list(self._conn_threads)
        for worker in workers:
            worker.join(timeout=2.0)
        if self._owns_host_view:
            with suppress(OSError):
                self._host_view.close()

    def _accept_loop(self, expected_host: str, listener: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if self._stop.is_set() or not self._slots.acquire(blocking=False):
                with suppress(OSError):
                    client.close()
                continue
            with self._activity_lock:
                self._conns_started_seq += 1
                self._active_handshakes += 1
            worker = threading.Thread(
                target=self._handle_connection_guarded,
                args=(client, expected_host),
                name=f"oc-claude-conn-{expected_host}",
                daemon=True,
            )
            with self._conn_threads_lock:
                self._conn_threads.add(worker)
            worker.start()

    def _handle_connection_guarded(self, client: socket.socket, expected_host: str) -> None:
        try:
            self.handle_connection(client, expected_host, _handshake_accounted=True)
        finally:
            self._slots.release()
            with self._conn_threads_lock:
                self._conn_threads.discard(threading.current_thread())

    def _resolve_and_filter_ips(self, expected_host: str) -> tuple[list[IPAddress], str | None]:
        try:
            raw_ips = self._dns_resolver(expected_host, ANTHROPIC_ALLOWED_PORT)
        except OSError:
            return [], "dns_resolve_failed"
        try:
            snapshot = self._host_view.capture_snapshot()
        except OSError:
            return [], "host_view_unavailable"
        return self._filter_dns_fn(
            raw_ips, snapshot, self._host_view, self._policy, expected_host, ANTHROPIC_ALLOWED_PORT,
        )

    def _connect_first_verified_ip(
        self, expected_host: str, verified_ips: Sequence[IPAddress], handshake_payload: bytes,
    ) -> tuple[socket.socket | None, IPAddress | None, str | None]:
        last_reason = "upstream_connect_failed"
        for ip in verified_ips:
            if self._stop.is_set():
                return None, None, "revoked"
            try:
                self._authorize_fn(expected_host, str(ip), handshake_payload)
            except ProviderIntegrityError as exc:
                last_reason = exc.code
                continue
            upstream = self._dial_fn(ip, ANTHROPIC_ALLOWED_PORT, self._connect_timeout_s)
            if upstream is not None:
                return upstream, ip, None
        return None, None, last_reason

    def _forward_and_splice(
        self,
        client: socket.socket,
        upstream: socket.socket,
        *,
        expected_host: str,
        pinned_ip: IPAddress,
        raw_records: bytes,
        handshake_released: list[bool],
    ) -> None:
        self._registry.register(upstream, pinned_ip=pinned_ip, hostname=expected_host, port=ANTHROPIC_ALLOWED_PORT)
        try:
            with self._activity_lock:
                if self._stop.is_set():
                    return
                # Publishing this dispatch is the first-send boundary shared with revoke_all.
                self._c2u_bytes += len(raw_records)
                dispatch = _DispatchConnection(waiting=len(raw_records))
                self._dispatch_connections[upstream] = dispatch
                self._retain_dispatch_progress_locked(dispatch)
            try:
                upstream.settimeout(self._connect_timeout_s)
                upstream.sendall(raw_records)
            except OSError:
                with self._activity_lock:
                    self._dispatch_unknown_write = True
                    self._tool_wait_unknown_write = True
                    if expected_host == _MESSAGE_HOST and len(raw_records) > _MESSAGE_WIRE_THRESHOLD:
                        self._message_connections += 1
                self._record_refusal(expected_host, "upstream_send_failed")
                return
            with self._activity_lock:
                dispatch.sent = len(raw_records)
                dispatch.waiting = 0
            self._splice_bidirectional(
                client, upstream, initial_bytes=len(raw_records), expected_host=expected_host,
                handshake_released=handshake_released,
            )
        finally:
            with self._dispatch_drained:
                self._dispatch_connections.pop(upstream, None)
                self._dispatch_drained.notify_all()
            self._registry.unregister_and_close(upstream)

    def handle_connection(
        self, client: socket.socket, expected_host: str, *, _handshake_accounted: bool = False,
    ) -> None:
        """Validate ClientHello SNI, filter host DNS/FIB, fail over verified IPs, and splice with idle-only limits."""
        if not _handshake_accounted:
            with self._activity_lock:
                self._conns_started_seq += 1
                self._active_handshakes += 1
        handshake_released = [False]
        self._registry.register(client, pinned_ip=None, hostname=expected_host, port=ANTHROPIC_ALLOWED_PORT)
        try:
            if self._stop.is_set():
                return
            raw_records, ch_err = read_and_validate_client_hello(
                client, expected_host=expected_host, max_bytes=CLIENT_HELLO_MAX_BYTES, timeout_s=self._client_hello_timeout_s,
                http11_only=expected_host == _MESSAGE_HOST,
            )
            if self._stop.is_set():
                return
            if ch_err is not None or raw_records is None:
                self._record_refusal(expected_host, ch_err or "client_hello_failed")
                return
            handshake_payload = extract_client_hello_handshake(raw_records)
            verified_ips, dns_err = self._resolve_and_filter_ips(expected_host)
            if self._stop.is_set():
                return
            if dns_err is not None or not verified_ips:
                self._record_refusal(expected_host, dns_err or "dns_no_answers")
                return
            upstream, pinned_ip, conn_err = self._connect_first_verified_ip(expected_host, verified_ips, handshake_payload)
            if upstream is None:
                if not self._stop.is_set():
                    self._record_refusal(expected_host, conn_err or "upstream_connect_failed")
                return
            self._forward_and_splice(
                client, upstream, expected_host=expected_host, pinned_ip=pinned_ip,
                raw_records=raw_records, handshake_released=handshake_released,
            )
        finally:
            if not handshake_released[0]:
                handshake_released[0] = True
                with self._activity_lock:
                    self._active_handshakes -= 1
            self._registry.unregister_and_close(client)

    def _should_idle_close(self, state: _SpliceState, now: float, *, expected_host: str = "") -> bool:
        if (
            expected_host == _PLATFORM_HOST
            and not state.to_upstream
            and not state.to_client
            and (now - state.last_activity_at) >= self._platform_idle_timeout_s
        ):
            return True
        if self.is_turn_active():
            return False
        if state.total_bytes >= self._idle_byte_limit or (now - state.started_at) >= self._idle_age_limit_s:
            return True
        return not state.to_upstream and not state.to_client and (now - state.last_activity_at) >= self._idle_silence_timeout_s

    @staticmethod
    def _splice_active(state: _SpliceState) -> bool:
        return state.u_open or bool(state.to_client)

    @staticmethod
    def _build_splice_poll_lists(
        client: socket.socket, upstream: socket.socket, state: _SpliceState,
    ) -> tuple[list[socket.socket], list[socket.socket]]:
        rlist: list[socket.socket] = []
        if state.u_open and state.c_open and len(state.to_upstream) < _SPLICE_BUF_HIGH_WATER:
            rlist.append(client)
        if state.u_open and len(state.to_client) < _SPLICE_BUF_HIGH_WATER:
            rlist.append(upstream)
        wlist: list[socket.socket] = []
        if state.u_open and state.to_upstream:
            wlist.append(upstream)
        if state.to_client:
            wlist.append(client)
        return rlist, wlist

    def _record_splice_activity(
        self, state: _SpliceState, *, n_c: int, n_u: int, n_c_discarded: int = 0, u_chunks: Sequence[bytes] = (),
    ) -> None:
        pending_c2u = len(state.to_upstream)
        pending_u2c = len(state.to_client)
        with self._activity_lock:
            self._c2u_bytes += n_c
            self._c2u_discarded_bytes += n_c_discarded
            self._u2c_bytes += n_u
            if n_c > 0:
                state.post_baseline_c2u += n_c
            for chunk in u_chunks:
                state.u2c_tracker.feed(chunk)
                state.record_post_baseline_u2c(chunk)
            state.pending_c2u = pending_c2u
            state.pending_u2c = pending_u2c
            if n_c > 0 or pending_c2u > 0:
                state.awaiting_reply = True
            elif n_u > 0:
                state.awaiting_reply = False

    def _count_message_connection_locked(self, state: _SpliceState, expected_host: str) -> None:
        if (
            expected_host == _MESSAGE_HOST and not state.message_counted
            and state.sent_c2u + state.uncertain_c2u > _MESSAGE_WIRE_THRESHOLD
        ):
            state.message_counted = True
            self._message_connections += 1

    def _register_active_splice(
        self, state: _SpliceState, handshake_released: list[bool] | None, *, expected_host: str,
    ) -> int:
        with self._activity_lock:
            self._next_splice_id += 1
            splice_id = self._next_splice_id
            self._active_splices[splice_id] = state
            self._count_message_connection_locked(state, expected_host)
            if handshake_released is not None and not handshake_released[0]:
                handshake_released[0] = True
                self._active_handshakes -= 1
        return splice_id

    def _apply_splice_step(
        self,
        client: socket.socket,
        upstream: socket.socket,
        state: _SpliceState,
        r_ready: Sequence[socket.socket],
        w_ready: Sequence[socket.socket],
        *,
        now: float,
        expected_host: str,
    ) -> bool:
        with self._activity_lock:
            moved, n_c, n_u, n_c_discarded, u_chunks = self._step_splice_io(client, upstream, state, r_ready, w_ready)
            self._record_splice_activity(state, n_c=n_c, n_u=n_u, n_c_discarded=n_c_discarded, u_chunks=u_chunks)
            self._count_message_connection_locked(state, expected_host)
            if moved > 0:
                state.total_bytes += moved
                state.last_activity_at = now
            dispatch = self._dispatch_connections.get(upstream)
            if dispatch is not None:
                dispatch.sent = state.sent_c2u
                dispatch.waiting = state.pending_c2u
                self._retain_dispatch_progress_locked(dispatch)
        return moved == 0 or not self._should_idle_close(state, now, expected_host=expected_host)

    def _run_splice_loop(
        self, client: socket.socket, upstream: socket.socket, state: _SpliceState, *, expected_host: str,
    ) -> None:
        while not self._stop.is_set() and self._splice_active(state):
            state.u_wr_shut = _maybe_half_close(upstream, peer_open=state.c_open, out_buf=state.to_upstream, already_shut=state.u_wr_shut)
            state.c_wr_shut = _maybe_half_close(client, peer_open=state.u_open, out_buf=state.to_client, already_shut=state.c_wr_shut)
            rlist, wlist = self._build_splice_poll_lists(client, upstream, state)
            try:
                r_ready, w_ready, _ = select.select(rlist, wlist, [], _SPLICE_POLL_S)
            except (OSError, ValueError):
                break
            now = self._clock()
            if self._should_idle_close(state, now, expected_host=expected_host):
                break
            if not r_ready and not w_ready:
                continue
            if not self._apply_splice_step(client, upstream, state, r_ready, w_ready, now=now, expected_host=expected_host):
                break

    def _is_clean_server_close_notify_locked(self, state: _SpliceState) -> bool:
        tr = state.u2c_tracker
        return (
            not self._stop.is_set()
            and not state.close_notify_credited
            and state.u_eof_clean
            and self._baseline_seq > 0
            and state.baseline_seq == self._baseline_seq
            and state.baseline_eligible
            and state.post_baseline_c2u == 0
            and state.pending_c2u == 0
            and not state.awaiting_reply
            and not state.post_baseline_u2c_overflow
            and len(state.post_baseline_u2c) == _TLS13_CLOSE_NOTIFY_LEN
            and bytes(state.post_baseline_u2c[:5]) == _TLS13_CLOSE_NOTIFY_HDR
            and tr.on_boundary
            and tr.last_hdr == _TLS13_CLOSE_NOTIFY_HDR
            and tr.last_end_offset == tr.total_bytes
        )

    def _splice_bidirectional(
        self,
        client: socket.socket,
        upstream: socket.socket,
        *,
        initial_bytes: int,
        expected_host: str = "",
        handshake_released: list[bool] | None = None,
    ) -> None:
        client.setblocking(False)
        upstream.setblocking(False)
        now0 = self._clock()
        state = _SpliceState(
            to_upstream=bytearray(), to_client=bytearray(),
            total_bytes=initial_bytes, started_at=now0, last_activity_at=now0,
            awaiting_reply=True,
            sent_c2u=initial_bytes,
        )
        splice_id = self._register_active_splice(state, handshake_released, expected_host=expected_host)
        try:
            self._run_splice_loop(client, upstream, state, expected_host=expected_host)
        finally:
            with self._activity_lock:
                self._active_splices.pop(splice_id, None)
                if self._is_clean_server_close_notify_locked(state):
                    state.close_notify_credited = True
                    self._server_close_notify_exempt_u2c += _TLS13_CLOSE_NOTIFY_LEN

    @staticmethod
    def _flush_splice_write(
        sock: socket.socket, buf: bytearray, w_ready: Sequence[socket.socket], state: _SpliceState,
        *, to_provider: bool = False,
    ) -> int:
        if sock not in w_ready or not buf:
            return 0
        write_size = len(buf)
        ok, sent = _drain_nonblocking_send(sock, buf)
        if not ok:
            if to_provider:
                state.uncertain_c2u = write_size
            state.c_open = False
            state.u_open = False
        return sent

    @staticmethod
    def _read_upstream_and_probe_eof(
        upstream: socket.socket, state: _SpliceState, r_ready: Sequence[socket.socket],
    ) -> tuple[int, list[bytes]]:
        if upstream not in r_ready or not state.u_open:
            return 0, []
        total_u = 0
        u_chunks: list[bytes] = []
        u_eof = False
        while len(state.to_client) < _SPLICE_BUF_HIGH_WATER:
            prev_len = len(state.to_client)
            state.u_open, n_read, u_eof = _drain_nonblocking_recv_eof(upstream, state.to_client)
            if n_read > 0:
                u_chunks.append(bytes(state.to_client[prev_len:]))
                total_u += n_read
            else:
                break
        if u_eof:
            state.u_eof_clean = True
            with suppress(OSError):
                upstream.shutdown(socket.SHUT_WR)
        return total_u, u_chunks

    @staticmethod
    def _read_client_or_discard(
        client: socket.socket, state: _SpliceState, r_ready: Sequence[socket.socket],
    ) -> tuple[int, int]:
        if client not in r_ready or not state.c_open:
            return 0, 0
        if state.u_open:
            state.c_open, n_c = _drain_nonblocking_recv(client, state.to_upstream)
            return n_c, 0
        discard_buf = bytearray()
        state.c_open, n_disc = _drain_nonblocking_recv(client, discard_buf)
        return 0, n_disc

    @classmethod
    def _step_splice_io(
        cls,
        client: socket.socket,
        upstream: socket.socket,
        state: _SpliceState,
        r_ready: Sequence[socket.socket],
        w_ready: Sequence[socket.socket],
    ) -> tuple[int, int, int, int, list[bytes]]:
        n_u, u_chunks = cls._read_upstream_and_probe_eof(upstream, state, r_ready)
        sent = cls._flush_splice_write(upstream, state.to_upstream, w_ready, state, to_provider=True) if state.u_open else 0
        state.sent_c2u += sent
        moved = sent + cls._flush_splice_write(client, state.to_client, w_ready, state)
        n_c, n_c_discarded = cls._read_client_or_discard(client, state, r_ready)
        return moved + n_c + n_u, n_c, n_u, n_c_discarded, u_chunks


class BrokerControlServer:
    """Broker-side 0600 control.sock server (mutual SO_PEERCRED + 256-bit nonce, single connection)."""

    def __init__(self, sock_path: Path, nonce: str, *, expected_uid: int | None = None) -> None:
        self.sock_path = Path(sock_path)
        self._nonce = validate_nonce_hex(nonce)
        self._expected_uid = os.getuid() if expected_uid is None else expected_uid
        self._stop = threading.Event()
        self._connected = threading.Event()
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._srv: socket.socket | None = None
        self._conn: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._refusals: list[tuple[str, str]] = []
        self._pending_cmds: list[dict[str, object]] = []
        self._pending_snapshots: dict[str, tuple[threading.Event, list[EgressActivitySnapshot | None]]] = {}
        self._cut_lock = threading.Lock()
        self._cut_finished = False
        self._cut_snapshot: EgressActivitySnapshot | None = None
        self._cut_before_auth = False
        self._final_snapshot: EgressActivitySnapshot | None = None

    def start(self) -> None:
        if self.sock_path.is_symlink():
            raise EgressBridgeError("control_sock_symlink")
        try:
            pfd = os.open(self.sock_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            raise EgressBridgeError("control_sock_parent_untrusted") from None
        try:
            pinfo = os.fstat(pfd)
            if not stat.S_ISDIR(pinfo.st_mode) or pinfo.st_uid != self._expected_uid or (pinfo.st_mode & 0o077):
                raise EgressBridgeError("control_sock_parent_untrusted")
        finally:
            os.close(pfd)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        srv.listen(1)
        srv.settimeout(0.1)
        self._srv = srv
        self._thread = threading.Thread(target=self._serve_single, args=(srv,), name="oc-claude-ctl-srv", daemon=True)
        self._thread.start()

    def _serve_single(self, srv: socket.socket) -> None:
        conn: socket.socket | None = None
        while not self._stop.is_set() and conn is None:
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                return
        if conn is None:
            return
        with conn:
            try:
                _verify_peer_uid(conn, self._expected_uid)
                buf = bytearray()
                raw = read_control_line(conn, buf, timeout_s=5.0)
                if raw is None:
                    return
                frame = _parse_json_line(raw)
                if frame.get(_KEY_TYPE) != _TYPE_AUTH or not hmac.compare_digest(str(frame.get(_KEY_NONCE, "")), self._nonce):
                    return
                with self._send_lock:
                    if self._cut_before_auth:
                        return
                    self._conn = conn
                    self._connected.set()
                    _send_json_line(conn, {_KEY_TYPE: _TYPE_AUTH_OK, _KEY_NONCE: self._nonce})
                    for cmd in self._pending_cmds:
                        _send_json_line(conn, cmd)
                    self._pending_cmds.clear()
                self._read_events(conn, buf)
            except (OSError, ValueError):
                pass
            finally:
                with self._send_lock:
                    if self._conn is conn:
                        self._conn = None
                self._wake_pending_snapshots()

    def _wake_pending_snapshots(self) -> None:
        with self._lock:
            waiters = list(self._pending_snapshots.values())
            self._pending_snapshots.clear()
        for ev, _box in waiters:
            ev.set()

    def _handle_control_event(self, frame: Mapping[str, object]) -> None:
        ftype = frame.get(_KEY_TYPE)
        if ftype == _TYPE_EGRESS_REFUSED:
            host = str(frame.get("host", ""))
            reason = str(frame.get("reason", "egress_refused"))
            with self._lock:
                self._refusals.append((host, reason))
        elif ftype == _TYPE_EGRESS_SNAPSHOT:
            req_id = frame.get(_KEY_REQ_ID)
            snap = EgressActivitySnapshot.from_dict(frame.get("snapshot"))
            with self._lock:
                if frame.get("final") is True and snap is not None and snap.workers_drained:
                    self._final_snapshot = snap
                waiter = self._pending_snapshots.pop(req_id, None) if type(req_id) is str else None
            if waiter is not None:
                waiter[1].append(snap)
                waiter[0].set()

    def _read_events(self, conn: socket.socket, buf: bytearray) -> None:
        while not self._stop.is_set():
            try:
                raw = read_control_line(conn, buf, timeout_s=0.1)
            except TimeoutError:
                continue
            except (OSError, ValueError):
                return
            if raw is None:
                return
            self._handle_control_event(_parse_json_line(raw))

    def query_egress_snapshot(self, revoke: bool = False, *, timeout_s: float = _SNAPSHOT_TIMEOUT_S) -> EgressActivitySnapshot | None:
        """Query the starter process for a host-proven egress activity snapshot (optionally revoking first)."""
        cmd_type = _TYPE_REVOKE_AND_SNAPSHOT if revoke else _TYPE_SNAPSHOT_EGRESS
        return self._query_activity(cmd_type, timeout_s=timeout_s)

    def query_dispatch_egress(self, begin: bool) -> EgressActivitySnapshot | None:
        """Open an accounting baseline or read it without changing the tool-wait baseline."""
        command = _TYPE_DISPATCH_BEGIN if begin else _TYPE_DISPATCH_SNAPSHOT
        return self._query_activity(command, timeout_s=_SNAPSHOT_TIMEOUT_S)

    def begin_tool_wait_dispatch(self) -> EgressActivitySnapshot | None:
        return self._query_activity(_TYPE_TOOL_WAIT_DISPATCH_BEGIN, timeout_s=_SNAPSHOT_TIMEOUT_S)

    def _query_activity(self, cmd_type: str, *, timeout_s: float) -> EgressActivitySnapshot | None:
        if self._stop.is_set() or not self._connected.is_set():
            return None
        req_id = secrets.token_hex(12)
        ev = threading.Event()
        box: list[EgressActivitySnapshot | None] = []
        with self._lock:
            self._pending_snapshots[req_id] = (ev, box)
        sent = False
        with self._send_lock:
            if self._conn is not None:
                with suppress(OSError):
                    _send_json_line(self._conn, {_KEY_TYPE: cmd_type, _KEY_REQ_ID: req_id})
                    sent = True
        if not sent:
            with self._lock:
                self._pending_snapshots.pop(req_id, None)
            return None
        ev.wait(timeout=timeout_s)
        with self._lock:
            self._pending_snapshots.pop(req_id, None)
        return box[0] if box else None

    def _send_command(self, cmd: dict[str, object]) -> None:
        with self._send_lock:
            if self._conn is None:
                self._pending_cmds.append(cmd)
                return
            with suppress(OSError):
                _send_json_line(self._conn, cmd)

    def notify_turn_state(self, active: bool) -> None:
        self._send_command({_KEY_TYPE: _TYPE_TURN_BEGIN if active else _TYPE_TURN_END})

    def send_revoke(self) -> None:
        self._send_command({_KEY_TYPE: _TYPE_REVOKE})

    def revoke_for_holder(self) -> EgressActivitySnapshot | None:
        """Cut this holder's egress once and share the evidence with its reaper."""
        with self._cut_lock:
            if self._cut_finished:
                return self._cut_snapshot
            with self._send_lock:
                if not self._connected.is_set():
                    # The starter cannot release bwrap without our authentication reply.
                    self._cut_before_auth = True
                    self._cut_snapshot = EgressActivitySnapshot(0, 0, 0, 0, 0, 0, workers_drained=True, message_connections=0)
                    self._cut_finished = True
                    return self._cut_snapshot
            with self._lock:
                self._cut_snapshot = self._final_snapshot
            if self._cut_snapshot is None:
                deadline = time.monotonic() + _SNAPSHOT_TIMEOUT_S
                self._cut_snapshot = self.query_egress_snapshot(revoke=True)
                if self._cut_snapshot is None or not self._cut_snapshot.workers_drained:
                    # A naturally exiting starter can leave its final reading queued at EOF.
                    reader = self._thread
                    remaining = min(_FINAL_SNAPSHOT_GRACE_S, deadline - time.monotonic())
                    if reader is not None and remaining > 0:
                        reader.join(timeout=remaining)
                    with self._lock:
                        self._cut_snapshot = self._final_snapshot or self._cut_snapshot
            if self._cut_snapshot is None or not self._cut_snapshot.workers_drained:
                self.send_revoke()
            self._cut_finished = True
            return self._cut_snapshot

    def consume_egress_refusal(self) -> tuple[str, str] | None:
        with self._lock:
            return self._refusals.pop(0) if self._refusals else None

    def close(self) -> None:
        self._stop.set()
        self._wake_pending_snapshots()
        conn = self._conn
        if conn is not None:
            with suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._srv is not None:
            with suppress(OSError):
                self._srv.close()
        with suppress(OSError):
            self.sock_path.unlink()


class StarterControlClient:
    """Starter-side mutual-auth client to broker control.sock; EOF triggers immediate revoke_all + exit."""

    def __init__(
        self,
        sock_path: Path,
        nonce: str,
        *,
        on_turn_state: Callable[[bool], None],
        on_revoke: Callable[[], None],
        on_snapshot_egress: Callable[[bool], Mapping[str, object]] | None = None,
        on_dispatch_egress: Callable[[bool], Mapping[str, object]] | None = None,
        on_tool_wait_dispatch: Callable[[bool], Mapping[str, object]] | None = None,
        on_after_revoke_snapshot: Callable[[], None] | None = None,
        expected_uid: int | None = None,
    ) -> None:
        self._sock_path = Path(sock_path)
        self._nonce = validate_nonce_hex(nonce)
        self._on_turn_state = on_turn_state
        self._on_revoke = on_revoke
        self._on_snapshot_egress = on_snapshot_egress
        self._on_dispatch_egress = on_dispatch_egress
        self._on_tool_wait_dispatch = on_tool_wait_dispatch
        self._on_after_revoke_snapshot = on_after_revoke_snapshot
        self._expected_uid = os.getuid() if expected_uid is None else expected_uid
        self._stop = threading.Event()
        self._send_lock = threading.Lock()
        self._final_egress_lock = threading.Lock()
        self._final_egress_sent = False
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(5.0)
            sock.connect(str(self._sock_path))
            _verify_peer_uid(sock, self._expected_uid)
            _send_json_line(sock, {_KEY_TYPE: _TYPE_AUTH, _KEY_NONCE: self._nonce})
            buf = bytearray()
            raw = read_control_line(sock, buf, timeout_s=5.0)
            if raw is None:
                raise EgressBridgeError("control_auth_eof")
            reply = _parse_json_line(raw)
            if reply.get(_KEY_TYPE) != _TYPE_AUTH_OK or not hmac.compare_digest(str(reply.get(_KEY_NONCE, "")), self._nonce):
                raise EgressBridgeError("control_auth_failed")
        except BaseException:
            sock.close()
            raise
        self._sock = sock
        self._thread = threading.Thread(target=self._read_loop, args=(sock, buf), name="oc-claude-ctl-cli", daemon=True)
        self._thread.start()

    def _reply_egress_snapshot(
        self, req_id: object, *, revoke: bool, dispatch_begin: bool | None = None, tool_wait: bool = False,
    ) -> None:
        snapshot = self._on_snapshot_egress if dispatch_begin is None else self._on_dispatch_egress
        if tool_wait:
            snapshot = self._on_tool_wait_dispatch
        if type(req_id) is not str or snapshot is None:
            return
        if revoke:
            self.publish_final_egress(req_id)
            if self._on_after_revoke_snapshot is not None:
                self._on_after_revoke_snapshot()
            return
        snap = snapshot(False if dispatch_begin is None else dispatch_begin)
        with self._send_lock:
            if self._sock is not None and not self._stop.is_set():
                with suppress(OSError):
                    _send_json_line(self._sock, {_KEY_TYPE: _TYPE_EGRESS_SNAPSHOT, _KEY_REQ_ID: req_id, "snapshot": dict(snap)})

    def publish_final_egress(self, req_id: str | None = None) -> None:
        """Publish drained evidence before a normal starter disconnect, or reply before killing bwrap."""
        with self._final_egress_lock:
            if self._sock is None or self._on_snapshot_egress is None:
                return
            if self._final_egress_sent and req_id is None:
                return
            snap = self._on_snapshot_egress(True)
            with self._send_lock:
                if not self._stop.is_set():
                    with suppress(OSError):
                        _send_json_line(self._sock, {
                            _KEY_TYPE: _TYPE_EGRESS_SNAPSHOT, _KEY_REQ_ID: req_id, "final": True, "snapshot": dict(snap),
                        })
                        self._final_egress_sent = snap.get("workers_drained") is True

    def _dispatch_control_frame(self, frame: Mapping[str, object]) -> bool:
        ftype = frame.get(_KEY_TYPE)
        if ftype == _TYPE_TURN_BEGIN:
            self._on_turn_state(True)
        elif ftype == _TYPE_TURN_END:
            self._on_turn_state(False)
        elif ftype == _TYPE_SNAPSHOT_EGRESS:
            self._reply_egress_snapshot(frame.get(_KEY_REQ_ID), revoke=False)
        elif ftype == _TYPE_REVOKE_AND_SNAPSHOT:
            self._reply_egress_snapshot(frame.get(_KEY_REQ_ID), revoke=True)
            return False
        elif ftype in (_TYPE_DISPATCH_BEGIN, _TYPE_DISPATCH_SNAPSHOT):
            self._reply_egress_snapshot(frame.get(_KEY_REQ_ID), revoke=False, dispatch_begin=ftype == _TYPE_DISPATCH_BEGIN)
        elif ftype == _TYPE_TOOL_WAIT_DISPATCH_BEGIN:
            self._reply_egress_snapshot(frame.get(_KEY_REQ_ID), revoke=False, tool_wait=True)
        elif ftype == _TYPE_REVOKE:
            self._on_revoke()
            return False
        return True

    def _read_loop(self, sock: socket.socket, buf: bytearray) -> None:
        try:
            while not self._stop.is_set():
                try:
                    raw = read_control_line(sock, buf, timeout_s=0.1)
                except TimeoutError:
                    continue
                if raw is None:
                    if not self._stop.is_set():
                        self._on_revoke()
                    return
                if not self._dispatch_control_frame(_parse_json_line(raw)):
                    return
        except (OSError, ValueError):
            if not self._stop.is_set():
                self._on_revoke()

    def report_egress_refusal(self, host: str, reason: str) -> None:
        with self._send_lock:
            if self._sock is not None and not self._stop.is_set():
                with suppress(OSError):
                    _send_json_line(self._sock, {_KEY_TYPE: _TYPE_EGRESS_REFUSED, "host": host, "reason": reason})

    def close(self) -> None:
        self._stop.set()
        sock = self._sock
        if sock is not None:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if sock is not None:
            with suppress(OSError):
                sock.close()


def _read_bwrap_info_fd(info_r: int, *, timeout_s: float = INFO_FD_TIMEOUT_S) -> int:
    deadline = time.monotonic() + timeout_s
    chunks: list[bytes] = []
    total = 0
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise EgressBridgeError("bwrap_info_fd_timeout")
        ready, _, _ = select.select([info_r], [], [], rem)
        if not ready:
            raise EgressBridgeError("bwrap_info_fd_timeout")
        chunk = os.read(info_r, INFO_FD_MAX_BYTES - total + 1)
        if not chunk:
            break
        total += len(chunk)
        if total > INFO_FD_MAX_BYTES:
            raise EgressBridgeError("bwrap_info_fd_too_large")
        chunks.append(chunk)
    try:
        info = json.loads(b"".join(chunks).decode("utf-8"))
    except ValueError:
        raise EgressBridgeError("bwrap_info_fd_invalid_json") from None
    child_pid = info.get("child-pid") if type(info) is dict else None
    if type(child_pid) is not int or child_pid <= 1:
        raise EgressBridgeError("bwrap_invalid_child_pid")
    return child_pid


_NETNS_BIND_HELPER = """
import array, ctypes, json, os, socket, sys
net_fd, ctl_fd = int(sys.argv[1]), int(sys.argv[2])
bindings = json.loads(sys.argv[3])
max_conns = int(sys.argv[4])
libc = ctypes.CDLL(None, use_errno=True)
userns_fd = libc.ioctl(net_fd, ctypes.c_ulong(0xB701))
if userns_fd < 0:
    raise SystemExit(3)
os.setns(userns_fd, 0x10000000)
os.setns(net_fd, 0x40000000)
os.close(userns_fd)
socks = []
for _host, ip, port in bindings:
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, int(port)))
    s.listen(max_conns)
    socks.append(s)
with socket.socket(fileno=ctl_fd) as sp_c:
    sp_c.sendmsg([b"OK"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [s.fileno() for s in socks]))])
"""


def _bind_listeners_in_child_netns(
    net_fd: int,
    bindings: Sequence[tuple[str, str, int]] = HOST_LOOPBACK_BINDINGS,
    *,
    helper_timeout_s: float = HELPER_WAIT_TIMEOUT_S,
) -> list[tuple[str, socket.socket]]:
    """Spawn a clean single-threaded helper via Popen(close_fds=True); enter userns+netns via NS_GET_USERNS and pass FDs."""
    sp_parent, sp_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        proc = subprocess.Popen(
            [
                "/usr/bin/python3", "-IB", "-c", _NETNS_BIND_HELPER,
                str(net_fd), str(sp_child.fileno()),
                json.dumps([[h, ip, p] for h, ip, p in bindings]),
                str(MAX_CONCURRENT_CONNS),
            ],
            close_fds=True,
            pass_fds=(net_fd, sp_child.fileno()),
        )
    except BaseException:
        sp_parent.close()
        sp_child.close()
        raise
    sp_child.close()
    try:
        fds = _recv_helper_listener_fds(sp_parent, expected_count=len(bindings), timeout_s=helper_timeout_s)
        _wait_helper_proc_bounded(proc, timeout_s=helper_timeout_s)
    except BaseException:
        with suppress(OSError):
            proc.kill()
        with suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=2.0)
        raise
    finally:
        sp_parent.close()
    return [(host, socket.socket(fileno=fd)) for (host, _ip, _port), fd in zip(bindings, fds)]


def _wait_helper_proc_bounded(proc: subprocess.Popen[bytes], *, timeout_s: float) -> None:
    try:
        rc = proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        with suppress(OSError):
            proc.kill()
        with suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=2.0)
        raise EgressBridgeError("netns_helper_timeout") from None
    if rc != 0:
        raise EgressBridgeError("netns_helper_nonzero_exit")


def _recv_helper_listener_fds(
    sp_parent: socket.socket, *, expected_count: int, timeout_s: float,
) -> list[int]:
    sp_parent.settimeout(timeout_s)
    cmsg_space = socket.CMSG_SPACE(expected_count * array.array("i").itemsize)
    try:
        msg, ancdata, _flags, _addr = sp_parent.recvmsg(64, cmsg_space, _MSG_CMSG_CLOEXEC)
    except OSError:
        raise EgressBridgeError("netns_helper_recv_failed") from None
    fds: list[int] = []
    for level, ctype, data in ancdata:
        if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
            arr = array.array("i")
            arr.frombytes(data[: len(data) - (len(data) % arr.itemsize)])
            for fd in arr:
                os.set_inheritable(fd, False)
                fds.append(fd)
    if msg != b"OK" or len(fds) != expected_count:
        for fd in fds:
            with suppress(OSError):
                os.close(fd)
        raise EgressBridgeError("netns_helper_bind_failed")
    return fds


def _kill_and_reap_bwrap_before_unblock(bwrap_proc: subprocess.Popen[bytes], block_w: int) -> None:
    """Defense against bwrap --block-fd EOF release: SIGKILL + reap bwrap BEFORE closing block_w."""
    with suppress(OSError):
        bwrap_proc.kill()
    with suppress(subprocess.TimeoutExpired, OSError):
        bwrap_proc.wait(timeout=5.0)
    with suppress(OSError):
        os.close(block_w)


_BWRAP_REQUIRED_ONE_ARG_VALUES: dict[str, str] = {
    "--cap-drop": BWRAP_CAP_DROP_VALUE,
    "--proc": BWRAP_PROC_MOUNT,
    "--dev": BWRAP_DEV_MOUNT,
}
_BWRAP_REQUIRED_ONE_ARG_FLAGS = frozenset((*_BWRAP_REQUIRED_ONE_ARG_VALUES, "--chdir"))
_BWRAP_REQUIRED_SINGLETON_SET = frozenset(BWRAP_REQUIRED_SINGLETON_FLAGS)
_BWRAP_TWO_ARG_ALLOWLIST = frozenset({"--ro-bind", "--bind", "--symlink", "--setenv"})


@dataclass
class _BwrapAllowlistCtx:
    uid: int
    user_run_dest: str
    fixed_ro_dests: frozenset[str]
    singletons: set[str]
    one_arg_seen: set[str]
    seen_dests: set[str]
    rw_dests: set[str]
    ca_seen: set[str]
    dynamic_ro_mounts: list[tuple[str, str]]
    user_run_src: str | None = None
    chdir_path: str | None = None


def _validate_bwrap_ro_bind(
    src: str, dst: str, *, out: list[str], host_ca_path: str, ctx: _BwrapAllowlistCtx,
) -> None:
    if not _is_valid_abs_norm_path(src, allow_root=False) or not _is_valid_abs_norm_path(dst, allow_root=False):
        raise EgressBridgeError("invalid_bwrap_argv")
    if dst in PUBLIC_CA_DEST_PATHS:
        if dst in ctx.ca_seen:
            raise EgressBridgeError("invalid_bwrap_argv")
        ctx.ca_seen.add(dst)
        return
    if dst in ctx.seen_dests:
        raise EgressBridgeError("invalid_bwrap_argv")
    ctx.seen_dests.add(dst)
    if dst in BWRAP_SYSTEM_RO_IDENTITY_DESTS:
        if src != dst:
            raise EgressBridgeError("invalid_bwrap_argv")
        out.extend(("--ro-bind", src, dst))
        return
    if dst == BWRAP_ETC_MOUNT:
        out.extend(("--ro-bind", src, dst, *public_ca_mount_args(host_ca_path)))
        return
    if dst in ctx.fixed_ro_dests:
        if dst == ctx.user_run_dest:
            ctx.user_run_src = src
        out.extend(("--ro-bind", src, dst))
        return
    ctx.dynamic_ro_mounts.append((src, dst))
    out.extend(("--ro-bind", src, dst))


def _validate_bwrap_rw_bind(src: str, dst: str, *, out: list[str], ctx: _BwrapAllowlistCtx) -> None:
    if (
        not _is_valid_abs_norm_path(src, allow_root=False)
        or not _is_valid_abs_norm_path(dst, allow_root=False)
        or dst not in BWRAP_WRITABLE_BIND_DESTS
        or dst in ctx.seen_dests
    ):
        raise EgressBridgeError("invalid_bwrap_argv")
    ctx.seen_dests.add(dst)
    ctx.rw_dests.add(dst)
    out.extend(("--bind", src, dst))


def _validate_bwrap_symlink(src: str, dst: str, *, out: list[str], ctx: _BwrapAllowlistCtx) -> None:
    if (src, dst) not in BWRAP_ALLOWED_SYMLINKS or dst in ctx.seen_dests:
        raise EgressBridgeError("invalid_bwrap_argv")
    ctx.seen_dests.add(dst)
    out.extend(("--symlink", src, dst))


def _step_bwrap_one_arg(prefix: Sequence[str], idx: int, *, out: list[str], ctx: _BwrapAllowlistCtx) -> int:
    tok = prefix[idx]
    if idx + 1 >= len(prefix) or tok in ctx.one_arg_seen:
        raise EgressBridgeError("invalid_bwrap_argv")
    val = prefix[idx + 1]
    expected = _BWRAP_REQUIRED_ONE_ARG_VALUES.get(tok)
    if expected is not None:
        if val != expected:
            raise EgressBridgeError("invalid_bwrap_argv")
    else:
        if not _is_valid_abs_norm_path(val, allow_root=False):
            raise EgressBridgeError("invalid_bwrap_argv")
        ctx.chdir_path = val
    ctx.one_arg_seen.add(tok)
    out.extend((tok, val))
    return idx + 2


def _step_bwrap_two_arg(
    prefix: Sequence[str], idx: int, *, out: list[str], host_ca_path: str, ctx: _BwrapAllowlistCtx,
) -> int:
    tok = prefix[idx]
    if idx + 2 >= len(prefix):
        raise EgressBridgeError("invalid_bwrap_argv")
    a1, a2 = prefix[idx + 1], prefix[idx + 2]
    if tok == "--ro-bind":
        _validate_bwrap_ro_bind(a1, a2, out=out, host_ca_path=host_ca_path, ctx=ctx)
    elif tok == "--bind":
        _validate_bwrap_rw_bind(a1, a2, out=out, ctx=ctx)
    elif tok == "--symlink":
        _validate_bwrap_symlink(a1, a2, out=out, ctx=ctx)
    else:
        validate_holder_env_for_bwrap({a1: a2})
        out.extend(("--setenv", a1, a2))
    return idx + 3


def _step_bwrap_allowlisted_token(
    prefix: Sequence[str], idx: int, *, out: list[str], host_ca_path: str, ctx: _BwrapAllowlistCtx,
) -> int:
    tok = prefix[idx]
    if tok in _BWRAP_REQUIRED_SINGLETON_SET:
        if tok in ctx.singletons:
            raise EgressBridgeError("invalid_bwrap_argv")
        ctx.singletons.add(tok)
        out.append(tok)
        return idx + 1
    if tok in _BWRAP_REQUIRED_ONE_ARG_FLAGS:
        return _step_bwrap_one_arg(prefix, idx, out=out, ctx=ctx)
    if tok in _BWRAP_TWO_ARG_ALLOWLIST:
        return _step_bwrap_two_arg(prefix, idx, out=out, host_ca_path=host_ca_path, ctx=ctx)
    raise EgressBridgeError("invalid_bwrap_argv")


def _validate_bwrap_trampoline_tail(tail: Sequence[str]) -> None:
    if (
        len(tail) < 9
        or tuple(tail[:4]) != BWRAP_TRAMPOLINE_PREFIX
        or tail[4] != BWRAP_REQUIRE_EGRESS_BRIDGE_FLAG
        or tail[5] != _BIN_MOUNT
        or _HEX64_RE.fullmatch(tail[6]) is None
        or not _is_safe_relpath(tail[7])
        or tail[8] != f"{_BIN_MOUNT}/{tail[7]}"
        or any("\x00" in arg for arg in tail[8:])
    ):
        raise EgressBridgeError("invalid_bwrap_argv")


def _validate_bwrap_final_invariants(ctx: _BwrapAllowlistCtx, tail: Sequence[str]) -> None:
    required_ro = BWRAP_REQUIRED_RO_BIND_DESTS | {ctx.user_run_dest}
    if (
        ctx.singletons != _BWRAP_REQUIRED_SINGLETON_SET
        or ctx.one_arg_seen != _BWRAP_REQUIRED_ONE_ARG_FLAGS
        or ctx.rw_dests != BWRAP_WRITABLE_BIND_DESTS
        or not required_ro.issubset(ctx.seen_dests)
        or len(ctx.dynamic_ro_mounts) != 2
    ):
        raise EgressBridgeError("invalid_bwrap_argv")
    if any(src != ctx.user_run_src for src, _dst in ctx.dynamic_ro_mounts):
        raise EgressBridgeError("invalid_bwrap_argv")
    dyn_dests = [dst for _src, dst in ctx.dynamic_ro_mounts]
    if ctx.chdir_path not in dyn_dests:
        raise EgressBridgeError("invalid_bwrap_argv")
    passwd_home = dyn_dests[1] if dyn_dests[0] == ctx.chdir_path else dyn_dests[0]
    _validate_passwd_home(passwd_home, uid=ctx.uid)
    _validate_derived_workspace_path(ctx.chdir_path, passwd_home=passwd_home, uid=ctx.uid)
    _validate_bwrap_trampoline_tail(tail)


def _rewrite_bwrap_argv_with_host_ca(bwrap_argv: Sequence[str], host_ca_path: str) -> tuple[str, ...]:
    """Validate bwrap argv against the closed prepare_t2c_namespace allowlist and bind verified host CA."""
    if "--" not in bwrap_argv[1:]:
        raise EgressBridgeError("invalid_bwrap_argv")
    sep = bwrap_argv.index("--", 1)
    uid = os.getuid()
    user_run_dest = f"/run/user/{uid}"
    ctx = _BwrapAllowlistCtx(
        uid=uid,
        user_run_dest=user_run_dest,
        fixed_ro_dests=frozenset({_MANAGED_SETTINGS_MOUNT, _BIN_MOUNT, user_run_dest}),
        singletons=set(),
        one_arg_seen=set(),
        seen_dests=set(),
        rw_dests=set(),
        ca_seen=set(),
        dynamic_ro_mounts=[],
    )
    prefix = bwrap_argv[1:sep]
    out: list[str] = []
    idx = 0
    while idx < len(prefix):
        idx = _step_bwrap_allowlisted_token(prefix, idx, out=out, host_ca_path=host_ca_path, ctx=ctx)
    tail = bwrap_argv[sep + 1 :]
    _validate_bwrap_final_invariants(ctx, tail)
    return (HOST_BWRAP_PATH, *out, "--", *tail)


def _verify_host_bwrap_before_start(bwrap_argv: object) -> tuple[str, ...]:
    """Authoritative real-host bwrap + public CA + closed-allowlist argv check (UID 0 only, unskippable by devbox).

    Also runs an early/defense-in-depth UID-0 custody check on host /usr/bin/python3 before bwrap
    launches the child trampoline; note that because t2c_egress_bridge.py itself runs under host
    /usr/bin/python3, this check is an early diagnostic rather than an independent pre-exec
    barrier against an already-compromised host interpreter.
    """
    if (
        not isinstance(bwrap_argv, (list, tuple))
        or not bwrap_argv
        or not all(isinstance(item, str) for item in bwrap_argv)
        or bwrap_argv[0] != HOST_BWRAP_PATH
    ):
        raise EgressBridgeError("invalid_bwrap_argv")
    verify_trusted_bwrap_binary(HOST_BWRAP_PATH, allow_nobody_uid=False)
    host_ca_path = resolve_trusted_public_ca_bundle(root_dir="/", allow_nobody_uid=False)
    verify_trusted_python_binary(HOST_PYTHON_PATH, root_dir="/", allow_nobody_uid=False)
    return _rewrite_bwrap_argv_with_host_ca(bwrap_argv, host_ca_path)


def _inject_bwrap_control_fds(
    bwrap_argv: Sequence[str], *, info_w: int, block_r: int, seccomp_fd: int | None = None,
) -> list[str]:
    if not bwrap_argv or bwrap_argv[0] != HOST_BWRAP_PATH:
        raise EgressBridgeError("invalid_bwrap_argv")
    seccomp_args = ["--seccomp", str(seccomp_fd)] if seccomp_fd is not None else []
    return [HOST_BWRAP_PATH, "--info-fd", str(info_w), "--block-fd", str(block_r), *seccomp_args, *bwrap_argv[1:]]


def _open_verified_child_netns(child_pid: int, bwrap_proc: subprocess.Popen[bytes]) -> int:
    try:
        proc_stat = os.stat(f"/proc/{child_pid}")
    except OSError:
        raise EgressBridgeError("bwrap_child_proc_missing") from None
    if proc_stat.st_uid != os.getuid():
        raise EgressBridgeError("bwrap_child_uid_mismatch")
    try:
        net_fd = os.open(f"/proc/{child_pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        raise EgressBridgeError("bwrap_netns_open_failed") from None
    try:
        if os.fstat(net_fd).st_ino == os.stat("/proc/self/ns/net").st_ino:
            raise EgressBridgeError("bwrap_netns_not_isolated")
        if bwrap_proc.poll() is not None:
            raise EgressBridgeError("bwrap_exited_before_bind")
    except BaseException:
        os.close(net_fd)
        raise
    return net_fd


def run_starter_session(
    *,
    bwrap_argv: Sequence[str],
    control_sock: Path,
    control_nonce: str,
    bridge_factory: Callable[..., ClaudeEgressBridge] = ClaudeEgressBridge,
    bind_fn: Callable[[int], list[tuple[str, socket.socket]]] = _bind_listeners_in_child_netns,
) -> int:
    """Spawn bwrap with --info-fd/--block-fd/--seccomp, inject per-host :443 listeners, wire control.sock, and run."""
    verified_bwrap_argv = _verify_host_bwrap_before_start(bwrap_argv)
    seccomp_fd = create_sealed_seccomp_memfd(build_t2c_holder_seccomp_bpf())
    opened_fds: list[int] = [seccomp_fd]
    try:
        info_r, info_w = os.pipe()
        opened_fds.extend((info_r, info_w))
        block_r, block_w = os.pipe()
        opened_fds.extend((block_r, block_w))
        os.set_inheritable(info_r, False)
        os.set_inheritable(block_w, False)
        full_argv = _inject_bwrap_control_fds(verified_bwrap_argv, info_w=info_w, block_r=block_r, seccomp_fd=seccomp_fd)
        bwrap_proc = subprocess.Popen(full_argv, close_fds=True, pass_fds=(info_w, block_r, seccomp_fd))
    except BaseException:
        for fd in opened_fds:
            with suppress(OSError):
                os.close(fd)
        raise
    os.close(seccomp_fd)
    os.close(info_w)
    os.close(block_r)

    released = False
    listeners: list[tuple[str, socket.socket]] = []
    bridge: ClaudeEgressBridge | None = None
    control: StarterControlClient | None = None
    try:
        child_pid = _read_bwrap_info_fd(info_r)
        os.close(info_r)
        info_r = -1
        net_fd = _open_verified_child_netns(child_pid, bwrap_proc)
        try:
            listeners = bind_fn(net_fd)
        finally:
            os.close(net_fd)
        if bwrap_proc.poll() is not None:
            raise EgressBridgeError("bwrap_exited_after_bind")

        def _on_revoke() -> None:
            bridge.revoke_all()
            with suppress(OSError):
                bwrap_proc.kill()

        def _on_snapshot_egress(revoke: bool) -> dict[str, object]:
            if revoke:
                return bridge.revoke_and_snapshot().to_dict()
            return bridge.snapshot_egress_activity(mark_baseline=True).to_dict()

        def _on_after_revoke_snapshot() -> None:
            with suppress(OSError):
                bwrap_proc.kill()

        control = StarterControlClient(
            control_sock,
            control_nonce,
            on_turn_state=lambda active: bridge.begin_turn() if active else bridge.end_turn(),
            on_revoke=_on_revoke,
            on_snapshot_egress=_on_snapshot_egress,
            on_dispatch_egress=lambda begin: bridge.snapshot_dispatch_egress(begin=begin).to_dict(),
            on_tool_wait_dispatch=lambda _revoke: bridge.begin_tool_wait_dispatch().to_dict(),
            on_after_revoke_snapshot=_on_after_revoke_snapshot,
        )
        bridge = bridge_factory(on_egress_refusal=control.report_egress_refusal)
        bridge.start_listeners(listeners)
        listeners = []
        control.connect()
        os.write(block_w, b"1")
        released = True
        os.close(block_w)
        return bwrap_proc.wait()
    finally:
        if not released:
            _kill_and_reap_bwrap_before_unblock(bwrap_proc, block_w)
        if info_r >= 0:
            with suppress(OSError):
                os.close(info_r)
        for _h, sock in listeners:
            with suppress(OSError):
                sock.close()
        try:
            if control is not None:
                try:
                    control.publish_final_egress()
                finally:
                    control.close()
        finally:
            if bridge is not None:
                bridge.close()


def _split_systemd_and_bwrap(plan_argv: Sequence[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    try:
        sep = plan_argv.index("--")
    except ValueError:
        raise EgressBridgeError("missing_systemd_separator") from None
    return tuple(plan_argv[: sep + 1]), tuple(plan_argv[sep + 1 :])


def build_bridged_unit_launch(
    ns_root: Path,
    *,
    plan: T2cNamespacePlan,
    starter_script: Path | None = None,
) -> tuple[tuple[str, ...], Path, str, Path, str]:
    """Write 0600 launch spec inside 0700 ns_root and return systemd-run argv invoking the starter."""
    systemd_prefix, bwrap_argv = _split_systemd_and_bwrap(plan.argv)
    control_sock = ns_root / CONTROL_SOCK_NAME
    control_nonce = secrets.token_hex(32)
    spec_path = ns_root / LAUNCH_SPEC_NAME
    spec_sha256 = _write_private_spec(
        spec_path,
        {
            "bwrap_argv": list(bwrap_argv),
            "control_sock": str(control_sock),
            "control_nonce": control_nonce,
        },
    )
    script = Path(__file__).resolve() if starter_script is None else Path(starter_script)
    unit_argv = (*systemd_prefix, "/usr/bin/python3", "-IB", str(script), str(spec_path), spec_sha256)
    return unit_argv, spec_path, spec_sha256, control_sock, control_nonce


def start_bridged_unit_process(
    *,
    ns_root: Path,
    pinned_tree_root: Path,
    pinned_tree_sha256: str,
    entrypoint_relpath: str,
    claude_config_dir: Path,
    derived_workspace_path: str,
    holder_argv: Sequence[str],
    holder_env: Mapping[str, str],
    passwd_home: str,
    runtime_max_sec: int = DEFAULT_RUNTIME_MAX_SEC,
    popen_fn: Callable[..., subprocess.Popen[bytes]] = subprocess.Popen,
    allow_closed_live_route_for_testing: bool = False,
) -> tuple[subprocess.Popen[bytes], T2cNamespacePlan, BrokerControlServer, Callable[[], EgressActivitySnapshot | None]]:
    """Prepare egress-bridged namespace, start BrokerControlServer, and launch systemd-run starter."""
    if not is_live_route_open(allow_closed_live_route_for_testing=allow_closed_live_route_for_testing):
        raise EgressBridgeError(CLAUDE_UNAVAILABLE_MESSAGE)
    ns_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    plan = prepare_t2c_namespace(
        ns_root,
        pinned_tree_root=pinned_tree_root,
        pinned_tree_sha256=pinned_tree_sha256,
        entrypoint_relpath=entrypoint_relpath,
        claude_config_dir=claude_config_dir,
        derived_workspace_path=derived_workspace_path,
        holder_argv=holder_argv,
        holder_env=holder_env,
        passwd_home=passwd_home,
        runtime_max_sec=runtime_max_sec,
        egress_bridge_required=True,
    )
    unit_argv, _spec_path, _spec_sha256, control_sock, control_nonce = build_bridged_unit_launch(ns_root, plan=plan)
    control_srv = BrokerControlServer(control_sock, control_nonce)
    control_srv.start()
    try:
        proc = popen_fn(
            unit_argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=systemd_user_bus_env(),
        )
    except BaseException:
        control_srv.close()
        raise
    unit_stopper = make_unit_stopper(plan.unit)

    def _kill() -> EgressActivitySnapshot | None:
        try:
            return control_srv.revoke_for_holder()
        finally:
            control_srv.close()
            unit_stopper()

    return proc, plan, control_srv, _kill


def main(
    argv: Sequence[str] | None = None,
    *,
    allowed_root: Path = DEFAULT_LAUNCH_SPEC_ROOT,
) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 2:
        sys.stderr.write("usage: t2c_egress_bridge <spec_path> <spec_sha256>\n")
        return 2
    try:
        spec = load_verified_launch_spec(Path(args[0]), args[1], allowed_root=allowed_root)
        verified_bwrap_argv = _verify_host_bwrap_before_start(spec["bwrap_argv"])
        return run_starter_session(
            bwrap_argv=verified_bwrap_argv,
            control_sock=Path(str(spec["control_sock"])),
            control_nonce=str(spec["control_nonce"]),
        )
    except (EgressBridgeError, OSError, ValueError) as exc:  # includes T2cRefusal (ValueError subclass)
        sys.stderr.write(f"oc-claude egress bridge error: {exc}\n")
        return 126


if __name__ == "__main__":
    raise SystemExit(main())
