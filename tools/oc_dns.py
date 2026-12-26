#!/usr/bin/env python3
"""Unprivileged loopback DNS responder and split-DNS route transaction manager (PRD D2)."""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import Any, TextIO

if __package__:
    from . import oc_elevate as _oc_elevate_mod
else:
    _oc_elevate_mod = None

oc_elevate: Any = _oc_elevate_mod


def _require_oc_elevate() -> Any:
    """Return tools.oc_elevate, loading the verified sibling module lazily in CLI mode."""
    global oc_elevate
    if oc_elevate is not None:
        return oc_elevate
    self_path = Path(__file__).resolve()
    self_st = os.lstat(self_path)
    sibling = self_path.parent / "oc_elevate.py"
    try:
        fd = os.open(sibling, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise RouteTransactionError(f"cannot load sibling oc_elevate.py: {exc}") from exc
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != self_st.st_uid
            or st.st_nlink != 1
            or (stat.S_IMODE(st.st_mode) & 0o022) != 0
        ):
            raise RouteTransactionError(f"refusing unsafe sibling helper: {sibling}")
    finally:
        os.close(fd)
    spec = importlib.util.spec_from_file_location("_oc_elevate_sibling", sibling)
    if spec is None or spec.loader is None:
        raise RouteTransactionError(f"cannot load spec for {sibling}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    oc_elevate = mod
    return mod

DNS_SUFFIX = "oc-sandbox.internal"
DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 15353
MAX_DNS_PACKET = 512
MIN_DNS_PACKET = 12

PODMAN_BIN = "/usr/bin/podman"
PYTHON_BIN = "/usr/bin/python3"
SYSTEMCTL_BIN = "/usr/bin/systemctl"
IP_BIN = "/usr/bin/ip"
RESOLVECTL_BIN = "/usr/bin/resolvectl"
PKEXEC_BIN = oc_elevate.PKEXEC_BIN if oc_elevate is not None else ""
SUDO_BIN = oc_elevate.SUDO_BIN if oc_elevate is not None else ""

PODMAN_TIMEOUT = 3.0
UPSTREAM_TIMEOUT = 3.5
CMD_TIMEOUT = 15.0
PODMAN_STDOUT_LIMIT = 1_048_576
CACHE_TTL = 1.0
MIN_REFRESH_INTERVAL = 0.2
MAX_UDP_WORKERS = 16
MAX_TCP_WORKERS = 16
TCP_CLIENT_TIMEOUT = 2.0
UNIX_CLIENT_TIMEOUT = 3.5
MAX_TCP_REQUESTS_PER_CONN = 4

LINK_NAME = "oc-dns0"
LINK_ALIAS = "oc-sandbox-dns"
DNS_DOMAIN = f"~{DNS_SUFFIX}"
UNIT_NAME = "oc-sandbox-dns-route.service"
USER_SOCKET_NAME = "oc-dns.socket"
USER_SERVICE_NAME = "oc-dns.service"
OC_DNS_DIR = "oc-sandbox"
OC_DNS_SOCK = "oc-dns.sock"

NM_CONF_DIR = Path("/etc/NetworkManager/conf.d")
NM_CONF_FILENAME = "50-oc-sandbox-dns.conf"
HELPER_INSTALL_PATH = Path("/usr/local/bin/oc-sandbox-dns-route")
SYSTEM_UNIT_PATH = Path("/etc/systemd/system") / UNIT_NAME
PROC_ROOT = Path("/proc")
RUN_USER_ROOT = Path("/run/user")

RECEIPT_VERSION = 2
RECEIPT_FILENAME = "route-installed.json"
DECLINED_VERSION = 1
DECLINED_FILENAME = "route-declined.json"
_DEFAULT_TTY_PATH = "/dev/tty"
_DEFAULT_PROG = OC_DNS_DIR
_DEFAULT_INSTANCE = "default"
_KEY_DECLINED_AT = "declined_at_unix"
_KEY_INTENDED_SHA256 = "intended_sha256"
_KIND_INITIAL = "initial"
_KIND_UPDATE = "update"
_OUTCOME_DECLINED = "declined"
_OUTCOME_NO_TTY = "no_tty"
_OUTCOME_NO_AGENT = "no_agent"
_OUTCOME_AUTH_FAILED = "auth_failed"
_OUTCOME_TIMED_OUT = "timed_out"
_STATUS_UPDATE_DECLINED = "update-declined"
_STATUS_NO_TTY = "no-tty"
_STATUS_NO_AGENT = "no-agent"
_STATUS_AUTH_FAILED = "auth-failed"
_STATUS_TIMED_OUT = "timed-out"
_FLAG_ALLOW_DECLINE = "--allow-decline"
_FLAG_FORCE_PROMPT = "--force-prompt"
BACKUP_DIRNAME = "pending-backup"
RECEIPT_LIMIT = 262_144

RESERVED_NAMES = frozenset({
    "agent",
    "chromium",
    "chrome",
    "postgres",
    "pg",
    "dind",
    "home",
    "openai-relay",
    "openai-home",
    "relay",
})
INSTANCE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?$")
RELAY_NAME_RE = re.compile(r"^relay(?:-\d+)?$", re.ASCII)
LOOPBACK_ADDR_RE = re.compile(
    r"^127\.0\.1\.([2-9]|[1-9]\d|1\d{2}|2[0-4]\d|25[0-4])$",
    re.ASCII,
)

CLEAN_ENV_KEYS = ("HOME", "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")
ARTIFACT_KEYS = ("nm_conf", "helper", "unit")
USER_RECEIPT_FILENAME = "user-units.json"
_KEY_BIN = "bin"
_KEY_SOCKET = "socket"
_KEY_SERVICE = "service"
_FLAG_STATE_DIR = "--state-dir"
USER_UNIT_KEYS = (_KEY_BIN, _KEY_SOCKET, _KEY_SERVICE)
_ASCII_DIGITS_RE = re.compile(r"^\d+$", re.ASCII)
_KEY_FILES = "files"

_INST_DEFAULT = "default"
_STATE_INSTALLED = "installed"
_STATE_PENDING = "pending"
_OP_INSTALL = "install"
_OP_UPDATE = "update"
_KEY_STATE = "state"
_KEY_VERSION = "version"
_KEY_OPERATION = "operation"
_KEY_OWNER_UID = "owner_uid"
_KEY_BIND_ADDR = "bind_addr"
_KEY_BIND_PORT = "bind_port"
_KEY_BIND_CHANGED = "bind_changed"
_KEY_PREV_BIND_ADDR = "previous_bind_addr"
_KEY_PREV_BIND_PORT = "previous_bind_port"
_KEY_LINK_NAME = "link_name"
_KEY_LINK_ALIAS = "link_alias"
_KEY_PATH = "path"
_KEY_SHA256 = "sha256"
_KEY_EXISTED = "existed"
_KEY_EXISTED_BEFORE = "existed_before"
_KEY_ARTIFACTS = "artifacts"
_KEY_PREV_ARTIFACTS = "previous_artifacts"
_KEY_INTENDED_ARTIFACTS = "intended_artifacts"
_KEY_RETAINED_HASHES = "retained_hashes"
_KEY_OWNED_HASHES = "owned_hashes"
_KEY_REMOVALS = "removals"
_KEY_NM_CONF = "nm_conf"
_KEY_HELPER = "helper"
_KEY_UNIT = "unit"
_HDR_FMT = "!HHHHHH"
_SC_DAEMON_RELOAD = "daemon-reload"
_SC_DISABLE = "disable"
_SC_QUIET = "--quiet"
_SC_USER = "--user"
_SC_IS_ACTIVE = "is-active"
_SC_ACTIVE = "active"
_SC_INACTIVE = "inactive"
_SC_NOT_FOUND = "not-found"
_SC_NOW = "--now"
_BIN_OC_DNS = "oc-dns"
_DIR_LOCAL = ".local"
_DIR_CONFIG = ".config"
_DIR_SYSTEMD = "systemd"
_ENC_UTF8 = "utf-8"
_ENC_ASCII = "ascii"
_ERR_REPLACE = "replace"
_CMD_PRIV_APPLY = "--internal-priv-apply"
_CMD_PRIV_TEARDOWN = "--internal-priv-teardown"
_MAX_SOURCE_BYTES = 1_048_576
_ELEVATED_TIMEOUT = float(oc_elevate.ELEVATED_TIMEOUT_SECONDS) if oc_elevate is not None else 120.0
_SHA256_HEX_RE = re.compile(r"^[a-f\d]{64}$", re.ASCII)
_SO_PEERCRED_FMT = "3i"
_SO_PEERCRED_SIZE = struct.calcsize(_SO_PEERCRED_FMT)
_CMSG_CRED_SPACE = socket.CMSG_SPACE(_SO_PEERCRED_SIZE)


class DnsError(RuntimeError):
    """Base error for oc-sandbox DNS responder and setup."""


class InventoryError(DnsError):
    """Raised when live pod inventory is unreadable, malformed, or ambiguous."""


class RouteTransactionError(DnsError):
    """Raised on fail-closed split-DNS route install, update, or teardown errors."""


class ElevationDeclinedError(RouteTransactionError):
    """Raised when the user declines (or cancels the dialog for) an elevated route step."""


class ElevationNoTtyError(RouteTransactionError):
    """Raised when no interactive terminal (or EOF) prevents confirming an elevated route step."""


class ElevationNoAgentError(RouteTransactionError):
    """Raised when no graphical polkit authentication agent is running to show a password window."""


class ElevationAuthFailedError(RouteTransactionError):
    """Raised when administrator authentication fails or the account is not authorized."""


class ElevationTimedOutError(RouteTransactionError):
    """Raised when the administrator password prompt times out."""


@dataclass(frozen=True)
class IgnorePacket:
    """Sentinel indicating a packet must be dropped silently (QR=1 or bad length)."""


@dataclass(frozen=True)
class DnsQuery:
    txid: int
    flags: int
    qname: str
    qtype: int
    raw_question: bytes


@dataclass(frozen=True)
class RoutePaths:
    nm_conf_dir: Path = NM_CONF_DIR
    helper_path: Path = HELPER_INSTALL_PATH
    unit_path: Path = SYSTEM_UNIT_PATH


@dataclass(frozen=True)
class RouteOptions:
    bind_addr: str = DEFAULT_BIND_HOST
    bind_port: int = DEFAULT_BIND_PORT
    route_paths: RoutePaths = RoutePaths()
    prog: str = _DEFAULT_PROG
    step: tuple[int | None, int | None] = (None, None)
    instance: str = _DEFAULT_INSTANCE


@dataclass(frozen=True)
class UserVerifyConfig:
    owner_uid: int
    home: Path
    sandbox_home: Path
    run_user_root: Path = RUN_USER_ROOT
    proc_root: Path = PROC_ROOT
    python_exe_uid: int = 0


def is_valid_named_instance(name: str) -> bool:
    if not isinstance(name, str) or name == _INST_DEFAULT:
        return False
    if not INSTANCE_NAME_RE.fullmatch(name):
        return False
    return name not in RESERVED_NAMES and not bool(RELAY_NAME_RE.fullmatch(name))


def validate_pod_and_instance(pod_name: str, inst: str) -> None:
    if inst == _INST_DEFAULT:
        if pod_name != "oc":
            raise InventoryError(f"default instance pod name mismatch: {pod_name!r}")
        return
    if not is_valid_named_instance(inst) or pod_name != f"oc-{inst}":
        raise InventoryError(f"pod/instance mismatch: pod={pod_name!r} inst={inst!r}")


def is_valid_loopback_addr(addr: str) -> bool:
    return isinstance(addr, str) and bool(LOOPBACK_ADDR_RE.fullmatch(addr))


def _unique_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def unique_json_loads(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_unique_pairs_hook)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---- Strict RFC 1035 / EDNS0 parser & reply builder ----


def build_header_error(txid: int, req_flags: int, rcode: int) -> bytes:
    resp_flags = 0x8000 | (req_flags & 0x7900) | (rcode & 0x000F)
    return struct.pack(_HDR_FMT, txid, resp_flags, 0, 0, 0, 0)


def decode_qname_strict(packet: bytes, offset: int = 12) -> tuple[str, int] | None:
    labels: list[str] = []
    pos = offset
    wire_len = 0
    end = len(packet)
    while pos < end:
        lab_len = packet[pos]
        pos += 1
        wire_len += 1
        if lab_len == 0:
            return (".".join(labels), pos) if wire_len <= 255 else None
        if (lab_len & 0xC0) != 0 or lab_len > 63 or pos + lab_len > end or wire_len + lab_len > 254:
            return None
        try:
            labels.append(packet[pos : pos + lab_len].decode(_ENC_ASCII))
        except UnicodeDecodeError:
            return None
        pos += lab_len
        wire_len += lab_len
    return None


def validate_single_opt_rr(packet: bytes, offset: int) -> bool:
    if offset + 11 > len(packet) or packet[offset] != 0x00:
        return False
    rr_type = struct.unpack("!H", packet[offset + 1 : offset + 3])[0]
    if rr_type != 41:
        return False
    rdlength = struct.unpack("!H", packet[offset + 9 : offset + 11])[0]
    return offset + 11 + rdlength == len(packet)


def encode_qname(name: str) -> bytes:
    parts = [p for p in name.strip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        encoded = part.encode(_ENC_ASCII)
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def build_soa_rr() -> bytes:
    owner = encode_qname(DNS_SUFFIX)
    mname = encode_qname("localhost")
    rname = encode_qname(f"hostmaster.{DNS_SUFFIX}")
    rdata = mname + rname + struct.pack("!IIIII", 1, 60, 15, 300, 1)
    return owner + struct.pack("!HHIH", 6, 1, 1, len(rdata)) + rdata


def build_reply_raw(
    txid: int,
    req_flags: int,
    raw_question: bytes,
    *,
    rcode: int,
    authoritative: bool,
    ipv4: str | None = None,
    include_soa: bool = False,
) -> bytes:
    aa_flag = 0x0400 if authoritative else 0
    resp_flags = 0x8000 | aa_flag | (req_flags & 0x0100) | (rcode & 0x000F)
    ancount = 1 if ipv4 is not None else 0
    nscount = 1 if include_soa else 0
    header = struct.pack(_HDR_FMT, txid, resp_flags, 1, ancount, nscount, 0)
    body = bytearray(header)
    body.extend(raw_question)
    if ipv4 is not None:
        body.extend(b"\xc0\x0c")
        body.extend(struct.pack("!HHIH", 1, 1, 1, 4))
        body.extend(socket.inet_aton(ipv4))
    if include_soa:
        body.extend(build_soa_rr())
    if len(body) > MAX_DNS_PACKET:
        return build_header_error(txid, req_flags, 1)
    return bytes(body)


def parse_query(packet: bytes) -> DnsQuery | IgnorePacket | bytes:
    if not (MIN_DNS_PACKET <= len(packet) <= MAX_DNS_PACKET):
        return IgnorePacket()
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack(_HDR_FMT, packet[:12])
    if (flags >> 15) & 1 != 0:
        return IgnorePacket()
    if ((flags >> 11) & 0xF) != 0:
        return build_header_error(txid, flags, 4)
    if qdcount != 1 or ancount != 0 or nscount != 0 or arcount > 1:
        return build_header_error(txid, flags, 1)
    decoded = decode_qname_strict(packet, 12)
    if decoded is None or decoded[1] + 4 > len(packet):
        return build_header_error(txid, flags, 1)
    qname, offset = decoded
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    end_q = offset + 4
    valid_tail = (end_q == len(packet)) if arcount == 0 else validate_single_opt_rr(packet, end_q)
    if not valid_tail:
        return build_header_error(txid, flags, 1)
    if qclass != 1:
        return build_reply_raw(txid, flags, packet[12:end_q], rcode=5, authoritative=False)
    return DnsQuery(txid=txid, flags=flags, qname=qname, qtype=qtype, raw_question=packet[12:end_q])


# ---- Fail-closed live pod inventory ----


def _scrubbed_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    for key in CLEAN_ENV_KEYS:
        val = src.get(key)
        if val:
            env[key] = val
    return env


def _parse_pod_entry(entry: Any, seen_inst: dict[str, str], seen_addr: dict[str, str]) -> None:
    if not isinstance(entry, dict):
        raise InventoryError("podman pod ls entry must be an object")
    status = entry.get("Status")
    if not isinstance(status, str) or status.lower() != "running":
        return
    labels = entry.get("Labels")
    if not isinstance(labels, dict) or labels.get("oc.sandbox") != "1":
        return
    pod_name = entry.get("Name")
    inst = labels.get("oc.instance")
    if not isinstance(pod_name, str) or not isinstance(inst, str):
        raise InventoryError("running oc.sandbox pod missing Name or oc.instance")
    validate_pod_and_instance(pod_name, inst)
    podcfg = labels.get("oc.podcfg", "")
    addr = labels.get("oc.addr")
    if not addr:
        if not isinstance(podcfg, str) or (podcfg and not podcfg.startswith("v1|")):
            raise InventoryError(f"running v2 pod {pod_name!r} missing oc.addr")
        return
    if not is_valid_loopback_addr(addr):
        raise InventoryError(f"running pod {pod_name!r} has invalid oc.addr {addr!r}")
    if inst in seen_inst or addr in seen_addr:
        raise InventoryError(f"duplicate running pod inventory entry: inst={inst!r} addr={addr!r}")
    seen_inst[inst] = addr
    seen_addr[addr] = inst


def query_running_pods(
    *,
    podman_bin: str = PODMAN_BIN,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    argv = [podman_bin, "pod", "ls", "--filter", "label=oc.sandbox=1", "--format", "json"]
    try:
        res = runner(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=PODMAN_TIMEOUT,
            env=_scrubbed_env(base_env),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise InventoryError(f"podman pod ls failed: {exc}") from exc
    if res.returncode != 0:
        raise InventoryError(f"podman pod ls exited {res.returncode}")
    if len(res.stdout) > PODMAN_STDOUT_LIMIT:
        raise InventoryError("podman pod ls output exceeds safety limit")
    raw_text = res.stdout.decode(_ENC_UTF8, _ERR_REPLACE).strip()
    if not raw_text:
        return {}
    try:
        parsed = unique_json_loads(raw_text)
    except ValueError as exc:
        raise InventoryError(f"invalid podman pod ls JSON: {exc}") from exc
    if not isinstance(parsed, list):
        raise InventoryError("podman pod ls JSON must be a list")
    seen_inst: dict[str, str] = {}
    seen_addr: dict[str, str] = {}
    for entry in parsed:
        _parse_pod_entry(entry, seen_inst, seen_addr)
    return seen_inst


class PodInventory:
    """Thread-safe short-TTL fail-closed cache of running sandbox pod addresses."""

    def __init__(
        self,
        fetcher: Callable[[], dict[str, str]] = query_running_pods,
        *,
        clock: Callable[[], float] = time.monotonic,
        cache_ttl: float = CACHE_TTL,
        min_refresh_interval: float = MIN_REFRESH_INTERVAL,
    ) -> None:
        self._fetcher = fetcher
        self._clock = clock
        self._cache_ttl = cache_ttl
        self._min_refresh_interval = min_refresh_interval
        self._lock = threading.Lock()
        self._entries: dict[str, str] | None = None
        self._last_fetch: float = -1e9

    def lookup(self, inst: str) -> str | None:
        with self._lock:
            now = self._clock()
            stale = self._entries is None or (now - self._last_fetch) >= self._cache_ttl
            if not stale and self._entries is not None and inst in self._entries:
                return self._entries[inst]
            can_refresh = stale or (now - self._last_fetch) >= self._min_refresh_interval
            if can_refresh:
                self._refresh_locked(now)
            if self._entries is None:
                raise InventoryError("pod inventory unavailable")
            return self._entries.get(inst)

    def _refresh_locked(self, now: float) -> None:
        try:
            fresh = self._fetcher()
        except Exception as exc:
            self._entries = None
            self._last_fetch = now
            if isinstance(exc, InventoryError):
                raise
            raise InventoryError(f"inventory refresh failed: {exc}") from exc
        self._entries = dict(fresh)
        self._last_fetch = now


def resolve_query(query: DnsQuery, inventory: PodInventory) -> bytes:
    norm = query.qname.lower().rstrip(".")
    if norm != DNS_SUFFIX and not norm.endswith("." + DNS_SUFFIX):
        return build_reply_raw(
            query.txid, query.flags, query.raw_question, rcode=5, authoritative=False
        )
    if norm == DNS_SUFFIX:
        inst = _INST_DEFAULT
    else:
        sub = norm[: -(len(DNS_SUFFIX) + 1)]
        if "." in sub or not is_valid_named_instance(sub):
            return build_reply_raw(
                query.txid,
                query.flags,
                query.raw_question,
                rcode=3,
                authoritative=True,
                include_soa=True,
            )
        inst = sub
    try:
        addr = inventory.lookup(inst)
    except InventoryError:
        return build_reply_raw(
            query.txid, query.flags, query.raw_question, rcode=2, authoritative=False
        )
    if addr is None:
        return build_reply_raw(
            query.txid,
            query.flags,
            query.raw_question,
            rcode=3,
            authoritative=True,
            include_soa=True,
        )
    if query.qtype == 1:
        return build_reply_raw(
            query.txid,
            query.flags,
            query.raw_question,
            rcode=0,
            authoritative=True,
            ipv4=addr,
        )
    return build_reply_raw(
        query.txid,
        query.flags,
        query.raw_question,
        rcode=0,
        authoritative=True,
        include_soa=True,
    )


def handle_packet(packet: bytes, inventory: PodInventory) -> bytes | None:
    parsed = parse_query(packet)
    if isinstance(parsed, IgnorePacket):
        return None
    if isinstance(parsed, bytes):
        return parsed
    return resolve_query(parsed, inventory)


# ---- Unprivileged responder server modes (Unix SD_LISTEN_FDS + standalone loopback) ----


def _recv_exact(conn: socket.socket, length: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < length:
        chunk = conn.recv(length - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _read_framed_payload(conn: socket.socket) -> bytes | None:
    hdr = _recv_exact(conn, 2)
    if hdr is None:
        return None
    frame_len = struct.unpack("!H", hdr)[0]
    if not (MIN_DNS_PACKET <= frame_len <= MAX_DNS_PACKET):
        return None
    return _recv_exact(conn, frame_len)


def handle_framed_stream(
    conn: socket.socket,
    inventory: PodInventory,
    *,
    emit_drop_sentinel: bool,
    check_peercred: bool = False,
    allowed_uids: Sequence[int] = (),
) -> None:
    try:
        os.set_inheritable(conn.fileno(), False)
        if check_peercred:
            raw_cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _SO_PEERCRED_SIZE)
            _pid, uid, _gid = struct.unpack(_SO_PEERCRED_FMT, raw_cred)
            if uid not in allowed_uids:
                return
        conn.settimeout(UNIX_CLIENT_TIMEOUT if emit_drop_sentinel else TCP_CLIENT_TIMEOUT)
        for _ in range(MAX_TCP_REQUESTS_PER_CONN):
            payload = _read_framed_payload(conn)
            if payload is None:
                return
            reply = handle_packet(payload, inventory)
            if reply is not None:
                conn.sendall(struct.pack("!H", len(reply)) + reply)
            elif emit_drop_sentinel:
                conn.sendall(b"\x00\x00")
    except OSError:
        return
    finally:
        conn.close()


def adopt_unix_listen_socket(
    expected_path: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> socket.socket:
    cur_env = os.environ if env is None else env
    if cur_env.get("LISTEN_PID") != str(os.getpid()) or cur_env.get("LISTEN_FDS") != "1":
        raise DnsError("expected systemd socket activation with LISTEN_FDS=1")
    sock = socket.socket(fileno=3)
    try:
        os.set_inheritable(sock.fileno(), False)
        if sock.family != socket.AF_UNIX or sock.type != socket.SOCK_STREAM:
            raise DnsError("inherited socket is not AF_UNIX SOCK_STREAM")
        want = expected_path or (RUN_USER_ROOT / str(os.geteuid()) / OC_DNS_DIR / OC_DNS_SOCK)
        if str(sock.getsockname()) != str(want):
            raise DnsError(f"unexpected inherited socket path: {sock.getsockname()!r}")
    except BaseException:
        sock.close()
        raise
    return sock


def serve_unix_socket(
    listen_sock: socket.socket,
    inventory: PodInventory,
    *,
    stop_event: threading.Event | None = None,
    allowed_uids: Sequence[int] | None = None,
) -> None:
    os.set_inheritable(listen_sock.fileno(), False)
    uids = (0, os.geteuid()) if allowed_uids is None else tuple(allowed_uids)
    sem = threading.BoundedSemaphore(MAX_TCP_WORKERS)
    poller = select.poll()
    poller.register(listen_sock.fileno(), select.POLLIN)

    def _worker(client: socket.socket) -> None:
        try:
            handle_framed_stream(
                client,
                inventory,
                emit_drop_sentinel=True,
                check_peercred=True,
                allowed_uids=uids,
            )
        finally:
            sem.release()

    listen_sock.setblocking(False)
    with ThreadPoolExecutor(max_workers=MAX_TCP_WORKERS) as pool:
        while stop_event is None or not stop_event.is_set():
            if not poller.poll(200):
                continue
            try:
                client, _ = listen_sock.accept()
            except OSError:
                continue
            if sem.acquire(blocking=False):
                pool.submit(_worker, client)
            else:
                client.close()


def _bind_loopback_sockets(bind_host: str, bind_port: int) -> tuple[socket.socket, socket.socket]:
    if bind_host != DEFAULT_BIND_HOST or not (1024 <= bind_port <= 65535):
        raise DnsError(f"refusing non-loopback or privileged bind {bind_host}:{bind_port}")
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        os.set_inheritable(udp.fileno(), False)
        os.set_inheritable(tcp.fileno(), False)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp.bind((DEFAULT_BIND_HOST, bind_port))
        tcp.bind((DEFAULT_BIND_HOST, bind_port))
        tcp.listen(32)
        udp.setblocking(False)
        tcp.setblocking(False)
    except OSError as exc:
        udp.close()
        tcp.close()
        raise DnsError(f"failed to bind {bind_host}:{bind_port}: {exc}") from exc
    return udp, tcp


def _dispatch_loopback_udp(
    udp: socket.socket,
    udp_sem: threading.BoundedSemaphore,
    udp_pool: ThreadPoolExecutor,
    worker: Callable[[bytes, tuple[str, int]], None],
) -> None:
    try:
        data, peer = udp.recvfrom(MAX_DNS_PACKET + 1)
    except OSError:
        return
    if udp_sem.acquire(blocking=False):
        udp_pool.submit(worker, data, peer)


def _dispatch_loopback_tcp(
    tcp: socket.socket,
    tcp_sem: threading.BoundedSemaphore,
    tcp_pool: ThreadPoolExecutor,
    worker: Callable[[socket.socket], None],
) -> None:
    try:
        client, _ = tcp.accept()
    except OSError:
        return
    if tcp_sem.acquire(blocking=False):
        tcp_pool.submit(worker, client)
    else:
        client.close()


def serve_loopback(
    bind_host: str,
    bind_port: int,
    inventory: PodInventory,
    *,
    stop_event: threading.Event | None = None,
) -> None:
    udp, tcp = _bind_loopback_sockets(bind_host, bind_port)
    udp_sem = threading.BoundedSemaphore(MAX_UDP_WORKERS)
    tcp_sem = threading.BoundedSemaphore(MAX_TCP_WORKERS)
    poller = select.poll()
    poller.register(udp.fileno(), select.POLLIN)
    poller.register(tcp.fileno(), select.POLLIN)

    def _udp_worker(data: bytes, peer: tuple[str, int]) -> None:
        try:
            reply = handle_packet(data, inventory)
            if reply is not None:
                udp.sendto(reply, peer)
        except OSError:
            return
        finally:
            udp_sem.release()

    def _tcp_worker(client: socket.socket) -> None:
        try:
            handle_framed_stream(client, inventory, emit_drop_sentinel=False)
        finally:
            tcp_sem.release()

    try:
        with (
            ThreadPoolExecutor(max_workers=MAX_UDP_WORKERS) as udp_pool,
            ThreadPoolExecutor(max_workers=MAX_TCP_WORKERS) as tcp_pool,
        ):
            while stop_event is None or not stop_event.is_set():
                fds = {fd for fd, _ in poller.poll(200)}
                if udp.fileno() in fds:
                    _dispatch_loopback_udp(udp, udp_sem, udp_pool, _udp_worker)
                if tcp.fileno() in fds:
                    _dispatch_loopback_tcp(tcp, tcp_sem, tcp_pool, _tcp_worker)
    finally:
        udp.close()
        tcp.close()


# ---- Trusted host path helpers & user units ----


def _run_cmd(
    argv: Sequence[str],
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    timeout: float = CMD_TIMEOUT,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return runner(
            list(argv),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RouteTransactionError(f"command {argv[0]} failed: {exc}") from exc


def _sandbox_roots(sandbox_home: Path) -> tuple[Path, Path]:
    return Path(os.path.abspath(str(sandbox_home))), Path(os.path.realpath(str(sandbox_home)))


def _ensure_outside_sandbox(path: Path, sandbox_home: Path) -> None:
    sb_roots = _sandbox_roots(sandbox_home)
    for cand in (Path(os.path.abspath(str(path))), Path(os.path.realpath(str(path)))):
        for root in sb_roots:
            if cand == root or root in cand.parents:
                raise RouteTransactionError(f"path resolves inside sandbox: {path}")


def _resolve_root_owned_ancestors(path: Path) -> Path:
    if not path.is_absolute() or ".." in path.parts:
        raise RouteTransactionError(f"invalid absolute path: {path}")
    cur = Path("/")
    parts = path.parts[1:]
    last_idx = len(parts) - 1
    for idx, part in enumerate(parts):
        nxt = cur / part
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            cur = cur.joinpath(*parts[idx:])
            break
        if stat.S_ISLNK(st.st_mode):
            cur_st = os.lstat(cur)
            if idx == last_idx or st.st_uid != 0 or cur_st.st_uid != 0 or (cur_st.st_mode & 0o022) != 0:
                raise RouteTransactionError(f"unsafe symlink in path: {nxt}")
            target = Path(os.readlink(nxt))
            cur = Path(os.path.normpath(str(target if target.is_absolute() else (cur / target))))
        else:
            cur = nxt
    return Path(os.path.normpath(str(cur)))


def _create_pinned_temp(parent_fd: int, leaf_name: str, mode: int) -> tuple[int, str]:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    for _ in range(16):
        tmp_base = f".{leaf_name}.{secrets.token_hex(8)}"
        try:
            fd = os.open(tmp_base, flags, mode, dir_fd=parent_fd)
            return fd, tmp_base
        except FileExistsError:
            continue
    raise RouteTransactionError(f"could not create staging file for {leaf_name}")


def _write_and_replace_pinned(
    parent_fd: int,
    leaf_name: str,
    data: bytes,
    mode: int,
) -> None:
    fd, tmp_base = _create_pinned_temp(parent_fd, leaf_name, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_base, leaf_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_base, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    os.fsync(parent_fd)


def _check_pinned_ancestor(st: os.stat_result, cur_path: Path, expected_uids: tuple[int, ...]) -> None:
    if st.st_uid in (0, 65534) and bool(st.st_mode & stat.S_ISVTX):
        return
    if st.st_uid not in (0, *expected_uids) or (st.st_mode & 0o022) != 0:
        raise RouteTransactionError(f"unsafe directory ancestor: {cur_path}")


def _open_pinned_dir_step(cur_fd: int, part: str, *, create: bool, mkdir_mode: int) -> int:
    if create:
        try:
            os.mkdir(part, mkdir_mode, dir_fd=cur_fd)
        except FileExistsError:
            pass
    return os.open(
        part,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=cur_fd,
    )


def _validate_pinned_final_dir(
    cur_fd: int,
    directory: Path,
    mode: int | None,
    expected_uids: tuple[int, ...],
) -> None:
    st = os.fstat(cur_fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid not in expected_uids:
        raise RouteTransactionError(f"unsafe directory owner: {directory}")
    if mode is not None:
        os.fchmod(cur_fd, mode)
    elif (st.st_mode & 0o022) != 0:
        raise RouteTransactionError(f"unsafe writable directory: {directory}")


def _open_pinned_dir_fd(
    directory: Path,
    *,
    create: bool,
    mode: int | None,
    expected_uids: tuple[int, ...],
) -> tuple[int, Path]:
    resolved = _resolve_root_owned_ancestors(directory)
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    parts = resolved.parts[1:]
    last_idx = len(parts) - 1
    mkdir_mode = 0o700 if mode is None else mode
    cur_path = Path("/")
    try:
        for idx, part in enumerate(parts):
            cur_path = cur_path / part
            nxt_fd = _open_pinned_dir_step(cur_fd, part, create=create, mkdir_mode=mkdir_mode)
            os.close(cur_fd)
            cur_fd = nxt_fd
            if idx < last_idx:
                _check_pinned_ancestor(os.fstat(cur_fd), cur_path, expected_uids)
        _validate_pinned_final_dir(cur_fd, directory, mode, expected_uids)
        return cur_fd, resolved
    except BaseException:
        os.close(cur_fd)
        raise


def _read_bounded_regular_nofollow(
    path: Path,
    *,
    max_bytes: int = _MAX_SOURCE_BYTES,
    dir_fd: int | None = None,
) -> bytes:
    target = path.name if dir_fd is not None else str(path)
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as exc:
        raise RouteTransactionError(f"cannot open regular file {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise RouteTransactionError(f"invalid or oversized regular file: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RouteTransactionError(f"file exceeded byte limit while reading: {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _ensure_trusted_dir(directory: Path, sandbox_home: Path, mode: int = 0o700) -> None:
    _ensure_outside_sandbox(directory, sandbox_home)
    try:
        dir_fd, resolved = _open_pinned_dir_fd(
            directory, create=True, mode=mode, expected_uids=(os.geteuid(),)
        )
    except OSError as exc:
        raise RouteTransactionError(f"not a trusted directory: {directory} ({exc})") from exc
    os.close(dir_fd)
    _ensure_outside_sandbox(resolved, sandbox_home)


def _atomic_write_file(path: Path, data: bytes, mode: int, sandbox_home: Path) -> None:
    _ensure_outside_sandbox(path, sandbox_home)
    euid = os.geteuid()
    try:
        parent_fd, resolved_parent = _open_pinned_dir_fd(
            path.parent, create=True, mode=None, expected_uids=(0, euid)
        )
    except OSError as exc:
        raise RouteTransactionError(f"unsafe parent directory for {path}: {exc}") from exc
    try:
        _ensure_outside_sandbox(resolved_parent, sandbox_home)
        try:
            st = os.lstat(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            st = None
        if st is not None and (
            stat.S_ISLNK(st.st_mode)
            or not stat.S_ISREG(st.st_mode)
            or st.st_uid != euid
            or st.st_nlink != 1
        ):
            raise RouteTransactionError(f"refusing non-regular or unsafe target file: {path}")
        _write_and_replace_pinned(parent_fd, path.name, data, mode)
    finally:
        os.close(parent_fd)


def render_user_socket_unit() -> str:
    return (
        "[Unit]\n"
        "Description=Private Unix DNS socket for oc-sandbox.internal\n"
        "[Socket]\n"
        f"ListenStream=%t/{OC_DNS_DIR}/{OC_DNS_SOCK}\n"
        "DirectoryMode=0700\n"
        "SocketMode=0600\n"
        "RemoveOnStop=yes\n"
        "[Install]\n"
        "WantedBy=sockets.target\n"
    )


def render_user_service_unit() -> str:
    return (
        "[Unit]\n"
        "Description=Loopback DNS responder for oc-sandbox.internal\n"
        f"Requires={USER_SOCKET_NAME}\n"
        f"After={USER_SOCKET_NAME}\n"
        "[Service]\n"
        "Type=simple\n"
        "Restart=on-failure\n"
        "RestartSec=1\n"
        "MemoryMax=128M\n"
        "TasksMax=64\n"
        "UMask=0077\n"
        "TimeoutStopSec=5\n"
        f"ExecStart={PYTHON_BIN} -IB %h/.local/bin/oc-dns\n"
    )


def _user_unit_targets(home: Path) -> dict[str, Path]:
    unit_dir = home / _DIR_CONFIG / _DIR_SYSTEMD / "user"
    return {
        _KEY_BIN: home / _DIR_LOCAL / _KEY_BIN / _BIN_OC_DNS,
        _KEY_SOCKET: unit_dir / USER_SOCKET_NAME,
        _KEY_SERVICE: unit_dir / USER_SERVICE_NAME,
    }


def _user_receipt_path(home: Path, state_dir: Path | None) -> Path:
    base = (home / _DIR_LOCAL / "share" / OC_DNS_DIR) if state_dir is None else state_dir
    return base / "dns" / USER_RECEIPT_FILENAME


def _load_user_units_receipt(receipt_path: Path, sandbox_home: Path) -> dict[str, set[str]] | None:
    if not (receipt_path.exists() or receipt_path.is_symlink()):
        return None
    _ensure_outside_sandbox(receipt_path, sandbox_home)
    try:
        raw = _read_bounded_regular_nofollow(receipt_path, max_bytes=RECEIPT_LIMIT)
        parsed = unique_json_loads(raw.decode(_ENC_UTF8))
    except (OSError, ValueError) as exc:
        raise RouteTransactionError(f"corrupt user DNS unit receipt JSON: {exc}") from exc
    if not isinstance(parsed, dict) or parsed.get(_KEY_VERSION) != RECEIPT_VERSION:
        raise RouteTransactionError("corrupt or unsupported user DNS unit receipt")
    files = parsed.get(_KEY_FILES)
    if not isinstance(files, dict) or set(files.keys()) != set(USER_UNIT_KEYS):
        raise RouteTransactionError("corrupt user DNS unit receipt files map")
    out: dict[str, set[str]] = {}
    for key in USER_UNIT_KEYS:
        digests = _require_valid_hex_digests(files[key], f"user_units.{key}")
        if not digests:
            raise RouteTransactionError(f"empty owned digest list for user DNS unit: {key}")
        out[key] = digests
    return out


def _save_user_units_receipt(
    receipt_path: Path,
    owned: Mapping[str, set[str]],
    sandbox_home: Path,
) -> None:
    record = {
        _KEY_VERSION: RECEIPT_VERSION,
        _KEY_FILES: {key: sorted(owned[key]) for key in USER_UNIT_KEYS},
    }
    save_receipt(receipt_path, record, sandbox_home)


def install_user_units(
    home: Path,
    sandbox_home: Path,
    script_src: Path,
    *,
    state_dir: Path | None = None,
) -> bool:
    _ensure_outside_sandbox(home, sandbox_home)
    _ensure_outside_sandbox(script_src, sandbox_home)
    script_bytes = _read_bounded_regular_nofollow(script_src)
    targets = _user_unit_targets(home)
    payloads: dict[str, tuple[bytes, int]] = {
        _KEY_BIN: (script_bytes, 0o755),
        _KEY_SOCKET: (render_user_socket_unit().encode(_ENC_UTF8), 0o644),
        _KEY_SERVICE: (render_user_service_unit().encode(_ENC_UTF8), 0o644),
    }
    urec_path = _user_receipt_path(home, state_dir)
    prior = _load_user_units_receipt(urec_path, sandbox_home)
    changed = False
    for key in USER_UNIT_KEYS:
        exists, cur_sha, _ = _check_regular_file_sha(targets[key])
        if exists and (prior is None or cur_sha not in prior[key]):
            raise RouteTransactionError(
                f"refusing to overwrite unowned preexisting user DNS file: {targets[key]}"
            )
        if not exists or cur_sha != sha256_bytes(payloads[key][0]):
            changed = True
    in_flight = {
        key: (set(prior[key]) if prior is not None else set()) | {sha256_bytes(payloads[key][0])}
        for key in USER_UNIT_KEYS
    }
    _save_user_units_receipt(urec_path, in_flight, sandbox_home)
    for key in USER_UNIT_KEYS:
        data, mode = payloads[key]
        _atomic_write_file(targets[key], data, mode, sandbox_home)
    final_owned = {key: {sha256_bytes(payloads[key][0])} for key in USER_UNIT_KEYS}
    _save_user_units_receipt(urec_path, final_owned, sandbox_home)
    return changed


# ---- Unprivileged pre-routing self-check (O_PATH + SO_PASSCRED SCM_CREDENTIALS) ----


def _open_pinned_user_sock(owner_uid: int, run_user_root: Path) -> int:
    rt_dir = run_user_root / str(owner_uid)
    rt_fd = os.open(rt_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        rt_st = os.fstat(rt_fd)
        if rt_st.st_uid != owner_uid or stat.S_IMODE(rt_st.st_mode) != 0o700:
            raise RouteTransactionError(f"unsafe runtime dir: {rt_dir}")
        sub_fd = os.open(
            OC_DNS_DIR,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=rt_fd,
        )
        try:
            sub_st = os.fstat(sub_fd)
            if sub_st.st_uid != owner_uid or stat.S_IMODE(sub_st.st_mode) != 0o700:
                raise RouteTransactionError("unsafe oc-sandbox runtime dir")
            path_fd = os.open(
                OC_DNS_SOCK,
                os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=sub_fd,
            )
        finally:
            os.close(sub_fd)
    finally:
        os.close(rt_fd)
    sock_st = os.fstat(path_fd)
    if (
        not stat.S_ISSOCK(sock_st.st_mode)
        or sock_st.st_uid != owner_uid
        or stat.S_IMODE(sock_st.st_mode) != 0o600
    ):
        os.close(path_fd)
        raise RouteTransactionError("unsafe oc-dns.sock ownership or mode")
    return path_fd


def _extract_cred(ancdata: Sequence[tuple[int, int, bytes]]) -> tuple[int, int, int]:
    for level, ctype, data in ancdata:
        if level == socket.SOL_SOCKET and ctype == socket.SCM_CREDENTIALS:
            return struct.unpack(_SO_PEERCRED_FMT, data[:_SO_PEERCRED_SIZE])
    raise RouteTransactionError("missing SCM_CREDENTIALS on self-check reply")


def _recv_exact_cred(
    sock: socket.socket,
    length: int,
    expected_uid: int,
    expected_pid: int | None = None,
) -> tuple[bytes, int]:
    buf = bytearray()
    seen_pid: int | None = expected_pid
    while len(buf) < length:
        chunk, ancdata, _flags, _addr = sock.recvmsg(length - len(buf), _CMSG_CRED_SPACE)
        if not chunk:
            raise RouteTransactionError("oc-dns closed self-check stream early")
        pid, uid, _gid = _extract_cred(ancdata)
        if uid != expected_uid or (seen_pid is not None and pid != seen_pid):
            raise RouteTransactionError("unexpected SCM_CREDENTIALS on self-check reply")
        seen_pid = pid
        buf.extend(chunk)
    if seen_pid is None:
        raise RouteTransactionError("no SCM_CREDENTIALS observed on self-check reply")
    return bytes(buf), seen_pid


def _pidfd_alive(pidfd: int) -> bool:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    return not bool(poller.poll(0))


def _check_home_ancestor(cur: Path, owner_uid: int, private_owner: bool) -> bool:
    st = os.lstat(cur)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RouteTransactionError(f"unsafe oc-dns ancestor: {cur}")
    mode = stat.S_IMODE(st.st_mode)
    if cur == Path("/tmp") and st.st_uid == 0 and (mode & stat.S_ISVTX):
        return private_owner
    if st.st_uid not in (0, owner_uid):
        raise RouteTransactionError(f"unsafe oc-dns ancestor owner: {cur}")
    if not private_owner and (mode & 0o022) != 0:
        raise RouteTransactionError(f"unsafe oc-dns ancestor permissions: {cur}")
    return private_owner or (st.st_uid == owner_uid and (mode & 0o077) == 0)


def _verify_trusted_oc_dns_script(home: Path, owner_uid: int, sandbox_home: Path) -> Path:
    real_home = _resolve_root_owned_ancestors(home)
    script_path = real_home / _DIR_LOCAL / "bin" / _BIN_OC_DNS
    _ensure_outside_sandbox(script_path, sandbox_home)
    private_owner = False
    anc = Path("/")
    for part in script_path.parts[1:-1]:
        anc = anc / part
        private_owner = _check_home_ancestor(anc, owner_uid, private_owner)
    st = os.lstat(script_path)
    if (
        stat.S_ISLNK(st.st_mode)
        or not stat.S_ISREG(st.st_mode)
        or st.st_uid != owner_uid
        or (st.st_mode & 0o022) != 0
    ):
        raise RouteTransactionError(f"unsafe oc-dns script: {script_path}")
    return real_home


def _verify_selfcheck_exe_inode(pdir: Path, exe_path: Path, expected_uid: int) -> None:
    proc_st = os.stat(pdir / "exe")
    host_st = os.stat(exe_path)
    for label, st in (("process", proc_st), ("host", host_st)):
        if not stat.S_ISREG(st.st_mode) or st.st_uid != expected_uid or (st.st_mode & 0o022) != 0:
            raise RouteTransactionError(f"unsafe self-check {label} python binary: {exe_path}")
    if (proc_st.st_dev, proc_st.st_ino) != (host_st.st_dev, host_st.st_ino):
        raise RouteTransactionError(f"self-check responder exe inode mismatch: {exe_path}")


def _verify_selfcheck_responder_proc(
    sender_pid: int,
    cfg: UserVerifyConfig,
    *,
    pidfd_opener: Callable[[int, int], int] = os.pidfd_open,
) -> None:
    if sender_pid <= 1:
        raise RouteTransactionError(f"invalid oc-dns responder pid: {sender_pid}")
    pidfd = pidfd_opener(sender_pid, 0)
    try:
        pdir = cfg.proc_root / str(sender_pid)
        cgroup = (pdir / "cgroup").read_text(encoding=_ENC_UTF8).strip()
        if f"user@{cfg.owner_uid}.service/" not in cgroup or not cgroup.endswith(f"/{USER_SERVICE_NAME}"):
            raise RouteTransactionError(f"self-check responder cgroup mismatch: {cgroup!r}")
        exe_path = Path(os.readlink(pdir / "exe"))
        if exe_path.parent != Path("/usr/bin") or not exe_path.name.startswith("python3"):
            raise RouteTransactionError(f"untrusted self-check responder exe: {exe_path}")
        _verify_selfcheck_exe_inode(pdir, exe_path, cfg.python_exe_uid)
        real_home = _verify_trusted_oc_dns_script(cfg.home, cfg.owner_uid, cfg.sandbox_home)
        expected_script = real_home / _DIR_LOCAL / "bin" / _BIN_OC_DNS
        raw_cmd = (pdir / "cmdline").read_bytes()
        cmdline = [part.decode(_ENC_UTF8, "surrogateescape") for part in raw_cmd.rstrip(b"\x00").split(b"\x00")]
        if len(cmdline) != 3 or cmdline[0] != PYTHON_BIN or cmdline[1] not in ("-IB", "-I"):
            raise RouteTransactionError(f"self-check responder cmdline mismatch: {cmdline!r}")
        if _resolve_root_owned_ancestors(Path(cmdline[2])) != expected_script:
            raise RouteTransactionError(f"self-check responder cmdline mismatch: {cmdline!r}")
        if cmdline[1] == "-I":
            raise RouteTransactionError(
                f"self-check responder is running with outdated -I flags; "
                f"run 'systemctl --user restart {USER_SERVICE_NAME}' and retry"
            )
        if not _pidfd_alive(pidfd):
            raise RouteTransactionError("self-check responder exited during verification")
    except OSError as exc:
        raise RouteTransactionError(f"failed verifying oc-dns responder: {exc}") from exc
    finally:
        os.close(pidfd)


def _build_selfcheck_query() -> bytes:
    return struct.pack(_HDR_FMT, 0x4242, 0x0000, 1, 0, 0, 0) + encode_qname(DNS_SUFFIX) + struct.pack("!HH", 1, 1)


def verify_user_responder(
    cfg: UserVerifyConfig,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    pidfd_opener: Callable[[int, int], int] = os.pidfd_open,
) -> None:
    active = _run_cmd([SYSTEMCTL_BIN, _SC_USER, _SC_IS_ACTIVE, USER_SOCKET_NAME], runner=runner)
    if active.returncode != 0 or active.stdout.decode(_ENC_ASCII, _ERR_REPLACE).strip() != _SC_ACTIVE:
        raise RouteTransactionError(f"user {USER_SOCKET_NAME} is not active")
    path_fd = _open_pinned_user_sock(cfg.owner_uid, cfg.run_user_root)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(UPSTREAM_TIMEOUT)
        sock.connect(f"/proc/self/fd/{path_fd}")
    except OSError as exc:
        sock.close()
        raise RouteTransactionError(f"failed connecting to {OC_DNS_SOCK}: {exc}") from exc
    finally:
        os.close(path_fd)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        query = _build_selfcheck_query()
        sock.sendall(struct.pack("!H", len(query)) + query)
        hdr, sender_pid = _recv_exact_cred(sock, 2, cfg.owner_uid)
        rlen = struct.unpack("!H", hdr)[0]
        if not (MIN_DNS_PACKET <= rlen <= MAX_DNS_PACKET):
            raise RouteTransactionError(f"invalid self-check reply length: {rlen}")
        body, _ = _recv_exact_cred(sock, rlen, cfg.owner_uid, expected_pid=sender_pid)
        if not body.startswith(b"\x42\x42"):
            raise RouteTransactionError("self-check reply txid mismatch")
        _verify_selfcheck_responder_proc(sender_pid, cfg, pidfd_opener=pidfd_opener)
    except OSError as exc:
        raise RouteTransactionError(f"self-check exchange failed: {exc}") from exc
    finally:
        sock.close()


# ---- Privileged artifact rendering & two-phase write-ahead transaction ----


def render_nm_conf() -> bytes:
    return (
        "# managed-by: oc-sandbox-dns\n"
        "[keyfile]\n"
        f"unmanaged-devices=interface-name:{LINK_NAME}\n"
    ).encode(_ENC_UTF8)


def render_system_unit(
    owner_uid: int,
    *,
    bind_addr: str = DEFAULT_BIND_HOST,
    bind_port: int = DEFAULT_BIND_PORT,
    helper_path: Path = HELPER_INSTALL_PATH,
) -> bytes:
    sock_path = RUN_USER_ROOT / str(owner_uid) / OC_DNS_DIR / OC_DNS_SOCK
    return (
        "# managed-by: oc-sandbox-dns\n"
        "[Unit]\n"
        f"Description=Split-DNS routing link and loopback relay for {DNS_SUFFIX}\n"
        f"BindsTo=systemd-resolved.service user@{owner_uid}.service\n"
        f"PartOf=systemd-resolved.service user@{owner_uid}.service\n"
        f"After=systemd-resolved.service user@{owner_uid}.service\n"
        "\n"
        "[Service]\n"
        "Type=notify\n"
        "NotifyAccess=all\n"
        "FileDescriptorStoreMax=2\n"
        "FileDescriptorStorePreserve=yes\n"
        "TimeoutStartSec=15\n"
        "TimeoutStopSec=15\n"
        f"ExecStart={PYTHON_BIN} -IB {helper_path} run --owner-uid {owner_uid} "
        f"--bind-addr {bind_addr} --bind-port {bind_port} --upstream-sock {sock_path}\n"
        f"ExecStopPost={PYTHON_BIN} -IB {helper_path} cleanup --release-fdstore\n"
        "Restart=no\n"
        "\n"
        "[Install]\n"
        f"WantedBy=user@{owner_uid}.service\n"
    ).encode(_ENC_UTF8)


def _allowed_artifact_paths(route_paths: RoutePaths) -> dict[str, str]:
    return {
        _KEY_NM_CONF: str(route_paths.nm_conf_dir / NM_CONF_FILENAME),
        _KEY_HELPER: str(route_paths.helper_path),
        _KEY_UNIT: str(route_paths.unit_path),
    }


def _require_allowed_target_path(path_str: Any, allowed_paths: set[str], label: str) -> Path:
    if not isinstance(path_str, str) or not path_str.startswith("/") or ".." in Path(path_str).parts:
        raise RouteTransactionError(f"refusing invalid route target path for {label}: {path_str!r}")
    if path_str not in allowed_paths:
        raise RouteTransactionError(f"refusing disallowed route target path for {label}: {path_str}")
    return Path(path_str)


def _require_valid_hex_digests(digests: Any, label: str) -> set[str]:
    if not isinstance(digests, (list, tuple, set)):
        raise RouteTransactionError(f"corrupt digest list for {label}")
    out: set[str] = set()
    for item in digests:
        if not isinstance(item, str) or not _SHA256_HEX_RE.fullmatch(item):
            raise RouteTransactionError(f"invalid SHA-256 hex digest for {label}: {item!r}")
        out.add(item)
    return out


def _check_regular_file_sha(path: Path) -> tuple[bool, str | None, bytes | None]:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False, None, None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RouteTransactionError(f"refusing non-regular or symlinked file: {path}")
    data = _read_bounded_regular_nofollow(path)
    return True, sha256_bytes(data), data


def _validate_artifact_entry(
    entry: Any,
    key: str,
    *,
    allow_existed_before: bool,
    allowed_paths: Mapping[str, str],
) -> None:
    if not isinstance(entry, dict):
        raise RouteTransactionError(f"corrupt receipt artifact entry: {key}")
    path = entry.get(_KEY_PATH)
    digest = entry.get(_KEY_SHA256)
    flag_key = _KEY_EXISTED_BEFORE if allow_existed_before else _KEY_EXISTED
    existed_flag = entry.get(flag_key)
    if not isinstance(existed_flag, bool):
        raise RouteTransactionError(f"corrupt receipt boolean for {key}")
    if key == _KEY_NM_CONF and path is None and digest is None:
        return
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or ".." in Path(path).parts
        or path != allowed_paths[key]
        or not isinstance(digest, str)
        or not _SHA256_HEX_RE.fullmatch(digest)
    ):
        raise RouteTransactionError(f"corrupt receipt path/hash for {key}")


def _validate_artifact_map(
    mapping: Any,
    label: str,
    *,
    allow_existed_before: bool,
    allowed_paths: Mapping[str, str],
) -> None:
    if not isinstance(mapping, dict) or set(mapping.keys()) != set(ARTIFACT_KEYS):
        raise RouteTransactionError(f"corrupt receipt {label}")
    for key in ARTIFACT_KEYS:
        _validate_artifact_entry(
            mapping[key],
            key,
            allow_existed_before=allow_existed_before,
            allowed_paths=allowed_paths,
        )


def _validate_receipt_schema(data: Any, *, route_paths: RoutePaths = RoutePaths()) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get(_KEY_VERSION) != RECEIPT_VERSION:
        raise RouteTransactionError("corrupt or unsupported DNS route receipt")
    allowed_paths = _allowed_artifact_paths(route_paths)
    state = data.get(_KEY_STATE)
    if state == _STATE_INSTALLED:
        _validate_artifact_map(
            data.get(_KEY_ARTIFACTS),
            _KEY_ARTIFACTS,
            allow_existed_before=False,
            allowed_paths=allowed_paths,
        )
        return data
    if state != _STATE_PENDING:
        raise RouteTransactionError(f"unknown DNS route receipt state: {state!r}")
    if data.get(_KEY_OPERATION) not in (_OP_INSTALL, _OP_UPDATE):
        raise RouteTransactionError("corrupt pending receipt operation")
    prev = data.get(_KEY_PREV_ARTIFACTS)
    if prev is not None:
        _validate_artifact_map(
            prev,
            _KEY_PREV_ARTIFACTS,
            allow_existed_before=False,
            allowed_paths=allowed_paths,
        )
    _validate_artifact_map(
        data.get(_KEY_INTENDED_ARTIFACTS),
        _KEY_INTENDED_ARTIFACTS,
        allow_existed_before=True,
        allowed_paths=allowed_paths,
    )
    retained = data.get(_KEY_RETAINED_HASHES)
    if not isinstance(retained, dict):
        raise RouteTransactionError("corrupt pending retained_hashes")
    for key, values in retained.items():
        if key not in ARTIFACT_KEYS:
            raise RouteTransactionError(f"unknown retained_hashes key: {key!r}")
        _require_valid_hex_digests(values, f"retained_hashes.{key}")
    return data


def load_receipt(
    receipt_path: Path,
    sandbox_home: Path,
    *,
    route_paths: RoutePaths = RoutePaths(),
) -> dict[str, Any] | None:
    _ensure_outside_sandbox(receipt_path, sandbox_home)
    try:
        st = os.lstat(receipt_path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > RECEIPT_LIMIT:
        raise RouteTransactionError(f"invalid DNS route receipt file: {receipt_path}")
    try:
        raw = _read_bounded_regular_nofollow(receipt_path, max_bytes=RECEIPT_LIMIT)
        parsed = unique_json_loads(raw.decode(_ENC_UTF8))
    except (OSError, ValueError) as exc:
        raise RouteTransactionError(f"corrupt DNS route receipt JSON: {exc}") from exc
    return _validate_receipt_schema(parsed, route_paths=route_paths)


def save_receipt(receipt_path: Path, receipt: dict[str, Any], sandbox_home: Path) -> None:
    _ensure_trusted_dir(receipt_path.parent, sandbox_home, mode=0o700)
    raw = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode(_ENC_UTF8)
    _atomic_write_file(receipt_path, raw, 0o600, sandbox_home)


def owned_hashes_for_key(receipt: dict[str, Any], key: str) -> set[str]:
    hashes: set[str] = set()
    if receipt[_KEY_STATE] == _STATE_INSTALLED:
        digest = receipt[_KEY_ARTIFACTS][key][_KEY_SHA256]
        if isinstance(digest, str):
            hashes.add(digest)
        return hashes
    prev = receipt[_KEY_PREV_ARTIFACTS]
    if prev is not None and isinstance(prev[key][_KEY_SHA256], str):
        hashes.add(prev[key][_KEY_SHA256])
    intended = receipt[_KEY_INTENDED_ARTIFACTS][key][_KEY_SHA256]
    if isinstance(intended, str):
        hashes.add(intended)
    for item in receipt[_KEY_RETAINED_HASHES].get(key, ()):
        if isinstance(item, str):
            hashes.add(item)
    return hashes


def compute_intended_artifacts(
    owner_uid: int,
    helper_bytes: bytes,
    *,
    bind_addr: str = DEFAULT_BIND_HOST,
    bind_port: int = DEFAULT_BIND_PORT,
    route_paths: RoutePaths = RoutePaths(),
) -> tuple[dict[str, dict[str, Any]], dict[str, bytes]]:
    unit_bytes = render_system_unit(
        owner_uid,
        bind_addr=bind_addr,
        bind_port=bind_port,
        helper_path=route_paths.helper_path,
    )
    byte_map: dict[str, bytes] = {
        _KEY_HELPER: helper_bytes,
        _KEY_UNIT: unit_bytes,
    }
    intended: dict[str, dict[str, Any]] = {}
    if route_paths.nm_conf_dir.is_dir():
        nm_bytes = render_nm_conf()
        nm_path = route_paths.nm_conf_dir / NM_CONF_FILENAME
        byte_map[_KEY_NM_CONF] = nm_bytes
        intended[_KEY_NM_CONF] = {
            _KEY_PATH: str(nm_path),
            _KEY_SHA256: sha256_bytes(nm_bytes),
            _KEY_EXISTED_BEFORE: nm_path.exists() or nm_path.is_symlink(),
        }
    else:
        intended[_KEY_NM_CONF] = {
            _KEY_PATH: None,
            _KEY_SHA256: None,
            _KEY_EXISTED_BEFORE: False,
        }
    intended[_KEY_HELPER] = {
        _KEY_PATH: str(route_paths.helper_path),
        _KEY_SHA256: sha256_bytes(helper_bytes),
        _KEY_EXISTED_BEFORE: route_paths.helper_path.exists() or route_paths.helper_path.is_symlink(),
    }
    intended[_KEY_UNIT] = {
        _KEY_PATH: str(route_paths.unit_path),
        _KEY_SHA256: sha256_bytes(unit_bytes),
        _KEY_EXISTED_BEFORE: route_paths.unit_path.exists() or route_paths.unit_path.is_symlink(),
    }
    return intended, byte_map


def _inspect_link_absent(runner: Callable[..., subprocess.CompletedProcess[bytes]]) -> bool:
    res = _run_cmd([IP_BIN, "-j", "-d", "link", "show", "dev", LINK_NAME], runner=runner)
    if res.returncode == 0:
        return False
    err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).lower()
    if "does not exist" in err or "cannot find device" in err:
        return True
    raise RouteTransactionError(f"cannot inspect {LINK_NAME}: {err.strip()}")


def _get_fdstore_count(runner: Callable[..., subprocess.CompletedProcess[bytes]]) -> int:
    res = _run_cmd(
        [SYSTEMCTL_BIN, "show", "-p", "NFileDescriptorStore", "--value", UNIT_NAME],
        runner=runner,
    )
    if res.returncode != 0:
        err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
        raise RouteTransactionError(f"cannot inspect {UNIT_NAME} NFileDescriptorStore (rc={res.returncode}): {err}")
    raw = res.stdout.decode(_ENC_ASCII, _ERR_REPLACE).strip()
    if not _ASCII_DIGITS_RE.fullmatch(raw):
        raise RouteTransactionError(f"malformed {UNIT_NAME} NFileDescriptorStore output: {raw!r}")
    return int(raw)


def _verify_live_route_stage4(
    bind_addr: str,
    bind_port: int,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> bool:
    act = _run_cmd([SYSTEMCTL_BIN, _SC_IS_ACTIVE, UNIT_NAME], runner=runner)
    if act.returncode != 0 or act.stdout.decode(_ENC_ASCII, _ERR_REPLACE).strip() != _SC_ACTIVE:
        return False
    try:
        fdstore_count = _get_fdstore_count(runner)
    except RouteTransactionError:
        return False
    if fdstore_count != 2:
        return False
    link_res = _run_cmd([IP_BIN, "-j", "-d", "link", "show", "dev", LINK_NAME], runner=runner)
    if link_res.returncode != 0:
        return False
    try:
        parsed = json.loads(link_res.stdout.decode(_ENC_UTF8))
    except ValueError:
        return False
    if not isinstance(parsed, list) or len(parsed) != 1 or not isinstance(parsed[0], dict):
        return False
    info = parsed[0].get("linkinfo")
    if (
        parsed[0].get("ifname") != LINK_NAME
        or not isinstance(info, dict)
        or info.get("info_kind") != "dummy"
        or parsed[0].get("ifalias") != LINK_ALIAS
    ):
        return False
    rstat = _run_cmd([RESOLVECTL_BIN, "status", LINK_NAME], runner=runner)
    out = rstat.stdout.decode(_ENC_UTF8, _ERR_REPLACE)
    target_dns = f"{bind_addr}:{bind_port}"
    return (
        rstat.returncode == 0
        and "Default Route: no" in out
        and DNS_DOMAIN in out
        and target_dns in out
    )


def _snapshot_one_backup(
    key: str,
    entry: dict[str, Any],
    backup_dir: Path,
    sandbox_home: Path,
) -> None:
    raw_path = entry[_KEY_PATH]
    if raw_path is None:
        return
    exists, digest, data = _check_regular_file_sha(Path(raw_path))
    if not entry[_KEY_EXISTED]:
        if exists:
            raise RouteTransactionError(f"refusing update: unexpected file exists at {raw_path}")
        return
    if not exists or digest != entry[_KEY_SHA256] or data is None:
        raise RouteTransactionError(
            f"refusing update: existing {key} at {raw_path} does not match receipt SHA-256"
        )
    bpath = backup_dir / key
    _atomic_write_file(bpath, data, 0o600, sandbox_home)
    if sha256_bytes(bpath.read_bytes()) != entry[_KEY_SHA256]:
        raise RouteTransactionError(f"backup SHA-256 verification failed for {key}")


def _snapshot_prior_backups(
    prev_artifacts: dict[str, dict[str, Any]],
    backup_dir: Path,
    sandbox_home: Path,
) -> None:
    _ensure_trusted_dir(backup_dir, sandbox_home, mode=0o700)
    for key in ARTIFACT_KEYS:
        _snapshot_one_backup(key, prev_artifacts[key], backup_dir, sandbox_home)


def _paths_for_key(
    key: str,
    sources: Sequence[dict[str, dict[str, Any]] | None],
) -> set[str]:
    paths: set[str] = set()
    for src in sources:
        if src is not None and isinstance(src[key][_KEY_PATH], str):
            paths.add(src[key][_KEY_PATH])
    return paths


def _verify_resume_disk_state(
    existing: dict[str, Any],
    intended: dict[str, dict[str, Any]],
) -> dict[str, list[str]]:
    retained: dict[str, list[str]] = {
        key: list(existing[_KEY_RETAINED_HASHES].get(key, ())) for key in ARTIFACT_KEYS
    }
    sources = (existing[_KEY_PREV_ARTIFACTS], existing[_KEY_INTENDED_ARTIFACTS], intended)
    for key in ARTIFACT_KEYS:
        prior_hash = existing[_KEY_INTENDED_ARTIFACTS][key][_KEY_SHA256]
        if isinstance(prior_hash, str) and prior_hash not in retained[key]:
            retained[key].append(prior_hash)
        allowed = owned_hashes_for_key(existing, key)
        for path_str in _paths_for_key(key, sources):
            exists, digest, _ = _check_regular_file_sha(Path(path_str))
            if exists and digest not in allowed:
                raise RouteTransactionError(
                    f"refusing resume: {path_str} was modified externally (unrecognized SHA-256)"
                )
    return retained


def _build_pending_record(
    operation: str,
    owner_uid: int,
    options: RouteOptions,
    prev: dict[str, dict[str, Any]] | None,
    intended: dict[str, dict[str, Any]],
    retained: dict[str, list[str]],
    *,
    prev_bind: tuple[str, int] | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        _KEY_VERSION: RECEIPT_VERSION,
        _KEY_STATE: _STATE_PENDING,
        _KEY_OPERATION: operation,
        _KEY_OWNER_UID: owner_uid,
        _KEY_BIND_ADDR: options.bind_addr,
        _KEY_BIND_PORT: options.bind_port,
        _KEY_LINK_NAME: LINK_NAME,
        _KEY_LINK_ALIAS: LINK_ALIAS,
        _KEY_PREV_ARTIFACTS: prev,
        _KEY_INTENDED_ARTIFACTS: intended,
        _KEY_RETAINED_HASHES: retained,
    }
    if prev_bind is not None:
        record[_KEY_PREV_BIND_ADDR] = prev_bind[0]
        record[_KEY_PREV_BIND_PORT] = prev_bind[1]
    return record


def _check_fresh_targets_absent(
    intended: dict[str, dict[str, Any]],
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> None:
    for key in ARTIFACT_KEYS:
        path_str = intended[key][_KEY_PATH]
        if path_str is not None and (Path(path_str).exists() or Path(path_str).is_symlink()):
            raise RouteTransactionError(f"refusing fresh install over existing {path_str}")
    if not _inspect_link_absent(runner):
        raise RouteTransactionError(f"refusing fresh install while {LINK_NAME} already exists")


def _normalize_resumed_intended(
    prev: dict[str, dict[str, Any]] | None,
    intended: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    normalized: dict[str, dict[str, Any]] = {}
    for key in ARTIFACT_KEYS:
        entry = dict(intended[key])
        if prev is None:
            entry[_KEY_EXISTED_BEFORE] = False
        else:
            entry[_KEY_EXISTED_BEFORE] = bool(prev[key][_KEY_EXISTED])
        normalized[key] = entry
    return normalized


def _check_new_update_targets(
    prev: dict[str, dict[str, Any]],
    intended: dict[str, dict[str, Any]],
) -> None:
    for key in ARTIFACT_KEYS:
        if prev[key][_KEY_PATH] is None and _path_present(intended[key][_KEY_PATH]):
            raise RouteTransactionError(f"refusing update over untracked {intended[key][_KEY_PATH]}")


def _extract_prev_bind(existing: dict[str, Any]) -> tuple[str, int] | None:
    if existing[_KEY_STATE] == _STATE_INSTALLED:
        addr = existing.get(_KEY_BIND_ADDR)
        port = existing.get(_KEY_BIND_PORT)
        if isinstance(addr, str) and isinstance(port, int) and not isinstance(port, bool):
            return addr, port
        return None
    addr = existing.get(_KEY_PREV_BIND_ADDR)
    port = existing.get(_KEY_PREV_BIND_PORT)
    if isinstance(addr, str) and isinstance(port, int) and not isinstance(port, bool):
        return addr, port
    return None


def prepare_pending_transaction(
    receipt_path: Path,
    backup_dir: Path,
    intended: dict[str, dict[str, Any]],
    owner_uid: int,
    sandbox_home: Path,
    *,
    options: RouteOptions = RouteOptions(),
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> dict[str, Any]:
    existing = load_receipt(receipt_path, sandbox_home, route_paths=options.route_paths)
    empty_retained = {key: [] for key in ARTIFACT_KEYS}
    if existing is None:
        _check_fresh_targets_absent(intended, runner)
        pending = _build_pending_record(_OP_INSTALL, owner_uid, options, None, intended, empty_retained)
    elif existing[_KEY_STATE] == _STATE_INSTALLED:
        prev = existing[_KEY_ARTIFACTS]
        _snapshot_prior_backups(prev, backup_dir, sandbox_home)
        _check_new_update_targets(prev, intended)
        pending = _build_pending_record(
            _OP_UPDATE,
            owner_uid,
            options,
            prev,
            intended,
            empty_retained,
            prev_bind=_extract_prev_bind(existing),
        )
    else:
        retained = _verify_resume_disk_state(existing, intended)
        norm_intended = _normalize_resumed_intended(existing[_KEY_PREV_ARTIFACTS], intended)
        pending = _build_pending_record(
            existing[_KEY_OPERATION],
            owner_uid,
            options,
            existing[_KEY_PREV_ARTIFACTS],
            norm_intended,
            retained,
            prev_bind=_extract_prev_bind(existing),
        )
    save_receipt(receipt_path, pending, sandbox_home)
    return pending


def _load_verified_backups(
    prev_artifacts: dict[str, dict[str, Any]] | None,
    backup_dir: Path,
) -> dict[str, str]:
    if prev_artifacts is None:
        return {}
    out: dict[str, str] = {}
    for key in ARTIFACT_KEYS:
        entry = prev_artifacts[key]
        if not entry[_KEY_EXISTED] or entry[_KEY_PATH] is None:
            continue
        bpath = backup_dir / key
        if not bpath.is_file() or bpath.is_symlink():
            continue
        data = _read_bounded_regular_nofollow(bpath)
        if sha256_bytes(data) == entry[_KEY_SHA256]:
            out[key] = base64.b64encode(data).decode(_ENC_ASCII)
    return out


def _priv_atomic_write(
    path: Path,
    data: bytes,
    mode: int,
    allowed_hashes: set[str],
    *,
    allowed_paths: set[str] | None = None,
) -> None:
    if allowed_paths is not None:
        _require_allowed_target_path(str(path), allowed_paths, "write")
    try:
        parent_fd, _resolved_parent = _open_pinned_dir_fd(
            path.parent, create=False, mode=None, expected_uids=(0, os.geteuid())
        )
    except OSError as exc:
        raise RouteTransactionError(f"unsafe privileged parent directory for {path}: {exc}") from exc
    try:
        try:
            st = os.lstat(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise RouteTransactionError(f"refusing non-regular target: {path}")
            existing_bytes = _read_bounded_regular_nofollow(path, dir_fd=parent_fd)
            if sha256_bytes(existing_bytes) not in allowed_hashes:
                raise RouteTransactionError(f"refusing to overwrite unowned file: {path}")
        _write_and_replace_pinned(parent_fd, path.name, data, mode)
    finally:
        os.close(parent_fd)


def _priv_remove_owned(
    path: Path,
    allowed_hashes: set[str],
    *,
    allowed_paths: set[str] | None = None,
) -> None:
    if allowed_paths is not None:
        _require_allowed_target_path(str(path), allowed_paths, "remove")
    try:
        parent_fd, _resolved_parent = _open_pinned_dir_fd(
            path.parent, create=False, mode=None, expected_uids=(0, os.geteuid())
        )
    except FileNotFoundError:
        return
    except OSError as exc:
        raise RouteTransactionError(f"unsafe privileged parent directory for {path}: {exc}") from exc
    try:
        try:
            st = os.lstat(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise RouteTransactionError(f"refusing to remove non-regular file: {path}")
        existing_bytes = _read_bounded_regular_nofollow(path, dir_fd=parent_fd)
        if sha256_bytes(existing_bytes) not in allowed_hashes:
            raise RouteTransactionError(f"refusing to remove externally modified file: {path}")
        os.unlink(path.name, dir_fd=parent_fd)
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


_BUS_WORD_RE = re.compile(r"(?:^|\s)d?bus(?=$|[\s:,.;])")


def _is_bus_error(err: str) -> bool:
    low = err.lower()
    return (
        "failed to connect to" in low
        or "system has not been booted" in low
        or "transport" in low
        or "org.freedesktop.dbus" in low
        or "dbus-" in low
        or bool(_BUS_WORD_RE.search(low))
    )


def _is_absent_unit_error(err: str, unit: str) -> bool:
    if not err or "\n" in err or _is_bus_error(err):
        return False
    low = err.strip().lower()
    u = unit.lower()
    exact_prefixes = (
        f"unit {u} not loaded",
        f"unit {u} could not be found",
        f"unit {u} not found",
        f"unit {u} does not exist",
        f"unit file {u} does not exist",
        f"failed to stop {u}: unit {u} not loaded",
        f"failed to disable unit: unit {u} does not exist",
        f"failed to disable unit: unit file {u} does not exist",
        f"failed to get unit file state for {u}: no such file or directory",
    )
    return any(low in (p, p + ".") for p in exact_prefixes)


def _systemctl_cleanup(
    args: Sequence[str],
    *,
    allow_absent: bool,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    unit: str | None = None,
) -> None:
    res = _run_cmd([SYSTEMCTL_BIN, *args], runner=runner)
    if res.returncode == 0:
        return
    err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
    if allow_absent and unit is not None and _is_absent_unit_error(err, unit):
        return
    raise RouteTransactionError(f"systemctl {' '.join(args)} failed (rc={res.returncode}): {err}")


def _verify_unit_disabled_or_absent(
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    *,
    unit: str = UNIT_NAME,
    user: bool = False,
) -> None:
    cmd = [SYSTEMCTL_BIN, _SC_USER, "is-enabled", unit] if user else [SYSTEMCTL_BIN, "is-enabled", unit]
    res = _run_cmd(cmd, runner=runner)
    state = res.stdout.decode(_ENC_ASCII, _ERR_REPLACE).strip()
    err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
    if _is_bus_error(err):
        raise RouteTransactionError(f"cannot verify {unit} disabled state (rc={res.returncode}): {err}")
    if res.returncode == 0:
        raise RouteTransactionError(f"{unit} is still enabled after teardown ({state})")
    if not err and ((res.returncode == 1 and state in ("disabled", "masked")) or (res.returncode == 4 and state == _SC_NOT_FOUND)):
        return
    if res.returncode in (1, 4) and not state and _is_absent_unit_error(err, unit):
        return
    raise RouteTransactionError(
        f"cannot verify {unit} disabled state (rc={res.returncode}): {err or state}"
    )


def _is_inactive_or_absent_result(
    res: subprocess.CompletedProcess[bytes],
    state: str,
    err: str,
    unit: str,
) -> bool:
    if not err and (
        (res.returncode == 3 and state in (_SC_INACTIVE, "failed"))
        or (res.returncode == 4 and state in (_SC_INACTIVE, "unknown", _SC_NOT_FOUND))
    ):
        return True
    return res.returncode in (3, 4) and not state and _is_absent_unit_error(err, unit)


def _verify_unit_inactive_or_absent(
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    *,
    unit: str,
    user: bool = False,
) -> None:
    cmd = [SYSTEMCTL_BIN, _SC_USER, _SC_IS_ACTIVE, unit] if user else [SYSTEMCTL_BIN, _SC_IS_ACTIVE, unit]
    res = _run_cmd(cmd, runner=runner)
    state = res.stdout.decode(_ENC_ASCII, _ERR_REPLACE).strip()
    err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
    if _is_bus_error(err):
        raise RouteTransactionError(f"cannot verify {unit} inactive state (rc={res.returncode}): {err}")
    if _is_inactive_or_absent_result(res, state, err, unit):
        return
    raise RouteTransactionError(
        f"cannot verify {unit} inactive state (rc={res.returncode}): {err or state}"
    )


def _priv_reload_nm_if_active(runner: Callable[..., subprocess.CompletedProcess[bytes]]) -> None:
    nm_unit = "NetworkManager.service"
    act = _run_cmd([SYSTEMCTL_BIN, _SC_IS_ACTIVE, nm_unit], runner=runner)
    state = act.stdout.decode(_ENC_ASCII, _ERR_REPLACE).strip()
    err = act.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
    if _is_bus_error(err):
        raise RouteTransactionError(f"cannot inspect {nm_unit} state (rc={act.returncode}): {err}")
    if act.returncode == 0 and state == _SC_ACTIVE and not err:
        _systemctl_cleanup(["reload", nm_unit], allow_absent=False, runner=runner)
        return
    if _is_inactive_or_absent_result(act, state, err, nm_unit):
        return
    raise RouteTransactionError(f"cannot inspect {nm_unit} state (rc={act.returncode}): {err or state}")


def _priv_stop_and_clear_fdstore(
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    *,
    clear_fdstore: bool,
) -> None:
    _systemctl_cleanup(["stop", UNIT_NAME], allow_absent=True, runner=runner, unit=UNIT_NAME)
    _verify_unit_inactive_or_absent(runner, unit=UNIT_NAME)
    if not _inspect_link_absent(runner):
        raise RouteTransactionError(f"{LINK_NAME} still present after stopping {UNIT_NAME}")
    if clear_fdstore and _get_fdstore_count(runner) > 0:
        clean = _run_cmd([SYSTEMCTL_BIN, "clean", "--what=fdstore", UNIT_NAME], runner=runner)
        if clean.returncode != 0 or _get_fdstore_count(runner) != 0:
            raise RouteTransactionError("failed to release fdstore after verified link absence")


def _priv_restore_one_artifact(
    key: str,
    p_entry: dict[str, Any],
    i_entry: dict[str, Any],
    allowed: set[str],
    backups: Mapping[str, Any],
    *,
    allowed_paths: set[str],
) -> None:
    mode = 0o755 if key == _KEY_HELPER else 0o644
    if p_entry[_KEY_EXISTED] and p_entry[_KEY_PATH] is not None:
        b64 = backups.get(key)
        if not isinstance(b64, str):
            raise RouteTransactionError(f"missing backup bytes for rollback of {key}")
        raw = base64.b64decode(b64)
        if sha256_bytes(raw) != p_entry[_KEY_SHA256]:
            raise RouteTransactionError(f"backup digest mismatch during rollback of {key}")
        _priv_atomic_write(Path(p_entry[_KEY_PATH]), raw, mode, allowed, allowed_paths=allowed_paths)
        return
    if i_entry[_KEY_PATH] is not None:
        _priv_remove_owned(Path(i_entry[_KEY_PATH]), allowed, allowed_paths=allowed_paths)


def _priv_rollback_apply(
    payload: dict[str, Any],
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    *,
    route_paths: RoutePaths = RoutePaths(),
) -> None:
    allowed_map = _allowed_artifact_paths(route_paths)
    prev = payload[_KEY_PREV_ARTIFACTS]
    intended = payload[_KEY_INTENDED_ARTIFACTS]
    owned_map = {k: _require_valid_hex_digests(v, f"rollback.{k}") for k, v in payload[_KEY_OWNED_HASHES].items()}
    backups = payload["backups_b64"]
    if prev is None:
        _priv_stop_and_clear_fdstore(runner, clear_fdstore=True)
        _systemctl_cleanup([_SC_DISABLE, _SC_QUIET, UNIT_NAME], allow_absent=True, runner=runner, unit=UNIT_NAME)
        for key in ARTIFACT_KEYS:
            path_str = intended[key][_KEY_PATH]
            if path_str is not None:
                _priv_remove_owned(Path(path_str), owned_map[key], allowed_paths={allowed_map[key]})
        _systemctl_cleanup([_SC_DAEMON_RELOAD], allow_absent=False, runner=runner)
        _priv_reload_nm_if_active(runner)
        return
    _priv_stop_and_clear_fdstore(runner, clear_fdstore=bool(payload.get(_KEY_BIND_CHANGED)))
    for key in ARTIFACT_KEYS:
        _priv_restore_one_artifact(
            key,
            prev[key],
            intended[key],
            owned_map[key],
            backups,
            allowed_paths={allowed_map[key]},
        )
    _systemctl_cleanup([_SC_DAEMON_RELOAD], allow_absent=False, runner=runner)
    _priv_reload_nm_if_active(runner)
    _systemctl_cleanup(["enable", _SC_QUIET, _SC_NOW, UNIT_NAME], allow_absent=False, runner=runner)


def _validate_apply_payload(
    payload: Any,
    route_paths: RoutePaths,
) -> tuple[dict[str, str], dict[str, Any], dict[str, Any] | None, dict[str, set[str]]]:
    if not isinstance(payload, dict):
        raise RouteTransactionError("corrupt privileged apply payload")
    allowed_map = _allowed_artifact_paths(route_paths)
    intended = payload.get(_KEY_INTENDED_ARTIFACTS)
    _validate_artifact_map(intended, _KEY_INTENDED_ARTIFACTS, allow_existed_before=True, allowed_paths=allowed_map)
    prev = payload.get(_KEY_PREV_ARTIFACTS)
    if prev is not None:
        _validate_artifact_map(prev, _KEY_PREV_ARTIFACTS, allow_existed_before=False, allowed_paths=allowed_map)
    raw_owned = payload.get(_KEY_OWNED_HASHES)
    if not isinstance(raw_owned, dict) or set(raw_owned.keys()) != set(ARTIFACT_KEYS):
        raise RouteTransactionError("corrupt privileged owned_hashes")
    owned_map = {k: _require_valid_hex_digests(raw_owned[k], f"apply.{k}") for k in ARTIFACT_KEYS}
    return allowed_map, intended, prev, owned_map


def _decode_verified_target(targets_b64: Any, intended: dict[str, Any], key: str) -> bytes:
    if not isinstance(targets_b64, dict) or not isinstance(targets_b64.get(key), str):
        raise RouteTransactionError(f"missing target bytes for {key}")
    raw = base64.b64decode(targets_b64[key])
    if sha256_bytes(raw) != intended[key][_KEY_SHA256]:
        raise RouteTransactionError(f"target digest mismatch for {key}")
    return raw


def privileged_apply_payload(
    payload: dict[str, Any],
    *,
    route_paths: RoutePaths = RoutePaths(),
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> None:
    allowed_map, intended, prev, owned_map = _validate_apply_payload(payload, route_paths)
    targets_b64 = payload.get("targets_b64")
    bind_addr = payload[_KEY_BIND_ADDR]
    bind_port = int(payload[_KEY_BIND_PORT])
    try:
        if intended[_KEY_NM_CONF][_KEY_PATH] is not None:
            nm_bytes = _decode_verified_target(targets_b64, intended, _KEY_NM_CONF)
            _priv_atomic_write(
                Path(intended[_KEY_NM_CONF][_KEY_PATH]),
                nm_bytes,
                0o644,
                owned_map[_KEY_NM_CONF],
                allowed_paths={allowed_map[_KEY_NM_CONF]},
            )
            _priv_reload_nm_if_active(runner)
        helper_bytes = _decode_verified_target(targets_b64, intended, _KEY_HELPER)
        unit_bytes = _decode_verified_target(targets_b64, intended, _KEY_UNIT)
        _priv_atomic_write(
            Path(intended[_KEY_HELPER][_KEY_PATH]),
            helper_bytes,
            0o755,
            owned_map[_KEY_HELPER],
            allowed_paths={allowed_map[_KEY_HELPER]},
        )
        _priv_atomic_write(
            Path(intended[_KEY_UNIT][_KEY_PATH]),
            unit_bytes,
            0o644,
            owned_map[_KEY_UNIT],
            allowed_paths={allowed_map[_KEY_UNIT]},
        )
        dr = _run_cmd([SYSTEMCTL_BIN, _SC_DAEMON_RELOAD], runner=runner)
        if dr.returncode != 0:
            raise RouteTransactionError("systemctl daemon-reload failed")
        if prev is not None:
            _priv_stop_and_clear_fdstore(runner, clear_fdstore=bool(payload.get(_KEY_BIND_CHANGED)))
        en = _run_cmd([SYSTEMCTL_BIN, "enable", _SC_QUIET, _SC_NOW, UNIT_NAME], runner=runner)
        if en.returncode != 0:
            raise RouteTransactionError(f"systemctl enable --now {UNIT_NAME} failed")
        if not _verify_live_route_stage4(bind_addr, bind_port, runner=runner):
            raise RouteTransactionError("Stage 4 verification failed for split-DNS route")
    except Exception as exc:
        try:
            _priv_rollback_apply(payload, runner, route_paths=route_paths)
        except Exception:
            pass
        if isinstance(exc, RouteTransactionError):
            raise
        raise RouteTransactionError(f"privileged DNS apply failed: {exc}") from exc


def privileged_teardown_payload(
    payload: dict[str, Any],
    *,
    route_paths: RoutePaths = RoutePaths(),
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> None:
    if not isinstance(payload, dict) or not isinstance(payload.get(_KEY_REMOVALS), list):
        raise RouteTransactionError("corrupt privileged teardown payload")
    allowed_set = set(_allowed_artifact_paths(route_paths).values())
    validated: list[tuple[Path, set[str]]] = []
    for item in payload[_KEY_REMOVALS]:
        if not isinstance(item, dict):
            raise RouteTransactionError("corrupt privileged teardown entry")
        target = _require_allowed_target_path(item.get(_KEY_PATH), allowed_set, "teardown")
        hashes = _require_valid_hex_digests(item.get(_KEY_OWNED_HASHES), f"teardown.{target.name}")
        validated.append((target, hashes))
    _priv_stop_and_clear_fdstore(runner, clear_fdstore=True)
    _systemctl_cleanup([_SC_DISABLE, UNIT_NAME], allow_absent=True, runner=runner, unit=UNIT_NAME)
    for target, hashes in validated:
        _priv_remove_owned(target, hashes, allowed_paths=allowed_set)
    _systemctl_cleanup([_SC_DAEMON_RELOAD], allow_absent=False, runner=runner)
    _priv_reload_nm_if_active(runner)
    _verify_unit_disabled_or_absent(runner)


def _path_present(path_str: str | None) -> bool:
    return path_str is not None and (Path(path_str).exists() or Path(path_str).is_symlink())


def _one_artifact_matches_prev(p_entry: dict[str, Any], i_entry: dict[str, Any]) -> bool:
    if p_entry[_KEY_PATH] is not None:
        exists, digest, _ = _check_regular_file_sha(Path(p_entry[_KEY_PATH]))
        if p_entry[_KEY_EXISTED]:
            if not exists or digest != p_entry[_KEY_SHA256]:
                return False
        elif exists:
            return False
    if (not p_entry[_KEY_EXISTED] or not i_entry[_KEY_EXISTED_BEFORE]) and _path_present(i_entry[_KEY_PATH]):
        return False
    return True


def _matches_previous_state(pending: dict[str, Any]) -> bool:
    prev = pending[_KEY_PREV_ARTIFACTS]
    intended = pending[_KEY_INTENDED_ARTIFACTS]
    if prev is None:
        return not any(_path_present(intended[key][_KEY_PATH]) for key in ARTIFACT_KEYS)
    return all(_one_artifact_matches_prev(prev[key], intended[key]) for key in ARTIFACT_KEYS)


def _build_installed_record(
    pending: dict[str, Any],
    artifacts: dict[str, dict[str, Any]],
    *,
    use_previous_bind: bool = False,
) -> dict[str, Any]:
    bind_addr = pending.get(_KEY_PREV_BIND_ADDR, pending[_KEY_BIND_ADDR]) if use_previous_bind else pending[_KEY_BIND_ADDR]
    bind_port = pending.get(_KEY_PREV_BIND_PORT, pending[_KEY_BIND_PORT]) if use_previous_bind else pending[_KEY_BIND_PORT]
    return {
        _KEY_VERSION: RECEIPT_VERSION,
        _KEY_STATE: _STATE_INSTALLED,
        _KEY_OWNER_UID: pending[_KEY_OWNER_UID],
        _KEY_BIND_ADDR: bind_addr,
        _KEY_BIND_PORT: bind_port,
        _KEY_LINK_NAME: pending[_KEY_LINK_NAME],
        _KEY_LINK_ALIAS: pending[_KEY_LINK_ALIAS],
        _KEY_ARTIFACTS: artifacts,
    }


def reconcile_failed_transaction(
    receipt_path: Path,
    backup_dir: Path,
    pending: dict[str, Any],
    sandbox_home: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> bool:
    """Reconcile failed apply/update; return True if cleanly rolled back, False if pending retained."""
    prev = pending[_KEY_PREV_ARTIFACTS]
    if prev is None:
        try:
            clean_rollback = (
                _matches_previous_state(pending)
                and _inspect_link_absent(runner)
                and _get_fdstore_count(runner) == 0
            )
            if clean_rollback:
                _verify_unit_inactive_or_absent(runner, unit=UNIT_NAME)
                _verify_unit_disabled_or_absent(runner)
        except RouteTransactionError:
            return False
        if clean_rollback:
            try:
                receipt_path.unlink()
            except FileNotFoundError:
                pass
            return True
        return False
    prev_addr = pending.get(_KEY_PREV_BIND_ADDR, pending[_KEY_BIND_ADDR])
    prev_port = int(pending.get(_KEY_PREV_BIND_PORT, pending[_KEY_BIND_PORT]))
    try:
        restored = _matches_previous_state(pending) and _verify_live_route_stage4(
            prev_addr, prev_port, runner=runner
        )
    except RouteTransactionError:
        return False
    if restored:
        save_receipt(receipt_path, _build_installed_record(pending, prev, use_previous_bind=True), sandbox_home)
        shutil.rmtree(backup_dir, ignore_errors=True)
        return True
    return False


def commit_installed_transaction(
    receipt_path: Path,
    backup_dir: Path,
    pending: dict[str, Any],
    sandbox_home: Path,
) -> dict[str, Any]:
    committed_arts: dict[str, dict[str, Any]] = {}
    for key in ARTIFACT_KEYS:
        entry = pending[_KEY_INTENDED_ARTIFACTS][key]
        committed_arts[key] = {
            _KEY_PATH: entry[_KEY_PATH],
            _KEY_SHA256: entry[_KEY_SHA256],
            _KEY_EXISTED: entry[_KEY_PATH] is not None,
        }
    installed = _build_installed_record(pending, committed_arts)
    save_receipt(receipt_path, installed, sandbox_home)
    shutil.rmtree(backup_dir, ignore_errors=True)
    return installed


def _intended_digest(intended: dict[str, dict[str, Any]], bind_addr: str, bind_port: int) -> str:
    """Compute deterministic SHA-256 digest of the wanted split-DNS route files and bind target."""
    canonical = {
        "bind_addr": bind_addr,
        "bind_port": bind_port,
        "artifacts": {
            key: {"path": intended[key][_KEY_PATH], "sha256": intended[key][_KEY_SHA256]}
            for key in ARTIFACT_KEYS
        },
    }
    return sha256_bytes(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode(_ENC_UTF8))


def _validate_declined_record(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise RouteTransactionError("invalid route-declined.json schema")
    kind = data.get("kind")
    if kind == _KIND_INITIAL:
        expected_keys = {"version", "kind", _KEY_DECLINED_AT}
    elif kind == _KIND_UPDATE:
        expected_keys = {"version", "kind", _KEY_INTENDED_SHA256, _KEY_DECLINED_AT}
    else:
        raise RouteTransactionError("invalid route-declined.json kind")
    if set(data.keys()) != expected_keys:
        raise RouteTransactionError("invalid route-declined.json schema")
    version = data["version"]
    declined_at = data[_KEY_DECLINED_AT]
    if isinstance(version, bool) or not isinstance(version, int) or version != DECLINED_VERSION:
        raise RouteTransactionError("unsupported route-declined.json version")
    if isinstance(declined_at, bool) or not isinstance(declined_at, int) or declined_at <= 0:
        raise RouteTransactionError("invalid route-declined.json timestamp")
    out: dict[str, Any] = {"version": version, "kind": kind, _KEY_DECLINED_AT: declined_at}
    if kind == _KIND_UPDATE:
        digest = data[_KEY_INTENDED_SHA256]
        if not isinstance(digest, str) or not _SHA256_HEX_RE.fullmatch(digest):
            raise RouteTransactionError("invalid route-declined.json intended_sha256")
        out[_KEY_INTENDED_SHA256] = digest
    return out


def load_declined(dns_dir: Path, sandbox_home: Path) -> dict[str, Any] | None:
    """Load and validate $STATE/dns/route-declined.json via pinned dir_fd + O_NOFOLLOW."""
    _ensure_outside_sandbox(dns_dir, sandbox_home)
    euid = os.geteuid()
    try:
        dir_fd, resolved_dir = _open_pinned_dir_fd(dns_dir, create=False, mode=None, expected_uids=(euid,))
    except FileNotFoundError:
        return None
    try:
        _ensure_outside_sandbox(resolved_dir, sandbox_home)
        try:
            fd = os.open(DECLINED_FILENAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RouteTransactionError(f"unsafe {DECLINED_FILENAME}: {exc}") from exc
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != euid
                or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) != 0o600
            ):
                raise RouteTransactionError(f"unsafe permissions or ownership on {DECLINED_FILENAME}")
            raw = fh.read(4097)
        if len(raw) > 4096:
            raise RouteTransactionError(f"{DECLINED_FILENAME} exceeds size limit")
        try:
            parsed = unique_json_loads(raw.decode(_ENC_UTF8))
        except ValueError as exc:
            raise RouteTransactionError(f"corrupt {DECLINED_FILENAME}: {exc}") from exc
        return _validate_declined_record(parsed)
    finally:
        os.close(dir_fd)


def save_declined(
    dns_dir: Path,
    sandbox_home: Path,
    *,
    kind: str = _KIND_INITIAL,
    intended_sha256: str | None = None,
    now: int | None = None,
) -> None:
    """Atomically write $STATE/dns/route-declined.json (0600, O_NOFOLLOW) outside $SB."""
    ts = int(time.time()) if now is None else now
    record: dict[str, Any] = {"version": DECLINED_VERSION, "kind": kind, _KEY_DECLINED_AT: ts}
    if intended_sha256 is not None:
        record[_KEY_INTENDED_SHA256] = intended_sha256
    payload = _validate_declined_record(record)
    raw = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode(_ENC_UTF8)
    _ensure_trusted_dir(dns_dir, sandbox_home, mode=0o700)
    _atomic_write_file(dns_dir / DECLINED_FILENAME, raw, 0o600, sandbox_home)


def clear_declined(dns_dir: Path, sandbox_home: Path) -> None:
    """Safely remove $STATE/dns/route-declined.json via pinned dir_fd + O_NOFOLLOW."""
    _ensure_outside_sandbox(dns_dir, sandbox_home)
    euid = os.geteuid()
    try:
        dir_fd, resolved_dir = _open_pinned_dir_fd(dns_dir, create=False, mode=None, expected_uids=(euid,))
    except FileNotFoundError:
        return
    try:
        _ensure_outside_sandbox(resolved_dir, sandbox_home)
        try:
            st = os.lstat(DECLINED_FILENAME, dir_fd=dir_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != euid or st.st_nlink != 1:
            raise RouteTransactionError(f"refusing to unlink unsafe {DECLINED_FILENAME}")
        os.unlink(DECLINED_FILENAME, dir_fd=dir_fd)
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _sanitize_instance(raw: str | None) -> str:
    if isinstance(raw, str) and INSTANCE_NAME_RE.fullmatch(raw):
        return raw
    return _DEFAULT_INSTANCE


def _apply_route_notice(
    route_paths: RoutePaths,
    *,
    is_update: bool,
    prog: str = _DEFAULT_PROG,
    step: tuple[int | None, int | None] = (None, None),
    instance: str = _DEFAULT_INSTANCE,
) -> Any:
    elev = _require_oc_elevate()
    safe_prog = elev.sanitize_prog(prog)
    safe_inst = _sanitize_instance(instance)
    headline = elev.format_step_headline("names for your sandboxes", is_update=is_update, step=step)
    artifacts = (
        str(route_paths.nm_conf_dir / NM_CONF_FILENAME),
        str(route_paths.helper_path),
        str(route_paths.unit_path),
    )
    if is_update:
        return elev.ElevationNotice(
            headline=headline,
            purpose=f"With this, your browser keeps finding each sandbox by its name, for example {safe_inst}.{DNS_SUFFIX}.",
            reason="It needs administrator rights because it updates the network settings of this computer:",
            artifacts=artifacts,
            decline_effect=(
                f"Without it, your existing network files stay untouched and everything else works. "
                f"Update later with: {safe_prog} dns setup"
            ),
            step_index=step[0],
            step_total=step[1],
        )
    return elev.ElevationNotice(
        headline=headline,
        purpose=(
            f"With this, your browser finds a sandbox by its name, for example {safe_inst}.{DNS_SUFFIX}.\n"
            "Once set up, this question comes back only when these files change."
        ),
        reason="It needs administrator rights because it changes the network settings of this computer:",
        artifacts=artifacts,
        decline_effect=(
            f"Without it, everything else works. You then use http://127.0.0.1:<port>. "
            f"If you say no, later starts do not ask again; set it up later with: {safe_prog} dns setup"
        ),
        step_index=step[0],
        step_total=step[1],
    )


def _reactivate_route_notice(
    *,
    prog: str = _DEFAULT_PROG,
    step: tuple[int | None, int | None] = (None, None),
) -> Any:
    elev = _require_oc_elevate()
    safe_prog = elev.sanitize_prog(prog)
    headline = elev.format_step_headline(
        "names for your sandboxes (restart stopped service)", is_update=False, step=step
    )
    return elev.ElevationNotice(
        headline=headline,
        purpose="The sandbox DNS service was already installed earlier, but it is currently stopped.",
        reason="It needs administrator rights to start this system service:",
        artifacts=(f"systemd unit {UNIT_NAME}",),
        decline_effect=(
            f"Without it, your existing files stay untouched and everything else works (use http://127.0.0.1:<port>). "
            f"Start it later with: {safe_prog} dns setup"
        ),
        step_index=step[0],
        step_total=step[1],
    )


def _teardown_route_notice(removals: Sequence[dict[str, Any]], *, prog: str = _DEFAULT_PROG) -> Any:
    elev = _require_oc_elevate()
    safe_prog = elev.sanitize_prog(prog)
    paths = tuple(str(item[_KEY_PATH]) for item in removals if item.get(_KEY_PATH))
    artifacts = (*paths, f"systemd unit {UNIT_NAME}")
    return elev.ElevationNotice(
        headline="Your password is needed: remove sandbox DNS names",
        purpose="Remove the system network files and service installed by oc-sandbox during full teardown (-d -a).",
        reason="It needs administrator rights because it removes network settings from this computer:",
        artifacts=artifacts,
        decline_effect=(
            f"Full teardown stops without claiming DNS settings were removed and keeps state "
            f"so you can retry with: {safe_prog} -d -a"
        ),
    )


def _select_elevators() -> list[list[str]]:
    elev = _require_oc_elevate()
    return elev.select_elevators(
        pkexec_bin=PKEXEC_BIN or elev.PKEXEC_BIN,
        sudo_bin=SUDO_BIN or elev.SUDO_BIN,
    )


def _select_elevator() -> list[str]:
    return _select_elevators()[0]


def _run_elevated_cmd(
    argv: Sequence[str],
    *,
    notice: oc_elevate.ElevationNotice,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    elevator: Sequence[str] | None = None,
    stdin_bytes: bytes | None = None,
    consent: oc_elevate.ConsentGrant | None = None,
    input_fn: Callable[[str], str] | None = None,
    stream: TextIO | None = None,
    tty_path: str = _DEFAULT_TTY_PATH,
) -> subprocess.CompletedProcess[bytes]:
    elev = _require_oc_elevate()
    res = elev.run_elevated(
        argv,
        notice,
        stdin_bytes=stdin_bytes,
        runner=runner,
        elevator=elevator,
        consent=consent,
        input_fn=input_fn,
        stream=stream,
        tty_path=tty_path,
        pkexec_bin=PKEXEC_BIN or elev.PKEXEC_BIN,
        sudo_bin=SUDO_BIN or elev.SUDO_BIN,
    )
    if res.outcome == _OUTCOME_DECLINED:
        raise ElevationDeclinedError("administrator step declined")
    if res.outcome == _OUTCOME_NO_TTY:
        raise ElevationNoTtyError("no interactive terminal available to confirm administrator step")
    if res.outcome == _OUTCOME_NO_AGENT:
        raise ElevationNoAgentError("no authentication agent available to show password window")
    if res.outcome == _OUTCOME_AUTH_FAILED:
        raise ElevationAuthFailedError("administrator authentication failed or not authorized")
    if res.outcome == _OUTCOME_TIMED_OUT:
        raise ElevationTimedOutError(f"administrator prompt timed out after {notice.timeout_seconds} s")
    return subprocess.CompletedProcess(list(argv), res.returncode, res.stdout, res.stderr)


def _run_elevated_python(
    action: str,
    payload: dict[str, Any],
    *,
    notice: oc_elevate.ElevationNotice | None = None,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    elevator: Sequence[str] | None = None,
    script_path: Path | None = None,
    consent: oc_elevate.ConsentGrant | None = None,
    input_fn: Callable[[str], str] | None = None,
    stream: TextIO | None = None,
    tty_path: str = _DEFAULT_TTY_PATH,
) -> None:
    subcmd = _CMD_PRIV_APPLY if action == "apply" else _CMD_PRIV_TEARDOWN
    target_script = Path(__file__).resolve() if script_path is None else script_path
    payload_bytes = json.dumps(payload).encode(_ENC_UTF8)
    effective_notice = notice
    if effective_notice is None:
        effective_notice = (
            _apply_route_notice(RoutePaths(), is_update=False)
            if action == "apply"
            else _teardown_route_notice(payload.get(_KEY_REMOVALS, ()))
        )
    res = _run_elevated_cmd(
        [PYTHON_BIN, "-IB", str(target_script), subcmd],
        notice=effective_notice,
        runner=runner,
        elevator=elevator,
        stdin_bytes=payload_bytes,
        consent=consent,
        input_fn=input_fn,
        stream=stream,
        tty_path=tty_path,
    )
    if res.returncode != 0:
        err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
        raise RouteTransactionError(f"privileged {action} failed (rc={res.returncode}): {err}")


def _installed_matches_intended(existing: dict[str, Any], intended: dict[str, dict[str, Any]]) -> bool:
    if existing[_KEY_STATE] != _STATE_INSTALLED:
        return False
    for key in ARTIFACT_KEYS:
        a = existing[_KEY_ARTIFACTS][key]
        b = intended[key]
        if a[_KEY_PATH] != b[_KEY_PATH] or a[_KEY_SHA256] != b[_KEY_SHA256]:
            return False
        if a[_KEY_PATH] is not None:
            exists, digest, _ = _check_regular_file_sha(Path(a[_KEY_PATH]))
            if not exists or digest != a[_KEY_SHA256]:
                return False
    return True


def _is_bind_changed(existing: dict[str, Any] | None, target: tuple[str, int]) -> bool:
    if existing is None:
        return False
    if existing.get(_KEY_STATE) == _STATE_PENDING:
        return True
    prev_bind = _extract_prev_bind(existing)
    return prev_bind is not None and prev_bind != target


_ELEVATION_NON_APPROVED_EXC = (
    ElevationDeclinedError,
    ElevationNoTtyError,
    ElevationNoAgentError,
    ElevationAuthFailedError,
    ElevationTimedOutError,
)
_NON_DECISION_STATUS: dict[str, str] = {
    _OUTCOME_TIMED_OUT: _STATUS_TIMED_OUT,
    _OUTCOME_NO_TTY: _STATUS_NO_TTY,
    _OUTCOME_NO_AGENT: _STATUS_NO_AGENT,
    _OUTCOME_AUTH_FAILED: _STATUS_AUTH_FAILED,
}
_OUTCOME_EXCEPTIONS: dict[str, tuple[type[RouteTransactionError], str]] = {
    _OUTCOME_TIMED_OUT: (ElevationTimedOutError, "administrator prompt timed out"),
    _OUTCOME_NO_TTY: (ElevationNoTtyError, "no interactive terminal available to confirm administrator step"),
    _OUTCOME_NO_AGENT: (ElevationNoAgentError, "no authentication agent available to show password window"),
    _OUTCOME_AUTH_FAILED: (ElevationAuthFailedError, "administrator authentication failed or not authorized"),
    _OUTCOME_DECLINED: (ElevationDeclinedError, "administrator step declined"),
}


def _elevation_exception_outcome(exc: BaseException) -> str:
    if isinstance(exc, ElevationTimedOutError):
        return _OUTCOME_TIMED_OUT
    if isinstance(exc, ElevationNoTtyError):
        return _OUTCOME_NO_TTY
    if isinstance(exc, ElevationNoAgentError):
        return _OUTCOME_NO_AGENT
    if isinstance(exc, ElevationAuthFailedError):
        return _OUTCOME_AUTH_FAILED
    return _OUTCOME_DECLINED


def _reactivate_installed_route(
    dns_dir: Path,
    sandbox_home: Path,
    options: RouteOptions,
    *,
    existing: dict[str, Any],
    want_digest: str,
    allow_decline: bool,
    ignore_declined_cache: bool,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    input_fn: Callable[[str], str] | None,
    stream: TextIO | None,
    tty_path: str,
) -> str:
    if _verify_live_route_stage4(options.bind_addr, options.bind_port, runner=runner):
        clear_declined(dns_dir, sandbox_home)
        return "already-active"
    remembered = _remembered_decline_status(
        dns_dir,
        sandbox_home,
        existing=existing,
        want_digest=want_digest,
        allow_decline=allow_decline,
        ignore_declined_cache=ignore_declined_cache,
    )
    if remembered is not None:
        return remembered
    try:
        res = _run_elevated_cmd(
            [SYSTEMCTL_BIN, "start", UNIT_NAME],
            notice=_reactivate_route_notice(prog=options.prog, step=options.step),
            runner=runner,
            input_fn=input_fn,
            stream=stream,
            tty_path=tty_path,
        )
    except _ELEVATION_NON_APPROVED_EXC as exc:
        return _handle_non_approved_route(
            dns_dir,
            sandbox_home,
            outcome=_elevation_exception_outcome(exc),
            is_update=True,
            want_digest=want_digest,
            allow_decline=allow_decline,
        )
    if res.returncode != 0 or not _verify_live_route_stage4(options.bind_addr, options.bind_port, runner=runner):
        raise RouteTransactionError(f"failed to reactivate {UNIT_NAME}")
    clear_declined(dns_dir, sandbox_home)
    return "reactivated"


def _handle_non_approved_route(
    dns_dir: Path,
    sandbox_home: Path,
    *,
    outcome: str,
    is_update: bool,
    want_digest: str,
    allow_decline: bool,
) -> str:
    if not allow_decline:
        exc_cls, exc_msg = _OUTCOME_EXCEPTIONS.get(outcome, _OUTCOME_EXCEPTIONS[_OUTCOME_DECLINED])
        raise exc_cls(exc_msg)
    non_decision = _NON_DECISION_STATUS.get(outcome)
    if non_decision is not None:
        return non_decision
    if is_update:
        save_declined(dns_dir, sandbox_home, kind=_KIND_UPDATE, intended_sha256=want_digest)
        return _STATUS_UPDATE_DECLINED
    save_declined(dns_dir, sandbox_home, kind=_KIND_INITIAL)
    return _OUTCOME_DECLINED


def _remembered_decline_status(
    dns_dir: Path,
    sandbox_home: Path,
    *,
    existing: dict[str, Any] | None,
    want_digest: str,
    allow_decline: bool,
    ignore_declined_cache: bool,
) -> str | None:
    if not allow_decline or ignore_declined_cache:
        return None
    declined = load_declined(dns_dir, sandbox_home)
    if declined is None:
        return None
    if existing is None and declined["kind"] == _KIND_INITIAL:
        return "declined-remembered"
    if existing is not None and declined["kind"] == _KIND_UPDATE and declined[_KEY_INTENDED_SHA256] == want_digest:
        return "update-declined-remembered"
    return None


def route_needs_elevation(
    state_dir: Path,
    owner_uid: int,
    sandbox_home: Path,
    helper_src: Path,
    *,
    options: RouteOptions = RouteOptions(),
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    allow_decline: bool = True,
    ignore_declined_cache: bool = False,
) -> bool:
    """Return True iff ensure_route will need an administrator password prompt."""
    _ensure_outside_sandbox(helper_src, sandbox_home)
    helper_bytes = _read_bounded_regular_nofollow(helper_src)
    dns_dir = state_dir / "dns"
    receipt_path = dns_dir / RECEIPT_FILENAME
    intended, _ = compute_intended_artifacts(
        owner_uid,
        helper_bytes,
        bind_addr=options.bind_addr,
        bind_port=options.bind_port,
        route_paths=options.route_paths,
    )
    existing = load_receipt(receipt_path, sandbox_home, route_paths=options.route_paths)
    if (
        existing is not None
        and _installed_matches_intended(existing, intended)
        and _verify_live_route_stage4(options.bind_addr, options.bind_port, runner=runner)
    ):
        return False
    want_digest = _intended_digest(intended, options.bind_addr, options.bind_port)
    remembered = _remembered_decline_status(
        dns_dir,
        sandbox_home,
        existing=existing,
        want_digest=want_digest,
        allow_decline=allow_decline,
        ignore_declined_cache=ignore_declined_cache,
    )
    return remembered is None


def ensure_route(
    state_dir: Path,
    verify_cfg: UserVerifyConfig,
    helper_src: Path,
    *,
    options: RouteOptions = RouteOptions(),
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    pidfd_opener: Callable[[int, int], int] = os.pidfd_open,
    elevate_fn: Callable[[str, dict[str, Any]], None] | None = None,
    allow_decline: bool = False,
    ignore_declined_cache: bool = False,
    input_fn: Callable[[str], str] | None = None,
    stream: TextIO | None = None,
    tty_path: str = _DEFAULT_TTY_PATH,
) -> str:
    verify_user_responder(verify_cfg, runner=runner, pidfd_opener=pidfd_opener)
    _ensure_outside_sandbox(helper_src, verify_cfg.sandbox_home)
    helper_bytes = _read_bounded_regular_nofollow(helper_src)
    dns_dir = state_dir / "dns"
    receipt_path = dns_dir / RECEIPT_FILENAME
    backup_dir = dns_dir / BACKUP_DIRNAME
    intended, byte_map = compute_intended_artifacts(
        verify_cfg.owner_uid,
        helper_bytes,
        bind_addr=options.bind_addr,
        bind_port=options.bind_port,
        route_paths=options.route_paths,
    )
    want_digest = _intended_digest(intended, options.bind_addr, options.bind_port)
    existing = load_receipt(receipt_path, verify_cfg.sandbox_home, route_paths=options.route_paths)
    if existing is not None and _installed_matches_intended(existing, intended):
        return _reactivate_installed_route(
            dns_dir,
            verify_cfg.sandbox_home,
            options,
            existing=existing,
            want_digest=want_digest,
            allow_decline=allow_decline,
            ignore_declined_cache=ignore_declined_cache,
            runner=runner,
            input_fn=input_fn,
            stream=stream,
            tty_path=tty_path,
        )
    remembered = _remembered_decline_status(
        dns_dir,
        verify_cfg.sandbox_home,
        existing=existing,
        want_digest=want_digest,
        allow_decline=allow_decline,
        ignore_declined_cache=ignore_declined_cache,
    )
    if remembered is not None:
        return remembered
    is_update = existing is not None
    notice = _apply_route_notice(
        options.route_paths, is_update=is_update, prog=options.prog, step=options.step, instance=options.instance
    )
    consent: oc_elevate.ConsentGrant | None = None
    if elevate_fn is None:
        elev = _require_oc_elevate()
        decision, consent = elev.request_elevation_consent(
            notice,
            pkexec_bin=PKEXEC_BIN or elev.PKEXEC_BIN,
            sudo_bin=SUDO_BIN or elev.SUDO_BIN,
            tty_path=tty_path,
            stream=stream,
            input_fn=input_fn,
        )
        if consent is None:
            return _handle_non_approved_route(
                dns_dir,
                verify_cfg.sandbox_home,
                outcome=decision,
                is_update=is_update,
                want_digest=want_digest,
                allow_decline=allow_decline,
            )
    pending = prepare_pending_transaction(
        receipt_path,
        backup_dir,
        intended,
        verify_cfg.owner_uid,
        verify_cfg.sandbox_home,
        options=options,
        runner=runner,
    )
    prev = pending[_KEY_PREV_ARTIFACTS]
    bind_changed = _is_bind_changed(existing, (options.bind_addr, options.bind_port))
    payload = {
        _KEY_PREV_ARTIFACTS: prev,
        _KEY_INTENDED_ARTIFACTS: pending[_KEY_INTENDED_ARTIFACTS],
        _KEY_OWNED_HASHES: {k: sorted(owned_hashes_for_key(pending, k)) for k in ARTIFACT_KEYS},
        "targets_b64": {k: base64.b64encode(v).decode(_ENC_ASCII) for k, v in byte_map.items()},
        "backups_b64": _load_verified_backups(prev, backup_dir),
        _KEY_BIND_ADDR: options.bind_addr,
        _KEY_BIND_PORT: options.bind_port,
        _KEY_BIND_CHANGED: bind_changed,
    }
    run_priv = (
        (lambda act, pl: _run_elevated_python(
            act, pl, notice=notice, runner=runner, consent=consent, stream=stream,
        ))
        if elevate_fn is None
        else elevate_fn
    )
    try:
        run_priv("apply", payload)
    except _ELEVATION_NON_APPROVED_EXC as exc:
        reconcile_failed_transaction(receipt_path, backup_dir, pending, verify_cfg.sandbox_home, runner=runner)
        return _handle_non_approved_route(
            dns_dir,
            verify_cfg.sandbox_home,
            outcome=_elevation_exception_outcome(exc),
            is_update=is_update,
            want_digest=want_digest,
            allow_decline=allow_decline,
        )
    except Exception:
        reconcile_failed_transaction(receipt_path, backup_dir, pending, verify_cfg.sandbox_home, runner=runner)
        raise
    commit_installed_transaction(receipt_path, backup_dir, pending, verify_cfg.sandbox_home)
    clear_declined(dns_dir, verify_cfg.sandbox_home)
    return _STATE_INSTALLED


def _receipt_artifact_sources(receipt: dict[str, Any]) -> list[dict[str, Any]]:
    if receipt[_KEY_STATE] == _STATE_INSTALLED:
        return [receipt[_KEY_ARTIFACTS]]
    sources: list[dict[str, Any]] = []
    if receipt[_KEY_PREV_ARTIFACTS] is not None:
        sources.append(receipt[_KEY_PREV_ARTIFACTS])
    sources.append(receipt[_KEY_INTENDED_ARTIFACTS])
    return sources


def _collect_teardown_removals(
    receipt: dict[str, Any],
    *,
    route_paths: RoutePaths = RoutePaths(),
) -> list[dict[str, Any]]:
    allowed_map = _allowed_artifact_paths(route_paths)
    removals: list[dict[str, Any]] = []
    seen: set[str] = set()
    sources = _receipt_artifact_sources(receipt)
    for key in ARTIFACT_KEYS:
        allowed = owned_hashes_for_key(receipt, key)
        for src in sources:
            path_str = src[key][_KEY_PATH]
            if path_str is None or path_str in seen:
                continue
            _require_allowed_target_path(path_str, {allowed_map[key]}, f"teardown.{key}")
            seen.add(path_str)
            exists, digest, _ = _check_regular_file_sha(Path(path_str))
            if exists and digest not in allowed:
                raise RouteTransactionError(
                    f"refusing teardown: {path_str} was modified externally (unrecognized SHA-256)"
                )
            removals.append({_KEY_PATH: path_str, _KEY_OWNED_HASHES: sorted(allowed)})
    return removals


def _unlink_owned_regular_pinned(target: Path, owned_hashes: set[str], sandbox_home: Path) -> None:
    _ensure_outside_sandbox(target, sandbox_home)
    euid = os.geteuid()
    try:
        parent_fd, resolved_parent = _open_pinned_dir_fd(
            target.parent, create=False, mode=None, expected_uids=(0, euid)
        )
    except FileNotFoundError:
        return
    except OSError as exc:
        raise RouteTransactionError(f"unsafe user parent directory for {target}: {exc}") from exc
    try:
        _ensure_outside_sandbox(resolved_parent, sandbox_home)
        try:
            st = os.lstat(target.name, dir_fd=parent_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != euid:
            raise RouteTransactionError(f"refusing to remove unsafe user DNS file: {target}")
        existing = _read_bounded_regular_nofollow(target, dir_fd=parent_fd)
        if sha256_bytes(existing) not in owned_hashes:
            raise RouteTransactionError(f"refusing to remove externally modified user DNS file: {target}")
        os.unlink(target.name, dir_fd=parent_fd)
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def _systemctl_user_cleanup(
    args: Sequence[str],
    *,
    allow_absent: bool,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    unit: str | None = None,
) -> None:
    _systemctl_cleanup([_SC_USER, *args], allow_absent=allow_absent, runner=runner, unit=unit)


def _remove_user_dns_units(
    state_dir: Path,
    home: Path,
    sandbox_home: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> bool:
    targets = _user_unit_targets(home)
    urec_path = _user_receipt_path(home, state_dir)
    owned = _load_user_units_receipt(urec_path, sandbox_home)
    if owned is None:
        for key in USER_UNIT_KEYS:
            if _path_present(str(targets[key])):
                raise RouteTransactionError(
                    f"untracked user DNS file present without ownership receipt: {targets[key]}"
                )
        return False
    for key in USER_UNIT_KEYS:
        exists, cur_sha, _ = _check_regular_file_sha(targets[key])
        if exists and cur_sha not in owned[key]:
            raise RouteTransactionError(
                f"refusing teardown: user DNS file was modified externally: {targets[key]}"
            )
    _systemctl_user_cleanup(
        [_SC_DISABLE, _SC_QUIET, _SC_NOW, USER_SOCKET_NAME], allow_absent=True, runner=runner, unit=USER_SOCKET_NAME
    )
    _systemctl_user_cleanup(["stop", USER_SERVICE_NAME], allow_absent=True, runner=runner, unit=USER_SERVICE_NAME)
    _verify_unit_inactive_or_absent(runner, unit=USER_SOCKET_NAME, user=True)
    _verify_unit_disabled_or_absent(runner, unit=USER_SOCKET_NAME, user=True)
    _verify_unit_inactive_or_absent(runner, unit=USER_SERVICE_NAME, user=True)
    for key in (_KEY_SOCKET, _KEY_SERVICE, _KEY_BIN):
        _unlink_owned_regular_pinned(targets[key], owned[key], sandbox_home)
    _systemctl_user_cleanup([_SC_DAEMON_RELOAD], allow_absent=False, runner=runner)
    try:
        urec_path.unlink()
    except FileNotFoundError:
        pass
    return True


def _verify_all_absent_without_receipt(
    route_paths: RoutePaths,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> None:
    for path in (route_paths.nm_conf_dir / NM_CONF_FILENAME, route_paths.helper_path, route_paths.unit_path):
        if path.exists() or path.is_symlink():
            raise RouteTransactionError(f"untracked DNS route artifact present without receipt: {path}")
    if not _inspect_link_absent(runner) or _get_fdstore_count(runner) != 0:
        raise RouteTransactionError("active DNS route or fdstore present without receipt")
    _verify_unit_inactive_or_absent(runner, unit=UNIT_NAME)
    _verify_unit_disabled_or_absent(runner)


def teardown_route(
    state_dir: Path,
    home: Path,
    sandbox_home: Path,
    *,
    route_paths: RoutePaths = RoutePaths(),
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    elevate_fn: Callable[[str, dict[str, Any]], None] | None = None,
    input_fn: Callable[[str], str] | None = None,
    stream: TextIO | None = None,
    tty_path: str = _DEFAULT_TTY_PATH,
    prog: str = _DEFAULT_PROG,
) -> str:
    dns_dir = state_dir / "dns"
    receipt_path = dns_dir / RECEIPT_FILENAME
    backup_dir = dns_dir / BACKUP_DIRNAME
    receipt = load_receipt(receipt_path, sandbox_home, route_paths=route_paths)
    if receipt is None:
        _verify_all_absent_without_receipt(route_paths, runner)
        removed_user = _remove_user_dns_units(state_dir, home, sandbox_home, runner=runner)
        clear_declined(dns_dir, sandbox_home)
        return "removed" if removed_user else "absent"
    removals = _collect_teardown_removals(receipt, route_paths=route_paths)
    notice = _teardown_route_notice(removals, prog=prog)
    run_priv = (
        (lambda act, pl: _run_elevated_python(
            act, pl, notice=notice, runner=runner, input_fn=input_fn, stream=stream, tty_path=tty_path,
        ))
        if elevate_fn is None
        else elevate_fn
    )
    run_priv("teardown", {_KEY_REMOVALS: removals})
    for item in removals:
        if _path_present(item[_KEY_PATH]):
            raise RouteTransactionError(f"artifact still present after teardown: {item[_KEY_PATH]}")
    if not _inspect_link_absent(runner) or _get_fdstore_count(runner) != 0:
        raise RouteTransactionError("DNS link or fdstore still present after teardown")
    _verify_unit_inactive_or_absent(runner, unit=UNIT_NAME)
    _verify_unit_disabled_or_absent(runner)
    _remove_user_dns_units(state_dir, home, sandbox_home, runner=runner)
    try:
        receipt_path.unlink()
    except FileNotFoundError:
        pass
    clear_declined(dns_dir, sandbox_home)
    shutil.rmtree(backup_dir, ignore_errors=True)
    return "removed"


# ---- CLI entrypoint ----


def _cmd_internal_priv(cmd: str) -> None:
    raw = sys.stdin.buffer.read(_MAX_SOURCE_BYTES + 1)
    if len(raw) > _MAX_SOURCE_BYTES:
        raise RouteTransactionError("privileged payload exceeded byte limit")
    payload = unique_json_loads(raw.decode(_ENC_UTF8))
    if cmd == _CMD_PRIV_APPLY:
        privileged_apply_payload(payload)
    else:
        privileged_teardown_payload(payload)


_BOOL_FLAGS = frozenset({_FLAG_ALLOW_DECLINE, _FLAG_FORCE_PROMPT})


def _parse_kv_args(args: Sequence[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    idx = 0
    while idx < len(args):
        key = args[idx]
        if key in _BOOL_FLAGS:
            out[key] = "1"
            idx += 1
            continue
        if not key.startswith("--") or idx + 1 >= len(args):
            raise DnsError(f"invalid argument: {key}")
        out[key] = args[idx + 1]
        idx += 2
    return out


def _cmd_serve(rest: Sequence[str]) -> None:
    inventory = PodInventory()
    stop_event = threading.Event()

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)
    if not rest:
        sock = adopt_unix_listen_socket()
        try:
            serve_unix_socket(sock, inventory, stop_event=stop_event)
        finally:
            sock.close()
        return
    opts = _parse_kv_args(rest)
    bind_host = opts.get("--bind", DEFAULT_BIND_HOST)
    bind_port = int(opts.get("--port", str(DEFAULT_BIND_PORT)))
    serve_loopback(bind_host, bind_port, inventory, stop_event=stop_event)


def _cmd_manage(cmd: str, rest: Sequence[str]) -> None:
    opts = _parse_kv_args(rest)
    home = Path(opts["--home"])
    sandbox_home = Path(opts["--sandbox-home"])
    if cmd == "install-user-units":
        opt_state = Path(opts[_FLAG_STATE_DIR]) if _FLAG_STATE_DIR in opts else None
        changed = install_user_units(home, sandbox_home, Path(opts["--script-src"]), state_dir=opt_state)
        print("changed" if changed else "unchanged")
        return
    if cmd == "verify-user-responder":
        cfg = UserVerifyConfig(owner_uid=os.geteuid(), home=home, sandbox_home=sandbox_home)
        verify_user_responder(cfg)
        return
    state_dir = Path(opts[_FLAG_STATE_DIR])
    prog = opts.get("--prog", _DEFAULT_PROG)
    if cmd == "route-needs-elevation":
        needed = route_needs_elevation(
            state_dir,
            os.geteuid(),
            sandbox_home,
            Path(opts["--helper-src"]),
            allow_decline=(_FLAG_ALLOW_DECLINE in opts or _FLAG_FORCE_PROMPT in opts),
            ignore_declined_cache=(_FLAG_FORCE_PROMPT in opts),
        )
        print("yes" if needed else "no")
        return
    if cmd == "ensure-route":
        elev = _require_oc_elevate()
        step = elev.parse_step_arg(opts.get("--step"))
        cfg = UserVerifyConfig(owner_uid=os.geteuid(), home=home, sandbox_home=sandbox_home)
        result = ensure_route(
            state_dir,
            cfg,
            Path(opts["--helper-src"]),
            options=RouteOptions(prog=prog, step=step, instance=opts.get("--instance", _DEFAULT_INSTANCE)),
            allow_decline=(_FLAG_ALLOW_DECLINE in opts or _FLAG_FORCE_PROMPT in opts),
            ignore_declined_cache=(_FLAG_FORCE_PROMPT in opts),
        )
        print(result)
        return
    if cmd == "teardown-route":
        result = teardown_route(state_dir, home, sandbox_home, prog=prog)
        print(result)
        return
    raise DnsError(f"unknown subcommand: {cmd!r}")


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if not args or args[0] == "serve":
            _cmd_serve(args[1:] if args else ())
        elif args[0] in (_CMD_PRIV_APPLY, _CMD_PRIV_TEARDOWN):
            if len(args) != 1:
                raise DnsError(f"unexpected arguments for {args[0]}")
            _cmd_internal_priv(args[0])
        else:
            _cmd_manage(args[0], args[1:])
        return 0
    except (DnsError, KeyError, ValueError, OSError) as exc:
        print(f"oc-dns: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
