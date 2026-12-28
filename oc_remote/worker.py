"""Remote Linux host session supervisor and worker commands for SSH sandboxes.

Designed to run either imported as ``oc_remote.worker`` or executed standalone
from verified in-memory bundle bytes (Python stdlib + libselinux.so.1 only).
"""

from collections.abc import Callable, Mapping, Sequence
import contextlib
import ctypes
from dataclasses import dataclass, field
import fcntl
import gzip
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any
import uuid

from oc_openai.session_relay import RELAY_MEMORY_LIMIT


INSTANCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}\Z", re.ASCII)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_HEX32_RE = re.compile(r"^[0-9a-f]{32}\Z", re.ASCII)
_MCS_RE = re.compile(r"^s0:c(\d{1,4}),c(\d{1,4})\Z", re.ASCII)
_MEM_RE = re.compile(r"^[1-9]\d{0,5}[mMgG]\Z", re.ASCII)
_READY_LINE_RE = re.compile(r"OC_RELAY_READY\s+([0-9a-f]{64})")
_INCARNATION_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z", re.ASCII)
_WS_CHILD_RE = re.compile(r"^ws-[0-9a-f]{12}\Z", re.ASCII)
_CWD_PART_RE = re.compile(r"^[A-Za-z0-9._@+-]+\Z", re.ASCII)
_TERM_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z", re.ASCII)
_DEFAULT_AGENT_TERM = "xterm-256color"
_OPENCODE_XDG_MOUNT = "/etc/opencode-xdg"
_OPENCODE_XDG_RESTORE_NAME = "restore-xdg.sh"
_OPENCODE_XDG_RESTORE_SCRIPT = (
    b'if [ "${XDG_CONFIG_HOME:-}" = "/etc/opencode-xdg" ]; then unset XDG_CONFIG_HOME; fi\n'
)
_VERIFY_INSPECT_TIMEOUT_S = 3.0
_AGENT_DEAD_STATUSES = frozenset({"exited", "stopped", "dead", "removing"})
_CLAUDE_OPAQUE_MODEL_RE = re.compile(r"^oc-claude-[0-9a-f]{16}\Z", re.ASCII)
_RELAY_KIND_HTTP = "http"
_RELAY_KIND_CLAUDE_T2C = "claude_t2c"
_VALID_RELAY_KINDS = frozenset({_RELAY_KIND_HTTP, _RELAY_KIND_CLAUDE_T2C})
_RELAY_PORT_MIN = 8401
_RELAY_PORT_MAX = 8416
_MAX_SLOTS = 16
_MAX_TTL_SECONDS = 28_800
_MAX_RPC_LINE_BYTES = 1_048_576
_MAX_CLAUDE_ROUTES_BYTES = 64 * 1024
_MAX_TRANSFER_BYTES = 256 * 1024 * 1024
_MAX_PUSH_WIRE_BYTES = _MAX_TRANSFER_BYTES + 8 * 1024 * 1024
_MAX_PULL_PATCH_WIRE_BYTES = 32 * 1024 * 1024 + 4 * 1024 * 1024 + 128
_MAX_PODMAN_STDERR_BYTES = 4096
_MAX_SECCOMP_BYTES = 2_097_152
_MAX_RUNTIME_ROOT_BYTES = 45
_MAX_REMOTE_SOCK_BYTES = 95
_BRIDGE_MAX_CONNS = 8
_BRIDGE_MAX_CONNS_CLAUDE_T2C = 12
_BRIDGE_CHUNK = 16_384
_CLAUDE_SHIM_NAME = "t2c_shim.py"
_CLAUDE_RELAY_NAME = "t2c_relay.py"
_CLAUDE_AGENT_PROVIDER = "claude-agent"
_CLAUDE_L3_DOT_DIR = ".claude"
_CLAUDE_L3_LINE_TERMS = frozenset({"\n", "\r", "\u2028", "\u2029"})
_CLAUDE_L3_MAX_BYTES = 1 * 1024 * 1024
_CLAUDE_L3_MAX_JSON_DEPTH = 32
_CLAUDE_L3_SETTINGS_TOP_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
_CLAUDE_L3_SETTINGS_ENV_PREFIXES = ("ANTHROPIC_", "CLAUDE_CODE_OAUTH_", "CLAUDE_CODE_USE_")
_CLAUDE_L3_PROVIDER_NAMES = frozenset({"anthropic", "claude-agent", "claude-code"})
_CLAUDE_L3_OPTION_KEYS = ("apiKey", "api_key", "authToken", "token", "oauthToken", "headers")
_ERR_INVALID_CLAUDE_ROUTES = "invalid_claude_routes"
_ERR_COMPETING_CLAUDE_CREDS = "competing_claude_credentials"
_LABEL_SANDBOX = "oc.sandbox=1"
_LABEL_REMOTE = "oc.remote=1"
_DEFAULT_PODMAN_BIN = "/usr/bin/podman"
_SYSTEM_PATH = "/usr/bin:/bin"
_AGENT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_SECCOMP_DEFAULT_PATH = Path("/usr/share/containers/seccomp.json")
_DEFAULT_TMP_ROOT = Path("/", "tmp")
_WORK_ROOT_NAME = "oc-sandbox-remote-work"
_SANDBOX_DIR = "/sandbox"
_SECCOMP_FILENAME = "seccomp.json"
_ACTIVE_JSON_NAME = "active.json"
_SECCOMP_TOP_KEYS = frozenset({"archMap", "defaultAction", "defaultErrno", "defaultErrnoRet", "syscalls"})
_SECCOMP_RULE_KEYS = frozenset({"names", "action", "args", "comment", "includes", "excludes", "errnoRet", "errno"})
_BLOCKED_SYSCALLS = (
    "add_key",
    "bpf",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "keyctl",
    "kexec_load",
    "perf_event_open",
    "ptrace",
    "request_key",
    "userfaultfd",
)
_BLOCKED_SYSCALLS_SET = frozenset(_BLOCKED_SYSCALLS)
_LABEL_OPT = "--label"
_SECURITY_OPT = "--security-opt"
_VOLUME_OPT = "-v"
_ENV_OPT = "-e"
_FMT_OPT = "--format"
_FILTER_OPT = "--filter"
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_REG_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_SOCK_STREAM_FLAGS = socket.SOCK_STREAM | getattr(socket, "SOCK_CLOEXEC", 0)
_ERR_UNSAFE_DIR = "unsafe_dir"
_ERR_INVALID_PHASE = "invalid_phase"
_ERR_SECCOMP_INVALID = "seccomp_invalid"
_ERR_PODMAN_BIN = "invalid_podman_bin"


class WorkerError(RuntimeError):
    """Structured error returned over the workstation <-> worker JSON-lines channel."""

    def __init__(self, code: str, message: str, *, fatal: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.message = sanitize_ascii(message)
        self.fatal = fatal


def _load_transfer_module() -> Any:
    return importlib.import_module("oc_remote.transfer")


def sanitize_ascii(text: str, *, max_len: int = 240) -> str:
    """Restrict error/status strings to printable ASCII so remote output stays inert."""
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in text)
    return cleaned[:max_len]


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise WorkerError(code, message)


def validate_instance_name(instance: object) -> str:
    _require(
        isinstance(instance, str) and bool(INSTANCE_NAME_RE.fullmatch(instance)),
        "invalid_instance",
        "Invalid remote instance name",
    )
    return str(instance)


def _validate_hex(value: object, pattern: re.Pattern[str], field_name: str) -> str:
    _require(
        isinstance(value, str) and bool(pattern.fullmatch(value)),
        f"invalid_{field_name}",
        f"Invalid {field_name}",
    )
    return str(value)


def _validate_podman_bin(podman_bin: str) -> str:
    _require(
        isinstance(podman_bin, str)
        and podman_bin.startswith("/")
        and ".." not in Path(podman_bin).parts
        and not any(ord(ch) < 32 or ord(ch) == 127 for ch in podman_bin),
        _ERR_PODMAN_BIN,
        "Podman binary path must be canonical and absolute",
    )
    try:
        fd = os.open(podman_bin, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise WorkerError(_ERR_PODMAN_BIN, "Podman binary is unavailable") from exc
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    mode = stat.S_IMODE(info.st_mode)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid in (0, os.geteuid())
        and (mode & 0o022) == 0
        and bool(mode & 0o111),
        _ERR_PODMAN_BIN,
        "Podman binary must be a non-writable regular executable owned by root or user",
    )
    return podman_bin


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        step = os.write(fd, view[written:])
        _require(step > 0, "short_write", "Unexpected zero-byte write")
        written += step


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int) -> None:
    tmp = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        _write_all_fd(fd, data)
        os.fchmod(fd, mode)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    os.close(fd)
    os.replace(tmp, path)


def _open_private_dir_fd(
    target: str | Path,
    *,
    parent_fd: int | None = None,
    expected_uid: int | None = None,
) -> int:
    euid = os.geteuid() if expected_uid is None else expected_uid
    try:
        fd = os.open(target, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        raise WorkerError(_ERR_UNSAFE_DIR, "Expected private directory is missing or symlinked") from exc
    try:
        info = os.fstat(fd)
        _require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == euid and (stat.S_IMODE(info.st_mode) & 0o077) == 0,
            _ERR_UNSAFE_DIR,
            "Directory must be owner-only (0700) and not group/world accessible",
        )
    except BaseException:
        os.close(fd)
        raise
    return fd


def _ensure_child_private_dir_fd(parent_fd: int, name: str, *, expected_uid: int | None = None) -> int:
    _require(bool(name) and "/" not in name and name not in (".", ".."), _ERR_UNSAFE_DIR, "Invalid directory segment")
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        pass
    except OSError as exc:
        raise WorkerError(_ERR_UNSAFE_DIR, "Unable to create private directory") from exc
    return _open_private_dir_fd(name, parent_fd=parent_fd, expected_uid=expected_uid)


def _ensure_private_chain(base: Path, segments: Sequence[str], *, expected_uid: int | None = None) -> Path:
    """Walk an existing private base dir and create/verify private 0700 child segments with O_NOFOLLOW."""
    cur_fd = _open_private_dir_fd(base, expected_uid=expected_uid)
    cur_path = base
    try:
        for seg in segments:
            next_fd = _ensure_child_private_dir_fd(cur_fd, seg, expected_uid=expected_uid)
            os.close(cur_fd)
            cur_fd = next_fd
            cur_path = cur_path / seg
        return cur_path
    finally:
        os.close(cur_fd)


def _ensure_work_root(work_root: Path) -> Path:
    """Verify work_root's parent is non-symlink owner-owned and ensure work_root is a private 0700 dir."""
    parent = work_root.parent
    try:
        pfd = os.open(parent, _DIR_OPEN_FLAGS)
    except OSError as exc:
        raise WorkerError(_ERR_UNSAFE_DIR, "Work root parent directory is missing or symlinked") from exc
    try:
        pinfo = os.fstat(pfd)
        _require(
            stat.S_ISDIR(pinfo.st_mode)
            and pinfo.st_uid in (0, os.geteuid())
            and (
                (stat.S_IMODE(pinfo.st_mode) & 0o022) == 0
                or (pinfo.st_uid == 0 and bool(pinfo.st_mode & stat.S_ISVTX))
            ),
            _ERR_UNSAFE_DIR,
            "Work root parent directory has unsafe ownership or permissions",
        )
        wfd = _ensure_child_private_dir_fd(pfd, work_root.name)
        os.close(wfd)
    finally:
        os.close(pfd)
    return work_root


def _verified_run_user_dir(run_user_base: Path, euid: int) -> Path | None:
    try:
        base_fd = os.open(run_user_base, _DIR_OPEN_FLAGS)
    except OSError:
        return None
    try:
        binfo = os.fstat(base_fd)
        if not stat.S_ISDIR(binfo.st_mode) or binfo.st_uid not in (0, euid) or (stat.S_IMODE(binfo.st_mode) & 0o022) != 0:
            return None
        try:
            ufd = _open_private_dir_fd(str(euid), parent_fd=base_fd, expected_uid=euid)
        except WorkerError:
            return None
        os.close(ufd)
    finally:
        os.close(base_fd)
    candidate = run_user_base / str(euid)
    if len(str(candidate).encode("ascii")) <= _MAX_RUNTIME_ROOT_BYTES:
        return candidate
    return None


def resolve_short_runtime_root(
    *,
    uid: int | None = None,
    run_user_base: Path = Path("/run/user"),
    tmp_base: Path | None = None,
) -> Path:
    """Resolve a private 0700 runtime root <= 45 bytes so AF_UNIX paths stay <= 95 bytes."""
    euid = os.geteuid() if uid is None else uid
    run_user = _verified_run_user_dir(run_user_base, euid)
    if run_user is not None:
        return run_user
    base_tmp = _DEFAULT_TMP_ROOT if tmp_base is None else tmp_base
    try:
        tmp_fd = os.open(base_tmp, _DIR_OPEN_FLAGS)
    except OSError as exc:
        raise WorkerError("unsafe_runtime_root", "Fallback sticky temporary directory is unavailable") from exc
    try:
        tmp_info = os.fstat(tmp_fd)
        _require(
            stat.S_ISDIR(tmp_info.st_mode)
            and tmp_info.st_uid == 0
            and bool(tmp_info.st_mode & stat.S_ISVTX),
            "unsafe_runtime_root",
            "Root-owned sticky temporary directory required when /run/user/<uid> is unavailable",
        )
        leaf = f"oc-rs-{euid}"
        fallback = base_tmp / leaf
        _require(
            len(str(fallback).encode("ascii")) <= _MAX_RUNTIME_ROOT_BYTES,
            "runtime_root_too_long",
            "Runtime root exceeds AF_UNIX budget",
        )
        child_fd = _ensure_child_private_dir_fd(tmp_fd, leaf, expected_uid=euid)
        os.close(child_fd)
        return fallback
    finally:
        os.close(tmp_fd)


def allocate_distinct_mcs_levels(count: int) -> list[str]:
    """Allocate count distinct random MCS category pairs s0:cA,cB (0 <= cA < cB <= 1023)."""
    _require(1 <= count <= _MAX_SLOTS + 1, "invalid_mcs_count", "Invalid MCS level count")
    levels: list[str] = []
    seen: set[str] = set()
    while len(levels) < count:
        first = secrets.randbelow(1024)
        second = secrets.randbelow(1023)
        if second >= first:
            second += 1
        lo, hi = (first, second) if first < second else (second, first)
        candidate = f"s0:c{lo},c{hi}"
        if candidate not in seen:
            seen.add(candidate)
            levels.append(candidate)
    return levels


def _filter_seccomp_rules(rules: list[object]) -> list[dict[str, object]]:
    kept: list[dict[str, object]] = []
    for rule in rules:
        _require(
            isinstance(rule, dict) and set(rule).issubset(_SECCOMP_RULE_KEYS),
            _ERR_SECCOMP_INVALID,
            "Unexpected seccomp rule layout",
        )
        names = rule.get("names")  # type: ignore[union-attr]
        _require(
            isinstance(names, list) and all(isinstance(name, str) for name in names),
            _ERR_SECCOMP_INVALID,
            "Unexpected seccomp rule syscall names",
        )
        filtered = [name for name in names if name not in _BLOCKED_SYSCALLS_SET]  # type: ignore[union-attr]
        if filtered:
            kept.append({**rule, "names": filtered})  # type: ignore[arg-type]
    kept.append({"names": list(_BLOCKED_SYSCALLS), "action": "SCMP_ACT_ERRNO", "errnoRet": 38})
    return kept


def derive_remote_seccomp_profile(
    dest_path: Path,
    *,
    base_profile_path: Path = _SECCOMP_DEFAULT_PATH,
) -> str:
    """Derive hardened remote seccomp JSON without conflicting allow rules and return SHA-256."""
    try:
        fd = os.open(base_profile_path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise WorkerError("seccomp_load_failed", "Unable to open base remote seccomp profile") from exc
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode), _ERR_SECCOMP_INVALID, "Base seccomp profile must be a regular file")
        raw_base = _read_bounded_fd(fd, _MAX_SECCOMP_BYTES)
    finally:
        os.close(fd)
    _require(raw_base is not None, _ERR_SECCOMP_INVALID, "Base seccomp profile exceeds size bound")
    try:
        base_doc = json.loads(raw_base.decode("utf-8"))  # type: ignore[union-attr]
    except ValueError as exc:
        raise WorkerError(_ERR_SECCOMP_INVALID, "Base seccomp profile is not valid JSON") from exc
    _require(
        isinstance(base_doc, dict)
        and set(base_doc).issubset(_SECCOMP_TOP_KEYS)
        and base_doc.get("defaultAction") == "SCMP_ACT_ERRNO"
        and isinstance(base_doc.get("syscalls"), list),
        _ERR_SECCOMP_INVALID,
        "Unexpected base seccomp profile layout or defaultAction",
    )
    hardened = dict(base_doc)
    hardened["syscalls"] = _filter_seccomp_rules(base_doc["syscalls"])
    raw = (json.dumps(hardened, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    _atomic_write_bytes(dest_path, raw, mode=0o644)
    return hashlib.sha256(raw).hexdigest()


def grant_record_bytes(incarnation: str, generation: int, state: str) -> bytes:
    """Format /grant/state bytes matching oc_openai/managed/relay.py Lease contract."""
    if state == "pending":
        return b"pending\n"
    _require(state in ("active", "terminal"), "invalid_grant_state", "Invalid grant state")
    return f"{incarnation} {generation} {state}\n".encode("ascii")


def _default_setsockcreatecon(context: bytes | None) -> None:
    lib = ctypes.CDLL("libselinux.so.1")
    lib.setsockcreatecon.argtypes = [ctypes.c_char_p]
    lib.setsockcreatecon.restype = ctypes.c_int
    rc = lib.setsockcreatecon(context)
    _require(rc == 0, "selinux_setsockcreatecon_failed", "setsockcreatecon failed under SELinux")


def bind_mcs_unix_listener(
    sock_path: Path,
    mcs_level: str,
    *,
    set_sock_con: Callable[[bytes | None], None] = _default_setsockcreatecon,
    backlog: int = _BRIDGE_MAX_CONNS,
) -> socket.socket:
    """Bind a filesystem-path AF_UNIX listener labeled container_t:<mcs_level> (never abstract)."""
    raw_path = str(sock_path)
    _require(
        bool(_MCS_RE.fullmatch(mcs_level))
        and raw_path.startswith("/")
        and "\0" not in raw_path
        and len(raw_path.encode("ascii")) <= _MAX_REMOTE_SOCK_BYTES,
        "invalid_bridge_socket",
        "Invalid remote bridge socket path or MCS level",
    )
    context = f"system_u:system_r:container_t:{mcs_level}".encode("ascii")
    set_sock_con(context)
    try:
        listener = socket.socket(socket.AF_UNIX, _SOCK_STREAM_FLAGS)
        try:
            listener.bind(raw_path)
            os.chmod(raw_path, 0o600)
            listener.listen(backlog)
            listener.setblocking(False)
            return listener
        except BaseException:
            listener.close()
            raise
    finally:
        set_sock_con(None)


def verify_ssh_in_socket(sock_path: Path, *, expected_uid: int | None = None) -> None:
    """Verify ssh-in/s<k>.sock via dir_fd + O_PATH|O_NOFOLLOW + fstat and enforce mode 0600."""
    euid = os.geteuid() if expected_uid is None else expected_uid
    o_path = getattr(os, "O_PATH", 0)
    _require(o_path != 0, "opath_unavailable", "O_PATH is required to verify remote tunnel sockets")
    parent_fd = _open_private_dir_fd(sock_path.parent, expected_uid=euid)
    try:
        try:
            fd = os.open(sock_path.name, o_path | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
        except OSError as exc:
            raise WorkerError("tunnel_socket_missing", "Remote ssh-in socket is missing or symlinked") from exc
        try:
            info = os.fstat(fd)
        finally:
            os.close(fd)
        _require(
            stat.S_ISSOCK(info.st_mode) and info.st_uid == euid,
            "tunnel_socket_invalid",
            "Remote ssh-in path is not an owner-owned Unix socket",
        )
        os.chmod(sock_path.name, 0o600, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def _pump_pair(left: socket.socket, right: socket.socket, stop_event: threading.Event) -> None:
    open_socks = [left, right]
    peer_map = {left: right, right: left}
    while open_socks and not stop_event.is_set():
        ready, _, _ = select.select(open_socks, [], [], 0.05)
        for src in ready:
            try:
                data = src.recv(_BRIDGE_CHUNK)
            except OSError:
                return
            dst = peer_map[src]
            if not data:
                open_socks.remove(src)
                with contextlib.suppress(OSError):
                    dst.shutdown(socket.SHUT_WR)
                continue
            try:
                dst.sendall(data)
            except OSError:
                return


class UnixSocketBridge:
    """Bounded Unix-to-Unix stream bridge from container_t:<L_k> socket to ssh-in/s<k>.sock."""

    def __init__(self, listener: socket.socket, upstream_path: Path, *, max_conns: int = _BRIDGE_MAX_CONNS) -> None:
        self._listener = listener
        self._upstream_path = upstream_path
        self._max_conns = max_conns
        self._stop = threading.Event()
        self._slots = threading.BoundedSemaphore(max_conns)
        self._lock = threading.Lock()
        self._active: set[socket.socket] = set()
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._accept_thread.start()

    def _register_socket(self, sock: socket.socket) -> bool:
        with self._lock:
            if self._stop.is_set():
                return False
            self._active.add(sock)
            return True

    def _close_tracked_socket(self, sock: socket.socket) -> None:
        with self._lock:
            self._active.discard(sock)
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        sock.close()

    def _handle_client(self, client: socket.socket) -> None:
        try:
            upstream = socket.socket(socket.AF_UNIX, _SOCK_STREAM_FLAGS)
            try:
                upstream.settimeout(5.0)
                upstream.connect(str(self._upstream_path))
                upstream.settimeout(None)
                if not self._register_socket(upstream):
                    return
                _pump_pair(client, upstream, self._stop)
            except OSError:
                pass
            finally:
                self._close_tracked_socket(upstream)
        finally:
            self._close_tracked_socket(client)
            self._slots.release()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([self._listener], [], [], 0.05)
            except (OSError, ValueError):
                return
            if not ready:
                continue
            try:
                client, _ = self._listener.accept()
            except OSError:
                continue
            client.setblocking(True)
            if not self._slots.acquire(blocking=False):
                client.close()
                continue
            if not self._register_socket(client):
                client.close()
                self._slots.release()
                return
            self._threads = [t for t in self._threads if t.is_alive()]
            worker = threading.Thread(target=self._handle_client, args=(client,), daemon=True)
            self._threads.append(worker)
            worker.start()

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._listener.close()
        with self._lock:
            live = list(self._active)
        for sock in live:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
        if self._accept_thread.is_alive():
            self._accept_thread.join(timeout=1.0)
        threads = list(self._threads)
        for worker in threads:
            worker.join(timeout=1.0)
        self._threads.clear()


@dataclass
class _SlotRuntime:
    index: int
    port: int
    incarnation: str
    generation: int
    mcs_level: str
    slot_dir: Path
    ready_path: Path
    lifetime_fd: int
    bridge: UnixSocketBridge
    relay_kind: str = _RELAY_KIND_HTTP
    container_id: str = ""


def _sanitized_podman_env() -> dict[str, str]:
    env = {"PATH": _SYSTEM_PATH, "HOME": str(Path.home()), "LC_ALL": "C"}
    run_user = _verified_run_user_dir(Path("/run/user"), os.geteuid())
    if run_user is not None:
        env["XDG_RUNTIME_DIR"] = str(run_user)
    return env


def _sanitized_attach_env() -> dict[str, str]:
    env = _sanitized_podman_env()
    term = os.environ.get("TERM", "")
    if _TERM_RE.fullmatch(term):
        env["TERM"] = term
    return env


def _default_podman_run(podman_bin: str, args: Sequence[str], timeout_s: float = 30.0) -> str:
    checked_bin = _validate_podman_bin(podman_bin)
    try:
        proc = subprocess.run(
            [checked_bin, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
            env=_sanitized_podman_env(),
        )
    except subprocess.TimeoutExpired as exc:
        raise WorkerError("podman_timeout", "Podman command timed out") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkerError("podman_exec_failed", "Failed to execute podman") from exc
    if proc.returncode != 0:
        raise WorkerError("podman_error", proc.stderr.strip() or f"podman exited {proc.returncode}")
    return proc.stdout


def _read_podman_stdout(out_fd: int, out: bytearray, max_bytes: int) -> bool:
    chunk = os.read(out_fd, min(65_536, max_bytes - len(out) + 1))
    if not chunk:
        return False
    out.extend(chunk)
    if len(out) > max_bytes:
        raise WorkerError("podman_output_too_large", "Podman transfer output exceeds byte limit")
    return True


def _read_podman_stderr(err_fd: int, err: bytearray) -> bool:
    chunk = os.read(err_fd, 65_536)
    if not chunk:
        return False
    if len(err) < _MAX_PODMAN_STDERR_BYTES:
        err.extend(chunk[: _MAX_PODMAN_STDERR_BYTES - len(err)])
    return True


def _drain_pipe_fds(
    out_fd: int,
    err_fd: int,
    *,
    deadline: float,
    max_bytes: int,
) -> tuple[bytes, bytes]:
    out = bytearray()
    err = bytearray()
    open_fds = [out_fd, err_fd]
    while open_fds:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise WorkerError("podman_timeout", "Podman transfer container timed out")
        ready, _, _ = select.select(open_fds, [], [], min(0.05, rem))
        if out_fd in ready and not _read_podman_stdout(out_fd, out, max_bytes):
            open_fds.remove(out_fd)
        if err_fd in ready and not _read_podman_stderr(err_fd, err):
            open_fds.remove(err_fd)
    return bytes(out), bytes(err)


def _default_podman_run_bytes(
    podman_bin: str,
    args: Sequence[str],
    *,
    timeout_s: float = 35.0,
    max_bytes: int = _MAX_PUSH_WIRE_BYTES,
) -> bytes:
    checked_bin = _validate_podman_bin(podman_bin)
    try:
        proc = subprocess.Popen(
            [checked_bin, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_sanitized_podman_env(),
        )
    except OSError as exc:
        raise WorkerError("podman_exec_failed", "Failed to execute podman") from exc
    deadline = time.monotonic() + timeout_s
    try:
        assert proc.stdout is not None and proc.stderr is not None
        out_bytes, err_bytes = _drain_pipe_fds(
            proc.stdout.fileno(),
            proc.stderr.fileno(),
            deadline=deadline,
            max_bytes=max_bytes,
        )
        rc = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
    except BaseException:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            proc.wait(timeout=2.0)
        raise
    finally:
        proc.stdout.close()  # type: ignore[union-attr]
        proc.stderr.close()  # type: ignore[union-attr]
    if rc != 0:
        msg = err_bytes.decode("utf-8", errors="replace").strip() or f"podman exited {rc}"
        raise WorkerError("podman_error", msg)
    return out_bytes


def _default_read_xattr(path: Path) -> str:
    return os.getxattr(path, "security.selinux", follow_symlinks=False).rstrip(b"\0").decode("ascii")


def _default_read_proc_label(pid: int) -> str:
    return Path(f"/proc/{pid}/attr/current").read_bytes().rstrip(b"\0\n").decode("ascii")


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes | None:
    buf = bytearray()
    while True:
        chunk = os.read(fd, min(65_536, max_bytes - len(buf) + 1))
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return None


def _read_bounded_regular_file(parent_fd: int, name: str, max_bytes: int) -> bytes | None:
    try:
        fd = os.open(name, _REG_OPEN_FLAGS, dir_fd=parent_fd)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or (stat.S_IMODE(info.st_mode) & 0o022) != 0
            or info.st_nlink != 1
        ):
            return None
        return _read_bounded_fd(fd, max_bytes)
    except OSError:
        return None
    finally:
        os.close(fd)


def lookup_active_workspace(work_root: Path, instance: str) -> dict[str, str] | None:
    """Return active workspace metadata for instance via dir_fd custody walk."""
    inst = validate_instance_name(instance)
    try:
        root_fd = _open_private_dir_fd(work_root)
    except WorkerError:
        return None
    try:
        try:
            inst_fd = _open_private_dir_fd(inst, parent_fd=root_fd)
        except WorkerError:
            return None
        try:
            raw = _read_bounded_regular_file(inst_fd, _ACTIVE_JSON_NAME, 16_384)
        finally:
            os.close(inst_fd)
    finally:
        os.close(root_fd)
    if raw is None:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    return {str(k): str(v) for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}


def _is_valid_workspace_child(work_root: Path, instance: str, ws_dir: str) -> bool:
    if not ws_dir:
        return False
    ws_path = Path(ws_dir)
    expected_parent = work_root / instance
    if ws_path.parent != expected_parent or not _WS_CHILD_RE.fullmatch(ws_path.name):
        return False
    try:
        root_fd = _open_private_dir_fd(work_root)
    except WorkerError:
        return False
    try:
        try:
            inst_fd = _open_private_dir_fd(instance, parent_fd=root_fd)
        except WorkerError:
            return False
        try:
            try:
                ws_fd = _open_private_dir_fd(ws_path.name, parent_fd=inst_fd)
            except WorkerError:
                return False
            os.close(ws_fd)
            return True
        finally:
            os.close(inst_fd)
    finally:
        os.close(root_fd)


def _open_dir_for_removal(parent_fd: int, name: str, expected_uid: int) -> int:
    """Open an owned non-symlink child directory for removal, restoring 0700 via O_PATH if needed."""
    opath_fd = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        info = os.fstat(opath_fd)
        mode = stat.S_IMODE(info.st_mode)
        if info.st_uid == expected_uid and (mode & 0o700) != 0o700:
            os.chmod(f"/proc/self/fd/{opath_fd}", mode | 0o700)
        return os.open(".", _DIR_OPEN_FLAGS, dir_fd=opath_fd)
    finally:
        os.close(opath_fd)


def _find_first_subdir(dir_fd: int) -> str | None:
    """Unlink non-directory entries in dir_fd and return the first real subdirectory name, if any."""
    with os.scandir(dir_fd) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                return entry.name
            os.unlink(entry.name, dir_fd=dir_fd)
    return None


def _ascend_and_rmdir(cur_fd: int, leaf_name: str, parent_id: tuple[int, int]) -> int:
    """Ascend to verified parent directory via '..' and remove the emptied child directory."""
    try:
        parent_fd = os.open("..", _DIR_OPEN_FLAGS, dir_fd=cur_fd)
    finally:
        os.close(cur_fd)
    try:
        pinfo = os.fstat(parent_fd)
        _require(
            (pinfo.st_dev, pinfo.st_ino) == parent_id,
            "workspace_purge_failed",
            "Directory structure changed during workspace purge",
        )
        os.rmdir(leaf_name, dir_fd=parent_fd)
    except BaseException:
        os.close(parent_fd)
        raise
    return parent_fd


def _rmtree_dir_fd(root_fd: int, expected_uid: int) -> None:
    """Iteratively remove contents of root_fd using O(1) open fds without following symlinks."""
    cur_fd = os.dup(root_fd)
    stack: list[tuple[str, tuple[int, int]]] = []
    try:
        while True:
            subdir = _find_first_subdir(cur_fd)
            if subdir is not None:
                cinfo = os.fstat(cur_fd)
                sub_fd = _open_dir_for_removal(cur_fd, subdir, expected_uid)
                os.close(cur_fd)
                cur_fd = sub_fd
                stack.append((subdir, (cinfo.st_dev, cinfo.st_ino)))
                continue
            if not stack:
                os.close(cur_fd)
                cur_fd = -1
                break
            leaf_name, parent_id = stack.pop()
            old_fd = cur_fd
            cur_fd = -1
            cur_fd = _ascend_and_rmdir(old_fd, leaf_name, parent_id)
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def _safe_rmtree_child(parent: Path, child_name: str) -> bool:
    """Verify parent and child are private non-symlink user-owned dirs before removing child."""
    try:
        pfd = _open_private_dir_fd(parent)
    except WorkerError:
        return False
    expected_uid = os.geteuid()
    try:
        try:
            cfd = _open_private_dir_fd(child_name, parent_fd=pfd)
        except WorkerError:
            return False
        try:
            try:
                info = os.fstat(cfd)
                mode = stat.S_IMODE(info.st_mode)
                if (mode & 0o700) != 0o700:
                    os.fchmod(cfd, mode | 0o700)
                _rmtree_dir_fd(cfd, expected_uid)
            finally:
                os.close(cfd)
            os.rmdir(child_name, dir_fd=pfd)
        except OSError as exc:
            raise WorkerError("workspace_purge_failed", f"Failed to remove directory: {exc.strerror or exc}") from exc
    finally:
        os.close(pfd)
    return True


@dataclass
class RemoteSessionSupervisor:
    """Long-lived remote session supervisor holding LOCK_EX leases and MCS socket bridges."""

    podman_bin: str = _DEFAULT_PODMAN_BIN
    work_root: Path = field(default_factory=lambda: Path.home() / _WORK_ROOT_NAME)
    relay_source_files: Mapping[str, bytes] = field(default_factory=dict)
    podman_run: Callable[[str, Sequence[str]], str] = _default_podman_run
    set_sock_con: Callable[[bytes | None], None] = _default_setsockcreatecon
    seccomp_builder: Callable[[Path], str] = derive_remote_seccomp_profile
    read_xattr: Callable[[Path], str] = _default_read_xattr
    read_proc_label: Callable[[int], str] = _default_read_proc_label
    runtime_root_resolver: Callable[[], Path] = resolve_short_runtime_root
    tunnel_wait_s: float = 10.0
    ready_wait_s: float = 10.0
    verify_inspect_timeout_s: float = _VERIFY_INSPECT_TIMEOUT_S

    session_id: str = ""
    sid12: str = ""
    instance: str = ""
    slot_count: int = 0
    ttl_seconds: int = 0
    pod_name: str = ""
    pod_id: str = ""
    agent_image_id: str = ""
    relay_image_id: str = ""
    agent_mcs_level: str = ""
    relay_mcs_levels: list[str] = field(default_factory=list)
    session_dir: Path | None = None
    ssh_in_dir: Path | None = None
    seccomp_path: Path | None = None
    workspace_dir: Path | None = None
    workspace_reused: bool = False
    workspace_pushed: bool = False
    previous_active_json: bytes | None = None
    agent_create_attempted: bool = False
    agent_created_id: str = ""
    agent_container_id: str = ""
    agent_started_verified: bool = False
    opencode_xdg_dir: Path | None = None
    claude_staged_paths: tuple[Path, Path, Path] | None = None
    slots: list[_SlotRuntime] = field(default_factory=list)
    relays_inspected: bool = False
    relays_verified: bool = False
    retired: bool = False

    def _pm(self, *args: str) -> str:
        return self.podman_run(self.podman_bin, args)

    def _check_no_active_pod(self, instance: str) -> None:
        existing = self._pm(
            "pod", "ls", _FILTER_OPT, f"label={_LABEL_SANDBOX}",
            _FILTER_OPT, f"label={_LABEL_REMOTE}", _FILTER_OPT, f"label=oc.instance={instance}",
            _FMT_OPT, "{{.Id}}",
        ).strip()
        _require(not existing, "instance_already_active", f"Remote instance '{instance}' already has an active pod")

    def op_prepare_session(self, params: Mapping[str, object]) -> dict[str, object]:
        _require(not self.session_id, "already_prepared", "Session already prepared")
        session_id = _validate_hex(params.get("session_id"), _HEX32_RE, "session_id")
        sid12 = params.get("sid12")
        _require(
            type(sid12) is str and len(sid12) == 12 and session_id.startswith(sid12),
            "invalid_sid12",
            "sid12 must equal session_id[:12]",
        )
        instance = validate_instance_name(params.get("instance"))
        slot_count = params.get("slot_count")
        ttl_seconds = params.get("ttl_seconds")
        _require(
            type(slot_count) is int and 1 <= slot_count <= _MAX_SLOTS,
            "invalid_slot_count",
            "slot_count must be an integer in 1..16",
        )
        _require(
            type(ttl_seconds) is int and 1 <= ttl_seconds <= _MAX_TTL_SECONDS,
            "invalid_ttl",
            "ttl_seconds must be an integer in 1..28800",
        )
        agent_image_id = _validate_hex(params.get("agent_image_id"), _HEX64_RE, "agent_image_id")
        relay_image_id = _validate_hex(params.get("relay_image_id"), _HEX64_RE, "relay_image_id")
        self._check_no_active_pod(instance)

        rt_root = self.runtime_root_resolver()
        session_dir = _ensure_private_chain(rt_root, ("oc-rs", str(sid12)))
        ssh_in_dir = _ensure_private_chain(session_dir, ("ssh-in",))
        remote_ssh_in_socks: list[str] = []
        for idx in range(int(slot_count)):
            sock_str = str(ssh_in_dir / f"s{idx}.sock")
            _require(
                len(sock_str.encode("ascii")) <= _MAX_REMOTE_SOCK_BYTES,
                "socket_path_too_long",
                "Remote ssh-in socket path exceeds AF_UNIX limit",
            )
            remote_ssh_in_socks.append(sock_str)
            for sub in ("p", "grant", "proof", "source"):
                _ensure_private_chain(session_dir, (f"s{idx}", sub))

        levels = allocate_distinct_mcs_levels(int(slot_count) + 1)
        agent_mcs, relay_mcs = levels[0], levels[1:]

        checked_work = _ensure_work_root(self.work_root)
        push_ws = params.get("push_workspace") is True
        inst_parent, ws_dir, ws_reused, prev_active = _prepare_instance_workspace(
            checked_work, instance, push_workspace=push_ws,
        )
        # Store seccomp.json alongside active.json (never mounted into the agent) so post-disconnect
        # throwaway containers (pull-patch / pull-files) remain usable after session_dir cleanup.
        seccomp_path = inst_parent / _SECCOMP_FILENAME
        seccomp_sha256 = self.seccomp_builder(seccomp_path)

        pod_name = f"oc-remote-{instance}-{sid12}"
        pod_id = self._pm(
            "pod", "create", "--name", pod_name, "--network=pasta",
            _LABEL_OPT, _LABEL_SANDBOX, _LABEL_OPT, _LABEL_REMOTE,
            _LABEL_OPT, f"oc.instance={instance}", _LABEL_OPT, f"oc.session={session_id}",
            _LABEL_OPT, f"oc.agent_mcs={agent_mcs}", _LABEL_OPT, f"oc.workspace={ws_dir}",
        ).strip()
        _validate_hex(pod_id, _HEX64_RE, "pod_id")

        meta = json.dumps(
            {
                "workspace_dir": str(ws_dir),
                "agent_mcs_level": agent_mcs,
                "agent_image_id": agent_image_id,
                "seccomp_path": str(seccomp_path),
            },
            sort_keys=True,
        ).encode("utf-8")
        _atomic_write_bytes(inst_parent / _ACTIVE_JSON_NAME, meta, mode=0o600)

        self.session_id = session_id
        self.sid12 = str(sid12)
        self.instance = instance
        self.slot_count = int(slot_count)
        self.ttl_seconds = int(ttl_seconds)
        self.pod_name = pod_name
        self.pod_id = pod_id
        self.agent_image_id = agent_image_id
        self.relay_image_id = relay_image_id
        self.agent_mcs_level = agent_mcs
        self.relay_mcs_levels = relay_mcs
        self.session_dir = session_dir
        self.ssh_in_dir = ssh_in_dir
        self.seccomp_path = seccomp_path
        self.workspace_dir = ws_dir
        self.workspace_reused = ws_reused
        self.previous_active_json = prev_active
        return {
            "pod_id": pod_id,
            "seccomp_path": str(seccomp_path),
            "seccomp_sha256": seccomp_sha256,
            "runtime_root": str(rt_root),
            "workspace_dir": str(ws_dir),
            "workspace_reused": ws_reused,
            "agent_mcs_level": agent_mcs,
            "relay_mcs_levels": list(relay_mcs),
            "remote_ssh_in_socks": remote_ssh_in_socks,
        }

    def _wait_for_tunnel_sockets(self) -> list[Path]:
        _require(self.ssh_in_dir is not None, _ERR_INVALID_PHASE, "Session not prepared")
        ssh_in = self.ssh_in_dir
        paths = [ssh_in / f"s{k}.sock" for k in range(self.slot_count)]  # type: ignore[operator]
        deadline = time.monotonic() + self.tunnel_wait_s
        while True:
            missing = False
            for sock_path in paths:
                try:
                    verify_ssh_in_socket(sock_path)
                except WorkerError:
                    missing = True
                    break
            if not missing:
                return paths
            if time.monotonic() >= deadline:
                raise WorkerError("tunnel_not_ready", "Timed out waiting for remote ssh-in tunnel sockets")
            time.sleep(0.02)

    def _populate_slot_source(self, source_dir: Path, *, relay_kind: str = _RELAY_KIND_HTTP) -> None:
        if relay_kind == _RELAY_KIND_CLAUDE_T2C:
            needed = (_CLAUDE_RELAY_NAME, "relay.py")
            _require(
                all(isinstance(self.relay_source_files.get(name), bytes) and bool(self.relay_source_files[name]) for name in needed),
                "missing_claude_relay_source",
                "Verified Claude T2c relay sources are unavailable",
            )
            items = [(name, self.relay_source_files[name]) for name in needed]
        else:
            excluded = {_CLAUDE_RELAY_NAME, _CLAUDE_SHIM_NAME}
            items = [(k, v) for k, v in self.relay_source_files.items() if k not in excluded]
        for rel_name, content in items:
            parts = rel_name.split("/")
            _require(
                bool(rel_name) and not rel_name.startswith("/") and not any(p in ("", ".", "..") for p in parts),
                "invalid_relay_source_path",
                "Invalid relative relay source file path",
            )
            parent = _ensure_private_chain(source_dir, parts[:-1]) if len(parts) > 1 else source_dir
            _atomic_write_bytes(parent / parts[-1], content, mode=0o444)

    def _create_one_relay(
        self,
        slot_spec: Mapping[str, object],
        upstream_sock: Path,
        remote_deadline_ns: int,
        seen_ports: set[int],
    ) -> _SlotRuntime:
        _require(self.session_dir is not None and self.seccomp_path is not None, _ERR_INVALID_PHASE, "Session not prepared")
        idx = slot_spec.get("index")
        port = slot_spec.get("port")
        incarnation = slot_spec.get("incarnation")
        generation = slot_spec.get("generation")
        raw_kind = slot_spec.get("relay_kind", _RELAY_KIND_HTTP)
        proof_hex = _validate_hex(slot_spec.get("proof_hex"), _HEX64_RE, "proof_hex")
        _require(type(idx) is int and 0 <= idx < self.slot_count, "invalid_slot_index", "Invalid slot index")
        _require(
            type(port) is int and _RELAY_PORT_MIN <= port <= _RELAY_PORT_MAX and port not in seen_ports,
            "invalid_slot_port",
            "Invalid or duplicate relay port",
        )
        _require(
            isinstance(incarnation, str) and bool(_INCARNATION_RE.fullmatch(incarnation)),
            "invalid_incarnation",
            "Invalid relay incarnation",
        )
        _require(type(generation) is int and generation >= 1, "invalid_generation", "Invalid relay generation")
        _require(
            isinstance(raw_kind, str) and raw_kind in _VALID_RELAY_KINDS,
            "invalid_relay_kind",
            "relay_kind must be http or claude_t2c",
        )
        relay_kind = str(raw_kind)
        seen_ports.add(int(port))

        slot_dir = self.session_dir / f"s{idx}"  # type: ignore[operator]
        grant_dir = slot_dir / "grant"
        _atomic_write_bytes(grant_dir / "lock", b"", mode=0o600)
        lifetime_fd = os.open(
            grant_dir / "lifetime",
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        fcntl.flock(lifetime_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        bridge: UnixSocketBridge | None = None
        try:
            _atomic_write_bytes(grant_dir / "state", grant_record_bytes(incarnation, int(generation), "pending"), mode=0o400)
            _atomic_write_bytes(slot_dir / "proof" / "relay", bytes.fromhex(proof_hex), mode=0o600)
            self._populate_slot_source(slot_dir / "source", relay_kind=relay_kind)

            mcs = self.relay_mcs_levels[int(idx)]
            max_conns = _BRIDGE_MAX_CONNS_CLAUDE_T2C if relay_kind == _RELAY_KIND_CLAUDE_T2C else _BRIDGE_MAX_CONNS
            listener = bind_mcs_unix_listener(
                slot_dir / "p" / "provider.sock", mcs, set_sock_con=self.set_sock_con, backlog=max_conns,
            )
            bridge = UnixSocketBridge(listener, upstream_sock, max_conns=max_conns)
            bridge.start()

            relay_script = "/source/t2c_relay.py" if relay_kind == _RELAY_KIND_CLAUDE_T2C else "/source/session_relay.py"
            ready_path = slot_dir / "ready.log"
            cid = self._pm(
                "create", "--pull=never", "--name", f"{self.pod_name}-relay-{idx}", "--pod", self.pod_id,
                _LABEL_OPT, _LABEL_SANDBOX, _LABEL_OPT, _LABEL_REMOTE,
                _LABEL_OPT, f"oc.instance={self.instance}", _LABEL_OPT, "oc.role=provider-relay",
                _LABEL_OPT, f"oc.provider-slot={idx}",
                "--http-proxy=false", "--image-volume=ignore",
                "--log-driver=k8s-file", "--log-opt", f"path={ready_path}", "--log-opt", "max-size=64kb",
                "--restart=no", "--user=0:0", "--ipc=private", "--pid=private", "--cgroupns=private",
                "--cap-drop=ALL", _SECURITY_OPT, "no-new-privileges",
                _SECURITY_OPT, f"seccomp={self.seccomp_path}",
                _SECURITY_OPT, f"label=level:{mcs}",
                "--ulimit", "core=0", "--read-only", "--pids-limit=64",
                f"--memory={RELAY_MEMORY_LIMIT}", f"--memory-swap={RELAY_MEMORY_LIMIT}",
                _VOLUME_OPT, f"{slot_dir / 'source'}:/source:ro,Z,nosuid,nodev,noexec",
                _VOLUME_OPT, f"{slot_dir / 'p'}:/provider:ro,Z,nosuid,nodev,noexec",
                _VOLUME_OPT, f"{grant_dir}:/grant:ro,Z,nosuid,nodev,noexec",
                _VOLUME_OPT, f"{slot_dir / 'proof'}:/proof:ro,Z,nosuid,nodev,noexec",
                self.relay_image_id,
                "python3", "-B", relay_script,
                incarnation, str(generation), str(remote_deadline_ns), str(port), "--verify-ready",
            ).strip()
            _validate_hex(cid, _HEX64_RE, "relay_container_id")
        except BaseException:
            if bridge is not None:
                bridge.close()
            with contextlib.suppress(OSError):
                fcntl.flock(lifetime_fd, fcntl.LOCK_UN)
                os.close(lifetime_fd)
            raise
        return _SlotRuntime(
            index=int(idx),
            port=int(port),
            incarnation=incarnation,
            generation=int(generation),
            mcs_level=mcs,
            slot_dir=slot_dir,
            ready_path=ready_path,
            lifetime_fd=lifetime_fd,
            bridge=bridge,
            relay_kind=relay_kind,
            container_id=cid,
        )

    def op_bind_bridges_and_create_relays(self, params: Mapping[str, object]) -> dict[str, object]:
        _require(bool(self.session_id) and not self.slots, _ERR_INVALID_PHASE, "Session not ready for relay creation")
        raw_slots = params.get("slots")
        _require(
            isinstance(raw_slots, list) and len(raw_slots) == self.slot_count,
            "invalid_slots",
            "slots list must match prepared slot_count",
        )
        upstream_socks = self._wait_for_tunnel_sockets()
        remote_deadline_ns = time.monotonic_ns() + self.ttl_seconds * 1_000_000_000
        seen_ports: set[int] = set()
        for idx, spec in enumerate(raw_slots):  # type: ignore[arg-type]
            _require(isinstance(spec, dict), "invalid_slot_spec", "Slot spec must be a JSON object")
            slot_rt = self._create_one_relay(spec, upstream_socks[idx], remote_deadline_ns, seen_ports)
            self.slots.append(slot_rt)
        return {"relay_container_ids": [s.container_id for s in self.slots]}

    def op_inspect_relays_prestart(self, _params: Mapping[str, object]) -> dict[str, object]:
        _require(bool(self.slots), _ERR_INVALID_PHASE, "No relays created to inspect")
        pod_inspect = json.loads(self._pm("pod", "inspect", self.pod_id))
        relays = [
            {"index": slot.index, "inspect": json.loads(self._pm("container", "inspect", slot.container_id))}
            for slot in self.slots
        ]
        self.relays_inspected = True
        return {"pod": pod_inspect, "relays": relays}

    def _wait_for_ready_mac(self, ready_path: Path) -> str:
        deadline = time.monotonic() + self.ready_wait_s
        while True:
            text = ""
            try:
                pfd = _open_private_dir_fd(ready_path.parent)
            except WorkerError:
                pfd = -1
            if pfd >= 0:
                try:
                    raw = _read_bounded_regular_file(pfd, ready_path.name, 65_536)
                finally:
                    os.close(pfd)
                if raw is not None:
                    text = raw.decode("utf-8", errors="ignore")
            match = _READY_LINE_RE.search(text)
            if match:
                return match.group(1)
            if time.monotonic() >= deadline:
                raise WorkerError("relay_ready_timeout", "Timed out waiting for OC_RELAY_READY marker")
            time.sleep(0.02)

    def op_start_relays_and_verify(self, _params: Mapping[str, object]) -> dict[str, object]:
        _require(bool(self.slots) and self.relays_inspected, _ERR_INVALID_PHASE, "Relays must be inspected before starting")
        results: list[dict[str, object]] = []
        for slot in self.slots:
            self._pm("start", slot.container_id)
            ready_mac = self._wait_for_ready_mac(slot.ready_path)
            pid_raw = self._pm("container", "inspect", _FMT_OPT, "{{.State.Pid}}", slot.container_id).strip()
            _require(pid_raw.isdecimal() and int(pid_raw) > 0, "relay_pid_invalid", "Relay container PID unavailable")
            proc_label = self.read_proc_label(int(pid_raw))
            mount_labels = {
                name: self.read_xattr(slot.slot_dir / leaf)
                for name, leaf in (("/source", "source"), ("/provider", "p"), ("/grant", "grant"), ("/proof", "proof"))
            }
            results.append(
                {
                    "index": slot.index,
                    "ready_mac_hex": ready_mac,
                    "process_label": proc_label,
                    "mount_labels": mount_labels,
                }
            )
        self.relays_verified = True
        return {"relays": results}

    def _stage_agent_claude_files(self, claude_routes_bytes: bytes) -> tuple[Path, Path, Path]:
        _require(self.session_dir is not None, _ERR_INVALID_PHASE, "Session directories unavailable")
        shim_bytes = self.relay_source_files.get(_CLAUDE_SHIM_NAME)
        _require(
            isinstance(shim_bytes, bytes) and bool(shim_bytes),
            "missing_claude_shim",
            "Verified t2c_shim.py is unavailable",
        )
        agent_claude_dir = _ensure_private_chain(self.session_dir, ("agent-claude",))  # type: ignore[arg-type]
        shim_path = agent_claude_dir / "shim"
        routes_path = agent_claude_dir / "routes.json"
        empty_cfg_dir = _ensure_private_chain(agent_claude_dir, ("empty-config",))
        _atomic_write_bytes(shim_path, shim_bytes, mode=0o500)  # type: ignore[arg-type]
        _atomic_write_bytes(routes_path, claude_routes_bytes, mode=0o400)
        efd = _open_private_dir_fd(empty_cfg_dir)
        try:
            _require(not os.listdir(efd), "invalid_empty_config", "Claude empty-config directory must be empty")
            os.fchmod(efd, 0o500)
        finally:
            os.close(efd)
        return shim_path, routes_path, empty_cfg_dir

    def _hash_staged_shim_on_disk(self, shim_path: Path) -> str:
        uid = os.geteuid()
        dfd = _open_private_dir_fd(shim_path.parent)
        try:
            try:
                sfd = os.open(shim_path.name, _REG_OPEN_FLAGS, dir_fd=dfd)
            except OSError as exc:
                raise WorkerError("invalid_claude_shim_custody", "Staged Claude shim could not be opened safely") from exc
            try:
                st = os.fstat(sfd)
                _require(
                    stat.S_ISREG(st.st_mode)
                    and st.st_uid == uid
                    and st.st_nlink == 1
                    and stat.S_IMODE(st.st_mode) == 0o500
                    and 1 <= st.st_size <= _CLAUDE_L3_MAX_BYTES,
                    "invalid_claude_shim_custody",
                    "Staged Claude shim failed on-disk custody verification",
                )
                raw = _read_bounded_fd(sfd, _CLAUDE_L3_MAX_BYTES)
                _require(raw is not None and bool(raw), "invalid_claude_shim_custody", "Staged Claude shim read failed")
                return hashlib.sha256(raw).hexdigest()  # type: ignore[arg-type]
            finally:
                os.close(sfd)
        finally:
            os.close(dfd)

    def _collect_claude_prestart_attestation(
        self, shim_path: Path, empty_cfg_dir: Path,
    ) -> dict[str, object]:
        efd = _open_private_dir_fd(empty_cfg_dir)
        try:
            empty_ok = not os.listdir(efd)
        finally:
            os.close(efd)
        shim_sha256 = self._hash_staged_shim_on_disk(shim_path)
        return {
            "claude_shim_sha256": shim_sha256,
            "claude_empty_config_empty": empty_ok,
        }

    def _collect_claude_attestation(
        self, shim_path: Path, routes_path: Path, empty_cfg_dir: Path,
    ) -> dict[str, object]:
        attestation = self._collect_claude_prestart_attestation(shim_path, empty_cfg_dir)
        attestation["claude_mount_labels"] = {
            "/run/oc-claude/shim": self.read_xattr(shim_path),
            "/etc/oc-claude/routes.json": self.read_xattr(routes_path),
            "/run/oc-claude/empty-config": self.read_xattr(empty_cfg_dir),
        }
        return attestation

    def _stage_opencode_xdg_dir(self) -> Path:
        assert self.session_dir is not None
        xdg_dir = _ensure_private_chain(self.session_dir, ("opencode-xdg",))
        _ensure_private_chain(xdg_dir, ("opencode",))
        restore_path = xdg_dir / _OPENCODE_XDG_RESTORE_NAME
        _atomic_write_bytes(restore_path, _OPENCODE_XDG_RESTORE_SCRIPT, mode=0o400)
        _verify_opencode_xdg_dir_fd(xdg_dir)
        return xdg_dir

    def op_create_agent_and_inspect(self, params: Mapping[str, object]) -> dict[str, object]:
        _require(
            bool(self.slots) and self.relays_verified and not self.agent_created_id and not self.agent_container_id,
            _ERR_INVALID_PHASE,
            "Relays must be started and verified before creating agent",
        )
        _require(
            self.session_dir is not None and self.seccomp_path is not None and self.workspace_dir is not None,
            _ERR_INVALID_PHASE,
            "Session directories unavailable",
        )
        opencode_json = params.get("opencode_json")
        agent_mem = params.get("agent_mem", "4g")
        _require(isinstance(opencode_json, dict), "invalid_opencode_json", "opencode_json must be a JSON object")
        _require(isinstance(agent_mem, str) and bool(_MEM_RE.fullmatch(agent_mem)), "invalid_agent_mem", "Invalid agent_mem")
        agent_cwd = _validate_agent_cwd(params.get("cwd"), self.workspace_dir)
        agent_term = _validate_agent_term(params.get("term"))

        claude_ports = {slot.port for slot in self.slots if slot.relay_kind == _RELAY_KIND_CLAUDE_T2C}
        claude_routes_bytes = _validate_claude_routes(
            params.get("claude_routes"), claude_ports=claude_ports, opencode_json=opencode_json,  # type: ignore[arg-type]
        )
        if claude_routes_bytes is not None:
            findings = scan_remote_workspace_claude_credentials(self.workspace_dir, agent_cwd=agent_cwd)
            _require(
                not findings,
                _ERR_COMPETING_CLAUDE_CREDS,
                f"Competing Claude credential state refused: {findings[0]}" if findings else "",
            )

        agent_cfg_dir = _ensure_private_chain(self.session_dir, ("agent-cfg",))  # type: ignore[arg-type]
        cfg_file = agent_cfg_dir / "opencode.json"
        _atomic_write_bytes(cfg_file, json.dumps(opencode_json, sort_keys=True).encode("utf-8"), mode=0o400)
        xdg_dir = self._stage_opencode_xdg_dir()

        claude_staged: tuple[Path, Path, Path] | None = None
        extra_mounts: list[str] = []
        extra_env: list[str] = []
        if claude_routes_bytes is not None:
            claude_staged = self._stage_agent_claude_files(claude_routes_bytes)
            shim_path, routes_path, empty_cfg_dir = claude_staged
            extra_mounts = [
                _VOLUME_OPT, f"{shim_path}:/run/oc-claude/shim:ro,Z,nosuid,nodev",
                _VOLUME_OPT, f"{routes_path}:/etc/oc-claude/routes.json:ro,Z,nosuid,nodev,noexec",
                _VOLUME_OPT, f"{empty_cfg_dir}:/run/oc-claude/empty-config:ro,Z,nosuid,nodev,noexec",
            ]
            extra_env = [
                _ENV_OPT, "OPENCODE_CLAUDE_PATH=/run/oc-claude/shim",
                _ENV_OPT, "CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config",
            ]

        self.agent_create_attempted = True
        cid = self._pm(
            "create", "-it", "--pull=never", "--name", f"{self.pod_name}-agent", "--pod", self.pod_id,
            _LABEL_OPT, _LABEL_SANDBOX, _LABEL_OPT, _LABEL_REMOTE,
            _LABEL_OPT, f"oc.instance={self.instance}", _LABEL_OPT, f"oc.session={self.session_id}",
            _LABEL_OPT, "oc.role=agent",
            "--http-proxy=false", "--image-volume=ignore", "--restart=no",
            "--cap-drop=ALL", _SECURITY_OPT, "no-new-privileges",
            _SECURITY_OPT, f"seccomp={self.seccomp_path}",
            _SECURITY_OPT, f"label=level:{self.agent_mcs_level}",
            "--ulimit", "core=0", "--pids-limit=512",
            f"--memory={agent_mem}", f"--memory-swap={agent_mem}",
            _VOLUME_OPT, f"{self.workspace_dir}:/sandbox:rw,Z,nosuid,nodev",
            _VOLUME_OPT, f"{cfg_file}:/etc/opencode/opencode.json:ro,Z,nosuid,nodev,noexec",
            _VOLUME_OPT, f"{xdg_dir}:{_OPENCODE_XDG_MOUNT}:ro,Z,nosuid,nodev,noexec",
            *extra_mounts,
            "-w", agent_cwd,
            _ENV_OPT, f"OC_INSTANCE={self.instance}",
            _ENV_OPT, f"PATH={_AGENT_PATH}",
            _ENV_OPT, f"TERM={agent_term}",
            _ENV_OPT, "OPENCODE_CONFIG=/etc/opencode/opencode.json",
            _ENV_OPT, "OPENCODE_CONFIG_PROJECT_DISABLE=true",
            _ENV_OPT, "OPENCODE_DISABLE_MODELS_FETCH=true",
            _ENV_OPT, "OPENCODE_DISABLE_FREE_MODELS=true",
            _ENV_OPT, "OPENCODE_DISABLE_AUTOUPDATE=true",
            _ENV_OPT, "OPENCODE_DISABLE_CLAUDE_CODE=true",
            _ENV_OPT, f"XDG_CONFIG_HOME={_OPENCODE_XDG_MOUNT}",
            _ENV_OPT, f"BASH_ENV={_OPENCODE_XDG_MOUNT}/{_OPENCODE_XDG_RESTORE_NAME}",
            _ENV_OPT, f"ENV={_OPENCODE_XDG_MOUNT}/{_OPENCODE_XDG_RESTORE_NAME}",
            *extra_env,
            self.agent_image_id,
            # As on the workstation: the background service cannot write into the read-only
            # XDG_CONFIG_HOME, so OpenCode runs its own private server.
            "--standalone",
        ).strip()
        _validate_hex(cid, _HEX64_RE, "agent_container_id")
        self.agent_created_id = cid
        self.opencode_xdg_dir = xdg_dir
        self.claude_staged_paths = claude_staged
        agent_inspect = json.loads(self._pm("container", "inspect", cid))
        xdg_valid, xdg_empty = _verify_opencode_xdg_dir_fd(xdg_dir)
        reply: dict[str, object] = {
            "agent_container_id": cid,
            "agent_inspect": agent_inspect,
            "opencode_xdg_valid": xdg_valid,
            "opencode_xdg_empty": xdg_empty,
            "grants_active": False,
        }
        if claude_staged is not None:
            reply.update(self._collect_claude_prestart_attestation(claude_staged[0], claude_staged[2]))
        return reply

    def _inspect_agent_for_verify(self) -> list[dict[str, object]] | None:
        args = ("container", "inspect", self.agent_created_id)
        try:
            if self.podman_run is _default_podman_run:
                raw = _default_podman_run(self.podman_bin, args, timeout_s=self.verify_inspect_timeout_s)
            else:
                raw = self.podman_run(self.podman_bin, args)
        except WorkerError as exc:
            if exc.code == "podman_timeout":
                return None
            raise
        agent_inspect = json.loads(raw)
        _require(
            isinstance(agent_inspect, list) and len(agent_inspect) == 1 and isinstance(agent_inspect[0], dict),
            "invalid_agent_inspect",
            "Expected single container inspect object for remote agent",
        )
        return agent_inspect

    def op_verify_agent_started(self, params: Mapping[str, object]) -> dict[str, object]:
        _require(
            not self.retired
            and bool(self.slots)
            and self.relays_verified
            and bool(self.agent_created_id)
            and self.opencode_xdg_dir is not None,
            _ERR_INVALID_PHASE,
            "Agent container must be created before verifying start",
        )
        req_cid = params.get("agent_container_id")
        if req_cid is not None:
            _require(
                req_cid == self.agent_created_id,
                _ERR_INVALID_PHASE,
                "Requested agent_container_id does not match created agent",
            )
        agent_inspect = self._inspect_agent_for_verify()
        if agent_inspect is None:
            return {"status": "created", "busy": True, "agent_container_id": self.agent_created_id}
        entry = agent_inspect[0]
        state = entry.get("State")
        _require(isinstance(state, dict), "invalid_agent_inspect", "Agent inspect missing State object")
        status = state.get("Status")
        if status == "created":
            return {"status": "created", "agent_container_id": self.agent_created_id}
        if isinstance(status, str) and status in _AGENT_DEAD_STATUSES:
            raise WorkerError(
                "agent_exited_before_start",
                f"Remote agent container transitioned to '{status}' before starting",
            )
        _require(status == "running", "agent_unexpected_status", f"Unexpected remote agent status: {status}")
        _require(
            entry.get("Image") == self.agent_image_id,
            "agent_image_mismatch",
            "Running remote agent image does not match prepared image",
        )
        pid = state.get("Pid")
        _require(type(pid) is int and pid > 0, "invalid_agent_pid", "Running remote agent has invalid PID")
        process_label = self.read_proc_label(pid)
        xdg_dir = self.opencode_xdg_dir
        assert xdg_dir is not None
        xdg_valid, xdg_empty = _verify_opencode_xdg_dir_fd(xdg_dir)
        _require(
            xdg_valid and xdg_empty,
            "invalid_opencode_xdg",
            "Staged opencode-xdg/opencode directory must be empty before activating grants",
        )
        xdg_labels = {
            _OPENCODE_XDG_MOUNT: self.read_xattr(xdg_dir),
            f"{_OPENCODE_XDG_MOUNT}/opencode": self.read_xattr(xdg_dir / "opencode"),
            f"{_OPENCODE_XDG_MOUNT}/{_OPENCODE_XDG_RESTORE_NAME}": self.read_xattr(
                xdg_dir / _OPENCODE_XDG_RESTORE_NAME
            ),
        }
        reply: dict[str, object] = {
            "status": "running",
            "agent_container_id": self.agent_created_id,
            "agent_image_id": self.agent_image_id,
            "agent_inspect": agent_inspect,
            "process_label": process_label,
            "opencode_xdg_valid": xdg_valid,
            "opencode_xdg_empty": xdg_empty,
            "opencode_xdg_mount_labels": xdg_labels,
        }
        if self.claude_staged_paths is not None:
            reply.update(self._collect_claude_attestation(*self.claude_staged_paths))
        self.agent_container_id = self.agent_created_id
        self.agent_started_verified = True
        return reply

    def op_activate_grants(self, params: Mapping[str, object]) -> dict[str, object]:
        _require(
            not self.retired and self.agent_started_verified and bool(self.agent_container_id),
            "agent_not_verified",
            "Remote agent container must be verified running before activating grants",
        )
        req_cid = params.get("agent_container_id")
        if req_cid is not None:
            _require(
                req_cid == self.agent_container_id,
                _ERR_INVALID_PHASE,
                "Requested agent_container_id does not match verified agent",
            )
        for slot in self.slots:
            _atomic_write_bytes(
                slot.slot_dir / "grant" / "state",
                grant_record_bytes(slot.incarnation, slot.generation, "active"),
                mode=0o400,
            )
        return {"agent_container_id": self.agent_container_id, "grants_active": True}

    def revoke_relays_fail_closed(self, *, remove_pod: bool, purge_workspace: bool = False) -> bool:
        """Immediately revoke all relay grants, close bridges, release LOCK_EX, and stop relays."""
        if self.retired:
            return not remove_pod or not self.pod_id
        self.retired = True
        for slot in self.slots:
            with contextlib.suppress(OSError):
                _atomic_write_bytes(
                    slot.slot_dir / "grant" / "state",
                    grant_record_bytes(slot.incarnation, slot.generation, "terminal"),
                    mode=0o400,
                )
            slot.bridge.close()
            with contextlib.suppress(OSError):
                fcntl.flock(slot.lifetime_fd, fcntl.LOCK_UN)
                os.close(slot.lifetime_fd)
            with contextlib.suppress(WorkerError):
                self._pm("rm", "-f", slot.container_id)
        pod_removed = not remove_pod or not self.pod_id
        if not pod_removed:
            try:
                self._pm("pod", "rm", "-f", self.pod_id)
            except WorkerError:
                pass
            else:
                self.pod_id = ""
                pod_removed = True
        if self.session_dir is not None:
            with contextlib.suppress(OSError, WorkerError):
                _safe_rmtree_child(self.session_dir.parent, self.session_dir.name)
        if self.workspace_reused and not self.agent_container_id and pod_removed:
            self._reconcile_reused_active_json()
        elif purge_workspace and pod_removed:
            self._rollback_session_workspace()
        return pod_removed

    def _live_label_matches_mcs(self, ws_dir: Path, mcs_level: str) -> bool:
        transfer_mod = _load_transfer_module()
        try:
            live_label = self.read_xattr(ws_dir)
            transfer_mod.verify_workspace_selinux_label(live_label, mcs_level)
        except (transfer_mod.TransferError, OSError):
            return False
        return True

    def _reconcile_reused_active_json(self) -> None:
        if self.previous_active_json is None or self.workspace_dir is None or not self.instance:
            return
        if self.agent_create_attempted and self._live_label_matches_mcs(self.workspace_dir, self.agent_mcs_level):
            return
        inst_parent = self.work_root / self.instance
        with contextlib.suppress(OSError, WorkerError):
            _restore_active_json(inst_parent, self.previous_active_json)

    def _rollback_session_workspace(self) -> None:
        if self.workspace_reused or self.workspace_dir is None or not self.instance:
            return
        inst_parent = self.work_root / self.instance
        if self.workspace_dir.parent != inst_parent or not _WS_CHILD_RE.fullmatch(self.workspace_dir.name):
            return
        with contextlib.suppress(OSError, WorkerError):
            _safe_rmtree_child(inst_parent, self.workspace_dir.name)
        with contextlib.suppress(OSError, WorkerError):
            _restore_active_json(inst_parent, self.previous_active_json)

    def _push_workspace_phase_refusal(self) -> str | None:
        if not self.session_id or self.workspace_dir is None or self.retired:
            return "Session not prepared for workspace push"
        if self.workspace_reused:
            return "Workspace push refused on reused workspace"
        if self.agent_created_id or self.agent_container_id:
            return "Workspace push refused after agent creation"
        if self.workspace_pushed:
            return "Workspace already pushed for session"
        return None

    def op_push_workspace(self, params: Mapping[str, object], tar_stream: "_FixedLengthRpcStream") -> dict[str, object]:
        raw_len = params.get("tar_bytes")
        if type(raw_len) is not int or not (1 <= raw_len <= _MAX_PUSH_WIRE_BYTES):
            self.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            raise WorkerError(
                "invalid_tar_bytes",
                "tar_bytes must be a positive integer within transfer limit",
                fatal=True,
            )
        refusal_msg = self._push_workspace_phase_refusal()
        if refusal_msg is not None:
            try:
                tar_stream.drain_remaining()
            except (WorkerError, OSError) as exc:
                self.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
                raise WorkerError("workspace_push_desync", str(exc), fatal=True) from exc
            raise WorkerError(_ERR_INVALID_PHASE, refusal_msg)
        transfer_mod = _load_transfer_module()
        try:
            summary = transfer_mod.extract_into_prepared_workspace(tar_stream, workspace_dir=self.workspace_dir)
            tar_stream.drain_remaining()
        except (transfer_mod.TransferError, WorkerError, OSError) as exc:
            self.revoke_relays_fail_closed(remove_pod=True, purge_workspace=True)
            raise WorkerError("workspace_push_failed", str(exc), fatal=True) from exc
        self.workspace_pushed = True
        return {
            "workspace_dir": str(self.workspace_dir),
            "file_count": summary.file_count,
            "total_bytes": summary.total_bytes,
        }

    def op_retire(self, params: Mapping[str, object]) -> dict[str, object]:
        purge = bool(params.get("purge_workspace", False))
        pod_removed = self.revoke_relays_fail_closed(remove_pod=True, purge_workspace=purge)
        _require(pod_removed, "pod_retire_failed", "Remote pod removal did not complete")
        return {"retired": True}


def _parse_rpc_request(raw_line: bytes) -> tuple[int, str, dict[str, object]]:
    _require(len(raw_line) <= _MAX_RPC_LINE_BYTES, "rpc_line_too_large", "RPC request exceeds 1 MiB")
    try:
        obj = json.loads(raw_line.decode("utf-8"))
    except ValueError as exc:
        raise WorkerError("invalid_json", "RPC request must be valid UTF-8 JSON") from exc
    _require(isinstance(obj, dict), "invalid_rpc", "RPC request must be a JSON object")
    _require(obj.get("v") == 1, "unsupported_version", "RPC protocol version must be 1")
    req_id = obj.get("id")
    op = obj.get("op")
    params = obj.get("params")
    _require(type(req_id) is int and req_id >= 0, "invalid_id", "RPC id must be a non-negative integer")
    _require(isinstance(op, str) and bool(op), "invalid_op", "RPC op must be a non-empty string")
    _require(isinstance(params, dict), "invalid_params", "RPC params must be a JSON object")
    return int(req_id), op, params


def _write_rpc_reply(out_stream: object, payload: dict[str, object]) -> None:
    encoded = (json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    out_stream.write(encoded)  # type: ignore[attr-defined]
    out_stream.flush()  # type: ignore[attr-defined]


def _stream_fileno(in_stream: object) -> int | None:
    fn = getattr(in_stream, "fileno", None)
    if fn is None:
        return None
    try:
        return int(fn())
    except (OSError, ValueError):
        return None


def _poll_fd_timeout(deadline: float | None, monotonic: Callable[[], float]) -> float | None:
    if deadline is None:
        return 0.05
    remaining = deadline - monotonic()
    return None if remaining <= 0 else min(0.05, remaining)


def _read_fd_line_until_deadline(
    fd: int,
    deadline: float | None,
    *,
    monotonic: Callable[[], float],
) -> bytes | None:
    buf = bytearray()
    while True:
        timeout = _poll_fd_timeout(deadline, monotonic)
        if timeout is None:
            return None
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            continue
        ch = os.read(fd, 1)
        if not ch:
            return bytes(buf)
        buf.extend(ch)
        if len(buf) > _MAX_RPC_LINE_BYTES or ch == b"\n":
            return bytes(buf)


def _next_rpc_line(
    in_stream: object,
    fd: int | None,
    deadline: float | None,
    *,
    monotonic: Callable[[], float],
) -> bytes | None:
    if fd is not None:
        return _read_fd_line_until_deadline(fd, deadline, monotonic=monotonic)
    if deadline is not None and monotonic() >= deadline:
        return None
    return in_stream.readline(_MAX_RPC_LINE_BYTES + 1)  # type: ignore[attr-defined]


class _FixedLengthRpcStream(io.RawIOBase):
    """Exact-length binary reader over serve-session stdin with deadline enforcement."""

    def __init__(
        self,
        in_stream: object,
        fd: int | None,
        total_bytes: int,
        *,
        deadline: float | None,
        monotonic: Callable[[], float],
    ) -> None:
        self._in_stream = in_stream
        self._fd = fd
        self._remaining = total_bytes
        self._deadline = deadline
        self._monotonic = monotonic

    def readable(self) -> bool:
        return True

    def _read_some(self, n: int) -> bytes:
        if self._fd is not None:
            while True:
                timeout = _poll_fd_timeout(self._deadline, self._monotonic)
                if timeout is None:
                    raise WorkerError("workspace_push_timeout", "Timed out reading workspace tar stream")
                ready, _, _ = select.select([self._fd], [], [], timeout)
                if ready:
                    return os.read(self._fd, n)
        if self._deadline is not None and self._monotonic() >= self._deadline:
            raise WorkerError("workspace_push_timeout", "Timed out reading workspace tar stream")
        return self._in_stream.read(n)  # type: ignore[attr-defined]

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        want = 65_536 if size is None or size < 0 else min(size, 65_536)
        chunk = self._read_some(min(want, self._remaining))
        if not chunk:
            raise WorkerError("workspace_push_truncated", "Unexpected EOF reading workspace tar stream")
        self._remaining -= len(chunk)
        return chunk

    def drain_remaining(self) -> None:
        while self._remaining > 0:
            self.read(min(65_536, self._remaining))


def _dispatch_rpc_op(
    supervisor: RemoteSessionSupervisor,
    handlers: Mapping[str, Callable[[Mapping[str, object]], dict[str, object]]],
    op: str,
    params: Mapping[str, object],
    *,
    in_stream: object,
    fd: int | None,
    deadline: float | None,
    monotonic: Callable[[], float],
) -> dict[str, object]:
    if op == "push-workspace":
        raw_len = params.get("tar_bytes")
        stream_len = raw_len if type(raw_len) is int and 1 <= raw_len <= _MAX_PUSH_WIRE_BYTES else 0
        stream = _FixedLengthRpcStream(in_stream, fd, stream_len, deadline=deadline, monotonic=monotonic)
        return supervisor.op_push_workspace(params, stream)
    handler = handlers.get(op)
    _require(handler is not None, "unknown_op", f"Unknown RPC op: {op}")
    return handler(params)  # type: ignore[misc]


def serve_session_loop(
    supervisor: RemoteSessionSupervisor,
    in_stream: object,
    out_stream: object,
    *,
    monotonic: Callable[[], float] = time.monotonic,
) -> None:
    """Serve framed JSON-lines RPC until retire, stdin EOF, or ttl_seconds deadline."""
    handlers = {
        "prepare-session": supervisor.op_prepare_session,
        "bind-bridges-and-create-relays": supervisor.op_bind_bridges_and_create_relays,
        "inspect-relays-prestart": supervisor.op_inspect_relays_prestart,
        "start-relays-and-verify": supervisor.op_start_relays_and_verify,
        "create-agent-and-inspect": supervisor.op_create_agent_and_inspect,
        "verify-agent-started": supervisor.op_verify_agent_started,
        "activate-grants": supervisor.op_activate_grants,
        "retire": supervisor.op_retire,
    }
    fd = _stream_fileno(in_stream)
    deadline: float | None = None
    try:
        while True:
            raw_line = _next_rpc_line(in_stream, fd, deadline, monotonic=monotonic)
            if not raw_line:
                break
            req_id = 0
            try:
                req_id, op, params = _parse_rpc_request(raw_line)
                result = _dispatch_rpc_op(
                    supervisor, handlers, op, params,
                    in_stream=in_stream, fd=fd, deadline=deadline, monotonic=monotonic,
                )
                if op == "prepare-session" and supervisor.ttl_seconds > 0:
                    deadline = monotonic() + supervisor.ttl_seconds
                _write_rpc_reply(out_stream, {"v": 1, "id": req_id, "ok": True, "result": result})
                if op == "retire":
                    break
            except WorkerError as exc:
                _write_rpc_reply(
                    out_stream,
                    {"v": 1, "id": req_id, "ok": False, "error": {"code": exc.code, "message": exc.message}},
                )
                if exc.fatal or supervisor.retired:
                    break
    finally:
        # On unexpected stdin EOF/drop or TTL expiry: revoke grants & stop relays immediately.
        supervisor.revoke_relays_fail_closed(remove_pod=False)


def _read_active_json_bytes(inst_parent: Path) -> bytes | None:
    inst_fd = _open_private_dir_fd(inst_parent)
    try:
        return _read_bounded_regular_file(inst_fd, _ACTIVE_JSON_NAME, 16_384)
    finally:
        os.close(inst_fd)


def _prepare_instance_workspace(
    checked_work: Path,
    instance: str,
    *,
    push_workspace: bool,
) -> tuple[Path, Path, bool, bytes | None]:
    inst_parent = _ensure_private_chain(checked_work, (instance,))
    prev_active = _read_active_json_bytes(inst_parent)
    if not push_workspace:
        prev_meta = lookup_active_workspace(checked_work, instance)
        prev_ws = (prev_meta or {}).get("workspace_dir", "")
        if _is_valid_workspace_child(checked_work, instance, prev_ws):
            return inst_parent, Path(prev_ws), True, prev_active
    ws_dir = _ensure_private_chain(inst_parent, (f"ws-{uuid.uuid4().hex[:12]}",))
    return inst_parent, ws_dir, False, prev_active


def _restore_active_json(inst_parent: Path, previous_active_json: bytes | None) -> None:
    if previous_active_json is not None:
        _atomic_write_bytes(inst_parent / _ACTIVE_JSON_NAME, previous_active_json, mode=0o600)
        return
    inst_fd = _open_private_dir_fd(inst_parent)
    try:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(_ACTIVE_JSON_NAME, dir_fd=inst_fd)
    finally:
        os.close(inst_fd)


def _count_instance_workspaces(root: Path, instance: str) -> int:
    try:
        rfd = _open_private_dir_fd(root)
    except WorkerError:
        return 0
    try:
        try:
            ifd = _open_private_dir_fd(instance, parent_fd=rfd)
        except WorkerError:
            return 0
        try:
            with os.scandir(ifd) as entries:
                return sum(
                    1 for entry in entries
                    if _WS_CHILD_RE.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False)
                )
        finally:
            os.close(ifd)
    finally:
        os.close(rfd)


def _validate_claude_route_entry(entry: object, claude_ports: set[int]) -> tuple[int, str]:
    _require(
        isinstance(entry, dict) and set(entry) == {"port", "worker_token"},
        _ERR_INVALID_CLAUDE_ROUTES,
        "Invalid claude_routes entry",
    )
    port = entry["port"]  # type: ignore[index]
    token = entry["worker_token"]  # type: ignore[index]
    _require(
        type(port) is int and port in claude_ports,
        _ERR_INVALID_CLAUDE_ROUTES,
        "claude_routes port does not match an active claude_t2c slot",
    )
    _require(
        isinstance(token, str) and 16 <= len(token) <= 256 and all(33 <= ord(ch) < 127 for ch in token),
        _ERR_INVALID_CLAUDE_ROUTES,
        "Invalid claude_routes worker_token",
    )
    return int(port), str(token)


def _validate_claude_routes(
    claude_routes: object,
    *,
    claude_ports: set[int],
    opencode_json: Mapping[str, object],
) -> bytes | None:
    providers = opencode_json.get("providers")
    singular_providers = opencode_json.get("provider")
    _require(
        not (isinstance(singular_providers, dict) and _CLAUDE_AGENT_PROVIDER in singular_providers),
        _ERR_INVALID_CLAUDE_ROUTES,
        "singular provider.claude-agent is forbidden",
    )
    if not claude_ports:
        _require(claude_routes is None, _ERR_INVALID_CLAUDE_ROUTES, "claude_routes forbidden without claude_t2c slots")
        _require(
            not (isinstance(providers, dict) and _CLAUDE_AGENT_PROVIDER in providers),
            _ERR_INVALID_CLAUDE_ROUTES,
            "claude-agent provider forbidden without claude_t2c slots",
        )
        return None
    _require(
        isinstance(claude_routes, dict) and set(claude_routes) == {"models", "default_route"},
        _ERR_INVALID_CLAUDE_ROUTES,
        "claude_routes must contain only models and default_route",
    )
    try:
        encoded = json.dumps(
            claude_routes, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise WorkerError(_ERR_INVALID_CLAUDE_ROUTES, "claude_routes is not valid finite JSON") from exc
    _require(len(encoded) <= _MAX_CLAUDE_ROUTES_BYTES, _ERR_INVALID_CLAUDE_ROUTES, "claude_routes exceeds 64 KiB limit")
    models = claude_routes["models"]  # type: ignore[index]
    _require(isinstance(models, dict) and bool(models), _ERR_INVALID_CLAUDE_ROUTES, "claude_routes models must be non-empty")
    referenced_ports: set[int] = set()
    port_tokens: dict[int, str] = {}
    model_pairs: set[tuple[int, str]] = set()
    for model_id, entry in models.items():
        _require(
            isinstance(model_id, str) and bool(_CLAUDE_OPAQUE_MODEL_RE.fullmatch(model_id)),
            _ERR_INVALID_CLAUDE_ROUTES,
            "Invalid opaque claude model identifier",
        )
        port, token = _validate_claude_route_entry(entry, claude_ports)
        existing_tok = port_tokens.setdefault(port, token)
        _require(
            existing_tok == token,
            _ERR_INVALID_CLAUDE_ROUTES,
            "Conflicting worker_token for same claude_t2c port",
        )
        referenced_ports.add(port)
        model_pairs.add((port, token))
    default_pair = _validate_claude_route_entry(claude_routes["default_route"], claude_ports)  # type: ignore[index]
    _require(default_pair in model_pairs, _ERR_INVALID_CLAUDE_ROUTES, "default_route must match a listed model route")
    _require(
        referenced_ports == claude_ports,
        _ERR_INVALID_CLAUDE_ROUTES,
        "claude_routes ports must match active claude_t2c slots 1:1",
    )
    ca_block = providers.get(_CLAUDE_AGENT_PROVIDER) if isinstance(providers, dict) else None
    ca_models = ca_block.get("models") if isinstance(ca_block, dict) else None
    _require(
        isinstance(ca_models, dict) and set(ca_models) == set(models),
        _ERR_INVALID_CLAUDE_ROUTES,
        "claude_routes models must match opencode_json claude-agent models 1:1",
    )
    return encoded


def _l3_scan_json_string(text: str, pos: int, end: int) -> int:
    pos += 1
    while pos < end:
        cur = text[pos]
        if cur == "\\":
            pos += 2
        elif cur == '"':
            return pos + 1
        else:
            pos += 1
    return pos


def _l3_scan_line_comment(text: str, pos: int, end: int) -> int:
    pos += 2
    while pos < end and text[pos] not in _CLAUDE_L3_LINE_TERMS:
        pos += 1
    return pos + 1 if pos < end else pos


def _l3_strip_jsonc_comments(text: str) -> str:
    chunks: list[str] = []
    pos = 0
    end = len(text)
    while pos < end:
        if text[pos] == '"':
            next_pos = _l3_scan_json_string(text, pos, end)
            chunks.append(text[pos:next_pos])
            pos = next_pos
        elif text.startswith("//", pos):
            chunks.append("\n")
            pos = _l3_scan_line_comment(text, pos, end)
        elif text.startswith("/*", pos):
            close = text.find("*/", pos + 2)
            if close < 0:
                raise ValueError("unclosed_jsonc_comment")
            chunks.append("\n")
            pos = close + 2
        else:
            chunks.append(text[pos])
            pos += 1
    return "".join(chunks)


def _l3_unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate_json_key")
    return out


def _l3_reject_json_constant(_val: str) -> object:
    raise ValueError("non_finite_json_constant")


def _l3_parse_bounded_json(raw: bytes, *, allow_jsonc: bool = False) -> dict[str, object] | None:
    try:
        text = raw.decode("utf-8", errors="strict")
        obj = json.loads(
            _l3_strip_jsonc_comments(text) if allow_jsonc else text,
            object_pairs_hook=_l3_unique_json_object,
            parse_constant=_l3_reject_json_constant,
        )
    except (ValueError, RecursionError):
        return None
    if type(obj) is not dict:
        return None
    stack: list[tuple[object, int]] = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > _CLAUDE_L3_MAX_JSON_DEPTH:
            return None
        children = node.values() if type(node) is dict else node
        for child in children:
            if type(child) in (dict, list):
                stack.append((child, depth + 1))
    return obj


def _l3_has_competing_auth_json(obj: Mapping[str, object]) -> bool:
    return any(
        type(k) is str and (k in _CLAUDE_L3_PROVIDER_NAMES or k.startswith("claude/")) and bool(v)
        for k, v in obj.items()
    )


def _l3_has_competing_claude_settings(obj: Mapping[str, object]) -> bool:
    if any(obj.get(k) for k in _CLAUDE_L3_SETTINGS_TOP_KEYS):
        return True
    env = obj.get("env")
    if type(env) is dict:
        return any(
            type(k) is str and k.startswith(_CLAUDE_L3_SETTINGS_ENV_PREFIXES) and bool(v)
            for k, v in env.items()
        )
    return False


def _l3_has_competing_claude_json(obj: Mapping[str, object]) -> bool:
    return bool(obj.get("primaryApiKey") or obj.get("oauthAccount") or obj.get("claudeAiOauth"))


def _l3_has_competing_opencode_config(obj: Mapping[str, object]) -> bool:
    providers = obj.get("provider")
    if type(providers) is not dict:
        return False
    for name, entry in providers.items():
        if type(name) is str and (name in _CLAUDE_L3_PROVIDER_NAMES or name.startswith("claude/")) and type(entry) is dict:
            if any(entry.get(k) for k in _CLAUDE_L3_OPTION_KEYS):
                return True
            opts = entry.get("options")
            if type(opts) is dict and any(opts.get(k) for k in _CLAUDE_L3_OPTION_KEYS):
                return True
    return False


def _l3_open_rel_dir(anchor_fd: int, rel_dirs: Sequence[str], *, uid: int) -> tuple[int | None, str]:
    cur_fd = os.dup(anchor_fd)
    for part in rel_dirs:
        try:
            nxt_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
        except FileNotFoundError:
            os.close(cur_fd)
            return None, "missing"
        except OSError:
            os.close(cur_fd)
            return None, "untrusted"
        os.close(cur_fd)
        cur_fd = nxt_fd
        info = os.fstat(cur_fd)
        if info.st_uid != uid:
            os.close(cur_fd)
            return None, "untrusted"
    return cur_fd, "ok"


def _l3_read_candidate(dir_fd: int, filename: str, *, uid: int) -> tuple[bytes | None, str]:
    try:
        fd = os.open(filename, _REG_OPEN_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "untrusted"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > _CLAUDE_L3_MAX_BYTES:
            return None, "untrusted"
        raw = _read_bounded_fd(fd, _CLAUDE_L3_MAX_BYTES)
        if raw is None:
            return None, "untrusted"
        return raw, "ok"
    except OSError:
        return None, "untrusted"
    finally:
        os.close(fd)


def _l3_inspect_candidate(
    anchor_fd: int,
    rel_dirs: Sequence[str],
    filename: str,
    *,
    label: str,
    uid: int,
    predicate: Callable[[Mapping[str, object]], bool] | None,
    allow_jsonc: bool = False,
) -> str | None:
    dir_fd, status = _l3_open_rel_dir(anchor_fd, rel_dirs, uid=uid)
    if dir_fd is None:
        return None if status == "missing" else f"untrusted_cred_candidate:{label}"
    try:
        raw, fstatus = _l3_read_candidate(dir_fd, filename, uid=uid)
    finally:
        os.close(dir_fd)
    if raw is None:
        return None if fstatus == "missing" else f"untrusted_cred_candidate:{label}"
    if predicate is None:
        return f"competing_cred:{label}"
    obj = _l3_parse_bounded_json(raw, allow_jsonc=allow_jsonc)
    if obj is None:
        return f"malformed_cred_candidate:{label}"
    if predicate(obj):
        return f"competing_cred:{label}"
    return None


_CLAUDE_L3_CHECKS: tuple[tuple[tuple[str, ...], str, str, Callable[[Mapping[str, object]], bool] | None, bool], ...] = (
    ((_CLAUDE_L3_DOT_DIR,), ".credentials.json", "claude_credentials_json", None, False),
    ((_CLAUDE_L3_DOT_DIR,), "settings.json", "claude_settings_json", _l3_has_competing_claude_settings, False),
    ((_CLAUDE_L3_DOT_DIR,), "settings.local.json", "claude_settings_local_json", _l3_has_competing_claude_settings, False),
    ((), ".claude.json", "claude_dot_json", _l3_has_competing_claude_json, False),
    ((".local", "share", "opencode"), "auth.json", "opencode_auth_json", _l3_has_competing_auth_json, False),
    ((".config", "opencode"), "opencode.json", "opencode_config_json", _l3_has_competing_opencode_config, False),
    ((".config", "opencode"), "opencode.jsonc", "opencode_config_jsonc", _l3_has_competing_opencode_config, True),
)


def _l3_scan_anchor_fd(anchor_fd: int, *, prefix: str, uid: int) -> list[str]:
    hits: list[str] = []
    for rel_dirs, fname, label, pred, is_jsonc in _CLAUDE_L3_CHECKS:
        hit = _l3_inspect_candidate(
            anchor_fd, rel_dirs, fname, label=f"{prefix}:{label}", uid=uid, predicate=pred, allow_jsonc=is_jsonc,
        )
        if hit is not None:
            hits.append(hit)
    return hits


def _l3_scan_cwd_ancestors(ws_fd: int, cwd_parts: Sequence[str], *, uid: int) -> list[str]:
    if any(not p or p in (".", "..") or "\x00" in p for p in cwd_parts):
        return ["untrusted_cred_candidate:cwd:invalid_segment"]
    hits: list[str] = []
    cur_fd = os.dup(ws_fd)
    try:
        for depth, part in enumerate(cwd_parts, start=1):
            try:
                nxt_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                hits.append(f"untrusted_cred_candidate:cwd_{depth}:missing")
                return hits
            except OSError:
                hits.append(f"untrusted_cred_candidate:cwd_{depth}:untrusted")
                return hits
            os.close(cur_fd)
            cur_fd = nxt_fd
            if os.fstat(cur_fd).st_uid != uid:
                hits.append(f"untrusted_cred_candidate:cwd_{depth}:untrusted")
                return hits
            hits.extend(_l3_scan_anchor_fd(cur_fd, prefix=f"cwd_{depth}", uid=uid))
    finally:
        os.close(cur_fd)
    return hits


def scan_remote_workspace_claude_credentials(
    workspace_dir: Path,
    *,
    agent_cwd: str = _SANDBOX_DIR,
    expected_uid: int | None = None,
) -> tuple[str, ...]:
    """Fail-closed hop-by-hop O_NOFOLLOW L3 competing-credential scan on ws-<12hex> and every ancestor to <rel_cwd>."""
    uid = os.geteuid() if expected_uid is None else expected_uid
    try:
        ws_fd = os.open(workspace_dir, _DIR_OPEN_FLAGS)
    except OSError:
        return ("untrusted_cred_candidate:ws:root",)
    try:
        info = os.fstat(ws_fd)
        if info.st_uid != uid:
            return ("untrusted_cred_candidate:ws:root",)
        findings = _l3_scan_anchor_fd(ws_fd, prefix="ws", uid=uid)
        prefix = f"{_SANDBOX_DIR}/"
        if agent_cwd != _SANDBOX_DIR:
            if not agent_cwd.startswith(prefix):
                findings.append("untrusted_cred_candidate:cwd:outside_sandbox")
            else:
                cwd_parts = agent_cwd[len(prefix):].split("/")
                findings.extend(_l3_scan_cwd_ancestors(ws_fd, cwd_parts, uid=uid))
    finally:
        os.close(ws_fd)
    return tuple(sorted(findings))


def _validate_agent_term(raw_term: object) -> str:
    if raw_term is None:
        return _DEFAULT_AGENT_TERM
    _require(
        isinstance(raw_term, str) and bool(_TERM_RE.fullmatch(raw_term)),
        "invalid_term",
        "Remote agent TERM must be 1-64 ASCII characters in [A-Za-z0-9._+-]",
    )
    return str(raw_term)


def _verify_opencode_xdg_dir_fd(xdg_dir: Path) -> tuple[bool, bool]:
    uid = os.geteuid()
    xdg_fd = _open_private_dir_fd(xdg_dir)
    try:
        entries = set(os.listdir(xdg_fd))
        _require(
            entries == {"opencode", _OPENCODE_XDG_RESTORE_NAME},
            "invalid_opencode_xdg",
            "Staged opencode-xdg directory has unexpected entries",
        )
        sub_fd = _open_private_dir_fd("opencode", parent_fd=xdg_fd)
        try:
            empty_ok = not os.listdir(sub_fd)
        finally:
            os.close(sub_fd)
        try:
            rfd = os.open(_OPENCODE_XDG_RESTORE_NAME, _REG_OPEN_FLAGS, dir_fd=xdg_fd)
        except OSError as exc:
            raise WorkerError("invalid_opencode_xdg", "Staged restore-xdg.sh could not be opened safely") from exc
        try:
            st = os.fstat(rfd)
            _require(
                stat.S_ISREG(st.st_mode)
                and st.st_uid == uid
                and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) == 0o400
                and st.st_size == len(_OPENCODE_XDG_RESTORE_SCRIPT),
                "invalid_opencode_xdg",
                "Staged restore-xdg.sh failed custody checks",
            )
            raw = _read_bounded_fd(rfd, len(_OPENCODE_XDG_RESTORE_SCRIPT))
            _require(raw == _OPENCODE_XDG_RESTORE_SCRIPT, "invalid_opencode_xdg", "Staged restore-xdg.sh contents mismatch")
        finally:
            os.close(rfd)
    finally:
        os.close(xdg_fd)
    return True, empty_ok


def _validate_agent_cwd(raw_cwd: object, workspace_dir: Path) -> str:
    if raw_cwd is None or raw_cwd == _SANDBOX_DIR:
        return _SANDBOX_DIR
    prefix = f"{_SANDBOX_DIR}/"
    _require(
        isinstance(raw_cwd, str) and raw_cwd.startswith(prefix) and len(raw_cwd) <= 256,
        "invalid_cwd",
        "Remote working directory must be /sandbox or a clean subdirectory inside it",
    )
    parts = str(raw_cwd)[len(prefix):].split("/")
    for part in parts:
        _require(
            bool(part) and part not in (".", "..") and bool(_CWD_PART_RE.fullmatch(part)),
            "invalid_cwd",
            "Remote working directory contains invalid path segments",
        )
    expected_uid = os.geteuid()
    cur_fd = _open_private_dir_fd(workspace_dir)
    try:
        for part in parts:
            try:
                nxt_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except OSError as exc:
                raise WorkerError("invalid_cwd", "Requested working directory does not exist inside remote workspace") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
            info = os.fstat(cur_fd)
            _require(info.st_uid == expected_uid, "invalid_cwd", "Requested working directory is not owned by the user")
    finally:
        os.close(cur_fd)
    return str(raw_cwd)


def _merge_stopped_workspaces(root: Path, by_instance: dict[str, dict[str, object]]) -> None:
    try:
        rfd = _open_private_dir_fd(root)
    except WorkerError:
        return
    try:
        names = sorted(os.listdir(rfd))
    finally:
        os.close(rfd)
    for name in names:
        if not INSTANCE_NAME_RE.fullmatch(name) or name in by_instance:
            continue
        meta = lookup_active_workspace(root, name) or {}
        ws_dir = meta.get("workspace_dir", "")
        ws_valid = _is_valid_workspace_child(root, name, ws_dir)
        by_instance[name] = {
            "instance": name,
            "pod_id": "",
            "state": "stopped",
            "workspace_present": ws_valid,
            "workspace_dir": ws_dir if ws_valid else "",
            "workspace_count": _count_instance_workspaces(root, name),
            "agent_mcs_level": meta.get("agent_mcs_level", ""),
        }


def cmd_list_instances(
    _payload: Mapping[str, object],
    *,
    podman_bin: str = _DEFAULT_PODMAN_BIN,
    work_root: Path | None = None,
    podman_run: Callable[[str, Sequence[str]], str] = _default_podman_run,
) -> dict[str, object]:
    """Discover remote pods by label and merge with remote workspace metadata."""
    root = (Path.home() / _WORK_ROOT_NAME) if work_root is None else work_root
    raw = podman_run(
        podman_bin,
        ("pod", "ls", _FILTER_OPT, f"label={_LABEL_SANDBOX}", _FILTER_OPT, f"label={_LABEL_REMOTE}", _FMT_OPT, "json"),
    ).strip()
    pods = json.loads(raw) if raw else []
    by_instance: dict[str, dict[str, object]] = {}
    for entry in pods:
        labels = entry.get("Labels") or {}
        inst = labels.get("oc.instance", "")
        if not INSTANCE_NAME_RE.fullmatch(inst):
            continue
        meta = lookup_active_workspace(root, inst)
        ws_dir = (meta or {}).get("workspace_dir") or labels.get("oc.workspace", "")
        ws_valid = _is_valid_workspace_child(root, inst, ws_dir)
        by_instance[inst] = {
            "instance": inst,
            "pod_id": str(entry.get("Id", "")),
            "state": str(entry.get("Status", "unknown")).lower(),
            "workspace_present": ws_valid,
            "workspace_dir": ws_dir if ws_valid else "",
            "workspace_count": _count_instance_workspaces(root, inst),
            "agent_mcs_level": (meta or {}).get("agent_mcs_level") or labels.get("oc.agent_mcs", ""),
        }
    _merge_stopped_workspaces(root, by_instance)
    return {"instances": [by_instance[name] for name in sorted(by_instance)]}


def _cleanup_runtime_sessions(
    session_ids: Sequence[str],
    runtime_root_resolver: Callable[[], Path],
) -> None:
    if not session_ids:
        return
    try:
        rt_root = runtime_root_resolver()
    except WorkerError:
        return
    rs_root = rt_root / "oc-rs"
    for sid in session_ids:
        if _HEX32_RE.fullmatch(sid):
            with contextlib.suppress(OSError, WorkerError):
                _safe_rmtree_child(rs_root, sid[:12])


def cmd_delete_instance(
    payload: Mapping[str, object],
    *,
    podman_bin: str = _DEFAULT_PODMAN_BIN,
    work_root: Path | None = None,
    podman_run: Callable[[str, Sequence[str]], str] = _default_podman_run,
    runtime_root_resolver: Callable[[], Path] = resolve_short_runtime_root,
) -> dict[str, object]:
    """Remove remote pod/containers and leftover runtime dirs for one instance."""
    inst = validate_instance_name(payload.get("instance"))
    purge = bool(payload.get("purge_workspace", False))
    root = (Path.home() / _WORK_ROOT_NAME) if work_root is None else work_root
    raw = podman_run(
        podman_bin,
        (
            "pod", "ls", _FILTER_OPT, f"label={_LABEL_SANDBOX}",
            _FILTER_OPT, f"label={_LABEL_REMOTE}", _FILTER_OPT, f"label=oc.instance={inst}",
            _FMT_OPT, "json",
        ),
    ).strip()
    pods = json.loads(raw) if raw else []
    session_ids: list[str] = []
    removed_any = False
    for entry in pods:
        pod_id = str(entry.get("Id", "")).strip()
        if not pod_id:
            continue
        labels = entry.get("Labels") or {}
        sid = str(labels.get("oc.session", ""))
        if sid:
            session_ids.append(sid)
        podman_run(podman_bin, ("pod", "rm", "-f", pod_id))
        removed_any = True
    _cleanup_runtime_sessions(session_ids, runtime_root_resolver)
    ws_purged = _safe_rmtree_child(root, inst) if purge else False
    return {"removed": removed_any, "workspace_purged": ws_purged}


def build_attach_exec_argv(
    subcmd: str,
    target_id: str,
    *,
    podman_bin: str = _DEFAULT_PODMAN_BIN,
    podman_run: Callable[[str, Sequence[str]], str] = _default_podman_run,
) -> list[str]:
    """Locate verified remote agent container and build podman exec/start-attach argv."""
    if subcmd == "attach-tui":
        session_id = _validate_hex(target_id, _HEX32_RE, "session_id")
        label_filter = f"label=oc.session={session_id}"
        ps_prefix = ("ps", "-a", _FILTER_OPT, "status=created")
        not_found_msg = "Expected exactly one created remote agent container"
    elif subcmd == "attach-shell":
        inst = validate_instance_name(target_id)
        label_filter = f"label=oc.instance={inst}"
        ps_prefix = ("ps", _FILTER_OPT, "status=running")
        not_found_msg = "Expected exactly one running remote agent container"
    else:
        raise WorkerError("invalid_attach_subcmd", "Unsupported attach subcommand")
    raw_cids = [
        line.strip()
        for line in podman_run(
            podman_bin,
            (
                *ps_prefix,
                _FILTER_OPT, f"label={_LABEL_SANDBOX}",
                _FILTER_OPT, f"label={_LABEL_REMOTE}", _FILTER_OPT, "label=oc.role=agent",
                _FILTER_OPT, label_filter, _FMT_OPT, "{{.ID}}", "--no-trunc",
            ),
        ).splitlines()
        if line.strip()
    ]
    _require(len(raw_cids) == 1, "agent_container_not_found", not_found_msg)
    cid = _validate_hex(raw_cids[0], _HEX64_RE, "agent_container_id")
    if subcmd == "attach-tui":
        return [podman_bin, "start", "-ai", "--sig-proxy=false", "--detach-keys=", cid]
    return [podman_bin, "exec", "-it", "-w", _SANDBOX_DIR, cid, "/bin/sh"]


def run_attach_entry(
    subcmd: str,
    target_id: str,
    *,
    podman_bin: str = _DEFAULT_PODMAN_BIN,
    podman_run: Callable[[str, Sequence[str]], str] = _default_podman_run,
    exec_fn: Callable[[str, Sequence[str], Mapping[str, str]], None] = os.execve,
) -> None:
    """Resolve verified agent container and replace current process with podman attach/exec."""
    checked_bin = _validate_podman_bin(podman_bin)
    argv = build_attach_exec_argv(subcmd, target_id, podman_bin=checked_bin, podman_run=podman_run)
    exec_fn(argv[0], argv, _sanitized_attach_env())


def _verify_seccomp_file(root: Path, instance: str, seccomp_path: str) -> str:
    expected = str(root / instance / _SECCOMP_FILENAME)
    _require(seccomp_path == expected, _ERR_SECCOMP_INVALID, "Workspace seccomp_path does not match instance record")
    root_fd = _open_private_dir_fd(root)
    try:
        inst_fd = _open_private_dir_fd(instance, parent_fd=root_fd)
        try:
            raw = _read_bounded_regular_file(inst_fd, _SECCOMP_FILENAME, _MAX_SECCOMP_BYTES)
        finally:
            os.close(inst_fd)
    finally:
        os.close(root_fd)
    _require(raw is not None, _ERR_SECCOMP_INVALID, "Recorded seccomp.json is missing or unsafe")
    return seccomp_path


def _resolve_pull_workspace_meta(
    work_root: Path,
    instance: str,
    *,
    read_xattr: Callable[[Path], str] | None = None,
) -> tuple[Path, str, str, str, str]:
    meta = lookup_active_workspace(work_root, instance)
    _require(meta is not None, "workspace_not_found", f"No active workspace metadata for instance '{instance}'")
    ws_dir_str = meta.get("workspace_dir", "")  # type: ignore[union-attr]
    _require(_is_valid_workspace_child(work_root, instance, ws_dir_str), "workspace_invalid", "Invalid workspace_dir")
    agent_mcs = meta.get("agent_mcs_level", "")  # type: ignore[union-attr]
    agent_image_id = meta.get("agent_image_id", "")  # type: ignore[union-attr]
    seccomp_path = _verify_seccomp_file(work_root, instance, meta.get("seccomp_path", ""))  # type: ignore[union-attr]
    ws_path = Path(ws_dir_str)
    transfer_mod = _load_transfer_module()
    try:
        ws_label = transfer_mod.read_workspace_selinux_label(ws_path) if read_xattr is None else read_xattr(ws_path)
        transfer_mod.verify_workspace_selinux_label(ws_label, agent_mcs)
    except (transfer_mod.TransferError, OSError) as exc:
        raise WorkerError("workspace_label_mismatch", str(exc)) from exc
    return ws_path, agent_image_id, agent_mcs, seccomp_path, ws_label


def _write_stream_bytes(out_stream: object, data: bytes) -> None:
    out_stream.write(data)  # type: ignore[attr-defined]
    out_stream.flush()  # type: ignore[attr-defined]


def cmd_pull_patch(
    payload: Mapping[str, object],
    *,
    podman_bin: str = _DEFAULT_PODMAN_BIN,
    work_root: Path | None = None,
    podman_run: Callable[[str, Sequence[str]], str] = _default_podman_run,
    podman_run_bytes: Callable[..., bytes] = _default_podman_run_bytes,
    read_xattr: Callable[[Path], str] | None = None,
    out_stream: object | None = None,
) -> dict[str, object]:
    """Run hardened throwaway :ro container git diff + untracked status from active.json."""
    del podman_run
    inst = validate_instance_name(payload.get("instance"))
    root = (Path.home() / _WORK_ROOT_NAME) if work_root is None else work_root
    ws_path, img_id, mcs, seccomp, ws_label = _resolve_pull_workspace_meta(root, inst, read_xattr=read_xattr)
    transfer_mod = _load_transfer_module()
    nonce = transfer_mod.new_pull_patch_nonce()
    try:
        argv = transfer_mod.build_pull_patch_container_argv(
            podman_bin=podman_bin,
            agent_image_id=img_id,
            seccomp_path=seccomp,
            agent_mcs_level=mcs,
            workspace_dir=ws_path,
            workspace_label=ws_label,
            sentinel_nonce=nonce,
        )
    except transfer_mod.TransferError as exc:
        raise WorkerError("pull_patch_refused", str(exc)) from exc
    raw = podman_run_bytes(argv[0], argv[1:], timeout_s=35.0, max_bytes=_MAX_PULL_PATCH_WIRE_BYTES)
    try:
        patch_bytes, untracked_bytes = transfer_mod.split_pull_patch_output(raw, sentinel_nonce=nonce)
        framed = transfer_mod.encode_pull_patch_frame(patch_bytes, untracked_bytes)
    except transfer_mod.TransferError as exc:
        raise WorkerError("pull_patch_invalid", str(exc)) from exc
    _write_stream_bytes(sys.stdout.buffer if out_stream is None else out_stream, framed)
    return {
        "instance": inst,
        "streamed": True,
        "patch_bytes": len(patch_bytes),
        "untracked_bytes": len(untracked_bytes),
    }


def cmd_pull_files(
    payload: Mapping[str, object],
    *,
    podman_bin: str = _DEFAULT_PODMAN_BIN,
    work_root: Path | None = None,
    podman_run: Callable[[str, Sequence[str]], str] = _default_podman_run,
    podman_run_bytes: Callable[..., bytes] = _default_podman_run_bytes,
    read_xattr: Callable[[Path], str] | None = None,
    out_stream: object | None = None,
) -> dict[str, object]:
    """Run hardened throwaway :ro container tar packer (no .git) from active.json."""
    del podman_run
    inst = validate_instance_name(payload.get("instance"))
    compress = payload.get("compress") is True
    root = (Path.home() / _WORK_ROOT_NAME) if work_root is None else work_root
    ws_path, img_id, mcs, seccomp, ws_label = _resolve_pull_workspace_meta(root, inst, read_xattr=read_xattr)
    transfer_mod = _load_transfer_module()
    try:
        argv = transfer_mod.build_pull_files_container_argv(
            podman_bin=podman_bin,
            agent_image_id=img_id,
            seccomp_path=seccomp,
            agent_mcs_level=mcs,
            workspace_dir=ws_path,
            workspace_label=ws_label,
        )
    except transfer_mod.TransferError as exc:
        raise WorkerError("pull_files_refused", str(exc)) from exc
    raw_tar = podman_run_bytes(argv[0], argv[1:], timeout_s=65.0, max_bytes=_MAX_PUSH_WIRE_BYTES)
    out_bytes = gzip.compress(raw_tar, mtime=0) if compress else raw_tar
    _require(len(out_bytes) <= transfer_mod.MAX_TRANSFER_BYTES, "pull_files_too_large", "Pulled archive exceeds byte cap")
    _write_stream_bytes(sys.stdout.buffer if out_stream is None else out_stream, out_bytes)
    return {"instance": inst, "streamed": True, "compressed": compress, "byte_size": len(out_bytes)}


WORKER_COMMANDS: dict[str, Callable[..., dict[str, object]]] = {
    "list-instances": cmd_list_instances,
    "delete-instance": cmd_delete_instance,
    "pull-patch": cmd_pull_patch,
    "pull-files": cmd_pull_files,
}


def dispatch_worker_command(
    command: str,
    payload: Mapping[str, object],
    *,
    podman_bin: str = _DEFAULT_PODMAN_BIN,
    work_root: Path | None = None,
    podman_run: Callable[[str, Sequence[str]], str] = _default_podman_run,
    podman_run_bytes: Callable[..., bytes] = _default_podman_run_bytes,
    read_xattr: Callable[[Path], str] | None = None,
    out_stream: object | None = None,
) -> dict[str, object]:
    """Dispatch a one-shot remote worker command via WORKER_COMMANDS."""
    handler = WORKER_COMMANDS.get(command)
    _require(handler is not None, "unknown_command", f"Unknown worker command: {command}")
    if command in ("pull-patch", "pull-files"):
        return handler(  # type: ignore[misc]
            payload,
            podman_bin=podman_bin,
            work_root=work_root,
            podman_run=podman_run,
            podman_run_bytes=podman_run_bytes,
            read_xattr=read_xattr,
            out_stream=out_stream,
        )
    return handler(payload, podman_bin=podman_bin, work_root=work_root, podman_run=podman_run)  # type: ignore[misc]


def _extract_relay_sources(bundle_files: Mapping[str, bytes] | None) -> dict[str, bytes]:
    if not bundle_files:
        return {}
    mapping = {
        "oc_openai/session_relay.py": "session_relay.py",
        "oc_openai/managed/relay.py": "relay.py",
        "oc_claude/t2c_relay.py": _CLAUDE_RELAY_NAME,
        "oc_claude/t2c_shim.py": _CLAUDE_SHIM_NAME,
    }
    return {dest: bundle_files[src] for src, dest in mapping.items() if src in bundle_files}


def _resolve_command_podman_bin(payload: Mapping[str, object], explicit: str | None) -> str:
    if explicit is not None:
        return explicit
    raw = payload.get("podman_bin")
    if raw is None:
        return _DEFAULT_PODMAN_BIN
    _require(isinstance(raw, str) and bool(raw), _ERR_PODMAN_BIN, "podman_bin must be a non-empty string")
    return _validate_podman_bin(str(raw))


def run_command(
    command: str,
    payload: Mapping[str, object],
    *,
    bundle_files: Mapping[str, bytes] | None = None,
    bundle_dir: Path | None = None,
    in_stream: object | None = None,
    out_stream: object | None = None,
    podman_bin: str | None = None,
    work_root: Path | None = None,
    podman_run: Callable[[str, Sequence[str]], str] = _default_podman_run,
    podman_run_bytes: Callable[..., bytes] = _default_podman_run_bytes,
    read_xattr: Callable[[Path], str] | None = None,
) -> int:
    """Unified remote bootstrap router invoked by the stdin bootstrap loader."""
    del bundle_dir
    if command == "build-images":
        builder = importlib.import_module("oc_remote.image_builder")
        return int(
            builder.run_build_images(
                payload,
                bundle_files={} if bundle_files is None else bundle_files,
                in_stream=in_stream,
                out_stream=out_stream,
                podman_bin=podman_bin,
            )
        )
    if command == "serve-session":
        resolved_bin = _resolve_command_podman_bin(payload, podman_bin)
        sup = RemoteSessionSupervisor(
            podman_bin=resolved_bin,
            work_root=(Path.home() / _WORK_ROOT_NAME) if work_root is None else work_root,
            relay_source_files=_extract_relay_sources(bundle_files),
            podman_run=podman_run,
        )
        serve_session_loop(
            sup,
            sys.stdin.buffer.raw if in_stream is None else in_stream,
            sys.stdout.buffer if out_stream is None else out_stream,
        )
        return 0
    out = sys.stdout.buffer if out_stream is None else out_stream
    try:
        resolved_bin = _resolve_command_podman_bin(payload, podman_bin)
        result = dispatch_worker_command(
            command,
            payload,
            podman_bin=resolved_bin,
            work_root=work_root,
            podman_run=podman_run,
            podman_run_bytes=podman_run_bytes,
            read_xattr=read_xattr,
            out_stream=out,
        )
    except WorkerError as exc:
        err_reply = {
            "ok": False,
            "error": {"code": exc.code, "message": sanitize_ascii(exc.message)},
        }
        out.write((json.dumps(err_reply, sort_keys=True) + "\n").encode("utf-8"))  # type: ignore[attr-defined]
        out.flush()  # type: ignore[attr-defined]
        return 1
    if result.get("streamed") is not True:
        out.write((json.dumps(result, sort_keys=True) + "\n").encode("utf-8"))  # type: ignore[attr-defined]
        out.flush()  # type: ignore[attr-defined]
    return 0


def _run_attach_main(
    namespace: Mapping[str, object],
    *,
    attach_fn: Callable[..., None] = run_attach_entry,
) -> bool:
    subcmd = namespace.get("OC_ATTACH_SUBCMD")
    target = namespace.get("OC_ATTACH_TARGET")
    if isinstance(subcmd, str) and isinstance(target, str):
        raw_bin = namespace.get("OC_PODMAN_BIN")
        podman_bin = raw_bin if isinstance(raw_bin, str) and raw_bin else _DEFAULT_PODMAN_BIN
        attach_fn(subcmd, target, podman_bin=podman_bin)
        return True
    return False


if __name__ == "__main__":
    _run_attach_main(globals())
