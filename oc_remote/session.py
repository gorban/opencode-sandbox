"""Workstation multi-provider remote sandbox session supervisor and CLI lifecycle."""

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import inspect
import io
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import NoReturn

from oc_claude import t2c_egress_bridge as _claude_egress_bridge_mod
from oc_claude.t2c_launch import derive_host_workspace_path
from oc_claude.t2c_namespace import systemd_user_bus_env
from oc_claude.t2c_preflight import _has_user_symlink_component, scan_competing_credentials
from oc_claude.t2c_session_adapter import (
    ClaudeProfileSnapshot,
    ClaudeT2cSessionAdapter,
    build_claude_routes_payload,
)
from oc_openai.managed.relay import grant_record
from oc_openai.session_relay import readiness_mac
from oc_providers.catalog import (
    LaunchRefusedError,
    LaunchTerminal,
    build_multi_provider_opencode_config,
    claude_opaque_model_id,
    plan_interactive_launch,
    snapshot_launch_selections,
    validate_opencode_config,
)
from oc_providers.config import LaunchDefaults, load_managed_provider_config_with_digest
from oc_providers.contracts import (
    RELAY_PORT_MAX,
    RELAY_PORT_MIN,
    ProviderIntegrityError,
    ProviderSessionAdapter,
    ReadinessState,
    SlotHandle,
)
from oc_providers.launch_limits import LaunchBudgetCoordinator, resolve_effective_instance_limits
from oc_providers.registry import default_session_adapters

from .bundle import BundleError, RemoteBundle, build_remote_bundle, build_stdin_bootstrap
from .config import (
    RemoteConfigError,
    RemoteProfile,
    load_remote_profile,
    validate_instance_name,
    validate_remote_name,
    walk_trusted_path,
)
from .preflight import (
    ALLOWED_ROLES,
    IMAGE_STATUS_MISSING,
    IMAGE_STATUS_OK,
    PreflightError,
    PreflightResult,
    run_remote_preflight,
)
from .transfer import (
    MAX_PATCH_BYTES,
    MAX_TRANSFER_BYTES,
    MAX_UNTRACKED_BYTES,
    TransferError,
    decode_pull_patch_frame,
    default_forbidden_pull_dest_roots,
    extract_pulled_files,
    pack_outbound_workspace,
    validate_and_store_patch,
    validate_pull_files_dest,
)
from .ssh import (
    HardenedSshClient,
    ManagedAgent,
    SshTransportError,
    attach_ssh_argv,
    managed_ssh_agent,
    resolve_and_pin_host_ip,
    stripped_ssh_env,
    terminate_process_group,
)
from .worker import WorkerError, sanitize_ascii


_MAX_RPC_LINE = 1_048_576
_MAX_TTL_SECONDS = 28_800
_DEFAULT_TTL_SECONDS = 28_800
_DEFAULT_AGENT_MEM = "4g"
_MAX_SLOTS = RELAY_PORT_MAX - RELAY_PORT_MIN + 1
_MAX_REMOTE_SOCK_BYTES = 95
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_MCS_RE = re.compile(r"\As0:c(\d{1,4}),c(\d{1,4})\Z", re.ASCII)
_SANDBOX_DIR = "/sandbox"
_SHORT_TMP_ROOT = Path("/", "tmp")
_RUN_HOST_ROOT = Path("/", "run", "host")
_MOUNTINFO_PATH = Path("/", "proc", "self", "mountinfo")
_HOST_USR_BIN = Path("/", "usr", "bin")
_REQUIRED_AGENT_MOUNTS = frozenset({_SANDBOX_DIR, "/etc/opencode/opencode.json"})
_CLAUDE_SHIM_MOUNT = "/run/oc-claude/shim"
_CLAUDE_ROUTES_MOUNT = "/etc/oc-claude/routes.json"
_CLAUDE_EMPTY_CFG_MOUNT = "/run/oc-claude/empty-config"
_CLAUDE_AGENT_MOUNTS = frozenset({_CLAUDE_SHIM_MOUNT, _CLAUDE_ROUTES_MOUNT, _CLAUDE_EMPTY_CFG_MOUNT})
_CLAUDE_REQUIRED_ENV_VALUES: Mapping[str, str] = {
    "OPENCODE_CLAUDE_PATH": _CLAUDE_SHIM_MOUNT,
    "CLAUDE_CONFIG_DIR": _CLAUDE_EMPTY_CFG_MOUNT,
    "OPENCODE_DISABLE_CLAUDE_CODE": "true",
}
_AGENT_EXACT_ENV_VALUES: Mapping[str, str] = {
    "OPENCODE_CONFIG": "/etc/opencode/opencode.json",
    "OPENCODE_CONFIG_PROJECT_DISABLE": "true",
    "OPENCODE_DISABLE_MODELS_FETCH": "true",
    "OPENCODE_DISABLE_FREE_MODELS": "true",
    "OPENCODE_DISABLE_AUTOUPDATE": "true",
    "OPENCODE_DISABLE_CLAUDE_CODE": "true",
    "OPENCODE_CLAUDE_PATH": _CLAUDE_SHIM_MOUNT,
}
_ADMITTED_CLAUDE_LINE_RE = re.compile(r"\AProvider [^\[\]]+ \[claude--[a-z0-9_-]+\]: auth=", re.ASCII)
_FORBIDDEN_AGENT_ENV_PREFIXES = ("OPENAI_", "ANTHROPIC_", "GOOGLE_", "GEMINI_", "CLAUDE_", "SSH_AUTH_SOCK")
_REQUIRED_RELAY_MOUNTS = frozenset({"/source", "/provider", "/grant", "/proof"})
_RELAY_KIND_HTTP = "http"
_RELAY_KIND_CLAUDE_T2C = "claude_t2c"
_RELAY_SCRIPTS = {
    _RELAY_KIND_HTTP: "/source/session_relay.py",
    _RELAY_KIND_CLAUDE_T2C: "/source/t2c_relay.py",
}

_NEXT_PREFLIGHT = "run --remote --preflight to verify remote host prerequisites"
_NEXT_BUILD_IMAGES = "run --remote --build-images to build remote sandbox images"
_BUILD_WALL_TIMEOUT_S = 1800.0
_BUILD_IDLE_TIMEOUT_S = 300.0
_BUILD_MAX_LINE_BYTES = 8192
_BUILD_MAX_LINES = 2048
_BUILD_MAX_STDERR_BYTES = 65_536
_CLAUDE_KIND = "claude"
_REMOTE_CLAUDE_DISCLOSURE = (
    "Remote Claude custody disclosure: Claude sign-in credentials and Anthropic API traffic stay on this "
    "workstation, while the remote SSH user/root can reach the live session within your active limits, TTL, "
    "and tools policy until exit or revocation."
)
_NEXT_CLEANUP = "inspect remote instances with --remote -l or clean up with --remote -i <INST> -d"
_STATE_DISCONNECTED = "disconnected"
_SESSIONS_SUBDIR = "remote-sessions"
_FATAL_PUSH_RETIRED_CODES = frozenset({"workspace_push_failed", "workspace_push_desync", "invalid_tar_bytes"})
_PULL_TOTAL_TIMEOUT_S = 1800.0
_PULL_IDLE_TIMEOUT_S = 30.0
_PULL_PATCH_FIRST_BYTE_TIMEOUT_S = 60.0
_PULL_FILES_FIRST_BYTE_TIMEOUT_S = 90.0
_PUSH_REPLY_TIMEOUT_S = 90.0
_PUSH_WRITE_TOTAL_TIMEOUT_S = 1800.0


class _RemoteSignalGuard:
    """Turn INT/TERM/HUP into one stop request and ignore further signals during cleanup."""

    _SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

    def __init__(self) -> None:
        self.stop_signal: int | None = None
        self._cleaning_up = False
        self._previous: dict[int, object] = {}

    def _handle(self, signum: int, _frame: object) -> None:
        if self._cleaning_up or self.stop_signal is not None:
            return
        self.stop_signal = signum
        self._cleaning_up = True
        raise KeyboardInterrupt(f"signal {signum}")

    def begin_cleanup(self) -> None:
        self._cleaning_up = True

    def __enter__(self) -> "_RemoteSignalGuard":
        for sig in self._SIGNALS:
            self._previous[sig] = signal.getsignal(sig)
            signal.signal(sig, self._handle)
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        for sig, prev in self._previous.items():
            signal.signal(sig, prev)  # type: ignore[arg-type]


@dataclass
class _LaunchState:
    pod_id: str | None = None
    agent_started: bool = False
    tunnel_proc: subprocess.Popen[bytes] | None = None
    attach_proc: subprocess.Popen[bytes] | None = None
    workspace_dir: str = ""
    workspace_reused: bool = False


class _RevocationTracker:
    """Track mid-session workstation slot revocations and signal when all slots are revoked."""

    def __init__(self, total_slots: int, out_write: Callable[[str], None]) -> None:
        self._total = total_slots
        self._out_write = out_write
        self._lock = threading.Lock()
        self._revoked: set[int] = set()
        self.all_revoked = threading.Event()

    def on_slot_revoked(self, slot_index: int, display_id: str) -> None:
        safe_id = sanitize_ascii(display_id)
        with self._lock:
            self._revoked.add(slot_index)
            all_gone = len(self._revoked) >= self._total
        if all_gone:
            self.all_revoked.set()
            self._out_write(
                f"Provider account '{safe_id}' was revoked; all session accounts are revoked, ending session."
            )
        else:
            self._out_write(
                f"Provider account '{safe_id}' was revoked; remaining session accounts stay active."
            )


class RemoteSessionError(RuntimeError):
    """Structured pre-start or runtime failure with cause and next step."""

    def __init__(self, code: str, cause: str, next_step: str) -> None:
        self.code = code
        self.cause = sanitize_ascii(cause, max_len=480)
        self.next_step = sanitize_ascii(next_step)
        super().__init__(f"{self.cause}; {self.next_step}")


def format_remote_error(exc: BaseException) -> str:
    """Format any remote pre-start or runtime error as one plain cause + next-step sentence."""
    if isinstance(exc, RemoteSessionError):
        return f"Remote launch failed: {exc.cause}; {exc.next_step}."
    if isinstance(exc, RemoteConfigError):
        return (
            f"Remote SSH profile error ({sanitize_ascii(str(exc))}); "
            "check ~/.config/oc-sandbox/remote-ssh.env permissions (0600), keys, and known_hosts pin."
        )
    if isinstance(exc, SshTransportError):
        return (
            f"SSH transport failed ({sanitize_ascii(str(exc))}); "
            "verify your SSH agent key and remote host reachability, then run --remote --preflight."
        )
    if isinstance(exc, PreflightError):
        remediation = sanitize_ascii(exc.remediation) if exc.remediation else _NEXT_PREFLIGHT
        return f"Remote preflight failed ({sanitize_ascii(str(exc))}); {remediation}."
    if isinstance(exc, BundleError):
        return (
            f"Remote runner bundle failed ({sanitize_ascii(str(exc))}); "
            "verify your local checkout integrity and re-run --remote --preflight."
        )
    if isinstance(exc, TransferError):
        return (
            f"Remote workspace transfer failed ({sanitize_ascii(str(exc))}); "
            "check the workspace path, destination, and transfer size limits."
        )
    if isinstance(exc, WorkerError):
        if exc.code == "instance_already_active":
            return (
                f"Remote worker error ({sanitize_ascii(exc.message)}); "
                "attach with --remote -i <INST> -x or remove it with --remote -i <INST> -d."
            )
        return f"Remote worker error ({sanitize_ascii(exc.message)}); {_NEXT_CLEANUP}."
    return f"Remote session failed ({sanitize_ascii(str(exc))}); {_NEXT_PREFLIGHT}."


def _atomic_write_private(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    tmp = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _mkdir_trusted_private(parent: Path, name: str, *, sandbox_root: Path) -> Path:
    target = parent / name
    try:
        os.mkdir(target, 0o700)
    except FileExistsError:
        pass
    trusted = walk_trusted_path(target, forbid_under=sandbox_root)
    info = os.lstat(trusted)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise RemoteConfigError("Remote session state directory is not a user-owned directory")
    os.chmod(trusted, 0o700)
    return trusted


def _ensure_session_dir(state_dir: Path, profile_key: str, *, sandbox_root: Path) -> Path:
    trusted_state = walk_trusted_path(state_dir, forbid_under=sandbox_root)
    base = _mkdir_trusted_private(trusted_state, _SESSIONS_SUBDIR, sandbox_root=sandbox_root)
    return _mkdir_trusted_private(base, profile_key, sandbox_root=sandbox_root)


@contextmanager
def acquire_local_instance_lock(
    state_dir: Path,
    profile_key: str,
    instance: str,
    *,
    sandbox_root: Path,
) -> Iterator[Path]:
    """Hold a non-blocking exclusive flock for (profile_key, instance) outside sandbox_root."""
    inst = validate_instance_name(instance)
    prof_dir = _ensure_session_dir(state_dir, profile_key, sandbox_root=sandbox_root)
    lock_path = prof_dir / f"{inst}.lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RemoteSessionError(
                "instance_locked",
                f"Remote instance '{inst}' already has an active launch on this workstation",
                _NEXT_CLEANUP,
            ) from exc
        yield prof_dir / f"{inst}.json"
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def write_session_record(record_path: Path, payload: Mapping[str, object]) -> None:
    raw = (json.dumps(dict(payload), sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_private(record_path, raw, mode=0o600)


def clear_session_record(record_path: Path) -> None:
    try:
        dfd = os.open(record_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return
    try:
        os.unlink(record_path.name, dir_fd=dfd)
    except FileNotFoundError:
        pass
    finally:
        os.close(dfd)


def _read_private_json(entry: Path) -> dict[str, object] | None:
    try:
        fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or (stat.S_IMODE(info.st_mode) & 0o077) != 0
        ):
            return None
        data = json.loads(os.read(fd, 16_384).decode("utf-8"))
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
    return data if isinstance(data, dict) else None


def read_local_session_records(
    state_dir: Path,
    profile_key: str,
    *,
    sandbox_root: Path | None = None,
) -> dict[str, dict[str, object]]:
    prof_dir = state_dir / _SESSIONS_SUBDIR / profile_key
    if not prof_dir.exists() or prof_dir.is_symlink() or not prof_dir.is_dir():
        return {}
    if sandbox_root is not None:
        prof_dir = walk_trusted_path(prof_dir, forbid_under=sandbox_root)
    records: dict[str, dict[str, object]] = {}
    for entry in sorted(prof_dir.glob("*.json")):
        data = _read_private_json(entry)
        if data is not None and isinstance(data.get("instance"), str):
            records[str(data["instance"])] = data
    return records


class RemoteControlClient:
    """Framed JSON-lines RPC client over a persistent control_ssh_argv process."""

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        *,
        timeout_s: float = 30.0,
        write_total_timeout_s: float = _PUSH_WRITE_TOTAL_TIMEOUT_S,
    ) -> None:
        if proc.stdin is None or proc.stdout is None:
            raise RemoteSessionError(
                "control_pipes_missing",
                "Control process requires stdin and stdout pipes",
                _NEXT_PREFLIGHT,
            )
        self.proc = proc
        self._stdin = proc.stdin
        self._stdout = proc.stdout
        self.timeout_s = timeout_s
        self.write_total_timeout_s = write_total_timeout_s
        self._next_id = 1

    def send_bootstrap(self, bootstrap_line: bytes) -> None:
        if not bootstrap_line.endswith(b"\n") or b"\n" in bootstrap_line[:-1] or len(bootstrap_line) > 131_072:
            raise RemoteSessionError(
                "invalid_bootstrap",
                "Control bootstrap line violates single-line 128 KiB limit",
                _NEXT_PREFLIGHT,
            )
        self._write_all_bounded(bootstrap_line)

    def _wait_fd(self, fd: int, deadline: float, *, write: bool) -> None:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RemoteSessionError("control_timeout", "Remote session supervisor timed out", _NEXT_CLEANUP)
            rlist, wlist = ([], [fd]) if write else ([fd], [])
            r_ready, w_ready, _ = select.select(rlist, wlist, [], min(0.1, remaining))
            if r_ready or w_ready:
                return
            if self.proc.poll() is not None:
                raise RemoteSessionError(
                    "control_exited",
                    "Remote session supervisor exited unexpectedly",
                    _NEXT_CLEANUP,
                )

    def _stdin_fileno(self) -> int | None:
        if not isinstance(self._stdin, io.IOBase):
            return None
        try:
            return int(self._stdin.fileno())
        except (OSError, ValueError):
            return None

    def _write_all_fd(self, fd: int, view: memoryview) -> None:
        os.set_blocking(fd, False)
        offset = 0
        now = time.monotonic()
        total_deadline = now + self.write_total_timeout_s
        idle_deadline = now + self.timeout_s
        while offset < len(view):
            self._wait_fd(fd, min(total_deadline, idle_deadline), write=True)
            written = os.write(fd, view[offset : offset + 65_536])
            offset += written
            idle_deadline = time.monotonic() + self.timeout_s

    def _write_all_stream(self, view: memoryview) -> None:
        offset = 0
        while offset < len(view):
            written = self._stdin.write(view[offset : offset + 65_536])
            if not isinstance(written, int) or written <= 0:
                raise RemoteSessionError(
                    "control_write_failed",
                    "Failed writing to remote session control channel",
                    _NEXT_CLEANUP,
                )
            offset += written
        self._stdin.flush()

    def _write_all_bounded(self, data: bytes) -> None:
        view = memoryview(data)
        fd = self._stdin_fileno()
        try:
            if fd is not None:
                self._write_all_fd(fd, view)
            else:
                self._write_all_stream(view)
        except OSError as exc:
            raise RemoteSessionError(
                "control_write_failed",
                "Failed writing to remote session control channel",
                _NEXT_CLEANUP,
            ) from exc

    def _read_reply_line(self, *, timeout_s: float | None = None) -> bytes:
        fd = self._stdout.fileno()
        deadline = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        buf = bytearray()
        while True:
            self._wait_fd(fd, deadline, write=False)
            ch = os.read(fd, 1)
            if not ch:
                raise RemoteSessionError(
                    "control_eof",
                    "Remote session control channel closed unexpectedly",
                    _NEXT_CLEANUP,
                )
            buf.extend(ch)
            if len(buf) > _MAX_RPC_LINE:
                raise RemoteSessionError(
                    "control_oversized",
                    "Remote supervisor reply exceeded 1 MiB limit",
                    _NEXT_CLEANUP,
                )
            if ch == b"\n":
                return bytes(buf)

    def _try_raise_early_worker_error(self, req_id: int) -> None:
        try:
            raw = self._read_reply_line(timeout_s=min(self.timeout_s, 1.0))
            reply = json.loads(raw.decode("utf-8"))
        except (RemoteSessionError, OSError, ValueError):
            return
        if isinstance(reply, dict) and reply.get("v") == 1 and reply.get("id") == req_id and reply.get("ok") is False:
            _parse_rpc_reply(reply, req_id)

    def call(
        self,
        op: str,
        params: Mapping[str, object],
        *,
        payload: bytes | None = None,
        reply_timeout_s: float | None = None,
    ) -> dict[str, object]:
        req_id = self._next_id
        self._next_id += 1
        req = (json.dumps({"v": 1, "id": req_id, "op": op, "params": dict(params)}, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            self._write_all_bounded(req)
            if payload:
                self._write_all_bounded(payload)
        except RemoteSessionError as exc:
            if exc.code in ("control_write_failed", "control_exited"):
                self._try_raise_early_worker_error(req_id)
            raise
        raw = self._read_reply_line(timeout_s=reply_timeout_s)
        try:
            reply = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise RemoteSessionError(
                "control_bad_json",
                "Remote supervisor returned malformed JSON",
                _NEXT_CLEANUP,
            ) from exc
        return _parse_rpc_reply(reply, req_id)


def _parse_rpc_reply(reply: object, req_id: int) -> dict[str, object]:
    if not isinstance(reply, dict) or reply.get("v") != 1 or reply.get("id") != req_id:
        raise RemoteSessionError(
            "control_mismatch",
            "Remote supervisor reply version or request ID did not match",
            _NEXT_CLEANUP,
        )
    if not reply.get("ok"):
        err = reply.get("error") if isinstance(reply.get("error"), dict) else {}
        raise WorkerError(str(err.get("code", "worker_error")), str(err.get("message", "remote worker error")))
    result = reply.get("result")
    if not isinstance(result, dict):
        raise RemoteSessionError("control_bad_result", "Remote supervisor result is not an object", _NEXT_CLEANUP)
    return result


def _inspect_item(raw: object) -> dict[str, object]:
    if isinstance(raw, list) and raw and isinstance(raw[0], dict):
        return raw[0]
    if isinstance(raw, dict):
        return raw
    raise RemoteSessionError("invalid_inspect", "Malformed podman inspect payload", _NEXT_PREFLIGHT)


def _fail_posture(detail: str) -> NoReturn:
    raise RemoteSessionError(
        "remote_posture_failed",
        f"Remote container security inspection failed ({detail})",
        _NEXT_PREFLIGHT,
    )


def _require_posture(condition: bool, detail: str) -> None:
    if not condition:
        _fail_posture(detail)


def _has_zero_core_ulimit(ulimits: object) -> bool:
    if not isinstance(ulimits, list):
        return False
    return any(
        isinstance(u, dict) and u.get("Name") == "RLIMIT_CORE" and u.get("Hard") == 0 and u.get("Soft") == 0
        for u in ulimits
    )


def _require_str_list(raw: object, detail: str) -> list[str]:
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        _fail_posture(detail)
    return list(raw)


def _parse_mcs_pair(raw: object, detail: str) -> tuple[int, int]:
    if not isinstance(raw, str):
        _fail_posture(detail)
    match = _MCS_RE.fullmatch(raw)
    if match is None:
        _fail_posture(detail)
    c1, c2 = int(match.group(1)), int(match.group(2))
    _require_posture(0 <= c1 <= 1023 and 0 <= c2 <= 1023 and c1 != c2, detail)
    return (c1, c2) if c1 < c2 else (c2, c1)


def _require_distinct_mcs(levels: Sequence[object], detail: str) -> None:
    pairs = [_parse_mcs_pair(lvl, detail) for lvl in levels]
    _require_posture(len(set(pairs)) == len(pairs), detail)


def _verify_empty_port_bindings(raw: object, detail: str) -> None:
    if raw is None:
        return
    _require_posture(isinstance(raw, dict) and not raw, detail)


def _verify_common_hardening(
    hc: Mapping[str, object],
    *,
    seccomp_path: str,
    expected_mcs: str,
    label: str,
) -> None:
    _require_posture(hc.get("Privileged", False) is False, f"{label} Privileged must be false")
    _require_posture(hc.get("PublishAllPorts", False) is False, f"{label} PublishAllPorts must be false")
    _verify_empty_port_bindings(hc.get("PortBindings"), f"{label} PortBindings must be empty")
    cap_add = hc.get("CapAdd")
    _require_posture(cap_add is None or cap_add == [], f"{label} CapAdd must be empty")
    devices = hc.get("Devices")
    _require_posture(devices is None or devices == [], f"{label} Devices must be empty")
    sec_opt = set(_require_str_list(hc.get("SecurityOpt"), f"{label} SecurityOpt malformed"))
    expected_sec = {"no-new-privileges", f"seccomp={seccomp_path}", f"label=level:{expected_mcs}"}
    _require_posture(
        hc.get("CapDrop") == ["ALL"] and expected_sec.issubset(sec_opt) and _has_zero_core_ulimit(hc.get("Ulimits")),
        f"{label} hardening check failed",
    )


def _verify_single_relay_mounts(mounts: object) -> None:
    if not isinstance(mounts, list):
        _fail_posture("relay mounts missing")
    destinations: set[str] = set()
    for m in mounts:
        if not isinstance(m, dict):
            _fail_posture("malformed relay mount entry")
        raw_dest = m.get("Destination")
        if not isinstance(raw_dest, str) or not raw_dest.startswith("/"):
            _fail_posture("malformed relay mount destination")
        dest = posixpath.normpath(raw_dest)
        destinations.add(dest)
        opts = set(_require_str_list(m.get("Options"), f"malformed relay mount options on {dest}"))
        _require_posture(
            m.get("RW") is False
            and m.get("Propagation") == "rprivate"
            and {"nosuid", "nodev", "noexec"}.issubset(opts),
            f"unsafe relay mount options on {dest}",
        )
    _require_posture(destinations == _REQUIRED_RELAY_MOUNTS, "unexpected relay mount set")


def _verify_single_relay_prestart(
    idx: int,
    entry: object,
    *,
    relay_image_id: str,
    seccomp_path: str,
    expected_mcs: str,
    expected_relay_kind: str | None = None,
) -> None:
    if not isinstance(entry, dict) or entry.get("index") != idx:
        _fail_posture("relay index mismatch")
    item = _inspect_item(entry.get("inspect"))
    _require_posture(item.get("Image") == relay_image_id, "relay image ID mismatch")
    hc = item.get("HostConfig") if isinstance(item.get("HostConfig"), dict) else {}
    cfg = item.get("Config") if isinstance(item.get("Config"), dict) else {}
    _verify_common_hardening(hc, seccomp_path=seccomp_path, expected_mcs=expected_mcs, label=f"relay {idx}")
    _require_posture(
        hc.get("ReadonlyRootfs") is True
        and hc.get("IpcMode") == "private"
        and hc.get("PidMode") == "private"
        and hc.get("CgroupnsMode") == "private"
        and cfg.get("User") == "0:0"
        and hc.get("PidsLimit") == 64
        and hc.get("Memory") == 128 * 1024 * 1024,
        f"relay {idx} isolation check failed",
    )
    if expected_relay_kind is not None:
        expected_script = _RELAY_SCRIPTS.get(expected_relay_kind)
        cmd = cfg.get("Cmd")
        _require_posture(
            expected_script is not None
            and isinstance(cmd, list)
            and len(cmd) >= 3
            and cmd[0] == "python3"
            and cmd[1] == "-B"
            and cmd[2] == expected_script,
            f"relay {idx} command mismatch",
        )
    _verify_single_relay_mounts(item.get("Mounts"))


def verify_relays_prestart(
    pre_inspect: Mapping[str, object],
    *,
    relay_image_id: str,
    seccomp_path: str,
    relay_mcs_levels: Sequence[str],
    relay_kinds: Sequence[str] | None = None,
) -> None:
    """Phase A: verify pod PortBindings and every relay container's static posture before start."""
    pod = _inspect_item(pre_inspect.get("pod"))
    infra = pod.get("InfraConfig")
    if not isinstance(infra, dict):
        _fail_posture("pod InfraConfig missing")
    _verify_empty_port_bindings(infra.get("PortBindings"), "non-empty pod InfraConfig PortBindings")
    pod_hc = pod.get("HostConfig")
    if isinstance(pod_hc, dict):
        _verify_empty_port_bindings(pod_hc.get("PortBindings"), "non-empty pod HostConfig PortBindings")
    _verify_empty_port_bindings(pod.get("PortBindings"), "non-empty pod PortBindings")
    relays = pre_inspect.get("relays")
    if not isinstance(relays, list) or len(relays) != len(relay_mcs_levels):
        _fail_posture("relay inspect count mismatch")
    if relay_kinds is not None and len(relay_kinds) != len(relay_mcs_levels):
        _fail_posture("relay kind count mismatch")
    for idx, entry in enumerate(relays):
        _verify_single_relay_prestart(
            idx,
            entry,
            relay_image_id=relay_image_id,
            seccomp_path=seccomp_path,
            expected_mcs=relay_mcs_levels[idx],
            expected_relay_kind=relay_kinds[idx] if relay_kinds is not None else None,
        )


def _verify_single_relay_poststart(
    idx: int,
    entry: object,
    *,
    meta: Mapping[str, object],
    expected_mcs: str,
) -> None:
    if not isinstance(entry, dict) or entry.get("index") != idx:
        _fail_posture("post-start relay index mismatch")
    proc_label = entry.get("process_label")
    ready_mac_hex = entry.get("ready_mac_hex")
    mount_labels = entry.get("mount_labels")
    expected_proc = f"system_u:system_r:container_t:{expected_mcs}"
    expected_file = f"system_u:object_r:container_file_t:{expected_mcs}"
    _require_posture(isinstance(proc_label, str) and proc_label == expected_proc, f"relay {idx} process label mismatch")
    _require_posture(isinstance(ready_mac_hex, str), f"relay {idx} readiness MAC malformed")
    if not isinstance(mount_labels, dict) or set(mount_labels) != _REQUIRED_RELAY_MOUNTS:
        _fail_posture("mount labels incomplete")
    for mname, mlabel in mount_labels.items():
        _require_posture(isinstance(mlabel, str) and mlabel == expected_file, f"relay {idx} mount {mname} label mismatch")
    active_rec = grant_record(str(meta["incarnation"]), int(meta["generation"]), True)
    expected_mac = readiness_mac(
        bytes(meta["relay_proof"]),  # type: ignore[arg-type]
        active_rec,
        int(meta["port"]),
        str(proc_label).encode("ascii"),
    ).hex()
    _require_posture(hmac.compare_digest(str(ready_mac_hex), expected_mac), f"relay {idx} readiness MAC mismatch")


def verify_relays_poststart(
    post_relays: Mapping[str, object],
    *,
    slots_meta: Sequence[Mapping[str, object]],
    relay_mcs_levels: Sequence[str],
    agent_mcs_level: str,
) -> None:
    """Phase B: verify OC_RELAY_READY MACs, distinct MCS levels, and mount SELinux labels."""
    relays = post_relays.get("relays")
    if not isinstance(relays, list) or len(relays) != len(slots_meta):
        _fail_posture("post-start relay count mismatch")
    _require_distinct_mcs([agent_mcs_level, *relay_mcs_levels], "MCS level collision detected")
    for idx, entry in enumerate(relays):
        _verify_single_relay_poststart(idx, entry, meta=slots_meta[idx], expected_mcs=relay_mcs_levels[idx])


def _verify_agent_mounts(mounts: object, *, expect_claude: bool = False) -> None:
    if not isinstance(mounts, list):
        _fail_posture("agent mounts missing")
    expected_mounts = _REQUIRED_AGENT_MOUNTS | _CLAUDE_AGENT_MOUNTS if expect_claude else _REQUIRED_AGENT_MOUNTS
    destinations: set[str] = set()
    for m in mounts:
        if not isinstance(m, dict):
            _fail_posture("malformed agent mount entry")
        raw_dest = m.get("Destination")
        if not isinstance(raw_dest, str) or not raw_dest.startswith("/"):
            _fail_posture("malformed agent mount destination")
        dest = posixpath.normpath(raw_dest)
        _require_posture(dest in expected_mounts, f"unexpected agent mount {dest}")
        opts = set(_require_str_list(m.get("Options"), f"malformed agent mount options on {dest}"))
        if dest == _SANDBOX_DIR:
            _require_posture(
                m.get("RW") is True and {"nosuid", "nodev"}.issubset(opts),
                "unsafe agent /sandbox mount options",
            )
        elif dest == _CLAUDE_SHIM_MOUNT:
            _require_posture(
                m.get("RW") is False and {"nosuid", "nodev"}.issubset(opts) and "noexec" not in opts,
                "unsafe agent claude shim mount options",
            )
        else:
            _require_posture(
                m.get("RW") is False and {"nosuid", "nodev", "noexec"}.issubset(opts),
                f"unsafe agent {dest} mount options",
            )
        destinations.add(dest)
    _require_posture(destinations == expected_mounts, "incomplete agent mount set")


def _verify_agent_env(env_entries: Sequence[str], *, expect_claude: bool) -> None:
    seen: dict[str, str] = {}
    for entry in env_entries:
        key, sep, value = entry.partition("=")
        _require_posture(bool(sep) and key not in seen, f"invalid or duplicate agent env var {key}")
        seen[key] = value
        if expect_claude and key == "CLAUDE_CONFIG_DIR" and value == _CLAUDE_EMPTY_CFG_MOUNT:
            continue
        _require_posture(
            (expect_claude or key != "OPENCODE_CLAUDE_PATH")
            and not any(key.startswith(pref) for pref in _FORBIDDEN_AGENT_ENV_PREFIXES),
            f"forbidden provider env var {key} in agent",
        )
        expected_val = _AGENT_EXACT_ENV_VALUES.get(key)
        _require_posture(expected_val is None or value == expected_val, f"invalid agent env var {key}")
    if expect_claude:
        _require_posture(
            all(seen.get(k) == v for k, v in _CLAUDE_REQUIRED_ENV_VALUES.items()),
            "missing required claude agent env vars",
        )


def _verify_agent_claude_attestation(
    agent_inspect: Mapping[str, object],
    *,
    agent_mcs_level: str,
    expected_shim_sha256: str | None,
    relay_mcs_levels: Sequence[str],
) -> None:
    if relay_mcs_levels:
        _require_distinct_mcs([agent_mcs_level, *relay_mcs_levels], "agent and relay MCS collision")
    _require_posture(agent_inspect.get("claude_empty_config_empty") is True, "agent empty-config is not empty")
    actual_sha = agent_inspect.get("claude_shim_sha256")
    _require_posture(
        isinstance(expected_shim_sha256, str)
        and bool(expected_shim_sha256)
        and isinstance(actual_sha, str)
        and hmac.compare_digest(actual_sha, expected_shim_sha256),
        "agent claude shim sha256 mismatch",
    )
    labels = agent_inspect.get("claude_mount_labels")
    expected_file = f"system_u:object_r:container_file_t:{agent_mcs_level}"
    if not isinstance(labels, dict) or set(labels) != _CLAUDE_AGENT_MOUNTS:
        _fail_posture("agent claude mount labels incomplete")
    for dest, label in labels.items():
        _require_posture(isinstance(label, str) and label == expected_file, f"agent claude mount {dest} label mismatch")


def verify_agent_inspection(
    agent_inspect: Mapping[str, object],
    *,
    agent_image_id: str,
    seccomp_path: str,
    agent_mcs_level: str,
    expect_claude: bool = False,
    expected_shim_sha256: str | None = None,
    relay_mcs_levels: Sequence[str] = (),
) -> None:
    """Phase C: verify agent container posture and zero relay-secret mounts or provider env vars."""
    item = _inspect_item(agent_inspect.get("agent_inspect"))
    _require_posture(item.get("Image") == agent_image_id, "agent image ID mismatch")
    expected_proc = f"system_u:system_r:container_t:{agent_mcs_level}"
    _require_posture(item.get("ProcessLabel") == expected_proc, "agent ProcessLabel mismatch")
    hc = item.get("HostConfig") if isinstance(item.get("HostConfig"), dict) else {}
    cfg = item.get("Config") if isinstance(item.get("Config"), dict) else {}
    _verify_common_hardening(hc, seccomp_path=seccomp_path, expected_mcs=agent_mcs_level, label="agent")
    pids = hc.get("PidsLimit")
    mem = hc.get("Memory")
    swap = hc.get("MemorySwap")
    _require_posture(
        type(pids) is int and 1 <= pids <= 4096 and type(mem) is int and mem > 0 and type(swap) is int and swap == mem,
        "agent resource limits check failed",
    )
    _verify_agent_mounts(item.get("Mounts"), expect_claude=expect_claude)
    env_entries = _require_str_list(cfg.get("Env"), "agent Env malformed")
    _verify_agent_env(env_entries, expect_claude=expect_claude)
    if expect_claude:
        _verify_agent_claude_attestation(
            agent_inspect,
            agent_mcs_level=agent_mcs_level,
            expected_shim_sha256=expected_shim_sha256,
            relay_mcs_levels=relay_mcs_levels,
        )


def _validate_prepare_result(
    prep: Mapping[str, object],
    slot_count: int,
) -> tuple[str, str, str, list[str], list[str], str, bool]:
    pod_id = prep.get("pod_id")
    seccomp_path = prep.get("seccomp_path")
    agent_mcs = prep.get("agent_mcs_level")
    relay_mcs = _require_str_list(prep.get("relay_mcs_levels"), "invalid relay MCS levels")
    remote_socks = _require_str_list(prep.get("remote_ssh_in_socks"), "invalid remote_ssh_in_socks")
    _require_posture(isinstance(pod_id, str) and bool(_HEX64_RE.fullmatch(pod_id)), "invalid pod_id")
    _require_posture(
        isinstance(seccomp_path, str) and seccomp_path.startswith("/") and ".." not in Path(seccomp_path).parts,
        "invalid remote seccomp_path",
    )
    _require_posture(len(relay_mcs) == slot_count, "invalid relay MCS count")
    _require_distinct_mcs([agent_mcs, *relay_mcs], "duplicate or invalid MCS levels in prepare-session")
    _require_posture(
        len(remote_socks) == slot_count
        and all(s.startswith("/") and len(s.encode("utf-8")) <= _MAX_REMOTE_SOCK_BYTES for s in remote_socks)
        and len(set(remote_socks)) == slot_count,
        "invalid remote_ssh_in_socks",
    )
    raw_ws = prep.get("workspace_dir", "")
    ws_dir = raw_ws if isinstance(raw_ws, str) else ""
    ws_reused = bool(prep.get("workspace_reused", False))
    return (
        str(pod_id),
        str(seccomp_path),
        str(agent_mcs),
        relay_mcs,
        remote_socks,
        ws_dir,
        ws_reused,
    )


def _read_proof_bytes(proof_file: Path) -> bytes:
    try:
        fd = os.open(proof_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise RemoteSessionError(
            "slot_proof_missing",
            "Workstation slot proof file is unavailable",
            _NEXT_PREFLIGHT,
        ) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise RemoteSessionError("slot_proof_unsafe", "Workstation slot proof file failed custody check", _NEXT_PREFLIGHT)
        raw = os.read(fd, 65)
    finally:
        os.close(fd)
    if len(raw) != 32:
        raise RemoteSessionError("slot_proof_invalid", "Workstation slot proof must be 32 bytes", _NEXT_PREFLIGHT)
    return raw


def _slot_runtime_metadata(
    handle: SlotHandle, *, idx: int, port: int, relay_kind: str = _RELAY_KIND_HTTP,
) -> dict[str, object]:
    if handle.relay_paths is None:
        raise RemoteSessionError("slot_paths_missing", "Provider slot did not expose relay mount paths", _NEXT_PREFLIGHT)
    incarnation = getattr(handle.job, "incarnation", None)
    if incarnation is None:
        incarnation = getattr(handle.lease, "incarnation", None)
    generation = getattr(handle.job, "generation", None)
    if generation is None:
        generation = getattr(handle.lease, "generation", None)
    if not isinstance(incarnation, str) or not incarnation or type(generation) is not int or generation < 1:
        raise RemoteSessionError("slot_lease_invalid", "Provider slot did not expose valid lease identity", _NEXT_PREFLIGHT)
    proof = _read_proof_bytes(handle.relay_paths.proof_file)
    return {
        "index": idx,
        "port": port,
        "relay_kind": relay_kind,
        "provider_socket": str(handle.relay_paths.provider_socket),
        "incarnation": incarnation,
        "generation": generation,
        "relay_proof": proof,
        "proof_hex": proof.hex(),
    }


def _revoke_and_close_slots(handles: Sequence[SlotHandle]) -> None:
    for handle in handles:
        if handle.revoke_grant is not None:
            try:
                handle.revoke_grant()
            except Exception:
                pass
        if handle.close_broker is not None:
            try:
                handle.close_broker()
            except Exception:
                pass


def _close_proc_pipes(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _run_attach_with_watchdog(
    attach_proc: subprocess.Popen[bytes],
    tunnel_proc: subprocess.Popen[bytes],
    control_proc: subprocess.Popen[bytes],
    handles: Sequence[SlotHandle],
    *,
    all_revoked: threading.Event | None = None,
) -> tuple[int, str]:
    """Wait for interactive attach while monitoring tunnel, control, and revocations; fail closed."""
    try:
        while True:
            rc = attach_proc.poll()
            if rc is not None:
                return rc, "normal_exit"
            if (
                tunnel_proc.poll() is not None
                or control_proc.poll() is not None
                or (all_revoked is not None and all_revoked.is_set())
            ):
                _revoke_and_close_slots(handles)
                terminate_process_group(attach_proc, grace_s=1.0)
                _close_proc_pipes(attach_proc)
                return 1, _STATE_DISCONNECTED
            time.sleep(0.05)
    except KeyboardInterrupt:
        _revoke_and_close_slots(handles)
        terminate_process_group(attach_proc, grace_s=1.0)
        _close_proc_pipes(attach_proc)
        raise


def _install_bundle_if_needed(ssh: HardenedSshClient, bundle: RemoteBundle) -> None:
    bootstrap = build_stdin_bootstrap(
        bundle_hash=bundle.bundle_hash,
        command="install-bundle",
        payload={},
        tar_bytes=bundle.tar_bytes,
    )
    res = ssh.run_exec(stdin_bytes=bootstrap, timeout_s=60.0)
    if res.returncode != 0:
        raise RemoteSessionError(
            "bundle_install_failed",
            f"Remote bundle installation exited {res.returncode}",
            _NEXT_PREFLIGHT,
        )


def _raise_one_shot_worker_error(command: str, res) -> NoReturn:
    err_doc = None
    if len(res.stdout) <= 65_536:
        try:
            err_doc = json.loads(res.stdout.decode("utf-8"))
        except ValueError:
            err_doc = None
    if isinstance(err_doc, dict) and err_doc.get("ok") is False and isinstance(err_doc.get("error"), dict):
        err = err_doc["error"]
        raise WorkerError(str(err.get("code", "worker_error")), str(err.get("message", "remote worker error")))
    detail = sanitize_ascii(res.stderr.decode("utf-8", errors="ignore").strip() or f"exit {res.returncode}")
    raise RemoteSessionError("remote_cmd_failed", f"Remote command '{command}' failed ({detail})", _NEXT_PREFLIGHT)


def _run_one_shot_worker_bytes(
    ssh: HardenedSshClient,
    bundle: RemoteBundle,
    command: str,
    payload: Mapping[str, object],
    *,
    max_stdout: int,
    timeout_s: float = 60.0,
    idle_timeout_s: float | None = None,
    first_byte_timeout_s: float | None = None,
) -> bytes:
    bootstrap = build_stdin_bootstrap(
        bundle_hash=bundle.bundle_hash,
        command=command,
        payload=dict(payload),
    )
    if idle_timeout_s is not None or first_byte_timeout_s is not None:
        res = ssh.run_exec(
            stdin_bytes=bootstrap,
            timeout_s=timeout_s,
            max_stdout=max_stdout,
            idle_timeout_s=idle_timeout_s,
            first_byte_timeout_s=first_byte_timeout_s,
        )
    else:
        res = ssh.run_exec(stdin_bytes=bootstrap, timeout_s=timeout_s, max_stdout=max_stdout)
    if res.returncode != 0:
        _raise_one_shot_worker_error(command, res)
    return res.stdout


def _run_one_shot_worker(
    ssh: HardenedSshClient,
    bundle: RemoteBundle,
    command: str,
    payload: Mapping[str, object],
) -> dict[str, object]:
    raw_out = _run_one_shot_worker_bytes(
        ssh, bundle, command, payload, max_stdout=1_048_576, timeout_s=30.0,
    )
    try:
        out = json.loads(raw_out.decode("utf-8"))
    except ValueError as exc:
        raise RemoteSessionError(
            "remote_bad_json",
            f"Remote command '{command}' returned non-JSON output",
            _NEXT_PREFLIGHT,
        ) from exc
    if not isinstance(out, dict):
        raise RemoteSessionError(
            "remote_bad_result",
            f"Remote command '{command}' returned invalid result",
            _NEXT_PREFLIGHT,
        )
    return out


@dataclass(frozen=True)
class RemoteLaunchIntent:
    """Validated remote CLI intent passed from oc-sandbox to oc_remote.session."""

    remote_name: str | None
    instance: str
    action: str  # "launch" | "preflight" | "build-images" | "list" | "exec" | "delete" | "pull-patch" | "pull-files"
    provider_filter: str = ""
    cwd: str = _SANDBOX_DIR
    purge_workspace: bool = False
    agent_mem: str = _DEFAULT_AGENT_MEM
    ttl_seconds: int = _DEFAULT_TTL_SECONDS
    push_workspace: str | None = None
    pull_dest: str | None = None
    pull_compress: bool = False
    rebuild: bool = False
    assume_yes: bool = False

    def __post_init__(self) -> None:
        if self.assume_yes and self.action != "build-images":
            raise RemoteSessionError(
                "invalid_assume_yes",
                "-y / assume_yes is only allowed with --remote --build-images",
                "remove -y and retry",
            )
        if self.rebuild and self.action != "build-images":
            raise RemoteSessionError(
                "invalid_rebuild",
                "--rebuild is only allowed with --remote --build-images",
                "pass --build-images together with --rebuild",
            )


def _remote_launch_defaults(plan) -> LaunchDefaults:
    launch = getattr(plan, "launch", None)
    return launch if isinstance(launch, LaunchDefaults) else LaunchDefaults()


def _slot_budget_kwargs(
    budget_coord: LaunchBudgetCoordinator, plan, item, open_fn,
) -> dict[str, object]:
    if item.spec.kind != _CLAUDE_KIND:
        try:
            params = inspect.signature(open_fn).parameters
        except (TypeError, ValueError):
            params = None
        if params is not None and "request_budget" not in params and not any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
        ):
            return {}
    spec = item.spec
    eff_req, eff_conc, eff_tok = resolve_effective_instance_limits(_remote_launch_defaults(plan), spec)
    return {
        "request_budget": budget_coord.budget_for(
            spec.scoped_id,
            spec.qualified_name,
            max_requests=eff_req,
            max_concurrent=eff_conc,
            max_usage_tokens=eff_tok,
        ),
    }


def _derive_remote_cwd(raw_cwd: str) -> tuple[str, str]:
    """Validate remote agent cwd and return (rel_cwd, derived_cwd) via derive_host_workspace_path."""
    if raw_cwd == _SANDBOX_DIR:
        return "", derive_host_workspace_path("")
    prefix = f"{_SANDBOX_DIR}/"
    if not raw_cwd.startswith(prefix):
        raise RemoteSessionError(
            "invalid_remote_cwd",
            f"Remote working directory '{sanitize_ascii(raw_cwd)}' must be inside /sandbox",
            "pass a plain relative directory to -C",
        )
    rel_cwd = raw_cwd[len(prefix):]
    try:
        derived = derive_host_workspace_path(rel_cwd)
    except Exception as exc:
        raise RemoteSessionError(
            "invalid_remote_cwd",
            f"Remote working directory '{sanitize_ascii(raw_cwd)}' is not a valid relative sandbox path",
            "pass a plain relative directory to -C",
        ) from exc
    return rel_cwd, derived


def _is_real_dir_nofollow(path: Path) -> bool:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return False
    os.close(fd)
    return True


def _read_mountinfo_fstypes(mountinfo_path: Path) -> tuple[tuple[str, str], ...]:
    try:
        raw = mountinfo_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise RemoteSessionError(
            "claude_path_not_host_shared",
            f"Cannot read mount table ({sanitize_ascii(str(exc))})",
            "verify host/container mount namespace visibility",
        ) from exc
    mounts: list[tuple[str, str]] = []
    for line in raw.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        lparts = left.split(" ")
        rparts = right.split(" ")
        if len(lparts) >= 5 and rparts:
            mp = lparts[4].replace("\\040", " ").replace("\\011", "\t")
            mounts.append((mp, rparts[0]))
    mounts.reverse()
    mounts.sort(key=lambda item: len(item[0]), reverse=True)
    return tuple(mounts)


def _mount_fstype_for(resolved: Path, mounts: Sequence[tuple[str, str]]) -> str | None:
    target = str(resolved)
    for mp, fstype in mounts:
        if mp == "/" or target == mp or target.startswith(mp.rstrip("/") + "/"):
            return fstype
    return None


def _open_path_nofollow_stat(path: Path) -> os.stat_result | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def _verify_host_shared_path(
    path: Path,
    *,
    resolved_sandbox: Path,
    in_container: bool,
    run_host_root: Path,
    mounts: Sequence[tuple[str, str]],
) -> None:
    if not path.is_absolute() or _has_user_symlink_component(path):
        raise RemoteSessionError(
            "claude_path_not_host_shared",
            f"Claude unit path '{sanitize_ascii(str(path))}' failed symlink custody verification",
            "keep Claude state, scripts, and temporary roots on host-shared non-symlink directories",
        )
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise RemoteSessionError(
            "claude_path_not_host_shared",
            f"Claude unit path '{sanitize_ascii(str(path))}' is unavailable",
            "verify that Claude state and scripts exist on host-shared storage",
        ) from exc
    if resolved == resolved_sandbox or resolved_sandbox in resolved.parents:
        raise RemoteSessionError(
            "claude_path_inside_sandbox",
            f"Claude unit path '{sanitize_ascii(str(resolved))}' resolves inside the agent sandbox",
            "keep all Claude scripts, binaries, and state outside ~/opencode-sandbox",
        )
    local_st = _open_path_nofollow_stat(resolved)
    if local_st is None:
        raise RemoteSessionError(
            "claude_path_not_host_shared",
            f"Claude unit path '{sanitize_ascii(str(resolved))}' could not be opened safely",
            "verify directory permissions and ownership",
        )
    if not in_container:
        return
    if _mount_fstype_for(resolved, mounts) == "overlay":
        raise RemoteSessionError(
            "claude_path_not_host_shared",
            f"Claude unit path '{sanitize_ascii(str(resolved))}' resides on container-private overlay storage",
            "keep Claude scripts, binaries, and state on a host-shared directory visible under /run/host",
        )
    host_twin = run_host_root / resolved.relative_to("/")
    if _has_user_symlink_component(host_twin):
        raise RemoteSessionError(
            "claude_path_not_host_shared",
            f"Host twin for '{sanitize_ascii(str(resolved))}' contains an untrusted symlink",
            "verify /run/host mount integrity",
        )
    host_st = _open_path_nofollow_stat(host_twin)
    if host_st is None or (local_st.st_dev, local_st.st_ino) != (host_st.st_dev, host_st.st_ino):
        raise RemoteSessionError(
            "claude_path_not_host_shared",
            f"Claude unit path '{sanitize_ascii(str(resolved))}' does not match host /run/host inode provenance",
            "run from a host-shared directory visible at the same path on the host",
        )


def _check_host_exec_binary(bin_dir: Path, name: str) -> None:
    target = bin_dir / name
    try:
        st = os.stat(target)
    except OSError as exc:
        raise RemoteSessionError(
            "claude_host_binary_missing",
            f"Host binary '{sanitize_ascii(str(target))}' is missing",
            "install bubblewrap and python3 on the workstation host",
        ) from exc
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o111) == 0:
        raise RemoteSessionError(
            "claude_host_binary_missing",
            f"Host binary '{sanitize_ascii(str(target))}' is not executable",
            "install executable bubblewrap and python3 on the workstation host",
        )


def verify_workstation_claude_preflight(
    paths_to_check: Sequence[Path],
    *,
    sandbox_root: Path,
    bus_env_fn: Callable[[], dict[str, str]] = systemd_user_bus_env,
    run_cmd: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    run_host_root: Path = _RUN_HOST_ROOT,
    mountinfo_path: Path = _MOUNTINFO_PATH,
    host_bin_dir: Path = _HOST_USR_BIN,
    systemctl_bin: str = "/usr/bin/systemctl",
) -> None:
    """Verify workstation systemd user bus, host bwrap/python3, and host-shared unit_argv paths."""
    try:
        bus_env = bus_env_fn()
        res = run_cmd(
            [systemctl_bin, "--user", "show", "-p", "Version"],
            env=bus_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        raise RemoteSessionError(
            "claude_systemd_bus_unavailable",
            f"Workstation systemd user bus check failed ({sanitize_ascii(str(exc))})",
            "ensure the workstation systemd user session is running",
        ) from exc
    if res.returncode != 0 or b"Version=" not in res.stdout:
        raise RemoteSessionError(
            "claude_systemd_bus_unavailable",
            "Workstation systemd user bus did not answer version probe",
            "ensure the workstation systemd user session is running",
        )
    in_container = _is_real_dir_nofollow(run_host_root)
    bin_dir = (run_host_root / "usr" / "bin") if in_container else host_bin_dir
    _check_host_exec_binary(bin_dir, "bwrap")
    _check_host_exec_binary(bin_dir, "python3")
    mounts = _read_mountinfo_fstypes(mountinfo_path) if in_container else ()
    resolved_sb = sandbox_root.resolve(strict=False)
    for unit_path in paths_to_check:
        _verify_host_shared_path(
            unit_path,
            resolved_sandbox=resolved_sb,
            in_container=in_container,
            run_host_root=run_host_root,
            mounts=mounts,
        )


def _claude_unit_paths_for_plan(plan, *, script_dir: Path) -> list[Path]:
    candidate_bridge = script_dir / "oc_claude" / "t2c_egress_bridge.py"
    bridge_path = candidate_bridge if candidate_bridge.exists() else Path(_claude_egress_bridge_mod.__file__).resolve()
    paths: list[Path] = [bridge_path, _SHORT_TMP_ROOT]
    for item in plan.admitted:
        if item.spec.kind != _CLAUDE_KIND:
            continue
        snap = item.handle
        if isinstance(snap, ClaudeProfileSnapshot):
            paths.append(snap.install_root)
            paths.append(snap.config_dir)
    return paths


def _scan_outbound_push_for_claude(push_dir: Path, *, rel_cwd: str) -> None:
    hits = scan_competing_credentials(home_dir=push_dir, rel_cwd=rel_cwd)
    if hits:
        raise RemoteSessionError(
            "competing_claude_credentials",
            f"Outbound workspace contains competing Claude credential state ({sanitize_ascii(hits[0])})",
            "remove competing Claude credential files from the workspace before launching",
        )


def _bundle_claude_shim_sha256(bundle: RemoteBundle) -> str:
    try:
        with tarfile.open(fileobj=io.BytesIO(bundle.tar_bytes), mode="r:") as tf:
            member = tf.getmember("oc_claude/t2c_shim.py")
            fh = tf.extractfile(member)
            if fh is None:
                raise RemoteSessionError(
                    "missing_claude_shim_in_bundle",
                    "Remote bundle does not contain a readable oc_claude/t2c_shim.py",
                    _NEXT_PREFLIGHT,
                )
            return hashlib.sha256(fh.read()).hexdigest()
    except (tarfile.TarError, KeyError, OSError) as exc:
        raise RemoteSessionError(
            "missing_claude_shim_in_bundle",
            "Remote bundle is missing oc_claude/t2c_shim.py",
            _NEXT_PREFLIGHT,
        ) from exc


class _RemoteDisclosureTerminal(LaunchTerminal):
    """Proxy LaunchTerminal emitting the remote-admin disclosure right before launch confirmation."""

    def __init__(self, base: LaunchTerminal, *, has_claude: Callable[[], bool]) -> None:
        self._base = base
        self._has_claude = has_claude
        self._admitted_claude = False
        self._disclosed = False

    def attended(self) -> bool:
        return bool(self._base.attended())

    def write(self, text: str) -> None:
        if _ADMITTED_CLAUDE_LINE_RE.match(text):
            self._admitted_claude = True
        self._base.write(text)

    def error(self, text: str) -> None:
        self._base.error(text)

    def confirm(self, prompt: str) -> bool:
        if (
            not self._disclosed
            and self._has_claude()
            and self._admitted_claude
            and prompt.startswith("Start interactive ")
        ):
            self._disclosed = True
            self._base.write(_REMOTE_CLAUDE_DISCLOSURE)
        return bool(self._base.confirm(prompt))

    def choose(self, prompt: str, options: Sequence[str]) -> int | None:
        return self._base.choose(prompt, options)


def _configure_remote_claude_context(
    plan,
    adapters: Mapping[str, ProviderSessionAdapter],
    slot_tokens: Mapping[str, str],
    *,
    derived_cwd: str,
) -> None:
    claude_items = [item for item in plan.admitted if item.spec.kind == _CLAUDE_KIND]
    if not claude_items:
        return
    adapter = adapters.get(_CLAUDE_KIND)
    configure = getattr(adapter, "configure_launch_context", None)
    if callable(configure):
        foreign_labels = {
            claude_opaque_model_id(item.spec.scoped_id, slug, slot_tokens[item.spec.scoped_id]): item.spec.label
            for item in claude_items
            for slug in item.models
        }
        configure(
            derived_cwd=derived_cwd,
            claude_slot_count=len(claude_items),
            foreign_model_labels=foreign_labels,
        )


def _open_workstation_slots(
    stack: ExitStack,
    *,
    plan,
    adapters: Mapping[str, ProviderSessionAdapter],
    slot_ports: Mapping[str, int],
    slot_tokens: Mapping[str, str],
    slots_root: Path,
    revocations: _RevocationTracker,
    budget_coord: LaunchBudgetCoordinator,
) -> list[tuple[SlotHandle, dict[str, object]]]:
    opened: list[tuple[SlotHandle, dict[str, object]]] = []
    for idx, item in enumerate(plan.admitted):
        scoped_id = item.spec.scoped_id
        adapter = adapters[item.spec.kind]
        slot_root = slots_root / f"s{idx}"
        slot_root.mkdir(mode=0o700)
        ack_digest = plan.acknowledged_digests.get(item.exposure_hold.scope_id) if item.exposure_hold is not None else None
        budget_kw = _slot_budget_kwargs(budget_coord, plan, item, adapter.open_slot)
        handle = stack.enter_context(
            adapter.open_slot(
                item,
                slot_index=idx,
                slot_root=slot_root,
                port=slot_ports[scoped_id],
                worker_token=slot_tokens[scoped_id],
                acknowledged_exposure_digest=ack_digest,
                on_revoke=lambda _i, slot_idx=idx, label=scoped_id: revocations.on_slot_revoked(slot_idx, label),
                **budget_kw,
            )
        )
        relay_kind = _RELAY_KIND_CLAUDE_T2C if item.spec.kind == _CLAUDE_KIND else _RELAY_KIND_HTTP
        meta = _slot_runtime_metadata(handle, idx=idx, port=slot_ports[scoped_id], relay_kind=relay_kind)
        opened.append((handle, meta))
    return opened


def _spawn_attach_process(
    profile: RemoteProfile,
    resolved_ip: str,
    agent: ManagedAgent,
    *,
    home: Path,
    bundle_hash: str,
    subcmd: str,
    target_id: str,
    ssh_bin: str = "/usr/bin/ssh",
) -> subprocess.Popen[bytes]:
    argv = attach_ssh_argv(
        profile,
        resolved_ip,
        bundle_hash=bundle_hash,
        subcmd=subcmd,
        target_id=target_id,
        ssh_bin=ssh_bin,
    )
    return subprocess.Popen(
        argv,
        env=stripped_ssh_env(home=home, ssh_auth_sock=agent.ssh_auth_sock),
    )


def _format_instance_row(name: str, row: Mapping[str, object]) -> str:
    state = sanitize_ascii(str(row.get("state", "unknown")))
    pod_short = sanitize_ascii(str(row.get("pod_id", ""))[:12] or "-")
    ws_present = bool(row.get("workspace_present"))
    ws = "yes" if ws_present else "no"
    raw_count = row.get("workspace_count")
    if type(raw_count) is int and raw_count >= 0:
        ws_count = raw_count
    else:
        ws_count = 1 if ws_present else 0
    return f"{sanitize_ascii(name)}\tstate={state}\tpod={pod_short}\tworkspace={ws}\tworkspaces={ws_count}"


def _format_list_lines(
    remote_instances: object,
    local_records: Mapping[str, Mapping[str, object]],
) -> list[str]:
    if not isinstance(remote_instances, list):
        raise RemoteSessionError(
            "invalid_worker_reply",
            "Remote list-instances returned a non-list payload",
            _NEXT_CLEANUP,
        )
    merged: dict[str, dict[str, object]] = {}
    for entry in remote_instances:
        if not isinstance(entry, Mapping):
            raise RemoteSessionError(
                "invalid_worker_reply",
                "Remote list-instances returned a non-object entry",
                _NEXT_CLEANUP,
            )
        name = str(entry.get("instance", ""))
        if name:
            merged[name] = dict(entry)
    for name, rec in local_records.items():
        if name not in merged:
            merged[name] = {
                "instance": name,
                "state": rec.get("state", _STATE_DISCONNECTED),
                "pod_id": rec.get("pod_id", ""),
                "workspace_present": False,
            }
    if not merged:
        return ["No remote sandbox instances found."]
    return [_format_instance_row(name, merged[name]) for name in sorted(merged)]


@dataclass(frozen=True, slots=True)
class RemoteSessionDeps:
    """Injectable SSH, bundle, preflight, and attach dependencies for run_remote_session."""

    ssh_bin: str = "/usr/bin/ssh"
    ssh_keygen_bin: str = "/usr/bin/ssh-keygen"
    ssh_add_bin: str = "/usr/bin/ssh-add"
    ip_resolver: Callable[[str], str] = resolve_and_pin_host_ip
    bundle_builder: Callable[[Path], RemoteBundle] = build_remote_bundle
    preflight_runner: Callable[[HardenedSshClient, RemoteBundle], PreflightResult] = run_remote_preflight
    attach_spawner: Callable[..., subprocess.Popen[bytes]] = _spawn_attach_process
    claude_preflight_runner: Callable[..., None] = verify_workstation_claude_preflight


@dataclass(frozen=True, slots=True, repr=False)
class _RemoteConnection:
    """Active SSH connection, verified remote profile, and prepared bundle for one command."""

    profile: RemoteProfile
    resolved_ip: str
    agent: ManagedAgent
    ssh: HardenedSshClient
    bundle: RemoteBundle


@dataclass(frozen=True, slots=True)
class _RemoteWorkstationPaths:
    """Validated host directories used by a remote session command."""

    script_dir: Path
    config_dir: Path
    state_dir: Path
    sandbox_root: Path
    home: Path


@dataclass(frozen=True, slots=True, repr=False)
class _HandshakeSessionSpec:
    """Session identity, pinned images, and resource limits for the remote handshake."""

    session_id: str
    instance: str
    profile_key: str
    agent_img: str
    relay_img: str
    agent_mem: str
    ttl: int
    podman_bin: str = "/usr/bin/podman"
    push_tar_bytes: bytes | None = None
    cwd: str = _SANDBOX_DIR
    claude_routes: Mapping[str, object] | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _PlannedRemoteLaunch:
    """Offline-validated provider plan, slot wiring, drift check, and derived CWD for a remote launch."""

    active_adapters: Mapping[str, ProviderSessionAdapter]
    plan: object
    slot_ports: Mapping[str, int]
    slot_tokens: Mapping[str, str]
    opencode_cfg: Mapping[str, object]
    claude_routes: Mapping[str, object] | None
    derived_cwd: str
    verify_snapshot: Callable[[], None]


def _run_pull_patch_action(
    *,
    instance: str,
    profile: RemoteProfile,
    ssh: HardenedSshClient,
    bundle: RemoteBundle,
    state_dir: Path,
    sandbox_root: Path,
    out_write: Callable[[str], None],
) -> int:
    _install_bundle_if_needed(ssh, bundle)
    raw = _run_one_shot_worker_bytes(
        ssh,
        bundle,
        "pull-patch",
        {"instance": instance, "podman_bin": profile.podman_bin},
        max_stdout=MAX_PATCH_BYTES + MAX_UNTRACKED_BYTES + 128,
        timeout_s=_PULL_TOTAL_TIMEOUT_S,
        idle_timeout_s=_PULL_IDLE_TIMEOUT_S,
        first_byte_timeout_s=_PULL_PATCH_FIRST_BYTE_TIMEOUT_S,
    )
    patch_bytes, untracked_bytes = decode_pull_patch_frame(raw)
    if not state_dir.exists() and not state_dir.is_symlink():
        trusted_parent = walk_trusted_path(state_dir.parent, forbid_under=sandbox_root)
        trusted_state = _mkdir_trusted_private(trusted_parent, state_dir.name, sandbox_root=sandbox_root)
    else:
        trusted_state = walk_trusted_path(state_dir, forbid_under=sandbox_root)
    imports_root = _mkdir_trusted_private(trusted_state, "remote-imports", sandbox_root=sandbox_root)
    pull_id = secrets.token_hex(16)
    rec = validate_and_store_patch(
        patch_bytes,
        untracked_nul_bytes=untracked_bytes,
        imports_root=imports_root,
        session_id=pull_id,
        sandbox_root=sandbox_root,
    )
    out_write(
        f"Untrusted patch saved (not auto-applied): {rec.patch_path} "
        f"({rec.byte_size} bytes, sha256={rec.sha256[:16]})."
    )
    if rec.changed_files:
        out_write(f"Changed files ({len(rec.changed_files)}): {', '.join(rec.changed_files)}")
    if rec.untracked_files:
        out_write(f"Untracked files ({len(rec.untracked_files)}): {', '.join(rec.untracked_files)}")
    return 0


def _run_pull_files_action(
    *,
    intent: RemoteLaunchIntent,
    instance: str,
    profile: RemoteProfile,
    ssh: HardenedSshClient,
    bundle: RemoteBundle,
    script_dir: Path,
    sandbox_root: Path,
    home: Path,
    out_write: Callable[[str], None],
) -> int:
    if not intent.pull_dest:
        raise TransferError("pull-files requires --dest NEW_DIR")
    forbidden = default_forbidden_pull_dest_roots(home_dir=home, script_dir=script_dir, sandbox_root=sandbox_root)
    dest_path = validate_pull_files_dest(Path(intent.pull_dest), home_dir=home, forbidden_roots=forbidden)
    _install_bundle_if_needed(ssh, bundle)
    raw = _run_one_shot_worker_bytes(
        ssh,
        bundle,
        "pull-files",
        {"instance": instance, "compress": intent.pull_compress, "podman_bin": profile.podman_bin},
        max_stdout=MAX_TRANSFER_BYTES,
        timeout_s=_PULL_TOTAL_TIMEOUT_S,
        idle_timeout_s=_PULL_IDLE_TIMEOUT_S,
        first_byte_timeout_s=_PULL_FILES_FIRST_BYTE_TIMEOUT_S,
    )
    summary = extract_pulled_files(
        io.BytesIO(raw),
        dest=dest_path,
        home_dir=home,
        forbidden_roots=forbidden,
        compressed=intent.pull_compress,
    )
    out_write(
        f"Untrusted remote files extracted (0600) to {dest_path}: "
        f"{summary.file_count} file(s), {summary.total_bytes} byte(s)."
    )
    return 0


def _remote_cli_flag(remote_name: str | None) -> str:
    return f"--remote={remote_name}" if remote_name else "--remote"


def _effective_image_status(pf: PreflightResult) -> dict[str, str]:
    status: dict[str, str] = {}
    for role in sorted(ALLOWED_ROLES):
        if role in pf.image_status:
            status[role] = pf.image_status[role]
        elif pf.image_ids.get(role):
            status[role] = IMAGE_STATUS_OK
        else:
            status[role] = IMAGE_STATUS_MISSING
    return status


def _format_image_status(pf: PreflightResult) -> tuple[str, list[tuple[str, str]]]:
    status = _effective_image_status(pf)
    summary = ",".join(f"{role}:{status[role]}" for role in sorted(ALLOWED_ROLES))
    needed = [(role, status[role]) for role in ("relay", "agent") if status[role] != IMAGE_STATUS_OK]
    return summary, needed


def _image_build_error_next_step(code: str, *, host: str, remote_flag: str) -> str:
    cmd = f"oc-sandbox {remote_flag} --build-images"
    if code == "image_build_in_progress":
        return f"wait for the active remote image build on {host} to finish and retry"
    if code == "disk_low":
        return f"free at least 4 GiB on {host} and re-run '{cmd}'"
    if code == "ledger_corrupt":
        return f"inspect and fix or remove ~/.local/share/oc-sandbox-remote/image-ledger.json on {host}, then re-run '{cmd}'"
    if code == "git_missing":
        return f"install git on {host} and re-run '{cmd}'"
    if code == "build_aborted":
        return f"temporary build files were cleaned up; re-run '{cmd}' when ready"
    return f"re-run '{cmd}' to retry"


def _format_build_role_reason(role: str, reason: str) -> str:
    labels = {
        "missing": "missing",
        "expired": "expired (>7 days old)",
        "outdated": "outdated (oc-sandbox build inputs changed)",
        "clock_skew": "future timestamp (clock skew)",
        "rebuild": "forced rebuild (--rebuild)",
    }
    return f"{role}: {labels.get(reason, reason)}"


def _confirm_remote_image_build(
    *,
    profile: RemoteProfile,
    remote_flag: str,
    roles_with_reasons: Sequence[tuple[str, str]],
    assume_yes: bool,
    for_launch: bool,
    terminal,
    out_write: Callable[[str], None],
) -> None:
    host = sanitize_ascii(profile.host)
    user = sanitize_ascii(profile.user)
    reasons_text = ", ".join(_format_build_role_reason(r, why) for r, why in roles_with_reasons)
    out_write(
        f"Remote sandbox image build on {user}@{host} ({reasons_text}): "
        "this downloads pinned base container images, Alpine packages, chrome-devtools-mcp, "
        "and pinned oh-my-zsh from the network onto the remote host and can take several minutes."
    )
    if assume_yes and not for_launch:
        return
    attended_fn = getattr(terminal, "attended", None) if terminal is not None else None
    is_attended = bool(attended_fn()) if callable(attended_fn) else (terminal is not None)
    confirm_fn = getattr(terminal, "confirm", None) if terminal is not None else None
    if not is_attended or not callable(confirm_fn):
        raise RemoteSessionError(
            "missing_remote_images",
            f"Remote sandbox images are required on {host}",
            f"run 'oc-sandbox {remote_flag} --build-images' when ready",
        )
    prompt = (
        f"Build missing remote sandbox images on {host} now?"
        if for_launch
        else f"Build remote sandbox images on {host} now?"
    )
    if not confirm_fn(prompt):
        raise RemoteSessionError(
            "remote_images_declined",
            f"Remote image build declined on {host}",
            f"run 'oc-sandbox {remote_flag} --build-images' when ready",
        )


def _parse_build_stream_line(
    raw_line: bytes,
    *,
    remote_flag: str,
    out_write: Callable[[str], None],
    state: dict[str, object],
) -> None:
    if not raw_line.strip():
        return
    try:
        doc = json.loads(raw_line.decode("utf-8"))
    except ValueError as exc:
        raise RemoteSessionError(
            "remote_bad_json",
            f"Remote image build returned non-JSON output ({sanitize_ascii(str(exc))})",
            f"re-run 'oc-sandbox {remote_flag} --build-images'",
        ) from None
    if not isinstance(doc, dict):
        raise RemoteSessionError(
            "remote_bad_result",
            "Remote image build returned a non-object stream frame",
            f"re-run 'oc-sandbox {remote_flag} --build-images'",
        )
    event = doc.get("event")
    if event == "progress":
        role = sanitize_ascii(str(doc.get("role", "")))
        status = sanitize_ascii(str(doc.get("status", "")))
        out_write(f"[remote-build:{role}] {status}" if role else f"[remote-build] {status}")
    elif event == "note":
        out_write(f"[remote-build] {sanitize_ascii(str(doc.get('message', '')))}")
    elif event == "result" and doc.get("ok") is True:
        raw_ids = doc.get("image_ids")
        if isinstance(raw_ids, dict):
            state["built_ids"] = {str(k): str(v) for k, v in raw_ids.items() if isinstance(k, str) and isinstance(v, str)}
    elif event == "error":
        state["err_code"] = sanitize_ascii(str(doc.get("code", "image_build_failed")))
        state["err_msg"] = sanitize_ascii(str(doc.get("message", "remote image build failed")), max_len=400)


def _stream_remote_build_images(
    *,
    ssh: HardenedSshClient,
    bundle: RemoteBundle,
    profile: RemoteProfile,
    remote_flag: str,
    rebuild: bool,
    out_write: Callable[[str], None],
) -> dict[str, str]:
    host = sanitize_ascii(profile.host)
    bootstrap = build_stdin_bootstrap(
        bundle_hash=bundle.bundle_hash,
        command="build-images",
        payload={"podman_bin": profile.podman_bin, "rebuild": rebuild},
    )
    state: dict[str, object] = {"built_ids": {}, "err_code": "", "err_msg": ""}

    def _on_line(raw_line: bytes) -> None:
        _parse_build_stream_line(raw_line, remote_flag=remote_flag, out_write=out_write, state=state)

    try:
        res = ssh.run_control_stream(
            bootstrap_bytes=bootstrap,
            on_line=_on_line,
            wall_timeout_s=_BUILD_WALL_TIMEOUT_S,
            idle_timeout_s=_BUILD_IDLE_TIMEOUT_S,
            max_line_bytes=_BUILD_MAX_LINE_BYTES,
            max_lines=_BUILD_MAX_LINES,
            max_stderr=_BUILD_MAX_STDERR_BYTES,
        )
    except SshTransportError as exc:
        raise RemoteSessionError(
            "image_build_disconnected",
            f"SSH connection to {host} was lost during remote image build ({sanitize_ascii(str(exc))}); partial build was stopped",
            f"re-run 'oc-sandbox {remote_flag} --build-images'",
        ) from None
    except KeyboardInterrupt:
        out_write(
            f"Remote image build aborted. Temporary build files were cleaned up; "
            f"run 'oc-sandbox {remote_flag} --build-images' when ready."
        )
        raise

    err_code = str(state["err_code"])
    err_msg = str(state["err_msg"])
    if err_code or res.returncode != 0:
        code = err_code or "image_build_failed"
        raw_stderr = res.stderr.decode("utf-8", errors="ignore")
        detail = err_msg or sanitize_ascii(raw_stderr[-400:], max_len=400) or f"exit {res.returncode}"
        raise RemoteSessionError(
            code,
            f"Remote image build failed on {host} ({detail})",
            _image_build_error_next_step(code, host=host, remote_flag=remote_flag),
        )
    built_ids = state["built_ids"]
    assert isinstance(built_ids, dict)
    if not all(_HEX64_RE.fullmatch(built_ids.get(role, "")) for role in ("agent", "relay")):
        raise RemoteSessionError(
            "image_build_failed",
            f"Remote image build on {host} did not return valid agent and relay image IDs",
            f"re-run 'oc-sandbox {remote_flag} --build-images'",
        )
    return built_ids


def _run_remote_build_images_flow(
    *,
    intent: RemoteLaunchIntent,
    profile: RemoteProfile,
    ssh: HardenedSshClient,
    bundle: RemoteBundle,
    pf: PreflightResult,
    preflight_runner: Callable[[HardenedSshClient, RemoteBundle], PreflightResult],
    terminal,
    out_write: Callable[[str], None],
    for_launch: bool,
) -> PreflightResult:
    remote_flag = _remote_cli_flag(intent.remote_name)
    host = sanitize_ascii(profile.host)
    _, needed = _format_image_status(pf)
    roles_with_reasons = [("relay", "rebuild"), ("agent", "rebuild")] if intent.rebuild else needed
    if not roles_with_reasons:
        agent_short = pf.image_ids.get("agent", "")[:12]
        relay_short = pf.image_ids.get("relay", "")[:12]
        out_write(
            f"Remote sandbox images on {host} are already up to date "
            f"(agent={agent_short}, relay={relay_short}). Use --rebuild to force a rebuild."
        )
        return pf
    _confirm_remote_image_build(
        profile=profile,
        remote_flag=remote_flag,
        roles_with_reasons=roles_with_reasons,
        assume_yes=(intent.assume_yes and not for_launch),
        for_launch=for_launch,
        terminal=terminal,
        out_write=out_write,
    )
    _install_bundle_if_needed(ssh, bundle)
    built_ids = _stream_remote_build_images(
        ssh=ssh,
        bundle=bundle,
        profile=profile,
        remote_flag=remote_flag,
        rebuild=intent.rebuild,
        out_write=out_write,
    )
    pf_after = preflight_runner(ssh, bundle)
    if (
        pf_after.image_ids.get("agent") != built_ids["agent"]
        or pf_after.image_ids.get("relay") != built_ids["relay"]
    ):
        raise RemoteSessionError(
            "image_build_unverified",
            f"Post-build preflight on {host} did not confirm the newly built agent and relay image IDs",
            f"re-run 'oc-sandbox {remote_flag} --build-images'",
        )
    return pf_after


def _dispatch_non_launch_action(
    *,
    intent: RemoteLaunchIntent,
    instance: str,
    conn: _RemoteConnection,
    paths: _RemoteWorkstationPaths,
    out_write: Callable[[str], None],
    deps: RemoteSessionDeps,
    terminal=None,
) -> int:
    if intent.action == "preflight":
        pf = deps.preflight_runner(conn.ssh, conn.bundle)
        img_summary, needed = _format_image_status(pf)
        out_write(
            f"Remote preflight OK: podman={sanitize_ascii(pf.podman_version)} "
            f"runtime={sanitize_ascii(pf.runtime_root)} free_gib={pf.disk_free_bytes // (1024**3)} "
            f"images={img_summary}"
        )
        if needed:
            out_write(
                f"Next step: run 'oc-sandbox {_remote_cli_flag(intent.remote_name)} --build-images' "
                "to build remote sandbox images."
            )
        return 0
    if intent.action == "build-images":
        pf = deps.preflight_runner(conn.ssh, conn.bundle)
        pf_after = _run_remote_build_images_flow(
            intent=intent,
            profile=conn.profile,
            ssh=conn.ssh,
            bundle=conn.bundle,
            pf=pf,
            preflight_runner=deps.preflight_runner,
            terminal=terminal,
            out_write=out_write,
            for_launch=False,
        )
        if pf_after is not pf:
            out_write(
                f"Remote sandbox images ready on {sanitize_ascii(conn.profile.host)}: "
                f"agent={pf_after.image_ids['agent'][:12]} relay={pf_after.image_ids['relay'][:12]}."
            )
        return 0
    if intent.action == "list":
        _install_bundle_if_needed(conn.ssh, conn.bundle)
        data = _run_one_shot_worker(conn.ssh, conn.bundle, "list-instances", {"podman_bin": conn.profile.podman_bin})
        local_recs = read_local_session_records(paths.state_dir, conn.profile.profile_key, sandbox_root=paths.sandbox_root)
        for line in _format_list_lines(data.get("instances", []), local_recs):
            out_write(line)
        return 0
    if intent.action == "delete":
        with acquire_local_instance_lock(
            paths.state_dir, conn.profile.profile_key, instance, sandbox_root=paths.sandbox_root,
        ) as record_path:
            _install_bundle_if_needed(conn.ssh, conn.bundle)
            res = _run_one_shot_worker(
                conn.ssh,
                conn.bundle,
                "delete-instance",
                {
                    "instance": instance,
                    "purge_workspace": intent.purge_workspace,
                    "podman_bin": conn.profile.podman_bin,
                },
            )
            clear_session_record(record_path)
        out_write(
            f"Remote instance '{instance}' removed={bool(res.get('removed'))} "
            f"workspace_purged={bool(res.get('workspace_purged'))}."
        )
        return 0
    if intent.action == "exec":
        _install_bundle_if_needed(conn.ssh, conn.bundle)
        proc = deps.attach_spawner(
            conn.profile,
            conn.resolved_ip,
            conn.agent,
            home=paths.home,
            bundle_hash=conn.bundle.bundle_hash,
            subcmd="attach-shell",
            target_id=instance,
            ssh_bin=deps.ssh_bin,
        )
        try:
            return proc.wait()
        finally:
            terminate_process_group(proc, grace_s=1.0)
            _close_proc_pipes(proc)
    if intent.action == "pull-patch":
        return _run_pull_patch_action(
            instance=instance,
            profile=conn.profile,
            ssh=conn.ssh,
            bundle=conn.bundle,
            state_dir=paths.state_dir,
            sandbox_root=paths.sandbox_root,
            out_write=out_write,
        )
    if intent.action == "pull-files":
        return _run_pull_files_action(
            intent=intent,
            instance=instance,
            profile=conn.profile,
            ssh=conn.ssh,
            bundle=conn.bundle,
            script_dir=paths.script_dir,
            sandbox_root=paths.sandbox_root,
            home=paths.home,
            out_write=out_write,
        )
    raise RemoteSessionError("invalid_action", f"Unsupported remote action '{intent.action}'", _NEXT_PREFLIGHT)


def _prepare_local_transfer_inputs(
    intent: RemoteLaunchIntent,
    *,
    script_dir: Path,
    sandbox_root: Path,
    home: Path,
) -> bytes | None:
    """Validate local pull-files --dest or pack --push-workspace before DNS or SSH agent unlock."""
    if intent.action == "pull-files":
        if not intent.pull_dest:
            raise TransferError("pull-files requires --dest NEW_DIR")
        forbidden = default_forbidden_pull_dest_roots(home_dir=home, script_dir=script_dir, sandbox_root=sandbox_root)
        validate_pull_files_dest(Path(intent.pull_dest), home_dir=home, forbidden_roots=forbidden)
        return None
    if intent.action == "launch" and intent.push_workspace:
        tar_bytes, _ = pack_outbound_workspace(Path(intent.push_workspace), sandbox_root=sandbox_root)
        return tar_bytes
    return None


def run_remote_session(
    intent: RemoteLaunchIntent,
    *,
    script_dir: Path,
    config_dir: Path,
    state_dir: Path,
    sandbox_root: Path,
    home: Path | None = None,
    out_write: Callable[[str], None] = print,
    err_write: Callable[[str], None] = lambda msg: print(msg, file=sys.stderr),
    adapters: Mapping[str, ProviderSessionAdapter] | None = None,
    provider_config=None,
    terminal=None,
    deps: RemoteSessionDeps | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    """Execute one remote CLI action (preflight, list, exec, delete, or full multi-provider launch)."""
    resolved_home = Path.home() if home is None else home
    active_deps = deps if deps is not None else RemoteSessionDeps()
    paths = _RemoteWorkstationPaths(
        script_dir=script_dir,
        config_dir=config_dir,
        state_dir=state_dir,
        sandbox_root=sandbox_root,
        home=resolved_home,
    )
    with _RemoteSignalGuard() as sig_guard:
        try:
            validate_remote_name(intent.remote_name)
            instance = validate_instance_name(intent.instance)
            profile = load_remote_profile(
                intent.remote_name,
                config_dir=config_dir,
                sandbox_root=sandbox_root,
                ssh_keygen_bin=active_deps.ssh_keygen_bin,
            )
            push_tar_bytes = _prepare_local_transfer_inputs(
                intent,
                script_dir=script_dir,
                sandbox_root=sandbox_root,
                home=resolved_home,
            )
            planned_launch: _PlannedRemoteLaunch | None = None
            if intent.action == "launch":
                rel_cwd, derived_cwd = _derive_remote_cwd(intent.cwd)
                active_adapters = _resolve_remote_adapters(
                    adapters,
                    config_dir=config_dir,
                    sandbox_root=sandbox_root,
                    home=resolved_home,
                )
                plan, slot_ports, slot_tokens, opencode_cfg, claude_routes, verify_snapshot = _plan_remote_slots_checked(
                    intent=intent,
                    instance=instance,
                    config_dir=config_dir,
                    sandbox_root=sandbox_root,
                    adapters=active_adapters,
                    provider_config=provider_config,
                    terminal=terminal,
                )
                if claude_routes is not None:
                    active_deps.claude_preflight_runner(
                        _claude_unit_paths_for_plan(plan, script_dir=script_dir),
                        sandbox_root=sandbox_root,
                    )
                    if intent.push_workspace:
                        _scan_outbound_push_for_claude(Path(intent.push_workspace), rel_cwd=rel_cwd)
                planned_launch = _PlannedRemoteLaunch(
                    active_adapters=active_adapters,
                    plan=plan,
                    slot_ports=slot_ports,
                    slot_tokens=slot_tokens,
                    opencode_cfg=opencode_cfg,
                    claude_routes=claude_routes,
                    derived_cwd=derived_cwd,
                    verify_snapshot=verify_snapshot,
                )
            resolved_ip = active_deps.ip_resolver(profile.host)
            bundle = active_deps.bundle_builder(script_dir)
            with managed_ssh_agent(profile, sandbox_root=sandbox_root, env=env, ssh_add_bin=active_deps.ssh_add_bin) as agent:
                ssh = HardenedSshClient(profile, resolved_ip, agent, home=resolved_home, ssh_bin=active_deps.ssh_bin)
                conn = _RemoteConnection(
                    profile=profile,
                    resolved_ip=resolved_ip,
                    agent=agent,
                    ssh=ssh,
                    bundle=bundle,
                )
                if intent.action != "launch":
                    return _dispatch_non_launch_action(
                        intent=intent,
                        instance=instance,
                        conn=conn,
                        paths=paths,
                        out_write=out_write,
                        deps=active_deps,
                        terminal=terminal,
                    )
                assert planned_launch is not None
                return _execute_remote_launch(
                    intent=intent,
                    instance=instance,
                    conn=conn,
                    paths=paths,
                    out_write=out_write,
                    planned=planned_launch,
                    deps=active_deps,
                    sig_guard=sig_guard,
                    push_tar_bytes=push_tar_bytes,
                    terminal=terminal,
                )
        except KeyboardInterrupt:
            if sig_guard.stop_signal is None:
                raise
            return 128 + sig_guard.stop_signal
        except (
            RemoteSessionError,
            SshTransportError,
            PreflightError,
            BundleError,
            TransferError,
            WorkerError,
            ProviderIntegrityError,
            LaunchRefusedError,
            ValueError,
        ) as exc:
            err_write(format_remote_error(exc))
            return 1


def _resolve_remote_adapters(
    adapters: Mapping[str, ProviderSessionAdapter] | None,
    *,
    config_dir: Path | None = None,
    sandbox_root: Path | None = None,
    home: Path | None = None,
) -> dict[str, ProviderSessionAdapter]:
    if adapters is None:
        from oc_openai.live import make_backend

        backend = make_backend()
        effective = dict(default_session_adapters(backend_factory=lambda: backend))
        effective[_CLAUDE_KIND] = ClaudeT2cSessionAdapter(
            config_root=config_dir,
            sandbox_root=sandbox_root,
            home_dir=home,
            placement="remote",
        )
        return effective
    effective = dict(adapters)
    claude_adapter = effective.get(_CLAUDE_KIND)
    to_remote = getattr(claude_adapter, "for_remote_placement", None)
    if callable(to_remote):
        effective[_CLAUDE_KIND] = to_remote()
    return effective


def _resolve_active_adapters(adapters: Mapping[str, ProviderSessionAdapter] | None) -> Mapping[str, ProviderSessionAdapter]:
    return _resolve_remote_adapters(adapters)


def _load_remote_provider_config(
    config_dir: Path,
    sandbox_root: Path | None,
    provider_config,
):
    if provider_config is not None:
        return provider_config, None
    return load_managed_provider_config_with_digest(
        config_dir=config_dir,
        sandbox_dir=sandbox_root,
    )


@dataclass(frozen=True, slots=True)
class _RemoteAdmissionSnapshot:
    provider_filter: str
    config_dir: Path
    sandbox_root: Path | None
    injected_config: bool
    config: object
    config_digest: str | None
    selection: Mapping[str, object]

    def verify(self, adapters: Mapping[str, ProviderSessionAdapter]) -> None:
        if (
            not self.injected_config
            and load_managed_provider_config_with_digest(
                config_dir=self.config_dir,
                sandbox_dir=self.sandbox_root,
            ) != (self.config, self.config_digest)
        ) or snapshot_launch_selections(self.provider_filter, adapters) != self.selection:
            raise LaunchRefusedError(
                "launch_config_drift",
                "Provider configuration or selection changed. Start a fresh launch.",
            )


def _plan_remote_slots_checked(
    *,
    intent: RemoteLaunchIntent,
    instance: str,
    config_dir: Path,
    adapters: Mapping[str, ProviderSessionAdapter],
    provider_config,
    terminal,
    sandbox_root: Path | None = None,
) -> tuple[object, dict[str, int], dict[str, str], dict[str, object], dict[str, object] | None, Callable[[], None]]:
    cfg, cfg_digest = _load_remote_provider_config(config_dir, sandbox_root, provider_config)
    snapshot = _RemoteAdmissionSnapshot(
        provider_filter=intent.provider_filter,
        config_dir=config_dir,
        sandbox_root=sandbox_root,
        injected_config=provider_config is not None,
        config=cfg,
        config_digest=cfg_digest,
        selection=snapshot_launch_selections(intent.provider_filter, adapters),
    )
    saw_claude_ready = False

    def _track_preflight(adapter: ProviderSessionAdapter, spec):
        nonlocal saw_claude_ready
        checked = adapter.preflight_instance(spec)
        if spec.kind == _CLAUDE_KIND and checked.readiness is ReadinessState.READY and checked.models:
            saw_claude_ready = True
        return checked

    wrapped_terminal = _RemoteDisclosureTerminal(terminal, has_claude=lambda: saw_claude_ready)
    plan = plan_interactive_launch(
        instance_name=instance,
        cwd=intent.cwd,
        provider_filter=intent.provider_filter,
        cli_ui_mode="full",
        config=cfg,
        adapters=adapters,
        terminal=wrapped_terminal,
        preflight=_track_preflight,
    )

    def _verify_snapshot() -> None:
        snapshot.verify(adapters)

    _verify_snapshot()
    if not plan.admitted or len(plan.admitted) > _MAX_SLOTS:
        raise RemoteSessionError(
            "invalid_slot_count",
            f"Admitted provider slot count ({len(plan.admitted)}) must be between 1 and {_MAX_SLOTS}",
            "configure between 1 and 16 qualified providers before launching",
        )
    slot_ports = {item.spec.scoped_id: RELAY_PORT_MIN + idx for idx, item in enumerate(plan.admitted)}
    slot_tokens = {item.spec.scoped_id: secrets.token_urlsafe(32) for item in plan.admitted}
    use_claude_agent = getattr(adapters.get(_CLAUDE_KIND), "uses_claude_agent_provider", False) is True
    opencode_cfg = build_multi_provider_opencode_config(
        plan=plan,
        adapters=adapters,
        slot_ports=slot_ports,
        slot_tokens=slot_tokens,
    )
    validate_opencode_config(
        opencode_cfg,
        plan=plan,
        slot_ports=slot_ports,
        slot_tokens=slot_tokens,
        claude_agent_provider=use_claude_agent,
    )
    claude_routes = build_claude_routes_payload(plan=plan, slot_ports=slot_ports, slot_tokens=slot_tokens)
    return plan, slot_ports, slot_tokens, opencode_cfg, claude_routes, _verify_snapshot


def _plan_remote_slots(
    *,
    intent: RemoteLaunchIntent,
    instance: str,
    config_dir: Path,
    adapters: Mapping[str, ProviderSessionAdapter],
    provider_config,
    terminal,
    sandbox_root: Path | None = None,
) -> tuple[object, dict[str, int], dict[str, str], dict[str, object], dict[str, object] | None]:
    plan, slot_ports, slot_tokens, opencode_cfg, claude_routes, _ = _plan_remote_slots_checked(
        intent=intent,
        instance=instance,
        config_dir=config_dir,
        adapters=adapters,
        provider_config=provider_config,
        terminal=terminal,
        sandbox_root=sandbox_root,
    )
    return plan, slot_ports, slot_tokens, opencode_cfg, claude_routes


def _run_remote_handshake(
    *,
    ctrl: RemoteControlClient,
    ssh: HardenedSshClient,
    bundle: RemoteBundle,
    handles: Sequence[SlotHandle],
    slots_meta: Sequence[Mapping[str, object]],
    opencode_cfg: Mapping[str, object],
    spec: _HandshakeSessionSpec,
    record_path: Path,
    launch_state: _LaunchState,
) -> None:
    ctrl.send_bootstrap(
        build_stdin_bootstrap(
            bundle_hash=bundle.bundle_hash,
            command="serve-session",
            payload={"podman_bin": spec.podman_bin},
        )
    )
    prep = ctrl.call(
        "prepare-session",
        {
            "session_id": spec.session_id,
            "sid12": spec.session_id[:12],
            "instance": spec.instance,
            "slot_count": len(handles),
            "ttl_seconds": spec.ttl,
            "push_workspace": spec.push_tar_bytes is not None,
            "agent_image_id": spec.agent_img,
            "relay_image_id": spec.relay_img,
        },
    )
    pod_id, seccomp_path, agent_mcs, relay_mcs, remote_socks, ws_dir, ws_reused = _validate_prepare_result(
        prep,
        len(handles),
    )
    launch_state.pod_id = pod_id
    launch_state.workspace_dir = ws_dir
    launch_state.workspace_reused = ws_reused
    write_session_record(
        record_path,
        {"session_id": spec.session_id, "pod_id": pod_id, "instance": spec.instance, "profile_key": spec.profile_key, "state": "starting"},
    )
    if spec.push_tar_bytes is not None:
        if ws_reused:
            raise RemoteSessionError(
                "push_workspace_reused",
                "Remote worker returned a reused workspace when a fresh push workspace was requested",
                _NEXT_CLEANUP,
            )
        try:
            ctrl.call(
                "push-workspace",
                {"tar_bytes": len(spec.push_tar_bytes)},
                payload=spec.push_tar_bytes,
                reply_timeout_s=_PUSH_REPLY_TIMEOUT_S,
            )
        except WorkerError as exc:
            if exc.code in _FATAL_PUSH_RETIRED_CODES:
                launch_state.pod_id = None
                clear_session_record(record_path)
            raise
    forwards = [(remote_socks[k], str(slots_meta[k]["provider_socket"])) for k in range(len(handles))]
    launch_state.tunnel_proc = ssh.start_reverse_tunnel(forwards)
    relay_kinds = [str(m.get("relay_kind", _RELAY_KIND_HTTP)) for m in slots_meta]
    ctrl.call(
        "bind-bridges-and-create-relays",
        {
            "slots": [
                {
                    "index": m["index"],
                    "port": m["port"],
                    "incarnation": m["incarnation"],
                    "generation": m["generation"],
                    "proof_hex": m["proof_hex"],
                    "relay_kind": relay_kinds[idx],
                }
                for idx, m in enumerate(slots_meta)
            ]
        },
    )
    pre_inspect = ctrl.call("inspect-relays-prestart", {})
    verify_relays_prestart(
        pre_inspect,
        relay_image_id=spec.relay_img,
        seccomp_path=seccomp_path,
        relay_mcs_levels=relay_mcs,
        relay_kinds=relay_kinds,
    )
    post_relays = ctrl.call("start-relays-and-verify", {})
    verify_relays_poststart(
        post_relays,
        slots_meta=slots_meta,
        relay_mcs_levels=relay_mcs,
        agent_mcs_level=agent_mcs,
    )
    agent_params: dict[str, object] = {"opencode_json": dict(opencode_cfg), "agent_mem": spec.agent_mem}
    if spec.cwd != _SANDBOX_DIR:
        agent_params["cwd"] = spec.cwd
    expect_claude = spec.claude_routes is not None
    expected_shim_sha256: str | None = None
    if expect_claude:
        agent_params["claude_routes"] = dict(spec.claude_routes)  # type: ignore[arg-type]
        expected_shim_sha256 = _bundle_claude_shim_sha256(bundle)
    agent_res = ctrl.call("start-agent-and-activate-grants", agent_params)
    launch_state.agent_started = True
    verify_agent_inspection(
        agent_res,
        agent_image_id=spec.agent_img,
        seccomp_path=seccomp_path,
        agent_mcs_level=agent_mcs,
        expect_claude=expect_claude,
        expected_shim_sha256=expected_shim_sha256,
        relay_mcs_levels=relay_mcs,
    )


def _retire_after_session(
    *,
    ctrl: RemoteControlClient | None,
    control_proc: subprocess.Popen[bytes] | None,
    tunnel_proc: subprocess.Popen[bytes] | None,
    attach_proc: subprocess.Popen[bytes] | None = None,
    handles: Sequence[SlotHandle],
    disconnect_reason: str,
    pod_id: str | None,
    record_path: Path,
    session_id: str,
    instance: str,
    profile_key: str,
    agent_started: bool = True,
) -> None:
    _revoke_and_close_slots(handles)
    terminate_process_group(attach_proc, grace_s=1.0)
    _close_proc_pipes(attach_proc)
    terminate_process_group(tunnel_proc, grace_s=1.0)
    _close_proc_pipes(tunnel_proc)
    pre_agent_failure = pod_id is not None and not agent_started
    should_retire = disconnect_reason == "normal_exit" or pre_agent_failure
    retired_ok = False
    if should_retire and ctrl is not None and control_proc is not None and control_proc.poll() is None:
        try:
            ctrl.call("retire", {"purge_workspace": pre_agent_failure})
            retired_ok = True
        except (OSError, WorkerError, RemoteSessionError):
            retired_ok = False
    if retired_ok:
        clear_session_record(record_path)
    elif pod_id is not None:
        write_session_record(
            record_path,
            {
                "session_id": session_id,
                "pod_id": pod_id,
                "instance": instance,
                "profile_key": profile_key,
                "state": _STATE_DISCONNECTED,
            },
        )
    terminate_process_group(control_proc, grace_s=1.0)
    _close_proc_pipes(control_proc)


def _report_exit_workspace_summary(
    *,
    ssh: HardenedSshClient,
    bundle: RemoteBundle,
    profile: RemoteProfile,
    instance: str,
    workspace_dir: str,
    workspace_reused: bool,
    out_write: Callable[[str], None],
) -> None:
    if not workspace_dir:
        return
    ws_count = 1
    try:
        listing = _run_one_shot_worker(ssh, bundle, "list-instances", {"podman_bin": profile.podman_bin})
        rows = listing.get("instances")
        if isinstance(rows, list):
            for row in rows:
                if isinstance(row, Mapping) and row.get("instance") == instance:
                    raw_cnt = row.get("workspace_count")
                    if type(raw_cnt) is int and raw_cnt >= 0:
                        ws_count = raw_cnt
                    break
    except (OSError, WorkerError, RemoteSessionError, SshTransportError):
        pass
    reuse_note = "reused existing workspace" if workspace_reused else "new workspace"
    out_write(
        f"Remote workspace kept on {sanitize_ascii(profile.host)} at {sanitize_ascii(workspace_dir)} "
        f"({reuse_note}; {ws_count} workspace(s) kept for instance '{instance}'). "
        f"Fetch results with --remote -i {instance} pull-patch or pull-files --dest <NEW_DIR>."
    )


def _activate_slot_routes(handles: Sequence[SlotHandle]) -> None:
    for handle in handles:
        if handle.activate_route is not None:
            handle.activate_route()


def _execute_remote_launch(
    *,
    intent: RemoteLaunchIntent,
    instance: str,
    conn: _RemoteConnection,
    paths: _RemoteWorkstationPaths,
    out_write: Callable[[str], None],
    planned: _PlannedRemoteLaunch,
    deps: RemoteSessionDeps,
    sig_guard: _RemoteSignalGuard,
    push_tar_bytes: bytes | None = None,
    terminal=None,
) -> int:
    with acquire_local_instance_lock(
        paths.state_dir, conn.profile.profile_key, instance, sandbox_root=paths.sandbox_root,
    ) as record_path:
        pf = deps.preflight_runner(conn.ssh, conn.bundle)
        agent_img = pf.image_ids.get("agent", "")
        relay_img = pf.image_ids.get("relay", "")
        if not agent_img or not relay_img:
            pf = _run_remote_build_images_flow(
                intent=intent,
                profile=conn.profile,
                ssh=conn.ssh,
                bundle=conn.bundle,
                pf=pf,
                preflight_runner=deps.preflight_runner,
                terminal=terminal,
                out_write=out_write,
                for_launch=True,
            )
            agent_img = pf.image_ids["agent"]
            relay_img = pf.image_ids["relay"]
        else:
            _install_bundle_if_needed(conn.ssh, conn.bundle)
        planned.verify_snapshot()
        _configure_remote_claude_context(
            planned.plan, planned.active_adapters, planned.slot_tokens, derived_cwd=planned.derived_cwd,
        )
        launch_defaults = _remote_launch_defaults(planned.plan)
        budget_coord = LaunchBudgetCoordinator(
            max_total_requests=launch_defaults.max_total_requests_per_launch,
            max_total_usage_tokens=launch_defaults.max_total_usage_tokens_per_launch,
        )
        session_id = secrets.token_hex(16)
        ttl = max(1, min(intent.ttl_seconds, _MAX_TTL_SECONDS))
        disconnect_reason = "error"
        control_proc: subprocess.Popen[bytes] | None = None
        ctrl: RemoteControlClient | None = None
        launch_state = _LaunchState()
        handles: list[SlotHandle] = []
        revocations = _RevocationTracker(len(planned.plan.admitted), out_write)  # type: ignore[attr-defined]

        with ExitStack() as stack:
            slots_root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="oc-rs-", dir=str(_SHORT_TMP_ROOT))))
            os.chmod(slots_root, 0o700)
            opened = _open_workstation_slots(
                stack,
                plan=planned.plan,
                adapters=planned.active_adapters,
                slot_ports=planned.slot_ports,
                slot_tokens=planned.slot_tokens,
                slots_root=slots_root,
                revocations=revocations,
                budget_coord=budget_coord,
            )
            handles = [h for h, _ in opened]
            slots_meta = [m for _, m in opened]
            try:
                control_proc = conn.ssh.open_control_process()
                ctrl = RemoteControlClient(control_proc)
                _run_remote_handshake(
                    ctrl=ctrl,
                    ssh=conn.ssh,
                    bundle=conn.bundle,
                    handles=handles,
                    slots_meta=slots_meta,
                    opencode_cfg=planned.opencode_cfg,
                    spec=_HandshakeSessionSpec(
                        session_id=session_id,
                        instance=instance,
                        profile_key=conn.profile.profile_key,
                        agent_img=agent_img,
                        relay_img=relay_img,
                        agent_mem=intent.agent_mem,
                        ttl=ttl,
                        podman_bin=conn.profile.podman_bin,
                        push_tar_bytes=push_tar_bytes,
                        cwd=intent.cwd,
                        claude_routes=planned.claude_routes,
                    ),
                    record_path=record_path,
                    launch_state=launch_state,
                )
                _activate_slot_routes(handles)
                write_session_record(
                    record_path,
                    {
                        "session_id": session_id,
                        "pod_id": launch_state.pod_id,
                        "instance": instance,
                        "profile_key": conn.profile.profile_key,
                        "state": "active",
                    },
                )
                launch_state.attach_proc = deps.attach_spawner(
                    conn.profile,
                    conn.resolved_ip,
                    conn.agent,
                    home=paths.home,
                    bundle_hash=conn.bundle.bundle_hash,
                    subcmd="attach-tui",
                    target_id=session_id,
                    ssh_bin=deps.ssh_bin,
                )
                assert launch_state.tunnel_proc is not None
                rc, disconnect_reason = _run_attach_with_watchdog(
                    launch_state.attach_proc,
                    launch_state.tunnel_proc,
                    control_proc,
                    handles,
                    all_revoked=revocations.all_revoked,
                )
                if disconnect_reason == _STATE_DISCONNECTED:
                    out_write(
                        f"SSH connection lost; workstation inference revoked. "
                        f"Inspect with --remote -l, shell with --remote -i {instance} -x, "
                        f"or clean up with --remote -i {instance} -d."
                    )
                return rc
            finally:
                sig_guard.begin_cleanup()
                _retire_after_session(
                    ctrl=ctrl,
                    control_proc=control_proc,
                    tunnel_proc=launch_state.tunnel_proc,
                    attach_proc=launch_state.attach_proc,
                    handles=handles,
                    disconnect_reason=disconnect_reason,
                    pod_id=launch_state.pod_id,
                    record_path=record_path,
                    session_id=session_id,
                    instance=instance,
                    profile_key=conn.profile.profile_key,
                    agent_started=launch_state.agent_started,
                )
                if disconnect_reason == "normal_exit":
                    _report_exit_workspace_summary(
                        ssh=conn.ssh,
                        bundle=conn.bundle,
                        profile=conn.profile,
                        instance=instance,
                        workspace_dir=launch_state.workspace_dir,
                        workspace_reused=launch_state.workspace_reused,
                        out_write=out_write,
                    )
                for summary_line in budget_coord.post_exit_summary_lines():
                    out_write(f"[budget] {summary_line}")


def run_remote_cli_intent(intent_dict: Mapping[str, object], *, terminal=None) -> int:
    """Entrypoint invoked by oc-openai-session.py --remote-session."""
    raw_remote = intent_dict.get("remote_name")
    raw_push = intent_dict.get("push_workspace")
    raw_dest = intent_dict.get("pull_dest")
    intent = RemoteLaunchIntent(
        remote_name=raw_remote if isinstance(raw_remote, str) and raw_remote else None,
        instance=str(intent_dict.get("instance", "default")),
        action=str(intent_dict.get("action", "launch")),
        provider_filter=str(intent_dict.get("provider_filter", "")),
        cwd=str(intent_dict.get("cwd", _SANDBOX_DIR)),
        purge_workspace=bool(intent_dict.get("purge_workspace", False)),
        agent_mem=str(intent_dict.get("agent_mem", _DEFAULT_AGENT_MEM)),
        push_workspace=raw_push if isinstance(raw_push, str) and raw_push else None,
        pull_dest=raw_dest if isinstance(raw_dest, str) and raw_dest else None,
        pull_compress=bool(intent_dict.get("pull_compress", False)),
        rebuild=bool(intent_dict.get("rebuild", False)),
        assume_yes=bool(intent_dict.get("assume_yes", False)),
    )
    return run_remote_session(
        intent,
        script_dir=Path(str(intent_dict["script_dir"])),
        config_dir=Path(str(intent_dict["config_dir"])),
        state_dir=Path(str(intent_dict["state_dir"])),
        sandbox_root=Path(str(intent_dict["sandbox_root"])),
        terminal=terminal,
    )
