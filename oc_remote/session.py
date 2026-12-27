"""Workstation multi-provider remote sandbox session supervisor and CLI lifecycle."""

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, suppress, contextmanager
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
from oc_claude.t2c_preflight import (
    WorkstationClaudePreflightError,
    _mount_fstype_for,
    _open_path_nofollow_stat,
    claude_unit_paths_for_plan as _shared_claude_unit_paths_for_plan,
    scan_competing_credentials,
    verify_workstation_claude_preflight as _shared_verify_workstation_claude_preflight,
)
from oc_claude.t2c_profiles import ClaudeProfileError
from oc_claude.t2c_session_adapter import (
    ClaudeProfileSnapshot,
    ClaudeT2cSessionAdapter,
    build_claude_routes_payload,
)
from oc_openai.cli import Reason, RouteUnavailable, _unavailable_message
from oc_openai.connection_state import ConnectionError as OpenAIConnectionError
from oc_openai.exposure import ExposureError
from oc_openai.managed.relay import grant_record
from oc_openai.managed.runtime import JobRuntimeError
from oc_openai.profiles import ProfileError
from oc_openai.session_adapter import OpenAISessionAdapter
from oc_openai.session_broker import SlotGrantUnavailable
from oc_openai.session_relay import RELAY_MEMORY_LIMIT, readiness_mac
from oc_openai.shell_cleanup_owner import _open_owned_dir_pin, _remove_pinned_dir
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
from oc_providers.ordinary_holds import OrdinaryHoldError
from oc_providers.registry import default_session_adapters

from .bundle import (
    BUNDLE_PATH_FAILURES,
    BundleError,
    RemoteBundle,
    build_remote_bundle,
    build_stdin_bootstrap,
)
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
    validate_outbound_workspace,
    validate_pull_files_dest,
)
from .ssh import (
    REMOTE_PYTHON_MISSING,
    REMOTE_PYTHON_MISSING_REASON,
    HardenedSshClient,
    ManagedAgent,
    SshTransportError,
    attach_ssh_argv,
    last_remote_error_line,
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
_TERM_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z", re.ASCII)
_DEFAULT_AGENT_TERM = "xterm-256color"
_SANDBOX_DIR = "/sandbox"
_OPENCODE_XDG_MOUNT = "/etc/opencode-xdg"
_OPENCODE_XDG_RESTORE_NAME = "restore-xdg.sh"
_OPENCODE_XDG_LABEL_KEYS = frozenset({
    _OPENCODE_XDG_MOUNT,
    f"{_OPENCODE_XDG_MOUNT}/opencode",
    f"{_OPENCODE_XDG_MOUNT}/{_OPENCODE_XDG_RESTORE_NAME}",
})
_SHORT_TMP_ROOT = Path("/", "tmp")
_WORKSTATION_SLOT_PREFIX = "oc-chat-"
_RUN_HOST_ROOT = Path("/", "run", "host")
_MOUNTINFO_PATH = Path("/", "proc", "self", "mountinfo")
_HOST_USR_BIN = Path("/", "usr", "bin")
_REQUIRED_AGENT_MOUNTS = frozenset({_SANDBOX_DIR, "/etc/opencode/opencode.json", _OPENCODE_XDG_MOUNT})
_CLAUDE_SHIM_MOUNT = "/run/oc-claude/shim"
_CLAUDE_ROUTES_MOUNT = "/etc/oc-claude/routes.json"
_CLAUDE_EMPTY_CFG_MOUNT = "/run/oc-claude/empty-config"
_CLAUDE_AGENT_MOUNTS = frozenset({_CLAUDE_SHIM_MOUNT, _CLAUDE_ROUTES_MOUNT, _CLAUDE_EMPTY_CFG_MOUNT})
_CLAUDE_REQUIRED_ENV_VALUES: Mapping[str, str] = {
    "OPENCODE_CLAUDE_PATH": _CLAUDE_SHIM_MOUNT,
    "CLAUDE_CONFIG_DIR": _CLAUDE_EMPTY_CFG_MOUNT,
    "OPENCODE_DISABLE_CLAUDE_CODE": "true",
}
_BASE_REQUIRED_AGENT_ENV_VALUES: Mapping[str, str] = {
    "OPENCODE_CONFIG": "/etc/opencode/opencode.json",
    "OPENCODE_CONFIG_PROJECT_DISABLE": "true",
    "OPENCODE_DISABLE_MODELS_FETCH": "true",
    "OPENCODE_DISABLE_FREE_MODELS": "true",
    "OPENCODE_DISABLE_AUTOUPDATE": "true",
    "OPENCODE_DISABLE_CLAUDE_CODE": "true",
    "XDG_CONFIG_HOME": _OPENCODE_XDG_MOUNT,
    "BASH_ENV": f"{_OPENCODE_XDG_MOUNT}/{_OPENCODE_XDG_RESTORE_NAME}",
    "ENV": f"{_OPENCODE_XDG_MOUNT}/{_OPENCODE_XDG_RESTORE_NAME}",
}
_AGENT_START_TIMEOUT_S = 180.0
_AGENT_START_POLL_INTERVAL_S = 0.25
_AGENT_START_PROGRESS_AFTER_S = 5.0
_AGENT_START_RPC_TIMEOUT_S = 20.0
_BARE_REMOTE_RE = re.compile(r"--remote(?![=A-Za-z0-9_-])", re.ASCII)
_ADMITTED_CLAUDE_LINE_RE = re.compile(r"\AProvider [^\[\]]+ \[claude--[a-z0-9_-]+\]: auth=", re.ASCII)
_FORBIDDEN_AGENT_ENV_PREFIXES = ("OPENAI_", "ANTHROPIC_", "GOOGLE_", "GEMINI_", "CLAUDE_", "SSH_AUTH_SOCK")
_REQUIRED_RELAY_MOUNTS = frozenset({"/source", "/provider", "/grant", "/proof"})
_RELAY_KIND_HTTP = "http"
_RELAY_KIND_CLAUDE_T2C = "claude_t2c"
_RELAY_SCRIPTS = {
    _RELAY_KIND_HTTP: "/source/session_relay.py",
    _RELAY_KIND_CLAUDE_T2C: "/source/t2c_relay.py",
}
_MEM_LIMIT_RE = re.compile(r"\A([1-9]\d{0,5})([mMgG])\Z", re.ASCII)


def _memory_limit_bytes(spec: str) -> int:
    match = _MEM_LIMIT_RE.fullmatch(spec)
    if match is None:
        raise ValueError(f"unsupported relay memory limit: {spec!r}")
    unit = 1024 * 1024 if match.group(2).lower() == "m" else 1024 * 1024 * 1024
    return int(match.group(1)) * unit


_RELAY_MEMORY_BYTES = _memory_limit_bytes(RELAY_MEMORY_LIMIT)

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
_NEXT_STATE_DIR = "check that the folders on this path belong to you or root and that nobody else can write to them, then run the command again"
_STATE_DISCONNECTED = "disconnected"
_STATE_ACCOUNTS_REVOKED = "accounts_revoked"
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


class _WorkstationSlotCleanupError(RemoteSessionError):
    def __init__(self, provider: str, label: str) -> None:
        next_step = (
            f"run 'oc-sandbox openai disconnect {label}' to finish cleanup"
            if provider == "openai" else f"check the {provider} registration '{label}' before retrying"
        )
        super().__init__(
            "slot_cleanup_incomplete",
            "Remote session ended but workstation slot cleanup did not finish",
            next_step,
        )


def _is_attended_terminal(terminal: object) -> bool:
    attended_fn = getattr(terminal, "attended", None) if terminal is not None else None
    return bool(attended_fn()) if callable(attended_fn) else False


def _resolve_agent_term(env: Mapping[str, str] | None = None) -> str:
    raw = (os.environ if env is None else env).get("TERM", "")
    return raw if isinstance(raw, str) and _TERM_RE.fullmatch(raw) else _DEFAULT_AGENT_TERM


def _safe_remote_context(remote_name: str | None, instance: str | None) -> tuple[str | None, str | None]:
    safe_remote: str | None = None
    if remote_name is not None:
        try:
            safe_remote = validate_remote_name(remote_name)
        except RemoteConfigError:
            safe_remote = None
    safe_instance: str | None = None
    if instance is not None:
        try:
            safe_instance = validate_instance_name(instance)
        except RemoteConfigError:
            safe_instance = None
    return safe_remote, safe_instance


def _rewrite_remote_placeholders(text: str, *, remote_flag: str, instance: str | None) -> str:
    rendered = _BARE_REMOTE_RE.sub(remote_flag, text)
    if instance is not None:
        rendered = rendered.replace("-i <INST>", f"-i {instance}")
    else:
        rendered = rendered.replace(" -i <INST>", "")
    return rendered


def _format_worker_error(exc: WorkerError, *, remote_flag: str, inst_arg: str) -> str:
    msg = sanitize_ascii(exc.message)
    code = exc.code
    if code == "instance_already_active":
        return (
            f"Remote worker error ({msg}); "
            f"attach with 'oc-sandbox {remote_flag}{inst_arg} -x' or remove with 'oc-sandbox {remote_flag}{inst_arg} -d'."
        )
    if code == "agent_container_not_found":
        return (
            f"Remote worker error ({msg}); "
            f"inspect with 'oc-sandbox {remote_flag} -l' or start with 'oc-sandbox {remote_flag}{inst_arg}'."
        )
    if code in ("workspace_not_found", "workspace_invalid"):
        return (
            f"Remote worker error ({msg}); "
            f"list with 'oc-sandbox {remote_flag} -l' or launch 'oc-sandbox {remote_flag}{inst_arg}' first."
        )
    if code == "invalid_cwd":
        return (
            f"Remote worker error ({msg}); "
            f"verify the directory exists in the remote workspace or retry 'oc-sandbox {remote_flag}{inst_arg}' without -C."
        )
    if code == "competing_claude_credentials":
        return (
            f"Remote worker error ({msg}); "
            f"remove competing Claude credential files from the remote workspace or reset with "
            f"'oc-sandbox {remote_flag}{inst_arg} -d --purge-workspace'."
        )
    return (
        f"Remote worker error ({msg}); "
        f"inspect remote instances with 'oc-sandbox {remote_flag} -l' or clean up with "
        f"'oc-sandbox {remote_flag}{inst_arg} -d'."
    )


def _format_provider_refusal(exc: LaunchRefusedError | ProviderIntegrityError, *, remote_flag: str, inst_arg: str) -> str:
    code = getattr(exc, "code", "")
    if isinstance(exc, LaunchRefusedError) and code in ("cancelled", "exposure_hold_declined"):
        return f"Remote launch cancelled; re-run 'oc-sandbox {remote_flag}{inst_arg}' when ready."
    if isinstance(exc, LaunchRefusedError) and code == "launch_config_drift":
        return (
            "Provider configuration or selection changed; "
            f"re-run 'oc-sandbox {remote_flag}{inst_arg}' to start a fresh launch."
        )
    detail = sanitize_ascii(str(exc), max_len=480)
    if "oc-sandbox " in detail or "providers.toml" in detail:
        return f"Remote launch refused: {detail}"
    return (
        f"Remote launch refused ({detail}); "
        "check ~/.config/oc-sandbox/providers.toml or run 'oc-sandbox openai connect <label>'."
    )


def _format_remote_infra_error(
    exc: BaseException,
    *,
    safe_remote: str | None,
    safe_instance: str | None,
    remote_flag: str,
    inst_arg: str,
    action: str,
) -> str | None:
    if isinstance(exc, RemoteConfigError):
        env_name = f"remote-ssh.{safe_remote}.env" if safe_remote else "remote-ssh.env"
        return (
            f"Remote SSH profile error ({sanitize_ascii(str(exc))}); "
            f"check ~/.config/oc-sandbox/{env_name} permissions (0600), keys, and known_hosts pin, "
            f"then run 'oc-sandbox {remote_flag} --preflight'."
        )
    if isinstance(exc, SshTransportError):
        return (
            f"SSH transport failed ({sanitize_ascii(str(exc))}); "
            f"verify your SSH agent key and remote host reachability, then run 'oc-sandbox {remote_flag} --preflight'."
        )
    if isinstance(exc, PreflightError):
        raw_rem = sanitize_ascii(exc.remediation) if exc.remediation else f"run 'oc-sandbox {remote_flag} --preflight' to verify remote host prerequisites"
        remediation = _rewrite_remote_placeholders(raw_rem, remote_flag=remote_flag, instance=safe_instance)
        return f"Remote preflight failed ({sanitize_ascii(str(exc))}); {remediation}."
    if isinstance(exc, BundleError):
        return (
            f"Remote runner bundle failed ({sanitize_ascii(str(exc))}); "
            f"verify your local checkout integrity and re-run 'oc-sandbox {remote_flag} --preflight'."
        )
    if isinstance(exc, TransferError):
        retry_hint = (
            f"retry with 'oc-sandbox {remote_flag}{inst_arg} pull-files --dest <new-dir>'"
            if action == "pull-files"
            else f"check the workspace path and limits, then retry 'oc-sandbox {remote_flag}{inst_arg}'"
        )
        return f"Remote workspace transfer failed ({sanitize_ascii(str(exc))}); {retry_hint}."
    return None


def _format_remote_system_error(exc: BaseException, prefix: str, remote_flag: str) -> str | None:
    retry = f"run 'oc-sandbox {remote_flag} --preflight' before retrying"
    if isinstance(exc, OSError):
        operation = "a filesystem operation" if exc.filename is not None else "a system operation"
        reason = os.strerror(exc.errno) if exc.errno is not None else "operation refused"
        return (
            f"{prefix}: {operation} failed on the workstation ({sanitize_ascii(reason)}); "
            "check free space and permissions on the workstation before retrying."
        )
    if isinstance(exc, EOFError):
        return f"{prefix}: a required input stream closed early; {retry}."
    if isinstance(exc, subprocess.SubprocessError):
        return f"{prefix}: a required helper process failed; {retry}."
    return None


def format_remote_error(
    exc: BaseException,
    *,
    remote_name: str | None = None,
    instance: str | None = None,
    action: str = "launch",
) -> str:
    """Format any remote pre-start or runtime error as one plain cause + next-step sentence."""
    safe_remote, safe_instance = _safe_remote_context(remote_name, instance)
    remote_flag = _remote_cli_flag(safe_remote)
    inst_arg = f" -i {safe_instance}" if safe_instance is not None else ""
    if isinstance(exc, _WorkstationSlotCleanupError):
        return f"{exc}."
    prefix = "Remote launch failed" if action == "launch" else "Remote command failed"
    if isinstance(exc, RouteUnavailable):
        cause = sanitize_ascii(_unavailable_message(exc), max_len=480).rstrip(".")
        if exc.reason is Reason.WORKSTATION_UNQUALIFIED:
            return f"{prefix}: {cause}."
        return f"{prefix}: {cause}; run 'oc-sandbox openai status' to check the registration."
    if isinstance(exc, SlotGrantUnavailable):
        return f"{prefix}: {exc}; check the selected registration before retrying."
    if isinstance(exc, (OpenAIConnectionError, ExposureError, ProfileError, ClaudeProfileError,
                        OrdinaryHoldError, JobRuntimeError)):
        return f"{prefix}: the workstation provider could not be verified; check the selected provider and retry."
    if isinstance(exc, RemoteSessionError):
        next_step = _rewrite_remote_placeholders(exc.next_step, remote_flag=remote_flag, instance=safe_instance)
        return f"{prefix}: {exc.cause}; {next_step}."
    infra_msg = _format_remote_infra_error(
        exc,
        safe_remote=safe_remote,
        safe_instance=safe_instance,
        remote_flag=remote_flag,
        inst_arg=inst_arg,
        action=action,
    )
    if infra_msg is not None:
        return infra_msg
    if isinstance(exc, WorkerError):
        return _format_worker_error(exc, remote_flag=remote_flag, inst_arg=inst_arg)
    if isinstance(exc, (LaunchRefusedError, ProviderIntegrityError)):
        return _format_provider_refusal(exc, remote_flag=remote_flag, inst_arg=inst_arg)
    system_msg = _format_remote_system_error(exc, prefix, remote_flag)
    if system_msg is not None:
        return system_msg
    return (
        f"Remote session failed ({sanitize_ascii(str(exc))}); "
        f"run 'oc-sandbox {remote_flag} --preflight' to verify remote host prerequisites."
    )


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


def _open_state_folder(name: str | Path, *, parent_fd: int | None = None) -> int:
    """Open one folder of the state path without following a link; only the user or root may write to it."""
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if parent_fd is not None and info.st_uid == os.geteuid():
            os.fchmod(fd, 0o700)
        elif parent_fd is not None or info.st_uid not in (0, os.geteuid()) or stat.S_IMODE(info.st_mode) & 0o022:
            raise RemoteConfigError(f"Folder {Path(name).name} has another owner or is writable by others")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _create_private_folders(parent: Path, names: Sequence[str]) -> None:
    """Create each folder with mode 0700 inside the one before it; all stay open and checked until the end."""
    with ExitStack() as opened:
        fd = _open_state_folder(parent)
        opened.callback(os.close, fd)
        for name in names:
            with suppress(FileExistsError):
                os.mkdir(name, 0o700, dir_fd=fd)
            fd = _open_state_folder(name, parent_fd=fd)
            opened.callback(os.close, fd)


def _ensure_state_dir(state_dir: Path, *subdirs: str, sandbox_root: Path) -> Path:
    """Create what is missing of the workstation state folder and return its checked subfolder."""
    try:
        if ".." in state_dir.parts or state_dir.is_relative_to(sandbox_root):
            raise RemoteConfigError("Trusted path must be a clean path outside the sandbox home")
        missing: list[str] = []
        existing = state_dir
        while not os.path.lexists(existing):
            missing.append(existing.name)
            existing = existing.parent
        trusted = walk_trusted_path(existing, forbid_under=sandbox_root)
        names = (*reversed(missing), *subdirs)
        _create_private_folders(trusted, names)
        return walk_trusted_path(trusted.joinpath(*names), forbid_under=sandbox_root)
    except (RemoteConfigError, OSError) as exc:
        raise RemoteSessionError(
            "state_dir_unusable",
            f"Cannot use the state folder {state_dir} on this computer ({exc})",
            _NEXT_STATE_DIR,
        ) from exc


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
    prof_dir = _ensure_state_dir(state_dir, _SESSIONS_SUBDIR, profile_key, sandbox_root=sandbox_root)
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
    relay_mem = hc.get("Memory")
    relay_swap = hc.get("MemorySwap")
    _require_posture(
        hc.get("ReadonlyRootfs") is True
        and hc.get("IpcMode") == "private"
        and hc.get("PidMode") == "private"
        and hc.get("CgroupnsMode") == "private"
        and cfg.get("User") == "0:0"
        and hc.get("PidsLimit") == 64
        and type(relay_mem) is int
        and relay_mem == _RELAY_MEMORY_BYTES
        and type(relay_swap) is int
        and relay_swap == _RELAY_MEMORY_BYTES,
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
        _require_posture(m.get("Type") == "bind", "non-bind agent mount refused")
        raw_dest = m.get("Destination")
        if not isinstance(raw_dest, str) or not raw_dest.startswith("/"):
            _fail_posture("malformed agent mount destination")
        dest = posixpath.normpath(raw_dest)
        _require_posture(dest not in destinations, f"duplicate agent mount {dest}")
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


def _verify_agent_env(
    env_entries: Sequence[str],
    *,
    expect_claude: bool,
    expected_term: str = _DEFAULT_AGENT_TERM,
) -> None:
    seen: dict[str, str] = {}
    for entry in env_entries:
        key, sep, value = entry.partition("=")
        _require_posture(bool(sep) and key not in seen, f"invalid or duplicate agent env var {key}")
        _require_posture(key != "OPENCODE_CONFIG_DIR", "forbidden agent env var OPENCODE_CONFIG_DIR")
        seen[key] = value
        if expect_claude and key == "CLAUDE_CONFIG_DIR" and value == _CLAUDE_EMPTY_CFG_MOUNT:
            continue
        _require_posture(
            (expect_claude or key != "OPENCODE_CLAUDE_PATH")
            and not any(key.startswith(pref) for pref in _FORBIDDEN_AGENT_ENV_PREFIXES),
            f"forbidden provider env var {key} in agent",
        )
    _require_posture(
        all(seen.get(k) == v for k, v in _BASE_REQUIRED_AGENT_ENV_VALUES.items()),
        "missing or invalid required base agent env vars",
    )
    term_val = seen.get("TERM")
    _require_posture(
        isinstance(term_val, str) and bool(_TERM_RE.fullmatch(term_val)) and term_val == expected_term,
        "missing or invalid agent TERM env var",
    )
    if expect_claude:
        _require_posture(
            all(seen.get(k) == v for k, v in _CLAUDE_REQUIRED_ENV_VALUES.items()),
            "missing required claude agent env vars",
        )


def _verify_agent_claude_prestart(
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


def _verify_agent_claude_attestation(
    agent_inspect: Mapping[str, object],
    *,
    agent_mcs_level: str,
    expected_shim_sha256: str | None,
    relay_mcs_levels: Sequence[str],
) -> None:
    _verify_agent_claude_prestart(
        agent_inspect,
        agent_mcs_level=agent_mcs_level,
        expected_shim_sha256=expected_shim_sha256,
        relay_mcs_levels=relay_mcs_levels,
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
    expected_term: str = _DEFAULT_AGENT_TERM,
) -> None:
    """Phase C-pre: verify created agent posture, mounts, env, and unconditional opencode-xdg staging."""
    item = _inspect_item(agent_inspect.get("agent_inspect"))
    state = item.get("State")
    _require_posture(
        isinstance(state, dict) and state.get("Status") == "created",
        "agent container must be in created state before attach",
    )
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
    _verify_agent_env(env_entries, expect_claude=expect_claude, expected_term=expected_term)
    _require_posture(agent_inspect.get("opencode_xdg_valid") is True, "agent opencode-xdg custody check failed")
    _require_posture(agent_inspect.get("opencode_xdg_empty") is True, "agent opencode-xdg/opencode must be empty")
    if expect_claude:
        _verify_agent_claude_prestart(
            agent_inspect,
            agent_mcs_level=agent_mcs_level,
            expected_shim_sha256=expected_shim_sha256,
            relay_mcs_levels=relay_mcs_levels,
        )


def _verify_poststart_identity(
    post_res: Mapping[str, object],
    *,
    expected_agent_container_id: str | None,
    agent_image_id: str | None,
) -> None:
    raw_insp = post_res.get("agent_inspect")
    _require_posture(raw_insp is not None, "post-start agent_inspect missing")
    item = _inspect_item(raw_insp)
    state = item.get("State")
    _require_posture(
        isinstance(state, dict) and state.get("Status") == "running",
        "post-start agent inspect posture mismatch",
    )
    if expected_agent_container_id is not None:
        _require_posture(
            post_res.get("agent_container_id") == expected_agent_container_id
            and item.get("Id") == expected_agent_container_id,
            "post-start agent container ID mismatch",
        )
    if agent_image_id is not None:
        _require_posture(
            post_res.get("agent_image_id") == agent_image_id
            and item.get("Image") == agent_image_id,
            "post-start agent image ID mismatch",
        )


def verify_agent_poststart(
    post_res: Mapping[str, object],
    *,
    agent_mcs_level: str,
    expect_claude: bool = False,
    expected_shim_sha256: str | None = None,
    relay_mcs_levels: Sequence[str] = (),
    expected_agent_container_id: str | None = None,
    agent_image_id: str | None = None,
) -> None:
    """Phase C-post: unconditionally verify live /proc label, identity, and post-:Z mount xattrs before activating grants."""
    _require_posture(post_res.get("status") == "running", "agent container is not running")
    _verify_poststart_identity(
        post_res,
        expected_agent_container_id=expected_agent_container_id,
        agent_image_id=agent_image_id,
    )
    expected_proc = f"system_u:system_r:container_t:{agent_mcs_level}"
    _require_posture(post_res.get("process_label") == expected_proc, "agent live /proc label mismatch")
    _require_posture(post_res.get("opencode_xdg_valid") is True, "post-start opencode-xdg custody check failed")
    _require_posture(post_res.get("opencode_xdg_empty") is True, "post-start opencode-xdg/opencode must be empty")
    xdg_labels = post_res.get("opencode_xdg_mount_labels")
    expected_file = f"system_u:object_r:container_file_t:{agent_mcs_level}"
    if not isinstance(xdg_labels, dict) or set(xdg_labels) != _OPENCODE_XDG_LABEL_KEYS:
        _fail_posture("agent opencode-xdg mount labels incomplete")
    for dest, label in xdg_labels.items():
        _require_posture(
            isinstance(label, str) and label == expected_file,
            f"agent opencode-xdg mount {dest} label mismatch",
        )
    if expect_claude:
        _verify_agent_claude_attestation(
            post_res,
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
    # Closing a broker can wait for active requests, so revoke all grants first.
    for handle in handles:
        if handle.revoke_grant is not None:
            try:
                handle.revoke_grant()
            except Exception:
                pass
    for handle in handles:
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


def _poll_attach_exit(
    attach_proc: subprocess.Popen[bytes],
    tunnel_proc: subprocess.Popen[bytes],
    control_proc: subprocess.Popen[bytes],
    all_revoked: threading.Event | None,
) -> tuple[int, str] | None:
    if all_revoked is not None and all_revoked.is_set():
        return 1, _STATE_ACCOUNTS_REVOKED
    transport_lost = tunnel_proc.poll() is not None or control_proc.poll() is not None
    rc = None if transport_lost else attach_proc.poll()
    # Cleanup can set the event too. Only observations made before cleanup may classify the loss.
    if all_revoked is not None and all_revoked.is_set():
        return (255 if rc == 255 else 1), _STATE_ACCOUNTS_REVOKED
    if transport_lost:
        return 1, _STATE_DISCONNECTED
    if rc is None:
        return None
    return rc, _STATE_DISCONNECTED if rc == 255 else "normal_exit"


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
        while (status := _poll_attach_exit(attach_proc, tunnel_proc, control_proc, all_revoked)) is None:
            time.sleep(0.05)
        rc, reason = status
        if reason != "normal_exit":
            _revoke_and_close_slots(handles)
            if rc != 255 or reason == _STATE_ACCOUNTS_REVOKED:
                terminate_process_group(attach_proc, grace_s=1.0)
                _close_proc_pipes(attach_proc)
        return status
    except KeyboardInterrupt:
        _revoke_and_close_slots(handles)
        terminate_process_group(attach_proc, grace_s=1.0)
        _close_proc_pipes(attach_proc)
        raise


_BUNDLE_INSTALL_FAILURE_REASONS = {
    **{marker.encode("ascii"): reason for marker, (reason, _advice) in BUNDLE_PATH_FAILURES.items()},
    REMOTE_PYTHON_MISSING.encode("ascii"): REMOTE_PYTHON_MISSING_REASON,
    b"bad path": "Invalid bundle path",
    b"non-canonical path": "Non-canonical bundle path",
    b"unsafe dir": "Unsafe bundle directory",
    b"unsafe file": "Unsafe bundle file",
    b"file too large": "Bundle file exceeds the size limit",
    b"manifest hash mismatch": "Bundle manifest hash mismatch",
    b"bad manifest line": "Malformed bundle manifest",
    b"bad manifest entry": "Invalid bundle manifest entry",
    b"bad manifest count": "Invalid bundle manifest entry count",
    b"symlink refused": "Symlink refused in bundle",
    b"bundle drift": "Bundle contents did not match the manifest",
    b"file hash mismatch": "Bundle file hash mismatch",
    b"bundle not installed": "Remote bundle is missing",
    b"tar too large": "Bundle archive exceeds the size limit",
    b"too many tar members": "Bundle archive exceeds the file limit",
    b"unsafe tar member": "Unsafe entry in the bundle archive",
    b"duplicate tar member": "Duplicate entry in the bundle archive",
    b"expanded tar too large": "Expanded bundle exceeds the size limit",
    b"unreadable tar member": "Unreadable entry in the bundle archive",
    b"truncated tar member": "Truncated entry in the bundle archive",
    b"bundle_disk_full": "Disk space is exhausted on the remote host",
    b"bundle_quota_full": "The remote account's disk quota is exhausted",
    b"bundle_read_only": "The remote bundle filesystem is read-only",
    b"bundle_permission_denied": "Permission denied during remote bundle installation",
    b"bundle_operation_not_permitted": "Permission denied during remote bundle installation",
    b"bundle_system_error": "The remote computer reported a system error while installing.",
}


def _write_attach_exit_notice(
    reason: str, handles: Sequence[SlotHandle], out_write: Callable[[str], None],
    *, remote_flag: str, instance: str, pod_kept: bool = False, cleanup_notice_follows: bool = False,
) -> None:
    if reason == _STATE_DISCONNECTED or pod_kept:
        notice = _attach_transport_notice(reason, remote_flag, instance, cleanup_notice_follows=cleanup_notice_follows)
        if notice:
            out_write(notice)
    emitted: set[str] = set()
    for handle in handles:
        notice = handle.post_exit_notice() if handle.post_exit_notice is not None else None
        if notice and notice not in emitted:
            emitted.add(notice)
            out_write(notice)


def _attach_transport_notice(reason: str, remote_flag: str, instance: str, *, cleanup_notice_follows: bool) -> str:
    transport_lost = reason == _STATE_DISCONNECTED
    lead = "SSH connection lost; workstation inference revoked." if transport_lost else "The remote pod may still be running."
    if cleanup_notice_follows:
        return lead if transport_lost else ""
    return (
        f"{lead} Inspect with 'oc-sandbox {remote_flag} -l', "
        f"shell with 'oc-sandbox {remote_flag} -i {instance} -x', "
        f"or clean up with 'oc-sandbox {remote_flag} -i {instance} -d'."
    )


def _install_bundle_if_needed(ssh: HardenedSshClient, bundle: RemoteBundle) -> None:
    bootstrap = build_stdin_bootstrap(
        bundle_hash=bundle.bundle_hash,
        command="install-bundle",
        payload={},
        tar_bytes=bundle.tar_bytes,
    )
    res = ssh.run_exec(stdin_bytes=bootstrap, timeout_s=60.0)
    if res.returncode != 0:
        cause = f"Remote bundle installation exited {res.returncode}"
        next_step = _NEXT_PREFLIGHT
        reason = last_remote_error_line(res.stderr, _BUNDLE_INSTALL_FAILURE_REASONS)
        if reason is not None:
            cause = f"{cause} ({_BUNDLE_INSTALL_FAILURE_REASONS[reason]})"
            path_failure = BUNDLE_PATH_FAILURES.get(reason.decode("ascii"))
            if path_failure:
                next_step = path_failure[1]
        raise RemoteSessionError(
            "bundle_install_failed",
            cause,
            next_step,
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
        _shared_verify_workstation_claude_preflight(
            paths_to_check,
            sandbox_root=sandbox_root,
            bus_env_fn=bus_env_fn,
            run_cmd=run_cmd,
            run_host_root=run_host_root,
            mountinfo_path=mountinfo_path,
            host_bin_dir=host_bin_dir,
            systemctl_bin=systemctl_bin,
            open_path_stat_fn=_open_path_nofollow_stat,
        )
    except WorkstationClaudePreflightError as exc:
        raise RemoteSessionError(exc.code, exc.detail, exc.hint) from exc


def _claude_unit_paths_for_plan(plan, *, script_dir: Path) -> list[Path]:
    return _shared_claude_unit_paths_for_plan(
        plan,
        script_dir=script_dir,
        fallback_bridge=Path(_claude_egress_bridge_mod.__file__).resolve(),
    )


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


def _format_general_remote_disclosure(remote_host: str) -> str:
    host = sanitize_ascii(remote_host) if remote_host else "the remote host"
    return (
        f"Remote custody disclosure ({host}): long-lived provider credentials, OAuth/refresh tokens, "
        "SSH keys, subscription budgets, and durable holds stay on this workstation. While this remote "
        f"session is open, the remote SSH user or root on {host} can view conversation prompts, replies, "
        "and tool results, read or modify the remote workspace, and invoke active forwarded provider "
        "slots within active session limits and TTL until exit or revocation."
    )


class _RemoteDisclosureTerminal(LaunchTerminal):
    """Proxy LaunchTerminal emitting remote-admin custody disclosures right before launch confirmation."""

    def __init__(self, base: LaunchTerminal, *, has_claude: Callable[[], bool], remote_host: str = "") -> None:
        self._base = base
        self._has_claude = has_claude
        self._remote_host = sanitize_ascii(remote_host) if remote_host else ""
        self._admitted_claude = False
        self.general_disclosed = False
        self.claude_disclosed = False

    def attended(self) -> bool:
        return bool(self._base.attended())

    def write(self, text: str) -> None:
        if _ADMITTED_CLAUDE_LINE_RE.match(text):
            self._admitted_claude = True
        self._base.write(text)

    def error(self, text: str) -> None:
        self._base.error(text)

    def confirm(self, prompt: str) -> bool:
        if prompt.startswith("Start interactive "):
            if not self.general_disclosed:
                self.general_disclosed = True
                self._base.write(_format_general_remote_disclosure(self._remote_host))
            if not self.claude_disclosed and self._has_claude() and self._admitted_claude:
                self.claude_disclosed = True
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


@dataclass
class _WorkstationSlotRoot:
    path: Path
    release_check: Callable[[], bool] | None = None

    def observe_release(self, checker: Callable[[], bool]) -> None:
        self.release_check = checker

    def removal_confirmed(self) -> bool:
        return self.release_check is None or self.release_check() is True


@contextmanager
def _workstation_slot_root():
    try:
        root = _WorkstationSlotRoot(Path(tempfile.mkdtemp(prefix=_WORKSTATION_SLOT_PREFIX, dir=_SHORT_TMP_ROOT)))
        pin = _open_owned_dir_pin(str(root.path))
        if pin is None:
            raise OSError("could not pin workstation slot directory")
    except OSError:
        raise RemoteSessionError(
            "slot_directory_unavailable",
            "Could not create a private workstation slot directory",
            "check free space and permissions in /tmp before retrying",
        ) from None
    parent_fd, root_fd, dev, ino = pin
    try:
        yield root
    finally:
        try:
            if root.removal_confirmed():
                _remove_pinned_dir(root.path, dev, ino, pinned_fd=root_fd, pinned_parent_fd=parent_fd)
        finally:
            os.close(root_fd)
            os.close(parent_fd)


@contextmanager
def _workstation_slot_handle(slot_cm, root: _WorkstationSlotRoot, spec):
    body_error = None
    opened = False
    try:
        with slot_cm as handle:
            opened = True
            if root.release_check is None:
                root.observe_release(handle.lease_release_confirmed or (lambda: False))
            try:
                yield handle
            except BaseException as exc:
                body_error = exc
                raise
    except Exception:
        if body_error is not None:
            raise body_error from None
        if not opened:
            raise
        raise _WorkstationSlotCleanupError(spec.kind, spec.label) from None
    if not root.removal_confirmed():
        raise _WorkstationSlotCleanupError(spec.kind, spec.label)


def _open_workstation_slots(
    stack: ExitStack,
    *,
    plan,
    adapters: Mapping[str, ProviderSessionAdapter],
    slot_ports: Mapping[str, int],
    slot_tokens: Mapping[str, str],
    revocations: _RevocationTracker,
    budget_coord: LaunchBudgetCoordinator,
) -> list[tuple[SlotHandle, dict[str, object]]]:
    opened: list[tuple[SlotHandle, dict[str, object]]] = []
    for idx, item in enumerate(plan.admitted):
        scoped_id = item.spec.scoped_id
        adapter = adapters[item.spec.kind]
        root = stack.enter_context(_workstation_slot_root())
        ack_digest = plan.acknowledged_digests.get(item.exposure_hold.scope_id) if item.exposure_hold is not None else None
        budget_kw = _slot_budget_kwargs(budget_coord, plan, item, adapter.open_slot)
        if isinstance(adapter, OpenAISessionAdapter):
            budget_kw["observe_release"] = root.observe_release
        slot_cm = adapter.open_slot(
            item,
            slot_index=idx,
            slot_root=root.path,
            port=slot_ports[scoped_id],
            worker_token=slot_tokens[scoped_id],
            acknowledged_exposure_digest=ack_digest,
            on_revoke=lambda _i, slot_idx=idx, label=scoped_id: revocations.on_slot_revoked(slot_idx, label),
            **budget_kw,
        )
        handle = stack.enter_context(_workstation_slot_handle(slot_cm, root, item.spec))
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
    term: str | None = None,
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
        env=stripped_ssh_env(home=home, ssh_auth_sock=agent.ssh_auth_sock, term=term),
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
    agent_term: str = _DEFAULT_AGENT_TERM


@dataclass(frozen=True, slots=True, repr=False)
class _AgentPrestartResult:
    """Verified pre-start agent context carried into attach-tui and Phase C-post."""

    agent_container_id: str
    agent_mcs_level: str
    relay_mcs_levels: tuple[str, ...]
    expect_claude: bool
    expected_shim_sha256: str | None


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
    imports_root = _ensure_state_dir(state_dir, "remote-imports", sandbox_root=sandbox_root)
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
    is_attended = _is_attended_terminal(terminal)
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
    before_install: Callable[[], None] | None = None,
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
    if before_install is not None:
        before_install()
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


def _run_exec_action(
    *,
    intent: RemoteLaunchIntent,
    instance: str,
    conn: _RemoteConnection,
    paths: _RemoteWorkstationPaths,
    err_write: Callable[[str], None],
    deps: RemoteSessionDeps,
    terminal,
    env: Mapping[str, str] | None,
) -> int:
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
        term=_resolve_agent_term(env),
    )
    try:
        rc = proc.wait()
        if rc != 0 and not _is_attended_terminal(terminal):
            remote_flag = _remote_cli_flag(intent.remote_name)
            err_write(
                "Remote shell attach (-x) failed without an interactive terminal; "
                f"run 'oc-sandbox {remote_flag} -i {instance} -x' from an interactive terminal."
            )
        return rc
    finally:
        terminate_process_group(proc, grace_s=1.0)
        _close_proc_pipes(proc)


def _dispatch_non_launch_action(
    *,
    intent: RemoteLaunchIntent,
    instance: str,
    conn: _RemoteConnection,
    paths: _RemoteWorkstationPaths,
    out_write: Callable[[str], None],
    err_write: Callable[[str], None],
    deps: RemoteSessionDeps,
    terminal=None,
    env: Mapping[str, str] | None = None,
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
        return _run_exec_action(
            intent=intent,
            instance=instance,
            conn=conn,
            paths=paths,
            err_write=err_write,
            deps=deps,
            terminal=terminal,
            env=env,
        )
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


def _validate_local_action_inputs(
    intent: RemoteLaunchIntent,
    *,
    script_dir: Path,
    sandbox_root: Path,
    home: Path,
) -> tuple[str, str] | None:
    """Validate local options and local folders before terminal, DNS, or SSH agent checks."""
    if intent.action == "pull-files":
        if not intent.pull_dest:
            raise TransferError("pull-files requires --dest NEW_DIR")
        forbidden = default_forbidden_pull_dest_roots(home_dir=home, script_dir=script_dir, sandbox_root=sandbox_root)
        validate_pull_files_dest(Path(intent.pull_dest), home_dir=home, forbidden_roots=forbidden)
        return None
    if intent.action == "launch":
        cwd_pair = _derive_remote_cwd(intent.cwd)
        if intent.push_workspace:
            validate_outbound_workspace(Path(intent.push_workspace), sandbox_root=sandbox_root)
        return cwd_pair
    return None


def _verify_upfront_attended_terminal(intent: RemoteLaunchIntent, instance: str, terminal: object) -> None:
    remote_flag = _remote_cli_flag(intent.remote_name)
    if intent.action == "launch" and not _is_attended_terminal(terminal):
        raise RemoteSessionError(
            "unattended_terminal",
            "Remote launch requires an interactive terminal",
            f"re-run 'oc-sandbox {remote_flag} -i {instance}' from an interactive terminal",
        )
    if intent.action == "build-images" and not intent.assume_yes and not _is_attended_terminal(terminal):
        raise RemoteSessionError(
            "unattended_terminal",
            "Remote image build requires confirmation in an interactive terminal",
            f"run 'oc-sandbox {remote_flag} --build-images' in an interactive terminal or pass -y",
        )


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
            launch_cwd = _validate_local_action_inputs(
                intent,
                script_dir=script_dir,
                sandbox_root=sandbox_root,
                home=resolved_home,
            )
            _verify_upfront_attended_terminal(intent, instance, terminal)
            push_tar_bytes = (
                pack_outbound_workspace(Path(intent.push_workspace), sandbox_root=sandbox_root)[0]
                if intent.action == "launch" and intent.push_workspace
                else None
            )
            planned_launch: _PlannedRemoteLaunch | None = None
            if intent.action == "launch":
                assert launch_cwd is not None
                rel_cwd, derived_cwd = launch_cwd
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
                    remote_host=sanitize_ascii(profile.host),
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
                        err_write=err_write,
                        deps=active_deps,
                        terminal=terminal,
                        env=env,
                    )
                assert planned_launch is not None
                return _execute_remote_launch(
                    intent=intent,
                    instance=instance,
                    conn=conn,
                    paths=paths,
                    out_write=out_write,
                    err_write=err_write,
                    planned=planned_launch,
                    deps=active_deps,
                    sig_guard=sig_guard,
                    push_tar_bytes=push_tar_bytes,
                    terminal=terminal,
                    env=env,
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
            RouteUnavailable,
            OpenAIConnectionError,
            ExposureError,
            ProfileError,
            ClaudeProfileError,
            OrdinaryHoldError,
            JobRuntimeError,
            OSError,
            EOFError,
            subprocess.SubprocessError,
            ValueError,
        ) as exc:
            err_write(
                format_remote_error(
                    exc,
                    remote_name=intent.remote_name,
                    instance=intent.instance,
                    action=intent.action,
                )
            )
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
        # Remote launches have no local mounted agent home; competing-credential
        # scans run in _scan_outbound_push_for_claude() before SSH push and in
        # oc_remote/worker.py:scan_remote_workspace_claude_credentials() on the
        # remote workspace before creating the agent container.
        effective[_CLAUDE_KIND] = ClaudeT2cSessionAdapter(
            config_root=config_dir,
            sandbox_root=sandbox_root,
            home_dir=home,
            placement="remote",
            scan_credentials=False,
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
        ) or snapshot_launch_selections(self.provider_filter, adapters, self.config) != self.selection:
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
    remote_host: str = "",
) -> tuple[object, dict[str, int], dict[str, str], dict[str, object], dict[str, object] | None, Callable[[], None]]:
    cfg, cfg_digest = _load_remote_provider_config(config_dir, sandbox_root, provider_config)
    snapshot = _RemoteAdmissionSnapshot(
        provider_filter=intent.provider_filter,
        config_dir=config_dir,
        sandbox_root=sandbox_root,
        injected_config=provider_config is not None,
        config=cfg,
        config_digest=cfg_digest,
        selection=snapshot_launch_selections(intent.provider_filter, adapters, cfg),
    )
    saw_claude_ready = False

    def _track_preflight(adapter: ProviderSessionAdapter, spec):
        nonlocal saw_claude_ready
        checked = adapter.preflight_instance(spec)
        if spec.kind == _CLAUDE_KIND and checked.readiness is ReadinessState.READY and checked.models:
            saw_claude_ready = True
        return checked

    clean_host = sanitize_ascii(remote_host) if remote_host else ""
    wrapped_terminal = _RemoteDisclosureTerminal(
        terminal, has_claude=lambda: saw_claude_ready, remote_host=clean_host,
    )
    ws_desc = f"{clean_host}:{intent.cwd}" if clean_host else intent.cwd
    plan = plan_interactive_launch(
        instance_name=instance,
        cwd=intent.cwd,
        provider_filter=intent.provider_filter,
        cli_ui_mode="full",
        config=cfg,
        adapters=adapters,
        terminal=wrapped_terminal,
        preflight=_track_preflight,
        workspace_description=ws_desc,
    )
    if not plan.admitted or len(plan.admitted) > _MAX_SLOTS:
        raise RemoteSessionError(
            "invalid_slot_count",
            f"Admitted provider slot count ({len(plan.admitted)}) must be between 1 and {_MAX_SLOTS}",
            "configure between 1 and 16 qualified providers before launching",
        )
    if not wrapped_terminal.general_disclosed:
        raise ProviderIntegrityError(
            "remote_disclosure_missing",
            "Remote custody disclosure was not displayed before launch confirmation.",
        )
    if any(item.spec.kind == _CLAUDE_KIND for item in plan.admitted) and not wrapped_terminal.claude_disclosed:
        raise ProviderIntegrityError(
            "remote_claude_disclosure_missing",
            "Remote Claude custody disclosure was not displayed before launch confirmation.",
        )

    def _verify_snapshot() -> None:
        snapshot.verify(adapters)

    _verify_snapshot()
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
) -> _AgentPrestartResult:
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
    agent_params: dict[str, object] = {
        "opencode_json": dict(opencode_cfg),
        "agent_mem": spec.agent_mem,
        "term": spec.agent_term,
    }
    if spec.cwd != _SANDBOX_DIR:
        agent_params["cwd"] = spec.cwd
    expect_claude = spec.claude_routes is not None
    expected_shim_sha256: str | None = None
    if expect_claude:
        agent_params["claude_routes"] = dict(spec.claude_routes)  # type: ignore[arg-type]
        expected_shim_sha256 = _bundle_claude_shim_sha256(bundle)
    agent_res = ctrl.call("create-agent-and-inspect", agent_params)
    raw_cid = agent_res.get("agent_container_id")
    _require_posture(isinstance(raw_cid, str) and bool(_HEX64_RE.fullmatch(raw_cid)), "invalid agent_container_id")
    verify_agent_inspection(
        agent_res,
        agent_image_id=spec.agent_img,
        seccomp_path=seccomp_path,
        agent_mcs_level=agent_mcs,
        expect_claude=expect_claude,
        expected_shim_sha256=expected_shim_sha256,
        relay_mcs_levels=relay_mcs,
        expected_term=spec.agent_term,
    )
    return _AgentPrestartResult(
        agent_container_id=str(raw_cid),
        agent_mcs_level=agent_mcs,
        relay_mcs_levels=tuple(relay_mcs),
        expect_claude=expect_claude,
        expected_shim_sha256=expected_shim_sha256,
    )


def _check_prestart_procs_alive(
    attach_proc: subprocess.Popen[bytes],
    tunnel_proc: subprocess.Popen[bytes],
    control_proc: subprocess.Popen[bytes],
) -> None:
    attach_rc = attach_proc.poll()
    if attach_rc is not None:
        raise RemoteSessionError(
            "attach_exited_before_start",
            f"Remote attach SSH exited ({attach_rc}) before the agent container started",
            _NEXT_CLEANUP,
        )
    if tunnel_proc.poll() is not None or control_proc.poll() is not None:
        raise RemoteSessionError(
            "transport_exited_before_start",
            "Remote SSH tunnel or control channel closed before the agent container started",
            _NEXT_CLEANUP,
        )


def _wait_for_agent_started(
    *,
    ctrl: RemoteControlClient,
    attach_proc: subprocess.Popen[bytes],
    tunnel_proc: subprocess.Popen[bytes],
    control_proc: subprocess.Popen[bytes],
    agent_container_id: str,
    host: str,
    err_write: Callable[[str], None],
    timeout_s: float = _AGENT_START_TIMEOUT_S,
    poll_interval_s: float = _AGENT_START_POLL_INTERVAL_S,
    progress_after_s: float = _AGENT_START_PROGRESS_AFTER_S,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, object]:
    """Poll single-shot verify-agent-started up to 180s for :Z relabeling; exit immediately if attach/tunnel dies."""
    start_t = monotonic()
    deadline = start_t + timeout_s
    progress_shown = False
    clean_host = sanitize_ascii(host)
    while True:
        _check_prestart_procs_alive(attach_proc, tunnel_proc, control_proc)
        res = ctrl.call(
            "verify-agent-started",
            {"agent_container_id": agent_container_id},
            reply_timeout_s=_AGENT_START_RPC_TIMEOUT_S,
        )
        if res.get("status") == "running":
            return res
        _check_prestart_procs_alive(attach_proc, tunnel_proc, control_proc)
        now = monotonic()
        if now >= deadline:
            raise RemoteSessionError(
                "agent_start_timeout",
                f"Timed out after {int(timeout_s)}s waiting for agent container to start on {clean_host} "
                "(SELinux :Z workspace relabeling on a large workspace or slow disk may still be running)",
                _NEXT_CLEANUP,
            )
        if not progress_shown and res.get("status") == "created" and (now - start_t) >= progress_after_s:
            progress_shown = True
            err_write(f"\rPreparing the workspace on {clean_host} ...\r")
        sleep(min(poll_interval_s, max(0.0, deadline - now)))


def _restore_terminal_after_attach(terminal: object) -> None:
    if not _is_attended_terminal(terminal):
        return
    writer = getattr(terminal, "write", None)
    if callable(writer):
        with suppress(OSError):
            writer("\x1b[?1049l\x1b[?25h\r")


def _notify_incomplete_retire(
    *,
    host: str,
    remote_flag: str,
    instance: str,
    err_write: Callable[[str], None],
) -> None:
    target = f" on {sanitize_ascii(host)}" if host else ""
    err_write(
        f"Remote cleanup{target} did not finish in time; the remote pod or workspace may still exist. "
        f"Inspect with 'oc-sandbox {remote_flag} -l', "
        f"shell with 'oc-sandbox {remote_flag} -i {instance} -x', "
        f"or clean up with 'oc-sandbox {remote_flag} -i {instance} -d'."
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
) -> bool:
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
    try:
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
    finally:
        terminate_process_group(control_proc, grace_s=1.0)
        _close_proc_pipes(control_proc)
    return not (should_retire and pod_id is not None and not retired_ok)


def _report_exit_workspace_summary(
    *,
    ssh: HardenedSshClient,
    bundle: RemoteBundle,
    profile: RemoteProfile,
    instance: str,
    workspace_dir: str,
    workspace_reused: bool,
    out_write: Callable[[str], None],
    remote_flag: str = "--remote",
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
        "OpenCode conversation history in the remote container is not kept after exit. "
        f"Fetch results with 'oc-sandbox {remote_flag} -i {instance} pull-patch' or "
        f"'oc-sandbox {remote_flag} -i {instance} pull-files --dest <new-dir>'."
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
    err_write: Callable[[str], None] = lambda msg: print(msg, file=sys.stderr),
    env: Mapping[str, str] | None = None,
) -> int:
    remote_flag = _remote_cli_flag(intent.remote_name)
    agent_term = _resolve_agent_term(env)
    with acquire_local_instance_lock(
        paths.state_dir, conn.profile.profile_key, instance, sandbox_root=paths.sandbox_root,
    ) as record_path:
        pf = deps.preflight_runner(conn.ssh, conn.bundle)
        planned.verify_snapshot()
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
                before_install=planned.verify_snapshot,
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
            opened = _open_workstation_slots(
                stack,
                plan=planned.plan,
                adapters=planned.active_adapters,
                slot_ports=planned.slot_ports,
                slot_tokens=planned.slot_tokens,
                revocations=revocations,
                budget_coord=budget_coord,
            )
            handles = [h for h, _ in opened]
            slots_meta = [m for _, m in opened]
            try:
                control_proc = conn.ssh.open_control_process()
                ctrl = RemoteControlClient(control_proc)
                prestart = _run_remote_handshake(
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
                        agent_term=agent_term,
                    ),
                    record_path=record_path,
                    launch_state=launch_state,
                )
                assert launch_state.tunnel_proc is not None
                launch_state.attach_proc = deps.attach_spawner(
                    conn.profile,
                    conn.resolved_ip,
                    conn.agent,
                    home=paths.home,
                    bundle_hash=conn.bundle.bundle_hash,
                    subcmd="attach-tui",
                    target_id=session_id,
                    ssh_bin=deps.ssh_bin,
                    term=agent_term,
                )
                post_res = _wait_for_agent_started(
                    ctrl=ctrl,
                    attach_proc=launch_state.attach_proc,
                    tunnel_proc=launch_state.tunnel_proc,
                    control_proc=control_proc,
                    agent_container_id=prestart.agent_container_id,
                    host=conn.profile.host,
                    err_write=err_write,
                )
                verify_agent_poststart(
                    post_res,
                    agent_mcs_level=prestart.agent_mcs_level,
                    expect_claude=prestart.expect_claude,
                    expected_shim_sha256=prestart.expected_shim_sha256,
                    relay_mcs_levels=prestart.relay_mcs_levels,
                    expected_agent_container_id=prestart.agent_container_id,
                    agent_image_id=agent_img,
                )
                _activate_slot_routes(handles)
                ctrl.call("activate-grants", {"agent_container_id": prestart.agent_container_id})
                launch_state.agent_started = True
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
                rc, disconnect_reason = _run_attach_with_watchdog(
                    launch_state.attach_proc,
                    launch_state.tunnel_proc,
                    control_proc,
                    handles,
                    all_revoked=revocations.all_revoked,
                )
                return rc
            finally:
                sig_guard.begin_cleanup()
                retire_clean = False
                try:
                    retire_clean = _retire_after_session(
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
                finally:
                    if launch_state.attach_proc is not None and disconnect_reason != "normal_exit":
                        _restore_terminal_after_attach(terminal)
                    pod_kept = launch_state.pod_id is not None and (
                        not retire_clean or (launch_state.agent_started and disconnect_reason != "normal_exit")
                    )
                    _write_attach_exit_notice(
                        disconnect_reason, handles, out_write, remote_flag=remote_flag, instance=instance, pod_kept=pod_kept,
                        cleanup_notice_follows=not retire_clean,
                    )
                    if not retire_clean:
                        _notify_incomplete_retire(
                            host=conn.profile.host,
                            remote_flag=remote_flag,
                            instance=instance,
                            err_write=err_write,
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
                        remote_flag=remote_flag,
                    )
                for summary_line in budget_coord.post_exit_summary_lines():
                    out_write(f"[budget] {summary_line}")


def run_remote_cli_intent(intent_dict: Mapping[str, object], *, terminal=None) -> int:
    """Entrypoint invoked by oc-openai-session.py --remote-session."""
    try:
        script_dir, config_dir, state_dir, sandbox_root = (
            Path(str(intent_dict[key])) for key in ("script_dir", "config_dir", "state_dir", "sandbox_root")
        )
    except (KeyError, TypeError, ValueError):
        print("Remote command failed: launch options are incomplete; retry from 'oc-sandbox --remote'.",
              file=sys.stderr)
        return 1
    raw_remote = intent_dict.get("remote_name")
    raw_push = intent_dict.get("push_workspace")
    raw_dest = intent_dict.get("pull_dest")
    remote_name = raw_remote if isinstance(raw_remote, str) and raw_remote else None
    instance = str(intent_dict.get("instance", "default"))
    action = str(intent_dict.get("action", "launch"))
    try:
        intent = RemoteLaunchIntent(
            remote_name=remote_name,
            instance=instance,
            action=action,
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
    except RemoteSessionError as exc:
        print(format_remote_error(exc, remote_name=remote_name, instance=instance, action=action), file=sys.stderr)
        return 1
    return run_remote_session(
        intent,
        script_dir=script_dir,
        config_dir=config_dir,
        state_dir=state_dir,
        sandbox_root=sandbox_root,
        terminal=terminal,
    )
