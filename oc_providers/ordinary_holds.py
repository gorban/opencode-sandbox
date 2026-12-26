"""Provider-agnostic durable ordinary holds and crash-safe pre-write journal.

Stores per-account ordinary holds under `<provider_state_dir>/ordinary-holds/<account_key>/`
with strict O_NOFOLLOW|O_CLOEXEC path validation, per-broker-slot kernel flock liveness,
per-account fault isolation, and TOCTOU-hardened attended recovery with evidence archiving.

This module has zero imports from provider-specific packages (`oc_openai`, `oc_google`, `oc_claude`).
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
import errno
import fcntl
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

from .config import ProviderConfigError, _account_home, _check_dir_stat, _inside_sandbox
from .contracts import PROVIDERS, ProviderId, is_valid_model_slug


ORDINARY_HOLD_REASONS: frozenset[str] = frozenset({
    "overage_hold",
    "telemetry_missing_hold",
    "unsettled_crash_hold",
    "ambiguous_send_hold",
    "post_run_state_anomaly",
    "previous_run_not_finished",
})
POST_RUN_ANOMALY_FINDING_KINDS: frozenset[str] = frozenset({
    "holder_termination_unconfirmed",
    "missing_namespace_plan",
    "post_run_scan_error",
    "untrusted_workspace_dir",
    "workspace_dir_non_empty",
    "missing_scratch_leaf",
    "scan_depth_exceeded",
    "scan_entry_cap_exceeded",
    "unexpected_socket",
    "unexpected_symlink",
    "unexpected_special",
    "untrusted_config_dir",
    "untrusted_config_dir_mode",
    "unexpected_config_backups",
    "unexpected_config_backup_entry",
    "unexpected_config_mode",
    "unexpected_config_entry",
    "unknown_anomaly",
})
MAX_HOLD_BYTES = 64 * 1024
MAX_PENDING_ENTRIES = 64
SCOPE_KEY_BYTES = 32

_HEX32_RE = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_LIVE_LOCK_RE = re.compile(r"live-([0-9a-f]{32})\.lock\Z", re.ASCII)

_HOLDS_SUBDIR = "ordinary-holds"
_LOCK_NAME = "ordinary-hold.lock"
_HOLD_FILE = "ordinary-hold.json"
_PENDING_FILE = "pending-send.json"
_RECOVERED_DIR = "recovered"
_SCOPE_LOCK = "account-scope.lock"
_SCOPE_KEY = "account-scope.key"

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_RO_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_FILE_RW_FLAGS = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_FILE_CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

_HOLD_RECORD_KEYS = frozenset({
    "version", "provider", "account_key", "reason", "created_at_unix",
    "launch_id", "slot_live_id", "operation_id", "model",
    "worst_case_input", "worst_case_output", "worst_case_units",
    "observed_input", "observed_output", "consecutive_missing_usage",
})
_PENDING_ENTRY_KEYS = frozenset({
    "launch_id", "slot_live_id", "model",
    "worst_case_input", "worst_case_output", "worst_case_units", "created_at_unix",
})


class OrdinaryHoldError(RuntimeError):
    """Base error for durable ordinary hold storage or verification failures."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(self.message)


class OrdinaryHoldActiveError(OrdinaryHoldError):
    """An ordinary hold (valid, crash-promoted, corrupt, or untrusted) blocks dispatch."""

    def __init__(self, code: str, message: str = "", *, digest: str = "") -> None:
        self.digest = digest
        super().__init__(code, message)


class OrdinaryHoldLockBusyError(OrdinaryHoldError):
    """Per-account ordinary-hold.lock timed out waiting for another writer."""


class PendingWriteDirSyncError(OrdinaryHoldError):
    """os.replace published pending-send.json, but fsync(acct_dir) failed before send."""


def derive_openai_account_key(subject: str) -> str:
    """Derive a collision-free 64-hex account key from a verified OpenAI OIDC subject."""
    if type(subject) is not str or not subject.strip() or len(subject) > 256:
        raise ValueError("OpenAI subject must be a non-empty string up to 256 characters")
    return sha256(b"oc-sandbox/ordinary-hold/account/v1\0openai\0" + subject.encode("utf-8")).hexdigest()


def derive_keyed_account_key(provider: ProviderId, shared_key: bytes, payload: bytes) -> str:
    """Derive a 64-hex account key using a 32-byte provider-wide workstation HMAC key."""
    if provider not in PROVIDERS:
        raise ValueError("Unsupported provider")
    if type(shared_key) is not bytes or len(shared_key) != SCOPE_KEY_BYTES:
        raise ValueError("Shared scope key must be 32 bytes")
    if type(payload) is not bytes or not payload:
        raise ValueError("Account identity payload must be non-empty bytes")
    prefix = f"oc-sandbox/ordinary-hold/account/v1\0{provider}\0".encode("ascii")
    return hmac.digest(shared_key, prefix + payload, "sha256").hex()


@dataclass(frozen=True)
class PendingSendEntry:
    operation_id: str
    launch_id: str
    slot_live_id: str
    model: str
    worst_case_input: int
    worst_case_output: int
    worst_case_units: int
    created_at_unix: int


@dataclass(frozen=True)
class OrdinaryHoldRecord:
    provider: ProviderId
    account_key: str
    reason: str
    created_at_unix: int
    launch_id: str
    slot_live_id: str
    operation_id: str
    model: str
    worst_case_input: int
    worst_case_output: int
    worst_case_units: int
    observed_input: int | None
    observed_output: int | None
    consecutive_missing_usage: int
    finding_kind: str | None = None


@dataclass(frozen=True)
class AccountHoldInspection:
    held: bool
    reason: str = ""
    digest: str = ""
    record: OrdinaryHoldRecord | None = None
    dead_pending: tuple[PendingSendEntry, ...] = ()
    recoverable: bool = False
    detail: str = ""


@dataclass(frozen=True)
class RecoveryPlan:
    provider: ProviderId
    account_key: str
    affected_labels: tuple[str, ...]
    reason: str
    hold_id: str
    snapshot_digest: str
    hold_record: OrdinaryHoldRecord | None
    dead_pending: tuple[PendingSendEntry, ...]
    corrupt_detail: str = ""


@dataclass(frozen=True)
class _LockedAccountDir:
    dir_fd: int
    account_key: str


class LiveSlotLock:
    """Per-broker-slot kernel flock held open (O_CLOEXEC) for broker lifetime."""

    def __init__(self, account_key: str, slot_live_id: str, fd: int) -> None:
        self.account_key = account_key
        self.slot_live_id = slot_live_id
        self._fd: int | None = fd

    @property
    def active(self) -> bool:
        return self._fd is not None

    def release_without_unlink(self) -> None:
        """Close the fd immediately without unlinking so peers see an unlocked lock + pending record."""
        fd = self._fd
        self._fd = None
        if fd is not None:
            with suppress(OSError):
                os.close(fd)


def _is_int(value: object, *, minimum: int = 0) -> bool:
    return isinstance(value, int) and type(value) is int and value >= minimum


def _is_hex32(value: object) -> bool:
    return type(value) is str and _HEX32_RE.fullmatch(value) is not None


def _is_hex64(value: object) -> bool:
    return type(value) is str and _HEX64_RE.fullmatch(value) is not None


def _private_file(info: os.stat_result) -> bool:
    return (
        stat.S_ISREG(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_uid == os.geteuid()
        and info.st_nlink == 1
    )


def _private_dir(info: os.stat_result) -> bool:
    return (
        stat.S_ISDIR(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o700
        and info.st_uid == os.geteuid()
    )


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _reject_json_constant(_value: str) -> None:
    raise ValueError("non-finite JSON constant")


def _parse_json_bytes(raw: bytes) -> object:
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_unique_json_pairs,
        parse_constant=_reject_json_constant,
    )


def _validate_account_key(account_key: str) -> None:
    if not _is_hex64(account_key):
        raise ValueError("account_key must be a 64-character lowercase hex digest")


def _normalize_var_home(path: Path) -> Path:
    parts = [part for part in path.parts[1:] if part]
    if not parts or parts[0] != "home":
        return path
    home_path = Path("/home")
    var_home = Path("/var/home")
    try:
        home_stat = os.lstat(home_path)
        if stat.S_ISLNK(home_stat.st_mode) and home_stat.st_uid == 0 and home_path.resolve(strict=True) == var_home:
            vh_stat = os.lstat(var_home)
            if stat.S_ISDIR(vh_stat.st_mode) and vh_stat.st_uid == 0:
                return var_home.joinpath(*parts[1:])
    except OSError:
        raise OrdinaryHoldError("hold_store_untrusted", "Ordinary hold store home root is untrusted.") from None
    return path


def _validate_sandbox_boundary(path: Path, sandbox_root: Path | None) -> None:
    try:
        sandbox = sandbox_root if sandbox_root is not None else (_account_home() / "opencode-sandbox")
    except ProviderConfigError:
        raise OrdinaryHoldError("hold_store_untrusted", "Could not verify workstation home boundary.") from None
    if _inside_sandbox(path, _normalize_var_home(sandbox)):
        raise OrdinaryHoldError("hold_store_untrusted", "Ordinary hold store cannot reside inside the sandbox.")


def _open_dir_component(parent_fd: int, part: str, *, create: bool, mode: int = 0o700) -> int:
    try:
        return os.open(part, _DIR_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(part, mode, dir_fd=parent_fd)
        except FileExistsError:
            pass
        return os.open(part, _DIR_FLAGS, dir_fd=parent_fd)


def _check_dir_trust(fd: int, *, current: Path, is_leaf: bool, uid: int) -> None:
    info = os.fstat(fd)
    try:
        _check_dir_stat(info, current=current, is_target=is_leaf, uid=uid)
    except ProviderConfigError:
        raise OrdinaryHoldError("hold_store_untrusted", "Ordinary hold store ancestor has unsafe permissions.") from None
    if is_leaf and not _private_dir(info):
        raise OrdinaryHoldError("hold_store_untrusted", "Ordinary hold directory must be owner-only 0700.")


def _step_trusted_dir(
    fd: int, part: str, *, current: Path, create: bool, is_leaf: bool, uid: int,
) -> int | None:
    try:
        child = _open_dir_component(fd, part, create=create and is_leaf)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise OrdinaryHoldError("hold_store_untrusted", f"Untrusted hold store path ({exc.errno}).") from None
    try:
        _check_dir_trust(child, current=current, is_leaf=is_leaf, uid=uid)
    except BaseException:
        os.close(child)
        raise
    return child


def _open_trusted_dir(path: Path, *, create: bool, sandbox_root: Path | None = None) -> int | None:
    """Walk from `/` with O_NOFOLLOW|O_CLOEXEC, validating ancestors and 0700 owned leaf."""
    if not path.is_absolute() or ".." in path.parts or not path.name:
        raise OrdinaryHoldError("hold_store_untrusted", "Ordinary hold directory path is invalid.")
    norm_path = _normalize_var_home(path)
    _validate_sandbox_boundary(norm_path, sandbox_root)
    uid = os.geteuid()
    fd = os.open("/", _DIR_FLAGS)
    parts = norm_path.parts[1:]
    current = Path("/")
    try:
        for idx, part in enumerate(parts):
            current = current / part
            child = _step_trusted_dir(
                fd, part, current=current, create=create, is_leaf=idx == len(parts) - 1, uid=uid,
            )
            os.close(fd)
            if child is None:
                if create:
                    raise OrdinaryHoldError("hold_store_untrusted", "Provider state directory is missing.")
                return None
            fd = child
        return fd
    except BaseException:
        with suppress(OSError):
            os.close(fd)
        raise


def _open_trusted_child_dir(parent_fd: int, name: str, *, create: bool, err_code: str) -> int | None:
    try:
        child = _open_dir_component(parent_fd, name, create=create)
    except FileNotFoundError:
        return None
    except OSError:
        raise OrdinaryHoldError(err_code, f"Hold subdirectory '{name}' is untrusted or unreadable.") from None
    try:
        if not _private_dir(os.fstat(child)):
            raise OrdinaryHoldError(err_code, f"Hold subdirectory '{name}' must be owner-only 0700.")
        if create:
            os.fsync(parent_fd)
        return child
    except BaseException:
        os.close(child)
        raise


def _acquire_flock(fd: int, *, wait: float, clock: Callable[[], float], busy_code: str) -> None:
    deadline = clock() + max(0.0, wait)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if clock() >= deadline:
                raise OrdinaryHoldLockBusyError(busy_code, "Ordinary hold lock is busy; try again.") from None
            time.sleep(0.01)


def _open_lock_file(
    dir_fd: int, name: str, *, create: bool, wait: float, clock: Callable[[], float],
    untrusted_code: str = "untrusted_hold_store",
) -> int | None:
    flags = _FILE_RW_FLAGS | (os.O_CREAT if create else 0)
    try:
        fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise OrdinaryHoldError(untrusted_code, f"Lock file '{name}' is untrusted or unreadable.") from None
    try:
        if not _private_file(os.fstat(fd)):
            raise OrdinaryHoldError(untrusted_code, f"Lock file '{name}' has unsafe permissions or links.")
        _acquire_flock(fd, wait=wait, clock=clock, busy_code="ordinary_hold_lock_busy")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _atomic_write_json(dir_fd: int, filename: str, payload: dict[str, object]) -> bytes:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(encoded) > MAX_HOLD_BYTES:
        raise OrdinaryHoldError("ordinary_hold_record_too_large", "Hold record exceeds 64 KiB limit.")
    tmp_name = f".tmp-{filename}-{secrets.token_hex(16)}"
    replaced = False
    try:
        fd = os.open(tmp_name, _FILE_CREATE_FLAGS, 0o600, dir_fd=dir_fd)
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
    except OSError as exc:
        raise OrdinaryHoldError("hold_store_io_error", f"Could not write hold file '{filename}': {exc}") from None
    finally:
        if not replaced:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        raise PendingWriteDirSyncError("ordinary_hold_dir_sync_failed", f"Directory fsync failed: {exc}") from None
    return encoded


def _read_regular_file(dir_fd: int, filename: str) -> tuple[bytes, os.stat_result] | None:
    """Read a strictly private 0600 regular file. Raises OrdinaryHoldError on symlink/wrong-mode/size."""
    try:
        fd = os.open(filename, _FILE_RO_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        code = "untrusted_hold_store" if exc.errno in (errno.ELOOP, errno.EISDIR) else "ordinary_hold_corrupt"
        raise OrdinaryHoldError(code, f"Hold file '{filename}' could not be opened safely.") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise OrdinaryHoldError("untrusted_hold_store", f"Hold file '{filename}' failed ownership/link checks.")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise OrdinaryHoldError("ordinary_hold_corrupt", f"Hold file '{filename}' must have mode 0600.")
        raw = stream.read(MAX_HOLD_BYTES + 1)
    if len(raw) > MAX_HOLD_BYTES:
        raise OrdinaryHoldError("ordinary_hold_corrupt", f"Hold file '{filename}' exceeds size bound.")
    return raw, info


def _validate_hold_payload(parsed: object, *, expected_provider: ProviderId, expected_account_key: str) -> OrdinaryHoldRecord:
    if not isinstance(parsed, dict) or type(parsed) is not dict or set(parsed) not in (_HOLD_RECORD_KEYS, _HOLD_RECORD_KEYS | {"finding_kind"}):
        raise OrdinaryHoldError("ordinary_hold_corrupt", "Hold record schema mismatch.")
    obs_in = parsed["observed_input"]
    obs_out = parsed["observed_output"]
    valid_obs = (obs_in is None and obs_out is None) or (_is_int(obs_in, minimum=0) and _is_int(obs_out, minimum=0))
    finding_kind = parsed.get("finding_kind")
    valid_finding = ("finding_kind" not in parsed) or (
        type(finding_kind) is str and finding_kind in POST_RUN_ANOMALY_FINDING_KINDS
    )
    if (
        parsed["version"] != 1
        or type(parsed["version"]) is not int
        or parsed["provider"] != expected_provider
        or parsed["account_key"] != expected_account_key
        or parsed["reason"] not in ORDINARY_HOLD_REASONS
        or not _is_int(parsed["created_at_unix"], minimum=0)
        or not _is_hex32(parsed["launch_id"])
        or not _is_hex32(parsed["slot_live_id"])
        or not _is_hex32(parsed["operation_id"])
        or not is_valid_model_slug(parsed["model"])
        or not _is_int(parsed["worst_case_input"], minimum=1)
        or not _is_int(parsed["worst_case_output"], minimum=1)
        or not _is_int(parsed["worst_case_units"], minimum=1)
        or not valid_obs
        or not _is_int(parsed["consecutive_missing_usage"], minimum=0)
        or not valid_finding
    ):
        raise OrdinaryHoldError("ordinary_hold_corrupt", "Hold record field validation failed.")
    return OrdinaryHoldRecord(
        provider=expected_provider,
        account_key=expected_account_key,
        reason=str(parsed["reason"]),
        created_at_unix=int(parsed["created_at_unix"]),
        launch_id=str(parsed["launch_id"]),
        slot_live_id=str(parsed["slot_live_id"]),
        operation_id=str(parsed["operation_id"]),
        model=str(parsed["model"]),
        worst_case_input=int(parsed["worst_case_input"]),
        worst_case_output=int(parsed["worst_case_output"]),
        worst_case_units=int(parsed["worst_case_units"]),
        observed_input=int(obs_in) if obs_in is not None else None,
        observed_output=int(obs_out) if obs_out is not None else None,
        consecutive_missing_usage=int(parsed["consecutive_missing_usage"]),
        finding_kind=finding_kind,
    )


def _validate_pending_entry(op_id: object, entry: object) -> PendingSendEntry:
    if not _is_hex32(op_id) or not isinstance(entry, dict) or type(entry) is not dict or set(entry) != _PENDING_ENTRY_KEYS:
        raise OrdinaryHoldError("ordinary_hold_corrupt", "Pending send entry schema mismatch.")
    if (
        not _is_hex32(entry["launch_id"])
        or not _is_hex32(entry["slot_live_id"])
        or not is_valid_model_slug(entry["model"])
        or not _is_int(entry["worst_case_input"], minimum=1)
        or not _is_int(entry["worst_case_output"], minimum=1)
        or not _is_int(entry["worst_case_units"], minimum=1)
        or not _is_int(entry["created_at_unix"], minimum=0)
    ):
        raise OrdinaryHoldError("ordinary_hold_corrupt", "Pending send entry field validation failed.")
    return PendingSendEntry(
        operation_id=str(op_id),
        launch_id=str(entry["launch_id"]),
        slot_live_id=str(entry["slot_live_id"]),
        model=str(entry["model"]),
        worst_case_input=int(entry["worst_case_input"]),
        worst_case_output=int(entry["worst_case_output"]),
        worst_case_units=int(entry["worst_case_units"]),
        created_at_unix=int(entry["created_at_unix"]),
    )


def _validate_pending_payload(
    parsed: object, *, expected_provider: ProviderId, expected_account_key: str,
) -> dict[str, PendingSendEntry]:
    if not isinstance(parsed, dict) or type(parsed) is not dict or set(parsed) != {"version", "provider", "account_key", "entries"}:
        raise OrdinaryHoldError("ordinary_hold_corrupt", "Pending send file schema mismatch.")
    entries_raw = parsed["entries"]
    if (
        parsed["version"] != 1
        or type(parsed["version"]) is not int
        or parsed["provider"] != expected_provider
        or parsed["account_key"] != expected_account_key
        or not isinstance(entries_raw, dict)
        or type(entries_raw) is not dict
        or len(entries_raw) > MAX_PENDING_ENTRIES
    ):
        raise OrdinaryHoldError("ordinary_hold_corrupt", "Pending send file header validation failed.")
    return {str(k): _validate_pending_entry(k, v) for k, v in entries_raw.items()}


def _encode_hold_record(record: OrdinaryHoldRecord) -> dict[str, object]:
    data = asdict(record)
    data["version"] = 1
    if record.finding_kind is None:
        data.pop("finding_kind")
    elif record.finding_kind not in POST_RUN_ANOMALY_FINDING_KINDS:
        raise ValueError("Invalid hold finding_kind.")
    return data


def _encode_pending_map(
    provider: ProviderId, account_key: str, entries: dict[str, PendingSendEntry],
) -> dict[str, object]:
    encoded_entries = {}
    for op_id, item in sorted(entries.items()):
        row = asdict(item)
        row.pop("operation_id")
        encoded_entries[op_id] = row
    return {"version": 1, "provider": provider, "account_key": account_key, "entries": encoded_entries}


def _probe_live_lock_is_alive(acct_fd: int, slot_live_id: str) -> bool:
    """Probe live-<slot_live_id>.lock WITHOUT O_CREAT while caller holds ordinary-hold.lock."""
    name = f"live-{slot_live_id}.lock"
    try:
        fd = os.open(name, _FILE_RW_FLAGS, dir_fd=acct_fd)
    except FileNotFoundError:
        return False
    except OSError:
        raise OrdinaryHoldError("untrusted_hold_store", f"Live lock '{name}' is untrusted.") from None
    try:
        if not _private_file(os.fstat(fd)):
            raise OrdinaryHoldError("untrusted_hold_store", f"Live lock '{name}' failed permission checks.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False
    finally:
        os.close(fd)


def _listdir_fd(dir_fd: int) -> list[str]:
    scan_fd = os.open(".", _DIR_FLAGS, dir_fd=dir_fd)
    try:
        return sorted(os.listdir(scan_fd))
    finally:
        os.close(scan_fd)


def _list_live_locks(acct_fd: int) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for name in _listdir_fd(acct_fd):
        match = _LIVE_LOCK_RE.fullmatch(name)
        if match is not None:
            found.append((name, match.group(1)))
    return found


def _sweep_idle_dead_live_locks(acct_fd: int, active_pending_slots: set[str]) -> None:
    unlinked = False
    for name, slot_id in _list_live_locks(acct_fd):
        if slot_id in active_pending_slots:
            continue
        if not _probe_live_lock_is_alive(acct_fd, slot_id):
            try:
                info = os.stat(name, dir_fd=acct_fd, follow_symlinks=False)
                if not _private_file(info):
                    raise OrdinaryHoldError("untrusted_hold_store", f"Live lock '{name}' is not a private file.")
                os.unlink(name, dir_fd=acct_fd)
                unlinked = True
            except OSError as exc:
                raise OrdinaryHoldError("hold_store_io_error", f"Could not sweep dead live lock '{name}': {exc}") from None
    if unlinked:
        try:
            os.fsync(acct_fd)
        except OSError as exc:
            raise OrdinaryHoldError("hold_store_io_error", f"Could not sync swept live locks: {exc}") from None


def _file_recovery_fingerprint(acct_fd: int, filename: str) -> dict[str, object]:
    """Compute strict TOCTOU fingerprint for one file (valid, corrupt regular, missing, or untrusted)."""
    try:
        info = os.stat(filename, dir_fd=acct_fd, follow_symlinks=False)
    except FileNotFoundError:
        return {"status": "missing"}
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
        raise OrdinaryHoldError("untrusted_hold_store", f"Refusing recovery: '{filename}' is a symlink or untrusted inode.")
    raw_digest = ""
    try:
        fd = os.open(filename, _FILE_RO_FLAGS, dir_fd=acct_fd)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            oversized = False
        else:
            raise OrdinaryHoldError("untrusted_hold_store", f"Refusing recovery: '{filename}' could not be opened safely.") from None
    else:
        with os.fdopen(fd, "rb") as stream:
            if not os.path.samestat(os.fstat(stream.fileno()), info):
                raise OrdinaryHoldError("untrusted_hold_store", f"Refusing recovery: '{filename}' changed during inspection.")
            raw = stream.read(MAX_HOLD_BYTES + 1)
        raw_digest = sha256(raw).hexdigest()
        oversized = len(raw) > MAX_HOLD_BYTES
    return {
        "status": "present",
        "dev": info.st_dev,
        "ino": info.st_ino,
        "size": info.st_size,
        "mtime_ns": info.st_mtime_ns,
        "mode": stat.S_IMODE(info.st_mode),
        "oversized": oversized,
        "sha256": raw_digest,
    }


def _verify_no_active_live_locks(acct_fd: int) -> list[str]:
    dead_names: list[str] = []
    for name, slot_id in _list_live_locks(acct_fd):
        if _probe_live_lock_is_alive(acct_fd, slot_id):
            raise OrdinaryHoldError(
                "active_session_running",
                "An active session is still using this account. Exit OpenCode before running recover-hold.",
            )
        dead_names.append(name)
    return dead_names


def _verify_recovered_dir_trusted(acct_fd: int) -> None:
    try:
        info = os.stat(_RECOVERED_DIR, dir_fd=acct_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not _private_dir(info):
        raise OrdinaryHoldError("untrusted_hold_store", "Recovery archive directory 'recovered/' is untrusted.")


class OrdinaryHoldStore:
    """Durable per-account ordinary hold store rooted at `<state_dir>/ordinary-holds`."""

    def __init__(
        self,
        state_dir: Path | str,
        provider: ProviderId,
        *,
        sandbox_root: Path | None = None,
        require_scope_key: bool | None = None,
        clock: Callable[[], float] | None = None,
        wall_clock: Callable[[], int] | None = None,
    ) -> None:
        if provider not in PROVIDERS:
            raise ValueError("Unsupported provider")
        self._state_dir = Path(state_dir)
        self._root = self._state_dir / _HOLDS_SUBDIR
        self.provider: ProviderId = provider
        self._sandbox_root = sandbox_root
        self._require_scope_key = (provider == "google") if require_scope_key is None else bool(require_scope_key)
        self._clock = clock if clock is not None else time.monotonic
        self._wall_clock = wall_clock if wall_clock is not None else (lambda: int(time.time()))

    @property
    def root(self) -> Path:
        return self._root

    def _validate_scope_key_in_root(self, root_fd: int, *, create: bool) -> bytes | None:
        lock_fd = _open_lock_file(
            root_fd, _SCOPE_LOCK, create=create, wait=0.5, clock=self._clock, untrusted_code="scope_key_missing_or_corrupt",
        )
        try:
            return self._read_or_create_scope_key_locked(root_fd, create=create)
        finally:
            if lock_fd is not None:
                os.close(lock_fd)

    def _read_or_create_scope_key_locked(self, root_fd: int, *, create: bool) -> bytes | None:
        try:
            fd = os.open(_SCOPE_KEY, _FILE_RO_FLAGS, dir_fd=root_fd)
        except FileNotFoundError:
            other_entries = [
                name for name in _listdir_fd(root_fd)
                if name != _SCOPE_LOCK and not name.startswith(".tmp-")
            ]
            if other_entries:
                raise OrdinaryHoldError(
                    "scope_key_missing_or_corrupt",
                    "Provider shared account-scope.key is missing while account hold state exists.",
                ) from None
            if not create:
                return None
            try:
                return self._atomic_create_scope_key(root_fd)
            except FileExistsError:
                return self._read_or_create_scope_key_locked(root_fd, create=False)
        except OSError:
            raise OrdinaryHoldError("scope_key_missing_or_corrupt", "Shared account-scope.key is untrusted.") from None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not _private_file(info):
                raise OrdinaryHoldError("scope_key_missing_or_corrupt", "Shared account-scope.key failed integrity checks.")
            key_bytes = stream.read(SCOPE_KEY_BYTES + 1)
        if len(key_bytes) != SCOPE_KEY_BYTES:
            raise OrdinaryHoldError("scope_key_missing_or_corrupt", "Shared account-scope.key length mismatch.")
        return key_bytes

    @staticmethod
    def _atomic_create_scope_key(root_fd: int) -> bytes:
        key_bytes = secrets.token_bytes(SCOPE_KEY_BYTES)
        tmp_name = f".tmp-scope-key-{secrets.token_hex(16)}"
        fd = os.open(tmp_name, _FILE_CREATE_FLAGS, 0o600, dir_fd=root_fd)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(key_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(tmp_name, _SCOPE_KEY, src_dir_fd=root_fd, dst_dir_fd=root_fd)
            os.unlink(tmp_name, dir_fd=root_fd)
            os.fsync(root_fd)
            return key_bytes
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=root_fd)
            raise

    def load_or_create_scope_key(self) -> bytes:
        """Load or atomically create the 32-byte workstation scope key (never mints if holds exist)."""
        root_fd = _open_trusted_dir(self._root, create=True, sandbox_root=self._sandbox_root)
        try:
            key = self._validate_scope_key_in_root(root_fd, create=True)  # type: ignore[arg-type]
            return key  # type: ignore[return-value]
        finally:
            os.close(root_fd)  # type: ignore[arg-type]

    def _read_hold_locked(self, acct_fd: int, account_key: str) -> tuple[OrdinaryHoldRecord, bytes] | None:
        loaded = _read_regular_file(acct_fd, _HOLD_FILE)
        if loaded is None:
            return None
        raw, _ = loaded
        try:
            parsed = _parse_json_bytes(raw)
        except (ValueError, RecursionError):
            raise OrdinaryHoldError("ordinary_hold_corrupt", "Hold file JSON is corrupt.") from None
        return _validate_hold_payload(parsed, expected_provider=self.provider, expected_account_key=account_key), raw

    def _read_pending_locked(self, acct_fd: int, account_key: str) -> tuple[dict[str, PendingSendEntry], bytes] | None:
        loaded = _read_regular_file(acct_fd, _PENDING_FILE)
        if loaded is None:
            return None
        raw, _ = loaded
        try:
            parsed = _parse_json_bytes(raw)
        except (ValueError, RecursionError):
            raise OrdinaryHoldError("ordinary_hold_corrupt", "Pending send file JSON is corrupt.") from None
        return _validate_pending_payload(parsed, expected_provider=self.provider, expected_account_key=account_key), raw

    def _write_pending_locked(
        self, acct_fd: int, account_key: str, entries: dict[str, PendingSendEntry],
    ) -> None:
        if not entries:
            try:
                os.unlink(_PENDING_FILE, dir_fd=acct_fd)
                os.fsync(acct_fd)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise OrdinaryHoldError("hold_store_io_error", f"Could not clear pending journal: {exc}") from None
            return
        _atomic_write_json(acct_fd, _PENDING_FILE, _encode_pending_map(self.provider, account_key, entries))

    @contextmanager
    def _locked_account(self, account_key: str, *, create: bool, wait: float = 0.5):
        _validate_account_key(account_key)
        root_fd = _open_trusted_dir(self._root, create=create, sandbox_root=self._sandbox_root)
        if root_fd is None:
            yield None
            return
        acct_fd = lock_fd = None
        try:
            if self._require_scope_key:
                self._validate_scope_key_in_root(root_fd, create=False)
            acct_fd = _open_trusted_child_dir(root_fd, account_key, create=create, err_code="untrusted_hold_store")
            if acct_fd is None:
                yield None
                return
            lock_fd = _open_lock_file(acct_fd, _LOCK_NAME, create=create, wait=wait, clock=self._clock)
            if lock_fd is None:
                self._require_empty_unlocked_account_dir(acct_fd)
                yield None
                return
            yield _LockedAccountDir(acct_fd, account_key)
        finally:
            if lock_fd is not None:
                os.close(lock_fd)
            if acct_fd is not None:
                os.close(acct_fd)
            os.close(root_fd)

    @staticmethod
    def _require_empty_unlocked_account_dir(acct_fd: int) -> None:
        leftover = [
            name for name in _listdir_fd(acct_fd)
            if name != _RECOVERED_DIR and not name.startswith(".tmp-")
        ]
        if leftover:
            raise OrdinaryHoldError(
                "untrusted_hold_store",
                "Account hold directory has state files without ordinary-hold.lock.",
            )

    def acquire_live_slot(
        self, account_key: str, *, slot_live_id: str | None = None, wait: float = 0.5,
    ) -> LiveSlotLock:
        """Create and lock a per-broker-slot live-<slot_live_id>.lock under ordinary-hold.lock."""
        live_id = slot_live_id if slot_live_id is not None else secrets.token_hex(16)
        if not _is_hex32(live_id):
            raise ValueError("slot_live_id must be 32 lowercase hex characters")
        with self._locked_account(account_key, create=True, wait=wait) as acct:
            lock_name = f"live-{live_id}.lock"
            fd = os.open(lock_name, _FILE_RW_FLAGS | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=acct.dir_fd)  # type: ignore[union-attr]
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.fsync(acct.dir_fd)
            except BaseException:
                os.close(fd)
                with suppress(OSError):
                    os.unlink(lock_name, dir_fd=acct.dir_fd)
                raise
            return LiveSlotLock(account_key, live_id, fd)

    def release_live_slot_clean(self, live_lock: LiveSlotLock, *, wait: float = 2.0) -> bool:
        """Unlink live-<slot_live_id>.lock only if zero pending entries remain for it, then close fd."""
        if not live_lock.active:
            return False
        unlinked = False
        try:
            with self._locked_account(live_lock.account_key, create=False, wait=wait) as acct:
                if acct is not None:
                    unlinked = self._unlink_live_lock_if_idle(acct, live_lock.slot_live_id)
        finally:
            live_lock.release_without_unlink()
        return unlinked

    def _unlink_live_lock_if_idle(self, acct: _LockedAccountDir, slot_live_id: str) -> bool:
        pending_loaded = self._read_pending_locked(acct.dir_fd, acct.account_key)
        if pending_loaded is not None:
            if any(e.slot_live_id == slot_live_id for e in pending_loaded[0].values()):
                return False
        name = f"live-{slot_live_id}.lock"
        try:
            info = os.stat(name, dir_fd=acct.dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not _private_file(info):
            return False
        os.unlink(name, dir_fd=acct.dir_fd)
        os.fsync(acct.dir_fd)
        return True

    def inspect_account(self, account_key: str, *, wait: float = 0.5) -> AccountHoldInspection:
        """Read-only inspection of one account's hold state (zero directory/file creation)."""
        _validate_account_key(account_key)
        try:
            with self._locked_account(account_key, create=False, wait=wait) as acct:
                if acct is None:
                    return AccountHoldInspection(held=False)
                return self._inspect_locked(acct)
        except OrdinaryHoldLockBusyError:
            raise
        except OrdinaryHoldError as exc:
            recoverable = exc.code == "ordinary_hold_corrupt"
            return AccountHoldInspection(
                held=True,
                reason=exc.code,
                digest="corrupt",
                recoverable=recoverable,
                detail=exc.message,
            )

    def _inspect_locked(self, acct: _LockedAccountDir) -> AccountHoldInspection:
        hold_loaded = self._read_hold_locked(acct.dir_fd, acct.account_key)
        if hold_loaded is not None:
            record, raw = hold_loaded
            return AccountHoldInspection(
                held=True,
                reason=record.reason,
                digest=sha256(raw).hexdigest(),
                record=record,
                recoverable=True,
                detail=f"{record.reason} (model {record.model})",
            )
        pending_loaded = self._read_pending_locked(acct.dir_fd, acct.account_key)
        if pending_loaded is None:
            return AccountHoldInspection(held=False)
        entries, pending_raw = pending_loaded
        dead = tuple(
            entry for entry in entries.values()
            if not _probe_live_lock_is_alive(acct.dir_fd, entry.slot_live_id)
        )
        if not dead:
            return AccountHoldInspection(held=False)
        return AccountHoldInspection(
            held=True,
            reason="unsettled_crash_hold",
            digest=sha256(pending_raw).hexdigest(),
            dead_pending=dead,
            recoverable=True,
            detail=f"unsettled_crash_hold ({len(dead)} dead pending send(s))",
        )

    @contextmanager
    def write_fence(self, account_key: str, *, wait: float = 0.5):
        """Hold ordinary-hold.lock across pre-write checks, pending journal fsync, and sock.send."""
        with self._locked_account(account_key, create=True, wait=wait) as acct:
            yield acct

    def _promote_dead_pending_locked(
        self, acct: _LockedAccountDir, entries: dict[str, PendingSendEntry], dead: list[PendingSendEntry],
    ) -> tuple[OrdinaryHoldRecord, bytes]:
        oldest = min(dead, key=lambda e: (e.created_at_unix, e.operation_id))
        record = OrdinaryHoldRecord(
            provider=self.provider,
            account_key=acct.account_key,
            reason="unsettled_crash_hold",
            created_at_unix=oldest.created_at_unix,
            launch_id=oldest.launch_id,
            slot_live_id=oldest.slot_live_id,
            operation_id=oldest.operation_id,
            model=oldest.model,
            worst_case_input=oldest.worst_case_input,
            worst_case_output=oldest.worst_case_output,
            worst_case_units=oldest.worst_case_units,
            observed_input=None,
            observed_output=None,
            consecutive_missing_usage=0,
        )
        raw = _atomic_write_json(acct.dir_fd, _HOLD_FILE, _encode_hold_record(record))
        remaining = {op_id: entry for op_id, entry in entries.items() if entry not in dead}
        self._write_pending_locked(acct.dir_fd, acct.account_key, remaining)
        _sweep_idle_dead_live_locks(acct.dir_fd, {e.slot_live_id for e in remaining.values()})
        return record, raw

    def check_dispatch_allowed_locked(self, acct: _LockedAccountDir, *, own_slot_live_id: str) -> None:
        """Verify no hold or dead pending send exists; promote dead crashes atomically."""
        hold_loaded = self._read_hold_locked(acct.dir_fd, acct.account_key)
        if hold_loaded is not None:
            record, raw = hold_loaded
            raise OrdinaryHoldActiveError(
                record.reason,
                f"Account is held ({record.reason}); run `oc-sandbox {self.provider} recover-hold <label>`.",
                digest=sha256(raw).hexdigest(),
            )
        pending_loaded = self._read_pending_locked(acct.dir_fd, acct.account_key)
        entries = pending_loaded[0] if pending_loaded is not None else {}
        dead = [
            entry for entry in entries.values()
            if entry.slot_live_id != own_slot_live_id
            and not _probe_live_lock_is_alive(acct.dir_fd, entry.slot_live_id)
        ]
        if dead:
            record, raw = self._promote_dead_pending_locked(acct, entries, dead)
            raise OrdinaryHoldActiveError(
                record.reason,
                f"Prior launch crashed with an unsettled send; account is held ({record.reason}).",
                digest=sha256(raw).hexdigest(),
            )
        active_slots = {e.slot_live_id for e in entries.values()} | {own_slot_live_id}
        _sweep_idle_dead_live_locks(acct.dir_fd, active_slots)

    def record_pending_send_locked(self, acct: _LockedAccountDir, entry: PendingSendEntry) -> None:
        """Atomically write and fsync pending-send.json before sock.send(packet)."""
        _validate_pending_entry(entry.operation_id, {
            "launch_id": entry.launch_id,
            "slot_live_id": entry.slot_live_id,
            "model": entry.model,
            "worst_case_input": entry.worst_case_input,
            "worst_case_output": entry.worst_case_output,
            "worst_case_units": entry.worst_case_units,
            "created_at_unix": entry.created_at_unix,
        })
        pending_loaded = self._read_pending_locked(acct.dir_fd, acct.account_key)
        entries = dict(pending_loaded[0]) if pending_loaded is not None else {}
        if entry.operation_id in entries:
            raise OrdinaryHoldError("duplicate_pending_operation", "Pending operation_id already recorded.")
        if len(entries) >= MAX_PENDING_ENTRIES:
            raise OrdinaryHoldError("pending_send_journal_full", "Pending send journal reached maximum capacity.")
        entries[entry.operation_id] = entry
        self._write_pending_locked(acct.dir_fd, acct.account_key, entries)

    def remove_pending_send_locked(self, acct: _LockedAccountDir, operation_id: str) -> bool:
        pending_loaded = self._read_pending_locked(acct.dir_fd, acct.account_key)
        if pending_loaded is None or operation_id not in pending_loaded[0]:
            return False
        entries = dict(pending_loaded[0])
        entries.pop(operation_id)
        self._write_pending_locked(acct.dir_fd, acct.account_key, entries)
        return True

    def settle_pending_send(
        self,
        account_key: str,
        *,
        operation_id: str,
        settlement_outcome: str,
        hold_on_ambiguity: bool,
        hold_record: OrdinaryHoldRecord | None = None,
        wait: float = 2.0,
    ) -> str | None:
        """Persist hold (if due) BEFORE removing operation_id from pending-send.json.

        `hold_on_ambiguity` is an explicit, required route policy (no default).
        Returns the persisted hold reason if a hold was written/present, else None.
        """
        if type(hold_on_ambiguity) is not bool:
            raise TypeError("hold_on_ambiguity must be an explicit bool")
        due_reason = self._resolve_hold_reason(settlement_outcome, hold_on_ambiguity=hold_on_ambiguity)
        with self._locked_account(account_key, create=due_reason is not None, wait=wait) as acct:
            if acct is None:
                return None
            if due_reason is not None:
                if hold_record is None or hold_record.reason != due_reason:
                    raise ValueError("hold_record with matching reason is required when a hold is due")
                existing = self._read_hold_locked(acct.dir_fd, account_key)
                if existing is None:
                    _atomic_write_json(acct.dir_fd, _HOLD_FILE, _encode_hold_record(hold_record))
                self.remove_pending_send_locked(acct, operation_id)
                return existing[0].reason if existing is not None else due_reason
            self.remove_pending_send_locked(acct, operation_id)
            return None

    @staticmethod
    def _resolve_hold_reason(settlement_outcome: str, *, hold_on_ambiguity: bool) -> str | None:
        if settlement_outcome in (
            "overage_hold",
            "telemetry_missing_hold",
            "post_run_state_anomaly",
            "previous_run_not_finished",
        ):
            return settlement_outcome
        if settlement_outcome == "uncertain_charged" and hold_on_ambiguity:
            return "ambiguous_send_hold"
        return None

    def _compute_recovery_snapshot_locked(
        self, acct: _LockedAccountDir,
    ) -> tuple[str, str, str, OrdinaryHoldRecord | None, tuple[PendingSendEntry, ...], str, dict[str, object]]:
        _verify_recovered_dir_trusted(acct.dir_fd)
        _verify_no_active_live_locks(acct.dir_fd)
        hold_fp = _file_recovery_fingerprint(acct.dir_fd, _HOLD_FILE)
        pending_fp = _file_recovery_fingerprint(acct.dir_fd, _PENDING_FILE)
        if hold_fp["status"] == "missing" and pending_fp["status"] == "missing":
            return "", "", "", None, (), "", {"hold": hold_fp, "pending": pending_fp}

        hold_record, dead_pending, reason, corrupt_detail = self._parse_recovery_state_locked(acct)
        snapshot_obj = {"account_key": acct.account_key, "hold": hold_fp, "pending": pending_fp}
        snapshot_digest = sha256(
            json.dumps(snapshot_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        ).hexdigest()
        hold_id = (
            str(hold_fp["sha256"])[:12] if hold_fp["status"] == "present" and hold_fp.get("sha256")
            else str(pending_fp.get("sha256", ""))[:12] or "corrupt"
        )
        return reason, hold_id, snapshot_digest, hold_record, dead_pending, corrupt_detail, snapshot_obj

    def _parse_recovery_state_locked(
        self, acct: _LockedAccountDir,
    ) -> tuple[OrdinaryHoldRecord | None, tuple[PendingSendEntry, ...], str, str]:
        hold_record: OrdinaryHoldRecord | None = None
        dead_pending: tuple[PendingSendEntry, ...] = ()
        corrupt_parts: list[str] = []
        try:
            loaded_h = self._read_hold_locked(acct.dir_fd, acct.account_key)
            if loaded_h is not None:
                hold_record = loaded_h[0]
        except OrdinaryHoldError as exc:
            if exc.code == "untrusted_hold_store":
                raise
            corrupt_parts.append(f"{_HOLD_FILE}: {exc.message}")
        try:
            loaded_p = self._read_pending_locked(acct.dir_fd, acct.account_key)
            if loaded_p is not None:
                dead_pending = tuple(loaded_p[0].values())
        except OrdinaryHoldError as exc:
            if exc.code == "untrusted_hold_store":
                raise
            corrupt_parts.append(f"{_PENDING_FILE}: {exc.message}")
        if corrupt_parts:
            return hold_record, dead_pending, "ordinary_hold_corrupt", "; ".join(corrupt_parts)
        if hold_record is not None:
            return hold_record, dead_pending, hold_record.reason, ""
        return None, dead_pending, "unsettled_crash_hold", ""

    def prepare_recovery(
        self, account_key: str, *, affected_labels: tuple[str, ...], wait: float = 0.5,
    ) -> RecoveryPlan | None:
        """Inspect and fingerprint an account's hold + dead pending files for attended recovery."""
        with self._locked_account(account_key, create=False, wait=wait) as acct:
            if acct is None:
                return None
            reason, hold_id, snap_digest, hold_rec, dead_pending, corrupt_detail, _ = (
                self._compute_recovery_snapshot_locked(acct)
            )
            if not reason:
                return None
            return RecoveryPlan(
                provider=self.provider,
                account_key=account_key,
                affected_labels=affected_labels,
                reason=reason,
                hold_id=hold_id,
                snapshot_digest=snap_digest,
                hold_record=hold_rec,
                dead_pending=dead_pending,
                corrupt_detail=corrupt_detail,
            )

    def execute_recovery(self, plan: RecoveryPlan, *, wait: float = 0.5) -> str:
        """TOCTOU-safe recovery: re-verify live locks & snapshot digest, archive with O_EXCL, then unlink."""
        with self._locked_account(plan.account_key, create=False, wait=wait) as acct:
            if acct is None:
                raise OrdinaryHoldError("hold_changed_during_recovery", "Hold state changed during confirmation.")
            reason, hold_id, snap_digest, hold_rec, dead_pending, corrupt_detail, snap_obj = (
                self._compute_recovery_snapshot_locked(acct)
            )
            if not reason or not hmac.compare_digest(snap_digest, plan.snapshot_digest):
                raise OrdinaryHoldError(
                    "hold_changed_during_recovery",
                    "Hold state changed during confirmation; run recover-hold again.",
                )
            dead_lock_names = _verify_no_active_live_locks(acct.dir_fd)
            archive_name = self._archive_recovery_evidence_locked(
                acct.dir_fd,
                plan=plan,
                hold_id=hold_id,
                hold_record=hold_rec,
                dead_pending=dead_pending,
                corrupt_detail=corrupt_detail,
                snapshot_obj=snap_obj,
            )
            for target in (_HOLD_FILE, _PENDING_FILE, *dead_lock_names):
                try:
                    info = os.stat(target, dir_fd=acct.dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                    raise OrdinaryHoldError("untrusted_hold_store", f"Refusing to unlink untrusted '{target}'.")
                try:
                    os.unlink(target, dir_fd=acct.dir_fd)
                except OSError as exc:
                    raise OrdinaryHoldError("hold_store_io_error", f"Could not remove '{target}': {exc}") from None
            try:
                os.fsync(acct.dir_fd)
            except OSError as exc:
                raise OrdinaryHoldError("hold_store_io_error", f"Could not sync cleared hold directory: {exc}") from None
            return archive_name

    def _archive_recovery_evidence_locked(
        self,
        acct_fd: int,
        *,
        plan: RecoveryPlan,
        hold_id: str,
        hold_record: OrdinaryHoldRecord | None,
        dead_pending: tuple[PendingSendEntry, ...],
        corrupt_detail: str,
        snapshot_obj: dict[str, object],
    ) -> str:
        rec_fd = _open_trusted_child_dir(acct_fd, _RECOVERED_DIR, create=True, err_code="untrusted_hold_store")
        try:
            now_unix = self._wall_clock()
            payload = {
                "version": 1,
                "recovered_at_unix": now_unix,
                "provider": self.provider,
                "account_key": plan.account_key,
                "affected_labels": list(plan.affected_labels),
                "reason": plan.reason,
                "snapshot_digest": plan.snapshot_digest,
                "snapshot_files": snapshot_obj,
                "hold_record": _encode_hold_record(hold_record) if hold_record is not None else None,
                "dead_pending": [asdict(entry) for entry in dead_pending],
                "corrupt_detail": corrupt_detail,
            }
            encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            return self._write_unique_archive_locked(rec_fd, now_unix=now_unix, hold_id=hold_id, encoded=encoded)  # type: ignore[arg-type]
        finally:
            os.close(rec_fd)  # type: ignore[arg-type]

    @staticmethod
    def _write_unique_archive_locked(rec_fd: int, *, now_unix: int, hold_id: str, encoded: bytes) -> str:
        archive_name = ""
        fd: int | None = None
        for _ in range(4):
            candidate = f"{now_unix}-{hold_id}-{secrets.token_hex(4)}.json"
            try:
                fd = os.open(candidate, _FILE_CREATE_FLAGS, 0o600, dir_fd=rec_fd)
                archive_name = candidate
                break
            except FileExistsError:
                continue
            except OSError as exc:
                raise OrdinaryHoldError("hold_store_io_error", f"Could not create recovery archive: {exc}") from None
        if fd is None:
            raise OrdinaryHoldError("recovery_archive_failed", "Could not allocate unique recovery archive filename.")
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(rec_fd)
        except OSError as exc:
            raise OrdinaryHoldError("hold_store_io_error", f"Could not write recovery archive: {exc}") from None
        return archive_name
