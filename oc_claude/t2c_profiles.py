"""Workstation Claude T2c 3-state registration journal, bounded bin copy, and profile lifecycle CLI."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import fcntl
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import stat
import sys
import termios
import time
from types import MappingProxyType

from oc_providers import ordinary_holds
from oc_providers.contracts import is_valid_instance_label, is_valid_model_slug
from oc_providers.ordinary_holds import (
    AccountHoldInspection,
    OrdinaryHoldError,
    OrdinaryHoldLockBusyError,
    OrdinaryHoldRecord,
    OrdinaryHoldStore,
    derive_keyed_account_key,
)
from oc_providers.signin_ui import _ascii_local_tz

from .live_route import CLAUDE_UNAVAILABLE_MESSAGE, is_live_route_open
from .t2c_accounting import DurableRollingLedger, _reconcile_reservations_under_recovery_fence
from .t2c_launch import PINNED_SDK_VERSION, T2cRefusal, _strict_parse_settings_json
from .t2c_namespace import (
    check_profile_run_open_marker,
    profile_refresh_lock_filename,
    remove_profile_run_open_marker,
    shared_config_refresh_lock,
)
from .t2c_pin import (
    ClaudeBinaryPin,
    _MAX_FILE_BYTES,
    _MAX_TREE_BYTES,
    _MAX_TREE_FILES,
    compute_tree_digest,
    read_observed_feature_flags,
    verify_pinned_installation,
)


@dataclass(frozen=True, slots=True)
class ClaudeModelLimits:
    api_context: int
    api_output: int
    display_context: int
    reserve_input: int
    effective_output: int

    def valid(self) -> bool:
        values = (self.api_context, self.api_output, self.display_context, self.reserve_input, self.effective_output)
        return (
            all(type(v) is int and v > 0 for v in values)
            and self.display_context <= self.reserve_input <= self.api_context
            and self.effective_output <= self.api_output <= self.api_context
        )


# Checked 2026-12-26. Advertise the full window only after verifying subscription access.
_VERIFIED_LONG_CONTEXT = 200_000
_LONG = ClaudeModelLimits(1_000_000, 128_000, _VERIFIED_LONG_CONTEXT, 1_000_000, 32_768)
_CLAUDE_MODELS = MappingProxyType({
    "claude-fable-5-2": _LONG,
    "claude-fable-5-1": _LONG,
    "claude-fable-5": _LONG,
    "claude-opus-5-6": _LONG,
    "claude-opus-5-5": _LONG,
    "claude-opus-5": _LONG,
    "claude-opus-4-8": _LONG,
    "claude-opus-4-7": _LONG,
    "claude-opus-4-6": _LONG,
    "claude-sonnet-5-6": _LONG,
    "claude-sonnet-5-5": _LONG,
    "claude-sonnet-5": _LONG,
    "claude-sonnet-4-6": _LONG,
    "claude-haiku-5-5": _LONG,
})
APPROVED_CLAUDE_MODELS = tuple(_CLAUDE_MODELS)
UNLISTED_MODEL_WARNING = "Some saved Claude models are no longer available. Reconnect to refresh the list."


def _model_limits(slug: str) -> ClaudeModelLimits:
    row = _CLAUDE_MODELS.get(slug) if type(slug) is str else None
    if not isinstance(row, ClaudeModelLimits) or not row.valid():
        raise T2cRefusal("invalid_claude_model", direction="host", refusal_class="upstream")
    return row


def claude_display_limits(slug: str) -> tuple[int, int]:
    row = _model_limits(slug)
    return row.display_context, row.effective_output


def claude_reservation_limits(slug: str) -> tuple[int, int]:
    row = _model_limits(slug)
    return row.reserve_input, row.effective_output


SHARED_UNVERIFIED_ACCOUNT_SEED = b"claude-unverified-shared-account"
IDENTITY_MODE_CANONICAL = "canonical_uuid"
IDENTITY_MODE_SHARED = "shared_unverified"
_STATE_ENROLLING = "enrolling"
_STATE_READY = "ready"
_STATE_DISCONNECTING = "disconnecting"
_PROFILE_FILE = "profile.json"
_ENROLLING_FILE = "enrolling.json"
_BILLING_ATTESTATION_FILE = "billing-attestation.json"
_SIGNED_OUT_FILE = "signed-out.json"
_HISTORY_FILE = "account-history.json"
_REG_LOCK = ".registration.lock"
_REG_LOCK_WAIT_S = 30
_REG_LOCK_POLL_S = 0.1
_REG_LOCK_COMMANDS = {
    f"{command}\n".encode("ascii"): f"`oc-sandbox claude {command}`"
    for command in ("connect", "disconnect", "recover-hold", "attest-billing")
}
_REG_LOCK_METADATA_CAP = max(map(len, _REG_LOCK_COMMANDS))
_REG_LOCK_REMEDIATION = (
    "Check .registration.lock in the Claude profiles folder and make sure it is your own regular file, "
    "with mode 0600 and no second link."
)
_MAX_PROFILE_BYTES = 32 * 1024
_MAX_BILLING_ATTESTATION_BYTES = 4 * 1024
_MAX_SIGNED_OUT_BYTES = 4 * 1024
_SIGNED_OUT_KEYS = frozenset({"version", "label", "cfg_dir", "reason", "recorded_at_unix"})
_SIGNED_OUT_REASONS = frozenset({"auth_status_logged_out", "initialize_missing_subscription"})
_MAX_HISTORY_BYTES = 256 * 1024
BILLING_ATTESTATION_VERSION = 1
BILLING_ATTESTED_OFF_DEFAULT_TTL_DAYS = 30
BILLING_OVERAGE_DEFAULT_TTL_DAYS = 7
BILLING_ATTESTATION_MAX_TTL_DAYS = 30
BILLING_ATTESTATION_WARNING_WINDOW_SECONDS = 3 * 86_400
BILLING_ATTESTATION_FUTURE_SKEW_SECONDS = 300
BILLING_OVERAGE_ACCEPTANCE_PHRASE = "I ACCEPT EXTRA USAGE CHARGES"
_BILLING_ATTESTATION_KEYS = frozenset({
    "version",
    "label",
    "account_hold_key",
    "extra_usage_enabled",
    "allow_extra_usage_overage",
    "attested_at_unix",
    "expires_at_unix",
})
_MAX_TREE_DEPTH = 16
_DAMAGED_HOLD_REASONS = frozenset({
    "ordinary_hold_corrupt",
    "hold_store_untrusted",
    "scope_key_missing_or_corrupt",
    "untrusted_hold_store",
})
_HEX16_RE = re.compile(r"[0-9a-f]{16}\Z", re.ASCII)
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_VERSION_RE = re.compile(r"[0-9A-Za-z._-]{1,64}\Z", re.ASCII)
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_ANCESTOR = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_HOME, _VAR_HOME = "/home", "/var/home"
_OPEN_RO = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_ERR_PROFILE = "claude_profile_error"
_DISCONNECT_REVOCATION_NOTE = (
    "Local Claude credentials and pinned binary copy were deleted; holds and rolling usage logs are preserved. "
    "To revoke server-side sessions, visit your Anthropic account settings."
)
_SIGNIN_AFTER_CODE_NOTICE = (
    "The sign-in may still be listed in your Anthropic account. You can remove it there."
)


class ClaudeProfileError(RuntimeError):
    """Fail-closed error for Claude profile registration, status, recovery, or disconnect."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


CLI_HANDLED_ERRORS: tuple[type[BaseException], ...] = (
    ClaudeProfileError,
    OrdinaryHoldError,
    T2cRefusal,
    OSError,
)


@dataclass(slots=True)
class _SigninProgress:
    codes_sent: int = 0

    def warn_on_abort(self, report: Callable[[str], None]) -> None:
        if self.codes_sent:
            report(_SIGNIN_AFTER_CODE_NOTICE)


_connect_signin_progress: ContextVar[_SigninProgress | None] = ContextVar("_connect_signin_progress", default=None)


@contextmanager
def _track_connect_signin() -> Iterator[None]:
    """Keep sent-code progress through the auth callback, billing prompt, and enrollment cleanup."""
    progress = _SigninProgress()
    token = _connect_signin_progress.set(progress)
    try:
        yield
    except BaseException as exc:
        progress.warn_on_abort(exc.add_note)
        raise
    finally:
        _connect_signin_progress.reset(token)


@dataclass(frozen=True, slots=True)
class AuthStatusResult:
    """Verified metadata returned by an attended offline/sandboxed `claude auth status` check."""

    claude_version: str
    entrypoint_relpath: str
    canonical_account_id: str | None = None
    auth_method: str = "oauth"
    models: tuple[str, ...] = APPROVED_CLAUDE_MODELS


@dataclass(frozen=True, slots=True)
class BillingAttestation:
    """Host-trusted, expiring, account-bound operator Extra Usage billing attestation."""

    version: int
    label: str
    account_hold_key: str
    extra_usage_enabled: bool
    allow_extra_usage_overage: bool
    attested_at_unix: int
    expires_at_unix: int

    @property
    def mode(self) -> str:
        return "operator-approved-overage" if self.extra_usage_enabled else "attested-off"

    def expiry_iso_date(self) -> str:
        return datetime.fromtimestamp(self.expires_at_unix, tz=timezone.utc).strftime("%Y-%m-%d")

    def needs_renewal_reminder(self, now_unix: int) -> bool:
        remaining = self.expires_at_unix - now_unix
        return not self.extra_usage_enabled and 0 < remaining < BILLING_ATTESTATION_WARNING_WINDOW_SECONDS


def format_signed_out_message(label: str) -> str:
    """Return a plain-language signed-out message naming `oc-sandbox claude connect <label>`."""
    if label:
        return f"Claude profile '{label}' is signed out; run `oc-sandbox claude connect {label}`."
    return "Claude profile is signed out; run `oc-sandbox claude connect <label>`."


def _is_valid_cfg_dir_name(value: object) -> bool:
    return isinstance(value, str) and value.startswith("cfg-") and _HEX16_RE.fullmatch(value[4:]) is not None


def record_profile_signed_out(
    label_dir: Path,
    *,
    label: str,
    cfg_dir_name: str,
    reason: str,
    sandbox_root: Path,
    uid: int | None = None,
    now_unix: int | None = None,
) -> Path:
    """Atomically write 0600 cfg_dir-bound signed-out.json under a trusted dir_fd outside sandbox_root (zero PII)."""
    now = int(time.time()) if now_unix is None else now_unix
    if (
        not is_valid_instance_label(label)
        or not _is_valid_cfg_dir_name(cfg_dir_name)
        or reason not in _SIGNED_OUT_REASONS
        or type(now) is not int
    ):
        raise ClaudeProfileError("invalid_signed_out_record", "Invalid Claude signed-out marker.")
    eff_uid = os.getuid() if uid is None else uid
    payload: dict[str, object] = {
        "version": 1,
        "label": label,
        "cfg_dir": cfg_dir_name,
        "reason": reason,
        "recorded_at_unix": now,
    }
    dfd = _open_trusted_profile_dir_fd(label_dir, sandbox_root=sandbox_root, uid=eff_uid)
    try:
        _atomic_write_json_at_dir_fd(dfd, _SIGNED_OUT_FILE, payload)
    finally:
        os.close(dfd)
    return label_dir / _SIGNED_OUT_FILE


def read_profile_signed_out_reason(
    label_dir: Path,
    *,
    label: str,
    cfg_dir_name: str,
    sandbox_root: Path,
    uid: int | None = None,
) -> str | None:
    """Read host-trusted cfg_dir-bound signed-out.json via dir_fd O_NOFOLLOW; return reason or None if absent/invalid."""
    if not _is_valid_cfg_dir_name(cfg_dir_name):
        return None
    eff_uid = os.getuid() if uid is None else uid
    try:
        dfd = _open_trusted_profile_dir_fd(label_dir, sandbox_root=sandbox_root, uid=eff_uid)
    except ClaudeProfileError:
        return None
    try:
        raw = _read_bounded_at_dir_fd(dfd, _SIGNED_OUT_FILE, max_bytes=_MAX_SIGNED_OUT_BYTES, uid=eff_uid)
    except (FileNotFoundError, ClaudeProfileError):
        return None
    finally:
        os.close(dfd)
    try:
        obj = _strict_parse_settings_json(raw.decode("utf-8", errors="strict"))
    except ValueError:
        return None
    if (
        not isinstance(obj, dict)
        or set(obj.keys()) != _SIGNED_OUT_KEYS
        or type(obj["version"]) is not int
        or obj["version"] != 1
        or obj["label"] != label
        or obj["cfg_dir"] != cfg_dir_name
        or not isinstance(obj["reason"], str)
        or obj["reason"] not in _SIGNED_OUT_REASONS
        or type(obj["recorded_at_unix"]) is not int
    ):
        return None
    return str(obj["reason"])


def format_billing_refusal_message(label: str, code: str) -> str:
    """Return a redacted user-facing refusal sentence for a billing attestation check failure."""
    cmd = f"`oc-sandbox claude attest-billing {label}`"
    messages = {
        "billing_attestation_missing": f"Claude billing attestation is missing for '{label}'; run {cmd}.",
        "billing_attestation_expired": f"Claude billing attestation expired for '{label}'; renew with {cmd}.",
        "billing_extra_usage_unapproved": (
            f"Claude paid Extra Usage is not approved for '{label}'; disable Extra Usage or run {cmd}."
        ),
        "billing_attestation_future_skew": (
            f"Claude billing attestation timestamp is in the future for '{label}'; check system clock and run {cmd}."
        ),
    }
    return messages.get(code, f"Claude billing attestation is invalid ({code}) for '{label}'; run {cmd}.")


@dataclass(frozen=True, slots=True)
class LoadedProfileRecord:
    """Validated or fault-isolated Claude workstation profile record."""

    label: str
    state: str
    account_hold_key: str
    identity_mode: str
    install_root: Path
    config_dir: Path
    binary_pin: ClaudeBinaryPin | None
    observed_claude_version: str
    models: tuple[str, ...]
    damaged_reason: str = ""
    # The folder was refused for its permissions only; `damaged_reason` names the command that repairs it.
    repairable: bool = False
    foreign_owner: bool = False  # no command of this user can repair or remove the folder
    ignored_unlisted_models: bool = False


def _normalize_var_home(path: Path) -> Path:
    text = os.fspath(path)
    if text == _VAR_HOME:
        return Path(_HOME)
    if text.startswith("/var/home/"):
        return Path("/home/" + text[len("/var/home/") :])
    return path


def _default_home() -> Path:
    return Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)


def _is_under(candidate: Path, root: Path) -> bool:
    nc = _normalize_var_home(candidate)
    nr = _normalize_var_home(root)
    return nc == nr or nr in nc.parents


_STICKY_TMP = Path("/", "tmp")
_NOBODY_UID = 65534


def _check_dir_stat_trusted(
    info: os.stat_result,
    cur: Path,
    *,
    uid: int,
    is_target: bool = False,
    allow_sticky_tmp_ancestor: bool = False,
    own: bool = False,
) -> None:
    """Refuse a folder that others can change. With `own` it must belong to the user, not to the system."""
    if (
        allow_sticky_tmp_ancestor
        and not is_target
        and cur == _STICKY_TMP
        and info.st_uid in (0, _NOBODY_UID)
        and bool(info.st_mode & stat.S_ISVTX)
    ):
        return
    if info.st_uid != uid and (own or info.st_uid != 0):
        raise ClaudeProfileError("untrusted_owner", f"Refusing directory '{cur}' owned by uid {info.st_uid}.")
    writable_forbidden = bool(info.st_mode & 0o022) and (
        # Only a folder of the system, such as /tmp, may be writable for others, and only with the sticky bit.
        own or info.st_uid != 0 or allow_sticky_tmp_ancestor or not (info.st_mode & stat.S_ISVTX)
    )
    if writable_forbidden:
        raise ClaudeProfileError(
            "writable_ancestor", f"Refusing group/world-writable directory '{cur}'. "
            f"Check what is in it, then run `chmod go-w {shlex.quote(str(cur))}`.",
        )


def _check_ancestor_component(
    cur: Path,
    *,
    uid: int,
    is_target: bool = False,
    allow_sticky_tmp_ancestor: bool = False,
) -> bool:
    """Validate one path component; return False when the component does not yet exist."""
    try:
        info = cur.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        raise ClaudeProfileError("untrusted_path", f"Cannot inspect path component '{cur}'.") from None
    if stat.S_ISLNK(info.st_mode):
        if str(cur) == _HOME and cur.resolve() == Path(_VAR_HOME):
            return True
        raise ClaudeProfileError("symlink_in_path", f"Refusing symlink component '{cur}'.")
    if stat.S_ISDIR(info.st_mode):
        _check_dir_stat_trusted(
            info,
            cur,
            uid=uid,
            is_target=is_target,
            allow_sticky_tmp_ancestor=allow_sticky_tmp_ancestor,
        )
    return True


def _verify_trusted_ancestor_walk(
    target: Path,
    *,
    sandbox_root: Path,
    uid: int,
    allow_sticky_tmp_ancestor: bool = False,
) -> Path:
    """Hop-by-hop ancestor walk rejecting traversal, symlinks, non-owner/writable components, and sandbox escapes."""
    if not isinstance(target, Path) or not target.is_absolute():
        raise ClaudeProfileError("untrusted_path", "Claude path must be absolute.")
    raw_parts = os.fspath(target).split("/")
    if any(seg in (".", "..") for seg in raw_parts):
        raise ClaudeProfileError("traversal_in_path", "Refusing '.' or '..' components in Claude path.")
    resolved_sbox = _normalize_var_home(sandbox_root.resolve()) if sandbox_root.exists() else _normalize_var_home(sandbox_root)
    if _is_under(target, resolved_sbox):
        raise ClaudeProfileError("path_inside_sandbox", "Refusing Claude state path inside the agent-writable sandbox.")
    cur = Path("/")
    parts = target.parts[1:]
    last_idx = len(parts) - 1
    for idx, part in enumerate(parts):
        cur = cur / part
        if not _check_ancestor_component(
            cur,
            uid=uid,
            is_target=(idx == last_idx),
            allow_sticky_tmp_ancestor=allow_sticky_tmp_ancestor,
        ):
            break
    return target


def _open_state_part(parent_fd: int, part: str, *, flags: int, create: bool) -> int:
    try:
        return os.open(part, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
    with suppress(FileExistsError):
        os.mkdir(part, 0o700, dir_fd=parent_fd)
    return os.open(part, flags, dir_fd=parent_fd)


def _open_state_dir(path: Path, *, state_root: Path, sandbox_root: Path, uid: int, create: bool = False) -> int | None:
    """Open a folder of the Claude state; return its handle, or None if the folder is missing.

    Each part of the path is opened from the handle of its parent, without following links, and checked on the
    opened folder. `state_root` and everything below it must belong to the user, and no folder of the user may be
    writable for others. With `create`, missing parts are created from the handle of their parent.

    Callers list, read, create and lock through the handle. Four places need a real path. The sign-in program and
    the launch mounts call `check_state_paths` directly before. The copy of the program with its digest and version
    checks, and the saved account record, rely on the folder of the accounts or of the account opened before. A swap
    by a program of the same user remains possible there; other users cannot write to these folders.
    """
    _verify_trusted_ancestor_walk(path, sandbox_root=sandbox_root, uid=uid)  # names the exact reason of a refusal
    parts, own_from = path.parts[1:], len(state_root.parts) - 2
    if parts[:1] == ("home",) and os.path.realpath(_HOME) == _VAR_HOME:
        parts, own_from = ("var", *parts), own_from + 1
    fd = os.open("/", _OPEN_ANCESTOR)
    for index, part in enumerate(parts):
        own, cur = index >= own_from, Path("/", *parts[: index + 1])
        try:
            child = _open_state_part(fd, part, flags=_OPEN_DIR if own else _OPEN_ANCESTOR, create=create)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ClaudeProfileError("untrusted_dir", f"Cannot use '{cur}' as a folder ({exc.strerror}).") from None
        finally:
            os.close(fd)
        fd = child
        try:
            _check_dir_stat_trusted(os.fstat(fd), cur, uid=uid, own=own)
        except BaseException:
            os.close(fd)
            raise
    return fd


def _fd_path(fd: int) -> Path:
    """Return a path that reaches the opened folder itself, whatever its name points to by now."""
    return Path(f"/proc/self/fd/{fd}")


def _account_state_root(path: Path) -> Path:
    """Return the state folder of `profiles/<label>` or a folder in it; any other folder counts as its own root."""
    return next((parent.parent for parent in list(path.parents)[:2] if parent.name == "profiles"), path)


def check_state_paths(*paths: Path, sandbox_root: Path) -> None:
    """Check folders of the state directly before their real path is used; a missing one is left to that use."""
    for path in paths:
        fd = _open_state_dir(path, state_root=_account_state_root(path), sandbox_root=sandbox_root, uid=os.getuid())
        if fd is not None:
            os.close(fd)


def _ensure_private_dir(path: Path, *, sandbox_root: Path, uid: int, state_root: Path | None = None) -> Path:
    """Create the folder if it is missing and close it to others."""
    fd = _open_state_dir(path, state_root=state_root or path, sandbox_root=sandbox_root, uid=uid, create=True)
    try:
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return path


_OPEN_TO_OTHERS, _OTHER_OWNER = "account_folder_open_to_others", "account_folder_of_another_user"


def _other_owner(shown: Path, owner: int) -> ClaudeProfileError:
    return ClaudeProfileError(
        _OTHER_OWNER, f"Claude account folder '{shown}' belongs to another user (uid {owner}) and is not used. "
        "Find out who created it.",
    )


def _require_private_fd(fd: int, shown: Path, *, uid: int) -> int:
    """Return the handle if the folder belongs to the user and is closed to others; close it otherwise."""
    info = os.fstat(fd)
    if info.st_uid == uid and not info.st_mode & 0o077:
        return fd
    os.close(fd)
    if info.st_uid != uid:
        raise _other_owner(shown, info.st_uid)
    raise ClaudeProfileError(
        _OPEN_TO_OTHERS, f"Claude account folder '{shown}' has mode {stat.S_IMODE(info.st_mode):04o}; expected is "
        f"0700. Check what is in it, then run `chmod 700 {shlex.quote(str(shown))}`.",
    )


def _atomic_write_json(directory: Path, filename: str, payload: Mapping[str, object]) -> None:
    raw = (json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    tmp = directory / f".{filename}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, directory / filename)
    dfd = os.open(directory, _OPEN_DIR)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _read_bounded_file(path: Path, *, max_bytes: int, uid: int) -> bytes:
    fd = os.open(path, _OPEN_RO)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > max_bytes:
            raise ClaudeProfileError("untrusted_file", f"Refusing untrusted file '{path.name}'.")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ClaudeProfileError("file_too_large", f"File '{path.name}' exceeds size cap.")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _open_trusted_profile_dir_fd(profile_dir: Path, *, sandbox_root: Path, uid: int) -> int:
    state_root = _account_state_root(profile_dir)
    fd = _open_state_dir(profile_dir, state_root=state_root, sandbox_root=sandbox_root, uid=uid)
    if fd is None:
        raise ClaudeProfileError("untrusted_profile_dir", f"Claude account folder '{profile_dir}' is missing.")
    return _require_private_fd(fd, profile_dir, uid=uid)


def _open_account_dir(path: Path, shown: Path, *, uid: int) -> int:
    """Open a folder below an opened one by its last name; `shown` is its real path for messages."""
    try:
        fd = os.open(path, _OPEN_DIR)
    except OSError as exc:
        with suppress(OSError):
            owner = os.lstat(path).st_uid
            if owner != uid:
                raise _other_owner(shown, owner) from None
        raise ClaudeProfileError(
            "untrusted_profile_dir", f"Claude account folder '{shown}' is missing, a link or not readable ({exc.strerror}).",
        ) from None
    return _require_private_fd(fd, shown, uid=uid)


def _read_bounded_at_dir_fd(dfd: int, filename: str, *, max_bytes: int, uid: int) -> bytes:
    try:
        fd = os.open(filename, _OPEN_RO, dir_fd=dfd)
    except FileNotFoundError:
        raise
    except OSError:
        raise ClaudeProfileError("untrusted_file", f"Refusing untrusted file '{filename}'.") from None
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != uid
            or (stat.S_IMODE(info.st_mode) & 0o077)
            or info.st_size > max_bytes
        ):
            raise ClaudeProfileError("untrusted_file", f"Refusing untrusted file '{filename}'.")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ClaudeProfileError("file_too_large", f"File '{filename}' exceeds size cap.")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_json_at_dir_fd(dfd: int, filename: str, payload: Mapping[str, object]) -> None:
    raw = (json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    tmp_name = f".{filename}.{secrets.token_hex(6)}.tmp"
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
        dir_fd=dfd,
    )
    try:
        try:
            view = memoryview(raw)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, filename, src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        with suppress(OSError):
            os.unlink(tmp_name, dir_fd=dfd)
        raise
    os.fsync(dfd)


def _billing_refusal(code: str) -> T2cRefusal:
    return T2cRefusal(code, direction="host", message_type="billing", refusal_class="upstream")


def _check_billing_window(
    *,
    extra_enabled: bool,
    allow_overage: bool,
    attested_at: int,
    expires_at: int,
    now_unix: int,
) -> None:
    if not extra_enabled and allow_overage:
        raise _billing_refusal("billing_attestation_invalid")
    if extra_enabled and not allow_overage:
        raise _billing_refusal("billing_extra_usage_unapproved")
    if attested_at > now_unix + BILLING_ATTESTATION_FUTURE_SKEW_SECONDS:
        raise _billing_refusal("billing_attestation_future_skew")
    max_exp = attested_at + BILLING_ATTESTATION_MAX_TTL_DAYS * 86_400
    if expires_at <= attested_at or expires_at > max_exp:
        raise _billing_refusal("billing_attestation_invalid")
    if now_unix >= expires_at:
        raise _billing_refusal("billing_attestation_expired")


def _validate_billing_attestation_obj(
    obj: object, *, label: str, account_hold_key: str, now_unix: int,
) -> BillingAttestation:
    if not isinstance(obj, dict) or set(obj.keys()) != _BILLING_ATTESTATION_KEYS:
        raise _billing_refusal("billing_attestation_invalid")
    ver = obj["version"]
    rec_label = obj["label"]
    rec_key = obj["account_hold_key"]
    extra_enabled = obj["extra_usage_enabled"]
    allow_overage = obj["allow_extra_usage_overage"]
    attested_at = obj["attested_at_unix"]
    expires_at = obj["expires_at_unix"]
    if (
        type(ver) is not int or ver != BILLING_ATTESTATION_VERSION
        or type(rec_label) is not str or rec_label != label or not is_valid_instance_label(rec_label)
        or type(rec_key) is not str or _HEX64_RE.fullmatch(rec_key) is None
        or not hmac.compare_digest(rec_key, account_hold_key)
        or type(extra_enabled) is not bool
        or type(allow_overage) is not bool
        or type(attested_at) is not int
        or type(expires_at) is not int
    ):
        raise _billing_refusal("billing_attestation_invalid")
    _check_billing_window(
        extra_enabled=extra_enabled,
        allow_overage=allow_overage,
        attested_at=attested_at,
        expires_at=expires_at,
        now_unix=now_unix,
    )
    return BillingAttestation(
        version=ver,
        label=rec_label,
        account_hold_key=rec_key,
        extra_usage_enabled=extra_enabled,
        allow_extra_usage_overage=allow_overage,
        attested_at_unix=attested_at,
        expires_at_unix=expires_at,
    )


def verify_billing_attestation(
    profile_dir: Path,
    *,
    label: str,
    account_hold_key: str,
    sandbox_root: Path,
    now_unix: int | None = None,
    uid: int | None = None,
) -> BillingAttestation:
    """Verify host-trusted, account-bound, non-expired billing-attestation.json via dir_fd O_NOFOLLOW."""
    eff_uid = os.getuid() if uid is None else uid
    now = int(time.time()) if now_unix is None else now_unix
    if type(now) is not int:
        raise _billing_refusal("billing_attestation_invalid")
    try:
        dfd = _open_trusted_profile_dir_fd(profile_dir, sandbox_root=sandbox_root, uid=eff_uid)
    except ClaudeProfileError:
        raise _billing_refusal("billing_attestation_untrusted") from None
    try:
        try:
            raw = _read_bounded_at_dir_fd(
                dfd, _BILLING_ATTESTATION_FILE, max_bytes=_MAX_BILLING_ATTESTATION_BYTES, uid=eff_uid,
            )
        except FileNotFoundError:
            raise _billing_refusal("billing_attestation_missing") from None
        except ClaudeProfileError:
            raise _billing_refusal("billing_attestation_untrusted") from None
    finally:
        os.close(dfd)
    try:
        obj = _strict_parse_settings_json(raw.decode("utf-8", errors="strict"))
    except ValueError:
        raise _billing_refusal("billing_attestation_invalid") from None
    return _validate_billing_attestation_obj(obj, label=label, account_hold_key=account_hold_key, now_unix=now)


def _validate_billing_ttl_days(ttl_days: object) -> int:
    if isinstance(ttl_days, bool) or not isinstance(ttl_days, int) or not 1 <= ttl_days <= BILLING_ATTESTATION_MAX_TTL_DAYS:
        raise ClaudeProfileError(
            "invalid_ttl_days",
            f"Billing attestation --ttl-days must be an integer between 1 and {BILLING_ATTESTATION_MAX_TTL_DAYS}.",
        )
    return ttl_days


def _resolve_billing_ttl_days(ttl_days: int | None, *, extra_usage_enabled: bool) -> int:
    if ttl_days is not None:
        return _validate_billing_ttl_days(ttl_days)
    if extra_usage_enabled:
        return BILLING_OVERAGE_DEFAULT_TTL_DAYS
    return BILLING_ATTESTED_OFF_DEFAULT_TTL_DAYS


def _validate_billing_attestation_for_write(attestation: BillingAttestation) -> None:
    if (
        not isinstance(attestation, BillingAttestation)
        or type(attestation.version) is not int
        or attestation.version != BILLING_ATTESTATION_VERSION
        or not is_valid_instance_label(attestation.label)
        or type(attestation.account_hold_key) is not str
        or _HEX64_RE.fullmatch(attestation.account_hold_key) is None
        or type(attestation.extra_usage_enabled) is not bool
        or type(attestation.allow_extra_usage_overage) is not bool
        or type(attestation.attested_at_unix) is not int
        or type(attestation.expires_at_unix) is not int
    ):
        raise ClaudeProfileError("invalid_billing_record", "Invalid Claude billing attestation record.")
    if attestation.extra_usage_enabled != attestation.allow_extra_usage_overage:
        raise ClaudeProfileError(
            "billing_extra_usage_unapproved",
            "Paid Extra Usage requires explicit acceptance; nothing was written.",
        )
    max_exp = attestation.attested_at_unix + BILLING_ATTESTATION_MAX_TTL_DAYS * 86_400
    if attestation.expires_at_unix <= attestation.attested_at_unix or attestation.expires_at_unix > max_exp:
        raise ClaudeProfileError("invalid_billing_record", "Billing attestation TTL is out of allowed bounds.")


def _make_billing_attestation(
    *,
    label: str,
    account_hold_key: str,
    extra_usage_enabled: bool,
    allow_extra_usage_overage: bool,
    ttl_days: int | None = None,
    now_unix: int | None = None,
) -> BillingAttestation:
    if not is_valid_instance_label(label) or type(account_hold_key) is not str or _HEX64_RE.fullmatch(account_hold_key) is None:
        raise ClaudeProfileError("invalid_billing_record", "Invalid Claude label or account key.")
    eff_ttl = _resolve_billing_ttl_days(ttl_days, extra_usage_enabled=extra_usage_enabled)
    attested_at = int(time.time()) if now_unix is None else now_unix
    att = BillingAttestation(
        version=BILLING_ATTESTATION_VERSION,
        label=label,
        account_hold_key=account_hold_key,
        extra_usage_enabled=extra_usage_enabled,
        allow_extra_usage_overage=allow_extra_usage_overage,
        attested_at_unix=attested_at,
        expires_at_unix=attested_at + eff_ttl * 86_400,
    )
    _validate_billing_attestation_for_write(att)
    return att


def _default_billing_tty_prompt_fn(prompt: str) -> str:
    """Read one line from foreground controlling /dev/tty with TCIFLUSH."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        raise ClaudeProfileError("no_controlling_tty", "Claude billing attestation requires a foreground controlling terminal.") from None
    try:
        if os.tcgetpgrp(fd) != os.getpgrp():
            raise ClaudeProfileError("not_foreground_tty", "Claude billing attestation requires a foreground terminal.")
        return _read_tty_line(fd, prompt, max_bytes=64)
    finally:
        os.close(fd)


def prompt_billing_attestation(
    *,
    label: str,
    account_hold_key: str,
    prompt_fn: Callable[[str], str] | None = None,
    ttl_days: int | None = None,
    now_unix: int | None = None,
) -> BillingAttestation:
    """Prompt the operator on /dev/tty (or injected prompt_fn) and return BillingAttestation without disk writes."""
    if not is_valid_instance_label(label) or type(account_hold_key) is not str or _HEX64_RE.fullmatch(account_hold_key) is None:
        raise ClaudeProfileError("invalid_billing_record", "Invalid Claude label or account key.")
    if ttl_days is not None:
        _validate_billing_ttl_days(ttl_days)
    asker = _default_billing_tty_prompt_fn if prompt_fn is None else prompt_fn
    intro = (
        "oc-sandbox cannot query Anthropic's Extra Usage billing toggle directly.\n"
        f"Is Extra Usage (paid billing beyond your subscription) turned OFF in your Anthropic account settings "
        f"(claude.ai/settings/usage) for '{label}'? [y/N]: "
    )
    ans = asker(intro).strip().lower()
    if ans in ("y", "yes"):
        return _make_billing_attestation(
            label=label,
            account_hold_key=account_hold_key,
            extra_usage_enabled=False,
            allow_extra_usage_overage=False,
            ttl_days=ttl_days,
            now_unix=now_unix,
        )
    if ans in ("n", "no"):
        warn = (
            "WARNING: With Extra Usage enabled, usage beyond your subscription may incur pay-as-you-go charges.\n"
            f"Type exactly '{BILLING_OVERAGE_ACCEPTANCE_PHRASE}' to accept paid overage for '{label}': "
        )
        if asker(warn).strip() == BILLING_OVERAGE_ACCEPTANCE_PHRASE:
            return _make_billing_attestation(
                label=label,
                account_hold_key=account_hold_key,
                extra_usage_enabled=True,
                allow_extra_usage_overage=True,
                ttl_days=ttl_days,
                now_unix=now_unix,
            )
    raise ClaudeProfileError("billing_attestation_declined", "Billing attestation declined; nothing was written.")


def write_billing_attestation(
    label_dir: Path,
    attestation: BillingAttestation,
    *,
    sandbox_root: Path,
    uid: int | None = None,
) -> Path:
    """Atomically write 0600 billing-attestation.json under a trusted dir_fd outside sandbox_root."""
    _validate_billing_attestation_for_write(attestation)
    eff_uid = os.getuid() if uid is None else uid
    payload: dict[str, object] = {
        "version": attestation.version,
        "label": attestation.label,
        "account_hold_key": attestation.account_hold_key,
        "extra_usage_enabled": attestation.extra_usage_enabled,
        "allow_extra_usage_overage": attestation.allow_extra_usage_overage,
        "attested_at_unix": attestation.attested_at_unix,
        "expires_at_unix": attestation.expires_at_unix,
    }
    dfd = _open_trusted_profile_dir_fd(label_dir, sandbox_root=sandbox_root, uid=eff_uid)
    try:
        _atomic_write_json_at_dir_fd(dfd, _BILLING_ATTESTATION_FILE, payload)
    finally:
        os.close(dfd)
    return label_dir / _BILLING_ATTESTATION_FILE


def _wait_for_registration_lock(fd: int, out) -> None:
    deadline = None
    while deadline is None or time.clock_gettime(time.CLOCK_BOOTTIME) < deadline:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if deadline is None:
                deadline = time.clock_gettime(time.CLOCK_BOOTTIME) + _REG_LOCK_WAIT_S
                wait_end = datetime.fromtimestamp(time.time() + _REG_LOCK_WAIT_S).astimezone()
                holder = "Another Claude command"
                with suppress(OSError):
                    raw = os.pread(fd, _REG_LOCK_METADATA_CAP + 1, 0)
                    holder = _REG_LOCK_COMMANDS.get(raw, holder)
                print(
                    f"{holder} is still running for a Claude account. "
                    f"Waiting for it until {wait_end:%H:%M:%S} {_ascii_local_tz(wait_end)} at most.",
                    file=out, flush=True,
                )
        remaining = deadline - time.clock_gettime(time.CLOCK_BOOTTIME)
        time.sleep(max(0.0, min(_REG_LOCK_POLL_S, remaining)))
    raise ClaudeProfileError(
        "registration_lock_busy", "Another Claude command is still running. Try again when it has finished.",
    )


def _annotate_registration_lock(fd: int, metadata: bytes) -> None:
    try:
        os.ftruncate(fd, 0)
        if os.pwrite(fd, metadata, 0) == len(metadata):
            return
    except OSError:
        pass
    with suppress(OSError):
        os.ftruncate(fd, 0)


@contextmanager
def _registration_lock(profiles_root: Path, *, uid: int, command: str, out):
    metadata = f"{command}\n".encode("ascii")
    if metadata not in _REG_LOCK_COMMANDS:
        raise ValueError("Unknown Claude registration command.")
    lock_path = profiles_root / _REG_LOCK
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    except OSError:
        raise ClaudeProfileError("untrusted_lock", _REG_LOCK_REMEDIATION) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ClaudeProfileError("untrusted_lock", _REG_LOCK_REMEDIATION)
        _wait_for_registration_lock(fd, out)
        try:
            _annotate_registration_lock(fd, metadata)
            yield
        finally:
            with suppress(OSError):
                os.ftruncate(fd, 0)
    finally:
        # Closing the descriptor releases the flock after clearing the advisory metadata.
        os.close(fd)


def _copy_reg_file_bounded(src_dfd: int, dst_dfd: int, name: str, *, mode: int, tree_bytes: list[int]) -> None:
    sfd = os.open(name, _OPEN_RO, dir_fd=src_dfd)
    try:
        sinfo = os.fstat(sfd)
        if not stat.S_ISREG(sinfo.st_mode):
            raise ClaudeProfileError("install_file_invalid", f"Install file '{name}' is not a regular file.")
        if sinfo.st_size > _MAX_FILE_BYTES:
            raise ClaudeProfileError(
                "install_file_too_large",
                f"Install file '{name}' is {sinfo.st_size} bytes, exceeding the {_MAX_FILE_BYTES} byte (1 GiB) limit.",
            )
        if tree_bytes[0] + sinfo.st_size > _MAX_TREE_BYTES:
            raise ClaudeProfileError(
                "install_tree_too_large",
                f"Install tree size {tree_bytes[0] + sinfo.st_size} bytes exceeds the {_MAX_TREE_BYTES} byte (1 GiB) limit.",
            )
        target_mode = 0o500 if (stat.S_IMODE(mode) & 0o100) else 0o400
        dfd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dst_dfd)
        try:
            copied = 0
            while True:
                chunk = os.read(sfd, 1024 * 1024)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > _MAX_FILE_BYTES:
                    raise ClaudeProfileError(
                        "install_file_too_large",
                        f"Install file '{name}' exceeded {_MAX_FILE_BYTES} bytes ({copied} bytes read; 1 GiB limit).",
                    )
                if tree_bytes[0] + copied > _MAX_TREE_BYTES:
                    raise ClaudeProfileError(
                        "install_tree_too_large",
                        f"Install tree exceeded {_MAX_TREE_BYTES} bytes ({tree_bytes[0] + copied} bytes read; 1 GiB limit).",
                    )
                view = memoryview(chunk)
                while view:
                    written = os.write(dfd, view)
                    view = view[written:]
            os.fchmod(dfd, target_mode)
            tree_bytes[0] += copied
        finally:
            os.close(dfd)
    finally:
        os.close(sfd)


def _copy_symlink_checked(src_dfd: int, dst_dfd: int, name: str, *, src_root_real: Path, rel: str) -> None:
    target = os.readlink(name, dir_fd=src_dfd)
    if os.path.isabs(target):
        raise ClaudeProfileError("install_symlink_escape", f"Absolute symlink '{rel}' refused.")
    resolved = (src_root_real / rel).parent.joinpath(target).resolve()
    if resolved != src_root_real and src_root_real not in resolved.parents:
        raise ClaudeProfileError("install_symlink_escape", f"Escaping symlink '{rel}' refused.")
    os.symlink(target, name, dir_fd=dst_dfd)


def _copy_subdir_recursive(
    src_dfd: int, dst_dfd: int, name: str, *, src_root_real: Path, rel: str,
    file_count: list[int], tree_bytes: list[int], depth: int,
) -> None:
    os.mkdir(name, 0o700, dir_fd=dst_dfd)
    sub_src = os.open(name, _OPEN_DIR, dir_fd=src_dfd)
    sub_dst = os.open(name, _OPEN_DIR, dir_fd=dst_dfd)
    try:
        _copy_tree_recursive(
            sub_src, sub_dst, src_root_real=src_root_real, rel_prefix=rel,
            file_count=file_count, tree_bytes=tree_bytes, depth=depth + 1,
        )
        os.fchmod(sub_dst, 0o500)
    finally:
        os.close(sub_dst)
        os.close(sub_src)


def _copy_tree_recursive(
    src_dfd: int, dst_dfd: int, *, src_root_real: Path, rel_prefix: str,
    file_count: list[int], tree_bytes: list[int], depth: int = 0,
) -> None:
    if depth > _MAX_TREE_DEPTH:
        raise ClaudeProfileError("install_tree_too_deep", "Install root exceeds maximum directory depth.")
    for name in sorted(os.listdir(src_dfd)):
        rel = f"{rel_prefix}/{name}" if rel_prefix else name
        info = os.lstat(name, dir_fd=src_dfd)
        file_count[0] += 1
        if file_count[0] > _MAX_TREE_FILES:
            raise ClaudeProfileError("install_tree_too_many_files", "Install root exceeds maximum entry count.")
        if stat.S_ISDIR(info.st_mode):
            _copy_subdir_recursive(
                src_dfd, dst_dfd, name, src_root_real=src_root_real, rel=rel,
                file_count=file_count, tree_bytes=tree_bytes, depth=depth,
            )
        elif stat.S_ISREG(info.st_mode):
            _copy_reg_file_bounded(src_dfd, dst_dfd, name, mode=info.st_mode, tree_bytes=tree_bytes)
        elif stat.S_ISLNK(info.st_mode):
            _copy_symlink_checked(src_dfd, dst_dfd, name, src_root_real=src_root_real, rel=rel)
        else:
            raise ClaudeProfileError("install_special_file", f"Special file '{rel}' refused in install root.")


def copy_install_root_immutable(install_root: Path, dest_bin_dir: Path, *, sandbox_root: Path, uid: int) -> str:
    """Copy --install-root into RO bin-<16hex> with file/byte caps and escaping-symlink refusal; return tree SHA-256."""
    checked_src = _verify_trusted_ancestor_walk(install_root, sandbox_root=sandbox_root, uid=uid)
    src_real = checked_src.resolve(strict=True)
    resolved_sbox = _normalize_var_home(sandbox_root.resolve()) if sandbox_root.exists() else _normalize_var_home(sandbox_root)
    if _is_under(src_real, resolved_sbox):
        raise ClaudeProfileError("path_inside_sandbox", "Refusing install root resolving inside the agent-writable sandbox.")
    src_info = src_real.lstat()
    if not stat.S_ISDIR(src_info.st_mode):
        raise ClaudeProfileError("invalid_install_root", "Install root must be a directory.")
    dest_bin_dir.mkdir(mode=0o700)
    src_dfd = os.open(src_real, _OPEN_DIR)
    dst_dfd = os.open(dest_bin_dir, _OPEN_DIR)
    try:
        _copy_tree_recursive(src_dfd, dst_dfd, src_root_real=src_real, rel_prefix="", file_count=[0], tree_bytes=[0])
        os.fchmod(dst_dfd, 0o500)
    finally:
        os.close(dst_dfd)
        os.close(src_dfd)
    return compute_tree_digest(dest_bin_dir)


def _unlink_tree_fd_relative(parent_dfd: int, name: str) -> None:
    """Safely remove a private directory tree (including 0500 read-only bin copies) via fd-relative O_NOFOLLOW."""
    try:
        info = os.lstat(name, dir_fd=parent_dfd)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode):
        os.unlink(name, dir_fd=parent_dfd)
        return
    with suppress(OSError):
        os.chmod(name, 0o700, dir_fd=parent_dfd)
    dfd = os.open(name, _OPEN_DIR, dir_fd=parent_dfd)
    try:
        with suppress(OSError):
            os.fchmod(dfd, 0o700)
        for child in sorted(os.listdir(dfd)):
            cinfo = os.lstat(child, dir_fd=dfd)
            if stat.S_ISDIR(cinfo.st_mode):
                _unlink_tree_fd_relative(dfd, child)
            else:
                os.unlink(child, dir_fd=dfd)
    finally:
        os.close(dfd)
    os.rmdir(name, dir_fd=parent_dfd)


def _load_history(state_root: Path, *, uid: int) -> dict[str, dict[str, str]]:
    hpath = state_root / _HISTORY_FILE
    try:
        raw = _read_bounded_file(hpath, max_bytes=_MAX_HISTORY_BYTES, uid=uid)
    except FileNotFoundError:
        return {}
    except (OSError, ClaudeProfileError):
        raise ClaudeProfileError(
            "history_damaged", "Claude account history is unreadable or damaged; refusing to connect.",
        ) from None
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise ClaudeProfileError(
            "history_damaged", "Claude account history JSON is damaged; refusing to connect.",
        ) from None
    if type(data) is not dict:
        raise ClaudeProfileError(
            "history_damaged", "Claude account history must be a JSON object; refusing to connect.",
        )
    out: dict[str, dict[str, str]] = {}
    for lbl, entry in data.items():
        if not (
            is_valid_instance_label(lbl)
            and type(entry) is dict
            and _HEX64_RE.fullmatch(str(entry.get("account_hold_key", "")))
            and entry.get("identity_mode") in (IDENTITY_MODE_CANONICAL, IDENTITY_MODE_SHARED)
        ):
            raise ClaudeProfileError(
                "history_damaged", "Claude account history contains an invalid entry; refusing to connect.",
            )
        out[lbl] = {
            "account_hold_key": str(entry["account_hold_key"]),
            "identity_mode": str(entry["identity_mode"]),
        }
    return out


def _save_history(state_root: Path, history: Mapping[str, Mapping[str, str]]) -> None:
    _atomic_write_json(state_root, _HISTORY_FILE, dict(history))


_PRESERVED_CARRY_REASONS: frozenset[str] = frozenset({
    "overage_hold",
    "telemetry_missing_hold",
    "post_run_state_anomaly",
    "previous_run_not_finished",
})


def _hold_amounts(source: AccountHoldInspection | None = None) -> dict:
    # Historical evidence is independent of today's dispatch permissions.
    record = source.record if source else None
    if record is not None:
        return {
            "model": record.model, "worst_case_input": record.worst_case_input,
            "worst_case_output": record.worst_case_output, "worst_case_units": record.worst_case_units,
            "observed_input": record.observed_input, "observed_output": record.observed_output,
            "consecutive_missing_usage": record.consecutive_missing_usage, "finding_kind": record.finding_kind,
        }
    if source and source.dead_pending:
        entry = min(source.dead_pending, key=lambda e: (e.created_at_unix, e.operation_id))
        model, w_in, w_out, units = entry.model, entry.worst_case_input, entry.worst_case_output, entry.worst_case_units
    else:
        model = "claude-sonnet-4-6"
        w_in, w_out = claude_reservation_limits(model)
        units = w_in + w_out
    return {
        "model": model, "worst_case_input": w_in, "worst_case_output": w_out, "worst_case_units": units,
        "observed_input": None, "observed_output": None, "consecutive_missing_usage": 0,
    }


def _latch_previous_run_hold(hold_store: OrdinaryHoldStore, account_key: str) -> bool:
    """Persist a durable previous_run_not_finished hold; return True iff safely on disk."""
    op_id = secrets.token_hex(16)
    rec = OrdinaryHoldRecord(
        provider="claude",
        account_key=account_key,
        reason="previous_run_not_finished",
        created_at_unix=int(time.time()),
        launch_id=secrets.token_hex(16),
        slot_live_id=secrets.token_hex(16),
        operation_id=op_id,
        **_hold_amounts(),
    )
    try:
        hold_store.settle_pending_send(
            account_key,
            operation_id=op_id,
            settlement_outcome="previous_run_not_finished",
            hold_on_ambiguity=True,
            hold_record=rec,
        )
        return True
    except (OSError, OrdinaryHoldError):
        return False


def open_rolling_ledger(
    rolling_root: Path, account_key: str, *, sandbox_root: Path, existing_only: bool = False, **caps: int,
) -> DurableRollingLedger | None:
    """Open the usage ledger of an account; with `existing_only`, return None instead of creating one."""
    account_dir = rolling_root / account_key
    uid = os.getuid()
    root = rolling_root.parent
    fd = _open_state_dir(account_dir, state_root=root, sandbox_root=sandbox_root, uid=uid, create=not existing_only)
    return None if fd is None else DurableRollingLedger(account_dir, dir_fd=_require_private_fd(fd, account_dir, uid=uid), **caps)


def _carry_over_hold_and_rolling(
    *,
    hold_store: OrdinaryHoldStore,
    rolling_root: Path,
    sandbox_root: Path,
    source_key: str,
    dest_key: str,
) -> None:
    """Preserve active durable holds and unexpired 5h/7d rolling usage across shared <-> canonical key transitions."""
    if source_key == dest_key:
        return
    src_insp = hold_store.inspect_account(source_key)
    if src_insp.held:
        dest_insp = hold_store.inspect_account(dest_key)
        if not dest_insp.held:
            op_id = secrets.token_hex(16)
            carried_reason = src_insp.reason if src_insp.reason in _PRESERVED_CARRY_REASONS else "ambiguous_send_hold"
            outcome = carried_reason if carried_reason in _PRESERVED_CARRY_REASONS else "uncertain_charged"
            rec = OrdinaryHoldRecord(
                provider="claude",
                account_key=dest_key,
                reason=carried_reason,
                created_at_unix=int(time.time()),
                launch_id=secrets.token_hex(16),
                slot_live_id=secrets.token_hex(16),
                operation_id=op_id,
                **_hold_amounts(src_insp),
            )
            hold_store.settle_pending_send(
                dest_key,
                operation_id=op_id,
                settlement_outcome=outcome,
                hold_on_ambiguity=True,
                hold_record=rec,
            )
    src_ledger = open_rolling_ledger(rolling_root, source_key, sandbox_root=sandbox_root, existing_only=True)
    if src_ledger is not None:
        open_rolling_ledger(rolling_root, dest_key, sandbox_root=sandbox_root).merge_from(src_ledger)


def _open_holds_base_fd(holds_root: Path) -> int | None:
    base = holds_root / "ordinary-holds"
    try:
        fd = os.open(base, _OPEN_DIR)
    except FileNotFoundError:
        return None
    except OSError:
        raise ClaudeProfileError("untrusted_hold_dir", "Claude holds directory is untrusted or unreadable.") from None
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or (info.st_mode & 0o077):
        os.close(fd)
        raise ClaudeProfileError("untrusted_hold_dir", "Claude holds directory failed ownership/mode checks.")
    return fd


def _dir_has_live_slot(dfd: int) -> bool:
    try:
        for _name, slot_id in ordinary_holds._list_live_locks(dfd):
            if ordinary_holds._probe_live_lock_is_alive(dfd, slot_id):
                return True
    except OrdinaryHoldError as exc:
        raise ClaudeProfileError("untrusted_hold_store", str(exc)) from None
    return False


def _has_any_live_claude_slot(holds_root: Path) -> bool:
    base_fd = _open_holds_base_fd(holds_root)
    if base_fd is None:
        return False
    try:
        for entry in sorted(os.listdir(base_fd)):
            info = os.lstat(entry, dir_fd=base_fd)
            if stat.S_ISLNK(info.st_mode):
                raise ClaudeProfileError("untrusted_hold_dir", f"Refusing symlink '{entry}' in Claude holds store.")
            if not stat.S_ISDIR(info.st_mode):
                continue
            dfd = os.open(entry, _OPEN_DIR, dir_fd=base_fd)
            try:
                if _dir_has_live_slot(dfd):
                    return True
            finally:
                os.close(dfd)
    finally:
        os.close(base_fd)
    return False


def _has_live_slot_for_account(holds_root: Path, account_key: str) -> bool:
    base_fd = _open_holds_base_fd(holds_root)
    if base_fd is None:
        return False
    try:
        try:
            dfd = os.open(account_key, _OPEN_DIR, dir_fd=base_fd)
        except FileNotFoundError:
            return False
        except OSError:
            raise ClaudeProfileError("untrusted_hold_dir", "Claude account hold directory is untrusted.") from None
        try:
            return _dir_has_live_slot(dfd)
        finally:
            os.close(dfd)
    finally:
        os.close(base_fd)


def _approved_subset(names: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    reported = set(names)
    return tuple(name for name in APPROVED_CLAUDE_MODELS if name in reported)


def _stored_models(raw: object, state: object) -> tuple[str, ...]:
    if (
        not isinstance(raw, list) or type(raw) is not list or not 1 <= len(raw) <= 64
        or not all(is_valid_model_slug(m) for m in raw) or len(set(raw)) != len(raw)
    ):
        return ()
    models = _approved_subset(raw)
    if state != _STATE_READY and len(models) != len(raw):
        return ()
    return models


def _damaged_record(label: str, label_dir: Path, reason: str | ClaudeProfileError) -> LoadedProfileRecord:
    code = getattr(reason, "code", "")
    return LoadedProfileRecord(
        label=label, state="damaged", account_hold_key="", identity_mode="",
        install_root=label_dir, config_dir=label_dir,
        binary_pin=None,
        observed_claude_version="", models=(), damaged_reason=str(reason),
        repairable=code == _OPEN_TO_OTHERS, foreign_owner=code == _OTHER_OWNER,
    )


def _parse_profile_record(label: str, label_dir: Path, *, uid: int, at: Path | None = None) -> LoadedProfileRecord:
    """Read the record of an account. `at` reaches its folder through an open handle; the record keeps `label_dir`."""
    try:
        fd = _open_account_dir(label_dir if at is None else at, label_dir, uid=uid)
    except ClaudeProfileError as exc:
        return _damaged_record(label, label_dir, exc)
    try:
        return _parse_opened_profile(label, label_dir, _fd_path(fd), uid=uid)
    finally:
        os.close(fd)


def _parse_opened_profile(label: str, label_dir: Path, at: Path, *, uid: int) -> LoadedProfileRecord:
    try:
        raw = _read_bounded_file(at / _PROFILE_FILE, max_bytes=_MAX_PROFILE_BYTES, uid=uid)
        obj = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, ClaudeProfileError) as exc:
        return _damaged_record(label, label_dir, f"profile unreadable ({getattr(exc, 'strerror', None) or exc})")
    if type(obj) is not dict:
        return _damaged_record(label, label_dir, "profile JSON must be an object")
    state = obj.get("state")
    ak = obj.get("account_hold_key")
    id_mode = obj.get("identity_mode")
    cfg_name = obj.get("cfg_dir")
    bin_name = obj.get("bin_dir")
    tree_sha = obj.get("tree_sha256")
    entry_rel = obj.get("entrypoint_relpath")
    cver = obj.get("claude_version")
    models_raw = obj.get("models")
    models = _stored_models(models_raw, state)
    flags_raw = obj.get("feature_flag_state", {})
    flags_ok = (
        type(flags_raw) is dict
        and all(type(k) is str and type(v) in (str, bool, int) for k, v in flags_raw.items())
    )
    if (
        state not in (_STATE_ENROLLING, _STATE_READY, _STATE_DISCONNECTING)
        or type(ak) is not str or _HEX64_RE.fullmatch(ak) is None
        or id_mode not in (IDENTITY_MODE_CANONICAL, IDENTITY_MODE_SHARED)
        or type(cfg_name) is not str or not cfg_name.startswith("cfg-") or _HEX16_RE.fullmatch(cfg_name[4:]) is None
        or type(bin_name) is not str or not bin_name.startswith("bin-") or _HEX16_RE.fullmatch(bin_name[4:]) is None
        or type(tree_sha) is not str or _HEX64_RE.fullmatch(tree_sha) is None
        or type(entry_rel) is not str or not entry_rel or entry_rel.startswith("/") or ".." in entry_rel.split("/")
        or type(cver) is not str or _VERSION_RE.fullmatch(cver) is None
        or not models
        or not flags_ok
    ):
        return _damaged_record(label, label_dir, "profile schema invalid")
    try:
        for name in (cfg_name, bin_name):
            if os.path.lexists(at / name):
                os.close(_open_account_dir(at / name, label_dir / name, uid=uid))
    except ClaudeProfileError as exc:
        return _damaged_record(label, label_dir, exc)
    pin = ClaudeBinaryPin(
        sdk_version=PINNED_SDK_VERSION,
        claude_version=cver,
        tree_sha256=tree_sha,
        entrypoint_relpath=entry_rel,
        feature_flag_state=dict(flags_raw),
    )
    return LoadedProfileRecord(
        label=label, state=state, account_hold_key=ak, identity_mode=id_mode,
        install_root=label_dir / bin_name, config_dir=label_dir / cfg_name,
        binary_pin=pin, observed_claude_version=cver, models=models,
        ignored_unlisted_models=len(models) != len(models_raw),
    )


def _scan_profile_records(profiles_root: Path, *, uid: int, at: Path | None = None) -> list[LoadedProfileRecord]:
    at = profiles_root if at is None else at
    if not at.is_dir():
        return []
    records: list[LoadedProfileRecord] = []
    for entry in sorted(at.iterdir()):
        label_dir = profiles_root / entry.name
        if entry.name == _REG_LOCK:
            continue
        if not is_valid_instance_label(entry.name) or not entry.is_dir() or entry.is_symlink():
            records.append(_damaged_record(entry.name, label_dir, "invalid profile directory entry"))
            continue
        records.append(_parse_profile_record(entry.name, label_dir, uid=uid, at=entry))
    return records


def _default_attended_prompt(prompt: str) -> bool:
    """Foreground controlling-TTY confirmation matching attended workstation recovery semantics."""
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except OSError:
        raise ClaudeProfileError("no_controlling_tty", "Claude recover-hold requires a foreground controlling terminal.") from None
    try:
        if os.tcgetpgrp(fd) != os.getpgrp():
            raise ClaudeProfileError("not_foreground_tty", "Claude recover-hold requires a foreground terminal.")
        termios.tcflush(fd, termios.TCIFLUSH)
        os.write(fd, prompt.encode("ascii"))
        buf = bytearray()
        while len(buf) < 8:
            ch = os.read(fd, 1)
            if not ch or ch in (b"\n", b"\r"):
                break
            buf.extend(ch)
        return bytes(buf).strip().lower() in (b"y", b"yes")
    finally:
        os.close(fd)


def _read_tty_line(fd: int, prompt: str, *, max_bytes: int = 64) -> str:
    termios.tcflush(fd, termios.TCIFLUSH)
    os.write(fd, prompt.encode("ascii"))
    buf = bytearray()
    while len(buf) < max_bytes:
        ch = os.read(fd, 1)
        if not ch or ch in (b"\n", b"\r"):
            break
        buf.extend(ch)
    return bytes(buf).decode("ascii", errors="ignore").strip()


@dataclass(frozen=True, slots=True, repr=False)
class _ConnectStorageContext:
    """Verified profile/state directories, hold store, and scope keys for one connect attempt."""

    profiles_dir: Path
    state_dir: Path
    rolling_dir: Path
    install_root: Path
    hold_store: OrdinaryHoldStore
    scope_key: bytes
    shared_key: str
    uid: int


@dataclass(frozen=True, slots=True, repr=False)
class _ConnectStagingTarget:
    """Target label, staged directories, prior record, and history state for one connect commit."""

    label: str
    label_dir: Path
    cfg_name: str
    bin_name: str
    existing: LoadedProfileRecord | None
    history: dict[str, dict[str, str]]
    history_written_flag: list[bool]
    billing_written_flag: list[bool]


class ClaudeProfileManager:
    """Manages host-trusted Claude T2c workstation profiles, holds, and rolling ledgers."""

    def __init__(
        self,
        *,
        home_dir: Path | None = None,
        config_root: Path | None = None,
        sandbox_root: Path | None = None,
        state_root: Path | None = None,
        allow_closed_live_route_for_testing: bool = False,
    ) -> None:
        self._home = _default_home() if home_dir is None else Path(home_dir)
        self._config_root = (self._home / ".config" / "oc-sandbox") if config_root is None else Path(config_root)
        self._sandbox_root = (self._home / "opencode-sandbox") if sandbox_root is None else Path(sandbox_root)
        self._state_root = (
            (self._home / ".local" / "state" / "oc-sandbox" / "claude") if state_root is None else Path(state_root)
        )
        self._allow_closed_live_route_for_testing = allow_closed_live_route_for_testing is True

    @property
    def state_root(self) -> Path:
        return self._state_root

    @property
    def sandbox_root(self) -> Path:
        return self._sandbox_root

    @property
    def profiles_root(self) -> Path:
        return self._state_root / "profiles"

    @property
    def locks_root(self) -> Path:
        return self._state_root / "locks"

    def _ensure_dir(self, path: Path) -> Path:
        return _ensure_private_dir(path, state_root=self._state_root, sandbox_root=self._sandbox_root, uid=os.getuid())

    @contextmanager
    def _state_dir(self, path: Path, *, create: bool = False) -> Iterator[Path | None]:
        """Yield a folder of the state as a path through its open handle, or None if it is missing."""
        roots = {"state_root": self._state_root, "sandbox_root": self._sandbox_root}
        fd = _open_state_dir(path, uid=os.getuid(), create=create, **roots)
        if fd is None:
            yield None
            return
        try:
            yield _fd_path(fd)
        finally:
            os.close(fd)

    def _has_profiles(self) -> bool:
        with self._state_dir(self.profiles_root) as profiles:
            return profiles is not None

    def _live_slot_active(self, account_key: str | None = None) -> bool:
        """Return whether a live slot exists for the account, or for any account without a key."""
        with self._state_dir(self.holds_root) as holds:
            if holds is None:
                return False
            return _has_any_live_claude_slot(holds) if account_key is None else _has_live_slot_for_account(holds, account_key)

    @contextmanager
    def _hold_profile_lock(self, label: str, *, action: str, uid: int) -> Iterator[Path]:
        locks_dir = self._ensure_dir(self.locks_root)
        lock_name = profile_refresh_lock_filename(label)
        try:
            cm = shared_config_refresh_lock(locks_dir, lock_filename=lock_name, timeout_s=0.0)
            lock_path = cm.__enter__()
        except T2cRefusal as ref:
            if ref.code == "claude_profile_busy":
                raise ClaudeProfileError(
                    "refresh_lock_busy",
                    f"Cannot {action} '{label}' while a Claude session or refresh is active.",
                ) from None
            raise ClaudeProfileError(
                "untrusted_refresh_lock",
                "Claude profile lock failed ownership/mode checks.",
            ) from None
        try:
            yield lock_path
        finally:
            cm.__exit__(None, None, None)

    def _check_trusted_marker_present(self, label: str, *, uid: int) -> bool:
        try:
            return check_profile_run_open_marker(self.locks_root, label, uid=uid)
        except T2cRefusal:
            raise ClaudeProfileError(
                "untrusted_run_marker",
                f"Unfinished-run marker for '{label}' failed custody checks; inspect host locks directory.",
            ) from None

    def _check_run_open_marker_for_profile(
        self,
        label: str,
        rec: LoadedProfileRecord | None,
        *,
        action: str,
        hold_store: OrdinaryHoldStore,
        uid: int,
    ) -> bool:
        """Check <label>.run-open under profile lock; latch hold & refuse ready profiles, allow disconnect escape on damaged."""
        if not self._check_trusted_marker_present(label, uid=uid):
            return False
        if rec is not None and rec.state == _STATE_READY and rec.account_hold_key:
            if _latch_previous_run_hold(hold_store, rec.account_hold_key):
                raise ClaudeProfileError(
                    "previous_run_not_finished",
                    f"Previous run for '{label}' did not finish cleanly; run `oc-sandbox claude recover-hold {label}`.",
                )
            raise ClaudeProfileError(
                "hold_storage_unavailable",
                f"Previous run for '{label}' did not finish cleanly and host hold storage is not writable; marker remains in place.",
            )
        if action == "disconnect":
            return True
        if rec is None:
            raise ClaudeProfileError(
                "previous_run_not_finished",
                f"Previous run for '{label}' did not finish cleanly; run `oc-sandbox claude disconnect {label}` before reconnecting.",
            )
        raise ClaudeProfileError(
            "previous_run_not_finished",
            f"Profile '{label}' is damaged with an unfinished-run marker; run `oc-sandbox claude disconnect {label}` before reconnecting.",
        )

    @property
    def holds_root(self) -> Path:
        return self._state_root / "holds"

    @property
    def rolling_root(self) -> Path:
        return self._state_root / "rolling"

    def _make_hold_store(self) -> OrdinaryHoldStore:
        holds_dir = self._ensure_dir(self.holds_root)
        return OrdinaryHoldStore(holds_dir, "claude", require_scope_key=True, sandbox_root=self._sandbox_root)

    def load_records(self) -> list[LoadedProfileRecord]:
        with self._state_dir(self.profiles_root) as profiles:
            return [] if profiles is None else _scan_profile_records(self.profiles_root, uid=os.getuid(), at=profiles)

    @staticmethod
    def _resolve_connect_identity(
        *,
        label: str,
        auth_res: AuthStatusResult,
        scope_key: bytes,
        shared_key: str,
        existing: LoadedProfileRecord | None,
        prev_hist: Mapping[str, str] | None,
    ) -> tuple[str, str]:
        if auth_res.canonical_account_id:
            identity_mode = IDENTITY_MODE_CANONICAL
            account_key = derive_keyed_account_key(
                "claude", scope_key, f"uuid:{auth_res.canonical_account_id}".encode("utf-8"),
            )
        else:
            identity_mode = IDENTITY_MODE_SHARED
            account_key = shared_key
        bound_canonical: str | None = None
        if existing is not None:
            if existing.identity_mode == IDENTITY_MODE_CANONICAL and existing.account_hold_key:
                bound_canonical = existing.account_hold_key
            elif existing.state != _STATE_READY and prev_hist is not None and prev_hist["identity_mode"] == IDENTITY_MODE_CANONICAL:
                bound_canonical = prev_hist["account_hold_key"]
        if bound_canonical is not None and (identity_mode != IDENTITY_MODE_CANONICAL or bound_canonical != account_key):
            raise ClaudeProfileError(
                "different_account_reconnect_refused",
                f"Label '{label}' is already bound to a different Claude account; run `oc-sandbox claude disconnect {label}` first.",
            )
        return identity_mode, account_key

    @staticmethod
    def _carry_over_prior_keys(
        *,
        hold_store: OrdinaryHoldStore,
        rolling_dir: Path,
        sandbox_root: Path,
        shared_key: str,
        all_records: list[LoadedProfileRecord],
        history: Mapping[str, Mapping[str, str]],
        account_key: str,
        identity_mode: str,
    ) -> None:
        if identity_mode == IDENTITY_MODE_CANONICAL:
            sources: list[str] = [shared_key]
        else:
            sources = [r.account_hold_key for r in all_records if r.account_hold_key]
            sources.extend(entry["account_hold_key"] for entry in history.values())
        for src_key in dict.fromkeys(sources):
            if src_key != account_key:
                _carry_over_hold_and_rolling(
                    hold_store=hold_store,
                    rolling_root=rolling_dir,
                    sandbox_root=sandbox_root,
                    source_key=src_key,
                    dest_key=account_key,
                )

    @staticmethod
    def _sweep_orphan_entries(label_dir: Path, *, keep_cfg: str | None, keep_bin: str | None) -> None:
        ldfd = os.open(label_dir, _OPEN_DIR)
        try:
            with suppress(FileNotFoundError):
                os.unlink(_ENROLLING_FILE, dir_fd=ldfd)
            for name in sorted(os.listdir(ldfd)):
                if (name.startswith("cfg-") and name != keep_cfg) or (name.startswith("bin-") and name != keep_bin):
                    _unlink_tree_fd_relative(ldfd, name)
        finally:
            os.close(ldfd)

    @staticmethod
    def _rollback_billing_at_dir_fd(
        ldfd: int,
        *,
        had_existing: bool,
        billing_written: bool,
        prior_billing_obj: Mapping[str, object] | None,
    ) -> None:
        if not had_existing:
            with suppress(FileNotFoundError):
                os.unlink(_BILLING_ATTESTATION_FILE, dir_fd=ldfd)
            return
        if not billing_written:
            return
        if prior_billing_obj is not None:
            try:
                _atomic_write_json_at_dir_fd(ldfd, _BILLING_ATTESTATION_FILE, prior_billing_obj)
                return
            except OSError:
                pass
        with suppress(FileNotFoundError):
            os.unlink(_BILLING_ATTESTATION_FILE, dir_fd=ldfd)

    @staticmethod
    def _rollback_failed_enrollment(
        label_dir: Path, cfg_name: str, bin_name: str, *, had_existing: bool,
        billing_written: bool = False,
        prior_billing_obj: Mapping[str, object] | None = None,
    ) -> None:
        ldfd = os.open(label_dir, _OPEN_DIR)
        try:
            _unlink_tree_fd_relative(ldfd, cfg_name)
            _unlink_tree_fd_relative(ldfd, bin_name)
            with suppress(FileNotFoundError):
                os.unlink(_ENROLLING_FILE, dir_fd=ldfd)
            ClaudeProfileManager._rollback_billing_at_dir_fd(
                ldfd,
                had_existing=had_existing,
                billing_written=billing_written,
                prior_billing_obj=prior_billing_obj,
            )
            if not had_existing:
                with suppress(FileNotFoundError):
                    os.unlink(_SIGNED_OUT_FILE, dir_fd=ldfd)
                with suppress(FileNotFoundError):
                    os.unlink(_PROFILE_FILE, dir_fd=ldfd)
        finally:
            os.close(ldfd)
        if not had_existing:
            with suppress(OSError):
                label_dir.rmdir()

    @staticmethod
    def _verify_auth_and_models(bin_dir: Path, tree_sha: str, auth_res: AuthStatusResult) -> tuple[str, ...]:
        pin = ClaudeBinaryPin(
            sdk_version=PINNED_SDK_VERSION,
            claude_version=auth_res.claude_version,
            tree_sha256=tree_sha,
            entrypoint_relpath=auth_res.entrypoint_relpath,
        )
        try:
            verify_pinned_installation(
                bin_dir, pin,
                observed_sdk_version=PINNED_SDK_VERSION,
                observed_claude_version=auth_res.claude_version,
            )
        except T2cRefusal as ref:
            raise ClaudeProfileError(ref.code, f"Copied Claude binary pin failed verification ({ref.code}).") from None
        if type(auth_res.models) not in (list, tuple) or not all(type(m) is str for m in auth_res.models):
            raise ClaudeProfileError("invalid_models", "Invalid Claude model list.")
        models = _approved_subset(auth_res.models)
        if not models:
            raise ClaudeProfileError("no_approved_models", "No approved Claude models available.")
        return models

    def _inspect_label_dir_for_connect(self, profiles: Path, label: str, *, uid: int) -> tuple[Path, LoadedProfileRecord | None]:
        label_dir = self.profiles_root / label
        at = profiles / label
        if not os.path.lexists(at):
            return label_dir, None
        # A refused folder keeps its sign-in: nothing in it is read or cleared.
        os.close(_open_account_dir(at, label_dir, uid=uid))
        existing = _parse_profile_record(label, label_dir, uid=uid, at=at)
        self._assert_disconnect_allowed(label, at, existing, action="connect")
        return label_dir, existing

    @staticmethod
    def _is_profile_committed(label_dir: Path, label: str, cfg_name: str, *, uid: int) -> bool:
        rec = _parse_profile_record(label, label_dir, uid=uid)
        return rec.state == _STATE_READY and rec.config_dir.name == cfg_name

    def _rollback_uncommitted(
        self,
        *,
        label_dir: Path,
        state_dir: Path,
        cfg_name: str,
        bin_name: str,
        had_existing: bool,
        history_written: bool,
        orig_history: Mapping[str, Mapping[str, str]],
        billing_written: bool = False,
        prior_billing_obj: Mapping[str, object] | None = None,
    ) -> None:
        if history_written:
            with suppress(OSError):
                _save_history(state_dir, orig_history)
        self._rollback_failed_enrollment(
            label_dir,
            cfg_name,
            bin_name,
            had_existing=had_existing,
            billing_written=billing_written,
            prior_billing_obj=prior_billing_obj,
        )

    def _stage_and_commit_connect(
        self,
        *,
        storage: _ConnectStorageContext,
        target: _ConnectStagingTarget,
        auth_runner: Callable[[Path, Path], AuthStatusResult],
        billing_prompt_fn: Callable[[str], str] | None = None,
        billing_ttl_days: int | None = None,
    ) -> tuple[str, tuple[str, ...]]:
        cfg_dir = target.label_dir / target.cfg_name
        bin_dir = target.label_dir / target.bin_name
        tree_sha = copy_install_root_immutable(
            storage.install_root, bin_dir, sandbox_root=self._sandbox_root, uid=storage.uid,
        )
        journal_file = (
            _ENROLLING_FILE
            if (target.existing is not None and target.existing.state == _STATE_READY)
            else _PROFILE_FILE
        )
        _atomic_write_json(target.label_dir, journal_file, {
            "state": _STATE_ENROLLING,
            "account_hold_key": storage.shared_key,
            "identity_mode": IDENTITY_MODE_SHARED,
            "cfg_dir": target.cfg_name,
            "bin_dir": target.bin_name,
            "tree_sha256": tree_sha,
            "entrypoint_relpath": "claude",
            "claude_version": "0.0.0",
            "models": list(APPROVED_CLAUDE_MODELS),
        })
        check_state_paths(bin_dir, cfg_dir, sandbox_root=self._sandbox_root)
        auth_res = auth_runner(bin_dir, cfg_dir)
        check_state_paths(bin_dir, cfg_dir, sandbox_root=self._sandbox_root)
        models = self._verify_auth_and_models(bin_dir, tree_sha, auth_res)
        prev_hist = target.history.get(target.label)
        identity_mode, account_key = self._resolve_connect_identity(
            label=target.label, auth_res=auth_res, scope_key=storage.scope_key,
            shared_key=storage.shared_key, existing=target.existing, prev_hist=prev_hist,
        )
        attestation = prompt_billing_attestation(
            label=target.label,
            account_hold_key=account_key,
            prompt_fn=billing_prompt_fn,
            ttl_days=billing_ttl_days,
        )
        all_records = _scan_profile_records(storage.profiles_dir, uid=storage.uid)
        self._carry_over_prior_keys(
            hold_store=storage.hold_store, rolling_dir=storage.rolling_dir, sandbox_root=self._sandbox_root,
            shared_key=storage.shared_key, all_records=all_records, history=target.history,
            account_key=account_key, identity_mode=identity_mode,
        )
        target.history[target.label] = {"account_hold_key": account_key, "identity_mode": identity_mode}
        _save_history(storage.state_dir, target.history)
        target.history_written_flag[0] = True
        write_billing_attestation(
            target.label_dir,
            attestation,
            sandbox_root=self._sandbox_root,
            uid=storage.uid,
        )
        target.billing_written_flag[0] = True
        feature_flags = read_observed_feature_flags(cfg_dir, expected_uid=storage.uid)
        _atomic_write_json(target.label_dir, _PROFILE_FILE, {
            "state": _STATE_READY,
            "account_hold_key": account_key,
            "identity_mode": identity_mode,
            "cfg_dir": target.cfg_name,
            "bin_dir": target.bin_name,
            "tree_sha256": tree_sha,
            "entrypoint_relpath": auth_res.entrypoint_relpath,
            "claude_version": auth_res.claude_version,
            "models": list(models),
            "feature_flag_state": feature_flags,
        })
        return identity_mode, models

    def _sweep_post_commit(self, label_dir: Path, label: str, cfg_name: str, bin_name: str, out) -> None:
        try:
            ldfd = _open_trusted_profile_dir_fd(label_dir, sandbox_root=self._sandbox_root, uid=os.getuid())
            try:
                with suppress(FileNotFoundError):
                    os.unlink(_SIGNED_OUT_FILE, dir_fd=ldfd)
            finally:
                os.close(ldfd)
            self._sweep_orphan_entries(label_dir, keep_cfg=cfg_name, keep_bin=bin_name)
        except (OSError, ClaudeProfileError) as exc:
            out.write(f"Warning: deferred cleanup of old Claude folders for '{label}' ({exc}).\n")

    def _check_connect_preconditions(
        self,
        label: str,
        *,
        allow_closed_live_route_for_testing: bool = False,
    ) -> None:
        allow = self._allow_closed_live_route_for_testing or allow_closed_live_route_for_testing is True
        if not is_live_route_open(allow_closed_live_route_for_testing=allow):
            raise ClaudeProfileError("claude_live_route_closed", CLAUDE_UNAVAILABLE_MESSAGE)
        if not is_valid_instance_label(label):
            raise ClaudeProfileError("invalid_label", f"Invalid Claude label '{label}'.")

    def _snapshot_existing_billing(self, label_dir: Path, *, uid: int) -> dict[str, object] | None:
        try:
            dfd = _open_trusted_profile_dir_fd(label_dir, sandbox_root=self._sandbox_root, uid=uid)
            try:
                raw = _read_bounded_at_dir_fd(
                    dfd, _BILLING_ATTESTATION_FILE, max_bytes=_MAX_BILLING_ATTESTATION_BYTES, uid=uid,
                )
            finally:
                os.close(dfd)
            parsed = _strict_parse_settings_json(raw.decode("utf-8", errors="strict"))
        except (OSError, ClaudeProfileError, ValueError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def _prepare_staged_label_dir(
        self,
        label_dir: Path,
        existing: LoadedProfileRecord | None,
        *,
        uid: int,
    ) -> dict[str, object] | None:
        if existing is None:
            label_dir.mkdir(mode=0o700)
            return None
        prior_billing = self._snapshot_existing_billing(label_dir, uid=uid)
        self._sweep_orphan_entries(
            label_dir,
            keep_cfg=existing.config_dir.name if existing.state == _STATE_READY else None,
            keep_bin=existing.install_root.name if existing.state == _STATE_READY else None,
        )
        return prior_billing

    @_track_connect_signin()
    def connect(
        self,
        label: str,
        *,
        install_root: Path,
        auth_runner: Callable[[Path, Path], AuthStatusResult],
        stream=None,
        allow_closed_live_route_for_testing: bool = False,
        billing_prompt_fn: Callable[[str], str] | None = None,
        billing_ttl_days: int | None = None,
    ) -> LoadedProfileRecord:
        """Enroll or re-verify a Claude label using a 3-state journal and immutable bin copy."""
        self._check_connect_preconditions(
            label, allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
        )
        if billing_ttl_days is not None:
            _validate_billing_ttl_days(billing_ttl_days)
        uid = os.getuid()
        state_dir = self._ensure_dir(self._state_root)
        profiles_dir = self._ensure_dir(self.profiles_root)
        rolling_dir = self._ensure_dir(self.rolling_root)
        hold_store = self._make_hold_store()
        scope_key = hold_store.load_or_create_scope_key()
        shared_key = derive_keyed_account_key("claude", scope_key, SHARED_UNVERIFIED_ACCOUNT_SEED)

        out = sys.stdout if stream is None else stream
        with (
            self._state_dir(self.profiles_root, create=True) as profiles,
            _registration_lock(profiles, uid=uid, command="connect", out=out),
            self._hold_profile_lock(label, action="connect", uid=uid),
        ):
            history = _load_history(state_dir, uid=uid)
            orig_history = dict(history)
            label_dir, existing = self._inspect_label_dir_for_connect(profiles, label, uid=uid)
            self._check_run_open_marker_for_profile(
                label, existing, action="connect", hold_store=hold_store, uid=uid,
            )
            prior_billing = self._prepare_staged_label_dir(label_dir, existing, uid=uid)
            cfg_name = f"cfg-{secrets.token_hex(8)}"
            bin_name = f"bin-{secrets.token_hex(8)}"
            (label_dir / cfg_name).mkdir(mode=0o700)
            history_written = [False]
            billing_written = [False]
            try:
                self._stage_and_commit_connect(
                    storage=_ConnectStorageContext(
                        profiles_dir=profiles_dir, state_dir=state_dir, rolling_dir=rolling_dir,
                        install_root=install_root, hold_store=hold_store, scope_key=scope_key,
                        shared_key=shared_key, uid=uid,
                    ),
                    target=_ConnectStagingTarget(
                        label=label, label_dir=label_dir, cfg_name=cfg_name, bin_name=bin_name,
                        existing=existing, history=history, history_written_flag=history_written,
                        billing_written_flag=billing_written,
                    ),
                    auth_runner=auth_runner,
                    billing_prompt_fn=billing_prompt_fn,
                    billing_ttl_days=billing_ttl_days,
                )
            except OSError as exc:
                if self._is_profile_committed(label_dir, label, cfg_name, uid=uid):
                    out.write(f"Warning: profile '{label}' committed, but post-rename sync failed ({exc}).\n")
                else:
                    self._rollback_uncommitted(
                        label_dir=label_dir, state_dir=state_dir, cfg_name=cfg_name, bin_name=bin_name,
                        had_existing=existing is not None, history_written=history_written[0], orig_history=orig_history,
                        billing_written=billing_written[0], prior_billing_obj=prior_billing,
                    )
                    raise
            except BaseException:
                if not self._is_profile_committed(label_dir, label, cfg_name, uid=uid):
                    self._rollback_uncommitted(
                        label_dir=label_dir, state_dir=state_dir, cfg_name=cfg_name, bin_name=bin_name,
                        had_existing=existing is not None, history_written=history_written[0], orig_history=orig_history,
                        billing_written=billing_written[0], prior_billing_obj=prior_billing,
                    )
                raise
            self._sweep_post_commit(label_dir, label, cfg_name, bin_name, out)

        committed = _parse_profile_record(label, label_dir, uid=uid)
        out.write(f"Claude profile '{label}' connected (identity={committed.identity_mode}, models={','.join(committed.models)}).\n")
        return committed

    def attest_billing(
        self,
        label: str,
        *,
        ttl_days: int | None = None,
        prompt_fn: Callable[[str], str] | None = None,
        stream=None,
        allow_closed_live_route_for_testing: bool = False,
        now_unix: int | None = None,
    ) -> BillingAttestation:
        """Record or renew the host-trusted Extra Usage billing attestation for a ready Claude label."""
        allow = self._allow_closed_live_route_for_testing or allow_closed_live_route_for_testing is True
        if not is_live_route_open(allow_closed_live_route_for_testing=allow):
            raise ClaudeProfileError("claude_live_route_closed", CLAUDE_UNAVAILABLE_MESSAGE)
        if not is_valid_instance_label(label):
            raise ClaudeProfileError("invalid_label", f"Invalid Claude label '{label}'.")
        if ttl_days is not None:
            _validate_billing_ttl_days(ttl_days)
        uid = os.getuid()
        self._ensure_dir(self._state_root)
        profiles_dir = self._ensure_dir(self.profiles_root)
        out = sys.stdout if stream is None else stream
        with (
            self._state_dir(self.profiles_root, create=True) as profiles,
            _registration_lock(profiles, uid=uid, command="attest-billing", out=out),
        ):
            label_dir = profiles_dir / label
            os.close(_open_account_dir(profiles / label, label_dir, uid=uid))
            rec = _parse_profile_record(label, label_dir, uid=uid, at=profiles / label)
            if rec.state != _STATE_READY:
                raise ClaudeProfileError(
                    "profile_not_ready",
                    f"Claude profile '{label}' is not ready ({rec.state}: {rec.damaged_reason or 'incomplete'}).",
                )
            att = prompt_billing_attestation(
                label=label,
                account_hold_key=rec.account_hold_key,
                prompt_fn=prompt_fn,
                ttl_days=ttl_days,
                now_unix=now_unix,
            )
            write_billing_attestation(label_dir, att, sandbox_root=self._sandbox_root, uid=uid)
        out.write(
            f"Claude billing attestation recorded for '{label}' "
            f"(mode={att.mode}, expires={att.expiry_iso_date()}).\n"
        )
        return att

    @staticmethod
    def _format_hold_suffix(hold_store: OrdinaryHoldStore | None, account_key: str) -> tuple[str, bool]:
        if hold_store is None:
            return "", False
        try:
            insp = hold_store.inspect_account(account_key)
        except OrdinaryHoldLockBusyError:
            return " [hold-lock-busy]", False
        if not insp.held:
            return "", False
        damaged = insp.digest == "corrupt" or insp.reason in _DAMAGED_HOLD_REASONS
        kind = getattr(getattr(insp, "record", None), "finding_kind", None)
        reason_text = f"{insp.reason}: {kind}" if kind else insp.reason
        return f" [HELD: {reason_text}]", damaged

    def status(self, *, stream=None) -> int:
        """Print redacted status for all Claude labels (works while live route is closed; returns 1 on damaged state)."""
        out = sys.stdout if stream is None else stream
        if not is_live_route_open(allow_closed_live_route_for_testing=self._allow_closed_live_route_for_testing):
            out.write(f"{CLAUDE_UNAVAILABLE_MESSAGE}\n")
        records = self.load_records()
        if not records:
            out.write("No Claude profiles registered.\n")
            return 0
        hold_store = self._make_hold_store() if os.path.lexists(self.holds_root) else None
        has_damage = False
        for rec in records:
            if rec.state != _STATE_READY:
                has_damage = True
                out.write(f"- {rec.label}: DAMAGED ({rec.state}: {rec.damaged_reason or 'incomplete registration'})\n")
                continue
            held_suffix, hold_damaged = self._format_hold_suffix(hold_store, rec.account_hold_key)
            has_damage |= hold_damaged
            self._write_ready_status(out, rec, held_suffix)
        return 1 if has_damage else 0

    def _write_ready_status(self, out, rec: LoadedProfileRecord, held_suffix: str) -> None:
        if rec.ignored_unlisted_models:
            out.write(f"- {rec.label}: {UNLISTED_MODEL_WARNING}\n")
        signed_out = read_profile_signed_out_reason(
            self.profiles_root / rec.label,
            label=rec.label,
            cfg_dir_name=rec.config_dir.name,
            sandbox_root=self._sandbox_root,
        )
        if signed_out is not None:
            out.write(f"- {rec.label}: signed out | run `oc-sandbox claude connect {rec.label}`{held_suffix}\n")
            return
        id_note = "shared-fallback-key (unverified account ID)" if rec.identity_mode == IDENTITY_MODE_SHARED else "verified-account-id"
        out.write(
            f"- {rec.label}: ready | identity={id_note} | version={rec.observed_claude_version} "
            f"| models={','.join(rec.models)}{held_suffix}\n"
        )

    @staticmethod
    def _prepare_recovery_plan(hold_store: OrdinaryHoldStore, account_key: str, co_affected: tuple[str, ...]):
        try:
            return hold_store.prepare_recovery(account_key, affected_labels=co_affected)
        except (OrdinaryHoldError, T2cRefusal) as exc:
            raise ClaudeProfileError("recovery_failed", str(exc)) from None

    @staticmethod
    def _execute_recovery_phase2(
        hold_store: OrdinaryHoldStore,
        plan,
        rolling_ledger: DurableRollingLedger | None,
        *,
        account_key: str,
    ) -> None:
        try:
            if plan is not None:
                hold_store.execute_recovery(plan)
            if rolling_ledger is not None:
                _reconcile_reservations_under_recovery_fence(hold_store, rolling_ledger, account_key=account_key)
        except (OrdinaryHoldError, T2cRefusal) as exc:
            raise ClaudeProfileError("recovery_failed", str(exc)) from None

    @staticmethod
    def _format_recovery_reason(plan, fallback_reason: str) -> str:
        if plan is None:
            return fallback_reason
        kind = getattr(getattr(plan, "hold_record", None), "finding_kind", None)
        return f"{plan.reason}: {kind}" if kind else plan.reason

    def _recover_hold_locked(
        self,
        label: str,
        profiles: Path,
        *,
        uid: int,
        confirm_fn: Callable[[str], bool],
        out,
    ) -> tuple[int, tuple[str, ...]]:
        records = _scan_profile_records(self.profiles_root, uid=uid, at=profiles)
        target = next((r for r in records if r.label == label), None)
        if target is None or target.state != _STATE_READY:
            raise ClaudeProfileError("profile_unavailable", f"Claude profile '{label}' is not ready.")
        account_key = target.account_hold_key
        if self._live_slot_active(account_key):
            raise ClaudeProfileError("live_slot_active", f"Cannot recover hold for '{label}' while a live Claude slot is active.")
        has_marker = self._check_trusted_marker_present(label, uid=uid)
        co_affected = tuple(sorted(r.label for r in records if r.state == _STATE_READY and r.account_hold_key == account_key))
        hold_store = self._make_hold_store()
        sandbox = self._sandbox_root
        rolling_ledger = open_rolling_ledger(self.rolling_root, account_key, sandbox_root=sandbox, existing_only=True)
        plan = self._prepare_recovery_plan(hold_store, account_key, co_affected)
        has_orphans = rolling_ledger is not None and rolling_ledger.has_reservations()
        if plan is None and not has_orphans and not has_marker:
            out.write(f"Claude profile '{label}' has no active hold.\n")
            return 0, ()
        fallback_reason = "previous_run_not_finished" if has_marker else "orphan_reservations"
        reason_label = self._format_recovery_reason(plan, fallback_reason)
        marker_detail = "  An unfinished holder run will also be cleared.\n" if has_marker and plan is not None else ""
        summary = (
            f"Claude hold recovery for '{label}'\n"
            f"  Co-affected labels: {', '.join(co_affected)}\n"
            f"  Reason: {reason_label}\n"
            f"{marker_detail}"
            f"Clear this hold? [y/N] "
        )
        if not confirm_fn(summary):
            out.write("Recovery cancelled.\n")
            return 1, ()
        self._execute_recovery_phase2(hold_store, plan, rolling_ledger, account_key=account_key)
        if has_marker and not remove_profile_run_open_marker(self.locks_root, label, uid=uid):
            raise ClaudeProfileError("recovery_failed", f"Could not remove unfinished-run marker for '{label}'.")
        return 0, co_affected

    def recover_hold(
        self,
        label: str,
        *,
        confirm_fn: Callable[[str], bool] = _default_attended_prompt,
        stream=None,
    ) -> int:
        """Two-phase TOCTOU-safe attended hold recovery (works while live route is closed; 0 prompt if unheld)."""
        if not is_valid_instance_label(label):
            raise ClaudeProfileError("invalid_label", f"Invalid Claude label '{label}'.")
        uid = os.getuid()
        out = sys.stdout if stream is None else stream
        if not self._has_profiles():
            raise ClaudeProfileError("profile_unavailable", f"Claude profile '{label}' is not ready.")
        with (
            self._state_dir(self.profiles_root, create=True) as profiles,
            _registration_lock(profiles, uid=uid, command="recover-hold", out=out),
            self._hold_profile_lock(label, action="recover-hold", uid=uid),
        ):
            rc, co_affected = self._recover_hold_locked(label, profiles, uid=uid, confirm_fn=confirm_fn, out=out)
        if co_affected:
            out.write(f"Recovered Claude hold for '{label}' (co-affected: {', '.join(co_affected)}).\n")
        return rc

    def _assert_disconnect_allowed(
        self, label: str, label_dir: Path, rec: LoadedProfileRecord, *, action: str = "disconnect",
    ) -> None:
        if rec.state == _STATE_READY and rec.account_hold_key:
            if self._live_slot_active(rec.account_hold_key):
                raise ClaudeProfileError("live_slot_active", f"Cannot {action} '{label}' while a live Claude slot is active.")
        elif self._live_slot_active():
            raise ClaudeProfileError(
                "live_slot_active",
                f"Profile '{label}' is not ready; refusing {action} while any Claude live slot is active.",
            )
        for child in sorted(label_dir.iterdir()):
            if not child.name.startswith("cfg-"):
                continue
            if child.is_symlink():
                raise ClaudeProfileError("untrusted_cfg_dir", f"Refusing symlinked credential directory '{child.name}'.")

    @staticmethod
    def _wipe_label_dir_credentials_first(label_dir: Path) -> None:
        ldfd = os.open(label_dir, _OPEN_DIR)
        try:
            entries = sorted(os.listdir(ldfd))
            for prefix in ("cfg-", "bin-"):
                for name in entries:
                    if name.startswith(prefix):
                        _unlink_tree_fd_relative(ldfd, name)
            for name in sorted(os.listdir(ldfd)):
                _unlink_tree_fd_relative(ldfd, name)
        finally:
            os.close(ldfd)

    def _disconnect_orphan_run_marker(
        self,
        label: str,
        *,
        uid: int,
        confirm_fn: Callable[[str], bool],
        out,
    ) -> int:
        if not self._check_trusted_marker_present(label, uid=uid):
            raise ClaudeProfileError("profile_not_found", f"Claude profile '{label}' is not registered.")
        if self._live_slot_active():
            raise ClaudeProfileError(
                "live_slot_active",
                f"Profile '{label}' is not registered; refusing disconnect while any Claude live slot is active.",
            )
        prompt = (
            f"Claude profile '{label}' is not registered, but an unfinished-run marker exists.\n"
            f"Remove the unfinished-run marker for '{label}'? [y/N] "
        )
        if not confirm_fn(prompt):
            out.write("Disconnect cancelled.\n")
            return 1
        if not remove_profile_run_open_marker(self.locks_root, label, uid=uid):
            raise ClaudeProfileError("run_marker_remove_failed", f"Could not remove unfinished-run marker for '{label}'.")
        out.write(f"Cleared unfinished-run marker for '{label}'.\n")
        return 0

    def disconnect(
        self,
        label: str,
        *,
        confirm_fn: Callable[[str], bool] = _default_attended_prompt,
        stream=None,
    ) -> int:
        """Delete credentials first via O_NOFOLLOW (works while live route is closed and on damaged profiles); keep holds/rolling."""
        if not is_valid_instance_label(label):
            raise ClaudeProfileError("invalid_label", f"Invalid Claude label '{label}'.")
        uid = os.getuid()
        out = sys.stdout if stream is None else stream
        if not self._has_profiles():
            if not self._check_trusted_marker_present(label, uid=uid):
                raise ClaudeProfileError("profile_not_found", f"Claude profile '{label}' is not registered.")
            self._ensure_dir(self.profiles_root)
        hold_store = self._make_hold_store()
        with (
            self._state_dir(self.profiles_root, create=True) as profiles,
            _registration_lock(profiles, uid=uid, command="disconnect", out=out),
            self._hold_profile_lock(label, action="disconnect", uid=uid),
        ):
            label_dir = profiles / label
            if label_dir.is_symlink():
                raise ClaudeProfileError("profile_not_found", f"Claude profile '{label}' is not registered.")
            if not label_dir.exists():
                return self._disconnect_orphan_run_marker(label, uid=uid, confirm_fn=confirm_fn, out=out)
            rec = _parse_profile_record(label, self.profiles_root / label, uid=uid, at=label_dir)
            self._assert_disconnect_allowed(label, label_dir, rec)
            damaged_with_marker = self._check_run_open_marker_for_profile(
                label, rec, action="disconnect", hold_store=hold_store, uid=uid,
            )
            if damaged_with_marker:
                prompt = (
                    f"Claude profile '{label}' is damaged and has an unfinished-run marker.\n"
                    f"Disconnect and remove the damaged profile and marker? [y/N] "
                )
                if not confirm_fn(prompt):
                    out.write("Disconnect cancelled.\n")
                    return 1
            if rec.state == _STATE_READY:
                _atomic_write_json(label_dir, _PROFILE_FILE, {
                    "state": _STATE_DISCONNECTING,
                    "account_hold_key": rec.account_hold_key,
                    "identity_mode": rec.identity_mode,
                    "cfg_dir": rec.config_dir.name,
                    "bin_dir": rec.install_root.name,
                    "tree_sha256": rec.binary_pin.tree_sha256,
                    "entrypoint_relpath": rec.binary_pin.entrypoint_relpath,
                    "claude_version": rec.observed_claude_version,
                    "models": list(rec.models),
                })
            self._wipe_label_dir_credentials_first(label_dir)
            pdfd = os.open(profiles, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.rmdir(label, dir_fd=pdfd)
                os.fsync(pdfd)
            finally:
                os.close(pdfd)
            if damaged_with_marker and not remove_profile_run_open_marker(self.locks_root, label, uid=uid):
                raise ClaudeProfileError("run_marker_remove_failed", f"Could not remove unfinished-run marker for '{label}'.")
        out.write(f"Disconnected Claude profile '{label}'. {_DISCONNECT_REVOCATION_NOTE}\n")
        return 0
