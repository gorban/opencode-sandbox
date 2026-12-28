"""Attended, link-only enrollment with workstation-owned metadata transport."""

from contextlib import ExitStack, contextmanager, suppress
import ctypes
from datetime import datetime, timezone
import errno
from fcntl import F_GETFL, fcntl, ioctl
import os
import re
import secrets
import select
import shutil
import signal
import stat
from threading import RLock
import termios
import time

from oc_orchestrator.runtime import Failure, check_private_directory, get_host_mode, host, scratch_parent
from oc_providers.config import _account_home, _open_trusted_dir, load_managed_provider_config_with_digest
from oc_providers.contracts import is_valid_instance_label, is_valid_model_slug
from oc_providers.ordinary_holds import OrdinaryHoldError, OrdinaryHoldLockBusyError, OrdinaryHoldStore
from oc_providers.signin_ui import COPY_LINK_HINT, SIGNIN_TIMEOUT_SECONDS, format_signin_window

from .auth_offer import CallbackDiagnostic
from .workstation_io import terminal
from .metadata_destination import (
    MetadataDestinationError, MetadataRoute, RevokeOutcome, _MetadataSetupError, exchange, exchange_revoke,
)
from .metadata_workflow import (
    CallbackWorkflowError, MetadataRuntime, enroll_metadata, refresh_metadata, reopen_metadata,
)
from .native_artifacts import pinned_build_digest, scan_verified_builds, stage_standalone, verify_standalone_source
from .native_namespace import BROWSER_MOUNT_TARGET, public_certificate
from .native_service import NativeRetirementUnconfirmed, retain_cleanup_failure
from .oauth_exchange import OAuthExchangeError, RefreshTokenBuffer
from .registration import (
    AccountSessionBusy, CleanupTarget, Phase, RegistrationBusy, RegistrationJournal, RegistrationUnavailable,
    _SESSION_IN_USE_MSG, _absent, _DIRECTORY, _write_private, active_session_for_disconnect,
    begin_account_revocation_attempt, execute_cleanup_target, google_account_session_lock, is_registration_revoked,
    label_has_token_on_disk, record_account_revocation, restore_account_revocation, runtime_dir_lock_status,
    scan_cleanup_targets,
)
from .token_diagnostic import (
    CurrentTierDetail, LoadBodyReason, OriginalProjectDetail, PostTokenDiagnostic, PostTokenStage, TokenDiagnostic,
    TokenStage,
)


_libc_write = ctypes.CDLL(None, use_errno=True).write
_libc_write.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t)
_libc_write.restype = ctypes.c_ssize_t

_CUSTODY_CLEANUP_INSPECTION = "Google enrollment cleanup requires inspection."

_TIOCGDEV = 0x80045432
_TIOCGPTN = 0x80045430
_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGTSTP, signal.SIGCONT,
            signal.SIGTTIN, signal.SIGTTOU)
_INVALID_LABEL_MSG = "Invalid Google registration label."
_CONSENT = (
    "Sign in to Google Antigravity using a personal account on this workstation.\n"
    "The Google grant includes these scopes:\n"
    "  https://www.googleapis.com/auth/cloud-platform\n"
    "    Broad access to Google Cloud resources available to this account.\n"
    "  https://www.googleapis.com/auth/userinfo.email\n"
    "    Authorizes email metadata. The broker requests only the opaque account ID.\n"
    "  https://www.googleapis.com/auth/aicode\n"
    "    Authorizes Google coding service access.\n"
    "The offline refresh grant stays in a private workstation profile. This attempt uses "
    "only sign-in, account verification, account metadata, and model catalog requests. "
    "It sends zero inference prompts. If enrollment fails after Google issues a grant, "
    "oc-sandbox will revoke the grant at Google (or ask first if another registration "
    "shares or may share that account), which can also sign out other Antigravity "
    "sign-ins for that Google account. Open the link yourself in a browser on this "
    "workstation and keep this terminal in the foreground.\n"
    "Continue? [y/N] "
)
_CALLBACK_DETAILS = {
    CallbackDiagnostic.FRAMING: "The callback request framing was invalid.",
    CallbackDiagnostic.TARGET: "The callback request target or Host was invalid.",
    CallbackDiagnostic.PARAMETERS: "The callback parameters were invalid.",
    CallbackDiagnostic.HEADER_REFERER: "The callback Referer header was refused.",
    CallbackDiagnostic.HEADER_ORIGIN: "The callback Origin header was refused.",
    CallbackDiagnostic.HEADER_DNT: "The callback DNT header was refused.",
    CallbackDiagnostic.HEADER_COOKIE: "The callback Cookie header was refused.",
    CallbackDiagnostic.HEADER_CONTENT_LENGTH: "The callback Content-Length header was refused.",
    CallbackDiagnostic.HEADER_TRANSFER_ENCODING: "The callback Transfer-Encoding header was refused.",
    CallbackDiagnostic.HEADER_SEC_PURPOSE: "The callback Sec-Purpose header was refused.",
    CallbackDiagnostic.HEADER_OTHER: "A callback header was invalid or unapproved.",
    CallbackDiagnostic.HEADER_DUPLICATE: "A callback header was duplicated.",
    CallbackDiagnostic.AUTHORITY_UNAVAILABLE: "Callback authority was unavailable.",
    CallbackDiagnostic.HANDOFF_UNCONFIRMED: "The local callback handoff could not be confirmed.",
    CallbackDiagnostic.SIGN_IN_DENIED: "The callback reported that sign-in was denied.",
    CallbackDiagnostic.NO_MATCHING_CALLBACK: "No matching callback was accepted.",
    CallbackDiagnostic.FORWARDED_BEFORE_METADATA: "The callback was forwarded, but metadata setup did not begin.",
}
_TOKEN_DETAILS = {
    TokenStage.HTTP_400: "The token endpoint returned HTTP 400.",
    TokenStage.HTTP_401_403: "The token endpoint returned HTTP 401 or 403.",
    TokenStage.HTTP_429: "The token endpoint returned HTTP 429.",
    TokenStage.HTTP_5XX: "The token endpoint returned a server error.",
    TokenStage.HTTP_OTHER: "The token endpoint returned an unexpected HTTP status.",
    TokenStage.CHUNKED: "The token reply had invalid chunked framing.",
    TokenStage.HEADER: "The token reply had an invalid header.",
    TokenStage.DUPLICATE_HEADER: "The token reply had a duplicate header.",
    TokenStage.FRAMING: "The token reply framing was incomplete or incompatible.",
    TokenStage.TRAILING: "The token reply contained unexpected trailing data.",
    TokenStage.TLS_EOF: "The token reply lacked a complete authenticated TLS close.",
    TokenStage.TRANSPORT: "The token reply transport did not settle.",
    TokenStage.GRANT_SHAPE: "The token grant had an incompatible response format.",
    TokenStage.GRANT_SCOPE_LIST: "The token grant had a malformed or duplicate scope list.",
    TokenStage.GRANT_SCOPE_UNKNOWN: "The token grant included an unapproved permission.",
    TokenStage.GRANT_SCOPE_RESOURCE: "The token grant lacked a required resource permission.",
    TokenStage.GRANT_SCOPE_EMAIL: "The token grant lacked an approved email permission.",
    TokenStage.GRANT_BEARER: "The token grant had incompatible bearer fields.",
    TokenStage.GRANT_IDENTITY: "The token grant had an incompatible identity field.",
    TokenStage.GRANT_REFRESH: "The token grant had incompatible refresh fields.",
    TokenStage.USERINFO_PRE_WRITE: "The token grant passed validation. UserInfo setup failed before its write.",
}
_POST_TOKEN_DETAILS = {
    PostTokenStage.LOAD_ADMISSION: "The LOAD request or its local admission did not settle.",
    PostTokenStage.LOAD_HTTP_REPLY: "The LOAD HTTP reply was refused.",
    PostTokenStage.LOAD_BODY: "The LOAD metadata body was refused.",
    PostTokenStage.LOAD_NATIVE_REPLY: "The LOAD reply could not be delivered to the native process.",
    PostTokenStage.AUTH_COMPLETE: "The native sign-in completion was refused.",
    PostTokenStage.ENROLLMENT_DRAIN: "The retired native sign-in dialogue could not be verified.",
    PostTokenStage.ENROLLMENT_COMMIT: "The final enrollment record could not be committed.",
    PostTokenStage.COLD_REFRESH: "The cold refresh was refused.",
    PostTokenStage.COLD_SUBJECT: "The cold account continuity check was refused.",
    PostTokenStage.COLD_CATALOG: "The cold metadata catalog was refused.",
    PostTokenStage.COLD_ACP_COMPLETE: "The native cold session completion was refused.",
    PostTokenStage.COLD_DRAIN: "The retired native cold dialogue could not be verified.",
    PostTokenStage.COLD_COMMIT: "The final cold metadata record could not be committed.",
}
_LOAD_BODY_DETAILS = {
    LoadBodyReason.SIZE: "body size",
    LoadBodyReason.JSON_OBJECT: "JSON object encoding",
    LoadBodyReason.STRUCTURE_LIMITS: "structure limits",
    LoadBodyReason.TOP_LEVEL_FIELDS: "top-level field allowlist",
    LoadBodyReason.CURRENT_TIER: "current tier structure",
    LoadBodyReason.ORIGINAL_PROJECT: "original project",
    LoadBodyReason.PAID_TIER: "paid tier structure",
    LoadBodyReason.CONSUMER_PROJECT_POLICY: "consumer and project policy",
    LoadBodyReason.OPTIONAL_METADATA: "optional metadata",
    LoadBodyReason.ALTERNATIVE_TIER_POLICY: "alternative tier policy",
}
_CURRENT_TIER_DETAILS = {
    CurrentTierDetail.ABSENT: "a missing key",
    CurrentTierDetail.NULL: "an explicit null",
    CurrentTierDetail.NON_OBJECT: "a non-object value",
    CurrentTierDetail.EMPTY_OBJECT: "an empty object",
    CurrentTierDetail.UNSUPPORTED_FIELDS: "unsupported fields",
    CurrentTierDetail.IDENTIFIER: "an absent or invalid identifier",
    CurrentTierDetail.DISPLAY_NAME: "an absent or invalid display name",
    CurrentTierDetail.OTHER_SHAPE: "another refused tier shape",
}
_ORIGINAL_PROJECT_DETAILS = {
    OriginalProjectDetail.ABSENT: "a missing key",
    OriginalProjectDetail.NULL: "an explicit null",
    OriginalProjectDetail.EMPTY_STRING: "an empty string",
    OriginalProjectDetail.WRONG_TYPE: "a wrong type",
    OriginalProjectDetail.IDENTIFIER_SHAPE: "a refused identifier shape",
}


class ConnectError(RuntimeError):
    """A fixed enrollment refusal for the workstation operator."""


class CustodyUnconfirmed(ConnectError):
    """Retain the exact affected private enrollment runtime for inspection."""


def needs_custody_inspection(error, *, include_context=False):
    """Project typed custody uncertainty as a safe operator instruction."""
    seen = set()
    types = (CustodyUnconfirmed, NativeRetirementUnconfirmed)
    pending = [error]
    while pending:
        error = pending.pop()
        if error is None or id(error) in seen:
            continue
        if isinstance(error, types) or getattr(error, "cleanup_uncertainties", ()):
            return True
        seen.add(id(error))
        pending.append(error.__cause__)
        if include_context:
            pending.append(error.__context__)
    return False


def _write_enrollment_detail(owner, error, token_diagnostic, post_diagnostic):
    if needs_custody_inspection(error):
        return
    if isinstance(error, CallbackWorkflowError) and type(error.diagnostic) is CallbackDiagnostic:
        detail = "Google sign-in callback: " + _CALLBACK_DETAILS[error.diagnostic]
    elif error.__cause__ is None and not getattr(error, "__notes__", ()):
        stage = token_diagnostic.stage(error)
        if stage is not None:
            detail = "Google sign-in token reply: " + _TOKEN_DETAILS[stage]
        else:
            detail = _post_token_detail(post_diagnostic, error)
            if detail is None:
                return
    else:
        return
    with suppress(OSError, ConnectError):
        owner.write_once(detail + "\n")


def _post_token_detail(post_diagnostic, error):
    stage = post_diagnostic.stage(error)
    if stage is None or needs_custody_inspection(error, include_context=True):
        return None
    detail = "Google enrollment metadata: " + _POST_TOKEN_DETAILS[stage]
    if stage is not PostTokenStage.LOAD_BODY:
        return detail
    reasons = post_diagnostic.load_body_reasons(error)
    if reasons:
        detail += " Failed checks include " + ", ".join(_LOAD_BODY_DETAILS[reason] for reason in reasons) + "."
    account = post_diagnostic.load_account_details(error)
    if account is not None:
        tier, project = account
        detail += (f" Current tier check found {_CURRENT_TIER_DETAILS[tier]}."
                   f" Original project check found {_ORIGINAL_PROJECT_DETAILS[project]}.")
    return detail


class _TerminalOwner:
    def __init__(self, fd):
        self.fd = fd
        self.fence = RLock()
        self.cancelled = False
        self.signal = None
        self.deadline = time.monotonic() + SIGNIN_TIMEOUT_SECONDS
        self.identity = self._identify()

    def _identify(self):
        identity = terminal(os.getpid())
        device = ioctl(self.fd, _TIOCGDEV, bytes(4))
        if os.tcgetpgrp(self.fd) != os.getpgrp() or identity[3] != os.getsid(0):
            raise ConnectError("Google sign-in requires a foreground workstation terminal.")
        for fd, insufficient_access in ((0, os.O_WRONLY), (1, os.O_RDONLY)):
            if (fcntl(fd, F_GETFL) & os.O_ACCMODE) == insufficient_access:
                raise ConnectError("Google sign-in requires readable input and writable output.")
            try:
                ioctl(fd, _TIOCGPTN, bytes(4))
            except OSError as error:
                if error.errno != errno.ENOTTY:
                    raise
            else:
                raise ConnectError("Google sign-in requires a controlling terminal.")
            if ioctl(fd, _TIOCGDEV, bytes(4)) != device:
                raise ConnectError("Google sign-in input and output must share a controlling terminal.")
        return identity, device

    def mark_signal(self, number, _frame):
        self.signal = number

    def authorized(self):
        with self.fence:
            if self.cancelled or self.signal is not None or time.monotonic() >= self.deadline:
                self.cancelled = True
                return False
            try:
                valid = self._identify() == self.identity
            except (OSError, RuntimeError, ValueError):
                valid = False
            self.cancelled = not valid or self.signal is not None or time.monotonic() >= self.deadline
            return not self.cancelled

    def _ready(self, events, deadline):
        poll = select.poll()
        poll.register(self.fd, events)
        while self.authorized() and time.monotonic() < deadline:
            ready = poll.poll(max(1, int(min(.1, deadline - time.monotonic()) * 1000)))
            if ready:
                observed = ready[0][1]
                if observed & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
                    self.cancelled = True
                    return False
                return bool(observed & events)
        return False

    def write_once(self, message):
        payload = message.encode("ascii")
        if not 0 < len(payload) <= 8300 or not self._ready(select.POLLOUT, time.monotonic() + .2):
            self.cancelled = True
            raise ConnectError("Google sign-in terminal write was unavailable.")
        with self.fence:
            try:
                if self.authorized() and _libc_write(self.fd, payload, len(payload)) == len(payload) and self.authorized():
                    return
            except OSError:
                pass
            self.cancelled = True
            raise ConnectError("Google sign-in terminal write did not settle.")

    def _settle_confirm_line(self, answer: bytes, *, cancel_on_decline: bool) -> bool | None:
        if answer in (b"y", b"Y") and self.authorized():
            return True
        if not cancel_on_decline and self.authorized():
            return False
        return None

    def _read_confirm_answer(self, deadline: float, *, cancel_on_decline: bool) -> bool:
        answer = b""
        while len(answer) < 4 and self._ready(select.POLLIN, deadline):
            try:
                byte = os.read(self.fd, 1)
            except OSError:
                break
            if byte in (b"\n", b"\r"):
                settled = self._settle_confirm_line(answer, cancel_on_decline=cancel_on_decline)
                if settled is not None:
                    return settled
                break
            if not byte:
                break
            answer += byte
        self.cancelled = True
        return False

    def confirm_prompt(self, prompt_text: str, *, cancel_on_decline: bool = True) -> bool:
        if not self.authorized():
            return False
        try:
            termios.tcflush(self.fd, termios.TCIFLUSH)
        except OSError:
            self.cancelled = True
            return False
        self.write_once(prompt_text)
        return self._read_confirm_answer(time.monotonic() + 45, cancel_on_decline=cancel_on_decline)

    def consent(self, label):
        return self.confirm_prompt(f"Google registration {label}\n{_CONSENT}")

    def offer(self, offer):
        self.write_once(
            f"{COPY_LINK_HINT}\n"
            f"{format_signin_window(SIGNIN_TIMEOUT_SECONDS)}\n"
            f"Google sign-in link for this workstation\n{offer.url}\n"
        )


@contextmanager
def _attended_owner():
    fd = os.open("/dev/tty", os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with ExitStack() as clean:
        clean.callback(os.close, fd)
        owner = _TerminalOwner(fd)
        for number in _SIGNALS:
            old = signal.signal(number, owner.mark_signal)
            clean.callback(signal.signal, number, old)
        if not owner.authorized():
            raise ConnectError("Google sign-in requires a foreground workstation terminal.")
        yield owner


_MIN_RUNTIME_FREE_MIB = 2048
_RUNTIME_DIR_RE = re.compile(r"oc-g-[0-9a-f]{24}\Z")
_RUNTIME_RETIRE_RE = re.compile(r"\.oc-g-[0-9a-f]{24}-retire\Z")


def _require_local_not_container() -> None:
    if get_host_mode() == "local" and (
        os.path.lexists("/run/.containerenv") or os.path.lexists("/.dockerenv")
    ):
        raise ConnectError("Google local host mode is refused inside a container.")


def _check_runtime_free_space(parent) -> None:
    try:
        parent_fd = os.open(parent, _DIRECTORY)
    except FileNotFoundError:
        return
    except OSError:
        raise ConnectError("Google enrollment runtime parent is unavailable.") from None
    try:
        vfs = os.fstatvfs(parent_fd)
    finally:
        os.close(parent_fd)
    avail_mib = (vfs.f_bavail * vfs.f_frsize) // (1024 * 1024)
    if avail_mib < _MIN_RUNTIME_FREE_MIB:
        raise ConnectError(
            f"Insufficient free space in {parent}: {avail_mib} MiB available, "
            f"{_MIN_RUNTIME_FREE_MIB} MiB required for standalone staging."
        )


def _verify_distrobox_bridge(uid: int) -> None:
    bridge = os.lstat("/usr/bin/host-spawn")
    if not stat.S_ISREG(bridge.st_mode) or bridge.st_uid != 0 or bridge.st_mode & 0o022:
        raise ConnectError("Google sign-in requires a trusted host bridge.")
    if (host("id", "-ru").stdout.strip() != str(uid).encode("ascii")
            or host("readlink", "/proc/self/ns/net", timeout=2).stdout.strip()
            != os.readlink("/proc/self/ns/net").encode("ascii")):
        raise ConnectError("Google sign-in requires the workstation loopback and account.")


def _verify_workstation_tools() -> None:
    for path in ("/usr/bin/openssl", "/usr/bin/bwrap", "/usr/bin/systemd-run", "/usr/bin/systemctl",
                 "/usr/bin/python3", "/usr/bin/sh", "/usr/bin/env"):
        receipt = host("stat", "-Lc", "%u %a", "--", path, timeout=2).stdout.split()
        if len(receipt) != 2 or receipt[0] != b"0" or int(receipt[1], 8) & 0o022:
            raise ConnectError("Google sign-in requires protected workstation tools.")
        host("test", "-f", path, timeout=2)
        host("test", "-x", path, timeout=2)


def _preflight(parent):
    uid = os.geteuid()
    if not uid or uid != os.getuid():
        raise ConnectError("Google sign-in requires a non-root workstation account.")
    _require_local_not_container()
    if get_host_mode() == "distrobox":
        _verify_distrobox_bridge(uid)
    check_private_directory(parent)
    _check_runtime_free_space(parent)
    _verify_workstation_tools()

    # Enrollment mounts the private offer shim over this leaf in the read-only /usr.
    receipt = host("stat", "-c", "%u %f", "--", BROWSER_MOUNT_TARGET, timeout=2, check=False)
    match = re.fullmatch(rb"0 ([0-9a-f]{4})\n", receipt.stdout)
    mode = int(match[1], 16) if match is not None else 0
    if receipt.returncode or not stat.S_ISREG(mode) or mode & 0o022:
        raise ConnectError(f"Google sign-in requires a protected {BROWSER_MOUNT_TARGET} on the workstation.")


@contextmanager
def _artifacts():
    home = _account_home()
    sandbox = (home / "opencode-sandbox").resolve()
    path = home / ".local/share/oc-sandbox/google/standalone-1.5.2"
    fd = _open_trusted_dir(path, sandbox=sandbox)
    if fd is None:
        raise ConnectError(
            "Install the pinned Google standalone ACP pair (agy_acp_server.par and "
            "localharness_external) in ~/.local/share/oc-sandbox/google/standalone-1.5.2."
        )
    try:
        yield fd
        current = _open_trusted_dir(path, sandbox=sandbox)
        if current is None:
            raise ConnectError("The Google standalone artifact directory changed during staging.")
        try:
            if not os.path.samestat(os.fstat(current), os.fstat(fd)):
                raise ConnectError("The Google standalone artifact directory changed during staging.")
        finally:
            os.close(current)
    finally:
        os.close(fd)


class _RuntimeCustody:
    def __init__(self, parent, parent_fd, root, root_fd, label, cold):
        self.parent = parent
        self.parent_fd = parent_fd
        self.root = root
        self.root_fd = root_fd
        self.label = label
        self.cold = cold
        self.quarantine = "." + root.name + "-retire"
        self.record = None
        self.unit = None
        self.identity = None
        self.cleanable = True
        self.cold_replica_managed = False

    def bind(self, record):
        if self.record is not None:
            raise CustodyUnconfirmed("Google enrollment custody is already bound.")
        self.record = record

    def _verify(self, name, fd):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        original = os.fstat(self.root_fd)
        if (not os.path.samestat(info, original) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise CustodyUnconfirmed("Google enrollment runtime identity changed.")
        return original

    def _verify_parent(self):
        if not os.path.samestat(self.parent.lstat(), os.fstat(self.parent_fd)):
            raise CustodyUnconfirmed("Google enrollment runtime parent changed.")

    def before_spawn(self, unit):
        self.cleanable = False
        self._verify_parent()
        original = self._verify(self.root.name, self.parent_fd)
        if self.unit is not None or self.record is None:
            raise CustodyUnconfirmed("Google enrollment launch custody changed.")
        self.unit = unit
        self.record("launch", {"label": self.label, "root": str(self.root), "device": original.st_dev,
                               "inode": original.st_ino, "unit": unit})
        self._verify_parent()
        self._verify(self.root.name, self.parent_fd)

    def attest(self, identity):
        if identity.unit != self.unit or self.identity is not None:
            raise CustodyUnconfirmed("Google enrollment process identity changed.")
        self.record("attested", self._process(identity))
        self.identity = identity

    def _process(self, identity):
        return {"unit": self.unit, "invocation": identity.invocation_id,
                "pid": identity.pid, "cgroup": identity.group.decode("ascii")}

    def no_spawn(self, replica):
        self.record("no-spawn", {"unit": self.unit})
        if replica is not None:
            replica._failed_to_spawn(lambda: self.cleanable)
        self.cleanable = True

    def delegate_cold_cleanup(self):
        self.cold_replica_managed = True

    def retire(self, identity):
        if self.identity is None:
            return
        if identity != self.identity:
            raise CustodyUnconfirmed("Google enrollment retirement identity changed.")
        self.record("retired", self._process(identity))
        self.cleanable = True

    def cleanup(self):
        if not self.cleanable:
            raise CustodyUnconfirmed(_CUSTODY_CLEANUP_INSPECTION)
        self._verify_parent()
        if not _absent(self.quarantine, directory=self.parent_fd):
            raise CustodyUnconfirmed("Google enrollment cleanup quarantine requires inspection.")
        if _absent(self.root.name, directory=self.parent_fd):
            if not self.cold or os.fstat(self.root_fd).st_nlink != 0:
                raise CustodyUnconfirmed("Google enrollment runtime disappearance requires inspection.")
            return
        self._verify(self.root.name, self.parent_fd)
        if self.cold and (self.cold_replica_managed or not _absent("profile", directory=self.root_fd)):
            raise CustodyUnconfirmed("Google cold replica cleanup requires inspection.")
        os.mkdir(self.quarantine, 0o700, dir_fd=self.parent_fd)
        quarantine_fd = os.open(self.quarantine, _DIRECTORY, dir_fd=self.parent_fd)
        try:
            os.rename(self.root.name, "runtime", src_dir_fd=self.parent_fd, dst_dir_fd=quarantine_fd)
            self._verify("runtime", quarantine_fd)
            shutil.rmtree("runtime", dir_fd=quarantine_fd)
        finally:
            os.close(quarantine_fd)
        os.rmdir(self.quarantine, dir_fd=self.parent_fd)
        self._verify_parent()
        if (os.fstat(self.root_fd).st_nlink != 0 or not _absent(self.root.name, directory=self.parent_fd)
                or not _absent(self.quarantine, directory=self.parent_fd)):
            raise CustodyUnconfirmed("Google enrollment cleanup could not confirm removal.")


@contextmanager
def _private_runtime(parent, label, cold, owner):
    with ExitStack() as clean:
        parent_fd = os.open(parent, _DIRECTORY)
        clean.callback(os.close, parent_fd)
        info = os.fstat(parent_fd)
        if (not os.path.samestat(info, parent.lstat()) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ConnectError("Google enrollment runtime parent is unavailable.")
        if not owner.authorized():
            raise ConnectError("Google sign-in cancelled.")
        name = "oc-g-" + secrets.token_hex(12)
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        try:
            root_fd = os.open(name, _DIRECTORY, dir_fd=parent_fd)
        except OSError as error:
            raise CustodyUnconfirmed("Google enrollment runtime creation requires inspection.") from error
        clean.callback(os.close, root_fd)
        custody = _RuntimeCustody(parent, parent_fd, parent / name, root_fd, label, cold)
        failure = None
        try:
            yield custody
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                custody.cleanup()
            except (KeyboardInterrupt, SystemExit) as cleanup:
                uncertainty = CustodyUnconfirmed(_CUSTODY_CLEANUP_INSPECTION)
                retain_cleanup_failure(cleanup, uncertainty, cleanup)
                raise
            except Exception as cleanup:
                uncertainty = CustodyUnconfirmed(_CUSTODY_CLEANUP_INSPECTION)
                retain_cleanup_failure(failure, uncertainty, cleanup)


def _prepare_runtime(custody, source):
    root = custody.root
    check_private_directory(root)
    native = root / "native"
    os.mkdir("native", 0o700, dir_fd=custody.root_fd)
    build = stage_standalone(source, native)
    cert, key, config = (root / name for name in ("metadata.pem", "metadata-key.pem", "openssl.cnf"))
    routes = [MetadataRoute.TOKEN, MetadataRoute.LOAD_CODE_ASSIST]
    if custody.cold:
        routes.append(MetadataRoute.FETCH_AVAILABLE_MODELS)
    names = ", ".join("DNS:" + route.value[0] for route in routes)
    _write_private(custody.root_fd, config.name, (
        "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=extensions\n"
        "[dn]\nCN=oc-sandbox Google private metadata\n"
        f"[extensions]\nsubjectAltName={names}\n"
    ).encode("ascii"))
    host("sh", "-c", 'umask 077; exec /usr/bin/env -i HOME="$1" PATH=/usr/bin:/bin LANG=C '
         '/usr/bin/openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 1 '
         '-config "$2" -out "$3" -keyout "$4" </dev/null', "oc-sandbox-google", str(root), str(config),
         str(cert), str(key), timeout=6)
    actual = host("env", "-i", f"HOME={root}", "PATH=/usr/bin:/bin", "LANG=C", "/usr/bin/openssl",
                  "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName", timeout=2).stdout.splitlines()
    if ([line.strip() for line in actual] != [b"X509v3 Subject Alternative Name:", names.encode("ascii")]):
        raise ConnectError("Google enrollment certificate scope did not match its phase.")
    public_certificate(cert)
    info = key.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
        raise ConnectError("Google enrollment private TLS key is unavailable.")
    return MetadataRuntime(root, build, cert, key, custody)


def _write_operator_note(owner, text: str) -> None:
    import sys

    try:
        if owner.authorized():
            owner.write_once(text)
            return
    except (OSError, ConnectError):
        pass
    with suppress(OSError):
        sys.stderr.write(text)


def _label_conflicts_with_rollback(other: str, account_hold_key: str | None) -> bool:
    if account_hold_key is None:
        return True
    try:
        other_st = RegistrationJournal(other).status()
    except (RegistrationUnavailable, OSError):
        return True
    return other_st is None or other_st.account_hold_key in (None, account_hold_key)


def _rollback_conflict_labels(label: str, account_hold_key: str | None) -> tuple[str, ...]:
    try:
        inventory = RegistrationJournal.list_labels()
    except (RegistrationUnavailable, OSError):
        return ("unknown",)
    conflicts = [
        other for other in inventory.valid
        if other != label and _label_conflicts_with_rollback(other, account_hold_key)
    ]
    for resumed in inventory.resumable_disconnects:
        if resumed != label and resumed not in conflicts:
            conflicts.append(resumed)
    if inventory.unsafe_positions:
        conflicts.append("unknown")
    return tuple(sorted(conflicts))


def _unrevoked_enrollment_guidance(owner, label: str) -> None:
    if label_has_token_on_disk(label):
        _write_operator_note(
            owner,
            f"Grant may still be valid at Google; retry revocation with: oc-sandbox google disconnect {label} "
            "(or revoke in Google account settings and run --local-only)\n",
        )
        return
    _write_operator_note(
        owner,
        "Grant may still be valid at Google; revoke access in your Google account settings "
        f"(remove any local stub with: oc-sandbox google disconnect {label} --local-only)\n",
    )


def _cleanup_rolled_back_enrollment(owner, label: str, runtime_parent, error: BaseException) -> None:
    if needs_custody_inspection(error):
        _write_operator_note(
            owner,
            "Revoked the Google grant after enrollment failure; retained local custody evidence for inspection.\n",
        )
        return
    try:
        journal = RegistrationJournal(label)
        with journal.prepare_disconnect(check_unit_inactive=_check_unit_inactive, runtime_parent=runtime_parent) as plan:
            plan.execute()
        _write_operator_note(
            owner,
            f"Revoked the Google grant after enrollment failure and removed incomplete registration {label}.\n",
        )
    except (RegistrationUnavailable, ConnectError, OSError):
        _write_operator_note(
            owner,
            f"Revoked the Google grant after enrollment failure; remove remaining local files with: "
            f"oc-sandbox google disconnect {label} --local-only\n",
        )


def _safe_restore_revocation(account_key: str | None, prior, expected_attempt) -> None:
    if account_key is None or expected_attempt is None:
        return
    with suppress(RegistrationUnavailable, OSError):
        restore_account_revocation(account_key, prior, expected_attempt=expected_attempt)


def _rollback_failed_enrollment(
    owner,
    label: str,
    grant_buf: RefreshTokenBuffer,
    error: BaseException,
    *,
    runtime_parent,
    revoke_fn,
) -> None:
    bound_key = None
    generation = None
    with suppress(RegistrationUnavailable, RegistrationBusy, OSError):
        st = RegistrationJournal(label).status()
        if st is not None:
            bound_key = st.account_hold_key
            generation = st.generation
    conflicts = _rollback_conflict_labels(label, bound_key)
    if conflicts:
        prompt = (
            f"Other Google registration(s) ({', '.join(conflicts)}) share or may share this account; "
            "revoking the grant at Google may sign them out too. Revoke at Google now? [y/N] "
        )
        try:
            should_revoke = owner.confirm_prompt(prompt)
        except (ConnectError, OSError, KeyboardInterrupt):
            should_revoke = False
        if not should_revoke:
            _unrevoked_enrollment_guidance(owner, label)
            return
    extra_gens = (generation,) if generation else ()
    prior_marker = None
    attempt_marker = None
    if bound_key is not None:
        with suppress(RegistrationUnavailable, OSError):
            prior_marker, attempt_marker = begin_account_revocation_attempt(
                bound_key, trigger_label=label, extra_generations=extra_gens,
            )
    try:
        with _interruptible_revoke():
            outcome = revoke_fn(grant_buf.form_body(), deadline=time.monotonic() + 10.0)
    except (_MetadataSetupError, OAuthExchangeError):
        _safe_restore_revocation(bound_key, prior_marker, attempt_marker)
        _unrevoked_enrollment_guidance(owner, label)
        return
    except (MetadataDestinationError, KeyboardInterrupt):
        _unrevoked_enrollment_guidance(owner, label)
        return
    if bound_key is not None:
        if outcome is RevokeOutcome.ACCEPTED:
            with suppress(RegistrationUnavailable, OSError):
                record_account_revocation(bound_key, state="revoked", trigger_label=label, extra_generations=extra_gens)
        else:
            _safe_restore_revocation(bound_key, prior_marker, attempt_marker)
    _cleanup_rolled_back_enrollment(owner, label, runtime_parent, error)


def _handle_connect_failure(
    owner,
    label: str,
    error: BaseException,
    token_diagnostic,
    post_diagnostic,
    captured: RefreshTokenBuffer | None,
    *,
    runtime_parent,
    revoke_fn,
) -> ConnectError | None:
    replacement: ConnectError | None = None
    if isinstance(error, (OSError, ValueError, RuntimeError)):
        try:
            has_stage_diagnostic = (
                token_diagnostic.stage(error) is not None
                or post_diagnostic.stage(error) is not None
            )
            _write_enrollment_detail(owner, error, token_diagnostic, post_diagnostic)
            if (
                captured is None
                and not has_stage_diagnostic
                and not needs_custody_inspection(error)
            ):
                if isinstance(owner.signal, int):
                    replacement = ConnectError(
                        f"Google sign-in cancelled. Start again: oc-sandbox google connect {label}"
                    )
                elif isinstance(owner.deadline, (int, float)) and time.monotonic() >= owner.deadline:
                    replacement = ConnectError(
                        f"Google sign-in timed out. Start again: oc-sandbox google connect {label}"
                    )
        finally:
            post_diagnostic.clear()
    else:
        post_diagnostic.clear()
    if captured is not None:
        try:
            _rollback_failed_enrollment(
                owner, label, captured, error, runtime_parent=runtime_parent, revoke_fn=revoke_fn,
            )
        finally:
            captured.clear()
    return replacement


def _clear_grant_slot(holder: list[RefreshTokenBuffer | None]) -> None:
    buf = holder[0]
    holder[0] = None
    if buf is not None:
        buf.clear()


def _connect_metadata_for(label, *, _revoke=None):
    """Complete attended metadata enrollment and return only private catalog data."""
    if not is_valid_instance_label(label):
        raise ConnectError(_INVALID_LABEL_MSG)
    config, _ = load_managed_provider_config_with_digest()
    spec = config.get("google", label) if config is not None else None
    if spec is None or not spec.enabled or spec.auth_mode != "subscription" or spec.cli_path is not None:
        raise ConnectError(
            f"Enable the Google subscription registration without a CLI override in ~/.config/oc-sandbox/providers.toml:\n"
            f"  [providers.google.{label}]\n"
            f"  enabled = true\n"
            f'  auth_mode = "subscription"'
        )
    parent = scratch_parent()
    revoke_fn = _revoke if _revoke is not None else exchange_revoke
    with _attended_owner() as owner:
        _preflight(parent)
        token_diagnostic = TokenDiagnostic()
        post_diagnostic = PostTokenDiagnostic()
        grant_holder: list[RefreshTokenBuffer | None] = [None]

        def capture_grant(raw_refresh: bytes) -> None:
            _clear_grant_slot(grant_holder)
            with suppress(OAuthExchangeError):
                grant_holder[0] = RefreshTokenBuffer(raw_refresh)

        try:
            with ExitStack() as initial_root, ExitStack() as cold_root:
                with _artifacts() as source:
                    verify_standalone_source(source)
                    if not owner.consent(label):
                        raise ConnectError("Google sign-in cancelled.")
                    initial = _prepare_runtime(initial_root.enter_context(_private_runtime(parent, label, False, owner)), source)
                    cold = _prepare_runtime(cold_root.enter_context(_private_runtime(parent, label, True, owner)), source)
                journal = RegistrationJournal(label)
                enrollment = enroll_metadata(journal, initial, disclose_offer=owner.offer, destination=exchange,
                                             authorized=owner.authorized, fence=owner.fence,
                                             diagnostic=token_diagnostic, post_diagnostic=post_diagnostic,
                                             on_grant_issued=capture_grant)
                initial_root.close()
                with owner.fence:
                    owner.deadline = min(owner.deadline, time.monotonic() + 18)
                catalog = reopen_metadata(journal, enrollment, cold, runtime_scope=cold_root.pop_all(),
                                          destination=exchange, authorized=owner.authorized, fence=owner.fence,
                                          post_diagnostic=post_diagnostic)
                _clear_grant_slot(grant_holder)
        except BaseException as error:
            captured = grant_holder[0]
            grant_holder[0] = None
            replacement = _handle_connect_failure(
                owner, label, error, token_diagnostic, post_diagnostic, captured,
                runtime_parent=parent, revoke_fn=revoke_fn,
            )
            if replacement is not None:
                raise replacement from None
            raise
        finally:
            _clear_grant_slot(grant_holder)
        with owner.fence:
            owner.write_once(f"Verified Google registration {label} for workstation metadata.\n")
    return catalog


def connect_for(label):
    """Run the exact public command only on an attended workstation."""
    _connect_metadata_for(label)
    return 0


def _format_refresh_prompt(label: str, current_models: tuple[str, ...]) -> str:
    models_text = ", ".join(current_models) if current_models else "none"
    return (
        f"Refresh Google model catalog for registration: {label}\n"
        f"  Current stored models: {models_text}\n"
        "  Metadata-only endpoints: OAuth token refresh, userinfo, loadCodeAssist, fetchAvailableModels.\n"
        "  Zero browser OAuth sign-in, zero prompts, zero model inference.\n"
        f"Refresh model catalog for Google registration {label}? [y/N] "
    )


def _check_refresh_account_not_held(label: str, account_hold_key: str) -> None:
    try:
        insp = _make_google_hold_store().inspect_account(account_hold_key)
    except OrdinaryHoldError as exc:
        raise ConnectError(
            f"Google account hold state for '{label}' is busy or unavailable ({exc})."
        ) from None
    if insp.held:
        raise ConnectError(
            f"Google account for '{label}' is held ({insp.reason}); "
            f"recover the hold before refreshing: oc-sandbox google recover-hold {label}"
        )


def _check_refresh_not_revoked(label: str, st) -> None:
    marker = is_registration_revoked(st.account_hold_key, st.generation, st.record_mtime_ns)
    if marker is not None:
        raise ConnectError(
            f"Google registration '{label}' was revoked at Google (via {marker.trigger_label}). "
            f"Run: oc-sandbox google disconnect {label} --local-only && oc-sandbox google connect {label}"
        )


def _validate_refresh_preflight(label: str):
    if not is_valid_instance_label(label):
        raise ConnectError(_INVALID_LABEL_MSG)
    config, _ = load_managed_provider_config_with_digest()
    spec = config.get("google", label) if config is not None else None
    if spec is None or not spec.enabled or spec.auth_mode != "subscription" or spec.cli_path is not None:
        raise ConnectError(
            f"Enable the Google subscription registration without a CLI override in ~/.config/oc-sandbox/providers.toml:\n"
            f"  [providers.google.{label}]\n"
            f"  enabled = true\n"
            f'  auth_mode = "subscription"'
        )
    journal = RegistrationJournal(label)
    st = journal.status()
    if st is None:
        raise ConnectError(f"Google registration '{label}' is not connected. Run: oc-sandbox google connect {label}")
    if st.phase is not Phase.COLD_RETIREMENT_OBSERVED:
        raise ConnectError(
            f"Google registration '{label}' is incomplete (phase: {st.phase.value}). "
            f"Run: oc-sandbox google disconnect {label}"
        )
    if not st.account_hold_key:
        raise ConnectError(
            f"Google registration '{label}' is missing its shared account hold key. "
            f"Run: oc-sandbox google disconnect {label} && oc-sandbox google connect {label}"
        )
    expected_digest = pinned_build_digest()
    if st.build_digest != expected_digest:
        raise ConnectError(
            f"Google registration '{label}' build digest does not match pinned artifacts. "
            f"Run: oc-sandbox google disconnect {label} && oc-sandbox google connect {label}"
        )
    _check_refresh_not_revoked(label, st)
    _check_refresh_account_not_held(label, st.account_hold_key)
    return journal, st, expected_digest


def _reverify_refresh_under_lock(label: str, journal: RegistrationJournal, st, expected_digest: str):
    locked_st = journal.status()
    if (
        locked_st is None
        or locked_st.phase is not Phase.COLD_RETIREMENT_OBSERVED
        or locked_st.registration_id != st.registration_id
        or locked_st.generation != st.generation
        or locked_st.account_hold_key != st.account_hold_key
        or locked_st.build_digest != expected_digest
    ):
        raise ConnectError(f"Google registration '{label}' changed before catalog refresh; retry refresh.")
    _check_refresh_not_revoked(label, locked_st)
    _check_refresh_account_not_held(label, st.account_hold_key)
    return journal.read_historical_catalog(
        expected_build_digest=expected_digest, deadline=time.monotonic() + 2.0
    )


def _run_locked_refresh(label: str, owner, parent, journal, st, current_catalog):
    post_diagnostic = PostTokenDiagnostic()
    token_diagnostic = TokenDiagnostic()
    try:
        with ExitStack() as cold_root:
            with _artifacts() as source:
                verify_standalone_source(source)
                if not owner.confirm_prompt(_format_refresh_prompt(label, current_catalog.models)):
                    raise ConnectError("Google catalog refresh cancelled.")
                cold = _prepare_runtime(
                    cold_root.enter_context(_private_runtime(parent, label, True, owner)), source
                )
            with owner.fence:
                owner.deadline = min(owner.deadline, time.monotonic() + 18)
            return refresh_metadata(
                journal,
                cold,
                runtime_scope=cold_root.pop_all(),
                destination=exchange,
                authorized=owner.authorized,
                fence=owner.fence,
                post_diagnostic=post_diagnostic,
                expected_account_hold_key=st.account_hold_key,
                expected_generation=st.generation,
                expected_registration_id=st.registration_id,
            )
    except (OSError, ValueError, RuntimeError) as error:
        try:
            _write_enrollment_detail(owner, error, token_diagnostic, post_diagnostic)
        finally:
            post_diagnostic.clear()
        raise


def _refresh_metadata_for(label: str):
    """Run attended metadata-only catalog refresh for an existing terminal Google registration."""
    journal, st, expected_digest = _validate_refresh_preflight(label)
    parent = scratch_parent()
    with _attended_owner() as owner:
        _preflight(parent)
        try:
            with google_account_session_lock(st.account_hold_key, shared=False):
                current_catalog = _reverify_refresh_under_lock(label, journal, st, expected_digest)
                catalog = _run_locked_refresh(label, owner, parent, journal, st, current_catalog)
        except AccountSessionBusy as exc:
            raise ConnectError(str(exc)) from None
        with owner.fence:
            count = len(catalog.models) if catalog is not None else 0
            owner.write_once(
                f"Refreshed Google registration {label} model catalog ({count} eligible Gemini model(s)).\n"
            )
    return catalog


def refresh_for(label: str) -> int:
    """Run attended metadata-only model catalog refresh for an existing Google registration."""
    _refresh_metadata_for(label)
    return 0


def _format_age(seconds: float) -> str:
    whole = max(0, int(seconds))
    if whole < 60:
        return f"{whole}s"
    if whole < 3600:
        return f"{whole // 60}m"
    if whole < 86400:
        return f"{whole // 3600}h"
    return f"{whole // 86400}d"


def _scan_runtime_leftovers(parent):
    try:
        entries = sorted(os.listdir(parent))
    except OSError:
        return ()
    now = time.time()
    found = []
    for name in entries:
        is_retire = bool(_RUNTIME_RETIRE_RE.fullmatch(name))
        if not (is_retire or _RUNTIME_DIR_RE.fullmatch(name)):
            continue
        lock_status = "unused" if is_retire else runtime_dir_lock_status(parent, name)
        if lock_status == "in_use":
            continue
        try:
            info = (parent / name).lstat()
        except OSError:
            continue
        found.append((name, max(0.0, now - info.st_mtime), lock_status == "unverifiable"))
    return tuple(found)


def _google_state_dir():
    return _account_home() / ".local" / "state" / "oc-sandbox" / "google"


def _make_google_hold_store() -> OrdinaryHoldStore:
    return OrdinaryHoldStore(
        _google_state_dir(),
        "google",
        sandbox_root=_account_home() / "opencode-sandbox",
    )


def _inspect_status_hold(st) -> tuple[str, str] | None:
    if not st.account_hold_key:
        return (
            "inspection",
            f"{st.label}: reconnect needed (missing shared account hold key; "
            f"run: oc-sandbox google disconnect {st.label} && oc-sandbox google connect {st.label})",
        )
    store = _make_google_hold_store()
    try:
        insp = store.inspect_account(st.account_hold_key)
    except OrdinaryHoldLockBusyError:
        return "busy", st.label
    if not insp.held:
        return None
    if insp.recoverable:
        return "held", f"{st.label}: held ({insp.reason}; run: oc-sandbox google recover-hold {st.label})"
    return "inspection", f"{st.label}: held ({insp.reason}; inspect permissions on {store.root})"


def _inspect_status_revocation(st) -> tuple[str, str] | None:
    try:
        marker = is_registration_revoked(st.account_hold_key, st.generation, st.record_mtime_ns)
    except RegistrationUnavailable:
        return "inspection", f"{st.label}: needs inspection"
    if marker is None:
        return None
    if marker.state == "revoked":
        return (
            "inspection",
            f"{st.label}: sign in again (account OAuth access was revoked via {marker.trigger_label}; "
            f"run: oc-sandbox google disconnect {st.label} --local-only && oc-sandbox google connect {st.label})",
        )
    return (
        "inspection",
        f"{st.label}: may need sign in again (revocation was attempted via {marker.trigger_label}; "
        f"run: oc-sandbox google disconnect {st.label} --local-only && oc-sandbox google connect {st.label})",
    )


def _format_ready_line(journal: RegistrationJournal, st, expected_digest: str) -> tuple[str, str]:
    if st.build_digest != expected_digest:
        return "mismatch", f"{st.label}: artifact_mismatch"
    hold_status = _inspect_status_hold(st)
    if hold_status is not None:
        return hold_status
    revoked_status = _inspect_status_revocation(st)
    if revoked_status is not None:
        return revoked_status
    try:
        catalog = journal.read_historical_catalog(
            expected_build_digest=expected_digest, deadline=time.monotonic() + 2.0
        )
    except RegistrationUnavailable:
        return "inspection", f"{st.label}: needs inspection"
    safe_models = [m for m in catalog.models if is_valid_model_slug(m)]
    models_text = ", ".join(safe_models) if safe_models else "none"
    notes: list[str] = []
    if catalog.version == 2:
        notes.append(f"legacy 1-model receipt; run 'oc-sandbox google refresh {st.label}' to discover all models")
    if catalog.truncated:
        notes.append("truncated to 64 models")
    suffix = f" ({'; '.join(notes)})" if notes else ""
    return "ready", f"{st.label}: ready ({st.phase.value}; models: {models_text}{suffix})"


def _classify_label(label: str, expected_digest: str):
    journal = RegistrationJournal(label)
    try:
        st = journal.status()
    except RegistrationBusy:
        return "busy", label, None
    except RegistrationUnavailable:
        return "inspection", f"{label}: needs inspection", None
    if st is None:
        return "absent", None, None
    if st.phase is Phase.COLD_RETIREMENT_OBSERVED:
        bucket, line = _format_ready_line(journal, st, expected_digest)
        return bucket, line, st.generation
    return "incomplete", (label, st.phase.value), st.generation


def _collect_status_buckets(inventory, expected_digest: str):
    buckets = {"ready": [], "held": [], "mismatch": [], "busy": [], "incomplete": [], "inspection": []}
    referenced: set[str] = set()
    for label in inventory.valid:
        kind, payload, generation = _classify_label(label, expected_digest)
        if generation is not None:
            referenced.add(generation)
        if kind in buckets:
            buckets[kind].append(payload)
    for label in inventory.resumable_disconnects:
        buckets["inspection"].append(
            f"{label}: needs inspection (interrupted disconnect; run oc-sandbox google disconnect {label})"
        )
    return buckets, referenced


def _render_status_warnings(out, orphan_report, runtime_leftovers, rt_parent, busy_labels, unsafe_reg_pos) -> bool:
    wrote = False
    if orphan_report.orphan_ages:
        oldest = _format_age(max(orphan_report.orphan_ages))
        newest = _format_age(min(orphan_report.orphan_ages))
        note = " (a busy sign-in may own a newly created folder)" if busy_labels else ""
        out.write(
            f"Orphan profile directories: {len(orphan_report.orphan_ages)} "
            f"(oldest {oldest}, newest {newest}) — inspect before removing{note}\n"
        )
        wrote = True
    if runtime_leftovers:
        note = " (a busy sign-in may own a live folder)" if busy_labels else ""
        for name, age, unverifiable in runtime_leftovers:
            tail = (
                "cannot confirm that it is unused; inspect session.lock permissions)"
                if unverifiable
                else f"may hold a staged login copy){note}"
            )
            out.write(f"Runtime directory in {rt_parent}: {name} (age {_format_age(age)}; {tail}\n")
        wrote = True
    if unsafe_reg_pos:
        out.write(f"Unsafe entries in registrations/ at sorted position(s): {', '.join(map(str, unsafe_reg_pos))}\n")
        wrote = True
    if orphan_report.unsafe_positions:
        pos = ", ".join(map(str, orphan_report.unsafe_positions))
        out.write(f"Unsafe entries in profiles/ at sorted position(s): {pos}\n")
        wrote = True
    return wrote


def _render_status_sections(out, buckets, unconnected) -> bool:
    wrote = False
    for line in (*buckets["ready"], *buckets["held"], *buckets["mismatch"]):
        out.write(line + "\n")
        wrote = True
    for label in unconnected:
        out.write(f"{label}: not connected (run: oc-sandbox google connect {label})\n")
        wrote = True
    for label in buckets["busy"]:
        out.write(f"{label}: busy (sign-in in progress)\n")
        wrote = True
    if buckets["incomplete"]:
        summary = ", ".join(f"{lbl} ({ph})" for lbl, ph in buckets["incomplete"])
        out.write(f"Incomplete registrations ({len(buckets['incomplete'])}): {summary}\n")
        out.write("Remove an old or incomplete registration with: oc-sandbox google disconnect LABEL\n")
        wrote = True
    for line in buckets["inspection"]:
        out.write(line + "\n")
        wrote = True
    return wrote


def _status_has_alarm(buckets, inventory, orphan_report, runtime_leftovers) -> bool:
    busy = bool(buckets["busy"])
    orphan_alarm = bool(orphan_report.orphan_ages) and (not busy or any(a > 300.0 for a in orphan_report.orphan_ages))
    rt_alarm = bool(runtime_leftovers) and (
        not busy or any(is_retire or a > 300.0 for _, a, is_retire in runtime_leftovers)
    )
    return bool(
        buckets["inspection"]
        or inventory.unsafe_positions
        or orphan_report.unsafe_positions
        or orphan_alarm
        or rt_alarm
    )


def status_report(*, stream=None, runtime_parent=None) -> int:
    """Print grouped workstation Google registration status without network or TTY."""
    import sys

    out = stream if stream is not None else sys.stdout
    inventory = RegistrationJournal.list_labels()
    config, _ = load_managed_provider_config_with_digest()
    enabled = [
        spec.label for spec in (config.instances if config is not None else ())
        if spec.kind == "google" and spec.enabled
    ]
    buckets, referenced = _collect_status_buckets(inventory, pinned_build_digest())
    known = set(inventory.valid) | set(inventory.resumable_disconnects)
    unconnected = [label for label in enabled if label not in known]

    orphan_report = RegistrationJournal.scan_orphan_profiles(referenced)
    rt_parent = runtime_parent if runtime_parent is not None else scratch_parent()
    runtime_leftovers = _scan_runtime_leftovers(rt_parent)
    build_scan = scan_verified_builds(_account_home() / ".local" / "state" / "oc-sandbox" / "google" / "verified-builds")

    wrote_main = _render_status_sections(out, buckets, unconnected)
    wrote_warn = _render_status_warnings(
        out, orphan_report, runtime_leftovers, rt_parent, buckets["busy"], inventory.unsafe_positions
    )
    if build_scan.obsolete_digests or build_scan.stale_staging:
        out.write(
            f"Verified build store cleanup pending: {len(build_scan.obsolete_digests)} obsolete, "
            f"{len(build_scan.stale_staging)} partial staging (cleaned automatically on next launch)\n"
        )
        wrote_warn = True
    if not wrote_main and not wrote_warn:
        out.write("No Google registrations found.\n")
    return 1 if _status_has_alarm(buckets, inventory, orphan_report, runtime_leftovers) else 0


def _check_unit_inactive(unit: str) -> None:
    _require_local_not_container()
    try:
        result = host("systemctl", "--user", "show", "-p", "ActiveState,SubState", unit, timeout=5, check=False)
    except Failure:
        raise RegistrationUnavailable(
            f"Could not confirm Google unit {unit} is inactive (systemctl unavailable); refusing disconnect."
        ) from None
    if result.returncode != 0:
        raise RegistrationUnavailable(
            f"Could not confirm Google unit {unit} is inactive (systemctl exit {result.returncode}); refusing disconnect."
        )
    fields = {
        key: value
        for key, _, value in (line.partition(b"=") for line in result.stdout.splitlines() if b"=" in line)
    }
    if fields.get(b"ActiveState") not in (b"inactive", b"failed"):
        raise RegistrationUnavailable(
            f"Google sign-in unit {unit} is still active or uncertain; wait for it to stop before disconnecting."
        )


def _sibling_google_labels(label: str, account_hold_key: str | None) -> tuple[str, ...]:
    if not account_hold_key:
        return ()
    return tuple(item for item in _co_affected_google_labels(label, account_hold_key) if item != f"google/{label}")


def _format_disconnect_action_lines(
    summary, *, local_only: bool, has_token: bool, siblings: tuple[str, ...],
) -> list[str]:
    if local_only:
        return [
            "Skipping Google server revocation (--local-only): any active token remains valid at Google "
            "until revoked in your Google account settings.",
            f"Remove local Google registration {summary.label}? [y/N] ",
        ]
    if has_token:
        warn = (
            f"Warning: revoking at Google may also sign out sibling registration(s) ({', '.join(siblings)}) "
            "and any other Antigravity sign-ins for that Google account."
            if siblings
            else "Warning: revoking at Google may also sign out other Antigravity sign-ins for that Google account."
        )
        return [
            "Will revoke the Google OAuth refresh token at Google first, then remove local files.",
            warn,
            f"Revoke at Google and remove Google registration {summary.label}? [y/N] ",
        ]
    lines: list[str] = []
    if not summary.is_empty_begin_stub:
        lines.append("No local token file found; Google may still list access — check your Google account settings.")
    lines.append(f"Remove local Google registration {summary.label}? [y/N] ")
    return lines


def _format_disconnect_prompt(
    summary, *, local_only: bool = False, has_token: bool = False, siblings: tuple[str, ...] = (),
) -> str:
    heading = "Disconnect local Google registration" if local_only else "Disconnect Google registration"
    lines = [f"{heading}: {summary.label}", f"  Phase: {summary.phase_label}"]
    if summary.is_empty_begin_stub:
        lines.append("  Profile: none (uninitialized stub; check `oc-sandbox google status` for any orphan profiles)")
    elif summary.generation is not None:
        source_note = " (matched from subject key)" if summary.generation_from_subject_key else ""
        if summary.profile_has_token:
            state_note = "acp_token.json present"
        elif summary.profile_present:
            state_note = "present, no acp_token.json"
        else:
            state_note = "already removed"
        lines.append(f"  Profile: {summary.profile_path} [{state_note}]{source_note}")
    lines.append(f"  Record:  {summary.label_path}")
    for rt in summary.runtime_targets:
        lines.append(f"  Runtime: {rt.parent / rt.leaf}")
    lines.extend(_format_disconnect_action_lines(
        summary, local_only=local_only, has_token=has_token, siblings=siblings,
    ))
    return "\n".join(lines)


def _format_disconnect_done(summary, *, local_only: bool, outcome: RevokeOutcome | None) -> str:
    if local_only:
        return (
            f"Removed local Google registration {summary.label}. "
            "Local delete only: any active token remains valid at Google until revoked in your Google account settings.\n"
        )
    if outcome is RevokeOutcome.ACCEPTED:
        return (
            "Revocation request accepted by Google (propagation may take a short time); "
            f"removed local registration {summary.label}.\n"
        )
    if outcome is RevokeOutcome.INVALID_TOKEN:
        return (
            "Google does not recognise this token (it may already be revoked or expired); "
            f"removed local registration {summary.label}. Check your Google account settings if unsure.\n"
        )
    if summary.is_empty_begin_stub:
        return f"Removed uninitialized Google registration stub {summary.label}.\n"
    return (
        f"Removed local Google registration {summary.label}. "
        "No local token file found; Google may still list access — check your Google account settings.\n"
    )


@contextmanager
def _interruptible_revoke():
    try:
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    except ValueError:
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)


def _write_disconnect_revoke_failed(owner, label: str, reason: str) -> None:
    _write_operator_note(
        owner,
        f"Could not confirm OAuth revocation at Google ({reason}); local profile and registration were kept.\n"
        f"Retry: oc-sandbox google disconnect {label}\n"
        "Or revoke access in your Google account settings, then remove local files with: "
        f"oc-sandbox google disconnect {label} --local-only\n",
    )


def _revoke_for_disconnect(owner, plan, token_buf: RefreshTokenBuffer, revoke_fn) -> tuple[RevokeOutcome | None, int]:
    label = plan.summary.label
    account_key = plan.summary.account_hold_key
    extra_gens = (plan.summary.generation,) if plan.summary.generation else ()
    prior_marker = None
    attempt_marker = None
    if account_key is not None:
        prior_marker, attempt_marker = begin_account_revocation_attempt(
            account_key, trigger_label=label, extra_generations=extra_gens,
        )
    try:
        with _interruptible_revoke():
            outcome = revoke_fn(token_buf.form_body(), deadline=time.monotonic() + 15.0)
    except KeyboardInterrupt:
        _write_disconnect_revoke_failed(owner, label, "interrupted")
        return None, 130
    except (_MetadataSetupError, OAuthExchangeError) as exc:
        _safe_restore_revocation(account_key, prior_marker, attempt_marker)
        _write_disconnect_revoke_failed(owner, label, str(exc).strip() or "request failed")
        return None, 1
    except MetadataDestinationError as exc:
        _write_disconnect_revoke_failed(owner, label, str(exc).strip() or "request failed")
        return None, 1
    if account_key is not None:
        if outcome is RevokeOutcome.ACCEPTED:
            record_account_revocation(account_key, state="revoked", trigger_label=label, extra_generations=extra_gens)
        else:
            _safe_restore_revocation(account_key, prior_marker, attempt_marker)
    return outcome, 0


def _ensure_no_active_session_for_disconnect(label: str, rt_parent, plan) -> None:
    session_block = active_session_for_disconnect(
        rt_parent,
        generation=plan.summary.generation,
        account_hold_key=plan.summary.account_hold_key,
    )
    if session_block is None:
        return
    if session_block == _SESSION_IN_USE_MSG:
        raise RegistrationBusy(
            f"Cannot disconnect {label} while a running oc-sandbox session is using this profile or account; "
            "stop the running session first."
        )
    raise RegistrationUnavailable(
        f"Cannot disconnect {label}: {session_block}; inspect runtime directory permissions first."
    )


def _acquire_disconnect_account_lock(lock_stack: ExitStack, journal: RegistrationJournal) -> str | None:
    hold_key = journal.peek_disconnect_hold_key()
    if hold_key is not None:
        try:
            lock_stack.enter_context(google_account_session_lock(hold_key, shared=False))
        except AccountSessionBusy as exc:
            raise ConnectError(str(exc)) from None
    return hold_key


def disconnect_for(label: str, *, local_only: bool = False, runtime_parent=None, _hook=None, _revoke=None) -> int:
    """Attended, crash-safe, revoke-first removal of one Google registration."""
    if not is_valid_instance_label(label):
        raise ConnectError(_INVALID_LABEL_MSG)
    rt_parent = runtime_parent if runtime_parent is not None else scratch_parent()
    revoke_fn = _revoke if _revoke is not None else exchange_revoke
    journal = RegistrationJournal(label)
    with _attended_owner() as owner, ExitStack() as lock_stack:
        hold_key = _acquire_disconnect_account_lock(lock_stack, journal)
        with journal.prepare_disconnect(
            check_unit_inactive=_check_unit_inactive,
            runtime_parent=rt_parent,
            expected_account_hold_key=hold_key,
        ) as plan:
            _ensure_no_active_session_for_disconnect(label, rt_parent, plan)
            token_buf = None
            try:
                if not local_only:
                    token_buf = plan.read_pinned_refresh_token()
                siblings = _sibling_google_labels(label, plan.summary.account_hold_key)
                prompt = _format_disconnect_prompt(
                    plan.summary, local_only=local_only, has_token=(token_buf is not None), siblings=siblings,
                )
                if not owner.confirm_prompt(prompt):
                    return 1
                outcome = None
                if not local_only and token_buf is not None:
                    outcome, rc = _revoke_for_disconnect(owner, plan, token_buf, revoke_fn)
                    if rc != 0:
                        return rc
                if plan.execute(_hook=_hook):
                    owner.write_once(_format_disconnect_done(plan.summary, local_only=local_only, outcome=outcome))
                return 0
            finally:
                if token_buf is not None:
                    token_buf.clear()


def _format_cleanup_prompt(target: CleanupTarget, *, local_only: bool) -> str:
    kind_labels = {
        "orphan_profile": "Orphan Google profile directory",
        "runtime_leftover": "Unreferenced leftover Google runtime directory",
        "ambiguous_registration": "Unrecoverable ambiguous Google registration directory",
    }
    if target.token_error:
        token_state = target.token_error
    elif target.matches_registered_profile:
        token_state = "acp_token.json matches an active registered profile (will NOT revoke at Google)"
    elif target.has_token:
        token_state = "acp_token.json present"
    else:
        token_state = "no acp_token.json"
    lines = [
        f"{kind_labels[target.kind]}: {target.path}",
        f"  Age:   {_format_age(target.age_seconds)}",
        f"  Token: {token_state}",
    ]
    if local_only:
        lines.append(
            "Skipping Google server revocation (--local-only): any active token remains valid at Google "
            "until revoked in your Google account settings."
        )
        lines.append(f"Remove {target.path}? [y/N] ")
    elif target.matches_registered_profile:
        lines.append("Removing leftover session copy only; active registered profile token will NOT be revoked.")
        lines.append(f"Remove leftover copy {target.path}? [y/N] ")
    elif target.has_token:
        lines.append(
            "Warning: revoking an unidentified profile's token at Google may sign out other registrations "
            "and Antigravity sign-ins for that Google account."
        )
        lines.append(f"Revoke at Google and remove {target.path}? [y/N] ")
    else:
        lines.append(f"Remove {target.path}? [y/N] ")
    return "\n".join(lines)


def _cleanup_outcome_message(target: CleanupTarget, outcome: str) -> str:
    if outcome == "accepted":
        return (
            f"Revocation request accepted by Google (propagation may take a short time); removed {target.path}.\n"
            "Check the others with oc-sandbox google status; they may need a new sign-in.\n"
        )
    if outcome == "invalid_token":
        return (
            f"Google does not recognise this token (it may already be revoked or expired); removed {target.path}. "
            "Check your Google account settings if unsure.\n"
        )
    if outcome == "skipped_registered_copy":
        return (
            f"Removed leftover session copy {target.path} "
            "(token matches an active registered profile; skipped Google server revocation).\n"
        )
    if outcome == "local_only":
        return (
            f"Removed {target.path}. Local delete only: any active token remains valid at Google "
            "until revoked in your Google account settings.\n"
        )
    return f"Removed {target.path}.\n"


def _run_cleanup_target(owner, target: CleanupTarget, *, local_only: bool, revoke_fn, check_unit, rt_parent) -> int:
    if target.token_error and not local_only:
        _write_operator_note(
            owner,
            f"Refusing {target.path}: {target.token_error}; revoke access in your Google account settings "
            "and re-run with: oc-sandbox google cleanup --local-only\n",
        )
        return 1
    if not owner.confirm_prompt(_format_cleanup_prompt(target, local_only=local_only), cancel_on_decline=False):
        if getattr(owner, "signal", None) is not None:
            return 130
        if getattr(owner, "cancelled", False) or not owner.authorized():
            return 1
        return 0
    try:
        with _interruptible_revoke():
            outcome = execute_cleanup_target(
                target,
                local_only=local_only,
                revoke_fn=lambda tok: revoke_fn(tok.form_body(), deadline=time.monotonic() + 15.0).value,
                check_unit_inactive=check_unit,
                runtime_parent=rt_parent,
            )
    except KeyboardInterrupt:
        _write_operator_note(
            owner,
            f"Could not confirm OAuth revocation at Google for {target.path} (interrupted); kept intact.\n"
            "Retry: oc-sandbox google cleanup (or revoke in Google account settings and run --local-only)\n",
        )
        return 130
    except (MetadataDestinationError, OAuthExchangeError, RegistrationUnavailable) as exc:
        reason = str(exc).strip() or "cleanup failed"
        _write_operator_note(
            owner,
            f"Could not clean {target.path} ({reason}); kept intact.\n",
        )
        return 1
    owner.write_once(_cleanup_outcome_message(target, outcome))
    return 0


def _run_cleanup_targets(owner, targets, *, local_only: bool, revoke_fn, check_unit, rt_parent, had_issue: bool) -> int:
    for target in targets:
        rc = _run_cleanup_target(
            owner, target, local_only=local_only, revoke_fn=revoke_fn, check_unit=check_unit, rt_parent=rt_parent,
        )
        if rc == 130:
            return 130
        if rc != 0:
            had_issue = True
        if getattr(owner, "cancelled", False):
            return 1
    return 1 if had_issue else 0


def cleanup_for(*, local_only: bool = False, runtime_parent=None, _revoke=None, _check_unit=None) -> int:
    """Attended inspection and revoke-first cleanup of orphan Google profiles and leftover runtimes."""
    rt_parent = runtime_parent if runtime_parent is not None else scratch_parent()
    revoke_fn = _revoke if _revoke is not None else exchange_revoke
    check_unit = _check_unit if _check_unit is not None else _check_unit_inactive
    with _attended_owner() as owner:
        scan = scan_cleanup_targets(check_unit_inactive=check_unit, runtime_parent=rt_parent)
        if scan.busy_labels:
            _write_operator_note(
                owner,
                f"Active Google sign-in(s) in progress ({', '.join(scan.busy_labels)}); "
                "refusing cleanup while any registration is busy.\n",
            )
            return 1
        had_issue = bool(scan.refusals)
        for refusal in scan.refusals:
            _write_operator_note(owner, f"Refusing {refusal.path}: {refusal.reason}\n")
        if not scan.targets:
            owner.write_once("No orphan Google profiles or leftover runtime directories found.\n")
            return 1 if had_issue else 0
        return _run_cleanup_targets(
            owner, scan.targets,
            local_only=local_only, revoke_fn=revoke_fn, check_unit=check_unit, rt_parent=rt_parent, had_issue=had_issue,
        )


def _co_affected_google_labels(label: str, account_hold_key: str) -> tuple[str, ...]:
    matched: set[str] = {f"google/{label}"}
    try:
        inventory = RegistrationJournal.list_labels()
    except (RegistrationUnavailable, OSError):
        return (f"google/{label}",)
    for other in inventory.valid:
        if other == label:
            continue
        try:
            other_st = RegistrationJournal(other).status()
        except (RegistrationUnavailable, OSError):
            continue
        if other_st is not None and other_st.account_hold_key == account_hold_key:
            matched.add(f"google/{other}")
    return tuple(sorted(matched))


def _format_google_recovery_prompt(plan) -> str:
    affected = ", ".join(plan.affected_labels)
    header = f"Ordinary hold for {affected}: reason={plan.reason}, hold={plan.hold_id}"
    lines = [header]
    if plan.hold_record is not None:
        r = plan.hold_record
        when = datetime.fromtimestamp(r.created_at_unix, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.append(
            f"Incident: at={when}, model={r.model}, "
            f"reserved={r.worst_case_input:,}/{r.worst_case_output:,} (total {r.worst_case_units:,}), "
            f"observed={r.observed_input}/{r.observed_output}, "
            f"missing_streak={r.consecutive_missing_usage}, operation={r.operation_id}"
        )
    extras = [
        f"Unsettled dead pending send(s): {len(plan.dead_pending)}" if plan.dead_pending else "",
        f"Damaged hold record detail: {plan.corrupt_detail}" if plan.corrupt_detail else "",
    ]
    lines.extend(line for line in extras if line)
    lines.append(
        "Verify your Google account and billing state before clearing this hold. "
        "Clearing archives the incident record and re-enables sends for this account."
    )
    lines.append(f"Clear ordinary hold {plan.hold_id} for {affected} and archive the incident record? [y/N] ")
    return "\n".join(lines)


def _resolve_recovery_account_key(label: str, err) -> str | None:
    try:
        st = RegistrationJournal(label).status()
    except (RegistrationUnavailable, OSError) as exc:
        err.write(f"oc-sandbox google: {exc}\n")
        return None
    if st is None:
        err.write(f"oc-sandbox google: No Google registration found for '{label}'.\n")
        return None
    if not st.account_hold_key:
        err.write(
            f"oc-sandbox google: Google registration '{label}' is missing its shared account hold key; "
            f"reconnect with `oc-sandbox google disconnect {label}` and `oc-sandbox google connect {label}`.\n"
        )
        return None
    return st.account_hold_key


def _execute_google_recovery(owner, store: OrdinaryHoldStore, plan, err) -> int:
    affected = ", ".join(plan.affected_labels)
    if not owner.confirm_prompt(_format_google_recovery_prompt(plan)):
        err.write("Cancelled.\n")
        return 1
    try:
        archive_name = store.execute_recovery(plan)
    except OrdinaryHoldError as error:
        err.write(f"oc-sandbox google: {error.message}\n")
        return 1
    except OSError:
        err.write(
            f"oc-sandbox google: Could not finish clearing ordinary hold {plan.hold_id} for {affected} "
            "(storage error); check disk and permissions, then re-run recover-hold.\n"
        )
        return 1
    owner.write_once(
        f"Cleared ordinary hold {plan.hold_id} for {affected} (archived in recovered/{archive_name}).\n"
    )
    return 0


def recover_hold_for(label: str, *, stream=None, err_stream=None) -> int:
    """Attended, TOCTOU-hardened workstation recovery for a Google ordinary hold."""
    import sys

    del stream
    err = err_stream if err_stream is not None else sys.stderr
    if not is_valid_instance_label(label):
        err.write("oc-sandbox google: Invalid Google registration label.\n")
        return 2
    try:
        owner_cm = _attended_owner()
        owner = owner_cm.__enter__()
    except ConnectError as error:
        err.write(f"oc-sandbox google: {error}\n")
        return 2
    try:
        account_key = _resolve_recovery_account_key(label, err)
        if account_key is None:
            return 1
        affected = _co_affected_google_labels(label, account_key)
        store = _make_google_hold_store()
        try:
            plan = store.prepare_recovery(account_key, affected_labels=affected)
        except OrdinaryHoldError as error:
            err.write(f"oc-sandbox google: {error.message}\n")
            return 1
        except OSError:
            err.write(
                f"oc-sandbox google: Could not inspect ordinary hold for google/{label} "
                "(storage error); nothing was cleared.\n"
            )
            return 1
        if plan is None:
            owner.write_once(f"No ordinary hold is active for google/{label}.\n")
            return 0
        return _execute_google_recovery(owner, store, plan, err)
    finally:
        owner_cm.__exit__(None, None, None)
