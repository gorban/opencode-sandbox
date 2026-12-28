"""Workstation commands for OpenAI connections."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from errno import ENOTTY
from fcntl import ioctl
import os
import re
import termios
from typing import Protocol, TextIO

from oc_providers.signin_ui import (
    COPY_LINK_HINT,
    OPENER_FALLBACK_LINE,
    SIGNIN_TIMEOUT_SECONDS,
    format_signin_window,
)
from .exposure import Diagnostic, RecoveryMode
from .profiles import ProfileError, valid_canonical_label, valid_label

MODEL = "gpt-6.2-sol"
PROPOSAL_MARKER = "OC_SANDBOX_WORKER_PROOF"
ORCHESTRATOR_INPUT = (
    "Propose the disposable oc-sandbox worker proof. "
    "Reply with exactly OC_SANDBOX_WORKER_PROOF and no other text."
)
_LABEL_COMMANDS = ("connect", "select", "recover-hold")
_LOCAL_COMMANDS = ("status", "verify", "disconnect")
USAGE = "Usage: oc-sandbox openai {connect LABEL [--no-browser]|select LABEL|status|verify|disconnect [LABEL]|recover-hold LABEL}"
PYJWT_INSTALL_CMD = "sudo dnf install --repo=fedora,updates python3-jwt+crypto"
_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
BrowserHandoff = Callable[[str, Callable[[], bool]], None]
# The Linux device identity also matches the PTY master, so exclude that side explicitly.
_TIOCGDEV = 0x80045432
_TIOCGPTN = 0x80045430


class Stage(Enum):
    ORCHESTRATOR = "orchestrator"
    WORKER = "worker"


@dataclass(frozen=True)
class ConnectionBinding:
    """The local registration ID is an opaque profile ID, separate from the provider client ID."""

    registration_id: str
    generation: str
    model: str
    label: str
    selection_epoch: str


@dataclass(frozen=True)
class SavedProfile:
    label: str
    connected: bool
    revocation_unconfirmed: bool = False
    published: bool = True
    hold_reason: str | None = None
    last_renewed_date: str | None = None


@dataclass(frozen=True)
class ConnectionStatus:
    saved: tuple[SavedProfile, ...]
    active: str | None


@dataclass(frozen=True)
class Approval:
    run_id: str
    connection: ConnectionBinding
    stage: Stage


@dataclass(frozen=True)
class WorkerEvidence:
    native_terminal: bool
    exact_scratch: bool
    exact_receipt: bool
    owned_cleanup: bool


class Reason(Enum):
    QUALIFICATION = "qualification"
    PYJWT_REQUIRED = "pyjwt_required"
    PLACEMENT = "placement"
    MODEL_UNAVAILABLE = "model_unavailable"
    ROUTE_SCOPE = "route_scope"
    SIGN_IN_EXPIRED = "sign_in_expired"
    NOT_SIGNED_IN = "not_signed_in"
    SIGN_IN_TIMED_OUT = "sign_in_timed_out"
    ORDINARY_HOLD = "ordinary_hold"
    HOLD_LOCK_BUSY = "hold_lock_busy"
    CONNECTION_CHANGED = "connection_changed"
    EXPOSURE = "exposure"
    EXPOSURE_FULL = "exposure_full"
    EXPOSURE_UNAVAILABLE = "exposure_unavailable"
    DIAGNOSTIC_SPENT = "diagnostic_spent"
    DIAGNOSTIC_UNAVAILABLE = "diagnostic_unavailable"
    BROWSER_REQUIRED = "browser_required"
    FOREGROUND_REQUIRED = "foreground_required"
    PROOF_FAILED = "proof_failed"
    PROVIDER_TRANSPORT = "provider_transport"
    PROVIDER_REJECTED = "provider_rejected"
    PROVIDER_LIMIT = "provider_limit"
    PROVIDER_DATA = "provider_data"
    PROVIDER_STREAM = "provider_stream"
    PROVIDER_STREAM_CONTENT_TYPE = "provider_stream_content_type"
    PROVIDER_STREAM_INCOMPLETE = "provider_stream_incomplete"
    PROVIDER_STREAM_LIMIT = "provider_stream_limit"
    PROVIDER_STREAM_JSON = "provider_stream_json"
    PROVIDER_STREAM_EVENT_TYPE = "provider_stream_event_type"
    PROVIDER_STREAM_NAMED_DONE = "provider_stream_named_done"
    PROVIDER_STREAM_AFTER_TERMINAL = "provider_stream_after_terminal"
    PROVIDER_TERMINAL = "provider_terminal"
    PROVIDER_IDENTITY = "provider_identity"
    PROVIDER_USAGE = "provider_usage"
    PROVIDER_MISSING_COMPLETION = "provider_missing_completion"
    PROFILE_BUSY = "profile_busy"
    PROFILE_CONNECT_BUSY = "profile_connect_busy"
    PROFILE_NOT_FOUND = "profile_not_found"
    PROFILE_CONFLICT = "profile_conflict"
    MANAGED_RETIREMENT = "managed_retirement"
    WORKSTATION_UNQUALIFIED = "workstation_unqualified"


_UNAVAILABLE_MESSAGES = {
    Reason.QUALIFICATION: "The live ChatGPT plan route is disabled pending qualification.",
    Reason.PYJWT_REQUIRED: (
        "Sign in requires PyJWT with crypto support in the workstation Python. "
        f"Install it with: {PYJWT_INSTALL_CMD}"
    ),
    Reason.PLACEMENT: "The current placement did not pass the managed worker prerequisites.",
    Reason.MODEL_UNAVAILABLE: f"The selected ChatGPT connection does not list {MODEL}.",
    Reason.ROUTE_SCOPE: "The selected ChatGPT connection lacks the required plan scope.",
    Reason.SIGN_IN_EXPIRED: "Your ChatGPT sign-in has expired. Sign in again: oc-sandbox openai connect <label>",
    Reason.NOT_SIGNED_IN: "Not signed in. Run: oc-sandbox openai connect <label>",
    Reason.SIGN_IN_TIMED_OUT: "ChatGPT sign-in timed out. Start again: oc-sandbox openai connect <label>",
    Reason.ORDINARY_HOLD: "This ChatGPT account has an active hold. Recover it with: oc-sandbox openai recover-hold <label>",
    Reason.HOLD_LOCK_BUSY: "Another hold check is in progress. Try again.",
    Reason.CONNECTION_CHANGED: "The selected ChatGPT connection changed. Re-run the command.",
    Reason.EXPOSURE: (
        "A prior request is unsettled or exceeded its approved token bound. Further inference is suspended."
    ),
    Reason.EXPOSURE_FULL: "The inference ledger is at capacity. Further inference is suspended.",
    Reason.EXPOSURE_UNAVAILABLE: "The inference ledger could not authorize this request.",
    Reason.DIAGNOSTIC_SPENT: "A diagnostic receipt already exists. Further inference is suspended.",
    Reason.DIAGNOSTIC_UNAVAILABLE: "The current connection and ledger do not qualify for this diagnostic.",
    Reason.BROWSER_REQUIRED: "Sign in requires the trusted workstation browser in the supported devbox session.",
    Reason.FOREGROUND_REQUIRED: "Sign-in links require an attended workstation terminal in the foreground.",
    Reason.PROOF_FAILED: "The proof did not complete.",
    Reason.PROVIDER_TRANSPORT: "The connection to OpenAI failed or closed unexpectedly.",
    Reason.PROVIDER_REJECTED: "OpenAI rejected the request.",
    Reason.PROVIDER_LIMIT: "OpenAI reported a ChatGPT plan usage limit.",
    Reason.PROVIDER_DATA: "OpenAI returned invalid or oversized response data.",
    Reason.PROVIDER_STREAM: "OpenAI returned an invalid or oversized event stream.",
    Reason.PROVIDER_STREAM_CONTENT_TYPE: "The OpenAI response had an unexpected event-stream content type.",
    Reason.PROVIDER_STREAM_INCOMPLETE: "The OpenAI stream ended before a line, event, or HTTP body was complete.",
    Reason.PROVIDER_STREAM_LIMIT: "The OpenAI stream exceeded its byte, line, or event limit.",
    Reason.PROVIDER_STREAM_JSON: "An OpenAI stream event contained invalid JSON.",
    Reason.PROVIDER_STREAM_EVENT_TYPE: "An OpenAI stream event had a missing, repeated, or conflicting event type.",
    Reason.PROVIDER_STREAM_NAMED_DONE: "The OpenAI stream sent a named [DONE] terminator.",
    Reason.PROVIDER_STREAM_AFTER_TERMINAL: "The OpenAI stream sent additional data after a terminal event.",
    Reason.PROVIDER_TERMINAL: "OpenAI reported a failed or incomplete response.",
    Reason.PROVIDER_IDENTITY: "The response identity or model did not match the request.",
    Reason.PROVIDER_USAGE: "The response did not contain valid terminal usage.",
    Reason.PROVIDER_MISSING_COMPLETION: "The stream ended without a completed response.",
    Reason.PROFILE_BUSY: "A foreground ChatGPT request or worker proof is active. Wait for it to finish.",
    Reason.PROFILE_CONNECT_BUSY: "A ChatGPT sign-in attempt is already active.",
    Reason.PROFILE_NOT_FOUND: "That saved ChatGPT registration is unavailable.",
    Reason.PROFILE_CONFLICT: "OpenAI returned a registration that conflicts with the saved labels.",
    Reason.MANAGED_RETIREMENT: "The selected registration still has a pending disconnection or worker retirement.",
    Reason.WORKSTATION_UNQUALIFIED: (
        "This computer could not be confirmed as a supported workstation. "
        "Use a regular non-root Fedora login with SELinux enforcing or the supported devbox."
    ),
}

_PROFILE_REASONS = {
    "profile_busy": Reason.PROFILE_BUSY,
    "profile_storage_busy": Reason.PROFILE_BUSY,
    "profile_connect_busy": Reason.PROFILE_CONNECT_BUSY,
    "profile_stale": Reason.CONNECTION_CHANGED,
    "profile_unknown": Reason.PROFILE_NOT_FOUND,
    "profile_client_conflict": Reason.PROFILE_CONFLICT,
    "profile_retiring": Reason.MANAGED_RETIREMENT,
}


class RouteUnavailable(RuntimeError):
    """The qualified live route is unavailable."""

    def __init__(
        self,
        reason: Reason = Reason.QUALIFICATION,
        *,
        label: str | None = None,
        recoverable: bool = True,
    ):
        self.reason = reason if type(reason) is Reason else Reason.QUALIFICATION
        self.label = label if type(label) is str and valid_label(label) else None
        self.recoverable = bool(recoverable)
        super().__init__(self.reason.value)


def pyjwt_crypto_missing() -> bool:
    """Return True iff PyJWT with crypto support is missing in this Python."""
    from .connection import ConnectionError as _ConnectionError, _usable_id_token_library

    try:
        _usable_id_token_library()
    except _ConnectionError:
        return True
    return False


def append_pyjwt_hint(message: str) -> str:
    """Append the Fedora devbox PyJWT install command when PyJWT+crypto is unavailable."""
    if pyjwt_crypto_missing():
        return f"{message} (install PyJWT with crypto support first: {PYJWT_INSTALL_CMD})"
    return message


def _unavailable_message(error: RouteUnavailable) -> str:
    target = error.label or "<label>"
    if error.reason is Reason.SIGN_IN_EXPIRED:
        return append_pyjwt_hint(
            f"Your ChatGPT sign-in has expired. Sign in again: oc-sandbox openai connect {target}"
        )
    if error.reason is Reason.NOT_SIGNED_IN:
        return append_pyjwt_hint(f"Not signed in. Run: oc-sandbox openai connect {target}")
    if error.reason is Reason.SIGN_IN_TIMED_OUT:
        return f"ChatGPT sign-in timed out. Start again: oc-sandbox openai connect {target}"
    if error.reason is Reason.ROUTE_SCOPE:
        return append_pyjwt_hint(
            f"The selected ChatGPT connection lacks the required plan scope. "
            f"Sign in again: oc-sandbox openai connect {target}"
        )
    if error.reason is Reason.ORDINARY_HOLD:
        if error.recoverable:
            return (
                f"ChatGPT registration {target} has an active hold. "
                f"Recover it with: oc-sandbox openai recover-hold {target}"
            )
        return "This ChatGPT account has an active hold that requires host storage inspection."
    return _UNAVAILABLE_MESSAGES[error.reason]


class ManagedCleanup(RouteUnavailable):
    def __init__(self, receipt_leaf):
        super().__init__(Reason.PROOF_FAILED)
        self.receipt_leaf = receipt_leaf if (
            type(receipt_leaf) is str and re.fullmatch(r"oc-i4a-[a-z0-9_]{8}", receipt_leaf)
        ) else None


class Backend(Protocol):
    def connection(self) -> ConnectionBinding | None:
        """Read the current local selection without network calls or mutation."""
        ...

    def connect(self, label: str, *, handoff: BrowserHandoff | None = None) -> None: ...

    def active_label(self) -> str | None: ...

    def status(self) -> ConnectionStatus:
        """Project local saved registration state without contacting OpenAI."""
        ...

    def select(self, label: str) -> None: ...

    def require_acceptance(self, proposal: Approval, *, recovery: RecoveryMode | None = None) -> Diagnostic | None:
        """Check read-only local acceptance prerequisites without opening the provider route."""
        ...

    def disconnect(self, label: str | None = None) -> bool:
        """Fence local use and report whether upstream revocation was confirmed."""
        ...

    def propose(self, approval: Approval, *, diagnostic: Diagnostic | None = None) -> str:
        """Send one authorized inference and return only a validated terminal response."""
        ...

    def prove(self, approval: Approval) -> WorkerEvidence:
        """Run the authorized proof and guarantee a cleanup attempt on every exit."""
        ...


class Terminal(Protocol):
    def attended(self) -> bool: ...

    def write(self, message: str) -> None: ...

    def error(self, message: str) -> None: ...

    def confirm(self, message: str) -> bool: ...


@dataclass
class StreamTerminal:
    reader: TextIO
    writer: TextIO
    errors: TextIO

    def attended(self) -> bool:
        try:
            with open("/dev/tty", "rb", buffering=0) as control:
                fd = control.fileno()
                if os.tcgetpgrp(fd) != os.getpgrp():
                    return False
                device = ioctl(fd, _TIOCGDEV, bytes(4))
                for stream in (self.reader, self.writer):
                    fd = stream.fileno()
                    try:
                        ioctl(fd, _TIOCGPTN, bytes(4))
                    except OSError as error:
                        if error.errno != ENOTTY:
                            return False
                    else:
                        return False
                    if ioctl(fd, _TIOCGDEV, bytes(4)) != device:
                        return False
                return True
        except (OSError, ValueError):
            return False

    def write(self, message: str) -> None:
        print(message, file=self.writer, flush=True)

    def error(self, message: str) -> None:
        print(f"oc-sandbox openai: {message}", file=self.errors, flush=True)

    def confirm(self, message: str) -> bool:
        if not self.attended():
            return False
        try:
            fd = self.reader.fileno()
            termios.tcflush(fd, termios.TCIFLUSH)
            self.write(f"{message} [y/N]")
            # TextIO may read ahead into the next approval. Read this line directly.
            answer = self._read_bounded_line(fd, 4)
            return answer is not None and answer.lower() in (b"y\n", b"yes\n") and self.attended()
        except (OSError, termios.error, ValueError):
            return False
        return False

    def _read_bounded_line(self, fd: int, max_len: int) -> bytes | None:
        answer = b""
        while len(answer) < max_len:
            char = os.read(fd, 1)
            if not char:
                return None
            answer += char
            if char == b"\n":
                return answer
        termios.tcflush(fd, termios.TCIFLUSH)
        return None

    def choose(self, message: str, options: Sequence[str]) -> int | None:
        if not options or not self.attended():
            return None
        try:
            fd = self.reader.fileno()
            termios.tcflush(fd, termios.TCIFLUSH)
            self.write(message)
            for idx, option in enumerate(options, 1):
                self.write(f"  {idx}. {option}")
            self.write(f"Enter 1-{len(options)} (or empty to cancel):")
            answer = self._read_bounded_line(fd, 8)
            if answer is None or not self.attended():
                return None
            raw = answer.decode("ascii", errors="ignore").strip()
            if not raw.isdecimal():
                return None
            choice = int(raw)
            return choice - 1 if 1 <= choice <= len(options) else None
        except (OSError, termios.error, ValueError):
            return None


def _production_backend(host_mode=None) -> Backend:
    try:
        from .live import make_backend
    except ModuleNotFoundError as error:
        if error.name == "oc_openai.live":
            raise RouteUnavailable from None
        raise
    return make_backend() if host_mode is None else make_backend(host_mode=host_mode)


def _local_status(backend: Backend) -> ConnectionStatus:
    status = backend.status()
    if type(status) is not ConnectionStatus or type(status.saved) is not tuple:
        raise RouteUnavailable
    labels = set()
    for entry in status.saved:
        if (
            type(entry) is not SavedProfile or not valid_label(entry.label)
            or type(entry.connected) is not bool or type(entry.revocation_unconfirmed) is not bool
            or type(entry.published) is not bool
            or (entry.hold_reason is not None and (type(entry.hold_reason) is not str or not entry.hold_reason))
            or (entry.last_renewed_date is not None and (
                type(entry.last_renewed_date) is not str or _ISO_DATE.fullmatch(entry.last_renewed_date) is None
            ))
            or entry.label in labels
        ):
            raise RouteUnavailable
        labels.add(entry.label)
    if status.active is not None and (not valid_label(status.active) or status.active not in labels):
        raise RouteUnavailable
    return status


def _format_saved_profile_line(entry: SavedProfile, *, is_active: bool) -> str:
    active = ", active" if is_active else ""
    if not entry.published:
        connection = "sign-in incomplete"
    elif entry.connected:
        connection = (
            f"saved, last renewed on {entry.last_renewed_date}"
            if entry.last_renewed_date is not None else "saved, not checked"
        )
    else:
        connection = "disconnected"
    revocation = ", remote revocation unconfirmed" if entry.revocation_unconfirmed else ""
    held = f", held ({entry.hold_reason})" if entry.hold_reason else ""
    return f"{entry.label} ({connection}{active}{revocation}{held})"


def _show_status(terminal: Terminal, status: ConnectionStatus) -> None:
    if not status.saved:
        terminal.write("No ChatGPT registrations are saved.")
        return
    for entry in status.saved:
        terminal.write(_format_saved_profile_line(entry, is_active=entry.label == status.active))
    if status.active is None:
        terminal.write("No saved registration is active.")


def _present_sign_in(terminal: Terminal, uri: str, launch: Callable[[], bool], *, manual: bool) -> None:
    if not terminal.attended():
        raise RouteUnavailable(Reason.FOREGROUND_REQUIRED)
    terminal.write(COPY_LINK_HINT)
    terminal.write(format_signin_window(SIGNIN_TIMEOUT_SECONDS))
    terminal.write(f"Sign-in link for this workstation\n{uri}")
    if manual:
        return
    if not terminal.attended():
        raise RouteUnavailable(Reason.FOREGROUND_REQUIRED)
    if not launch():
        terminal.write(OPENER_FALLBACK_LINE)


def _safe_terminal_write(terminal: Terminal, message: str) -> None:
    try:
        terminal.write(message)
    except OSError:
        return


def report_failure(terminal: Terminal, error: BaseException, *, operation: str = "") -> int:
    prefix = f"{operation}: " if operation else ""
    if isinstance(error, KeyboardInterrupt):
        terminal.error("Interrupted.")
        return 130
    if isinstance(error, ManagedCleanup):
        terminal.error("Managed worker cleanup needs verification.")
        if error.receipt_leaf is not None:
            terminal.error(f"Private receipt directory /tmp/{error.receipt_leaf}")
    elif isinstance(error, RouteUnavailable):
        terminal.error(prefix + _unavailable_message(error))
    elif isinstance(error, ProfileError):
        terminal.error(prefix + _UNAVAILABLE_MESSAGES[_PROFILE_REASONS.get(error.code, Reason.QUALIFICATION)])
    else:
        terminal.error(prefix + "The ChatGPT plan command could not complete.")
    return 1


def _run_verify(terminal: Terminal, backend: Backend) -> int:
    result = backend.verify()
    if (not valid_label(result.label)
            or not isinstance(result.models, tuple) or not result.models
            or any(not isinstance(slug, str) or not slug or not slug.isascii() for slug in result.models)):
        raise RouteUnavailable(Reason.PROVIDER_DATA)
    models = ", ".join(result.models[:8])
    extra = f" (+{len(result.models) - 8} more)" if len(result.models) > 8 else ""
    terminal.write(f"Verified ChatGPT registration {result.label} ({result.readiness.value}): {models}{extra}")
    return 0


def _run_connect(terminal: Terminal, backend: Backend, label: str, *, manual: bool) -> int:
    active = backend.active_label()
    if active is not None and not valid_label(active):
        raise RouteUnavailable(Reason.CONNECTION_CHANGED)
    terminal.write(
        f"Active registration: {active}." if active is not None else "No registration is currently active."
    )
    terminal.write(
        f"Continue with ChatGPT for registration {label}. OpenAI receives the app's OAuth "
        "request and this installation's identifier. This workstation stores the verified "
        "account identity and provider tokens. Disconnect retires local tokens and attempts "
        "revocation with OpenAI. It retains registration labels and IDs, the verified "
        "account binding, and installation-wide numeric usage accounting. The live proof "
        "sends fixed prompts to OpenAI only after separate authorization."
    )
    terminal.write(
        "If browser sign-in is needed, copy the sign-in link shown after approval into a browser "
        "on this workstation that can reach 127.0.0.1. Keep this terminal open."
    )
    if not terminal.confirm(f"Continue with ChatGPT for {label}?"):
        terminal.error("Cancelled.")
        return 1

    def handoff(uri: str, launch: Callable[[], bool]) -> None:
        _present_sign_in(terminal, uri, launch, manual=manual)

    handoff.notify = lambda line: _safe_terminal_write(terminal, line)  # type: ignore[attr-defined]
    try:
        backend.connect(label, handoff=handoff)
    except KeyboardInterrupt:
        terminal.error(f"ChatGPT sign-in cancelled. Start again: oc-sandbox openai connect {label}")
        return 130
    except RouteUnavailable as error:
        if error.reason is Reason.SIGN_IN_TIMED_OUT:
            terminal.error(f"ChatGPT sign-in timed out. Start again: oc-sandbox openai connect {label}")
            return 1
        raise
    terminal.write(f"Connected ChatGPT registration {label} on this workstation.")
    return 0


def _valid_argv(argv: Sequence[str], command: str, *, labelled: bool, manual: bool) -> bool:
    if command == "connect":
        return (len(argv) == 2 or manual) and valid_canonical_label(argv[1])
    if labelled:
        return len(argv) == 2 and valid_label(argv[1])
    if command == "disconnect":
        return len(argv) == 1 or (len(argv) == 2 and valid_label(argv[1]))
    return len(argv) == 1 and command in _LOCAL_COMMANDS


def _run_disconnect(terminal: Terminal, backend: Backend, target_label: str | None) -> int:
    confirmed = backend.disconnect() if target_label is None else backend.disconnect(target_label)
    if confirmed is True:
        if target_label is None:
            terminal.write("ChatGPT is disconnected on this workstation.")
        else:
            terminal.write(f"ChatGPT registration {target_label} is disconnected on this workstation.")
        return 0
    terminal.error("ChatGPT is disconnected locally. Remote revocation could not be confirmed.")
    return 1


def _format_recovery_plan_lines(plan) -> list[str]:
    affected = ", ".join(plan.affected_labels)
    lines = [
        f"Ordinary hold for {affected}: reason={plan.reason}, hold={plan.hold_id}",
    ]
    rec = plan.hold_record
    if rec is not None:
        ts = datetime.fromtimestamp(rec.created_at_unix, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.append(
            f"Incident: at={ts}, model={rec.model}, reserved={rec.worst_case_input:,}/{rec.worst_case_output:,} "
            f"(total {rec.worst_case_units:,}), observed={rec.observed_input}/{rec.observed_output}, "
            f"missing_streak={rec.consecutive_missing_usage}, operation={rec.operation_id}"
        )
    if plan.dead_pending:
        lines.append(f"Unsettled dead pending send(s): {len(plan.dead_pending)}")
    if plan.corrupt_detail:
        lines.append(f"Damaged hold record detail: {plan.corrupt_detail}")
    lines.append(
        "Verify your ChatGPT account and billing state before clearing this hold. "
        "Clearing archives the incident record and re-enables sends for this account."
    )
    return lines


def _run_recover_hold(terminal: Terminal, backend: Backend, label: str) -> int:
    from oc_providers.ordinary_holds import OrdinaryHoldError

    try:
        plan = backend.prepare_ordinary_hold_recovery(label)
    except OrdinaryHoldError as error:
        terminal.error(error.message)
        return 1
    except OSError:
        terminal.error(
            f"Could not inspect ordinary hold for openai/{label} (storage error); nothing was cleared."
        )
        return 1
    if plan is None:
        terminal.write(f"No ordinary hold is active for openai/{label}.")
        return 0
    for line in _format_recovery_plan_lines(plan):
        terminal.write(line)
    affected = ", ".join(plan.affected_labels)
    if not terminal.confirm(f"Clear ordinary hold {plan.hold_id} for {affected} and archive the incident record?"):
        terminal.error("Cancelled.")
        return 1
    try:
        archive_name = backend.execute_ordinary_hold_recovery(plan)
    except OrdinaryHoldError as error:
        terminal.error(error.message)
        return 1
    except OSError:
        terminal.error(
            f"Could not finish clearing ordinary hold {plan.hold_id} for {affected} (storage error); "
            "hold state may not be fully cleared — check disk and permissions, then re-run recover-hold."
        )
        return 1
    terminal.write(f"Cleared ordinary hold {plan.hold_id} for {affected} (archived in recovered/{archive_name}).")
    return 0


def run(
    argv: Sequence[str], *, terminal: Terminal, backend_factory: Callable[[], Backend] = _production_backend,
    host_mode: str | None = None,
) -> int:
    command = argv[0] if argv else ""
    labelled = command in _LABEL_COMMANDS
    manual = command == "connect" and len(argv) == 3 and argv[2] == "--no-browser"
    if not _valid_argv(argv, command, labelled=labelled, manual=manual):
        terminal.error(USAGE)
        return 2
    if command in ("connect", "recover-hold") and not terminal.attended():
        terminal.error("An attended workstation terminal in the foreground is required.")
        return 2
    try:
        backend = _production_backend(host_mode) if backend_factory is _production_backend else backend_factory()
        if command == "connect":
            return _run_connect(terminal, backend, argv[1], manual=manual)
        if command == "select":
            label = argv[1]
            backend.select(label)
            terminal.write(f"Selected ChatGPT registration {label}.")
            return 0
        if command == "recover-hold":
            return _run_recover_hold(terminal, backend, argv[1])
        if command == "status":
            _show_status(terminal, _local_status(backend))
            return 0
        if command == "verify":
            return _run_verify(terminal, backend)
        return _run_disconnect(terminal, backend, argv[1] if len(argv) == 2 else None)
    except (Exception, KeyboardInterrupt) as error:
        return report_failure(terminal, error)
