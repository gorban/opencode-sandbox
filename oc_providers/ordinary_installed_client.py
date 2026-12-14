"""Drive one protected ordinary-entry transfer under an in-process host owner."""

from contextlib import suppress
from dataclasses import dataclass
from enum import Enum, auto
from hashlib import sha256
from os import getpid
import socket
from struct import pack
from threading import Event, current_thread
from typing import Literal, Protocol

from .contracts import ProviderIntegrityError
from .ordinary_entry_codec import encode_ordinary_launch_intent, parse_ordinary_launch_args
from .ordinary_entry_transport import _connection_fd, _sample
from .ordinary_parent_entry import (
    OrdinaryParentEntryCloseUncertain,
    OrdinaryParentEntryRefused,
    OrdinaryParentEntryTransferUncertain,
    _EntryApproval,
    _EntryTransferReceipt,
    _InstalledDataRetirement,
    _ProtectedParentEntryAttempt,
    _validate_approval,
)
from .prepared_route import _digest, _opaque_id


_INVOCATION_DOMAIN = b"oc-sandbox:ordinary-installed-invocation:v2\0"
_TERMINAL_DOMAIN = b"oc-sandbox:ordinary-installed-terminal:v2\0"
_MAX_U64 = 1 << 64


class OrdinaryInstalledClientRefused(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_installed_client_refused")


class OrdinaryInstalledClientTransferUncertain(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_installed_client_transfer_uncertain")


class OrdinaryInstalledClientTerminalUncertain(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_installed_client_terminal_uncertain")


class OrdinaryInstalledClientCloseUncertain(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_installed_client_close_uncertain")


@dataclass(frozen=True, slots=True, repr=False)
class _InstalledEntryScope:
    connection: socket.socket
    approval: _EntryApproval
    expected_attempt_id: str
    stop: Event
    workspace_id: str
    seat_id: str
    foreground_generation: str
    boot_id: str
    resume_epoch: str
    invocation_sha256: str
    data_retirement: _InstalledDataRetirement | None = None

    def __repr__(self) -> str:
        return "_InstalledEntryScope(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _TerminalCompletion:
    attempt_id: str
    approval_sha256: str
    invocation_sha256: str
    workspace_id: str
    seat_id: str
    foreground_generation: str
    boot_id: str
    resume_epoch: str
    completion_id: str
    status: Literal["completed", "refused"]
    completed_at_boottime_ns: int
    terminal_commitment: str

    def __repr__(self) -> str:
        return "_TerminalCompletion(<redacted>)"


class _InstalledEntryOwner(Protocol):
    def require_current(self, approval: _EntryApproval, /) -> None: ...

    def confirm_transfer(self, approval: _EntryApproval, receipt: _EntryTransferReceipt, /) -> None: ...

    def observe_terminal(
        self, receipt: _EntryTransferReceipt, /, *, invocation_sha256: str,
    ) -> _TerminalCompletion: ...

    def confirm_terminal(self, completion: _TerminalCompletion, /) -> None: ...


class _InstalledOutcome(Enum):
    COMPLETED = auto()
    REFUSED = auto()


class _Phase(Enum):
    FRESH = auto()
    PREPARED = auto()
    TRANSFERRING = auto()
    CONFIRMING_TRANSFER = auto()
    OBSERVING = auto()
    CONFIRMING = auto()
    RETIRING = auto()
    CLOSED = auto()
    QUARANTINED = auto()


def _require(condition: bool) -> None:
    if not condition:
        raise OrdinaryInstalledClientRefused() from None


def _frame(value: str) -> bytes:
    _require(type(value) is str)
    encoded = value.encode("utf-8")
    _require(len(encoded) < (1 << 32))
    return pack(">I", len(encoded)) + encoded


def _raw_digest(value: str) -> bytes:
    _require(_digest(value))
    return bytes.fromhex(value)


def _invocation_fields_digest(
    intent_bytes: bytes, attempt_id: str, approval_sha256: str, scope_ids: tuple[str, str, str, str, str],
) -> str:
    body = b"".join((
        _INVOCATION_DOMAIN,
        pack(">I", len(intent_bytes)), intent_bytes,
        _frame(attempt_id), _raw_digest(approval_sha256),
        *(_frame(value) for value in scope_ids),
    ))
    return sha256(body).hexdigest()


def _invocation_digest(scope: _InstalledEntryScope, intent_bytes: bytes) -> str:
    return _invocation_fields_digest(
        intent_bytes, scope.expected_attempt_id, scope.approval.approval_sha256,
        (scope.workspace_id, scope.seat_id, scope.foreground_generation, scope.boot_id, scope.resume_epoch),
    )


def _terminal_digest(completion: _TerminalCompletion) -> str:
    body = b"".join((
        _TERMINAL_DOMAIN,
        _frame(completion.attempt_id), _raw_digest(completion.approval_sha256),
        _raw_digest(completion.invocation_sha256), _frame(completion.workspace_id),
        _frame(completion.seat_id), _frame(completion.foreground_generation),
        _frame(completion.boot_id), _frame(completion.resume_epoch),
        _frame(completion.completion_id), _frame(completion.status),
        pack(">Q", completion.completed_at_boottime_ns),
    ))
    return sha256(body).hexdigest()


def _validate_scope(scope: _InstalledEntryScope, intent, intent_bytes: bytes) -> None:
    _validate_scope_shape(scope)
    _require(not Event.is_set(scope.stop))
    _require(scope.approval.intent == intent)
    _connection_fd(scope.connection, scope.approval.deadline_boottime_ns)
    _require(_invocation_digest(scope, intent_bytes) == scope.invocation_sha256)


def _validate_scope_shape(scope: _InstalledEntryScope) -> None:
    _require(type(scope) is _InstalledEntryScope and type(scope.connection) is socket.socket)
    _validate_approval(scope.approval, scope.expected_attempt_id)
    _require(type(scope.stop) is Event)
    identifiers = (
        scope.expected_attempt_id, scope.workspace_id, scope.seat_id,
        scope.foreground_generation, scope.boot_id, scope.resume_epoch,
    )
    _require(all(_opaque_id(value) for value in identifiers) and _digest(scope.invocation_sha256))
    _require(0 < scope.approval.deadline_boottime_ns < _MAX_U64)


def _validate_completion(
    completion: _TerminalCompletion, scope: _InstalledEntryScope,
    before: int, observed: int,
) -> None:
    _require(type(completion) is _TerminalCompletion and type(before) is int and type(observed) is int)
    identifiers = (
        completion.attempt_id, completion.workspace_id, completion.seat_id,
        completion.foreground_generation, completion.boot_id, completion.resume_epoch,
        completion.completion_id,
    )
    _require(all(_opaque_id(value) for value in identifiers))
    _require(completion.status in ("completed", "refused"))
    _require(all(_digest(value) for value in (
        completion.approval_sha256, completion.invocation_sha256, completion.terminal_commitment,
    )))
    expected = (
        scope.expected_attempt_id, scope.approval.approval_sha256, scope.invocation_sha256,
        scope.workspace_id, scope.seat_id, scope.foreground_generation, scope.boot_id, scope.resume_epoch,
    )
    actual = (
        completion.attempt_id, completion.approval_sha256, completion.invocation_sha256,
        completion.workspace_id, completion.seat_id, completion.foreground_generation,
        completion.boot_id, completion.resume_epoch,
    )
    _require(actual == expected and type(completion.completed_at_boottime_ns) is int)
    _require(0 < before < completion.completed_at_boottime_ns <= observed < scope.approval.deadline_boottime_ns)
    _require(_terminal_digest(completion) == completion.terminal_commitment)


def _terminal_exit_status(outcome: _InstalledOutcome, /) -> int:
    _require(type(outcome) is _InstalledOutcome)
    return 0 if outcome is _InstalledOutcome.COMPLETED else 64


class _InstalledOrdinaryClient:
    __slots__ = (
        "_scope", "_owner", "_pid", "_thread", "_phase", "_active", "_callback", "_poisoned",
    )

    def __init__(self, scope: _InstalledEntryScope, owner: _InstalledEntryOwner):
        try:
            _validate_scope_shape(scope)
            _require(all(callable(getattr(owner, name, None)) for name in (
                "require_current", "confirm_transfer", "observe_terminal", "confirm_terminal",
            )))
        except Exception:
            raise OrdinaryInstalledClientRefused() from None
        except BaseException as error:
            error.__suppress_context__ = True
            raise
        self._scope, self._owner = scope, owner
        self._pid, self._thread = getpid(), current_thread()
        self._phase, self._callback = _Phase.FRESH, None
        self._active = self._poisoned = False

    def __repr__(self) -> str:
        return "_InstalledOrdinaryClient(<redacted>)"

    def _same_owner(self) -> bool:
        return getpid() == self._pid and current_thread() is self._thread

    def _require_creator(self) -> None:
        _require(self._same_owner())

    def _require_live(self, phase: _Phase) -> None:
        self._require_creator()
        _require(self._phase is phase and not self._poisoned and not Event.is_set(self._scope.stop))

    def _begin(self) -> None:
        self._require_creator()
        if self._phase is _Phase.QUARANTINED:
            raise OrdinaryInstalledClientCloseUncertain() from None
        if self._active:
            self._poisoned = True
            raise OrdinaryInstalledClientRefused() from None
        _require(self._phase is _Phase.FRESH and not self._poisoned)
        self._active = True

    def _leave(self) -> None:
        if not self._same_owner():
            return
        self._active = False

    def _call(self, name: str, *args, **kwargs):
        self._require_creator()
        if self._callback is not None:
            self._poisoned = True
            raise OrdinaryInstalledClientRefused() from None
        self._callback = name
        try:
            result = getattr(self._owner, name)(*args, **kwargs)
        except BaseException:
            if self._same_owner():
                self._callback = None
            raise
        if not self._same_owner():
            raise OrdinaryInstalledClientRefused() from None
        self._callback = None
        _require(not self._poisoned and not Event.is_set(self._scope.stop))
        return result

    def _guarded_require_current(self, approval: _EntryApproval, /) -> None:
        self._require_live(_Phase.TRANSFERRING)
        _require(approval is self._scope.approval)
        _require(self._call("require_current", approval) is None)
        self._require_live(_Phase.TRANSFERRING)

    def _prepare(self, argv: tuple[str, ...]) -> tuple[int, object]:
        self._require_live(_Phase.FRESH)
        _require(type(argv) is tuple)
        intent = parse_ordinary_launch_args(argv)
        intent_bytes = encode_ordinary_launch_intent(intent)
        _validate_scope(self._scope, intent, intent_bytes)
        self._require_live(_Phase.FRESH)
        before = _sample(self._scope.approval.deadline_boottime_ns)
        _require(type(before) is int and 0 < before < self._scope.approval.deadline_boottime_ns)
        self._require_live(_Phase.FRESH)
        self._phase = _Phase.PREPARED
        return before, intent

    def _confirm_transfer(self, receipt: _EntryTransferReceipt) -> None:
        self._require_creator()
        _require(self._phase is _Phase.TRANSFERRING)
        self._phase = _Phase.CONFIRMING_TRANSFER
        self._require_live(_Phase.CONFIRMING_TRANSFER)
        _require(type(receipt) is _EntryTransferReceipt)
        _require((receipt.attempt_id, receipt.approval_sha256)
                 == (self._scope.expected_attempt_id, self._scope.approval.approval_sha256))
        _require(self._call("confirm_transfer", self._scope.approval, receipt) is None)
        self._require_live(_Phase.CONFIRMING_TRANSFER)

    def _observe(self, receipt: _EntryTransferReceipt, before: int) -> tuple[_TerminalCompletion, int]:
        self._require_live(_Phase.CONFIRMING_TRANSFER)
        self._phase = _Phase.OBSERVING
        completion = self._call("observe_terminal", receipt, invocation_sha256=self._scope.invocation_sha256)
        self._require_live(_Phase.OBSERVING)
        observed = _sample(self._scope.approval.deadline_boottime_ns)
        self._require_live(_Phase.OBSERVING)
        _validate_completion(completion, self._scope, before, observed)
        return completion, observed

    def _confirm(self, completion: _TerminalCompletion, observed: int) -> None:
        self._require_live(_Phase.OBSERVING)
        self._phase = _Phase.CONFIRMING
        _require(self._call("confirm_terminal", completion) is None)
        self._require_live(_Phase.CONFIRMING)
        confirmed = _sample(self._scope.approval.deadline_boottime_ns)
        _require(type(confirmed) is int and observed <= confirmed < self._scope.approval.deadline_boottime_ns)
        self._require_live(_Phase.CONFIRMING)
        self._phase = _Phase.RETIRING

    def _data_closed(self) -> bool:
        scope = self._scope
        if not self._same_owner() or scope is None:
            return False
        retirement = scope.data_retirement
        if retirement is not None and (
            retirement.socket_closed(scope.connection) is not True or not self._same_owner()
        ):
            return False
        return scope.connection.fileno() == -1 and self._same_owner()

    def _known_closed(self) -> bool:
        try:
            return self._data_closed()
        except Exception:
            return False
        except BaseException as interruption:
            if self._same_owner():
                self._phase = _Phase.QUARANTINED
            interruption.__suppress_context__ = True
            raise

    def _commit_closed(self) -> None:
        self._phase = _Phase.CLOSED
        self._scope = self._owner = None

    def _require_final_closed(self) -> None:
        self._require_creator()
        try:
            closed = self._data_closed()
        except Exception:
            if not self._same_owner():
                raise OrdinaryInstalledClientRefused() from None
            self._phase = _Phase.QUARANTINED
            raise OrdinaryInstalledClientCloseUncertain() from None
        except BaseException as error:
            if self._same_owner():
                self._phase = _Phase.QUARANTINED
            error.__suppress_context__ = True
            raise
        self._require_creator()
        if not closed:
            self._phase = _Phase.QUARANTINED
            raise OrdinaryInstalledClientCloseUncertain() from None

    def _ordinary_failure(self, error: Exception):
        phase = self._phase
        close_uncertain = phase is _Phase.QUARANTINED or isinstance(
            error, (OrdinaryParentEntryCloseUncertain, OrdinaryInstalledClientCloseUncertain),
        )
        known_closed = not close_uncertain and self._known_closed()
        self._require_creator()
        if not known_closed:
            self._phase = _Phase.QUARANTINED
            raise OrdinaryInstalledClientCloseUncertain() from None
        self._commit_closed()
        if isinstance(error, OrdinaryParentEntryRefused) and phase is _Phase.TRANSFERRING:
            raise OrdinaryInstalledClientRefused() from None
        if phase in (_Phase.TRANSFERRING, _Phase.CONFIRMING_TRANSFER):
            raise OrdinaryInstalledClientTransferUncertain() from None
        raise OrdinaryInstalledClientTerminalUncertain() from None

    def _fail_ordinary(self, error: Exception, parent_constructed: bool) -> None:
        if not self._same_owner():
            raise OrdinaryInstalledClientRefused() from None
        if not parent_constructed:
            self._commit_closed()
            raise OrdinaryInstalledClientRefused() from None
        self._ordinary_failure(error)

    def _settle_interruption(self, parent_constructed: bool) -> None:
        if not self._same_owner():
            return
        if not parent_constructed:
            self._commit_closed()
        elif self._phase is not _Phase.QUARANTINED:
            self._phase = _Phase.QUARANTINED
            closed = False
            # A second interruption during corroboration must preserve the one being unwound.
            with suppress(BaseException):
                closed = self._known_closed()
            if closed and self._same_owner():
                self._commit_closed()

    def run(self, argv: tuple[str, ...], /) -> _InstalledOutcome:
        self._begin()
        parent_constructed = False
        try:
            before, _ = self._prepare(argv)
            retirement = self._scope.data_retirement
            options = {} if retirement is None else {"data_retirement": retirement}
            attempt = _ProtectedParentEntryAttempt(
                self._scope.connection, approval=self._scope.approval,
                expected_attempt_id=self._scope.expected_attempt_id, stop=self._scope.stop,
                require_current=self._guarded_require_current, **options,
            )
            parent_constructed = True
            self._phase = _Phase.TRANSFERRING
            with attempt.transfer(argv) as receipt:
                self._confirm_transfer(receipt)
                completion, observed = self._observe(receipt, before)
                self._confirm(completion, observed)
            _require(self._phase is _Phase.RETIRING and not self._poisoned)
            self._require_creator()
            self._require_final_closed()
            self._require_live(_Phase.RETIRING)
            if retirement is not None:
                _require(retirement.normally_retired(self._scope.connection) is True)
                self._require_live(_Phase.RETIRING)
            outcome = (_InstalledOutcome.COMPLETED if completion.status == "completed"
                       else _InstalledOutcome.REFUSED)
            self._commit_closed()
            return outcome
        except Exception as error:
            self._fail_ordinary(error, parent_constructed)
        except BaseException as interruption:
            self._settle_interruption(parent_constructed)
            interruption.__suppress_context__ = True
            raise
        finally:
            self._leave()

    def close(self) -> None:
        self._require_creator()
        if self._active:
            self._poisoned = True
            raise OrdinaryInstalledClientRefused() from None
        if self._phase is _Phase.CLOSED:
            return
        if self._phase is _Phase.QUARANTINED:
            raise OrdinaryInstalledClientCloseUncertain() from None
        _require(self._phase is _Phase.FRESH)
        self._commit_closed()
