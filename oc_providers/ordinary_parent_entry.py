"""Own one protected parent's already-open ordinary entry connection."""

from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from enum import Enum, auto
import os
import socket
import stat
from threading import Event, current_thread
from typing import NoReturn, Protocol

from .contracts import ProviderIntegrityError
from .ordinary_entry_client import (
    ClaimedEntryAttempt,
    OrdinaryEntryClientRefused,
    OrdinaryEntryClientTransferUncertain,
    TransferredOrdinaryClientRequest,
    transfer_ordinary_client_request,
)
from .ordinary_entry_codec import OrdinaryLaunchIntent
from .ordinary_entry_transport import _connection_fd, _retire, _sample
from .prepared_route import _digest, _opaque_id


class OrdinaryParentEntryRefused(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_parent_entry_refused")


class OrdinaryParentEntryTransferUncertain(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_parent_entry_transfer_uncertain")


class OrdinaryParentEntryCloseUncertain(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_parent_entry_close_uncertain")


@dataclass(frozen=True, slots=True, repr=False)
class _EntryApproval:
    intent: OrdinaryLaunchIntent
    attempt_id: str
    approval_sha256: str
    deadline_boottime_ns: int
    device: int
    inode: int

    def __repr__(self) -> str:
        return "_EntryApproval(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _EntryTransferReceipt:
    attempt_id: str
    approval_sha256: str

    def __repr__(self) -> str:
        return "_EntryTransferReceipt(<redacted>)"


class _RequireEntryCurrent(Protocol):
    def __call__(self, approval: _EntryApproval, /) -> None: ...


class _Phase(Enum):
    READY = auto()
    DRIVING = auto()
    CHECKING = auto()
    EXPORTED = auto()
    ADOPTED = auto()
    CLOSED = auto()
    QUARANTINED = auto()


_ACTIVE = (_Phase.DRIVING, _Phase.CHECKING, _Phase.EXPORTED, _Phase.ADOPTED)


def _require(condition: bool) -> None:
    if not condition:
        raise OrdinaryParentEntryRefused() from None


def _validate_approval(approval: _EntryApproval, expected_attempt_id: str) -> None:
    _require(type(approval) is _EntryApproval and type(approval.intent) is OrdinaryLaunchIntent)
    OrdinaryLaunchIntent.__post_init__(approval.intent)
    _require(_opaque_id(expected_attempt_id) and _opaque_id(approval.attempt_id)
             and approval.attempt_id == expected_attempt_id and _digest(approval.approval_sha256))
    _require(type(approval.deadline_boottime_ns) is int and approval.deadline_boottime_ns > 0)
    _require(type(approval.device) is int and 0 <= approval.device < (1 << 64)
             and type(approval.inode) is int and 0 < approval.inode < (1 << 64))


def _verify_socket_identity(connection: socket.socket, fd: int, approval: _EntryApproval) -> None:
    _require(connection.fileno() == fd)
    info = os.fstat(fd)
    _require(stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == (approval.device, approval.inode)
             and connection.fileno() == fd)


class _ProtectedParentEntryAttempt:
    """Consume one already-held parent approval under the original owner guard."""

    __slots__ = ("_connection", "_approval", "_expected_attempt_id", "_stop", "_require_current", "_fd",
                 "_pid", "_thread", "_phase", "_poisoned", "_last_clock")

    def __init__(
        self, connection: socket.socket, /, *, approval: _EntryApproval,
        expected_attempt_id: str, stop: Event, require_current: _RequireEntryCurrent,
    ) -> None:
        try:
            pid, thread = os.getpid(), current_thread()
            _validate_approval(approval, expected_attempt_id)
            _require(type(connection) is socket.socket and type(stop) is Event and callable(require_current))
            fd = _connection_fd(connection, approval.deadline_boottime_ns)
            _verify_socket_identity(connection, fd, approval)
            _require(os.getpid() == pid and current_thread() is thread)
        except Exception:
            raise OrdinaryParentEntryRefused() from None
        except BaseException as error:
            error.__suppress_context__ = True
            raise

        self._pid, self._thread = pid, thread
        self._connection, self._fd = connection, fd
        self._approval, self._expected_attempt_id = approval, expected_attempt_id
        self._stop, self._require_current = stop, require_current
        self._phase, self._poisoned, self._last_clock = _Phase.READY, False, 0

    def __repr__(self) -> str:
        return "_ProtectedParentEntryAttempt(<redacted>)"

    def _same_owner(self) -> bool:
        return os.getpid() == self._pid and current_thread() is self._thread

    def _deny_operation(self) -> NoReturn:
        if self._phase in _ACTIVE:
            self._poisoned = True
        if self._phase is _Phase.QUARANTINED:
            raise OrdinaryParentEntryCloseUncertain() from None
        raise OrdinaryParentEntryRefused() from None

    def _require_unstopped(self) -> None:
        _require(self._same_owner() and not self._poisoned and not Event.is_set(self._stop))

    def _require_live(self) -> None:
        self._require_unstopped()
        now = _sample(self._approval.deadline_boottime_ns)
        _require(self._last_clock <= now)
        self._require_unstopped()
        self._last_clock = now

    def _check_original(self) -> None:
        fd = _connection_fd(self._connection, self._approval.deadline_boottime_ns)
        _require(fd == self._fd)
        _verify_socket_identity(self._connection, fd, self._approval)

    def claim_entry_attempt(self, intent: OrdinaryLaunchIntent, /) -> ClaimedEntryAttempt:
        _require(self._same_owner())
        if self._phase is not _Phase.DRIVING:
            self._deny_operation()
        self._phase = _Phase.CHECKING
        approval = self._approval
        _require(type(intent) is OrdinaryLaunchIntent)
        OrdinaryLaunchIntent.__post_init__(intent)
        _require(intent == approval.intent)
        self._require_live()
        self._check_original()
        _require(self._require_current(approval) is None)
        self._require_unstopped()
        self._check_original()
        self._require_live()
        claim = ClaimedEntryAttempt(self._connection, approval.intent, approval.attempt_id, approval.deadline_boottime_ns)
        self._phase = _Phase.EXPORTED
        return claim

    def _adopt_result(self, result: TransferredOrdinaryClientRequest) -> None:
        _require(self._same_owner() and self._phase is _Phase.EXPORTED)
        _require(type(result) is TransferredOrdinaryClientRequest and result.connection is self._connection
                 and _opaque_id(result.attempt_id) and result.attempt_id == self._expected_attempt_id)
        self._check_original()
        _require(self._same_owner())
        self._phase = _Phase.ADOPTED

    def _release_closed(self) -> None:
        self._phase = _Phase.CLOSED
        self._connection = None

    def _close_owned(self) -> None:
        if not self._same_owner():
            raise OrdinaryParentEntryCloseUncertain() from None
        # From this point an interrupted or failed close is terminal quarantine.
        self._phase = _Phase.QUARANTINED
        try:
            _verify_socket_identity(self._connection, self._fd, self._approval)
            _require(self._same_owner())
            closed = _retire(self._connection) is True and self._connection.fileno() == -1
        except Exception:
            raise OrdinaryParentEntryCloseUncertain() from None
        except BaseException as error:
            error.__suppress_context__ = True
            raise
        if not closed:
            raise OrdinaryParentEntryCloseUncertain() from None
        self._release_closed()

    def _corroborate_exported_close(self) -> None:
        self._phase = _Phase.QUARANTINED
        try:
            closed = self._connection.fileno() == -1
            _require(self._same_owner())
        except Exception:
            raise OrdinaryParentEntryCloseUncertain() from None
        except BaseException as error:
            error.__suppress_context__ = True
            raise
        if not closed:
            raise OrdinaryParentEntryCloseUncertain() from None
        self._release_closed()

    def _fail_transfer(self, error: Exception) -> NoReturn:
        if not self._same_owner():
            raise OrdinaryParentEntryCloseUncertain() from None
        phase = self._phase
        # Only the synchronous export hands custody away during the client call.
        if phase is not _Phase.EXPORTED:
            self._close_owned()
            if phase is _Phase.ADOPTED:
                raise OrdinaryParentEntryTransferUncertain() from None
            raise OrdinaryParentEntryRefused() from None
        if type(error) is OrdinaryEntryClientRefused:
            self._corroborate_exported_close()
            raise OrdinaryParentEntryRefused() from None
        if type(error) is OrdinaryEntryClientTransferUncertain:
            self._corroborate_exported_close()
            raise OrdinaryParentEntryTransferUncertain() from None
        self._phase = _Phase.QUARANTINED
        raise OrdinaryParentEntryCloseUncertain() from None

    def _interrupt_transfer(self) -> None:
        if not self._same_owner():
            return
        if self._phase is _Phase.EXPORTED:
            self._phase = _Phase.QUARANTINED
        else:
            with suppress(BaseException):
                self._close_owned()

    @contextmanager
    def transfer(self, argv: tuple[str, ...], /) -> Iterator[_EntryTransferReceipt]:
        _require(self._same_owner())
        if self._phase is not _Phase.READY:
            self._deny_operation()
        interrupted = False
        try:
            try:
                self._phase = _Phase.DRIVING
                result = transfer_ordinary_client_request(argv, expected_attempt_id=self._expected_attempt_id, owner=self)
                self._adopt_result(result)
                self._require_live()
                receipt = _EntryTransferReceipt(self._approval.attempt_id, self._approval.approval_sha256)
            except Exception as error:
                self._fail_transfer(error)
            except BaseException as error:
                self._interrupt_transfer()
                raise error from None
            yield receipt
        except BaseException as error:
            interrupted = not isinstance(error, Exception)
            if interrupted:
                raise error from None
            raise
        finally:
            if self._phase is _Phase.ADOPTED:
                if interrupted:
                    with suppress(BaseException):
                        self._close_owned()
                else:
                    self._close_owned()

    def retire(self) -> None:
        _require(self._same_owner())
        if self._phase is _Phase.CLOSED:
            return
        if self._phase is not _Phase.READY:
            self._deny_operation()
        self._close_owned()
