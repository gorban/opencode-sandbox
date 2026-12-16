"""Drive one protected ordinary-entry transfer under an in-process host owner."""

from contextlib import suppress
import ctypes
from dataclasses import dataclass
from enum import Enum, auto
from hashlib import sha256
from os import getpid
import socket
from struct import pack
from threading import Event, current_thread
from typing import TYPE_CHECKING, Literal, Protocol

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

if TYPE_CHECKING:
    from .ordinary_installed_acquisition import _ForegroundAdoption, _TerminalAdoption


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


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _PendingTerminal:
    receipt: _EntryTransferReceipt
    completion: _TerminalCompletion
    foreground_adoption: "_ForegroundAdoption"
    terminal_adoption: "_TerminalAdoption"

    def __repr__(self) -> str:
        return "_PendingTerminal(<redacted>)"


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
    RETIRING = auto()
    ADOPTING = auto()
    OBSERVING = auto()
    CONFIRMING = auto()
    CLOSED = auto()
    QUARANTINED = auto()


def _require(condition: bool) -> None:
    if not condition:
        raise OrdinaryInstalledClientRefused() from None


def _u64(value: object) -> bool:
    return type(value) is int and 0 < value < _MAX_U64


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
    adopted: int, observed: int, active_cutoff: int,
) -> None:
    _require(type(completion) is _TerminalCompletion)
    _require(all(_u64(value) for value in (adopted, observed, active_cutoff)))
    identifiers = (
        completion.attempt_id, completion.workspace_id, completion.seat_id,
        completion.foreground_generation, completion.boot_id, completion.resume_epoch,
        completion.completion_id,
    )
    _require(all(_opaque_id(value) for value in identifiers))
    _require(type(completion.status) is str and completion.status in ("completed", "refused"))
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
    _require(actual == expected and _u64(completion.completed_at_boottime_ns))
    _require(adopted < completion.completed_at_boottime_ns <= observed < active_cutoff)
    _require(_terminal_digest(completion) == completion.terminal_commitment)


def _terminal_exit_status(outcome: _InstalledOutcome, /) -> int:
    _require(type(outcome) is _InstalledOutcome)
    return 0 if outcome is _InstalledOutcome.COMPLETED else 64


class _InstalledAdapter(_InstalledEntryOwner):
    """Retain the original bridge and the values it returns across local close."""

    __slots__ = (
        "handoff", "bridge", "scope", "latched", "pid", "thread", "_forwarded", "_forwarding", "_poisoned",
        "_receipt", "_foreground", "_completion", "_observation", "_terminal", "_pending",
    )

    def __init__(self, handoff, latched, /):
        from .ordinary_installed_acquisition import _BootstrapHandoff, _RemoteEntryCurrentness

        _require(type(handoff) is _BootstrapHandoff and callable(latched))
        bridge = handoff.currentness
        _require(type(bridge) is _RemoteEntryCurrentness)
        self.pid, self.thread = getpid(), current_thread()
        self.handoff, self.bridge, self.latched = handoff, bridge, latched
        stop = handoff.stop
        _require(type(stop) is Event and self._same_owner() and not Event.is_set(stop))
        status = latched()
        _require(type(status) is int and status == 0 and self._same_owner() and not Event.is_set(stop))
        self.scope = handoff.entry_scope()
        self._require_binding()
        _require(self.scope.stop is bridge.stop)
        self._forwarded = set()
        self._forwarding = self._poisoned = False
        self._receipt = self._foreground = self._completion = self._observation = self._terminal = self._pending = None

    def _same_owner(self) -> bool:
        return getpid() == self.pid and current_thread() is self.thread

    def _require_binding(self) -> None:
        _require(self._same_owner())
        handoff, scope = self.handoff, self.scope
        _validate_scope_shape(scope)
        _require(scope.data_retirement is self.bridge is handoff.currentness
                 and scope.connection is handoff.connection and scope.approval is handoff.approval
                 and scope.stop is handoff.stop
                 and (scope.expected_attempt_id, scope.workspace_id, scope.seat_id, scope.foreground_generation,
                      scope.boot_id, scope.resume_epoch, scope.invocation_sha256)
                 == (handoff.expected_attempt_id, handoff.workspace_id, handoff.seat_id, handoff.foreground_generation,
                     handoff.boot_id, handoff.resume_epoch, handoff.invocation_sha256))

    def _require_live(self) -> None:
        _require(self._same_owner() and not self._poisoned and not Event.is_set(self.scope.stop))
        status = self.latched()
        _require(type(status) is int and status == 0 and self._same_owner()
                 and not self._poisoned and not Event.is_set(self.scope.stop))

    def _forward(self, operation, *args, **kwargs):
        _require(self._same_owner())
        if self._forwarding or operation in self._forwarded:
            self._poisoned = True
            raise OrdinaryInstalledClientRefused() from None
        self._forwarded.add(operation)
        self._forwarding = True
        try:
            self._require_live()
            result = getattr(self.bridge, operation)(*args, **kwargs)
            self._require_live()
            return result
        finally:
            if self._same_owner():
                self._forwarding = False

    def require_current(self, approval: _EntryApproval, /) -> None:
        _require(approval is self.scope.approval)
        _require(self._forward("require_current", approval) is None)

    def confirm_transfer(self, approval: _EntryApproval, receipt: _EntryTransferReceipt, /) -> None:
        _require(approval is self.scope.approval and type(receipt) is _EntryTransferReceipt)
        _require(self._forward("confirm_transfer", approval, receipt) is None)
        self._receipt = receipt

    def adopt_foreground(self, receipt: _EntryTransferReceipt, /, *, invocation_sha256: str):
        from .ordinary_installed_acquisition import _ForegroundAdoption

        self._require_receipt(receipt, invocation_sha256)
        adopted = self._forward("adopt_foreground", receipt, invocation_sha256=invocation_sha256)
        _require(type(adopted) is _ForegroundAdoption and all(_u64(value) for value in (
            adopted.adopted_ns, adopted.short_cutoff_ns, adopted.active_cutoff_ns,
        )))
        _require(adopted.adopted_ns < adopted.short_cutoff_ns < adopted.active_cutoff_ns
                 and adopted.short_cutoff_ns <= self.scope.approval.deadline_boottime_ns)
        self._foreground = adopted
        return adopted

    def _require_receipt(self, receipt: _EntryTransferReceipt, invocation_sha256: str) -> None:
        _require(type(receipt) is _EntryTransferReceipt and receipt is self._receipt
                 and type(invocation_sha256) is str and invocation_sha256 == self.scope.invocation_sha256)

    def observe_terminal(self, receipt: _EntryTransferReceipt, /, *, invocation_sha256: str) -> _TerminalCompletion:
        self._require_receipt(receipt, invocation_sha256)
        _require(self._foreground is not None)
        completion = self._forward("observe_terminal", receipt, invocation_sha256=invocation_sha256)
        _require(type(completion) is _TerminalCompletion)
        self._completion = completion
        return completion

    def record_observation(self, completion: _TerminalCompletion, observed: int, /) -> None:
        _require(self._same_owner() and self._observation is None and "confirm_terminal" not in self._forwarded
                 and type(completion) is _TerminalCompletion and completion is self._completion and _u64(observed))
        _require(_u64(completion.completed_at_boottime_ns)
                 and completion.completed_at_boottime_ns <= observed < self._foreground.active_cutoff_ns)
        self._observation = (completion, observed)

    def confirm_terminal(self, completion: _TerminalCompletion, /) -> None:
        from .ordinary_installed_acquisition import _TerminalAdoption

        _require(self._same_owner() and self._observation is not None and completion is self._completion)
        original, observed = self._observation
        _require(completion is original)
        self._observation = None
        terminal = self._forward("confirm_terminal", completion, observed_floor_ns=observed)
        _require(type(terminal) is _TerminalAdoption and _u64(terminal.confirmed_ns)
                 and _u64(terminal.cleanup_cutoff_ns))
        _require(observed <= terminal.confirmed_ns < self._foreground.active_cutoff_ns
                 and 0 < terminal.cleanup_cutoff_ns - terminal.confirmed_ns <= 500_000_000)
        self._terminal = terminal

    def take_pending(self, receipt, completion, foreground, /) -> _PendingTerminal:
        _require(self._same_owner() and self._terminal is not None and self._pending is None
                 and receipt is self._receipt and completion is self._completion and foreground is self._foreground)
        self._pending = _PendingTerminal(receipt, completion, foreground, self._terminal)
        return self._pending

    def matches_pending(self, pending: _PendingTerminal, /) -> bool:
        return (type(pending) is _PendingTerminal and pending is self._pending
                and pending.receipt is self._receipt and pending.completion is self._completion
                and pending.foreground_adoption is self._foreground and pending.terminal_adoption is self._terminal)


class _InstalledOrdinaryClient:
    __slots__ = (
        "_scope", "_owner", "_pid", "_thread", "_phase", "_active", "_callback", "_poisoned",
    )

    def __init__(self, adapter: _InstalledAdapter, /):
        try:
            _require(type(adapter) is _InstalledAdapter)
            adapter._require_binding()
        except Exception:
            raise OrdinaryInstalledClientRefused() from None
        except BaseException as error:
            error.__suppress_context__ = True
            raise
        self._scope, self._owner = adapter.scope, adapter
        self._pid, self._thread = adapter.pid, adapter.thread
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
        _require(self._phase is phase and not self._poisoned)
        self._owner._require_live()
        _require(self._phase is phase and not self._poisoned)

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

    def _call(self, phase: _Phase, operation, *args, **kwargs):
        self._require_creator()
        if self._callback is not None:
            self._poisoned = True
            raise OrdinaryInstalledClientRefused() from None
        self._callback = operation
        try:
            self._require_live(phase)
            result = operation(*args, **kwargs)
            self._require_live(phase)
            return result
        finally:
            if self._same_owner():
                self._callback = None

    def _guarded_require_current(self, approval: _EntryApproval, /) -> None:
        self._require_creator()
        _require(self._scope is not None and approval is self._scope.approval)
        _require(self._call(_Phase.TRANSFERRING, self._owner.require_current, approval) is None)

    def _prepare(self, argv: tuple[str, ...]) -> int:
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
        return before

    def _confirm_transfer(self, receipt: _EntryTransferReceipt) -> None:
        self._require_creator()
        _require(self._phase is _Phase.TRANSFERRING)
        self._phase = _Phase.CONFIRMING_TRANSFER
        _require(type(receipt) is _EntryTransferReceipt)
        _require((receipt.attempt_id, receipt.approval_sha256)
                 == (self._scope.expected_attempt_id, self._scope.approval.approval_sha256))
        _require(self._call(_Phase.CONFIRMING_TRANSFER, self._owner.confirm_transfer,
                            self._scope.approval, receipt) is None)
        self._phase = _Phase.RETIRING

    def _observe(self, receipt: _EntryTransferReceipt, foreground) -> tuple[_TerminalCompletion, int]:
        self._require_live(_Phase.ADOPTING)
        self._phase = _Phase.OBSERVING
        completion = self._call(_Phase.OBSERVING, self._owner.observe_terminal, receipt,
                                invocation_sha256=self._scope.invocation_sha256)
        observed = _sample(foreground.active_cutoff_ns)
        self._require_live(_Phase.OBSERVING)
        _validate_completion(completion, self._scope, foreground.adopted_ns, observed, foreground.active_cutoff_ns)
        return completion, observed

    def _confirm(self, completion: _TerminalCompletion, observed: int) -> None:
        self._require_live(_Phase.OBSERVING)
        self._phase = _Phase.CONFIRMING
        self._owner.record_observation(completion, observed)
        _require(self._call(_Phase.CONFIRMING, self._owner.confirm_terminal, completion) is None)

    def _data_closed(self) -> bool:
        scope = self._scope
        if not self._same_owner() or scope is None:
            return False
        return (self._owner.bridge.socket_closed(scope.connection) is True and self._same_owner()
                and scope.connection.fileno() == -1 and self._same_owner())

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
        close_uncertain = phase in (_Phase.PREPARED, _Phase.QUARANTINED) or isinstance(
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

    def _fail_ordinary(self, error: Exception, parent_handoff_begun: bool) -> None:
        if not self._same_owner():
            raise OrdinaryInstalledClientRefused() from None
        if not parent_handoff_begun:
            self._commit_closed()
            raise OrdinaryInstalledClientRefused() from None
        self._ordinary_failure(error)

    def _settle_interruption(self, parent_handoff_begun: bool) -> None:
        if not self._same_owner():
            return
        if not parent_handoff_begun:
            self._commit_closed()
        elif self._phase is _Phase.PREPARED:
            self._phase = _Phase.QUARANTINED
        elif self._phase is not _Phase.QUARANTINED:
            self._phase = _Phase.QUARANTINED
            closed = False
            # A second interruption during corroboration must preserve the one being unwound.
            with suppress(BaseException):
                closed = self._known_closed()
            if closed and self._same_owner():
                self._commit_closed()

    def run(self, argv: tuple[str, ...], /) -> _PendingTerminal:
        self._begin()
        parent_handoff_begun = False

        def begin_parent(begin):
            nonlocal parent_handoff_begun
            parent_handoff_begun = True
            return begin()

        try:
            before = self._prepare(argv)
            bridge = self._owner.bridge
            _require(self._call(_Phase.PREPARED, begin_parent, bridge.begin_parent) is None)
            attempt = _ProtectedParentEntryAttempt(
                self._scope.connection, approval=self._scope.approval,
                expected_attempt_id=self._scope.expected_attempt_id, stop=self._scope.stop,
                require_current=self._guarded_require_current, data_retirement=bridge,
            )
            self._require_live(_Phase.PREPARED)
            self._phase = _Phase.TRANSFERRING
            with attempt.transfer(argv) as receipt:
                self._confirm_transfer(receipt)
            self._call(_Phase.RETIRING, self._require_final_closed)
            _require(self._call(_Phase.RETIRING, bridge.normally_retired, self._scope.connection) is True)
            self._phase = _Phase.ADOPTING
            foreground = self._call(_Phase.ADOPTING, self._owner.adopt_foreground, receipt,
                                    invocation_sha256=self._scope.invocation_sha256)
            _require(before <= foreground.adopted_ns)
            completion, observed = self._observe(receipt, foreground)
            self._confirm(completion, observed)
            pending = self._owner.take_pending(receipt, completion, foreground)
            self._require_live(_Phase.CONFIRMING)
            self._commit_closed()
            return pending
        except Exception as error:
            self._fail_ordinary(error, parent_handoff_begun)
        except BaseException as interruption:
            self._settle_interruption(parent_handoff_begun)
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


def _native_ports(ports):
    from .ordinary_issuer_peer import _BoundPeerfd

    width = 8 * ctypes.sizeof(ctypes.c_void_p)
    _require(type(ports) is tuple and len(ports) == 4
             and all(type(address) is int and 0 < address < 1 << width for address in ports)
             and len(set(ports)) == 4)
    peer_address, bind_address, unbind_address, latch_address = ports
    bind = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int)(bind_address)
    unbind = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_uint64)(unbind_address)
    latch = ctypes.CFUNCTYPE(ctypes.c_int)(latch_address)

    def bind_wake(fd):
        _require(type(fd) is int and 3 <= fd <= (1 << 31) - 1)
        return _native_code(bind(fd), (0, -1))

    def unbind_wake(deadline):
        _require(_u64(deadline))
        return _native_code(unbind(deadline), (0, -1))

    def latched():
        return _native_code(latch(), (0, 2, 15))

    def new_peerfd():
        return _BoundPeerfd(peer_address)

    return new_peerfd, bind_wake, unbind_wake, latched


def _native_code(code, allowed):
    _require(type(code) is int and code in allowed)
    return code


def _settle_entry(bridge):
    try:
        from .ordinary_installed_acquisition import _DataDisposition, _EntrySettlement, _RemoteEntryCurrentness

        if type(bridge) is not _RemoteEntryCurrentness:
            raise OrdinaryInstalledClientCloseUncertain() from None
        settlement = bridge.settle_entry()
        if type(settlement) is not _EntrySettlement:
            raise OrdinaryInstalledClientCloseUncertain() from None
        flags = (
            settlement.final_writer, settlement.final_read, settlement.orderly_ack, settlement.joined,
            settlement.wake_quiescent, settlement.unbound, settlement.control_closed,
            settlement.control_peer_closed, settlement.wake_closed, settlement.cancelled,
        )
        if (settlement.data is not _DataDisposition.VOID or any(type(flag) is not bool for flag in flags)
                or settlement.wake_quiescent is not settlement.unbound
                or not all((settlement.joined, settlement.control_closed,
                            settlement.control_peer_closed, settlement.wake_closed))
                or (settlement.final_ns is not None and not _u64(settlement.final_ns))):
            raise OrdinaryInstalledClientCloseUncertain() from None
        return settlement
    except (OrdinaryInstalledClientCloseUncertain, OrdinaryInstalledClientTerminalUncertain):
        raise
    except Exception:
        # An unexpected settlement failure cannot establish disposal. The bridge retains custody.
        raise OrdinaryInstalledClientCloseUncertain() from None


def _entry_rank(error) -> int:
    # The order a failed entry reports in: an interruption, then close uncertainty, then any other failure. On a tie
    # the primary failure is reported ahead of the cleanup failure.
    if not isinstance(error, Exception):
        return 0
    return 1 if isinstance(error, OrdinaryInstalledClientCloseUncertain) else 2


def _settled_outcome(adapter, pending, settlement) -> _InstalledOutcome:
    adapter._require_binding()
    _require(adapter.matches_pending(pending))
    adapter._require_live()
    terminal = pending.terminal_adoption
    _require(settlement.final_writer and settlement.final_read and settlement.orderly_ack
             and settlement.wake_quiescent and settlement.unbound and not settlement.cancelled
             and _u64(settlement.final_ns) and terminal.confirmed_ns <= settlement.final_ns < terminal.cleanup_cutoff_ns)
    return (_InstalledOutcome.COMPLETED if pending.completion.status == "completed" else _InstalledOutcome.REFUSED)


def _run_installed(acquisition, words, latched, /) -> _InstalledOutcome:
    from .ordinary_installed_acquisition import _BootstrapHandoff

    creator_pid, creator_thread = getpid(), current_thread()
    handoff = bridge = adapter = pending = settlement = primary = None
    try:
        handoff = acquisition.acquire(words)
        _require(type(handoff) is _BootstrapHandoff)
        bridge = handoff.currentness
        _require(getpid() == creator_pid and current_thread() is creator_thread)
        adapter = _InstalledAdapter(handoff, latched)
        _require(adapter.bridge is bridge)
        pending = _InstalledOrdinaryClient(adapter).run(words)
    except BaseException as error:
        if handoff is None:
            error.__cause__ = None  # Nothing to settle: `raise primary from None`
            error.__suppress_context__ = True
            raise
        primary = error
    finally:
        # This is the sole cleanup dispatch for a returned handoff, including a failed scope or driver. Its failure is
        # raised in place only when it outranks the primary failure.
        if handoff is not None and getpid() == creator_pid and current_thread() is creator_thread:
            try:
                settlement = _settle_entry(bridge)
            except BaseException as error:
                if primary is None or _entry_rank(error) < _entry_rank(primary):
                    error.__cause__ = None  # What `raise cleanup from None` set
                    error.__suppress_context__ = True
                    raise
    if primary is not None:
        raise primary from None
    _require(getpid() == creator_pid and current_thread() is creator_thread and settlement is not None)
    return _settled_outcome(adapter, pending, settlement)


def _installed_main(words, ports, /) -> int:
    try:
        _require(type(words) is tuple)
        parse_ordinary_launch_args(words)
        new_peerfd, bind_wake, unbind_wake, latched = _native_ports(ports)
        from .ordinary_installed_acquisition import _InstalledAcquisition, _installed_acquisition

        _require(latched() == 0)
        acquisition = _installed_acquisition(words, new_peerfd, bind_wake, unbind_wake, latched)
        _require(type(acquisition) is _InstalledAcquisition)
        return _terminal_exit_status(_run_installed(acquisition, words, latched))
    except Exception:
        return 64
