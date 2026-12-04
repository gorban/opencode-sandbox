"""Transfer one ordinary request under a protected parent's existing claim."""

from contextlib import contextmanager, suppress
from dataclasses import dataclass
import socket
from typing import Protocol

from .contracts import ProviderIntegrityError
from .ordinary_entry_codec import OrdinaryLaunchIntent, parse_ordinary_launch_args
from .ordinary_entry_transport import OrdinaryEntryTransportRefused, _retire, _sample, send_ordinary_request
from .prepared_route import _opaque_id


class OrdinaryEntryClientRefused(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_entry_client_refused")


class OrdinaryEntryClientTransferUncertain(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_entry_client_transfer_uncertain")


class OrdinaryEntryClientCloseUncertain(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_entry_client_close_uncertain")


@dataclass(frozen=True, slots=True, repr=False)
class ClaimedEntryAttempt:
    connection: socket.socket
    intent: OrdinaryLaunchIntent
    attempt_id: str
    deadline_boottime_ns: int

    def __repr__(self) -> str:
        return "ClaimedEntryAttempt(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class TransferredOrdinaryClientRequest:
    connection: socket.socket
    attempt_id: str

    def __repr__(self) -> str:
        return "TransferredOrdinaryClientRequest(<redacted>)"


class OrdinaryClientAttemptOwner(Protocol):
    def claim_entry_attempt(self, intent: OrdinaryLaunchIntent, /) -> ClaimedEntryAttempt:
        ...


def _require(condition: bool) -> None:
    if not condition:
        raise OrdinaryEntryClientRefused()


def _claimed_connection(claim: ClaimedEntryAttempt) -> socket.socket:
    if type(claim) is not ClaimedEntryAttempt:
        raise OrdinaryEntryClientCloseUncertain() from None
    connection = getattr(claim, "connection", None)
    if type(connection) is not socket.socket:
        raise OrdinaryEntryClientCloseUncertain() from None
    return connection


@contextmanager
def _custody(connection: socket.socket, on_closed: type[ProviderIntegrityError]):
    try:
        yield
    except Exception:
        if _retire(connection):
            raise on_closed() from None
        raise OrdinaryEntryClientCloseUncertain() from None
    except BaseException:
        # An in-progress interruption retains precedence over secondary close failures.
        with suppress(BaseException):
            _retire(connection)
        raise


def _validate_claim(claim: ClaimedEntryAttempt, intent: OrdinaryLaunchIntent, expected_attempt_id: str) -> int:
    _require(_opaque_id(claim.attempt_id) and claim.attempt_id == expected_attempt_id)
    _require(type(claim.intent) is OrdinaryLaunchIntent)
    OrdinaryLaunchIntent.__post_init__(claim.intent)
    _require(claim.intent == intent)
    deadline = claim.deadline_boottime_ns
    _require(type(deadline) is int and deadline > 0)
    _sample(deadline)
    return deadline


def transfer_ordinary_client_request(
    argv: tuple[str, ...],
    *,
    expected_attempt_id: str,
    owner: OrdinaryClientAttemptOwner,
) -> TransferredOrdinaryClientRequest:
    """Return private transfer evidence and the owned endpoint for outside settlement."""
    try:
        _require(_opaque_id(expected_attempt_id))
        intent = parse_ordinary_launch_args(argv)
        claim = owner.claim_entry_attempt(intent)
    except Exception:
        raise OrdinaryEntryClientRefused() from None

    connection = _claimed_connection(claim)
    with _custody(connection, OrdinaryEntryClientRefused):
        deadline = _validate_claim(claim, intent, expected_attempt_id)

    # The transport owns retirement as soon as it is invoked.
    try:
        returned = send_ordinary_request(connection, intent, deadline_boottime_ns=deadline)
    except Exception as error:
        if type(error) is OrdinaryEntryTransportRefused:
            raise OrdinaryEntryClientTransferUncertain() from None
        raise OrdinaryEntryClientCloseUncertain() from None

    with _custody(connection, OrdinaryEntryClientTransferUncertain):
        _require(returned is connection)
        return TransferredOrdinaryClientRequest(connection, expected_attempt_id)
