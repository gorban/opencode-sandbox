"""Fixed-path bridge source for the private client. No production installation."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import signal
import socket
import stat
import sys

from fixture_case import FixtureRefused
from fixture_peer import CLIENT_FD, RETIRED_STATUS, fd_layout, remaining, socket_identity
from oc_providers.ordinary_entry_client import (
    ClaimedEntryAttempt, OrdinaryEntryClientRefused, transfer_ordinary_client_request,
)
from oc_providers.ordinary_entry_codec import decode_ordinary_launch_intent
from oc_providers.prepared_route import _opaque_id


BOOTSTRAP = Path("/fixture/client-intent.json")
MAX_BOOTSTRAP = 512
REFUSED_STATUS = 77
MISMATCH_STATUS = 79


@dataclass(frozen=True, slots=True, repr=False)
class ClientBootstrap:
    attempt: str
    cutoff_ns: int
    approved_record: bytes


def _bootstrap(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BOOTSTRAP or not raw.isascii():
        raise FixtureRefused()
    record = json.loads(raw)
    if type(record) is not dict or tuple(record) != ("attempt", "cutoff_ns", "intent"):
        raise FixtureRefused()
    # Requiring this exact encoding also refuses duplicate keys and extra records.
    canonical = json.dumps(record, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if raw != canonical:
        raise FixtureRefused()
    attempt, cutoff_ns, intent = record.values()
    if not _opaque_id(attempt) or type(intent) is not str or not intent.isascii():
        raise FixtureRefused()
    remaining(cutoff_ns)
    approved_record = intent.encode("ascii")
    decode_ordinary_launch_intent(approved_record)
    return ClientBootstrap(attempt, cutoff_ns, approved_record)


class _PreissuedClientAttempt:
    def __init__(self, connection, bootstrap):
        self._connection = connection
        self._bootstrap = bootstrap
        self.scope_refused = False

    def claim_entry_attempt(self, intent, /):
        connection, self._connection = self._connection, None
        expected = decode_ordinary_launch_intent(self._bootstrap.approved_record)
        if connection is None:
            raise FixtureRefused()
        if expected != intent:
            self.scope_refused = True
            raise FixtureRefused()
        return ClaimedEntryAttempt(connection, expected, self._bootstrap.attempt, self._bootstrap.cutoff_ns)


def _require_fd(bootstrap):
    remaining(bootstrap.cutoff_ns)
    # Python may initialize LC_CTYPE after exec. Inspect the original exec
    # environment and the actual three null descriptors independently.
    with open("/proc/self/environ", "rb") as origin:
        if origin.read(1):
            raise FixtureRefused()
    null = os.stat("/dev/null")
    if not stat.S_ISCHR(null.st_mode) or null.st_rdev != os.makedev(1, 3):
        raise FixtureRefused()
    if any(not os.path.samestat(os.fstat(descriptor), null) for descriptor in (0, 1, 2)):
        raise FixtureRefused()
    if fd_layout() != {0, 1, 2, CLIENT_FD}:
        raise FixtureRefused()
    return socket_identity(os.fstat(CLIENT_FD))


def _stop():
    os.kill(os.getpid(), signal.SIGSTOP)


def run_bridge(argv, bootstrap):
    """Hold the sole alias twice, then retire only on the controller's release."""
    identity = _require_fd(bootstrap)
    # The controller compares its independent identity against this fd while stopped.
    _stop()
    if _require_fd(bootstrap) != identity:
        raise FixtureRefused()
    with socket.socket(fileno=CLIENT_FD) as connection:
        connection.setblocking(False)
        os.set_inheritable(CLIENT_FD, False)
        if connection.getblocking() or os.get_blocking(CLIENT_FD) or os.get_inheritable(CLIENT_FD):
            raise FixtureRefused()
        owner = _PreissuedClientAttempt(connection, bootstrap)
        try:
            result = transfer_ordinary_client_request(argv, expected_attempt_id=bootstrap.attempt, owner=owner)
        except OrdinaryEntryClientRefused:
            if not owner.scope_refused:
                raise
            _stop()
            remaining(bootstrap.cutoff_ns)
            return MISMATCH_STATUS
        if result.connection is not connection or result.attempt_id != bootstrap.attempt:
            raise FixtureRefused()
        _stop()
        remaining(bootstrap.cutoff_ns)
    return RETIRED_STATUS


def main():
    try:
        descriptor = os.open(BOOTSTRAP, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            raw = os.read(descriptor, MAX_BOOTSTRAP + 1)
        finally:
            os.close(descriptor)
        return run_bridge(tuple(sys.argv[1:]), _bootstrap(raw))
    except Exception:
        return REFUSED_STATUS
