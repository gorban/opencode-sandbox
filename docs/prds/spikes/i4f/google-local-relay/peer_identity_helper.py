"""One-shot synthetic relay-side peer observation for an isolated guest.

The helper has no provider imports or credential paths. It connects only to the
inert socket mounted at /provider/provider.sock. It never interprets its peer
as production authority.
"""

import json
import os
import socket
import struct
import sys
import time

from peer_identity_control import EvidenceError, observe_peer


SOCKET = "/provider/provider.sock"
_NONCE_BYTES = 32
_MAX_REPLY = 8192
_LENGTH = struct.Struct("!I")


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise EvidenceError("Synthetic helper exceeded its total deadline")
    return remaining


def _read_exact(channel, size, deadline):
    if type(size) is not int or not 0 <= size <= _NONCE_BYTES:
        raise EvidenceError("Invalid synthetic frame size")
    body = bytearray()
    while len(body) < size:
        channel.settimeout(_remaining(deadline))
        chunk = channel.recv(size - len(body))
        if not chunk:
            raise EvidenceError("Synthetic channel closed early")
        body.extend(chunk)
    return bytes(body)


def one_exchange(channel, deadline=None):
    """Receive the controller's nonce only after connection and local sampling."""
    if deadline is None:
        deadline = time.monotonic() + 15
    observation = observe_peer(channel)
    nonce = _read_exact(channel, _NONCE_BYTES, deadline)
    record = {
        "schema": "google-peer-identity-helper-v1",
        "role": "relay-observed",
        "endpoint_sequence": "prebound_identity_control",
        "production_held_start_qualified": False,
        "production_verdict": "UNQUALIFIED",
        "nonce_hex": nonce.hex(),
        "observation": observation,
    }
    payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(payload) > _MAX_REPLY:
        raise EvidenceError("Synthetic observation exceeded its frame budget")
    channel.settimeout(_remaining(deadline))
    channel.sendall(_LENGTH.pack(len(payload)) + payload)
    channel.settimeout(_remaining(deadline))
    if channel.recv(1):
        raise EvidenceError("Unexpected additional synthetic input")
    return record


def main():
    if sys.argv != [sys.argv[0]] or os.environ.get("HOME") not in (None, "/nonexistent"):
        raise EvidenceError("Unexpected helper invocation or home")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        deadline = time.monotonic() + 15
        channel.settimeout(_remaining(deadline))
        channel.connect(SOCKET)
        one_exchange(channel, deadline)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
