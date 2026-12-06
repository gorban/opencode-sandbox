"""Run two fixed denial controls under the plan's acquisition UID.

The private supervisor supplies an independently verified positive listener
on the direct control port, checks the exact nft policy and the proxy's one
denied worker receipt, and waits for both roles and cgroups to close. This
one-shot result alone cannot establish the installed policy.
"""

import errno
import os
import re
import socket
import sys
import time

from peer_acquisition_job import _ABORTED, _INTERRUPTED, _REFUSED, _read_plan_bytes, _write_stdout
from peer_acquisition_plan import _SHA256, load_plan
from peer_guest_identity import require_unprivileged_uid
from peer_origin_server import LOOPBACK_ADDRESS


_OFF_LIST_HOST = "example.invalid"
_CONNECT = b"CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n"
_PORT = re.compile(r"[1-9][0-9]{3,4}")
_DIRECT_BUDGET = 1
_DIRECT_CONNECT_TIMEOUT = 0.75
_TOTAL_BUDGET = 5
DENY_RESULT = b"deny-controls-v1\n"


class DenyControlError(RuntimeError):
    """The exact local denial controls did not complete as expected."""


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise DenyControlError("Denial control deadline expired")
    return left


def _require_direct_drop(port: int, deadline: float) -> None:
    direct_deadline = min(deadline, time.monotonic() + _DIRECT_BUDGET)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(min(_DIRECT_CONNECT_TIMEOUT, _remaining(direct_deadline)))
        try:
            client.connect((LOOPBACK_ADDRESS, port))
        except TimeoutError:
            pass
        except PermissionError as exc:
            if exc.errno not in (errno.EACCES, errno.EPERM):
                raise
        else:
            raise DenyControlError("Unexpected direct control connection")
    _remaining(direct_deadline)


def _require_proxy_denial(port: int, deadline: float) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(_remaining(deadline))
        client.connect((LOOPBACK_ADDRESS, port))
        client.settimeout(_remaining(deadline))
        client.sendall(_CONNECT)
        client.settimeout(_remaining(deadline))
        if client.recv(1) != b"":
            raise DenyControlError("Expected proxy denial by EOF without response bytes")
    _remaining(deadline)


def run_deny(argv: list[str] | tuple[str, ...]) -> bytes:
    """Read the exact plan and perform each local action at most once."""
    if (type(argv) not in (list, tuple) or len(argv) != 2
            or any(type(item) is not str for item in argv)):
        raise DenyControlError("Invalid private denial control arguments")
    digest, port_arg = argv
    if _SHA256.fullmatch(digest) is None or _PORT.fullmatch(port_arg) is None:
        raise DenyControlError("Invalid denial control plan hash or port")
    direct_port = int(port_arg)
    if not 1024 <= direct_port <= 65535:
        raise DenyControlError("Invalid denial control port")
    plan = load_plan(_read_plan_bytes(), digest)
    require_unprivileged_uid(plan.acquisition_uid)
    if (plan.proxy_address != LOOPBACK_ADDRESS or direct_port == plan.proxy_port
            or _OFF_LIST_HOST in plan.origins):
        raise DenyControlError("Denial controls must use the separate local port and off-list host")
    deadline = time.monotonic() + _TOTAL_BUDGET
    _require_direct_drop(direct_port, deadline)
    _require_proxy_denial(plan.proxy_port, deadline)
    return DENY_RESULT


def main(argv: list[str] | tuple[str, ...]) -> int:
    try:
        _write_stdout(run_deny(argv))
    except KeyboardInterrupt:
        return _INTERRUPTED
    except SystemExit:
        return _ABORTED
    except Exception:
        return _REFUSED
    return 0


if __name__ == "__main__":
    os._exit(main(sys.argv[1:]))
