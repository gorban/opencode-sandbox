"""Read back the unprivileged Linux role's UIDs and active capability sets.

The supervisor independently qualifies the procfs and user namespaces,
bounding-set policy, privilege transition controls and later process closure.
"""

import os
import stat
import threading


_STATUS_PATH = "/proc/self/status"
_MAX_STATUS = 32 * 1024
_STATUS_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
_CAP_FIELDS = (b"CapInh", b"CapPrm", b"CapEff", b"CapAmb")
_ZERO_CAPS = b"\t0000000000000000"


class GuestIdentityError(RuntimeError):
    """The process cannot establish the guest role's local identity."""


def _read_status() -> bytes:
    result = bytearray()
    fd = os.open(_STATUS_PATH, _STATUS_FLAGS)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise GuestIdentityError("Unexpected guest identity status descriptor")
        while len(result) <= _MAX_STATUS:
            block = os.read(fd, _MAX_STATUS + 1 - len(result))
            if not block:
                return bytes(result)
            result.extend(block)
    finally:
        os.close(fd)
    raise GuestIdentityError("Guest identity status exceeded its byte limit")


def _check_status(raw: bytes, expected: int) -> None:
    if not raw.endswith(b"\n") or b"\0" in raw:
        raise GuestIdentityError("Malformed guest identity status")
    normalized_uid = str(expected).encode("ascii")
    required = {b"Uid": (b"\t" + normalized_uid) * 4, **dict.fromkeys(_CAP_FIELDS, _ZERO_CAPS)}
    seen = set()
    for line in raw.split(b"\n"):
        field, separator, value = line.partition(b":")
        label = field.strip(b" \t")
        if label not in required:
            continue
        if field != label or not separator or label in seen or value != required[label]:
            raise GuestIdentityError("Guest UID or capability status did not match")
        seen.add(label)
    if seen != required.keys():
        raise GuestIdentityError("Guest UID or capability status was incomplete")


def require_unprivileged_uid(expected: int) -> None:
    """Require all four UID fields and zero inheritable, permitted, effective and ambient caps."""
    if type(expected) is not int or not 1 <= expected <= 2**32 - 2:
        raise GuestIdentityError("Invalid expected guest UID")
    # /proc/self/status belongs to the thread-group leader. UID and capability
    # state are per-thread, so only that thread can use this readback.
    if threading.get_native_id() != os.getpid():
        raise GuestIdentityError("Guest identity check requires the process leader")
    try:
        if os.getresuid() != (expected,) * 3:
            raise GuestIdentityError("Guest real, effective or saved UID did not match")
        _check_status(_read_status(), expected)
    except OSError:
        raise GuestIdentityError("Guest identity status could not be read") from None
