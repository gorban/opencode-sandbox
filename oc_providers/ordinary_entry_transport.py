"""One request record on a connection already owned by the ordinary launcher."""

from collections.abc import Callable
from contextlib import contextmanager, suppress
import ctypes
import os
import re
import socket
import sys
import time

from .contracts import ProviderIntegrityError
from .ordinary_entry_codec import (
    OrdinaryLaunchIntent,
    _MAX_RECORD_BYTES,
    decode_ordinary_launch_intent,
    encode_ordinary_launch_intent,
)


class OrdinaryEntryTransportRefused(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_entry_transport_refused")


class OrdinaryEntryTransportCloseUncertain(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_entry_transport_close_uncertain")


class _Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


class _MessageHeader(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_void_p),
        ("name_length", ctypes.c_uint),
        ("iov", ctypes.POINTER(_Iovec)),
        ("iov_length", ctypes.c_size_t),
        ("control", ctypes.c_void_p),
        ("control_length", ctypes.c_size_t),
        ("flags", ctypes.c_int),
    ]


def _require(condition: bool) -> None:
    if not condition:
        raise OrdinaryEntryTransportRefused()


def _layout_matches(structure, size, offsets) -> bool:
    actual = tuple(getattr(structure, name).offset for name, _ in structure._fields_)
    return ctypes.sizeof(structure) == size and actual == offsets


def _native_calls():
    _require(sys.platform == "linux" and os.uname().machine == "x86_64")
    version = os.confstr("CS_GNU_LIBC_VERSION")
    _require(type(version) is str and re.fullmatch(r"glibc [1-9]\d*(?:\.\d+)+", version, re.ASCII) is not None)
    narrow_types = (ctypes.c_int, ctypes.c_uint)
    wide_types = (ctypes.c_void_p, ctypes.c_long, ctypes.c_size_t, ctypes.c_ssize_t)
    _require(all(ctypes.sizeof(ctype) == 4 for ctype in narrow_types))
    _require(all(ctypes.sizeof(ctype) == 8 for ctype in wide_types))
    _require(_layout_matches(_Iovec, 16, (0, 8)))
    _require(_layout_matches(_MessageHeader, 56, (0, 8, 16, 24, 32, 40, 48)))
    flags = ("MSG_DONTWAIT", "MSG_NOSIGNAL", "MSG_CMSG_CLOEXEC", "MSG_EOR")
    _require(all(isinstance(getattr(socket, flag, None), int) for flag in flags))

    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    send = libc.send
    send.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int)
    send.restype = ctypes.c_ssize_t
    receive = libc.recvmsg
    receive.argtypes = (ctypes.c_int, ctypes.POINTER(_MessageHeader), ctypes.c_int)
    receive.restype = ctypes.c_ssize_t
    return send, receive


def _retire(connection: socket.socket) -> bool:
    try:
        connection.close()
        return connection.fileno() == -1
    except Exception:
        return False


def _retire_after_failure(
    connection: socket.socket, retire_on_failure: Callable[[socket.socket], bool] | None,
) -> bool:
    if retire_on_failure is None:
        return _retire(connection)
    try:
        return retire_on_failure(connection) is True
    except Exception:
        return False


@contextmanager
def _owned(
    connection: socket.socket, retire_on_failure: Callable[[socket.socket], bool] | None = None,
):
    _require(type(connection) is socket.socket)
    try:
        yield
    except Exception:
        if _retire_after_failure(connection, retire_on_failure):
            raise OrdinaryEntryTransportRefused() from None
        raise OrdinaryEntryTransportCloseUncertain() from None
    except BaseException:
        # Preserve the original interruption even if retirement is interrupted again.
        with suppress(BaseException):
            _retire_after_failure(connection, retire_on_failure)
        raise


def _connection_fd(connection: socket.socket, deadline: int) -> int:
    _require(type(deadline) is int and deadline > 0)
    fd = connection.fileno()
    int_max = (1 << (ctypes.sizeof(ctypes.c_int) * 8 - 1)) - 1
    _require(type(fd) is int and 0 <= fd <= int_max)
    timeout = connection.gettimeout()
    _require(connection.getblocking() is False and timeout is not None and not timeout)
    _require(os.get_blocking(fd) is False and os.get_inheritable(fd) is False)
    _require(connection.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX)
    _require(connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_SEQPACKET)
    _require(connection.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0)
    connection.getpeername()
    return fd


def _sample(deadline: int) -> int:
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    _require(type(now) is int and 0 < now < deadline)
    return now


def _native_count(count: int) -> int:
    _require(type(count) is int)
    if count < 0:
        raise OSError(ctypes.get_errno(), "ordinary entry native I/O refused")
    return count


def send_ordinary_request(
    connection: socket.socket, intent: OrdinaryLaunchIntent, *, deadline_boottime_ns: int,
    retire_on_failure: Callable[[socket.socket], bool] | None = None,
) -> socket.socket:
    """Send one record and hand back the same connection only on success."""
    with _owned(connection, retire_on_failure):
        fd = _connection_fd(connection, deadline_boottime_ns)
        payload = encode_ordinary_launch_intent(intent)
        send, _ = _native_calls()
        flags = socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
        before = _sample(deadline_boottime_ns)
        ctypes.set_errno(0)
        sent = _native_count(send(fd, payload, len(payload), flags))
        _require(sent == len(payload) and _sample(deadline_boottime_ns) >= before)
        return connection


def _read_payload(count: int, buffer, header: _MessageHeader) -> bytes:
    _require(0 < count <= _MAX_RECORD_BYTES)
    cloexec, end = int(socket.MSG_CMSG_CLOEXEC), int(socket.MSG_EOR)
    _require(type(header.flags) is int and header.flags in (0, cloexec, end, cloexec | end))
    _require(header.name is None and header.name_length == 0)
    _require(header.control is None and header.control_length == 0)
    return buffer.raw[:count]


def receive_ordinary_request(
    connection: socket.socket, *, deadline_boottime_ns: int,
) -> tuple[socket.socket, OrdinaryLaunchIntent]:
    """Decode one packet and return it with the same connection for the owner to guard."""
    with _owned(connection):
        fd = _connection_fd(connection, deadline_boottime_ns)
        _, receive = _native_calls()
        buffer = ctypes.create_string_buffer(_MAX_RECORD_BYTES)
        iov = _Iovec(ctypes.addressof(buffer), len(buffer))
        header = _MessageHeader(iov=ctypes.pointer(iov), iov_length=1)
        flags = socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC
        before = _sample(deadline_boottime_ns)
        ctypes.set_errno(0)
        count = _native_count(receive(fd, ctypes.byref(header), flags))
        intent = decode_ordinary_launch_intent(_read_payload(count, buffer, header))
        _require(_sample(deadline_boottime_ns) >= before)
        return connection, intent
