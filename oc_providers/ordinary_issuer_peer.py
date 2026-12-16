"""Bind the installed issuer-peer receipt helper passed by the fixed client."""

import ctypes

from .ordinary_installed_acquisition import _NativePeerPidfdReceipt, _PidfdState


class _PeerfdRecord(ctypes.Structure):
    _fields_ = [
        ("state", ctypes.c_uint32),
        ("fd", ctypes.c_int32),
        ("returned_size", ctypes.c_uint32),
    ]


def _layout_matches():
    return (
        ctypes.sizeof(ctypes.c_int) == 4
        and ctypes.sizeof(_PeerfdRecord) == 12
        and (_PeerfdRecord.state.offset, _PeerfdRecord.fd.offset, _PeerfdRecord.returned_size.offset) == (0, 4, 8)
    )


def _read_record(record):
    if record.state == _PidfdState.INSTALLED.value and record.fd >= 0 and record.returned_size == 4:
        return _NativePeerPidfdReceipt(_PidfdState.INSTALLED, record.fd, 4)
    if record.state == _PidfdState.FAILED.value and record.fd == -1 and record.returned_size == 0:
        return _NativePeerPidfdReceipt(_PidfdState.FAILED, -1, 0)
    return _NativePeerPidfdReceipt(_PidfdState.PENDING, -1, 0)


class _BoundPeerfd:
    """Retain one armed receipt for the acquisition owner's terminal decision."""

    __slots__ = ("_invoke", "_record", "_started", "_handed_off")

    def __init__(self, address):
        address_bits = 8 * ctypes.sizeof(ctypes.c_void_p)
        if not _layout_matches() or type(address) is not int or not 0 < address < 1 << address_bits:
            raise ValueError("ordinary issuer peer binding refused")
        prototype = ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.POINTER(_PeerfdRecord))
        self._invoke = prototype(address)
        self._record = _PeerfdRecord(_PidfdState.PENDING.value, -1, 0)
        self._started = self._handed_off = False

    def __call__(self, connection, /):
        if self._started or type(connection) is not int or not 0 <= connection <= (1 << 31) - 1:
            raise ValueError("ordinary issuer peer call refused")
        self._started = True
        self._invoke(connection, ctypes.byref(self._record))
        return self._take_receipt()

    def _take_receipt(self):
        """Share one handoff between normal return and the owner's synchronous recovery."""
        if not self._started or self._handed_off:
            raise ValueError("ordinary issuer peer receipt refused")
        receipt = _read_record(self._record)
        # The installed path latches INT and TERM in C without Python signal handlers.
        self._handed_off = True
        return receipt
