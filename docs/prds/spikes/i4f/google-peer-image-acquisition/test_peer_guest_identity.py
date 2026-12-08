"""Guest UID and capability checks from synthetic Linux status records."""

import os
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import peer_guest_identity as identity


_UID = 33001
_UID_ROW = b"Uid:\t33001\t33001\t33001\t33001\n"
_CAPS = (b"CapInh", b"CapPrm", b"CapEff", b"CapAmb")
_CAP_ROWS = b"".join(name + b":\t0000000000000000\n" for name in _CAPS)
_STATUS = b"Name:\trole\n" + _UID_ROW + _CAP_ROWS + b"CapBnd:\t00000000000000ff\n"


class GuestIdentityTests(unittest.TestCase):
    def check_synthetic_status(self, raw):
        with (patch.object(identity.os, "getresuid", return_value=(_UID,) * 3),
              patch.object(identity, "_read_status", return_value=raw)):
            identity.require_unprivileged_uid(_UID)

    def test_valid_status_requires_zero_active_and_inheritable_caps(self):
        self.assertIsNone(self.check_synthetic_status(_STATUS))
        for name in _CAPS:
            raw = _STATUS.replace(name + b":\t0000000000000000", name + b":\t0000000000000001")
            with self.subTest(name=name), self.assertRaises(identity.GuestIdentityError):
                self.check_synthetic_status(raw)

    def test_uid_fields_check_kernel_values_and_independent_fsuid(self):
        cases = ((1, _UID, _UID), (_UID, 1, _UID), (_UID, _UID, 1), (0, 0, 0))
        with patch.object(identity, "_read_status") as status:
            for uids in cases:
                with (self.subTest(uids=uids), patch.object(identity.os, "getresuid", return_value=uids),
                      self.assertRaisesRegex(identity.GuestIdentityError, "real, effective or saved UID")):
                    identity.require_unprivileged_uid(_UID)
        status.assert_not_called()
        for uid_row in (_UID_ROW.replace(b"33001\n", b"33002\n"), _UID_ROW[:-1] + b"\t33001\n"):
            status = _STATUS.replace(_UID_ROW, uid_row)
            with self.subTest(uid_row=uid_row), self.assertRaises(identity.GuestIdentityError):
                self.check_synthetic_status(status)

    def test_required_rows_are_complete_exact_and_unique(self):
        cases = (
            _STATUS + _UID_ROW, _STATUS + _CAP_ROWS, _STATUS.replace(_UID_ROW, b""),
            _STATUS.replace(b"CapAmb:\t0000000000000000\n", b""), _STATUS[:-1], _STATUS + b"\0\n",
            _STATUS + b" CapEff:\t0000000000000000\n", _STATUS.replace(b"CapInh:", b"CapInh :"),
            _STATUS.replace(b"CapPrm:\t0000000000000000", b"CapPrm:\t0"),
        )
        for raw in cases:
            with self.subTest(raw=raw), self.assertRaises(identity.GuestIdentityError):
                self.check_synthetic_status(raw)

    def test_invalid_expected_uid_and_nonleader_never_read_status(self):
        with patch.object(identity, "_read_status") as status:
            for bad in (True, 0, -1, 2**32 - 1, str(_UID)):
                with self.subTest(expected=bad), self.assertRaises(identity.GuestIdentityError):
                    identity.require_unprivileged_uid(bad)
            with (patch.object(identity.threading, "get_native_id", return_value=-1),
                  self.assertRaisesRegex(identity.GuestIdentityError, "process leader")):
                identity.require_unprivileged_uid(_UID)
        status.assert_not_called()

    def test_read_uses_fixed_path_close_on_exec_and_bounded_partial_reads(self):
        with (patch.object(identity.os, "open", return_value=13) as opened,
              patch.object(identity.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG)),
              patch.object(identity.os, "read", side_effect=(_STATUS[:23], _STATUS[23:], b"")) as read,
              patch.object(identity.os, "close") as closed,
              patch.object(identity.os, "getresuid", return_value=(_UID,) * 3)):
            identity.require_unprivileged_uid(_UID)
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        opened.assert_called_once_with("/proc/self/status", flags)
        self.assertEqual([event.args for event in read.call_args_list],
                         [(13, 32769), (13, 32769 - 23), (13, 32769 - len(_STATUS))])
        closed.assert_called_once_with(13)

    def test_read_refuses_fifo_oversize_and_io_failure_and_closes(self):
        cases = ((stat.S_IFIFO, b""), (stat.S_IFREG, b"x" * 32769), (stat.S_IFREG, OSError("private text")))
        for mode, data in cases:
            with (self.subTest(mode=mode, data_type=type(data)), patch.object(identity.os, "open", return_value=13),
                  patch.object(identity.os, "fstat", return_value=SimpleNamespace(st_mode=mode)),
                  patch.object(identity.os, "read", side_effect=[data]) as read,
                  patch.object(identity.os, "close") as closed,
                  patch.object(identity.os, "getresuid", return_value=(_UID,) * 3),
                  self.assertRaises(identity.GuestIdentityError) as failed):
                identity.require_unprivileged_uid(_UID)
            closed.assert_called_once_with(13)
            self.assertNotIn("private text", str(failed.exception))
            self.assertEqual(read.call_count, int(mode == stat.S_IFREG))


if __name__ == "__main__":
    unittest.main()
