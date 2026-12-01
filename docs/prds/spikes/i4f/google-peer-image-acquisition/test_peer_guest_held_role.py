"""Synthetic held child placement. All wait and cgroup observations are local doubles."""

import errno
import os
import unittest
from unittest.mock import call, patch

import peer_guest_held_role as role
from test_peer_acquisition_quiescence import _cgroup_files


_CHILD = 67231
_MEMBER = b"67231\n"


class HeldRoleTests(unittest.TestCase):
    def place(self, fd, info, child=_CHILD):
        return role.place_held_child(fd, info.st_dev, info.st_ino, child)

    def test_places_exact_pid_and_checks_without_reaping(self):
        open_file = os.open
        write = os.write
        with _cgroup_files() as (group, fd, info):
            with (patch.object(role.os, "waitid", return_value=None) as waitid,
                  patch.object(role.os, "open", wraps=open_file) as opened,
                  patch.object(role.os, "write", wraps=write) as written):
                self.assertIsNone(self.place(fd, info))
            self.assertEqual((group / "cgroup.procs").read_bytes(), _MEMBER)
            flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
            self.assertEqual(waitid.call_args_list, [call(os.P_PID, _CHILD, flags)] * 3)
            self.assertEqual(written.call_count, 1)
            self.assertEqual(written.call_args.args[1], _MEMBER)
            observed = opened.call_args
            self.assertEqual(observed.args[0], "cgroup.procs")
            self.assertEqual(observed.kwargs["dir_fd"], fd)
            self.assertTrue(observed.args[1] & os.O_NOFOLLOW)
            self.assertEqual(observed.args[1] & os.O_ACCMODE, os.O_RDWR)
            self.assertTrue(os.path.samestat(os.fstat(fd), info))

    def test_refuses_invalid_pid_or_directory_identity_without_writing(self):
        with (
            _cgroup_files() as (_, fd, info),
            patch.object(role.os, "waitid", return_value=None) as waitid,
            patch.object(role.os, "write") as written,
        ):
            for pid in (0, -1, True, 2**31, "42"):
                with self.subTest(pid=pid), self.assertRaises(role.HeldRoleError):
                    self.place(fd, info, child=pid)
            waitid.assert_not_called()
            with self.assertRaises(role.HeldRoleError):
                role.place_held_child(fd, info.st_dev, info.st_ino + 1, _CHILD)
            written.assert_not_called()

    def test_refuses_preexisting_members_or_populated_descendant_evidence(self):
        for events, procs in ((b"populated 1\n", b""), (b"populated 0\n", b"100\n")):
            with self.subTest(events=events, procs=procs), _cgroup_files(events, procs) as fixture:
                _, fd, info = fixture
                with (patch.object(role.os, "waitid", return_value=None),
                      patch.object(role.os, "write") as written):
                    with self.assertRaises(role.HeldRoleError):
                        self.place(fd, info)
                    written.assert_not_called()

    def test_never_writes_for_unwaitable_or_exited_child(self):
        results = (ChildProcessError(errno.ECHILD, "synthetic child missing"), object())
        for evidence in results:
            with (
                self.subTest(evidence=evidence),
                _cgroup_files() as (_, fd, info),
                patch.object(role.os, "waitid", side_effect=[None, evidence]),
                patch.object(role.os, "write") as written,
            ):
                with self.assertRaises(role.HeldRoleError):
                    self.place(fd, info)
                written.assert_not_called()

    def test_short_or_failed_write_is_terminal_and_never_retried(self):
        write = os.write
        for error in (False, True):
            with self.subTest(error=error), _cgroup_files() as (group, fd, info):
                def partial(target, raw, *, error=error):
                    count = write(target, raw[:2])
                    if error:
                        raise OSError(errno.EIO, "synthetic uncertain write")
                    return count

                with (
                    patch.object(role.os, "waitid", return_value=None),
                    patch.object(role.os, "write", side_effect=partial) as written,
                    self.assertRaises(role.HeldRoleError),
                ):
                    self.place(fd, info)
                self.assertEqual(written.call_count, 1)
                self.assertEqual((group / "cgroup.procs").read_bytes(), _MEMBER[:2])

    def test_readback_rejects_wrong_or_additional_member_with_one_byte_overread(self):
        write = os.write
        pread = os.pread
        cases = (b"", b"67232\n", b"67231", b"67231\n67231\n", b"67231\n67232\n")
        for membership in cases:
            with self.subTest(membership=membership), _cgroup_files() as (_, fd, info):
                readback = []

                def assign(target, raw, *, membership=membership, readback=readback):
                    write(target, membership)
                    readback.append(target)
                    return len(raw)

                def spy_pread(target, count, offset, *, readback=readback):
                    if readback:
                        self.assertEqual(target, readback[0])
                        self.assertLessEqual(offset + count, len(_MEMBER) + 1)
                    return pread(target, count, offset)

                with (
                    patch.object(role.os, "waitid", return_value=None),
                    patch.object(role.os, "write", side_effect=assign) as written,
                    patch.object(role.os, "pread", side_effect=spy_pread),
                    self.assertRaisesRegex(role.HeldRoleError, "Direct cgroup membership"),
                ):
                    self.place(fd, info)
                self.assertEqual(written.call_count, 1)

    def test_child_exit_after_write_refuses_release(self):
        write = os.write
        with _cgroup_files() as (group, fd, info):
            with (
                patch.object(role.os, "waitid", side_effect=[None, None, object()]),
                patch.object(role.os, "write", wraps=write) as written,
                self.assertRaisesRegex(role.HeldRoleError, "child exited"),
            ):
                self.place(fd, info)
            self.assertEqual(written.call_count, 1)
            self.assertEqual((group / "cgroup.procs").read_bytes(), _MEMBER)

    def test_rejects_procs_replacement_before_writing(self):
        open_file = os.open
        with _cgroup_files() as (group, fd, info):
            procs = group / "cgroup.procs"
            outside = group.with_name("other")
            outside.write_bytes(b"untouched")

            def open_then_replace(path, flags, **kwargs):
                opened = open_file(path, flags, **kwargs)
                if path == "cgroup.procs" and flags & os.O_ACCMODE == os.O_RDWR:
                    procs.rename(group / "old-procs")
                    procs.symlink_to(outside)
                return opened

            with (patch.object(role.os, "waitid", return_value=None),
                  patch.object(role.os, "open", side_effect=open_then_replace),
                  patch.object(role.os, "write") as written):
                with self.assertRaises(role.HeldRoleError):
                    self.place(fd, info)
                written.assert_not_called()
            self.assertEqual(outside.read_bytes(), b"untouched")

    def test_same_byte_replacement_after_write_refuses_release(self):
        write = os.write
        with _cgroup_files() as (group, fd, info):
            procs = group / "cgroup.procs"

            def write_then_replace(target, raw):
                count = write(target, raw)
                procs.rename(group / "old-procs")
                procs.write_bytes(raw)
                return count

            with (
                patch.object(role.os, "waitid", return_value=None),
                patch.object(role.os, "write", side_effect=write_then_replace) as written,
                self.assertRaises(role.HeldRoleError),
            ):
                self.place(fd, info)
            self.assertEqual(written.call_count, 1)


if __name__ == "__main__":
    unittest.main()
