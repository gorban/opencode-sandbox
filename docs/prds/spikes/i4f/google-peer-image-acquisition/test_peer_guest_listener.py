"""Scratch proc-shaped fixtures, with no live child, socket, or cgroup."""

from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import peer_guest_listener as listener
from peer_guest_spawn import RoleCustody
from peer_guest_supervisor import RoleCgroup
from peer_proxy_records import ProxyRecordExpectation


_PID = 42001
_PORT = 32181
_UID = 33002
_INODE = 874654
_COLS = b" st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
_HEADER = {"tcp": b" sl local_address rem_address" + _COLS,
           "tcp6": b" sl local_address remote_address" + _COLS}
_STATUS = (b"Name:\tproxy\nUid:\t33002\t33002\t33002\t33002\n"
           b"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n"
           b"CapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n")


def _row(*, addr="0100007F", port=_PORT, state="0A", uid=_UID, inode=_INODE):
    remote = "0" * len(addr)
    return (f" 0: {addr}:{port:04X} {remote}:0000 {state} 00000000:00000000 "
            f"00:00000000 00000000 {uid} 0 {inode} 1 0000000000000000 100 0 0 10 0\n").encode("ascii")


class GuestListenerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="oc-guest-listener-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.proc = self.root / "proc"
        self.child = self.proc / str(_PID)
        for leaf in ("net", "ns", "fd"):
            (self.child / leaf).mkdir(parents=True)
        self.status = self.child / "status"
        self.status.write_bytes(_STATUS)
        self.write_table("tcp", _row())
        self.write_table("tcp6")
        (self.child / "fd" / "3").symlink_to(f"socket:[{_INODE}]")
        (self.child / "fd" / "0").symlink_to("pipe:[109]")
        self.netns = self.root / "namespace"
        self.netns.touch()
        (self.child / "ns" / "net").symlink_to(self.netns)
        self.ns_fd = os.open(self.netns, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.ns_fd)
        cgroup = self.root / "cgroup"
        cgroup.mkdir()
        self.cgroup_procs = cgroup / "cgroup.procs"
        self.cgroup_procs.write_text(f"{_PID}\n", encoding="ascii")
        cgroup_fd = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, cgroup_fd)
        info = os.fstat(cgroup_fd)
        self.group = RoleCgroup(cgroup_fd, info.st_dev, info.st_ino)
        self.expected = ProxyRecordExpectation("a" * 64, "pull-1", "pull", "127.0.0.1", _PORT, _UID)
        self.custody = RoleCustody()
        self.custody._pid = _PID
        self.custody._role = "proxy"
        self.custody._used = self.custody._released = True
        self.proc_fd = os.open(self.proc, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.proc_fd)
        proc_info = os.fstat(self.proc_fd)
        self.verifier = listener.GuestListenerVerifier(
            self.ns_fd, proc_root_fd=self.proc_fd, proc_root_dev=proc_info.st_dev, proc_root_ino=proc_info.st_ino,
        )
        self.opens = []

        @contextmanager
        def open_fixture(name, flags, parent=None):
            self.opens.append((name, flags, parent))
            with original(name, flags, parent) as fd:
                yield fd

        original = listener._opened
        self.enterContext(patch.object(listener, "_opened", side_effect=open_fixture))
        self.waitid = self.enterContext(patch.object(listener.os, "waitid", return_value=None))
        self.clock = self.enterContext(patch.object(listener.time, "monotonic", return_value=10))

    def write_table(self, table, *rows):
        (self.child / "net" / table).write_bytes(_HEADER[table] + b"".join(rows))

    def verify(self):
        return self.verifier(self.expected, self.custody, self.group, 20)

    def test_exact_listener_passes_with_unrelated_ports_and_two_nonreaping_checks(self):
        self.write_table("tcp", _row(), _row(port=12345, uid=101), _row(state="01", inode=_INODE + 1))
        self.write_table("tcp6", _row(addr="0" * 32, port=12345))
        with patch.object(listener.os, "write") as write:
            self.assertIsNone(self.verify())
        write.assert_not_called()
        wait = (os.P_PID, _PID, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        self.assertEqual([entry.args for entry in self.waitid.call_args_list], [wait, wait])
        self.assertEqual(self.opens[0], (".", listener._DIRECTORY, self.proc_fd))
        self.assertTrue(all(parent is not None for _, _, parent in self.opens))
        os.fstat(self.proc_fd)
        follows = [(name, flags) for name, flags, _ in self.opens if not flags & os.O_NOFOLLOW]
        self.assertEqual(follows, [("net", listener._READ)] * 2)

    def test_refuses_wrong_uid_address_duplicate_and_nonlistener_match(self):
        alternatives = ((_row(uid=_UID + 1),), (_row(addr="0200007F"),), (_row(addr="00000000"),),
                        (_row(), _row()), (_row(inode=0),), (_row(state="01"),))
        for rows in alternatives:
            with self.subTest(rows=rows):
                self.write_table("tcp", *rows)
                with self.assertRaises(listener.GuestListenerError):
                    self.verify()

    def test_refuses_ipv6_wildcard_and_mapped_ipv4_at_same_port(self):
        for address in ("0" * 32, "0000000000000000FFFF00000100007F"):
            with self.subTest(address=address):
                self.write_table("tcp6", _row(addr=address))
                with self.assertRaisesRegex(listener.GuestListenerError, "competing"):
                    self.verify()

    def test_owned_pid_status_namespace_cgroup_and_socket_fd_are_required(self):
        self.status.write_bytes(_STATUS.replace(b"33002\n", b"33003\n"))
        with self.assertRaises(listener.GuestListenerError):
            self.verify()
        self.status.write_bytes(_STATUS)

        self.cgroup_procs.write_text(f"{_PID}\n123\n", encoding="ascii")
        with self.assertRaisesRegex(listener.GuestListenerError, "membership"):
            self.verify()
        self.cgroup_procs.write_text(f"{_PID}\n", encoding="ascii")

        socket_fd = self.child / "fd" / "3"
        socket_fd.unlink()
        with self.assertRaisesRegex(listener.GuestListenerError, "not held"):
            self.verify()
        socket_fd.symlink_to(f"socket:[{_INODE}]")
        (self.child / "fd" / "4").symlink_to(f"socket:[{_INODE}]")
        with self.assertRaisesRegex(listener.GuestListenerError, "Duplicate"):
            self.verify()
        (self.child / "fd" / "4").unlink()

        different = self.root / "different-ns"
        different.touch()
        magic = self.child / "ns" / "net"
        magic.unlink()
        magic.symlink_to(different)
        with self.assertRaisesRegex(listener.GuestListenerError, "namespace"):
            self.verify()

    def test_refuses_observation_drift_and_child_exit_before_return(self):
        initial = self.verifier._snapshot

        def replace_socket(*args):
            observed = initial(*args)
            self.write_table("tcp", _row(inode=_INODE + 1))
            link = self.child / "fd" / "3"
            link.unlink()
            link.symlink_to(f"socket:[{_INODE + 1}]")
            return observed

        with (patch.object(self.verifier, "_snapshot", side_effect=replace_socket),
              self.assertRaisesRegex(listener.GuestListenerError, "identity changed")):
            self.verify()
        self.waitid.side_effect = (None, SimpleNamespace(si_code=os.CLD_EXITED, si_status=0))
        with self.assertRaisesRegex(listener.GuestListenerError, "live released"):
            self.verify()

    def test_refuses_symlink_in_regular_leaf_and_deadline_during_reads(self):
        table = self.child / "net" / "tcp"
        table.rename(self.root / "prior")
        table.symlink_to(self.root / "prior")
        with self.assertRaises(listener.GuestListenerError):
            self.verify()
        table.unlink()
        self.write_table("tcp", _row())
        self.clock.side_effect = (10, 10, 10, 20)
        with self.assertRaisesRegex(listener.GuestListenerError, "deadline"):
            self.verify()

    def test_bounded_reads_and_malformed_tcp_evidence_fail_closed(self):
        malformed = (_HEADER["tcp"] + b"short\n", _HEADER["tcp"] + _row().rstrip(),
                     _HEADER["tcp"] + b" " * (512 * 1024), b"wrong header\n" + _row())
        for raw in malformed:
            with self.subTest(size=len(raw)):
                (self.child / "net" / "tcp").write_bytes(raw)
                with self.assertRaises(listener.GuestListenerError):
                    self.verify()

    def test_refuses_kernel_uid_and_matching_socket_inode_overflow(self):
        link = self.child / "fd" / "3"
        for rows, target in (
            ((_row(), _row(port=12345, uid=2**32)), _INODE),
            ((_row(inode=2**64),), 2**64),
        ):
            with self.subTest(target=target):
                self.write_table("tcp", *rows)
                link.unlink()
                link.symlink_to(f"socket:[{target}]")
                with self.assertRaises(listener.GuestListenerError):
                    self.verify()

    def test_refuses_bad_socket_link_grammar_and_overflow(self):
        link = self.child / "fd" / "4"
        for target in ("socket:[0]", "socket:[00123]", f"socket:[{2**64}]", "socket:[1]suffix"):
            with self.subTest(target=target):
                link.symlink_to(target)
                with self.assertRaises(listener.GuestListenerError):
                    self.verify()
                link.unlink()

    def test_refuses_unsupported_byte_order_before_opening_proc(self):
        with (patch.object(listener.sys, "byteorder", "big"),
              self.assertRaisesRegex(listener.GuestListenerError, "byte order")):
            self.verify()
        self.assertEqual(self.opens, [])

    def test_original_proc_descriptor_survives_path_replacement(self):
        self.proc.rename(self.root / "original-proc")
        self.proc.mkdir()
        self.assertIsNone(self.verify())
        self.assertEqual(os.fstat(self.proc_fd).st_ino, (self.root / "original-proc").stat().st_ino)

    def test_proc_root_fd_replacement_refused_before_and_after_observation(self):
        replacement = self.root / "replacement-proc"
        replacement.mkdir()
        replacement_fd = os.open(replacement, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, replacement_fd)
        snapshot = self.verifier._snapshot
        observed = []

        def replace_after_first(*args):
            value = snapshot(*args)
            if not observed:
                os.dup2(replacement_fd, self.proc_fd)
            observed.append(value)
            return value

        with (patch.object(self.verifier, "_snapshot", side_effect=replace_after_first),
              self.assertRaisesRegex(listener.GuestListenerError, "proc root identity")):
            self.verify()
        self.assertEqual(len(observed), 2)
        self.assertEqual(os.fstat(self.proc_fd).st_ino, replacement.stat().st_ino)
        self.opens.clear()
        with self.assertRaisesRegex(listener.GuestListenerError, "proc root identity"):
            self.verify()
        self.assertEqual(self.opens, [])

    def test_proc_root_pin_is_verified_at_construction_without_consuming_fd(self):
        info = os.fstat(self.proc_fd)
        with self.assertRaisesRegex(listener.GuestListenerError, "proc root identity"):
            listener.GuestListenerVerifier(
                self.ns_fd, proc_root_fd=self.proc_fd, proc_root_dev=info.st_dev, proc_root_ino=info.st_ino + 1,
            )
        self.assertEqual(os.fstat(self.proc_fd).st_ino, info.st_ino)


if __name__ == "__main__":
    unittest.main()
