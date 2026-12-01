"""Offline controls. All guest reads and tool invocations are mocked."""

from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import guest_preflight as preflight


_BOOT = "2fc0c8d8-8451-4333-b115-4e472ab78e7a"
_FOREIGN = "53eff347-baac-4df3-aa15-cddd99d87f82"
_NFT = "/usr/bin/nft"
_UID = "1001"
_GID = "1002"
_MOUNTINFO = (
    b"1 0 8:1 / / rw - ext4 /dev/vda1 rw\n"
    b"2 1 0:4 / /proc rw - proc proc rw\n"
    b"3 1 0:8 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
    b"4 1 0:9 / /sys/fs/selinux rw - selinuxfs selinuxfs rw\n"
    b"5 1 8:2 / /var/tmp rw - xfs /dev/vda2 rw\n"
)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.markers = [_BOOT, _BOOT]
        self.mounts = _MOUNTINFO
        self.selinux = b"1"
        self.drift_net = False
        self.net_opens = 0
        self.observations = []
        stack.enter_context(patch.object(preflight.time, "monotonic", return_value=100))
        self.uids = stack.enter_context(
            patch.object(preflight.os, "getresuid", return_value=(int(_UID),) * 3))
        self.gids = stack.enter_context(
            patch.object(preflight.os, "getresgid", return_value=(int(_GID),) * 3))
        stack.enter_context(patch.object(preflight.os, "uname", return_value=SimpleNamespace(
            sysname="Linux", release="6.16.4-100.fc42.x86_64", machine="x86_64",
        )))
        self.leaf = stack.enter_context(patch.object(preflight, "_read_leaf", side_effect=self.read_leaf))
        self.open_directory = preflight._opened
        self.opened = stack.enter_context(patch.object(preflight, "_opened", side_effect=self.open_resource))
        stack.enter_context(patch.object(preflight, "_identity", side_effect=lambda fd: {"dev": 7, "ino": fd}))
        stack.enter_context(patch.object(preflight, "_python_pin",
                                         return_value=("/usr/bin/python3.14", ("stable alias",))))
        self.capacity = stack.enter_context(patch.object(preflight.os, "fstatvfs", return_value=SimpleNamespace(
            f_frsize=4096, f_bavail=1024, f_favail=1000, f_files=1111,
        )))
        self.binaries = stack.enter_context(patch.object(preflight, "_binary_pin", side_effect=self.binary_pin))

    @contextmanager
    def open_resource(self, path, _flags, *, parent=None):
        if path == "self/ns/net":
            self.assertEqual(parent, 31)
            self.net_opens += 1
            yield 39 if self.drift_net and self.net_opens > 1 else 33
        elif path == "var":
            self.assertEqual((parent, _flags), (34, preflight._DIR))
            yield 35
        elif path == "tmp":
            self.assertEqual((parent, _flags), (35, preflight._DIR))
            yield 36
        else:
            self.assertIsNone(parent)
            yield {"/proc": 31, "/sys/fs/cgroup": 32, "/": 34}[path]

    def read_leaf(self, path, cap, deadline, *, parent=None):
        self.observations.append(path)
        self.assertEqual(deadline, 130)
        if path == "sys/kernel/random/boot_id":
            self.assertEqual((cap, parent), (37, 31))
            return (self.markers.pop(0) + "\n").encode("ascii")
        if path == "self/mountinfo":
            self.assertEqual(parent, 31)
            return self.mounts
        if path == "/sys/fs/selinux/enforce":
            self.assertIsNone(parent)
            return self.selinux
        if path == "cgroup.controllers":
            self.assertEqual(parent, 32)
            return b"cpuset cpu io memory pids\n"
        raise AssertionError("unexpected guest reader")

    def binary_pin(self, path, deadline):
        self.assertEqual(deadline, 130)
        self.assertEqual(self.observations[0], "sys/kernel/random/boot_id")
        self.observations.append(path)
        return {"path": path, "dev": 1, "ino": 2, "size": 3, "sha256": "a" * 64}

    def test_closed_data_report_and_zero_tool_invocations(self):
        with (patch.object(subprocess, "Popen") as popen,
              patch.object(os, "execve") as execve,
              patch.object(os, "posix_spawn") as spawn,
              patch.object(os, "system") as shell):
            raw = preflight.capture(_BOOT, _UID, _GID)
        for call in (popen, execve, spawn, shell):
            call.assert_not_called()
        report = json.loads(raw)
        self.assertEqual(raw, preflight._canonical(report) + b"\n")
        self.assertEqual(set(report), {"schema", "boot_id", "kernel", "selinux", "procfs",
                                       "cgroup2", "network_namespace", "var_tmp", "tools"})
        self.assertEqual(report["schema"], "google-peer-acquisition-preflight-v2")
        self.assertEqual(report["boot_id"], _BOOT)
        self.assertEqual(report["network_namespace"], {"dev": 7, "ino": 33})
        self.assertEqual(report["var_tmp"], {"fstype": "xfs", "bytes_available": 4194304,
                                            "inodes_available": 1000})
        self.capacity.assert_called_once_with(36)
        self.assertEqual(set(report["tools"]), {"python", "podman", "nft"})
        for name, pin in report["tools"].items():
            expected = {"path", "dev", "ino", "size", "sha256"}
            if name == "python":
                expected.add("alias")
            self.assertEqual(set(pin), expected)
        self.assertEqual([call.args[0] for call in self.binaries.call_args_list],
                         ["/usr/bin/python3.14", "/usr/bin/podman", _NFT])
        self.assertEqual(self.observations[-1], "sys/kernel/random/boot_id")

    def test_foreign_or_malformed_expected_boot_reads_no_binary_pins(self):
        with self.assertRaises(preflight.PreflightError):
            preflight.capture("invalid", _UID, _GID)
        self.leaf.assert_not_called()
        with self.assertRaisesRegex(preflight.PreflightError, "boot marker"):
            preflight.capture(_FOREIGN, _UID, _GID)
        self.assertEqual(self.observations, ["sys/kernel/random/boot_id"])
        self.binaries.assert_not_called()

    def test_refuses_root_mixed_or_mismatched_credentials_before_any_read(self):
        cases = (
            ((0, 0, 0), (0, 0, 0)),
            ((1001, 0, 1001), (1002, 1002, 1002)),
            ((1001, 1001, 0), (1002, 1002, 1002)),
            ((1001, 1001, 1001), (1002, 1002, 0)),
            ((1001, 1001, 1001), (1002, 1003, 1002)),
            ((1003, 1003, 1003), (1002, 1002, 1002)),
        )
        for uids, gids in cases:
            with self.subTest(uids=uids, gids=gids):
                self.uids.return_value = uids
                self.gids.return_value = gids
                with self.assertRaisesRegex(preflight.PreflightError, "management identity"):
                    preflight.capture(_BOOT, _UID, _GID)
        self.opened.assert_not_called()
        self.leaf.assert_not_called()
        self.binaries.assert_not_called()

    def test_refuses_noncanonical_or_out_of_range_id_pins_before_any_read(self):
        for value in ("0", "0001", "+1", "-1", "4294967295", "99999999999", " 1", "١", 1, True):
            with self.subTest(value=value):
                with self.assertRaises(preflight.PreflightError):
                    preflight.capture(_BOOT, value, _GID)
                with self.assertRaises(preflight.PreflightError):
                    preflight.capture(_BOOT, _UID, value)
        self.opened.assert_not_called()
        self.leaf.assert_not_called()
        self.uids.assert_not_called()
        self.gids.assert_not_called()

    def test_nft_path_is_fixed_and_an_unreadable_file_has_no_fallback(self):
        pin = self.binary_pin

        def unavailable(path, deadline):
            if path == _NFT:
                raise PermissionError("synthetic inaccessible nft")
            return pin(path, deadline)

        self.binaries.side_effect = unavailable
        with self.assertRaises(PermissionError):
            preflight.capture(_BOOT, _UID, _GID)
        pins = [call.args[0] for call in self.binaries.call_args_list]
        self.assertEqual(pins, ["/usr/bin/python3.14", "/usr/bin/podman", _NFT])
        self.opened.reset_mock()
        with (patch.object(preflight.sys, "executable", "/usr/bin/python3"),
              patch.object(preflight.sys, "flags", SimpleNamespace(
                  isolated=True, no_site=True, dont_write_bytecode=True,
              ))):
            self.assertEqual(preflight.main([_BOOT, _UID, _GID, "/usr/sbin/nft"]), 2)
        self.opened.assert_not_called()

    def test_shared_or_volatile_mount_rejected_before_binary_pin(self):
        for fstype in (b"9p", b"virtiofs", b"tmpfs"):
            with self.subTest(fstype=fstype):
                self.mounts = _MOUNTINFO.replace(b" xfs ", b" " + fstype + b" ")
                self.markers = [_BOOT]
                with self.assertRaises(preflight.PreflightError):
                    preflight.capture(_BOOT, _UID, _GID)
        self.binaries.assert_not_called()

    def test_capacity_rejects_symlinked_var_ancestor(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            other = root / "other"
            (other / "tmp").mkdir(parents=True)
            (root / "var").symlink_to(other, target_is_directory=True)

            def open_resource(path, flags, *, parent=None):
                if path in {"/", "/var/tmp"}:
                    return self.open_directory(root / path.lstrip("/"), flags)
                if path in {"var", "tmp"}:
                    return self.open_directory(path, flags, parent=parent)
                return self.open_resource(path, flags, parent=parent)

            self.opened.side_effect = open_resource
            with self.assertRaises(NotADirectoryError):
                preflight.capture(_BOOT, _UID, _GID)
        self.capacity.assert_not_called()
        self.binaries.assert_not_called()

    def test_non_enforcing_or_cross_mount_topology_refuses_binary_pins(self):
        self.selinux = b"0"
        with self.assertRaisesRegex(preflight.PreflightError, "SELinux"):
            preflight.capture(_BOOT, _UID, _GID)
        self.binaries.assert_not_called()

    def test_late_boot_or_namespace_drift_prevents_report(self):
        self.markers = [_BOOT, _FOREIGN]
        with self.assertRaisesRegex(preflight.PreflightError, "boot marker"):
            preflight.capture(_BOOT, _UID, _GID)
        self.drift_net = True
        self.net_opens = 0
        self.markers = [_BOOT, _BOOT]
        with self.assertRaisesRegex(preflight.PreflightError, "namespace changed"):
            preflight.capture(_BOOT, _UID, _GID)

class BinaryPinTests(unittest.TestCase):
    def pin_file(self, data, *, visible_ino=37):
        block = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o755, st_uid=0, st_gid=0,
            st_dev=10, st_ino=37, st_size=len(data), st_ctime_ns=6, st_mtime_ns=5, st_nlink=1,
        )
        visible = SimpleNamespace(**(vars(block) | {"st_ino": visible_ino}))

        @contextmanager
        def opened(path, flags):
            self.assertEqual(path, _NFT)
            self.assertTrue(flags & os.O_NOFOLLOW)
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            yield 77

        with (patch.object(preflight, "_opened", side_effect=opened),
              patch.object(preflight.os.path, "realpath", side_effect=lambda path: path),
              patch.object(preflight.os, "fstat", return_value=block),
              patch.object(preflight.os, "stat", return_value=visible) as stat_path,
              patch.object(preflight.os, "read", side_effect=[data, b""]) as read,
              patch.object(preflight.time, "monotonic", return_value=1)):
            return preflight._binary_pin(_NFT, 2), read, stat_path

    def test_hashes_held_read_only_bytes_and_rechecks_visible_identity(self):
        raw = b"synthetic binary bytes"
        pin, read, stat_path = self.pin_file(raw)
        self.assertEqual(pin, {"path": _NFT, "dev": 10, "ino": 37, "size": len(raw),
                              "sha256": hashlib.sha256(raw).hexdigest()})
        self.assertEqual([call.args for call in read.call_args_list], [(77, len(raw) + 1), (77, 1)])
        stat_path.assert_called_once_with(_NFT, follow_symlinks=False)

    def test_same_size_replacement_cannot_publish_binary_pin(self):
        with self.assertRaisesRegex(preflight.PreflightError, "changed during byte hashing"):
            self.pin_file(b"synthetic binary bytes", visible_ino=38)

    def test_bootstrap_refuses_unpinned_interpreter_or_flags_without_reads(self):
        with (patch.object(preflight.sys, "executable", "/unexpected/python"),
              patch.object(preflight, "capture") as capture):
            self.assertEqual(preflight.main([_BOOT, _UID, _GID]), 2)
        capture.assert_not_called()


if __name__ == "__main__":
    unittest.main()
