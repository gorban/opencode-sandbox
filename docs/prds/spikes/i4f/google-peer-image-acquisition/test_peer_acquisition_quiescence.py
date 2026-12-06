"""Synthetic filesystem tests for cgroup command quiescence."""

from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import peer_acquisition_quiescence as quiescence


@contextmanager
def _cgroup_files(events=b"populated 0\nfrozen 0\n", procs=b""):
    with tempfile.TemporaryDirectory(prefix="oc-quiescence-") as temporary:
        group = Path(temporary) / "unit"
        group.mkdir()
        (group / "cgroup.events").write_bytes(events)
        (group / "cgroup.procs").write_bytes(procs)
        fd = os.open(group, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            yield group, fd, info
        finally:
            os.close(fd)


def _require_empty(fd, info):
    quiescence.require_empty_cgroup(fd, info.st_dev, info.st_ino)


class QuiescenceTests(unittest.TestCase):
    def test_accepts_supported_schema_and_keeps_caller_descriptor(self):
        valid = (b"populated 0\n", b"populated 0\nfrozen 0\n", b"frozen 1\npopulated 0\n")
        for events in valid:
            with self.subTest(events=events), _cgroup_files(events) as (_, fd, info):
                self.assertIsNone(_require_empty(fd, info))
                self.assertTrue(os.path.samestat(os.fstat(fd), info))

    def test_both_evidence_leaves_are_opened_relative_and_nofollow(self):
        open_file = os.open
        with (
            _cgroup_files() as (_, fd, info),
            patch.object(quiescence.os, "open", wraps=open_file) as observed,
        ):
            _require_empty(fd, info)
        self.assertEqual([call.args[0] for call in observed.call_args_list],
                         ["cgroup.events", "cgroup.procs"])
        for call in observed.call_args_list:
            self.assertEqual(call.kwargs["dir_fd"], fd)
            flags = call.args[1]
            self.assertTrue(flags & os.O_NOFOLLOW)
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)

    def test_wrong_pin_or_nondirectory_fd_fails(self):
        with _cgroup_files() as (group, fd, info):
            for dev, ino in ((info.st_dev + 1, info.st_ino),
                             (info.st_dev, info.st_ino + 1), (False, info.st_ino)):
                with self.subTest(dev=dev, ino=ino), self.assertRaises(quiescence.QuiescenceError):
                    quiescence.require_empty_cgroup(fd, dev, ino)
            with (group / "cgroup.events").open("rb") as stream:
                fd = stream.fileno()
                info = os.fstat(fd)
                with self.assertRaisesRegex(quiescence.QuiescenceError, "directory identity"):
                    _require_empty(fd, info)

    def test_rejects_nonempty_and_malformed_event_schema(self):
        invalid = (
            b"", b"populated 0", b"populated 1\nfrozen 0\n", b"frozen 0\n",
            b"populated 0\npopulated 0\n", b"populated 0\npopulated 1\n",
            b"populated 0\nfrozen 0\nfrozen 0\n", b"populated 0\nfrozen 2\n",
            b"populated 0\nother 0\n", b"populated 0\n\n",
            b"populated  0\n", b"populated 0\r\n", b"populated +0\n",
            b"populated 0\n" + b"x" * 65,
        )
        for events in invalid:
            with (
                self.subTest(events=events),
                _cgroup_files(events) as (_, fd, info),
                self.assertRaises(quiescence.QuiescenceError),
            ):
                _require_empty(fd, info)

    def test_event_reads_accept_short_reads_and_stop_at_the_bound(self):
        pread = os.pread
        with _cgroup_files() as (_, fd, info):
            def short_read(file_fd, count, offset):
                return pread(file_fd, min(count, 3), offset)

            with patch.object(quiescence.os, "pread", side_effect=short_read):
                _require_empty(fd, info)
        with _cgroup_files(events=b"x" * 1024) as (_, fd, info):
            with (
                patch.object(quiescence.os, "pread", wraps=pread) as observed,
                self.assertRaisesRegex(quiescence.QuiescenceError, "size bound"),
            ):
                _require_empty(fd, info)
            self.assertEqual(observed.call_count, 1)
            self.assertEqual(observed.call_args.args[1:], (65, 0))

    def test_nonempty_procs_is_read_with_one_byte_cap(self):
        read = os.read
        with _cgroup_files(procs=b"123\n") as (_, fd, info):
            with (
                patch.object(quiescence.os, "read", wraps=read) as observed,
                self.assertRaisesRegex(quiescence.QuiescenceError, "processes were still present"),
            ):
                _require_empty(fd, info)
            self.assertEqual(observed.call_count, 1)
            self.assertEqual(observed.call_args.args[1], 1)

    def test_missing_link_or_fifo_evidence_fails(self):
        for malformed in ("absent", "symlink", "fifo"):
            with self.subTest(malformed=malformed), _cgroup_files() as (group, fd, info):
                events = group / "cgroup.events"
                events.unlink()
                if malformed == "symlink":
                    events.symlink_to("cgroup.procs")
                elif malformed == "fifo":
                    os.mkfifo(events)
                with self.assertRaises(quiescence.QuiescenceError):
                    _require_empty(fd, info)

    def test_second_event_observation_detects_changed_population(self):
        read = os.read
        with _cgroup_files() as (group, fd, info):
            events = group / "cgroup.events"

            def read_then_populate(*args):
                result = read(*args)
                events.write_bytes(b"populated 1\nfrozen 0\n")
                return result

            with (
                patch.object(quiescence.os, "read", side_effect=read_then_populate),
                self.assertRaisesRegex(quiescence.QuiescenceError, "empty group"),
            ):
                _require_empty(fd, info)

    def test_same_byte_evidence_replacement_fails_identity_readback(self):
        read = os.read
        for name in ("cgroup.events", "cgroup.procs"):
            with self.subTest(leaf=name), _cgroup_files() as (group, fd, info):
                leaf = group / name

                def read_then_replace(*args, leaf=leaf):
                    result = read(*args)
                    original = leaf.with_name("previous")
                    leaf.rename(original)
                    leaf.write_bytes(original.read_bytes())
                    return result

                with (
                    patch.object(quiescence.os, "read", side_effect=read_then_replace),
                    self.assertRaisesRegex(quiescence.QuiescenceError, "evidence file changed"),
                ):
                    _require_empty(fd, info)

    def test_read_error_fails_and_retains_caller_descriptor(self):
        with _cgroup_files() as (_, fd, info):
            with (
                patch.object(quiescence.os, "pread", side_effect=OSError("synthetic read error")),
                self.assertRaisesRegex(quiescence.QuiescenceError, "Unable to establish"),
            ):
                _require_empty(fd, info)
            self.assertTrue(os.path.samestat(os.fstat(fd), info))


if __name__ == "__main__":
    unittest.main()
