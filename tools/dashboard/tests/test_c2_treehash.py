"""treehash.py run in this process: its command line with captured output, the growth check of `read_file`, and the rule that the walk closes
the directories it opened and only those."""
import contextlib
import io
import os
import pathlib
import shutil
import stat
import sys
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, treehash  # noqa: E402


def run_main(*argv):
    """(status, standard output bytes, standard error text) of treehash.main(argv) in this process."""
    out = io.TextIOWrapper(io.BytesIO(), encoding='utf-8', newline='')
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = treehash.main(list(argv))
        out.flush()
    return status, out.buffer.getvalue(), err.getvalue()


class Fixture(unittest.TestCase):
    def setUp(self):
        top = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, top, True)
        self.root = pathlib.Path(top) / 'root'
        (self.root / 'sub').mkdir(parents=True)
        (self.root / 'a.txt').write_bytes(b'alpha\n')
        (self.root / 'sub' / 'b.txt').write_bytes(b'beta\n')


class ReadFileGrowth(Fixture):
    def test_a_file_that_is_longer_than_its_size_said_is_refused(self):
        reported_empty = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=0)
        with mock.patch.object(treehash.os, 'fstat', return_value=reported_empty):
            with self.assertRaisesRegex(treehash.TreeHashError, r"file grew past 4 bytes: 'a.txt'"):
                treehash.read_file(str(self.root), 'a.txt', 4)
        self.assertEqual(treehash.read_file(str(self.root), 'a.txt', 6), b'alpha\n')


class TheWalkClosesWhatItOpened(Fixture):
    def test_a_directory_the_walk_does_not_own_stays_open_after_a_failure_and_one_it_owns_is_closed(self):
        borrowed = os.open(str(self.root / 'sub'), treehash.DIR_FLAGS)
        owned = os.open(str(self.root / 'sub'), treehash.DIR_FLAGS)
        root_fd = os.open(str(self.root), treehash.DIR_FLAGS)
        self.addCleanup(os.close, borrowed)
        self.addCleanup(os.close, root_fd)

        def scan_then_fail(fd, prefix, depth, lines, pending):
            pending.append((borrowed, 'x/', 1, False))
            pending.append((owned, 'y/', 1, True))
            raise treehash.TreeHashError('stop')
        with mock.patch.object(treehash, '_scan_directory', scan_then_fail):
            with self.assertRaisesRegex(treehash.TreeHashError, 'stop'):
                treehash._entries_from(root_fd)
        os.fstat(borrowed)                      # still open
        os.fstat(root_fd)                       # the descriptor of the caller is the caller's to close
        with self.assertRaises(OSError):
            os.fstat(owned)


class TheCommandLine(Fixture):
    def test_cat_writes_the_bytes_of_one_file(self):
        self.assertEqual(run_main('--cat', str(self.root), 'sub/b.txt'), (0, b'beta\n', ''))

    def test_cat_of_a_path_that_is_not_there_fails_with_a_message_and_no_output(self):
        status, out, err = run_main('--cat', str(self.root), 'sub/missing')
        self.assertEqual((status, out), (1, b''))
        self.assertTrue(err.startswith("FAIL cannot open 'sub/missing'"), err)

    def test_the_default_prints_the_tree_hash(self):
        status, out, err = run_main(str(self.root))
        self.assertEqual((status, err), (0, ''))
        self.assertEqual(out, (treehash.tree_hash(str(self.root)) + '\n').encode())

    def test_entries_prints_the_canonical_lines(self):
        status, out, _err = run_main('--entries', str(self.root))
        self.assertEqual(status, 0)
        self.assertEqual(out, ('\n'.join(treehash.entries(str(self.root))) + '\n').encode())

    def test_under_limits_the_tree_to_one_directory_in_either_order_of_flags(self):
        want = ('\n'.join(treehash.entries(str(self.root), 'sub')) + '\n').encode()
        self.assertEqual(run_main('--entries', '--under', 'sub', str(self.root))[:2], (0, want))
        self.assertEqual(run_main('--under', 'sub', '--entries', str(self.root))[:2], (0, want))
        self.assertEqual(run_main('--under', 'sub', str(self.root))[1], (treehash.tree_hash(str(self.root), 'sub') + '\n').encode())

    def test_a_tree_that_cannot_be_opened_fails_with_a_message(self):
        status, out, err = run_main(str(self.root / 'missing'))
        self.assertEqual((status, out), (1, b''))
        self.assertTrue(err.startswith('FAIL cannot open directory'), err)

    def test_anything_else_prints_the_usage_and_exits_two(self):
        for argv in ((), ('--under',), ('--entries',), ('--cat', 'root'), ('--cat', 'a', 'b', 'c'), ('--bogus',), ('--cat',), ('--bogus', 'root'), ('one', 'two'),
                     ('--under', 'sub')):
            self.assertEqual(run_main(*argv), (2, b'', treehash.USAGE + '\n'), argv)
