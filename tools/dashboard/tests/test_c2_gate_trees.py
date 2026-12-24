"""gate.py: the tree readers (memory, directory, git objects), their refusals and short reads, the sandbox refusal and the path-spelling checks.

Each test names a refusal or a fault of a reader and asserts what the reader says about it; the happy paths are in the other gate suites."""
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

from tools.dashboard import box, gate  # noqa: E402
from tools.dashboard.tests import gate_support  # noqa: E402

OID = 'a' * 40


def scratch(testcase):
    path = box.make_scratch_dir('oc-box-scratch-')
    testcase.addCleanup(shutil.rmtree, path, True)
    return pathlib.Path(path)


class TheBaseInterface(unittest.TestCase):
    def test_an_entry_prints_its_path_and_mode(self):
        self.assertEqual(repr(gate.Entry('a/b', '100644', OID, 3)), "Entry('a/b', 100644)")

    def test_the_base_tree_lists_and_reads_nothing(self):
        base = gate.Tree()
        with self.assertRaises(NotImplementedError):
            base.entries()
        with self.assertRaises(NotImplementedError):
            base.read(gate.Entry('a', '100644', OID, 1))

    def test_read_path_of_an_absent_path_is_none_and_of_a_present_one_its_bytes(self):
        tree = gate.MemTree({'a.txt': 'x'})
        self.assertIsNone(tree.read_path('b.txt'))
        self.assertEqual(tree.read_path('a.txt'), b'x')


class TheDirectoryReader(unittest.TestCase):
    def test_an_unlistable_root_cannot_be_checked(self):
        with self.assertRaisesRegex(gate.CannotCheck, 'cannot list directory'):
            gate.DirTree(scratch(self) / 'missing').entries()

    def test_a_path_that_cannot_be_stat_ed_cannot_be_checked(self):
        class Child:
            name = 'f'

            def stat(self, follow_symlinks=True):
                raise PermissionError(13, 'Permission denied')
        with self.assertRaisesRegex(gate.CannotCheck, r"cannot stat 'd/f'"):
            gate.DirTree._lstat(Child(), 'd/f')

    def test_a_fifo_is_listed_as_an_entry_that_is_not_a_file_link_or_gitlink(self):
        top = scratch(self)
        os.mkfifo(top / 'pipe')
        (top / 'plain').write_text('x')
        by_path = {e.path: e for e in gate.DirTree(top).entries()}
        self.assertEqual((by_path['pipe'].mode, by_path['pipe'].size), ('000000', 0))
        self.assertFalse(by_path['pipe'].is_blob())
        self.assertEqual(by_path['plain'].mode, '100644')

    def test_reading_a_path_that_is_gone_cannot_be_checked(self):
        tree = gate.DirTree(scratch(self))
        with self.assertRaisesRegex(gate.CannotCheck, "cannot open 'gone'"):
            tree.read(gate.Entry('gone', '100644', None, 0))

    def test_reading_a_directory_as_a_file_is_refused(self):
        top = scratch(self)
        (top / 'sub').mkdir()
        with self.assertRaisesRegex(gate.CannotCheck, "not a regular file: 'sub'"):
            gate.DirTree(top).read(gate.Entry('sub', '100644', None, 0))

    def test_a_file_over_the_limit_is_refused_by_its_size_before_it_is_read(self):
        top = scratch(self)
        (top / 'big').write_bytes(b'x' * 20)
        tree = gate.DirTree(top)
        with mock.patch.object(gate.os, 'read', side_effect=AssertionError('nothing may be read of a file that is over the limit')):
            with self.assertRaisesRegex(gate.CannotCheck, gate.MSG_BLOB_TOO_LARGE):
                tree.read(gate.Entry('big', '100644', None, 20), 10)
        self.assertEqual(tree.read(gate.Entry('big', '100644', None, 20), 20), b'x' * 20)

    def test_a_file_that_grows_past_the_limit_while_it_is_read_is_refused(self):
        top = scratch(self)
        (top / 'grows').write_bytes(b'x' * 20)
        reported_empty = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=0)
        with mock.patch.object(gate.os, 'fstat', return_value=reported_empty):
            with self.assertRaisesRegex(gate.CannotCheck, gate.MSG_BLOB_TOO_LARGE):
                gate.DirTree(top).read(gate.Entry('grows', '100644', None, 0), 10)


class TheGitReaderParsesWhatGitSays(unittest.TestCase):
    def setUp(self):
        self.tree = gate.GitTree('/nonexistent-dir-for-gate-test', 'HEAD')
        self.addCleanup(self.tree.close)

    def git_says(self, stdout):
        return mock.patch.object(gate.Git, 'run', return_value=types.SimpleNamespace(stdout=stdout, stderr=b'', returncode=0))

    def test_an_answer_that_is_not_a_tree_id_is_refused(self):
        with self.git_says(b'not-a-tree-id\n'):
            with self.assertRaisesRegex(gate.CannotCheck, 'revision does not name a tree'):
                self.tree.resolve()
        with self.git_says(b'%s\n' % (b'b' * 40)):
            self.assertEqual(self.tree.resolve(), 'b' * 40)

    def test_a_record_without_a_tab_is_malformed(self):
        with self.assertRaisesRegex(gate.CannotCheck, 'malformed file list record'):
            gate.GitTree._parse_record(b'100644 %s 0 path' % OID.encode(), True)

    def test_an_index_record_has_three_fields_and_stage_zero(self):
        entry = gate.GitTree._parse_record(('100644 %s 0\tdir/a b' % OID).encode(), True)
        self.assertEqual((entry.path, entry.mode, entry.oid, entry.size), ('dir/a b', '100644', OID, None))
        with self.assertRaisesRegex(gate.CannotCheck, 'malformed index record'):
            gate.GitTree._parse_record(('100644 %s\tp' % OID).encode(), True)
        with self.assertRaisesRegex(gate.CannotCheck, 'unmerged index entry'):
            gate.GitTree._parse_record(('100644 %s 2\tp' % OID).encode(), True)

    def test_a_tree_record_has_three_fields_and_a_blob_or_commit_kind(self):
        entry = gate.GitTree._parse_record(('160000 commit %s\tsub' % OID).encode(), False)
        self.assertEqual((entry.path, entry.mode), ('sub', '160000'))
        with self.assertRaisesRegex(gate.CannotCheck, 'malformed tree record'):
            gate.GitTree._parse_record(('100644 %s\tp' % OID).encode(), False)
        with self.assertRaisesRegex(gate.CannotCheck, 'unexpected tree entry type'):
            gate.GitTree._parse_record(('040000 tree %s\tp' % OID).encode(), False)

    def test_a_gitlink_has_size_zero_and_asks_git_for_nothing(self):
        link = gate.Entry('sub', '160000', OID, None)
        with mock.patch.object(gate.Git, 'run', side_effect=AssertionError('git must not be asked')):
            self.tree._fill_sizes([link])
        self.assertEqual(link.size, 0)

    def test_a_short_size_answer_is_refused(self):
        with self.git_says(b''):
            with self.assertRaisesRegex(gate.CannotCheck, 'short answer'):
                self.tree._fill_sizes([gate.Entry('a', '100644', OID, None)])

    def test_a_size_line_for_another_object_or_a_non_blob_is_refused(self):
        for line in (b'%s blob 3\n' % (b'c' * 40), b'%s tree 3\n' % OID.encode(), b'%s missing\n' % OID.encode()):
            entry = gate.Entry('a', '100644', OID, None)
            with self.git_says(line):
                with self.assertRaisesRegex(gate.CannotCheck, 'object missing or not a blob'):
                    self.tree._fill_sizes([entry])

    def test_a_size_line_for_the_object_sets_the_size(self):
        entry = gate.Entry('a', '100644', OID, None)
        with self.git_says(b'%s blob 3\n' % OID.encode()):
            self.tree._fill_sizes([entry])
        self.assertEqual(entry.size, 3)


class TheGitReaderReadsBlobs(unittest.TestCase):
    def open_tree(self):
        tree = gate.GitTree(gate_support.scratch_repo_of(self, files={'a.txt': 'abc\n'}), 'HEAD')
        self.addCleanup(tree.close)
        self.addCleanup(lambda: tree._batch is not None and tree._batch.stdout.close())          # run first: the reader's pipe is closed with it
        return tree

    def test_a_blob_over_the_limit_by_its_listed_size_is_refused_without_starting_git(self):
        tree = gate.GitTree('/nonexistent-dir-for-gate-test', 'HEAD')
        with self.assertRaisesRegex(gate.CannotCheck, gate.MSG_BLOB_TOO_LARGE):
            tree.read(gate.Entry('a', '100644', OID, 100), 10)
        self.assertIsNone(tree._batch)

    def test_git_that_the_guard_refuses_to_start_cannot_be_checked(self):
        top = scratch(self)
        (top / 'real').mkdir()
        (top / 'link').symlink_to(top / 'real')          # a repository reached through a link is refused at every call
        tree = gate.GitTree(str(top / 'link'), 'HEAD')
        with self.assertRaisesRegex(gate.CannotCheck, 'git could not run'):
            tree.read(gate.Entry('a', '100644', OID, None))
        self.assertIsNone(tree._batch)

    def test_an_object_that_is_not_there_is_refused(self):
        tree = self.open_tree()
        with self.assertRaisesRegex(gate.CannotCheck, "object missing: 'ghost'"):
            tree.read(gate.Entry('ghost', '100644', OID, None))

    def test_a_blob_over_the_limit_by_the_size_git_prints_is_refused(self):
        tree = self.open_tree()
        entry = tree.get('a.txt')
        self.assertEqual(tree.read(entry), b'abc\n')
        with self.assertRaisesRegex(gate.CannotCheck, gate.MSG_BLOB_TOO_LARGE):
            tree.read(gate.Entry(entry.path, entry.mode, entry.oid, None), 2)

    def test_a_reader_that_git_closed_on_us_cannot_be_checked(self):
        tree = self.open_tree()
        entry = tree.get('a.txt')
        tree.read(entry)
        tree._batch.stdin.close()
        with self.assertRaisesRegex(gate.CannotCheck, 'cat-file failed'):
            tree.read(entry)

    def test_a_blob_shorter_than_its_header_says_is_refused(self):
        tree = gate.GitTree('/nonexistent-dir-for-gate-test', 'HEAD')
        sent = []
        tree._batch = types.SimpleNamespace(
            stdin=types.SimpleNamespace(write=sent.append, flush=lambda: None),
            stdout=types.SimpleNamespace(readline=lambda: b'%s blob 10\n' % OID.encode(), read=lambda n: b'abc'[:n]))
        with self.assertRaisesRegex(gate.CannotCheck, 'short blob read'):
            tree.read(gate.Entry('a', '100644', OID, None))
        self.assertEqual(sent, [(OID + '\n').encode()])
        tree._batch = None

    def test_closing_kills_a_reader_that_does_not_stop(self):
        events = []

        def refuse_to_close():
            raise OSError('broken pipe')
        tree = gate.GitTree('/nonexistent-dir-for-gate-test', 'HEAD')
        tree._batch = types.SimpleNamespace(stdin=types.SimpleNamespace(close=refuse_to_close), wait=lambda timeout=None: events.append('wait'),
                                            kill=lambda: events.append('kill'), stdout=types.SimpleNamespace(close=lambda: events.append('close output')))
        tree.close()
        self.assertEqual(events, ['kill', 'wait', 'close output'])
        self.assertIsNone(tree._batch)
        tree.close()
        self.assertEqual(events, ['kill', 'wait', 'close output'])


class TheSandboxRefusal(unittest.TestCase):
    def test_an_unset_home_leaves_only_the_account_home_to_judge(self):
        home = scratch(self)
        inside = home / 'opencode-sandbox' / 'clone'
        inside.mkdir(parents=True)
        with mock.patch.dict(os.environ, {'HOME': ''}):
            with self.assertRaisesRegex(gate.CannotCheck, 'sandbox directory'):
                gate.refuse_under_sandbox([inside], home_lookup=lambda: str(home))
            gate.refuse_under_sandbox([ROOT], home_lookup=lambda: str(home))

    def test_an_empty_home_is_not_taken_for_the_current_directory(self):
        elsewhere = scratch(self)
        under_cwd = os.path.join(os.getcwd(), 'opencode-sandbox', 'clone')          # what an empty HOME would turn into a sandbox
        with mock.patch.dict(os.environ, {'HOME': ''}):
            gate.refuse_under_sandbox([under_cwd], home_lookup=lambda: str(elsewhere))
        with mock.patch.dict(os.environ, {'HOME': os.getcwd()}):
            with self.assertRaisesRegex(gate.CannotCheck, 'sandbox directory'):
                gate.refuse_under_sandbox([under_cwd], home_lookup=lambda: str(elsewhere))


class ThePathSpelling(unittest.TestCase):
    def test_a_lone_surrogate_is_invalid_utf8(self):
        self.assertIn('invalid UTF-8', gate.bad_path_chars('dir/\udc80name'))
        self.assertEqual(gate.bad_path_chars('dir/name'), [])
