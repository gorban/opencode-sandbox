"""The session lock, the reaper, the scratch roots and the install-tree walk on the paths where something is missing, is another kind of file, or fails: a lock that cannot be made,
a step of the start that raises, a run directory that is a file, a lock that is a pipe, a manifest that disagrees with the disk."""

import contextlib
import os
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests.box_support import BoundedTestCase

SID = '2' * 32


class SessionBase(BoundedTestCase):
    def setUp(self):
        self.base = pathlib.Path(tempfile.mkdtemp(prefix="oc-c1-base-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        os.chmod(self.base, 0o700)


class StartingASession(SessionBase):

    def test_a_lock_that_already_exists_is_not_taken_over(self):
        (self.base / 'sessions').mkdir(mode=0o700)
        (self.base / 'sessions' / f'{SID}.lock.tmp').write_text('')
        with self.assertRaisesRegex(box.BoxError, 'cannot create the session lock: File exists'):
            box.Session.start(self.base, session_id=SID)

    def test_a_failure_between_the_lock_and_the_run_directory_leaves_no_lock_behind(self):
        def fail():
            raise RuntimeError('stopped before the rename')
        with self.assertRaisesRegex(RuntimeError, 'stopped before the rename'):
            box.Session.start(self.base, session_id=SID, before_rename=fail)
        self.assertEqual(os.listdir(self.base / 'sessions'), [])
        self.assertEqual(os.listdir(self.base / 'run'), [])

    def test_a_directory_that_cannot_be_made_is_a_refusal_with_the_reason(self):
        file_fd = os.open(str(self.base / 'afile'), os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, file_fd)
        with self.assertRaisesRegex(box.BoxError, 'cannot create .child.: Not a directory'):
            box.make_private_dir(file_fd, 'child')

    def test_finishing_a_session_twice_removes_it_once_and_says_so_both_times(self):
        session = box.Session.start(self.base, session_id=SID)
        with mock.patch.object(box, 'remove_session_containers', return_value=True) as removed:
            self.assertTrue(session.finish(seconds=5))
            self.assertTrue(session.finish(seconds=5))
        self.assertEqual(removed.call_count, 1)
        self.assertFalse((self.base / 'sessions' / f'{SID}.lock').exists())


class RemovingWhatIsLeft(SessionBase):

    def test_a_missing_run_directory_or_sessions_directory_is_nothing_to_remove(self):
        box.remove_run_dir(self.base, SID)                                         # no run/ at all
        box.unlink_held_lock(self.base, SID, 0)                                    # no sessions/ at all
        self.assertEqual(box.sweep_orphan_run_dirs(self.base), [])
        self.assertEqual(box.sweep_orphan_scratch(self.base), [])
        self.assertEqual(box.reap(self.base), [])

    def test_a_run_entry_that_is_a_file_is_unlinked_and_a_missing_one_is_left(self):
        (self.base / 'run').mkdir(mode=0o700)
        (self.base / 'run' / SID).write_text('not a directory')
        box.remove_run_dir(self.base, SID)
        self.assertFalse((self.base / 'run' / SID).exists())
        box.remove_run_dir(self.base, SID)                                         # already gone

    def test_a_scratch_root_is_removed_only_for_a_session_name(self):
        (self.base / 'scratch' / SID).mkdir(parents=True, mode=0o700)
        (self.base / 'scratch' / 'keepme').mkdir(mode=0o700)
        box.remove_scratch_root(self.base, None)
        box.remove_scratch_root(self.base, 'keepme')
        self.assertTrue((self.base / 'scratch' / SID).exists() and (self.base / 'scratch' / 'keepme').exists())
        box.remove_scratch_root(self.base, SID)
        self.assertFalse((self.base / 'scratch' / SID).exists())

    def test_an_orphan_sweep_leaves_what_is_not_named_like_a_session(self):
        (self.base / 'scratch' / SID).mkdir(parents=True, mode=0o700)
        (self.base / 'scratch' / 'notasession').mkdir(mode=0o700)
        self.assertEqual(box.sweep_orphan_scratch(self.base), [SID])
        self.assertTrue((self.base / 'scratch' / 'notasession').exists())

    def test_a_lock_that_is_not_a_regular_file_is_not_a_session_to_reap(self):
        (self.base / 'sessions').mkdir(mode=0o700)
        os.mkfifo(str(self.base / 'sessions' / f'{SID}.lock'))
        with mock.patch.object(box, 'remove_session_containers', side_effect=AssertionError('nothing is removed')):
            self.assertEqual(box.reap(self.base), [])
        self.assertTrue((self.base / 'sessions' / f'{SID}.lock').exists())


class TheInstallTreeWalk(SessionBase):

    def setUp(self):
        super().setUp()
        self.root = tempfile.mkdtemp(prefix='oc-c1-tree-')
        self.addCleanup(shutil.rmtree, self.root, True)

    def entry(self, path, kind, **rest):
        return {'path': path, 'type': kind, **rest}

    def refuses(self, entries, pattern):
        with self.assertRaisesRegex(box.BoxError, pattern):
            box.verify_tree(self.root, entries)

    def test_a_tree_deeper_than_64_levels_is_refused(self):
        path = ''
        entries = []
        for _ in range(66):
            path = (path + '/' if path else '') + 'd'
            entries.append(self.entry(path, 'dir'))
        os.makedirs(os.path.join(self.root, path))
        self.refuses(entries, 'too deep')

    def test_a_pipe_in_the_tree_is_a_special_file_whatever_the_manifest_says(self):
        os.mkfifo(os.path.join(self.root, 'pipe'))
        self.refuses([self.entry('pipe', 'file', size=0, sha256='0' * 64)], r'first: special .pipe.')

    def test_a_directory_listed_as_a_file_is_the_wrong_type(self):
        os.mkdir(os.path.join(self.root, 'sub'))
        self.refuses([self.entry('sub', 'file', size=0, sha256='0' * 64)], r'first: type .sub.')

    def test_a_directory_swapped_between_the_look_and_the_open_is_changed(self):
        os.mkdir(os.path.join(self.root, 'sub'))
        other = tempfile.mkdtemp(prefix='oc-c1-other-')
        self.addCleanup(shutil.rmtree, other, True)
        real = box.open_dir

        def swapped(name, dir_fd=None):
            return real(other) if name == 'sub' else real(name, dir_fd)
        with mock.patch.object(box, 'open_dir', swapped):
            self.refuses([self.entry('sub', 'dir')], r'first: changed .sub.')

    def test_a_file_that_cannot_be_opened_or_is_swapped_after_the_look_is_refused(self):
        pathlib.Path(self.root, 'f').write_text('x')
        entry = self.entry('f', 'file', size=1, sha256='0' * 64)
        real = os.open

        def failing(name, flags, *args, **kwargs):
            if name == 'f' and kwargs.get('dir_fd') is not None:
                raise PermissionError(13, 'denied')
            return real(name, flags, *args, **kwargs)
        with mock.patch.object(os, 'open', failing):
            self.refuses([entry], r'first: open .f.')

        def swapped(name, flags, *args, **kwargs):
            if name == 'f' and kwargs.get('dir_fd') is not None:
                return real('/etc/hostname', flags)
            return real(name, flags, *args, **kwargs)
        with mock.patch.object(os, 'open', swapped):
            self.refuses([entry], r'first: changed .f.')

    def test_a_link_that_walks_forever_leaves_the_tree(self):
        entries = {'l': {'type': 'symlink', 'target': '/'.join(['.'] * 5000)}}
        self.assertFalse(box.link_stays_inside('l', entries))
