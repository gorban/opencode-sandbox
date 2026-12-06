"""Fix round 7 for toolchain.py (S1 re-review 6: RR6-P3-1 and three notes).

RR6-P3-1: an opener that resolved the old directory before `clean --persistent` renamed it away is refused by `provisioning_lock`, but its
`O_CREAT` has already made a new `.provisioning.lock` in the tree being removed, after `rmtree` listed it, so the final `rmdir` fails with
"Directory not empty". The removal is now repeated a bounded number of times, for that tree only, through the descriptor of its parent.

Note 1: the cleanup after a failed rename removes the empty directory it made with `rmdir`, so it cannot remove anything that is in it.
Note 2: after the rename the sibling must still be the directory that was locked; a directory that was swapped onto the name between the
identity check and the rename is refused, not removed.
Note 3: a second link made to the lock file between its `open` and its `flock` is refused (the `st_nlink` check after `flock`).

No process is started. Everything is below a scratch directory under the stubs of `UnderTheGuard`.
"""

import errno
import fcntl
import os
import shutil
from unittest import mock

from tools.dashboard import toolchain as tc
from tools.dashboard.supervisor import CheckError
from tools.dashboard.tests.test_toolchain_round5 import deadline
from tools.dashboard.tests.test_toolchain_round6 import Hooked, names, removing_siblings


class Round7Base(Hooked):
    def sibling_name(self):
        return f'{self.persistent.name}.removing-{os.getpid()}-{os.lstat(self.persistent).st_ino}'

    def recording_rmtree(self):
        calls, real = [], shutil.rmtree

        def rmtree(path, **kwargs):
            calls.append((path, sorted(kwargs)))
            return real(path, **kwargs)
        return calls, mock.patch.object(tc.shutil, 'rmtree', side_effect=rmtree)


class ALateOpenersLockFileDoesNotStopTheClean(Round7Base):
    """RR6-P3-1: the refused opener's new lock file is removed by another pass over the same tree."""

    def clean_with_late_openers(self, times):
        """`clean --persistent` where, right after each of the first `times` unlinks of the lock name inside the tree being removed, a real
        `provisioning_lock` call whose directory was opened before the rename makes a new lock file in that tree (and is refused)."""
        self.prepare(True)
        sibling = self.persistent.parent / self.sibling_name()
        old = os.open(self.persistent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)         # what the opener resolved before the rename
        real_open, real_unlink = os.open, os.unlink
        state = {'busy': False, 'fired': 0, 'outcomes': [], 'made': []}

        def opens_the_old_directory(path, flags, mode=0o777, **kwargs):
            if kwargs.get('dir_fd') is None and os.fsdecode(path) == str(self.persistent):
                return os.dup(old)
            return real_open(path, flags, mode, **kwargs)

        def late_opener():
            with mock.patch.object(tc.os, 'open', side_effect=opens_the_old_directory):
                try:
                    with deadline(), tc.provisioning_lock(self.persistent):
                        state['outcomes'].append('ACQUIRED')
                except CheckError as exc:
                    state['outcomes'].append(str(exc))
            state['made'].append(os.path.lexists(sibling / tc.PROVISIONING_LOCK))

        def unlink(path, *args, **kwargs):
            result = real_unlink(path, *args, **kwargs)
            if not state['busy'] and state['fired'] < times and self.lock_name_unlinked((path,), kwargs):
                state['busy'] = True
                state['fired'] += 1
                try:
                    late_opener()
                finally:
                    state['busy'] = False
            return result
        calls, rmtree_patch = self.recording_rmtree()
        try:
            with mock.patch.object(tc.os, 'unlink', side_effect=unlink), rmtree_patch:
                try:
                    returned = tc.clean_persistent()
                except CheckError as exc:
                    returned = exc
        finally:
            os.close(old)
        return returned, state, calls, sibling

    def test_one_late_opener_makes_a_lock_file_and_the_clean_still_finishes(self):
        """The reviewer's PROBE-ONE-LATE-OPENER: the opener is refused ("changed"), its lock file is in the tree, and the clean must return."""
        bystander = self.persistent.parent / f'{self.persistent.name}.removing-somebody-else'
        bystander.mkdir(parents=True)
        (bystander / 'keep').write_text('keep')
        returned, state, calls, sibling = self.clean_with_late_openers(1)
        self.assertEqual(state['fired'], 1, 'the moment that the test aims at never came')
        self.assertEqual(state['made'], [True], 'the late opener made no lock file in the tree, so the test shows nothing')
        self.assertRegex(state['outcomes'][0], 'changed')
        self.assertEqual(returned, self.persistent, returned)
        self.assertFalse(self.persistent.exists())
        self.assertEqual(removing_siblings(self.persistent.parent), [bystander.name], 'the renamed tree was left behind')
        self.assertEqual((bystander / 'keep').read_text(), 'keep', 'a directory that is not the renamed tree was touched')
        self.assertEqual(calls, [(sibling.name, ['dir_fd'])] * 2, 'the second pass removes the same tree through the parent descriptor, and nothing else')

    def test_up_to_the_bound_minus_one_late_openers_are_survived_and_the_bound_is_exact(self):
        bound = tc.REMOVAL_ATTEMPTS
        self.assertGreaterEqual(bound, 2)
        self.assertLessEqual(bound, 10)
        returned, state, calls, _sibling = self.clean_with_late_openers(bound - 1)
        self.assertEqual(state['fired'], bound - 1)
        self.assertEqual(returned, self.persistent, returned)
        self.assertEqual(len(calls), bound)
        self.assertEqual(removing_siblings(self.persistent.parent), [])

    def test_a_late_opener_every_time_stops_after_the_bound_and_names_the_leftover(self):
        """The retry is bounded: an opener that keeps coming makes the clean fail after exactly the bound, naming the tree that is left."""
        shutil.rmtree(self.persistent, ignore_errors=True)
        returned, state, calls, sibling = self.clean_with_late_openers(99)
        self.assertIsInstance(returned, CheckError)
        self.assertEqual(len(calls), tc.REMOVAL_ATTEMPTS)
        self.assertEqual(state['fired'], tc.REMOVAL_ATTEMPTS)
        self.assertIn(sibling.name, str(returned))
        self.assertIn('by hand', str(returned))
        self.assertEqual(names(sibling), [tc.PROVISIONING_LOCK], 'only the opener\'s lock file is left in the tree')
        self.assertFalse(self.persistent.exists(), 'the persistent name must be free once the rename has happened')

    def test_every_pass_removes_only_the_renamed_tree_a_new_provision_is_not_touched(self):
        """After the rename the name is free, and a provision that begins in the meantime is in a new directory that no pass may remove."""
        self.prepare(False)
        outcome = []
        old_name = self.sibling_name()
        real_unlink, state = os.unlink, {'busy': False, 'fired': 0}

        def unlink(path, *args, **kwargs):
            result = real_unlink(path, *args, **kwargs)
            if not state['busy'] and not state['fired'] and self.lock_name_unlinked((path,), kwargs):
                state['busy'] = True
                state['fired'] += 1
                try:
                    self.fresh_provision_outcome(outcome)()
                    (self.persistent.parent / old_name / tc.PROVISIONING_LOCK).write_bytes(b'')       # and a late lock file
                finally:
                    state['busy'] = False
            return result
        old_lock = os.lstat(self.lock_file()).st_ino
        calls, rmtree_patch = self.recording_rmtree()
        with mock.patch.object(tc.os, 'unlink', side_effect=unlink), rmtree_patch:
            returned = tc.clean_persistent()
        self.assertEqual(state['fired'], 1)
        self.assertEqual(returned, self.persistent)
        self.assertEqual([call for call in calls if call[0] == old_name], [(old_name, ['dir_fd'])] * 2)      # the provision's own rmtree calls are other paths
        self.assert_the_new_provision_stands(outcome, old_lock)


class AFailedRenameRemovesOnlyTheEmptyDirectoryItMade(Round7Base):
    """Note 1 of re-review 6: `rmtree` of the sibling would remove a file planted in it between the `mkdir` and the rename."""

    def test_a_file_planted_in_the_sibling_before_the_rename_is_kept_and_the_directory_is_untouched(self):
        self.prepare(True)
        sibling = self.persistent.parent / self.sibling_name()
        before = names(self.persistent)
        real = os.mkdir

        def mkdir(path, mode=0o777, **kwargs):
            result = real(path, mode, **kwargs)
            if kwargs.get('dir_fd') is not None and os.fsdecode(path) == sibling.name:
                (sibling / 'planted').write_text('planted')                  # the rename of a directory over a non-empty one fails
            return result
        calls, rmtree_patch = self.recording_rmtree()
        with mock.patch.object(tc.os, 'mkdir', side_effect=mkdir), rmtree_patch, self.assertRaises(CheckError) as caught:
            tc.clean_persistent()
        self.assertEqual((sibling / 'planted').read_text(), 'planted', 'the cleanup after a failed rename removed something that was not its own')
        self.assertEqual(calls, [], 'a failed rename must not call rmtree')
        self.assertEqual(names(self.persistent), before)
        message = str(caught.exception)
        self.assertIn('Nothing was removed', message)
        self.assertIn(sibling.name, message)
        self.assertIn('by hand', message)

    def test_a_failed_rename_removes_the_empty_sibling_with_rmdir_through_the_parent_descriptor(self):
        self.prepare(True)
        before = names(self.persistent)
        seen, real = [], os.rmdir

        def rmdir(path, **kwargs):
            seen.append((os.fsdecode(path), sorted(kwargs)))
            return real(path, **kwargs)
        calls, rmtree_patch = self.recording_rmtree()
        with mock.patch.object(tc.os, 'replace', side_effect=OSError(errno.EXDEV, 'Invalid cross-device link')), \
                mock.patch.object(tc.os, 'rmdir', side_effect=rmdir), rmtree_patch, self.assertRaises(CheckError) as caught:
            tc.clean_persistent()
        self.assertEqual(seen, [(self.sibling_name(), ['dir_fd'])])
        self.assertEqual(calls, [])
        self.assertIn('Nothing was removed', str(caught.exception))
        self.assertEqual(names(self.persistent), before)
        self.assertEqual(removing_siblings(self.persistent.parent), [])


class ADirectorySwappedOntoTheNameIsRefusedNotRemoved(Round7Base):
    """Note 2 of re-review 6: between the identity check and the rename the name can be given to another directory (an own-user race)."""

    def test_a_directory_swapped_onto_the_name_after_the_check_is_kept(self):
        self.prepare(True)
        parked = self.persistent.parent / 'parked-locked-tree'
        sibling = self.persistent.parent / self.sibling_name()
        locked_names = names(self.persistent)
        real = os.mkdir

        def mkdir(path, mode=0o777, **kwargs):
            result = real(path, mode, **kwargs)
            if kwargs.get('dir_fd') is not None and os.fsdecode(path) == sibling.name:
                os.rename(self.persistent, parked)
                real(self.persistent, 0o700)
                (self.persistent / 'victim').write_text('keep')
            return result
        calls, rmtree_patch = self.recording_rmtree()
        with mock.patch.object(tc.os, 'mkdir', side_effect=mkdir), rmtree_patch, self.assertRaises(CheckError) as caught:
            tc.clean_persistent()
        self.assertEqual((sibling / 'victim').read_text(), 'keep', 'a directory that was not the locked one was removed')
        self.assertEqual(calls, [])
        self.assertEqual(names(parked), locked_names, 'the locked tree must be untouched')
        message = str(caught.exception)
        self.assertIn('not the directory that was locked', message)
        self.assertIn(sibling.name, message)
        self.assertIn('nothing was removed', message)

    def test_the_renamed_directory_that_cannot_be_looked_at_is_not_removed(self):
        self.prepare(True)
        sibling = self.sibling_name()
        real = os.stat

        def stat(path, *args, **kwargs):
            if kwargs.get('dir_fd') is not None and os.fsdecode(path) == sibling:
                raise OSError(errno.EIO, 'Input/output error')
            return real(path, *args, **kwargs)
        calls, rmtree_patch = self.recording_rmtree()
        with mock.patch.object(tc.os, 'stat', side_effect=stat), rmtree_patch, self.assertRaises(CheckError) as caught:
            tc.clean_persistent()
        self.assertEqual(calls, [])
        self.assertIn('Nothing was removed', str(caught.exception))
        self.assertTrue((self.persistent.parent / sibling / tc.PERSISTENT_MARKER).is_file(), 'the renamed tree was removed although it was not checked')

    def test_the_directory_that_was_locked_is_still_removed(self):
        """The check does not refuse the normal case."""
        self.prepare(True)
        self.assertEqual(tc.clean_persistent(), self.persistent)
        self.assertFalse(self.persistent.exists())
        self.assertEqual(removing_siblings(self.persistent.parent), [])


class ASecondLinkMadeBetweenTheOpenAndTheFlockIsNotALock(Round7Base):
    """Note 3 of re-review 6 (mutant f6m14: the `st_nlink` check after `flock` dropped). A link present at the open is refused before the
    `flock`; this one is made after it, by a process of this user, and only the check after the `flock` can see it."""

    def test_a_link_made_to_the_lock_file_inside_the_flock_refuses_the_lock(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        real, state = fcntl.flock, {'done': False}

        def flock_then_a_second_link(fd, how):
            result = real(fd, how)
            if not state['done']:
                state['done'] = True
                os.link(self.lock_file(), directory / 'second-link')
            return result
        with mock.patch.object(tc.fcntl, 'flock', side_effect=flock_then_a_second_link), deadline(), self.assertRaises(CheckError) as caught:
            with tc.provisioning_lock(directory):
                self.fail('the lock was granted on a file that has a second link')
        self.assertTrue(state['done'])
        self.assertIn('replaced or removed', str(caught.exception))
        self.assertNotIn('nothing was changed', str(caught.exception), 'the refusal of a late opener must not claim that nothing was changed')
