"""Fix round 6 for toolchain.py (S1 re-review 5: RR5-P3-1, RR5-P3-2 and two small cleanups).

RR5-P3-1: `clean --persistent` held the lock on a file that its own `rmtree` unlinked before it reached the rest of the tree, so a second
command could open the name, get a new inode and "hold" it, and a whole provision could run into a directory that was being deleted. The
clean now renames the directory away atomically under the lock (to a unique sibling, relative to a descriptor of the parent, refusing a name
that exists) and removes the renamed tree. The tests fire a provision at the moments that matter: after the rename, and after the lock name
has been unlinked inside the tree being removed, and show that the provision's new root survives and verifies. A late opener that resolved
the old directory before the rename is refused by the checks made after `flock`.

RR5-P3-2: a `flock` error other than "would block" (ENOLCK on NFS, EINTR, EBADF, EIO) must refuse all three commands and change nothing,
and no descriptor (the directory's, the lock's) may leak on any path.

Cleanups: the refusal says "end it" (a stopped process keeps its lock) and names the pid that the sentinel names.

No process is started. Everything is below a scratch directory under the stubs of `UnderTheGuard`.
"""

import contextlib
import errno
import fcntl
import io
import json
import os
import shutil
import unittest
from unittest import mock

from tools.dashboard import toolchain as tc
from tools.dashboard.supervisor import CheckError
from tools.dashboard.tests.test_toolchain_round2 import GuardedFakeRun
from tools.dashboard.tests.test_toolchain_round5 import LockBase, deadline


def names(directory):
    return sorted(path.relative_to(directory).as_posix() for path in directory.rglob('*')) if directory.exists() else 'GONE'


def removing_siblings(parent):
    return sorted(path.name for path in parent.iterdir() if '.removing-' in path.name)


class Hooked(LockBase):
    """A hook that runs once, right after a given call of `os` has really happened, with the hook switched off while it runs."""

    def after(self, function_name, matches, action):
        real, state = {'unlink': os.unlink, 'replace': os.replace, 'open': os.open}[function_name], {'busy': False, 'fired': 0}

        def hooked(*args, **kwargs):
            result = real(*args, **kwargs)
            if not state['busy'] and not state['fired'] and matches(args, kwargs):
                state['busy'] = True
                state['fired'] += 1
                try:
                    action()
                finally:
                    state['busy'] = False
            return result
        if function_name == 'unlink':
            return mock.patch.object(tc.os, 'unlink', side_effect=hooked), state
        if function_name == 'replace':
            return mock.patch.object(tc.os, 'replace', side_effect=hooked), state
        return mock.patch.object(tc.os, 'open', side_effect=hooked), state

    def fresh_provision_outcome(self, outcome):
        def provision():
            try:
                with deadline():
                    self.provision_guarded(GuardedFakeRun(), persistent=True)
                outcome.append('finished')
            except BaseException as exc:                    # noqa: BLE001 - whatever it was is the outcome
                outcome.append(exc)
        return provision

    def lock_name_unlinked(self, args, kwargs):
        return bool(args) and os.fsdecode(args[0]) == tc.PROVISIONING_LOCK and kwargs.get('dir_fd') is not None

    def renamed_away(self, args, kwargs):
        return kwargs.get('src_dir_fd') is not None and os.fsdecode(args[0]) == self.persistent.name

    def prepare(self, with_node_root):
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.add_user_state()
        if not with_node_root:
            tc.clean_node()                                  # as the reviewer's probe: no Node root, so a new provision has room

    def assert_the_new_provision_stands(self, outcome, old_lock):
        self.assertEqual(outcome, ['finished'], outcome)
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))              # the full verification the executor runs: marker, manifest, hashes
        self.assertTrue(self.marker().is_file())
        self.assertFalse(self.sentinel().exists())
        self.assertNotEqual(os.lstat(self.lock_file()).st_ino, old_lock, 'the new provision locked the inode of the tree being removed')
        self.assertEqual(removing_siblings(self.persistent.parent), [])               # the renamed tree is gone
        self.assertFalse((self.persistent / 'images.json').exists(), 'the old tree leaked into the new directory')


class CleanPersistentRenamesBeforeItRemoves(Hooked):
    """RR5-P3-1: nothing that the clean removes can be a directory that a new provision has begun to use."""

    def run_clean_with_a_provision_at(self, function_name, matches, with_node_root):
        self.prepare(with_node_root)
        old_lock = os.lstat(self.lock_file()).st_ino
        outcome = []
        patch, state = self.after(function_name, matches, self.fresh_provision_outcome(outcome))
        with patch:
            returned = tc.clean_persistent()
        self.assertEqual(state['fired'], 1, 'the moment that the test aims at never came')
        self.assertEqual(returned, self.persistent)
        return outcome, old_lock

    def test_a_provision_that_begins_right_after_the_lock_name_is_unlinked_is_not_removed_by_the_clean(self):
        """The reviewer's PROBE-LOCK-UNLINK and PROBE-LOCK-PROVISION: the hook fires after rmtree's own `unlink('.provisioning.lock', dir_fd=)`."""
        for label, with_node_root in (('with a Node root', True), ('without a Node root', False)):
            with self.subTest(label):
                shutil.rmtree(self.persistent, ignore_errors=True)
                outcome, old_lock = self.run_clean_with_a_provision_at('unlink', self.lock_name_unlinked, with_node_root)
                self.assert_the_new_provision_stands(outcome, old_lock)

    def test_a_provision_that_begins_right_after_the_rename_is_not_removed_by_the_clean(self):
        for label, with_node_root in (('with a Node root', True), ('without a Node root', False)):
            with self.subTest(label):
                shutil.rmtree(self.persistent, ignore_errors=True)
                outcome, old_lock = self.run_clean_with_a_provision_at('replace', self.renamed_away, with_node_root)
                self.assert_the_new_provision_stands(outcome, old_lock)

    def test_a_provision_that_begins_before_the_rename_is_refused_and_the_clean_removes_everything(self):
        self.prepare(True)
        outcome = []
        real = tc.remove_locked_directory

        def removing(*args):
            self.fresh_provision_outcome(outcome)()
            return real(*args)
        with mock.patch.object(tc, 'remove_locked_directory', side_effect=removing):
            tc.clean_persistent()
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], CheckError)
        self.assertIn('provisioning lock', str(outcome[0]))
        self.assertFalse(self.persistent.exists())
        self.assertEqual(removing_siblings(self.persistent.parent), [])

    def test_the_directory_is_renamed_to_a_unique_sibling_by_descriptor_and_that_tree_is_what_gets_removed(self):
        self.prepare(True)
        parent, name = self.persistent.parent, self.persistent.name
        info = os.lstat(self.persistent)
        seen, real_replace, real_mkdir, real_rmtree = [], os.replace, os.mkdir, shutil.rmtree

        def replace(src, dst, **kwargs):
            seen.append(('replace', src, dst, sorted(kwargs), self.persistent.exists()))
            return real_replace(src, dst, **kwargs)

        def mkdir(path, mode=0o777, **kwargs):
            seen.append(('mkdir', path, mode, sorted(kwargs), self.persistent.exists()))
            return real_mkdir(path, mode, **kwargs)

        def rmtree(path, **kwargs):
            seen.append(('rmtree', path, sorted(kwargs), self.persistent.exists(), (parent / path).is_dir()))
            return real_rmtree(path, **kwargs)
        with mock.patch.object(tc.os, 'replace', side_effect=replace), mock.patch.object(tc.os, 'mkdir', side_effect=mkdir), \
                mock.patch.object(tc.shutil, 'rmtree', side_effect=rmtree):
            tc.clean_persistent()
        sibling = f'{name}.removing-{os.getpid()}-{info.st_ino}'
        self.assertEqual(seen, [('mkdir', sibling, 0o700, ['dir_fd'], True),
                                ('replace', name, sibling, ['dst_dir_fd', 'src_dir_fd'], True),
                                ('rmtree', sibling, ['dir_fd'], False, True)])        # the name is already free when the removal starts
        self.assertFalse(self.persistent.exists())
        self.assertEqual(removing_siblings(parent), [])

    def test_a_name_that_exists_is_never_replaced_or_removed(self):
        """The sibling's name is taken by a non-empty directory, a file or a link to a directory: the clean refuses and removes nothing."""
        for label in ('a non-empty directory', 'a file', 'a link to a directory'):
            with self.subTest(label):
                shutil.rmtree(self.persistent, ignore_errors=True)
                self.prepare(True)
                taken = self.persistent.parent / f'{self.persistent.name}.removing-{os.getpid()}-{os.lstat(self.persistent).st_ino}'
                outside = self.tmp / 'outside-tree'
                shutil.rmtree(outside, ignore_errors=True)
                if os.path.lexists(taken):
                    taken.unlink() if not taken.is_dir() or taken.is_symlink() else shutil.rmtree(taken)
                if label == 'a non-empty directory':
                    taken.mkdir()
                    (taken / 'keep').write_text('keep')
                elif label == 'a file':
                    taken.write_text('keep')
                else:
                    outside.mkdir()
                    (outside / 'keep').write_text('keep')
                    os.symlink(outside, taken)
                before = names(self.persistent)
                with self.assertRaises(CheckError) as caught:
                    tc.clean_persistent()
                self.assertIn('removing', str(caught.exception))
                self.assertEqual(names(self.persistent), before, 'the clean removed something although its sibling name was taken')
                if label == 'a non-empty directory':
                    self.assertEqual((taken / 'keep').read_text(), 'keep')
                elif label == 'a file':
                    self.assertEqual(taken.read_text(), 'keep')
                else:
                    self.assertTrue(taken.is_symlink())
                    self.assertEqual((outside / 'keep').read_text(), 'keep')
                if os.path.lexists(taken):
                    taken.unlink() if not taken.is_dir() or taken.is_symlink() else shutil.rmtree(taken)

    def test_a_rename_that_fails_removes_nothing_and_leaves_no_stray_directory(self):
        self.prepare(True)
        before = names(self.persistent)
        with mock.patch.object(tc.os, 'replace', side_effect=OSError(errno.EXDEV, 'Invalid cross-device link')):
            with self.assertRaises(CheckError) as caught:
                tc.clean_persistent()
        self.assertIn('Nothing was removed', str(caught.exception))
        self.assertEqual(names(self.persistent), before)
        self.assertEqual(removing_siblings(self.persistent.parent), [])

    def test_a_removal_that_fails_after_the_rename_names_the_renamed_tree(self):
        self.prepare(True)
        with mock.patch.object(tc.shutil, 'rmtree', side_effect=OSError(errno.EBUSY, 'Device or resource busy')):
            with self.assertRaises(CheckError) as caught:
                tc.clean_persistent()
        leftover = removing_siblings(self.persistent.parent)
        self.assertEqual(len(leftover), 1)
        self.assertIn(leftover[0], str(caught.exception))
        self.assertFalse(self.persistent.exists(), 'the name must be free once the rename has happened')

    def test_the_name_must_still_be_the_directory_that_was_locked(self):
        self.prepare(True)
        info = os.lstat(self.persistent)
        for identity in ((info.st_dev, info.st_ino + 1), (info.st_dev + 1, info.st_ino)):
            with self.subTest(identity=identity):
                before = names(self.persistent)
                with self.assertRaises(CheckError) as caught:
                    tc.remove_locked_directory(self.persistent, identity)
                self.assertIn('not the one that was locked', str(caught.exception))
                self.assertEqual(names(self.persistent), before)
                self.assertEqual(removing_siblings(self.persistent.parent), [])


class LateOpenerIsRefused(Hooked):
    """An opener that resolved the old directory before the rename must not get a lock in the tree being removed."""

    def test_an_opener_with_the_old_directory_open_while_the_clean_finishes_is_refused(self):
        """The clean has renamed the tree away and removed its lock file; the opener's `O_CREAT` then makes a new lock in the old directory."""
        self.prepare(True)
        sibling = self.persistent.parent / 'renamed-away'

        def whole_clean_happens_now():
            os.rename(self.persistent, sibling)
            (sibling / tc.PROVISIONING_LOCK).unlink()

        def parent_open(args, kwargs):
            return os.fsdecode(args[0]) == str(self.persistent) and kwargs.get('dir_fd') is None
        patch, state = self.after('open', parent_open, whole_clean_happens_now)
        with patch, deadline(), self.assertRaises(CheckError) as caught:
            with tc.provisioning_lock(self.persistent):
                self.fail('the lock was granted in a directory that is being removed')
        self.assertEqual(state['fired'], 1)
        self.assertRegex(str(caught.exception), 'changed|replaced')
        self.assertFalse(self.persistent.exists(), 'the refused opener recreated the directory')

    def test_a_whole_provision_with_the_old_directory_open_leaves_nothing_in_the_tree_being_removed(self):
        self.prepare(False)
        sibling = self.persistent.parent / 'renamed-away'

        def whole_clean_happens_now():
            os.rename(self.persistent, sibling)
            (sibling / tc.PROVISIONING_LOCK).unlink()

        def parent_open(args, kwargs):
            return os.fsdecode(args[0]) == str(self.persistent) and kwargs.get('dir_fd') is None
        patch, state = self.after('open', parent_open, whole_clean_happens_now)
        with patch, deadline(), self.assertRaises(CheckError):
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertEqual(state['fired'], 1)
        self.assertFalse((sibling / tc.PROVISIONING_SENTINEL).exists(), 'a provision began inside the tree that was being removed')
        self.assertFalse(os.path.lexists(tc.node_root(sibling)))
        self.assertFalse(os.path.lexists(tc.node_manifest_path(sibling)))
        self.assertFalse(self.persistent.exists(), 'the refused provision made a new directory')

    def test_a_lock_file_unlinked_between_the_open_and_the_flock_is_not_a_lock(self):
        """The classic lock-file race: the name goes away after the open, the flock then succeeds on an inode that nobody else can reach."""
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        real, state = fcntl.flock, {'done': False}

        def flock_after_the_name_went(fd, how):
            if not state['done']:
                state['done'] = True
                os.unlink(self.lock_file())
            return real(fd, how)
        with mock.patch.object(tc.fcntl, 'flock', side_effect=flock_after_the_name_went), deadline(), self.assertRaises(CheckError) as caught:
            with tc.provisioning_lock(directory):
                self.fail('the lock was granted on a file that is no longer linked')
        self.assertRegex(str(caught.exception), 'changed|replaced')
        self.assertTrue(state['done'])

    def test_a_lock_file_replaced_between_the_open_and_the_flock_is_not_a_lock(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        real, state = fcntl.flock, {'done': False}

        def flock_after_the_name_was_replaced(fd, how):
            if not state['done']:
                state['done'] = True
                os.unlink(self.lock_file())
                self.lock_file().write_bytes(b'')
                os.chmod(self.lock_file(), 0o600)
            return real(fd, how)
        with mock.patch.object(tc.fcntl, 'flock', side_effect=flock_after_the_name_was_replaced), deadline(), self.assertRaises(CheckError):
            with tc.provisioning_lock(directory):
                self.fail('the lock was granted on a file that another file has replaced')

    def test_a_directory_that_was_renamed_away_and_replaced_by_a_new_one_is_not_the_locked_directory(self):
        """The old directory still has its lock file, free and linked, so only the comparison of identities can refuse: a new directory with the
        same name (a provision that began after the rename) is not the directory this opener holds a descriptor of."""
        self.prepare(False)
        sibling = self.persistent.parent / 'renamed-away'

        def renamed_and_replaced():
            os.rename(self.persistent, sibling)
            os.mkdir(self.persistent, 0o700)

        def parent_open(args, kwargs):
            return os.fsdecode(args[0]) == str(self.persistent) and kwargs.get('dir_fd') is None
        patch, state = self.after('open', parent_open, renamed_and_replaced)
        with patch, deadline(), self.assertRaises(CheckError) as caught:
            with tc.provisioning_lock(self.persistent):
                self.fail('the lock was granted for a directory that is no longer at that name')
        self.assertEqual(state['fired'], 1)
        self.assertRegex(str(caught.exception), 'changed|replaced')
        self.assertEqual(names(self.persistent), [], 'the refused opener wrote into the new directory')

    def test_a_lock_file_moved_away_and_replaced_by_another_file_is_not_the_lock(self):
        """The file that was locked still has one link (under another name): only the comparison of the name's inode with the locked one refuses."""
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        real, state = fcntl.flock, {'done': False}

        def flock_after_the_name_was_taken_over(fd, how):
            if not state['done']:
                state['done'] = True
                os.rename(self.lock_file(), directory / 'moved-lock')
                self.lock_file().write_bytes(b'')
                os.chmod(self.lock_file(), 0o600)
            return real(fd, how)
        with mock.patch.object(tc.fcntl, 'flock', side_effect=flock_after_the_name_was_taken_over), deadline(), self.assertRaises(CheckError) as caught:
            with tc.provisioning_lock(directory):
                self.fail('the lock was granted on a file that is no longer at the lock name')
        self.assertRegex(str(caught.exception), 'changed|replaced')

    def test_the_lock_hands_out_the_identity_of_the_directory_it_belongs_to(self):
        directory = tc.persistent_dir(create=True)
        info = os.lstat(directory)
        with tc.provisioning_lock(directory) as identity:
            self.assertEqual(tuple(identity), (info.st_dev, info.st_ino))


class CleanNodeNeverUnlinksTheLock(Hooked):
    """RR5-P3-1, `clean --node`: it removes only below the Node root, the manifest and the sentinel, and never the lock name."""

    def test_no_unlink_during_clean_node_names_the_lock_and_a_second_holder_is_refused_after_every_removal(self):
        self.crashed_during_install()
        inode = os.lstat(self.lock_file()).st_ino
        seen, real = [], os.unlink

        def unlink(path, *args, **kwargs):
            result = real(path, *args, **kwargs)
            outcome = []
            try:
                with deadline(), tc.provisioning_lock(self.persistent):
                    outcome.append('ACQUIRED')
            except CheckError as exc:
                outcome.append('refused' if 'provisioning lock' in str(exc) else str(exc))
            seen.append((os.fsdecode(path), outcome[0]))
            return result
        with mock.patch.object(tc.os, 'unlink', side_effect=unlink):
            tc.clean_node()
        self.assertTrue(seen)
        self.assertEqual([item for item in seen if item[1] != 'refused'], [], seen)
        self.assertNotIn(tc.PROVISIONING_LOCK, [os.path.basename(path) for path, _outcome in seen])
        self.assertEqual(os.lstat(self.lock_file()).st_ino, inode)

    def test_a_provision_that_begins_after_each_removal_of_clean_node_is_refused(self):
        self.crashed_during_install()
        outcomes, real = [], os.unlink

        def unlink(path, *args, **kwargs):
            result = real(path, *args, **kwargs)
            outcome = []
            self.fresh_provision_outcome(outcome)()
            outcomes.append(outcome[0])
            return result
        with mock.patch.object(tc.os, 'unlink', side_effect=unlink):
            tc.clean_node()
        self.assertTrue(outcomes)
        for outcome in outcomes:
            self.assertIsInstance(outcome, CheckError)
            self.assertIn('provisioning lock', str(outcome))


class AFlockErrorThatIsNotWouldBlockRefusesAndChangesNothing(Hooked):
    """RR5-P3-2: ENOLCK (NFS without a lock daemon), EINTR, EBADF and EIO are not "somebody else has it" and must never count as "acquired"."""

    CODES = (errno.ENOLCK, errno.EINTR, errno.EBADF, errno.EIO, errno.EACCES)

    def failing(self, code):
        def flock(fd, how):
            raise OSError(code, os.strerror(code))
        return mock.patch.object(tc.fcntl, 'flock', side_effect=flock)

    def cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tc.main(list(argv))
        return code, out.getvalue()

    def test_clean_persistent_exits_two_and_removes_nothing(self):
        self.prepare_state()
        for code in self.CODES:
            with self.subTest(errno.errorcode[code]), self.failing(code):
                before = names(self.persistent)
                with deadline():
                    rc, out = self.cli('clean', '--persistent')
                self.assertEqual(rc, 2, out)
                self.assertIn('ERROR', out)
                self.assertEqual(names(self.persistent), before, 'a flock error counted as the lock, and the clean removed something')
                self.assertEqual(removing_siblings(self.persistent.parent), [])

    def test_clean_node_exits_two_and_removes_nothing(self):
        self.prepare_state()
        for code in self.CODES:
            with self.subTest(errno.errorcode[code]), self.failing(code):
                before = names(self.persistent)
                with deadline():
                    rc, out = self.cli('clean', '--node')
                self.assertEqual(rc, 2, out)
                self.assertIn('ERROR', out)
                self.assertEqual(names(self.persistent), before)

    def test_a_provision_stops_with_the_error_before_it_writes_anything(self):
        for code in self.CODES:
            with self.subTest(errno.errorcode[code]):
                shutil.rmtree(self.persistent, ignore_errors=True)
                with self.failing(code), deadline(), self.assertRaises(OSError) as caught:
                    self.provision_guarded(GuardedFakeRun(), persistent=True)
                self.assertEqual(caught.exception.errno, code)
                self.assertEqual(names(self.persistent), [tc.PROVISIONING_LOCK])         # the empty lock file: no marker, no sentinel, no install
        self.provision_guarded(GuardedFakeRun(), persistent=True)                         # and with flock working it goes through
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))

    def prepare_state(self):
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.add_user_state()


class NoDescriptorLeaks(Hooked):
    """RR5-P3-2: the directory descriptor and the lock descriptor are closed on every path (the reviewer's mutant dropped the first close)."""

    @staticmethod
    def open_descriptors():
        return sorted(int(name) for name in os.listdir('/proc/self/fd'))

    def assert_no_leak(self, label, action, repeat=4):
        action()                                                                           # once to warm anything that is opened lazily
        before = self.open_descriptors()
        for _ in range(repeat):
            action()
        self.assertEqual(len(self.open_descriptors()), len(before), f'{label}: {before} -> {self.open_descriptors()}')

    def attempt(self, call):
        try:
            call()
        except (CheckError, OSError):
            pass

    def test_every_way_out_of_the_lock_closes_what_it_opened(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        held = os.open(directory / tc.PROVISIONING_LOCK, os.O_RDWR | os.O_CREAT, 0o600)

        def acquired():
            with tc.provisioning_lock(directory):
                pass
        self.assert_no_leak('acquired', acquired)

        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assert_no_leak('refused: somebody holds it', lambda: self.attempt(acquired))
        os.close(held)

        def flock_error():
            with mock.patch.object(tc.fcntl, 'flock', side_effect=OSError(errno.ENOLCK, 'No locks available')):
                self.attempt(acquired)
        self.assert_no_leak('flock error', flock_error)

        def not_linked():
            real = fcntl.flock

            def flock_after_the_name_went(fd, how):
                os.unlink(directory / tc.PROVISIONING_LOCK)
                return real(fd, how)
            with mock.patch.object(tc.fcntl, 'flock', side_effect=flock_after_the_name_went):
                self.attempt(acquired)
        self.assert_no_leak('lock file unlinked', not_linked)

        def not_a_plain_file():
            with contextlib.suppress(FileNotFoundError):
                os.unlink(directory / tc.PROVISIONING_LOCK)
            os.symlink(self.tmp / "nowhere", directory / tc.PROVISIONING_LOCK)
            self.attempt(acquired)
            os.unlink(directory / tc.PROVISIONING_LOCK)
        self.assert_no_leak('a link instead of the file', not_a_plain_file)

        def cannot_open_the_directory():
            with mock.patch.object(tc.os, 'open', side_effect=OSError(errno.EACCES, 'Permission denied')):
                self.attempt(acquired)
        self.assert_no_leak('directory cannot be opened', cannot_open_the_directory)

    def test_the_clean_commands_close_what_they_opened(self):
        self.provision_guarded(GuardedFakeRun(), persistent=True)

        def clean_node():
            tc.clean_node()
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assert_no_leak('clean --node', clean_node, repeat=2)

        def refused_clean_persistent():
            with mock.patch.object(tc.fcntl, 'flock', side_effect=OSError(errno.ENOLCK, 'No locks available')):
                self.attempt(tc.clean_persistent)
        self.assert_no_leak('clean --persistent, flock error', refused_clean_persistent)

        def clean_persistent():
            tc.clean_persistent()
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assert_no_leak('clean --persistent', clean_persistent, repeat=2)

        def failing_removal():
            with mock.patch.object(tc.shutil, 'rmtree', side_effect=OSError(errno.EBUSY, 'busy')):
                self.attempt(tc.clean_persistent)
            for path in self.persistent.parent.glob('*.removing-*'):
                shutil.rmtree(path)
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assert_no_leak('clean --persistent, removal fails', failing_removal, repeat=2)


class TheRefusalSaysEndItAndNamesThePid(Hooked):
    """The message of a refused lock: "end it" (a stopped process keeps its lock), and the pid that `.provisioning` names, when it names one."""

    def hold(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        fd = os.open(directory / tc.PROVISIONING_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_the_sentinel_pid_is_named(self):
        self.hold()
        self.sentinel().write_text(json.dumps({'schema': 1, 'pid': 424242, 'start': 7}))
        message = self.refusal_of(tc.clean_node)
        self.assertIn('pid 424242', message)
        self.assertIn('or end it', message)
        self.assertNotIn('stop it', message)
        self.assertIn('nothing was changed', message)

    def test_without_a_readable_sentinel_no_pid_is_invented(self):
        self.hold()
        for label, content in (('no sentinel', None), ('not JSON', 'not json'), ('another shape', json.dumps({'pid': 5})), ('a negative pid', json.dumps({'schema': 1, 'pid': -3, 'start': 1}))):
            with self.subTest(label):
                if content is None:
                    self.sentinel().unlink(missing_ok=True)
                else:
                    self.sentinel().write_text(content)
                message = self.refusal_of(tc.clean_persistent)
                self.assertNotIn('pid', message)
                self.assertIn('or end it', message)
                self.assertNotIn('stop it', message)
        self.sentinel().unlink(missing_ok=True)
        os.symlink(self.tmp / 'nowhere', self.sentinel())                                   # a link: never followed, no pid
        self.assertNotIn('pid', self.refusal_of(tc.clean_persistent))

    def test_the_live_sentinel_refusal_of_clean_node_says_end_it(self):
        self.crashed_during_install()
        pid, start = tc.process_identity()
        self.sentinel().write_text(json.dumps({'schema': 1, 'pid': pid, 'start': start}))
        with self.assertRaises(CheckError) as caught:
            tc.clean_node()
        self.assertIn(f'Process {pid} is still provisioning', str(caught.exception))
        self.assertIn('or end it', str(caught.exception))
        self.assertNotIn('stop it', str(caught.exception))


if __name__ == '__main__':
    unittest.main()
