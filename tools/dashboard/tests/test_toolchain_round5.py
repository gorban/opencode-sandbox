"""Fix round 5 for toolchain.py (S1 re-review 4: RR4-P3-1 and RR4-P3-2).

RR4-P3-1: `clean --node` read the sentinel once and unlinked it later, so a provision that began in between lost its sentinel. A kernel lock
(`flock` on `<persistent>/.provisioning.lock`) now serialises the two: a provision holds it from before `--into` is checked until the
sentinel is gone, `clean --node` and `clean --persistent` take it (without waiting) before they read or remove anything. The reviewer's
interleaving is run with a second provision in a thread, and the lock file's own hygiene (a link, a directory, a FIFO, a second link, a
loose mode) is tested. The two confinement claims that no test held (a manifest that is a link; other installs under `installs/`) are
tested too.

RR4-P3-2: the fuzz of RR3-P2-1 asked `ast.parse(bytes)` what the interpreter binds, which is the very call the reader's second layer makes,
so it could not fail for a decoding reason. `ChildInterpreterOracleTests` asks a child interpreter (the guard's pinned `BIND_PROBE_CODE`
program, which executes the file) and, for a sample, a real import of the bytes (`AS_IMPORTED` of round 3: an ordinary package import, which honours cookies and CR).
A control shows the oracle can fail when `ast.parse(bytes)` is the thing that is wrong.

No test starts a process but the guard's pinned bind probe; nothing here uses `exec` or `compile`.
"""

import ast
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import threading
import time
import unittest
from unittest import mock

from tools.dashboard import box, toolchain as tc
from tools.dashboard.supervisor import CheckError
from tools.dashboard.tests.test_toolchain_round2 import GENERATE_SOURCE, GuardedFakeRun, OWN_SOURCE
from tools.dashboard.tests.test_toolchain_round3 import AS_IMPORTED, lay_out_package
from tools.dashboard.tests.test_toolchain_round4 import CR_SOURCES, EVIL, GOOD, RecoveryBase, at_install, fuzz_layouts, reader_says

LOCK_WORDS = 'provisioning lock'


@contextlib.contextmanager
def deadline(seconds=20):
    """A lock that waits instead of refusing would hang the suite: turn that into an error."""
    def expired(signum, frame):
        raise TimeoutError('blocked (a lock that was waited for, not refused)')
    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


class DuringInstall(GuardedFakeRun):
    """A fake mise that runs `action()` once, right after the install command: the provision holds its lock and has written its sentinel."""

    def __init__(self, action, **kwargs):
        super().__init__(**kwargs)
        self.action, self.done = action, False

    def __call__(self, command, env, timeout, supervisor, **kwargs):
        output = super().__call__(command, env, timeout, supervisor, **kwargs)
        if at_install(command) and not self.done:
            self.done = True
            self.action()
        return output


class LockBase(RecoveryBase):
    def lock_file(self):
        return self.persistent / tc.PROVISIONING_LOCK

    def refusal_of(self, call, *args):
        """The CheckError message of `call`, which must refuse (and must not wait)."""
        with deadline(), self.assertRaises(CheckError) as caught:
            call(*args)
        return str(caught.exception)


class ProvisioningLockRaceTests(LockBase):
    """RR4-P3-1: the reviewer's interleaving, and its mirror image."""

    def test_a_provision_that_begins_while_clean_node_is_removing_is_refused_and_keeps_its_sentinel(self):
        """The reviewer's `ProbeRecoveryRace`: the sentinel names a dead process; a second provision passes its directory checks as soon as the
        recovery has removed the root and writes its own sentinel; the recovery then unlinked that live sentinel. The second provision runs in a
        thread that is held inside its install, as a real second command would be."""
        self.crashed_during_install()
        reached, release = threading.Event(), threading.Event()
        second = {'thread': None, 'outcome': None}

        def run_second():
            try:
                self.provision_guarded(DuringInstall(lambda: (reached.set(), release.wait(30))), persistent=True)
                second['outcome'] = 'finished'
            except BaseException as exc:             # noqa: BLE001 - whatever it was is the outcome
                second['outcome'] = exc

        real = shutil.rmtree

        def rmtree_then_a_second_provision_begins(*args, **kwargs):
            real(*args, **kwargs)
            second['thread'] = threading.Thread(target=run_second)
            second['thread'].start()
            end = time.monotonic() + 15
            while not reached.is_set() and second['thread'].is_alive() and time.monotonic() < end:
                time.sleep(0.01)

        with mock.patch.object(tc.shutil, 'rmtree', side_effect=rmtree_then_a_second_provision_begins):
            try:
                removed = tc.clean_node()
            finally:
                release.set()
                second['thread'].join(30)
        outcome = second['outcome']
        self.assertIsInstance(outcome, CheckError, f'the second provision was not refused: {outcome!r}')
        self.assertIn(LOCK_WORDS, str(outcome))
        self.assertEqual(removed, [tc.node_root(self.persistent), self.sentinel()])
        self.assertFalse(os.path.lexists(self.sentinel()))
        self.assertFalse(second['thread'].is_alive())
        self.provision_guarded(GuardedFakeRun(), persistent=True)                            # the recovery finished: provisioning works again
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))

    def test_a_provision_that_began_before_a_recovery_refuses_it_whatever_the_sentinel_says(self):
        """The mirror image, and the state the old race left behind: the provision is in its install while the sentinel names this process,
        a dead process, or is gone. The recovery must refuse each time, remove nothing, and leave the provision able to finish."""
        outcomes = []

        def recovery_attempts():
            original = self.sentinel().read_bytes()
            variants = {
                'the sentinel names the provision': original,
                'the sentinel names a dead process': json.dumps({'schema': 1, 'pid': 4194305, 'start': 5}).encode(),
                'the sentinel is gone': None,
            }
            for label, content in variants.items():
                if content is None:
                    self.sentinel().unlink()
                else:
                    self.sentinel().write_bytes(content)
                try:
                    with deadline(), mock.patch.object(tc, 'ACTIVE_PROVISIONS', []):          # as in another process: this one's own provision is not known to it
                        removed = tc.clean_node()
                    outcomes.append((label, 'REMOVED', removed))
                except CheckError as exc:
                    outcomes.append((label, 'refused', str(exc)))
                still = (os.path.lexists(tc.node_root(self.persistent)), os.path.lexists(tc.node_manifest_path(self.persistent)))
                outcomes.append((label, 'root still there', still))
                self.sentinel().write_bytes(original)
            with deadline(), mock.patch.object(tc, 'ACTIVE_PROVISIONS', []):
                code, out = self.cli('clean', '--node')
            outcomes.append(('command line', code, out))

        self.provision_guarded(DuringInstall(recovery_attempts), persistent=True)
        refusals = [item for item in outcomes if item[1] in ('refused', 'REMOVED')]
        self.assertEqual(len(refusals), 3, outcomes)
        for label, what, message in refusals:
            with self.subTest(label):
                self.assertEqual(what, 'refused', (label, message))
                self.assertIn(LOCK_WORDS, message)
        for label, what, still in (item for item in outcomes if item[1] == 'root still there'):
            self.assertEqual(still, (True, False), label)
        code, out = outcomes[-1][1:]
        self.assertEqual(code, 1, out)
        self.assertIn('FAIL', out)
        self.assertIn(LOCK_WORDS, out)
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))                       # the provision was not disturbed and finished
        self.assertFalse(os.path.lexists(self.sentinel()))

    def test_clean_persistent_during_a_provision_refuses_and_a_provision_during_clean_persistent_is_refused(self):
        refusals = []
        self.provision_guarded(DuringInstall(lambda: refusals.append(self.refusal_of(tc.clean_persistent))), persistent=True)
        self.assertIn(LOCK_WORDS, refusals[0])
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))
        second, real = [], tc.remove_locked_directory

        def removal_then_a_provision_begins(*args, **kwargs):
            with deadline(), self.assertRaises(CheckError) as caught:              # begins while the directory is still there to be provisioned (round 6: before the rename)
                self.provision_guarded(GuardedFakeRun(), persistent=True)
            second.append(str(caught.exception))
            real(*args, **kwargs)
        with mock.patch.object(tc, 'remove_locked_directory', side_effect=removal_then_a_provision_begins):
            tc.clean_persistent()
        self.assertIn(LOCK_WORDS, second[-1])

    def test_two_provisions_do_not_overlap_and_the_refused_one_touches_nothing_of_the_first(self):
        """A second provision started inside the first one's install: the lock is taken before `--into` is looked at (the root is not empty
        by then, which would be another refusal), and the first one's sentinel and its place in ACTIVE_PROVISIONS are not touched."""
        seen = []

        def second_provision():
            before = (self.sentinel().read_bytes(), list(tc.ACTIVE_PROVISIONS))
            with deadline(), self.assertRaises(CheckError) as caught:
                self.provision_guarded(GuardedFakeRun(), persistent=True)
            seen.append((str(caught.exception), before == (self.sentinel().read_bytes(), list(tc.ACTIVE_PROVISIONS))))

        self.provision_guarded(DuringInstall(second_provision), persistent=True)
        self.assertEqual(len(seen), 1)
        self.assertIn(LOCK_WORDS, seen[0][0])
        self.assertTrue(seen[0][1])
        self.assertEqual(tc.node_dir(), tc.node_root(self.persistent))
        self.assertEqual(tc.ACTIVE_PROVISIONS, [])

    def test_the_sentinel_is_read_only_after_the_lock_is_held(self):
        """RR4-P3-1: the check is made under the lock (a mutant that reads the sentinel first and locks later is the race again)."""
        self.crashed_during_install()
        held, real = [], tc.sentinel_owner

        def watching(path):
            try:
                with deadline(), tc.provisioning_lock(self.persistent):
                    held.append(False)
            except CheckError:
                held.append(True)
            return real(path)
        with mock.patch.object(tc, 'sentinel_owner', side_effect=watching):
            tc.clean_node()
        self.assertEqual(held, [True])

    def test_everything_clean_node_removes_is_removed_under_the_lock(self):
        self.crashed_during_install()
        under, real = [], os.unlink

        def watching(path, *args, **kwargs):
            try:
                with deadline(), tc.provisioning_lock(self.persistent):
                    under.append((str(path), False))
            except CheckError:
                under.append((str(path), True))
            return real(path, *args, **kwargs)
        with mock.patch.object(tc.os, 'unlink', side_effect=watching):
            removed = tc.clean_node()
        self.assertEqual(removed, [tc.node_root(self.persistent), self.sentinel()])
        self.assertIn((str(self.sentinel()), True), under)
        self.assertTrue(all(held for _path, held in under), under)

    def cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tc.main(list(argv))
        return code, out.getvalue()


class LockIsKernelStateTests(LockBase):
    """The lock is `flock`: taken without waiting, held by an open descriptor, and gone when that descriptor is closed (as when the process dies)."""

    def hold(self, directory=None):
        directory = directory or tc.persistent_dir(create=True)
        fd = os.open(directory / tc.PROVISIONING_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(lambda: self.release(fd))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd

    @staticmethod
    def release(fd):
        try:
            os.close(fd)
        except OSError:
            pass

    def test_every_command_that_changes_the_directory_refuses_at_once_when_somebody_holds_the_lock(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        fd = self.hold(directory)
        self.assertIn(LOCK_WORDS, self.refusal_of(tc.clean_node))
        self.assertIn(LOCK_WORDS, self.refusal_of(tc.clean_persistent))
        self.assertIn(LOCK_WORDS, self.refusal_with_provision())
        self.assertTrue(directory.is_dir())
        self.assertEqual(sorted(path.name for path in directory.iterdir()), [tc.PERSISTENT_MARKER, tc.PROVISIONING_LOCK])
        os.close(fd)                                                                          # released: all three work again
        self.assertEqual(tc.clean_node(), [])
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertEqual(tc.clean_persistent(), self.persistent)

    def refusal_with_provision(self):
        with deadline(), self.assertRaises(CheckError) as caught:
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        return str(caught.exception)

    def test_the_command_line_refuses_with_exit_one(self):
        directory = tc.persistent_dir(create=True)
        self.hold(directory)
        out = io.StringIO()
        with deadline(), contextlib.redirect_stdout(out):
            code = tc.main(['clean', '--node'])
        self.assertEqual(code, 1)
        self.assertIn('FAIL', out.getvalue())
        self.assertIn(LOCK_WORDS, out.getvalue())

    def test_the_lock_is_free_after_a_provision_that_succeeded_failed_or_was_killed(self):
        from tools.dashboard.tests.test_toolchain_round4 import KilledAfter
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        with tc.provisioning_lock(self.persistent):
            pass
        shutil.rmtree(self.persistent)
        with self.assertRaisesRegex(CheckError, 'expected'):
            self.provision_guarded(GuardedFakeRun(node_output='v1.0.0\n'), persistent=True)
        with tc.provisioning_lock(self.persistent):
            pass
        shutil.rmtree(self.persistent)
        self.crash(KilledAfter(at_install))                                                  # the SIGKILL model: nothing after it runs
        with tc.provisioning_lock(self.persistent):
            pass
        self.assertEqual(tc.clean_node(), [tc.node_root(self.persistent), self.sentinel()])  # and the recovery of that crash works

    def test_the_descriptor_is_not_inherited_by_a_child(self):
        seen = []
        real = fcntl.flock

        def watching(fd, how):
            seen.append((bool(fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC), os.get_inheritable(fd), how))
            return real(fd, how)
        with mock.patch.object(tc.fcntl, 'flock', side_effect=watching):
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertEqual(seen, [(True, False, fcntl.LOCK_EX | fcntl.LOCK_NB)])


class LockFileHygieneTests(LockBase):
    """The lock file is opened inside the persistent directory with O_NOFOLLOW, is never deleted by `clean --node`, and must be a plain file."""

    def test_it_is_a_plain_empty_private_file_that_every_run_leaves_in_place(self):
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        info = os.lstat(self.lock_file())
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_size, info.st_nlink, info.st_uid), (0o600, 0, 1, os.getuid()))
        identity = (info.st_dev, info.st_ino)
        self.assertEqual(tc.clean_node(), [tc.node_root(self.persistent), tc.node_manifest_path(self.persistent)])
        after = os.lstat(self.lock_file())
        self.assertEqual((after.st_dev, after.st_ino), identity, '`clean --node` replaced or removed the lock file')
        self.provision_guarded(GuardedFakeRun(), persistent=True)
        again = os.lstat(self.lock_file())
        self.assertEqual((again.st_dev, again.st_ino), identity)
        tc.clean_node()
        self.assertTrue(os.path.lexists(self.lock_file()))

    def test_a_lock_file_that_is_a_link_is_refused_and_nothing_outside_is_touched(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        outside = self.tmp / 'outside-file'
        outside.write_text('keep')
        for label, target in (('a link to a file', outside), ('a dangling link', self.tmp / 'nowhere')):
            with self.subTest(label):
                if os.path.lexists(self.lock_file()):
                    self.lock_file().unlink()
                os.symlink(target, self.lock_file())
                for name, call in (('provision', lambda: self.provision_guarded(GuardedFakeRun(), persistent=True)),
                                   ('clean --node', tc.clean_node), ('clean --persistent', tc.clean_persistent)):
                    with self.subTest(name):
                        message = self.refusal_of(call)
                        self.assertIn(tc.PROVISIONING_LOCK, message)
                self.assertEqual(outside.read_text(), 'keep')
                self.assertFalse(os.path.lexists(self.tmp / 'nowhere'), 'the link was followed and its target created')
                self.assertEqual(sorted(path.name for path in directory.iterdir()), [tc.PERSISTENT_MARKER, tc.PROVISIONING_LOCK])

    def test_a_lock_file_that_is_a_directory_a_fifo_a_second_link_or_loosely_moded_is_refused(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        other = self.tmp / 'other-name'

        def as_directory():
            self.lock_file().mkdir()

        def as_fifo():
            os.mkfifo(self.lock_file(), 0o600)

        def as_second_link():
            self.lock_file().write_bytes(b'')
            os.chmod(self.lock_file(), 0o600)
            os.link(self.lock_file(), other)

        def as_group_writable():
            self.lock_file().write_bytes(b'')
            os.chmod(self.lock_file(), 0o660)

        def as_world_writable():
            self.lock_file().write_bytes(b'')
            os.chmod(self.lock_file(), 0o602)
        for label, make in (('a directory', as_directory), ('a FIFO', as_fifo), ('a file with a second link', as_second_link),
                            ('group writable', as_group_writable), ('world writable', as_world_writable)):
            with self.subTest(label):
                if self.lock_file().is_dir() and not self.lock_file().is_symlink():
                    self.lock_file().rmdir()
                elif os.path.lexists(self.lock_file()):
                    self.lock_file().unlink()
                other.unlink(missing_ok=True)
                make()
                for name, call in (('provision', lambda: self.provision_guarded(GuardedFakeRun(), persistent=True)), ('clean --node', tc.clean_node)):
                    with self.subTest(name):
                        self.assertIn(tc.PROVISIONING_LOCK, self.refusal_of(call))
                self.assertEqual(sorted(path.name for path in directory.iterdir() if path.name != tc.PROVISIONING_LOCK), [tc.PERSISTENT_MARKER])

    def test_a_refused_lock_file_stops_a_provision_before_anything_is_written(self):
        directory = tc.persistent_dir(create=True)
        os.symlink(self.tmp / 'nowhere', self.lock_file())
        with deadline(), self.assertRaises(CheckError):
            self.provision_guarded(GuardedFakeRun(), persistent=True)
        self.assertEqual(sorted(path.name for path in directory.iterdir()), [tc.PROVISIONING_LOCK])      # no marker, no sentinel, no install

    def test_the_lock_is_opened_relative_to_the_directory_not_through_a_path_that_can_change(self):
        """`os.open(..., dir_fd=)` is how the file is opened: a patched `os.open` sees a directory descriptor, never an absolute lock path."""
        calls, real = [], os.open

        def watching(path, flags, mode=0o777, *, dir_fd=None):
            calls.append((str(path), dir_fd is not None, bool(flags & os.O_NOFOLLOW)))
            return real(path, flags, mode, dir_fd=dir_fd)
        directory = tc.persistent_dir(create=True)
        with mock.patch.object(tc.os, 'open', side_effect=watching):
            with tc.provisioning_lock(directory):
                pass
        self.assertEqual(calls[-1], (tc.PROVISIONING_LOCK, True, True))
        self.assertTrue(all(nofollow for _path, _relative, nofollow in calls), calls)


class CleanNodeConfinementTests(RecoveryBase):
    """RR4-P3-1, part 2: two claims no test held ("a link is never followed", "never touches other installs")."""

    def after_crash(self):
        shutil.rmtree(self.persistent, ignore_errors=True)
        self.crashed_during_install()                                                        # marker, sentinel (dead owner), a partly installed root

    def test_a_manifest_that_is_a_link_is_unlinked_as_a_name_and_its_target_survives(self):
        for label in ('a file', 'a directory', 'a dangling link'):
            with self.subTest(label):
                self.after_crash()
                outside = self.tmp / 'outside-manifest'
                shutil.rmtree(outside, ignore_errors=True)
                outside.unlink(missing_ok=True)
                if label == 'a file':
                    outside.write_text('keep')
                elif label == 'a directory':
                    outside.mkdir()
                    (outside / 'keep').write_text('keep')
                os.symlink(outside, tc.node_manifest_path(self.persistent))
                removed = tc.clean_node()
                self.assertEqual(removed, [tc.node_root(self.persistent), tc.node_manifest_path(self.persistent), self.sentinel()])
                self.assertFalse(os.path.lexists(tc.node_manifest_path(self.persistent)))
                if label == 'a file':
                    self.assertEqual(outside.read_text(), 'keep')
                elif label == 'a directory':
                    self.assertEqual((outside / 'keep').read_text(), 'keep')
                else:
                    self.assertFalse(os.path.lexists(outside))

    def test_other_installs_beside_the_node_root_are_never_touched(self):
        self.after_crash()
        installs = self.persistent / 'installs'
        kept = [installs / 'node' / '1.0.0' / 'keep', installs / 'node' / '26.13.2' / 'bin' / 'node', installs / 'python' / '3.0' / 'keep',
                installs / 'loose-file']
        for path in kept:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('keep')
        (installs / 'node' / 'loose-file').write_text('keep')
        kept.append(installs / 'node' / 'loose-file')
        removed = tc.clean_node()
        self.assertEqual(removed, [tc.node_root(self.persistent), self.sentinel()])
        self.assertFalse(os.path.lexists(tc.node_root(self.persistent)))
        for path in kept:
            self.assertEqual(path.read_text(), 'keep', f'{path} was removed')


class ChildInterpreterOracleTests(unittest.TestCase):
    """RR4-P3-2: what the interpreter binds is read from an interpreter that runs the file, not from the reader's own `ast.parse(bytes)`.

    Two paths, both through the guard's pinned bind probe (`box.BIND_PROBE_CODE`, the only code `/usr/bin/python3 -I -B -c` may be given here):
    `run_path`, which compiles the file's bytes and executes it, and a real import, which a wrapper file does by an ordinary package import
    (`AS_IMPORTED`) of the bytes under test.
    """

    def setUp(self):
        self.scratch = Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, self.scratch, True)

    def child(self, source, via='run_path'):
        """What the child interpreter says `MISE_URL` is after it ran (or imported) these bytes, or `error ...`."""
        path = self.scratch / 'module.py'
        if via == 'import':
            lay_out_package(path, source)
            path.write_text(AS_IMPORTED)
        else:
            path.write_bytes(source)
        ran = box.run_program(['/usr/bin/python3', '-I', '-B', '-c', box.BIND_PROBE_CODE, str(path)], capture_output=True, timeout=60, check=False)
        if ran.returncode:
            return f'error rc={ran.returncode} {ran.stderr.decode("utf-8", "replace").strip()[-120:]}'
        return ran.stdout.decode('utf-8', 'backslashreplace').removesuffix('\n')

    def test_the_four_cr_sources_bind_the_other_value_in_an_interpreter_that_runs_them(self):
        for label, source in CR_SOURCES.items():
            for via in ('run_path', 'import'):
                with self.subTest(label, via=via):
                    self.assertEqual(self.child(source, via), EVIL)
                    self.assertEqual(reader_says(source)[0], 'unreadable')

    def test_the_import_control_honours_a_cookie_and_a_cr_as_a_real_import_does(self):
        """RR3's fix step 4: the old control decoded the file as text and exec'd that, blind to both."""
        latin = b"# coding: latin-1\nMISE_URL = 'caf\xe9'\n"
        self.assertEqual(self.child(latin, 'import'), 'caf\xe9')
        self.assertEqual(self.child(latin, 'run_path'), 'caf\xe9')
        self.assertEqual(self.child(b"# coding: utf-8\nMISE_URL = 'caf\xc3\xa9'\n", 'import'), 'caf\xe9')
        cr = b"\rMISE_URL = 'a'\rMISE_URL = 'b'\r"                                                 # CR is a line end to the interpreter: two assignments
        self.assertEqual(self.child(cr, 'import'), 'b')
        self.assertEqual(self.child(cr, 'run_path'), 'b')

    def test_the_reader_agrees_with_a_child_interpreter_on_every_value_it_returns(self):
        """The fuzz of RR3-P2-1 (4800 layouts), with the child as the oracle: every layout the reader answers is run through `run_path`, and
        every sixth through a real import. A layout the reader refuses needs no answer."""
        asked = answered = 0
        disagreements = []
        for number, source in enumerate(fuzz_layouts(b'MISE_URL')):
            said = reader_says(source, 'MISE_URL')
            if said[0] != 'value':
                continue
            answered += 1
            for via in ('run_path', 'import') if answered % 6 == 0 else ('run_path',):
                asked += 1
                bound = self.child(source, via)
                if bound != said[1]:
                    disagreements.append((number, via, source, said[1], bound))
        self.assertEqual(number + 1, 4800)
        self.assertGreater(answered, 400, 'the reader answers too few layouts for this to mean anything')
        self.assertEqual(disagreements, [])

    def test_the_oracle_can_fail_when_the_readers_own_parse_of_the_bytes_is_the_thing_that_is_wrong(self):
        """Control: make the reader's decoder check and its `ast.parse(bytes)` blind to cookies and CR (the two layers wrong in the same way, which
        is exactly what the old oracle could not notice). The reader then answers the pinned value for the four CR sources and for every
        utf-7 layout of the fuzz that hides a second assignment; the child says the other value, so this test's comparison finds the difference."""
        real_parse = ast.parse

        def blind_parse(source, *args, **kwargs):
            return real_parse(source.decode('utf-8') if isinstance(source, bytes) else source, *args, **kwargs)

        def blind_decode(source, name='source'):
            return source.decode('utf-8')
        hidden = [source for source in fuzz_layouts(b'MISE_URL') if b'utf-7' in source and b'AAo-' in source][::6]
        sources = [*CR_SOURCES.values(), *hidden]
        with mock.patch.object(tc, 'decode_source', side_effect=blind_decode), mock.patch.object(ast, 'parse', side_effect=blind_parse):
            answers = [reader_says(source, 'MISE_URL') for source in sources]
        found = []
        for source, said in zip(sources, answers):
            if said[0] == 'value' and self.child(source) != said[1]:
                found.append(source)
        self.assertGreaterEqual(len(found), 4, 'the child oracle did not find the readers that were made wrong')
        for source in CR_SOURCES.values():
            self.assertIn(source, found)
        for source in sources:                                                                      # and the real reader agrees with the child where it answers
            said = reader_says(source)
            self.assertTrue(said[0] == 'unreadable' or self.child(source) == said[1], source)

    def test_the_child_oracle_is_not_the_reader(self):
        """The oracle really executes: it sees a later rebinding that no static comparison of two parses would care about."""
        self.assertEqual(self.child(b"MISE_URL = 'a'\nMISE_URL = MISE_URL + 'b'\n"), 'ab')
        self.assertTrue(self.child(b"MISE_URL = (\n").startswith('error'))


class LockAllowlistTests(unittest.TestCase):
    def test_the_names_the_lock_needs_are_in_the_allowlists_and_in_the_real_file(self):
        names = set()
        for node in ast.walk(ast.parse(OWN_SOURCE)):
            if isinstance(node, ast.Attribute):
                names.add(node.attr)
        self.assertLessEqual({'flock', 'LOCK_EX', 'LOCK_NB', 'O_RDWR'}, names)
        self.assertLessEqual({'flock', 'LOCK_EX', 'LOCK_NB', 'O_RDWR'}, tc.READABLE_ATTRIBUTES)
        self.assertIn('fcntl', tc.READABLE_IMPORTS)

    def test_the_real_files_stay_readable(self):
        for name, source, constant in (('tools/dashboard/toolchain.py', OWN_SOURCE, 'NODE_VERSION'), ('tools/dashboard/generate.py', GENERATE_SOURCE, 'SV_VERSION')):
            with self.subTest(name):
                self.assertEqual(reader_says(source, constant)[0], 'value')

    def test_the_source_says_what_serialises_a_provision_and_a_recovery(self):
        """Round 4 said the two were not serialised and the worst case was a failed provision; that was wrong (RR4-P3-1)."""
        text = OWN_SOURCE.decode()
        self.assertNotIn('worst case', text)
        self.assertIn('The serialisation is a kernel lock', text)


if __name__ == '__main__':
    unittest.main()
