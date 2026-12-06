"""toolchain.py: the output paths of `run`, the scratch and persistent-directory faults, the Node probes, the lock and clean edge cases and the
command line, each tested in-process (the command line used to be reached only by a child interpreter).

The supervisor and the pinned mise helper are not touched by what is tested here: a command line action is called with the action it dispatches
to replaced by a recorder, and a fault is made by the file system (a file where a directory should be, a directory where a file should be) or,
where the file system cannot make it, by naming the one function that would fail.
"""

import contextlib
import io
import os
from pathlib import Path
import shutil
import signal
import tempfile
import unittest
from unittest import mock

from tools.dashboard import box, supervisor as sv, toolchain as tc
from tools.dashboard.supervisor import CheckError, Supervisor
from tools.dashboard.tests.test_toolchain import FakeRun, Home, ROOT, Scratch
from tools.dashboard.tests.test_c4_supervisor import guard_process

PRINT_TEXT = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'print_text.py'
ENV = {'PATH': '/usr/bin:/bin'}
COMMAND = ('/usr/bin/python3', '-I', '-B', str(PRINT_TEXT), 'long')


def printed(function, *args, **kwargs):
    """(what the call returned, what it printed)."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        result = function(*args, **kwargs)
    return result, buffer.getvalue()


class Script:
    """A supervisor that starts nothing: `execute` writes what it was told to into the log and answers a status."""

    def __init__(self, status=0, output=b''):
        self.status, self.output, self.calls = status, output, []

    def execute(self, command, *, cwd, env, log, timeout):
        self.calls.append((command, cwd, timeout))
        log.write(self.output)
        log.flush()
        return self.status


class ReadingTests(Scratch):
    def test_a_file_that_grew_past_its_limit_after_it_was_measured_is_refused(self):
        @contextlib.contextmanager
        def grown(path, limit):
            yield io.BytesIO(b'x' * (limit + 1))
        with mock.patch.object(tc, 'bounded_regular', grown), self.assertRaisesRegex(CheckError, 'Overlong input'):
            tc.config_bytes(self.tmp / 'file', 10)

    def test_a_file_at_its_limit_is_read_whole(self):
        (self.tmp / 'file').write_bytes(b'x' * 10)
        self.assertEqual(tc.config_bytes(self.tmp / 'file', 10), b'x' * 10)
        (self.tmp / 'file').write_bytes(b'x' * 11)
        with self.assertRaisesRegex(CheckError, 'Expected a regular file of at most 10 bytes'):
            tc.config_bytes(self.tmp / 'file', 10)

    def test_a_store_or_delete_through_an_attribute_that_has_the_constants_name_is_a_second_binding(self):
        good = b"NODE_VERSION = 'a'\n"
        self.assertEqual(tc.read_constant(good, 'NODE_VERSION', str), 'a')
        for label, extra in (('store', b"obj.NODE_VERSION = 'b'\n"), ('delete', b'del obj.NODE_VERSION\n')):
            with self.subTest(label), self.assertRaisesRegex(CheckError, 'Unreadable constant NODE_VERSION: 2 bindings'):
                tc.read_constant(good + extra, 'NODE_VERSION', str)
        self.assertEqual(tc.read_constant(good + b'print(obj.NODE_VERSION)\n', 'NODE_VERSION', str), 'a')          # a read of it binds nothing


class CiNoticesTests(Scratch):
    def test_a_tools_ci_without_the_toolchain_is_a_notice_and_so_are_both_origins(self):
        root = self.tmp / 'repo'
        (root / 'tools' / 'ci').mkdir(parents=True)
        notices = tc.ci_notices(root)
        self.assertEqual(notices[0], 'mise pin: tools/ci/toolchain.py is missing or unreadable')
        self.assertEqual(len(notices), 3)
        self.assertTrue(all(text.startswith('origin: tools/ci/') and 'is missing' in text for text in notices[1:]), notices)

    def test_an_unreadable_optional_file_is_none_not_an_error(self):
        self.assertIsNone(tc._read_optional(self.tmp / 'absent', 100))
        (self.tmp / 'big').write_bytes(b'x' * 101)
        self.assertIsNone(tc._read_optional(self.tmp / 'big', 100))
        (self.tmp / 'ok').write_bytes(b'abc')
        self.assertEqual(tc._read_optional(self.tmp / 'ok', 100), b'abc')


class RunOutputTests(Scratch):
    """`toolchain.run` over a supervisor that starts nothing: what is printed, what is refused, and what is returned."""

    def run_it(self, supervisor, **options):
        return printed(tc.run, COMMAND, ENV, 5, supervisor, scratch=self.tmp, **options)

    def test_the_output_is_returned_and_printed_line_by_line_with_a_prefix(self):
        script = Script(0, b'one\ntwo \x1b[31m\n')
        output, shown = self.run_it(script)
        self.assertEqual(output, 'one\ntwo \x1b[31m\n')
        self.assertEqual(shown, '  | one\n  | two \\x1b[31m\n')
        self.assertEqual(script.calls, [(COMMAND, self.tmp, 5)])

    def test_nothing_is_printed_when_asked_not_to_and_the_command_succeeded(self):
        output, shown = self.run_it(Script(0, b'quiet\n'), print_output=False)
        self.assertEqual((output, shown), ('quiet\n', ''))

    def test_a_failed_command_prints_its_output_even_when_asked_not_to_and_is_refused_with_its_status(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), self.assertRaisesRegex(CheckError, 'Command exited with status 3'):
            tc.run(COMMAND, ENV, 5, Script(3, b'what went wrong\n'), scratch=self.tmp, print_output=False)
        self.assertEqual(buffer.getvalue(), '  | what went wrong\n')

    def test_a_command_killed_by_a_signal_is_a_failure_not_a_success(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), self.assertRaisesRegex(CheckError, r'Command exited with status -9: '):
            tc.run(COMMAND, ENV, 5, Script(-9, b'cut short\n'), scratch=self.tmp, print_output=False)
        self.assertEqual(buffer.getvalue(), '  | cut short\n')

    def test_output_over_the_cap_is_cut_printed_and_refused(self):
        buffer = io.StringIO()
        with mock.patch.object(tc, 'MAX_LOG_BYTES', 10), contextlib.redirect_stdout(buffer), \
                self.assertRaisesRegex(CheckError, r'Command exceeded the 10-byte log limit'):
            tc.run(COMMAND, ENV, 5, Script(0, b'y' * 50), scratch=self.tmp)
        self.assertEqual(buffer.getvalue(), '  | ' + 'y' * 10 + '\n')

    def test_output_of_exactly_the_cap_is_accepted(self):
        with mock.patch.object(tc, 'MAX_LOG_BYTES', 10):
            output, _shown = self.run_it(Script(0, b'y' * 10))
        self.assertEqual(output, 'y' * 10)


class TmpBaseTests(Scratch):
    """The account home is moved out of /tmp: a home inside it would put the sandbox directory inside the base /tmp, which is refused."""

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(tc, 'account_home', return_value=Path('/nonexistent-account-home'))
        patch.start()
        self.addCleanup(patch.stop)

    def test_runner_temp_names_the_scratch_base_when_it_is_a_private_directory_without_links(self):
        base = self.tmp / 'runner'
        base.mkdir(mode=0o700)
        with mock.patch.dict(os.environ, {'RUNNER_TEMP': str(base)}):
            self.assertEqual(tc.tmp_base(), base)

    def test_without_runner_temp_the_base_is_slash_tmp(self):
        with mock.patch.dict(os.environ):
            os.environ.pop('RUNNER_TEMP', None)
            self.assertEqual(tc.tmp_base(), Path('/tmp'))

    def test_a_runner_temp_that_is_not_usable_is_refused_rather_than_replaced(self):
        with mock.patch.dict(os.environ, {'RUNNER_TEMP': str(self.tmp / 'absent')}), self.assertRaisesRegex(CheckError, 'Cannot use'):
            tc.tmp_base()


class ScratchIdentityTests(Scratch):
    def make(self):
        directory = Path(tempfile.mkdtemp(prefix='dashboard-', dir=self.tmp))
        return directory, tc.scratch_identity(directory)

    def test_a_scratch_directory_whose_identity_is_not_the_recorded_one_is_kept(self):
        directory, identity = self.make()
        with self.assertRaisesRegex(CheckError, 'Scratch identity could not be verified. Retained scratch'):
            tc.remove_scratch(directory, (identity[0], identity[1] + 1), Supervisor())
        self.assertTrue(directory.is_dir())

    def test_a_platform_that_cannot_remove_a_tree_without_following_links_keeps_it(self):
        directory, identity = self.make()
        with mock.patch.object(shutil.rmtree, 'avoids_symlink_attacks', False), \
                self.assertRaisesRegex(CheckError, 'Scratch identity could not be verified'):
            tc.remove_scratch(directory, identity, Supervisor())
        self.assertTrue(directory.is_dir())

    def test_a_verified_scratch_directory_is_removed(self):
        directory, identity = self.make()
        tc.remove_scratch(directory, identity, Supervisor())
        self.assertFalse(directory.exists())


class AccountTests(unittest.TestCase):
    def test_an_account_without_a_password_database_entry_is_refused(self):
        with mock.patch.object(tc.pwd, 'getpwuid', side_effect=KeyError(4711)), \
                self.assertRaisesRegex(CheckError, 'The account has no password-database entry'):
            tc.account_home()

    def test_the_home_is_the_password_databases_not_the_environments(self):
        with mock.patch.dict(os.environ, {'HOME': '/somewhere/else'}):
            self.assertEqual(tc.account_home(), Path(tc.pwd.getpwuid(os.getuid()).pw_dir))


class PersistentFaultTests(Home):
    def test_a_file_where_the_parent_directory_belongs_stops_the_creation_with_its_reason(self):
        (self.home / '.local').write_text('not a directory')
        with self.assertRaisesRegex(CheckError, r"Cannot create '.*\.local/share': (Not a directory|File exists)"):
            tc.persistent_dir(create=True)
        self.assertFalse(self.persistent.exists())

    def test_an_error_of_the_file_system_while_validating_is_reported_not_raised_raw(self):
        tc.persistent_dir(create=True)
        with mock.patch.object(tc, '_check_ancestors', side_effect=PermissionError(13, 'Permission denied')), \
                self.assertRaisesRegex(CheckError, 'Cannot validate the persistent directory: Permission denied'):
            tc.persistent_dir()

    def test_a_directory_with_no_node_installed_is_refused_with_the_walk_that_failed(self):
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        for verify in ('full', 'quick', 'none'):
            with self.subTest(verify), self.assertRaisesRegex(CheckError, 'Cannot walk the persistent Node directory: No such file or directory'):
                tc.node_dir(verify)

    def test_a_directory_that_is_gone_when_the_walk_starts_names_the_provision_command(self):
        """The directory was validated a moment ago and was removed since: the walk's own open fails with a bare OSError."""
        directory = tc.persistent_dir(create=True)
        tc.ensure_marker(directory)
        with mock.patch.object(tc, '_open_walk', side_effect=FileNotFoundError(2, 'No such file or directory')):
            for verify in ('full', 'quick', 'none'):
                with self.subTest(verify), self.assertRaisesRegex(CheckError, r'No provisioned Node: No such file or directory\. Run: .*provision node --persistent'):
                    tc.node_dir(verify)

    def test_a_provisioning_sentinel_that_cannot_be_examined_is_reported_with_its_reason(self):
        not_a_directory = self.tmp / 'file'
        not_a_directory.write_text('x')
        with self.assertRaisesRegex(CheckError, 'Cannot examine the provisioning sentinel: Not a directory'):
            tc.check_not_provisioning(not_a_directory)

    def test_a_removal_that_cannot_prove_the_tree_is_safe_to_remove_removes_nothing_of_the_node_install(self):
        directory = tc.persistent_dir(create=True)
        root = tc.node_root(directory)
        (root / 'bin').mkdir(parents=True)
        (root / 'bin' / 'node').write_bytes(b'x')
        tc.ensure_marker(directory)
        with mock.patch.object(shutil.rmtree, 'avoids_symlink_attacks', False), \
                self.assertRaisesRegex(CheckError, r'Not removing .* it is not owned by you, or this platform cannot remove a tree safely'):
            tc.clean_node()
        self.assertTrue((root / 'bin' / 'node').is_file())


class WalkTreeTests(Scratch):
    def descriptors(self):
        return sorted(os.listdir('/proc/self/fd'), key=int)

    def test_a_fifo_below_a_directory_that_is_still_waiting_fails_the_walk_and_leaks_no_descriptor(self):
        for name in ('a', 'b', 'c'):          # whichever is listed last is walked first, so another one is always still pending when it fails
            (self.tmp / name / 'inner').mkdir(parents=True)
            os.mkfifo(self.tmp / name / 'inner' / 'pipe')
        root_fd = os.open(self.tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(lambda: os.path.exists(f'/proc/self/fd/{root_fd}') and os.close(root_fd))
        before = self.descriptors()
        with self.assertRaisesRegex(CheckError, r"Device, FIFO or socket in the Node root: '[abc]/inner/pipe'"):
            tc.walk_tree(root_fd, hash_files=False)
        self.assertEqual(self.descriptors(), before)
        os.fstat(root_fd)          # the caller's own descriptor is still open and still the root

    def test_a_walk_that_works_leaves_the_root_open_and_closes_everything_else(self):
        (self.tmp / 'a' / 'b').mkdir(parents=True)
        (self.tmp / 'a' / 'b' / 'f').write_text('x')
        root_fd = os.open(self.tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.addCleanup(os.close, root_fd)
        before = self.descriptors()
        entries = tc.walk_tree(root_fd, hash_files=False)
        self.assertEqual(sorted(entries), ['a', 'a/b', 'a/b/f'])
        self.assertEqual(self.descriptors(), before)
        os.fstat(root_fd)


class WriteAtomicTests(Scratch):
    def test_a_replacement_that_fails_leaves_no_temporary_file_and_the_old_target(self):
        target = self.tmp / 'target'
        target.mkdir()
        (target / 'keep').write_text('kept')
        with self.assertRaises(IsADirectoryError):
            tc.write_atomic(target, b'data')
        self.assertEqual(sorted(path.name for path in self.tmp.iterdir()), ['target'])
        self.assertEqual((target / 'keep').read_text(), 'kept')

    def test_a_replacement_that_works_is_private_and_complete(self):
        target = self.tmp / 'target'
        tc.write_atomic(target, b'one')
        tc.write_atomic(target, b'two')
        self.assertEqual(target.read_bytes(), b'two')
        self.assertEqual(oct(target.stat().st_mode & 0o777), '0o600')


class ProbeTests(Scratch):
    def test_no_bin_path_in_the_output_is_refused(self):
        for output in ('', '\n\n'):
            with self.subTest(output), self.assertRaisesRegex(CheckError, 'Mise reported no bin path for node'):
                tc.check_bin_paths(output, self.tmp)

    def test_a_node_that_cannot_run_names_the_missing_library_and_the_reason(self):
        (self.tmp / 'bin').mkdir()
        with mock.patch.object(box, 'verify_node_root'), mock.patch.object(tc, 'run', side_effect=CheckError('Command exited with status 127')) as ran, \
                self.assertRaises(CheckError) as caught:
            tc.probe_versions([self.tmp / 'bin'], Supervisor(), self.tmp, {'HOME': '/x'})
        self.assertEqual(str(caught.exception), 'node --version failed (Node 26 needs libatomic.so.1 on the host): Command exited with status 127')
        self.assertEqual(ran.call_count, 1)          # npm is not tried after node failed

    def test_an_npm_that_cannot_run_is_named_as_npm(self):
        (self.tmp / 'bin').mkdir()
        answers = iter((f'v{tc.NODE_VERSION}\n', CheckError('gone')))

        def run(*_args, **_kwargs):
            answer = next(answers)
            if isinstance(answer, Exception):
                raise answer
            return answer
        with mock.patch.object(box, 'verify_node_root'), mock.patch.object(tc, 'run', side_effect=run), self.assertRaisesRegex(CheckError, '^npm --version failed'):
            tc.probe_versions([self.tmp / 'bin'], Supervisor(), self.tmp, {'HOME': '/x'})


class ChangedEmptyConfig(FakeRun):
    """A fake mise that, while `config ls` runs, writes into the private empty mise config."""

    def __call__(self, command, env, timeout, supervisor, **kwargs):
        if tuple(command[3:]) == ('config', 'ls', '--json'):
            Path(env['MISE_GLOBAL_CONFIG_FILE']).write_text('[settings]\n')
        return super().__call__(command, env, timeout, supervisor, **kwargs)


class ProvisionFaultTests(Home):
    def test_an_empty_mise_config_that_gained_content_stops_the_provision_and_removes_the_scratch(self):
        into = self.tmp / 'out' / 'installs' / 'node' / tc.NODE_VERSION
        with self.assertRaisesRegex(CheckError, 'Private empty mise config changed'):
            self.provision(ChangedEmptyConfig(), into=into)
        self.assertEqual([path.name for path in self.tmp.glob('dashboard-*')], [])
        self.assertFalse((into / 'bin' / 'node').exists())


class LockFaultTests(Scratch):
    def lock(self, run, supervisor):
        with mock.patch.object(tc, 'bootstrap_mise', side_effect=lambda scratch, env, sup: scratch / 'mise'), \
                mock.patch.object(tc, 'run', side_effect=run), mock.patch.object(tc, 'tmp_base', return_value=self.tmp):
            return tc.lock_scratch(supervisor, ROOT)

    def test_a_manifest_that_changed_while_mise_locked_is_refused_and_the_scratch_removed(self):
        def run(command, env, timeout, supervisor, *, scratch, cwd=None, print_output=True):
            project = Path(command[2])
            if command[3:] == ('lock',):
                (project / 'mise.lock').write_bytes(b'generated')
                (project / 'mise.toml').write_bytes(b'[tools]\nnode = "1"\n')
            return ''
        with self.assertRaisesRegex(CheckError, 'Private mise manifest changed during lock'):
            self.lock(run, Supervisor())
        self.assertEqual([path.name for path in self.tmp.glob('dashboard-*')], [])

    def test_a_failure_whose_cleanup_cannot_be_confirmed_keeps_the_scratch_and_says_so_in_a_note(self):
        def run(command, env, timeout, supervisor, *, scratch, cwd=None, print_output=True):
            if command[3:] == ('lock',):
                raise CheckError('mise failed')
            return ''
        watchdog = Supervisor()
        watchdog.drained = False
        with self.assertRaisesRegex(CheckError, 'mise failed') as caught:
            self.lock(run, watchdog)
        kept = list(self.tmp.glob('dashboard-*'))
        self.assertEqual(len(kept), 1)
        self.addCleanup(shutil.rmtree, kept[0], True)
        self.assertEqual(len(caught.exception.__notes__), 1)
        self.assertIn('Child exit could not be verified. Retained scratch', caught.exception.__notes__[0])

    def test_a_manifest_that_is_not_utf8_or_not_toml_is_refused_by_name(self):
        for label, data in (('not UTF-8', b'\xff\xfe'), ('not TOML', b'tools = = =\n')):
            with self.subTest(label):
                root = self.tmp / label.replace(' ', '-')
                (root / 'tools' / 'dashboard').mkdir(parents=True)
                (root / 'tools' / 'dashboard' / 'mise.toml').write_bytes(data)
                with self.assertRaisesRegex(CheckError, 'Invalid dashboard mise.toml: '):
                    tc.validated_manifest_only(root)


class RemoveLockedDirectoryTests(Scratch):
    def setUp(self):
        super().setUp()
        self.directory = self.tmp / 'persistent'
        self.directory.mkdir(mode=0o700)
        info = os.lstat(self.directory)
        self.identity = (info.st_dev, info.st_ino)

    def test_a_platform_that_cannot_remove_a_tree_safely_removes_nothing(self):
        with mock.patch.object(shutil.rmtree, 'avoids_symlink_attacks', False), \
                self.assertRaisesRegex(CheckError, 'This platform cannot remove a tree safely, so nothing was removed'):
            tc.remove_locked_directory(self.directory, self.identity)
        self.assertTrue(self.directory.is_dir())

    def test_a_parent_directory_that_cannot_be_opened_is_reported_with_its_reason(self):
        gone = self.tmp / 'missing' / 'persistent'
        with self.assertRaisesRegex(CheckError, 'Cannot open the directory that holds the persistent directory: No such file or directory'):
            tc.remove_locked_directory(gone, self.identity)

    def test_the_tree_is_renamed_away_and_removed(self):
        (self.directory / 'inner').write_text('x')
        tc.remove_locked_directory(self.directory, self.identity)
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_a_removal_that_keeps_failing_is_tried_a_bounded_number_of_times_and_then_refused(self):
        calls = []

        def failing(path, dir_fd=None):
            calls.append(path)
            raise OSError(39, 'Directory not empty')
        failing.avoids_symlink_attacks = True
        with mock.patch.object(shutil, 'rmtree', failing), self.assertRaisesRegex(CheckError, 'could not be removed completely: Directory not empty') as caught:
            tc.remove_locked_directory(self.directory, self.identity)
        self.assertEqual(len(calls), tc.REMOVAL_ATTEMPTS)
        self.assertIn('Remove that directory by hand', str(caught.exception))
        for leftover in self.tmp.glob('persistent.removing-*'):
            shutil.rmtree(leftover)

    def test_a_bound_of_zero_still_tries_once_and_fails_closed(self):
        """Running out of attempts is a refusal, never a quiet return: with no attempt allowed, the one that is made is the last."""
        for bound in (0, 1, 2, 4):
            with self.subTest(bound=bound):
                directory = self.tmp / f'persistent{bound}'
                directory.mkdir(mode=0o700)
                info = os.lstat(directory)
                calls = []

                def failing(path, dir_fd=None):
                    calls.append(path)
                    raise OSError(39, 'Directory not empty')
                failing.avoids_symlink_attacks = True
                with mock.patch.object(tc, 'REMOVAL_ATTEMPTS', bound), mock.patch.object(shutil, 'rmtree', failing), \
                        self.assertRaisesRegex(CheckError, r'renamed to .* and could not be removed completely: Directory not empty'):
                    tc.remove_locked_directory(directory, (info.st_dev, info.st_ino))
                self.assertEqual(len(calls), max(bound, 1))
                for leftover in self.tmp.glob(f'persistent{bound}.removing-*'):
                    shutil.rmtree(leftover)


class SupervisedRunTests(unittest.TestCase):
    """`run_supervised` under the real supervisor: the process is made a subreaper and given latching handlers for the call, and handed back."""

    def setUp(self):
        guard_process(self)
        self.handlers = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD)}

    def run_phase(self, phase):
        result = printed(tc.run_supervised, phase)
        self.assertEqual({number: signal.getsignal(number) for number in self.handlers}, self.handlers)
        with self.assertRaises(ChildProcessError):
            sv.child_event()
        return result

    def test_a_phase_that_returns_is_a_success_with_no_output(self):
        seen = []
        self.assertEqual(self.run_phase(seen.append), (0, ''))
        self.assertIsInstance(seen[0], Supervisor)

    def test_an_interrupt_latched_during_the_phase_stops_it_with_the_signals_status(self):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig.name):
                status, output = self.run_phase(lambda sup, sig=sig: sup.latch(sig, None))
                self.assertEqual(status, 128 + sig)
                self.assertEqual(output, f'FAIL Interrupted by {sig.name}\n')

    def test_a_signal_that_is_pending_decides_the_status_over_the_status_of_another_error(self):
        def phase(sup):
            sup.latch(signal.SIGTERM, None)
            raise CheckError('the check failed', 3)
        self.assertEqual(self.run_phase(phase), (128 + signal.SIGTERM, 'FAIL the check failed\n'))

    def test_a_check_error_prints_fail_then_each_note_and_returns_its_status(self):
        def phase(_sup):
            error = CheckError('the check failed', 3)
            error.add_note('first note')
            error.add_note('second\n::error::note')
            raise error
        status, output = self.run_phase(phase)
        self.assertEqual(status, 3)
        self.assertEqual(output.splitlines(), ['FAIL the check failed', 'NOTE first note', 'NOTE second\\n::error::note'])

    def test_an_os_error_prints_its_reason_and_returns_2(self):
        def phase(_sup):
            raise PermissionError(13, 'Permission denied')
        self.assertEqual(self.run_phase(phase), (2, 'ERROR Permission denied\n'))

    def test_an_os_error_without_a_reason_prints_the_error_itself(self):
        def phase(_sup):
            raise OSError('no code')
        self.assertEqual(self.run_phase(phase), (2, 'ERROR no code\n'))

    def test_a_refusal_of_the_executor_is_one_fail_line_and_status_1(self):
        def phase(_sup):
            raise box.BoxError('not this program')
        self.assertEqual(self.run_phase(phase), (1, 'FAIL The executor refused to start a command: not this program\n'))


class Actions(unittest.TestCase):
    """The command line: every command reaches its action with the arguments it was given, and the action's output and status are the command's."""

    def main(self, *argv, **patches):
        names = {'clean_scratch': [], 'clean_persistent': Path('/p'), 'clean_node': [], 'validate': [], 'ci_notices': [], 'node_dir': Path('/n')}
        names.update(patches)
        stack = contextlib.ExitStack()
        with stack:
            mocks = {name: stack.enter_context(mock.patch.object(tc, name, return_value=value)) for name, value in names.items()}
            result = printed(tc.main, list(argv))
        return (*result, mocks)

    def test_clean_without_a_scope_removes_scratch_and_prints_each_removed_directory(self):
        status, output, mocks = self.main('clean', clean_scratch=[Path('/t/dashboard-1'), Path('/t/dashboard-2')])
        self.assertEqual((status, output), (0, 'OK removed /t/dashboard-1\nOK removed /t/dashboard-2\n'))
        mocks['clean_scratch'].assert_called_once_with()
        mocks['clean_persistent'].assert_not_called()
        mocks['clean_node'].assert_not_called()

    def test_clean_with_nothing_to_remove_prints_nothing(self):
        self.assertEqual(self.main('clean')[:2], (0, ''))

    def test_clean_persistent_removes_the_whole_directory_and_says_what_to_do_next(self):
        status, output, mocks = self.main('clean', '--persistent')
        self.assertEqual(status, 0)
        lines = output.splitlines()
        self.assertEqual(lines[0], 'OK removed /p')
        self.assertEqual(len(lines), 3)
        self.assertIn('podman rmi', lines[2])
        mocks['clean_persistent'].assert_called_once_with()
        mocks['clean_scratch'].assert_not_called()

    def test_clean_node_prints_what_it_removed_or_that_there_was_nothing(self):
        status, output, mocks = self.main('clean', '--node', clean_node=[Path('/n/root'), Path('/n/manifest')])
        self.assertEqual(status, 0)
        self.assertEqual(output.splitlines()[:2], ['OK removed /n/root', 'OK removed /n/manifest'])
        self.assertIn('Provision again with:', output.splitlines()[2])
        status, output, _mocks = self.main('clean', '--node')
        self.assertTrue(output.startswith('OK nothing to remove'), output)

    def test_clean_scopes_exclude_each_other(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            tc.main(['clean', '--node', '--persistent'])
        self.assertEqual(caught.exception.code, 2)

    def test_validate_prints_each_notice_and_then_ok(self):
        status, output, mocks = self.main('--repo-root', '/r', 'validate', '--ci-pin-notice', validate=['mise pin: moved', 'origin: x'])
        self.assertEqual((status, output), (0, 'NOTICE mise pin: moved\nNOTICE origin: x\nOK toolchain validate\n'))
        mocks['validate'].assert_called_once_with(Path('/r'), ci_pin_notice=True)

    def test_validate_without_notices_prints_only_ok_and_does_not_ask_for_notices_by_default(self):
        status, output, mocks = self.main('validate')
        self.assertEqual((status, output), (0, 'OK toolchain validate\n'))
        mocks['validate'].assert_called_once_with(tc._REPO, ci_pin_notice=False)

    def test_a_failed_validation_prints_fail_and_returns_its_status(self):
        with mock.patch.object(tc, 'validate', side_effect=CheckError('the pin moved', 4)):
            self.assertEqual(printed(tc.main, ['validate']), (4, 'FAIL the pin moved\n'))

    def test_ci_notices_prints_one_line_per_notice_and_nothing_when_there_are_none(self):
        status, output, mocks = self.main('--repo-root', '/r', 'ci-notices', ci_notices=['one', 'two'])
        self.assertEqual((status, output), (0, 'NOTICE one\nNOTICE two\n'))
        mocks['ci_notices'].assert_called_once_with(Path('/r'))
        self.assertEqual(self.main('ci-notices')[:2], (0, ''))

    def test_verify_node_checks_fully_by_default_and_quickly_when_asked(self):
        status, output, mocks = self.main('verify-node')
        self.assertEqual((status, output), (0, 'OK /n\n'))
        mocks['node_dir'].assert_called_once_with('full')
        status, output, mocks = self.main('verify-node', '--quick')
        self.assertEqual((status, output), (0, 'OK /n\n'))
        mocks['node_dir'].assert_called_once_with('quick')

    def test_a_refused_verification_is_a_fail_line_and_status_1(self):
        with mock.patch.object(tc, 'node_dir', side_effect=CheckError('no Node here')):
            self.assertEqual(printed(tc.main, ['verify-node']), (1, 'FAIL no Node here\n'))

    def test_a_missing_or_unknown_command_is_a_usage_error(self):
        for argv in ([], ['bogus'], ['provision', 'rust'], ['provision', 'node', '--into', '/x', '--persistent']):
            with self.subTest(argv), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                tc.main(argv)
            self.assertEqual(caught.exception.code, 2)


class SupervisedCommands(unittest.TestCase):
    """provision, lock and relock-check run their action under the supervisor, with the root and the options the command line gave."""

    def dispatch(self, *argv):
        phases = []

        def run_supervised(phase):
            phases.append(phase)
            return 7
        sup = object()
        with mock.patch.object(tc, 'run_supervised', side_effect=run_supervised), mock.patch.object(tc, 'provision_node') as provision, \
                mock.patch.object(tc, 'lock_command') as lock, mock.patch.object(tc, 'relock_check') as relock:
            status = tc.main(list(argv))
            self.assertEqual(len(phases), 1)
            for action in (provision, lock, relock):
                action.assert_not_called()          # nothing runs until the phase is called
            phases[0](sup)
        return status, sup, provision, lock, relock

    def test_provision_passes_its_options_and_the_root(self):
        status, sup, provision, lock, relock = self.dispatch('--repo-root', '/r', 'provision', 'node', '--persistent', '--github-path')
        self.assertEqual(status, 7)
        provision.assert_called_once_with(sup, into=None, persistent=True, github_path=True, root=Path('/r'))
        lock.assert_not_called()
        relock.assert_not_called()
        _status, sup, provision, _lock, _relock = self.dispatch('provision', 'node', '--into', '/x/installs/node/v')
        provision.assert_called_once_with(sup, into=Path('/x/installs/node/v'), persistent=False, github_path=False, root=tc._REPO)

    def test_lock_passes_the_root(self):
        status, sup, provision, lock, relock = self.dispatch('--repo-root', '/r', 'lock')
        self.assertEqual(status, 7)
        lock.assert_called_once_with(sup, Path('/r'))
        provision.assert_not_called()
        relock.assert_not_called()

    def test_relock_check_passes_the_root_and_the_keyring(self):
        status, sup, provision, lock, relock = self.dispatch('--repo-root', '/r', 'relock-check', '--keyring', '/k.kbx')
        self.assertEqual(status, 7)
        relock.assert_called_once_with(sup, Path('/r'), Path('/k.kbx'))
        _status, sup, _provision, _lock, relock = self.dispatch('relock-check')
        relock.assert_called_once_with(sup, tc._REPO, None)


if __name__ == '__main__':
    unittest.main()
