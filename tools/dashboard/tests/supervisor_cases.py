"""Process-lifetime cases of the copied supervisor, run in a fresh interpreter by test_supervisor.

supervise() refuses a process that already has children, so these cannot share an interpreter with
other tests. The module name does not match test_*.py on purpose: discovery must not run it in-process.
"""

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from tools.dashboard import box, supervisor as sv
from tools.dashboard.supervisor import CheckError, Supervisor, WAIT_ALL_CHILDREN, child_event, signal_child, supervise

ROOT = Path(__file__).resolve().parents[3]

HARNESS = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'supervisor_harness.py'
PRINT_TEXT = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'print_text.py'



def child_tree_empty():
    try:
        child_event()
    except ChildProcessError:
        return True
    return False


class OwnershipTests(unittest.TestCase):
    def test_pidfd_check_includes_non_sigchld_children(self):
        def waitid(_kind, _fd, flags):
            if not flags & WAIT_ALL_CHILDREN:
                raise ChildProcessError
            return None

        with patch.object(os, 'pidfd_open', return_value=-1), patch.object(os, 'close'), \
                patch.object(os, 'waitid', side_effect=waitid), patch.object(signal, 'pidfd_send_signal') as send:
            self.assertTrue(signal_child(123, signal.SIGKILL))
            send.assert_called_once_with(-1, signal.SIGKILL)

    def test_signal_requires_parenthood_proof_after_pidfd_open(self):
        with patch('os.pidfd_open', return_value=42), patch('os.close') as close, \
                patch('os.waitid', side_effect=ChildProcessError) as wait, \
                patch('signal.pidfd_send_signal') as send:
            self.assertFalse(signal_child(123, signal.SIGTERM))
        wait.assert_called_once_with(os.P_PIDFD, 42, os.WEXITED | os.WNOHANG | os.WNOWAIT | WAIT_ALL_CHILDREN)
        close.assert_called_once_with(42)
        send.assert_not_called()

    def test_a_process_that_is_not_our_child_is_never_signalled(self):
        self.assertFalse(signal_child(1, 0))

    def test_supervise_refuses_when_children_already_exist(self):
        stranger = box.start(('/usr/bin/sleep', '30'), start_new_session=True)
        self.addCleanup(stranger.wait)
        self.addCleanup(stranger.kill)
        with self.assertRaisesRegex(CheckError, 'already has children'), supervise():
            pass

    def test_supervise_requires_its_own_children_and_restores_state(self):
        with supervise() as supervisor:
            self.assertTrue(supervisor.drained)
            self.assertTrue(child_tree_empty())
        self.assertTrue(child_tree_empty())


@contextmanager
def fixture_runner(mode):
    with supervise() as watchdog:
        root = Path(box.make_scratch_dir('oc-box-scratch-'))          # the harness is given it as its scratch (the executor's row checks that)
        try:
            process = None
            try:
                process = box.start(('/usr/bin/python3', '-I', '-B', str(HARNESS), str(root), mode),
                                           cwd=root, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'},
                                           stdin=box.DEVNULL, stdout=box.PIPE,
                                           stderr=box.STDOUT, text=True, start_new_session=True)
                yield root, process
            finally:
                if process is not None:
                    try:
                        if process.poll() is None and signal_child(process.pid, signal.SIGKILL):
                            process.wait(timeout=2)
                    finally:
                        watchdog.drain(process)
                        process.stdout.close()
        finally:
            shutil.rmtree(root, ignore_errors=True)


class LifetimeTests(unittest.TestCase):
    def wait_ready(self, file, process):
        deadline = time.monotonic() + 8
        while not file.exists() and time.monotonic() < deadline:
            if process.poll() is not None:
                self.fail(f'Runner exited before {file.name} was ready: {process.communicate(timeout=2)[0]}')
            time.sleep(0.02)
        self.assertTrue(file.exists(), f'Missing fixture readiness for {file.name}')

    def execute(self, mode, *, interrupt=None):
        with fixture_runner(mode) as (root, process):
            if mode not in ('nonzero', 'success'):
                self.wait_ready(root / 'primary', process)
                self.wait_ready(root / 'detached', process)
            if interrupt:
                self.assertTrue(signal_child(process.pid, interrupt), 'Could not signal the owned runner')
            if mode == 'leak':
                (root / 'finish-primary').touch()
            output, _ = process.communicate(timeout=15)
            return process.returncode, output, child_tree_empty(), (root / 'second-started').exists()

    def assert_clean_failure(self, result, code, message):
        status, output, empty, second_started = result
        self.assertTrue(empty, ('Fixture child tree was not drained', output))
        self.assertFalse(second_started, output)
        self.assertEqual(status, code, output)
        self.assertIn(message, output)

    def test_timeout_reaps_a_detached_double_fork(self):
        self.assert_clean_failure(self.execute('timeout'), 124, 'timed out')

    def test_direct_signals_reap_children_and_stop_the_schedule(self):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=sig.name):
                self.assert_clean_failure(self.execute('interruption', interrupt=sig), 128 + sig,
                                          f'Interrupted by {sig.name}')

    def test_a_successful_primary_that_leaves_a_child_is_a_failure(self):
        self.assert_clean_failure(self.execute('leak'), 1, 'exited with live children')

    def test_success_and_nonzero_after_a_complete_drain(self):
        status, output, empty, second_started = self.execute('success')
        self.assertEqual(status, 0, output)
        self.assertTrue(empty, output)
        self.assertTrue(second_started, output)
        self.assert_clean_failure(self.execute('nonzero'), 1, 'exited with status 7')

    def test_the_log_is_capped(self):
        from tools.dashboard import toolchain as tc
        with supervise() as supervisor, tempfile.TemporaryDirectory() as scratch:
            with patch.object(tc, 'MAX_LOG_BYTES', 1000), self.assertRaisesRegex(CheckError, 'log limit'):
                tc.run(('/usr/bin/python3', '-I', '-B', str(PRINT_TEXT), 'long'), {'PATH': '/usr/bin:/bin'}, 10, supervisor,
                       scratch=Path(scratch), print_output=False)

    def test_child_output_cannot_start_a_workflow_command(self):
        import contextlib
        import io
        from tools.dashboard import toolchain as tc
        buffer = io.StringIO()
        with supervise() as supervisor, tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(buffer):
            tc.run(('/usr/bin/python3', '-I', '-B', str(PRINT_TEXT), 'hostile'), {'PATH': '/usr/bin:/bin'}, 10, supervisor, scratch=Path(scratch))
        lines = buffer.getvalue().splitlines()
        self.assertTrue(lines)
        self.assertTrue(all(line.startswith('  | ') for line in lines), lines)
        self.assertTrue(all(' ' <= ch <= '~' for line in lines for ch in line), lines)
        self.assertIn('::error::injected', ''.join(lines))

    def test_a_check_error_under_supervision_prints_fail_and_note_lines_and_its_status(self):
        import contextlib
        import io
        from tools.dashboard import toolchain as tc

        def phase(supervisor):
            error = CheckError('the check failed', 3)
            error.add_note('first note')
            error.add_note('second\n::error::note')
            raise error

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            status = tc.run_supervised(phase)
        self.assertEqual(status, 3)
        lines = buffer.getvalue().splitlines()
        self.assertEqual(lines[0], 'FAIL the check failed')
        self.assertEqual(lines[1:], ['NOTE first note', 'NOTE second\\n::error::note'])

        def broken(supervisor):
            raise OSError(13, 'Permission denied')

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(tc.run_supervised(broken), 2)
        self.assertEqual(buffer.getvalue().strip(), 'ERROR Permission denied')

    def test_uncertain_cleanup_stops_the_schedule(self):
        watchdog = Supervisor()
        watchdog.drained = False
        with self.assertRaises(CheckError):
            from tools.dashboard import toolchain as tc
            with tempfile.TemporaryDirectory() as parent:
                directory = Path(parent) / 'owned'
                directory.mkdir(mode=0o700)
                tc.remove_scratch(directory, tc.scratch_identity(directory), watchdog)
        self.assertEqual(sv.CheckError, CheckError)
