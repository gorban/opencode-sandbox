"""The byte-pinned copy of the CI supervisor, tested in-process.

supervisor.py cannot be edited (its bytes are pinned to their origin), so nothing here changes it: the kernel's answers are faked where the real
ones cannot be made to happen (a pidfd of a process that is not ours, a clock that runs past a deadline, a `waitid` that answers for the
supervisor's own pid), and where a real process is cheap it is a real one, started through `toolchain.run`, the only caller the guard allows.

Every test that installs the supervisor's signal handlers or makes the process a subreaper puts both back, and every real child is reaped by the
supervisor under test (the suite checks that no child is left behind).
"""

import contextlib
import errno
import io
import os
from pathlib import Path
import shutil
import signal
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from tools.dashboard import box, supervisor as sv, toolchain as tc
from tools.dashboard.supervisor import CheckError, Children, Supervisor

ROOT = Path(__file__).resolve().parents[3]
PRINT_TEXT = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'print_text.py'
FIXTURE = ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers' / 'supervisor_fixture.py'
ENV = {'PATH': '/usr/bin:/bin'}
WATCHED_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD)


def guard_process(case):
    """Whatever the test does (also when it fails half way, with a drain that did not finish): the four signal handlers are put back, every child of this
    process is killed and reaped, and the subreaper flag is cleared. Nothing in the suite sets that flag, so clearing it is putting it back."""
    handlers = {number: signal.getsignal(number) for number in WATCHED_SIGNALS}

    def restore():
        try:
            for pid in sv.direct_children():
                sv.signal_child(pid, signal.SIGKILL)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    os.waitpid(-1, os.WNOHANG | sv.WAIT_ALL_CHILDREN)
                except ChildProcessError:
                    break
                time.sleep(0.02)
        finally:
            sv.prctl(sv.PR_SET_CHILD_SUBREAPER, 0)
            for number, handler in handlers.items():
                signal.signal(number, handler)
    case.addCleanup(restore)


def event(pid):
    return types.SimpleNamespace(si_pid=pid)


class FakeProcess:
    """What `reap` and `drain` ask of a Popen: a pid, a return code and `poll`."""

    def __init__(self, pid=10, polls=(None,)):
        self.pid, self.returncode, self.polled = pid, None, 0
        self.results = list(polls)

    def poll(self):
        self.polled += 1
        result = self.results.pop(0) if self.results else self.returncode
        self.returncode = result
        return result


class Clock:
    """A clock that only moves when the code sleeps (or the test moves it), so the grace periods pass at once."""

    def __init__(self, step=0.25):
        self.now, self.step, self.sleeps = 1000.0, step, 0

    def monotonic(self):
        return self.now

    def sleep(self, _seconds):
        self.sleeps += 1
        self.now += self.step

    def patched(self):
        return mock.patch.object(sv, 'time', types.SimpleNamespace(monotonic=self.monotonic, sleep=self.sleep))


class PrctlTests(unittest.TestCase):
    def test_a_null_argument_makes_the_kernel_answer_efault_and_prctl_raises_it(self):
        with self.assertRaises(OSError) as caught:
            sv.prctl(sv.PR_GET_CHILD_SUBREAPER, None)
        self.assertEqual(caught.exception.errno, errno.EFAULT)
        self.assertEqual(caught.exception.strerror, os.strerror(errno.EFAULT))

    def test_the_two_operations_are_the_linux_numbers(self):
        self.assertEqual((sv.PR_SET_CHILD_SUBREAPER, sv.PR_GET_CHILD_SUBREAPER), (36, 37))


class DirectChildrenTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='oc-sv-case-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.listing = self.tmp / 'children'

    def read_with(self, text):
        self.listing.write_text(text, encoding='ascii')
        with mock.patch.object(sv, 'CHILDREN', self.listing):
            return sv.direct_children()

    def test_the_pids_in_the_list_are_returned_as_integers(self):
        self.assertEqual(self.read_with('12 34 5\n'), (12, 34, 5))
        self.assertEqual(self.read_with(''), ())

    def test_a_list_of_exactly_the_cap_is_read_and_one_byte_more_is_refused(self):
        self.assertEqual(len(self.read_with('1 ' * (32 * 1024))), 32 * 1024)
        with self.assertRaisesRegex(CheckError, 'Too many direct children'):
            self.read_with('1' * (64 * 1024 + 1))


class LatchTests(unittest.TestCase):
    def test_the_first_signal_is_kept_and_a_later_one_changes_nothing(self):
        watchdog = Supervisor()
        self.assertIsNone(watchdog.pending)
        watchdog.latch(signal.SIGTERM, None)
        watchdog.latch(signal.SIGINT, None)
        self.assertIs(watchdog.pending, signal.SIGTERM)
        with self.assertRaisesRegex(CheckError, 'Interrupted by SIGTERM') as caught:
            watchdog.check_interrupted()
        self.assertEqual(caught.exception.status, 128 + signal.SIGTERM)

    def test_nothing_pending_is_not_an_interruption(self):
        Supervisor().check_interrupted()


class SignalChildTests(unittest.TestCase):
    """`signal_child` signals one process by pidfd, after waitid has proved it is our child."""

    def run_signal(self, sig, *, waitid=None, open_error=None, send_error=None):
        sent = []

        def send(fd, number):
            if send_error is not None:
                raise send_error
            sent.append((fd, number))
        opener = mock.patch.object(os, 'pidfd_open', side_effect=open_error) if open_error else mock.patch.object(os, 'pidfd_open', return_value=77)
        with opener, mock.patch.object(os, 'close') as close, \
                mock.patch.object(os, 'waitid', **(waitid or {'return_value': None})) as wait, \
                mock.patch.object(signal, 'pidfd_send_signal', side_effect=send):
            result = sv.signal_child(123, sig)
        return result, sent, close, wait

    def test_a_process_that_is_gone_is_not_signalled(self):
        result, sent, close, wait = self.run_signal(signal.SIGKILL, open_error=ProcessLookupError)
        self.assertFalse(result)
        self.assertEqual(sent, [])
        wait.assert_not_called()
        close.assert_not_called()          # there is no descriptor to close

    def test_a_child_that_has_an_event_waiting_is_left_alone(self):
        result, sent, close, _wait = self.run_signal(signal.SIGKILL, waitid={'return_value': event(123)})
        self.assertFalse(result)
        self.assertEqual(sent, [])
        close.assert_called_once_with(77)

    def test_sigkill_is_sent_once_and_the_descriptor_closed(self):
        result, sent, close, wait = self.run_signal(signal.SIGKILL)
        self.assertTrue(result)
        self.assertEqual(sent, [(77, signal.SIGKILL)])
        wait.assert_called_once_with(os.P_PIDFD, 77, sv.WAIT_FLAGS | sv.WAIT_ALL_CHILDREN)
        close.assert_called_once_with(77)

    def test_sigterm_is_followed_by_sigcont_so_a_stopped_child_can_act_on_it(self):
        result, sent, close, _wait = self.run_signal(signal.SIGTERM)
        self.assertTrue(result)
        self.assertEqual(sent, [(77, signal.SIGTERM), (77, signal.SIGCONT)])
        close.assert_called_once_with(77)

    def test_a_process_that_is_not_our_child_or_vanishes_is_not_signalled_and_the_descriptor_is_closed(self):
        for error in (ChildProcessError, ProcessLookupError):
            with self.subTest(error.__name__):
                result, sent, close, _wait = self.run_signal(signal.SIGKILL, waitid={'side_effect': error})
                self.assertFalse(result)
                self.assertEqual(sent, [])
                close.assert_called_once_with(77)
        result, sent, close, _wait = self.run_signal(signal.SIGKILL, send_error=ProcessLookupError)
        self.assertFalse(result)
        close.assert_called_once_with(77)


class ReapTests(unittest.TestCase):
    """One pass over the child events: which child is reaped how, and what the caller is told."""

    def reap(self, events, process=None, signalled=None):
        watchdog = Supervisor()
        watchdog.drained = False
        signalled = set() if signalled is None else signalled
        with mock.patch.object(sv, 'child_event', side_effect=events) as asked, mock.patch.object(os, 'waitpid') as waitpid:
            state = watchdog.reap(process, signalled)
        return state, watchdog, signalled, asked, waitpid

    def test_no_child_left_is_drained(self):
        state, watchdog, _signalled, _asked, waitpid = self.reap([ChildProcessError])
        self.assertIs(state, Children.DRAINED)
        self.assertTrue(watchdog.drained)
        waitpid.assert_not_called()

    def test_children_that_have_not_changed_are_live(self):
        state, watchdog, _signalled, _asked, _waitpid = self.reap([None])
        self.assertIs(state, Children.LIVE)
        self.assertFalse(watchdog.drained)

    def test_a_started_process_that_ended_before_the_pass_is_forgotten_by_the_signals_sent_to_it(self):
        process = FakeProcess(pid=10, polls=(0,))          # its exit is seen by the first poll, and no event is waiting for it any more
        state, _watchdog, signalled, _asked, waitpid = self.reap([None], process, {10, 99})
        self.assertIs(state, Children.LIVE)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(signalled, {99})
        waitpid.assert_not_called()

    def test_a_started_process_that_is_still_running_stays_in_the_signalled_set(self):
        process = FakeProcess(pid=10, polls=(None,))
        _state, _watchdog, signalled, _asked, _waitpid = self.reap([None], process, {10, 99})
        self.assertEqual(signalled, {10, 99})

    def test_the_started_process_is_polled_not_waited_for_by_pid(self):
        process = FakeProcess(pid=10, polls=(None, 0))          # the first poll (before the events) sees it running, the one for its event reaps it
        state, _watchdog, signalled, _asked, waitpid = self.reap([event(10), None], process, {10, 99})
        self.assertIs(state, Children.LIVE)
        self.assertEqual(process.polled, 2)
        self.assertEqual(process.returncode, 0)
        waitpid.assert_not_called()
        self.assertEqual(signalled, {99})

    def test_an_event_for_another_child_is_reaped_by_its_pid_with_the_same_flags(self):
        process = FakeProcess(pid=10)
        state, _watchdog, signalled, _asked, waitpid = self.reap([event(11), None], process, {11, 12})
        self.assertIs(state, Children.LIVE)
        waitpid.assert_called_once_with(11, os.WNOHANG | sv.WAIT_ALL_CHILDREN)
        self.assertEqual(signalled, {12})
        self.assertEqual(process.polled, 1)

    def test_with_no_started_process_every_event_is_reaped_by_pid(self):
        state, _watchdog, signalled, _asked, waitpid = self.reap([event(10), None], None, {10})
        self.assertIs(state, Children.LIVE)
        waitpid.assert_called_once_with(10, os.WNOHANG | sv.WAIT_ALL_CHILDREN)
        self.assertEqual(signalled, set())

    def test_a_started_process_that_is_already_reaped_is_reaped_by_its_pid_like_any_other(self):
        process = FakeProcess(pid=10)
        process.returncode = 3
        _state, _watchdog, _signalled, _asked, waitpid = self.reap([event(10), None], process, {10})
        waitpid.assert_called_once_with(10, os.WNOHANG | sv.WAIT_ALL_CHILDREN)
        self.assertEqual(process.polled, 0)

    def test_after_thirty_two_events_the_pass_stops_and_says_more_is_pending(self):
        state, watchdog, _signalled, asked, waitpid = self.reap([event(500 + number) for number in range(40)])
        self.assertIs(state, Children.REAP_PENDING)
        self.assertEqual(asked.call_count, 32)
        self.assertEqual(waitpid.call_count, 32)
        self.assertFalse(watchdog.drained)


class DrainTests(unittest.TestCase):
    """`drain` signals the direct children (TERM, then KILL after the grace) until they are gone, or fails when the deadline passes."""

    def drain(self, states, children, *, process=None, signal_result=True, clock=None, on_children=None):
        clock = clock or Clock()
        watchdog = Supervisor()
        sent = []
        sequence = iter(states)

        def reap(_process, _signalled):
            return next(sequence, Children.LIVE)

        def signal_child(pid, sig):
            sent.append((pid, sig))
            return signal_result(pid) if callable(signal_result) else signal_result

        def direct_children():
            if on_children:
                on_children(clock)
            return children

        watchdog.reap = reap
        with clock.patched(), mock.patch.object(sv, 'signal_child', side_effect=signal_child), \
                mock.patch.object(sv, 'direct_children', side_effect=direct_children):
            try:
                watchdog.drain(process)
                failure = None
            except CheckError as exc:
                failure = exc
        return sent, failure, clock

    def test_a_drain_that_is_already_done_sends_nothing(self):
        sent, failure, clock = self.drain([Children.DRAINED], (7,))
        self.assertEqual(sent, [])
        self.assertIsNone(failure)
        self.assertEqual(clock.sleeps, 0)

    def test_each_child_gets_sigterm_once_and_then_sigkill_once_after_the_grace(self):
        sent, failure, clock = self.drain([Children.LIVE] * 8 + [Children.DRAINED], (7, 8))
        self.assertIsNone(failure)
        self.assertEqual(sent, [(7, signal.SIGTERM), (8, signal.SIGTERM), (7, signal.SIGKILL), (8, signal.SIGKILL)])
        self.assertGreaterEqual(clock.now - 1000.0, sv.TERM_GRACE)

    def test_a_child_that_cannot_be_signalled_is_tried_again_on_every_pass(self):
        sent, failure, _clock = self.drain([Children.LIVE] * 3 + [Children.DRAINED], (7,), signal_result=False)
        self.assertIsNone(failure)
        self.assertEqual(sent, [(7, signal.SIGTERM)] * 3)

    def test_a_pass_that_finds_the_deadline_gone_signals_nobody_and_the_drain_fails(self):
        def jump(clock):
            clock.now += sv.TERM_GRACE + sv.KILL_GRACE + 1
        sent, failure, _clock = self.drain([Children.LIVE] * 4, (7, 8), on_children=jump)
        self.assertEqual(sent, [])
        self.assertIsInstance(failure, CheckError)
        self.assertRegex(str(failure), 'Could not confirm all children exited before the cleanup deadline')
        self.assertEqual(failure.status, 1)

    def test_children_that_never_exit_end_in_a_failure_after_both_graces(self):
        sent, failure, clock = self.drain([], (7,))
        self.assertRegex(str(failure), 'Could not confirm all children')
        self.assertEqual([sig for _pid, sig in sent], [signal.SIGTERM, signal.SIGKILL])
        self.assertGreaterEqual(clock.now - 1000.0, sv.TERM_GRACE + sv.KILL_GRACE)


@contextlib.contextmanager
def supervised(case):
    """sv.supervise() in this process, and a check that it hands the process back as it found it."""
    handlers = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD)}
    with sv.supervise() as watchdog:
        yield watchdog
    case.assertTrue(watchdog.drained)
    case.assertEqual({number: signal.getsignal(number) for number in handlers}, handlers)
    with case.assertRaises(ChildProcessError):          # nothing is left that is still ours
        sv.child_event()


class RealCommands(unittest.TestCase):
    """`Supervisor.execute` through the one caller the guard allows (toolchain.run), with real processes that are small and short."""

    def setUp(self):
        guard_process(self)
        self.scratch = Path(box.make_scratch_dir('oc-box-scratch-'))
        self.addCleanup(shutil.rmtree, self.scratch, True)

    def run_it(self, watchdog, command, timeout):
        with contextlib.redirect_stdout(io.StringIO()):          # a failed run prints what the child wrote, as workflow-safe lines
            return tc.run(command, ENV, timeout, watchdog, scratch=self.scratch, print_output=False)

    def test_a_command_that_is_past_its_deadline_is_stopped_and_reaped_with_status_124(self):
        with supervised(self) as watchdog:
            with self.assertRaises(CheckError) as caught:
                self.run_it(watchdog, ('/usr/bin/python3', '-I', '-B', str(PRINT_TEXT), 'long'), 0)
            self.assertTrue(watchdog.drained)
        self.assertEqual(caught.exception.status, 124)
        self.assertRegex(str(caught.exception), r'timed out after 0s')
        self.assertEqual(getattr(caught.exception, '__notes__', []), [])

    def test_a_cleanup_that_cannot_be_confirmed_is_a_note_on_the_original_error(self):
        with supervised(self) as watchdog:
            real_drain = watchdog.drain

            def drain_then_fail(process):
                real_drain(process)          # the child really is gone: only the report of it fails
                raise CheckError('the child list could not be read')
            watchdog.drain = drain_then_fail
            with self.assertRaises(CheckError) as caught:
                self.run_it(watchdog, ('/usr/bin/python3', '-I', '-B', str(PRINT_TEXT), 'long'), 0)
        self.assertEqual(caught.exception.status, 124)
        self.assertEqual(caught.exception.__notes__, ['Child cleanup could not be verified: the child list could not be read'])

    def test_a_primary_that_ends_and_leaves_a_live_child_fails_and_the_child_is_killed(self):
        (self.scratch / 'finish-primary').touch()          # the primary ends as soon as the detached child is up
        command = ('/usr/bin/python3', '-I', '-B', str(FIXTURE), str(self.scratch), 'leak')
        with supervised(self) as watchdog:
            with self.assertRaises(CheckError) as caught:
                self.run_it(watchdog, command, 30)
        self.assertEqual(caught.exception.status, 1)
        self.assertRegex(str(caught.exception), 'exited with live children')
        self.assertTrue((self.scratch / 'detached').exists())          # the child was there, and the drain still ended it (the TERM-ignoring child needed the KILL)

    def test_a_command_that_ends_cleanly_returns_its_status_and_output(self):
        with supervised(self) as watchdog:
            output = self.run_it(watchdog, ('/usr/bin/python3', '-I', '-B', str(PRINT_TEXT), 'long'), 30)
        self.assertEqual(output, 'x' * 5000 + '\n')


class SuperviseTests(unittest.TestCase):
    def setUp(self):
        guard_process(self)
        self.before = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGCHLD)}

    def assert_handlers_restored(self):
        self.assertEqual({number: signal.getsignal(number) for number in self.before}, self.before)

    def test_a_platform_without_pidfd_is_refused_before_anything_is_touched(self):
        for missing in ('pidfd_open', 'P_PIDFD'):
            with self.subTest(missing):
                present = {'pidfd_open': os.pidfd_open, 'P_PIDFD': os.P_PIDFD}
                present.pop(missing)
                with mock.patch.object(sv, 'os', types.SimpleNamespace(getpid=os.getpid, **present)), \
                        self.assertRaisesRegex(CheckError, 'Linux pidfd support is required'), sv.supervise():
                    self.fail('supervise must refuse')
        self.assert_handlers_restored()

    def test_a_procfs_child_list_that_is_not_this_threads_is_refused(self):
        elsewhere = Path(tempfile.mkdtemp(prefix='oc-sv-case-'))
        self.addCleanup(shutil.rmtree, elsewhere, True)
        with mock.patch.object(sv, 'CHILDREN', elsewhere / 'children'), \
                self.assertRaisesRegex(CheckError, 'single-threaded supervisor'), sv.supervise():
            self.fail('supervise must refuse')
        self.assert_handlers_restored()

    def test_a_second_thread_is_refused(self):
        stop = threading.Event()
        thread = threading.Thread(target=stop.wait, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        with self.assertRaisesRegex(CheckError, 'single-threaded supervisor'), sv.supervise():
            self.fail('supervise must refuse')
        self.assert_handlers_restored()

    def test_a_waitid_that_answers_for_the_supervisors_own_pid_is_refused(self):
        """The kernel always answers ChildProcessError for the process's own pid; an answer would mean the ownership proof proves nothing."""
        with mock.patch.object(os, 'waitid', return_value=None) as asked, \
                self.assertRaisesRegex(CheckError, 'Could not verify waitid ownership checks'), sv.supervise():
            self.fail('supervise must refuse')
        self.assertEqual(asked.call_args.args[0], os.P_PIDFD)
        self.assert_handlers_restored()

    def test_the_pidfd_of_the_own_pid_check_is_closed_when_the_check_refuses(self):
        def descriptors():
            return len(os.listdir('/proc/self/fd'))
        before = descriptors()
        with mock.patch.object(os, 'waitid', return_value=None), self.assertRaises(CheckError), sv.supervise():
            self.fail('supervise must refuse')
        self.assertEqual(descriptors(), before)
        self.assert_handlers_restored()

    def test_a_process_that_already_has_a_child_is_refused_and_its_handlers_are_put_back(self):
        with mock.patch.object(sv, 'child_event', return_value=event(4242)), \
                self.assertRaisesRegex(CheckError, 'CI supervisor already has children'), sv.supervise():
            self.fail('supervise must refuse')
        self.assert_handlers_restored()

    def test_while_supervising_the_signals_are_latched_and_afterwards_they_are_the_old_ones(self):
        with sv.supervise() as watchdog:
            self.assertEqual(signal.getsignal(signal.SIGTERM), watchdog.latch)
            self.assertEqual(signal.getsignal(signal.SIGCHLD), signal.SIG_DFL)
        self.assert_handlers_restored()

    def test_a_drained_exit_puts_the_subreaper_flag_back_to_what_it_was_and_only_then(self):
        with mock.patch.object(sv, 'prctl', wraps=sv.prctl) as spy:
            with sv.supervise():
                self.assertEqual([call.args[0] for call in spy.call_args_list], [sv.PR_GET_CHILD_SUBREAPER, sv.PR_SET_CHILD_SUBREAPER])
                self.assertEqual(spy.call_args_list[1].args[1], 1)
        self.assertEqual([call.args[0] for call in spy.call_args_list], [sv.PR_GET_CHILD_SUBREAPER, sv.PR_SET_CHILD_SUBREAPER, sv.PR_SET_CHILD_SUBREAPER])
        self.assertEqual(spy.call_args_list[2].args[1], 0)          # what the first call found: this process was no subreaper
        self.assert_handlers_restored()

    def test_an_undrained_supervisor_restores_nothing_not_the_handlers_and_not_the_subreaper_flag(self):
        """When cleanup could not be confirmed, supervise() restores nothing: the process is about to end with the failure. `guard_process` puts it back."""
        with mock.patch.object(sv, 'prctl', wraps=sv.prctl) as spy:
            with sv.supervise() as watchdog:
                watchdog.drained = False
        sets = [call.args[1] for call in spy.call_args_list if call.args[0] == sv.PR_SET_CHILD_SUBREAPER]
        self.assertEqual(sets, [1])          # set on the way in and never cleared
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            self.assertEqual(signal.getsignal(number), watchdog.latch)


if __name__ == '__main__':
    unittest.main()
