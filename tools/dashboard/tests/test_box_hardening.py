"""box.py fix round 1, part 2: process groups and kills, signals in every mode, the output cap, the API surfaces and the
real interfaces of the other streams' modules (no stand-ins)."""

import ast
import contextlib
import errno
import io
import json
import os
import pathlib
import shutil
import signal
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests import box_support as support
from tools.dashboard.tests.box_support import BoundedTestCase
from tools.dashboard.tests.box_support import FAKE_WRAPPER, IMAGE, Scratch, mcp_spec
from tools.dashboard.tests.test_box import refused
from tools.dashboard.tests.test_box_launch import mcp_run, start_mcp_cli

# A Podman that starts a child and waits. The child's process ID goes to the file `@P@` of the directory it is started in, so no path is written into the
# script; box.py's pin of this fake (FAKE_TEMPLATES) is the checksum of exactly this text.
SLEEPING_PODMAN = '#!/bin/sh\n# oc-dashboard-fake-host\nsleep 30 & echo $! > @P@; wait\n'
SLEEPING_PID = '@P@'
STDIN_WRAPPER = '#!/bin/sh\n# oc-dashboard-fake-host\nread answer < /dev/stdin; echo "[$answer]" >> @MARKER@\nexec "$@"\n'
NOEXEC_WRAPPER = '#!/bin/sh\n# oc-dashboard-fake-host\n"$@"\nexit $?\n'          # like distrobox-host-exec: the command is a child of the shell


def alive(pid):
    try:
        with open(f'/proc/{pid}/stat') as handle:
            return handle.read().rsplit(')', 1)[1].split()[0] not in ('Z', 'X')          # X: dead, seen for a moment while init reaps it
    except OSError:
        return False


def wait_dead(pid, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and alive(pid):
        time.sleep(0.05)
    return not alive(pid)


SLEEPER = 'sleep 30 & echo $! > "$0"; wait'          # a shell script pinned by its sha256 in box.SHELL_PINS (the pid file is $0)


class ProcessGroups(BoundedTestCase):
    """P3-3: a signal or a kill reaches the whole group (the wrapper shell, host-spawn, Podman), not the shell alone."""

    def spawn(self, directory):
        pidfile = os.path.join(directory, 'pid')
        proc = box.start(['/usr/bin/sh', '-c', SLEEPER, pidfile], start_new_session=True,
                                stdin=box.DEVNULL, stdout=box.DEVNULL, stderr=box.DEVNULL)
        deadline = time.monotonic() + 5
        while not os.path.exists(pidfile) or not open(pidfile).read().strip():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)
        grandchild = int(open(pidfile).read())
        self.addCleanup(lambda: os.kill(grandchild, signal.SIGKILL) if alive(grandchild) else None)
        box.hold_group(proc)
        self.addCleanup(box.release_group, proc)
        return proc, grandchild

    def test_kill_group_reaches_the_grandchild(self):
        with tempfile.TemporaryDirectory() as d:
            proc, grandchild = self.spawn(d)
            box.kill_group(proc, signal.SIGKILL)
            proc.wait(5)
            self.assertTrue(wait_dead(grandchild))

    def test_terminate_ends_the_whole_group(self):
        with tempfile.TemporaryDirectory() as d:
            proc, grandchild = self.spawn(d)
            box.terminate(proc, grace=2.0)
            self.assertTrue(wait_dead(grandchild))

    def test_the_filters_on_kill_kills_the_group(self):
        with tempfile.TemporaryDirectory() as d:
            proc, grandchild = self.spawn(d)
            scope = box.SignalScope()
            scope.child = proc
            box.kill_child_of(proc, scope)()
            self.assertTrue(wait_dead(grandchild))
            proc.wait(5)

    def taken(self, directory):
        """(scope, child, grandchild) of a child a scope has taken."""
        proc, grandchild = self.spawn(directory)
        box.release_group(proc)
        scope = box.SignalScope()
        scope.take(proc)
        return scope, proc, grandchild

    def test_a_leftover_is_reached_after_the_child_was_collected_and_an_empty_group_is_gone(self):
        with tempfile.TemporaryDirectory() as d:
            scope, proc, grandchild = self.taken(d)
            os.kill(proc.pid, signal.SIGKILL)                                      # the leader alone
            self.assertEqual(proc.wait(5), -signal.SIGKILL)
            self.assertTrue(alive(grandchild) and box.group_alive(proc))
            box.signal_group(proc, signal.SIGTERM)
            self.assertTrue(wait_dead(grandchild))
            deadline = time.monotonic() + 5
            while box.group_alive(proc) and time.monotonic() < deadline:           # until init has collected it
                time.sleep(0.02)
            self.assertRaises(ProcessLookupError, box.signal_group, proc, 0)
            self.assertRaises(ProcessLookupError, box.signal_group, proc, signal.SIGKILL)
            scope.settle()

    def test_a_number_that_belongs_to_another_group_by_now_is_not_signalled(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as e:
            scope, proc, _grandchild = self.taken(d)
            other, _other_grandchild = self.spawn(e)
            self.addCleanup(other.wait, 5)
            self.addCleanup(box.kill_group, other)
            box.kill_group(proc)
            proc.wait(5)
            proc.pid = other.pid                                                   # as if the system had given the number out again
            deadline = time.monotonic() + 5
            while box.group_alive(proc) and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(box.group_alive(proc))
            box.kill_group(proc)
            scope.settle()
            self.assertIsNone(other.poll())

    def test_the_descriptor_ends_with_the_childs_part_in_the_scope(self):
        with tempfile.TemporaryDirectory() as d:
            scope, proc, grandchild = self.taken(d)
            fd = proc.group_fd
            box.kill_group(proc)
            proc.wait(5)
            scope.settle()
            self.assertIsNone(proc.group_fd)
            self.assertRaises(OSError, os.fstat, fd)
            self.assertTrue(wait_dead(grandchild))

    def test_a_thread_that_outlives_the_scope_kills_nothing(self):
        """The scope is left by an error before anybody settled the child: the end of the scope does it."""
        with tempfile.TemporaryDirectory() as d:
            proc, grandchild = self.spawn(d)
            scope = box.SignalScope()
            with self.assertRaisesRegex(RuntimeError, 'interrupted'), scope:
                scope.take(proc)
                kill = box.kill_child_of(proc, scope)
                raise RuntimeError('interrupted')
            self.assertIsNone(scope.child)
            self.assertTrue(wait_dead(grandchild))
            with mock.patch.object(box, 'signal_group') as send:
                kill()
            send.assert_not_called()
            proc.wait(5)

    @contextlib.contextmanager
    def refused_kernel(self, opening=None, sending=None):
        """A kernel that answers the opening of a descriptor or the signal through it with the given error; this one was fine and is asked again."""
        box.require_group_signals.cache_clear()
        self.addCleanup(box.require_group_signals.cache_clear)
        with mock.patch.object(os, 'pidfd_open', side_effect=opening, wraps=os.pidfd_open) as opened, \
                mock.patch.object(signal, 'pidfd_send_signal', side_effect=sending, wraps=signal.pidfd_send_signal):
            yield opened

    def test_a_kernel_without_group_signals_by_descriptor_is_refused(self):
        for broken in ({'opening': OSError(errno.ENOSYS, 'no call')}, {'sending': OSError(errno.EINVAL, 'no flag')}):
            with self.subTest(broken), self.refused_kernel(**broken):
                before, handlers = os.listdir('/proc/self/fd'), [signal.getsignal(n) for n in box.SignalScope.NUMBERS]
                with self.assertRaisesRegex(box.BoxError, r'no (call|flag).*needs that: Linux 6\.9 or newer') as raised, box.SignalScope():
                    self.fail('the scope was entered')
                self.assertEqual(raised.exception.code, 1)
                self.assertIsNone(box.SignalScope.current)
                self.assertEqual([signal.getsignal(n) for n in box.SignalScope.NUMBERS], handlers)
                self.assertEqual(len(os.listdir('/proc/self/fd')), len(before))
                with mock.patch.object(box, '_communicate') as communicate:
                    self.assertRaisesRegex(box.BoxError, 'Linux 6', box.run_command, box.host_command(['/usr/bin/podman', 'version']), timeout=5)
                communicate.assert_not_called()

    def test_every_command_that_starts_something_refuses_such_a_system_first(self):
        with Scratch() as s:
            s.ready()
            s.log.write_text('')
            before = sorted(os.listdir(s.base))
            errors = (OSError(errno.EINVAL, 'no flag'), PermissionError(errno.EPERM, 'call filter'))
            for argv in (['mcp'], ['mcp-cli', 'list-sections'], ['run', 'package', '--', '/opt/node/bin/node', '--version'], ['canary'],
                         ['generator-cache']):
                for error in errors:
                    with self.subTest(argv, error=error), self.refused_kernel(sending=error):
                        status, err = self.main(argv)
                        self.assertEqual(status, 1)
                        self.assertRegex(err, 'cannot signal a process group through a descriptor.*Linux 6[.]9 or newer.*seccomp')
                        self.assertEqual((s.calls(), sorted(os.listdir(s.base))), ([], before))
            with self.refused_kernel(sending=errors[0]):
                self.assertRaisesRegex(box.BoxError, 'cannot signal a process group', box.Session.start, s.base)
                self.assertEqual(sorted(os.listdir(s.base)), before)
                self.assertRaisesRegex(box.BoxError, 'cannot signal a process group', box.HostRunner().podman, ['images'], timeout=5)
                self.assertEqual(s.calls(), [])

    def main(self, argv):
        streams = [io.TextIOWrapper(io.BytesIO()) for _ in range(3)]
        with mock.patch.object(sys, 'stdin', streams[0]), mock.patch.object(sys, 'stdout', streams[1]), mock.patch.object(sys, 'stderr', streams[2]):
            status = box.main(argv)
            streams[2].flush()
        return status, streams[2].buffer.getvalue().decode()

    def test_a_command_that_starts_nothing_works_on_such_a_system(self):
        with self.refused_kernel(opening=OSError(errno.ENOSYS, 'no call')) as opened:
            for argv, text in (([], 'usage: '), (['--help'], 'unknown command'), (['mcp-cli', 'no-such'], ''), (['run'], 'usage: '),
                               (['image'], 'usage: '), (['clean-scratch', '--hours', '1'], 'usage: ')):
                with self.subTest(argv):
                    status, err = self.main(argv)
                    self.assertEqual(status, 2)
                    self.assertIn(text, err)
                    self.assertNotIn('descriptor', err)
            opened.assert_not_called()

    def test_a_process_that_leads_no_group_is_enough_to_know_the_flag(self):
        with self.refused_kernel(sending=ProcessLookupError()):
            box.require_group_signals()
        with mock.patch.object(os, 'pidfd_open') as again:
            box.require_group_signals()                                            # a success is remembered
        again.assert_not_called()

    def test_a_child_without_a_descriptor_is_ended_and_collected(self):
        """The check passed, but there is no free descriptor when the child has started."""
        with mock.patch.object(os, 'pidfd_open', side_effect=OSError(errno.EMFILE, 'none free')):
            for number in (signal.SIGKILL, None):                                  # it is killed, or it is gone already
                with self.subTest(number):
                    proc, scope = box.start(['/usr/bin/sleep', '30'], start_new_session=True), box.SignalScope()
                    with contextlib.nullcontext() if number else mock.patch.object(os, 'killpg', side_effect=lambda *_a: proc.kill() or self.gone()):
                        self.assertRaisesRegex(box.BoxError, 'was sent SIGKILL.*none free', scope.take, proc)
                    self.assertEqual(proc.returncode, -signal.SIGKILL)
                    self.assertIsNone(scope.child)
                    self.assertFalse(box.group_alive(proc))
                    self.assertRaises(ProcessLookupError, box.signal_group, proc, 0)

    def gone(self):
        raise ProcessLookupError

    def test_a_child_that_cannot_be_killed_does_not_hold_up_the_refusal(self):
        proc = types.SimpleNamespace(pid=1, returncode=None, wait=mock.Mock(side_effect=box.TimeoutExpired('x', 5)))
        with mock.patch.object(os, 'pidfd_open', side_effect=OSError(errno.EMFILE, 'none free')), mock.patch.object(os, 'waitid'), \
                mock.patch.object(os, 'killpg') as killpg:
            self.assertRaisesRegex(box.BoxError, 'was sent SIGKILL', box.hold_group, proc)
        killpg.assert_called_once_with(1, signal.SIGKILL)
        proc.wait.assert_called_once_with(box.LAST_READ_SECONDS)

    def test_the_number_of_a_group_is_used_in_one_place_only(self):
        tree = ast.parse(pathlib.Path(box.__file__).read_text(encoding='utf-8'))
        users = [f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
                 for n in ast.walk(f) if isinstance(n, ast.Attribute) and n.attr == 'killpg']
        self.assertEqual(users, ['kill_unheld_group'])

    def test_the_number_is_not_used_for_a_child_that_was_collected_or_is_held(self):
        noted, unnoted = (box.start(['/usr/bin/sleep', '0'], start_new_session=True) for _ in range(2))
        noted.wait(5)
        os.waitpid(unnoted.pid, 0)                                                 # as a wait that was interrupted before it noted the status
        self.assertIsNone(unnoted.returncode)
        held = box.start(['/usr/bin/sleep', '30'], start_new_session=True)
        self.addCleanup(held.wait, 5)
        self.addCleanup(held.kill)
        box.hold_group(held)
        self.addCleanup(box.release_group, held)
        with mock.patch.object(os, 'killpg') as killpg:
            for proc in (noted, unnoted, held):
                box.kill_unheld_group(proc)
        killpg.assert_not_called()
        self.assertEqual(unnoted.wait(5), 0)                                       # Popen finds nothing to collect and says 0

    def test_ctrl_c_before_the_group_of_a_host_command_is_held_ends_the_whole_group(self):
        """Nobody owns the signals here, so Ctrl-C raises: while the descriptor is opened, or right on the way there."""
        for wrapper_text in ('#!/bin/sh\n# oc-dashboard-fake-host\nexec "$@"\n', NOEXEC_WRAPPER):
            for owner, name in ((os, 'pidfd_open'), (box, 'hold_group')):
                with self.subTest(name, wrapper=wrapper_text), box.isolated_registry():
                    program, wrapper, pidfile = self.sleeping_host(wrapper_text)

                    def interrupt(*_args):
                        deadline = time.monotonic() + 5
                        while not os.path.exists(pidfile) or not open(pidfile).read().strip():
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(0.02)
                        raise KeyboardInterrupt
                    box.require_group_signals()                                    # asked before: only the child's descriptor is interrupted
                    with box.fake_host(wrapper, program):
                        command = box.host_command([box.PODMAN, 'ps'], wrapper=True)
                        patch = mock.patch.object(os, 'pidfd_open', interrupt) if owner is os else mock.patch.object(box, 'hold_group', interrupt)
                        with patch, self.assertRaises(KeyboardInterrupt):
                            box.run_command(command, timeout=20, cwd=os.path.dirname(pidfile))
                    grandchild = int(open(pidfile).read())
                    self.addCleanup(lambda pid=grandchild: os.kill(pid, signal.SIGKILL) if alive(pid) else None)
                    self.assertTrue(wait_dead(grandchild))

    def test_ctrl_c_in_the_start_itself_passes_through(self):
        class Folder:
            def __fspath__(self):                                                  # asked for before anything runs
                raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            box.run_command(box.git_command('/', ['--version']), timeout=5, cwd=Folder())

    def sleeping_host(self, wrapper_text):
        """(program, wrapper, pid file) of a fake host whose Podman, started in the directory of the pid file, starts a child and waits."""
        top = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(shutil.rmtree, top, True)
        program, wrapper, pidfile = (os.path.join(top, name) for name in ('podman', 'distrobox-host-exec', SLEEPING_PID))
        for name, text in ((program, SLEEPING_PODMAN), (wrapper, wrapper_text)):
            with open(name, 'w') as stream:
                stream.write(text)
            os.chmod(name, 0o755)
        return program, wrapper, pidfile

    def test_a_timed_out_host_command_is_killed_with_its_children(self):
        with box.isolated_registry():
            program, wrapper, pidfile = self.sleeping_host('#!/bin/sh\n# oc-dashboard-fake-host\nexec "$@"\n')
            with box.fake_host(wrapper, program), mock.patch.object(box, 'hold_group', wraps=box.hold_group) as hold:
                command = box.host_command([box.PODMAN, 'ps'], wrapper=True)
                status, _, _ = box.run_command(command, timeout=1.0, cwd=os.path.dirname(pidfile))
            self.assertEqual(status, 124)
            self.assertIsNone(hold.call_args.args[0].group_fd)                     # given back, although no scope did it
            grandchild = int(open(pidfile).read())
            self.assertTrue(wait_dead(grandchild))

    def test_mcp_through_a_wrapper_that_does_not_exec_leaves_no_podman_behind(self):
        for conf in ({'hang': True}, {'hang': True, 'ignore_term': True}):
            with Scratch() as s:
                s.ready()
                s.wrapper.write_text(NOEXEC_WRAPPER)
                read_end, write_end = os.pipe()
                client_in = os.fdopen(read_end, 'rb')
                timer = threading.Timer(1.5, os.kill, (os.getpid(), signal.SIGTERM))
                timer.start()
                try:
                    status, _ = mcp_run(s, client_in, conf=conf)
                finally:
                    timer.cancel()
                    os.close(write_end)
                    client_in.close()
                self.assertEqual(status, 128 + signal.SIGTERM)
                pids = [row['pid'] for row in s.starts()]
                self.assertTrue(pids)
                for pid in pids:
                    self.assertTrue(wait_dead(pid), f'the fake Podman {pid} outlived box.py ({conf})')

    def test_a_relay_kill_ends_podman_not_only_the_shell(self):
        with Scratch() as s:
            s.ready()
            s.wrapper.write_text(NOEXEC_WRAPPER)

            def relay(client_in, client_out, server_in, server_out, on_kill=None, log=None):
                time.sleep(0.5)
                on_kill()
                return 3
            s.mcp_filter.relay = relay
            status, _ = mcp_run(s, io.BytesIO(b''), conf={'hang': True})
            self.assertEqual(status, 3)
            for row in s.starts():
                self.assertTrue(wait_dead(row['pid']))
            self.assertEqual(s.containers(), {})

    def test_the_container_is_removed_by_name_even_when_listing_fails(self):
        with Scratch() as s:
            session = box.Session.start(s.base)
            s.add_container(session)
            s.set_conf({'ps_status': 1})
            self.assertFalse(session.finish())
            self.assertEqual(s.containers(), {})                       # gone by name
            rm = [c for c in s.calls() if c['args'][:1] == ['rm']]
            self.assertEqual(rm[0]['args'][-1], session.name)


@contextlib.contextmanager
def sigterm_blocked():
    """A child started meanwhile inherits the mask, so SIGTERM does not end it: it stands for a program that ignores the signal."""
    before = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


class Signals(BoundedTestCase):
    """P3-2: SIGTERM, SIGINT and SIGHUP end mcp-cli and run as they end mcp."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready()
        self.s.wrapper.write_text(NOEXEC_WRAPPER)

    def signal_after(self, number, call):
        timer = threading.Timer(1.5, os.kill, (os.getpid(), number))
        timer.start()
        try:
            return call()
        finally:
            timer.cancel()

    def check_clean(self):
        self.assertEqual(self.s.containers(), {})
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
        self.assertEqual(os.listdir(self.s.base / 'run'), [])
        for row in self.s.starts():
            self.assertTrue(wait_dead(row['pid']))

    def test_mcp_cli_sigterm_sighup_and_sigint(self):
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            before = {n: signal.getsignal(n) for n in box.SignalScope.NUMBERS}
            status, _, _ = self.signal_after(number, lambda: start_mcp_cli(self.s, ['list-sections'], sleep=60))
            self.assertEqual(status, 128 + number)
            self.check_clean()
            self.assertEqual({n: signal.getsignal(n) for n in box.SignalScope.NUMBERS}, before)

    def test_run_sigterm_sighup_and_sigint(self):
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            self.s.set_conf({'sleep': 60})
            status = self.signal_after(number, lambda: box.cmd_run(['package', '--', '/opt/node/bin/node'],
                                                                   stdout=io.BytesIO(), stderr=io.BytesIO()))
            self.assertEqual(status, 128 + number)
            self.check_clean()

    def test_a_child_that_ignores_sigterm_is_killed_after_the_grace_and_the_status_names_the_first_signal(self):
        calls = {'run': lambda: box.cmd_run(['package', '--', '/opt/node/bin/node'], stdout=io.BytesIO(), stderr=io.BytesIO()),
                 'mcp-cli': lambda: start_mcp_cli(self.s, ['list-sections'], sleep=60)[0]}
        for name, call in calls.items():
            with self.subTest(command=name), sigterm_blocked(), mock.patch.object(box.SignalScope, 'FORCE_AFTER_DIRECT', 0.5):
                self.s.set_conf({'sleep': 60})
                begun = time.monotonic()
                self.assertEqual(self.signal_after(signal.SIGHUP, call), 128 + signal.SIGHUP)
                self.assertLess(time.monotonic() - begun, 20)
                self.check_clean()

    def test_the_client_is_killed_before_a_removal_that_may_hang(self):
        calls = {'run': lambda: box.cmd_run(['package', '--', '/opt/node/bin/node'], stdout=io.BytesIO(), stderr=io.BytesIO()),
                 'mcp-cli': lambda: start_mcp_cli(self.s, ['list-sections'], sleep=60)[0]}
        real = box.remove_named
        for name, call in calls.items():
            with self.subTest(command=name), sigterm_blocked(), mock.patch.object(box.SignalScope, 'FORCE_AFTER_DIRECT', 0.5):
                ended = []

                def remove(container, *, deadline):
                    ended.append(all(wait_dead(row['pid'], seconds=2) for row in self.s.starts()))
                    return real(container, deadline=deadline)
                self.s.set_conf({'sleep': 60})
                with mock.patch.object(box, 'remove_named', remove):
                    self.assertEqual(self.signal_after(signal.SIGTERM, call), 128 + signal.SIGTERM)
                self.assertTrue(ended and all(ended), ended)

    def test_a_child_that_was_waited_for_is_no_target_while_its_session_is_removed(self):
        targets, real = [], box.remove_session_containers

        def remove(session_id, *, deadline):
            targets.append(box.SignalScope.current.child)
            return real(session_id, deadline=deadline)
        read_end, write_end = os.pipe()
        os.close(write_end)
        with os.fdopen(read_end, 'rb') as client_in, mock.patch.object(box, 'remove_session_containers', remove):
            box.cmd_run(['package', '--', '/opt/node/bin/node'], stdout=io.BytesIO(), stderr=io.BytesIO())
            start_mcp_cli(self.s, ['list-sections'])
            box.cmd_mcp([], client_in=client_in, client_out=io.BytesIO())
        self.assertEqual(targets, [None] * 3)

    def test_output_over_the_cap_kills_nothing_once_the_child_was_waited_for(self):
        kills = []

        class Late(box.CappedStream):
            """A reader that finds the output too long only after the child has ended."""

            def join(self, timeout=None):
                super().join(timeout)
                with mock.patch.object(box, 'signal_group') as send:
                    self.on_cap()
                kills.append(send.call_count)
        with mock.patch.object(box, 'CappedStream', Late):
            start_mcp_cli(self.s, ['list-sections'])
        self.assertEqual(kills, [0, 0])

    def test_the_filter_of_mcp_kills_nothing_once_the_child_was_waited_for(self):
        late = []

        def relay(_client_in, _client_out, _server_in, _server_out, on_kill=None, log=None):
            late.append(on_kill)
            return 0
        self.s.mcp_filter.relay = relay
        self.assertEqual(box.cmd_mcp([], client_in=io.BytesIO(), client_out=io.BytesIO()), 0)
        with mock.patch.object(box, 'signal_group') as send:
            late[0]()
        send.assert_not_called()

    def test_mcp_collects_its_child_only_after_the_last_signal_to_the_group(self):
        """A child that ended is watched for two seconds, while the filter still runs: uncollected, it keeps its number."""
        seen, real = [], box.terminate

        def terminate(child):
            seen.append((child.returncode, box.ended_status(child)))
            real(child)
            seen.append(child.returncode)
        read_end, write_end = os.pipe()
        with os.fdopen(read_end, 'rb') as client_in, mock.patch.object(box, 'terminate', terminate):
            try:
                status, _ = mcp_run(self.s, client_in, conf={'run_fail': 3})
            finally:
                os.close(write_end)
        self.assertEqual((status, seen), (3, [(None, 3), 3]))

    def test_the_end_of_mcp_does_not_wait_for_a_child_that_has_ended(self):
        """An ended child that nobody collected counts as alive for group_alive: no end may wait its two seconds for that."""
        for name, conf, limit in (('the client closes', {}, 1.0), ('the server ends first', {'run_fail': 3}, 1.0),
                                  ('the server must be killed', {'hang': True, 'ignore_term': True}, 3.0)):          # two seconds of grace, then at once
            with self.subTest(name):
                self.s.wrapper.write_text(FAKE_WRAPPER)          # it runs Podman by exec: the child itself ignores SIGTERM, not a process below it
                marks, real_terminate, real_remove = [], box.terminate, box.remove_session_containers

                def terminate(child):
                    marks.append(time.monotonic())
                    real_terminate(child)

                def remove(session_id, *, deadline):
                    marks.append(time.monotonic())
                    return real_remove(session_id, deadline=deadline)
                with mock.patch.object(box, 'terminate', terminate), mock.patch.object(box, 'remove_session_containers', remove):
                    mcp_run(self.s, io.BytesIO(b''), conf=conf)
                self.assertLess(marks[1] - marks[0], limit)

    def test_the_status_of_a_child_is_read_without_collecting_it(self):
        child = box.start(['/usr/bin/sleep', '30'], start_new_session=True)
        self.assertIsNone(box.ended_status(child))
        box.kill_group(child)
        deadline = time.monotonic() + 5
        while box.ended_status(child) is None and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual((box.ended_status(child), child.returncode), (-signal.SIGKILL, None))
        self.assertEqual((child.wait(5), box.ended_status(child)), (-signal.SIGKILL, -signal.SIGKILL))

    def test_a_wait_that_ran_out_names_its_limit_not_the_last_turn(self):
        def never(timeout):
            time.sleep(timeout)
            raise box.TimeoutExpired('x', timeout)
        for signalled, limit in ((False, 0.5), (True, 0.3)):
            with self.subTest(signalled=signalled):
                scope = box.SignalScope()
                scope.first_at = time.monotonic() if signalled else None
                with self.assertRaises(box.TimeoutExpired) as caught:
                    scope.wait(never, 0.5, 0.3)
                self.assertEqual(caught.exception.timeout, limit)

    def test_a_scope_without_a_child_has_nothing_to_settle(self):
        scope = box.SignalScope()
        with mock.patch.object(box, 'signal_group') as send:
            scope.settle()
        self.assertIsNone(scope.child)
        send.assert_not_called()

    def test_what_a_wrapper_left_running_stays_reachable_until_it_ends_or_is_killed(self):
        with tempfile.TemporaryDirectory() as d:
            for number, seconds in ((signal.SIGKILL, 10), (None, 0.3)):          # a signal ends it, or the limit does
                with self.subTest(signal=number):
                    pidfile, scope = os.path.join(d, str(seconds)), box.SignalScope()
                    proc = box.start(['/usr/bin/sh', '-c', SLEEPER, pidfile], start_new_session=True,
                                     stdin=box.DEVNULL, stdout=box.DEVNULL, stderr=box.DEVNULL)
                    scope.take(proc)
                    deadline = time.monotonic() + 5
                    while not os.path.exists(pidfile) or not open(pidfile).read().strip():
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(0.02)
                    grandchild = int(open(pidfile).read())
                    os.kill(proc.pid, signal.SIGKILL)                              # the shell alone
                    proc.wait(5)
                    self.assertTrue(alive(grandchild))
                    timer = threading.Timer(0.3, lambda: box.kill_group(scope.child))
                    if number is not None:
                        timer.start()
                        self.addCleanup(timer.cancel)
                    begun = time.monotonic()
                    scope.settle(seconds)
                    self.assertLess(time.monotonic() - begun, 5)
                    self.assertIsNone(scope.child)
                    self.assertTrue(wait_dead(grandchild))

    def test_the_wait_leaves_a_child_that_ends_in_time_alone_and_never_exceeds_the_normal_limit(self):
        scope = box.SignalScope()
        scope.take(box.start(['/usr/bin/sleep', '30'], start_new_session=True))
        scope.handler(signal.SIGHUP, None)
        self.assertEqual(scope.wait(scope.child.wait, 20), -signal.SIGTERM)            # it ended by itself: nothing raised, nothing to kill
        scope.settle()
        with sigterm_blocked():
            child = box.start(['/usr/bin/sleep', '30'], start_new_session=True)
        scope.take(child)
        begun = time.monotonic()
        with self.assertRaises(box.TimeoutExpired):
            scope.wait(child.wait, 0.5)                                                # long before the grace is over
        self.assertLess(time.monotonic() - begun, box.SignalScope.FORCE_AFTER / 2)
        box.kill_group(child)
        child.wait(30)
        scope.settle()

    def test_a_signal_during_the_create_does_not_start_the_box(self):
        scope = box.SignalScope()
        with scope:
            scope.handler(signal.SIGTERM, None)
            self.assertTrue(scope.stop.is_set())
            self.assertEqual(scope.status(), 128 + signal.SIGTERM)


class OutputCap(BoundedTestCase):
    """P3-1: the cap counts what is written, after decoding and replacement."""

    def stream(self, data, cap):
        sink, hits = io.BytesIO(), []
        reader = box.CappedStream(io.BytesIO(data), sink, cap, lambda: hits.append(1))
        reader.run()
        return sink.getvalue(), reader, hits

    def test_invalid_bytes_replaced_by_three_bytes_still_fit_the_cap(self):
        out, reader, hits = self.stream(b'\xff' * 1000, 100)
        self.assertLessEqual(len(out), 100)
        self.assertTrue(reader.truncated)
        self.assertEqual(hits, [1])
        out.decode('utf-8')

    def test_a_cut_never_splits_a_character(self):
        for cap, expected in ((4, 'éé'), (3, 'é'), (1, ''), (0, '')):
            out, reader, _ = self.stream('ééé'.encode(), cap)
            self.assertEqual(out.decode('utf-8'), expected)
            self.assertTrue(reader.truncated)

    def test_output_that_fits_is_not_truncated(self):
        out, reader, hits = self.stream(b'hello\nworld\n', 100)
        self.assertEqual((out, reader.truncated, hits), (b'hello\nworld\n', False, []))

    def test_endless_stripped_input_is_bounded_by_the_raw_cap_too(self):
        out, reader, _ = self.stream(b'\x07' * 1000, 10)
        self.assertEqual(out, b'')
        self.assertTrue(reader.truncated)

    def test_end_to_end_4_mib_of_invalid_bytes(self):
        with Scratch() as s:
            s.ready()
            status, out, _ = start_mcp_cli(s, ['list-sections'], stdout_repeat={'hex': 'ff' * 1024, 'times': 1500})
            self.assertLessEqual(len(out), box.CLI_STDOUT_CAP)
            self.assertNotEqual(status, 0)
            out.decode('utf-8')


class ApiSurfaces(BoundedTestCase):
    """P3-6 and P3-12."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def test_extra_env_names_are_an_allowlist(self):
        box.host_command([box.PODMAN, 'ps'], extra_env=(('http_proxy', 'http://x'),))
        for name in ('CONTAINERS_CONF_OVERRIDE', 'CONTAINERS_CONF', 'HOME', 'PATH', 'LD_PRELOAD', 'XDG_RUNTIME_DIR',
                     'DOCKER_HOST', 'CONTAINERS_STORAGE_CONF', 'a b', ''):
            refused(self, box.host_command, [box.PODMAN, 'ps'], extra_env=((name, '/tmp/x'),))

    def test_the_host_podman_runner_refuses_boxes_and_free_mounts(self):
        host = box.HostRunner()
        for args in (['run', '--privileged', '--network=host', '-v', '/:/host:rw', 'x'], ['create', 'x'], ['exec', 'x', 'sh'],
                     ['start', 'x'], ['volume', 'create'], ['system', 'reset'], ['kill', 'x'], ['cp', 'a', 'b'], ['save', 'x'],
                     ['container', 'run', 'x'], ['image', 'build', '.'], ['unshare', '/bin/sh'], ['unshare', '/usr/bin/podman', 'run', 'x'],
                     ['unshare', '/usr/bin/podman', 'image', 'mount', 'latest'], ['image'], [], ['--root=/x', 'ps']):
            with self.subTest(args=args):
                refused(self, host.podman, args, timeout=5)
        self.assertEqual(self.s.calls(), [])
        for args in (['build', '-v', '/:/h', '.'], ['build', '--volume=/:/h', '.'], ['build', '--mount=type=bind,src=/,dst=/h', '.'],
                     ['build', '--network=host', '.'], ['build', '--security-opt', 'seccomp=unconfined', '.'],
                     ['build', '--cap-add=all', '.'], ['build', '--userns=host', '.'], ['build', '--secret=id=x', '.'],
                     ['build', '--device=/dev/fuse', '.'], ['build', '--ipc=host', '.'], ['build', '-v/:/h', '.']):
            with self.subTest(args=args):
                refused(self, host.podman, args, timeout=5)
        self.assertEqual(self.s.calls(), [])

    def test_the_host_podman_runner_allows_what_images_py_asks_for(self):
        with support.restored_lane_modules():
            # The real `images`, imported here: the Scratch of setUp has put a stand-in in sys.modules, and restored_lane_modules has set that stand-in as the package's
            # attribute, which `from tools.dashboard import images` reads first. Take both away, so that the import system imports the module from its file whatever
            # test ran before (run-1 fix round 7: this file passes when it runs alone). Both are put back when the block ends.
            from tools import dashboard
            for name in ('images', 'toolchain'):
                sys.modules.pop(f'tools.dashboard.{name}', None)
            delattr(dashboard, 'images')
            delattr(dashboard, 'toolchain')
            from tools.dashboard import images
            self.assertTrue(hasattr(images, 'build_argv'))
        host = box.HostRunner()
        tag = 'localhost/oc-dashboard-userspace:local'
        build_tag = 'localhost/oc-dashboard-userspace:build-' + 'a' * 12
        work = os.path.join(box.default_persistent(), 'build', 'image-abc')
        os.makedirs(os.path.dirname(work), mode=0o700, exist_ok=True)         # the build writes its --iidfile here
        pathlib.Path(work + '.Containerfile').write_text('FROM scratch\n')
        build = images.build_argv('userspace', containerfile=work + '.Containerfile', context=work + '/context', tag=build_tag, iidfile=work + '.iid')
        # the build's own output (its last line, the image ID) is what makes the ID one this process may tag and remove
        calls = [build,
                 ['image', 'inspect', '--format', '{{.Id}}', build_tag], ['tag', IMAGE, tag], ['rmi', build_tag],
                 ['unshare', '/usr/bin/podman', 'image', 'mount', IMAGE], ['unshare', '/usr/bin/podman', 'image', 'unmount', IMAGE],
                 ['image', 'inspect', '--format', '{{json .Config}}', IMAGE], ['rmi', IMAGE]]
        for args in calls:
            with self.subTest(args=args[:2]):
                self.assertEqual(host.podman(args, timeout=10).status, 0)
        with self.subTest(refused='the pull images.py used to ask for, and the build on the old pasta network'):
            self.assertIn('egress relay', refused(self, host.podman, ['pull', '--quiet', 'docker.io/library/ubuntu@sha256:' + 'a' * 64], timeout=10))
            self.assertIn('egress relay', refused(self, host.podman, [box.IMAGE_BUILD_NETWORK if w == '--network=none' else w for w in build], timeout=10))
        for args in (['tag', 'e' * 64, tag], ['rmi', 'e' * 64], ['rmi', '--force', IMAGE], ['rmi', tag], ['rmi', 'localhost/devbox:latest']):
            with self.subTest(refused=args):
                refused(self, host.podman, args, timeout=5)

    def test_the_tree_hasher_modes_are_a_closed_list(self):
        host = box.HostRunner()
        self.s.make_repo()
        for mode in ('--exec', '--root /', '-x', 'bogus'):
            refused(self, host.tree_hash, mode, '/mnt/x', timeout=5)
        self.assertEqual(self.s.calls(), [])

    def test_no_subprocess_stdin_is_inherited(self):
        """distrobox-host-exec reads a Y/n answer from stdin to install host-spawn: every host process gets /dev/null or a pipe."""
        self.s.ready()
        with box.observe_spawns() as spawned:
            start_mcp_cli(self.s, ['list-sections'])
            box.cmd_run(['package', '--', '/opt/node/bin/node'], stdout=io.BytesIO(), stderr=io.BytesIO())
            box.run_command(box.host_command([box.PODMAN, 'ps']), timeout=10)
        seen = [kwargs.get('stdin') for _argv, kwargs in spawned]
        self.assertTrue(seen)
        self.assertEqual([x for x in seen if x not in (box.DEVNULL, box.PIPE)], [])

    def test_the_start_of_a_one_shot_box_has_stdin_from_devnull(self):
        self.s.ready()
        with box.observe_spawns() as spawned:
            start_mcp_cli(self.s, ['list-sections'])
            box.cmd_run(['package', '--', '/opt/node/bin/node'], stdout=io.BytesIO(), stderr=io.BytesIO())
        starts = [kwargs.get('stdin') for argv, kwargs in spawned if 'start' in list(argv)]
        self.assertEqual(starts, [box.DEVNULL, box.DEVNULL])

    def test_the_wrapper_cannot_ask_to_install_host_spawn(self):
        """The one-shot start would hang on or answer the wrapper's prompt if stdin were a terminal: a fake wrapper that reads stdin sees EOF."""
        self.s.ready()
        marker = self.s.root / 'stdin-seen'
        self.s.wrapper.write_text(STDIN_WRAPPER.replace('@MARKER@', str(marker)))
        start_mcp_cli(self.s, ['list-sections'])
        self.assertEqual(set(marker.read_text().split()), {'[]'})


class RealModules(BoundedTestCase):
    """The other streams' real modules with no stand-ins: their interfaces as they are today."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='oc-box-real-mod-')
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(os.path.realpath(self.tmp.name))
        (self.root / 'home').mkdir()
        pw = types.SimpleNamespace(pw_dir=str(self.root / 'home'))
        self.patches = [mock.patch.object(box.pwd, 'getpwuid', lambda uid: pw)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        # The pop is for this test only: the same module object goes back into sys.modules afterwards. A pop that is never undone leaves
        # sys.modules['tools.dashboard.toolchain'] a different module from the one every other test file imported at its top, and the executor
        # (which accepts a supervised run only from that module's own `run`) then refuses the others' toolchain runs.
        self.enterContext(support.restored_lane_modules())
        sys.modules.pop('tools.dashboard.toolchain', None)

    def test_the_names_box_py_uses_exist(self):
        from tools.dashboard import images, mcp_filter, svelte_docs, toolchain
        for module, names in ((toolchain, ('persistent_dir', 'node_dir', 'CheckError', 'NODE_VERSION')),
                              (images, ('local_record', 'verify', 'build', 'CheckError', 'build_argv')),
                              (mcp_filter, ('relay',)), (svelte_docs, ('gate_check', 'main'))):
            for name in names:
                self.assertTrue(hasattr(module, name), f'{module.__name__}.{name}')
        import inspect
        self.assertEqual(list(inspect.signature(mcp_filter.relay).parameters)[:6],
                         ['client_in', 'client_out', 'server_in', 'server_out', 'on_kill', 'log'])
        self.assertLessEqual({'tree', 'rev', 'today'}, set(inspect.signature(svelte_docs.gate_check).parameters))
        self.assertTrue(issubclass(images.CheckError, RuntimeError))
        self.assertIs(images.CheckError, toolchain.CheckError)

    def test_an_absent_persistent_directory_is_refused_with_the_provision_command(self):
        os.chdir('/')
        repo = self.root / 'repo'
        (repo / 'apps' / 'dashboard').mkdir(parents=True)
        previous = os.getcwd()
        os.chdir(repo / 'apps' / 'dashboard')
        self.addCleanup(os.chdir, previous)
        with mock.patch.object(box, 'REPO_ROOT', repo):
            message = refused(self, box.preflight)
        self.assertIn('provision', message)

    def test_a_missing_images_json_names_the_build_command(self):
        toolchain = box.import_lane('toolchain')
        base = self.root / 'home' / '.local' / 'share' / 'oc-sandbox-dashboard'
        base.mkdir(parents=True, mode=0o700)
        (base / toolchain.PERSISTENT_MARKER).write_text('x')
        os.chmod(base, 0o700)
        message = refused(self, box.verified_image, 'userspace')
        self.assertIn('box.py image build userspace', message)

    def test_the_real_svelte_docs_check_rejects_a_junk_snapshot_through_box_py(self):
        with Scratch() as s, support.restored_lane_modules():               # the pops below are undone when the test ends
            sys.modules.pop('tools.dashboard.svelte_docs', None)
            sys.modules.pop('tools.dashboard.gate', None)
            s.ready(snapshot={'svelte-docs.lock': b'{}', 'manifest.json': b'{}', 'sections.json': b'{}',
                              'pages/docs/svelte/a.txt': b'x\n'})
            sys.modules.pop('tools.dashboard.svelte_docs', None)
            run = s.base / 'run' / ('4' * 32)
            run.mkdir(mode=0o700)
            copy = box.build_served_copy(s.repo, run)
            message = refused(self, box.check_served_copy, run, copy)
            self.assertIn('svelte-docs check', message)

    def test_the_real_filter_and_gate_check_agree_with_the_call_shapes(self):
        from tools.dashboard import svelte_docs
        with Scratch() as s:
            s.make_repo()
            self.assertEqual(svelte_docs.gate_check(str(s.repo), rev='HEAD', today=None), [])


if __name__ == '__main__':
    unittest.main()
