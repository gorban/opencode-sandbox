"""SystemExit, KeyboardInterrupt and the other exits that are not an Exception are never caught and dropped by accident.

The relay threads (mcp_filter.py) must fail closed on every exit, and the code of the four modules of the lane's gate tools must not hold
a handler that catches `BaseException`, a bare `except:` or `SystemExit` without raising it again. `mcp_filter._call_quietly`, which calls
the caller's callbacks, drops SystemExit off the main thread only (the R3-N2 and R4-N2 tests of test_mcp_filter_relay.py send SystemExit
and KeyboardInterrupt through every callback and require that nothing escapes a relay thread), and raises it again on the main thread,
where mcp_filter.main calls relay() and a SystemExit ends the process. These tests pin what each kind of exit does in each place:

  * an Exception or KeyboardInterrupt in the body of a relay thread is recorded as a failure and goes no further (as before);
  * SystemExit or another exit that is not an Exception is recorded as a failure and then raised again, which only ends the thread;
  * svelte_docs.main turns argparse's exit status into its return value without catching SystemExit, and a SystemExit or
    KeyboardInterrupt raised by a command goes through it."""

import ast
import contextlib
import io
import json
import os
import pathlib
import sys
import threading
import unittest
from unittest import mock

from tools.dashboard import mcp_filter as mf, svelte_docs as sd

DASHBOARD = pathlib.Path(__file__).resolve().parents[1]
MODULES = ('mcp_filter.py', 'svelte_docs.py', 'lock_review.py', 'generate.py')
# (module, function): a handler that is allowed to drop SystemExit unconditionally (none: _call_quietly drops it only off the main thread,
# and its handler holds a raise)
DROPS_SYSTEM_EXIT = set()


def catches_system_exit(handler):
    kind = handler.type
    if kind is None:
        return True
    names = []
    for node in ast.walk(kind):
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
    return 'BaseException' in names or 'SystemExit' in names


def handler_raises(handler):
    return any(isinstance(node, ast.Raise) for node in ast.walk(handler))


class NoHandlerDropsAnExitByAccident(unittest.TestCase):
    def test_every_handler_of_baseexception_or_systemexit_raises_again_or_is_the_named_one(self):
        found = []
        for name in MODULES:
            tree = ast.parse((DASHBOARD / name).read_text(encoding='utf-8'))
            parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
            for node in ast.walk(tree):
                if not isinstance(node, ast.ExceptHandler) or not catches_system_exit(node) or handler_raises(node):
                    continue
                owner = node
                while owner is not None and not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    owner = parents.get(owner)
                found.append((name, owner.name if owner is not None else None))
        self.assertEqual(sorted(set(found)), sorted(DROPS_SYSTEM_EXIT), found)

    def test_the_callback_caller_raises_system_exit_again_on_the_main_thread_only(self):
        source = (DASHBOARD / 'mcp_filter.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == '_call_quietly']
        self.assertEqual(len(calls), 1)
        handlers = [n for n in ast.walk(calls[0]) if isinstance(n, ast.ExceptHandler)]
        system_exit = [h for h in handlers if h.type is not None and 'SystemExit' in ast.dump(h.type)]
        self.assertEqual(len(system_exit), 1)
        self.assertTrue(handler_raises(system_exit[0]))
        self.assertIn('main_thread', ast.get_source_segment(source, system_exit[0]))


class Guarded(unittest.TestCase):
    """The body of a relay thread (the two readers and the catch-all of reader_thread)."""

    def test_an_exception_or_a_keyboard_interrupt_is_recorded_and_goes_no_further(self):
        for make in (RuntimeError, MemoryError, OSError, KeyboardInterrupt):
            with self.subTest(exc=make.__name__):
                seen = []

                def body():
                    raise make()
                mf._guarded(body, seen.append)
                self.assertEqual([type(e) for e in seen], [make])

    def test_system_exit_and_other_exits_are_recorded_and_raised_again(self):
        for make in (SystemExit, GeneratorExit):
            with self.subTest(exc=make.__name__):
                seen = []

                def body():
                    raise make()
                with self.assertRaises(make):
                    mf._guarded(body, seen.append)
                self.assertEqual([type(e) for e in seen], [make])

    def test_a_body_that_returns_records_nothing(self):
        seen = []
        mf._guarded(lambda: None, seen.append)
        self.assertEqual(seen, [])


class CallQuietly(unittest.TestCase):
    """A callback of the caller: nothing it raises stops the relay, except a SystemExit on the main thread, where it would end the process."""

    def in_a_thread(self, function):
        """Run `function` in a thread that is not the main one; the exception it raises, if any."""
        raised = []

        def run():
            try:
                function()
            except BaseException as exc:                    # the test records whatever left the call
                raised.append(exc)
        thread = threading.Thread(target=run)
        thread.start()
        thread.join(5.0)
        self.assertFalse(thread.is_alive())
        return raised

    def test_an_exception_or_a_keyboard_interrupt_is_dropped_on_every_thread(self):
        for make in (RuntimeError, MemoryError, KeyboardInterrupt):
            with self.subTest(exc=make.__name__):
                def bad(*args):
                    raise make()
                mf._call_quietly(bad, 1)
                self.assertEqual(self.in_a_thread(lambda: mf._call_quietly(bad, 1)), [])

    def test_system_exit_is_dropped_off_the_main_thread(self):
        def bad():
            raise SystemExit(7)
        self.assertEqual(self.in_a_thread(lambda: mf._call_quietly(bad)), [])

    def test_system_exit_is_raised_again_on_the_main_thread(self):
        self.assertIs(threading.current_thread(), threading.main_thread())

        def bad():
            raise SystemExit(7)
        with self.assertRaises(SystemExit) as caught:
            mf._call_quietly(bad)
        self.assertEqual(caught.exception.code, 7)

    def test_an_exit_that_is_not_one_of_those_goes_on(self):
        def bad():
            raise GeneratorExit()
        with self.assertRaises(GeneratorExit):
            mf._call_quietly(bad)

    def test_the_arguments_are_passed(self):
        seen = []
        mf._call_quietly(lambda a, b: seen.append((a, b)), 1, 2)
        self.assertEqual(seen, [(1, 2)])


class _RaisingStream:
    def __init__(self, make):
        self.make = make

    def write(self, data):
        raise self.make()

    def flush(self):
        pass

    def close(self):
        pass


class WriterThread(unittest.TestCase):
    """A writer whose stream raises: the failure is recorded and reported whatever the exit is, and only an exit that is not an Exception
    ends the thread by raising."""

    def run_writer(self, make):
        escaped = []
        reports = []
        with mock.patch.object(threading, 'excepthook', lambda args: escaped.append(args.exc_type)):
            writer = mf._Writer(_RaisingStream(make), reports.append, False)
            writer.put(b'x')
            writer.thread.join(5.0)
            self.assertFalse(writer.thread.is_alive())
        return writer, reports, escaped

    def test_an_exception_or_a_keyboard_interrupt_is_recorded_and_reported_and_nothing_escapes(self):
        for make in (RuntimeError, MemoryError, KeyboardInterrupt):
            with self.subTest(exc=make.__name__):
                writer, reports, escaped = self.run_writer(make)
                self.assertEqual(reports, ['writer crashed: %s' % make.__name__])
                self.assertEqual(writer.failed, 'writer crashed: %s' % make.__name__)
                self.assertEqual((writer.exited, writer.clean), (True, False))
                self.assertEqual(escaped, [])

    def test_system_exit_is_recorded_and_reported_and_then_ends_the_thread(self):
        writer, reports, escaped = self.run_writer(SystemExit)
        self.assertEqual(reports, ['writer crashed: SystemExit'])
        self.assertEqual(writer.failed, 'writer crashed: SystemExit')
        self.assertEqual((writer.exited, writer.clean), (True, False))
        self.assertEqual(escaped, [SystemExit])

    def test_a_failure_that_cannot_be_described_is_still_recorded(self):
        """R5-N1: the constant marker is recorded first."""
        writer = mf._Writer.__new__(mf._Writer)
        writer.cond = threading.Condition()
        writer.failed = None
        reports = []
        writer.on_error = reports.append

        def cannot():
            raise MemoryError()
        writer._fail(cannot)
        self.assertEqual((writer.failed, reports), (mf.WRITER_FAILED, [mf.WRITER_FAILED]))

    def test_an_interrupt_while_describing_does_not_skip_the_report(self):
        writer = mf._Writer.__new__(mf._Writer)
        writer.cond = threading.Condition()
        writer.failed = None
        reports = []
        writer.on_error = reports.append

        def interrupted():
            raise SystemExit(4)
        with self.assertRaises(SystemExit):
            writer._fail(interrupted)
        self.assertEqual((writer.failed, reports), (mf.WRITER_FAILED, [mf.WRITER_FAILED]))


class RelayOwnThread(unittest.TestCase):
    """What relay() does when something fails in its own thread before the threads run."""

    def test_an_exception_or_a_keyboard_interrupt_gives_a_status_and_kills_the_child(self):
        for make in (RuntimeError, MemoryError, KeyboardInterrupt):
            with self.subTest(exc=make.__name__):
                kills = []
                with mock.patch.object(mf, '_Writer', side_effect=make):
                    status = mf.relay(io.BytesIO(), io.BytesIO(), io.BytesIO(), io.BytesIO(), on_kill=lambda: kills.append(1))
                self.assertEqual(status, mf.EXIT_ERROR)
                self.assertEqual(kills, [1])

    def test_system_exit_kills_the_child_and_goes_on_to_the_caller(self):
        kills = []
        with mock.patch.object(mf, '_Writer', side_effect=SystemExit(3)):
            with self.assertRaises(SystemExit) as caught:
                mf.relay(io.BytesIO(), io.BytesIO(), io.BytesIO(), io.BytesIO(), on_kill=lambda: kills.append(1))
        self.assertEqual(caught.exception.code, 3)
        self.assertEqual(kills, [1])


class RelayOnTheMainThread(unittest.TestCase):
    """mcp_filter.main calls relay() on the main thread. A writer fails after the clean end, so the late check runs in the caller's
    thread and calls on_kill there; a SystemExit from on_kill would end the process and must not be turned into a status (the
    reviewer's scenario: it used to return 4)."""

    def test_a_system_exit_from_on_kill_in_the_late_check_goes_on_to_the_caller(self):
        from tools.dashboard.tests.mcp_filter_support import line, request
        from tools.dashboard.tests.test_mcp_filter_relay import _Late
        self.assertIs(threading.current_thread(), threading.main_thread())
        c_r, c_w = os.pipe()
        s_in_r, s_in_w = os.pipe()
        s_out_r, s_out_w = os.pipe()
        client_in, to_relay = os.fdopen(c_r, 'rb'), os.fdopen(c_w, 'wb')
        server_reads, server_in = os.fdopen(s_in_r, 'rb'), os.fdopen(s_in_w, 'wb')
        server_out, server_writes = os.fdopen(s_out_r, 'rb'), os.fdopen(s_out_w, 'wb')

        def server():
            try:
                for raw in server_reads:
                    message = json.loads(raw)
                    if 'id' in message:
                        server_writes.write(line({'jsonrpc': '2.0', 'id': message['id'], 'result': {}}) + b'\n')
                        server_writes.flush()
                server_writes.close()
            except (OSError, ValueError):
                pass
        threading.Thread(target=server, daemon=True).start()
        to_relay.write(line(request('ping', 1)) + b'\n')
        to_relay.flush()
        to_relay.close()
        ran_on = []

        def on_kill():
            ran_on.append(threading.current_thread() is threading.main_thread())
            raise SystemExit(7)
        with self.assertRaises(SystemExit) as caught:
            mf.relay(client_in, _Late(RuntimeError, delay=0.5), server_in, server_out, on_kill=on_kill, eof_grace=10.0)
        self.assertEqual(caught.exception.code, 7)
        self.assertEqual(ran_on, [True])
        for stream in (client_in, to_relay, server_reads, server_in, server_out, server_writes):
            with contextlib.suppress(OSError, ValueError):
                stream.close()


class MainTurnsTheParsersExitIntoAStatus(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(sys, 'stderr', err):
            status = sd.main(argv)
        return status, out.getvalue(), err.getvalue()

    def test_a_usage_error_is_status_2_with_argparses_message(self):
        for argv in (['bogus'], ['check', '--no-such-flag']):
            with self.subTest(argv=argv):
                status, out, err = self.run_main(argv)
                self.assertEqual(status, 2)
                self.assertEqual(out, '')
                self.assertIn('usage: svelte_docs.py', err)
                self.assertIn('error:', err)

    def test_no_command_is_status_2_and_help_is_status_0(self):
        self.assertEqual(self.run_main([])[0], 2)
        status, out, err = self.run_main(['--help'])
        self.assertEqual(status, 0)
        self.assertIn('usage: svelte_docs.py', out)
        self.assertEqual(self.run_main(['check', '--help'])[0], 0)

    def test_the_parser_never_exits_the_process(self):
        parser = sd.build_parser()
        with self.assertRaises(sd._ParserExit) as caught:
            parser.parse_args(['bogus'])
        self.assertEqual(caught.exception.status, 2)
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(sd._ParserExit) as caught:
                parser.parse_args(['--help'])
        self.assertEqual(caught.exception.status, 0)

    def test_a_system_exit_or_keyboard_interrupt_from_a_command_goes_through_main(self):
        for make in (SystemExit, KeyboardInterrupt):
            with self.subTest(exc=make.__name__):
                with mock.patch.object(sd, 'cmd_check', side_effect=make(5)):
                    with self.assertRaises(make):
                        sd.main(['check', '--dir', 'x', '--app-lock', 'y'])


if __name__ == '__main__':
    unittest.main()
