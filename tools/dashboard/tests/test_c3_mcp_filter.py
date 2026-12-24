"""mcp_filter.py: the checks of a result or a client request that the recorded traffic never breaks, the bounded line
reader with a stream that ignores the bound, the failure bookkeeping of the single writer, a relay without a kill
callback, and the standalone command (`mcp_filter.py -- <command>`) run in this process against a probe server."""

import io
import json
import os
import sys
import threading
import types
import unittest
from unittest import mock

from tools.dashboard import box, mcp_filter as mf
from tools.dashboard.tests import mcp_filter_support as sup
from tools.dashboard.tests.mcp_filter_support import line, request
from tools.dashboard.tests.thread_guard import NoThreadLeft

HELPERS = sup.ROOT / 'tools' / 'dashboard' / 'tests' / 'helpers'
PY = ['/usr/bin/python3', '-I', '-B']

RELAY_GRACE = 0.2          # the relay's wait for the server after the client ended, in these tests (the default is 5 s)


class NoRelayThreadLeft(NoThreadLeft):
    """Base of every test of this file: no thread the test (or a relay it ran) started is alive when the test returns (see thread_guard).
    The relay's grace is short here, so a client reader that outlives the test ends quickly."""

    def setUp(self):
        super().setUp()                                        # registers the thread check first: it runs last
        real_relay = mf.relay

        def short_grace(*args, **kwargs):
            kwargs.setdefault('eof_grace', RELAY_GRACE)
            return real_relay(*args, **kwargs)
        patch = mock.patch.object(mf, 'relay', short_grace)
        patch.start()
        self.addCleanup(patch.stop)


class ResultLists(NoRelayThreadLeft):
    def test_a_list_result_whose_list_is_not_a_list_kills_with_the_field_named(self):
        for method, field in (('resources/list', 'resources'), ('resources/templates/list', 'resourceTemplates')):
            for bad in ('text', {'a': 1}, 5, None):
                out, _raw = sup.server_reply(method, {field: bad})
                self.assertIsNotNone(out.kill, (method, bad))
                self.assertIn('%s: not a list' % field, out.kill)
                self.assertEqual((out.to_client, out.to_server), ([], []))
        out, raw = sup.server_reply('resources/list', {'resources': []})
        self.assertIsNone(out.kill)
        self.assertEqual(sup.sent(out, raw)[0]['result'], {'resources': []})


class ClientParameters(NoRelayThreadLeft):
    def reply(self, method, params):
        f = mf.Filter()
        out = f.from_client(line(request(method, 7, params)))
        self.assertEqual(out.to_server, [], (method, params))
        self.assertEqual(len(out.to_client), 1)
        return json.loads(out.to_client[0])

    def test_client_capabilities_that_are_not_an_object_are_an_invalid_request(self):
        params = {'protocolVersion': '2025-11-25', 'capabilities': 'sampling', 'clientInfo': {'name': 'c', 'version': '1'}}
        reply = self.reply('initialize', params)
        self.assertEqual(reply['id'], 7)
        self.assertEqual(reply['error']['code'], -32602)
        self.assertEqual(reply['error']['message'], 'Invalid params: params.capabilities: capabilities is not an object')

    def test_client_capabilities_inside_meta_that_are_not_an_object_are_refused_too(self):
        reply = self.reply('ping', {'_meta': {mf.META_CAPS: ['sampling']}})
        self.assertTrue(reply['error']['message'].endswith('capabilities is not an object'), reply)
        self.assertEqual(reply['error']['code'], -32602)

    def test_client_capabilities_cross_only_as_the_allowlist_says(self):
        f = mf.Filter()
        out = f.from_client(line(request('initialize', 1, {'protocolVersion': '2025-11-25', 'capabilities': {'sampling': {}, 'roots': {}},
                                                                 'clientInfo': {'name': 'c', 'version': '1'}})))
        forwarded = json.loads(out.to_server[0])
        self.assertEqual(forwarded['params']['capabilities'], {k: v for k, v in {'sampling': {}, 'roots': {}}.items() if k in mf.CLIENT_CAPABILITY_ALLOW})

    def completion(self, arguments):
        return {'ref': {'type': 'ref/resource', 'uri': mf.TEMPLATE}, 'argument': {'name': 'slug', 'value': 'sv'},
                'context': {'arguments': arguments}}

    def test_completion_context_arguments_are_a_small_map_of_short_strings(self):
        f = mf.Filter()
        good = {'slug': 'sv', 'topic': 'svelte'}
        raw = line(request('completion/complete', 1, self.completion(good)))
        out = f.from_client(raw)
        self.assertEqual((out.to_server, out.to_client, out.kill), ([None], [], None))     # forwarded byte for byte: nothing was changed

    def test_completion_context_arguments_over_their_caps_are_an_invalid_request(self):
        too_many = {'k%d' % n: 'v' for n in range(17)}
        for bad, text in ((too_many, 'expected an object of at most 16 entries'), ('text', 'expected an object of at most 16 entries'),
                          (['a'], 'expected an object of at most 16 entries'), ({'k': 5}, 'entry outside its caps'),
                          ({'k': 'v' * 4097}, 'entry outside its caps'), ({'k' * (mf.CAP_NAME + 1): 'v'}, 'entry outside its caps')):
            reply = self.reply('completion/complete', self.completion(bad))
            self.assertEqual(reply['error']['code'], -32602, bad)
            self.assertTrue(reply['error']['message'].startswith('Invalid params: ') and reply['error']['message'].endswith(text), (bad, reply))
        out = mf.Filter().from_client(line(request('completion/complete', 1, self.completion({'k' * mf.CAP_NAME: 'v' * 4096}))))
        self.assertEqual((out.to_server, out.to_client), ([None], []))


class UnboundedStream(io.BytesIO):
    """A stream whose readline ignores the size it is given (not a conforming binary stream)."""

    def readline(self, size=-1):
        return super().readline()


class BoundedReader(NoRelayThreadLeft):
    def test_a_line_longer_than_the_cap_kills_even_when_the_stream_ignores_the_bound(self):
        with self.assertRaisesRegex(mf.Kill, 'line over 100 bytes'):
            mf.read_line(UnboundedStream(b'a' * 150 + b'\n'), 100)
        self.assertEqual(mf.read_line(UnboundedStream(b'a' * 100 + b'\n'), 100), b'a' * 100)

    def test_an_unterminated_line_that_ignores_the_bound_kills_as_over_the_cap(self):
        with self.assertRaisesRegex(mf.Kill, 'line over 100 bytes'):
            mf.read_line(UnboundedStream(b'a' * 150), 100)


class Raising:
    """A stand-in for the writer's condition whose lock cannot be taken."""

    def __init__(self, error):
        self.error = error

    def __enter__(self):
        raise self.error

    def __exit__(self, *exc):
        return False


def bare_writer(cond=None, failed=None):
    """A _Writer with its state and no thread: the bookkeeping methods run alone."""
    w = mf._Writer.__new__(mf._Writer)
    w.cond = cond if cond is not None else threading.Condition()
    w.failed = failed
    return w


class WriterBookkeeping(NoRelayThreadLeft):
    def test_the_first_failure_sets_the_marker_and_a_later_one_does_not(self):
        w = bare_writer()
        self.assertTrue(w._mark_failed())
        self.assertIs(w.failed, mf.WRITER_FAILED)
        self.assertFalse(w._mark_failed())
        self.assertIs(w.failed, mf.WRITER_FAILED)

    def test_a_lock_that_cannot_be_taken_records_nothing_and_raises_nothing(self):
        for error in (RuntimeError('broken'), KeyboardInterrupt()):
            w = bare_writer(Raising(error))
            self.assertFalse(w._mark_failed())
            self.assertIsNone(w.failed)

    def test_the_reason_replaces_only_the_marker_this_call_set(self):
        w = bare_writer(failed=mf.WRITER_FAILED)
        w._replace_marker(True, 'writer crashed: OSError')
        self.assertEqual(w.failed, 'writer crashed: OSError')
        w = bare_writer(failed=mf.WRITER_FAILED)
        w._replace_marker(False, 'someone else')
        self.assertIs(w.failed, mf.WRITER_FAILED)
        w = bare_writer(failed='the reason another call recorded')
        w._replace_marker(True, 'late reason')
        self.assertEqual(w.failed, 'the reason another call recorded')

    def test_a_lock_that_cannot_be_taken_leaves_the_marker_and_raises_nothing(self):
        for error in (RuntimeError('broken'), KeyboardInterrupt()):
            w = bare_writer(Raising(error), failed=mf.WRITER_FAILED)
            w._replace_marker(True, 'reason')
            self.assertIs(w.failed, mf.WRITER_FAILED)

    def test_a_failure_still_reaches_the_error_callback_when_the_lock_is_unusable(self):
        reasons = []
        w = bare_writer(Raising(RuntimeError('broken')))
        w.on_error = reasons.append
        w._fail(lambda: 'writer crashed: OSError')
        self.assertEqual(reasons, ['writer crashed: OSError'])
        self.assertIsNone(w.failed)


class ServerReaderReport(NoRelayThreadLeft):
    """`relay(..., reader_ended=event)`: the event is set, by the time relay returns, on every way the server reader can end, and not while
    it is still inside a read (so the owner of the stream knows when it may close it)."""

    def run_relay(self, server_out, client_in=None):
        ended = threading.Event()
        status = mf.relay(client_in or io.BytesIO(b''), io.BytesIO(), io.BytesIO(), server_out, log=lambda text: None, eof_grace=0.2,
                          reader_ended=ended)
        return status, ended

    def test_the_event_is_set_when_the_read_fails(self):
        class Failing(io.BytesIO):
            def __init__(self, error):
                super().__init__()
                self.error = error

            def readline(self, size=-1):
                raise self.error

        for error in (OSError(5, 'input/output error'), ValueError('read of closed file'), KeyboardInterrupt()):
            status, ended = self.run_relay(Failing(error))
            self.assertEqual(status, mf.EXIT_ERROR, error)
            self.assertTrue(ended.is_set(), error)

    def test_the_event_is_set_when_a_server_line_is_over_the_cap_or_ends_inside_a_line(self):
        with mock.patch.object(mf, 'MAX_LINE', 100):
            for data in (b'a' * 150 + b'\n', b'a' * 150, b'{"jsonrpc"'):
                status, ended = self.run_relay(io.BytesIO(data))
                self.assertEqual(status, mf.EXIT_KILL, data)
                self.assertTrue(ended.is_set(), data)

    def test_the_event_is_set_when_a_server_message_is_refused(self):
        status, ended = self.run_relay(io.BytesIO(b'this is not json\n'))
        self.assertEqual(status, mf.EXIT_KILL)
        self.assertTrue(ended.is_set())

    def test_the_event_is_set_at_the_end_of_the_stream(self):
        status, ended = self.run_relay(io.BytesIO(b''))
        self.assertIn(status, (mf.EXIT_OK, mf.EXIT_SERVER_EOF))        # both ends are empty: whichever reader finishes first decides
        self.assertTrue(ended.is_set())

    def test_the_event_is_not_set_while_the_reader_is_inside_a_read_and_is_set_when_the_read_ends(self):
        read_end, holder = os.pipe()
        blocked = os.fdopen(read_end, 'rb')
        try:
            status, ended = self.run_relay(blocked)
            self.assertEqual(status, mf.EXIT_OK)           # the client ended; the server has not
            self.assertFalse(ended.wait(0.3))
        finally:
            os.close(holder)
        self.assertTrue(ended.wait(5))
        blocked.close()


class RelayWithoutAKillCallback(NoRelayThreadLeft):
    def test_a_refused_server_line_ends_the_relay_with_the_kill_status_and_needs_no_callback(self):
        logs = []
        sink_server, sink_client = io.BytesIO(), io.BytesIO()
        status = mf.relay(io.BytesIO(b''), sink_client, sink_server, io.BytesIO(b'this is not json\n'), on_kill=None, log=logs.append,
                          eof_grace=0.2)
        self.assertEqual(status, mf.EXIT_KILL)
        self.assertEqual(sink_client.getvalue(), b'')
        self.assertTrue(any('status %d' % mf.EXIT_KILL in text for text in logs), logs)

    def test_the_session_with_no_callback_still_stops_its_writers(self):
        stopped = []
        session = mf._RelaySession((io.BytesIO(), io.BytesIO(), io.BytesIO(), io.BytesIO()), None, None, 0.2, None)
        session.writers = {'a': types.SimpleNamespace(stop=lambda: stopped.append('a')), 'b': types.SimpleNamespace(stop=lambda: stopped.append('b'))}
        session.kill_and_stop(mf.EXIT_ERROR, 'reason')
        self.assertEqual(sorted(stopped), ['a', 'b'])
        stopped.clear()
        session.kill_and_stop(mf.EXIT_SERVER_EOF, 'reason')
        self.assertEqual(stopped, [])


class FakeStdio:
    """What `sys.stdin` and `sys.stdout` are for the command: objects with a binary `buffer`."""

    def __init__(self, data=b''):
        self.buffer = io.BytesIO(data)


class FakeChild:
    """A child whose kill fails (the way a child already gone, or one of another user, can make it): the command must still end."""

    def __init__(self, answer=b''):
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO(answer)
        self.kills = 0
        self.waits = 0

    def kill(self):
        self.kills += 1
        raise PermissionError(1, 'operation not permitted')

    def wait(self):
        self.waits += 1
        return 0


def reporting(status):
    """A stand-in for relay that reports, as the real one does, that the server reader is done with the child's output."""
    def relay(*args, reader_ended=None, **kwargs):
        reader_ended.set()
        return status
    return relay


class PipeChild:
    """A child that is gone, whose output pipe is still held open by someone else (a descendant that inherited it)."""

    def __init__(self):
        read_end, self.holder = os.pipe()
        self.stdin = io.BytesIO()
        self.stdout = os.fdopen(read_end, 'rb')
        self.waits = 0

    def kill(self):
        pass

    def wait(self):
        self.waits += 1
        return 0


class FakeBox:
    PIPE = object()
    BoxError = box.BoxError

    def __init__(self, child):
        self.child = child
        self.started = []

    def start(self, argv, **kwargs):
        self.started.append((argv, kwargs))
        return self.child


class ExecutorLoader(NoRelayThreadLeft):
    def test_the_executor_module_is_found_from_the_file_s_own_place_and_its_root_put_on_the_path_when_missing(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(mf.__file__))))
        without = [p for p in sys.path if p != root]
        with mock.patch.object(mf.sys, 'path', without):
            loaded = mf._box()
            self.assertEqual(without.count(root), 1)
            self.assertEqual(without[-1], root)
        self.assertIs(loaded, box)
        present = [root] + [p for p in sys.path if p != root]
        with mock.patch.object(mf.sys, 'path', present):
            self.assertIs(mf._box(), box)
        self.assertEqual(present.count(root), 1)


class StandaloneCommand(NoRelayThreadLeft):
    def run_main(self, argv, stdin=b''):
        stdin_obj, stdout_obj, stderr = FakeStdio(stdin), FakeStdio(), io.StringIO()
        with mock.patch.object(mf.sys, 'stdin', stdin_obj), mock.patch.object(mf.sys, 'stdout', stdout_obj), \
                mock.patch.object(mf.sys, 'stderr', stderr):
            status = mf.main(argv)
        return status, stdout_obj.buffer.getvalue(), stderr.getvalue()

    def test_a_command_line_without_the_double_dash_and_a_command_is_a_usage_error(self):
        for argv in ([], ['--'], ['x'], ['ls', '/'], ['-x', 'a', 'b']):
            status, out, err = self.run_main(argv)
            self.assertEqual((status, out), (2, b''), argv)
            self.assertEqual(err, 'usage: mcp_filter.py -- <command> [args...]\n')

    def test_a_command_that_is_not_the_one_probe_form_is_refused_before_anything_starts(self):
        for words in (['/usr/bin/podman', 'ps'], PY + ['-c', 'print(1)'], ['/usr/bin/python3', str(HELPERS / 'fake_mcp_ping.py')],
                      PY + ['/etc/passwd'], PY + [str(HELPERS / 'no_such_probe.py')],
                      ['/usr/bin/python3', '-c', 'x', str(HELPERS / 'fake_mcp_ping.py')], ['/usr/bin/python3', '-B', '-I', str(HELPERS / 'fake_mcp_ping.py')],
                      ['/usr/bin/python3', '-I', '-S', str(HELPERS / 'fake_mcp_ping.py')]):
            self.assertFalse(mf.launch_form_ok(words), words)
            status, out, err = self.run_main(['--'] + words)
            self.assertEqual((status, out), (2, b''), words)
            self.assertTrue(err.startswith('mcp_filter.py: refused: only '), err)

    def test_a_probe_that_the_executor_refuses_is_a_usage_failure_with_its_reason(self):
        status, out, err = self.run_main(['--'] + PY + [str(HELPERS / 'latch_state.py'), 'an argument this helper does not take'])
        self.assertEqual((status, out), (2, b''))
        self.assertTrue(err.startswith('mcp_filter.py: '), err)
        self.assertNotIn('refused: only', err)

    def test_a_request_goes_through_the_filter_to_the_probe_server_and_its_answer_comes_back(self):
        status, out, err = self.run_main(['--'] + PY + [str(HELPERS / 'fake_mcp_ping.py')], stdin=line(request('ping', 1)) + b'\n')
        self.assertEqual(status, mf.EXIT_OK, err)
        self.assertEqual(json.loads(out), {'jsonrpc': '2.0', 'id': 1, 'result': {}})
        self.assertIn('client method ping', err)

    def test_a_kill_that_fails_does_not_stop_the_command_from_waiting_for_the_child_and_returning_its_status(self):
        child = FakeChild()
        fake = FakeBox(child)
        read_end, write_end = os.pipe()
        stdin = FakeStdio()
        stdin.buffer = os.fdopen(read_end, 'rb')
        self.addCleanup(stdin.buffer.close)           # runs second: the reader thread has seen the end of the pipe by then
        self.addCleanup(os.close, write_end)
        stdout, stderr = FakeStdio(), io.StringIO()
        words = PY + [str(HELPERS / 'fake_mcp_ping.py')]
        with mock.patch.object(mf, '_box', lambda: fake), mock.patch.object(mf.sys, 'stdin', stdin), \
                mock.patch.object(mf.sys, 'stdout', stdout), mock.patch.object(mf.sys, 'stderr', stderr):
            status = mf.main(['--'] + words)
        self.assertEqual(status, mf.EXIT_SERVER_EOF, stderr.getvalue())
        self.assertEqual([argv for argv, _kw in fake.started], [words])
        self.assertEqual(fake.started[0][1], {'stdin': fake.PIPE, 'stdout': fake.PIPE})
        self.assertGreaterEqual(child.kills, 2)           # the relay's own kill and the command's, both failing
        self.assertEqual(child.waits, 1)
        self.assertIn('status %d' % mf.EXIT_SERVER_EOF, stderr.getvalue())
        self.assertTrue(child.stdout.closed)

    def stand_in_run(self, child, relay=None):
        stdout, stderr = FakeStdio(), io.StringIO()
        with mock.patch.object(mf, '_box', lambda: FakeBox(child)), mock.patch.object(mf.sys, 'stdin', FakeStdio()), \
                mock.patch.object(mf.sys, 'stdout', stdout), mock.patch.object(mf.sys, 'stderr', stderr):
            if relay is None:
                return mf.main(['--'] + PY + [str(HELPERS / 'fake_mcp_ping.py')])
            with mock.patch.object(mf, 'relay', relay):
                return mf.main(['--'] + PY + [str(HELPERS / 'fake_mcp_ping.py')])

    def test_the_child_is_killed_and_waited_for_when_the_relay_itself_raises_and_its_pipe_is_left_alone(self):
        child = FakeChild()
        with self.assertRaisesRegex(RuntimeError, 'the relay broke'):
            self.stand_in_run(child, relay=mock.Mock(side_effect=RuntimeError('the relay broke')))
        self.assertEqual((child.kills, child.waits, child.stdout.closed), (1, 1, False))      # no report that the reader is done: nothing is closed

    def test_the_childs_pipe_is_left_alone_unless_the_relay_reports_the_server_reader_done(self):
        child = FakeChild()
        self.assertEqual(self.stand_in_run(child, relay=lambda *a, **k: mf.EXIT_OK), mf.EXIT_OK)
        self.assertEqual((child.kills, child.waits, child.stdout.closed), (1, 1, False))
        child = FakeChild()
        self.assertEqual(self.stand_in_run(child, relay=reporting(mf.EXIT_OK)), mf.EXIT_OK)
        self.assertEqual((child.kills, child.waits, child.stdout.closed), (1, 1, True))

    def test_a_close_that_fails_does_not_change_the_status_or_raise(self):
        class Stubborn(io.BytesIO):
            failed = False

            def close(self):
                if not self.failed:
                    self.failed = True
                    raise OSError(9, 'bad file descriptor')
                super().close()

        child = FakeChild()
        child.stdout = Stubborn()
        self.assertEqual(self.stand_in_run(child, relay=reporting(mf.EXIT_OK)), mf.EXIT_OK)
        self.assertEqual((child.kills, child.waits), (1, 1))
        self.assertTrue(child.stdout.failed)
        child.stdout.close()
        child = FakeChild()
        child.stdout.close()                  # a pipe already closed: the second close is a no-op
        self.assertEqual(self.stand_in_run(child, relay=reporting(mf.EXIT_KILL)), mf.EXIT_KILL)
        self.assertTrue(child.stdout.closed)

    def test_main_returns_when_the_client_ends_at_once_though_another_process_still_holds_the_childs_pipe(self):
        child = PipeChild()
        done = []
        stdout, stderr = FakeStdio(), io.StringIO()

        def run():
            with mock.patch.object(mf, '_box', lambda: FakeBox(child)), mock.patch.object(mf.sys, 'stdin', FakeStdio()), \
                    mock.patch.object(mf.sys, 'stdout', stdout), mock.patch.object(mf.sys, 'stderr', stderr):
                done.append(mf.main(['--'] + PY + [str(HELPERS / 'fake_mcp_ping.py')]))

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(10)
        try:
            self.assertEqual(done, [mf.EXIT_OK], 'main did not return within 10 s: it waits for a read of a pipe another process holds open')
            self.assertEqual(child.waits, 1)
            self.assertFalse(child.stdout.closed)          # the server reader was still inside a read of it: it is not closed under that read
        finally:
            os.close(child.holder)                          # the holder lets go: the blocked read ends
            thread.join(10)
            child.stdout.close()

    def test_runs_against_a_real_child_leave_no_descriptor_behind(self):
        def descriptors():
            return len(os.listdir('/proc/self/fd'))

        def once():
            stdout, stderr = FakeStdio(), io.StringIO()
            with mock.patch.object(mf.sys, 'stdin', FakeStdio(line(request('ping', 1)) + b'\n')), mock.patch.object(mf.sys, 'stdout', stdout), \
                    mock.patch.object(mf.sys, 'stderr', stderr):
                self.assertEqual(mf.main(['--'] + PY + [str(HELPERS / 'fake_mcp_ping.py')]), mf.EXIT_OK, stderr.getvalue())

        once()                                  # imports, caches and the like are settled by the first run
        before = descriptors()
        for _ in range(3):
            once()
        self.assertEqual(descriptors(), before)

    def test_a_probe_whose_answer_is_refused_ends_with_the_kill_status_and_no_output(self):
        status, out, err = self.run_main(['--'] + PY + [str(HELPERS / 'fake_mcp_notjson.py')], stdin=line(request('ping', 1)) + b'\n')
        self.assertEqual((status, out), (mf.EXIT_KILL, b''))
        self.assertIn('status %d' % mf.EXIT_KILL, err)


if __name__ == '__main__':
    unittest.main()
