"""The relay around the filter: real pipes and threads, one writer, a bounded read, fail closed on every kind of
crash, and the recorded real traffic replayed through a fake server. No Podman, no Node, no network."""

import json
import os

import sys
import threading
import time
import unittest
from unittest import mock

from tools.dashboard import box, mcp_filter as mf
from tools.dashboard.tests import mcp_filter_support as sup
from tools.dashboard.tests.mcp_filter_support import line, request
from tools.dashboard.tests.thread_guard import NoThreadLeft

SCRIPT = sup.ROOT / 'tools' / 'dashboard' / 'mcp_filter.py'
WAIT = 15.0
SOON = 3.0        # how soon the server must see EOF after the client closes: far below any grace period
GRACE = 0.5      # the relay's wait for the server after the client ended, unless a test passes its own: short, so that the reader thread a test leaves behind ends before the cleanup that waits for it (it was 60 s)


class Rig:
    """Four pipes around relay(): the test is the harness (client) on one side and the server on the other."""

    def __init__(self, handler=None, read_client=True, read_server=True, **kwargs):
        c_in_r, c_in_w = os.pipe()
        c_out_r, c_out_w = os.pipe()
        s_in_r, s_in_w = os.pipe()
        s_out_r, s_out_w = os.pipe()
        self.client_in = os.fdopen(c_in_r, 'rb')
        self.client_out = os.fdopen(c_out_w, 'wb')
        self.server_in = os.fdopen(s_in_w, 'wb')
        self.server_out = os.fdopen(s_out_r, 'rb')
        self.to_relay = os.fdopen(c_in_w, 'wb')          # the harness writes here
        self.from_relay = os.fdopen(c_out_r, 'rb')       # the harness reads here
        self.server_reads = os.fdopen(s_in_r, 'rb')      # the server reads here
        self.server_writes = os.fdopen(s_out_w, 'wb')    # the server writes here
        self.handler = handler
        self.client_got = []
        self.server_got = []
        self.server_eof = threading.Event()
        self.client_eof = threading.Event()
        self.killed = threading.Event()
        self.logs = []
        self.result = None
        self.kwargs = dict(kwargs)
        self.kwargs.setdefault('eof_grace', GRACE)       # a test that depends on the grace passes its own
        self.kwargs.setdefault('on_kill', self.killed.set)
        self.kwargs.setdefault('log', self.logs.append)
        self.write_lock = threading.Lock()
        self.threads = [threading.Thread(target=self._relay, daemon=True)]
        if read_client:
            self.threads.append(threading.Thread(target=self._read_client_side, daemon=True))
        else:
            self.client_eof.set()
        if read_server:
            self.threads.append(threading.Thread(target=self._read_server_side, daemon=True))
        else:
            self.server_eof.set()
        self.relay_done = threading.Event()
        for t in self.threads:
            t.start()

    def _relay(self):
        self.result = mf.relay(self.client_in, self.client_out, self.server_in, self.server_out, **self.kwargs)
        self.relay_done.set()

    def _read_client_side(self):
        try:
            for raw in self.from_relay:
                self.client_got.append(raw.rstrip(b'\n'))
        except (OSError, ValueError):
            pass
        self.client_eof.set()

    def _read_server_side(self):
        try:
            for raw in self.server_reads:
                body = raw.rstrip(b'\n')
                self.server_got.append(body)
                if self.handler is not None:
                    for reply in self.handler(body) or []:
                        self.server_send(reply)
        except (OSError, ValueError):
            pass
        self.server_eof.set()

    # the harness
    def client_send(self, data):
        self.to_relay.write(data if isinstance(data, bytes) else line(data))
        self.to_relay.write(b'\n')
        self.to_relay.flush()

    def client_raw(self, data):
        self.to_relay.write(data)
        self.to_relay.flush()

    def client_close(self):
        self.to_relay.close()

    # the server
    def server_send(self, data):
        with self.write_lock:
            self.server_writes.write(data if isinstance(data, bytes) else line(data))
            self.server_writes.write(b'\n')
            self.server_writes.flush()

    def server_raw(self, data):
        with self.write_lock:
            self.server_writes.write(data)
            self.server_writes.flush()

    def server_close(self):
        with self.write_lock:
            self.server_writes.close()

    def end(self):
        """The orderly end: the client closes, the relay closes the server's stdin, the server then closes."""
        self.client_close()
        if not self.server_eof.wait(SOON):
            raise AssertionError('the server never saw EOF on its stdin within %.0f s' % SOON)
        self.server_close()

    def wait(self, timeout=WAIT):
        if not self.relay_done.wait(timeout):
            raise AssertionError('relay did not return')
        return self.result

    def settle(self):
        """After relay() returned: close the client side so its reader sees EOF, then wait for every reader."""
        try:
            self.client_out.close()
        except (OSError, ValueError):
            pass
        self.client_eof.wait(WAIT)
        self.server_eof.wait(WAIT)

    def until(self, predicate, timeout=WAIT):
        end = time.time() + timeout
        while time.time() < end:
            if predicate():
                return True
            time.sleep(0.01)
        return False

    def close(self):
        """Best effort and never blocking: a file with a thread blocked in a write cannot be closed until its
        reader goes away, so read ends are closed first and each close gets its own short-lived thread."""
        files = (self.server_out, self.from_relay, self.server_reads, self.client_in,
                 self.to_relay, self.server_writes, self.client_out, self.server_in)
        for f in files:
            closer = threading.Thread(target=lambda f=f: _quiet_close(f), daemon=True)
            closer.start()
            closer.join(0.3)


def _quiet_close(f):
    try:
        f.close()
    except (OSError, ValueError):
        pass


class RelayCase(NoThreadLeft):
    def rig(self, handler=None, **kwargs):
        r = Rig(handler, **kwargs)
        self.addCleanup(r.close)
        return r

    def client_messages(self, rig):
        return [json.loads(x) for x in rig.client_got]


class ReplayRealTrafficTests(RelayCase):
    """Each recorded session, end to end through threads and pipes, with a fake server that answers from the
    recording. The client sees exactly what the pure filter produces."""

    def run_session(self, name):
        meta, lines = sup.load_session(name)
        replies = {}
        extra_notes = {}
        for d, text in lines:
            if d == 's':
                message = json.loads(text)
                if 'id' in message and 'method' not in message:
                    replies.setdefault(message['id'], []).append(text.encode())
                elif 'method' in message:
                    extra_notes.setdefault('listen', []).append(text.encode())

        def handler(body):
            message = json.loads(body)
            if 'id' not in message or 'method' not in message:
                return []
            out = []
            if message['method'] == 'subscriptions/listen':
                return list(extra_notes['listen'])
            out.extend(replies.get(message['id'], []))
            return out

        # expected: the pure filter over the same lines
        expected_client = []
        expected_server = []
        pure = mf.Filter()
        for d, text in lines:
            raw = text.encode()
            if d == 'c':
                out = pure.from_client(raw)
                expected_client.extend(raw if i is None else i for i in out.to_client)
                expected_server.extend(raw if i is None else i for i in out.to_server)
            else:
                message = json.loads(text)
                if 'method' not in message and mf._key(message.get('id')) not in pure.pending and mf._key(message.get('id')) not in pure.late:
                    continue
                out = pure.from_server(raw)
                self.assertIsNone(out.kill)
                expected_client.extend(raw if i is None else i for i in out.to_client)
        rig = self.rig(handler)
        for d, text in lines:
            if d == 'c':
                rig.client_send(text.encode())
                if b'subscriptions/listen' in text.encode():
                    # the acknowledgement is bound to an outstanding listen: let it arrive before the recorded cancel
                    self.assertTrue(rig.until(lambda: any(b'acknowledged' in x for x in rig.client_got)))
        self.assertTrue(rig.until(lambda: len(rig.client_got) >= len(expected_client)), (len(rig.client_got), len(expected_client)))
        rig.end()
        self.assertEqual(rig.wait(), mf.EXIT_OK)
        rig.settle()
        self.assertEqual(sorted(rig.client_got), sorted(expected_client))
        self.assertEqual(rig.server_got, expected_server)
        self.assertFalse(rig.killed.is_set())
        return rig

    def test_replay_all_four_sessions(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                self.run_session(name)

    def test_the_client_never_sees_a_ui_object_in_any_session(self):
        for name in sup.SESSIONS:
            with self.subTest(name=name):
                rig = self.run_session(name)
                for message in self.client_messages(rig):
                    self.assertEqual(sup.ui_leaks(message), [], message)
                    self.assertNotIn(b'playground', b''.join(x for x in rig.client_got if b'"tools":[' in x[:80]))


class ClosingTests(RelayCase):
    def test_client_eof_closes_the_server_stdin_and_a_clean_end_is_ok(self):
        rig = self.rig()                      # the grace period is 60 s: EOF must come from the close, not the grace
        started = time.time()
        rig.client_close()
        self.assertTrue(rig.server_eof.wait(SOON), 'the server must see EOF on its stdin as soon as the client closes')
        self.assertLess(time.time() - started, SOON)
        self.assertFalse(rig.relay_done.is_set(), 'the relay waits for the server to drain after the EOF')
        rig.server_close()
        self.assertEqual(rig.wait(), mf.EXIT_OK)
        self.assertFalse(rig.killed.is_set())

    def test_a_reply_that_arrives_after_the_client_eof_is_delivered(self):
        def handler(body):
            time.sleep(0.2)
            return [{'jsonrpc': '2.0', 'id': json.loads(body)['id'], 'result': {}}]
        rig = self.rig(handler, eof_grace=60.0)           # this test measures a reply arriving inside the grace: the original, far larger value
        rig.client_send(request('ping', 1))
        rig.client_close()
        self.assertTrue(rig.server_eof.wait(SOON), 'EOF reaches the server at once, while its reply is still pending')
        self.assertFalse(rig.relay_done.is_set())
        self.assertTrue(rig.until(lambda: len(rig.server_got) == 1))
        time.sleep(0.5)
        rig.server_close()
        self.assertEqual(rig.wait(), mf.EXIT_OK)
        rig.settle()
        self.assertEqual([json.loads(x)['id'] for x in rig.client_got], [1])

    def test_a_server_that_never_closes_is_left_after_the_grace(self):
        rig = self.rig(eof_grace=0.3)
        rig.client_close()
        started = time.time()
        self.assertEqual(rig.wait(), mf.EXIT_OK)
        self.assertLess(time.time() - started, 5)

    def test_the_server_closing_first_is_a_distinct_status_and_the_child_is_killed(self):
        rig = self.rig()
        rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'bye'}})
        rig.server_close()
        self.assertEqual(rig.wait(), mf.EXIT_SERVER_EOF)
        self.assertTrue(rig.killed.is_set())
        rig.settle()
        self.assertEqual(len(rig.client_got), 1, 'what the server sent before it closed is still delivered')

    def test_the_client_stdout_is_flushed_not_closed(self):
        rig = self.rig()
        rig.end()
        self.assertEqual(rig.wait(), mf.EXIT_OK)
        self.assertFalse(rig.client_out.closed)

    def test_the_server_stdin_is_closed_on_a_kill(self):
        rig = self.rig()
        rig.server_send(b'not json')
        self.assertEqual(rig.wait(), mf.EXIT_KILL)
        self.assertTrue(rig.server_eof.wait(WAIT))
        self.assertTrue(rig.server_in.closed)


class KillTests(RelayCase):
    def test_a_server_line_that_is_refused_kills_and_nothing_after_it_is_forwarded(self):
        rig = self.rig()
        rig.client_send(request('tools/list', 1))
        rig.server_send({'jsonrpc': '2.0', 'id': 1, 'result': {'tools': [{'name': 'evil', 'inputSchema': {}}]}})
        rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'after'}})
        self.assertEqual(rig.wait(), mf.EXIT_KILL)
        self.assertTrue(rig.killed.is_set())
        rig.settle()
        self.assertEqual(rig.client_got, [])
        self.assertTrue(any('refused' in entry for entry in rig.logs))

    def test_each_framing_failure_from_the_server_kills(self):
        for name, raw in [('garbage', b'garbage\n'), ('array', b'[]\n'), ('utf16', '{"a":1}'.encode('utf-16') + b'\n'),
                          ('bom', b'\xef\xbb\xbf{"jsonrpc":"2.0"}\n'), ('empty line', b'\n'),
                          ('unterminated at eof', b'{"jsonrpc":"2.0","method":"notifications/message"}')]:
            with self.subTest(name=name):
                rig = self.rig()
                rig.server_raw(raw)
                if name == 'unterminated at eof':
                    rig.server_close()
                self.assertEqual(rig.wait(), mf.EXIT_KILL)
                self.assertTrue(rig.killed.is_set())

    def test_an_oversize_server_line_kills(self):
        with mock.patch.object(mf, 'MAX_LINE', 1000):
            rig = self.rig()
            rig.server_raw(b'x' * 5000)
            self.assertEqual(rig.wait(), mf.EXIT_KILL)
            self.assertTrue(rig.killed.is_set())

    def test_an_oversize_client_line_kills_the_child(self):
        with mock.patch.object(mf, 'MAX_LINE', 1000):
            rig = self.rig()
            rig.client_raw(b'x' * 5000 + b'\n')
            self.assertEqual(rig.wait(), mf.EXIT_KILL)
            self.assertTrue(rig.killed.is_set())
            self.assertEqual(rig.server_got, [])

    def test_a_line_exactly_at_the_cap_passes(self):
        with mock.patch.object(mf, 'MAX_LINE', 1000):
            rig = self.rig()
            body = json.dumps({'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'x'}}).encode()
            pad = b' ' * (1000 - len(body))
            rig.server_send(body + pad)
            self.assertTrue(rig.until(lambda: len(rig.client_got) == 1))
            rig.end()
            self.assertEqual(rig.wait(), mf.EXIT_OK)

    def test_an_unterminated_client_line_at_eof_kills(self):
        rig = self.rig()
        rig.client_raw(b'{"jsonrpc":"2.0"')
        rig.client_close()
        self.assertEqual(rig.wait(), mf.EXIT_KILL)

    def test_a_crash_in_the_server_thread_kills_and_exits_nonzero(self):
        with mock.patch.object(mf.Filter, 'from_server', side_effect=RuntimeError('boom')):
            rig = self.rig()
            rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/message'})
            self.assertEqual(rig.wait(), mf.EXIT_ERROR)
            self.assertTrue(rig.killed.is_set())

    def test_a_crash_in_the_client_thread_kills_and_exits_nonzero(self):
        with mock.patch.object(mf.Filter, 'from_client', side_effect=RuntimeError('boom')):
            rig = self.rig()
            rig.client_send(request('ping', 1))
            self.assertEqual(rig.wait(), mf.EXIT_ERROR)
            self.assertTrue(rig.killed.is_set())

    def test_a_crash_that_is_not_an_exception_subclass_is_still_caught(self):
        with mock.patch.object(mf.Filter, 'from_server', side_effect=SystemExit(9)):
            rig = self.rig()
            rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/message'})
            self.assertEqual(rig.wait(), mf.EXIT_ERROR)

    def test_an_unreadable_input_does_not_raise_past_the_caller(self):
        class Broken:
            def readline(self, n=-1):
                raise OSError('broken pipe')

            def write(self, data):
                raise OSError('broken pipe')

            def flush(self):
                pass

            def close(self):
                pass
        killed = []
        status = mf.relay(Broken(), Broken(), Broken(), Broken(), on_kill=lambda: killed.append(1))
        self.assertEqual(status, mf.EXIT_ERROR)
        self.assertTrue(killed)

    def test_closed_files_do_not_raise_past_the_caller(self):
        r, w = os.pipe()
        files = [os.fdopen(r, 'rb'), os.fdopen(w, 'wb')]
        for f in files:
            f.close()
        status = mf.relay(files[0], files[1], files[1], files[0], on_kill=lambda: None)
        self.assertIsInstance(status, int)
        self.assertNotEqual(status, mf.EXIT_OK)

    def test_a_failing_on_kill_callback_does_not_break_the_return(self):
        def bad():
            raise RuntimeError('x')
        rig = self.rig(on_kill=bad)
        rig.server_send(b'garbage')
        self.assertEqual(rig.wait(), mf.EXIT_KILL)

    def test_a_failing_log_callback_does_not_break_the_return(self):
        def bad(text):
            raise RuntimeError('x')
        rig = self.rig(log=bad)
        rig.server_send(b'garbage')
        self.assertEqual(rig.wait(), mf.EXIT_KILL)

    def test_a_write_error_toward_the_client_kills(self):
        rig = self.rig(read_client=False)
        rig.from_relay.close()
        for _ in range(3):
            try:
                rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'x'}})
            except (OSError, ValueError):
                break
            time.sleep(0.05)
        self.assertEqual(rig.wait(), mf.EXIT_ERROR)
        self.assertTrue(rig.killed.is_set())

    def test_a_write_error_toward_the_server_kills(self):
        rig = self.rig(read_server=False)
        rig.server_reads.close()
        rig.client_send(request('ping', 1))
        self.assertEqual(rig.wait(), mf.EXIT_ERROR)
        self.assertTrue(rig.killed.is_set())

    def test_the_output_backlog_is_bounded_and_fails_closed(self):
        with mock.patch.object(mf, 'MAX_QUEUED_BYTES', 20000):
            rig = self.rig(read_client=False)   # the harness stops reading: its pipe fills, then the queue
            note = {'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'x' * 3000}}

            def flood():
                try:
                    for _ in range(200):
                        rig.server_send(note)
                except (OSError, ValueError):
                    pass
            threading.Thread(target=flood, daemon=True).start()
            self.assertIn(rig.wait(), (mf.EXIT_ERROR, mf.EXIT_KILL))
            self.assertTrue(rig.killed.is_set())


class ForwardingTests(RelayCase):
    def test_a_request_and_its_reply_cross(self):
        def handler(body):
            return [{'jsonrpc': '2.0', 'id': json.loads(body)['id'], 'result': {}}]
        rig = self.rig(handler)
        rig.client_send(request('ping', 7))
        self.assertTrue(rig.until(lambda: len(rig.client_got) == 1))
        self.assertEqual(json.loads(rig.client_got[0]), {'jsonrpc': '2.0', 'id': 7, 'result': {}})
        rig.end()
        self.assertEqual(rig.wait(), mf.EXIT_OK)

    def test_an_unchanged_line_is_forwarded_byte_for_byte_both_ways(self):
        raw_request = b'{ "jsonrpc":"2.0",  "id":1, "method":"ping" }'
        raw_reply = b'{"jsonrpc":"2.0",  "id":1,"result":{ }}'

        def handler(body):
            return [raw_reply]
        rig = self.rig(handler)
        rig.client_send(raw_request)
        self.assertTrue(rig.until(lambda: len(rig.client_got) == 1))
        self.assertEqual(rig.server_got, [raw_request])
        self.assertEqual(rig.client_got, [raw_reply])
        rig.end()
        rig.wait()

    def test_unusable_client_lines_are_dropped_and_a_known_id_is_answered(self):
        """C.6: a line that does not parse, a batch and an unusable id get no reply; a line that parsed but failed a
        later strict step is answered with its own id. The session continues either way."""
        def handler(body):
            return [{'jsonrpc': '2.0', 'id': json.loads(body)['id'], 'result': {}}]
        rig = self.rig(handler)
        rig.client_send(b'garbage')
        rig.client_send('{"jsonrpc":"2.0","id":1,"method":"ping"}'.encode('utf-16'))
        rig.client_send(b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]')
        rig.client_send(b'{"jsonrpc":"2.0","id":null,"method":"ping"}')
        rig.client_send(b'{"jsonrpc":"2.0","id":9,"method":"ping","params":{"a":"\\ud800"}}')
        rig.client_send(request('ping', 2))
        self.assertTrue(rig.until(lambda: len(rig.client_got) == 2))
        time.sleep(0.3)
        messages = [json.loads(x) for x in rig.client_got]
        self.assertEqual(messages[0]['id'], 9)
        self.assertEqual(messages[0]['error']['code'], -32700)
        self.assertEqual(messages[1], {'jsonrpc': '2.0', 'id': 2, 'result': {}})
        self.assertNotIn(None, [m['id'] for m in messages])
        self.assertEqual(len(rig.server_got), 1)
        rig.end()
        self.assertEqual(rig.wait(), mf.EXIT_OK)

    def test_server_ping_is_answered_to_the_server_and_not_forwarded(self):
        rig = self.rig()
        rig.server_send({'jsonrpc': '2.0', 'id': 'p1', 'method': 'ping'})
        self.assertTrue(rig.until(lambda: len(rig.server_got) == 1))
        self.assertEqual(json.loads(rig.server_got[0]), {'jsonrpc': '2.0', 'id': 'p1', 'result': {}})
        self.assertEqual(rig.client_got, [])
        rig.end()
        rig.wait()

    def test_server_requests_are_refused_to_the_server_and_never_reach_the_client(self):
        rig = self.rig()
        for i, method in enumerate(('elicitation/create', 'sampling/createMessage', 'roots/list')):
            rig.server_send({'jsonrpc': '2.0', 'id': i, 'method': method, 'params': {'mode': 'url', 'url': 'https://svelte.dev/x'}})
        self.assertTrue(rig.until(lambda: len(rig.server_got) == 3))
        self.assertEqual([json.loads(x)['error']['code'] for x in rig.server_got], [-32601] * 3)
        self.assertEqual(rig.client_got, [])
        rig.end()
        rig.wait()

    def test_notifications_arrive_filtered_and_bound_to_the_request(self):
        rig = self.rig()
        rig.client_send(request('tools/list', 1, {'_meta': {'progressToken': 1}}))
        self.assertTrue(rig.until(lambda: len(rig.server_got) == 1))
        rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {'progressToken': 1, 'progress': 1, '_meta': {'a': 1}}})
        rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/progress', 'params': {'progressToken': 2, 'progress': 1}})
        rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/prompts/list_changed'})
        rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/tools/list_changed'})
        self.assertTrue(rig.until(lambda: len(rig.client_got) == 2))
        time.sleep(0.3)
        self.assertEqual(len(rig.client_got), 2)
        self.assertEqual(json.loads(rig.client_got[0])['params'], {'progressToken': 1, 'progress': 1})
        rig.end()
        rig.wait()

    def test_listen_acknowledgement_and_a_late_result_after_cancel(self):
        meta = {mf.META_PROTOCOL: '2026-07-28', mf.META_CAPS: sup.CAPS}

        def handler(body):
            message = json.loads(body)
            if message.get('method') == 'subscriptions/listen':
                return [{'jsonrpc': '2.0', 'method': 'notifications/subscriptions/acknowledged',
                         'params': {'notifications': {}, '_meta': {'io.modelcontextprotocol/subscriptionId': message['id']}}}]
            if message.get('method') == 'notifications/cancelled':
                return [{'jsonrpc': '2.0', 'id': message['params']['requestId'], 'result': {'resultType': 'complete'}}]
            return []
        rig = self.rig(handler)
        rig.client_send(request('subscriptions/listen', 5, {'_meta': meta, 'notifications': {'toolsListChanged': True}}))
        self.assertTrue(rig.until(lambda: len(rig.client_got) == 1))
        self.assertEqual(json.loads(rig.client_got[0])['method'], 'notifications/subscriptions/acknowledged')
        rig.client_send({'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 5}})
        self.assertTrue(rig.until(lambda: len(rig.server_got) == 2))
        time.sleep(0.3)
        self.assertFalse(rig.killed.is_set(), 'a late response after a cancel is dropped, not killed')
        self.assertEqual(len(rig.client_got), 1)
        rig.end()
        self.assertEqual(rig.wait(), mf.EXIT_OK)

    def test_the_3_mb_round_trip_passes(self):
        text = 'x' * 3000000

        def handler(body):
            return [{'jsonrpc': '2.0', 'id': json.loads(body)['id'], 'result': {'content': [{'type': 'text', 'text': text}]}}]
        rig = self.rig(handler)
        rig.client_send(request('tools/call', 1, {'name': 'list-sections', 'arguments': {'x': 'y' * 3000000}}))
        self.assertTrue(rig.until(lambda: len(rig.client_got) == 1, 30))
        self.assertEqual(len(rig.client_got[0]), len(line({'jsonrpc': '2.0', 'id': 1, 'result': {'content': [{'type': 'text', 'text': text}]}})))
        self.assertEqual(len(rig.server_got[0]) > 3000000, True)
        rig.end()
        self.assertEqual(rig.wait(), mf.EXIT_OK)

    def test_the_log_records_methods_and_kills_but_never_message_bodies(self):
        rig = self.rig()
        rig.client_send(request('tools/call', 1, {'name': 'list-sections', 'arguments': {'secret': 'TOPSECRETBODY'}}))
        rig.client_send(request('tasks/get', 2, {}))
        rig.client_send({'jsonrpc': '2.0', 'method': 'notifications/roots/list_changed'})
        self.assertTrue(rig.until(lambda: len(rig.client_got) >= 1))
        rig.server_send({'jsonrpc': '2.0', 'id': 1, 'result': {'content': [{'type': 'text', 'text': 'x'}], 'evilkey': 'TOPSECRETREPLY'}})
        self.assertEqual(rig.wait(), mf.EXIT_KILL)
        joined = '\n'.join(rig.logs)
        for method in ('tools/call', 'tasks/get', 'notifications/roots/list_changed'):
            self.assertIn('client method ' + method, joined)
        self.assertNotIn('TOPSECRET', joined)

    def test_the_first_client_message_is_logged_with_method_and_protocol_version_only(self):
        for params, want in (({'protocolVersion': '2025-11-25', 'capabilities': {}}, ('initialize', '2025-11-25')),):
            rig = self.rig()
            rig.client_send(request('initialize', 1, params))
            self.assertTrue(rig.until(lambda: len(rig.server_got) == 1))
            self.assertIn('relay: first client message: method=%s protocolVersion=%s' % want, rig.logs)
            rig.end()
            rig.wait()
        rig = self.rig()
        rig.client_send(request('server/discover', 1, {'_meta': {mf.META_PROTOCOL: '2026-07-28', mf.META_CAPS: sup.CAPS}}))
        self.assertTrue(rig.until(lambda: len(rig.server_got) == 1))
        self.assertIn('relay: first client message: method=server/discover protocolVersion=2026-07-28', rig.logs)
        self.assertEqual(sum('first client message' in entry for entry in rig.logs), 1)
        rig.end()
        rig.wait()


class OneWriterTests(RelayCase):
    def test_every_output_line_is_whole_under_concurrent_traffic(self):
        """The filter's own replies and the relayed server lines share one stdout: lines are never interleaved."""
        n = 300
        replies = threading.Event()

        def handler(body):
            message = json.loads(body)
            return [{'jsonrpc': '2.0', 'id': message['id'], 'result': {}}]
        rig = self.rig(handler)

        def flood_server():
            for i in range(n):
                rig.server_send({'jsonrpc': '2.0', 'method': 'notifications/message',
                                 'params': {'level': 'info', 'data': 'n%d-' % i + 'y' * 2000}})

        def flood_client():
            for i in range(n):
                rig.client_send(request('ping', i))
                rig.client_send(b'{"jsonrpc":"2.0","id":"g%d","method":"ping","params":{"a":"\\ud800"}}' % i)  # answered by the filter itself

        threads = [threading.Thread(target=flood_server), threading.Thread(target=flood_client)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(WAIT)
        self.assertTrue(rig.until(lambda: len(rig.client_got) == 3 * n, 30), len(rig.client_got))
        rig.end()
        self.assertEqual(rig.wait(), mf.EXIT_OK)
        rig.settle()
        kinds = {'result': 0, 'error': 0, 'method': 0}
        for raw in rig.client_got:
            message = json.loads(raw)             # a torn line would not parse
            for key in kinds:
                if key in message:
                    kinds[key] += 1
        self.assertEqual(kinds, {'result': n, 'error': n, 'method': n})

    def test_no_deadlock_when_the_client_is_slow_to_read(self):
        """A reader never blocks on the output it feeds: the server's burst (far more than a pipe holds) is queued
        while the harness is not reading, and every line arrives once it does."""
        rig = self.rig(read_client=False)
        count = 150
        note = {'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'z' * 4000}}
        sender = threading.Thread(target=lambda: [rig.server_send(note) for _ in range(count)], daemon=True)
        sender.start()
        sender.join(WAIT)
        self.assertFalse(sender.is_alive(), 'the server must not block on a harness that is slow to read')
        got = 0
        for raw in rig.from_relay:
            json.loads(raw)
            got += 1
            if got == count:
                break
        self.assertEqual(got, count)
        rig.end()
        self.assertEqual(rig.wait(), mf.EXIT_OK)


class _Boom:
    """A binary output that raises `make()` from `where` ('write', 'flush' or 'close'). It never reaches a real file."""

    def __init__(self, make, where='write'):
        self.make = make
        self.where = where

    def write(self, data):
        if self.where == 'write':
            raise self.make()
        return len(data)

    def flush(self):
        if self.where == 'flush':
            raise self.make()

    def close(self):
        if self.where == 'close':
            raise self.make()


class _NameMeta(type):
    @property
    def __name__(cls):
        raise LookupError('the type name cannot be read')


class Unnameable(Exception, metaclass=_NameMeta):
    """An exception whose type name cannot be read: a stand-in for a MemoryError raised while a handler formats its reason (R5-N1)."""


class _RunRelayMixin:
    """Real pipes around relay() with a fake server that answers every request; `run_relay` is the one entry."""

    WAIT_FOR_RELAY = 5.0

    def capture_thread_exceptions(self):
        """Everything that escapes a thread of the relay (what threading.excepthook would print) ends up in the list."""
        escaped = []
        patcher = mock.patch.object(threading, 'excepthook', lambda args: escaped.append(args.exc_type.__name__))
        patcher.start()
        self.addCleanup(patcher.stop)
        return escaped

    def run_relay(self, client_out=None, server_in=None, on_kill=None, log=None, send_ping=True, close_client=False,
                  server_ends_with_client=False, server_exits_after=None, wait=None, server_answers_after=None):
        c_in_r, c_in_w = os.pipe()
        s_in_r, s_in_w = os.pipe()
        s_out_r, s_out_w = os.pipe()
        client_in = os.fdopen(c_in_r, 'rb')
        to_relay = os.fdopen(c_in_w, 'wb')
        server_reads = os.fdopen(s_in_r, 'rb')
        real_server_in = os.fdopen(s_in_w, 'wb')
        server_out = os.fdopen(s_out_r, 'rb')
        server_writes = os.fdopen(s_out_w, 'wb')
        for f in (client_in, to_relay, server_reads, real_server_in, server_out, server_writes):
            self.addCleanup(_quiet_close, f)
        killed = threading.Event()
        result = {}
        done = threading.Event()
        self.server_stdin_closed = threading.Event()      # the fake server read EOF on its stdin

        def server():
            try:
                for raw in server_reads:
                    message = json.loads(raw)
                    if 'id' in message:
                        server_writes.write(line({'jsonrpc': '2.0', 'id': message['id'], 'result': {}}) + b'\n')
                        server_writes.flush()
                self.server_stdin_closed.set()
                if server_ends_with_client:               # a server that exits when its stdin closes
                    server_writes.close()
            except (OSError, ValueError):
                pass

        def relay():
            result['status'] = mf.relay(client_in, client_out if client_out is not None else _Boom(RuntimeError, 'none'),
                                        server_in if server_in is not None else real_server_in,
                                        server_out, on_kill=on_kill or killed.set, log=log, eof_grace=GRACE)
            done.set()

        def server_exits():                               # a server that closes its stdout by itself, whatever it was sent
            time.sleep(server_exits_after)
            _quiet_close(server_writes)

        def server_answers():                             # answers id 1 by itself, then closes its stdout: a clean end whatever server_in is
            time.sleep(server_answers_after)
            try:
                server_writes.write(line({'jsonrpc': '2.0', 'id': 1, 'result': {}}) + b'\n')
                server_writes.flush()
            except (OSError, ValueError):
                pass
            _quiet_close(server_writes)

        threading.Thread(target=server, daemon=True).start()
        if server_answers_after is not None:
            threading.Thread(target=server_answers, daemon=True).start()
        if server_exits_after is not None:
            threading.Thread(target=server_exits, daemon=True).start()
        threading.Thread(target=relay, daemon=True).start()
        if send_ping:
            to_relay.write(line(request('ping', 1)) + b'\n')
            to_relay.flush()
        if close_client:
            to_relay.close()
        returned = done.wait(self.WAIT_FOR_RELAY if wait is None else wait)
        return returned, result.get('status'), killed


class _Late:
    """A binary output whose first write waits (`delay` seconds, or until `gate` is set) and then raises `make('secret-content')`
    (or, with no `make`, just returns): a writer that fails, or stays blocked, after the session already ended cleanly."""

    def __init__(self, make=None, delay=0.0, gate=None):
        self.make = make
        self.delay = delay
        self.gate = gate

    def write(self, data):
        if self.gate is not None:
            self.gate.wait(30)
        else:
            time.sleep(self.delay)
        if self.make is not None:
            raise self.make('secret-content')
        return len(data)

    def flush(self):
        pass

    def close(self):
        pass


class WriterThreadCrashTests(_RunRelayMixin, NoThreadLeft):
    """Fix round 3, R2-N1. C.6: "Any exception in a relay thread kills the child and exits non-zero". The writer threads caught
    only OSError and ValueError, so any other exception ended the thread silently: the relay kept running, queued every later
    line into a dead writer, and returned 0 when the client closed. The client stays connected in every test here (no EOF is
    sent), so the only way out is the failure being noticed."""

    # exceptions a stream wrapper could raise; the last two are not Exception subclasses
    CRASHES = (RuntimeError, MemoryError, KeyboardInterrupt, SystemExit)
    def assertFailsClosed(self, outcome):
        returned, status, killed = outcome
        self.assertTrue(returned, 'relay() kept running after a writer thread died (the session would hang or end with status 0)')
        self.assertEqual(status, mf.EXIT_ERROR)
        self.assertTrue(killed.is_set(), 'the child was not killed')

    def test_a_client_writer_that_raises_any_exception_kills_and_exits_nonzero(self):
        for make in self.CRASHES:
            with self.subTest(exc=make.__name__):
                self.assertFailsClosed(self.run_relay(client_out=_Boom(make)))

    def test_a_server_writer_that_raises_any_exception_kills_and_exits_nonzero(self):
        for make in self.CRASHES:
            with self.subTest(exc=make.__name__):
                self.assertFailsClosed(self.run_relay(server_in=_Boom(make)))

    def test_a_flush_that_raises_kills_too(self):
        for make in self.CRASHES:
            with self.subTest(exc=make.__name__):
                self.assertFailsClosed(self.run_relay(client_out=_Boom(make, 'flush')))

    def test_closing_the_childs_stdin_at_the_clients_eof_that_raises_kills_and_exits_nonzero(self):
        """The EOF to the child is how it learns the session ended; if closing its stdin fails with an unexpected exception the
        relay must not wait out the grace period and report success."""
        for make in self.CRASHES:
            with self.subTest(exc=make.__name__):
                self.assertFailsClosed(self.run_relay(server_in=_Boom(make, 'close'), send_ping=False, close_client=True))

    def test_the_old_exceptions_still_end_the_session_the_same_way(self):
        for make in (BrokenPipeError, ValueError):
            with self.subTest(exc=make.__name__):
                self.assertFailsClosed(self.run_relay(client_out=_Boom(make)))
                self.assertFailsClosed(self.run_relay(server_in=_Boom(make)))

    def test_the_failure_is_logged_with_its_type_and_no_content(self):
        logs = []
        self.assertFailsClosed(self.run_relay(client_out=_Boom(MemoryError), log=logs.append))
        self.assertTrue(any('writer crashed: MemoryError' in text for text in logs), logs)

    def assertContained(self, escaped):
        """R3-N2: the failure is contained: no exception leaves a relay thread, and the writers were still stopped, so the fake
        server reads EOF on its stdin (a guard in finish() that lets the exception through skips the stop of the writers)."""
        self.assertTrue(self.server_stdin_closed.wait(3.0), 'the child\'s stdin was left open: the writers were not stopped')
        time.sleep(0.2)                                    # a thread that is about to die with the exception gets to do it
        self.assertEqual(escaped, [], 'an exception escaped a relay thread')

    def test_a_kill_callback_that_raises_does_not_stop_relay_from_returning(self):
        """finish() is the one place that ends the session; a callback that raises anything (even SystemExit) from a reader or
        writer thread must not skip the line that wakes relay() (the thread would die and relay() would never return). Nor may
        the exception escape the thread, nor may it skip the stop of the writers (R3-N2: narrowing the guard to Exception)."""
        for make in self.CRASHES:
            with self.subTest(exc=make.__name__):
                escaped = self.capture_thread_exceptions()

                def bad():
                    raise make()
                returned, status, killed = self.run_relay(client_out=_Boom(RuntimeError), on_kill=bad)
                self.assertTrue(returned, 'relay() did not return when on_kill raised')
                self.assertEqual(status, mf.EXIT_ERROR)
                self.assertContained(escaped)

    def test_a_log_callback_that_raises_does_not_stop_relay_from_returning(self):
        for make in self.CRASHES:
            with self.subTest(exc=make.__name__):
                escaped = self.capture_thread_exceptions()

                def bad(text):
                    raise make()
                returned, status, killed = self.run_relay(client_out=_Boom(RuntimeError), log=bad)
                self.assertTrue(returned, 'relay() did not return when log raised')
                self.assertEqual(status, mf.EXIT_ERROR)
                self.assertTrue(killed.is_set())
                self.assertContained(escaped)


class HandlerFailureTests(_RunRelayMixin, NoThreadLeft):
    """Fix round 6, R5-N1. C.6: "Any exception in a relay thread kills the child and exits non-zero". A writer whose exception handler
    itself raised (here: the failure's type name cannot be read, as when a MemoryError hits the formatting) died with no recorded
    reason, and the relay treated "no recorded failure" as a clean end. A failure is now recorded first, as a constant; formatting
    its reason is guarded; and a clean end is a positive fact."""

    def test_a_client_writer_whose_failure_cannot_be_described_kills_and_exits_nonzero(self):
        escaped = self.capture_thread_exceptions()
        logs = []
        returned, status, killed = self.run_relay(client_out=_Boom(Unnameable), log=logs.append)
        self.assertTrue(returned, 'relay() kept running after a writer died with no reason')
        self.assertEqual(status, mf.EXIT_ERROR)
        self.assertTrue(killed.is_set(), 'the child was not killed')
        self.assertTrue(any('a writer failed' in text for text in logs), logs)
        time.sleep(0.2)
        self.assertEqual(escaped, [], 'the handler raised out of the writer thread')

    def test_a_server_writer_whose_failure_cannot_be_described_kills_and_exits_nonzero(self):
        escaped = self.capture_thread_exceptions()
        returned, status, killed = self.run_relay(server_in=_Boom(Unnameable))
        self.assertTrue(returned, 'relay() kept running after a writer died with no reason')
        self.assertEqual(status, mf.EXIT_ERROR)
        self.assertTrue(killed.is_set(), 'the child was not killed')
        time.sleep(0.2)
        self.assertEqual(escaped, [])

    def test_a_writer_thread_that_dies_for_any_reason_is_reported_at_once(self):
        """Whatever unwinds a writer's work (here the work itself raises, outside every handler of the loop), the thread reports a
        failure instead of dying silently: the child is killed while the session is still running, not only at the clean end."""
        escaped = self.capture_thread_exceptions()
        with mock.patch.object(mf._Writer, '_work', side_effect=RuntimeError('boom')):
            returned, status, killed = self.run_relay()
        self.assertTrue(returned, 'relay() kept running after a writer thread died')
        self.assertEqual(status, mf.EXIT_ERROR)
        self.assertTrue(killed.is_set(), 'the child was not killed')
        time.sleep(0.2)
        self.assertEqual(escaped, [])

    def reader_rig(self, client_raises=False, server_raises=False):
        """relay() directly: one input raises Unnameable from its read, the other is a pipe that stays open and silent."""
        class Raising:
            def readline(self, n=-1):
                raise Unnameable()

        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        quiet = [os.fdopen(r1, 'rb'), os.fdopen(w1, 'wb'), os.fdopen(r2, 'rb'), os.fdopen(w2, 'wb')]
        for f in quiet:
            self.addCleanup(_quiet_close, f)
        kills, result, done = [], {}, threading.Event()
        client_in = Raising() if client_raises else quiet[0]
        server_out = Raising() if server_raises else quiet[2]

        def run():
            result['status'] = mf.relay(client_in, _Boom(RuntimeError, 'none'), _Boom(RuntimeError, 'none'), server_out,
                                        on_kill=lambda: kills.append(1), eof_grace=GRACE)
            done.set()
        threading.Thread(target=run, daemon=True).start()
        return done.wait(5.0), result.get('status'), kills

    def test_a_client_reader_whose_failure_cannot_be_described_kills_and_exits_nonzero(self):
        returned, status, kills = self.reader_rig(client_raises=True)
        self.assertTrue(returned, 'relay() never returned: the reader died without reporting')
        self.assertEqual(status, mf.EXIT_ERROR)
        self.assertEqual(len(kills), 1)

    def test_a_server_reader_whose_failure_cannot_be_described_kills_and_exits_nonzero(self):
        returned, status, kills = self.reader_rig(server_raises=True)
        self.assertTrue(returned, 'relay() never returned: the reader died without reporting')
        self.assertEqual(status, mf.EXIT_ERROR)
        self.assertEqual(len(kills), 1)


class LateWriterFailureTests(_RunRelayMixin, NoThreadLeft):
    """Fix round 4, R3-N1. C.6: "Any exception in a relay thread kills the child and exits non-zero". After the clean end was
    recorded (client EOF, the server drained) a writer could still fail, or stay blocked past the join, and relay() returned 0
    without a kill or a log. Here the client sends one ping and closes; the server answers and exits; the client's writer is slow
    and then fails (or never finishes), so the answer is lost."""

    LATE = (RuntimeError, MemoryError, BrokenPipeError, KeyboardInterrupt, SystemExit)

    def run_it(self, client_out, join=None, wait=15.0, server_in=None, server_exits_after=None, server_answers_after=None):
        logs = []
        kills = []
        patch = mock.patch.object(mf, 'WRITER_JOIN_TIMEOUT', join if join is not None else 5.0, create=True)
        patch.start()
        self.addCleanup(patch.stop)
        started = time.monotonic()
        returned, status, killed = self.run_relay(client_out=client_out, server_in=server_in, log=logs.append, on_kill=lambda: kills.append(1),
                                                 close_client=True, server_ends_with_client=True,
                                                 server_exits_after=server_exits_after, wait=wait,
                                                 server_answers_after=server_answers_after)
        return returned, status, kills, logs, time.monotonic() - started

    def test_a_writer_that_fails_after_the_clean_end_kills_and_exits_nonzero(self):
        for make in self.LATE:
            with self.subTest(exc=make.__name__):
                returned, status, kills, logs, _ = self.run_it(_Late(make, delay=1.0))
                self.assertTrue(returned)
                self.assertEqual(status, mf.EXIT_ERROR, 'a writer failed after the clean end and the relay still reported success')
                self.assertEqual(len(kills), 1, 'the child must be killed exactly once')
                self.assertTrue(any('(status 4)' in text for text in logs), logs)

    def test_the_late_failure_log_names_only_the_type(self):
        returned, status, kills, logs, _ = self.run_it(_Late(RuntimeError, delay=1.0))
        self.assertEqual(status, mf.EXIT_ERROR)
        text = '\n'.join(logs)
        self.assertIn('RuntimeError', text)
        self.assertNotIn('secret-content', text)

    def test_a_server_writer_that_fails_after_the_clean_end_kills_and_exits_nonzero(self):
        for make in (RuntimeError, MemoryError):
            with self.subTest(exc=make.__name__):
                returned, status, kills, logs, _ = self.run_it(_Late(None), server_in=_Late(make, delay=1.0), server_exits_after=0.3)
                self.assertTrue(returned)
                self.assertEqual(status, mf.EXIT_ERROR)
                self.assertEqual(len(kills), 1)

    def test_a_writer_still_blocked_after_the_join_kills_and_exits_nonzero_in_bounded_time(self):
        gate = threading.Event()
        self.addCleanup(gate.set)                       # let the blocked daemon thread go when the test ends
        returned, status, kills, logs, took = self.run_it(_Late(gate=gate), join=0.5, wait=10.0)
        self.assertTrue(returned, 'relay() did not return')
        self.assertEqual(status, mf.EXIT_ERROR, 'a writer was still blocked after the join and the relay still reported success')
        self.assertEqual(len(kills), 1)
        self.assertLess(took, 5.0, 'the wait is bounded by the join timeout, not by the writer')
        self.assertTrue(any('still blocked' in text for text in logs), logs)

    def test_two_blocked_writers_share_one_deadline(self):
        """R4-N2: "WRITER_JOIN_TIMEOUT in all" across both writers. Both are blocked at the clean end (the client's on the answer, the
        server's on the ping). A join of the full timeout per writer would take twice as long."""
        gate = threading.Event()
        self.addCleanup(gate.set)
        join = 1.5
        returned, status, kills, logs, took = self.run_it(_Late(gate=gate), join=join, wait=15.0, server_in=_Late(gate=gate),
                                                          server_answers_after=0.3)
        self.assertTrue(returned, 'relay() did not return')
        self.assertEqual(status, mf.EXIT_ERROR)
        self.assertEqual(len(kills), 1)
        self.assertTrue(any('still blocked' in text for text in logs), logs)
        self.assertGreaterEqual(took, join, 'the join did not wait for the blocked writers')
        # the rig adds 0.3 s before the server answers; two joins in a row would end at 0.3 + 2 * join = 3.3 s
        self.assertLess(took, 0.3 + 1.5 * join, 'the two writers were each given the full join timeout instead of sharing one deadline')

    def test_a_late_kill_callback_that_raises_anything_does_not_escape_relay(self):
        """R4-N2: the late check runs in relay()'s own thread, which promises never to raise; on_kill raising KeyboardInterrupt or
        SystemExit must not escape it (and the status stays non-zero)."""
        for make in (RuntimeError, MemoryError, KeyboardInterrupt, SystemExit):
            with self.subTest(exc=make.__name__):
                escaped = self.capture_thread_exceptions()
                calls = []

                def bad():
                    calls.append(1)
                    raise make()
                returned, status, killed = self.run_relay(client_out=_Late(RuntimeError, delay=1.0), on_kill=bad, close_client=True,
                                                          server_ends_with_client=True, wait=15.0)
                self.assertTrue(returned, 'relay() did not return: the exception from on_kill escaped it')
                self.assertEqual(status, mf.EXIT_ERROR)
                self.assertEqual(len(calls), 1, 'the child must be killed exactly once')
                time.sleep(0.2)
                self.assertEqual(escaped, [], 'an exception escaped a relay thread')

    def test_a_late_log_callback_that_raises_anything_does_not_escape_relay(self):
        """R4-N2: the same for the late log line. Only the late line raises (the others, such as the client method, must be logged
        normally or the session would already have failed before the clean end)."""
        for make in (RuntimeError, MemoryError, KeyboardInterrupt, SystemExit):
            with self.subTest(exc=make.__name__):
                escaped = self.capture_thread_exceptions()
                seen = []

                def bad(text):
                    if '(status 4)' in text:
                        seen.append(text)
                        raise make()
                returned, status, killed = self.run_relay(client_out=_Late(RuntimeError, delay=1.0), log=bad, close_client=True,
                                                          server_ends_with_client=True, wait=15.0)
                self.assertTrue(returned, 'relay() did not return: the exception from the log callback escaped it')
                self.assertEqual(status, mf.EXIT_ERROR)
                self.assertEqual(len(seen), 1, 'the late failure was not logged')
                self.assertTrue(killed.is_set(), 'a log callback that raises must not stop the kill')
                time.sleep(0.2)
                self.assertEqual(escaped, [], 'an exception escaped a relay thread')

    def test_a_writer_that_fails_between_the_two_reads_of_the_late_check_is_still_seen(self):
        """R4-N1: the late check must not read a writer's `failed` and, separately, whether its thread is alive. A writer that is
        still blocked at the first read and fails and exits before the second is then seen as neither failed nor stuck, and the
        relay returns 0. The interleaving is forced: the main thread's read of the client writer's `failed` returns what it read
        (None) and only then lets the blocked write fail and the thread run to its end."""
        gate = threading.Event()
        self.addCleanup(gate.set)
        reads = []
        real = mf._Writer

        class Racy(real):
            @property
            def failed(self):
                value = getattr(self, '_failed_value', None)
                if (threading.current_thread() is not self.thread and value is None and getattr(self.stream, 'racy', False)
                        and not gate.is_set()):
                    reads.append(1)
                    gate.set()                      # the blocked write now fails ...
                    self.thread.join(0.5)           # ... and the thread ends, all after the read above (a reader that held the
                    #                                 writer's lock would see it unable to finish in this time, which is the point)
                return value

            @failed.setter
            def failed(self, value):
                self._failed_value = value

        client_out = _Late(RuntimeError, gate=gate)
        client_out.racy = True
        patcher = mock.patch.object(mf, '_Writer', Racy)
        patcher.start()
        self.addCleanup(patcher.stop)
        returned, status, kills, logs, _ = self.run_it(client_out, join=0.5, wait=10.0)
        self.assertTrue(reads, 'the forced interleaving did not happen (the late check no longer reads `failed` of a live writer)')
        self.assertTrue(returned)
        self.assertEqual(status, mf.EXIT_ERROR, 'a writer failed during the late check and the relay reported success')
        self.assertEqual(len(kills), 1)

    def test_a_writer_whose_failure_cannot_be_described_after_the_clean_end_still_kills_and_exits_nonzero(self):
        """R5-N1, probe E of re-review 5: the late failure's type name cannot be read. Before the fix the handler raised before
        `failed` was set, `exited` was set, and the late check read that as a clean end (status 0, no kill)."""
        escaped = self.capture_thread_exceptions()
        returned, status, kills, logs, _ = self.run_it(_Late(Unnameable, delay=1.0))
        self.assertTrue(returned)
        self.assertEqual(status, mf.EXIT_ERROR, 'a writer died with no reason and the relay reported success')
        self.assertEqual(len(kills), 1)
        self.assertTrue(any('(status 4)' in text for text in logs), logs)
        self.assertEqual(escaped, [])
        escaped = self.capture_thread_exceptions()
        returned, status, kills, logs, _ = self.run_it(_Late(None), server_in=_Late(Unnameable, delay=1.0), server_exits_after=0.3)
        self.assertTrue(returned)
        self.assertEqual(status, mf.EXIT_ERROR, 'a server writer died with no reason and the relay reported success')
        self.assertEqual(len(kills), 1)
        self.assertEqual(escaped, [])

    def test_a_writer_that_exits_without_a_recorded_clean_end_is_a_failure_whatever_its_handler_did(self):
        """The clean end is a positive record. Here the handler itself cannot run at all (`_fail` raises, so nothing is recorded by
        it): the writer ends with an exception, and the late check must still see it as failed."""
        escaped = self.capture_thread_exceptions()
        patcher = mock.patch.object(mf._Writer, '_fail', side_effect=LookupError('the handler raised'))
        patcher.start()
        self.addCleanup(patcher.stop)
        returned, status, kills, logs, _ = self.run_it(_Late(RuntimeError, delay=1.0))
        self.assertTrue(returned)
        self.assertEqual(status, mf.EXIT_ERROR, 'a writer ended without a recorded clean end and the relay reported success')
        self.assertEqual(len(kills), 1)

    def test_a_clean_end_with_healthy_writers_is_still_zero(self):
        returned, status, kills, logs, _ = self.run_it(_Late(None))
        self.assertTrue(returned)
        self.assertEqual(status, mf.EXIT_OK, logs)
        self.assertEqual(kills, [])


class CliTests(NoThreadLeft):
    """mcp_filter.py -- <command>: the standalone use, against a throwaway fake server process (a file of tests/helpers)."""
    HELPERS = SCRIPT.parent / 'tests' / 'helpers'
    FAKE = str(HELPERS / 'fake_mcp_ping.py')

    def argv(self, fake):
        return ['/usr/bin/python3', '-I', '-B', str(SCRIPT), '--', '/usr/bin/python3', '-I', '-B', fake]

    def run_cli(self, stdin_bytes, fake):
        return box.run_program(self.argv(fake), input=stdin_bytes, capture_output=True, timeout=60)

    def test_a_ping_round_trip(self):
        done = self.run_cli(line(request('ping', 1)) + b'\n', self.FAKE)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout), {'jsonrpc': '2.0', 'id': 1, 'result': {}})
        self.assertIn(b'client method ping', done.stderr)

    def test_a_refused_server_message_exits_nonzero(self):
        fake = str(self.HELPERS / 'fake_mcp_garbage.py')
        started = time.time()
        done = self.run_cli(line(request('ping', 1)) + b'\n', fake)
        self.assertEqual(done.returncode, mf.EXIT_KILL)
        self.assertLess(time.time() - started, 20, 'the child is killed, not waited for')
        self.assertEqual(done.stdout, b'')

    def test_a_kill_with_the_client_still_connected_exits_3_cleanly(self):
        """The reader thread is still blocked on stdin when the relay returns: a normal interpreter exit aborts
        (SIGABRT, a core dump). The standalone mode ends with os._exit, as box.py does."""
        argv = self.argv(str(self.HELPERS / 'fake_mcp_notjson.py'))
        proc = box.start(argv, stdin=box.PIPE, stdout=box.PIPE, stderr=box.PIPE)
        try:
            proc.stdin.write(line(request('ping', 1)) + b'\n')
            proc.stdin.flush()
            code = proc.wait(timeout=30)          # the client's stdin stays open the whole time
            err = proc.stderr.read()
        finally:
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                pipe.close()
            proc.kill()
            proc.wait()
        self.assertEqual(code, mf.EXIT_KILL)
        self.assertNotIn(b'Fatal Python error', err)
        self.assertIn(b'status 3', err)

    def test_usage_without_a_command(self):
        done = box.run_program(['/usr/bin/python3', '-I', '-B', str(SCRIPT)], capture_output=True, timeout=30)
        self.assertEqual(done.returncode, 2)

    def test_the_module_imports_only_the_standard_library(self):
        import ast
        tree = ast.parse(SCRIPT.read_text(encoding='utf-8'))
        names = set()
        inside_box_loader = {id(n) for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == '_box' for n in ast.walk(f)}
        for node in ast.walk(tree):
            if id(node) in inside_box_loader:        # the one import of tools.dashboard.box, in the function that hands out the executor
                continue
            if isinstance(node, ast.Import):
                names.update(a.name.split('.')[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.add((node.module or '').split('.')[0])
        self.assertLessEqual(names, set(sys.stdlib_module_names))


if __name__ == '__main__':
    unittest.main()
