"""Edge cases of oc_openai.managed that the scenario suites do not reach."""

from contextlib import contextmanager, suppress
import fcntl
import io
import json
import os
from pathlib import Path
import queue
import runpy
import select
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import types
from tempfile import TemporaryDirectory
import unittest
import unittest.mock
from unittest.mock import patch

from oc_openai.managed import broker, client, protocol, relay, relay_receipt, runtime
from oc_openai.managed.client import DispatchOutcome, ProbeError


# Unix socket paths must fit in 108 bytes, so their scratch directories never follow a long TMPDIR.
SHORT_TMP = '/tmp'  # NOSONAR(S5443): each scratch directory is a private mkdtemp leaf.


def _deadline(seconds=5.0):
    return time.monotonic() + seconds


def _wire(test, data):
    """A Wire whose peer sends `data` from a thread and then closes, open until the test ends."""
    left, right = socket.socketpair()

    def send():
        try:
            if data:
                right.sendall(data)
            right.shutdown(socket.SHUT_WR)
        except OSError:
            pass  # The reader stopped early and closed its end.

    # A thread, so a body larger than the socket buffer cannot block the test before it reads.
    sender = threading.Thread(target=send, daemon=True)
    sender.start()
    test.addCleanup(right.close)
    test.addCleanup(sender.join, 5)
    test.addCleanup(left.close)
    return client.Wire(left, _deadline()), right


def _http(status=200, headers=(('Content-Type', 'application/json'),), body=b'{}', *, length=True):
    lines = [f'HTTP/1.1 {status} OK'] + [f'{key}: {value}' for key, value in headers]
    if length:
        lines.append(f'Content-Length: {len(body)}')
    return '\r\n'.join(lines).encode() + b'\r\n\r\n' + body


def _chunked(*chunks, trailer=b'\r\n', headers=(('Content-Type', 'text/event-stream'),)):
    body = b''.join(f'{len(chunk):x}'.encode() + b'\r\n' + chunk + b'\r\n' for chunk in chunks) + b'0\r\n' + trailer
    return _http(headers=(*headers, ('Transfer-Encoding', 'chunked')), body=body, length=False)


class ClientParsingTests(unittest.TestCase):
    def refused(self, message, call, *args, **kwargs):
        with self.assertRaisesRegex(ProbeError, message):
            call(*args, **kwargs)

    def test_json_must_be_unique_finite_clean_and_an_object(self):
        self.refused('deadline expired', client.remaining, time.monotonic() - 1)
        for raw in (b'{"a": 1, "a": 2}', b'{"a": NaN}', b'{"a": ["\\u0000"]}', b'{"\\ud800": 1}', b'not json'):
            with self.subTest(raw=raw):
                self.refused('invalid JSON response', client.object_json, raw)
        self.refused('expected a JSON object', client.object_json, b'[1]')
        self.assertEqual(client.object_json(b'{"a": [1.5, {"b": "c"}]}'), {'a': [1.5, {'b': 'c'}]})

    def test_requests_carry_auth_and_body_within_the_limit(self):
        raw = client.request('POST', '/x', host='h', auth='Basic a', accept='application/json', body={'k': 1})
        self.assertIn(b'Authorization: Basic a\r\n', raw)
        self.assertTrue(raw.endswith(b'\r\n\r\n{"k":1}'))
        self.refused('exceeds the relay limit', client.request, 'POST', '/x', host='h', auth=None,
                     accept='a', body={'k': 'x' * client.MAX_REQUEST})

    def test_the_wire_refuses_eof_and_oversized_framing(self):
        wire, _peer = _wire(self, b'')
        self.refused('unexpected EOF', wire.take, 1)
        wire, _peer = _wire(self, b'x' * 20)
        self.refused('framing exceeded', wire.through, b'\r\n', 10)
        wire, _peer = _wire(self, b'x' * 12 + b'\r\n')
        self.refused('framing exceeded', wire.through, b'\r\n', 10)

    def test_handoff_reports_each_relay_answer(self):
        for answer, outcome in ((b'H', DispatchOutcome.HANDED_OFF), (b'Z', DispatchOutcome.ZERO_BYTES_SENT),
                                (b'?', DispatchOutcome.UNCERTAIN), (b'', DispatchOutcome.UNCERTAIN)):
            with self.subTest(answer=answer):
                wire, peer = _wire(self, answer)
                self.assertIs(client.handoff(wire, b'raw'), outcome)
                self.assertEqual(peer.recv(16), b'N\x00\x00\x00\x03raw')

    def response(self, data, **kwargs):
        wire, _peer = _wire(self, data)
        return client.Response(wire, **kwargs), wire

    def test_responses_need_an_exact_status_clean_headers_and_known_framing(self):
        for data, message in (
                (b'HTTP/9 200\r\n\r\n', 'invalid HTTP response status'),
                (_http(500), 'unexpected HTTP status 500'),
                (_http(headers=(('Bad Header', 'x'),)), 'invalid or duplicate'),
                (_http(headers=(('A', '1'), ('a', '2'))), 'invalid or duplicate'),
                (_http(headers=(('Content-Encoding', 'gzip'),)), 'compressed'),
                (_http(headers=(('Content-Type', 'text/html'),)), 'media type'),
                (_http(headers=(('Content-Type', 'application/json'), ('Transfer-Encoding', 'chunked'))),
                 'unsupported HTTP response framing'),
                (_http(length=False), 'unsupported HTTP response framing')):
            with self.subTest(data=data[:40]):
                self.refused(message, self.response, data, status=200, media='application/json')

    def test_chunked_bodies_are_checked_at_every_boundary(self):
        response, _wire_ = self.response(_chunked(b'ab', b'cd'), status=200)
        self.assertEqual(b''.join(response.chunks(10)), b'abcd')
        for data, message in ((_chunked(b'ab').replace(b'ab\r\n0', b'abXX0'), 'chunk terminator'),
                              (_chunked(b'ab', trailer=b'X: y\r\n\r\n'), 'trailers refused'),
                              (_http(headers=(('Transfer-Encoding', 'chunked'),), body=b'zz\r\n', length=False),
                               'invalid HTTP chunk size')):
            with self.subTest(message=message):
                response, _ = self.response(data, status=200)
                self.refused(message, lambda: b''.join(response.chunks(100)))
        response, _ = self.response(_http(body=b'x' * 20), status=200)
        self.refused('exceeds its size limit', lambda: b''.join(response.chunks(10)))

    def test_event_streams_are_bounded_and_complete(self):
        stream = b'data: {"type": "a"}\n\n: comment\n\n'
        response, _ = self.response(_chunked(stream), status=200)
        self.assertEqual(list(response.events()), [{'type': 'a'}])
        for body, message in ((b'event: x\n\n', 'unsupported event stream field'),
                              (b'data: {"type": "a"}\n', 'incomplete event stream frame'),
                              (b'data: ' + b'x' * client.MAX_EVENT, 'size limit')):
            with self.subTest(message=message):
                response, _ = self.response(_chunked(body), status=200)
                self.refused(message, lambda: list(response.events()))
        frame = client._EventFrame()
        frame.line_count = client.MAX_EVENTS * 8
        self.refused('line limit', frame.add_line, b'')
        frame = client._EventFrame()
        frame.event_count = client.MAX_EVENTS
        frame.add_line(b'data: {}')
        self.refused('event limit', frame.add_line, b'')
        frame = client._EventFrame()
        frame.size = client.MAX_EVENT
        self.refused('size limit', frame.add_line, b'data: x')

    def test_a_subscription_needs_the_connected_hello(self):
        response, _ = self.response(_chunked(b'data: {"type": "other"}\n\n'), status=200)
        self.refused('confirm event subscription', client.Subscription, response)
        response, _ = self.response(_chunked(b'data: {"type": "server.connected"}\n\ndata: {"n": 1}\n\n'),
                                    status=200)
        self.assertEqual(list(client.Subscription(response)), [{'n': 1}])


PINS = client.TurnPins('sbx', 'inc', 'ses_abc', 'msg_abc', 3)


class TurnEventTests(unittest.TestCase):
    def test_evidence_binds_only_after_the_pinned_input_is_delivered(self):
        events = client.TurnEvents(PINS)
        data = {'sessionID': 'ses_abc'}
        self.assertIsNone(events.accept({'type': 'x', 'data': 'not a dict'}))
        self.assertIsNone(events.accept({'type': 'x', 'data': {'sessionID': 'other'}}))
        self.assertIsNone(events.accept({'type': 'session.execution.succeeded', 'data': data}))
        self.assertIsNone(events.accept({'type': 'session.inbox.delivered', 'data': {**data, 'inboxID': 'msg_abc'}}))
        self.assertIsNone(events.accept({'type': 'session.step.started',
                                         'data': {**data, 'assistantMessageID': 'msg_a1'}}))
        delta = {**data, 'assistantMessageID': 'msg_a1', 'delta': 'hi', 'ordinal': 0}
        self.assertEqual(events.accept({'type': 'session.text.delta', 'data': delta}),
                         client.TurnEvent('text_delta', 'hi', ('msg_a1', 0)))
        self.assertIsNone(events.accept({'type': 'session.text.delta', 'data': {**delta, 'ordinal': True}}))
        self.assertIsNone(events.accept({'type': 'session.text.delta',
                                         'data': {**delta, 'assistantMessageID': 'msg_other'}}))
        self.assertEqual(events.accept({'type': 'session.execution.succeeded', 'data': data}).kind, 'turn_completed')
        self.assertEqual(events.accept({'type': 'session.execution.failed', 'data': data}).kind, 'turn_error')
        self.assertIsNone(events.accept({'type': 'session.other', 'data': data}))


@contextmanager
def _worker(*replies, answer=b'H'):
    """A one-shot relay endpoint per reply: read the handoff frame, answer, then send the reply."""
    with TemporaryDirectory(dir=SHORT_TMP) as directory:
        path = Path(directory) / 'w.sock'
        received = []
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            listener.listen(len(replies) or 1)

            def serve():
                try:
                    for reply in replies:
                        connection, _ = listener.accept()
                        with connection:
                            header = connection.recv(5)
                            size = int.from_bytes(header[1:], 'big')
                            body = b''
                            while len(body) < size:
                                body += connection.recv(size - len(body))
                            received.append(body)
                            connection.sendall(answer + reply)
                except OSError:
                    pass  # The test ended before its replies were taken and closed the listener.

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                yield path, received
            finally:
                # On Linux, shutdown wakes a thread blocked in accept; close alone does not.
                with suppress(OSError):
                    listener.shutdown(socket.SHUT_RDWR)
                listener.close()
                thread.join(5)


def _json_reply(data):
    return _http(body=json.dumps({'data': data}).encode())


class OpenCodeTests(unittest.TestCase):
    def code(self, path, password='secret'):
        return client.OpenCode(path, password, sandbox_addr='sbx', incarnation_id='inc', grant_generation=3)

    def test_a_session_is_created_once_in_the_workspace(self):
        session = {'id': 'ses_abc', 'location': {'directory': '/workspace'}}
        with _worker(_json_reply(session)) as (path, received):
            code = self.code(path)
            self.assertEqual(code.create_session(_deadline()), 'ses_abc')
        self.assertIn(b'Authorization: Basic ', received[0])
        with self.assertRaisesRegex(ProbeError, 'already pinned'):
            code.create_session(_deadline())
        for data, message in (('nope', 'lacks an identity'), ({'id': 'bad'}, 'invalid native session ID'),
                              ({'id': 'ses_abc', 'location': {'directory': '/tmp'}}, 'disposable workspace')):
            with self.subTest(message=message), _worker(_json_reply(data)) as (path, _):
                with self.assertRaisesRegex(ProbeError, message):
                    self.code(path, None).create_session(_deadline())

    def test_a_request_the_relay_did_not_hand_off_is_refused(self):
        with _worker(b'', answer=b'Z') as (path, _), self.assertRaisesRegex(ProbeError, 'zero_bytes_sent'):
            self.code(path).create_session(_deadline())

    def test_prompts_are_pinned_to_the_job_and_session(self):
        code = self.code(Path('/unused'))
        with self.assertRaisesRegex(ProbeError, 'does not match the pinned job'):
            code.encode_prompt(PINS, 'hi')
        code._thread_id = 'ses_abc'
        with self.assertRaisesRegex(ProbeError, 'invalid prompt message ID'):
            code.encode_prompt(client.TurnPins('sbx', 'inc', 'ses_abc', 'bad', 3), 'hi')
        echo = {'id': 'msg_abc', 'sessionID': 'ses_abc', 'type': 'user'}
        with _worker(_json_reply(echo), _json_reply({**echo, 'type': 'assistant'})) as (path, received):
            code.path = path
            code.prompt(PINS, 'hi', _deadline())
            with self.assertRaisesRegex(ProbeError, 'did not echo'):
                code.prompt(PINS, 'hi', _deadline())
        self.assertIn(b'"text":"hi"', received[0])

    def test_the_event_subscription_streams_after_the_hello(self):
        stream = _chunked(b'data: {"type": "server.connected"}\n\ndata: {"type": "x"}\n\n')
        with _worker(stream) as (path, _), self.code(path).events(_deadline()) as subscription:
            self.assertEqual(list(subscription), [{'type': 'x'}])



ACTIVE = relay.grant_record('inc', 7, True)
MANAGED = Path(relay.__file__).parent


class _Grant:
    """A grant directory whose lifetime file is exclusively locked, as the host owner holds it."""

    def __init__(self, test, state=ACTIVE):
        scratch = TemporaryDirectory()
        test.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / 'grant'
        self.path.mkdir()
        for leaf in ('lock', 'lifetime'):
            (self.path / leaf).write_bytes(b'')
        self.state(state)
        owner = os.open(self.path / 'lifetime', os.O_RDONLY)
        test.addCleanup(os.close, owner)
        fcntl.flock(owner, fcntl.LOCK_EX)

    def state(self, record):
        # Replace the file whole, as the host runtime does. Truncating and rewriting it in place lets a
        # concurrent status() read an empty state, which is terminal, so a serving relay would exit.
        staged = self.path / 'state.new'
        staged.write_bytes(record)
        os.replace(staged, self.path / 'state')

    def lease(self, seconds=60, record=ACTIVE, **identities):
        return relay.Lease(self.path, record, time.monotonic_ns() + int(seconds * 1e9), **identities)


class _Peer:
    """A pollable stand-in for a socket whose send and recv follow a script."""

    def __init__(self, test, *, send=(), recv=()):
        self.sock, self.other = socket.socketpair()
        test.addCleanup(self.sock.close)
        test.addCleanup(self.other.close)
        self.sends, self.recvs = list(send), list(recv)

    def fileno(self):
        return self.sock.fileno()

    @staticmethod
    def _next(script, value):
        step = script.pop(0)
        if isinstance(step, BaseException) or (isinstance(step, type) and issubclass(step, BaseException)):
            raise step
        return step(value) if callable(step) else step

    def send(self, data):
        return self._next(self.sends, data)

    def recv(self, size):
        return self._next(self.recvs, size)


class _Lease:
    """A lease whose activity follows a script, then stays at its last answer."""

    def __init__(self, *answers, record=ACTIVE, deadline_ns=None):
        self.answers = list(answers) or [True]
        self.active_record = record
        self.deadline_ns = deadline_ns or time.monotonic_ns() + 60 * 10**9

    def active(self):
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


def _pair(test):
    left, right = socket.socketpair()
    test.addCleanup(left.close)
    test.addCleanup(right.close)
    return left, right


def _frame(request, mode=b'N'):
    return mode + struct.pack('!I', len(request)) + request


def _drain(peer):
    data = b''
    while chunk := peer.recv(4096):
        data += chunk
    return data


def _thread(test, target, *args):
    worker = threading.Thread(target=target, args=args, daemon=True)
    worker.start()
    test.addCleanup(worker.join, 5)
    return worker


class LeaseTests(unittest.TestCase):
    def test_a_status_poll_never_sees_a_state_change_half_written(self):
        # The serve tests flip the state while relay.serve polls it. A torn read is terminal and ends serving.
        grant = _Grant(self)
        lease = grant.lease()
        seen, stop = set(), threading.Event()

        def poll():
            while not stop.is_set():
                seen.add(lease.status())

        poller = _thread(self, poll)
        self.addCleanup(stop.set)
        for _ in range(500):
            grant.state(b'pending\n')
            grant.state(ACTIVE)
        stop.set()
        poller.join(5)
        # A poller that never ran, or never finished, would pass the subset check vacuously.
        self.assertFalse(poller.is_alive())
        self.assertTrue(seen)
        self.assertEqual(seen - {'pending', 'active'}, set())

    def test_a_grant_is_pinned_to_the_inodes_it_was_opened_with(self):
        grant = _Grant(self)
        with self.assertRaisesRegex(ValueError, 'Invalid grant directory'):
            relay.Lease(grant.path / 'lock', ACTIVE, 0)
        lease = grant.lease()
        pinned = {field: getattr(lease, field) for field in ('directory_identity', 'lock_identity', 'lifetime_identity')}
        self.assertEqual(grant.lease(**pinned).lifetime_identity, lease.lifetime_identity)
        with self.assertRaisesRegex(ValueError, 'Grant inode changed'):
            grant.lease(lock_identity=(0, 0), directory_identity=lease.directory_identity)
        os.link(grant.path / 'lock', grant.path / 'second')
        with self.assertRaisesRegex(ValueError, 'Invalid grant inode'):
            grant.lease()
        with self.assertRaisesRegex(OSError, 'Grant directory changed'), \
                relay.Lease(grant.path, ACTIVE, 0, (0, 0), (0, 0), (0, 0))._directory():
            pass

    def test_status_follows_the_state_file_owner_and_deadline(self):
        grant = _Grant(self)
        lease = grant.lease()
        self.assertTrue(lease.active())
        grant.state(b'pending\n')
        self.assertEqual(lease.status(), 'pending')
        grant.state(b'inc 7 terminal\n')
        self.assertEqual(lease.status(), 'terminal')
        self.assertEqual(grant.lease(seconds=-1).status(), 'terminal')
        grant.state(ACTIVE)
        with patch.object(relay.time, 'monotonic_ns', side_effect=[0, 10**30]):
            self.assertEqual(lease.status(), 'terminal')
        (grant.path / 'state').unlink()
        self.assertEqual(lease.status(), 'terminal')

    def test_the_owner_lock_must_be_held_on_the_pinned_inode(self):
        grant = _Grant(self)
        lease = grant.lease()
        directory = os.open(grant.path, os.O_RDONLY)
        self.addCleanup(os.close, directory)
        self.assertEqual(relay.host_owns_job(directory, (0, 0)), False)
        (grant.path / 'lifetime').rename(grant.path / 'aside')
        self.assertEqual(lease.status(), 'terminal')
        (grant.path / 'aside').rename(grant.path / 'lifetime')
        self.assertEqual(lease.status(), 'active')
        (grant.path / 'lock').rename(grant.path / 'lock-aside')
        (grant.path / 'lock').write_bytes(b'')
        self.assertEqual(lease.status(), 'terminal')

    def test_the_fence_refuses_a_replaced_lock_and_times_out_on_a_held_one(self):
        grant = _Grant(self)
        lease = grant.lease()
        with lease.fence():
            pass
        holder = os.open(grant.path / 'lock', os.O_RDONLY)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX)
        with patch.object(relay, 'FENCE_TIMEOUT', 0.02), self.assertRaisesRegex(TimeoutError, 'fence timed out'):
            with lease.fence():
                pass
        (grant.path / 'lock').rename(grant.path / 'lock-aside')
        (grant.path / 'lock').write_bytes(b'')
        with self.assertRaisesRegex(OSError, 'Grant lock changed'), lease.fence():
            pass


class RelayTests(unittest.TestCase):
    def test_read_exact_needs_every_byte_before_the_deadline(self):
        left, right = _pair(self)
        right.sendall(b'abc')
        self.assertEqual(relay.read_exact(left, 3, _deadline()), b'abc')
        with self.assertRaisesRegex(TimeoutError, 'timed out'):
            relay.read_exact(left, 1, time.monotonic() - 1)
        right.close()
        with self.assertRaisesRegex(EOFError, 'Incomplete'):
            relay.read_exact(left, 1, _deadline())

    def test_handoff_reports_whether_the_whole_request_was_accepted(self):
        grant = _Grant(self)
        lease = grant.lease()
        for script, status in (([5], b'H'), ([2], b'U'), ([0], b'Z'), ([BlockingIOError], b'Z'),
                               ([OSError], b'U')):
            with self.subTest(status=status):
                self.assertEqual(relay.handoff(_Peer(self, send=script), b'hello', lease), status)
        grant.state(b'pending\n')
        self.assertEqual(relay.handoff(_Peer(self, send=[5]), b'hello', lease), b'Z')
        (grant.path / 'lock').unlink()
        self.assertEqual(relay.handoff(_Peer(self, send=[5]), b'hello', lease), b'Z')

    def test_deliver_sends_only_while_the_grant_is_active(self):
        grant = _Grant(self)
        lease = grant.lease()
        self.assertEqual(relay.deliver(lease, _Peer(self, send=[len]), b'abc'), 3)
        grant.state(b'pending\n')
        self.assertEqual(relay.deliver(lease, _Peer(self, send=[len]), b'abc'), 0)

    def test_control_reply_forwards_until_the_worker_closes(self):
        lease = _Grant(self).lease()
        worker, worker_peer = _pair(self)
        client, client_peer = _pair(self)
        worker_peer.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
        worker_peer.close()
        relay.control_reply(worker, client, lease)
        self.assertEqual(client_peer.recv(100), b'HTTP/1.1 200 OK\r\n\r\n')

    def test_control_reply_stops_on_an_oversize_closed_or_refused_stream(self):
        lease = _Grant(self).lease()
        with self.subTest('oversize'), patch.object(relay, 'WIRE_LIMIT', 2):
            worker, worker_peer = _pair(self)
            client, client_peer = _pair(self)
            worker_peer.sendall(b'abc')
            relay.control_reply(worker, client, lease)
        with self.subTest('client closed'):
            worker, worker_peer = _pair(self)
            client, client_peer = _pair(self)
            client_peer.close()
            relay.control_reply(worker, client, lease)
        with self.subTest('client half-closed'):
            worker, worker_peer = _pair(self)
            client, client_peer = _pair(self)
            worker_peer.sendall(b'reply')
            client_peer.shutdown(socket.SHUT_WR)
            relay.control_reply(worker, client, lease)
            client_peer.setblocking(False)
            with self.assertRaises(BlockingIOError):
                client_peer.recv(10)
        with self.subTest('refused then busy'):
            worker, worker_peer = _pair(self)
            client, client_peer = _pair(self)
            worker_peer.sendall(b'abc')
            with patch.object(relay, 'deliver', side_effect=[BlockingIOError, 0]) as deliver:
                relay.control_reply(worker, client, lease)
            self.assertEqual(deliver.call_count, 2)
        with self.subTest('expired'):
            worker, worker_peer = _pair(self)
            client, client_peer = _pair(self)
            worker_peer.sendall(b'reply')
            with patch.object(relay, 'STREAM_TIMEOUT', 0):
                relay.control_reply(worker, client, lease)
            client_peer.setblocking(False)
            with self.assertRaises(BlockingIOError):
                client_peer.recv(10)
        with self.subTest('revoked'):
            worker, worker_peer = _pair(self)
            client, client_peer = _pair(self)
            worker_peer.sendall(b'reply')
            relay.control_reply(worker, client, _Grant(self, b'pending\n').lease())
            client_peer.setblocking(False)
            with self.assertRaises(BlockingIOError):
                client_peer.recv(10)

    def test_control_hands_a_framed_request_to_the_worker(self):
        lease = _Grant(self).lease()
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            received = []

            def worker():
                connection, _ = listener.accept()
                with connection:
                    received.append(connection.recv(100))
                    connection.sendall(b'reply')

            _thread(self, worker)
            client, client_peer = _pair(self)
            client_peer.sendall(_frame(b'GET'))
            with patch.object(relay, 'WORKER', listener.getsockname()):
                relay.control(client, lease)
            client.close()
            self.assertEqual(_drain(client_peer), b'Hreply')
            self.assertEqual(received, [b'GET'])

    def test_control_refuses_bad_frames_revoked_grants_and_absent_workers(self):
        grant = _Grant(self)
        lease = grant.lease()
        for frame in (_frame(b'GET', b'X')[:5], _frame(b'')):
            client, client_peer = _pair(self)
            client_peer.sendall(frame)
            relay.control(client, lease)
            client.close()
            self.assertEqual(client_peer.recv(10), b'')
        client, client_peer = _pair(self)
        client_peer.sendall(_frame(b'GET'))
        with patch.object(relay.socket, 'create_connection', side_effect=OSError):
            relay.control(client, lease)
        self.assertEqual(client_peer.recv(10), b'Z')
        client, client_peer = _pair(self)
        client_peer.sendall(_frame(b'GET'))
        with patch.object(relay.socket, 'create_connection', return_value=_pair(self)[0]), \
                patch.object(relay, 'handoff', return_value=b'U'):
            relay.control(client, lease)
        self.assertEqual(client_peer.recv(10), b'U')
        grant.state(b'pending\n')
        client, client_peer = _pair(self)
        client_peer.sendall(_frame(b'GET'))
        relay.control(client, lease)
        self.assertEqual(client_peer.recv(10), b'Z')

    def test_the_provider_connects_the_broker_only_for_an_active_grant(self):
        grant = _Grant(self)
        lease = grant.lease()
        forward = unittest.mock.Mock()
        with TemporaryDirectory(dir=SHORT_TMP) as scratch, socket.socket(socket.AF_UNIX) as broker:
            path = str(Path(scratch) / 'p.sock')
            broker.bind(path)
            broker.listen(1)
            with patch.object(relay, 'PROVIDER_SOCKET', path), \
                    patch.dict(sys.modules, {'relay_receipt': types.SimpleNamespace(forward=forward)}):
                relay.provider('worker', lease, b'proof')
                grant.state(b'pending\n')
                relay.provider('worker', lease, b'proof')
        self.assertEqual(forward.call_count, 1)
        self.assertEqual(forward.call_args.args[0], 'worker')

    def test_a_peer_is_accepted_only_with_an_active_grant_and_a_free_slot(self):
        grant = _Grant(self)
        lease = grant.lease()

        def listener():
            connection, other = _pair(self)
            return types.SimpleNamespace(accept=lambda: (connection, None)), connection

        handled = threading.Event()
        peers, lock = set(), threading.Lock()
        source, connection = listener()
        slots = threading.BoundedSemaphore(1)
        relay._accept_relay_peer(source, 'handler', slots, lease, peers, lock,
                                 lambda client, handler, slots: handled.set())
        self.assertTrue(handled.wait(5))
        self.assertEqual(peers, {connection})
        source, connection = listener()
        relay._accept_relay_peer(source, 'handler', slots, lease, peers, lock, None)
        self.assertEqual(connection.fileno(), -1)
        slots.release()
        failing = types.SimpleNamespace(Thread=unittest.mock.Mock(
            return_value=types.SimpleNamespace(start=unittest.mock.Mock(side_effect=RuntimeError))))
        source, connection = listener()
        with patch.object(relay, 'threading', failing):
            relay._accept_relay_peer(source, 'handler', slots, lease, peers, lock, None)
        self.assertEqual(connection.fileno(), -1)
        self.assertTrue(slots.acquire(blocking=False))
        grant.state(b'pending\n')
        source, connection = listener()
        relay._accept_relay_peer(source, 'handler', threading.BoundedSemaphore(1), lease, peers, lock, None)
        self.assertEqual(connection.fileno(), -1)


class ServeTests(unittest.TestCase):
    def setUp(self):
        self.grant = _Grant(self)
        scratch = TemporaryDirectory(dir=SHORT_TMP)
        self.addCleanup(scratch.cleanup)
        self.control = str(Path(scratch.name) / 'c.sock')
        bound = self.bound = queue.Queue()

        class Recording(socket.socket):
            # Serve binds port 0 itself and reports the port, so no other process can take it in between.
            def bind(self, address):
                super().bind(address)
                if self.family == socket.AF_INET:
                    bound.put(self.getsockname())

        module = types.SimpleNamespace(**{name: getattr(socket, name) for name in dir(socket)
                                          if not name.startswith('__')})
        module.socket = Recording
        for name, value in (('CONTROL_SOCKET', self.control), ('PROVIDER', ('127.0.0.1', 0)), ('socket', module),
                            ('PROVIDER_SOCKET', str(Path(scratch.name) / 'absent.sock'))):
            patcher = patch.object(relay, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        umask = patch.object(relay.os, 'umask')
        umask.start()
        self.addCleanup(umask.stop)

    def wait_for(self, path):
        deadline = _deadline()
        while not Path(path).exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)

    def test_a_terminal_grant_never_binds(self):
        self.grant.state(b'inc 7 terminal\n')
        relay.serve(self.grant.lease(), b'p' * 32)
        self.assertFalse(Path(self.control).exists())

    def serve(self, lease):
        server = _thread(self, relay.serve, lease, b'p' * 32)
        # Cleanups run last-in first-out, so a failing test revokes the grant before joining the relay.
        self.addCleanup(self.grant.state, b'inc 7 terminal\n')
        return server

    def test_serving_stops_on_revocation_and_shuts_down_open_peers(self):
        accepted = threading.Semaphore(0)
        real_accept = relay._accept_relay_peer

        def counted(*args):
            real_accept(*args)
            accepted.release()

        with patch.object(relay, '_accept_relay_peer', counted):
            server = self.serve(self.grant.lease())
            self.wait_for(self.control)
            with socket.socket(socket.AF_UNIX) as closed:
                closed.connect(self.control)
            with socket.create_connection(self.bound.get(timeout=5)) as model:
                self.assertEqual(model.recv(10), b'')
            held = socket.socket(socket.AF_UNIX)
            self.addCleanup(held.close)
            held.connect(self.control)
            held.sendall(b'N')
            for _ in range(3):
                self.assertTrue(accepted.acquire(timeout=5))
            self.grant.state(b'inc 7 terminal\n')
            server.join(5)
        self.assertFalse(server.is_alive())
        self.assertEqual(held.recv(10), b'')

    def test_a_grant_that_leaves_active_ends_serving(self):
        self.grant.state(b'pending\n')
        lease = _Observed(self.grant.lease())
        server = self.serve(lease)
        self.assertTrue(lease.seen['pending'].wait(5))
        self.grant.state(ACTIVE)
        self.assertTrue(lease.seen['active'].wait(5))
        self.grant.state(b'pending\n')
        server.join(5)
        self.assertFalse(server.is_alive())


class _Observed:
    """A lease that records each status serve has seen."""

    def __init__(self, lease):
        self.lease = lease
        self.seen = {status: threading.Event() for status in ('active', 'pending', 'terminal')}

    def status(self):
        status = self.lease.status()
        self.seen[status].set()
        return status

    def active(self):
        return self.status() == 'active'


class _Stop(Exception):
    pass


class RelayMainTests(unittest.TestCase):
    def run_main(self, argv, proof=b'p' * 32):
        real_open, real_lstat = Path.open, Path.lstat

        def fake_open(path, *args, **kwargs):
            return io.BytesIO(proof) if path == Path('/proof/relay') else real_open(path, *args, **kwargs)

        def fake_lstat(path):
            if path == Path('/grant'):
                raise _Stop
            return real_lstat(path)

        with patch.object(sys, 'argv', ['relay.py', *argv]), patch.object(Path, 'open', fake_open), \
                patch.object(Path, 'lstat', fake_lstat):
            runpy.run_path(str(MANAGED / 'relay.py'), run_name='__main__')

    def test_the_entry_point_checks_arguments_and_proof_before_serving(self):
        with self.assertRaisesRegex(SystemExit, 'Invalid relay arguments'):
            self.run_main([])
        with self.assertRaisesRegex(SystemExit, 'proof is missing'):
            self.run_main(['inc', '7', '0'], proof=b'')
        with self.assertRaises(_Stop):
            self.run_main(['inc', '7', '0'])



Receipt = relay_receipt.ReceiptError


def _request(body=b'{}', *headers):
    lines = [b'POST /v1/responses HTTP/1.1', b'Host: x', *headers, b'Content-Length: %d' % len(body)]
    return b'\r\n'.join(lines) + b'\r\n\r\n' + body


class ReceiptFramingTests(unittest.TestCase):
    def test_the_module_imports_its_sibling_when_run_outside_the_package(self):
        with patch.dict(sys.modules, {'relay': relay}):
            namespace = runpy.run_path(str(MANAGED / 'relay_receipt.py'))
        self.assertIs(namespace['relay'], relay)

    def test_waiting_ends_on_readiness_closure_revocation_or_expiry(self):
        peer = _Peer(self)
        peer.other.sendall(b'x')
        relay_receipt._wait(peer, select.POLLIN, _Lease(True), _deadline())
        for lease, deadline in ((_Lease(False), _deadline()), (_Lease(True), time.monotonic() - 1),
                                (_Lease(True, False), _deadline())):
            with self.subTest(lease=lease.answers, deadline=deadline), self.assertRaisesRegex(Receipt, 'expired'):
                relay_receipt._wait(peer, select.POLLIN, lease, deadline)
        quiet = _Peer(self)
        with patch.object(relay, 'GRANT_POLL', 0.001), self.assertRaisesRegex(Receipt, 'expired'):
            relay_receipt._wait(quiet, select.POLLIN, _Lease(True), _deadline(0.05))
        worker = _Peer(self)
        worker.other.close()
        with self.assertRaisesRegex(Receipt, 'peer closed'):
            relay_receipt._wait(quiet, select.POLLIN, _Lease(True), _deadline(), worker)

    def test_reads_retry_busy_sockets_and_refuse_closure(self):
        peer = _Peer(self, recv=[BlockingIOError, b'ab', b'c', b''])
        peer.other.sendall(b'x')
        self.assertEqual(relay_receipt._read_exact(peer, 3, _Lease(), _deadline()), b'abc')
        with self.assertRaisesRegex(Receipt, 'peer closed'):
            relay_receipt._read(peer, 1, _Lease(), _deadline())

    def test_writes_retry_busy_sockets_and_refuse_impossible_counts(self):
        peer = _Peer(self, send=[BlockingIOError, 2, 1, 0])
        relay_receipt._write(peer, b'abc', _Lease(), _deadline())
        with self.assertRaisesRegex(Receipt, 'write refused'):
            relay_receipt._write(peer, b'abc', _Lease(), _deadline())
        delivered = []
        relay_receipt._write(peer, b'ab', _Lease(), _deadline(),
                             deliver=lambda lease, sink, view: delivered.append(bytes(view)) or len(view))
        self.assertEqual(delivered, [b'ab'])

    def test_only_a_plain_bounded_content_length_request_is_framed(self):
        self.assertEqual(relay_receipt._content_length(_request(b'abc').split(b'\r\n\r\n')[0]), 3)
        for header in (b'post / HTTP/1.1\r\nContent-Length: 1', b'POST / HTTP/1.1\r\nno colon',
                       b'POST / HTTP/1.1\r\nBad Name: 1', b'POST / HTTP/1.1\r\nX: \x01',
                       b'POST / HTTP/1.1\r\nTransfer-Encoding: chunked',
                       b'POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1',
                       b'POST / HTTP/1.1\r\nContent-Length: 01', b'POST / HTTP/1.1\r\nHost: x',
                       b'POST / HTTP/1.1\r\nContent-Length: 999999'):
            with self.subTest(header=header), self.assertRaisesRegex(Receipt, 'invalid HTTP request framing'):
                relay_receipt._content_length(header)

    def test_only_the_first_request_is_taken_and_headers_are_bounded(self):
        worker = _Peer(self, recv=[_request(b'abc') + b'PIPELINED'])
        worker.other.sendall(b'x')
        self.assertEqual(relay_receipt._request(worker, _Lease(), _deadline()), _request(b'abc'))
        worker = _Peer(self, recv=[_request(b'abc')[:-2], b'bc'])
        worker.other.sendall(b'x')
        self.assertEqual(relay_receipt._request(worker, _Lease(), _deadline()), _request(b'abc'))
        worker = _Peer(self, recv=[b'x' * 8])
        worker.other.sendall(b'x')
        with patch.object(relay_receipt, 'MAX_HEADER', 8), self.assertRaisesRegex(Receipt, 'exceed limit'):
            relay_receipt._request(worker, _Lease(), _deadline())


class ForwardTests(unittest.TestCase):
    def setUp(self):
        self.lease = _Grant(self).lease()
        self.worker, self.worker_peer = _pair(self)
        self.broker, self.broker_peer = _pair(self)

    def broker_answers(self, request_id=b'r' * 16, body=b'response'):
        seen = {}

        def answer():
            header = relay_receipt.REQUEST_LENGTH.size + len(relay.PROOF_PREFIX) + relay.PROOF_SIZE
            framed = relay.read_exact(self.broker_peer, header, _deadline())
            seen['proof'] = framed[len(relay.PROOF_PREFIX):-relay_receipt.REQUEST_LENGTH.size]
            size, = relay_receipt.REQUEST_LENGTH.unpack(framed[-relay_receipt.REQUEST_LENGTH.size:])
            seen['request'] = relay.read_exact(self.broker_peer, size, _deadline())
            self.broker_peer.sendall(relay_receipt.RESPONSE_HEADER.pack(request_id, len(body)) + body)
            try:
                seen['receipt'] = _drain(self.broker_peer)
            except ConnectionResetError:
                seen['receipt'] = None  # The relay refused the envelope and closed with the body unread.

        return _thread(self, answer), seen

    def test_one_request_is_forwarded_and_its_delivery_receipted(self):
        thread, seen = self.broker_answers()
        self.worker_peer.sendall(_request(b'abc'))
        relay_receipt.forward(self.worker, self.broker, self.lease, b'p' * 32, _deadline())
        thread.join(5)
        self.assertEqual(seen['proof'], b'p' * 32)
        self.assertEqual(seen['request'], _request(b'abc'))
        self.assertEqual(seen['receipt'], relay_receipt.RECEIPT.pack(b'r' * 16, 7, 8))
        self.assertEqual(self.worker_peer.recv(100), b'response')

    def test_proof_grant_envelope_and_socket_failures_are_refused(self):
        for proof in ('p' * 32, b'p'):
            with self.subTest(proof=proof), self.assertRaisesRegex(Receipt, 'invalid relay proof'):
                relay_receipt.forward(self.worker, self.broker, self.lease, proof, _deadline())
        for record in (b'inc 7 terminal\n', b'inc 99999999999999999999 active\n'):
            with self.subTest(record=record), self.assertRaisesRegex(Receipt, 'invalid relay grant'):
                relay_receipt.forward(self.worker, self.broker, _Lease(record=record), b'p' * 32, _deadline())
        thread, _ = self.broker_answers(request_id=bytes(16))
        self.worker_peer.sendall(_request())
        with self.assertRaisesRegex(Receipt, 'invalid private response'):
            relay_receipt.forward(self.worker, self.broker, self.lease, b'p' * 32, _deadline())
        self.broker.close()
        thread.join(5)
        closed = socket.socket()
        closed.close()
        with self.assertRaisesRegex(Receipt, 'I/O failed'):
            relay_receipt.forward(closed, self.broker, self.lease, b'p' * 32, _deadline())



WORKER_IMAGE, RELAY_IMAGE = 'a' * 64, 'b' * 64
HOST_CONTEXT = b'unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\0'


def _done(stdout=b'', returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout, b'')


class _Host:
    """A consistent rootless Podman host behind runtime.host_command."""

    def __init__(self, test):
        self.test = test
        self.containers = {}
        self.calls = []
        self.faults = []
        self.created = 0
        self.boot = b'01234567-89ab-cdef-0123-456789abcdef\n'
        self.tamper = lambda details: None
        patcher = patch.object(runtime, 'host_command', self)
        patcher.start()
        test.addCleanup(patcher.stop)

    def fault(self, *pattern, stdout=b'', returncode=0, raises=None, times=None):
        self.faults.append([pattern, stdout, returncode, raises, times])

    def __call__(self, program, *args, timeout=12):
        if program == 'podman':
            self.test.assertEqual(args[:2], ('--remote=false', '--default-mounts-file=/dev/null'))
            args = args[2:]
        command = (program, *args)
        self.calls.append(command)
        for fault in self.faults:
            pattern, stdout, returncode, raises, times = fault
            if len(command) >= len(pattern) and all(want in ('*', got) for want, got in zip(pattern, command)):
                if times is not None:
                    if not times:
                        continue
                    fault[4] -= 1
                if raises is not None:
                    raise raises
                return _done(stdout, returncode)
        result = getattr(self, program)(*args)
        return result if isinstance(result, subprocess.CompletedProcess) else _done(result)

    def cat(self, path):
        return {str(runtime.SELINUX_ENFORCE): b'1\n', runtime.FIPS_STATUS: b'0\n', str(runtime.BOOT_ID): self.boot,
                str(runtime.SELINUX_PROCESS): HOST_CONTEXT}[path]

    DEFAULT_SECCOMP = json.dumps({
        'defaultAction': 'SCMP_ACT_ERRNO',
        'syscalls': [{'names': ['read', 'add_key', 'keyctl', 'request_key'], 'action': 'SCMP_ACT_ALLOW'}],
    }).encode('utf-8')

    def stat(self, *args):
        path = Path(args[-1])
        info = path.lstat()
        fmt = args[1] if len(args) >= 2 and args[0] == '-c' else '%d:%i:%u:%f'
        if '%h' in fmt:
            return f'{info.st_dev}:{info.st_ino}:{info.st_uid}:{info.st_mode:x}:{info.st_nlink}\n'.encode()
        return runtime.directory_identity(info, 0 if path == runtime.SHARED_TMP else info.st_uid) + b'\n'

    def realpath(self, *args):
        return (os.path.realpath(args[-1]) + '\n').encode()

    def python3(self, *args):
        return self.DEFAULT_SECCOMP

    def findmnt(self, *args):
        return b'tmpfs\n'

    def id(self, *args):
        return f'{os.getuid()}\n'.encode()

    def readlink(self, path):
        namespace = path.rsplit('/', 1)[1]
        return os.readlink(path).encode() if namespace == 'time' else f'{namespace}:[1]\n'.encode()

    def getfattr(self, *args):
        for details in self.containers.values():
            for mount in details['Mounts']:
                if args[-1] == mount['Source'] or args[-1].startswith(mount['Source'] + '/'):
                    return details['MountLabel'].encode() + b'\0'
        return b'unlabeled\0'

    def podman(self, command, *args):
        return getattr(self, 'podman_' + command)(*args)

    def podman_info(self, *args):
        if any('SECCOMPProfilePath' in a for a in args):
            return b'/usr/share/containers/seccomp.json\n'
        return b'true true v2\n'

    def podman_image(self, action, image):
        return json.dumps([{'Id': runtime.SHA256_PREFIX + image, 'Config': {'Env': ['PATH=/usr/bin']}}]).encode()

    def podman_container(self, action, container_id):
        if action == 'exists':
            return _done(returncode=0 if container_id in self.containers else 1)
        if container_id not in self.containers:
            return _done(returncode=125)
        return json.dumps([self.containers[container_id]]).encode()

    def podman_create(self, *args):
        options, index = {'--label': {}, '--volume': [], '--tmpfs': {}, '--security-opt': [], '--ulimit': []}, 0
        while args[index].startswith('--'):
            flag = args[index]
            if flag in ('--network', '--name', '--memory', '--workdir', '--env-file', '--memory-swap'):
                options[flag] = args[index + 1]
            elif flag == '--label':
                key, _, value = args[index + 1].partition('=')
                options[flag][key] = value
            elif flag in ('--volume', '--security-opt', '--ulimit'):
                options[flag].append(args[index + 1])
            elif flag == '--tmpfs':
                destination, _, value = args[index + 1].partition(':')
                options[flag][destination] = value + ',rprivate'
            elif flag.startswith('--security-opt='):
                options['--security-opt'].append(flag.split('=', 1)[1])
            index += 1 if '=' in flag or flag not in (
                '--network', '--name', '--memory', '--workdir', '--env-file', '--memory-swap', '--label',
                '--volume', '--tmpfs', '--security-opt', '--ulimit') else 2
        image = args[index]
        role = options['--label'][runtime.ROLE_LABEL]
        env = ['PATH=/usr/bin', 'container=podman']
        if '--env-file' in options:
            env += Path(options['--env-file']).read_text().splitlines()
        mounts = []
        for volume in options['--volume']:
            source, destination, access = volume.split(':')
            mounts.append({'Destination': destination, 'Type': 'bind', 'Source': source,
                           'RW': access.startswith('rw'), 'Mode': 'Z', 'Propagation': 'rprivate',
                           'Options': ['nosuid', 'nodev', 'noexec']})
        self.created += 1
        container_id = f'{self.created:064x}'
        categories = f's0:c{2 * self.created},c{2 * self.created + 1}'
        memory = int(options['--memory'].removesuffix('b'))
        ulimits = [{'Name': 'RLIMIT_CORE', 'Soft': 0, 'Hard': 0}] if 'core=0' in options['--ulimit'] else []
        self.containers[container_id] = {
            'Id': container_id, 'Name': options['--name'], 'Image': runtime.SHA256_PREFIX + image,
            'Config': {'Labels': options['--label'], 'Env': env, 'User': '0:0'},
            'HostConfig': {'NetworkMode': options['--network'], 'IpcMode': 'private', 'PidMode': 'private',
                           'PidsLimit': 192, 'ReadonlyRootfs': True, 'SecurityOpt': options['--security-opt'],
                           'Ulimits': ulimits,
                           'Memory': memory, 'MemorySwap': memory, 'CgroupMode': 'private',
                           'Tmpfs': options['--tmpfs']},
            'NetworkSettings': {'Networks': {'none': {}}},
            'ProcessLabel': f'system_u:system_r:container_t:{categories}',
            'MountLabel': f'system_u:object_r:container_file_t:{categories}',
            'Mounts': mounts, 'State': {'Status': 'created', 'Running': False}, 'role': role,
        }
        self.tamper(self.containers[container_id])
        return container_id.encode() + b'\n'

    def podman_start(self, container_id):
        details = self.containers[container_id]
        details['State'] = {'Status': 'running', 'Running': True}
        for mount in details['Mounts']:
            if mount['Destination'] == '/control':
                listener = socket.socket(socket.AF_UNIX)
                self.test.addCleanup(listener.close)
                listener.bind(mount['Source'] + '/control.sock')
        return b''

    def podman_stop(self, *args):
        self.containers[args[-1]]['State'] = {'Status': 'exited', 'Running': False}
        return b''

    def podman_rm(self, *args):
        self.containers.pop(args[-1], None)
        return b''

    def podman_ps(self, *args):
        label = args[-1].removeprefix('label=')
        return ''.join(f'{key}\n' for key, details in self.containers.items()
                       if f"{runtime.LABEL}={details['Config']['Labels'].get(runtime.LABEL)}" == label).encode()

    def podman_exec(self, container_id, *command):
        details = self.containers[container_id]
        if command[:2] == ('cat', '/proc/self/attr/current'):
            return details['ProcessLabel'].encode() + b'\0'
        if command[:2] == ('cat', '/sys/fs/cgroup/memory.max'):
            return f"{details['HostConfig']['Memory']}\n0\n".encode()
        if command[0] == 'opencode':
            return b'opencode v2.3.0\n'
        if command[0] == 'readlink':
            namespace = command[1].rsplit('/', 1)[1]
            if namespace == 'time':
                return os.readlink(command[1]).encode()
            return b'net:[100]\n' if namespace == 'net' else f'{namespace}:[{int(container_id, 16) + 10}]\n'.encode()
        if command[0] == 'stat':
            for mount in details['Mounts']:
                if command[-1] == mount['Destination'] or command[-1].startswith(mount['Destination'] + '/'):
                    info = Path(mount['Source'] + command[-1][len(mount['Destination']):]).lstat()
                    return f'{info.st_dev}:{info.st_ino}:0:{stat.S_IMODE(info.st_mode):o}\n'.encode()
        if command[0] == 'python3':
            return b''
        raise AssertionError(command)


class _Broker:
    def __init__(self, matches=True, fails=False):
        self.matches, self.fails, self.activated = matches, fails, 0

    def matches_managed_binding(self, path, lease, proof):
        return self.matches

    def activate(self):
        self.activated += 1
        if self.fails:
            raise KeyboardInterrupt


class _ManagedJob(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(dir=SHORT_TMP)
        self.addCleanup(scratch.cleanup)
        self.shared = Path(scratch.name).resolve() / 'shared'
        self.shared.mkdir(mode=0o700)
        for name, value in (('SHARED_TMP', self.shared), ('check_devbox', lambda: None),
                            ('check_scratch_ancestors', lambda path, shared: None)):
            patcher = patch.object(runtime, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.host = _Host(self)

    def job(self, name='job', **pins):
        root = self.shared / name
        root.mkdir(mode=0o700)
        values = {'model': 'gpt', 'incarnation': 'inc', 'generation': 7, **pins}
        job = runtime.Job(root, runtime.SHA256_PREFIX + WORKER_IMAGE, RELAY_IMAGE, **values)
        self.addCleanup(self.close, job)
        return job

    def close(self, job):
        try:
            job.close()
        except runtime.JobRuntimeError:
            pass
        for fd in (job.lifetime, job.workspace_fd, job.held_fence):
            if fd is not None:
                os.close(fd)

    def prepared(self, **pins):
        job = self.job(**pins)
        job.prepare()
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(job.provider_socket))
        job.provider_socket.chmod(0o600)
        return job

    def started(self):
        job = self.prepared()
        job.start()
        return job

    def container(self, job, role):
        return self.host.containers[job.ids[role]]



class JobLifecycleTests(_ManagedJob):
    def test_a_job_is_prepared_started_activated_revoked_and_removed(self):
        job = self.started()
        self.assertEqual(json.loads(job.receipt.read_bytes())['generation'], 7)
        broker = _Broker()
        job.activate(broker)
        self.assertEqual(broker.activated, 1)
        self.assertEqual((job.grant / 'state').read_bytes(), job.lease.active_record)
        job.assert_file(None)
        job.revoke()
        self.assertEqual((job.grant / 'state').read_bytes(), b'inc 7 terminal\n')
        job.revoke()
        job.close()
        self.assertEqual(self.host.containers, {})
        self.assertIsNone(job.lifetime)

    def test_activation_needs_readiness_a_pending_grant_and_a_broker_that_accepts(self):
        job = self.started()
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'verified readiness'):
            job.activate(_Broker(matches=False))
        with self.assertRaises(KeyboardInterrupt):
            job.activate(_Broker(fails=True))
        self.assertEqual((job.grant / 'state').read_bytes(), b'inc 7 terminal\n')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'no longer pending'):
            job.activate(_Broker())

    def test_a_stopped_container_is_not_running(self):
        job = self.started()
        self.container(job, 'relay')['State'] = {'Status': 'exited', 'Running': False}
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'relay to be running'):
            job.assert_running()

    def test_pins_and_the_run_directory_are_checked_before_anything_is_created(self):
        for pins in ({'model': 'a b'}, {'incarnation': ''}, {'generation': True}, {'generation': 0}):
            with self.subTest(pins=pins), self.assertRaisesRegex(runtime.JobRuntimeError, 'Invalid managed worker'):
                runtime.Job(self.shared / 'x', WORKER_IMAGE, RELAY_IMAGE, **{
                    'model': 'gpt', 'incarnation': 'inc', 'generation': 1, **pins}).prepare()
        for root, message in ((self.shared / 'a:b', 'unsupported component'),
                              (self.shared / 'x' / '..' / 'y', 'unsupported component'),
                              (self.shared / 'x' / 'y', 'leaf under the shared'),
                              (self.shared / ('n' * 120), 'too long for Unix sockets'),
                              (self.shared / 'absent', 'must already exist')):
            with self.subTest(root=root), self.assertRaisesRegex(runtime.JobRuntimeError, message):
                runtime.Job(root, WORKER_IMAGE, RELAY_IMAGE, 'gpt', 'inc').prepare()
        job = self.job('full')
        (job.root / 'stray').write_bytes(b'')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'must be empty'):
            job.prepare()

    def test_scratch_root_failures_are_reported_without_detail(self):
        job = self.job()
        with patch.object(runtime, 'check_scratch_location', side_effect=RuntimeError('loop')), \
                self.assertRaisesRegex(runtime.JobRuntimeError, 'could not be verified'):
            job.prepare()
        with patch.object(runtime, 'check_scratch_location', side_effect=runtime.JobRuntimeError('kept')), \
                self.assertRaisesRegex(runtime.JobRuntimeError, 'kept'):
            job.prepare()
        link = self.shared.parent / 'link'
        link.symlink_to(self.shared)
        checked = []
        with patch.object(runtime, 'SHARED_TMP', link), \
                patch.object(runtime, 'check_scratch_ancestors', lambda path, shared: checked.append(path)):
            self.assertEqual(runtime.Job(link / 'job', WORKER_IMAGE, RELAY_IMAGE, 'gpt', 'inc')._scratch_root(),
                             self.shared / 'job')
        self.assertEqual(checked, [link / 'job', self.shared / 'job'])

    def test_the_host_must_see_the_same_private_run_directory(self):
        job = self.job()
        self.host.fault('stat', stdout=b'0:0:0:0\n')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'expected private run directory'):
            job.prepare()

    def test_start_requires_a_prepared_job_with_a_bound_provider_socket(self):
        job = self.job()
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'not prepared'):
            job.start()

    def test_start_refuses_an_unexpected_worker_relay_or_namespace(self):
        cases = (
            (('podman', 'exec', '*', 'opencode'), {'stdout': b'opencode v9\n'}, 'OpenCode 2.3.0'),
            (('podman', 'exec', '*', 'readlink', runtime.NETNS_PATH), {'stdout': b'other\n'}, 'did not join'),
            (('readlink', runtime.NETNS_PATH), {'stdout': b'net:[100]\n'}, 'host network namespace'),
            (('podman', 'exec', '*', 'python3', '-c', "import socket; assert socket.if_nameindex() == [(1, 'lo')]"),
             {'stdout': b'eth0'}, 'network fixture output'),
            (('podman', 'create'), {'stdout': b'\xff'}, 'Invalid worker create receipt'),
            (('podman', 'create'), {'stdout': b'short'}, 'Invalid worker create receipt'),
            (('podman', 'exec', '*', 'cat', '/proc/self/attr/current'), {'stdout': b'other'}, 'effective worker SELinux'),
            (('getfattr',), {'raises': runtime.JobRuntimeError('x')}, 'Could not verify worker bind mount'),
            (('getfattr',), {'stdout': b'other'}, 'effective worker bind mount label'),
            (('podman', 'exec', '*', 'cat', '/sys/fs/cgroup/memory.max'), {'stdout': b'max\n'}, 'memory or swap'),
        )
        for index, (pattern, fault, message) in enumerate(cases):
            with self.subTest(message=message):
                self.host.faults = [[pattern, fault.get('stdout', b''), 0, fault.get('raises'), None]]
                job = self.job(f'job{index}')
                job.prepare()
                listener = socket.socket(socket.AF_UNIX)
                self.addCleanup(listener.close)
                listener.bind(str(job.provider_socket))
                job.provider_socket.chmod(0o600)
                with self.assertRaisesRegex(runtime.JobRuntimeError, message):
                    job.start()

    def test_a_listener_that_never_answers_is_not_ready(self):
        job = self.prepared()
        self.host.fault('podman', 'exec', '*', 'python3', '-c', runtime.PROBE_NATIVE, returncode=1)
        clock = iter(range(0, 1000, 5))
        with patch.object(runtime.time, 'monotonic', lambda: next(clock)), patch.object(runtime.time, 'sleep'), \
                self.assertRaisesRegex(runtime.JobRuntimeError, 'did not become ready'):
            job.start()


    def test_start_refuses_containers_that_do_not_match_their_request(self):
        def relay_shares_worker_categories(details):
            if details['role'] == 'relay':
                worker, = (other for other in self.host.containers.values() if other['role'] == 'worker'
                           and other['Config']['Labels'] == {**details['Config']['Labels'], runtime.ROLE_LABEL: 'worker'})
                details.update(ProcessLabel=worker['ProcessLabel'], MountLabel=worker['MountLabel'])

        cases = (
            (lambda details: details.update(Name='other'), 'identity did not match'),
            (lambda details: details['Config']['Env'].append('X=1'), 'Unexpected worker environment'),
            (lambda details: details['HostConfig'].update(PidsLimit=0), 'worker isolation settings'),
            (lambda details: details['HostConfig'].update(SecurityOpt=['no-new-privileges']), 'worker isolation settings'),
            (lambda details: details['HostConfig'].update(Ulimits=[]), 'worker isolation settings'),
            (relay_shares_worker_categories, 'distinct SELinux MCS'),
            (lambda details: details['Mounts'].pop(), 'worker mount count'),
            (lambda details: details['Mounts'][0].update(Mode='z'), 'worker bind mount'),
            (lambda details: details['HostConfig'].update(Tmpfs={}), 'worker tmpfs mounts'),
        )
        for index, (tamper, message) in enumerate(cases):
            with self.subTest(message=message):
                self.host.tamper = tamper
                job = self.job(f'job{index}')
                job.prepare()
                listener = socket.socket(socket.AF_UNIX)
                self.addCleanup(listener.close)
                listener.bind(str(job.provider_socket))
                job.provider_socket.chmod(0o600)
                with self.assertRaisesRegex(runtime.JobRuntimeError, message):
                    job.start()

    def test_activation_rechecks_namespaces_and_relay_visible_paths(self):
        exec_stat = ('podman', 'exec', '*', 'stat', '-c', '%d:%i:%u:%a')
        cases = (
            ({'pattern': ('podman', 'exec', '*', 'readlink', '/proc/self/ns/mnt'), 'stdout': b'mnt:[5]\n'},
             'managed mnt namespace'),
            ({'pattern': (*exec_stat, '/proof/relay'), 'stdout': b'0:0:0:600\n'}, 'effective relay-only path'),
            ({'pattern': ('getfattr', '--only-values', '-n', 'security.selinux', '--', 'PROOF'), 'stdout': b'x'},
             'relay-only path label'),
            ({'pattern': (*exec_stat, '/grant'), 'stdout': b'0:0:0:700\n'}, 'effective relay grant path'),
            ({'chmod': 'proof/relay'}, 'Unexpected relay-only path identity'),
            ({'chmod': 'grant/lock'}, 'trusted grant path identity'),
        )
        for index, (case, message) in enumerate(cases):
            with self.subTest(message=message):
                self.host.faults = []
                root = self.shared / f'job{index}'
                root.mkdir(mode=0o700)
                job = runtime.Job(root, WORKER_IMAGE, RELAY_IMAGE, 'gpt', 'inc', 7)
                self.addCleanup(self.close, job)
                job.prepare()
                listener = socket.socket(socket.AF_UNIX)
                self.addCleanup(listener.close)
                listener.bind(str(job.provider_socket))
                job.provider_socket.chmod(0o600)
                job.start()
                if 'chmod' in case:
                    (job.root / case['chmod']).chmod(0o640)
                else:
                    pattern = tuple(str(job.root / 'proof' / 'relay') if part == 'PROOF' else part
                                    for part in case['pattern'])
                    self.host.fault(*pattern, stdout=case['stdout'])
                with self.assertRaisesRegex(runtime.JobRuntimeError, message):
                    job.activate(_Broker())

    def test_receipts_omit_the_grant_until_one_is_prepared(self):
        job = runtime.Job(self.shared / 'x', WORKER_IMAGE, RELAY_IMAGE, 'gpt', 'inc')
        self.assertNotIn('generation', json.loads(job._receipt_bytes()))

    def test_managed_seccomp_preparation_and_enforcement_fail_closed(self):
        sec_dir = self.shared / 'sec-prep'
        sec_dir.mkdir(mode=0o700)
        self.host.fault('podman', 'info', stdout=b'\xff\xfe\n')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'Invalid host default seccomp'):
            runtime.prepare_seccomp_profile(sec_dir)
        self.host.faults = []
        self.host.fault('podman', 'info', stdout=b'relative/seccomp.json\n')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'Invalid host default seccomp'):
            runtime.prepare_seccomp_profile(sec_dir)
        self.host.faults = []
        self.host.fault('python3', stdout=b'{bad-json')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'Unsafe managed seccomp'):
            runtime.prepare_seccomp_profile(sec_dir)
        self.host.faults = []

        # Missing or tampered profile fails closed in _create and _verify_isolation
        job = self.prepared()
        job.seccomp_profile.path.write_bytes(b'{}')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'Unsafe managed seccomp'):
            job._create('worker', mode='none', mounts={}, tmpfs={}, env={}, command=['true'], workdir='/workspace')
        job.seccomp_profile = None
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'Missing managed seccomp'):
            job._create('worker', mode='none', mounts={}, tmpfs={}, env={}, command=['true'], workdir='/workspace')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'Unexpected worker isolation'):
            job._verify_isolation('worker', 'none', {'HostConfig': {}, 'NetworkSettings': {}, 'Config': {}})


class JobRevocationTests(_ManagedJob):
    def failed_revoke(self, job, message='relay stopped'):
        with self.assertRaisesRegex(runtime.JobRuntimeError, message):
            job.revoke()
        # Only an observed relay stop makes the job terminal.
        self.assertEqual(job.terminal, message == 'relay stopped')

    def test_a_closed_lifetime_stops_the_relay_instead(self):
        job = self.started()
        job._drop_lifetime()
        self.failed_revoke(job)
        self.assertEqual(self.container(job, 'relay')['State']['Status'], 'exited')

    def test_a_replaced_grant_directory_or_lock_is_not_written(self):
        job = self.started()
        job.grant.rename(job.root / 'grant-aside')
        job.grant.write_bytes(b'')
        real, job.lifetime = job.lifetime, -1
        self.addCleanup(os.close, real)
        self.failed_revoke(job)
        job = self.job('second')
        job.prepare()
        (job.grant / 'lock').rename(job.grant / 'lock-aside')
        (job.grant / 'lock').write_bytes(b'')
        self.failed_revoke(job, 'relay identity unavailable')

    def test_an_unconfirmed_terminal_write_keeps_the_fence_until_the_relay_stops(self):
        job = self.started()
        held = []
        real_stop = job._stop_relay

        def stop():
            held.append(job.held_fence)
            real_stop()

        with patch.object(runtime, 'atomic_write'), patch.object(job, '_stop_relay', stop):
            self.failed_revoke(job)
        self.assertEqual(len(held), 1)
        self.assertIsNotNone(held[0])
        self.assertIsNone(job.held_fence)
        job = self.started_again('unstopped')
        self.host.fault('podman', 'stop', raises=runtime.JobRuntimeError('timeout'))
        with patch.object(runtime, 'atomic_write'):
            self.failed_revoke(job, 'relay stop unconfirmed')
        self.assertIsNotNone(job.held_fence)
        job = self.job('busy')
        job.prepare()
        holder = os.open(job.grant / 'lock', os.O_RDONLY)
        self.addCleanup(os.close, holder)
        fcntl.flock(holder, fcntl.LOCK_EX)
        with patch.object(relay, 'FENCE_TIMEOUT', 0):
            self.failed_revoke(job, 'relay identity unavailable')

    def test_revocation_closes_no_descriptor_it_did_not_open(self):
        job = self.started()
        job._drop_lifetime()
        with patch.object(job, '_failed_revoke') as failed, patch.object(runtime.os, 'close') as close:
            job.revoke()
        failed.assert_called_once_with()
        close.assert_not_called()

    def test_relay_and_worker_labels_must_both_carry_categories(self):
        job = self.started()
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'distinct SELinux MCS'):
            job._verify_distinct_mcs('unlabeled')
        self.container(job, 'worker')['ProcessLabel'] = 'unlabeled'
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'distinct SELinux MCS'):
            job._verify_distinct_mcs(self.container(job, 'relay')['ProcessLabel'])

    def test_a_relay_stop_must_be_observed(self):
        job = self.started()
        job._drop_lifetime()
        self.host.fault('podman', 'stop', raises=runtime.JobRuntimeError('timeout'))
        self.failed_revoke(job, 'relay stop unconfirmed')
        job = self.started_again('gone')
        job._drop_lifetime()
        self.host.containers.pop(job.ids['relay'])
        self.failed_revoke(job, 'relay stop unconfirmed')

    def started_again(self, name):
        job = self.job(name)
        job.prepare()
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(job.provider_socket))
        job.provider_socket.chmod(0o600)
        self.host.faults = []
        job.start()
        return job

    def test_an_unclosable_lifetime_is_unlinked(self):
        job = self.job()
        job.prepare()
        real, job.lifetime = job.lifetime, -1
        self.addCleanup(os.close, real)
        job._drop_lifetime()
        self.assertFalse((job.grant / 'lifetime').exists())


class JobCleanupTests(_ManagedJob):
    def test_close_adopts_lost_ids_and_ignores_other_roles(self):
        job = self.started()
        relay_id = job.ids.pop('relay')
        job.recorded_ids.pop('relay')
        stray = dict(self.container(job, 'worker'), Id='f' * 64)
        stray['Config'] = {**stray['Config'], 'Labels': {**stray['Config']['Labels'], runtime.ROLE_LABEL: 'other'}}
        self.host.containers['f' * 64] = stray
        self.host.fault('podman', 'container', 'exists', 'f' * 64, returncode=1, times=None)
        self.host.fault('podman', 'rm', '--force', '--time', '0', 'f' * 64)
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'cleanup unconfirmed'):
            job.close()
        self.assertEqual(job.ids['relay'], relay_id)
        self.assertNotIn(relay_id, self.host.containers)

    def test_inventory_and_inspection_failures_leave_cleanup_unconfirmed(self):
        job = self.started()
        self.host.fault('podman', 'ps', stdout=b'not-an-id\n')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'cleanup unconfirmed'):
            job.close()
        self.host.faults = []
        self.host.fault('podman', 'container', 'inspect', job.ids['worker'], raises=runtime.JobRuntimeError('x'))
        self.host.fault('podman', 'container', 'exists', raises=runtime.JobRuntimeError('x'))
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'cleanup unconfirmed'):
            job.close()
        self.host.faults = []
        self.host.fault('podman', 'ps', raises=runtime.JobRuntimeError('x'))
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'cleanup unconfirmed'):
            job.close()
        self.host.faults = []
        job.close()
        self.assertFalse(job.attempted_create)

    def test_a_lost_create_acknowledgment_or_receipt_keeps_the_job_unconfirmed(self):
        job = self.started()
        job.pending_create.add('relay')
        job.recorded_ids.pop('relay')
        self.host.containers.pop(job.ids['relay'])
        with patch.object(runtime, 'atomic_write', side_effect=OSError), \
                self.assertRaisesRegex(runtime.JobRuntimeError, 'acknowledgment was lost'):
            job.close()
        job.held_fence = os.open(job.grant / 'lock', os.O_RDONLY)
        job.pending_create.clear()
        job.close()
        self.assertIsNone(job.held_fence)


class RuntimeModuleTests(unittest.TestCase):
    def test_host_commands_run_through_the_bridge_with_a_clean_environment(self):
        with patch.object(runtime.subprocess, 'run', return_value=_done(b'x')) as run:
            self.assertEqual(runtime.host_command('cat', 'f').stdout, b'x')
            command = run.call_args.args[0]
            self.assertEqual(command[:5], [runtime.HOST_SPAWN, '--no-pty', '--env=', '/usr/bin/env', '-i'])
            self.assertEqual(command[-4:], ['--kill-after=1s', '12s', '/usr/bin/cat', 'f'])
            self.assertEqual(run.call_args.kwargs['timeout'], 16)
            with runtime.host_operation_budget(time.monotonic() + 7):
                runtime.host_command('cat', 'f')
                self.assertLessEqual(run.call_args.kwargs['timeout'], 7)
                self.assertLessEqual(runtime.limited_operation_wait(30), 7)
            self.assertEqual(runtime.limited_operation_wait(30), 30)
            cancelled = threading.Event()
            cancelled.set()
            for deadline, event in ((time.monotonic() + 1, None), (time.monotonic() + 60, cancelled)):
                with runtime.host_operation_budget(deadline, event), \
                        self.assertRaisesRegex(runtime.JobRuntimeError, 'cancelled or deadline'):
                    runtime.host_command('cat', 'f')
        for error in (OSError, subprocess.TimeoutExpired('x', 1)):
            with patch.object(runtime.subprocess, 'run', side_effect=error), \
                    self.assertRaisesRegex(runtime.JobRuntimeError, 'failed or timed out'):
                runtime.host_command('cat', 'f')

    def test_account_home_and_host_command_resolve_linked_home_once(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            real_home = root / 'var-home' / 'u'
            real_home.mkdir(parents=True, mode=0o700)
            sym_parent = root / 'home'
            sym_parent.symlink_to(root / 'var-home')
            sym_home = sym_parent / 'u'
            entry = types.SimpleNamespace(pw_dir=str(sym_home))
            with patch.object(runtime.pwd, 'getpwuid', return_value=entry), \
                    patch.object(runtime.subprocess, 'run', return_value=_done(b'ok')) as run:
                self.assertEqual(runtime.account_home(), real_home)
                runtime.host_command('cat', 'f')
            self.assertIn(f'HOME={real_home}', run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs['env']['HOME'], str(real_home))
            missing = types.SimpleNamespace(pw_dir=str(root / 'missing-home'))
            with patch.object(runtime.pwd, 'getpwuid', return_value=missing), \
                    self.assertRaises(FileNotFoundError):
                runtime.account_home()

    def test_host_output_podman_and_inspection_reject_failures(self):
        with patch.object(runtime, 'host_command', return_value=_done(returncode=1)):
            with self.assertRaisesRegex(runtime.JobRuntimeError, r'cat check failed \(1\)'):
                runtime.host_output('cat', 'f')
            with self.assertRaisesRegex(runtime.JobRuntimeError, r'Podman ps failed \(1\)'):
                runtime.podman('ps')
            self.assertEqual(runtime.podman('ps', check=False).returncode, 1)
        with patch.object(runtime, 'host_command', side_effect=runtime.JobRuntimeError('detail')), \
                self.assertRaisesRegex(runtime.JobRuntimeError, '^Podman ps failed or timed out$'):
            runtime.podman('ps')
        for stdout in (b'[]', b'[1]', b'null', b'{'):
            with self.subTest(stdout=stdout), patch.object(runtime, 'host_command', return_value=_done(stdout)), \
                    self.assertRaisesRegex(runtime.JobRuntimeError, 'Invalid Podman image receipt'):
                runtime.inspected('image', 'inspect', 'x')

    def test_scratch_ancestors_must_be_trusted_directories(self):
        uid = os.getuid()

        def check(path, entries, shared_tmp=False, links=None):
            def lstat(entry):
                mode, owner = entries.get(str(entry), (stat.S_IFDIR | 0o755, 0))
                return os.stat_result((mode, 0, 0, 0, owner, 0, 0, 0, 0, 0))

            with patch.object(Path, 'lstat', lstat), patch.object(Path, 'readlink', lambda entry: Path(links[str(entry)])), \
                    patch.object(runtime, 'SHARED_TMP', Path('/tmp')):
                runtime.check_scratch_ancestors(Path(path), shared_tmp)

        link = stat.S_IFLNK | 0o777
        check('/home/u/job', {'/home/u': (stat.S_IFDIR | 0o700, uid)})
        check('/home/u/job', {'/home': (link, 0)}, links={'/home': 'var/home'})
        check('/tmp/job', {'/tmp': (stat.S_IFDIR | 0o1777, 0)})
        check('/tmp/job', {'/tmp': (stat.S_IFDIR | 0o1777, uid)}, shared_tmp=True)
        for path, entries, links, message in (
            ('/home/u/job', {'/home': (link, 0)}, {'/home': '/elsewhere'}, 'symlink ancestor'),
            ('/home/u/job', {'/home/u': (link, 0)}, {'/home/u': '/var/home/u'}, 'symlink ancestor'),
            ('/tmp/job', {'/tmp': (stat.S_IFDIR | 0o1777, uid)}, None, 'untrusted ancestor'),
            ('/srv/job', {'/srv': (stat.S_IFREG | 0o755, 0)}, None, 'untrusted ancestor'),
            ('/srv/job', {'/srv': (stat.S_IFDIR | 0o755, uid + 1)}, None, 'untrusted ancestor'),
        ):
            with self.subTest(path=path, entries=entries), self.assertRaisesRegex(runtime.JobRuntimeError, message):
                check(path, entries, links=links)

    def test_scratch_must_stay_out_of_sandbox_and_production_state(self):
        with TemporaryDirectory() as scratch:
            home = Path(scratch)
            with patch.object(runtime, 'account_home', return_value=home), \
                    patch.dict(runtime.os.environ, {'XDG_DATA_HOME': str(home / 'data'), 'XDG_CONFIG_HOME': 'relative'}):
                runtime.check_scratch_location(home / 'job')
                for path in (home / 'opencode-sandbox' / 'job', home / 'data' / 'oc-sandbox' / 'job'):
                    with self.subTest(path=path), self.assertRaisesRegex(runtime.JobRuntimeError, 'sandbox or production'):
                        runtime.check_scratch_location(path)

    def test_the_podman_host_must_enforce_selinux_rootless_cgroup2_without_fips(self):
        host = _Host(self)
        runtime.check_host()
        for pattern, fault, message in (
            (('cat', str(runtime.SELINUX_ENFORCE)), {'stdout': b'0\n'}, 'SELinux enforcing'),
            (('cat', str(runtime.SELINUX_ENFORCE)), {'raises': runtime.JobRuntimeError('x')}, 'SELinux enforcing'),
            (('podman', 'info'), {'stdout': b'false true v2\n'}, 'rootless Podman'),
            (('cat', runtime.FIPS_STATUS), {'stdout': b'1\n'}, 'FIPS mode'),
        ):
            with self.subTest(message=message, fault=fault):
                host.faults = [[pattern, fault.get('stdout', b''), 0, fault.get('raises'), None]]
                with self.assertRaisesRegex(runtime.JobRuntimeError, message):
                    runtime.check_host()

    def test_image_environments_need_exact_ids_and_known_variables(self):
        host = _Host(self)
        self.assertEqual(runtime.image_environments({'worker': WORKER_IMAGE}), {'worker': ['PATH=/usr/bin']})
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'full local image ID'):
            runtime.image_environments({'worker': 'short'})
        for env, message in ((None, 'did not match'), (['PATH=/x', 'PATH=/y'], 'Unexpected environment'),
                             (['HOME=/x'], 'Unexpected environment')):
            image = {'Id': 'other'} if env is None else {'Id': WORKER_IMAGE, 'Config': {'Env': env}}
            host.faults = [[('podman', 'image'), json.dumps([image]).encode(), 0, None, None]]
            with self.subTest(env=env), self.assertRaisesRegex(runtime.JobRuntimeError, message):
                runtime.image_environments({'worker': WORKER_IMAGE})


class DevboxTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.context, self.boot, self.shared = root / 'context', root / 'boot', root / 'shared'
        self.context.write_bytes(b'system_u:system_r:spc_t:s0\0')
        self.shared.mkdir(mode=0o1700)
        self.shared.chmod(0o1700)
        self.host = _Host(self)
        self.boot.write_bytes(self.host.boot)
        self.bus = f'/run/host/run/user/{os.getuid()}/bus'
        self.bus_mode, self.bus_owner = stat.S_IFSOCK | 0o600, os.getuid()
        self.bridge = '/fake/usr/bin/host-spawn'
        self.bridge_mode, self.bridge_owner = stat.S_IFREG | 0o755, 0
        real_stat = Path.stat

        def fake_stat(path, *args, **kwargs):
            if str(path) == self.bus:
                return os.stat_result((self.bus_mode, 0, 0, 0, self.bus_owner, 0, 0, 0, 0, 0))
            if str(path) == self.bridge:
                return os.stat_result((self.bridge_mode, 0, 0, 0, self.bridge_owner, 0, 0, 0, 0, 0))
            return real_stat(path, *args, **kwargs)

        for target, name, value in ((runtime, 'SELINUX_PROCESS', self.context), (runtime, 'BOOT_ID', self.boot),
                                    (runtime, 'SHARED_TMP', self.shared), (runtime, 'HOST_SPAWN', self.bridge),
                                    (Path, 'stat', fake_stat)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def refused(self, message):
        with self.assertRaisesRegex(runtime.JobRuntimeError, message):
            runtime.check_devbox()

    def test_the_devbox_bridge_matches_its_podman_host(self):
        runtime.check_devbox()

    def test_a_devbox_without_its_bridge_or_context_is_refused(self):
        for field, value in (('bus_mode', stat.S_IFREG | 0o600), ('bus_owner', os.getuid() + 1),
                             ('bridge_mode', stat.S_IFDIR | 0o755), ('bridge_mode', stat.S_IFREG | 0o775),
                             ('bridge_mode', stat.S_IFREG | 0o757), ('bridge_owner', os.getuid() + 1)):
            original = getattr(self, field)
            setattr(self, field, value)
            with self.subTest(field=field, value=value):
                self.refused('Unexpected devbox host bridge')
            setattr(self, field, original)
        runtime.check_devbox()
        self.context.write_bytes(b'system_u:system_r:container_t:s0\0')
        self.refused('Unexpected devbox host bridge')
        self.boot.unlink()
        self.refused('bridge and existing session bus')

    def test_the_shared_tmp_boot_and_identity_must_match_the_host(self):
        self.host.fault('findmnt', stdout=b'ext4\n')
        self.refused('host shared tmpfs')
        self.host.faults = []
        self.host.fault('id', stdout=b'0\n')
        self.refused('host identity or SELinux')
        self.host.faults = []
        self.host.boot = b'other\n'
        self.refused('same boot identity')
        self.shared.chmod(0o700)
        self.refused('root-owned sticky host /tmp')


class VerifyFileTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)

    def test_only_the_expected_fresh_regular_file_is_accepted(self):
        runtime.verify_file(self.fd, None)
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'absent'):
            runtime.verify_file(self.fd, b'done')
        (self.path / 'proof.txt').write_bytes(b'done')
        runtime.verify_file(self.fd, b'done')
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'not the expected fresh'):
            runtime.verify_file(self.fd, None)
        with self.assertRaisesRegex(runtime.JobRuntimeError, 'did not match the approved'):
            runtime.verify_file(self.fd, b'DONE')
        with patch.object(runtime.os, 'stat', side_effect=PermissionError), \
                self.assertRaisesRegex(runtime.JobRuntimeError, 'could not be verified'):
            runtime.verify_file(self.fd, b'done')



WRITE_TOOL = {'type': 'function', 'name': 'write',
              'parameters': {'type': 'object', 'properties': {'path': {'type': 'string'}, 'content': {'type': 'string'}}}}


def _native(**fields):
    data = {'model': runtime.WORKER_MODEL, 'stream': True, 'tools': [WRITE_TOOL],
            'input': [{'role': 'user', 'content': protocol.PROMPT}], **fields}
    body = json.dumps(data).encode()
    head = (b'POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\nAuthorization: Bearer '
            + runtime.PUBLIC_RESPONSES_VALUE.encode() + b'\r\nContent-Type: application/json\r\n'
            + b'Content-Length: %d' % len(body))
    return head + b'\r\n\r\n' + body


class ProtocolEdgeTests(unittest.TestCase):
    def test_worker_json_must_be_finite_and_well_formed(self):
        for raw in (b'{"a": NaN}', b'{'):
            with self.subTest(raw=raw), self.assertRaisesRegex(protocol.Refused, 'Invalid worker JSON'):
                protocol.decode(raw)

    def test_optional_request_fields_are_bounded(self):
        read = {'type': 'function', 'name': 'read', 'parameters': {}}
        protocol.request(_native(tools=[read, WRITE_TOOL], max_output_tokens=100,
                                 prompt_cache_key='ses_' + 'a' * 26), runtime.WORKER_MODEL)
        for fields in ({'max_output_tokens': 4096}, {'prompt_cache_key': 'other'}):
            with self.subTest(fields=fields), self.assertRaises(protocol.Refused):
                protocol.request(_native(**fields), runtime.WORKER_MODEL)

    def test_a_continuation_may_replay_only_the_write_call(self):
        arguments = json.dumps({'path': protocol.PROOF_PATH, 'content': protocol.PROOF_BYTES.decode()})
        call = {'type': 'function_call', 'call_id': 'call_1', 'id': 'fc_1', 'name': 'write', 'arguments': arguments}
        result = {'type': 'function_call_output', 'call_id': 'call_1', 'output': 'done'}
        protocol.request(_native(input=[{'role': 'user', 'content': protocol.PROMPT}, call, result]),
                         runtime.WORKER_MODEL, (call,))

    def test_events_must_serialize_and_later_phases_skip_reasoning_checks(self):
        with self.assertRaises(protocol.Refused) as caught:
            protocol._check_event_envelope({'type': 'x', 'value': float('nan')}, 1, 0, None, threading.Event(),
                                           allow_metadata=False)
        self.assertIs(caught.exception.fault, protocol.Fault.EVENT_BYTES)
        protocol._validate_intermediate('response.output_text.delta', {'response_id': 'other'}, 'resp', False,
                                        {}, {}, allow_progress=False)


class _BrokerJob:
    def __init__(self, test):
        grant = _Grant(test, b'pending\n')
        self.grant = grant
        self.lease = relay.Lease(grant.path, ACTIVE, time.monotonic_ns() + 60 * 10**9)
        scratch = TemporaryDirectory(dir=SHORT_TMP)
        test.addCleanup(scratch.cleanup)
        self.provider_socket = Path(scratch.name) / 'provider.sock'
        self.relay_proof = b'p' * 32
        self.model = 'gpt'
        self.generation = 7

    def assert_file(self, expected):
        pass


class BrokerEdgeTests(unittest.TestCase):
    def broker(self, before_dispatch=lambda phase: None, responses=None):
        job = _BrokerJob(self)
        managed = broker.Broker(job, responses, before_dispatch)
        self.addCleanup(managed.close)
        return managed, job

    def test_the_binding_matches_only_this_job_socket_and_lease(self):
        managed, job = self.broker()
        managed.start()
        path, lease, proof = job.provider_socket, job.lease, job.relay_proof
        matches = managed.matches_managed_binding
        self.assertTrue(matches(path, lease, proof))
        # Equal values are not the job's own objects.
        equal_proof = bytes(bytearray(proof))
        self.assertEqual(equal_proof, proof)
        self.assertIsNot(equal_proof, proof)
        self.assertFalse(matches(path, lease, equal_proof))
        self.assertFalse(matches(path, relay.Lease(lease.directory, lease.active_record, lease.deadline_ns), proof))
        # A second name for the same socket inode is not the job's path.
        alias = path.with_name('alias.sock')
        os.link(path, alias)
        self.addCleanup(alias.unlink, missing_ok=True)
        self.assertFalse(matches(alias, lease, proof))
        path.chmod(0o660)
        self.assertFalse(matches(path, lease, proof))
        path.chmod(0o600)
        with patch.object(broker.os, 'getuid', return_value=os.getuid() + 1):
            self.assertFalse(matches(path, lease, proof))
        self.assertTrue(matches(path, lease, proof))
        managed._stopped.set()
        self.assertFalse(matches(path, lease, proof))
        managed.close()
        self.assertFalse(job.provider_socket.exists())

    def test_a_replaced_socket_is_not_the_bound_one(self):
        managed, job = self.broker()
        managed.start()
        job.provider_socket.unlink()
        replacement = socket.socket(socket.AF_UNIX)
        self.addCleanup(replacement.close)
        replacement.bind(str(job.provider_socket))
        job.provider_socket.chmod(0o600)
        self.assertFalse(managed.matches_managed_binding(job.provider_socket, job.lease, job.relay_proof))

    def test_close_keeps_a_socket_it_does_not_own(self):
        managed, job = self.broker()
        managed.close()
        managed, job = self.broker()
        managed.start()
        job.provider_socket.unlink()
        replacement = socket.socket(socket.AF_UNIX)
        self.addCleanup(replacement.close)
        replacement.bind(str(job.provider_socket))
        managed.close()
        self.assertTrue(job.provider_socket.exists())
        managed, job = self.broker()
        managed.start()
        job.provider_socket.unlink()
        managed.close()

    def test_close_reports_a_client_that_outlives_it(self):
        managed, _ = self.broker()
        peer, _ = _pair(self)
        managed._clients[peer] = types.SimpleNamespace(join=lambda timeout: None, is_alive=lambda: True)
        with self.assertRaisesRegex(protocol.Refused, 'shutdown unconfirmed'):
            managed.close()
        managed._clients.clear()

    def test_accepting_stops_when_closed_and_refuses_late_clients(self):
        managed, _ = self.broker()
        managed._stopped.set()
        managed._accept()
        managed, _ = self.broker()
        peer, _ = _pair(self)

        def accept():
            managed._stopped.set()
            return peer, None

        managed._listener = types.SimpleNamespace(accept=accept, close=lambda: None)
        managed._accept()
        self.assertEqual(peer.fileno(), -1)

    def test_a_reservation_waits_out_an_unconfirmed_initial_receipt(self):
        managed, job = self.broker()
        job.grant.state(ACTIVE)
        managed._phase = 'initial_receipt'
        with patch.object(broker, '_PARSE_SECONDS', 0.1), self.assertRaises(protocol.Refused):
            managed._reserve(b'')

    def test_a_continuation_reservation_clears_only_its_own_failure(self):
        managed, job = self.broker()
        job.grant.state(ACTIVE)
        managed._phase, managed._initial, managed._continuation = 'continuation', ('call',), {'body': 1}
        managed._failure = ('initial', protocol.Fault.EVENT)
        with patch.object(protocol, 'request'):
            phase, body, cancel = managed._reserve(b'raw')
        self.assertEqual((phase, body, managed._phase), ('continuation', {'body': 1}, 'continuation_dispatch'))
        self.assertEqual(managed._failure, ('initial', protocol.Fault.EVENT))

    def test_a_dispatch_hook_failure_ends_the_job(self):
        def refuse(phase):
            raise RuntimeError('stop')

        managed, job = self.broker(before_dispatch=refuse)
        job.grant.state(ACTIVE)
        managed._phase = 'initial'
        with patch.object(protocol, 'request'), patch.object(protocol, 'body_for', return_value={}), \
                self.assertRaisesRegex(RuntimeError, 'stop'):
            managed._reserve(b'raw')
        self.assertEqual(managed._phase, 'failed')
        self.assertTrue(managed.done.is_set() and managed._cancel.is_set())

    def test_a_response_iterator_without_close_is_left_alone(self):
        managed, job = self.broker(responses=lambda body, deadline, cancelled: [{'type': 'x'}])
        job.grant.state(ACTIVE)
        peer, _ = _pair(self)
        with patch.object(protocol, 'validate', return_value='terminal'):
            self.assertEqual(managed._response(peer, 'initial', {}, threading.Event()), 'terminal')


if __name__ == '__main__':
    unittest.main()
