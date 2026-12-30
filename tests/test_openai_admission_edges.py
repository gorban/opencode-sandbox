"""Edge cases of the OpenAI admission, proof gate and session relay modules that the scenario suites do not reach.

Nothing here reaches Podman or the host bridge. Host evidence comes from scripted fakes, and files live
in private scratch directories.
"""

from concurrent.futures import ThreadPoolExecutor
import contextlib
import ctypes
from dataclasses import replace
import fcntl
from hashlib import sha256
import gc
import io
import json
import os
from pathlib import Path
import resource
import runpy
import select
import signal
import socket
import sys
from tempfile import TemporaryDirectory
import threading
import time
import types
import unittest
import unittest.mock
import weakref
from unittest.mock import patch

from oc_openai import proof_gate, session_adapter, session_admission as admission, session_attach, session_relay
from oc_openai.session_protocol import RequestRefused
from oc_openai.cli import Reason, RouteUnavailable, StreamTerminal
from oc_openai.connection import ConnectionError
from oc_openai.exposure import ExposureError
from oc_openai.profiles import Profile, ProfileError, RegistryView
from oc_providers.catalog import LaunchRefusedError
from oc_providers.contracts import (
    InstancePreflight, ProviderInstanceSpec, ProviderIntegrityError, ReadinessState, SelectionState,
)
from oc_openai.managed import relay as managed_relay
from oc_openai.managed.runtime import JobRuntimeError
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


def _scratch(test):
    directory = TemporaryDirectory()
    test.addCleanup(directory.cleanup)
    path = Path(directory.name)
    path.chmod(0o700)
    return path


def _host_stat(path_fd_pairs):
    """Answer the host's stat with the identity of the file the test opened."""
    def host_output(*args):
        path = args[-1]
        return session_attach._identity(os.fstat(path_fd_pairs[path])) + b'\n'
    return host_output


class AttachEvidenceTests(unittest.TestCase):
    def _evidence(self, data):
        path = _scratch(self) / 'worker-attach.events'
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        self.addCleanup(os.close, fd)
        os.write(fd, data)
        os.lseek(fd, 0, os.SEEK_SET)
        return path, fd

    def test_malformed_evidence_is_refused_as_malformed(self):
        for data in (b'{"Type": "container"\n', b'{"Type": 1, "Type": 2}\n', b'NaN\n'):
            with self.subTest(data=data):
                path, fd = self._evidence(data)
                with patch.object(session_attach, 'host_output', _host_stat({str(path): fd})):
                    with self.assertRaisesRegex(JobRuntimeError, 'Malformed'):
                        session_attach._read_positive_attach(fd, path, 'c' * 64)

    def test_one_matching_attach_event_is_accepted(self):
        event = b'{"Type": "container", "Status": "attach", "ID": "' + b'c' * 64 + b'"}\n'
        path, fd = self._evidence(b'{"Type": "image"}\n' + event)
        with patch.object(session_attach, 'host_output', _host_stat({str(path): fd})):
            self.assertIsNone(session_attach._read_positive_attach(fd, path, 'c' * 64))

    def test_a_repeated_attach_event_is_not_one_verified_attach(self):
        event = b'{"Type": "container", "Status": "attach", "ID": "' + b'c' * 64 + b'"}\n'
        path, fd = self._evidence(event + event)
        with patch.object(session_attach, 'host_output', _host_stat({str(path): fd})):
            with self.assertRaisesRegex(JobRuntimeError, 'did not verify'):
                session_attach._read_positive_attach(fd, path, 'c' * 64)

    def test_a_short_configuration_write_is_refused(self):
        root = _scratch(self)
        opened = {}
        real_open = os.open

        def remember(path, *args, **kwargs):
            fd = real_open(path, *args, **kwargs)
            opened[str(path)] = fd
            return fd

        with patch.object(session_attach.os, 'open', remember), \
                patch.object(session_attach, 'host_output', _host_stat(opened)), \
                patch.object(session_attach.os, 'write', return_value=1):
            with self.assertRaisesRegex(JobRuntimeError, 'attach configuration'):
                with session_attach.filtered_attach_evidence(root, 'c' * 64):
                    self.fail('evidence was yielded after a short write')
        self.assertEqual(sorted(os.listdir(root)), ['worker-attach.conf', 'worker-attach.events'])


class ScriptedLease:
    """A relay lease whose status() answers come from a list; the last answer repeats."""

    def __init__(self, *statuses, record=b'active-record'):
        self.statuses = list(statuses) or ['active']
        self.active_record = record

    def status(self):
        return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]

    def active(self):
        return self.status() == 'active'


class _Polite:
    """A socket stand-in whose first recv or send would block, then defers to the real socket."""

    def __init__(self, sock):
        self.sock = sock
        self.blocked = {'recv': True, 'send': True}

    def fileno(self):
        return self.sock.fileno()

    def recv(self, size):
        if self.blocked.pop('recv', False):
            raise BlockingIOError
        return self.sock.recv(size)

    def send(self, data):
        if self.blocked.pop('send', False):
            raise BlockingIOError
        return self.sock.send(data)


class SessionRelayTests(unittest.TestCase):
    def pair(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        return left, right

    def deadline(self, seconds=2):
        return time.monotonic() + seconds

    def test_poll_results_close_or_expire_the_relay(self):
        lease = ScriptedLease('active')
        with self.assertRaisesRegex(session_relay.RelayError, 'worker closed'):
            session_relay._check_poll_events([(7, select.POLLHUP)], 5, select.POLLIN, 7, lease, self.deadline())
        with self.assertRaisesRegex(session_relay.RelayError, 'expired or revoked'):
            session_relay._check_poll_events([(5, select.POLLIN)], 5, select.POLLIN, None, ScriptedLease('revoked'),
                                             self.deadline())
        with self.assertRaisesRegex(session_relay.RelayError, 'expired or revoked'):
            session_relay._check_poll_events([(5, select.POLLIN)], 5, select.POLLIN, None, lease, time.monotonic() - 1)
        self.assertTrue(session_relay._check_poll_events([(5, select.POLLHUP)], 5, select.POLLIN, None, lease,
                                                         self.deadline()))
        self.assertFalse(session_relay._check_poll_events([(6, select.POLLIN)], 5, select.POLLIN, None, lease,
                                                          self.deadline()))
        left, _right = self.pair()
        with self.assertRaisesRegex(session_relay.RelayError, 'expired or revoked'):
            session_relay._wait(left, select.POLLIN, lease, time.monotonic() - 1)
        with self.assertRaisesRegex(session_relay.RelayError, 'expired or revoked'):
            session_relay._wait(left, select.POLLIN, ScriptedLease('revoked'), self.deadline())

    def test_a_would_block_retries_and_a_refused_write_stops(self):
        left, right = self.pair()
        right.sendall(b'hello')
        self.assertEqual(session_relay._recv_some(_Polite(left), 5, ScriptedLease(), self.deadline()), b'hello')
        polite = _Polite(left)
        session_relay._send_all(polite, b'data', ScriptedLease(), self.deadline())
        self.assertEqual(right.recv(4), b'data')
        with self.assertRaisesRegex(session_relay.RelayError, 'relay write refused'):
            session_relay._send_all(left, b'data', ScriptedLease(), self.deadline(), deliver=lambda *args: 0)

    def test_request_framing_outside_the_strict_subset_is_refused(self):
        cases = (
            (b'PUT / HTTP/1.1', 'request line'),
            (b'POST / HTTP/1.1\r\nBad Header: x', 'invalid HTTP header'),
            (b'POST / HTTP/1.1\r\nName: caf\xc3\xa9', 'invalid HTTP header'),
            (b'POST / HTTP/1.1\r\nTransfer-Encoding: chunked', 'chunked'),
            (b'POST / HTTP/1.1\r\nContent-Length: 01', 'Content-Length'),
            (b'POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1', 'Content-Length'),
            (b'POST / HTTP/1.1', 'requires Content-Length'),
            (b'POST / HTTP/1.1\r\nContent-Length: %d' % (session_relay.MAX_BODY + 1), 'exceeds limit'),
        )
        for header, message in cases:
            with self.subTest(header=header), self.assertRaisesRegex(session_relay.RelayError, message):
                session_relay._parse_content_length(header)
        self.assertEqual(session_relay._parse_content_length(b'GET /models HTTP/1.1\r\nHost: x'), 0)

    def test_a_request_is_read_to_its_exact_length_and_never_past_it(self):
        worker, client = self.pair()
        client.sendall(b'POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nokEXTRA')
        self.assertEqual(session_relay._read_request(worker, ScriptedLease(), self.deadline()),
                         b'POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nok')
        for data, message in ((b'POST / HTTP/1.1\r\n', 'before request headers finished'),
                              (b'POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nok', 'before request body finished')):
            with self.subTest(message=message):
                worker, client = self.pair()
                client.sendall(data)
                client.shutdown(socket.SHUT_WR)
                with self.assertRaisesRegex(session_relay.RelayError, message):
                    session_relay._read_request(worker, ScriptedLease(), self.deadline())
        # A body longer than one read arrives over several reads.
        worker, client = self.pair()
        body = b'b' * (session_relay.CHUNK + 4000)
        request = b'POST / HTTP/1.1\r\nContent-Length: %d\r\n\r\n' % len(body) + body
        sender = threading.Thread(target=client.sendall, args=(request,), daemon=True)
        sender.start()
        self.assertEqual(session_relay._read_request(worker, ScriptedLease(), self.deadline()), request)
        sender.join(2)
        worker, client = self.pair()
        client.sendall(b'GET /' + b'x' * session_relay.MAX_HEADER)
        with self.assertRaisesRegex(session_relay.RelayError, 'headers exceed limit'):
            session_relay._read_request(worker, ScriptedLease(), self.deadline())

    def test_forwarding_needs_a_proof_and_stops_at_the_wire_limit(self):
        worker, client = self.pair()
        broker, provider = self.pair()
        with self.assertRaisesRegex(session_relay.RelayError, 'invalid relay proof'):
            session_relay.forward_stream(worker, broker, ScriptedLease(), b'short', self.deadline())
        client.sendall(b'GET /models HTTP/1.1\r\n\r\n')
        provider.sendall(b'x' * 64)
        with patch.object(session_relay, 'MAX_WIRE_RESPONSE', 16), \
                patch.object(session_relay.relay, 'deliver', lambda lease, peer, view: peer.send(view)):
            with self.assertRaisesRegex(session_relay.RelayError, 'wire limit'):
                session_relay.forward_stream(worker, broker, ScriptedLease(), b'p' * managed_relay.PROOF_SIZE,
                                             self.deadline())

    def test_forwarding_stops_when_the_lease_ends_after_the_request(self):
        worker, client = self.pair()
        broker, provider = self.pair()
        client.sendall(b'GET /models HTTP/1.1\r\n\r\n')
        lease = ScriptedLease()
        real = session_relay._send_all
        sends = []

        def send_then_revoke(*args, **kwargs):
            real(*args, **kwargs)
            sends.append(1)
            if len(sends) == 2:
                lease.statuses = ['revoked']

        with patch.object(session_relay, '_send_all', send_then_revoke):
            session_relay.forward_stream(worker, broker, lease, b'p' * managed_relay.PROOF_SIZE, self.deadline())
        self.assertEqual(len(sends), 2)
        provider.setblocking(False)
        self.assertTrue(provider.recv(4096).startswith(managed_relay.PROOF_PREFIX))

    def test_serve_shuts_down_clients_still_open_when_the_lease_ends(self):
        peer = unittest.mock.Mock()
        broken = unittest.mock.Mock()
        broken.shutdown.side_effect = OSError('gone')

        def accept_loop(listener, lease, slots, peers, peers_lock, handle, *, was_active):
            peers.update({peer, broken})

        idle, writer = os.pipe()
        self.addCleanup(os.close, idle)
        self.addCleanup(os.close, writer)
        listener = unittest.mock.MagicMock()
        listener.__enter__.return_value = listener
        with patch.object(session_relay.os, 'umask'), \
                patch.object(session_relay.socket, 'socket', return_value=listener), \
                patch.object(session_relay, '_run_accept_loop', accept_loop):
            session_relay.serve(ScriptedLease('active'), b'p' * 32, port=8404)
        peer.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        broken.shutdown.assert_called_once_with(socket.SHUT_RDWR)

    def test_an_inactive_lease_or_a_failed_thread_never_keeps_a_client(self):
        with patch.object(session_relay.socket, 'socket') as factory:
            session_relay._handle_client(None, ScriptedLease('revoked'), b'p' * 32)
        factory.assert_not_called()
        listener = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(listener.close)

        class FailingThread:
            def __init__(self, **options):
                pass

            def start(self):
                raise RuntimeError("can't start new thread")

        slots = threading.BoundedSemaphore(1)
        peers = set()
        for lease, thread in ((ScriptedLease('revoked'), threading.Thread), (ScriptedLease(), FailingThread)):
            with self.subTest(thread=thread.__name__):
                client = socket.create_connection(listener.getsockname())
                self.addCleanup(client.close)
                with patch.object(session_relay.threading, 'Thread', thread):
                    session_relay._spawn_peer(listener, lease, slots, peers, threading.Lock(), lambda c: None)
                self.assertEqual(peers, set())
                self.assertTrue(slots.acquire(blocking=False))
                slots.release()
                client.settimeout(2)
                self.assertEqual(client.recv(1), b'')

    def test_readiness_is_announced_only_for_a_pending_lease_with_a_label(self):
        proof = b'p' * 32

        def label(data):
            return patch.object(Path, 'open', lambda path, mode: io.BytesIO(data))

        output = io.StringIO()
        with label(b'system_u:system_r:relay_t\0'), contextlib.redirect_stdout(output):
            session_relay._notify_bound(ScriptedLease('pending'), proof, 8402)
        marker, mac = output.getvalue().split()
        self.assertEqual(marker, 'OC_RELAY_READY')
        self.assertEqual(mac, session_relay.readiness_mac(proof, b'active-record', 8402,
                                                          b'system_u:system_r:relay_t').hex())
        for data, lease in ((b'', ScriptedLease('pending')), (b'x' * 128, ScriptedLease('pending')),
                            (b'label', ScriptedLease('active'))):
            with self.subTest(size=len(data), status=lease.statuses), label(data):
                with self.assertRaisesRegex(session_relay.RelayError, 'No pending verified relay readiness'):
                    session_relay._notify_bound(lease, proof, 8402)

    def test_serve_refuses_a_bad_port_and_never_binds_for_a_terminal_lease(self):
        with patch.object(session_relay.os, 'umask') as umask, \
                patch.object(session_relay.socket, 'socket') as factory, \
                patch.object(session_relay.time, 'sleep') as sleep:
            for port in (8400, 8417, '8401', True):
                with self.subTest(port=port), self.assertRaisesRegex(session_relay.RelayError, 'invalid relay port'):
                    session_relay.serve(ScriptedLease(), b'p' * 32, port=port)
            session_relay.serve(ScriptedLease('terminal'), b'p' * 32)
            session_relay.serve(ScriptedLease('pending', 'pending', 'terminal'), b'p' * 32, defer_bind=True)
        factory.assert_not_called()
        self.assertEqual(sleep.call_count, 2)
        umask.assert_called_with(0o077)

    def test_serve_announces_readiness_after_binding_when_asked(self):
        events = []
        # The accept loop only polls this descriptor; an empty pipe never becomes readable.
        idle, writer = os.pipe()
        self.addCleanup(os.close, idle)
        self.addCleanup(os.close, writer)

        class Listener:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                events.append('closed')

            def setsockopt(self, *args):
                pass

            def bind(self, address):
                events.append(('bind', address))

            def listen(self, backlog):
                events.append('listen')

            def fileno(self):
                return idle

        with patch.object(session_relay.os, 'umask'), \
                patch.object(session_relay.socket, 'socket', lambda *args: Listener()), \
                patch.object(session_relay, '_notify_bound', lambda *args: events.append(('ready', args[2]))):
            # One status for the terminal check, one for the first loop pass, then revoked.
            session_relay.serve(ScriptedLease('active', 'active', 'revoked'), b'p' * 32, port=8403, verify_ready=True)
        self.assertEqual(events, [('bind', ('127.0.0.1', 8403)), 'listen', ('ready', 8403), 'closed'])


class SessionRelayEntryTests(unittest.TestCase):
    """The relay runs as a script in the pod; its argument checks run here against a stand-in relay module."""

    def run_main(self, argv, proof=b'p' * 32, dumpable_result=0):
        scratch = Path(self.enterContext(TemporaryDirectory()))
        # The entry marks its process non-dumpable with no core limit; keep that off this test process.
        prctl_calls = []
        libc = types.SimpleNamespace(prctl=lambda *args: prctl_calls.append(args) or dumpable_result)
        self.enterContext(patch.object(resource, 'setrlimit'))
        self.enterContext(patch.object(ctypes, 'CDLL', lambda *args, **kwargs: libc))
        self.prctl_calls = prctl_calls
        (scratch / 'proof').write_bytes(proof)
        served = []
        stand_in = types.SimpleNamespace(
            grant_record=lambda incarnation, generation, active: b'record',
            PROOF=scratch / 'proof', PROOF_SIZE=32, GRANT=scratch / 'grant', GRANT_POLL=0.01,
            Lease=lambda grant, active, deadline: ScriptedLease('terminal'),
        )
        with patch.dict(sys.modules, {'relay': stand_in}), patch.object(sys, 'argv', ['session_relay.py', *argv]), \
                patch.object(os, 'umask', lambda mask: served.append(mask)):
            runpy.run_path(session_relay.__file__, run_name='__main__')
        return served

    def test_the_relay_refuses_to_run_dumpable(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_main(['inc', '1', '2', '8401'], dumpable_result=-1)
        self.assertEqual(caught.exception.code, 'Relay could not disable core dumps')
        self.assertEqual(self.prctl_calls, [(4, 0, 0, 0, 0)])
        resource.setrlimit.assert_called_once_with(resource.RLIMIT_CORE, (0, 0))

    def test_only_exact_arguments_and_a_full_proof_start_the_relay(self):
        cases = (
            ([], 'Invalid session relay arguments'),
            (['inc', '1', '2', 'x'], 'Invalid session relay port'),
            (['inc', '1', '2', '8400'], 'Invalid session relay port'),
            (['inc', '1', '2', '8401', '--other'], 'Invalid session relay arguments'),
        )
        for argv, message in cases:
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as caught:
                self.run_main(argv)
            self.assertEqual(caught.exception.code, message)
        with self.assertRaises(SystemExit) as caught:
            self.run_main(['inc', '1', '2'], proof=b'short')
        self.assertEqual(caught.exception.code, 'Relay proof is missing or invalid')
        for argv in (['inc', '1', '2'], ['inc', '1', '2', '8416', '--defer-bind'], ['inc', '1', '2', '8402',
                                                                                    '--verify-ready']):
            with self.subTest(argv=argv):
                self.assertEqual(self.run_main(argv), [0o077])


def _profile(label='personal', *, client='client-one', retiring=False, directory=None):
    return Profile(label, Path(directory or f'/state/registrations/{label}'), 'urn:uuid:host', 'e' * 43, client,
                   retiring=retiring)


class ReleaseGateTests(unittest.TestCase):
    def test_a_denied_gate_stays_denied(self):
        gate = session_adapter._SlotReleaseGate()
        gate.deny_release()
        gate.authorize_release()
        gate.confirm_relay_removed()
        self.assertFalse(gate.allows_release())
        gate.record_outcome('removed')
        self.assertFalse(gate.is_release_confirmed())
        self.assertFalse(gate.claim_settlement_publish())

    def test_release_authority_is_one_callable_whose_failure_denies(self):
        gate = session_adapter._SlotReleaseGate()
        with self.assertRaises(ProviderIntegrityError):
            gate.bind_authority('not callable')

        def failing():
            raise RuntimeError('authority unavailable')

        gate.bind_authority(failing)
        with self.assertRaises(ProviderIntegrityError):
            gate.bind_authority(lambda: True)
        self.assertTrue(gate.is_coordinated())
        self.assertFalse(gate.allows_release())
        self.assertFalse(gate())

    def test_a_created_relay_must_be_removed_and_authorized_before_release(self):
        gate = session_adapter._SlotReleaseGate()
        gate.mark_relay_created()
        self.assertFalse(gate.allows_release())
        gate.record_outcome('removed')
        self.assertFalse(gate.claim_settlement_publish())
        gate.confirm_relay_removed()
        gate.authorize_release()
        with gate.commit_fence() as allowed:
            self.assertTrue(allowed)
        self.assertTrue(gate.is_release_confirmed())
        absent = session_adapter._SlotReleaseGate()
        absent.record_outcome('absent')
        self.assertFalse(absent.claim_settlement_publish())
        self.assertTrue(absent.claim_settlement_publish(allow_absent=True))

    def test_a_created_relay_is_not_authorized_until_removed(self):
        gate = session_adapter._SlotReleaseGate()
        gate.mark_relay_created()
        gate.authorize_release()
        gate.confirm_relay_removed()
        self.assertFalse(gate.allows_release())
        gate.authorize_release()
        self.assertTrue(gate.allows_release())

    def test_settlement_without_a_settler_is_the_leaf_claim(self):
        gate = session_adapter._SlotReleaseGate()
        gate.record_outcome('removed')
        self.assertTrue(gate.finalize_durable_release())
        self.assertTrue(gate.is_release_confirmed())

    def test_settlement_needs_the_settler_or_the_leaf_claim_to_succeed(self):
        gate = session_adapter._SlotReleaseGate()
        gate.record_outcome('removed')
        gate.claim_settlement_publish()
        # Publication was already claimed, so the leaf claim refuses a second one.
        self.assertFalse(gate.finalize_durable_release())
        settled = session_adapter._SlotReleaseGate()
        settled.record_outcome('absent')
        settled.bind_hold_settler(lambda *, before_publish: before_publish())
        self.assertTrue(settled.finalize_durable_release(authorizer=lambda claim: claim()))
        self.assertTrue(settled.finalize_durable_release())


class ScriptedBackend:
    def __init__(self, view=None, *, error=None, connection=None, active=None):
        self.view = view if view is not None else RegistryView((), None)
        self.error = error
        self.connection = connection
        self.active = active
        self._state = Path('/state')
        self.profiles = types.SimpleNamespace(snapshot=self.snapshot)

    def snapshot(self):
        if self.error is not None:
            raise self.error
        return self.view

    def active_label(self):
        if self.error is not None:
            raise self.error
        return self.active

    def _connection(self, directory):
        return self.connection

    def profile_connection(self, label):
        if self.error is not None:
            raise self.error
        return _profile(label), self.connection, 'binding'


class SessionAdapterTests(unittest.TestCase):
    instance = ProviderInstanceSpec(kind='openai', label='personal', enabled=True, auth_mode='subscription')

    def adapter(self, backend):
        return session_adapter.OpenAISessionAdapter(backend)

    def test_the_production_backend_is_built_once_on_first_use(self):
        backend = ScriptedBackend(active='personal')
        with patch.object(session_adapter, 'make_backend', return_value=backend) as make:
            adapter = session_adapter.OpenAISessionAdapter()
            self.assertEqual(adapter.active_label(), 'personal')
            self.assertEqual(adapter.active_label(), 'personal')
        make.assert_called_once_with()

    def test_registry_failures_are_integrity_errors(self):
        adapter = self.adapter(ScriptedBackend(error=ProfileError('profile_storage_unavailable')))
        for operation in (adapter.active_label, adapter.selection_state, adapter.discover_instances,
                          lambda: adapter.preflight_for_admission(self.instance)):
            with self.subTest(operation=operation), self.assertRaises(ProviderIntegrityError) as caught:
                operation()
            self.assertEqual(caught.exception.code, 'profile_storage_unavailable')

    def test_a_retiring_selection_is_disconnected(self):
        view = RegistryView((_profile(retiring=True),), _profile(retiring=True))
        self.assertEqual(self.adapter(ScriptedBackend(view)).selection_state().state, SelectionState.DISCONNECTED)
        selected = self.adapter(ScriptedBackend(RegistryView((_profile(),), _profile()))).selection_state()
        self.assertEqual((selected.state, selected.label), (SelectionState.SELECTED, 'personal'))

    def test_discovery_refuses_colliding_labels_and_store_failures(self):
        view = RegistryView((_profile('work'),), None, (_profile('work', client=None),))
        with self.assertRaises(ProviderIntegrityError) as caught:
            self.adapter(ScriptedBackend(view)).discover_instances()
        self.assertEqual(caught.exception.code, 'colliding_saved_label')
        broken = types.SimpleNamespace(status=lambda: (_ for _ in ()).throw(ConnectionError('invalid_connection_state')))
        view = RegistryView((_profile(retiring=True),), None)
        with self.assertRaises(ProviderIntegrityError) as caught:
            self.adapter(ScriptedBackend(view, connection=broken)).discover_instances()
        self.assertEqual(caught.exception.code, 'invalid_connection_state')

    def test_an_exposure_ledger_failure_keeps_a_textual_code_only(self):
        adapter = self.adapter(ScriptedBackend())
        for error, code in ((ExposureError('untrusted_exposure_store'), 'untrusted_exposure_store'),
                            (ExposureError(7), 'exposure_store_unavailable'), (ExposureError(), 'exposure_store_unavailable')):
            with self.subTest(error=error.args), patch.object(session_adapter.ExposureLedger, 'inspect_hold',
                                                              side_effect=error):
                with self.assertRaises(ProviderIntegrityError) as caught:
                    adapter._inspect_shared_exposure(adapter._backend)
                self.assertEqual(caught.exception.code, code)

    def exposure_store(self):
        """An adapter with a real exposure store, and a descriptor that holds its lock like another command."""
        backend = ScriptedBackend()
        backend._state = _scratch(self)
        adapter = self.adapter(backend)
        self.assertIsNone(adapter._inspect_shared_exposure(backend))
        holder = os.open(backend._state / 'exposure.lock', os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, holder)
        return adapter, backend, holder

    def test_a_start_waits_for_a_busy_exposure_lock(self):
        adapter, backend, holder = self.exposure_store()
        fcntl.flock(holder, fcntl.LOCK_EX)
        timer = threading.Timer(0.3, fcntl.flock, (holder, fcntl.LOCK_UN))
        self.addCleanup(timer.join)
        timer.start()
        self.assertIsNone(adapter._inspect_shared_exposure(backend))

    def test_a_lock_that_stays_busy_has_its_own_sentence(self):
        adapter, backend, holder = self.exposure_store()
        fcntl.flock(holder, fcntl.LOCK_EX)
        cancelled = threading.Event()
        cancelled.set()
        for options, shortest, longest in (({}, 2.0, 10.0), ({'deadline': time.monotonic()}, 0.0, 1.9),
                                           ({'deadline': time.monotonic() + 60, 'cancelled': cancelled}, 0.0, 1.9)):
            with self.subTest(options=options):
                started = time.monotonic()
                with self.assertRaises(ProviderIntegrityError) as caught:
                    adapter._inspect_shared_exposure(backend, **options)
                self.assertEqual(caught.exception.code, 'exposure_lock_busy')
                self.assertEqual(str(caught.exception), 'Another oc-sandbox command is using the OpenAI request records. '
                                                        'Try again in a moment.')
                self.assertTrue(shortest <= time.monotonic() - started < longest)

    def test_both_looks_of_a_start_end_with_its_deadline_and_its_cancellation(self):
        for busy_from in ('the beginning', 'the model list'):
            for ends_by in ('deadline', 'cancellation'):
                with self.subTest(busy_from=busy_from, ends_by=ends_by):
                    adapter, backend, holder = self.exposure_store()
                    cancelled = threading.Event()

                    def models(binding, holder=holder, **_):
                        fcntl.flock(holder, fcntl.LOCK_EX)
                        return ('model',), {}

                    connection = types.SimpleNamespace(models_with_metadata=models)
                    backend.profile_connection = lambda label, connection=connection: (_profile(label), connection, 'binding')
                    if busy_from == 'the beginning':
                        fcntl.flock(holder, fcntl.LOCK_EX)
                    if ends_by == 'cancellation':
                        cancelled.set()
                    started = time.monotonic()
                    deadline = started + (0.2 if ends_by == 'deadline' else 60)
                    with self.assertRaises(ProviderIntegrityError) as caught:
                        adapter.preflight_for_admission(self.instance, deadline=deadline, cancelled=cancelled)
                    self.assertEqual(caught.exception.code, 'exposure_lock_busy')
                    self.assertLess(time.monotonic() - started, 1.9)

    def test_a_broken_record_keeps_the_integrity_sentence(self):
        adapter, backend, _ = self.exposure_store()
        record = backend._state / 'exposure.json'
        record.write_text('{', encoding='ascii')
        record.chmod(0o600)
        with self.assertRaisesRegex(ProviderIntegrityError, r'failed integrity checks \(invalid_exposure_record\)'):
            adapter._inspect_shared_exposure(backend)

    def test_two_starts_at_once_beside_the_watcher_of_a_running_session(self):
        adapter, backend, _ = self.exposure_store()
        connection = types.SimpleNamespace(models_with_metadata=lambda binding, **_: (('model',), {}))
        backend.profile_connection = lambda label: (_profile(label), connection, 'binding')
        inspect, together = session_adapter.ExposureLedger._inspect_locked, threading.Barrier(2, timeout=10)

        def slow(ledger, directory):
            time.sleep(0.1)
            return inspect(ledger, directory)

        def start():
            together.wait()
            return adapter.preflight_for_admission(self.instance, deadline=time.monotonic() + 60, cancelled=threading.Event())

        done = threading.Event()

        def watch():
            while not done.wait(0.05):
                with contextlib.suppress(ExposureError):
                    session_adapter.ExposureLedger(backend._state).inspect_hold()

        with patch.object(session_adapter.ExposureLedger, '_inspect_locked', slow), ThreadPoolExecutor(3) as pool:
            watcher = pool.submit(watch)
            try:
                results = [result.result(timeout=30) for result in (pool.submit(start), pool.submit(start))]
            finally:
                done.set()
            watcher.result(timeout=30)
        self.assertEqual([result.readiness for result in results], [ReadinessState.READY] * 2)

    def test_model_discovery_failures_are_integrity_errors_only_for_the_store(self):
        adapter = self.adapter(ScriptedBackend())
        for code, integrity in (('invalid_connection_state', True), ('connection_storage_unavailable', True),
                                ('provider_network_error', False)):
            with self.subTest(code=code):
                conn = types.SimpleNamespace(
                    models_with_metadata=unittest.mock.Mock(side_effect=ConnectionError(code)),
                )
                if integrity:
                    with self.assertRaises(ProviderIntegrityError):
                        adapter._preflight_models(conn, 'binding')
                else:
                    self.assertEqual(
                        adapter._preflight_models(conn, 'binding', deadline=1.0, cancelled=None),
                        ((), None, code),
                    )
        conn = types.SimpleNamespace(models_with_metadata=lambda binding: ((), {}))
        self.assertEqual(adapter._preflight_models(conn, 'binding'), ((), None, None))

    def test_preflight_maps_each_route_failure_to_a_readiness(self):
        other = ProviderInstanceSpec(kind='openai', label='personal', enabled=True, auth_mode='api_key')
        self.assertEqual(self.adapter(ScriptedBackend()).preflight_for_admission(other).readiness,
                         ReadinessState.UNQUALIFIED)
        for reason, expected in ((Reason.PROFILE_NOT_FOUND, ReadinessState.DISCONNECTED),
                                 (Reason.CONNECTION_CHANGED, ReadinessState.NEEDS_VERIFY)):
            with self.subTest(reason=reason):
                adapter = self.adapter(ScriptedBackend(error=RouteUnavailable(reason)))
                self.assertEqual(adapter.preflight_for_admission(self.instance).readiness, expected)
        with self.assertRaises(ProviderIntegrityError) as caught:
            self.adapter(ScriptedBackend(error=RouteUnavailable(Reason.PLACEMENT))).preflight_for_admission(
                self.instance)
        self.assertEqual(caught.exception.code, Reason.PLACEMENT.value)
        backend = ScriptedBackend(connection=types.SimpleNamespace(models_with_metadata=lambda binding: ((), {})))
        with patch.object(session_adapter.OpenAISessionAdapter, '_inspect_shared_exposure', return_value=None):
            self.assertEqual(self.adapter(backend).preflight_for_admission(self.instance).readiness,
                             ReadinessState.NEEDS_VERIFY)

    def test_only_two_slot_targets_for_the_same_profile_and_binding_match(self):
        target = session_adapter._OpenAISlotTarget(_profile(), object(), 'binding')
        same = self.adapter(ScriptedBackend()).same_admission_target
        self.assertTrue(same(target, session_adapter._OpenAISlotTarget(_profile(), object(), 'binding')))
        self.assertFalse(same(target, session_adapter._OpenAISlotTarget(_profile(), object(), 'other')))
        self.assertFalse(same(target, object()))
        self.assertFalse(same('target', target))

    def test_teardown_reports_the_first_failure_and_a_broker_with_live_clients(self):
        errors = []
        broker = types.SimpleNamespace(close=lambda: None, _lock=threading.Lock(), _clients={'client': 1})
        job = types.SimpleNamespace(revoke=lambda: None)
        lease = unittest.mock.MagicMock()
        with self.assertRaisesRegex(RuntimeError, 'still has active clients'):
            session_adapter.OpenAISessionAdapter._teardown_slot_resources(
                job, broker, lease, on_cleanup_error=lambda: errors.append('cleanup'))
        self.assertEqual(errors, ['cleanup'])
        lease.__exit__.assert_called_once_with(None, None, None)
        self.assertIsNone(session_adapter.OpenAISessionAdapter._run_cleanup_step(None, None))
        failure = RuntimeError('revoke failed')
        job = types.SimpleNamespace(revoke=unittest.mock.Mock(side_effect=failure))
        lease = unittest.mock.MagicMock()
        with self.assertRaises(RuntimeError) as caught:
            session_adapter.OpenAISessionAdapter._teardown_slot_resources(job, None, lease)
        self.assertIs(caught.exception, failure)
        lease.__exit__.assert_called_once_with(None, None, None)
        with self.assertRaisesRegex(RuntimeError, 'still has active clients'):
            session_adapter.OpenAISessionAdapter._teardown_slot_resources(
                types.SimpleNamespace(revoke=lambda: None), broker, unittest.mock.MagicMock())

    def test_a_job_route_is_live_only_for_an_active_or_unexpired_pending_lease(self):
        state = session_adapter.OpenAISessionAdapter._job_route_state
        future = time.monotonic_ns() + 10 ** 10
        cases = (
            (None, 'retired'),
            (types.SimpleNamespace(status=lambda: 'pending', deadline_ns=future), 'pending'),
            (types.SimpleNamespace(status=lambda: 'pending', deadline_ns=0), 'retired'),
            (types.SimpleNamespace(status=lambda: 'active', active=lambda: True), 'active'),
            (types.SimpleNamespace(status=lambda: 'active', active=lambda: False), 'retired'),
            (types.SimpleNamespace(status=lambda: 'terminal'), 'retired'),
        )
        for lease, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(state(types.SimpleNamespace(lease=lease)), expected)

    def test_a_slot_needs_a_published_preflight_handle(self):
        adapter = self.adapter(ScriptedBackend())
        unpublished = session_adapter._OpenAISlotTarget(_profile(client=None), object(), 'binding')
        for handle in (None, unpublished):
            with self.subTest(handle=handle):
                preflight = InstancePreflight(spec=self.instance, readiness=ReadinessState.READY, handle=handle)
                with self.assertRaises(ProviderIntegrityError) as caught:
                    with adapter._open_slot_phase(preflight, {}, discovery_only=False):
                        self.fail('a slot opened without a handle')
                self.assertEqual(caught.exception.code, 'invalid_slot_handle')


PROOF_CWD = 'wt/e2e-deadbeef'
INSTRUCTIONS = (
    "OpenCode Synthetic System Prompt\nToday's date: Wed Nov 25 2026\n<env>\n"
    f"  Working directory: /sandbox/{PROOF_CWD}\n  Workspace root folder: /sandbox/{PROOF_CWD}\n</env>\n"
)
INSTRUCTIONS_DIGEST = sha256(
    "OpenCode Synthetic System Prompt\nToday's date: [date]\n<env>\n"
    "  Working directory: /sandbox\n  Workspace root folder: /sandbox\n</env>\n".encode('utf-8')
).hexdigest()
INCARNATION = 'inc_slot0_12345678'


def _proof_payload(**changes):
    payload = {
        'model': 'gpt-proof', 'stream': True, 'store': False, 'instructions': INSTRUCTIONS,
        'input': [{'type': 'message', 'role': 'user',
                   'content': [{'type': 'input_text', 'text': proof_gate.PROOF_PROMPT}]}],
    }
    payload.update(changes)
    return payload


class ProofGateTests(unittest.TestCase):
    def setUp(self):
        self.root = _scratch(self)
        self.exposure = self.root / 'exposure'
        self.exposure.mkdir(mode=0o700)
        self.evidence = self.root / 'evidence'
        self.evidence.mkdir(mode=0o700)
        self.approval = proof_gate.ProofApproval(
            run_id='1' * 32, instance_label='personal', scoped_provider_id='openai--personal',
            approved_model='gpt-proof', ui_mode='mini', cwd=PROOF_CWD, selection_epoch='E' * 43,
            credential_generation=1,
            history_digest_all_12_files=proof_gate.compute_exposure_history_digest(self.exposure),
        )

    def gate(self, **options):
        return proof_gate.ProofGate(self.approval, evidence_dir=self.evidence, exposure_dir=self.exposure,
                                    expected_instructions_sha256=INSTRUCTIONS_DIGEST, **options)

    def armed(self):
        gate = self.gate()
        gate.bind_incarnation(INCARNATION, 1)
        gate.arm(observed_row='row', observed_screen_digest='d' * 64)
        gate.mark_relay_verified('e' * 64)
        return gate

    def admitted(self):
        gate = self.armed()
        arrival = gate.snapshot_arrival()
        body = gate.validate_and_canonicalize(json.dumps(_proof_payload()).encode(), arrival=arrival,
                                              job_incarnation=INCARNATION)
        gate.claim_for_write(arrival, body, job_incarnation=INCARNATION)
        return gate, arrival, body

    def settled(self):
        gate, _arrival, _body = self.admitted()
        gate.record_delivery_complete(usage=(1, 2, 3), completed_text=proof_gate.EXPECTED_REPLY,
                                      streamed_text=proof_gate.EXPECTED_REPLY, tool_calls=0)
        self.assertTrue(gate.verify_settled_evidence())
        return gate

    def test_directories_and_receipts_must_be_private_and_bounded(self):
        for path, mode in ((self.root / 'missing', None), (self.evidence, 0o750)):
            with self.subTest(path=path.name):
                if mode is not None:
                    path.chmod(mode)
                with self.assertRaises(proof_gate.ProofGateError):
                    proof_gate._require_private_dir(path)
        self.evidence.chmod(0o700)
        (self.exposure / 'exposure.json').symlink_to(self.root / 'target')
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'unsafe exposure receipt'):
            proof_gate.compute_exposure_history_digest(self.exposure)
        (self.exposure / 'exposure.json').unlink()
        receipt = self.exposure / 'exposure.json'
        receipt.write_bytes(b'[]')
        receipt.chmod(0o666)
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'receipt metadata'):
            proof_gate.compute_exposure_history_digest(self.exposure)
        receipt.chmod(0o600)
        receipt.write_bytes(b' ' * (proof_gate._MAX_RECEIPT_BYTES + 1))
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'size cap'):
            proof_gate.compute_exposure_history_digest(self.exposure)
        self.exposure.chmod(0o770)
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'ownership or mode'):
            proof_gate.compute_exposure_history_digest(self.exposure)
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'exposure directory unavailable'):
            proof_gate.compute_exposure_history_digest(self.root / 'missing')

    def test_the_providers_config_digest_needs_a_safe_bounded_file(self):
        config = self.root / 'config'
        config.mkdir(mode=0o700)
        with self.assertRaisesRegex(proof_gate.ProofGateError, proof_gate._ERR_CONFIG_MISSING):
            proof_gate.compute_providers_config_digest(self.root / 'missing')
        (self.root / 'file').write_text('')
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'directory unavailable'):
            proof_gate.compute_providers_config_digest(self.root / 'file')
        with self.assertRaisesRegex(proof_gate.ProofGateError, proof_gate._ERR_CONFIG_MISSING):
            proof_gate.compute_providers_config_digest(config)
        target = config / 'providers.toml'
        target.symlink_to(self.root / 'file')
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'unsafe providers.toml open'):
            proof_gate.compute_providers_config_digest(config)
        target.unlink()
        target.write_bytes(b'')
        target.chmod(0o666)
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'unsafe providers.toml metadata'):
            proof_gate.compute_providers_config_digest(config)
        target.chmod(0o600)
        target.write_bytes(b'#' * (proof_gate._MAX_RECEIPT_BYTES + 1))
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'size cap'):
            proof_gate.compute_providers_config_digest(config)
        config.chmod(0o770)
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'unsafe providers config directory'):
            proof_gate.compute_providers_config_digest(config)

    def test_request_shape_helpers_accept_only_the_exact_proof(self):
        text = INSTRUCTIONS.replace(f'/sandbox/{PROOF_CWD}', '/sandbox')
        self.assertIsNotNone(proof_gate._normalize_instructions(text, expected_cwd=''))
        for missing in ('  Working directory: /sandbox\n', '  Workspace root folder: /sandbox\n'):
            with self.subTest(missing=missing):
                self.assertIsNone(proof_gate._normalize_instructions(text.replace(missing, ''), expected_cwd=''))
        message = {'type': 'message', 'role': 'user', 'content': proof_gate.PROOF_PROMPT}
        self.assertTrue(proof_gate._valid_proof_input([message]))
        for items in ([{**message, 'role': 'system'}], [{**message, 'name': 'x'}], [{**message, 'content': 'other'}]):
            with self.subTest(items=items):
                self.assertFalse(proof_gate._valid_proof_input(items))
        proof_gate._validate_optional_proof_fields({'max_output_tokens': 16, 'prompt_cache_key': 'k:1', 'include': None})
        for data in ({'max_output_tokens': 0}, {'max_output_tokens': True}, {'prompt_cache_key': 'bad key'},
                     {'include': ['other']}):
            with self.subTest(data=data), self.assertRaises(RequestRefused):
                proof_gate._validate_optional_proof_fields(data)
        for raw in ('{"a": 1, "a": 2}', '{"a": NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                json.loads(raw, object_pairs_hook=proof_gate._unique_object_pairs,
                           parse_constant=proof_gate._reject_non_finite)

    def test_a_failed_write_closes_the_descriptor(self):
        path = self.root / 'evidence.json'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with patch.object(proof_gate.os, 'fchmod', side_effect=OSError('denied')):
            with self.assertRaises(OSError):
                proof_gate._write_fd_fsync(fd, b'{}')
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_a_closed_slot_gate_refuses_every_write(self):
        refusals = []
        closed = proof_gate.ClosedProofSlotGate('openai--work', on_refusal=lambda *args: refusals.append(args))
        self.assertIsNone(closed.bind_incarnation(INCARNATION, 1))
        arrival = closed.snapshot_arrival()
        with self.assertRaises(RequestRefused):
            closed.validate_and_canonicalize(b'{}', arrival=arrival, job_incarnation=INCARNATION)
        self.assertEqual((closed.refusal_count, refusals), (1, [('openai--work', proof_gate._ERR_SLOT)]))
        with self.assertRaises(proof_gate.ProofGateError):
            closed.claim_for_write(arrival, {}, job_incarnation=INCARNATION)
        with self.assertRaises(proof_gate.ProofGateError):
            closed.record_delivery_complete(usage=None, completed_text=None, streamed_text='', tool_calls=0)

    def test_an_incomplete_or_malformed_approval_is_refused(self):
        for change in ({'run_id': 'x'}, {'ui_mode': 'other'}, {'history_digest_all_12_files': 'x'},
                       {'approved_model': ''}):
            with self.subTest(change=change), self.assertRaises(proof_gate.ProofGateError):
                proof_gate.ProofGate(replace(self.approval, **change), evidence_dir=self.evidence)
        with self.assertRaises(proof_gate.ProofGateError):
            proof_gate.ProofGate(self.approval, evidence_dir=self.evidence, expected_instructions_sha256='x')

    def test_binding_needs_a_valid_incarnation_and_exclusive_evidence(self):
        gate = self.gate()
        for incarnation, generation in (('bad id', 1), (INCARNATION, -1), (INCARNATION, True)):
            with self.subTest(incarnation=incarnation, generation=generation):
                with self.assertRaises(proof_gate.ProofGateError):
                    gate.bind_incarnation(incarnation, generation)
        (self.evidence / f'proof-{"1" * 32}-{INCARNATION}.json').write_text('{}')
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'duplicate'):
            gate.bind_incarnation(INCARNATION, 1)
        self.assertEqual(gate.snapshot_evidence()['outcome'], 'aborted_duplicate_evidence')
        other = self.gate()
        with patch.object(proof_gate, '_atomic_fsync_json', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                other.bind_incarnation('inc_other_12345678', 1)
        self.assertEqual(other.snapshot_evidence()['outcome'], 'aborted_bind_publication_failed')

    def test_arming_and_relay_verification_follow_the_state_order(self):
        gate = self.gate()
        for row, digest in (('', 'd' * 64), ('row', 'D' * 64)):
            with self.subTest(row=row), self.assertRaises(proof_gate.ProofGateError):
                gate.arm(observed_row=row, observed_screen_digest=digest)
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'before job incarnation binding'):
            gate.arm(observed_row='row', observed_screen_digest='d' * 64)
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'outside ARMED'):
            gate.mark_relay_verified('e' * 64)
        gate = self.armed()
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'cannot arm'):
            gate.verify_ready_for_arm()
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'cannot arm'):
            gate.arm(observed_row='row', observed_screen_digest='d' * 64)
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'already verified'):
            gate.mark_relay_verified('e' * 64)
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'invalid verified turn relay ID'):
            gate.mark_relay_verified('relay')

    def test_an_arrival_from_another_incarnation_or_arming_is_refused(self):
        gate = self.armed()
        arrival = gate.snapshot_arrival()
        body = json.dumps(_proof_payload()).encode()
        cases = (
            (arrival, 'inc_other_12345678', proof_gate._ERR_INCARNATION),
            (replace(arrival, job_incarnation=None), INCARNATION, proof_gate._ERR_INCARNATION),
            (replace(arrival, arm_nonce='0' * 64), INCARNATION, proof_gate._ERR_NOT_ARMED),
        )
        for candidate, incarnation, code in cases:
            with self.subTest(code=code), self.assertRaises(RequestRefused) as caught:
                gate.validate_and_canonicalize(body, arrival=candidate, job_incarnation=incarnation)
            self.assertEqual(caught.exception.code, code)

    def test_a_request_body_outside_the_exact_proof_is_refused(self):
        gate = self.armed()
        arrival = gate.snapshot_arrival()
        cases = (
            b' ' * (proof_gate._MAX_PROOF_BODY_BYTES + 1), b'{"model": 1, "model": 2}', b'{"model": NaN}', b'[]',
            json.dumps({**_proof_payload(), 'unexpected': 1}).encode(),
            json.dumps(_proof_payload(max_output_tokens=0)).encode(),
            json.dumps(_proof_payload(instructions=7)).encode(),
        )
        for body in cases:
            with self.subTest(body=body[:32]), self.assertRaises(RequestRefused):
                gate.validate_and_canonicalize(body, arrival=arrival, job_incarnation=INCARNATION)

    def test_the_single_send_latch_is_claimed_once_by_the_bound_incarnation(self):
        gate = self.armed()
        arrival = gate.snapshot_arrival()
        body = proof_gate.canonical_proof_body('gpt-proof')
        with self.assertRaisesRegex(proof_gate.ProofGateError, proof_gate._ERR_INCARNATION):
            gate.claim_for_write(arrival, body, job_incarnation='inc_other_12345678')
        with self.assertRaisesRegex(proof_gate.ProofGateError, proof_gate._ERR_NOT_ARMED):
            gate.claim_for_write(replace(arrival, arm_nonce='0' * 64), body, job_incarnation=INCARNATION)
        gate.claim_for_write(arrival, body, job_incarnation=INCARNATION)
        with self.assertRaisesRegex(proof_gate.ProofGateError, proof_gate._ERR_SPENT):
            gate.claim_for_write(arrival, body, job_incarnation=INCARNATION)

    def test_the_opencode_config_must_name_the_approved_provider_and_model(self):
        gate = self.gate()
        for payload in ({'providers': []}, {'providers': {'other': {}}},
                        {'providers': {'openai--personal': {'models': {'other': {}}}}},
                        {'providers': {'openai--personal': []}}):
            with self.subTest(payload=payload), self.assertRaises(proof_gate.ProofGateError):
                gate.harden_opencode_config(payload)
        payload = {'providers': {'openai--personal': {'models': {'gpt-proof': {}}}, 'other': 'not a table',
                                 'third': {'models': {'m': {'capabilities': {'tools': True}}, 'n': 'x'}}}}
        hardened = gate.harden_opencode_config(payload)
        self.assertFalse(hardened['providers']['third']['models']['m']['capabilities']['tools'])
        self.assertEqual(hardened['model'], 'openai--personal/gpt-proof')

    def test_refusal_records_are_bounded_and_drains_registered_once(self):
        gate = proof_gate.ProofGate(self.approval, evidence_dir=self.evidence,
                                    expected_instructions_sha256=INSTRUCTIONS_DIGEST)
        gate.verify_ready_for_arm()
        for index in range(300):
            gate.record_closed_slot_refusal('openai--work', f'code-{index}')
        self.assertEqual(gate.snapshot_evidence()['refusal_count'], 256)
        drain = unittest.mock.Mock()
        gate.register_accept_drain(drain)
        gate.register_accept_drain(drain, 'not callable')
        self.assertEqual((gate._accept_drains, gate._accept_revokers), ([drain], {}))
        gate.unregister_accept_drain(drain)
        self.assertEqual(gate._accept_drains, [])

    def test_settlement_needs_an_admitted_write_and_exact_durable_evidence(self):
        gate = self.gate()
        with self.assertRaisesRegex(proof_gate.ProofGateError, 'before write admission'):
            gate.record_delivery_complete(usage=(1, 2, 3), completed_text='ok', streamed_text='ok', tool_calls=0)
        self.assertFalse(gate.verify_settled_evidence())
        gate = self.settled()
        path = next(self.evidence.glob('proof-*.json'))
        saved = path.read_bytes()
        cases = (
            (lambda: path.unlink(), None),
            (lambda: path.write_bytes(b' ' * 131_073), None),
            (lambda: path.write_bytes(b'{"usage": NaN}'), None),
            (lambda: path.write_bytes(b'[]'), None),
            (lambda: path.chmod(0o640), 0o600),
        )
        for corrupt, restore_mode in cases:
            with self.subTest(corrupt=corrupt):
                corrupt()
                self.assertFalse(gate.verify_settled_evidence())
                if not path.exists():
                    path.write_bytes(saved)
                path.chmod(0o600)
                path.write_bytes(saved)
                self.assertTrue(gate.verify_settled_evidence())
        with patch.object(gate, '_usage', (1, -2, 3)):
            self.assertFalse(gate.verify_settled_evidence())


class _WatcherStandIn:
    def __init__(self, *, alive=False, error=None, alive_error=None, on_join=None):
        self.alive = alive
        self.error = error
        self.alive_error = alive_error
        self.on_join = on_join
        self.joins = []

    def join(self, timeout=None):
        self.joins.append(timeout)
        if self.on_join is not None:
            self.on_join()
        if self.error is not None:
            raise self.error

    def is_alive(self):
        if self.alive_error is not None:
            raise self.alive_error
        return self.alive


class AdmissionWatcherSettlementTests(unittest.TestCase):
    def channel(self, watcher):
        channel = admission.AdmissionChannel(-1, -1, os.getppid())
        channel._watcher = watcher
        channel._retained_watcher = watcher
        channel._watcher_start_succeeded = True
        return channel

    def assert_refused(self, action):
        with self.assertRaises(LaunchRefusedError) as caught:
            action()
        self.assertEqual(caught.exception.code, 'launch_watcher_unsettled')
        self.assertEqual(str(caught.exception), 'Managed launch owner watcher did not settle.')

    def test_a_live_watcher_gets_one_bounded_join_and_stays_owned_on_failure(self):
        watcher = _WatcherStandIn(alive=True)
        channel = self.channel(watcher)
        with patch.object(admission.os, 'close', side_effect=AssertionError('descriptor close')):
            self.assert_refused(channel.finish)
            self.assert_refused(channel.finish)
            self.assert_refused(channel.watch_owner)
        self.assertEqual(watcher.joins, [1.0])
        self.assertIs(channel._watcher, watcher)
        self.assertIs(channel._retained_watcher, watcher)
        self.assertTrue(channel._watcher_unsettled)
        self.assertTrue(channel._finished.is_set())
        self.assertTrue(channel.cancelled.is_set())

    def test_watch_owner_refuses_existing_or_failed_watcher_before_event_mutation(self):
        channel = self.channel(_WatcherStandIn())
        channel._finished.set()
        with patch.object(admission.threading, 'Thread') as construction:
            self.assert_refused(channel.watch_owner)
            self.assertTrue(channel._finished.is_set())
            channel._watcher = None
            self.assert_refused(channel.watch_owner)
            self.assertTrue(channel._finished.is_set())
            channel._retained_watcher = None
            channel._watcher_unsettled = True
            self.assert_refused(channel.watch_owner)
            self.assertTrue(channel._finished.is_set())
            construction.assert_not_called()
        self.assertIsNone(channel.finish())  # Existing test fixture cleanup has no watcher.

    def test_losing_the_active_watcher_field_never_claims_settlement(self):
        watcher = _WatcherStandIn(alive=True)
        channel = self.channel(watcher)
        channel._watcher = None
        self.assert_refused(channel.finish)
        self.assertTrue(channel._watcher_unsettled)
        self.assertIs(channel._retained_watcher, watcher)
        self.assert_refused(channel.watch_owner)
        self.assertEqual(watcher.joins, [])
        self.assert_refused(channel.finish)
        self.assertEqual(watcher.joins, [])

    def test_invalid_join_bounds_refuse_without_join_or_event_mutation(self):
        for seconds in (None, 0, -1.0, True, float('nan'), float('inf')):
            with self.subTest(seconds=seconds):
                watcher = _WatcherStandIn()
                channel = self.channel(watcher)
                with patch.object(admission, 'WATCHER_SETTLE_SECONDS', seconds):
                    self.assert_refused(channel.finish)
                self.assertEqual(watcher.joins, [])
                self.assertFalse(channel._finished.is_set())
                self.assertIs(channel._retained_watcher, watcher)
                self.assertTrue(channel.cancelled.is_set())
                self.assert_refused(channel.finish)

    def test_join_and_liveness_interruptions_preserve_exact_primary_and_reference(self):
        class DirectControl(BaseException):
            pass

        for error in (KeyboardInterrupt(), SystemExit(7), DirectControl(), RuntimeError('cannot join')):
            for placement in ('join', 'is_alive'):
                with self.subTest(error=type(error).__name__, placement=placement):
                    watcher = _WatcherStandIn(error=error if placement == 'join' else None,
                                              alive_error=error if placement == 'is_alive' else None)
                    channel = self.channel(watcher)
                    with self.assertRaises(type(error)) as caught:
                        channel.finish()
                    self.assertIs(caught.exception, error)
                    self.assertIs(channel._watcher, watcher)
                    self.assertIs(channel._retained_watcher, watcher)
                    self.assertEqual(watcher.joins, [1.0])
                    self.assert_refused(channel.finish)
                    self.assertEqual(watcher.joins, [1.0])

    def test_only_exact_false_liveness_and_same_watcher_may_clear(self):
        for alive in (True, None, 0):
            with self.subTest(alive=alive):
                watcher = _WatcherStandIn(alive=alive)
                channel = self.channel(watcher)
                self.assert_refused(channel.finish)
                self.assertIs(channel._retained_watcher, watcher)
        channel = self.channel(_WatcherStandIn())
        original = channel._watcher
        replacement = _WatcherStandIn()
        original.on_join = lambda: setattr(channel, '_watcher', replacement)
        self.assert_refused(channel.finish)
        self.assertIs(channel._watcher, replacement)
        self.assertIs(channel._retained_watcher, original)
        self.assert_refused(channel.finish)
        self.assertEqual(original.joins, [1.0])
        self.assertEqual(replacement.joins, [])
        channel = self.channel(_WatcherStandIn())
        channel._retained_watcher = replacement
        self.assert_refused(channel.finish)
        self.assertEqual(channel._watcher.joins, [])

    def test_start_cannot_replace_the_original_watcher_identity(self):
        channel = admission.AdmissionChannel(-1, -1, os.getppid())
        replacement = _WatcherStandIn()
        original = _WatcherStandIn()
        original.start = lambda: setattr(channel, '_watcher', replacement)
        with patch.object(admission.threading, 'Thread', return_value=original):
            channel.watch_owner()
        self.assertIs(channel._retained_watcher, original)
        self.assertIs(channel._watcher, replacement)
        self.assert_refused(channel.finish)
        self.assertEqual((original.joins, replacement.joins), ([], []))

    def test_real_watcher_settles_and_legacy_restart_remains_possible(self):
        request, send = os.pipe()
        receive, reply = os.pipe()
        self.addCleanup(os.close, request)
        self.addCleanup(os.close, send)
        self.addCleanup(os.close, receive)
        self.addCleanup(os.close, reply)
        channel = admission.AdmissionChannel(request, reply, os.getppid())
        self.assertIsNone(channel.finish())
        for _ in range(2):
            channel.watch_owner()
            watcher = channel._watcher
            self.assertIs(watcher, channel._retained_watcher)
            channel.finish()
            self.assertFalse(watcher.is_alive())
            self.assertIsNone(channel._watcher)
            self.assertIsNone(channel._retained_watcher)
            self.assertFalse(channel._watcher_unsettled)

    def real_pipe_channel(self):
        request, sender = os.pipe()
        response, reply = os.pipe()
        writer = os.fdopen(sender, 'wb', buffering=0)
        self.addCleanup(writer.close)
        for fd in (request, response, reply):
            self.addCleanup(os.close, fd)
        return admission.AdmissionChannel(request, reply, os.getppid()), writer

    def stopped_faulting_watcher(self, error):
        channel, _writer = self.real_pipe_channel()
        unhandled = []
        with patch.object(admission.select, 'select', side_effect=error), patch.object(
            admission.threading, 'excepthook', side_effect=unhandled.append,
        ):
            channel.watch_owner()
            watcher = channel._retained_watcher
            watcher.join(timeout=2.0)
        self.assertFalse(watcher.is_alive())
        return channel, watcher, unhandled

    def test_failed_poll_on_valid_pipes_refuses_checkpoint_and_settlement(self):
        for operation in ('checkpoint', 'finish'):
            with self.subTest(operation=operation):
                channel, watcher, unhandled = self.stopped_faulting_watcher(OSError('fixture watcher poll failed'))
                if operation == 'checkpoint':
                    with self.assertRaises(LaunchRefusedError) as caught:
                        channel.checkpoint()
                    self.assertEqual(caught.exception.code, 'launch_owner_lost')
                with patch.object(watcher, 'join', wraps=watcher.join) as settle:
                    self.assert_refused(channel.finish)
                    self.assert_refused(channel.finish)
                    settle.assert_called_once_with(timeout=1.0)
                self.assertTrue(channel.cancelled.is_set())
                self.assertTrue(channel._watcher_unsettled)
                self.assertIs(channel._watcher, watcher)
                self.assertIs(channel._retained_watcher, watcher)
                self.assertEqual(unhandled, [])

    def test_checkpoint_refuses_watcher_failure_published_during_its_own_poll(self):
        channel, _writer = self.real_pipe_channel()
        caller = admission.threading.current_thread()
        caller_polling = admission.threading.Event()

        def competing_polls(*_args):
            if admission.threading.current_thread() is caller:
                caller_polling.set()
                channel._retained_watcher.join(2.0)
                return [], [], []
            if not caller_polling.wait(2.0):
                raise AssertionError('fixture caller did not reach the poll')
            raise OSError('fixture watcher failure during checkpoint')

        with patch.object(admission.select, 'select', side_effect=competing_polls), patch.object(
            admission.threading, 'excepthook',
        ):
            channel.watch_owner()
            with self.assertRaises(LaunchRefusedError) as caught:
                channel.checkpoint()
        self.assertEqual(caught.exception.code, 'launch_owner_lost')
        self.assertTrue(channel.cancelled.is_set())
        self.assert_refused(channel.finish)

    def test_watcher_control_interruption_reaches_first_settlement_by_identity(self):
        for error in (KeyboardInterrupt(), SystemExit(7), BaseException('fixture worker interruption')):
            with self.subTest(error=type(error).__name__):
                channel, watcher, unhandled = self.stopped_faulting_watcher(error)
                with patch.object(watcher, 'join', wraps=watcher.join) as settle:
                    with self.assertRaises(type(error)) as caught:
                        channel.finish()
                    self.assertIs(caught.exception, error)
                    self.assert_refused(channel.finish)
                    settle.assert_called_once_with(timeout=1.0)
                self.assertTrue(channel.cancelled.is_set())
                self.assertIs(channel._retained_watcher, watcher)
                self.assertEqual(unhandled, [])

    def test_dead_watcher_with_no_observed_exit_cannot_clear_custody(self):
        channel, _writer = self.real_pipe_channel()
        watcher = _WatcherStandIn(alive=False)
        watcher.start = lambda: None
        with patch.object(admission.threading, 'Thread', return_value=watcher):
            channel.watch_owner()
        self.assert_refused(channel.finish)
        self.assertIs(channel._retained_watcher, watcher)
        self.assertTrue(channel._watcher_unsettled)
        self.assertEqual(watcher.joins, [1.0])

    def test_normally_exited_but_unsettled_watcher_cannot_pass_checkpoint(self):
        channel, _writer = self.real_pipe_channel()
        channel.watch_owner()
        watcher = channel._watcher
        channel._finished.set()
        watcher.join(2.0)
        self.assertFalse(watcher.is_alive())
        self.assertFalse(channel.cancelled.is_set())
        with self.assertRaises(LaunchRefusedError) as caught:
            channel.checkpoint()
        self.assertEqual(caught.exception.code, 'launch_owner_lost')
        self.assertTrue(channel.cancelled.is_set())
        channel.finish()
        self.assertIsNone(channel._retained_watcher)

    def test_uncertain_finish_rejects_late_worker_control_publication(self):
        channel, _writer = self.real_pipe_channel()
        in_poll = admission.threading.Event()
        resume = admission.threading.Event()
        interruption = KeyboardInterrupt()

        def wait_and_interrupt(*_):
            in_poll.set()
            resume.wait(2.0)
            raise interruption

        with patch.object(admission.select, 'select', side_effect=wait_and_interrupt), patch.object(
            admission.threading, 'excepthook',
        ) as unhandled:
            channel.watch_owner()
            watcher = channel._retained_watcher
            outcome = channel._watcher_outcome
            try:
                self.assertTrue(in_poll.wait(2.0))
                with patch.object(admission, 'WATCHER_SETTLE_SECONDS', 0.0):
                    self.assert_refused(channel.finish)
                self.assertTrue(channel.cancelled.is_set())
            finally:
                resume.set()
                watcher.join(2.0)
            self.assertFalse(watcher.is_alive())
            self.assertTrue(outcome.failed.is_set())
            self.assertIsNone(outcome.interruption)
            self.assert_refused(channel.finish)
            unhandled.assert_not_called()

    def test_watcher_stores_control_before_publishing_failure_and_cancellation(self):
        channel, _writer = self.real_pipe_channel()
        resume = admission.threading.Event()
        interruption = SystemExit(7)
        published = []

        def wait_and_interrupt(*_):
            resume.wait(2.0)
            raise interruption

        with patch.object(admission.select, 'select', side_effect=wait_and_interrupt):
            channel.watch_owner()
            watcher = channel._retained_watcher
            outcome = channel._retained_outcome
            original = outcome.failed.set

            def observe_publication():
                published.append((outcome.interruption, channel.cancelled.is_set()))
                original()

            with patch.object(outcome.failed, 'set', side_effect=observe_publication):
                resume.set()
                watcher.join(2.0)
        self.assertEqual(published, [(interruption, False)])
        self.assertTrue(channel.cancelled.is_set())
        with self.assertRaises(SystemExit) as caught:
            channel.finish()
        self.assertIs(caught.exception, interruption)
        self.assertIsNone(outcome.interruption)

    def test_normal_outcome_from_a_different_watcher_cannot_settle_current_one(self):
        channel, _writer = self.real_pipe_channel()
        other, _other_writer = self.real_pipe_channel()
        other.watch_owner()
        other_outcome = other._watcher_outcome
        other.finish()
        self.assertTrue(other_outcome.completed.is_set())

        channel.watch_owner()
        current = channel._watcher
        channel._watcher_outcome = other_outcome
        try:
            with self.assertRaises(LaunchRefusedError) as caught:
                channel.checkpoint()
            self.assertEqual(caught.exception.code, 'launch_owner_lost')
        finally:
            self.assert_refused(channel.finish)
        self.assertTrue(channel.cancelled.is_set())
        self.assertIs(channel._retained_watcher, current)

    def test_detected_owner_loss_remains_cancelled_after_normal_watcher_retirement(self):
        channel, writer = self.real_pipe_channel()
        channel.watch_owner()
        watcher = channel._retained_watcher
        writer.close()
        self.assertTrue(channel.cancelled.wait(2.0))
        channel.finish()
        self.assertFalse(watcher.is_alive())
        self.assertIsNone(channel._retained_watcher)
        self.assertTrue(channel.cancelled.is_set())
        with self.assertRaises(LaunchRefusedError) as caught:
            channel.checkpoint()
        self.assertEqual(caught.exception.code, 'launch_owner_lost')

    def test_start_failure_retains_thread_and_unstarted_join_error(self):
        channel = admission.AdmissionChannel(-1, -1, os.getppid())
        with patch.object(admission.threading.Thread, 'start', side_effect=RuntimeError('start refused')):
            with self.assertRaisesRegex(RuntimeError, 'start refused'):
                channel.watch_owner()
        self.assertIsNotNone(channel._watcher)
        self.assertIsNone(channel._retained_watcher)
        self.assertFalse(channel._watcher_start_succeeded)
        with self.assertRaisesRegex(RuntimeError, 'cannot join thread before it is started'):
            channel.finish()
        self.assertTrue(channel._watcher_unsettled)
        self.assert_refused(channel.finish)

    def test_uncertain_start_cannot_settle_even_if_join_reports_stopped(self):
        channel = admission.AdmissionChannel(-1, -1, os.getppid())
        watcher = _WatcherStandIn()

        def uncertain_start():
            raise RuntimeError('start uncertain')

        watcher.start = uncertain_start
        with patch.object(admission.threading, 'Thread', return_value=watcher):
            with self.assertRaisesRegex(RuntimeError, 'start uncertain'):
                channel.watch_owner()
        self.assertIs(channel._watcher, watcher)
        self.assertIsNone(channel._retained_watcher)
        self.assert_refused(channel.finish)
        self.assertEqual(watcher.joins, [1.0])
        self.assertIs(channel._watcher, watcher)
        self.assert_refused(channel.finish)
        self.assertEqual(watcher.joins, [1.0])

    def test_finally_restores_signal_handlers_after_single_finish_control(self):
        terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        originals = tuple(signal.getsignal(item) for item in signals)
        for error in (KeyboardInterrupt(), SystemExit(7), BaseException('control')):
            with self.subTest(error=type(error).__name__):
                watcher = _WatcherStandIn(error=error)
                channel = self.channel(watcher)
                with patch.object(admission, '_run_admission_session', return_value=0):
                    with self.assertRaises(type(error)) as caught:
                        admission.run_admission_session(channel, terminal)
                self.assertIs(caught.exception, error)
                self.assertEqual(tuple(signal.getsignal(item) for item in signals), originals)
                self.assertEqual(watcher.joins, [1.0])
                self.assertIs(channel._retained_watcher, watcher)

    def test_earlier_admission_interruption_survives_refusal_and_restores_handlers(self):
        class DirectControl(BaseException):
            pass

        terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        originals = tuple(signal.getsignal(item) for item in signals)
        for error in (KeyboardInterrupt(), SystemExit(7), DirectControl('control')):
            with self.subTest(error=type(error).__name__):
                watcher = _WatcherStandIn(alive=True)
                channel = self.channel(watcher)
                with patch.object(admission, '_run_admission_session', side_effect=error):
                    with self.assertRaises(type(error)) as caught:
                        admission.run_admission_session(channel, terminal)
                self.assertIs(caught.exception, error)
                self.assertEqual(error.__notes__, ['Managed launch watcher settlement failed.'])
                self.assertEqual(watcher.joins, [1.0])
                self.assertIs(channel._retained_watcher, watcher)
                self.assertTrue(channel._watcher_unsettled)
                self.assertEqual(tuple(signal.getsignal(item) for item in signals), originals)

    def test_admission_interruption_reports_both_cleanup_failures_without_replacement(self):
        terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        originals = tuple(signal.getsignal(item) for item in signals)
        primary = KeyboardInterrupt()
        watcher = _WatcherStandIn(error=SystemExit(8))
        channel = self.channel(watcher)
        restore = admission._restore_signal_handlers

        def restore_then_report_failure(replaced):
            restore(replaced)
            raise OSError('private restoration error')

        with patch.object(admission, '_run_admission_session', side_effect=primary), patch.object(
            admission, '_restore_signal_handlers', side_effect=restore_then_report_failure,
        ) as restore_call:
            with self.assertRaises(KeyboardInterrupt) as caught:
                admission.run_admission_session(channel, terminal)
        self.assertIs(caught.exception, primary)
        self.assertEqual(primary.__notes__, [
            'Managed launch watcher settlement failed.',
            'Managed launch signal handler restoration failed.',
        ])
        self.assertEqual(watcher.joins, [1.0])
        self.assertIs(channel._retained_watcher, watcher)
        self.assertTrue(channel._watcher_unsettled)
        restore_call.assert_called_once()
        self.assertEqual(tuple(signal.getsignal(item) for item in signals), originals)
        self.assertEqual(terminal.errors.getvalue(), '')

    def test_first_cleanup_interruption_survives_failed_restore_and_note(self):
        terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        originals = tuple(signal.getsignal(item) for item in signals)
        original_restore = admission._restore_signal_handlers

        def restore_then_report_failure(replaced):
            original_restore(replaced)
            raise OSError('private restoration error')

        for unattachable in (False, True):
            with self.subTest(unattachable=unattachable):
                primary = SystemExit(9)
                if unattachable:
                    primary.__notes__ = ()
                watcher = _WatcherStandIn(error=primary)
                channel = self.channel(watcher)
                with patch.object(admission, '_run_admission_session', return_value=0), patch.object(
                    admission, '_restore_signal_handlers', side_effect=restore_then_report_failure,
                ) as restore_call:
                    with self.assertRaises(SystemExit) as caught:
                        admission.run_admission_session(channel, terminal)
                self.assertIs(caught.exception, primary)
                self.assertEqual(primary.code, 9)
                self.assertEqual(primary.__notes__, () if unattachable else [
                    'Managed launch signal handler restoration failed.',
                ])
                self.assertEqual(watcher.joins, [1.0])
                self.assertTrue(channel._watcher_unsettled)
                restore_call.assert_called_once()
                self.assertEqual(tuple(signal.getsignal(item) for item in signals), originals)

    def test_ambient_caller_exception_does_not_mute_cleanup_refusal(self):
        terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        channel = self.channel(_WatcherStandIn(alive=True))
        outer = KeyboardInterrupt('ambient caller interruption')
        try:
            raise outer
        except KeyboardInterrupt:
            with patch.object(admission, '_run_admission_session', return_value=0):
                with self.assertRaises(LaunchRefusedError) as caught:
                    admission.run_admission_session(channel, terminal)
        self.assertEqual(caught.exception.code, 'launch_watcher_unsettled')
        self.assertFalse(hasattr(outer, '__notes__'))
        self.assertTrue(channel._watcher_unsettled)

    def test_only_control_interruption_in_error_reporting_owns_the_unwind(self):
        terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        for error in (SystemExit(7), RuntimeError('ordinary report failure')):
            with self.subTest(error=type(error).__name__):
                channel = self.channel(_WatcherStandIn(alive=True))
                with patch.object(admission, '_run_admission_session', side_effect=ValueError('fixture')), patch.object(
                    type(terminal), 'error', side_effect=error,
                ):
                    if isinstance(error, SystemExit):
                        with self.assertRaises(SystemExit) as caught:
                            admission.run_admission_session(channel, terminal)
                        self.assertIs(caught.exception, error)
                        self.assertEqual(error.__notes__, ['Managed launch watcher settlement failed.'])
                    else:
                        with self.assertRaises(LaunchRefusedError) as caught:
                            admission.run_admission_session(channel, terminal)
                        self.assertIs(caught.exception.__context__, error)
                        self.assertFalse(hasattr(error, '__notes__'))
                self.assertTrue(channel._watcher_unsettled)

    def test_real_legacy_double_finish_preserves_control_and_restores_handlers(self):
        terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        originals = tuple(signal.getsignal(item) for item in signals)
        for error in (KeyboardInterrupt(), SystemExit(7), BaseException('control')):
            with self.subTest(error=type(error).__name__):
                watcher = _WatcherStandIn(error=error)
                channel = self.channel(watcher)

                def legacy(*_args, **_kwargs):
                    return admission._run_legacy_admission({'sandbox': '/sandbox'}, channel, terminal,
                                                         time.monotonic() + 5, None)

                with (patch.object(admission, '_run_admission_session', side_effect=legacy),
                      patch.object(admission, '_expected_workspace', return_value='/sandbox/construct'),
                      patch.object(admission, 'host_operation_budget', return_value=contextlib.nullcontext()),
                      patch.object(admission.broker, '_qualify_session', return_value=0),
                      patch.object(channel, 'checkpoint'),
                      patch.object(admission, '_plan_admitted_launch', return_value=(None,) * 6),
                      patch.object(admission, '_verify_admission_snapshot'),
                      patch.object(admission, '_require_open_admission_window')):
                    with self.assertRaises(type(error)) as caught:
                        admission.run_admission_session(channel, terminal)
                self.assertIs(caught.exception, error)
                self.assertEqual(error.__notes__, ['Managed launch watcher settlement failed.'])
                self.assertEqual(watcher.joins, [1.0])
                self.assertTrue(channel._watcher_unsettled)
                self.assertEqual(tuple(signal.getsignal(item) for item in signals), originals)


class MarkedWatcherTests(unittest.TestCase):
    """Disposable ordinary sessions, without a host, loan, or real discovery."""

    def setUp(self):
        self.terminal = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        self.owner = object()
        self.signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        self.originals = [signal.getsignal(s) for s in self.signals]
        self.addCleanup(self.assertEqualAfterRestore)

    def assertEqualAfterRestore(self):
        self.assertEqual([signal.getsignal(s) for s in self.signals], self.originals)

    def channel(self):
        reader, sender = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, sender)
        os.write(sender, b'{}\n')
        return admission.AdmissionChannel(reader, -1, os.getppid())

    def mark(self, channel):
        mark = getattr(admission, '_mark_ordinary_watcher', None)
        self.assertIsNotNone(mark, "no original watcher observation")
        return mark(channel, self.owner)

    def session(self, channel, action=None):
        with (patch.object(admission, '_validate_intent', side_effect=lambda value: value),
              patch.object(admission, '_run_ordinary_admission', side_effect=action, return_value=0)):
            return admission.run_admission_session(channel, self.terminal, ordinary_owner=self.owner)

    def foreign(self, operation):
        refused = []

        def call():
            try:
                operation()
            except LaunchRefusedError:
                refused.append(True)

        thread = threading.Thread(target=call)
        thread.start()
        thread.join(1)
        self.assertEqual(refused, [True])

    def test_real_join_and_take_once(self):
        channel = self.channel()
        claim = self.mark(channel)
        self.assertEqual(self.session(channel), 0)
        self.assertEqual(claim.phase, "restored")
        self.assertFalse(claim.worker.is_alive())
        self.assertTrue(claim.outcome._control_closed)
        self.assertIsNone(channel.finish())
        result = claim.take(channel, self.owner)
        self.assertEqual(claim.phase, 'spent')
        self.assertIs(result.session_returned, True)
        self.assertIs(result.cancelled, False)
        self.assertIsNone(channel.finish())
        self.assertIsNone(claim.channel)
        self.assertIsNone(claim.owner)
        self.assertIsNone(claim.outcome)
        self.assertIsNone(claim.worker)
        with self.assertRaises(LaunchRefusedError):
            claim.take(channel, self.owner)
        self.foreign(channel.finish)
        channel._finished = threading.Event()
        with self.assertRaises(LaunchRefusedError):
            channel.finish()

    def test_concrete_owner_denial_at_final_exit_blocks_success(self):
        from tests import test_openai_session_admission as sessions

        fixture = sessions.OrdinaryAdmissionTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        _, owner = fixture._concrete_owner(fixture._binding())
        exits = []

        def arrange(channel, _sender):
            claim = admission._mark_ordinary_watcher(channel, owner)
            leave = claim.leave

            def deny():
                self.foreign(channel.finish)
                exits.append((claim, channel, claim.phase, claim.active, claim.denied))
                return leave()

            return patch.object(claim, 'leave', new=deny)

        with self.assertRaises(LaunchRefusedError):
            fixture._run(owner, concrete=True, alter=arrange)
        (claim, channel, phase, active, denied), = exits
        self.assertEqual((phase, active, denied), ('restored', True, True))
        self.assertFalse(claim.active)
        self.assertIsNone(claim.worker)
        with self.assertRaises(LaunchRefusedError):
            claim.take(channel, owner)
        self.assertEqual(fixture._run(owner, concrete=True, expected_reads=0), (1, None))

    def test_broken_working_claim_cancels_checkpoint_before_poll(self):
        for missing in (False, True):
            with self.subTest(missing=missing):
                channel = self.channel()
                claim = self.mark(channel)
                claim.enter(channel, self.owner, None)
                if missing:
                    del channel._claim
                else:
                    channel._claim = object()
                with patch.object(select, 'select') as poll, self.assertRaises(LaunchRefusedError) as caught:
                    channel.checkpoint()
                poll.assert_not_called()
                self.assertTrue(claim.cancelled.is_set())
                self.assertEqual(caught.exception.code, 'launch_owner_lost')
                self.assertTrue(claim.denied)
                claim.leave()

    def test_foreign_process_unwind_skips_creator_cleanup(self):
        for primary in (None, KeyboardInterrupt()):
            with self.subTest(interrupted=primary is not None):
                channel = self.channel()
                claim = self.mark(channel)
                lock = unittest.mock.MagicMock()

                def drift(*args, **kwargs):
                    claim._lock = lock
                    pid.return_value = claim.pid + 1
                    if primary is not None:
                        raise primary
                    return 1

                error = KeyboardInterrupt if primary is not None else LaunchRefusedError
                with (patch.object(os, 'getpid', return_value=claim.pid) as pid,
                      patch.object(admission, '_install_signal_handlers', return_value=[]),
                      patch.object(admission, '_run_admission_session', side_effect=drift),
                      patch.object(admission, '_restore_signal_handlers') as restore,
                      patch.object(channel, 'finish', wraps=channel.finish) as finish,
                      self.assertRaises(error) as caught):
                    self.session(channel)
                if primary is not None:
                    self.assertIs(caught.exception, primary)
                self.assertEqual((lock.mock_calls, restore.call_count, finish.call_count), ([], 0, 0))
                self.assertTrue(claim.active)
                self.assertFalse(claim.permit or claim.denied or claim.cleared)
                self.assertFalse(channel.cancelled.is_set() or channel._finished.is_set())

    def test_process_change_during_finish_skips_disarm_and_signals(self):
        channel = self.channel()
        claim = self.mark(channel)
        lock = unittest.mock.MagicMock()

        def drift():
            claim._lock = lock
            pid.return_value = claim.pid + 1
            install.call_args.args[1](signal.SIGINT, None)

        with (patch.object(os, 'getpid', return_value=claim.pid) as pid,
              patch.object(admission, '_install_signal_handlers', return_value=[]) as install,
              patch.object(admission, '_run_admission_session', return_value=1),
              patch.object(admission, '_restore_signal_handlers') as restore,
              patch.object(channel, 'finish', side_effect=drift),
              self.assertRaises(LaunchRefusedError)):
            self.session(channel)
        self.assertTrue(claim.permit)
        self.assertEqual(lock.mock_calls, [])
        restore.assert_not_called()
        self.assertFalse(channel.cancelled.is_set())

    def test_process_change_during_poll_does_not_cancel_inherited_event(self):
        channel = self.channel()
        claim = self.mark(channel)
        claim.enter(channel, self.owner, None)

        def drift(*args):
            pid.return_value = claim.pid + 1
            return [channel.reader], [], []

        with (patch.object(os, 'getpid', return_value=claim.pid) as pid,
              patch.object(select, 'select', side_effect=drift),
              patch.object(os, 'read') as read, self.assertRaises(LaunchRefusedError)):
            channel.read_frame(time.monotonic() + 1)
        read.assert_not_called()
        self.assertFalse(channel.cancelled.is_set())

    def _check_process_change(self, path, boundary, result):
        channel = self.channel()
        claim = self.mark(channel)
        claim.enter(channel, self.owner, None)
        outcome = admission._WatcherOutcome()
        terminal = unittest.mock.Mock()
        later = []
        reached = []
        inherited_lock = unittest.mock.MagicMock()

        def step(name, default):
            if reached:
                later.append(name)
                return default
            if name != boundary:
                return default
            reached.append(name)
            claim._lock = inherited_lock
            pid.return_value = claim.pid + 1
            return result

        def observe(name, default):
            return lambda *args: step(name, default)

        terminal.attended.side_effect = observe('attended', True)
        with (contextlib.ExitStack() as stack,
              patch.object(os, 'getpid', return_value=claim.pid) as pid,
              patch.object(channel, '_owner_missing', new=observe('owner', False)),
              patch.object(select, 'select', new=observe('poll', ([channel.reader], [], []))),
              patch.object(os, 'read', new=observe('read', b'{}\n'))):
            for label, event in (('cancel', claim.cancelled), ('finish', claim.finished),
                                 ('completed', outcome.completed), ('failed', outcome.failed)):
                stack.enter_context(patch.object(event, 'is_set', new=observe(label + '.is_set', False)))
                stack.enter_context(patch.object(event, 'set', new=observe(label + '.set', None)))
            if path == 'worker':
                channel._watch_marked(outcome, claim.finished, claim.cancelled)
            else:
                refusal = None
                try:
                    if path == 'frame':
                        channel.read_frame(time.monotonic() + 1)
                    else:
                        admission._require_ordinary_window(channel, terminal, time.monotonic() + 1)
                except LaunchRefusedError as error:
                    refusal = error.code
        self.assertEqual(reached, [boundary])
        self.assertEqual(later, [])
        self.assertEqual(inherited_lock.mock_calls, [])
        terminal.attended.assert_not_called()
        if path != 'worker':
            self.assertEqual(refusal, 'launch_watcher_unsettled')

    def test_process_change_after_owner_and_poll_returns(self):
        for path in ('checkpoint', 'frame', 'worker'):
            for boundary, result in (('owner', False), ('owner', True),
                                     ('poll', ([], [], [])), ('poll', ([1], [], []))):
                with self.subTest(path=path, boundary=boundary, result=result):
                    self._check_process_change(path, boundary, result)

    def test_process_change_after_frame_read(self):
        for chunk in (b'', b'{', b'{}\n'):
            with self.subTest(chunk=chunk):
                self._check_process_change('frame', 'read', chunk)

    def test_foreign_process_cannot_report_frame_error_to_terminal(self):
        for error in (OSError(), LaunchRefusedError('test', 'test')):
            channel = self.channel()
            claim = self.mark(channel)

            def drift(*args):
                pid.return_value = claim.pid + 1
                raise error

            with (patch.object(os, 'getpid', return_value=claim.pid) as pid,
                  patch.object(admission, '_install_signal_handlers', return_value=[]),
                  patch.object(admission, '_restore_signal_handlers') as restore,
                  patch.object(os, 'read', side_effect=drift),
                  patch.object(self.terminal, 'error') as report,
                  self.assertRaises(LaunchRefusedError)):
                self.session(channel)
            report.assert_not_called()
            restore.assert_not_called()
            self.assertFalse(claim.cancelled.is_set() or claim.finished.is_set())

    def test_foreign_worker_does_not_publish_on_poll_exception(self):
        channel = self.channel()
        claim = self.mark(channel)
        outcome = admission._WatcherOutcome()

        def drift(*args):
            pid.return_value = claim.pid + 1
            raise KeyboardInterrupt()

        with (patch.object(os, 'getpid', return_value=claim.pid) as pid,
              patch.object(select, 'select', side_effect=drift),
              patch.object(admission._WatcherOutcome, 'record_failure') as record):
            channel._watch_marked(outcome, claim.finished, claim.cancelled)
        record.assert_not_called()
        self.assertFalse(outcome.completed.is_set() or claim.cancelled.is_set())

    def test_process_change_during_take_cannot_lock_or_spend(self):
        channel = self.channel()
        claim = self.mark(channel)
        self.assertEqual(self.session(channel), 0)
        lock = unittest.mock.MagicMock()

        def drift():
            claim._lock = lock
            pid.return_value = claim.pid + 1
            return False

        with (patch.object(os, 'getpid', return_value=claim.pid) as pid,
              patch.object(channel.cancelled, 'is_set', side_effect=drift),
              self.assertRaises(LaunchRefusedError)):
            claim.take(channel, self.owner)
        self.assertEqual(lock.mock_calls, [])
        self.assertTrue(claim.taken)
        self.assertEqual(claim.phase, 'restored')

    def test_interrupted_unmarked_publication_disposes_original_slot(self):
        channel = self.channel()
        worker = _WatcherStandIn()
        outcome = admission._WatcherOutcome(watcher=worker)
        outcome.record_failure(KeyboardInterrupt())
        channel._watcher = channel._retained_watcher = worker
        channel._watcher_outcome = outcome
        with self.assertRaises(LaunchRefusedError):
            channel.finish()
        self.assertIs(outcome._control_closed, True)
        self.assertIsNone(outcome.interruption)
        self.assertEqual(worker.joins, [1.0])

    def test_quarantined_worker_exits_on_cancellation_without_join(self):
        for binding in ('intact', 'missing', 'substitute'):
            with self.subTest(binding=binding):
                self._check_premature_finish(binding)

    def _check_premature_finish(self, binding):
        channel = self.channel()
        claim = self.mark(channel)
        observed, release = threading.Event(), threading.Event()
        polls = []
        original = select.select

        def poll(*args):
            if threading.current_thread() is threading.main_thread():
                return original(*args)
            if polls:
                raise RuntimeError("worker polled again")
            polls.append(True)
            observed.set()
            release.wait(1)
            return [], [], []

        evidence = []

        def early(*args):
            worker, outcome = claim.worker, claim.outcome
            ready = observed.wait(2)
            if binding == 'missing':
                del channel._claim
            elif binding == 'substitute':
                channel._claim = object()
            with patch.object(worker, 'join') as join:
                try:
                    channel.finish()
                except LaunchRefusedError:
                    evidence.append((ready, join.call_count, channel.cancelled.is_set(),
                                     channel._finished.is_set(), outcome._control_closed,
                                     channel._watcher_unsettled))
            release.set()
            completed = outcome.completed.wait(2)
            end = time.monotonic() + 1
            while worker.is_alive() and time.monotonic() < end:
                time.sleep(.001)
            evidence.append((completed, worker.is_alive(), outcome.failed.is_set()))
            if worker.is_alive():
                channel._finished.set()
            return 0

        with patch.object(admission.select, 'select', side_effect=poll), self.assertRaises(LaunchRefusedError):
            self.session(channel, early)
        self.assertEqual(evidence, [(True, 0, True, False, True, True), (True, False, False)])
        self.assertEqual(polls, [True])
        self.assertTrue(channel._watcher_unsettled)
        with self.assertRaises(LaunchRefusedError):
            claim.take(channel, self.owner)

    def test_retained_signal_cancel_and_normal_join(self):
        channel = self.channel()
        claim = self.mark(channel)

        def interrupt(*args):
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            claim.outcome.completed.wait(2)
            with contextlib.suppress(LaunchRefusedError):
                channel.checkpoint()
            return 1

        self.assertEqual(self.session(channel, interrupt), 1)
        self.assertIs(claim.take(channel, self.owner).cancelled, True)

    def test_readable_pipe_and_fault_use_original_event(self):
        for fault in (False, True):
            channel = self.channel()
            claim = self.mark(channel)
            original = channel.cancelled
            decoy = threading.Event()
            outcome = admission._WatcherOutcome()

            def switch(*args):
                channel.cancelled = decoy
                if fault:
                    raise ValueError('poll')
                return [channel.reader], [], []

            with patch.object(admission.select, 'select', side_effect=switch):
                channel._watch_marked(outcome, claim.finished, original)
            self.assertTrue(original.is_set())
            self.assertFalse(decoy.is_set())
            self.assertIs(outcome.failed.is_set(), fault)
            self.assertIs(outcome.completed.is_set(), not fault)

    def test_frame_rejects_before_io(self):
        for scenario in ("cold", "thread", "pid", "ack", "start", "used"):
            with self.subTest(scenario=scenario):
                channel = self.channel()
                claim = self.mark(channel)
                with (patch.object(admission.os, 'read') as read,
                      patch.object(admission.os, 'write') as write,
                      patch.object(admission.select, 'select') as poll):
                    def read_call():
                        channel.read_frame(time.monotonic() + 1)
                    if scenario == "thread":
                        self.foreign(read_call)
                    elif scenario == "pid":
                        with patch.object(admission.os, 'getpid', return_value=-1):
                            with self.assertRaises(LaunchRefusedError):
                                read_call()
                        self.assertFalse(claim.denied)
                    else:
                        action = {"ack": lambda: channel.acknowledge(b'x'), "start": channel.watch_owner,
                                  "used": lambda: self.mark(channel)}.get(scenario, read_call)
                        with self.assertRaises(LaunchRefusedError):
                            action()
                    read.assert_not_called()
                    write.assert_not_called()
                    poll.assert_not_called()

    def test_swapped_cancel_during_poll_never_reads(self):
        channel = self.channel()
        claim = self.mark(channel)
        original = channel.cancelled
        decoy = threading.Event()

        def poll(*args):
            channel.cancelled = decoy
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
            return [channel.reader], [], []

        with (patch.object(admission.select, 'select', side_effect=poll),
              patch.object(admission.os, 'read') as read,
              self.assertRaises(LaunchRefusedError)):
            self.session(channel)
        read.assert_not_called()
        self.assertTrue(original.is_set())
        self.assertFalse(decoy.is_set())
        self.assertTrue(claim.denied)

    def test_prestart_interruption_and_attempted_start(self):
        for attempted in (False, True):
            with self.subTest(attempted=attempted):
                channel = self.channel()
                claim = self.mark(channel)
                primary = KeyboardInterrupt()
                captured = []

                def stop():
                    captured.append(claim.outcome)
                    raise primary

                location = (threading.Thread, 'start') if attempted else (claim, '_start_worker')
                with (patch.object(*location, side_effect=stop),
                      patch.object(threading.Thread, 'join', side_effect=RuntimeError('not started')) as join,
                      self.assertRaises(KeyboardInterrupt) as caught):
                    self.session(channel)
                self.assertIs(caught.exception, primary)
                self.assertEqual(join.call_count, int(attempted))
                self.assertTrue(channel.cancelled.is_set())
                self.assertTrue(channel._watcher_unsettled)
                self.assertTrue(captured[0]._control_closed)

    def test_cold_failure_and_missing_watch_zero(self):
        refs = []
        for status in (0, False, True, None, 1, -1):
            channel = self.channel()
            claim = self.mark(channel)
            refs.append(weakref.ref(channel))
            with patch.object(admission, '_run_admission_session', return_value=status):
                if type(status) is int and status != 0:
                    self.assertEqual(self.session(channel), status)
                    self.assertTrue(claim.cleared)
                    self.assertIsNone(channel.finish())
                else:
                    with self.assertRaises(LaunchRefusedError):
                        self.session(channel)
                    self.assertFalse(claim.cleared)
                    with self.assertRaises(LaunchRefusedError):
                        channel.finish()
            self.foreign(channel.finish)
            channel.cancelled = threading.Event()
            with self.assertRaises(LaunchRefusedError):
                channel.finish()
            with self.assertRaises(LaunchRefusedError):
                claim.take(channel, self.owner)
            del channel
        gc.collect()
        self.assertTrue(all(ref() is None for ref in refs))

    def test_invalid_intent_or_frame_never_starts(self):
        for target in ('_validate_intent', 'decode_json'):
            channel = self.channel()
            claim = self.mark(channel)
            with patch.object(admission, target, side_effect=ValueError()), patch.object(channel, 'watch_owner') as start:
                self.assertEqual(admission.run_admission_session(
                    channel, self.terminal, ordinary_owner=self.owner), 1)
            start.assert_not_called()
            self.assertTrue(claim.denied)
            self.assertIsNone(channel.finish())

    def test_wrong_or_lost_take_burns(self):
        for failure in ('owner', 'early', 'liveness', 'denied', 'closed', 'finished'):
            with self.subTest(failure=failure):
                channel = self.channel()
                claim = self.mark(channel)
                if failure != 'early':
                    self.session(channel)
                if failure == 'closed':
                    claim.outcome._control_closed = False
                if failure == 'finished':
                    channel._finished.clear()
                if failure == 'denied':
                    self.foreign(lambda: claim.take(channel, self.owner))
                if failure == 'liveness':
                    with (patch.object(claim.worker, 'is_alive', side_effect=KeyboardInterrupt()),
                          self.assertRaises(KeyboardInterrupt)):
                        claim.take(channel, self.owner)
                else:
                    with self.assertRaises(LaunchRefusedError):
                        claim.take(channel, object() if failure == 'owner' else self.owner)
                with self.assertRaises(LaunchRefusedError):
                    claim.take(channel, self.owner)

    def test_original_control_wins_cleanup_and_restore(self):
        channel = self.channel()
        claim = self.mark(channel)
        primary = KeyboardInterrupt()
        restore = admission._restore_signal_handlers

        def fail_restore(replaced):
            restore(replaced)
            raise SystemExit()

        def unwind(*args):
            raise primary

        with (patch.object(channel, 'finish', side_effect=RuntimeError('finish')),
              patch.object(admission, '_restore_signal_handlers', side_effect=fail_restore),
              self.assertRaises(KeyboardInterrupt) as caught):
            self.session(channel, unwind)
        self.assertIs(caught.exception, primary)
        self.assertEqual(primary.__notes__, ['Managed launch watcher settlement failed.',
                                            'Managed launch signal handler restoration failed.'])
        self.assertTrue(channel.cancelled.is_set())
        self.assertTrue(claim.denied)
        self.assertTrue(channel._watcher_outcome._control_closed)
        self.assertTrue(channel._watcher_outcome.completed.wait(1))


    def test_incomplete_publication_joins_only_known_prefix(self):
        for prefix in ('empty', 'worker', 'both', 'all', 'wrong', 'outcome-only', 'lost'):
            with self.subTest(prefix=prefix):
                channel = self.channel()
                claim = self.mark(channel)
                original, other = _WatcherStandIn(), _WatcherStandIn()
                primary = KeyboardInterrupt()
                slots = []

                def interrupt():
                    slots.append(claim.outcome)
                    if prefix in ('worker', 'both', 'all'):
                        channel._retained_watcher = original
                    if prefix in ('both', 'all', 'outcome-only'):
                        channel._retained_outcome = claim.outcome
                    if prefix == 'all':
                        channel._watcher_start_succeeded = True
                    if prefix == 'wrong':
                        channel._retained_watcher = other
                    if prefix == 'lost':
                        channel._watcher = other
                    raise primary

                original.start = interrupt
                with (patch.object(threading, 'Thread', return_value=original),
                      self.assertRaises(KeyboardInterrupt) as caught):
                    self.session(channel)
                self.assertIs(caught.exception, primary)
                eligible = prefix in ('empty', 'worker', 'both', 'all')
                self.assertEqual(original.joins, [1.0] if eligible else [])
                self.assertEqual(other.joins, [])
                self.assertTrue(slots[0]._control_closed)
                self.assertTrue(channel._watcher_unsettled)
                self.assertTrue(channel.cancelled.is_set())
                with self.assertRaises(LaunchRefusedError):
                    channel.finish()
                self.assertEqual(original.joins, [1.0] if eligible else [])

    def test_constructor_interruption_and_return_with_changed_worker(self):
        for failure in ('construction', 'cancelled', 'active'):
            channel = self.channel()
            claim = self.mark(channel)
            worker, substitute = _WatcherStandIn(), _WatcherStandIn()

            def construct(**kwargs):
                if failure == 'construction':
                    raise KeyboardInterrupt()
                if failure == 'cancelled':
                    channel.cancelled.set()
                worker.start = lambda: setattr(channel, '_watcher', substitute)
                return worker

            error = KeyboardInterrupt if failure == 'construction' else LaunchRefusedError
            with patch.object(threading, 'Thread', side_effect=construct), self.assertRaises(error):
                self.session(channel)
            self.assertEqual(worker.joins + substitute.joins, [])
            self.assertTrue(channel.cancelled.is_set())
            self.assertTrue(claim.denied)

    def test_foreign_and_failed_entry_burn(self):
        for failure in ('owner', 'prepare', 'foreign', 'marker', 'cancel', 'slots'):
            with self.subTest(failure=failure):
                channel = self.channel()
                claim = self.mark(channel)
                with patch.object(admission, '_install_signal_handlers', return_value=[]) as install:
                    if failure == 'marker':
                        del channel._claim
                    if failure == 'cancel':
                        channel.cancelled.set()
                    if failure == 'slots':
                        channel._retained_outcome = object()
                    if failure == 'foreign':
                        self.foreign(lambda: self.session(channel))
                    else:
                        with self.assertRaises(LaunchRefusedError):
                            admission.run_admission_session(
                                channel, self.terminal, ordinary_owner=None if failure == 'owner' else self.owner,
                                prepare_route=object() if failure == 'prepare' else None)
                    channel._claim = claim
                    channel._retained_outcome = None
                    channel.cancelled.clear()
                    with self.assertRaises(LaunchRefusedError):
                        self.session(channel)
                    install.assert_not_called()

    def test_pristine_and_prior_channel_use(self):
        for action in ('finish', 'checkpoint', 'acknowledge'):
            channel = self.channel()
            if action == 'finish':
                channel.finish()
            else:
                with self.assertRaises(LaunchRefusedError):
                    channel.checkpoint() if action == 'checkpoint' else channel.acknowledge(b'x')
                channel.cancelled.clear()
            with self.assertRaises(LaunchRefusedError):
                self.mark(channel)
        channel = self.channel()
        claim = self.mark(channel)
        self.assertIsNone(channel.finish())
        self.assertTrue(claim.cleared)
        self.assertIsNone(channel.finish())
        with self.assertRaises(LaunchRefusedError):
            claim.take(channel, self.owner)
        with self.assertRaises(LaunchRefusedError):
            channel.checkpoint()

    def test_cold_checkpoint_and_early_finish(self):
        channel = self.channel()
        claim = self.mark(channel)
        with self.assertRaises(LaunchRefusedError):
            channel.checkpoint()
        self.assertTrue(channel.cancelled.is_set())
        self.assertTrue(claim.denied)
        channel = self.channel()
        self.mark(channel)
        with patch.object(admission, '_run_admission_session', side_effect=lambda *a, **kw: channel.finish()):
            self.assertNotEqual(self.session(channel), 0)

    def test_session_lost_finish_and_incomplete_restoration(self):
        for fault in ('forged', 'lost', 'torn', 'after-clear', 'after-join', 'restore', 'bad-status'):
            with self.subTest(fault=fault):
                channel = self.channel()
                claim = self.mark(channel)
                finish = channel.finish
                restore = admission._restore_signal_handlers
                settle = channel._settle_watcher
                held = []

                def cleanup():
                    held.append(claim.outcome)
                    if fault == 'forged':
                        return
                    finish()
                    if fault == 'torn':
                        channel._retained_watcher = claim.worker
                    if fault == 'after-clear':
                        claim.finished.clear()
                    if fault == 'lost':
                        raise OSError('lost return')

                def join(*args):
                    settle(*args)
                    if fault == 'after-join':
                        claim.finished.clear()

                def unwind(replaced):
                    restore(replaced)
                    if fault == 'restore':
                        replaced.append(object())

                error = OSError if fault == 'lost' else LaunchRefusedError
                with (patch.object(channel, 'finish', side_effect=cleanup),
                      patch.object(channel, '_settle_watcher', side_effect=join),
                      patch.object(admission, '_restore_signal_handlers', side_effect=unwind),
                      self.assertRaises(error)):
                    self.session(channel, lambda *args: None if fault == 'bad-status' else 0)
                self.assertTrue(held[0].completed.wait(1))
                self.assertTrue(held[0]._control_closed)
                self.assertTrue(claim.denied)
                with self.assertRaises(LaunchRefusedError):
                    claim.take(channel, self.owner)

    def test_denial_during_take_and_lost_result(self):
        for failure in ('sample', 'late', 'spend', 'lost'):
            channel = self.channel()
            claim = self.mark(channel)
            self.assertEqual(self.session(channel), 0)

            def sample():
                if failure == 'late':
                    self.foreign(channel.finish)
                return 1 if failure == 'sample' else False

            expected = KeyboardInterrupt if failure in ('lost', 'spend') else LaunchRefusedError
            with contextlib.ExitStack() as stack:
                if failure == 'lost':
                    stack.enter_context(patch.object(admission, '_WatcherSettlement', side_effect=KeyboardInterrupt()))
                if failure == 'spend':
                    stack.enter_context(patch.object(claim, '_spend', side_effect=KeyboardInterrupt()))
                stack.enter_context(patch.object(channel.cancelled, 'is_set', side_effect=sample))
                with self.assertRaises(expected):
                    claim.take(channel, self.owner)
            with self.assertRaises(LaunchRefusedError):
                claim.take(channel, self.owner)
            self.assertIsNone(claim.worker)

    def test_recursive_and_late_frame_are_not_read(self):
        for stage in ('read', 'decoded', 'started'):
            channel = self.channel()
            claim = self.mark(channel)
            real = os.read
            attempts = []

            def retry():
                attempts.append(stage)
                channel.read_frame(time.monotonic() + 1)

            def read(*args):
                if stage == 'read':
                    retry()
                return real(*args)

            def validate(value):
                if stage == 'decoded':
                    retry()
                return value

            with (patch.object(admission.os, 'read', side_effect=read) as reader,
                  patch.object(admission, '_validate_intent', side_effect=validate),
                  patch.object(admission, '_run_ordinary_admission', side_effect=lambda *args: retry())):
                if stage == 'started':
                    with self.assertRaises(LaunchRefusedError):
                        admission.run_admission_session(channel, self.terminal, ordinary_owner=self.owner)
                else:
                    self.assertNotEqual(admission.run_admission_session(
                        channel, self.terminal, ordinary_owner=self.owner), 0)
            self.assertEqual(reader.call_count, 1)
            self.assertEqual(attempts, [stage])
            self.assertTrue(claim.denied)

    def test_cancel_at_poll_validation_and_empty_worker_construction(self):
        for stage in ('poll', 'validate', 'construct'):
            channel = self.channel()
            claim = self.mark(channel)

            def poll(*args):
                if stage == 'poll':
                    channel.cancelled.set()
                return [channel.reader], [], []

            def validate(value):
                if stage == 'validate':
                    channel.cancelled.set()
                return value

            with (contextlib.ExitStack() as stack,
                  patch.object(admission, '_validate_intent', side_effect=validate),
                  patch.object(threading, 'Thread', side_effect=KeyboardInterrupt()) as construct):
                if stage == 'poll':
                    stack.enter_context(patch.object(admission.select, 'select', side_effect=poll))
                if stage == 'construct':
                    stack.enter_context(patch.object(admission, '_WatcherOutcome', side_effect=KeyboardInterrupt()))
                if stage == 'poll':
                    self.assertNotEqual(admission.run_admission_session(
                        channel, self.terminal, ordinary_owner=self.owner), 0)
                else:
                    error = KeyboardInterrupt if stage == 'construct' else LaunchRefusedError
                    with self.assertRaises(error):
                        admission.run_admission_session(channel, self.terminal, ordinary_owner=self.owner)
                construct.assert_not_called()
                self.assertTrue(claim.denied)

    def test_discovery_uses_only_original_event(self):
        for swap in (False, True):
            channel = self.channel()
            original = channel.cancelled
            binding = types.SimpleNamespace(config=None, policy=None, placement=None, saved_row=None)

            def current(*args):
                if swap:
                    channel.cancelled = threading.Event()

            self.owner = types.SimpleNamespace(
                bind=lambda *args: binding, require_current=current,
                accept_discovery=lambda binding, result, deadline, check: check())
            claim = self.mark(channel)
            with (patch.object(admission, '_validate_intent', return_value={'cli_ui_mode': 'full', 'provider_filter': ''}),
                  patch.object(admission, '_require_ordinary_binding'),
                  patch.object(admission, 'OrdinaryDiscoveryReader'),
                  patch.object(admission.StreamTerminal, 'attended', return_value=True),
                  patch.object(admission, 'build_stock_discovery_config') as build):
                if swap:
                    with self.assertRaises(LaunchRefusedError):
                        admission.run_admission_session(channel, self.terminal, ordinary_owner=self.owner)
                    build.assert_not_called()
                    self.assertTrue(original.is_set())
                    self.assertFalse(channel.cancelled.is_set())
                else:
                    self.assertEqual(admission.run_admission_session(
                        channel, self.terminal, ordinary_owner=self.owner), 0)
                    self.assertIs(build.call_args.kwargs['cancelled'], original)
                    self.assertFalse(claim.take(channel, self.owner).cancelled)


    def test_checkpoint_before_and_after_poll(self):
        for scenario in ('cancel', 'finished', 'missing', 'swap', 'denied'):
            with self.subTest(scenario=scenario):
                channel = self.channel()
                original = channel.cancelled
                claim = self.mark(channel)
                claim.enter(channel, self.owner, None)
                if scenario == 'finished':
                    channel._finished.set()
                if scenario == 'cancel':
                    original.set()

                def poll(*args):
                    if scenario == 'swap':
                        channel.cancelled = threading.Event()
                    else:
                        self.foreign(channel.finish)
                    return [], [], []

                with (patch.object(channel, '_owner_missing', return_value=scenario == 'missing'),
                      patch.object(select, 'select', side_effect=poll) as select_call,
                      self.assertRaises(LaunchRefusedError)):
                    channel.checkpoint()
                self.assertEqual(select_call.call_count, int(scenario in ('swap', 'denied')))
                self.assertEqual(claim.denied, scenario in ('finished', 'swap', 'denied'))
                self.assertTrue(original.is_set())
                if scenario == 'swap':
                    self.assertFalse(channel.cancelled.is_set())
                claim.leave()
                with self.assertRaises(LaunchRefusedError):
                    channel.finish()

    def test_nested_session_does_not_arm_cleanup_or_consume_another_frame(self):
        channel = self.channel()
        claim = self.mark(channel)
        refusals = []

        def nested(*args):
            with (patch.object(admission, '_install_signal_handlers') as signals,
                  patch.object(channel, 'read_frame') as frame,
                  patch.object(channel, 'finish') as cleanup):
                try:
                    admission.run_admission_session(channel, self.terminal, ordinary_owner=self.owner)
                except LaunchRefusedError:
                    refusals.append((signals.call_count, frame.call_count, cleanup.call_count))
            return 0

        with self.assertRaises(LaunchRefusedError):
            self.session(channel, nested)
        self.assertEqual(refusals, [(0, 0, 0)])
        self.assertTrue(claim.denied)

    def test_original_worker_once_and_release_references(self):
        class Holder:
            pass

        self.owner = Holder()
        channel = self.channel()
        claim = self.mark(channel)
        refs = [weakref.ref(self.owner), weakref.ref(channel), weakref.ref(channel.cancelled)]
        joins = []
        original = threading.Thread.join

        def join(worker, timeout=None):
            joins.append((worker is claim.worker, timeout))
            return original(worker, timeout)

        with patch.object(threading.Thread, 'join', new=join):
            self.assertEqual(self.session(channel), 0)
            # Coverage may retain its traced Thread. Check the claim's own
            # strong references directly, independently of the tracer.
            worker = claim.worker
            claim.take(channel, self.owner)
            self.assertIsNone(claim.worker)
            self.assertFalse(any(value is worker for value in vars(claim).values()))
            channel.finish()
        self.assertEqual(joins, [(True, 1.0)])
        with self.assertRaises(LaunchRefusedError):
            self.mark(channel)
        os.fstat(channel.reader)
        self.owner = None
        del channel
        gc.collect()
        self.assertTrue(all(ref() is None for ref in refs))

    def test_owner_loss_cancels_original_only(self):
        channel = self.channel()
        claim = self.mark(channel)
        original = claim.cancelled
        outcome = admission._WatcherOutcome()

        def missing():
            channel.cancelled = threading.Event()
            return True

        with patch.object(channel, '_owner_missing', side_effect=missing), patch.object(select, 'select') as poll:
            channel._watch_marked(outcome, claim.finished, original)
            poll.assert_not_called()
        self.assertTrue(original.is_set())
        self.assertFalse(channel.cancelled.is_set())
        self.assertTrue(outcome.completed.is_set())

    def test_physical_start_then_interruption_still_joins_once(self):
        channel = self.channel()
        claim = self.mark(channel)
        primary = KeyboardInterrupt()
        launch = threading.Thread.start
        held = []

        def interrupt(worker):
            launch(worker)
            held.append((worker, claim.outcome))
            raise primary

        with patch.object(threading.Thread, 'start', new=interrupt), self.assertRaises(KeyboardInterrupt) as caught:
            self.session(channel)
        self.assertIs(caught.exception, primary)
        worker, outcome = held[0]
        self.assertFalse(worker.is_alive())
        self.assertTrue(outcome._control_closed)
        self.assertTrue(channel._watcher_unsettled)
        self.assertTrue(claim.denied)


    def test_restoration_error_and_late_worker_failure_deny_evidence(self):
        for failure in ('restoration', 'late', 'install'):
            channel = self.channel()
            claim = self.mark(channel)
            restore = admission._restore_signal_handlers
            primary = KeyboardInterrupt()

            def fail(replaced):
                restore(replaced)
                raise primary

            if failure == 'late':
                self.assertEqual(self.session(channel), 0)
                slot = claim.outcome
                slot.record_failure(primary)
                self.assertIsNone(slot.interruption)
            else:
                target = '_install_signal_handlers' if failure == 'install' else '_restore_signal_handlers'
                with (patch.object(admission, target, side_effect=primary if failure == 'install' else fail),
                      self.assertRaises(KeyboardInterrupt) as caught):
                    self.session(channel)
                self.assertIs(caught.exception, primary)
            with self.assertRaises(LaunchRefusedError):
                claim.take(channel, self.owner)

    def test_in_run_substitutes_never_get_joined_or_cleared(self):
        for stage in ('active', 'retained', 'outcome', 'marker', 'finished'):
            with self.subTest(stage=stage):
                channel = self.channel()
                original = self.mark(channel)
                decoy = _WatcherStandIn()
                substitute = admission._WatcherOutcome(watcher=decoy)
                held = []

                def swap(*args):
                    held.append(original.outcome)
                    if stage == 'active':
                        channel._watcher = decoy
                        channel._watcher_outcome = substitute
                    elif stage == 'retained':
                        channel._retained_watcher = decoy
                    elif stage == 'outcome':
                        channel._retained_outcome = substitute
                    elif stage == 'marker':
                        channel._claim = object()
                    else:
                        channel._finished = threading.Event()
                    return 0

                with (patch.object(threading.Thread, 'join') as join,
                      self.assertRaises(LaunchRefusedError)):
                    self.session(channel, swap)
                join.assert_not_called()
                self.assertEqual(decoy.joins, [])
                self.assertFalse(substitute._control_closed)
                self.assertFalse(channel._finished.is_set())
                self.assertTrue(held[0]._control_closed)
                self.assertTrue(held[0].completed.wait(2))
                self.assertTrue(channel._watcher_unsettled)

    def test_expired_or_unreadable_frame_sets_original_cancellation(self):
        for reason in ('timeout', 'eof', 'finished', 'owner'):
            channel = self.channel()
            claim = self.mark(channel)
            cancelled = channel.cancelled

            def poll(*args):
                if reason == 'finished':
                    channel._finished = threading.Event()
                return [channel.reader], [], []

            with (patch.object(channel, '_owner_missing', return_value=reason == 'owner'),
                  patch.object(admission, 'ADMISSION_SECONDS', -1 if reason == 'timeout' else 5),
                  patch.object(select, 'select', side_effect=poll),
                  patch.object(os, 'read', return_value=b'') as read):
                if reason == 'finished':
                    with self.assertRaises(LaunchRefusedError):
                        self.session(channel)
                else:
                    self.assertNotEqual(self.session(channel), 0)
            self.assertEqual(read.call_count, int(reason == 'eof'))
            self.assertTrue(cancelled.is_set())
            self.assertTrue(claim.denied)


class SessionRelayHalfCloseIdempotencyTests(unittest.TestCase):
    def test_forward_other_rdhup_ignores_unrelated_events(self):
        called = []
        poll = unittest.mock.MagicMock()
        self.assertFalse(
            session_relay._forward_other_rdhup(
                [(5, select.POLLIN), (7, select.POLLIN)],
                7,
                poll,
                lambda: called.append(True),
            )
        )
        self.assertFalse(session_relay._forward_other_rdhup([(5, select.POLLIN)], None, poll, None))
        self.assertFalse(session_relay._forward_other_rdhup([(5, select.POLLIN)], 7, poll, None))
        self.assertEqual(called, [])
        poll.modify.assert_not_called()

    def test_worker_fin_shutdown_is_idempotent_across_spurious_recv_wouldblock(self):
        worker, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        broker, provider = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        for sock in (worker, client, broker, provider):
            self.addCleanup(sock.close)

        shutdown_calls = []
        recv_attempts = [0]

        class _ProxyBroker:
            def __init__(self, inner):
                self._inner = inner

            def fileno(self):
                return self._inner.fileno()

            def setblocking(self, flag):
                return self._inner.setblocking(flag)

            def send(self, data):
                return self._inner.send(data)

            def shutdown(self, how):
                shutdown_calls.append(how)
                return self._inner.shutdown(how)

            def recv(self, size):
                recv_attempts[0] += 1
                if recv_attempts[0] == 1:
                    raise BlockingIOError("spurious POLLIN wakeup")
                return self._inner.recv(size)

        proof = b'P' * session_relay.relay.PROOF_SIZE
        req = b'GET /models HTTP/1.1\r\nHost: localhost\r\n\r\n'
        client.sendall(req)
        client.shutdown(socket.SHUT_WR)

        def _drive_provider():
            # Drain framed request from relay, then wait for worker FIN (SHUT_WR), then respond.
            framed = bytearray()
            expected = len(session_relay.relay.PROOF_PREFIX) + len(proof) + session_relay.REQUEST_LENGTH.size + len(req)
            while len(framed) < expected:
                chunk = provider.recv(expected - len(framed))
                if not chunk:
                    break
                framed.extend(chunk)
            # First empty read confirms SHUT_WR from relay.
            eof_chunk = provider.recv(16)
            self.assertEqual(eof_chunk, b'')
            provider.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')
            provider.shutdown(socket.SHUT_WR)

        # Force _wait to observe POLLRDHUP on worker twice across the BlockingIOError retry
        # by invoking the real _signal_worker_fin callback a second time before delivering data.
        real_wait = session_relay._wait
        seen_cb = []

        def _wait_twice(peer, mask, lease, deadline, other=None, *, on_other_rdhup=None):
            if on_other_rdhup is not None:
                seen_cb.append(on_other_rdhup)
                if len(seen_cb) == 2:
                    on_other_rdhup()
            return real_wait(peer, mask, lease, deadline, other, on_other_rdhup=on_other_rdhup)

        class _FencedLease(ScriptedLease):
            @contextlib.contextmanager
            def fence(self):
                yield

        driver = threading.Thread(target=_drive_provider, daemon=True)
        driver.start()
        try:
            with patch.object(session_relay, '_wait', side_effect=_wait_twice):
                session_relay.forward_stream(
                    worker, _ProxyBroker(broker), _FencedLease('active'), proof, time.monotonic() + 5.0
                )
        finally:
            driver.join(timeout=5.0)
        self.assertEqual(shutdown_calls, [socket.SHUT_WR])
        self.assertEqual(client.recv(128), b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')


class NeedsVerifyClosedMessageTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile

        self._tmp = tempfile.TemporaryDirectory(dir=Path.home().resolve())
        self.state = Path(self._tmp.name)
        os.chmod(self.state, 0o700)
        self.spec = ProviderInstanceSpec(kind='openai', label='personal', enabled=True, auth_mode='subscription')

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _adapter(self, *, conn=None, error=None):
        backend = ScriptedBackend(connection=conn, error=error)
        backend._state = self.state
        return session_adapter.OpenAISessionAdapter(backend=backend)

    def test_profile_connection_reasons_map_to_closed_plain_english(self):
        from oc_openai import cli

        cases = (
            (Reason.SIGN_IN_EXPIRED, 'sign_in_expired', 'oc-sandbox openai connect personal', False),
            (Reason.ROUTE_SCOPE, 'route_scope', 'oc-sandbox openai connect personal', False),
            (Reason.PROFILE_BUSY, 'profile_busy', 'try again', True),
            (Reason.PROFILE_CONNECT_BUSY, 'profile_connect_busy', 'try again', True),
            (Reason.MANAGED_RETIREMENT, 'managed_retirement', 'try again', True),
            (Reason.CONNECTION_CHANGED, 'connection_changed', 'oc-sandbox openai verify', True),
            (Reason.QUALIFICATION, 'qualification', 'oc-sandbox openai verify', True),
            (Reason.BROWSER_REQUIRED, 'verification_required', 'oc-sandbox openai verify', True),
        )
        with patch.object(cli, 'pyjwt_crypto_missing', return_value=False):
            for reason, expected_code, expected_cmd, forbid_connect in cases:
                with self.subTest(reason=reason):
                    pf = self._adapter(error=RouteUnavailable(reason)).preflight_for_admission(self.spec)
                    self.assertIs(pf.readiness, ReadinessState.NEEDS_VERIFY)
                    self.assertIn(expected_code, pf.route_policy)
                    self.assertIn(expected_cmd, pf.route_policy)
                    self.assertNotIn('needs_verify', pf.route_policy)
                    if forbid_connect:
                        self.assertNotIn('openai connect', pf.route_policy)

    def test_pyjwt_required_and_missing_pyjwt_hint(self):
        from oc_openai import cli

        with self.assertRaises(ProviderIntegrityError) as caught:
            self._adapter(error=RouteUnavailable(Reason.PYJWT_REQUIRED)).preflight_for_admission(self.spec)
        self.assertEqual(caught.exception.code, 'pyjwt_required')
        self.assertIn(cli.PYJWT_INSTALL_CMD, str(caught.exception))

        adapter = self._adapter(error=RouteUnavailable(Reason.SIGN_IN_EXPIRED))
        with patch.object(cli, 'pyjwt_crypto_missing', return_value=True):
            pf_missing = adapter.preflight_for_admission(self.spec)
        self.assertIn('Your ChatGPT sign-in has expired. Sign in again: oc-sandbox openai connect personal',
                      pf_missing.route_policy)
        self.assertIn(cli.PYJWT_INSTALL_CMD, pf_missing.route_policy)
        with patch.object(cli, 'pyjwt_crypto_missing', return_value=False):
            pf_present = adapter.preflight_for_admission(self.spec)
        self.assertNotIn(cli.PYJWT_INSTALL_CMD, pf_present.route_policy)

    def test_missing_subject_and_hold_lock_busy_and_zero_leakage(self):
        from oc_openai import cli
        from oc_providers.ordinary_holds import OrdinaryHoldLockBusyError, OrdinaryHoldStore

        with patch.object(cli, 'pyjwt_crypto_missing', return_value=False):
            for code, expected_code, expected_cmd in (
                ('invalid_openai_identity', 'invalid_openai_identity', 'oc-sandbox openai connect personal'),
                ('connection_retired', 'connection_retired', 'oc-sandbox openai verify'),
                ('connection_storage_busy', 'connection_storage_busy', 'try again'),
                ('UPSTREAM_SECRET_TOKEN_LEAK', 'verification_required', 'oc-sandbox openai verify'),
            ):
                with self.subTest(code=code):
                    conn = types.SimpleNamespace(
                        account_subject=lambda b, c=code: (_ for _ in ()).throw(ConnectionError(c)),
                        models_with_metadata=lambda b: (('gpt-5',), {}),
                    )
                    pf = self._adapter(conn=conn).preflight_for_admission(self.spec)
                    self.assertIs(pf.readiness, ReadinessState.NEEDS_VERIFY)
                    self.assertIn(expected_code, pf.route_policy)
                    self.assertIn(expected_cmd, pf.route_policy)
                    self.assertNotIn('UPSTREAM_SECRET_TOKEN_LEAK', pf.route_policy)

        conn_bad = types.SimpleNamespace(
            account_subject=lambda b: (_ for _ in ()).throw(ConnectionError('invalid_connection_state')),
            models_with_metadata=lambda b: (('gpt-5',), {}),
        )
        with self.assertRaises(ProviderIntegrityError) as caught:
            self._adapter(conn=conn_bad).preflight_for_admission(self.spec)
        self.assertEqual(caught.exception.code, 'invalid_connection_state')

        conn_busy = types.SimpleNamespace(
            account_subject=lambda b: 'sub-123',
            models_with_metadata=lambda b: (('gpt-5',), {}),
        )
        with patch.object(OrdinaryHoldStore, 'inspect_account', side_effect=OrdinaryHoldLockBusyError('busy')):
            pf_busy = self._adapter(conn=conn_busy).preflight_for_admission(self.spec)
        self.assertIs(pf_busy.readiness, ReadinessState.NEEDS_VERIFY)
        self.assertIn('hold_lock_busy', pf_busy.route_policy)
        self.assertIn('try again', pf_busy.route_policy)
        self.assertNotIn('connect', pf_busy.route_policy)

    def test_model_discovery_distinguishes_network_expired_and_empty_catalog(self):
        from oc_openai import cli

        network_codes = (
            'provider_network_error', 'provider_tls_close_timeout', 'provider_send_uncertain',
            'openai_operation_timed_out', 'invalid_provider_http', 'openai_refresh_failed',
            'openai_refresh_deferred', 'chatgpt_unavailable', 'chatgpt_route_unavailable',
            'chatgpt_usage_limit',
        )
        expired_codes = (
            'openai_reconnect_required', 'openai_connection_required', 'chatgpt_auth_rejected',
            'chatgpt_plan_scope_missing', 'invalid_openai_token_response', 'openai_account_mismatch',
        )
        verify_codes = (
            'chatgpt_plan_ineligible', 'chatgpt_access_refused', 'chatgpt_request_unsupported',
            'chatgpt_usage_unavailable', 'provider_response_failed', 'invalid_openai_models',
            'invalid_provider_json', 'provider_response_too_large',
        )
        with patch.object(cli, 'pyjwt_crypto_missing', return_value=False), \
                patch.object(session_adapter.OpenAISessionAdapter, '_inspect_shared_exposure', return_value=None):
            for code in network_codes:
                with self.subTest(network=code):
                    conn = types.SimpleNamespace(
                        models_with_metadata=lambda b, c=code: (_ for _ in ()).throw(ConnectionError(c)),
                    )
                    pf = self._adapter(conn=conn).preflight_for_admission(self.spec)
                    self.assertIs(pf.readiness, ReadinessState.NEEDS_VERIFY)
                    self.assertIn(code, pf.route_policy)
                    if code == 'chatgpt_usage_limit':
                        self.assertIn('try again later', pf.route_policy)
                    else:
                        self.assertIn('try again', pf.route_policy)
                    self.assertNotIn('openai connect', pf.route_policy)
            for code in expired_codes:
                with self.subTest(expired=code):
                    conn = types.SimpleNamespace(
                        models_with_metadata=lambda b, c=code: (_ for _ in ()).throw(ConnectionError(c)),
                    )
                    pf = self._adapter(conn=conn).preflight_for_admission(self.spec)
                    self.assertIs(pf.readiness, ReadinessState.NEEDS_VERIFY)
                    self.assertIn(code, pf.route_policy)
                    self.assertIn('oc-sandbox openai connect personal', pf.route_policy)
            for code in verify_codes:
                with self.subTest(verify=code):
                    conn = types.SimpleNamespace(
                        models_with_metadata=lambda b, c=code: (_ for _ in ()).throw(ConnectionError(c)),
                    )
                    pf = self._adapter(conn=conn).preflight_for_admission(self.spec)
                    self.assertIs(pf.readiness, ReadinessState.NEEDS_VERIFY)
                    self.assertIn(code, pf.route_policy)
                    self.assertIn('oc-sandbox openai verify', pf.route_policy)
                    self.assertNotIn('openai connect', pf.route_policy)

            conn_empty = types.SimpleNamespace(models_with_metadata=lambda b: ((), {}))
            pf_empty = self._adapter(conn=conn_empty).preflight_for_admission(self.spec)
            self.assertIs(pf_empty.readiness, ReadinessState.NEEDS_VERIFY)
            self.assertIn('empty_model_catalog', pf_empty.route_policy)
            self.assertIn('oc-sandbox openai verify', pf_empty.route_policy)

    def test_preflight_unpublished_hold_corrupt_store_not_signed_in_and_label_sanitization(self):
        from oc_openai import cli
        from oc_providers.ordinary_holds import AccountHoldInspection, OrdinaryHoldError, OrdinaryHoldStore

        # 1. Unpublished NOT_SIGNED_IN -> DISCONNECTED with plain-English not_signed_in detail
        backend_not_signed = types.SimpleNamespace(
            _state=self.state,
            profile_connection=lambda _lbl: (_ for _ in ()).throw(
                cli.RouteUnavailable(cli.Reason.NOT_SIGNED_IN, label='personal')
            ),
        )
        with patch.object(cli, 'pyjwt_crypto_missing', return_value=False):
            pf_ns = session_adapter.OpenAISessionAdapter(backend=backend_not_signed).preflight_for_admission(self.spec)
        self.assertIs(pf_ns.readiness, ReadinessState.DISCONNECTED)
        self.assertIn('not_signed_in', pf_ns.route_policy)
        self.assertIn('oc-sandbox openai connect personal', pf_ns.route_policy)

        # 2. Unpublished ORDINARY_HOLD with resolve_saved_account_key -> exact HELD summary
        backend_held_real = types.SimpleNamespace(
            _state=self.state,
            profile_connection=lambda _lbl: (_ for _ in ()).throw(
                cli.RouteUnavailable(cli.Reason.ORDINARY_HOLD, label='personal', recoverable=True)
            ),
            resolve_saved_account_key=lambda _lbl: ('a' * 64, ('openai/personal',)),
        )
        with patch.object(
            OrdinaryHoldStore, 'inspect_account',
            return_value=AccountHoldInspection(
                held=True, reason='ambiguous_send_hold', digest='d1', recoverable=True, detail='ambiguous',
            ),
        ):
            pf_held = session_adapter.OpenAISessionAdapter(backend=backend_held_real).preflight_for_admission(self.spec)
        self.assertIs(pf_held.readiness, ReadinessState.HELD)
        self.assertEqual(pf_held.ordinary_hold.reason, 'ambiguous_send_hold')
        self.assertEqual(pf_held.ordinary_hold.recovery_command, 'oc-sandbox openai recover-hold personal')

        # 3. Unpublished ORDINARY_HOLD fallback (recoverable=True when resolve raises or absent) -> HELD
        backend_held_stub = types.SimpleNamespace(
            _state=self.state,
            profile_connection=lambda _lbl: (_ for _ in ()).throw(
                cli.RouteUnavailable(cli.Reason.ORDINARY_HOLD, label='personal', recoverable=True)
            ),
            resolve_saved_account_key=lambda _lbl: (_ for _ in ()).throw(OrdinaryHoldError('hold_store_untrusted', 'err')),
        )
        pf_held_fb = session_adapter.OpenAISessionAdapter(backend=backend_held_stub).preflight_for_admission(self.spec)
        self.assertIs(pf_held_fb.readiness, ReadinessState.HELD)
        self.assertEqual(pf_held_fb.ordinary_hold.recovery_command, 'oc-sandbox openai recover-hold personal')

        # 4. Unpublished ORDINARY_HOLD with recoverable=False & no inspectable hold -> ProviderIntegrityError
        backend_corrupt = types.SimpleNamespace(
            _state=self.state,
            profile_connection=lambda _lbl: (_ for _ in ()).throw(
                cli.RouteUnavailable(cli.Reason.ORDINARY_HOLD, label='personal', recoverable=False)
            ),
        )
        with self.assertRaises(ProviderIntegrityError) as caught:
            session_adapter.OpenAISessionAdapter(backend=backend_corrupt).preflight_for_admission(self.spec)
        self.assertEqual(caught.exception.code, 'ordinary_hold_untrusted')

        # 5. Unpublished ORDINARY_HOLD where inspect returns not held (race) -> fallback HELD
        backend_race = types.SimpleNamespace(
            _state=self.state,
            profile_connection=lambda _lbl: (_ for _ in ()).throw(
                cli.RouteUnavailable(cli.Reason.ORDINARY_HOLD, label='personal', recoverable=True)
            ),
            resolve_saved_account_key=lambda _lbl: ('b' * 64, ('openai/personal',)),
        )
        with patch.object(OrdinaryHoldStore, 'inspect_account', return_value=AccountHoldInspection(held=False)):
            pf_race = session_adapter.OpenAISessionAdapter(backend=backend_race).preflight_for_admission(self.spec)
        self.assertIs(pf_race.readiness, ReadinessState.HELD)

        # 6. Invalid label sanitized to <label> in _needs_verify_detail
        with patch.object(cli, 'pyjwt_crypto_missing', return_value=False):
            sanitized = session_adapter._needs_verify_detail('sign_in_expired', 'bad;rm -rf /')
        self.assertIn('oc-sandbox openai connect <label>', sanitized)
        self.assertNotIn('rm -rf', sanitized)


if __name__ == '__main__':
    unittest.main()
