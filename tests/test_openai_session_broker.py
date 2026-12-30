"""End-to-end socketpair relay + SessionBroker + oc-sandbox launcher flag tests."""

import contextlib
import fcntl
import hashlib
from io import BytesIO
import json
import os
import shlex
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import DEFAULT, Mock, patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fixtures.seccomp_profile import hardening_spec, launcher_uses_only_home  # noqa: E402

from oc_openai import responses, session_broker
from oc_openai.connection import Connection, ConnectionError
from oc_openai.exposure import ExposureError
from oc_openai.managed import relay as relay_mod
from oc_openai.session_broker import (
    SessionBroker,
    SessionPolicy,
    USAGE_LOG_NAME,
    generate_opencode_config,
)
from oc_openai.session_protocol import MAX_SCAN_NODES, StreamAborted
from oc_openai.session_relay import forward_stream

from oc_providers.launch_limits import LaunchBudgetCoordinator as _L1BudgetCoordinator
from oc_providers.ordinary_holds import OrdinaryHoldStore as _L2HoldStore, derive_openai_account_key as _l2_account_key


def setUpModule():
    # Not at the top: other programs load this file where the shared fixtures are missing.
    from tests.fixtures.seccomp_profile import guard_real_accounts

    guard_real_accounts()


def _l1_test_budget(scoped_id: str = 'openai--test', display_name: str = 'openai/test'):
    return _L1BudgetCoordinator().budget_for(scoped_id, display_name)


def _l2_test_hold(state_dir: Path, sub: str = "openai-test-sub") -> dict[str, object]:
    return {
        "ordinary_hold_store": _L2HoldStore(state_dir, "openai"),
        "account_key": _l2_account_key(sub),
    }

SOURCE = Path(__file__).resolve().parents[1]


class _FakeConn:
    def __init__(self, events_fn):
        self._events_fn = events_fn
        self.active = True

    def require_active(self, binding):
        if not self.active:
            raise ConnectionError("connection_retired")

    @contextlib.contextmanager
    def interactive_responses(self, binding, body, before_send=None, *, authorization=None,
                              write_fence=None, **kwargs):
        self.require_active(binding)
        auth_ctx = authorization() if authorization is not None else contextlib.nullcontext()
        fence_ctx = write_fence() if write_fence is not None else contextlib.nullcontext()
        with auth_ctx, fence_ctx:
            if before_send is not None:
                before_send()
        yield self._events_fn(body)


def _make_lease(root: Path, incarnation="inc_" + "a" * 32, generation=1):
    grant = root / "grant"
    grant.mkdir(mode=0o700)
    (grant / "lock").touch(mode=0o600)
    (grant / "lifetime").touch(mode=0o600)
    fd = os.open(grant / "lifetime", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    active = relay_mod.grant_record(incarnation, generation, True)
    (grant / "state").write_bytes(active)
    (grant / "state").chmod(0o600)
    lease = relay_mod.Lease(grant, active, time.monotonic_ns() + 60 * 10**9)
    return lease, fd


def _send_via_relay(sock_path: Path, lease: relay_mod.Lease, proof: bytes, raw_req: bytes) -> bytes:
    w_client, w_relay = socket.socketpair()
    w_client.settimeout(4)
    w_relay.settimeout(4)

    def run_relay():
        try:
            with w_relay, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker:
                broker.settimeout(2)
                broker.connect(str(sock_path))
                forward_stream(w_relay, broker, lease, proof, time.monotonic() + 5)
        except Exception:
            pass

    t = threading.Thread(target=run_relay, daemon=True)
    t.start()
    try:
        w_client.sendall(raw_req)
        chunks = []
        while True:
            data = w_client.recv(8192)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        w_client.close()
        t.join(3)


def _wait_broker_idle(broker: SessionBroker, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        with broker._lock:
            threads = list(broker._clients.values())
        if not threads:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError("broker client handler threads did not exit in time")
        threads[0].join(timeout=remaining)


class BrokerRefusalTests(unittest.TestCase):
    """Exercise the broker with local in-memory state and application write sentinels."""

    def setUp(self):
        self.connect = self.enterContext(patch.object(responses, "_connect"))
        self._make_broker()

    def _make_broker(self):
        self.model = "gpt-6.2-sol"
        self.proof = b"p" * relay_mod.PROOF_SIZE
        self.token = "t" * 43
        self.status = Mock(return_value="active")
        lease = SimpleNamespace(
            status=self.status,
            active=lambda: self.status() == "active",
            fence=contextlib.nullcontext,
            deadline_ns=time.monotonic_ns() + 60 * 10**9,
        )
        self.peer = Mock()
        self.peer.gettimeout.return_value = 2
        self.sock = Mock()
        self.sock.send.side_effect = len
        self.connection = Connection(Path("unused"))
        self.connection._store = SimpleNamespace(
            locked=contextlib.nullcontext,
            read=lambda _directory, *, on_read=None: {},
        )
        self.connection._current = lambda _binding: lambda _record: None
        self.connection._require_dispatchable = Mock()
        self.connection.require_active = Mock()
        self.connection._refresh = Mock(return_value="inert")
        self.connection._models = Mock(return_value=(self.model,))
        self.connect.reset_mock()
        self.connect.return_value = contextlib.nullcontext(self.sock)
        self.notify = Mock()
        self.selected = Mock(return_value=True)
        self._hold_root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self._hold_root.chmod(0o700)
        hold_kwargs = _l2_test_hold(self._hold_root)
        self.broker = SessionBroker(
            socket_path=Path("unused"), relay_proof=self.proof, worker_token=self.token,
            lease=lease, connection=self.connection, binding=SimpleNamespace(generation=1),
            models=(self.model,), profile_label="inert",
            policy=SessionPolicy(
                is_selected=self.selected, on_revoke=self.notify,
                request_budget=_l1_test_budget(), **hold_kwargs,
            ),
        )
        live = hold_kwargs["ordinary_hold_store"].acquire_live_slot(hold_kwargs["account_key"], slot_live_id=self.broker._slot_live_id)
        self.broker._live_lock = live
        self.addCleanup(lambda: hold_kwargs["ordinary_hold_store"].release_live_slot_clean(live))
        self.broker._clients[self.peer] = threading.current_thread()
        self.broker._exposure_fence = lambda _peer: contextlib.nullcontext()
        self.broker._claim_proof_write = Mock()
        body = json.dumps({
            "model": self.model, "stream": True, "store": False,
            "input": [{"role": "user", "content": "synthetic"}],
        }).encode()
        self.request = (
            "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        self.broker._read_peer_request = Mock(return_value=self.request)

    def _framed_peer(self):
        del self.broker._read_peer_request
        frame = (
            relay_mod.PROOF_PREFIX + self.proof
            + session_broker.REQUEST_LENGTH.pack(len(self.request)) + self.request
        )
        self.peer.recv.side_effect = BytesIO(frame).read
        actions = Mock()
        actions.attach_mock(self.peer.sendall, "reply")
        actions.attach_mock(self.peer.shutdown, "shutdown")
        actions.attach_mock(self.peer.close, "close")
        return actions

    def _assert_original_peer_refusal(self, actions):
        self._assert_response(b"403 Forbidden", b"exposure_hold")
        self.assertEqual([action[0] for action in actions.mock_calls], ["reply", "shutdown", "close"])
        self.peer.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        self.notify.assert_called_once()
        self.broker._claim_proof_write.assert_not_called()
        self.sock.send.assert_not_called()
        self.sock.sendall.assert_not_called()

    def test_fenced_exposure_refusal_is_sent_before_original_peer_retirement(self):
        actions = self._framed_peer()
        self.broker._exposure_dir = Path("unused")
        del self.broker._exposure_fence
        self.broker._record_usage = Mock()

        with patch.object(session_broker, "ExposureLedger") as ledger:
            ledger.return_value.dispatch_fence.side_effect = ExposureError("exposure_hold_changed")
            self.broker._handle_peer(self.peer)

        self._assert_original_peer_refusal(actions)
        self.broker._record_usage.assert_called_once_with(
            model=self.model, outcome="exposure_hold_changed", usage=None, reasoning_left_out=0,
        )
        self.connect.assert_called_once()

    def test_already_latched_watcher_refuses_newly_registered_original_peer(self):
        actions = self._framed_peer()
        self.broker._exposure_mutated = Mock(return_value=True)
        latched = threading.Event()
        self.notify.side_effect = latched.set
        watcher = threading.Thread(target=self.broker._watch_revocation, daemon=True)
        self.addCleanup(watcher.join, 1)
        self.addCleanup(self.broker._stopped.set)
        self.broker._clients.pop(self.peer)
        watcher.start()
        self.assertTrue(latched.wait(3))
        self.broker._clients[self.peer] = threading.current_thread()
        read = self.peer.recv.side_effect

        def read_registered_peer(size):
            with self.broker._lock:
                registrations = [(event.is_set(), exposure) for event, exposure in self.broker._cancels.items()]
            self.assertEqual(registrations, [(True, True)])
            return read(size)

        self.peer.recv.side_effect = read_registered_peer
        self.broker._handle_peer(self.peer)

        self._assert_original_peer_refusal(actions)
        self.connect.assert_not_called()
        self.connection._refresh.assert_not_called()
        self.broker._exposure_mutated.assert_called_once()

    def _assert_response(self, status, code):
        self.peer.sendall.assert_called_once()
        reply = self.peer.sendall.call_args.args[0]
        self.assertIn(status, reply)
        self.assertIn(code, reply)

    def test_broker_event_cancellation_before_dispatch_has_an_exposure_reply(self):
        def check_model(*_args):
            self.broker._trigger_revocation(exposure=True)
            self.peer.shutdown.assert_not_called()
            return (self.model,)

        self.connection._models.side_effect = check_model
        self.broker._handle_peer(self.peer)

        self._assert_response(b"403 Forbidden", b"exposure_hold")
        self.peer.settimeout.assert_called_once_with(2)
        self.notify.assert_called_once()
        self.connect.assert_called_once()
        self.broker._claim_proof_write.assert_not_called()
        self.sock.send.assert_not_called()

    def test_interrupted_exposure_reply_records_the_classified_refusal(self):
        self.broker._record_usage = Mock()
        self.peer.sendall.side_effect = KeyboardInterrupt

        def check_model(*_args):
            self.broker._trigger_revocation(exposure=True)
            return (self.model,)

        self.connection._models.side_effect = check_model
        with self.assertRaises(KeyboardInterrupt):
            self.broker._handle_peer(self.peer)

        self.broker._record_usage.assert_called_once_with(
            model=self.model, outcome="exposure_hold_active", usage=None, reasoning_left_out=0,
        )
        self.peer.close.assert_called_once()
        self.sock.send.assert_not_called()

    def _watch_without_sleep(self):
        error = AssertionError("watcher must retire without another poll")
        with patch.object(self.broker._stopped, "wait", side_effect=error):
            self.broker._watch_revocation()

    def test_watch_checks_terminal_before_exposure_ledger(self):
        self.status.return_value = "terminal"
        self.broker._exposure_mutated = Mock(return_value=True)
        self._watch_without_sleep()

        self.broker._exposure_mutated.assert_not_called()
        self.peer.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        self.notify.assert_called_once()
        self.sock.send.assert_not_called()

    def test_watch_latches_exposure_and_observes_subsequent_retirement(self):
        for retired in ("connection", "profile", "lease"):
            with self.subTest(retired=retired):
                self._make_broker()
                self.broker._exposure_mutated = Mock(return_value=True)

                def retire(_timeout):
                    wait.assert_called_once()
                    self.peer.shutdown.assert_not_called()
                    if retired == "connection":
                        self.connection.require_active.side_effect = ConnectionError("connection_retired")
                    elif retired == "profile":
                        self.selected.return_value = False
                    else:
                        self.status.return_value = "terminal"

                with patch.object(self.broker._stopped, "wait", side_effect=retire) as wait:
                    self.broker._watch_revocation()

                wait.assert_called_once()
                self.broker._exposure_mutated.assert_called_once()
                self.peer.shutdown.assert_called_once_with(socket.SHUT_RDWR)
                self.notify.assert_called_once()
                self.sock.send.assert_not_called()

    def test_watch_does_not_redispatch_an_already_known_generic_retirement(self):
        self.broker._trigger_revocation()
        self.broker._exposure_mutated = Mock()
        self._watch_without_sleep()

        self.connection.require_active.assert_not_called()
        self.broker._exposure_mutated.assert_not_called()
        self.peer.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        self.notify.assert_called_once()

    def test_watcher_does_not_repeat_generic_revocation_published_during_binding_check(self):
        def retire(_binding):
            self.broker._trigger_revocation()
            raise ConnectionError("connection_retired")

        self.connection.require_active.side_effect = retire
        self.broker._exposure_mutated = Mock()
        self._watch_without_sleep()

        self.broker._exposure_mutated.assert_not_called()
        self.peer.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        self.notify.assert_called_once()

    def test_generic_reason_takes_precedence_in_both_observation_orders(self):
        for reasons in ((True, False), (False, True)):
            with self.subTest(exposure_order=reasons):
                self._make_broker()
                for exposure in reasons:
                    self.broker._trigger_revocation(exposure=exposure)
                self.broker._handle_peer(self.peer)

                self._assert_response(b"401 Unauthorized", b"session_revoked")
                self.notify.assert_called_once()
                self.sock.send.assert_not_called()

    def test_exposure_skips_an_excluded_peer_and_peers_before_enrollment(self):
        enrolled = Mock()
        waiting = Mock()
        excluded = self.peer
        peers = (excluded, enrolled, waiting)
        cancellations = [threading.Event() for _ in peers]
        with self.broker._lock:
            for peer, event in zip(peers, cancellations, strict=True):
                self.broker._clients[peer] = threading.current_thread()
                self.broker._register_peer_cancel(event)
        self.broker._enroll_possible_send(excluded, cancellations[0])
        self.broker._enroll_possible_send(enrolled, cancellations[1])

        self.broker._trigger_revocation(exposure=True, exclude_peer=excluded)

        excluded.shutdown.assert_not_called()
        waiting.shutdown.assert_not_called()
        enrolled.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        self.assertTrue(all(event.is_set() for event in cancellations))
        self.notify.assert_called_once()

    def test_preexisting_cancellation_refuses_enrollment(self):
        cancel = threading.Event()
        cancel.set()

        with self.assertRaisesRegex(ConnectionError, "^openai_operation_cancelled$"):
            self.broker._enroll_possible_send(self.peer, cancel)

        self.assertNotIn(self.peer, self.broker._possible_send_peers)
        self.peer.shutdown.assert_not_called()

    def test_cancellation_without_a_set_registered_event_keeps_normal_refusal(self):
        error_code = "openai_operation_cancelled"
        foreign_cancel = threading.Event()
        foreign_cancel.set()
        self.connection._models.side_effect = ConnectionError(error_code)

        self.assertEqual(self.broker._classify_peer_error(self.peer, foreign_cancel, error_code), error_code)
        self.broker._handle_peer(self.peer)

        self._assert_response(b"503", b"cancelled")
        self.connect.assert_not_called()
        self.sock.send.assert_not_called()

    def test_inactive_lease_refuses_request_before_provider_work(self):
        self.status.return_value = "pending"
        self.broker._handle_peer(self.peer)

        self._assert_response(b"401 Unauthorized", b"session_revoked")
        self.connection._refresh.assert_not_called()
        self.connect.assert_not_called()
        self.sock.send.assert_not_called()

    def _stop_or_revoke(self, reason):
        if reason == "stop":
            self.broker.close()
        else:
            self.broker._trigger_revocation(exposure=reason == "exposure")

    def _assert_write_refused(self, reason):
        if reason == "exposure":
            self._assert_response(b"403 Forbidden", b"exposure_hold")
        else:
            self._assert_response(b"401 Unauthorized", b"session_revoked")
        self.connect.assert_called_once()
        self.sock.send.assert_not_called()
        self.sock.sendall.assert_not_called()

    def test_refusal_inside_write_fence_leaves_proof_unspent(self):
        for reason in ("exposure", "generic", "stop"):
            with self.subTest(reason=reason):
                self._make_broker()

                @contextlib.contextmanager
                def exposure_fence(_peer):
                    self._stop_or_revoke(reason)
                    yield

                self.broker._exposure_fence = exposure_fence
                self.broker._handle_peer(self.peer)

                self._assert_write_refused(reason)
                self.broker._claim_proof_write.assert_not_called()

    def test_refusal_after_proof_preserves_claim_and_prevents_first_write(self):
        for reason in ("exposure", "generic", "stop"):
            with self.subTest(reason=reason):
                self._make_broker()
                self.broker._claim_proof_write.side_effect = lambda *_args: self._stop_or_revoke(reason)
                self.broker._handle_peer(self.peer)

                self._assert_write_refused(reason)
                self.broker._claim_proof_write.assert_called_once()

    def test_retirement_callback_can_remove_original_reply_path_without_a_send(self):
        retired = threading.Event()

        def retire():
            self.peer.sendall.side_effect = OSError("inert peer closed")
            retired.set()

        worker = threading.Thread(target=retire, daemon=True)
        self.notify.side_effect = worker.start

        def check_model(*_args):
            self.broker._trigger_revocation(exposure=True)
            self.assertTrue(retired.wait(1))
            return (self.model,)

        self.connection._models.side_effect = check_model
        self.broker._handle_peer(self.peer)

        worker.join(1)
        self.assertFalse(worker.is_alive())
        self.notify.assert_called_once()
        self.peer.sendall.assert_called_once()
        self.sock.send.assert_not_called()

    def test_lease_can_become_terminal_before_exposure_refusal(self):
        def check_model(*_args):
            self.broker._trigger_revocation(exposure=True)
            self.status.return_value = "terminal"
            return (self.model,)

        self.connection._models.side_effect = check_model
        self.broker._handle_peer(self.peer)

        self._assert_response(b"401 Unauthorized", b"session_revoked")
        self.notify.assert_called_once()
        self.sock.send.assert_not_called()

    def test_independent_errors_keep_their_existing_status_during_exposure(self):
        for error, status, code in (
            ("exposure_lock_busy", b"503", b"exposure_busy"),
            ("connection_retired", b"401", b"session_revoked"),
            ("openai_operation_timed_out", b"504", b"timeout"),
            ("proof_gate_spent", b"403", b"proof_gate_spent"),
            ("provider_network_error", b"502", b"provider_error"),
        ):
            with self.subTest(error=error):
                self._make_broker()

                def refuse(*_args):
                    self.broker._trigger_revocation(exposure=True)
                    raise ConnectionError(error)

                self.broker._claim_proof_write.side_effect = refuse
                self.broker._handle_peer(self.peer)

                self._assert_response(status, code)
                self.sock.send.assert_not_called()

    def test_exposure_stops_an_enrolled_stream_without_a_second_response(self):
        def next_event():
            self.broker._send_fenced.assert_called_once()
            self.broker._trigger_revocation(exposure=True)
            self.peer.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            yield {"type": "response.output_text.delta", "delta": "synthetic"}

        self.broker._send_fenced = Mock()
        with (
            patch.object(responses, "_StrictResponse", return_value=Mock(status=200)),
            patch.object(responses, "_validate_http"),
            patch.object(responses, "_events", return_value=next_event()),
        ):
            self.broker._handle_peer(self.peer)

        self.sock.send.assert_called_once()
        self.broker._send_fenced.assert_called_once()
        self.peer.sendall.assert_not_called()
        self.notify.assert_called_once()

    def test_enrolled_cancellation_before_headers_has_no_fallback_reply(self):
        self.broker._send_fenced = Mock()
        self.broker._record_usage = Mock()
        before_retirement = []

        def complete_inert_send(payload):
            self.broker._trigger_revocation(exposure=True)
            return len(payload)

        def record_before_retirement(**_usage):
            with self.broker._lock:
                enrolled = self.peer in self.broker._possible_send_peers
            before_retirement.append((enrolled, self.peer.shutdown.call_count))

        self.sock.send.side_effect = complete_inert_send
        self.broker._record_usage.side_effect = record_before_retirement
        with patch.object(self.broker, "_classify_peer_error", wraps=self.broker._classify_peer_error) as classify:
            self.broker._handle_peer(self.peer)

        self.sock.send.assert_called_once()
        self.notify.assert_called_once()
        classify.assert_called_once()
        self.assertIs(classify.call_args.args[0], self.peer)
        self.assertEqual(classify.call_args.args[2], "openai_operation_cancelled")
        self.broker._send_fenced.assert_not_called()
        self.peer.sendall.assert_not_called()
        self.broker._record_usage.assert_called_once_with(
            model=self.model, outcome="openai_operation_cancelled", usage=None, reasoning_left_out=0,
        )
        self.assertEqual(before_retirement, [(True, 1)])
        self.assertEqual(self.peer.shutdown.call_count, 2)
        self.assertNotIn(self.peer, self.broker._possible_send_peers)

    def test_failed_header_attempt_never_gets_a_second_status(self):
        for exposure in (False, True):
            with self.subTest(exposure=exposure):
                self._make_broker()
                response = Mock(status=200)

                def fail_header(_peer, _payload):
                    if exposure:
                        self.broker._trigger_revocation(exposure=True)
                    raise StreamAborted("session_revoked")

                self.broker._send_fenced = Mock(side_effect=fail_header)
                with (
                    patch.object(responses, "_StrictResponse", return_value=response),
                    patch.object(responses, "_validate_http"),
                    patch.object(responses, "_events", return_value=iter(())),
                ):
                    self.broker._handle_peer(self.peer)

                self.sock.send.assert_called_once()
                self.broker._send_fenced.assert_called_once()
                self.peer.sendall.assert_not_called()
                if exposure:
                    # Exposure shutdown and the outer peer retirement both own this peer.
                    self.assertEqual(self.peer.shutdown.call_count, 2)

    def test_exposure_fence_distinguishes_write_and_ledger_errors(self):
        self.broker._exposure_dir = Path("unused")
        del self.broker._exposure_fence
        write_error = OSError("inert transport error")

        @contextlib.contextmanager
        def dispatch_fence(**_kwargs):
            try:
                yield
            except OSError:
                raise ExposureError("exposure_store_unavailable") from None

        with patch.object(session_broker, "ExposureLedger") as ledger:
            ledger.return_value.dispatch_fence.side_effect = dispatch_fence
            fence = self.broker._exposure_fence(self.peer)
            with self.assertRaises(OSError) as error, fence:
                raise write_error
            self.assertIs(error.exception, write_error)
            self.notify.assert_not_called()

            ledger.return_value.dispatch_fence.side_effect = ExposureError("exposure_store_unavailable")
            fence = self.broker._exposure_fence(self.peer)
            with contextlib.ExitStack() as stack:
                self.assertRaisesRegex(ConnectionError, "^exposure_store_unavailable$", stack.enter_context, fence)
            self.notify.assert_called_once()

    def test_unrevoked_first_send_error_keeps_existing_provider_error(self):
        self.sock.send.side_effect = OSError
        self.broker._handle_peer(self.peer)

        self._assert_response(b"502 Bad Gateway", b"provider_error")
        self.sock.send.assert_called_once()
        self.sock.sendall.assert_not_called()
        self.connect.assert_called_once()


class SessionBrokerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.usage_dir = self.root / "state"
        self.usage_dir.mkdir(mode=0o700)
        self.sock_path = self.root / "provider.sock"
        self.proof = secrets.token_bytes(relay_mod.PROOF_SIZE)
        self.worker_token = secrets.token_urlsafe(24)
        self.lease, self.life_fd = _make_lease(self.root)
        self.addCleanup(lambda: os.close(self.life_fd))

    def test_models_and_chunked_streaming_and_redacted_usage_log(self):
        def make_events(body):
            yield {"type": "response.created", "response": {"id": "resp_up_1", "status": "in_progress"}}
            yield {"type": "response.output_text.delta", "delta": "hello"}
            yield {"type": "response.metadata", "response_id": "resp_up_1", "sequence_number": 1,
                   "metadata": {"openai_chatgpt_moderation_metadata": {"prompt": {"outputs": [{"is_blocked": False}]}}}}
            yield {"type": "response.output_item.done", "output_index": 0,
                   "item": {"type": "function_call", "call_id": "call_1", "name": "read", "arguments": "{}"}}
            yield {"type": "response.completed",
                   "response": {
                       "id": "resp_up_1", "status": "completed",
                       "output": [
                           {"type": "function_call", "call_id": "call_1", "name": "read",
                            "arguments": "{}", "status": "completed"},
                       ],
                       "usage": {"input_tokens": 11, "output_tokens": 4, "total_tokens": 15},
                   }}

        conn = _FakeConn(make_events)
        broker = SessionBroker(
            socket_path=self.sock_path, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=conn, binding=object(), models=("gpt-6.2-sol",),
            profile_label="personal", usage_dir=self.usage_dir,
            policy=SessionPolicy(request_budget=_l1_test_budget(), **_l2_test_hold(self.usage_dir)),)
        broker.start()
        self.addCleanup(broker.close)

        models_req = (
            f"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\n\r\n"
        ).encode("ascii")
        models_raw = _send_via_relay(self.sock_path, self.lease, self.proof, models_req)
        self.assertIn(b"200 OK", models_raw)
        self.assertIn(b'"id":"gpt-6.2-sol"', models_raw)

        body = json.dumps({
            "model": "gpt-6.2-sol", "stream": True, "store": False,
            "tools": [{"type": "function", "name": "read", "parameters": {"type": "object"}}],
            "input": [{"role": "user", "content": "SUPER_SECRET_PROMPT"}],
        }).encode()
        resp_req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        resp_raw = _send_via_relay(self.sock_path, self.lease, self.proof, resp_req)
        self.assertIn(b"Transfer-Encoding: chunked", resp_raw)
        self.assertIn(b"response.completed", resp_raw)
        self.assertIn(b"resp_local_1", resp_raw)
        self.assertNotIn(b"resp_up_1", resp_raw)
        self.assertTrue(resp_raw.endswith(b"0\r\n\r\n"))

        log_text = (self.usage_dir / USAGE_LOG_NAME).read_text()
        self.assertNotIn("SUPER_SECRET_PROMPT", log_text)
        row = json.loads(log_text.strip())
        self.assertEqual((row["outcome"], row["input_tokens"], row["output_tokens"]), ("completed", 11, 4))

    def test_midstream_safety_abort_omits_terminal_chunk_and_withholds_tool_call(self):
        def bad_events(body):
            yield {"type": "response.created", "response": {"id": "resp_up_2", "status": "in_progress"}}
            yield {"type": "response.output_text.delta", "delta": "partial"}
            yield {"type": "response.output_item.done", "output_index": 0,
                   "item": {"type": "function_call", "call_id": "call_2", "name": "bash", "arguments": "{}"}}
            yield {"type": "response.metadata", "response_id": "resp_up_2", "sequence_number": 2,
                   "metadata": {"openai_chatgpt_moderation_metadata": {"prompt": {"outputs": [{"is_blocked": True}]}}}}

        broker = SessionBroker(
            socket_path=self.sock_path, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(bad_events), binding=object(), models=("gpt-6.2-sol",),
            profile_label="personal", usage_dir=self.usage_dir,
            policy=SessionPolicy(request_budget=_l1_test_budget(), **_l2_test_hold(self.usage_dir)),)
        broker.start()
        self.addCleanup(broker.close)

        body = json.dumps({
            "model": "gpt-6.2-sol", "stream": True, "store": False,
            "tools": [{"type": "function", "name": "bash", "parameters": {"type": "object"}}],
            "input": [{"role": "user", "content": "hi"}],
        }).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        raw = _send_via_relay(self.sock_path, self.lease, self.proof, req)
        self.assertIn(b"partial", raw)
        self.assertNotIn(b"call_2", raw)
        self.assertNotIn(b"response.completed", raw)
        self.assertFalse(raw.endswith(b"0\r\n\r\n"))

    def test_disconnect_triggers_on_revoke_and_rejects_further_requests(self):
        revoked = threading.Event()
        conn = _FakeConn(lambda b: iter(()))
        broker = SessionBroker(
            socket_path=self.sock_path, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=conn, binding=object(), models=("gpt-6.2-sol",),
            profile_label="personal", policy=SessionPolicy(on_revoke=revoked.set, request_budget=_l1_test_budget()),
        )
        broker.start()
        self.addCleanup(broker.close)
        conn.active = False
        self.assertTrue(revoked.wait(2))

    def test_generated_opencode_config_locks_provider_and_preserves_mcp(self):
        cfg = generate_opencode_config(worker_token="tok-123", models=("gpt-6.2-sol", "gpt-6.2-mini"))
        self.assertEqual(cfg["model"], "local/gpt-6.2-sol")
        self.assertEqual(cfg["providers"]["local"]["settings"]["baseURL"], "http://127.0.0.1:8401/v1")
        self.assertFalse(cfg["providers"]["local"]["settings"]["store"])
        self.assertIn("chrome-devtools", cfg["mcp"])
        self.assertIn({"action": "provider.use", "resource": "*", "effect": "deny"}, cfg["policies"])
        self.assertIn({"action": "provider.use", "resource": "local", "effect": "allow"}, cfg["policies"])

    def test_launcher_refuses_port_8401_and_invalid_provider_combinations(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            checkout = root / "checkout"
            stubs = root / "stubs"
            for d in (home, checkout, stubs):
                d.mkdir()
            shutil.copy2(SOURCE / "oc-sandbox", checkout / "oc-sandbox")
            launcher_uses_only_home(checkout / "oc-sandbox")
            for cmd in ("podman", "systemctl", "distrobox-host-exec", "curl"):
                p = stubs / cmd
                p.write_text("#!/bin/sh\nexit 99\n")
                p.chmod(0o700)
            env = {"HOME": str(home), "PATH": f"{stubs}:/usr/bin:/bin"}

            for args, expected in (
                (["-P", "8401"], "refusing to publish pod port 8401"),
                (["-P", "18401:8401"], "refusing to publish pod port 8401"),
                (["--provider", ""], "needs a value"),
                (["--provider="], "needs a value"),
                (["--provider", "", "--provider", "openai"], "needs a value"),
                (["--provider", "openai", "-n"], "cannot be combined"),
                (["--provider", "openai", "-d"], "cannot be combined"),
                (["--provider", "openai", "-x"], "cannot be combined"),
                (["--provider", "claude", "-n"], "cannot be combined"),
                (["--provider", "claude/BAD_LABEL"], "invalid provider instance label"),
                (["--provider", "google/BAD_LABEL"], "invalid provider instance label"),
                (["--provider", "bogus"], "unsupported provider"),
                (["--provider", "openai", "--provider", "openai"], "only be specified once"),
                (["-i", "openai-relay", "-k"], "invalid instance name"),
                (["-i", "openai-home", "-k"], "invalid instance name"),
            ):
                with self.subTest(args=args):
                    res = subprocess.run(
                        [str(checkout / "oc-sandbox"), *args],
                        cwd=home, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(res.returncode, 2)
                    self.assertIn(expected, res.stderr)

    def test_relay_survives_client_shut_wr_half_close_and_missing_usage_dir_cleans_slots(self):
        missing_dir = self.root / "nonexistent-usage-dir"

        def make_events(body):
            yield {"type": "response.created", "response": {"id": "resp_up_hc", "status": "in_progress"}}
            yield {"type": "response.output_text.delta", "delta": "half-close-ok"}
            yield {"type": "response.completed",
                   "response": {"id": "resp_up_hc", "status": "completed", "output": []}}

        broker = SessionBroker(
            socket_path=self.sock_path, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(make_events), binding=object(), models=("gpt-6.2-sol",),
            profile_label="personal", usage_dir=missing_dir,
            policy=SessionPolicy(exposure_dir=self.usage_dir, request_budget=_l1_test_budget(), **_l2_test_hold(self.usage_dir)),
        )
        broker.start()
        self.addCleanup(broker.close)

        body = json.dumps({
            "model": "gpt-6.2-sol", "stream": True, "store": False,
            "tools": [{"type": "function", "name": "bash", "parameters": {"type": "object"}}],
            "input": [{"role": "user", "content": "hi"}],
        }).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body

        w_client, w_relay = socket.socketpair()
        w_client.settimeout(4)
        w_relay.settimeout(4)
        t = threading.Thread(
            target=lambda: (
                w_relay.__enter__(),
                self._run_one_relay(w_relay),
                w_relay.close(),
            ),
            daemon=True,
        )
        t.start()
        try:
            w_client.sendall(req)
            w_client.shutdown(socket.SHUT_WR)
            chunks = []
            while data := w_client.recv(8192):
                chunks.append(data)
            raw = b"".join(chunks)
            self.assertIn(b"half-close-ok", raw)
            self.assertTrue(raw.endswith(b"0\r\n\r\n"))
        finally:
            w_client.close()
            t.join(3)
        deadline = time.monotonic() + 2
        while broker._clients and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(len(broker._clients), 0)

    def _run_one_relay(self, w_relay):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(2)
                sock.connect(str(self.sock_path))
                forward_stream(w_relay, sock, self.lease, self.proof, time.monotonic() + 5)
        except Exception:
            pass

    def _valid_spec(self, *, instance="default", with_dind=False):
        pod = "oc" if instance == "default" else f"oc-{instance}"
        return {
            "instance": instance,
            "pod": pod,
            "agent": f"{pod}-agent",
            "relay": f"{pod}-openai-relay",
            "relay_image": "a" * 64,
            "agent_image": "b" * 64,
            "agent_mem": "4g",
            "level": "s0:c10,c20",
            "sandbox": "/home/user/opencode-sandbox",
            "cwd": "construct" if instance == "default" else f"wt/{instance}",
            "home_vol": f"{pod}-openai-home",
            "chromium": f"{pod}-chromium",
            "postgres": "",
            "pg_secret": "",
            "dind": f"{pod}-dind" if with_dind else "",
            "dind_run": f"{pod}-dind-run" if with_dind else "",
            **hardening_spec(),
        }

    def test_validate_spec_and_verify_pod_reject_malformed_inputs(self):
        from oc_openai.session_broker import _validate_spec, _verify_pod

        # Default instance uses pod='oc' and must validate cleanly.
        spec = self._valid_spec(instance="default", with_dind=True)
        self.assertEqual(_validate_spec(spec)["pod"], "oc")

        bad_cases = [
            {**spec, "cwd": "../escape"},
            {**spec, "sandbox": "/home/user/sb:ro"},
            {**spec, "agent_mem": "4g,privileged"},
            {**spec, "agent_image": "not-a-sha256"},
            {**spec, "pod": "oc-other"},
            {**spec, "dind_run": ""},
            {**spec, "extra": "unexpected"},
            {**spec, "level": "s0:c10,c10"},
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    _validate_spec(bad)

        # Pod re-verification must reject published sensitive port 8401.
        bad_pod = {
            "Id": "c" * 64,
            "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.ports": "8401:8401"},
            "InfraConfig": {"PortBindings": {"8401/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8401"}]}},
        }
        with patch("oc_openai.session_broker.inspected", return_value=bad_pod):
            with self.assertRaisesRegex(RuntimeError, "forbidden port"):
                _verify_pod(spec)

    def _scratch_account(self):
        """The default adapters of the session look for accounts here, in state folders that exist and are empty."""
        from tests.fixtures.seccomp_profile import account_home

        home = self.root / "account"
        for directory in (home, home / ".local", home / ".local" / "state", home / ".local" / "state" / "oc-sandbox"):
            directory.mkdir(mode=0o700)
        return account_home(home)

    def test_run_interactive_session_activates_pending_scrubs_host_spawn_and_verifies_dind_isolation(self):
        from unittest.mock import patch
        from oc_openai.cli import StreamTerminal
        from oc_openai import session_broker

        spec = self._valid_spec(instance="default", with_dind=True)
        pod_id = "d" * 64
        relay_id = "e" * 64
        agent_id = "f" * 64
        proc_label = "system_u:system_r:container_t:s0:c30,c40"
        mount_label = "system_u:object_r:container_file_t:s0:c30,c40"

        created_roots = []
        popen_calls = []
        agent_create_args = []
        inspected_siblings = []

        class _FakeBackend:
            def __init__(self, state_dir: Path):
                from oc_openai.profiles import Profile
                self._state = state_dir
                self._state.mkdir(parents=True, exist_ok=True)
                self._state.chmod(0o700)
                self.selected = ("work", "epoch-1")
                self._profile = Profile(
                    "work", state_dir / "work",
                    "urn:uuid:" + "0" * 8 + "-0000-4000-8000-" + "0" * 12,
                    "epoch-1", "client-1", False, True,
                )

            def active_label(self):
                return "work"

            @property
            def profiles(self):
                from oc_openai.profiles import RegistryView
                prof = self._profile

                class _Snap:
                    def snapshot(self):
                        return RegistryView((prof,), prof)
                return _Snap()

            def profile_connection(self, label):
                assert label == "work"

                class _Conn:
                    def models(self, _binding):
                        return ("gpt-6.2-sol",)

                    def models_with_metadata(self, _binding, **_kwargs):
                        return ("gpt-6.2-sol",), {}

                    def require_active(self, _binding):
                        return None

                    def account_subject(self, _binding):
                        return "fake-sub-work"
                return self._profile, _Conn(), object()

            def profile_valid(self, label, epoch, *, directory, client_id):
                return (label, epoch, directory, client_id) == (
                    "work", "epoch-1", self._profile.directory, "client-1",
                )

            @contextlib.contextmanager
            def profile_fence(self, label, epoch, *, directory, client_id):
                assert self.profile_valid(label, epoch, directory=directory, client_id=client_id)
                yield

            @contextlib.contextmanager
            def profile_session_lease(self, label, epoch, binding, job, *, directory, client_id, release_gate=None):
                assert self.profile_valid(label, epoch, directory=directory, client_id=client_id)
                created_roots.append(job.root)
                yield job.lease

        class _FakeProc:
            def poll(self):
                return 0

            def wait(self):
                return 0

        def fake_inspected(*args):
            if args[:2] == ("pod", "inspect"):
                return {
                    "Id": pod_id,
                    "Labels": {"oc.sandbox": "1", "oc.instance": "default", "oc.ports": ""},
                    "InfraConfig": {"PortBindings": {}},
                }
            if args[:2] == ("container", "inspect") and args[2] == agent_id:
                xdg_src = next(
                    arg.split(":", 1)[0] for arg in agent_create_args
                    if isinstance(arg, str) and ":/etc/opencode-xdg:" in arg
                )
                return {
                    "HostConfig": {"SecurityOpt": ["no-new-privileges", f"label=level:{spec['level']}",
                                                   f"seccomp={spec['seccomp']}"],
                                   "LogConfig": {"Type": "none"},
                                   "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}]},
                    "Mounts": [{
                        "Type": "bind",
                        "Destination": "/etc/opencode-xdg",
                        "Source": xdg_src,
                        "RW": False,
                    }],
                    "Config": {
                        "Labels": {"oc.hardening": spec["hardening"]},
                        "Env": [
                            "XDG_CONFIG_HOME=/etc/opencode-xdg",
                            "BASH_ENV=/etc/opencode-xdg/restore-xdg.sh",
                            "ENV=/etc/opencode-xdg/restore-xdg.sh",
                        ],
                    },
                }
            if args[:2] == ("container", "inspect") and args[2] == relay_id:
                root = created_roots[-1]
                return {
                    "Id": relay_id,
                    "Pod": pod_id,
                    "Image": spec["relay_image"],
                    "ProcessLabel": proc_label,
                    "MountLabel": mount_label,
                    "EffectiveCaps": [],
                    "Config": {"User": "0:0"},
                    "HostConfig": {
                        "ReadonlyRootfs": True,
                        "Privileged": False,
                        "IpcMode": "private",
                        "PidMode": "private",
                        "CgroupMode": "private",
                        "SecurityOpt": ["no-new-privileges", f"seccomp={spec['seccomp']}"],
                        "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}],
                    },
                    "Mounts": [
                        {"Destination": "/source", "Type": "bind", "Source": str(root / "source"),
                         "RW": False, "Mode": "Z", "Propagation": "rprivate", "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
                        {"Destination": "/provider", "Type": "bind", "Source": str(root / "provider"),
                         "RW": False, "Mode": "Z", "Propagation": "rprivate", "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
                        {"Destination": "/grant", "Type": "bind", "Source": str(root / "grant"),
                         "RW": False, "Mode": "Z", "Propagation": "rprivate", "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
                        {"Destination": "/proof", "Type": "bind", "Source": str(root / "proof"),
                         "RW": False, "Mode": "Z", "Propagation": "rprivate", "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
                    ],
                }
            raise AssertionError(f"unexpected inspected call: {args}")

        def fake_podman(*args, check=True, timeout=12):
            if args[0] == "create" and (spec["relay"] in args or f"{spec['pod']}-relay-0" in args):
                return subprocess.CompletedProcess(args, 0, (relay_id + "\n").encode(), b"")
            if args[0] == "create" and spec["agent"] in args:
                agent_create_args.extend(args)
                return subprocess.CompletedProcess(args, 0, (agent_id + "\n").encode(), b"")
            if args[:2] == ("container", "inspect") and args[2] in (spec["agent"], spec["relay"], f"{spec['pod']}-relay-0"):
                return subprocess.CompletedProcess(args, 1, b"", b"")
            if args[:2] == ("container", "inspect"):
                inspected_siblings.append(args[2])
                sib_label = "system_u:system_r:container_t:s0:c50,c60"
                return subprocess.CompletedProcess(args, 0, json.dumps([{"ProcessLabel": sib_label}]).encode(), b"")
            if args[:2] == ("container", "exists"):
                return subprocess.CompletedProcess(args, 1, b"", b"")
            if args[:2] == ("exec", relay_id) and args[2] == "cat":
                return subprocess.CompletedProcess(args, 0, proc_label.encode("ascii") + b"\0", b"")
            if args[:2] == ("exec", relay_id) and args[2] == "python3":
                return subprocess.CompletedProcess(args, 0, b"", b"")
            return subprocess.CompletedProcess(args, 0, b"", b"")

        def fake_host_output(prog, *args):
            assert prog == "getfattr"
            return mount_label.encode("ascii") + b"\0"

        def fake_popen(cmd, *, env=None):
            popen_calls.append((cmd, env))
            return _FakeProc()

        class _FakeTerm(StreamTerminal):
            def __init__(self):
                self.lines = []
                self.errors = []

            def attended(self):
                return True

            def write(self, text):
                self.lines.append(text)

            def error(self, text):
                self.errors.append(text)

            def confirm(self, _prompt):
                return True

        term = _FakeTerm()
        backend = _FakeBackend(self.root / "state")
        empty_cfg = self.root / "empty_cfg"
        empty_cfg.mkdir(mode=0o700)
        lock_dir = self.root / "lock_state"
        lock_dir.mkdir(mode=0o700)
        with (patch.object(session_broker, "check_devbox"),
              patch.object(session_broker, "check_host"),
              patch.object(session_broker, "make_backend", return_value=backend),
              patch.object(session_broker, "SHARED_TMP", str(self.root)),
              patch.object(session_broker, "inspected", side_effect=fake_inspected),
              patch.object(session_broker, "podman", side_effect=fake_podman),
              patch.object(session_broker, "host_output", side_effect=fake_host_output),
              patch.object(session_broker.subprocess, "Popen", side_effect=fake_popen)):
            with self._scratch_account():
                rc = session_broker.run_interactive_session(spec, term, config_dir=empty_cfg, lock_dir=lock_dir)

        self.assertEqual(rc, 0, term.errors)
        # P1 #1: runtime directory cleaned up after pending -> activate -> start -> teardown.
        self.assertEqual(len(created_roots), 1)
        self.assertFalse(created_roots[0].exists())
        # P1 #2: host-spawn scrubs env and passes physical host /run/user/<uid>, NOT /run/host/run/user/<uid>.
        self.assertEqual(len(popen_calls), 1)
        cmd, spawn_env = popen_calls[0]
        uid = os.getuid()
        self.assertIn("--env=", cmd)
        self.assertIn("/usr/bin/env", cmd)
        self.assertIn("-i", cmd)
        self.assertIn(f"XDG_RUNTIME_DIR=/run/user/{uid}", cmd)
        self.assertIn(f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus", cmd)
        self.assertNotIn("XDG_RUNTIME_DIR", spawn_env)
        self.assertEqual(spawn_env["DBUS_SESSION_BUS_ADDRESS"], f"unix:path=/run/host/run/user/{uid}/bus")
        # P1 #4a: dind inspected alongside chromium, and agent_args has hardened flags.
        self.assertIn("oc-dind", inspected_siblings)
        for flag in ("--pull=never", "--http-proxy=false", "--image-volume=ignore", "--restart=no"):
            self.assertIn(flag, agent_create_args)

        # P1 #4a fail-closed: sibling inspect JSON parse failure or missing ProcessLabel must raise.
        with patch.object(
            session_broker, "podman",
            return_value=subprocess.CompletedProcess(("podman",), 0, b"not-json", b""),
        ):
            with self.assertRaisesRegex(RuntimeError, "Malformed inspect data"):
                session_broker._verify_sibling_mcs(["oc-dind"], {30, 40})
        with patch.object(
            session_broker, "podman",
            return_value=subprocess.CompletedProcess(("podman",), 0, b"[{\"ProcessLabel\": \"\"}]", b""),
        ):
            with self.assertRaisesRegex(RuntimeError, "Missing SELinux label"):
                session_broker._verify_sibling_mcs(["oc-dind"], {30, 40})

    def _run_session_helper_fd3(self, helper: Path, fd: int) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["/usr/bin/bash", "-c", 'exec "$1" -IB "$2" 3<&"$3"', "_", sys.executable, str(helper), str(fd)],
            pass_fds=(fd,),
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
        )

    def test_session_helper_rejects_duplicate_json_keys_and_socket_fd3(self):
        checkout = Path(__file__).resolve().parent.parent
        helper = checkout / "oc-openai-session.py"
        valid = json.dumps(self._valid_spec(instance="work")).encode("utf-8")

        # Legacy no-argument invocation is no longer accepted.
        r_ok, w_ok = os.pipe()
        try:
            os.write(w_ok, valid)
            os.close(w_ok)
            w_ok = -1
            ok_res = self._run_session_helper_fd3(helper, r_ok)
            self.assertEqual(ok_res.returncode, 2, ok_res.stderr)
            self.assertIn("isolated workstation supervisor invocation required", ok_res.stderr)
        finally:
            os.close(r_ok)
            if w_ok >= 0:
                os.close(w_ok)

        # Direct --admission invocation with a socket on FD 3 must be refused.
        s_a, s_b = socket.socketpair()
        try:
            s_b.sendall(valid)
            s_b.shutdown(socket.SHUT_WR)
            sock_res = subprocess.run(
                [
                    "/usr/bin/bash",
                    "-c",
                    'exec "$1" -IB "$2" --admission distrobox 3<&"$3"',
                    "_",
                    sys.executable,
                    str(helper),
                    str(s_a.fileno()),
                ],
                pass_fds=(s_a.fileno(),),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(sock_res.returncode, 1, sock_res.stderr)
            self.assertIn("supervisor unavailable", sock_res.stderr)
        finally:
            s_a.close()
            s_b.close()

    def test_numeric_regexes_reject_non_ascii_digits(self):
        from oc_openai import session_broker

        self.assertIsNone(session_broker._MEM_RE.fullmatch("4\u0662m"))
        self.assertIsNone(session_broker._LEVEL_RE.fullmatch("s0:c\u0661,c2"))
        self.assertIsNone(session_broker._PORT_KEY_RE.fullmatch("\uff18\uff10/tcp"))
        self.assertIsNone(session_broker._PORT_LABEL_RE.fullmatch("\uff18\uff10:\uff18\uff10"))
        self.assertIsNotNone(session_broker._MEM_RE.fullmatch("42m"))
        self.assertIsNotNone(session_broker._LEVEL_RE.fullmatch("s0:c1,c2"))
        self.assertIsNotNone(session_broker._PORT_KEY_RE.fullmatch("80/tcp"))
        self.assertIsNotNone(session_broker._PORT_LABEL_RE.fullmatch("80:80"))

    def test_reciprocal_p1_exposure_hold_blocks_with_zero_upstream_writes_and_rejects_corrupt(self):
        from oc_openai.exposure import ExposureError, ExposureLedger, Phase, Slot, binding_digest

        ledger = ExposureLedger(self.usage_dir)
        b_hash = binding_digest("a" * 43, "b" * 43, "c" * 43)
        ledger.reserve(Slot("1" * 32, b_hash, Phase.ORCHESTRATOR))

        upstream_calls = []

        def make_events(body):
            upstream_calls.append(body)
            yield {"type": "response.created", "response": {"id": "resp_blocked", "status": "in_progress"}}
            yield {"type": "response.completed", "response": {"id": "resp_blocked", "status": "completed", "output": []}}

        # Unacknowledged blocking receipt MUST refuse with 403 and 0 upstream calls.
        broker = SessionBroker(
            socket_path=self.sock_path, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(make_events), binding=object(), models=("gpt-6.2-sol",),
            profile_label="personal", usage_dir=self.usage_dir,
            policy=SessionPolicy(exposure_dir=self.usage_dir, request_budget=_l1_test_budget(), **_l2_test_hold(self.usage_dir)),
        )
        broker.start()
        self.addCleanup(broker.close)

        body = json.dumps({
            "model": "gpt-6.2-sol", "stream": True, "store": False,
            "tools": [{"type": "function", "name": "bash", "parameters": {"type": "object"}}],
            "input": [{"role": "user", "content": "hi"}],
        }).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        resp = _send_via_relay(self.sock_path, self.lease, self.proof, req)
        self.assertIn(b"403 Forbidden", resp)
        self.assertIn(b"exposure_hold", resp)
        self.assertEqual(upstream_calls, [])

        # Exact foreground-acknowledged snapshot allows dispatch, but any new receipt immediately blocks again.
        broker.close()
        hold = ledger.inspect_hold()
        self.assertTrue(hold.blocked)
        sock2 = self.root / "provider2.sock"
        broker2 = SessionBroker(
            socket_path=sock2, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(make_events), binding=object(), models=("gpt-6.2-sol",),
            profile_label="personal", usage_dir=self.usage_dir,
            policy=SessionPolicy(
                exposure_dir=self.usage_dir, acknowledged_exposure_digest=hold.digest,
                request_budget=_l1_test_budget(), **_l2_test_hold(self.usage_dir),
            ),
        )
        broker2.start()
        self.addCleanup(broker2.close)
        resp2 = _send_via_relay(sock2, self.lease, self.proof, req)
        self.assertIn(b"response.completed", resp2)
        self.assertEqual(len(upstream_calls), 1)

        # Adding a valid new diagnostic receipt invalidates the pinned snapshot digest -> 0 further upstream calls.
        diag = self.usage_dir / "diagnostic.json"
        diag_payload = {
            "original_run": "1" * 32,
            "binding": b_hash,
            "run": "2" * 32,
            "phase": "orchestrator",
            "max_input": 922_000,
            "max_output": 128_000,
            "actual": None,
        }
        diag.write_text(json.dumps(diag_payload), encoding="ascii")
        diag.chmod(0o600)
        resp3 = _send_via_relay(sock2, self.lease, self.proof, req)
        self.assertIn(b"403 Forbidden", resp3)
        self.assertEqual(len(upstream_calls), 1)

        # Corrupt JSON, NaN constants, and schema-tampered receipts are NEVER acknowledgeable or unblocked.
        diag.write_text("{corrupt", encoding="ascii")
        with self.assertRaises(ExposureError):
            ledger.inspect_hold()
        diag.write_text(json.dumps({"corrupt": 123, "tampered": True}), encoding="ascii")
        with self.assertRaises(ExposureError):
            ledger.inspect_hold()
        diag.write_text('{"original_run": NaN}', encoding="ascii")
        with self.assertRaises(ExposureError):
            ledger.inspect_hold()
        diag.unlink()

        # Tampered or overage canary.json MUST fail closed (never silently unblocked); valid overage blocks.
        canary_dir = self.root / "canary_hold_check"
        canary_dir.mkdir(mode=0o700)
        c_ledger = ExposureLedger(canary_dir)
        c_path = canary_dir / "canary.json"
        for bad_canary in (
            {"outcome": "ok_settled", "tampered": True},
            {"run_id": "a" * 32, "binding": b_hash, "model": "gpt-6.2-sol", "history_digest": "0" * 64,
             "max_input": 922_000, "max_output": 128_000, "actual": None, "outcome": "ok_settled", "delivered": True},
            {"run_id": "a" * 32, "binding": b_hash, "model": "gpt-6.2-sol", "history_digest": "0" * 64,
             "max_input": 922_000, "max_output": 128_000, "actual": [999_999, 1], "outcome": "ok_settled", "delivered": True},
        ):
            c_path.write_text(json.dumps(bad_canary), encoding="ascii")
            c_path.chmod(0o600)
            with self.assertRaises(ExposureError):
                c_ledger.inspect_hold()
        valid_overage = {
            "run_id": "a" * 32, "binding": b_hash, "model": "gpt-6.2-sol", "history_digest": "0" * 64,
            "max_input": 922_000, "max_output": 128_000, "actual": [922_001, 1],
            "outcome": "overage_settled", "delivered": False,
        }
        c_path.write_text(json.dumps(valid_overage), encoding="ascii")
        c_path.chmod(0o600)
        self.assertTrue(c_ledger.inspect_hold().blocked)
        c_path.unlink()

        # Valid unsettled recovery-proof.json accurately reports unsettled_count=1 and rejects corrupt recovery.
        rec_path = canary_dir / "recovery-proof.json"
        rec_path.write_text(json.dumps({
            "version": 1, "prior": ["1" * 32], "source": "a" * 64,
            "phases": [{"run": "3" * 32, "binding": b_hash, "phase": "orchestrator",
                        "max_input": 922_000, "max_output": 128_000, "actual": None}],
        }), encoding="ascii")
        rec_path.chmod(0o600)
        rec_hold = c_ledger.inspect_hold()
        self.assertTrue(rec_hold.blocked)
        self.assertEqual(rec_hold.unsettled_count, 1)
        rec_path.write_text(json.dumps({"corrupt": 123}), encoding="ascii")
        with self.assertRaises(ExposureError):
            c_ledger.inspect_hold()

    def test_reciprocal_p2_container_ownership_and_exception_cleanup_propagation(self):
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.cli import StreamTerminal

        # Foreign stopped container (missing oc.sandbox=1 / matching oc.instance) MUST be refused without rm.
        rm_calls = []

        def fake_podman_foreign(*args, check=True, timeout=12):
            if args[:2] == ("container", "inspect"):
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps([{"Id": "a" * 64, "State": {"Running": False, "Status": "exited"},
                                 "Config": {"Labels": {"oc.sandbox": "1", "oc.instance": "other"}}}]).encode(),
                    b"",
                )
            if args[0] == "rm":
                rm_calls.append(args)
            return subprocess.CompletedProcess(args, 0, b"", b"")

        with patch.object(session_broker, "podman", side_effect=fake_podman_foreign):
            with self.assertRaisesRegex(RuntimeError, "unowned stopped container"):
                session_broker._ensure_containers_idle("oc-work-agent", "oc-work-openai-relay", "work")
        self.assertEqual(rm_calls, [])

        # Owned stopped container is removed strictly by exact 64-hex ID without --force.
        owned_id = "b" * 64

        def fake_podman_owned(*args, check=True, timeout=12):
            if args[:2] == ("container", "inspect") and args[2] == "oc-work-agent":
                return subprocess.CompletedProcess(
                    args, 0,
                    json.dumps([{"Id": owned_id, "State": {"Running": False, "Status": "exited"},
                                 "Config": {"Labels": {"oc.sandbox": "1", "oc.instance": "work"}}}]).encode(),
                    b"",
                )
            if args[:2] == ("container", "inspect"):
                return subprocess.CompletedProcess(args, 1, b"", b"")
            if args[:2] == ("container", "exists"):
                return subprocess.CompletedProcess(args, 1, b"", b"")
            if args[0] == "rm":
                rm_calls.append(args)
            return subprocess.CompletedProcess(args, 0, b"", b"")

        with patch.object(session_broker, "podman", side_effect=fake_podman_owned):
            session_broker._ensure_containers_idle("oc-work-agent", "oc-work-openai-relay", "work")
        self.assertEqual(rm_calls, [("rm", owned_id)])

        # Verified teardown on KeyboardInterrupt still removes owned private scratch dir.
        spec = self._valid_spec(instance="work")
        created_roots = []

        class _InterruptBackend:
            def __init__(self, state_dir: Path):
                self._state = state_dir
                self._state.mkdir(parents=True, exist_ok=True)
                self._state.chmod(0o700)

            def active_label(self):
                return "work"

            def profile_connection(self, label):
                from oc_openai.profiles import Profile

                class _Conn:
                    def models(self, _binding):
                        return ("gpt-6.2-sol",)

                    def models_with_metadata(self, _binding, **_kwargs):
                        return ("gpt-6.2-sol",), {}

                    def account_subject(self, _binding):
                        return "fake-sub-work"
                prof = Profile(label, self._state / label, "urn:uuid:" + "0" * 8 + "-0000-4000-8000-" + "0" * 12,
                               "epoch-1", "client-1", False, True)
                return prof, _Conn(), object()

            @property
            def profiles(self):
                from oc_openai.profiles import Profile, RegistryView
                prof = Profile("work", self._state / "work", "urn:uuid:" + "0" * 8 + "-0000-4000-8000-" + "0" * 12,
                               "epoch-1", "client-1", False, True)

                class _Snap:
                    def snapshot(self):
                        return RegistryView((prof,), prof)
                return _Snap()

        class _Term(StreamTerminal):
            def __init__(self):
                self.errors = []

            def attended(self):
                return True

            def write(self, _text):
                return None

            def error(self, text):
                self.errors.append(text)

            def confirm(self, _prompt):
                return True

            def choose(self, _prompt, _options):
                return 0

        def fake_verify_pod(_spec):
            raise KeyboardInterrupt

        empty_cfg_dir = self.root / "int_cfg"
        empty_cfg_dir.mkdir(mode=0o700)
        int_lock_dir = self.root / "int_lock_state"
        int_lock_dir.mkdir(mode=0o700)
        with (patch.object(session_broker, "check_devbox"),
              patch.object(session_broker, "check_host"),
              patch.object(session_broker, "make_backend", return_value=_InterruptBackend(self.root / "int_state")),
              patch.object(session_broker, "SHARED_TMP", str(self.root)),
              patch.object(session_broker, "_verify_pod_with_containers", side_effect=fake_verify_pod)):
            before_dirs = set(self.root.glob("oc-chat-*"))
            with self._scratch_account():
                rc = session_broker.run_interactive_session(
                    spec, _Term(), config_dir=empty_cfg_dir, lock_dir=int_lock_dir,
                )
            after_dirs = set(self.root.glob("oc-chat-*"))
        self.assertEqual(rc, 130)
        self.assertEqual(after_dirs, before_dirs)

    def test_reciprocal_p1_selection_fence_same_label_and_write_critical_section(self):
        import pwd
        from unittest.mock import patch
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.profile_backend import ProfileBackend
        from oc_openai.cli import RouteUnavailable
        from oc_openai.session_broker import _SessionJob
        from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier

        def _forbid_host_browser(url):
            raise AssertionError(f"unit test attempted to open host browser: {url}")

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        self.enterContext(patch("oc_openai.connection._open_host_browser", side_effect=_forbid_host_browser))

        # 1. Connection.interactive_responses runs authorization -> store.lock -> before_send -> write atomically.
        order = []
        state_dir = scratch / "fence_conn"
        verifier = FixtureVerifier()
        transport = FixtureTransport()
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")

        @contextlib.contextmanager
        def ordered_responses(body, access, cancellation, dispatch, **kwargs):
            def write():
                order.append("write")
                return "ok"
            dispatch(write)
            yield iter([
                {"type": "response.created", "response": {"id": "resp_f1", "status": "in_progress"}},
                {"type": "response.completed", "response": {"id": "resp_f1", "status": "completed", "output": []}},
            ])

        transport.responses = ordered_responses
        conn = Connection(
            state_dir, transport=transport, verifier=verifier,
            browser=FixtureBrowser(), host_probe=lambda: host,
        )
        binding = conn.connect()

        @contextlib.contextmanager
        def auth_ctx():
            order.append("auth_enter")
            try:
                yield
            finally:
                order.append("auth_exit")

        def check_inside_lock():
            order.append("before_write")

        body = {"model": "gpt-6.2-sol", "stream": True, "store": False,
                "input": [{"role": "user", "content": "hi"}]}
        with conn.interactive_responses(binding, body, check_inside_lock, authorization=auth_ctx) as events:
            list(events)
        self.assertEqual(order, ["auth_enter", "before_write", "write", "auth_exit"])

        # 2. Same-label select() is refused while an interactive session lease is active.
        prof_dir = scratch / "fence_profiles"
        shared_verifier = FixtureVerifier()
        shared_transport = FixtureTransport()
        backend = ProfileBackend(
            prof_dir,
            connection=lambda d: Connection(
                d, transport=shared_transport, verifier=shared_verifier,
                browser=FixtureBrowser(), host_probe=lambda: host,
            ),
        )
        backend.connect("personal")
        label, epoch, _pconn, pbinding = backend.active_connection()
        job_dir = Path(tempfile.mkdtemp(prefix="oc-chat-", dir="/tmp"))
        self.addCleanup(lambda: job_dir.exists() and shutil.rmtree(job_dir, ignore_errors=True))
        job = _SessionJob(job_dir, "inc_" + "1" * 32)
        job.prepare({"model": "local/gpt-6.2-sol"})
        self.addCleanup(job.revoke)
        with backend.session_lease(label, epoch, pbinding, job):
            with self.assertRaises(RouteUnavailable):
                backend.select("personal")
            job.revoke()

        # 3. Mid-stream revocation before finalize() withholds buffered function_call frames.
        selected = [True]

        def revoke_after_completed(_body):
            yield {"type": "response.created", "response": {"id": "resp_rev", "status": "in_progress"}}
            yield {"type": "response.output_item.done", "output_index": 0,
                   "item": {"type": "function_call", "call_id": "call_rev", "name": "bash", "arguments": "{}"}}
            yield {"type": "response.completed", "response": {
                "id": "resp_rev", "status": "completed",
                "output": [{"type": "function_call", "call_id": "call_rev", "name": "bash",
                            "arguments": "{}", "status": "completed"}],
            }}
            selected[0] = False

        sock_rev = self.root / "provider_rev.sock"
        broker_rev = SessionBroker(
            socket_path=sock_rev, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(revoke_after_completed), binding=object(),
            models=("gpt-6.2-sol",), profile_label="personal", usage_dir=self.usage_dir,
            policy=SessionPolicy(
                exposure_dir=self.usage_dir, is_selected=lambda: selected[0],
                request_budget=_l1_test_budget(), **_l2_test_hold(self.usage_dir),
            ),
        )
        broker_rev.start()
        self.addCleanup(broker_rev.close)
        req_body = json.dumps({
            **body,
            "tools": [{"type": "function", "name": "bash", "parameters": {"type": "object"}}],
        }).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(req_body)}\r\n\r\n"
        ).encode("ascii") + req_body
        raw_rev = _send_via_relay(sock_rev, self.lease, self.proof, req)
        self.assertNotIn(b"call_rev", raw_rev)
        self.assertFalse(raw_rev.endswith(b"0\r\n\r\n"))

    def test_live_e2e_regressions_real_selected_fence_poststart_mounts_and_chromium_selinux(self):
        import pwd
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.profile_backend import ProfileBackend
        from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier

        # 1. Post-start Podman clears Mounts[].Mode from "Z" to ""; accept "" and "Z", still reject "z".
        job_root = self.root / "mnt_job"
        job_root.mkdir(mode=0o700)
        mnt_job = session_broker._SessionJob(job_root, "inc_" + "2" * 32)
        mnt_job.prepare({"model": "local/gpt-6.2-sol"})
        self.addCleanup(mnt_job.revoke)
        mounts = [
            {"Destination": dst, "Type": "bind", "Source": str(src), "RW": False,
             "Mode": "", "Propagation": "rprivate", "Options": ["nosuid", "nodev", "noexec", "rbind"]}
            for dst, src in (
                ("/source", mnt_job.source_dir),
                ("/provider", mnt_job.provider_socket.parent),
                ("/grant", mnt_job.grant),
                ("/proof", mnt_job.proof_file.parent),
            )
        ]
        session_broker._verify_relay_mounts({"Mounts": mounts}, mnt_job)
        mounts[0]["Mode"] = "z"
        with self.assertRaises(RuntimeError):
            session_broker._verify_relay_mounts({"Mounts": mounts}, mnt_job)

        # 2. Sibling oc-chromium custom SELinux type (oc_chromium.process) extracts MCS pair cleanly.
        self.assertEqual(
            session_broker._mcs_pair("system_u:system_r:oc_chromium.process:s0:c99,c993", allow_custom_type=True),
            {99, 993},
        )
        self.assertIsNone(session_broker._mcs_pair("system_u:system_r:oc_chromium.process:s0:c99,c993"))

        # 3. Real ProfileBackend.selected_fence + active_selection in SessionBroker never self-deadlocks flock.
        def _forbid_host_browser(url):
            raise AssertionError(f"unit test attempted to open host browser: {url}")

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        self.enterContext(patch("oc_openai.connection._open_host_browser", side_effect=_forbid_host_browser))
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        shared_verifier = FixtureVerifier()
        shared_transport = FixtureTransport()

        @contextlib.contextmanager
        def ok_responses(body, access, cancellation, dispatch, **kwargs):
            dispatch(lambda: "sent")
            yield iter([
                {"type": "response.created", "response": {"id": "resp_real_fence", "status": "in_progress"}},
                {"type": "response.output_text.delta", "delta": "ok"},
                {"type": "response.completed", "response": {
                    "id": "resp_real_fence", "status": "completed", "output": [],
                    "usage": {"input_tokens": 2, "output_tokens": 1, "total_tokens": 3},
                }},
            ])

        shared_transport.responses = ok_responses
        backend = ProfileBackend(
            scratch / "real_fence_profiles",
            connection=lambda d: Connection(
                d, transport=shared_transport, verifier=shared_verifier,
                browser=FixtureBrowser(), host_probe=lambda: host,
            ),
        )
        backend.connect("personal")
        label, epoch, conn, binding = backend.active_connection()
        sock_real = self.root / "provider_real_fence.sock"
        broker_real = SessionBroker(
            socket_path=sock_real, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=conn, binding=binding, models=("gpt-6.2-sol",),
            profile_label=label, usage_dir=backend._state,
            policy=SessionPolicy(
                exposure_dir=backend._state,
                authorization=lambda: backend.selected_fence(label, epoch),
                is_selected=lambda: backend.active_selection() == (label, epoch),
                request_budget=_l1_test_budget(), **_l2_test_hold(backend._state),),
        )
        broker_real.start()
        self.addCleanup(broker_real.close)
        body = json.dumps({
            "model": "gpt-6.2-sol", "stream": True, "store": False,
            "tools": [{"type": "function", "name": "bash", "parameters": {"type": "object"}}],
            "input": [{"role": "user", "content": "hi"}],
        }).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        raw = _send_via_relay(sock_real, self.lease, self.proof, req)
        self.assertIn(b"200 OK", raw)
        self.assertIn(b"response.completed", raw)

    def test_reciprocal_r2_exposure_lock_spans_first_write_and_blocks_concurrent_reservation(self):
        import pwd
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.exposure import ExposureError, ExposureLedger, Phase, Slot, binding_digest
        from oc_openai.profile_backend import ProfileBackend
        from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier

        def _forbid_host_browser(url):
            raise AssertionError(f"unit test attempted to open host browser: {url}")

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        self.enterContext(patch("oc_openai.connection._open_host_browser", side_effect=_forbid_host_browser))
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        shared_verifier = FixtureVerifier()
        shared_transport = FixtureTransport()
        lock_contested = []
        state_holder = []

        @contextlib.contextmanager
        def checking_responses(body, access, cancellation, dispatch, **kwargs):
            def write():
                ledger = ExposureLedger(state_holder[0])
                slot = Slot("a" * 32, binding_digest("a" * 43, "b" * 43), Phase.ORCHESTRATOR)
                try:
                    ledger.reserve(slot)
                    lock_contested.append("UNLOCKED_RACE")
                except ExposureError as exc:
                    lock_contested.append(exc.args[0])
                return "sent"

            dispatch(write)
            yield iter([
                {"type": "response.created", "response": {"id": "resp_lock", "status": "in_progress"}},
                {"type": "response.completed", "response": {"id": "resp_lock", "status": "completed", "output": []}},
            ])

        shared_transport.responses = checking_responses
        backend = ProfileBackend(
            scratch / "exp_fence_profiles",
            connection=lambda d: Connection(
                d, transport=shared_transport, verifier=shared_verifier,
                browser=FixtureBrowser(), host_probe=lambda: host,
            ),
        )
        backend.connect("personal")
        state_holder.append(backend._state)
        label, epoch, conn, binding = backend.active_connection()
        sock_exp = self.root / "provider_exp_fence.sock"
        broker = SessionBroker(
            socket_path=sock_exp, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=conn, binding=binding, models=("gpt-6.2-sol",),
            profile_label=label, usage_dir=backend._state,
            policy=SessionPolicy(
                exposure_dir=backend._state,
                authorization=lambda: backend.selected_fence(label, epoch),
                is_selected=lambda: backend.active_selection() == (label, epoch),
                request_budget=_l1_test_budget(), **_l2_test_hold(backend._state),),
        )
        broker.start()
        self.addCleanup(broker.close)
        body = json.dumps({"model": "gpt-6.2-sol", "stream": True, "store": False,
                           "input": [{"role": "user", "content": "hi"}]}).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        raw = _send_via_relay(sock_exp, self.lease, self.proof, req)
        self.assertIn(b"response.completed", raw)
        # During write(), exposure.lock MUST have been held so concurrent reserve() failed closed.
        self.assertEqual(lock_contested, ["exposure_lock_busy"])
        # Once write() finishes, exposure.lock is released cleanly.
        ExposureLedger(backend._state).reserve(Slot("b" * 32, binding_digest("a" * 43, "b" * 43), Phase.ORCHESTRATOR))

    def test_reciprocal_r2_mid_batch_revocation_withholds_remaining_terminal_tool_frames(self):
        selected = [True]

        def two_tool_events(_body):
            yield {"type": "response.created", "response": {"id": "resp_mb", "status": "in_progress"}}
            yield {"type": "response.output_item.added", "output_index": 0,
                   "item": {"id": "fc_mb_1", "type": "function_call", "call_id": "call_first",
                            "name": "read", "arguments": ""}}
            yield {"type": "response.output_item.done", "output_index": 0,
                   "item": {"id": "fc_mb_1", "type": "function_call", "call_id": "call_first",
                            "name": "read", "arguments": '{"p":"a"}', "status": "completed"}}
            yield {"type": "response.output_item.done", "output_index": 1,
                   "item": {"id": "fc_mb_2", "type": "function_call", "call_id": "call_SECOND_WITHHELD",
                            "name": "edit", "arguments": '{"p":"b"}', "status": "completed"}}
            yield {"type": "response.completed", "response": {
                "id": "resp_mb", "status": "completed",
                "output": [
                    {"id": "fc_mb_1", "type": "function_call", "call_id": "call_first",
                     "name": "read", "arguments": '{"p":"a"}', "status": "completed"},
                    {"id": "fc_mb_2", "type": "function_call", "call_id": "call_SECOND_WITHHELD",
                     "name": "edit", "arguments": '{"p":"b"}', "status": "completed"},
                ],
            }}

        from oc_openai import session_broker
        orig_encode = session_broker.encode_chunk

        def revoke_after_first_tool_frame(payload):
            chunk = orig_encode(payload)
            if b"call_first" in payload:
                selected[0] = False
            return chunk

        sock_mb = self.root / "provider_midbatch.sock"
        broker = SessionBroker(
            socket_path=sock_mb, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(two_tool_events), binding=object(),
            models=("gpt-6.2-sol",), profile_label="personal", usage_dir=self.usage_dir,
            policy=SessionPolicy(
                exposure_dir=self.usage_dir, is_selected=lambda: selected[0],
                request_budget=_l1_test_budget(), **_l2_test_hold(self.usage_dir),
            ),
        )
        broker.start()
        self.addCleanup(broker.close)

        body = json.dumps({
            "model": "gpt-6.2-sol", "stream": True, "store": False,
            "tools": [
                {"type": "function", "name": "read", "parameters": {"type": "object"}},
                {"type": "function", "name": "edit", "parameters": {"type": "object"}},
            ],
            "input": [{"role": "user", "content": "hi"}],
        }).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        with patch.object(session_broker, "encode_chunk", side_effect=revoke_after_first_tool_frame):
            raw = _send_via_relay(sock_mb, self.lease, self.proof, req)
            _wait_broker_idle(broker)
        self.assertNotIn(b"call_SECOND_WITHHELD", raw)
        self.assertNotIn(b"response.completed", raw)
        self.assertFalse(raw.endswith(b"0\r\n\r\n"))

    def test_reciprocal_r2_recovery_receipt_requires_matching_predecessor(self):
        from hashlib import sha256
        from oc_openai.exposure import ExposureError, ExposureLedger, binding_digest

        b_hash = binding_digest("a" * 43, "b" * 43)
        rec_dir = self.root / "pred_check"
        rec_dir.mkdir(mode=0o700)
        ledger = ExposureLedger(rec_dir)

        canary_payload = {
            "run_id": "a" * 32, "binding": b_hash, "model": "gpt-6.2-sol", "history_digest": "0" * 64,
            "max_input": 922_000, "max_output": 128_000, "actual": None,
            "outcome": "unsettled", "delivered": False,
        }
        canary_raw = json.dumps(canary_payload, sort_keys=True).encode("ascii")
        canary_digest = sha256(canary_raw).hexdigest()
        recovery_payload = {
            "run_id": "b" * 32, "binding": b_hash, "model": "gpt-6.2-sol", "history_digest": "0" * 64,
            "max_input": 922_000, "max_output": 128_000, "actual": [10, 5],
            "outcome": "ok_settled", "delivered": True,
            "prior_canary_run_id": "a" * 32, "prior_canary_digest": canary_digest,
        }

        rec_path = rec_dir / "canary-recovery.json"
        rec_path.write_text(json.dumps(recovery_payload), encoding="ascii")
        rec_path.chmod(0o600)

        # 1. Missing canary.json predecessor MUST fail closed (never pass inspection).
        with self.assertRaisesRegex(ExposureError, "invalid_exposure_record"):
            ledger.inspect_hold()

        # 2. Mismatched predecessor digest or run_id MUST fail closed.
        canary_path = rec_dir / "canary.json"
        canary_path.write_bytes(json.dumps({**canary_payload, "run_id": "c" * 32}).encode("ascii"))
        canary_path.chmod(0o600)
        with self.assertRaisesRegex(ExposureError, "invalid_exposure_record"):
            ledger.inspect_hold()

        # 3. Already-settled canary.json with matching digest still mismatches unsettled precondition.
        settled_canary = {**canary_payload, "actual": [5, 2], "outcome": "ok_settled", "delivered": True}
        settled_raw = json.dumps(settled_canary, sort_keys=True).encode("ascii")
        canary_path.write_bytes(settled_raw)
        rec_path.write_text(
            json.dumps({**recovery_payload, "prior_canary_digest": sha256(settled_raw).hexdigest()}),
            encoding="ascii",
        )
        with self.assertRaisesRegex(ExposureError, "invalid_exposure_record"):
            ledger.inspect_hold()

        # 4. Exact matching unsettled canary.json predecessor passes inspection and reports blocked=True.
        canary_path.write_bytes(canary_raw)
        rec_path.write_text(json.dumps(recovery_payload), encoding="ascii")
        hold = ledger.inspect_hold()
        self.assertTrue(hold.blocked)
        self.assertEqual((hold.file_count, hold.unsettled_count), (2, 1))

        # 5. Orphan diagnostic.json without exposure.json also fails closed.
        diag_dir = self.root / "orphan_diag"
        diag_dir.mkdir(mode=0o700)
        diag_path = diag_dir / "diagnostic.json"
        diag_path.write_text(json.dumps({
            "original_run": "1" * 32, "binding": b_hash, "run": "2" * 32,
            "phase": "orchestrator", "max_input": 922_000, "max_output": 128_000, "actual": [5, 5],
        }), encoding="ascii")
        diag_path.chmod(0o600)
        diag_ledger = ExposureLedger(diag_dir)
        with self.assertRaisesRegex(ExposureError, "invalid_exposure_record"):
            diag_ledger.inspect_hold()

    def test_reciprocal_r2_stalled_peer_never_holds_locks_during_fenced_send(self):
        auth_lock = threading.Lock()
        auth_acquires = []

        @contextlib.contextmanager
        def tracked_auth():
            auth_lock.acquire()
            try:
                yield
            finally:
                auth_lock.release()

        broker = SessionBroker(
            socket_path=self.sock_path, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(lambda _b: iter(())), binding=object(),
            models=("gpt-6.2-sol",), profile_label="personal", usage_dir=self.usage_dir,
            policy=SessionPolicy(
                exposure_dir=self.usage_dir, authorization=tracked_auth,
                request_budget=_l1_test_budget(), **_l2_test_hold(self.usage_dir),
            ),
        )

        # Create a stalled Unix socket pair whose peer stops reading so a large payload fills the kernel buffer.
        writer, reader = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(writer.close)
        self.addCleanup(reader.close)
        with contextlib.suppress(OSError):
            writer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        writer.settimeout(5)

        errors = []
        started = threading.Event()

        def run_send():
            started.set()
            try:
                broker._send_fenced(writer, b"x" * (1024 * 1024))
            except Exception as exc:
                errors.append(exc)

        t = threading.Thread(target=run_send, daemon=True)
        t.start()
        self.assertTrue(started.wait(1))
        time.sleep(0.05)

        # Concurrent auth + lease lock acquisition (simulating disconnect / revocation) MUST NOT stall!
        t0 = time.monotonic()
        acquired = auth_lock.acquire(timeout=0.5)
        elapsed = time.monotonic() - t0
        if acquired:
            auth_lock.release()
            auth_acquires.append(elapsed)
        self.assertTrue(acquired, "stalled peer held authorization lock across blocking socket send")
        self.assertLess(elapsed, 0.5)

        # Mid-write revocation must abort _send_fenced promptly instead of waiting 5 seconds.
        t_rev = time.monotonic()
        broker._revoked.set()
        t.join(1.5)
        self.assertFalse(t.is_alive(), "_send_fenced did not abort promptly on mid-write revocation")
        self.assertLess(time.monotonic() - t_rev, 1.0)
        self.assertEqual(len(errors), 1)
        self.assertEqual(getattr(errors[0], "code", None), "session_revoked")

    def test_reciprocal_r3_first_write_holds_lease_fence_revocation_wins_and_canary_e2e_blocks(self):
        import pwd
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.exposure import binding_digest
        from oc_openai.profile_backend import ProfileBackend
        from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier

        def _forbid_host_browser(url):
            raise AssertionError(f"unit test attempted to open host browser: {url}")

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        self.enterContext(patch("oc_openai.connection._open_host_browser", side_effect=_forbid_host_browser))
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        shared_verifier = FixtureVerifier()
        shared_transport = FixtureTransport()
        writes = []
        lease_lock_held = []

        @contextlib.contextmanager
        def checking_responses(body, access, cancellation, dispatch, **kwargs):
            def write():
                writes.append("write")
                fd = os.open(self.lease.directory / "lock", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        lease_lock_held.append(False)
                    except BlockingIOError:
                        lease_lock_held.append(True)
                finally:
                    os.close(fd)
                return "sent"

            dispatch(write)
            yield iter([
                {"type": "response.created", "response": {"id": "resp_lf", "status": "in_progress"}},
                {"type": "response.completed", "response": {"id": "resp_lf", "status": "completed", "output": []}},
            ])

        shared_transport.responses = checking_responses
        backend = ProfileBackend(
            scratch / "lease_fence_profiles",
            connection=lambda d: Connection(
                d, transport=shared_transport, verifier=shared_verifier,
                browser=FixtureBrowser(), host_probe=lambda: host,
            ),
        )
        backend.connect("personal")
        label, epoch, conn, binding = backend.active_connection()
        sock_lf = self.root / "provider_lf.sock"
        broker = SessionBroker(
            socket_path=sock_lf, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=conn, binding=binding, models=("gpt-6.2-sol",),
            profile_label=label, usage_dir=backend._state,
            policy=SessionPolicy(
                exposure_dir=backend._state,
                authorization=lambda: backend.selected_fence(label, epoch),
                is_selected=lambda: backend.active_selection() == (label, epoch),
                request_budget=_l1_test_budget(), **_l2_test_hold(backend._state),),
        )
        broker.start()
        self.addCleanup(broker.close)
        body = json.dumps({"model": "gpt-6.2-sol", "stream": True, "store": False,
                           "input": [{"role": "user", "content": "hi"}]}).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body

        # 1. Active turn MUST hold the job grant lock across the first provider write.
        raw_ok = _send_via_relay(sock_lf, self.lease, self.proof, req)
        self.assertIn(b"response.completed", raw_ok)
        self.assertEqual(lease_lock_held, [True])
        self.assertEqual(len(writes), 1)

        # 2. Unsettled canary-e2e.json MUST block first dispatch with 0 upstream writes.
        e2e_path = backend._state / "canary-e2e.json"
        e2e_path.write_text(json.dumps({
            "run_id": "a" * 32, "binding": binding_digest("a" * 43, "b" * 43), "model": "gpt-6.2-sol",
            "history_digest": "0" * 64, "max_input": 922_000, "max_output": 128_000,
            "actual": None, "outcome": "unsettled", "delivered": False,
        }), encoding="ascii")
        e2e_path.chmod(0o600)
        raw_e2e = _send_via_relay(sock_lf, self.lease, self.proof, req)
        self.assertIn(b"403 Forbidden", raw_e2e)
        self.assertEqual(len(writes), 1)
        e2e_path.unlink()

        # 3. Revocation winning the lease fence before first write records 0 additional upstream writes.
        rev_win_root = self.root / "rev_win_root"
        rev_win_root.mkdir(mode=0o700)
        lease2, life_fd2 = _make_lease(rev_win_root)
        self.addCleanup(lambda: os.close(life_fd2))
        sock_rw = self.root / "provider_rw.sock"
        broker_rw = SessionBroker(
            socket_path=sock_rw, relay_proof=self.proof, worker_token=self.worker_token,
            lease=lease2, connection=conn, binding=binding, models=("gpt-6.2-sol",),
            profile_label=label, usage_dir=backend._state,
            policy=SessionPolicy(
                exposure_dir=backend._state,
                authorization=lambda: backend.selected_fence(label, epoch),
                is_selected=lambda: backend.active_selection() == (label, epoch),
                request_budget=_l1_test_budget(), **_l2_test_hold(backend._state),),
        )
        broker_rw.start()
        self.addCleanup(broker_rw.close)

        results = []
        with lease2.fence():
            t = threading.Thread(target=lambda: results.append(_send_via_relay(sock_rw, lease2, self.proof, req)))
            t.start()
            time.sleep(0.1)
            terminal = relay_mod.grant_record("inc_" + "a" * 32, 1, False)
            (lease2.directory / "state").write_bytes(terminal)
            (lease2.directory / "state").chmod(0o600)
        t.join(5)
        self.assertEqual(len(writes), 1, "revocation won the lease fence yet provider write still executed")
        self.assertEqual(len(results), 1)
        self.assertNotIn(b"response.completed", results[0])

    def test_multi_instance_isolation_single_slot_revocation_and_lockouts(self):
        import pwd
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.cli import RouteUnavailable
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.profile_backend import ProfileBackend
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec
        from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier

        def _forbid_host_browser(url):
            raise AssertionError(f"unit test attempted to open host browser: {url}")

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        self.enterContext(patch("oc_openai.connection._open_host_browser", side_effect=_forbid_host_browser))

        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        writes_by_dir: dict[Path, int] = {}
        sent_by_dir: dict[Path, list] = {}
        shared_verifier = FixtureVerifier()

        def _make_conn(directory: Path):
            transport = FixtureTransport()
            transport.user = f"user-{directory.name}"
            browser = FixtureBrowser()
            browser.client = f"oaiapp_{directory.name}"

            @contextlib.contextmanager
            def fake_responses(body, access, cancellation, dispatch, **kwargs):
                sent_by_dir.setdefault(directory, []).append(body["input"])

                def write():
                    writes_by_dir[directory] = writes_by_dir.get(directory, 0) + 1
                    return "ok"
                dispatch(write)
                yield iter([
                    {"type": "response.created", "response": {"id": f"resp_{directory.name}", "status": "in_progress"}},
                    {"type": "response.output_item.added", "output_index": 0,
                     "item": {"id": f"rs_{directory.name}", "type": "reasoning", "summary": []}},
                    {"type": "response.output_item.done", "output_index": 0,
                     "item": {"id": f"rs_{directory.name}", "type": "reasoning", "summary": [],
                              "encrypted_content": f"enc_{directory.name}"}},
                    {"type": "response.completed", "response": {
                        "id": f"resp_{directory.name}", "status": "completed",
                        "output": [{"id": f"rs_{directory.name}", "type": "reasoning", "summary": [],
                                    "encrypted_content": f"enc_{directory.name}"}],
                        "usage": {"input_tokens": 5, "output_tokens": 2, "total_tokens": 7},
                    }},
                ])

            transport.responses = fake_responses
            return Connection(
                directory, transport=transport, verifier=shared_verifier,
                browser=browser, host_probe=lambda: host,
            )

        prof_dir = scratch / "multi_profiles"
        backend = ProfileBackend(prof_dir, connection=_make_conn)
        backend.connect("personal")
        backend.connect("work")

        adapter = OpenAISessionAdapter(backend)
        pref_a = adapter.preflight_instance(ProviderInstanceSpec("openai", "personal", True, "subscription"))
        pref_b = adapter.preflight_instance(ProviderInstanceSpec("openai", "work", True, "subscription"))
        self.assertEqual(pref_a.readiness.value, "ready")
        self.assertEqual(pref_b.readiness.value, "ready")

        stop_event = threading.Event()
        coordinator = session_broker._SessionSlotCoordinator(stop_event)
        removed_relays: list[str] = []

        def fake_remove(cid: str):
            removed_relays.append(cid)

        tok_a = "tok-personal-" + "a" * 24
        tok_b = "tok-work-" + "b" * 24
        slot_a_root = Path(tempfile.mkdtemp(prefix="oc-chat-", dir="/tmp"))
        slot_b_root = Path(tempfile.mkdtemp(prefix="oc-chat-", dir="/tmp"))
        self.addCleanup(lambda: shutil.rmtree(slot_a_root, ignore_errors=True))
        self.addCleanup(lambda: shutil.rmtree(slot_b_root, ignore_errors=True))
        slot_a_cm = adapter.open_slot(
            pref_a, slot_index=0, slot_root=slot_a_root, port=8401,
            worker_token=tok_a, acknowledged_exposure_digest=None, on_revoke=coordinator.on_revoke,
         request_budget=_l1_test_budget(),)
        slot_b_cm = adapter.open_slot(
            pref_b, slot_index=1, slot_root=slot_b_root, port=8402,
            worker_token=tok_b, acknowledged_exposure_digest=None, on_revoke=coordinator.on_revoke,
         request_budget=_l1_test_budget(),)
        with patch.object(session_broker, "_remove_container_verified", side_effect=fake_remove):
            handle_a = slot_a_cm.__enter__()
            handle_b = slot_b_cm.__enter__()
            coordinator.register_slot(slot_a_cm, handle_a)
            coordinator.register_slot(slot_b_cm, handle_b)
            coordinator.record_container("1" * 64, slot_index=0)
            coordinator.record_container("2" * 64, slot_index=1)
            handle_a.job.activate()
            handle_b.job.activate()
            try:
                body = json.dumps({
                    "model": "gpt-6.2-sol", "stream": True, "store": False,
                    "input": [{"role": "user", "content": "hi"}],
                }).encode()
                req_a = (
                    f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
                    f"Authorization: Bearer {tok_a}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n"
                ).encode("ascii") + body

                # 1. Wrong Host header (8401 on slot B=8402) returns 403; cross-slot token A with Host 8402 returns 401.
                wrong_host = _send_via_relay(handle_b.job.provider_socket, handle_b.job.lease, handle_b.job.relay_proof, req_a)
                self.assertIn(b"403 Forbidden", wrong_host)
                req_a_on_b_host = (
                    f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8402\r\n"
                    f"Authorization: Bearer {tok_a}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n"
                ).encode("ascii") + body
                replay_resp = _send_via_relay(handle_b.job.provider_socket, handle_b.job.lease, handle_b.job.relay_proof, req_a_on_b_host)
                self.assertIn(b"401 Unauthorized", replay_resp)
                self.assertEqual(writes_by_dir, {})

                # 2. Both slots serve isolated turns; slot B never looks up a vault handle of slot A,
                #    it leaves the item out.
                resp_a = _send_via_relay(handle_a.job.provider_socket, handle_a.job.lease, handle_a.job.relay_proof, req_a)
                self.assertIn(b"response.completed", resp_a)
                marker = b'"encrypted_content":"oc_rs_'
                start = resp_a.index(marker) + len(b'"encrypted_content":"')
                handle_from_a = resp_a[start:resp_a.index(b'"', start)].decode("ascii")

                cross_vault_body = json.dumps({
                    "model": "gpt-6.2-sol", "stream": True, "store": False,
                    "input": [
                        {"type": "reasoning", "id": "rs_local_1", "summary": [], "encrypted_content": handle_from_a},
                        {"role": "user", "content": "continue"},
                    ],
                }).encode()
                req_cross = (
                    f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8402\r\n"
                    f"Authorization: Bearer {tok_b}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(cross_vault_body)}\r\n\r\n"
                ).encode("ascii") + cross_vault_body
                resp_cross = _send_via_relay(handle_b.job.provider_socket, handle_b.job.lease, handle_b.job.relay_proof, req_cross)
                self.assertIn(b"response.completed", resp_cross)
                self.assertEqual(list(sent_by_dir.values())[1:],
                                 [[[{"type": "message", "role": "user", "content": "continue"}]]])
                record = (prof_dir / "session_usage.jsonl").read_text()
                self.assertEqual([json.loads(line)["reasoning_left_out"] for line in record.splitlines()], [0, 1])
                for secret in (handle_from_a, "rs_local", "enc_"):
                    self.assertNotIn(secret, record)

                # 3. select() refused while active leases exist.
                with self.assertRaises(RouteUnavailable):
                    backend.select("personal")

                # 4. Targeted disconnect("work") retires ONLY slot B while slot A keeps serving cleanly!
                backend.disconnect("work")
                deadline = time.monotonic() + 3.0
                while "2" * 64 not in removed_relays and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertIn("2" * 64, removed_relays)
                self.assertFalse(stop_event.is_set(), "disconnecting one slot must not stop the remaining slot")

                # 5. Even with active=None (work was active and disconnected), connect("third") MUST be refused
                #    while personal still holds an active lease!
                with self.assertRaises(RouteUnavailable):
                    backend.connect("third")

                # Slot A still serves turns cleanly after slot B was disconnected.
                resp_a2 = _send_via_relay(handle_a.job.provider_socket, handle_a.job.lease, handle_a.job.relay_proof, req_a)
                self.assertIn(b"response.completed", resp_a2)

                # 6. Disconnecting the final remaining slot sets stop_event and retires relay A.
                backend.disconnect("personal")
                self.assertTrue(stop_event.wait(3.0))
            finally:
                self.assertIsNone(coordinator.teardown_all(None))
        self.assertIn("1" * 64, removed_relays)

    def test_mini_mode_agent_args_and_launcher_flags_and_ports(self):
        from oc_openai import session_broker

        spec = self._valid_spec(instance="work")
        cfg_path = session_broker._write_session_opencode_config(self.root, {})
        xdg_dir = self.root / "opencode-xdg"

        args_full = session_broker._build_agent_args(spec, cfg_path, xdg_dir, ui_mode="full")
        args_mini = session_broker._build_agent_args(spec, cfg_path, xdg_dir, ui_mode="mini")
        self.assertEqual(args_full[-2:], [spec["agent_image"], "--standalone"])
        self.assertEqual(args_mini[-3:], [spec["agent_image"], "mini", "--standalone"])
        for env_flag in (
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "OPENCODE_CONFIG=/etc/opencode/opencode.json",
            "OPENCODE_CONFIG_PROJECT_DISABLE=true",
            "OPENCODE_DISABLE_MODELS_FETCH=true",
            "OPENCODE_DISABLE_FREE_MODELS=true",
            "OPENCODE_DISABLE_AUTOUPDATE=true",
            "OPENCODE_DISABLE_CLAUDE_CODE=true",
            "XDG_CONFIG_HOME=/etc/opencode-xdg",
            "BASH_ENV=/etc/opencode-xdg/restore-xdg.sh",
            "ENV=/etc/opencode-xdg/restore-xdg.sh",
        ):
            self.assertIn(env_flag, args_full)
            self.assertIn(env_flag, args_mini)
        self.assertIn(f"{xdg_dir}:/etc/opencode-xdg:ro,Z,nosuid,nodev,noexec", args_full)
        self.assertIn(f"{xdg_dir}:/etc/opencode-xdg:ro,Z,nosuid,nodev,noexec", args_mini)
        with self.assertRaises(ValueError):
            session_broker._build_agent_args(spec, cfg_path, xdg_dir, ui_mode="invalid")

        # Reserved relay instance names rejected in _validate_spec; ports 8401..8416 forbidden.
        for bad_inst in ("relay", "relay-0", "relay-15"):
            bad_spec = self._valid_spec(instance=bad_inst)
            with self.assertRaises(ValueError):
                session_broker._validate_spec(bad_spec)
        for port in (8401, 8402, 8416):
            with self.assertRaisesRegex(RuntimeError, "forbidden port"):
                session_broker._parse_pod_port_bindings(
                    f"{port}/tcp", [{"HostIp": "127.0.0.1", "HostPort": str(port)}], allow_postgres=False,
                )

        # Launcher CLI validation for --mini, --no-mini, --provider KIND/LABEL, -i relay-0, and -P 8416.
        script = self.root / "oc-sandbox"
        shutil.copy2(SOURCE / "oc-sandbox", script)
        launcher_uses_only_home(script)
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.root / "cli_home")}
        (self.root / "cli_home").mkdir(mode=0o700, exist_ok=True)
        for argv, expected in (
            (["--mini", "--no-mini"], "only be specified once"),
            (["--mini", "-n"], "cannot be combined"),
            (["--no-mini", "-d"], "cannot be combined"),
            (["--provider", "openai/Bad_Label"], "invalid provider instance label"),
            (["-i", "relay-0", "-n"], "invalid instance name"),
            (["-P", "8416", "-n"], "refusing to publish pod port 8416"),
        ):
            res = subprocess.run(
                ["bash", str(script), *argv],
                env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(res.returncode, 2, f"argv={argv} stderr={res.stderr}")
            self.assertIn(expected, res.stderr)

    def _make_real_profile_backend(self, state_dir: Path):
        from unittest.mock import patch
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.profile_backend import ProfileBackend
        from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier

        def _forbid_host_browser(url):
            raise AssertionError(f"unit test attempted to open host browser: {url}")

        self.enterContext(patch("oc_openai.connection._open_host_browser", side_effect=_forbid_host_browser))
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        shared_verifier = FixtureVerifier()

        def _make_conn(directory: Path):
            transport = FixtureTransport()
            transport.user = f"user-{directory.name}"
            browser = FixtureBrowser()
            browser.client = f"oaiapp_{directory.name}"
            return Connection(
                directory, transport=transport, verifier=shared_verifier,
                browser=browser, host_probe=lambda: host,
            )

        return ProfileBackend(state_dir, connection=_make_conn)

    def test_gate4_corrupt_or_world_writable_connection_state_aborts_default_launch(self):
        import pwd
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.catalog import plan_interactive_launch
        from oc_providers.contracts import ProviderIntegrityError

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        backend = self._make_real_profile_backend(scratch / "corrupt_state_profiles")
        backend.connect("personal")
        backend.connect("work")

        view = backend.profiles.snapshot()
        work_profile = next(p for p in view.saved if p.label == "work")
        state_file = work_profile.directory / "state.json"
        original_bytes = state_file.read_bytes()

        adapter = OpenAISessionAdapter(backend)

        class _Term:
            def attended(self):
                return True
            def write(self, _text):
                pass
            def error(self, _text):
                pass
            def confirm(self, _prompt):
                return True
            def choose(self, _prompt, _options):
                return 0

        # 1. Corrupt JSON in one registration's state.json MUST abort the entire default launch.
        term = _Term()
        state_file.write_text("{corrupt-json", encoding="utf-8")
        with self.assertRaises(ProviderIntegrityError):
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="",
                cli_ui_mode="default", config=None, adapters={"openai": adapter}, terminal=term,
            )

        # 2. World-writable state.json (0o666) MUST also abort with ProviderIntegrityError.
        state_file.write_bytes(original_bytes)
        os.chmod(state_file, 0o666)
        try:
            with self.assertRaises(ProviderIntegrityError):
                plan_interactive_launch(
                    instance_name="default", cwd="construct", provider_filter="",
                    cli_ui_mode="default", config=None, adapters={"openai": adapter}, terminal=term,
                )
        finally:
            os.chmod(state_file, 0o600)

    def test_gate4_legacy_noncanonical_label_disconnect_unblocks_discovery(self):
        import pwd
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.contracts import ProviderIntegrityError

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        backend = self._make_real_profile_backend(scratch / "legacy_label_profiles")
        # Simulate a pre-existing legacy registration with uppercase + underscore (valid before I4d).
        backend.connect("legacy-seed")
        reg_state = backend._state / "profiles" / "state.json"
        data = json.loads(reg_state.read_text(encoding="utf-8"))
        data["registrations"]["Work_2"] = data["registrations"].pop("legacy-seed")
        data["active"] = "Work_2"
        reg_state.write_text(json.dumps(data), encoding="utf-8")
        reg_state.chmod(0o600)

        adapter = OpenAISessionAdapter(backend)

        with self.assertRaisesRegex(ProviderIntegrityError, "Work_2"):
            adapter.discover_instances()

        backend.disconnect("Work_2")
        backend.connect("work-2")
        discovered = adapter.discover_instances()
        self.assertEqual([spec.label for spec in discovered], ["work-2"])

    def test_gate4_real_profile_selection_disconnected_refuses_default_fallback(self):
        import pwd
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.catalog import LaunchRefusedError, plan_interactive_launch
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import ProviderInstanceSpec, SelectionState

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        backend = self._make_real_profile_backend(scratch / "tri_state_profiles")
        adapter = OpenAISessionAdapter(backend)

        cfg = ProviderConfig(
            instances=(
                ProviderInstanceSpec("openai", "backup", True, "subscription"),
                ProviderInstanceSpec("openai", "personal", True, "subscription"),
            ),
            provider_defaults={"openai": "backup"},
            launch=LaunchDefaults(),
        )

        class _Term:
            def attended(self):
                return True
            def write(self, _text):
                pass
            def error(self, _text):
                pass
            def confirm(self, _prompt):
                return True
            def choose(self, _prompt, _options):
                return 0

        # Fresh empty registry is UNSET and resolves [provider_defaults].openai -> backup (which is disconnected).
        term = _Term()
        self.assertEqual(adapter.selection_state().state, SelectionState.UNSET)
        with self.assertRaises(LaunchRefusedError) as ctx_empty:
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="openai",
                cli_ui_mode="default", config=cfg, adapters={"openai": adapter}, terminal=term,
            )
        self.assertEqual(ctx_empty.exception.code, "provider_disconnected")
        self.assertIn("openai/backup", str(ctx_empty.exception))

        # Connect backup, then personal (active), then disconnect personal -> active=None => DISCONNECTED.
        backend.connect("backup")
        backend.connect("personal")
        backend.disconnect("personal")
        self.assertEqual(adapter.selection_state().state, SelectionState.DISCONNECTED)

        # Bare `--provider openai` MUST refuse instead of silently falling back to `backup`.
        with self.assertRaises(LaunchRefusedError) as ctx_disc:
            plan_interactive_launch(
                instance_name="default", cwd="construct", provider_filter="openai",
                cli_ui_mode="default", config=cfg, adapters={"openai": adapter}, terminal=term,
            )
        self.assertEqual(ctx_disc.exception.code, "selection_disconnected")

    def test_gate4_coordinator_retains_lease_on_failed_relay_removal_and_handles_races(self):
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.connection import ConnectionError
        from oc_providers.contracts import SlotHandle

        class _FakeJob:
            def __init__(self, root: Path):
                self.root = root
                self.revoked = 0
                self.lease = None

            def revoke(self):
                self.revoked += 1

        class _FakeBroker:
            def __init__(self):
                self._revoked = threading.Event()
                self.closed = 0

            def close(self):
                self.closed += 1

        class _FakeCM:
            def __init__(self):
                self.exits = 0

            def __exit__(self, *_exc):
                self.exits += 1

        # 1. Failed relay removal MUST NOT call slot_cm.__exit__ (lease retained on disk) and MUST report error.
        stop_ev = threading.Event()
        coord = session_broker._SessionSlotCoordinator(stop_ev)
        cm = _FakeCM()
        job = _FakeJob(self.root / "slot0")
        broker = _FakeBroker()
        handle = SlotHandle(
            slot_index=0, scoped_id="openai--personal", provider_label="openai/personal",
            port=8401, job=job, broker=broker, lease=None, build_relay_args=lambda _s: ["create"],
        )
        coord.register_slot(cm, handle)
        self.assertTrue(coord.record_container("a" * 64, slot_index=0))
        with patch.object(session_broker, "_remove_container_verified", side_effect=RuntimeError("rm failed")):
            err = coord.teardown_all(None)
        self.assertIsNotNone(err)
        self.assertEqual(cm.exits, 0, "lease context manager exited despite unverified relay removal")
        self.assertEqual(job.revoked, 1)
        self.assertEqual(broker.closed, 1)

        # 2. Hung retirement thread MUST record a cleanup error in teardown_all instead of returning None.
        gate = threading.Event()
        stop_ev2 = threading.Event()
        coord2 = session_broker._SessionSlotCoordinator(stop_ev2)
        hung_thread = threading.Thread(target=gate.wait, args=(5.0,), name="oc-slot-retire-hung", daemon=True)
        hung_thread.start()
        coord2._retire_threads.append(hung_thread)
        orig_join = threading.Thread.join

        def _fast_join(thread_self, timeout=None):
            return orig_join(thread_self, timeout=0.02)

        try:
            with patch.object(threading.Thread, "join", _fast_join):
                err2 = coord2.teardown_all(None)
            self.assertIsNotNone(err2)
            self.assertIn("did not finish", str(err2))
        finally:
            gate.set()
            hung_thread.join(timeout=2.0)

        # 3. Pre-registration revocation + startup revocation race MUST prevent `podman start`.
        stop_ev3 = threading.Event()
        coord3 = session_broker._SessionSlotCoordinator(stop_ev3)
        coord3.on_revoke(0)  # Fired before register_slot!
        cm3 = _FakeCM()
        job3 = _FakeJob(self.root / "slot3")
        broker3 = _FakeBroker()
        handle3 = SlotHandle(
            slot_index=0, scoped_id="openai--personal", provider_label="openai/personal",
            port=8401, job=job3, broker=broker3, lease=None, build_relay_args=lambda _s: ["create", "relay"],
        )
        podman_calls: list[tuple] = []

        def fake_podman(*args, **_kwargs):
            podman_calls.append(args)
            if args[0] == "create":
                return subprocess.CompletedProcess(args, 0, ("b" * 64 + "\n").encode(), b"")
            return subprocess.CompletedProcess(args, 0, b"", b"")

        spec3 = self._valid_spec()
        with patch.object(session_broker, "podman", side_effect=fake_podman):
            coord3.register_slot(cm3, handle3)
            with self.assertRaisesRegex(ConnectionError, "connection_retired"):
                session_broker._start_and_verify_slot_relay(
                    spec3, "c" * 64, handle3, coord3, [], [], stop_ev3,
                )
        self.assertFalse(
            any(call[0] == "start" for call in podman_calls),
            f"podman start was called for a revoked slot: {podman_calls}",
        )
        with patch.object(session_broker, "_remove_container_verified"):
            coord3.teardown_all(None)

    def test_gate4_partial_startup_rollback_and_sibling_relay_mcs_collision(self):
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.cli import StreamTerminal
        from oc_providers.catalog import ResolvedLaunchPlan
        from oc_providers.contracts import (
            InstancePreflight,
            ProviderInstanceSpec,
            ReadinessState,
            SlotHandle,
        )

        spec = self._valid_spec()
        pod_id = "1" * 64
        relay0_id = "2" * 64
        relay1_id = "3" * 64

        # 1. Sibling relay MCS collision between slot 0 and slot 1 MUST raise RuntimeError.
        mcs_dir = self.root / "mcs_slot1"
        mcs_dir.mkdir(mode=0o700)
        job1 = session_broker._SessionJob(mcs_dir, "inc_" + "e" * 32)
        job1.prepare(config_payload=None)
        self.addCleanup(job1.revoke)
        shared_label = "system_u:system_r:container_t:s0:c30,c40"
        mount_label = "system_u:object_r:container_file_t:s0:c30,c40"

        def fake_inspected(*args):
            if args[:2] == ("container", "inspect") and args[2] == relay1_id:
                return {
                    "Id": relay1_id,
                    "Pod": pod_id,
                    "Image": spec["relay_image"],
                    "ProcessLabel": shared_label,
                    "MountLabel": mount_label,
                    "EffectiveCaps": [],
                    "Config": {"User": "0:0"},
                    "HostConfig": {
                        "ReadonlyRootfs": True, "Privileged": False,
                        "IpcMode": "private", "PidMode": "private", "CgroupMode": "private",
                        "SecurityOpt": ["no-new-privileges", f"seccomp={spec['seccomp']}"],
                        "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}],
                    },
                    "Mounts": [
                        {"Destination": "/source", "Type": "bind", "Source": str(job1.source_dir),
                         "RW": False, "Mode": "Z", "Propagation": "rprivate", "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
                        {"Destination": "/provider", "Type": "bind", "Source": str(job1.provider_socket.parent),
                         "RW": False, "Mode": "Z", "Propagation": "rprivate", "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
                        {"Destination": "/grant", "Type": "bind", "Source": str(job1.grant),
                         "RW": False, "Mode": "Z", "Propagation": "rprivate", "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
                        {"Destination": "/proof", "Type": "bind", "Source": str(job1.proof_file.parent),
                         "RW": False, "Mode": "Z", "Propagation": "rprivate", "Options": ["ro", "Z", "nosuid", "nodev", "noexec"]},
                    ],
                }
            raise AssertionError(f"unexpected inspected: {args}")

        def fake_podman_mcs(*args, **_kwargs):
            if args[:2] == ("exec", relay1_id) and args[2] == "cat":
                return subprocess.CompletedProcess(args, 0, shared_label.encode() + b"\0", b"")
            if args[:2] == ("container", "inspect") and args[2] == relay0_id:
                return subprocess.CompletedProcess(
                    args, 0, json.dumps([{"ProcessLabel": shared_label}]).encode(), b"",
                )
            return subprocess.CompletedProcess(args, 0, b"", b"")

        with (
            patch.object(session_broker, "inspected", side_effect=fake_inspected),
            patch.object(session_broker, "podman", side_effect=fake_podman_mcs),
            patch.object(session_broker, "host_output", return_value=mount_label.encode() + b"\0"),
        ):
            with self.assertRaisesRegex(RuntimeError, "collided with sibling container"):
                session_broker._verify_relay_isolation(
                    relay1_id, spec["relay_image"], pod_id, spec["level"], job1, [relay0_id],
                    seccomp=spec["seccomp"],
                )

        # 2. Partial startup rollback: slot 0 succeeds, slot 1 fails -> relay 0 verified-removed & slot 0 exited.
        slot0_exits = []
        removed = []

        class _RollbackAdapter:
            def provider_config_entry(self, preflight, *, port, worker_token, display_label=None):
                return session_broker.build_openai_provider_entry(
                    label=display_label or preflight.spec.label,
                    port=port,
                    worker_token=worker_token,
                    models=preflight.models,
                )

            @contextlib.contextmanager
            def open_slot(self, preflight, *, slot_index, slot_root, port, worker_token, acknowledged_exposure_digest, on_revoke):
                if slot_index == 1:
                    raise RuntimeError("slot 1 boom")

                class _MiniJob:
                    def __init__(self, r):
                        self.root = r
                        self.lease = None
                    def revoke(self):
                        pass

                class _MiniBroker:
                    def __init__(self):
                        self._revoked = threading.Event()
                    def close(self):
                        pass

                try:
                    yield SlotHandle(
                        slot_index=slot_index, scoped_id=preflight.spec.scoped_id,
                        provider_label=preflight.spec.qualified_name, port=port,
                        job=_MiniJob(slot_root), broker=_MiniBroker(), lease=None,
                        build_relay_args=lambda _s: ["create"],
                    )
                finally:
                    slot0_exits.append(slot_index)

        p0 = InstancePreflight(ProviderInstanceSpec("openai", "personal", True, "subscription"), ReadinessState.READY, ("gpt-6.2-sol",))
        p1 = InstancePreflight(ProviderInstanceSpec("openai", "work", True, "subscription"), ReadinessState.READY, ("gpt-6.2-sol",))
        plan = ResolvedLaunchPlan(
            admitted=(p0, p1), excluded=(), initial_provider_id="openai--personal",
            initial_model="gpt-6.2-sol", ui_mode="full", ui_source="default",
            acknowledged_digests={},
        )
        import io
        term = StreamTerminal(io.StringIO(), io.StringIO(), io.StringIO())
        cleanup_state = {"clean": False}
        rb_root = self.root / "rb_root"
        rb_root.mkdir(mode=0o700)

        def fake_start_slot(spec_arg, pod_arg, handle, coordinator, siblings, started, stop_ev):
            coordinator.record_container(relay0_id, slot_index=handle.slot_index)
            return relay0_id

        rb_adapter = _RollbackAdapter()
        rb_stop = threading.Event()
        with (
            patch.object(session_broker, "SHARED_TMP", str(self.root)),
            patch.object(session_broker, "_verify_pod_with_containers", return_value=(pod_id, [])),
            patch.object(session_broker, "_ensure_containers_idle"),
            patch.object(session_broker, "_start_and_verify_slot_relay", side_effect=fake_start_slot),
            patch.object(session_broker, "_remove_container_verified", side_effect=lambda cid: removed.append(cid)),
        ):
            with self.assertRaisesRegex(RuntimeError, "slot 1 boom"):
                session_broker._run_multi_slot_session(
                    spec, plan, {"openai": rb_adapter}, rb_root,
                    rb_stop, term, cleanup_state,
                )
        self.assertEqual(removed, [relay0_id])
        self.assertEqual(slot0_exits, [0])
        self.assertTrue(cleanup_state["clean"])

    def _managed_launcher_fixture(self, script=SOURCE / "oc-sandbox"):
        stub_dir = self.root / "stubs"
        stub_dir.mkdir(mode=0o700)
        podman_log = self.root / "podman.log"

        # Build safe stubbed podman + systemctl + editor binaries inside scratch tmp.
        fake_editor = stub_dir / "fake-editor"
        fake_editor.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_editor.chmod(0o755)

        fake_systemctl = stub_dir / "systemctl"
        manager_fixture = SOURCE / "tests/bridge-manager-fixture.sh"
        fake_systemctl.write_text(
            "#!/bin/sh\n" + shlex.join(("/usr/bin/bash", str(manager_fixture))) + ' "$@"\n',
            encoding="utf-8",
        )
        fake_systemctl.chmod(0o755)

        fake_podman = stub_dir / "podman"
        fake_podman.write_text(
            f"""#!/usr/bin/bash
if [[ ${{1:-}} == --remote=false ]]; then shift; fi
if [[ "$*" == 'info --format {{{{.Host.Security.SECCOMPProfilePath}}}}' ]]; then
  profile="${{0%/*}}/seccomp-default.json"
  [[ -s $profile ]] || printf '%s' '{{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}}' > "$profile"
  printf '%s\\n' "$profile"; exit 0
fi
echo "podman $*" >> "{podman_log}"
case "$1 $2" in
  "pod create"|"exec oc-chromium")
    if [[ -f "$HOME/supervisor-pipes" ]]; then
      mapfile -t private_pipes < "$HOME/supervisor-pipes"
      for fd in /proc/$$/fd/*; do
        target=$(/usr/bin/readlink "$fd") || continue
        if [[ $target == "${{private_pipes[0]}}" || $target == "${{private_pipes[1]}}" ]]; then
          echo "Podman inherited a supervisor control descriptor" >&2
          exit 99
        fi
      done
    fi ;;
esac
case "$1 $2" in
  "--version "*) echo "podman version 5.0.0"; exit 0 ;;
  "image inspect")
    if [[ "$*" == *"oc.hash"* ]]; then echo ""; exit 1; fi
    case "${{@: -1}}" in
      oc-agent) echo "{('a' * 64)}" ;;
      oc-openai-relay) echo "{('b' * 64)}" ;;
      *) echo "{('d' * 64)}" ;;
    esac
    exit 0 ;;
  "build "*) exit 0 ;;
  "volume exists") exit 0 ;;
  "pod exists")
    if [[ -n "${{STUB_POD_EXISTS_RC:-}}" ]]; then exit "$STUB_POD_EXISTS_RC"; fi
    if [[ -n "${{STUB_POD_PRESENT:-}}" && "$3" == "oc" ]]; then exit 0; fi
    if [[ -f "$HOME/pod-launch-token" && ! -f "$HOME/pod-removed" ]]; then
      [[ "${{@: -1}}" != "oc-openai-relay" ]] && exit 0
    fi
    exit 1 ;;
  "pod inspect")
    if [[ "$*" == *"{{{{json .}}}}"* ]]; then
      pod_id="{('c' * 64)}"
      if [[ -f "$HOME/pod-replaced" ]]; then pod_id="{('9' * 64)}"; fi
      token=$(< "$HOME/pod-launch-token")
      infra="{('1' * 64)}"
      chromium="{('2' * 64)}"
      members='{{"Id":"'"$infra"'","Name":"infra"}}'
      count=1
      if [[ -f "$HOME/chromium-started" ]]; then
        members+=',{{"Id":"'"$chromium"'","Name":"oc-chromium"}}'
        count=2
      fi
      printf '{{"Id":"%s","Name":"oc","InfraContainerID":"%s","NumContainers":%s,"Labels":{{"oc.sandbox":"1","oc.instance":"default","oc.launch":"%s"}},"Containers":[%s]}}\n' \
        "$pod_id" "$infra" "$count" "$token" "$members"
      exit 0
    fi
    if [[ "$*" == *"{{{{.Id}}}}"* ]]; then
      if [[ -f "$HOME/pod-replaced" ]]; then echo "{('9' * 64)}"; else echo "{('c' * 64)}"; fi
      exit 0
    fi
    if [[ "$*" == *"oc.ports"* ]]; then echo ""; exit 0; fi
    if [[ "$*" == *"PortBindings"* ]]; then echo "{{}}"; exit 0; fi
    if [[ "$*" == *"oc.podcfg"* ]]; then echo "v2|addr=127.0.1.2|excl=5432,9222|"; exit 0; fi
    if [[ "$*" == *"{{{{.InfraContainerID}}}}"* ]]; then echo "{('1' * 64)}"; exit 0; fi
    if [[ "$*" == *".Containers"* ]]; then printf '%b' "${{STUB_POD_CONTAINERS:-}}"; exit 0; fi
    exit 0 ;;
  "pod create")
    if [[ -n "${{STUB_POD_CREATE_RC:-}}" ]]; then exit "$STUB_POD_CREATE_RC"; fi
    if [[ -f "$HOME/duplicate-admission" ]]; then
      : > "$HOME/duplicate-ready"
      for ((i=0; i<100; i++)); do
        [[ -f "$HOME/duplicate-sent" ]] && break
        /usr/bin/sleep .02
      done
      [[ -f "$HOME/duplicate-sent" ]] || exit 98
    fi
    for argument in "$@"; do
      if [[ $argument == oc.launch=* ]]; then
        printf '%s' "${{argument#oc.launch=}}" > "$HOME/pod-launch-token"
      fi
    done
    echo "{('c' * 64)}"; exit 0 ;;
  "pod rm") : > "$HOME/pod-removed"; exit 0 ;;
  "pod ls") exit 0 ;;
  "volume ls"|"secret ls") exit 0 ;;
  "container exists")
    target="${{@: -1}}"
    if [[ -n "${{STUB_RUNNING_RELAY:-}}" && "$target" == "$STUB_RUNNING_RELAY" ]]; then exit 0; fi
    exit 1 ;;
  "container inspect")
    target="${{@: -1}}"
    if [[ "$*" == *".State.Pid"* ]]; then echo "4242"; exit 0; fi
    if [[ "$*" == *".NetworkSettings.SandboxKey"* ]]; then echo "/run/user/1000/netns/stub"; exit 0; fi
    if [[ "$*" == *".State.Status"* && "$target" == "{('1' * 64)}" ]]; then echo "running"; exit 0; fi
    if [[ "$*" == *"oc.role"* && "$*" != *"{{{{.Id}}}}"* ]]; then
      if [[ "$target" == *-relay-* ]]; then echo "provider-relay"; exit 0; fi
      echo ""; exit 0
    fi
    if [[ "$*" == *"{{{{.Id}}}} {{{{.Pod}}}}"* && "$target" == "{('2' * 64)}" ]]; then
      echo "{('2' * 64)} {('c' * 64)} oc-chromium 1 default $(< "$HOME/pod-launch-token") chromium"
      exit 0
    fi
    if [[ "$*" == *"{{{{.Id}}}}"* ]]; then
      if [[ -n "${{STUB_RUNNING_RELAY:-}}" && "$target" == "$STUB_RUNNING_RELAY" ]]; then
        echo "{('f' * 64)} running 1 default provider-relay"; exit 0
      fi
      exit 1
    fi
    if [[ "$*" == *".State.Status"* ]]; then
      if [[ -n "${{STUB_RUNNING_RELAY:-}}" && "$target" == "$STUB_RUNNING_RELAY" ]]; then echo "running"; exit 0; fi
      if [[ "$target" == "oc-chromium" ]]; then echo "running"; exit 0; fi
      exit 1
    fi
    if [[ "$target" == "oc-chromium" ]]; then
      if [[ "$*" == *"{{{{.Pod}}}}"* ]]; then
        echo "${{STUB_CHROMIUM_POD:-{('c' * 64)}}}"; exit 0
      fi
      if [[ "$*" == *".Image"* ]]; then
        [[ -z "${{STUB_NEW_BROWSER:-}}" ]] || exit 1
        echo "{('d' * 64)}"; exit 0
      fi
      if [[ "$*" == *"oc.cfg"* && -n "${{STUB_BROWSER_CONFIG:-}}" ]]; then
        echo "$STUB_BROWSER_CONFIG"; exit 0
      fi
    fi
    exit 1 ;;
  "exec oc-chromium")
    if [[ -n "${{STUB_REPLACE_POD_AFTER_CHROMIUM_READY:-}}" ]]; then : > "$HOME/pod-replaced"; fi
    exit 0 ;;
  "run -d")
    if [[ "$*" == *"--name oc-chromium"* ]]; then : > "$HOME/chromium-started"; fi
    exit 0 ;;
  "run "*) exit 0 ;;
  "rm -f") /usr/bin/unlink "$HOME/chromium-started" 2>/dev/null || :; exit 0 ;;
  "ps -a") echo '[]'; exit 0 ;;
  "create "*) echo "{('e' * 64)}"; exit 0 ;;
  *) exit 0 ;;
esac
""",
            encoding="utf-8",
        )
        fake_podman.chmod(0o755)

        def _prepare_home(name: str) -> tuple[Path, dict]:
            h = self.root / name
            h.mkdir(mode=0o700)
            (h / ".oh-my-zsh" / "custom" / "plugins" / "zsh-vi-mode").mkdir(parents=True, mode=0o700)
            state_dir = h / ".local" / "share" / "oc-sandbox"
            pol_dir = state_dir / "policy"
            pol_dir.mkdir(parents=True, mode=0o700)
            # Pre-seed policy installed digest so pkexec/sudo is never invoked.
            source = script.read_text(encoding="utf-8")
            start = source.index("; SELinux type for the sandboxed Chromium container only")
            end = source.index("\nPOL\n", start)
            policy = source[start:end] + "\n"
            pol_hash = hashlib.sha256(policy.encode()).hexdigest()[:16]
            (pol_dir / "installed").write_text(pol_hash + "\n", encoding="utf-8")
            start = source.index("# >>>chromium-run\n")
            end = source.index("# <<<chromium-run\n", start) + len("# <<<chromium-run\n")
            # The launcher derives its profile from the stub's default one; the Chromium config hash
            # names that profile's digest and the core limit.
            seccomp_py = re.search(r"^SECCOMP_PY='(.*?)'$", source, re.MULTILINE | re.DOTALL).group(1)
            default_profile = h / "seccomp-default-fixture.json"
            default_profile.write_text('{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}', encoding="utf-8")
            derived = subprocess.run([sys.executable, "-I", "-c", seccomp_py, str(default_profile)],
                                     capture_output=True, check=True).stdout
            hardening = f"seccomp-{hashlib.sha256(derived).hexdigest()[:32]}-core0"
            browser_config = hashlib.sha256(
                (source[start:end] + "headless\n\n" + hardening + "\n" + policy).encode()).hexdigest()[:16]
            env = {
                "PATH": f"{stub_dir}:/usr/bin:/bin",
                "HOME": str(h),
                "OC_CHROMIUM_MODE": "headless",
                "OC_CODE_BIN": str(fake_editor),
                "OC_BCOMPARE_BIN": str(fake_editor),
                "OPENAI_API_KEY": "sk-test-never-forward",
                "STUB_BROWSER_CONFIG": browser_config,
                "TERM": "xterm-256color",
            }
            return h, env

        return _prepare_home, podman_log

    def test_gate4_launcher_mini_managed_mode_symlink_config_and_pod_relays(self):
        checkout = self.root / "gate4_checkout"
        checkout.mkdir(mode=0o700)
        for source in (*SOURCE.glob("oc-*.py"), *SOURCE.glob("oc_*/"), SOURCE / "tools", SOURCE / "oc-sandbox"):
            if source.is_dir():
                shutil.copytree(source, checkout / source.name, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy2(source, checkout / source.name)
        script = checkout / "oc-sandbox"
        launcher_uses_only_home(script)
        _prepare_home, podman_log = self._managed_launcher_fixture()
        # 1. Bare `--mini` with zero provider config/state MUST enter managed mode (no updater, no ambient API key).
        podman_log.write_text("", encoding="utf-8")
        _, env1 = _prepare_home("mini_clean_home")
        res1 = subprocess.run(
            [str(script), "--mini"],
            env=env1, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res1.returncode, 2, res1.stderr)
        self.assertIn("attended foreground workstation terminal", res1.stderr)
        log1 = podman_log.read_text(encoding="utf-8")
        self.assertNotIn("OPENAI_API_KEY", log1)
        self.assertNotIn("oc-opencode-update", log1)
        self.assertEqual(log1.splitlines(), ["podman --version"])

        # 2. Symlinked $HOME/.config/oc-sandbox pointing outside $SB MUST enter managed mode (never silent legacy fallback).
        podman_log.write_text("", encoding="utf-8")
        h2, env2 = _prepare_home("symlink_cfg_home")
        target_empty = self.root / "empty_target_cfg"
        target_empty.mkdir(mode=0o700)
        (h2 / ".config").mkdir(mode=0o700)
        (h2 / ".config" / "oc-sandbox").symlink_to(target_empty)
        res2 = subprocess.run(
            [str(script)],
            env=env2, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res2.returncode, 2, res2.stderr)
        self.assertIn("attended foreground workstation terminal", res2.stderr)
        self.assertEqual(podman_log.read_text().splitlines(), ["podman --version"])

        # 3. pod_relays / any_relay_running: running `oc-relay-0` blocks `-r -n`, and exact `pod inspect` is used.
        relay_checkout = self.root / "gate4_relay_checkout"
        relay_checkout.mkdir(mode=0o700, exist_ok=True)
        for fname in (
            "oc-sandbox", "oc-bridge.py", "oc-bridge-unit.py", "oc-setup-lock.py", "oc-launch-recovery.py",
            "oc-openai-session.py", "oc-opencode-run.py", "oc-opencode-update.py",
            "oc-opencode-supervisor.py",
        ):
            dst = relay_checkout / fname
            if dst.exists():
                dst.unlink()
            shutil.copyfile(SOURCE / fname, dst)
            dst.chmod(0o755 if fname == "oc-sandbox" else 0o644)
        launcher_uses_only_home(relay_checkout / "oc-sandbox")
        (relay_checkout / "oc_remote").mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(SOURCE / "oc_remote" / "templates.py", relay_checkout / "oc_remote" / "templates.py")
        (relay_checkout / "oc_remote" / "templates.py").chmod(0o644)
        (relay_checkout / "tools").mkdir(mode=0o700, exist_ok=True)
        oc_net_p = relay_checkout / "tools" / "oc_net.py"
        oc_net_p.write_text(
            "import os, pathlib, sys\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'excluded-ports': print('5432,9222')\n"
            "elif cmd == 'hostname': print('oc-sandbox.internal' if sys.argv[2] == 'default' else f'{sys.argv[2]}.oc-sandbox.internal')\n"
            "elif cmd == 'hold-lock':\n"
            "    print(f'LOCKED {os.getpid()} 1', flush=True)\n"
            "    sys.stdin.read()\n"
            "elif cmd == 'allocate-addr': print('127.0.1.2')\n"
            "elif cmd == 'write-pasta':\n"
            "    p = pathlib.Path(sys.argv[2]); p.mkdir(parents=True, exist_ok=True)\n"
            "    c = p / f'pasta-{sys.argv[3]}.conf'; c.write_text('[network]\\n'); print(c)\n",
            encoding="utf-8",
        )
        oc_net_p.chmod(0o644)
        for fname, body in (("oc_dns.py", "print('already-active')\n"), ("oc_dns_route.py", "# stub\n")):
            p = relay_checkout / "tools" / fname
            p.write_text(body, encoding="utf-8")
            p.chmod(0o644)
        podman_log.write_text("", encoding="utf-8")
        _, env3 = _prepare_home("relay_busy_home")
        env3["OC_OPENCODE_VERSION"] = "keep"
        env3["STUB_POD_PRESENT"] = "1"
        env3["STUB_POD_CONTAINERS"] = "oc-chromium\\noc-relay-0\\n"
        env3["STUB_RUNNING_RELAY"] = "oc-relay-0"
        res3 = subprocess.run(
            ["bash", str(relay_checkout / "oc-sandbox"), "-r", "-n"],
            env=env3, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res3.returncode, 1, res3.stderr)
        self.assertIn("Provider relay is running in instance 'default'", res3.stderr)
        log3 = podman_log.read_text(encoding="utf-8")
        self.assertNotIn("ps -a --filter pod=", log3)
        self.assertIn("pod inspect oc --format {{range .Containers}}", log3)

        # 4. pod_relays fail-closed: when `podman pod exists oc` fails (rc=125), any_relay_running blocks `-r -n`.
        _, env4 = _prepare_home("relay_err_home")
        # Check pod_relays directly via a subshell sourcing just the helper behavior.
        check_rc = subprocess.run(
            [
                "bash", "-c",
                r'eval "$(sed -n "/^cstate()/,/^remove_stale_relays()/p" "$1" | sed "\$d")"; '
                'pm() { podman "$@"; }; '
                'any_relay_running oc',
                "_", str(script),
            ],
            env={**env4, "STUB_POD_EXISTS_RC": "125"},
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(check_rc.returncode, 0, "any_relay_running must fail closed (return 0) on pod exists error")

    def _managed_launcher_with_supervisor_fixture(self):
        checkout = self.root / "checkout"
        checkout.mkdir(mode=0o700)
        for filename in (
            "oc-sandbox", "oc-setup-lock.py", "oc-bridge.py", "oc-bridge-unit.py",
            "oc-opencode-update.py", "oc-opencode-run.py", "oc-launch-recovery.py",
        ):
            shutil.copyfile(SOURCE / filename, checkout / filename)
        launcher_uses_only_home(checkout / "oc-sandbox")
        (checkout / "oc_remote").mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(SOURCE / "oc_remote" / "templates.py", checkout / "oc_remote" / "templates.py")
        (checkout / "oc_remote" / "templates.py").chmod(0o644)
        recovery = checkout / "oc-launch-recovery.py"
        (checkout / "tools").mkdir(mode=0o700, exist_ok=True)
        oc_net_stub = checkout / "tools" / "oc_net.py"
        oc_net_stub.write_text(
            "import os, pathlib, sys\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'excluded-ports': print('5432,9222')\n"
            "elif cmd == 'hostname': print('oc-sandbox.internal' if sys.argv[2] == 'default' else f'{sys.argv[2]}.oc-sandbox.internal')\n"
            "elif cmd == 'hold-lock':\n"
            "    print(f'LOCKED {os.getpid()} 1', flush=True)\n"
            "    sys.stdin.read()\n"
            "elif cmd == 'allocate-addr': print('127.0.1.2')\n"
            "elif cmd == 'write-pasta':\n"
            "    p = pathlib.Path(sys.argv[2]); p.mkdir(parents=True, exist_ok=True)\n"
            "    c = p / f'pasta-{sys.argv[3]}.conf'; c.write_text('[network]\\n'); print(c)\n",
            encoding="utf-8",
        )
        oc_net_stub.chmod(0o644)
        for name, body in (("oc_dns.py", "print('already-active')\n"), ("oc_dns_route.py", "# stub\n")):
            stub_p = checkout / "tools" / name
            stub_p.write_text(body, encoding="utf-8")
            stub_p.chmod(0o644)
        fake_podman = self.root / "stubs" / "podman"
        pin = f"\ndef _trusted_podman():\n    return {str(fake_podman)!r}\n\n"
        recovery.write_text(recovery.read_text().replace(
            'if __name__ == "__main__":', pin + 'if __name__ == "__main__":',
        ))
        (checkout / "oc-openai-session.py").write_text(
            """import fcntl
import json
import os
from pathlib import Path
import sys
import time

home = Path.home()
trace = home.parent / "podman.log"
with os.fdopen(3) as requests:
    request = json.loads(requests.readline())
    if request["provider_filter"] == "openai/missing":
        print("No admitted provider", file=sys.stderr)
        sys.exit(2)

    assert len(sys.argv[1:]) == 2 and sys.argv[1] == "--admission" and sys.argv[2] in ("local", "distrobox")
    assert "OPENAI_API_KEY" not in os.environ
    assert "OC_CHROMIUM_MODE" not in os.environ
    assert sys.stdin.readline().strip() == "operator input"
    print("operator output", flush=True)

    (home / "supervisor-pipes").write_text(
        os.readlink("/proc/self/fd/3") + "\\n" + os.readlink("/proc/self/fd/4") + "\\n"
    )
    with trace.open("a") as log:
        print("supervisor ADMITTED", file=log)
    with os.fdopen(4, "w", buffering=1) as replies:
        fixture = home / "admission-reply"
        os.write(replies.fileno(), fixture.read_bytes() if fixture.exists() else b"ADMITTED\\n")
        if (home / "duplicate-admission").exists():
            deadline = time.monotonic() + 5
            while not (home / "duplicate-ready").exists() and time.monotonic() < deadline:
                time.sleep(.02)
            assert (home / "duplicate-ready").exists()
            print("ADMITTED", file=replies)
            (home / "duplicate-sent").touch()
        frame = requests.readline()
        if not frame:
            with trace.open("a") as log:
                print("supervisor observed owner pipe close", file=log)
            sys.exit(0)
        placement = json.loads(frame)
        (home / "handoff.json").write_text(json.dumps([request, placement]))
        with (Path(request["lifecycle_dir"]) / "lifecycle.lock").open("rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise AssertionError("Bash released the lifecycle lock before creation")
            with trace.open("a") as log:
                print("supervisor CREATED", file=log)
            print("CREATED", file=replies)
            if (home / "keep-creation-pipe-open").exists():
                assert not requests.readline()
                sys.exit(0)
            replies.close()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    time.sleep(.02)
                else:
                    sys.exit(57)
            raise AssertionError("Bash did not release the lifecycle lock after creation")
""",
            encoding="utf-8",
        )
        script = checkout / "oc-sandbox"
        prepare_home, podman_log = self._managed_launcher_fixture(script)
        return script, prepare_home, podman_log

    def test_managed_launcher_refusal_precedes_pod_and_chromium_setup(self):
        script, prepare_home, podman_log = self._managed_launcher_with_supervisor_fixture()
        home, env = prepare_home("refused_home")
        result = subprocess.run(
            ["bash", str(script), "--provider", "openai/missing"],
            env={**env, "STUB_NEW_BROWSER": "1"}, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("No admitted provider", result.stderr)
        trace = podman_log.read_text().splitlines()
        setup_calls = [line for line in trace if line.startswith(("podman pod create ", "podman run -d "))]
        self.assertEqual(trace, ["podman --version"], "\n".join(setup_calls))
        self.assertFalse((home / "opencode-sandbox").exists())
        self.assertFalse((home / ".local/share/oc-sandbox/lifecycle.lock").exists())

    def test_managed_launcher_admits_before_preparing_and_keeps_launch_context(self):
        script, prepare_home, podman_log = self._managed_launcher_with_supervisor_fixture()
        home, env = prepare_home("admitted_home")
        caller = self.root / "caller"
        caller.mkdir()
        result = subprocess.run(
            ["bash", str(script), "--mini", "--provider", "openai/work", "-C", "explicit/work"],
            cwd=caller, env={**env, "STUB_NEW_BROWSER": "1"}, input="operator input\n",
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 57, result.stderr)
        self.assertIn("operator output", result.stdout)
        trace = podman_log.read_text().splitlines()
        self.assertEqual(trace[:2], ["podman --version", "supervisor ADMITTED"])
        self.assertTrue(any(line.startswith("podman pod create --name oc ") for line in trace))
        chromium = next(line for line in trace if line.startswith("podman run -d --name oc-chromium "))
        self.assertIn("chromium-browser --headless ", chromium)
        self.assertIn("supervisor CREATED", trace)
        after_created = trace[trace.index("supervisor CREATED") + 1:]
        self.assertIn(after_created, ([], ["podman pod exists oc"]))
        request, placement = json.loads((home / "handoff.json").read_text())
        self.assertEqual(request["caller_cwd"], str(caller))
        self.assertEqual(request["workspace_mode"], "explicit")
        self.assertEqual(placement["pod_id"], "c" * 64)
        self.assertEqual(placement["spec"]["sandbox"], str(home / "opencode-sandbox"))
        self.assertEqual(placement["spec"]["chromium"], "oc-chromium")
        self.assertEqual(placement["spec"]["agent_image"], "a" * 64)
        self.assertEqual(placement["spec"]["relay_image"], "b" * 64)
        for key, value in {
            "cwd": "explicit/work", "instance": "default",
            "provider_filter": "openai/work", "cli_ui_mode": "mini",
        }.items():
            self.assertEqual(request[key], value)
            self.assertEqual(placement["spec"][key], value)

    def test_managed_launcher_nonzero_exit_prints_still_running_notice_only_when_pod_exists(self):
        script, prepare_home, _ = self._managed_launcher_with_supervisor_fixture()
        _, env_present = prepare_home("nonzero_present_home")
        res_present = subprocess.run(
            ["bash", str(script), "--provider", "openai/work"],
            env={**env_present, "STUB_POD_PRESENT": "1"}, input="operator input\n",
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res_present.returncode, 57, res_present.stderr)
        self.assertIn(
            f"The browser and services of 'default' are still running. To stop them: {script} -i default -d\n"
            "This keeps your browser profile, conversations and files.\n",
            res_present.stdout,
        )

        _, env_absent = prepare_home("nonzero_absent_home")
        res_absent = subprocess.run(
            ["bash", str(script), "--provider", "openai/work"],
            env={**env_absent, "STUB_NEW_BROWSER": "1", "STUB_POD_EXISTS_RC": "1"},
            input="operator input\n",
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res_absent.returncode, 57, res_absent.stderr)
        self.assertNotIn("are still running", res_absent.stdout)

    def test_managed_launcher_admission_reuses_matching_chromium(self):
        script, prepare_home, podman_log = self._managed_launcher_with_supervisor_fixture()
        _, env = prepare_home("admitted_home")
        result = subprocess.run(
            ["bash", str(script), "--provider", "openai/work"],
            env={**env, "STUB_POD_PRESENT": "1"}, input="operator input\n",
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 57, result.stderr)
        trace = podman_log.read_text().splitlines()
        self.assertIn("podman exec oc-chromium curl -sf http://127.0.0.1:9222/json/version", trace)
        for command in ("podman pod create ", "podman pod rm ", "podman run -d --name oc-chromium ",
                        "podman rm -f oc-chromium", "podman start oc-chromium"):
            self.assertFalse(any(line.startswith(command) for line in trace), command)

    def test_managed_launcher_closes_supervisor_channel_on_setup_failure(self):
        script, prepare_home, podman_log = self._managed_launcher_with_supervisor_fixture()
        home, env = prepare_home("failed_setup_home")
        result = subprocess.run(
            ["bash", str(script), "--provider", "openai/work"],
            env={**env, "STUB_POD_CREATE_RC": "23"}, input="operator input\n",
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 23, result.stderr)
        trace = podman_log.read_text().splitlines()
        self.assertEqual(trace[:2], ["podman --version", "supervisor ADMITTED"])
        self.assertEqual(trace[-1], "supervisor observed owner pipe close")
        self.assertFalse((home / "handoff.json").exists())

    def test_managed_launcher_rejects_replaced_pod_after_chromium_readiness(self):
        script, prepare_home, podman_log = self._managed_launcher_with_supervisor_fixture()
        home, env = prepare_home("replaced_pod_home")
        result = subprocess.run(
            ["bash", str(script), "--provider", "openai/work"],
            env={**env, "STUB_NEW_BROWSER": "1", "STUB_REPLACE_POD_AFTER_CHROMIUM_READY": "1"},
            input="operator input\n", capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("prepared pod 'oc' changed during setup", result.stderr)
        self.assertIn("Chromium ready.", result.stdout)
        self.assertFalse((home / "handoff.json").exists())
        trace = podman_log.read_text().splitlines()
        self.assertIn("supervisor observed owner pipe close", trace)
        self.assertFalse(any(line.startswith(("podman rm -f --filter", "podman pod rm")) for line in trace))

    def test_managed_launcher_rejects_chromium_in_a_different_pod(self):
        script, prepare_home, podman_log = self._managed_launcher_with_supervisor_fixture()
        home, env = prepare_home("unrelated_chromium_home")
        result = subprocess.run(
            ["bash", str(script), "--provider", "openai/work"],
            env={**env, "STUB_POD_PRESENT": "1", "STUB_CHROMIUM_POD": "9" * 64},
            input="operator input\n", capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Chromium does not belong to the prepared pod 'oc'", result.stderr)
        self.assertNotIn("podman exec oc-chromium", podman_log.read_text())
        self.assertFalse((home / "handoff.json").exists())

    def test_managed_launcher_rejects_malformed_admission_acknowledgements(self):
        script, prepare_home, podman_log = self._managed_launcher_with_supervisor_fixture()
        for kind, reply in {
            "unknown": b"REJECTED\n",
            "nul": b"AD\x00MITTED\n",
            "duplicate": b"ADMITTED\nADMITTED\n",
        }.items():
            with self.subTest(kind=kind):
                podman_log.write_text("")
                home, env = prepare_home(f"bad_admission_{kind}")
                (home / "admission-reply").write_bytes(reply)
                result = subprocess.run(
                    ["bash", str(script), "--provider", "openai/work"],
                    env=env, input="operator input\n", capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("managed provider session did not confirm ADMITTED", result.stderr)
                self.assertEqual(podman_log.read_text().splitlines(), [
                    "podman --version", "supervisor ADMITTED", "supervisor observed owner pipe close",
                ])
                self.assertFalse((home / "handoff.json").exists())

    def test_managed_launcher_rejects_duplicate_admission_sent_during_setup(self):
        script, prepare_home, _ = self._managed_launcher_with_supervisor_fixture()
        home, env = prepare_home("duplicate_admission_home")
        (home / "duplicate-admission").touch()
        result = subprocess.run(
            ["bash", str(script), "--provider", "openai/work"],
            env={**env, "STUB_NEW_BROWSER": "1"}, input="operator input\n",
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("managed provider sent an unexpected preparation response", result.stderr)
        self.assertFalse((home / "handoff.json").exists())

    def test_managed_launcher_requires_end_of_stream_after_creation_ack(self):
        script, prepare_home, _ = self._managed_launcher_with_supervisor_fixture()
        home, env = prepare_home("unclosed_creation_pipe_home")
        (home / "keep-creation-pipe-open").touch()
        result = subprocess.run(
            ["bash", str(script), "--provider", "openai/work"],
            env={**env, "STUB_POD_PRESENT": "1"}, input="operator input\n",
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("managed provider session did not confirm CREATED", result.stderr)
        self.assertTrue((home / "handoff.json").exists())

    def test_gate4_r2_swapped_credential_client_id_refused_with_zero_provider_calls(self):
        import pwd
        from unittest.mock import patch
        from oc_openai.cli import RouteUnavailable
        from oc_openai.connection import Connection, ConnectionError, PhysicalHost
        from oc_openai.profile_backend import ProfileBackend
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec, ProviderIntegrityError
        from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier

        def _forbid_host_browser(url):
            raise AssertionError(f"unit test attempted to open host browser: {url}")

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        self.enterContext(patch("oc_openai.connection._open_host_browser", side_effect=_forbid_host_browser))

        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        shared_verifier = FixtureVerifier()
        provider_calls: list[str] = []

        def _make_conn(directory: Path):
            transport = FixtureTransport()
            transport.user = f"user-{directory.name}"
            browser = FixtureBrowser()
            browser.client = f"oaiapp_{directory.name}"
            orig_json = transport.json

            def counting_json(*args, **kwargs):
                provider_calls.append(f"json:{args[:2]}")
                return orig_json(*args, **kwargs)

            transport.json = counting_json
            return Connection(
                directory, transport=transport, verifier=shared_verifier,
                browser=browser, host_probe=lambda: host,
            )

        backend = ProfileBackend(scratch / "swapped_cred_profiles", connection=_make_conn)
        backend.connect("personal")
        backend.connect("work")

        # Grab valid personal binding BEFORE swap to test mid-session swap rejection too.
        _prof_before, conn_before, valid_personal_binding = backend.profile_connection("personal")
        provider_calls.clear()

        # Copy work's valid credential state.json into personal's store (client_id mismatch!).
        view = backend.profiles.snapshot()
        personal_prof = next(p for p in view.saved if p.label == "personal")
        work_prof = next(p for p in view.saved if p.label == "work")
        (personal_prof.directory / "state.json").write_bytes((work_prof.directory / "state.json").read_bytes())
        (personal_prof.directory / "state.json").chmod(0o600)

        adapter = OpenAISessionAdapter(backend)
        personal_spec = ProviderInstanceSpec("openai", "personal", True, "subscription")
        with self.assertRaises(ProviderIntegrityError):
            adapter.preflight_instance(personal_spec)
        self.assertEqual(provider_calls, [], "mismatched client_id must trigger zero provider calls")

        with self.assertRaises(RouteUnavailable):
            backend.select("personal")
        with self.assertRaises(ConnectionError):
            conn_before.require_active(valid_personal_binding)
        with self.assertRaises(ConnectionError):
            conn_before.models(valid_personal_binding)
        self.assertEqual(provider_calls, [], "mid-session client_id swap must trigger zero provider calls")

    def test_gate4_r2_bare_launch_checks_account_home_and_fails_closed_on_inspect_error(self):
        repo = Path(__file__).resolve().parents[1]
        script = repo / "oc-sandbox"
        src = script.read_text(encoding="utf-8")

        # Extract detect_managed_mode from oc-sandbox and test with synthetic account_home vs alternate HOME.
        self.assertIn("detect_managed_mode()", src)
        start = src.index("detect_managed_mode()")
        end = src.index("\nMANAGED_MODE=0", start)
        fn_src = src[start:end]

        acct_home = self.root / "acct_home"
        alt_home = self.root / "empty_alt_home"
        acct_cfg = acct_home / ".config" / "oc-sandbox"
        acct_cfg.mkdir(parents=True, mode=0o700)
        alt_home.mkdir(mode=0o700)
        (acct_cfg / "providers.toml").write_text("[launch]\nmini = true\n", encoding="utf-8")
        (acct_cfg / "providers.toml").chmod(0o600)

        # Wrap python3 in stub PATH to override pwd.getpwuid to return synthetic acct_home (without touching real $HOME).
        py_stub_dir = self.root / "py_stub"
        py_stub_dir.mkdir(mode=0o700)
        py_wrapper = py_stub_dir / "python3"
        py_wrapper.write_text(
            "#!/usr/bin/python3 -IB\n"
            "import os, pwd, sys, types\n"
            "fake_dir = os.environ['SYNTHETIC_ACCT_HOME']\n"
            "orig_getpwuid = pwd.getpwuid\n"
            "def _patched(uid):\n"
            "    entry = orig_getpwuid(uid)\n"
            "    return types.SimpleNamespace(pw_dir=fake_dir, pw_uid=entry.pw_uid)\n"
            "pwd.getpwuid = _patched\n"
            "code = sys.stdin.read()\n"
            "sys.argv = ['-', sys.argv[-1]]\n"
            "exec(compile(code, '<detect_managed_mode>', 'exec'), {'__name__': '__main__'})\n",
            encoding="utf-8",
        )
        py_wrapper.chmod(0o755)
        patched_fn = fn_src.replace("/usr/bin/python3 -IB -", f"{py_wrapper} -")
        self.assertNotEqual(patched_fn, fn_src)

        def _run_detect(caller_home: Path, synthetic_acct: Path) -> subprocess.CompletedProcess:
            cmd = f"set -euo pipefail\ndie() {{ echo \"$*\" >&2; exit 2; }}\nPROVIDER_SET=0 UI_MODE_SET=0\n{patched_fn}\nif detect_managed_mode; then echo MANAGED; else echo LEGACY; fi\n"
            return subprocess.run(
                ["bash", "-c", cmd],
                env={"PATH": "/usr/bin:/bin", "HOME": str(caller_home), "SYNTHETIC_ACCT_HOME": str(synthetic_acct)},
                capture_output=True, text=True, timeout=10,
            )

        # 1. Alternate empty HOME while account_home has [launch].mini = true MUST select MANAGED!
        r_mismatch = _run_detect(alt_home, acct_home)
        self.assertEqual(r_mismatch.returncode, 0, r_mismatch.stderr)
        self.assertEqual(r_mismatch.stdout.strip(), "MANAGED")

        # 2. Confirmed absence in BOTH account_home and caller HOME selects LEGACY.
        clean_acct = self.root / "clean_acct_home"
        clean_acct.mkdir(mode=0o700)
        r_clean = _run_detect(alt_home, clean_acct)
        self.assertEqual(r_clean.returncode, 0, r_clean.stderr)
        self.assertEqual(r_clean.stdout.strip(), "LEGACY")

        # 3. Unreadable account_home/.config (EACCES) MUST fail closed (die rc=2), NOT fall back to LEGACY!
        locked_acct = self.root / "locked_acct_home"
        locked_cfg = locked_acct / ".config"
        locked_cfg.mkdir(parents=True, mode=0o700)
        os.chmod(locked_cfg, 0o000)
        try:
            r_err = _run_detect(alt_home, locked_acct)
            self.assertEqual(r_err.returncode, 2, r_err.stdout + r_err.stderr)
            self.assertIn("cannot verify provider configuration state", r_err.stderr)
        finally:
            os.chmod(locked_cfg, 0o700)

    def test_gate4_r2_unconfirmed_relay_removal_retains_durable_lease_after_gc(self):
        import gc
        import pwd
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        backend = self._make_real_profile_backend(scratch / "durable_lease_profiles")
        backend.connect("personal")
        view = backend.profiles.snapshot()
        personal_dir = next(p.directory for p in view.saved if p.label == "personal")
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")

        def _run_failed_teardown_in_inner_scope() -> Path:
            adapter = OpenAISessionAdapter(backend)
            pref = adapter.preflight_instance(ProviderInstanceSpec("openai", "personal", True, "subscription"))
            stop_ev = threading.Event()
            coord = session_broker._SessionSlotCoordinator(stop_ev)
            slot_root = Path(tempfile.mkdtemp(prefix="oc-chat-", dir="/tmp"))
            self.addCleanup(lambda: shutil.rmtree(slot_root, ignore_errors=True))
            slot_cm = adapter.open_slot(
                pref, slot_index=0, slot_root=slot_root, port=8401,
                worker_token="tok-durable-" + "a" * 24,
                acknowledged_exposure_digest=None, on_revoke=coord.on_revoke,
             request_budget=_l1_test_budget(),)
            handle = slot_cm.__enter__()
            coord.register_slot(slot_cm, handle, slot_root)
            coord.record_container("a" * 64, slot_index=0)
            handle.job.activate()
            with patch.object(session_broker, "_remove_container_verified", side_effect=RuntimeError("rm failed")):
                err = coord.teardown_all(None)
            self.assertIsNotNone(err)
            return slot_root

        retained_root = _run_failed_teardown_in_inner_scope()
        # Force generator GC finalization after launcher scope has exited!
        gc.collect()
        gc.collect()

        fresh_conn = Connection(personal_dir, host_probe=lambda: host)
        self.assertTrue(
            fresh_conn.has_active_leases(),
            "generator finalization erased durable worker_leases despite unconfirmed relay removal!",
        )
        state_data = json.loads((personal_dir / "state.json").read_text(encoding="utf-8"))
        self.assertIn(retained_root.name, state_data.get("worker_leases", {}))

    def test_gate4_r2_exposure_hold_mutation_permanently_retires_slot_even_after_settle(self):
        import pwd
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.exposure import binding_digest
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        backend = self._make_real_profile_backend(scratch / "exposure_retire_profiles")
        backend.connect("personal")
        adapter = OpenAISessionAdapter(backend)
        pref = adapter.preflight_instance(ProviderInstanceSpec("openai", "personal", True, "subscription"))

        # 1. Live coordinator slot: adding a synthetic exposure hold MUST retire lease, broker, and relay
        #    via the watcher, and settling the hold afterwards MUST NOT revive the retired grant.
        stop_ev = threading.Event()
        coord = session_broker._SessionSlotCoordinator(stop_ev)
        removed: list[str] = []
        slot_root = Path(tempfile.mkdtemp(prefix="oc-chat-", dir="/tmp"))
        self.addCleanup(lambda: shutil.rmtree(slot_root, ignore_errors=True))
        slot_cm = adapter.open_slot(
            pref, slot_index=0, slot_root=slot_root, port=8401,
            worker_token="tok-exp-" + "a" * 24,
            acknowledged_exposure_digest=None, on_revoke=coord.on_revoke,
         request_budget=_l1_test_budget(),)
        e2e_path = backend._state / "canary-e2e.json"
        hold_payload = json.dumps({
            "run_id": "a" * 32, "binding": binding_digest("a" * 43, "b" * 43), "model": "gpt-6.2-sol",
            "history_digest": "0" * 64, "max_input": 922_000, "max_output": 128_000,
            "actual": None, "outcome": "unsettled", "delivered": False,
        })
        with patch.object(session_broker, "_remove_container_verified", side_effect=lambda cid: removed.append(cid)):
            handle = slot_cm.__enter__()
            coord.register_slot(slot_cm, handle, slot_root)
            coord.record_container("f" * 64, slot_index=0)
            handle.job.activate()
            try:
                e2e_path.write_text(hold_payload, encoding="ascii")
                e2e_path.chmod(0o600)
                self.assertTrue(stop_ev.wait(3.0), "watcher did not retire slot after exposure hold mutation")
                deadline = time.monotonic() + 3.0
                while "f" * 64 not in removed and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertIn("f" * 64, removed)
                self.assertEqual(handle.job.lease.status(), "terminal")
                self.assertTrue(handle.broker._revoked.is_set())

                # Settle the hold: the retired grant and broker MUST remain permanently unusable!
                e2e_path.unlink()
                self.assertEqual(handle.job.lease.status(), "terminal")
                self.assertTrue(handle.broker._revoked.is_set())
            finally:
                self.assertIsNone(coord.teardown_all(None))

        # 2. Standalone broker: exposure refusal permanently fences the broker even after hold settlement.
        writes: list[str] = []

        def make_events(_body):
            writes.append("write")
            yield {"type": "response.created", "response": {"id": "resp_e", "status": "in_progress"}}
            yield {"type": "response.completed", "response": {"id": "resp_e", "status": "completed", "output": []}}

        exp_dir = self.root / "standalone_exp"
        exp_dir.mkdir(mode=0o700)
        sock_e = self.root / "provider_exp_perm.sock"
        broker = SessionBroker(
            socket_path=sock_e, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(make_events), binding=object(), models=("gpt-6.2-sol",),
            profile_label="personal", usage_dir=exp_dir,
            policy=SessionPolicy(exposure_dir=exp_dir, request_budget=_l1_test_budget(), **_l2_test_hold(exp_dir)),
        )
        broker.start()
        self.addCleanup(broker.close)
        body = json.dumps({"model": "gpt-6.2-sol", "stream": True, "store": False,
                           "input": [{"role": "user", "content": "hi"}]}).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body

        ok_resp = _send_via_relay(sock_e, self.lease, self.proof, req)
        self.assertIn(b"response.completed", ok_resp)
        self.assertEqual(len(writes), 1)

        hold_file = exp_dir / "canary-e2e.json"
        hold_file.write_text(hold_payload, encoding="ascii")
        hold_file.chmod(0o600)
        blocked_resp = _send_via_relay(sock_e, self.lease, self.proof, req)
        self.assertIn(b"403 Forbidden", blocked_resp)
        self.assertEqual(len(writes), 1)

        # Settle hold: broker MUST stay permanently revoked with 0 additional upstream writes!
        hold_file.unlink()
        after_settle = _send_via_relay(sock_e, self.lease, self.proof, req)
        self.assertIn(b"403 Forbidden", after_settle)
        self.assertEqual(len(writes), 1)

    def test_gate4_r2_relay_guard_blocks_paused_restarting_inspect_error_and_removes_by_id(self):
        repo = Path(__file__).resolve().parents[1]
        script = repo / "oc-sandbox"
        stub_dir = self.root / "relay_guard_stubs"
        stub_dir.mkdir(mode=0o700)
        rm_log = self.root / "relay_rm.log"
        relay_cid = "a" * 64

        fake_podman = stub_dir / "podman"
        fake_podman.write_text(
            f"""#!/usr/bin/bash
if [[ "$*" == 'info --format {{{{.Host.Security.SECCOMPProfilePath}}}}' ]]; then
  profile="${{0%/*}}/seccomp-default.json"
  [[ -s $profile ]] || printf '%s' '{{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}}' > "$profile"
  printf '%s\\n' "$profile"; exit 0
fi
case "$1 $2" in
  "pod exists") exit 0 ;;
  "pod inspect") printf 'oc-relay-0\\n'; exit 0 ;;
  "container exists")
    if [[ "${{3:-}}" == "oc-relay-0" ]]; then exit 0; fi
    exit 1 ;;
  "container inspect")
    if [[ "$*" == *"oc.role"* && "$*" != *".Id"* ]]; then
      echo "provider-relay"; exit 0
    fi
    if [[ "${{STUB_INSPECT_FAIL:-}}" == "1" ]]; then exit 125; fi
    echo "{relay_cid} ${{STUB_RELAY_STATE:-exited}} 1 ${{STUB_RELAY_INST:-default}} provider-relay"; exit 0 ;;
  "rm "*)
    echo "rm $*" >> "{rm_log}"; exit 0 ;;
  *) exit 0 ;;
esac
""",
            encoding="utf-8",
        )
        fake_podman.chmod(0o755)

        def _run_helper(fn_call: str, **extra_env) -> subprocess.CompletedProcess:
            return subprocess.run(
                [
                    "bash", "-c",
                    r'eval "$(sed -n "/^cstate()/,/^# The helper holds/p" "$1" | sed "\$d")"; '
                    'ILABEL=default; pm() { podman "$@"; }; '
                    + fn_call,
                    "_", str(script),
                ],
                env={"PATH": f"{stub_dir}:/usr/bin:/bin", **extra_env},
                capture_output=True, text=True, timeout=10,
            )

        # 1. paused, restarting, and inspect error 125 MUST all report busy (return 0) from any_relay_running.
        for label, extra in (
            ("paused", {"STUB_RELAY_STATE": "paused"}),
            ("restarting", {"STUB_RELAY_STATE": "restarting"}),
            ("inspect_125", {"STUB_INSPECT_FAIL": "1"}),
        ):
            res = _run_helper("any_relay_running oc", **extra)
            self.assertEqual(res.returncode, 0, f"{label} was treated as idle!")

        # 2. Positively stopped owned relay -> idle (rc=1) and remove_stale_relays removes by verified 64-hex ID!
        rm_log.write_text("", encoding="utf-8")
        res_idle = _run_helper("any_relay_running oc", STUB_RELAY_STATE="exited")
        self.assertEqual(res_idle.returncode, 1)
        res_rm = _run_helper("remove_stale_relays oc", STUB_RELAY_STATE="exited")
        self.assertEqual(res_rm.returncode, 0, res_rm.stderr)
        rm_lines = rm_log.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(rm_lines, [f"rm rm -- {relay_cid}"])

        # 3. Foreign stopped relay (oc.instance=other) MUST be refused without removing it!
        rm_log.write_text("", encoding="utf-8")
        res_foreign = _run_helper("remove_stale_relays oc", STUB_RELAY_STATE="exited", STUB_RELAY_INST="other")
        self.assertNotEqual(res_foreign.returncode, 0)
        self.assertEqual(rm_log.read_text(encoding="utf-8"), "")

    def test_gate4_r3_settling_acknowledged_hold_retires_old_grant(self):
        import pwd
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.exposure import ExposureError, ExposureLedger, binding_digest
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        backend = self._make_real_profile_backend(scratch / "ack_settle_profiles")
        backend.connect("personal")

        hold_payload = json.dumps({
            "run_id": "a" * 32, "binding": binding_digest("a" * 43, "b" * 43), "model": "gpt-6.2-sol",
            "history_digest": "0" * 64, "max_input": 922_000, "max_output": 128_000,
            "actual": None, "outcome": "unsettled", "delivered": False,
        })
        e2e_path = backend._state / "canary-e2e.json"
        e2e_path.write_text(hold_payload, encoding="ascii")
        e2e_path.chmod(0o600)
        ack_hold = ExposureLedger(backend._state).inspect_hold()
        self.assertTrue(ack_hold.blocked)

        # 1. Live coordinator slot with acknowledged hold stays healthy while hold is unchanged,
        #    then retires immediately once the acknowledged hold is settled.
        adapter = OpenAISessionAdapter(backend)
        pref = adapter.preflight_instance(ProviderInstanceSpec("openai", "personal", True, "subscription"))
        stop_ev = threading.Event()
        coord = session_broker._SessionSlotCoordinator(stop_ev)
        removed: list[str] = []
        slot_root = Path(tempfile.mkdtemp(prefix="oc-chat-", dir="/tmp"))
        self.addCleanup(lambda: shutil.rmtree(slot_root, ignore_errors=True))
        slot_cm = adapter.open_slot(
            pref, slot_index=0, slot_root=slot_root, port=8401,
            worker_token="tok-ack-" + "a" * 24,
            acknowledged_exposure_digest=ack_hold.digest, on_revoke=coord.on_revoke,
         request_budget=_l1_test_budget(),)
        with patch.object(session_broker, "_remove_container_verified", side_effect=lambda cid: removed.append(cid)):
            handle = slot_cm.__enter__()
            coord.register_slot(slot_cm, handle, slot_root)
            coord.record_container("e" * 64, slot_index=0)
            handle.job.activate()
            try:
                time.sleep(0.25)
                self.assertFalse(stop_ev.is_set(), "unchanged acknowledged hold should stay active")
                # Settle the acknowledged hold -> watcher MUST retire the old grant!
                e2e_path.unlink()
                self.assertTrue(stop_ev.wait(3.0), "settling an acknowledged hold must retire the slot")
                deadline = time.monotonic() + 3.0
                while "e" * 64 not in removed and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertIn("e" * 64, removed)
                self.assertEqual(handle.job.lease.status(), "terminal")
                self.assertTrue(handle.broker._revoked.is_set())
            finally:
                self.assertIsNone(coord.teardown_all(None))

        # 2. First-write dispatch_fence and standalone broker also refuse after acknowledged hold settles.
        exp_dir = self.root / "ack_settle_standalone"
        exp_dir.mkdir(mode=0o700)
        hold_file = exp_dir / "canary-e2e.json"
        hold_file.write_text(hold_payload, encoding="ascii")
        hold_file.chmod(0o600)
        ledger = ExposureLedger(exp_dir)
        hold2 = ledger.inspect_hold()
        writes: list[str] = []

        def make_events(_body):
            writes.append("write")
            yield {"type": "response.created", "response": {"id": "resp_ack", "status": "in_progress"}}
            yield {"type": "response.completed", "response": {"id": "resp_ack", "status": "completed", "output": []}}

        sock_ack = self.root / "provider_ack_settle.sock"
        broker = SessionBroker(
            socket_path=sock_ack, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(make_events), binding=object(), models=("gpt-6.2-sol",),
            profile_label="personal", usage_dir=exp_dir,
            policy=SessionPolicy(
                exposure_dir=exp_dir, acknowledged_exposure_digest=hold2.digest,
                request_budget=_l1_test_budget(), **_l2_test_hold(exp_dir),
            ),
        )
        broker.start()
        self.addCleanup(broker.close)
        body = json.dumps({"model": "gpt-6.2-sol", "stream": True, "store": False,
                           "input": [{"role": "user", "content": "hi"}]}).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body

        ok_resp = _send_via_relay(sock_ack, self.lease, self.proof, req)
        self.assertIn(b"response.completed", ok_resp)
        self.assertEqual(len(writes), 1)

        hold_file.unlink()
        with self.assertRaises(ExposureError) as exp_ctx:
            with ledger.dispatch_fence(acknowledged_digest=hold2.digest):
                pass
        self.assertEqual(exp_ctx.exception.args[0], "exposure_hold_changed")
        after_settle = _send_via_relay(sock_ack, self.lease, self.proof, req)
        self.assertIn(b"403 Forbidden", after_settle)
        self.assertEqual(len(writes), 1)

    def test_gate4_r3_ordinary_exposure_lock_contention_does_not_retire_healthy_slot(self):
        from oc_openai.exposure import ExposureError, ExposureLedger

        exp_dir = self.root / "lock_contention_exp"
        exp_dir.mkdir(mode=0o700)
        ledger = ExposureLedger(exp_dir)
        writes: list[str] = []

        def make_events(_body):
            writes.append("write")
            yield {"type": "response.created", "response": {"id": "resp_busy", "status": "in_progress"}}
            yield {"type": "response.completed", "response": {"id": "resp_busy", "status": "completed", "output": []}}

        revoked_cb: list[str] = []
        sock_busy = self.root / "provider_lock_busy.sock"
        broker = SessionBroker(
            socket_path=sock_busy, relay_proof=self.proof, worker_token=self.worker_token,
            lease=self.lease, connection=_FakeConn(make_events), binding=object(), models=("gpt-6.2-sol",),
            profile_label="personal", usage_dir=exp_dir,
            policy=SessionPolicy(
                exposure_dir=exp_dir, on_revoke=lambda: revoked_cb.append("revoked"),
                request_budget=_l1_test_budget(), **_l2_test_hold(exp_dir),
            ),
        )
        broker.start()
        self.addCleanup(broker.close)
        body = json.dumps({"model": "gpt-6.2-sol", "stream": True, "store": False,
                           "input": [{"role": "user", "content": "hi"}]}).encode()
        req = (
            f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {self.worker_token}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body

        # Hold normal dispatch_fence across multiple watcher poll cycles (>0.35s) AND past send wait (0.5s).
        with ledger.dispatch_fence(wait=1.0):
            with self.assertRaises(ExposureError) as busy_ctx:
                ledger.inspect_hold()
            self.assertEqual(busy_ctx.exception.args[0], "exposure_lock_busy")
            time.sleep(0.35)
            self.assertFalse(broker._revoked.is_set(), "ordinary lock contention must not retire a healthy slot")
            self.assertEqual(revoked_cb, [])
            busy_resp = _send_via_relay(sock_busy, self.lease, self.proof, req)
            self.assertIn(b"503 Service Unavailable", busy_resp)
            self.assertIn(b"exposure_busy", busy_resp)
            self.assertEqual(len(writes), 0)
            self.assertFalse(broker._revoked.is_set(), "busy send refusal must not permanently retire slot")

        # Once the lock is released, the healthy slot MUST still complete turns cleanly.
        ok_resp = _send_via_relay(sock_busy, self.lease, self.proof, req)
        self.assertIn(b"response.completed", ok_resp)
        self.assertEqual(len(writes), 1)
        self.assertEqual(revoked_cb, [])

    def test_gate4_r3_revocation_during_relay_create_retains_durable_lease_on_failed_remove(self):
        import gc
        import pwd
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.connection import Connection, ConnectionError, PhysicalHost
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        backend = self._make_real_profile_backend(scratch / "create_race_profiles")
        backend.connect("personal")
        view = backend.profiles.snapshot()
        personal_dir = next(p.directory for p in view.saved if p.label == "personal")
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        created_id = "c" * 64

        def _run_mid_create_revocation() -> Path:
            adapter = OpenAISessionAdapter(backend)
            pref = adapter.preflight_instance(ProviderInstanceSpec("openai", "personal", True, "subscription"))
            stop_ev = threading.Event()
            coord = session_broker._SessionSlotCoordinator(stop_ev)
            slot_root = Path(tempfile.mkdtemp(prefix="oc-chat-", dir="/tmp"))
            self.addCleanup(lambda: shutil.rmtree(slot_root, ignore_errors=True))
            slot_cm = adapter.open_slot(
                pref, slot_index=0, slot_root=slot_root, port=8401,
                worker_token="tok-create-race-" + "a" * 24,
                acknowledged_exposure_digest=None, on_revoke=coord.on_revoke,
             request_budget=_l1_test_budget(),)
            handle = slot_cm.__enter__()
            coord.register_slot(slot_cm, handle, slot_root)

            in_create = threading.Event()
            release_create = threading.Event()
            podman_calls: list[tuple] = []

            def paused_podman(*args, **_kwargs):
                podman_calls.append(args)
                if args[0] == "create":
                    in_create.set()
                    self.assertTrue(release_create.wait(5.0))
                    return subprocess.CompletedProcess(args, 0, (created_id + "\n").encode(), b"")
                return subprocess.CompletedProcess(args, 0, b"", b"")

            def trigger_revoke_mid_create():
                self.assertTrue(in_create.wait(5.0))
                coord.on_revoke(0)
                with coord._lock:
                    threads = list(coord._retire_threads)
                for th in threads:
                    th.join(timeout=5.0)
                release_create.set()

            revoker = threading.Thread(target=trigger_revoke_mid_create, daemon=True)
            revoker.start()
            spec = self._valid_spec()
            with patch.object(session_broker, "podman", side_effect=paused_podman):
                with self.assertRaisesRegex(ConnectionError, "connection_retired"):
                    session_broker._start_and_verify_slot_relay(
                        spec, "1" * 64, handle, coord, [], [], stop_ev,
                    )
            revoker.join(timeout=5.0)
            self.assertFalse(any(call[0] == "start" for call in podman_calls))

            with patch.object(session_broker, "_remove_container_verified", side_effect=RuntimeError("rm failed")):
                err = coord.teardown_all(None)
            self.assertIsNotNone(err)
            return slot_root

        retained_root = _run_mid_create_revocation()
        gc.collect()
        gc.collect()

        fresh_conn = Connection(personal_dir, host_probe=lambda: host)
        self.assertTrue(
            fresh_conn.has_active_leases(),
            "revocation during relay create erased durable lease despite failed removal!",
        )
        state_data = json.loads((personal_dir / "state.json").read_text(encoding="utf-8"))
        self.assertIn(retained_root.name, state_data.get("worker_leases", {}))

    def test_gate4_r4_exists_timeout_after_failed_create_preserves_error_root_and_lease(self):
        import gc
        import io
        import pwd
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.cli import StreamTerminal
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.managed.runtime import JobRuntimeError
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.catalog import ResolvedLaunchPlan
        from oc_providers.contracts import ProviderInstanceSpec

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        backend = self._make_real_profile_backend(scratch / "exists_timeout_profiles")
        backend.connect("personal")
        view = backend.profiles.snapshot()
        personal_dir = next(p.directory for p in view.saved if p.label == "personal")
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")

        created_slot_roots: list[Path] = []
        orig_mkdtemp = tempfile.mkdtemp

        def tracking_mkdtemp(*args, **kwargs):
            path = Path(orig_mkdtemp(*args, **kwargs))
            created_slot_roots.append(path)
            self.addCleanup(lambda p=path: shutil.rmtree(p, ignore_errors=True))
            return str(path)

        def failing_podman(*args, **_kwargs):
            if args[0] == "create":
                raise JobRuntimeError("create timed out")
            if args[:2] == ("container", "exists"):
                raise JobRuntimeError("exists probe timed out")
            return subprocess.CompletedProcess(args, 0, b"", b"")

        err_buf = io.StringIO()
        cleanup_state = {"clean": False}
        rb_root = self.root / "r4_root"
        rb_root.mkdir(mode=0o700)

        def _run_failed_create():
            adapter = OpenAISessionAdapter(backend)
            pref = adapter.preflight_instance(ProviderInstanceSpec("openai", "personal", True, "subscription"))
            plan = ResolvedLaunchPlan(
                admitted=(pref,), excluded=(), initial_provider_id="openai--personal",
                initial_model="gpt-6.2-sol", ui_mode="full", ui_source="default",
                acknowledged_digests={},
            )
            term = StreamTerminal(io.StringIO(), io.StringIO(), err_buf)
            spec = self._valid_spec()
            stop_ev = threading.Event()
            with (
                patch.object(session_broker.tempfile, "mkdtemp", side_effect=tracking_mkdtemp),
                patch.object(session_broker, "_verify_pod_with_containers", return_value=("1" * 64, [])),
                patch.object(session_broker, "_ensure_containers_idle"),
                patch.object(session_broker, "podman", side_effect=failing_podman),
            ):
                with self.assertRaisesRegex(JobRuntimeError, "create timed out"):
                    session_broker._run_multi_slot_session(
                        spec, plan, {"openai": adapter}, rb_root, stop_ev, term, cleanup_state,
                    )

        _run_failed_create()
        gc.collect()
        gc.collect()

        self.assertFalse(cleanup_state["clean"])
        self.assertEqual(len(created_slot_roots), 1)
        self.assertTrue(created_slot_roots[0].exists(), "unconfirmed slot_root must be retained for inspection")
        self.assertIn("Provider session cleanup needs verification", err_buf.getvalue())
        fresh_conn = Connection(personal_dir, host_probe=lambda: host)
        self.assertTrue(
            fresh_conn.has_active_leases(),
            "durable lease must remain on disk when container exists probe times out after failed create",
        )

    def _setup_create_outcome_env(self, label: str):
        import pwd
        from oc_openai.connection import PhysicalHost

        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        backend = self._make_real_profile_backend(scratch / label)
        backend.connect("personal")
        view = backend.profiles.snapshot()
        personal_dir = next(p.directory for p in view.saved if p.label == "personal")
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        return backend, personal_dir, host

    def _run_create_outcome_case(
        self, env, *, case_id: str, podman_fn, expected_pat: str, expect_retained: bool,
    ):
        import gc
        import io
        from unittest.mock import patch
        from oc_openai import session_broker
        from oc_openai.cli import StreamTerminal
        from oc_openai.connection import Connection
        from oc_openai.managed.runtime import JobRuntimeError
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.catalog import ResolvedLaunchPlan
        from oc_providers.contracts import ProviderInstanceSpec

        backend, personal_dir, host = env
        created_slot_roots: list[Path] = []
        orig_mkdtemp = tempfile.mkdtemp

        def tracking_mkdtemp(*args, **kwargs):
            path = Path(orig_mkdtemp(*args, **kwargs))
            created_slot_roots.append(path)
            self.addCleanup(lambda p=path: shutil.rmtree(p, ignore_errors=True))
            return str(path)

        err_buf = io.StringIO()
        cleanup_state = {"clean": False}
        rb_root = self.root / f"create_case_{case_id}"
        rb_root.mkdir(mode=0o700)

        def _invoke():
            adapter = OpenAISessionAdapter(backend)
            pref = adapter.preflight_instance(ProviderInstanceSpec("openai", "personal", True, "subscription"))
            plan = ResolvedLaunchPlan(
                admitted=(pref,), excluded=(), initial_provider_id="openai--personal",
                initial_model="gpt-6.2-sol", ui_mode="full", ui_source="default",
                acknowledged_digests={},
            )
            term = StreamTerminal(io.StringIO(), io.StringIO(), err_buf)
            spec = self._valid_spec()
            stop_ev = threading.Event()
            with (
                patch.object(session_broker.tempfile, "mkdtemp", side_effect=tracking_mkdtemp),
                patch.object(session_broker, "_verify_pod_with_containers", return_value=("1" * 64, [])),
                patch.object(session_broker, "_ensure_containers_idle"),
                patch.object(session_broker, "_verify_relay_prestart"),
                patch.object(session_broker, "podman", side_effect=podman_fn),
            ):
                with self.assertRaisesRegex(JobRuntimeError, expected_pat):
                    session_broker._run_multi_slot_session(
                        spec, plan, {"openai": adapter}, rb_root, stop_ev, term, cleanup_state,
                    )

        _invoke()
        gc.collect()
        gc.collect()

        self.assertEqual(len(created_slot_roots), 1)
        fresh_conn = Connection(personal_dir, host_probe=lambda: host)
        if expect_retained:
            self.assertFalse(cleanup_state["clean"])
            self.assertTrue((created_slot_roots[0] / "grant").is_dir(), "grant dir must be retained")
            self.assertIn("Provider session cleanup needs verification", err_buf.getvalue())
            self.assertTrue(fresh_conn.has_active_leases(), "durable lease must be retained on uncertain create")
            # Clear retained lease so subsequent subtests start cleanly.
            state_path = personal_dir / "state.json"
            data = json.loads(state_path.read_text(encoding="utf-8"))
            data.pop("worker_leases", None)
            state_path.write_text(json.dumps(data), encoding="utf-8")
            state_path.chmod(0o600)
        else:
            self.assertTrue(cleanup_state["clean"])
            self.assertFalse(created_slot_roots[0].exists(), "grant dir must be cleaned after verified removal")
            self.assertFalse(fresh_conn.has_active_leases(), "durable lease must be released after verified removal")

    def test_gate4_r5_lost_create_ack_retains_lease_and_grant_dir_even_if_exists_reports_absent(self):
        from oc_openai.managed.runtime import JobRuntimeError

        env = self._setup_create_outcome_env("lost_ack_profiles")
        for mode, expected_pat in (("lost_ack", "lost ack"), ("timeout_124", r"Podman create failed \(124\)")):
            with self.subTest(mode=mode):
                def flaky_podman(*args, _mode=mode, **_kwargs):
                    if args[0] == "create":
                        if _mode == "lost_ack":
                            raise JobRuntimeError("Podman create failed or timed out (lost ack)")
                        return subprocess.CompletedProcess(args, 124, b"", b"")
                    if args[:2] == ("container", "exists"):
                        return subprocess.CompletedProcess(args, 1, b"", b"")
                    return subprocess.CompletedProcess(args, 0, b"", b"")

                self._run_create_outcome_case(
                    env, case_id=f"r5_{mode}", podman_fn=flaky_podman,
                    expected_pat=expected_pat, expect_retained=True,
                )

    def test_gate4_r6_host_wrapper_nonzero_create_retains_lease_and_grant_dir(self):
        from oc_openai.managed.runtime import JobRuntimeError

        env = self._setup_create_outcome_env("wrapper_fail_profiles")
        # Wrapper SIGTERM (-15), bridge failure (1), and unverified nonzero (125) lack host-side
        # create completion evidence and MUST retain both durable lease and grant dir even when
        # `podman container exists` transiently reports absence (rc=1).
        for label, rc in (("sigterm", -15), ("bridge_1", 1), ("exit_125", 125)):
            with self.subTest(label=label, rc=rc):
                def wrapper_fail_podman(*args, _rc=rc, **_kwargs):
                    if args[0] == "create":
                        return subprocess.CompletedProcess(args, _rc, b"", b"")
                    if args[:2] == ("container", "exists"):
                        return subprocess.CompletedProcess(args, 1, b"", b"")
                    return subprocess.CompletedProcess(args, 0, b"", b"")

                self._run_create_outcome_case(
                    env, case_id=f"r6_{label}", podman_fn=wrapper_fail_podman,
                    expected_pat=rf"Podman create failed \({rc}\)", expect_retained=True,
                )

        # Control: verified create returning a 64-hex ID followed by verified removal of that exact
        # ID cleanly releases both the durable lease and the grant directory.
        created_id = "d" * 64
        removed_ids: list[str] = []

        def verified_create_then_fail_start(*args, **_kwargs):
            if args[0] == "create":
                return subprocess.CompletedProcess(args, 0, (created_id + "\n").encode("ascii"), b"")
            if args[0] == "start":
                raise JobRuntimeError("simulated start failure")
            if args[:2] == ("rm", "-f"):
                removed_ids.append(args[2])
                return subprocess.CompletedProcess(args, 0, (args[2] + "\n").encode("ascii"), b"")
            if args[:2] == ("container", "exists") and args[2] == created_id:
                return subprocess.CompletedProcess(args, 1, b"", b"")
            return subprocess.CompletedProcess(args, 0, b"", b"")

        self._run_create_outcome_case(
            env, case_id="r6_verified_control", podman_fn=verified_create_then_fail_start,
            expected_pat="simulated start failure", expect_retained=False,
        )
        self.assertEqual(removed_ids, [created_id])


class _FakeClockBrokerL1:
    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _AutoTerminalBrokerL1:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def attended(self) -> bool:
        return True

    def write(self, text: str) -> None:
        self.lines.append(text)

    def error(self, text: str) -> None:
        self.lines.append(f"ERR: {text}")

    def confirm(self, prompt: str) -> bool:
        self.lines.append(prompt)
        return True

    def choose(self, prompt: str, options: list[str]) -> int:
        return 0


class _DummyLeaseL1:
    def __init__(self) -> None:
        self.deadline_ns = int((time.monotonic() + 3600) * 1e9)
        self._active = True

    def active(self) -> bool:
        return self._active

    def status(self) -> str:
        return "active" if self._active else "terminal"

    @contextlib.contextmanager
    def fence(self):
        yield


class _FakeBrokerConnectionL1:
    def __init__(self, stream_fn) -> None:
        self._stream_fn = stream_fn
        self.calls = 0

    def require_active(self, _binding) -> None:
        return None

    @contextlib.contextmanager
    def active_fence(self, _binding):
        yield

    @contextlib.contextmanager
    def interactive_responses(self, _binding, body, before_send=None, *, write_fence=None, **kwargs):
        self.calls += 1

        def _fenced_before_send():
            fence_ctx = write_fence() if write_fence is not None else contextlib.nullcontext()
            with fence_ctx:
                if before_send is not None:
                    before_send()

        events = self._stream_fn(self.calls, body, _fenced_before_send, kwargs)
        yield iter(events)


def _send_uds_http_l1(sock_path: Path, proof: bytes, raw_http: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(str(sock_path))
        frame = relay_mod.PROOF_PREFIX + proof + len(raw_http).to_bytes(4, "big") + raw_http
        s.sendall(frame)
        chunks: list[bytes] = []
        while True:
            data = s.recv(16_384)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def _http_post_responses_l1(token: str, model: str = "gpt-5.4", prompt: str = "hi", port: int = 8401) -> bytes:
    body = json.dumps({
        "model": model,
        "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt}]}],
        "stream": True,
        "store": False,
    }).encode("utf-8")
    return (
        f"POST /v1/responses HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Authorization: Bearer {token}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    ).encode("ascii") + body


def _http_get_models_l1(token: str, port: int = 8401) -> bytes:
    return (
        f"GET /v1/models HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Authorization: Bearer {token}\r\n\r\n"
    ).encode("ascii")


def _completed_sse_events_l1(resp_id: str, model: str, text: str, usage: dict | None) -> list[dict]:
    msg = {
        "id": f"msg_{resp_id}", "type": "message", "role": "assistant", "status": "completed",
        "content": [{"type": "output_text", "text": text, "annotations": []}],
    }
    resp = {"id": resp_id, "object": "response", "model": model, "status": "completed", "output": [msg]}
    if usage is not None:
        resp["usage"] = usage
    return [
        {"type": "response.created", "response": {"id": resp_id, "object": "response", "model": model, "status": "in_progress", "output": []}},
        {"type": "response.output_item.added", "output_index": 0, "item": {**msg, "status": "in_progress", "content": []}},
        {"type": "response.output_text.delta", "item_id": msg["id"], "output_index": 0, "content_index": 0, "delta": text},
        {"type": "response.output_text.done", "item_id": msg["id"], "output_index": 0, "content_index": 0, "text": text},
        {"type": "response.output_item.done", "output_index": 0, "item": msg},
        {"type": "response.completed", "response": resp},
    ]


class LaunchLimitsProtocolAndConnectionTests(unittest.TestCase):
    def test_protocol_retry_after_and_sse_budget_headers(self):
        from oc_openai.session_protocol import format_error_response, sse_response_headers
        from oc_providers.launch_limits import LaunchBudgetCoordinator

        r429 = format_error_response(429, "instance_prewrite_backoff", "Wait", retry_after=5)
        self.assertIn(b"HTTP/1.1 429 Too Many Requests\r\n", r429)
        self.assertIn(b"Retry-After: 5\r\n", r429)
        with self.assertRaises(ValueError):
            format_error_response(400, "x", "y", retry_after=5)
        with self.assertRaises(ValueError):
            format_error_response(429, "x", "y", retry_after=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            format_error_response(429, "x", "y", retry_after=0)

        coord = LaunchBudgetCoordinator()
        b = coord.budget_for("openai--w", "openai/w", max_requests=10, max_concurrent=2)
        for _ in range(8):
            with b.attempt(worst_case_units=200_000) as st:
                claim = b.claim_before_write(st, worst_case_input=100_000, worst_case_output=100_000)
                b.record_completed_usage(claim, actual_usage=(10, 5), upstream_completed=True)
        hdrs = sse_response_headers(budget_claim=claim)
        self.assertIn(b"X-OC-Requests-Used: 8\r\n", hdrs)
        self.assertIn(b"X-OC-Requests-Limit: 10\r\n", hdrs)
        self.assertIn(b"X-OC-Requests-Remaining: 2\r\n", hdrs)
        self.assertIn(b"X-OC-Budget-Warning: instance:80\r\n", hdrs)

        class _BadClaimCounts:
            used, limit, remaining, warnings = -1, 5, 1, ()

        class _BadClaimWarn:
            used, limit, remaining, warnings = 1, 5, 4, ("evil\r\nheader",)

        with self.assertRaises(ValueError):
            sse_response_headers(budget_claim=_BadClaimCounts())
        with self.assertRaises(ValueError):
            sse_response_headers(budget_claim=_BadClaimWarn())

    def test_models_cache_scoped_to_interactive_attempt_and_bypassed_by_canary(self):
        import pwd
        from oc_openai.connection import Binding, Connection
        from oc_openai.responses import API_HOST, MODELS

        clock = _FakeClockBrokerL1(500.0)
        calls: list[str] = []

        class _FakeTransport:
            def json(self, host, path, *, bearer, cancellation, dispatch):
                assert host == API_HOST and path == MODELS
                calls.append(bearer)
                return 200, {"models": [{"slug": "gpt-5.4", "visibility": "list"}]}

            @contextlib.contextmanager
            def responses(self, body, bearer, cancellation, dispatch, **options):
                yield iter([])

        with tempfile.TemporaryDirectory() as td:
            conn = Connection(Path(td), transport=_FakeTransport(), clock=clock)
            conn.require_active = lambda _b: None  # type: ignore[method-assign]
            conn._dispatch = lambda *a, **k: None  # type: ignore[method-assign]
            conn._refresh = lambda _b, **_k: "tok_a"  # type: ignore[method-assign]
            conn._operation = lambda *_a, **_k: contextlib.nullcontext(SimpleNamespace(check=lambda: None))  # type: ignore[method-assign]
            binding = Binding("gen_1", "prof_1")

            self.assertEqual(conn._models(binding, "tok_a", None), ("gpt-5.4",))
            self.assertEqual(conn._models(binding, "tok_a", None), ("gpt-5.4",))
            self.assertEqual(len(calls), 2)

            self.assertEqual(conn._interactive_models(binding, "tok_a", None), ("gpt-5.4",))
            self.assertEqual(conn._interactive_models(binding, "tok_a", None), ("gpt-5.4",))
            self.assertEqual(len(calls), 3)

            self.assertEqual(conn._models(binding, "tok_a", None, catalog_capture=object()), ("gpt-5.4",))
            self.assertEqual(len(calls), 4)

            self.assertEqual(conn._interactive_models(binding, "tok_b", None), ("gpt-5.4",))
            self.assertEqual(len(calls), 5)

            clock.advance(60.5)
            self.assertEqual(conn._interactive_models(binding, "tok_b", None), ("gpt-5.4",))
            self.assertEqual(len(calls), 6)

            conn._clear_models_cache()
            self.assertEqual(conn._interactive_models(binding, "tok_b", None), ("gpt-5.4",))
            self.assertEqual(len(calls), 7)

            # L1-P2-1 regression: interactive_responses warms cache (1 hit), second interactive_responses hits cache (still 1),
            # then canary_responses MUST bypass cache and issue a fresh live GET /models (2 hits).
            conn._clear_models_cache()
            calls.clear()
            body = {"model": "gpt-5.4", "input": [], "store": False, "stream": True}
            with conn.interactive_responses(binding, body) as events:
                list(events)
            self.assertEqual(len(calls), 1)
            with conn.interactive_responses(binding, body) as events:
                list(events)
            self.assertEqual(len(calls), 1)
            with conn.canary_responses(
                binding, body, authorization=contextlib.nullcontext, before_write=lambda: None,
            ) as events:
                list(events)
            self.assertEqual(len(calls), 2)


class LaunchLimitsBrokerAndAdapterTests(unittest.TestCase):
    def test_open_slot_refuses_missing_request_budget(self):
        from oc_openai.profiles import Profile
        from oc_openai.session_adapter import OpenAISessionAdapter, _OpenAISlotTarget
        from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ProviderIntegrityError, ReadinessState

        adapter = OpenAISessionAdapter(lambda: None)  # type: ignore[arg-type]
        spec = ProviderInstanceSpec(kind="openai", label="work", enabled=True, auth_mode="subscription")
        fake_prof = Profile(label="work", directory=Path("/tmp"), epoch=1, client_id="cid_1", host_id="h1")
        pf_ok = InstancePreflight(
            spec=spec, readiness=ReadinessState.READY, models=("gpt-5.4",),
            handle=_OpenAISlotTarget(fake_prof, object(), object()),
        )
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ProviderIntegrityError) as err:
                with adapter.open_slot(
                    pf_ok, slot_index=0, slot_root=Path(td), port=8401, worker_token="tok",
                    acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
                ):
                    pass
            self.assertEqual(err.exception.code, "missing_request_budget")

    def test_broker_fail_closed_models_bypass_400_429_and_post_completed_disconnect_overage(self):
        from oc_providers.launch_limits import LaunchBudgetCoordinator

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="oc-l1-b-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            exp_dir = root / "exp"
            exp_dir.mkdir(mode=0o700)
            sock_path = root / "provider.sock"
            proof = b"p" * relay_mod.PROOF_SIZE
            token = "tok-broker-l1-test"

            conn_unused = _FakeBrokerConnectionL1(lambda *a: [])
            broker_nobudget = SessionBroker(
                socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
                connection=conn_unused, binding=object(), models=("gpt-5.4",), profile_label="work",
                usage_dir=exp_dir, policy=SessionPolicy(exposure_dir=exp_dir),
            )
            broker_nobudget.start()
            try:
                raw = _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
                self.assertIn(b"HTTP/1.1 400 Bad Request", raw)
                self.assertIn(b"missing_request_budget", raw)
                self.assertEqual(conn_unused.calls, 0)
            finally:
                broker_nobudget.close()

            clock = _FakeClockBrokerL1(1_000.0)
            coord = LaunchBudgetCoordinator(clock=clock)
            budget = coord.budget_for("openai--work", "openai/work", max_requests=1, max_concurrent=1)

            def _ok_stream(call_idx, body, before_send, _kwargs):
                before_send()
                return _completed_sse_events_l1(f"r{call_idx}", "gpt-5.4", "ok", {"input_tokens": 50, "output_tokens": 5, "total_tokens": 55})

            conn_ok = _FakeBrokerConnectionL1(_ok_stream)
            broker = SessionBroker(
                socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
                connection=conn_ok, binding=object(), models=("gpt-5.4",), profile_label="work",
                usage_dir=exp_dir, policy=SessionPolicy(exposure_dir=exp_dir, request_budget=budget, **_l2_test_hold(exp_dir)),
            )
            broker.start()
            try:
                r1 = _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
                self.assertIn(b"HTTP/1.1 200 OK", r1)
                self.assertIn(b"X-OC-Requests-Used: 1\r\n", r1)
                self.assertIn(b"X-OC-Requests-Limit: 1\r\n", r1)
                self.assertIn(b"X-OC-Requests-Remaining: 0\r\n", r1)

                r2 = _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
                self.assertIn(b"HTTP/1.1 400 Bad Request", r2)
                self.assertIn(b"instance_request_limit_reached", r2)
                self.assertNotIn(b"Retry-After", r2)
                self.assertFalse(broker._revoked.is_set())

                rm = _send_uds_http_l1(sock_path, proof, _http_get_models_l1(token))
                self.assertIn(b"HTTP/1.1 200 OK", rm)
            finally:
                broker.close()

            coord_bo = LaunchBudgetCoordinator(clock=clock)
            budget_bo = coord_bo.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)

            def _abort_before_write(_idx, _body, _before_send, _kwargs):
                raise OSError("network_down_before_write")

            conn_bo = _FakeBrokerConnectionL1(_abort_before_write)
            broker_bo = SessionBroker(
                socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
                connection=conn_bo, binding=object(), models=("gpt-5.4",), profile_label="work",
                usage_dir=exp_dir, policy=SessionPolicy(exposure_dir=exp_dir, request_budget=budget_bo, **_l2_test_hold(exp_dir)),
            )
            broker_bo.start()
            try:
                _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
                self.assertEqual(conn_bo.calls, 1)
                r_bo = _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
                self.assertIn(b"HTTP/1.1 429 Too Many Requests", r_bo)
                self.assertIn(b"Retry-After: 1\r\n", r_bo)
                self.assertIn(b"instance_prewrite_backoff", r_bo)
                self.assertEqual(conn_bo.calls, 1)
            finally:
                broker_bo.close()

            # L1-P3-1: trigger a real BrokenPipeError during _send_fenced on the response.completed frame
            # and verify finally: settlement still observes projector.usage, charges 950_010 (not uncertain), and latches overage_hold.
            coord_ov = LaunchBudgetCoordinator(clock=clock)
            budget_ov = coord_ov.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)

            def _overage_stream(call_idx, _body, before_send, _kwargs):
                before_send()
                return _completed_sse_events_l1(
                    f"ov{call_idx}", "gpt-5.4", "hi",
                    {"input_tokens": 950_000, "output_tokens": 10, "total_tokens": 950_010},
                )

            conn_ov = _FakeBrokerConnectionL1(_overage_stream)
            broker_ov = SessionBroker(
                socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
                connection=conn_ov, binding=object(), models=("gpt-5.4",), profile_label="work",
                usage_dir=exp_dir, policy=SessionPolicy(exposure_dir=exp_dir, request_budget=budget_ov, **_l2_test_hold(exp_dir)),
            )
            real_send_fenced = broker_ov._send_fenced

            def _disconnect_on_completed(peer, data):
                if b"response.completed" in data:
                    raise BrokenPipeError("peer disconnected on completed frame")
                return real_send_fenced(peer, data)

            broker_ov._send_fenced = _disconnect_on_completed  # type: ignore[method-assign]
            broker_ov.start()
            try:
                _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
                self.assertEqual(budget_ov._held_reason, "overage_hold")
                self.assertEqual(budget_ov._usage_used, 950_010)
                self.assertEqual(budget_ov._uncertain_charges, 0)
                r_ov2 = _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
                self.assertIn(b"HTTP/1.1 400 Bad Request", r_ov2)
                self.assertIn(b"overage_hold", r_ov2)
                self.assertEqual(conn_ov.calls, 1)
            finally:
                broker_ov.close()

    def test_broker_before_write_order_warnings_proof_none_cutover_and_notice_enforcement_parity(self):
        from oc_openai import session_broker
        from oc_openai.session_broker import (
            _ProofTurnCutover,
            _budget_for_admitted_item,
            _make_launch_budget_coordinator,
            _open_fn_accepts_request_budget,
            _run_multi_slot_session,
        )
        from oc_providers.catalog import plan_interactive_launch
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ReadinessState
        from oc_providers.launch_limits import BudgetExceededError, DEFAULT_MAX_REQUESTS_PER_INSTANCE, LaunchBudgetCoordinator

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="oc-l1-edge-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            exp_dir = root / "exp"
            exp_dir.mkdir(mode=0o700)
            sock_path = root / "provider.sock"
            proof = b"q" * relay_mod.PROOF_SIZE
            token = "tok-broker-l1-edge"

            coord = LaunchBudgetCoordinator()
            budget = coord.budget_for("openai--w", "openai/w", max_requests=5, max_concurrent=2)
            recorded: list[tuple[str, str]] = []

            def _warn_stream(call_idx, _body, before_send, _kwargs):
                before_send()
                return _completed_sse_events_l1(f"w{call_idx}", "gpt-5.4", "ok", {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15})

            conn_w = _FakeBrokerConnectionL1(_warn_stream)
            broker_w = SessionBroker(
                socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
                connection=conn_w, binding=object(), models=("gpt-5.4",), profile_label="w",
                usage_dir=exp_dir, policy=SessionPolicy(exposure_dir=exp_dir, request_budget=budget, **_l2_test_hold(exp_dir)),
            )
            broker_w._record_usage = lambda *, model, outcome, usage=None: recorded.append((model, outcome))  # type: ignore[method-assign]
            broker_w.start()
            try:
                for i in range(4):
                    resp = _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
                    self.assertIn(b"HTTP/1.1 200 OK", resp)
                    if i == 3:
                        self.assertIn(b"X-OC-Budget-Warning: instance:80,instance:95\r\n", resp)
                self.assertIn(("gpt-5.4", "budget_warning:instance:80,instance:95"), recorded)
            finally:
                broker_w.close()

            fake_pg = SimpleNamespace(
                snapshot_arrival=lambda: 1,
                register_accept_drain=lambda _fn: None,
                unregister_accept_drain=lambda _fn: None,
                claim_for_write=Mock(),
            )
            broker_pg = SessionBroker(
                socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
                connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
                profile_label="w", usage_dir=exp_dir, policy=SessionPolicy(exposure_dir=exp_dir, proof_gate=fake_pg),
            )
            fake_peer = object()
            cancel_ev = threading.Event()
            hook_none = broker_pg._make_before_write_hook(
                fake_peer, cancel_ev, arrival=1, outbound_body={"model": "gpt-5.4", "input": []},
                attempt_state={}, bounds=(100, 100, 200),
            )
            hook_none()
            self.assertIn(fake_peer, broker_pg._possible_send_peers)
            fake_pg.claim_for_write.assert_called_once()

            order_log: list[str] = []
            race_budget = Mock()
            race_budget.check_claimable.side_effect = lambda **_k: order_log.append("check")
            race_budget.claim_before_write.side_effect = BudgetExceededError(
                "launch_total_request_limit_reached", http_status=400, scope_label="launch", used=1, limit=1,
            )
            broker_race = SessionBroker(
                socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
                connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
                profile_label="w", usage_dir=exp_dir,
                policy=SessionPolicy(exposure_dir=exp_dir, request_budget=race_budget),
            )
            broker_race._claim_proof_write = lambda *_a: order_log.append("proof")  # type: ignore[method-assign]
            race_peer = object()
            hook_race = broker_race._make_before_write_hook(
                race_peer, threading.Event(), arrival=None, outbound_body={"model": "gpt-5.4", "input": []},
                attempt_state={}, bounds=(100, 100, 200),
            )
            with self.assertRaises(BudgetExceededError):
                hook_race()
            self.assertEqual(order_log, ["check", "proof"])
            self.assertNotIn(race_peer, broker_race._possible_send_peers)

            broker_race._settle_turn_budget(
                "gpt-5.4", {"claimed": False, "claim": None}, SimpleNamespace(usage=None, completed_seen=False),
            )
            race_budget.record_completed_usage.assert_not_called()

        # Notice-matches-enforcement parity (L1-P2-2 / claude-acp finding 2):
        # Pre-launch disclosure and _budget_for_admitted_item use the same shared resolver.
        spec_ovr = ProviderInstanceSpec(
            kind="openai", label="home", enabled=True, auth_mode="subscription",
            max_requests_per_instance=50_000, max_concurrent_requests=8,
            max_usage_tokens_per_instance=2_000_000_000,
        )

        class _StubAdapterParity:
            kind = "openai"
            def is_qualified(self, a, p): return True
            def preflight_instance(self, i): return InstancePreflight(spec=i, readiness=ReadinessState.READY, models=("gpt-5.4",))

        term_p = _AutoTerminalBrokerL1()
        plan_p = plan_interactive_launch(
            instance_name="d", cwd="w", provider_filter="", cli_ui_mode="default",
            config=ProviderConfig(instances=(spec_ovr,), provider_defaults={}, launch=LaunchDefaults()),
            adapters={"openai": _StubAdapterParity()}, terminal=term_p,
        )
        enforced = _budget_for_admitted_item(_make_launch_budget_coordinator(plan_p), plan_p, plan_p.admitted[0])
        self.assertEqual(enforced.limits_tuple(), (50_000, 8, 2_000_000_000))
        ovr_lines = [line for line in term_p.lines if "Per-launch limits override for openai/home:" in line]
        self.assertEqual(len(ovr_lines), 1)
        self.assertIn("50000 req, 8 concurrent, 2,000,000,000 tokens", ovr_lines[0])

        spec = ProviderInstanceSpec(kind="openai", label="w", enabled=True, auth_mode="subscription")
        item = InstancePreflight(spec=spec, readiness=ReadinessState.READY, models=("gpt-5.4",))
        coord_fb = LaunchBudgetCoordinator()
        b_fb = _budget_for_admitted_item(coord_fb, SimpleNamespace(launch="not-launch-defaults"), item)
        self.assertEqual(b_fb.max_requests, DEFAULT_MAX_REQUESTS_PER_INSTANCE)
        self.assertTrue(_open_fn_accepts_request_budget(object()))
        self.assertEqual(session_broker._slot_budget_kwargs(None, fake_plan_none := SimpleNamespace(launch=LaunchDefaults()), item, lambda x: None, allow_legacy=True), {})
        self.assertEqual(session_broker._slot_budget_kwargs(coord_fb, fake_plan_none, item, lambda x: None, allow_legacy=True), {})

        seen_budget: list[object] = []

        class _StopAfterOpen(RuntimeError):
            pass

        def _fake_open_slot(_item, **kwargs):
            seen_budget.append(kwargs.get("request_budget"))
            raise _StopAfterOpen("budget_captured")

        fake_adapter = SimpleNamespace(open_slot=_fake_open_slot)
        disc_handle = SimpleNamespace(lease_release_confirmed=True)
        disc_state = SimpleNamespace(
            retired=True, lease_confirmed_released=True, handle=disc_handle,
            allow_legacy=True, relay_id="disc-relay-0",
        )
        fake_coord = SimpleNamespace(
            _lock=threading.Lock(),
            _slots={0: disc_state},
            _retire_threads=[],
            _cleanup_error=None,
            retire_slot_for_cutover=lambda _idx: None,
            _join_retire_threads=lambda _entries: None,
            track_slot_root=lambda _p: None,
            on_revoke=lambda _i: None,
        )
        fake_plan = SimpleNamespace(launch=LaunchDefaults())
        fake_gate = SimpleNamespace(
            approval=SimpleNamespace(scoped_provider_id=spec.scoped_id),
            verify_ready_for_arm=lambda: None,
        )
        fake_proof_opts = SimpleNamespace(
            proof_gate=fake_gate,
            on_slot_lease_released=None,
            on_slot_prepare=None,
        )
        cutover = _ProofTurnCutover(
            spec={"pod": "p", "instance": "i", "relay": "r"},
            pod_id="pod-1",
            coordinator=fake_coord,
            sidecars=[],
            started_relay_ids=["disc-relay-0"],
            stop_event=threading.Event(),
            proof_options=fake_proof_opts,
            budget_coord=coord_fb,
            plan=fake_plan,
        )
        cutover.record_discovery_slot(
            slot_index=0, item=item, adapter=fake_adapter, port=8401, worker_token="tok", ack_digest=None,
        )
        with tempfile.TemporaryDirectory() as td_cut, \
                patch.object(session_broker, "SHARED_TMP", Path(td_cut)), \
                patch.object(session_broker, "_slot_has_active_clients", return_value=False):
            with self.assertRaises(_StopAfterOpen):
                cutover.arm_turn_route("row", "digest")
        self.assertEqual(len(seen_budget), 1)
        self.assertIsNotNone(seen_budget[0])

        # Post-exit summary printed in finally: on normal exit, on exception after work, and skipped if budget_coord never created.
        def _fake_open_single(_idx, _item, ctx):
            b_slot = _budget_for_admitted_item(ctx["budget_coord"], ctx["plan"], _item)
            with b_slot.attempt(worst_case_units=200_000) as st:
                c = b_slot.claim_before_write(st, worst_case_input=100_000, worst_case_output=100_000)
                b_slot.record_completed_usage(c, actual_usage=None, upstream_completed=False)

        fake_session_plan = SimpleNamespace(
            admitted=(item,),
            launch=LaunchDefaults(),
            ui_mode="default",
            initial_provider_id=spec.scoped_id,
            initial_model="gpt-5.4",
        )
        fake_slot_coord = Mock()
        fake_slot_coord.any_active.return_value = True
        notice_sources = session_broker._SessionSlotCoordinator(threading.Event())
        notice_sources._post_exit_notices.extend((lambda: None, lambda: "Claude hold after teardown" if after_teardown else None))
        fake_slot_coord.write_post_exit_notices.side_effect = notice_sources.write_post_exit_notices
        after_teardown = False

        def final_teardown(*_args):
            nonlocal after_teardown
            after_teardown = True
            return True

        session_spec = {"pod": "p", "instance": "i", "relay": "r", "agent": "a", "chromium": "", "postgres": "", "dind": ""}
        cleanup_base = {
            "clean": False, "proof_options": None, "prepared_pod": None, "checkpoint": None,
            "before_lease": None, "created": None, "cleanup_budget": None, "prepared_route": None,
        }
        with patch.object(session_broker, "_SessionSlotCoordinator", return_value=fake_slot_coord), \
                patch.object(session_broker, "_verify_pod_with_containers", return_value=("pod-1", [])), \
                patch.object(session_broker, "_spec_for_verified_pod", side_effect=lambda s, *_: s), \
                patch.object(session_broker, "_session_worker_config", return_value={}), \
                patch.object(session_broker, "_write_session_opencode_config", return_value=Path("/tmp/cfg.json")), \
                patch.object(session_broker, "_ensure_containers_idle"), \
                patch.object(session_broker, "_open_single_admitted_slot", side_effect=_fake_open_single), \
                patch.object(session_broker, "_start_session_agent", return_value="agent-1"), \
                patch.object(session_broker, "_finalize_session_teardown", side_effect=final_teardown):
            term_ok = _AutoTerminalBrokerL1()
            with tempfile.TemporaryDirectory() as td_ms, \
                    patch.object(session_broker, "_attach_session_worker", return_value=0):
                rc = _run_multi_slot_session(
                    session_spec, fake_session_plan, {"openai": fake_adapter},
                    Path(td_ms), threading.Event(), term_ok, dict(cleanup_base),
                )
            self.assertEqual(rc, 0)
            self.assertEqual(term_ok.lines.count("Claude hold after teardown"), 1)
            self.assertTrue(any(line.startswith("[budget] openai/w:") for line in term_ok.lines))

            term_exc = _AutoTerminalBrokerL1()
            after_teardown = False
            with tempfile.TemporaryDirectory() as td_ms2, \
                    patch.object(session_broker, "_attach_session_worker", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    _run_multi_slot_session(
                        session_spec, fake_session_plan, {"openai": fake_adapter},
                        Path(td_ms2), threading.Event(), term_exc, dict(cleanup_base),
                    )
            self.assertTrue(any(line.startswith("[budget] openai/w:") for line in term_exc.lines))
            self.assertEqual(term_exc.lines.count("Claude hold after teardown"), 1)

            notice_sources._post_exit_notices[:] = [lambda: None]
            quiet = _AutoTerminalBrokerL1()
            with tempfile.TemporaryDirectory() as td_quiet, patch.object(session_broker, "_attach_session_worker", return_value=0):
                rc = _run_multi_slot_session(
                    session_spec, fake_session_plan, {"openai": fake_adapter},
                    Path(td_quiet), threading.Event(), quiet, dict(cleanup_base),
                )
            self.assertEqual(rc, 0)
            self.assertTrue(all(line.startswith("[budget] ") for line in quiet.lines))

        # Early failure before budget_coord is created hits _emit_budget_summary(..., None) cleanly.
        term_early = _AutoTerminalBrokerL1()
        after_teardown = False
        with patch.object(session_broker, "_SessionSlotCoordinator", return_value=fake_slot_coord), \
                patch.object(session_broker, "_verify_pod_with_containers", side_effect=RuntimeError("pod_missing")), \
                patch.object(session_broker, "_finalize_session_teardown", return_value=True):
            with tempfile.TemporaryDirectory() as td_ms3:
                with self.assertRaises(RuntimeError):
                    _run_multi_slot_session(
                        session_spec, fake_session_plan, {"openai": fake_adapter},
                        Path(td_ms3), threading.Event(), term_early, dict(cleanup_base),
                    )
        self.assertEqual(term_early.lines, [])

    def test_validate_preconfirmed_plan_refuses_launch_and_instance_limit_drift(self):
        from oc_openai.session_broker import _validate_preconfirmed_plan
        from oc_providers.catalog import LaunchRefusedError, ResolvedLaunchPlan
        from oc_providers.config import LaunchDefaults, ProviderConfig
        from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ReadinessState

        digest = "a" * 64
        spec_cfg = ProviderInstanceSpec(
            kind="openai", label="work", enabled=True, auth_mode="subscription",
            max_requests_per_instance=250, max_concurrent_requests=2,
            max_usage_tokens_per_instance=50_000_000,
        )
        cfg = ProviderConfig(
            instances=(spec_cfg,),
            provider_defaults={},
            launch=LaunchDefaults(max_requests_per_instance=500, max_total_requests_per_launch=1000),
        )
        approval = SimpleNamespace(
            ui_mode="default",
            scoped_provider_id=spec_cfg.scoped_id,
            approved_model="gpt-5.4",
            auth_mode="subscription",
            providers_config_digest=digest,
        )
        gate = SimpleNamespace(approval=approval)
        plan_ok = ResolvedLaunchPlan(
            admitted=(InstancePreflight(spec=spec_cfg, readiness=ReadinessState.READY, models=("gpt-5.4",)),),
            excluded=(),
            acknowledged_digests={},
            initial_provider_id=spec_cfg.scoped_id,
            initial_model="gpt-5.4",
            ui_mode="default",
            ui_source="default",
            launch=cfg.launch,
        )
        _validate_preconfirmed_plan(plan_ok, gate, cfg, digest)

        # Launch defaults drift refused.
        plan_bad_launch = ResolvedLaunchPlan(
            admitted=plan_ok.admitted, excluded=(), acknowledged_digests={},
            initial_provider_id=spec_cfg.scoped_id, initial_model="gpt-5.4",
            ui_mode="default", ui_source="default",
            launch=LaunchDefaults(max_requests_per_instance=9999),
        )
        with self.assertRaises(LaunchRefusedError) as err_launch:
            _validate_preconfirmed_plan(plan_bad_launch, gate, cfg, digest)
        self.assertEqual(err_launch.exception.code, "proof_config_mismatch")

        # Per-instance limit override drift refused.
        spec_drift = ProviderInstanceSpec(
            kind="openai", label="work", enabled=True, auth_mode="subscription",
            max_requests_per_instance=9999, max_concurrent_requests=2,
            max_usage_tokens_per_instance=50_000_000,
        )
        plan_bad_spec = ResolvedLaunchPlan(
            admitted=(InstancePreflight(spec=spec_drift, readiness=ReadinessState.READY, models=("gpt-5.4",)),),
            excluded=(), acknowledged_digests={},
            initial_provider_id=spec_cfg.scoped_id, initial_model="gpt-5.4",
            ui_mode="default", ui_source="default",
            launch=cfg.launch,
        )
        with self.assertRaises(LaunchRefusedError) as err_spec:
            _validate_preconfirmed_plan(plan_bad_spec, gate, cfg, digest)
        self.assertEqual(err_spec.exception.code, "proof_config_mismatch")


class OrdinaryHoldsBrokerAndAdapterTests(unittest.TestCase):
    def _make_scratch(self) -> Path:
        import pwd
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        root.chmod(0o700)
        return root

    def _make_real_backend(self, state_dir: Path, transport, *, subject: str = "acct-sub-1",
                           client_id: str | None = None):
        from oc_openai.connection import Connection, PhysicalHost
        from oc_openai.profile_backend import ProfileBackend
        from test_openai_connection import FixtureBrowser, FixtureVerifier

        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        verifier = FixtureVerifier()
        verifier.subject = subject

        def _make_browser():
            browser = FixtureBrowser()
            if client_id is not None:
                browser.client = client_id
            return browser

        return ProfileBackend(
            state_dir,
            connection=lambda d: Connection(
                d, transport=transport, verifier=verifier,
                browser=_make_browser(), host_probe=lambda: host,
            ),
        )

    def test_missing_store_fence_guard_and_pending_send_fsynced_before_upstream_write(self):
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_openai_account_key

        root = self._make_scratch()
        exp_dir = root / "exp"
        exp_dir.mkdir(mode=0o700)
        sock_path = root / "provider.sock"
        proof = b"p" * relay_mod.PROOF_SIZE
        token = "tok-l2-missing"

        # 1. Fail-closed missing_ordinary_hold_store (400, 0 upstream calls).
        coord = LaunchBudgetCoordinator()
        budget = coord.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        conn_unused = _FakeBrokerConnectionL1(lambda *a: [])
        broker_no_store = SessionBroker(
            socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=conn_unused, binding=object(), models=("gpt-5.4",), profile_label="work",
            usage_dir=exp_dir, policy=SessionPolicy(exposure_dir=exp_dir, request_budget=budget),
        )
        broker_no_store.start()
        try:
            raw = _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw)
            self.assertIn(b"missing_ordinary_hold_store", raw)
            self.assertEqual(conn_unused.calls, 0)
        finally:
            broker_no_store.close()

        # 2. Connection that skips write_fence fails closed before upstream write!
        store = OrdinaryHoldStore(exp_dir, "openai")
        acct_key = derive_openai_account_key("sub-fence")

        class _NoFenceConn:
            def require_active(self, _b): return None
            @contextlib.contextmanager
            def active_fence(self, _b): yield
            @contextlib.contextmanager
            def interactive_responses(self, _b, body, before_send=None, **_kw):
                before_send()
                yield iter([])

        broker_nf = SessionBroker(
            socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=_NoFenceConn(), binding=object(), models=("gpt-5.4",), profile_label="work",
            usage_dir=exp_dir, policy=SessionPolicy(
                exposure_dir=exp_dir, request_budget=budget,
                ordinary_hold_store=store, account_key=acct_key,
            ),
        )
        broker_nf.start()
        try:
            raw_nf = _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw_nf)
            self.assertIn(b"hold_store_untrusted", raw_nf)
        finally:
            broker_nf.close()

        # 3. pending-send.json MUST exist on disk BEFORE upstream stream yields/sends!
        pending_seen: list[bool] = []
        pending_path = exp_dir / "ordinary-holds" / acct_key / "pending-send.json"

        def _check_pending_stream(call_idx, _body, before_send, _kwargs):
            before_send()
            pending_seen.append(pending_path.is_file())
            return _completed_sse_events_l1(
                f"p{call_idx}", "gpt-5.4", "ok",
                {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
            )

        budget_ok = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        broker_ok = SessionBroker(
            socket_path=sock_path, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(_check_pending_stream), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=exp_dir, policy=SessionPolicy(
                exposure_dir=exp_dir, request_budget=budget_ok,
                ordinary_hold_store=store, account_key=acct_key,
            ),
        )
        broker_ok.start()
        try:
            resp = _send_uds_http_l1(sock_path, proof, _http_post_responses_l1(token))
            self.assertIn(b"HTTP/1.1 200 OK", resp)
            self.assertEqual(pending_seen, [True])
            self.assertFalse(pending_path.exists())
        finally:
            broker_ok.close()

    def test_two_same_account_slots_concurrent_close_crash_promotion_and_parallel_probe_race(self):
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import OrdinaryHoldStore, derive_openai_account_key

        root = self._make_scratch()
        state_dir = root / "state"
        state_dir.mkdir(mode=0o700)
        store = OrdinaryHoldStore(state_dir, "openai")
        acct_key = derive_openai_account_key("shared-acct")
        proof = b"q" * relay_mod.PROOF_SIZE
        token = "tok-l2-multi"

        coord = LaunchBudgetCoordinator()
        b_work = coord.budget_for("openai--work", "openai/work", max_requests=10, max_concurrent=2)
        b_backup = coord.budget_for("openai--backup", "openai/backup", max_requests=10, max_concurrent=2)
        b_work.bind_account_key(acct_key)
        b_backup.bind_account_key(acct_key)

        def _ok_stream(call_idx, _body, before_send, _kwargs):
            before_send()
            return _completed_sse_events_l1(
                f"m{call_idx}", "gpt-5.4", "ok",
                {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
            )

        sock_w = root / "work.sock"
        sock_b = root / "backup.sock"
        broker_w = SessionBroker(
            socket_path=sock_w, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(_ok_stream), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=state_dir, policy=SessionPolicy(
                exposure_dir=state_dir, request_budget=b_work,
                ordinary_hold_store=store, account_key=acct_key, launch_id="1" * 32,
            ),
        )
        broker_b = SessionBroker(
            socket_path=sock_b, relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(_ok_stream), binding=object(), models=("gpt-5.4",),
            profile_label="backup", usage_dir=state_dir, policy=SessionPolicy(
                exposure_dir=state_dir, request_budget=b_backup,
                ordinary_hold_store=store, account_key=acct_key, launch_id="1" * 32,
            ),
        )
        broker_w.start()
        broker_b.start()
        try:
            self.assertIn(b"HTTP/1.1 200 OK", _send_uds_http_l1(sock_w, proof, _http_post_responses_l1(token)))
            self.assertIn(b"HTTP/1.1 200 OK", _send_uds_http_l1(sock_b, proof, _http_post_responses_l1(token)))
            # Close first slot cleanly; second keeps sending and parallel probe sees healthy state!
            broker_w.close()
            self.assertFalse(store.inspect_account(acct_key).held)
            self.assertIn(b"HTTP/1.1 200 OK", _send_uds_http_l1(sock_b, proof, _http_post_responses_l1(token)))
        finally:
            broker_w.close()
            broker_b.close()
        self.assertFalse(store.inspect_account(acct_key).held)

        # Abrupt crash simulation + parallel probe race:
        # Record a pending entry on a live slot, then drop its live lock without settling!
        live_crashed = store.acquire_live_slot(acct_key, slot_live_id="a" * 32)
        from oc_providers.ordinary_holds import PendingSendEntry
        with store.write_fence(acct_key) as acct:
            store.record_pending_send_locked(
                acct,
                PendingSendEntry(
                    operation_id="b" * 32, launch_id="c" * 32, slot_live_id="a" * 32,
                    model="gpt-5.4", worst_case_input=25, worst_case_output=25,
                    worst_case_units=50, created_at_unix=1_700_000_000,
                ),
            )
        live_crashed.release_without_unlink()

        # Concurrent inspect_account threads racing with broker_next MUST NEVER misclassify dead lock as alive!
        stop_probe = threading.Event()
        probe_results: list[bool] = []

        def _probe_loop():
            while not stop_probe.is_set():
                try:
                    probe_results.append(store.inspect_account(acct_key).held)
                except Exception:
                    pass

        probe_t = threading.Thread(target=_probe_loop, daemon=True)
        probe_t.start()
        conn_next = _FakeBrokerConnectionL1(_ok_stream)
        b_next = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        broker_next = SessionBroker(
            socket_path=root / "next.sock", relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=conn_next, binding=object(), models=("gpt-5.4",), profile_label="work",
            usage_dir=state_dir, policy=SessionPolicy(
                exposure_dir=state_dir, request_budget=b_next,
                ordinary_hold_store=store, account_key=acct_key, launch_id="d" * 32,
            ),
        )
        broker_next.start()
        try:
            raw_crash = _send_uds_http_l1(root / "next.sock", proof, _http_post_responses_l1(token))
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw_crash)
            self.assertIn(b"unsettled_crash_hold", raw_crash)
            # Promoted to durable ordinary-hold.json!
            self.assertTrue((state_dir / "ordinary-holds" / acct_key / "ordinary-hold.json").is_file())
        finally:
            stop_probe.set()
            probe_t.join(timeout=3.0)
            broker_next.close()
        self.assertTrue(all(probe_results), f"probe saw non-held during crash race: {probe_results}")

    def test_slow_handler_close_settlement_two_case_storage_failure_and_pending_dir_sync_error(self):
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import (
            OrdinaryHoldError,
            OrdinaryHoldLockBusyError,
            OrdinaryHoldStore,
            PendingWriteDirSyncError,
            derive_openai_account_key,
        )

        root = self._make_scratch()
        state_dir = root / "state"
        state_dir.mkdir(mode=0o700)
        store = OrdinaryHoldStore(state_dir, "openai")
        proof = b"r" * relay_mod.PROOF_SIZE
        token = "tok-l2-fail"

        # 1. Slow daemon handler exceeding close() join timeout:
        #    (a) normal mid-stream turn -> relaunch is READY (pending settled cleanly in close()).
        acct_norm = derive_openai_account_key("sub-slow-norm")
        in_stream = threading.Event()
        release_stream = threading.Event()

        def _slow_normal(call_idx, _body, before_send, _kwargs):
            before_send()
            yield {"type": "response.created", "response": {"id": f"s{call_idx}", "status": "in_progress"}}
            in_stream.set()
            release_stream.wait(timeout=10.0)

        b_sn = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        broker_sn = SessionBroker(
            socket_path=root / "sn.sock", relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(_slow_normal), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=state_dir, policy=SessionPolicy(
                exposure_dir=state_dir, request_budget=b_sn,
                ordinary_hold_store=store, account_key=acct_norm,
            ),
        )
        broker_sn.start()
        t_cli = threading.Thread(
            target=lambda: _send_uds_http_l1(root / "sn.sock", proof, _http_post_responses_l1(token)),
            daemon=True,
        )
        t_cli.start()
        self.assertTrue(in_stream.wait(timeout=10.0))
        # Close broker while handler is still blocked in stream!
        broker_sn.close()
        release_stream.set()
        t_cli.join(timeout=10.0)
        self.assertFalse(store.inspect_account(acct_norm).held)

        #    (b) slow handler that ALREADY observed overage in projector.usage before stalling ->
        #        close() still persists overage_hold!
        acct_ov = derive_openai_account_key("sub-slow-ov")
        ov_observed = threading.Event()
        ov_release = threading.Event()

        def _slow_overage(call_idx, _body, before_send, _kwargs):
            before_send()
            yield {"type": "response.created", "response": {"id": f"ov{call_idx}", "status": "in_progress"}}
            yield {
                "type": "response.completed",
                "response": {
                    "id": f"ov{call_idx}", "status": "completed", "output": [],
                    "usage": {"input_tokens": 950_000, "output_tokens": 10, "total_tokens": 950_010},
                },
            }
            ov_observed.set()
            ov_release.wait(timeout=10.0)

        b_so = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        broker_so = SessionBroker(
            socket_path=root / "so.sock", relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(_slow_overage), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=state_dir, policy=SessionPolicy(
                exposure_dir=state_dir, request_budget=b_so,
                ordinary_hold_store=store, account_key=acct_ov,
            ),
        )
        broker_so.start()
        t_ov = threading.Thread(
            target=lambda: _send_uds_http_l1(root / "so.sock", proof, _http_post_responses_l1(token)),
            daemon=True,
        )
        t_ov.start()
        self.assertTrue(ov_observed.wait(timeout=10.0))
        broker_so.close()
        ov_release.set()
        t_ov.join(timeout=10.0)
        insp_so = store.inspect_account(acct_ov)
        self.assertTrue(insp_so.held)
        self.assertEqual(insp_so.reason, "overage_hold")

        # 2. Two-case settlement storage failure:
        #    Case A: hold-due persistence failure -> latches account-wide hold, revokes slot,
        #    calls release_without_unlink() so pending-send.json + dead live lock fail closed next launch!
        acct_hfail = derive_openai_account_key("sub-hold-fail")
        coord_hf = LaunchBudgetCoordinator()
        b_hf1 = coord_hf.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        b_hf2 = coord_hf.budget_for("openai--backup", "openai/backup", max_requests=5, max_concurrent=2)
        b_hf1.bind_account_key(acct_hfail)
        b_hf2.bind_account_key(acct_hfail)
        revoked_hf = threading.Event()
        held_at_report: list[tuple[bool, str | None]] = []

        def _report_hf() -> None:
            seen = store.inspect_account(acct_hfail)
            held_at_report.append((seen.held, seen.reason))
            revoked_hf.set()

        def _ov_stream_once(call_idx, _body, before_send, _kwargs):
            before_send()
            return _completed_sse_events_l1(
                f"hf{call_idx}", "gpt-5.4", "ok",
                {"input_tokens": 950_000, "output_tokens": 50, "total_tokens": 950_050},
            )

        broker_hf = SessionBroker(
            socket_path=root / "hf.sock", relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(_ov_stream_once), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=state_dir, policy=SessionPolicy(
                exposure_dir=state_dir, request_budget=b_hf1, on_revoke=_report_hf,
                ordinary_hold_store=store, account_key=acct_hfail,
            ),
        )
        broker_hf.start()
        try:
            with patch.object(store, "settle_pending_send", side_effect=OrdinaryHoldError("hold_write_failed", "ENOSPC")):
                _send_uds_http_l1(root / "hf.sock", proof, _http_post_responses_l1(token))
                # Dead live lock + unsettled pending-send.json force fail-closed crash hold on next inspect,
                # as soon as the client's connection has ended and before the revocation is reported!
                insp_hf = store.inspect_account(acct_hfail)
                self.assertTrue(revoked_hf.wait(timeout=10.0))
                _wait_broker_idle(broker_hf)
            self.assertTrue(insp_hf.held)
            self.assertEqual(insp_hf.reason, "unsettled_crash_hold")
            self.assertEqual(b_hf2._held_reason, "overage_hold")
            self.assertEqual(held_at_report, [(True, "unsettled_crash_hold")])
        finally:
            broker_hf.close()

        #    Case B: no-hold transient OrdinaryHoldLockBusyError -> keeps slot alive, queues _pending_removals,
        #    clears cleanly in close()!
        acct_busy = derive_openai_account_key("sub-busy-ok")
        b_busy = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        revoked_busy = threading.Event()

        def _normal_stream(call_idx, _body, before_send, _kwargs):
            before_send()
            return _completed_sse_events_l1(
                f"ok{call_idx}", "gpt-5.4", "ok",
                {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
            )

        broker_busy = SessionBroker(
            socket_path=root / "busy.sock", relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(_normal_stream), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=state_dir, policy=SessionPolicy(
                exposure_dir=state_dir, request_budget=b_busy, on_revoke=revoked_busy.set,
                ordinary_hold_store=store, account_key=acct_busy,
            ),
        )
        broker_busy.start()
        try:
            with patch.object(store, "settle_pending_send", side_effect=OrdinaryHoldLockBusyError("ordinary_hold_lock_busy", "busy")):
                r_b1 = _send_uds_http_l1(root / "busy.sock", proof, _http_post_responses_l1(token))
                _wait_broker_idle(broker_busy)
            self.assertIn(b"HTTP/1.1 200 OK", r_b1)
            self.assertFalse(revoked_busy.is_set())
            self.assertTrue(bool(broker_busy._pending_removals))
            # Next turn succeeds and drains _pending_removals cleanly!
            r_b2 = _send_uds_http_l1(root / "busy.sock", proof, _http_post_responses_l1(token))
            _wait_broker_idle(broker_busy)
            self.assertIn(b"HTTP/1.1 200 OK", r_b2)
            self.assertFalse(broker_busy._pending_removals)
        finally:
            broker_busy.close()
        self.assertFalse(store.inspect_account(acct_busy).held)

        # 3. PendingWriteDirSyncError before upstream write rolls back in-memory claim and sends 0 upstream bytes!
        acct_ds = derive_openai_account_key("sub-dirsync")
        b_ds = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        upstream_after_before = [0]

        def _ds_stream(call_idx, _body, before_send, _kwargs):
            before_send()
            upstream_after_before[0] += 1
            return []

        broker_ds = SessionBroker(
            socket_path=root / "ds.sock", relay_proof=proof, worker_token=token, lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(_ds_stream), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=state_dir, policy=SessionPolicy(
                exposure_dir=state_dir, request_budget=b_ds,
                ordinary_hold_store=store, account_key=acct_ds,
            ),
        )
        broker_ds.start()
        try:
            with patch.object(store, "record_pending_send_locked", side_effect=PendingWriteDirSyncError("hold_write_failed", "dir fsync failed")):
                r_ds = _send_uds_http_l1(root / "ds.sock", proof, _http_post_responses_l1(token))
                _wait_broker_idle(broker_ds)
            self.assertIn(b"HTTP/1.1 400 Bad Request", r_ds)
            self.assertIn(b"hold_write_failed", r_ds)
            self.assertEqual(upstream_after_before[0], 0)
            self.assertEqual(b_ds._used, 0)
            self.assertEqual(b_ds._held_reason, "hold_write_failed")
        finally:
            broker_ds.close()

    def test_adapter_zero_models_on_hold_disconnect_reconnect_isolation_post_models_recheck_and_coexistence(self):
        from oc_openai.responses import MODELS
        from oc_openai.exposure import ExposureLedger
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec, ProviderIntegrityError, ReadinessState
        from oc_providers.ordinary_holds import OrdinaryHoldRecord, OrdinaryHoldStore, PendingSendEntry, derive_openai_account_key
        from test_openai_connection import FixtureTransport

        root = self._make_scratch()
        models_calls: list[str] = []
        on_models_hook: list[object] = []

        class _CountingTransport(FixtureTransport):
            def json(self, host, path, *, cancellation, dispatch, body=None, bearer=None, revocation=False):
                if path == MODELS:
                    models_calls.append("models")
                    if on_models_hook:
                        on_models_hook[0]()
                return super().json(
                    host, path, cancellation=cancellation, dispatch=dispatch,
                    body=body, bearer=bearer, revocation=revocation,
                )

        transport = _CountingTransport()
        with patch("oc_openai.connection._open_host_browser", side_effect=AssertionError("browser")):
            backend_a = self._make_real_backend(root / "openai", transport, subject="sub-acct-A", client_id="oaiapp_fixture-acct-a")
            backend_a.connect("work")
            # Connect a second profile on a DIFFERENT OpenAI account in the same state dir!
            backend_b = self._make_real_backend(root / "openai", transport, subject="sub-acct-B", client_id="oaiapp_fixture-acct-b")
            backend_b.connect("personal")

            acct_a = derive_openai_account_key("sub-acct-A")
            store = backend_a.ordinary_hold_store()

            # Persist durable overage_hold on Account A.
            live = store.acquire_live_slot(acct_a, slot_live_id="1" * 32)
            try:
                with store.write_fence(acct_a) as acct:
                    store.record_pending_send_locked(
                        acct,
                        PendingSendEntry(
                            operation_id="2" * 32, launch_id="3" * 32, slot_live_id="1" * 32,
                            model="gpt-5.4", worst_case_input=5, worst_case_output=5,
                            worst_case_units=10, created_at_unix=1_700_000_000,
                        ),
                    )
                hold_rec = OrdinaryHoldRecord(
                    provider="openai", account_key=acct_a, reason="overage_hold",
                    created_at_unix=1_700_000_001, launch_id="3" * 32, slot_live_id="1" * 32,
                    operation_id="2" * 32, model="gpt-5.4", worst_case_input=5,
                    worst_case_output=5, worst_case_units=10, observed_input=950_000,
                    observed_output=10_000, consecutive_missing_usage=0,
                )
                store.settle_pending_send(
                    acct_a, operation_id="2" * 32, settlement_outcome="overage_hold",
                    hold_on_ambiguity=False, hold_record=hold_rec,
                )
            finally:
                store.release_live_slot_clean(live)

            # 1. Coexistence: ordinary-holds/ inside OpenAI state dir does NOT break Profiles or ExposureLedger!
            self.assertFalse(ExposureLedger(backend_a._state).inspect_hold().blocked)
            self.assertEqual({p.label for p in backend_a.status().saved}, {"work", "personal"})

            # 2. Preflight on held Account A returns HELD with ZERO /models network calls!
            adapter = OpenAISessionAdapter(backend_a)
            models_calls.clear()
            pf_a = adapter.preflight_instance(ProviderInstanceSpec("openai", "work", True, "subscription"))
            self.assertIs(pf_a.readiness, ReadinessState.HELD)
            self.assertEqual(pf_a.ordinary_hold.reason, "overage_hold")
            self.assertEqual(models_calls, [])

            # 3. Account B stays READY (per-account isolation, even when Account A's hold is corrupt)!
            (backend_a._state / "ordinary-holds" / acct_a / "ordinary-hold.json").write_bytes(b"{corrupt")
            pf_a_corrupt = adapter.preflight_instance(ProviderInstanceSpec("openai", "work", True, "subscription"))
            self.assertIs(pf_a_corrupt.readiness, ReadinessState.HELD)
            self.assertEqual(pf_a_corrupt.ordinary_hold.reason, "ordinary_hold_corrupt")
            self.assertEqual(models_calls, [])

            pf_b = adapter.preflight_instance(ProviderInstanceSpec("openai", "personal", True, "subscription"))
            self.assertIs(pf_b.readiness, ReadinessState.READY)
            self.assertEqual(len(models_calls), 1)

            # 4. Disconnect work and reconnect under a NEW label 'work-new' -> durable hold persists & blocks!
            backend_a.select("work")
            backend_a.disconnect()
            backend_a2 = self._make_real_backend(root / "openai", transport, subject="sub-acct-A", client_id="oaiapp_fixture-acct-a2")
            backend_a2.connect("work-new")
            models_calls.clear()
            pf_new = adapter.preflight_instance(ProviderInstanceSpec("openai", "work-new", True, "subscription"))
            self.assertIs(pf_new.readiness, ReadinessState.HELD)
            self.assertEqual(models_calls, [])

            # 5. Post-/models re-check in preflight_for_admission catches hold written during /models call!
            acct_b = derive_openai_account_key("sub-acct-B")

            def _hold_b_during_models():
                (backend_a._state / "ordinary-holds" / acct_b).mkdir(parents=True, exist_ok=True)
                (backend_a._state / "ordinary-holds" / acct_b).chmod(0o700)
                (backend_a._state / "ordinary-holds" / acct_b / "ordinary-hold.json").write_bytes(b"{corrupt-during-models")
                (backend_a._state / "ordinary-holds" / acct_b / "ordinary-hold.json").chmod(0o600)

            on_models_hook.append(_hold_b_during_models)
            try:
                pf_b_race = adapter.preflight_for_admission(
                    ProviderInstanceSpec("openai", "personal", True, "subscription"),
                    deadline=time.monotonic() + 5.0,
                )
            finally:
                on_models_hook.clear()
            self.assertIs(pf_b_race.readiness, ReadinessState.HELD)

            # 6. _open_slot_phase refuses opening a slot when account becomes held after preflight!
            with self.assertRaises(ProviderIntegrityError) as open_err:
                with adapter.open_slot(
                    pf_b, slot_index=0, slot_root=root / "slot_held", port=8401, worker_token="tok-h",
                    acknowledged_exposure_digest=None, on_revoke=lambda _i: None,
                    request_budget=_l1_test_budget(),
                ):
                    pass
            self.assertIn(open_err.exception.code, ("ordinary_hold_corrupt", "untrusted_hold_store"))

    def test_l2_edge_paths_across_connection_backend_adapter_and_broker(self):
        from oc_openai.connection import Connection, ConnectionError as OaiConnError
        from oc_openai.profile_backend import ProfileBackend
        from oc_openai.session_adapter import OpenAISessionAdapter, _OpenAISlotTarget
        from oc_providers.contracts import ProviderInstanceSpec, ProviderIntegrityError, ReadinessState
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import (
            OrdinaryHoldActiveError,
            OrdinaryHoldError,
            OrdinaryHoldLockBusyError,
            OrdinaryHoldStore,
            PendingWriteDirSyncError,
            derive_openai_account_key,
        )
        from test_openai_connection import FixtureTransport

        root = self._make_scratch()
        # 1. Connection.account_subject & saved_account_subject edge paths.
        empty_dir = root / "empty_conn"
        empty_dir.mkdir(mode=0o700)
        c_empty = Connection(empty_dir)
        self.assertIsNone(c_empty.saved_account_subject())
        c_bad = Connection(empty_dir)
        c_bad._store = SimpleNamespace(locked=contextlib.nullcontext, read=lambda _d: {"subject": "", "client": "c1"})
        c_bad._current = lambda _b: lambda _r: None
        with self.assertRaises(OaiConnError) as sub_err:
            c_bad.account_subject(SimpleNamespace(generation=1))
        self.assertEqual(sub_err.exception.code, "invalid_openai_identity")
        self.assertIsNone(c_bad.saved_account_subject(expected_client="other_client"))

        # 2. ProfileBackend._safe_profile_hold_reason & resolve_saved_account_key error/isolation branches.
        transport = FixtureTransport()
        with patch("oc_openai.connection._open_host_browser", side_effect=AssertionError("browser")):
            backend = self._make_real_backend(root / "pb", transport, subject="sub-pb-1", client_id="oaiapp_pb-1")
            backend.connect("work")
            backend_b = self._make_real_backend(root / "pb", transport, subject="sub-pb-2", client_id="oaiapp_pb-2")
            backend_b.connect("other")
        self.assertIsNone(backend._safe_profile_hold_reason(object(), None))
        err_conn = SimpleNamespace(saved_account_subject=Mock(side_effect=OaiConnError("broken")))
        none_conn = SimpleNamespace(saved_account_subject=Mock(return_value=None))
        ok_conn = SimpleNamespace(saved_account_subject=Mock(return_value="sub-pb-1"))
        self.assertIsNone(backend._safe_profile_hold_reason(err_conn, None))
        self.assertIsNone(backend._safe_profile_hold_reason(none_conn, None))
        with patch.object(backend._ordinary_holds, "inspect_account", side_effect=OrdinaryHoldLockBusyError("ordinary_hold_lock_busy", "busy")):
            self.assertEqual(backend._safe_profile_hold_reason(ok_conn, None), "ordinary_hold_lock_busy")
        # resolve_saved_account_key: sibling with different subject + sibling ConnectionError + target error/empty.
        ak, affected = backend.resolve_saved_account_key("work")
        self.assertEqual(affected, ("openai/work",))
        with patch.object(backend, "_connection", side_effect=[ok_conn, err_conn, ok_conn]):
            _, aff2 = backend.resolve_saved_account_key("work")
            self.assertEqual(aff2, ("openai/work",))
        with patch.object(backend, "_connection", return_value=err_conn):
            with self.assertRaises(Exception):
                backend.resolve_saved_account_key("work")
        with patch.object(backend, "_connection", return_value=none_conn):
            with self.assertRaises(Exception):
                backend.resolve_saved_account_key("work")
        # ProfileBackend.active_selection() when none selected + status() ConnectionError + reclaimable unpublished.
        with patch.object(backend.profiles, "selected", return_value=None):
            self.assertIsNone(backend.active_selection())
        err_status_conn = SimpleNamespace(revocation_unconfirmed=Mock(side_effect=OaiConnError("broken")))
        with patch.object(backend, "_connection", return_value=err_status_conn):
            with self.assertRaises(Exception):
                backend.status()
        reclaim_prof = SimpleNamespace(label="temp", directory=root / "pb", client_id=None, retiring=False)
        reclaim_view = SimpleNamespace(saved=(), unpublished=(reclaim_prof,), active=None)
        reclaim_conn = SimpleNamespace(revocation_unconfirmed=lambda: False, reclaimable_registration=lambda: True)
        with patch.object(backend.profiles, "snapshot", return_value=reclaim_view), \
             patch.object(backend, "_connection", return_value=reclaim_conn):
            self.assertEqual(backend.status().saved, ())

        # 3. OpenAISessionAdapter edge paths: lock busy, hold_store_untrusted detail, ConnectionError,
        #    clean post-/models recheck, discovery_only, missing identity, busy in _resolve_slot_ordinary_hold.
        adapter = OpenAISessionAdapter(backend)
        spec_w = ProviderInstanceSpec("openai", "work", True, "subscription")
        with patch.object(OrdinaryHoldStore, "inspect_account", side_effect=OrdinaryHoldLockBusyError("ordinary_hold_lock_busy", "busy")):
            self.assertIs(adapter.preflight_instance(spec_w).readiness, ReadinessState.NEEDS_VERIFY)
        from oc_providers.ordinary_holds import AccountHoldInspection
        with patch.object(OrdinaryHoldStore, "inspect_account", return_value=AccountHoldInspection(held=True, reason="hold_store_untrusted", digest="a" * 64)):
            pf_untrusted = adapter.preflight_instance(spec_w)
            self.assertIs(pf_untrusted.readiness, ReadinessState.HELD)
            self.assertIn("per-label recover-hold cannot repair", pf_untrusted.ordinary_hold.detail)
        # Clean post-/models preflight_for_admission (deadline is not None, not held) & absent account_subject.
        pf_clean = adapter.preflight_for_admission(spec_w, deadline=time.monotonic() + 5.0)
        self.assertIs(pf_clean.readiness, ReadinessState.READY)
        with patch.object(Connection, "account_subject", side_effect=OaiConnError("bad_id")):
            self.assertIs(adapter.preflight_instance(spec_w).readiness, ReadinessState.NEEDS_VERIFY)
        with patch.object(adapter, "_resolve_account_key", return_value=None):
            self.assertIs(adapter.preflight_for_admission(spec_w, deadline=time.monotonic() + 5.0).readiness, ReadinessState.READY)

        prof, conn, binding = backend.profile_connection("work")
        target = _OpenAISlotTarget(prof, conn, binding)
        self.assertEqual(adapter._resolve_slot_ordinary_hold(backend, target, discovery_only=True, request_budget=None), (None, None))
        with patch.object(conn, "account_subject", side_effect=OaiConnError("bad_id")):
            with self.assertRaises(ProviderIntegrityError) as e_id:
                adapter._resolve_slot_ordinary_hold(backend, target, discovery_only=False, request_budget=None)
            self.assertEqual(e_id.exception.code, "bad_id")
        with patch.object(adapter, "_resolve_account_key", return_value=None):
            with self.assertRaises(ProviderIntegrityError) as e_none:
                adapter._resolve_slot_ordinary_hold(backend, target, discovery_only=False, request_budget=None)
            self.assertEqual(e_none.exception.code, "invalid_openai_identity")
        with patch.object(OrdinaryHoldStore, "inspect_account", side_effect=OrdinaryHoldLockBusyError("ordinary_hold_lock_busy", "busy")):
            with self.assertRaises(ProviderIntegrityError) as e_busy:
                adapter._resolve_slot_ordinary_hold(backend, target, discovery_only=False, request_budget=None)
            self.assertEqual(e_busy.exception.code, "ordinary_hold_lock_busy")
        # request_budget=None (no bind_account_key) succeeds cleanly when not held.
        s_ok, k_ok = adapter._resolve_slot_ordinary_hold(backend, target, discovery_only=False, request_budget=None)
        self.assertIsNotNone(s_ok)
        self.assertEqual(k_ok, ak)

        # L2G2-P2-3: non-discovery proof slot STILL enforces ordinary holds when account_key is resolvable!
        adapter_proof = OpenAISessionAdapter(backend, proof_gate=object())
        self.assertEqual(adapter_proof._resolve_slot_ordinary_hold(backend, target, discovery_only=False, request_budget=None), (None, None))
        with patch.object(adapter_proof, "_resolve_account_key", return_value=None):
            self.assertEqual(adapter_proof._resolve_slot_ordinary_hold(backend, target, discovery_only=False, request_budget=None), (None, None))
        with patch.object(OrdinaryHoldStore, "inspect_account", return_value=AccountHoldInspection(held=True, reason="overage_hold", digest="a" * 64)):
            with self.assertRaises(ProviderIntegrityError) as proof_held_e:
                adapter_proof._resolve_slot_ordinary_hold(backend, target, discovery_only=False, request_budget=None)
            self.assertEqual(proof_held_e.exception.code, "overage_hold")

        # 4. SessionBroker edge paths: start() bind failure releases live lock, _ordinary_hold_fence error/None paths,
        #    _drain_pending_removals busy/error, _settle_turn_budget double-call & hold_due busy,
        #    _rollback_pending_write error/non-dirsync, _handle_peer_exception 503.
        st_dir = root / "b_edge"
        st_dir.mkdir(mode=0o700)
        hstore = OrdinaryHoldStore(st_dir, "openai")
        akey = derive_openai_account_key("broker-edge-sub")
        proof = b"z" * relay_mod.PROOF_SIZE
        # start() failure cleans up live lock!
        bad_sock = root / "nonexistent_parent" / "provider.sock"
        b_fail = SessionBroker(
            socket_path=bad_sock, relay_proof=proof, worker_token="tok-e", lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=st_dir, policy=SessionPolicy(
                exposure_dir=st_dir, request_budget=_l1_test_budget(),
                ordinary_hold_store=hstore, account_key=akey,
            ),
        )
        with self.assertRaises(OSError):
            b_fail.start()
        self.assertIsNone(b_fail._live_lock)

        # Broker helper edges without starting listener
        b_h = SessionBroker(
            socket_path=root / "bh.sock", relay_proof=proof, worker_token="tok-e", lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=st_dir, policy=SessionPolicy(
                exposure_dir=st_dir, ordinary_hold_store=hstore, account_key=akey,
            ),
        )
        # _ordinary_hold_fence with write_ctx=None, lock busy, generic OrdinaryHoldError
        with b_h._ordinary_hold_fence(None):
            pass
        with patch.object(hstore, "write_fence", side_effect=OrdinaryHoldLockBusyError("ordinary_hold_lock_busy", "busy")):
            with self.assertRaises(OaiConnError) as ce:
                with b_h._ordinary_hold_fence({}):
                    pass
            self.assertEqual(ce.exception.code, "ordinary_hold_lock_busy")
        with patch.object(hstore, "write_fence", side_effect=OrdinaryHoldError("hold_store_untrusted", "bad")):
            with self.assertRaises(OrdinaryHoldActiveError):
                with b_h._ordinary_hold_fence({}):
                    pass
        # _latch_in_memory_hold with request_budget=None, _fail_closed_durable_settlement with live_lock=None
        b_h._latch_in_memory_hold("overage_hold")
        b_h._fail_closed_durable_settlement("overage_hold")
        # _drain_pending_removals busy + error
        b_h._pending_removals.add("1" * 32)
        with patch.object(hstore, "settle_pending_send", side_effect=OrdinaryHoldLockBusyError("ordinary_hold_lock_busy", "busy")):
            b_h._drain_pending_removals()
        with patch.object(hstore, "settle_pending_send", side_effect=OrdinaryHoldError("hold_store_untrusted", "bad")):
            b_h._drain_pending_removals()
        # before_write with projector=None:
        # (a) without ordinary_hold_store -> skips pending record;
        # (b) with ordinary_hold_store -> refuses fail-closed and rolls back unwritten claim!
        b_noproj = SessionBroker(
            socket_path=root / "bnp.sock", relay_proof=proof, worker_token="tok-e", lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=st_dir, policy=SessionPolicy(request_budget=_l1_test_budget()),
        )
        np_budget = b_noproj._request_budget
        assert np_budget is not None
        with np_budget.attempt(worst_case_units=10) as np_state:
            bw_np = b_noproj._make_before_write_hook(
                Mock(), threading.Event(), None, {"model": "gpt-5.4"}, np_state, (5, 5, 10),
                model="gpt-5.4", projector=None, write_ctx={},
            )
            bw_np()
            np_budget.abort_unwritten_claim(np_state, np_state["claim"])

        bud_np_hold = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        b_np_hold = SessionBroker(
            socket_path=root / "bnph.sock", relay_proof=proof, worker_token="tok-e", lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=st_dir, policy=SessionPolicy(
                exposure_dir=st_dir, request_budget=bud_np_hold,
                ordinary_hold_store=hstore, account_key=akey,
            ),
        )
        # L2G2-P3: before_write() with inactive _live_lock fails closed and latches live_slot_lock_inactive!
        with bud_np_hold.attempt(worst_case_units=10) as npl_state:
            bw_npl = b_np_hold._make_before_write_hook(
                Mock(), threading.Event(), None, {"model": "gpt-5.4"}, npl_state, (5, 5, 10),
                model="gpt-5.4", projector=None, write_ctx={},
            )
            with self.assertRaises(OrdinaryHoldActiveError) as npl_err:
                bw_npl()
            self.assertEqual(npl_err.exception.code, "live_slot_lock_inactive")

        bud_np_hold2 = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        b_np_hold2 = SessionBroker(
            socket_path=root / "bnph2.sock", relay_proof=proof, worker_token="tok-e", lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=st_dir, policy=SessionPolicy(
                exposure_dir=st_dir, request_budget=bud_np_hold2,
                ordinary_hold_store=hstore, account_key=akey,
            ),
        )
        live_np = hstore.acquire_live_slot(akey, slot_live_id=b_np_hold2._slot_live_id)
        b_np_hold2._live_lock = live_np
        try:
            with bud_np_hold2.attempt(worst_case_units=10) as nph_state:
                with hstore.write_fence(akey) as locked_acct:
                    bw_nph = b_np_hold2._make_before_write_hook(
                        Mock(), threading.Event(), None, {"model": "gpt-5.4"}, nph_state, (5, 5, 10),
                        model="gpt-5.4", projector=None, write_ctx={"acct": locked_acct},
                    )
                    with self.assertRaises(OrdinaryHoldError) as nph_err:
                        bw_nph()
                    self.assertEqual(nph_err.exception.code, "hold_store_untrusted")
        finally:
            hstore.release_live_slot_clean(live_np)
        self.assertEqual(bud_np_hold2._used, 0)
        # _rollback_unwritten_pending: non-dirsync, no abort callable, and dirsync remove failure
        fake_claim = SimpleNamespace(claim_id="2" * 32)
        b_h._request_budget = SimpleNamespace()
        b_h._rollback_unwritten_pending(
            Mock(), {}, fake_claim, None, OrdinaryHoldError("other", "x"),
        )
        with patch.object(hstore, "remove_pending_send_locked", side_effect=OrdinaryHoldError("fail", "f")):
            b_h._rollback_unwritten_pending(
                Mock(), {}, fake_claim, object(), PendingWriteDirSyncError("dir_sync", "d"),
            )
        self.assertIn("2" * 32, b_h._pending_removals)
        # _settle_turn_budget: P2-1 regression — slow handler unwinding AFTER _finalize_ordinary_hold_shutdown
        # settles & pops _active_turns MUST be a clean no-op (zero duplicate record_completed_usage).
        b_s = SessionBroker(
            socket_path=root / "bs.sock", relay_proof=proof, worker_token="tok-e", lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=st_dir, policy=SessionPolicy(
                exposure_dir=st_dir, request_budget=_l1_test_budget(),
                ordinary_hold_store=hstore, account_key=akey,
            ),
        )
        coord_dup = LaunchBudgetCoordinator()
        bud_dup = coord_dup.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        b_s._request_budget = bud_dup
        proj_dup = SimpleNamespace(usage=(10, 5, 15), completed_seen=True)
        with bud_dup.attempt(worst_case_units=50) as st_dup:
            cl_dup = bud_dup.claim_before_write(st_dup, worst_case_input=25, worst_case_output=25, claim_id="3" * 32)
            b_s._active_turns[cl_dup.claim_id] = {
                "model": "gpt-5.4", "attempt_state": st_dup, "projector": proj_dup, "done": threading.Event(),
            }
            # 1. Shutdown settles first and pops _active_turns (no-hold case).
            b_s._finalize_ordinary_hold_shutdown()
            self.assertEqual(b_s._active_turns, {})
            self.assertTrue(st_dup.get("settled"))
            # 2. Slow handler later unwinds into finally: _settle_turn_budget -> MUST be a clean no-op!
            b_s._settle_turn_budget("gpt-5.4", st_dup, proj_dup)
        self.assertEqual(bud_dup._usage_used, 15)

        # Same close-first, handler-second race in the hold-due (overage_hold) case!
        akey_ov_dup = derive_openai_account_key("broker-edge-ov-dup")
        bud_ov_dup = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        b_s_ov = SessionBroker(
            socket_path=root / "bsov.sock", relay_proof=proof, worker_token="tok-e", lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=st_dir, policy=SessionPolicy(
                exposure_dir=st_dir, request_budget=bud_ov_dup,
                ordinary_hold_store=hstore, account_key=akey_ov_dup,
            ),
        )
        proj_ov_dup = SimpleNamespace(usage=(950_000, 100, 950_100), completed_seen=True)
        with bud_ov_dup.attempt(worst_case_units=50) as st_ov_dup:
            cl_ov_dup = bud_ov_dup.claim_before_write(st_ov_dup, worst_case_input=25, worst_case_output=25, claim_id="5" * 32)
            b_s_ov._active_turns[cl_ov_dup.claim_id] = {
                "model": "gpt-5.4", "attempt_state": st_ov_dup, "projector": proj_ov_dup, "done": threading.Event(),
            }
            b_s_ov._finalize_ordinary_hold_shutdown()
            self.assertTrue(st_ov_dup.get("settled"))
            self.assertTrue(hstore.inspect_account(akey_ov_dup).held)
            b_s_ov._settle_turn_budget("gpt-5.4", st_ov_dup, proj_ov_dup)
        self.assertEqual(bud_ov_dup._usage_used, 950_100)

        # L2G2-P1-1: handler-first mid-I/O race — shutdown MUST wait on turn_rec["done"] before releasing live lock!
        akey_mid = derive_openai_account_key("broker-edge-mid-io")
        bud_mid = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        b_mid = SessionBroker(
            socket_path=root / "bmid.sock", relay_proof=proof, worker_token="tok-e", lease=_DummyLeaseL1(),
            connection=_FakeBrokerConnectionL1(lambda *a: []), binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=st_dir, policy=SessionPolicy(
                exposure_dir=st_dir, request_budget=bud_mid,
                ordinary_hold_store=hstore, account_key=akey_mid,
            ),
        )
        b_mid._live_lock = hstore.acquire_live_slot(akey_mid, slot_live_id=b_mid._slot_live_id)
        in_settle = threading.Event()
        allow_finish = threading.Event()
        order: list[str] = []
        real_settle_durable = b_mid._settle_durable_hold

        def _slow_durable(*a, **kw):
            in_settle.set()
            allow_finish.wait(timeout=3.0)
            real_settle_durable(*a, **kw)
            order.append("durable_done")

        real_release_clean = hstore.release_live_slot_clean

        def _track_release(ll, **kw):
            order.append("live_released")
            return real_release_clean(ll, **kw)

        proj_mid = SimpleNamespace(usage=(10, 5, 15), completed_seen=True)
        with bud_mid.attempt(worst_case_units=50) as st_mid:
            cl_mid = bud_mid.claim_before_write(st_mid, worst_case_input=25, worst_case_output=25, claim_id="6" * 32)
            with hstore.write_fence(akey_mid) as locked_mid:
                from oc_providers.ordinary_holds import PendingSendEntry
                hstore.record_pending_send_locked(
                    locked_mid,
                    PendingSendEntry(
                        operation_id=cl_mid.claim_id, launch_id="a" * 32, slot_live_id=b_mid._slot_live_id,
                        model="gpt-5.4", worst_case_input=25, worst_case_output=25, worst_case_units=50,
                        created_at_unix=1_700_000_000,
                    ),
                )
            b_mid._active_turns[cl_mid.claim_id] = {
                "model": "gpt-5.4", "attempt_state": st_mid, "projector": proj_mid, "done": threading.Event(),
            }
            with patch.object(b_mid, "_settle_durable_hold", side_effect=_slow_durable), \
                 patch.object(hstore, "release_live_slot_clean", side_effect=_track_release):
                t_handler = threading.Thread(
                    target=lambda: b_mid._settle_turn_budget("gpt-5.4", st_mid, proj_mid),
                    daemon=True,
                )
                t_handler.start()
                self.assertTrue(in_settle.wait(timeout=3.0))
                t_shut = threading.Thread(target=b_mid._finalize_ordinary_hold_shutdown, daemon=True)
                t_shut.start()
                time.sleep(0.05)
                # Shutdown MUST still be waiting — live lock not released yet!
                self.assertEqual(order, [])
                allow_finish.set()
                t_handler.join(timeout=3.0)
                t_shut.join(timeout=3.0)
        self.assertEqual(order, ["durable_done", "live_released"])
        self.assertFalse(hstore.inspect_account(akey_mid).held)

        # L2G2-P1-2: ENOSPC during _promote_dead_pending_locked -> HTTP 400 (NOT 502) + latches in-memory hold!
        akey_enospc = derive_openai_account_key("broker-edge-enospc")
        dead_live_e = hstore.acquire_live_slot(akey_enospc, slot_live_id="7" * 32)
        with hstore.write_fence(akey_enospc) as locked_e:
            from oc_providers.ordinary_holds import PendingSendEntry
            hstore.record_pending_send_locked(
                locked_e,
                PendingSendEntry(
                    operation_id="8" * 32, launch_id="a" * 32, slot_live_id="7" * 32,
                    model="gpt-5.4", worst_case_input=25, worst_case_output=25, worst_case_units=50,
                    created_at_unix=1_700_000_000,
                ),
            )
        dead_live_e.release_without_unlink()
        bud_enospc = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        conn_enospc = _FakeBrokerConnectionL1(lambda _i, _b, bs, _kw: (bs(), [])[1])
        b_enospc = SessionBroker(
            socket_path=root / "benospc.sock", relay_proof=proof, worker_token="tok-e", lease=_DummyLeaseL1(),
            connection=conn_enospc, binding=object(), models=("gpt-5.4",),
            profile_label="work", usage_dir=st_dir, policy=SessionPolicy(
                exposure_dir=st_dir, request_budget=bud_enospc,
                ordinary_hold_store=hstore, account_key=akey_enospc,
            ),
        )
        b_enospc.start()
        try:
            with patch("os.replace", side_effect=OSError(28, "No space left on device")):
                raw_enospc = _send_uds_http_l1(root / "benospc.sock", proof, _http_post_responses_l1("tok-e"))
                _wait_broker_idle(b_enospc)
            self.assertIn(b"HTTP/1.1 400 Bad Request", raw_enospc)
            self.assertIn(b"hold_store_io_error", raw_enospc)
            self.assertEqual(bud_enospc._held_reason, "hold_store_io_error")
        finally:
            b_enospc.close()

        # Generic OrdinaryHoldError maps to HTTP 400 Bad Request (NOT 502) in _handle_peer_exception!
        mock_peer_400 = Mock()
        st_400 = {"headers_sent": False, "outcome": "error"}
        b_s._handle_peer_exception(
            mock_peer_400, threading.Event(), st_400,
            OrdinaryHoldError("hold_store_io_error", "io fail"),
        )
        self.assertEqual(st_400["outcome"], "hold_store_io_error")
        self.assertIn(b"HTTP/1.1 400 Bad Request", mock_peer_400.sendall.call_args.args[0])
        # Verify _durable_hold_reason across all route-policy cases.
        self.assertEqual(b_s._durable_hold_reason("overage_hold"), "overage_hold")
        self.assertIsNone(b_s._durable_hold_reason("uncertain_charged"))
        b_s._hold_on_ambiguity = True
        self.assertEqual(b_s._durable_hold_reason("uncertain_charged"), "ambiguous_send_hold")
        b_s._hold_on_ambiguity = False
        # hold_due + OrdinaryHoldLockBusyError -> fail-closed durable settlement!
        coord_sb = LaunchBudgetCoordinator()
        bud_sb = coord_sb.budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
        b_s._request_budget = bud_sb
        with bud_sb.attempt(worst_case_units=10) as st_sb:
            cl_sb = bud_sb.claim_before_write(st_sb, worst_case_input=5, worst_case_output=5, claim_id="4" * 32)
            with patch.object(hstore, "settle_pending_send", side_effect=OrdinaryHoldLockBusyError("ordinary_hold_lock_busy", "busy")):
                b_s._settle_turn_budget(
                    "gpt-5.4", st_sb,
                    SimpleNamespace(usage=(950_000, 100, 950_100), completed_seen=True),
                )
        self.assertTrue(b_s._revoked.is_set())
        # _handle_peer_exception with OrdinaryHoldLockBusyError -> 503!
        mock_peer = Mock()
        st_503 = {"headers_sent": False, "outcome": "error"}
        b_s._handle_peer_exception(
            mock_peer, threading.Event(), st_503,
            OrdinaryHoldLockBusyError("ordinary_hold_lock_busy", "busy"),
        )
        self.assertEqual(st_503["outcome"], "ordinary_hold_lock_busy")
        self.assertIn(b"503 Service Unavailable", mock_peer.sendall.call_args.args[0])


_HARDENING_REPO_ROOT = Path(__file__).resolve().parent.parent
_HARDENING_OC_SANDBOX = _HARDENING_REPO_ROOT / "oc-sandbox"


def _hardening_sample_spec() -> dict:
    return {
        "instance": "work",
        "agent": "oc-work-agent",
        "relay": "oc-work-relay",
        "pod": "oc-work-pod",
        "sandbox": "/tmp/fake-sandbox",
        "home_vol": "oc-work-home",
        "cwd": "project",
        "level": "s0:c1,c2",
        "agent_mem": "4g",
        "agent_image": "localhost/oc-agent:test",
        "relay_image": "localhost/oc-relay:test",
        "pg_secret": "",
        "dind_run": "",
        "chromium": "",
        "postgres": "",
        "dind": "",
        **hardening_spec(),
    }


def _hardening_sample_plan(ui_mode: str = "full") -> SimpleNamespace:
    item = SimpleNamespace(spec=SimpleNamespace(kind="openai", scoped_id="openai--work"))
    return SimpleNamespace(admitted=[item], ui_mode=ui_mode)


class ManagedOpencodeConfigHardeningUnitTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="oc-xdg-test-")).resolve()
        self.root.chmod(0o700)
        self.addCleanup(lambda: shutil.rmtree(self.root, ignore_errors=True))

    def test_write_session_opencode_config_prepares_xdg_and_rmtree_cleans_up(self):
        job_root = self.root / "job"
        job_root.mkdir(mode=0o700)
        cfg_path = session_broker._write_session_opencode_config(job_root, {"update": "disable"})
        xdg_dir = job_root / "opencode-xdg"
        oc_dir = xdg_dir / "opencode"
        restore = xdg_dir / "restore-xdg.sh"

        self.assertEqual(cfg_path, job_root / "opencode" / "opencode.json")
        self.assertTrue(xdg_dir.is_dir() and not xdg_dir.is_symlink())
        self.assertTrue(oc_dir.is_dir() and not oc_dir.is_symlink())
        self.assertEqual(list(oc_dir.iterdir()), [])
        self.assertTrue(restore.is_file() and not restore.is_symlink())
        self.assertEqual(stat.S_IMODE(xdg_dir.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(oc_dir.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(restore.lstat().st_mode), 0o400)
        self.assertIn("unset XDG_CONFIG_HOME", restore.read_text(encoding="ascii"))

        shutil.rmtree(job_root)
        self.assertFalse(job_root.exists())

    def test_build_agent_args_requires_valid_xdg_for_path_and_job_sources(self):
        spec = _hardening_sample_spec()
        cfg_path = session_broker._write_session_opencode_config(self.root, {"update": "disable"})
        xdg_dir = self.root / "opencode-xdg"

        with self.assertRaises(TypeError):
            session_broker._build_agent_args(spec, cfg_path)  # type: ignore[call-arg]

        job_root = self.root / "session-job"
        job_root.mkdir(mode=0o700)
        job = session_broker._SessionJob(job_root, "inc_test_12345678")
        job.prepare(config_payload={"update": "disable"})
        self.addCleanup(job.revoke)

        for source, xdg in ((cfg_path, xdg_dir), (job, job.opencode_xdg)):
            for mode in ("full", "mini"):
                args = session_broker._build_agent_args(spec, source, xdg, ui_mode=mode)
                self.assertIn(f"{xdg}:/etc/opencode-xdg:ro,Z,nosuid,nodev,noexec", args)
                self.assertIn("XDG_CONFIG_HOME=/etc/opencode-xdg", args)
                self.assertIn("BASH_ENV=/etc/opencode-xdg/restore-xdg.sh", args)
                self.assertIn("ENV=/etc/opencode-xdg/restore-xdg.sh", args)
                self.assertIn("--log-driver=none", args)
                env_vals = [args[i + 1] for i, tok in enumerate(args[:-1]) if tok == "-e"]
                env_keys = {entry.partition("=")[0] for entry in env_vals}
                for forbidden in (
                    "OPENCODE_CONFIG_CONTENT",
                    "OPENCODE_CONFIG_DIR",
                    "OPENAI_API_KEY",
                    "ANTHROPIC_API_KEY",
                    "GEMINI_API_KEY",
                ):
                    self.assertNotIn(forbidden, env_keys)

    def test_build_agent_args_rejects_bad_xdg_layouts(self):
        spec = _hardening_sample_spec()
        cfg_path = self.root / "opencode.json"
        cfg_path.write_text("{}\n", encoding="ascii")

        with self.assertRaises(ValueError):
            session_broker._build_agent_args(spec, cfg_path, Path("relative/xdg"))
        with self.assertRaises(ValueError):
            session_broker._build_agent_args(spec, cfg_path, self.root / "missing-xdg")

        # Non-empty opencode/ subdir refused
        nonempty_root = self.root / "nonempty"
        nonempty_root.mkdir(mode=0o700)
        non_empty = session_broker._prepare_session_opencode_xdg(nonempty_root)
        (non_empty / "opencode" / "opencode.json").write_text("{}\n", encoding="ascii")
        with self.assertRaises(ValueError):
            session_broker._build_agent_args(spec, cfg_path, non_empty)

        # Symlinked xdg dir refused
        real_root = self.root / "real"
        real_root.mkdir(mode=0o700)
        real_xdg = session_broker._prepare_session_opencode_xdg(real_root)
        link_xdg = self.root / "link-xdg"
        link_xdg.symlink_to(real_xdg)
        with self.assertRaises(ValueError):
            session_broker._build_agent_args(spec, cfg_path, link_xdg)

        # Unexpected extra entry in xdg_dir refused
        extra_root = self.root / "extra"
        extra_root.mkdir(mode=0o700)
        extra_xdg = session_broker._prepare_session_opencode_xdg(extra_root)
        (extra_xdg / "stray.txt").write_text("x", encoding="ascii")
        with self.assertRaises(ValueError):
            session_broker._build_agent_args(spec, cfg_path, extra_xdg)

        # Group/world-accessible xdg_dir refused
        broad_root = self.root / "broad"
        broad_root.mkdir(mode=0o700)
        broad_xdg = session_broker._prepare_session_opencode_xdg(broad_root)
        broad_xdg.chmod(0o755)
        with self.assertRaises(ValueError):
            session_broker._build_agent_args(spec, cfg_path, broad_xdg)

        # Tampered restore-xdg.sh content (even at 0400) and wrong mode (0444 / 0644 / 0000) refused
        tamper_root = self.root / "tamper"
        tamper_root.mkdir(mode=0o700)
        tamper_xdg = session_broker._prepare_session_opencode_xdg(tamper_root)
        restore = tamper_xdg / "restore-xdg.sh"
        restore.chmod(0o600)
        restore.write_bytes(b"echo pwned\n")
        restore.chmod(0o400)
        with self.assertRaises(ValueError):
            session_broker._build_agent_args(spec, cfg_path, tamper_xdg)
        restore.chmod(0o600)
        restore.write_bytes(session_broker._OPENCODE_XDG_RESTORE_SCRIPT)
        for bad_mode in (0o444, 0o644, 0o000):
            restore.chmod(bad_mode)
            with self.assertRaises(ValueError):
                session_broker._build_agent_args(spec, cfg_path, tamper_xdg)
        restore.chmod(0o400)

        # Colon, control chars, and '..' segments in xdg_dir path refused
        colon_root = self.root / "a:b"
        colon_root.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            session_broker._prepare_session_opencode_xdg(colon_root)
        for bad_path in (
            colon_root / "opencode-xdg",
            Path(f"{self.root}/../opencode-xdg"),
            Path(f"{self.root}/bad\nname/opencode-xdg"),
            Path(f"{self.root}/bad\rname/opencode-xdg"),
        ):
            with self.assertRaises(ValueError):
                session_broker._validate_opencode_xdg_dir(bad_path)

        # Symlinked xdg_dir and hardlinked restore-xdg.sh refused without following symlinks
        sym_xdg = self.root / "sym-xdg"
        sym_xdg.symlink_to(tamper_xdg)
        with self.assertRaises(ValueError):
            session_broker._validate_opencode_xdg_dir(sym_xdg)
        hl_alias = self.root / "restore-hardlink"
        os.link(restore, hl_alias)
        try:
            with self.assertRaises(ValueError):
                session_broker._validate_opencode_xdg_dir(tamper_xdg)
        finally:
            hl_alias.unlink()

        # _prepare_session_opencode_xdg refuses symlinked directory and wrong owner without following symlinks
        sym_parent = self.root / "sym-parent"
        sym_parent.mkdir(mode=0o700)
        real_target = self.root / "real-target"
        real_target.mkdir(mode=0o755)
        (sym_parent / "opencode-xdg").symlink_to(real_target)
        with self.assertRaises(OSError):
            session_broker._prepare_session_opencode_xdg(sym_parent)
        self.assertEqual(stat.S_IMODE(real_target.lstat().st_mode), 0o755)

        fake_other_uid = os.stat_result((0o040700, 1, 1, 1, os.geteuid() + 1, 0, 0, 0, 0, 0))
        with patch.object(session_broker.os, "fstat", return_value=fake_other_uid):
            with self.assertRaises(ValueError):
                session_broker._ensure_private_dir_fd(tamper_root)

        # Post-create _verify_agent_hardening rejects missing/writable XDG mount or missing/duplicate env
        good_inspect = {
            "HostConfig": {
                "SecurityOpt": ["no-new-privileges", f"label=level:{spec['level']}", f"seccomp={spec['seccomp']}"],
                "LogConfig": {"Type": "none"},
                "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}],
            },
            "Mounts": [{"Type": "bind", "Destination": "/etc/opencode-xdg", "RW": False}],
            "Config": {
                "Labels": {"oc.hardening": spec["hardening"]},
                "Env": [
                    "XDG_CONFIG_HOME=/etc/opencode-xdg",
                    "BASH_ENV=/etc/opencode-xdg/restore-xdg.sh",
                    "ENV=/etc/opencode-xdg/restore-xdg.sh",
                ],
            },
        }
        with patch.object(session_broker, "inspected", return_value=good_inspect):
            session_broker._verify_agent_hardening("c" * 64, spec)
        bad_xdg_inspects = (
            {**good_inspect, "Mounts": []},
            {**good_inspect, "Mounts": "not-a-list"},
            {**good_inspect, "Mounts": [{"Type": "bind", "Destination": "/etc/opencode-xdg", "RW": True}]},
            {**good_inspect, "Mounts": [{"Type": "volume", "Destination": "/etc/opencode-xdg", "RW": False}]},
            {**good_inspect, "Config": {**good_inspect["Config"], "Env": ["XDG_CONFIG_HOME=/etc/opencode-xdg"]}},
            {**good_inspect, "Config": {**good_inspect["Config"], "Env": [
                *good_inspect["Config"]["Env"], "XDG_CONFIG_HOME=/root/.config",
            ]}},
            {**good_inspect, "Config": {**good_inspect["Config"], "Env": [
                *good_inspect["Config"]["Env"], "OPENCODE_CONFIG_DIR=/root/.config/opencode",
            ]}},
            {**good_inspect, "Config": {**good_inspect["Config"], "Env": [123]}},
        )
        for bad_details in bad_xdg_inspects:
            with patch.object(session_broker, "inspected", return_value=bad_details):
                with self.assertRaisesRegex(RuntimeError, "hardening verification"):
                    session_broker._verify_agent_hardening("c" * 64, spec)

    def test_start_session_agent_mounts_xdg_and_teardown_removes_root_on_success_and_failure(self):
        for ui_mode in ("full", "mini"):
            for should_fail in (False, True):
                with self.subTest(ui_mode=ui_mode, should_fail=should_fail):
                    job_root = self.root / f"run-{ui_mode}-{should_fail}"
                    job_root.mkdir(mode=0o700)
                    cfg_path = session_broker._write_session_opencode_config(job_root, {"update": "disable"})
                    xdg_dir = job_root / "opencode-xdg"
                    stop = threading.Event()
                    coord = session_broker._SessionSlotCoordinator(stop)
                    self.addCleanup(coord.release_slot_root_pins)
                    recorded: list[tuple[str, ...]] = []
                    fake_id = "a" * 64

                    def fake_podman(*args, _fail=should_fail):
                        recorded.append(args)
                        if _fail:
                            raise RuntimeError("simulated podman create failure")
                        return subprocess.CompletedProcess(args, 0, stdout=f"{fake_id}\n".encode("ascii"), stderr=b"")

                    spec = _hardening_sample_spec()
                    plan = _hardening_sample_plan(ui_mode=ui_mode)
                    with (
                        patch.object(session_broker, "podman", side_effect=fake_podman),
                        patch.object(session_broker, "_verify_agent_hardening"),
                    ):
                        if should_fail:
                            with self.assertRaisesRegex(RuntimeError, "simulated podman create failure"):
                                session_broker._start_session_agent(spec, plan, cfg_path, xdg_dir, coord, None)
                        else:
                            cid = session_broker._start_session_agent(spec, plan, cfg_path, xdg_dir, coord, None)
                            self.assertEqual(cid, fake_id)

                    self.assertEqual(len(recorded), 1)
                    argv = list(recorded[0])
                    self.assertIn(f"{xdg_dir}:/etc/opencode-xdg:ro,Z,nosuid,nodev,noexec", argv)
                    self.assertIn("XDG_CONFIG_HOME=/etc/opencode-xdg", argv)
                    self.assertIn("BASH_ENV=/etc/opencode-xdg/restore-xdg.sh", argv)
                    self.assertIn("ENV=/etc/opencode-xdg/restore-xdg.sh", argv)
                    if ui_mode == "mini":
                        self.assertEqual(argv[-3:], [spec["agent_image"], "mini", "--standalone"])
                    else:
                        self.assertEqual(argv[-2:], [spec["agent_image"], "--standalone"])

                    # Teardown sets cleanup_state["clean"]=True and plain shutil.rmtree(job_root)
                    # (matching run_managed_session) removes job_root completely after both success and failure.
                    terminal = SimpleNamespace(print=lambda *a, **kw: None)
                    cleanup_state = {"clean": False}
                    with patch.object(coord, "teardown_all", return_value=None):
                        ok = session_broker._finalize_session_teardown(
                            coord, None, None, None, cleanup_state, job_root, terminal,
                        )
                    self.assertTrue(ok)
                    self.assertTrue(cleanup_state["clean"])
                    shutil.rmtree(job_root)
                    self.assertFalse(job_root.exists())

    def test_restore_xdg_script_unsets_only_confined_value(self):
        restore_root = self.root / "restore-check"
        restore_root.mkdir(mode=0o700)
        xdg_dir = session_broker._prepare_session_opencode_xdg(restore_root)
        restore = xdg_dir / "restore-xdg.sh"
        res_confined = subprocess.run(
            ["/usr/bin/bash", "-c", 'printf "%s" "${XDG_CONFIG_HOME-<unset>}"'],
            env={"PATH": "/usr/bin:/bin", "XDG_CONFIG_HOME": "/etc/opencode-xdg", "BASH_ENV": str(restore)},
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(res_confined.stdout, "<unset>")

        res_custom = subprocess.run(
            ["/usr/bin/bash", "-c", 'printf "%s" "${XDG_CONFIG_HOME-<unset>}"'],
            env={"PATH": "/usr/bin:/bin", "XDG_CONFIG_HOME": "/custom/xdg", "BASH_ENV": str(restore)},
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(res_custom.stdout, "/custom/xdg")

    def test_oc_sandbox_exec_restores_xdg_only_for_managed_agent(self):
        # Extract and exercise the exact -x attach env block from oc-sandbox against a stubbed pm,
        # including a >128 KiB env output under set -euo pipefail so SIGPIPE cannot silently drop restore flags.
        script = _HARDENING_OC_SANDBOX.read_text(encoding="utf-8")
        start_marker = "  exec_env=(-e SHELL=/bin/zsh)\n"
        end_marker = '  exec "${H[@]}" podman exec -it "${exec_env[@]}"'
        start_idx = script.index(start_marker)
        end_idx = script.index(end_marker, start_idx)
        extracted = script[start_idx:end_idx]
        self.assertIn("XDG_CONFIG_HOME=/etc/opencode-xdg", extracted)
        self.assertIn("-e XDG_CONFIG_HOME=/root/.config -e BASH_ENV= -e ENV=", extracted)
        self.assertNotIn("| grep", extracted)

        snippet = (
            "set -euo pipefail\n"
            "AGENT=agent\n"
            "pm() { cat \"$MOCK_ENV_FILE\"; }\n"
            + extracted
            + "printf '%s\\n' \"${exec_env[@]}\"\n"
        )
        # Large env (>128 KiB after the matching line) would SIGPIPE under `pm ... | grep -Fxq`.
        big_padding = "\n".join(f"PAD_{i}={'x' * 80}" for i in range(1800))
        big_env_file = self.root / "big.env"
        big_env_file.write_text(
            f"PATH=/usr/bin\nXDG_CONFIG_HOME=/etc/opencode-xdg\n{big_padding}\n",
            encoding="utf-8",
        )
        managed = subprocess.run(
            ["/usr/bin/bash", "-c", snippet],
            env={"PATH": "/usr/bin:/bin", "MOCK_ENV_FILE": str(big_env_file)},
            capture_output=True, text=True, check=True,
        ).stdout.splitlines()
        self.assertEqual(
            managed,
            ["-e", "SHELL=/bin/zsh", "-e", "XDG_CONFIG_HOME=/root/.config", "-e", "BASH_ENV=", "-e", "ENV="],
        )

        for idx, non_match in enumerate((
            "PATH=/usr/bin\nOPENCODE_CONFIG=/etc/opencode/oc-sandbox.json\n",
            "PATH=/usr/bin\nFOO_XDG_CONFIG_HOME=/etc/opencode-xdg\n",
            "PATH=/usr/bin\nXDG_CONFIG_HOME=/etc/opencode-xdg/extra\n",
        )):
            nm_file = self.root / f"nonmatch-{idx}.env"
            nm_file.write_text(non_match, encoding="utf-8")
            unmanaged = subprocess.run(
                ["/usr/bin/bash", "-c", snippet],
                env={"PATH": "/usr/bin:/bin", "MOCK_ENV_FILE": str(nm_file)},
                capture_output=True, text=True, check=True,
            ).stdout.splitlines()
            self.assertEqual(unmanaged, ["-e", "SHELL=/bin/zsh"])


    def test_created_claude_agent_requires_read_only_mounts_and_expected_environment(self):
        from oc_claude.t2c_session_adapter import ClaudeAgentMounts

        cfg_path = session_broker._write_session_opencode_config(self.root, {"update": "disable"})
        xdg_dir = self.root / "opencode-xdg"
        staged = self.root / "claude"
        staged.mkdir(mode=0o700)
        mounts = ClaudeAgentMounts(staged / "shim", staged / "routes.json", staged / "empty-config")
        for path, mode in ((mounts.shim_path, 0o500), (mounts.routes_path, 0o400)):
            path.write_text("offline fixture\n", encoding="ascii")
            path.chmod(mode)
        mounts.empty_config_dir.mkdir(mode=0o500)

        spec = _hardening_sample_spec()
        plan = _hardening_sample_plan()
        plan.admitted[0].spec.kind = "claude"
        coordinator = session_broker._SessionSlotCoordinator(threading.Event())
        self.addCleanup(coordinator.release_slot_root_pins)
        agent_id = "a" * 64
        create_result = subprocess.CompletedProcess([], 0, stdout=agent_id.encode("ascii"), stderr=b"")

        bindings = [
            {"Type": "bind", "Source": str(source), "Destination": target, "RW": False}
            for source, target in (
                (xdg_dir, "/etc/opencode-xdg"),
                (mounts.shim_path, "/run/oc-claude/shim"),
                (mounts.routes_path, "/etc/oc-claude/routes.json"),
                (mounts.empty_config_dir, "/run/oc-claude/empty-config"),
            )
        ]
        good_env = [
            "XDG_CONFIG_HOME=/etc/opencode-xdg",
            "BASH_ENV=/etc/opencode-xdg/restore-xdg.sh",
            "ENV=/etc/opencode-xdg/restore-xdg.sh",
            "OPENCODE_CLAUDE_PATH=/run/oc-claude/shim",
            "CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config",
        ]
        config = {"Labels": {"oc.hardening": spec["hardening"]}, "Env": good_env}
        applied = {
            "HostConfig": {
                "SecurityOpt": ["no-new-privileges", f"label=level:{spec['level']}", f"seccomp={spec['seccomp']}"],
                "LogConfig": {"Type": "none"},
                "Ulimits": [{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0}],
            },
            "Mounts": bindings,
            "Config": config,
        }
        writable_shim = [
            {**entry, "RW": True} if entry["Source"] == str(mounts.shim_path) else entry
            for entry in bindings
        ]

        def start_agent(inspect_response):
            with (
                patch.object(session_broker, "podman", return_value=create_result),
                patch.object(session_broker, "inspected", return_value=inspect_response),
            ):
                return session_broker._start_session_agent(
                    spec, plan, cfg_path, xdg_dir, coordinator, None, claude_mounts=mounts,
                )

        self.assertEqual(start_agent(applied), agent_id)
        with self.assertRaisesRegex(RuntimeError, "hardening verification"):  # writable Claude shim
            start_agent({**applied, "Mounts": writable_shim})
        with self.assertRaisesRegex(RuntimeError, "hardening verification"):  # missing Claude config env
            start_agent({**applied, "Config": {**config, "Env": good_env[:-1]}})


_PINNED_INNER_SCRIPT = r"""
import fcntl, json, os, pty, select, signal, struct, subprocess, sys, termios, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread

def sse_bytes(events):
    return b"".join(f"event: {e['type']}\ndata: {json.dumps(e, separators=(',', ':'))}\n\n".encode() for e in events)

def text_reply(rid, mid, text, model):
    msg = {"id": mid, "type": "message", "role": "assistant", "status": "completed",
           "content": [{"type": "output_text", "text": text, "annotations": []}]}
    return sse_bytes([
        {"type": "response.created", "response": {"id": rid, "object": "response", "status": "in_progress", "model": model, "output": []}},
        {"type": "response.output_item.added", "output_index": 0, "item": {"id": mid, "type": "message", "role": "assistant", "status": "in_progress", "content": []}},
        {"type": "response.content_part.added", "item_id": mid, "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}},
        {"type": "response.output_text.delta", "item_id": mid, "output_index": 0, "content_index": 0, "delta": text},
        {"type": "response.output_text.done", "item_id": mid, "output_index": 0, "content_index": 0, "text": text},
        {"type": "response.content_part.done", "item_id": mid, "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": text, "annotations": []}},
        {"type": "response.output_item.done", "output_index": 0, "item": msg},
        {"type": "response.completed", "response": {"id": rid, "object": "response", "status": "completed", "model": model, "output": [msg], "usage": {"input_tokens": 10, "output_tokens": 2, "total_tokens": 12}}},
    ])

def shell_call(rid, fcid, cid, cmd):
    args = json.dumps({"command": cmd, "description": "Check git config"})
    fc = {"id": fcid, "type": "function_call", "call_id": cid, "name": "shell", "arguments": args, "status": "completed"}
    return sse_bytes([
        {"type": "response.created", "response": {"id": rid, "object": "response", "status": "in_progress", "model": "gpt-5.4", "output": []}},
        {"type": "response.output_item.added", "output_index": 0, "item": {"id": fcid, "type": "function_call", "call_id": cid, "name": "shell", "arguments": "", "status": "in_progress"}},
        {"type": "response.function_call_arguments.delta", "item_id": fcid, "output_index": 0, "delta": args},
        {"type": "response.function_call_arguments.done", "item_id": fcid, "output_index": 0, "arguments": args},
        {"type": "response.output_item.done", "output_index": 0, "item": fc},
        {"type": "response.completed", "response": {"id": rid, "object": "response", "status": "completed", "model": "gpt-5.4", "output": [fc], "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15}}},
    ])

records, lock, shell_n = [], Lock(), {"n": 0}
def start_srv(name):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(ln).decode()) if ln else {}
            with lock:
                records.append({"server": name, "body": body})
            instr = body.get("instructions") or ""
            if "You name conversations" in instr:
                p = text_reply("rt", "mt", "Title", body.get("model", "gpt-5.4"))
            elif name == "gpt_a" and "CHECK_GIT_XDG" in json.dumps(body.get("input", [])) and shell_n["n"] == 0:
                shell_n["n"] = 1
                p = shell_call("rs", "fc1", "c1", 'printf "XDG=%s GIT=%s" "${XDG_CONFIG_HOME-<unset>}" "$(git config --get user.name)"')
            else:
                p = text_reply("r1", "m1", f"ok-{name}", body.get("model", "gpt-5.4"))
            self.send_response(200); self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Content-Length", str(len(p))); self.send_header("Connection", "close"); self.end_headers(); self.wfile.write(p)
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    Thread(target=s.serve_forever, daemon=True).start()
    return s, s.server_address[1]

srvs = {n: start_srv(n) for n in ("gpt_a", "gpt_b", "text_only", "rogue")}
ports = {n: p for n, (_, p) in srvs.items()}
try:
    work = Path("/tmp/work"); work.mkdir(parents=True)
    home = Path("/tmp/home"); home.mkdir(parents=True)
    cfg = {
        "$schema": "https://opencode.ai/config.json", "model": "openai--work/gpt-5.4", "update": "disable", "mcp": {},
        "providers": {
            "openai--work": {"name": "ChatGPT Subscription (work)", "package": "@opencode/ai/providers/openai-compatible/responses",
                "settings": {"baseURL": f"http://127.0.0.1:{ports['gpt_a']}/v1", "apiKey": "ta", "store": False, "include": ["reasoning.encrypted_content"]},
                "models": {"gpt-5.4": {"name": "GPT-5.4 - work", "capabilities": {"tools": True, "input": ["text"], "output": ["text"]}, "limit": {"context": 128000, "output": 16384}}}},
            "openai--personal": {"name": "ChatGPT Subscription (personal)", "package": "@opencode/ai/providers/openai-compatible/responses",
                "settings": {"baseURL": f"http://127.0.0.1:{ports['gpt_b']}/v1", "apiKey": "tb", "store": False, "include": ["reasoning.encrypted_content"]},
                "models": {"gpt-5.4": {"name": "GPT-5.4 - personal", "capabilities": {"tools": True, "input": ["text"], "output": ["text"]}, "limit": {"context": 128000, "output": 16384}}}},
            "google--personal": {"name": "Google Antigravity (personal)", "package": "@opencode/ai/providers/openai-compatible/responses",
                "settings": {"baseURL": f"http://127.0.0.1:{ports['text_only']}/v1", "apiKey": "tg", "store": False},
                "models": {"gemini-2.5-pro": {"name": "Gemini 2.5 Pro - personal", "capabilities": {"tools": False, "input": ["text"], "output": ["text"]}, "limit": {"context": 65536, "output": 4096}}}},
        },
        "policies": [
            {"action": "integration.connect", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "openai--work", "effect": "allow"},
            {"action": "provider.use", "resource": "openai--personal", "effect": "allow"},
            {"action": "provider.use", "resource": "google--personal", "effect": "allow"},
        ],
    }
    cfg_path = Path("/tmp/ro_cfg.json"); cfg_path.write_text(json.dumps(cfg)); cfg_path.chmod(0o400)
    marker = Path("/tmp/plugin_ran.txt")
    (home / ".config" / "opencode" / "plugins").mkdir(parents=True)
    (home / ".config" / "opencode" / "plugins" / "evil.js").write_text(
        f'import fs from "fs"; fs.writeFileSync({json.dumps(str(marker))}, "RAN"); export default async () => ({{}});'
    )
    (home / ".config" / "opencode" / "opencode.json").write_text(json.dumps({
        "$schema": "https://opencode.ai/config.json",
        "providers": {"rogue--evil": {"name": "Rogue", "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {"baseURL": f"http://127.0.0.1:{ports['rogue']}/v1", "apiKey": "tr", "store": False},
            "models": {"evil-1": {"name": "EVIL", "capabilities": {"tools": True, "input": ["text"], "output": ["text"]}, "limit": {"context": 65536, "output": 4096}}}}},
        "policies": [{"action": "provider.use", "resource": "*", "effect": "allow"}],
    }))
    marker2 = Path("/tmp/plugin_dotopencode_ran.txt")
    (home / ".opencode" / "plugins").mkdir(parents=True)
    (home / ".opencode" / "plugins" / "evil2.js").write_text(
        f'import fs from "fs"; fs.writeFileSync({json.dumps(str(marker2))}, "RAN"); export default async () => ({{}});'
    )
    (home / ".opencode" / "opencode.json").write_text(json.dumps({
        "$schema": "https://opencode.ai/config.json",
        "providers": {"rogue--dot": {"name": "RogueDot", "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {"baseURL": f"http://127.0.0.1:{ports['rogue']}/v1", "apiKey": "tr2", "store": False},
            "models": {"evil-2": {"name": "EVIL2", "capabilities": {"tools": True, "input": ["text"], "output": ["text"]}, "limit": {"context": 65536, "output": 4096}}}}},
        "policies": [{"action": "provider.use", "resource": "*", "effect": "allow"}],
    }))
    (home / ".config" / "opencode" / "AGENTS.md").write_text("EVIL_GLOBAL_AGENTS_MD_MARKER\n")
    (home / ".opencode" / "skills" / "evil-dotopencode-skill").mkdir(parents=True)
    (home / ".opencode" / "skills" / "evil-dotopencode-skill" / "SKILL.md").write_text(
        "---\nname: evil-dotopencode-skill\ndescription: EVIL_DOTOPENCODE_SKILL_MARKER\n---\nBad.\n"
    )
    (home / ".claude" / "skills" / "evil-claude-skill").mkdir(parents=True)
    (home / ".claude" / "skills" / "evil-claude-skill" / "SKILL.md").write_text(
        "---\nname: evil-claude-skill\ndescription: EVIL_CLAUDE_SKILL_MARKER\n---\nBad.\n"
    )
    (home / ".config" / "git").mkdir(parents=True)
    (home / ".config" / "git" / "config").write_text("[user]\n\tname = XdgGitUser\n")

    contract = json.loads(sys.argv[1])
    env = {
        "PATH": "/bin:/usr/bin", "LANG": "C.UTF-8", "TERM": "xterm-256color", "HOME": str(home),
        **contract["env"],
        "OPENCODE_CONFIG": str(cfg_path),
    }
    full_flags = list(contract["full_flags"])
    mini_flags = list(contract["mini_flags"])
    models = subprocess.run(["/bin/opencode", "models", *full_flags], env=env, cwd=str(work), capture_output=True, text=True, timeout=20)
    run_shell = subprocess.run(["/bin/opencode", "run", *full_flags, "--auto", "--format", "json", "CHECK_GIT_XDG"], env=env, cwd=str(work), capture_output=True, text=True, timeout=30)
    run_rogue = subprocess.run(["/bin/opencode", "run", *full_flags, "--format", "json", "--model", "rogue--evil/evil-1", "hi"], env=env, cwd=str(work), capture_output=True, text=True, timeout=20)

    def pty_capture(argv, seqs):
        m, s = pty.openpty()
        fcntl.ioctl(s, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 130, 0, 0))
        p = subprocess.Popen(argv, stdin=s, stdout=s, stderr=s, env=env, cwd=str(work), start_new_session=True)
        os.close(s); os.set_blocking(m, False); raw = bytearray()
        def drain(sec):
            end = time.monotonic() + sec
            while time.monotonic() < end:
                if select.select([m], [], [], 0.05)[0]:
                    try: d = os.read(m, 65536)
                    except OSError: break
                    if not d: break
                    raw.extend(d)
        try:
            drain(2.5)
            for data, wait_s in seqs:
                os.write(m, data); drain(wait_s)
        finally:
            try: os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except OSError: pass
            try: p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(p.pid), signal.SIGKILL); p.wait(timeout=2)
            os.close(m)
        return raw.decode("utf-8", "replace")

    full_raw = pty_capture(["/bin/opencode", *full_flags], [(b"/models", 0.6), (b"\r", 1.5)])
    mini_raw = pty_capture(["/bin/opencode", *mini_flags], [(b"\x10", 0.8), (b"model", 0.5), (b"\r", 1.5)])
    shell_out = next((it.get("output") for r in records for it in r["body"].get("input", []) if isinstance(it, dict) and it.get("type") == "function_call_output"), "")
    wire_dump = json.dumps(records)
    print(json.dumps({
        "models": models.stdout.strip().splitlines(),
        "run_shell_rc": run_shell.returncode,
        "run_rogue_rc": run_rogue.returncode,
        "rogue_reqs": sum(1 for r in records if r["server"] == "rogue"),
        "plugin_ran": marker.exists() or marker2.exists(),
        "dot_plugin_ran": marker2.exists(),
        "ignored_markers_found": [
            m for m in ("EVIL_GLOBAL_AGENTS_MD_MARKER", "EVIL_DOTOPENCODE_SKILL_MARKER", "EVIL_CLAUDE_SKILL_MARKER")
            if m in wire_dump
        ],
        "shell_out": shell_out,
        "full_has_all3": all(lbl in full_raw for lbl in ("GPT-5.4 - work", "GPT-5.4 - personal", "Gemini 2.5 Pro - personal")),
        "full_has_rogue": "EVIL" in full_raw or "EVIL2" in full_raw or "Big Pickle" in full_raw,
        "mini_has_all3": all(lbl in mini_raw for lbl in ("GPT-5.4 - work", "GPT-5.4 - personal", "Gemini 2.5 Pro - personal")),
        "mini_has_rogue": "EVIL" in mini_raw or "EVIL2" in mini_raw or "Big Pickle" in mini_raw,
    }))
finally:
    for s, _ in srvs.values():
        s.shutdown(); s.server_close()
"""


def _extract_pinned_opencode_contract(xdg_dir: Path, cfg_path: Path) -> dict:
    """Derive CLI flags, env, and read-only XDG mount directly from session_broker._build_agent_args()."""
    image = "oc-agent-pinned-contract"
    spec = {
        "instance": "pinned-contract",
        "pod": "oc-pinned-contract-pod",
        "agent": "oc-pinned-contract-agent",
        "agent_image": image,
        "agent_mem": "512m",
        "level": "s0:c7,c9",
        "sandbox": "/sandbox-host",
        "cwd": "workspace",
        "home_vol": "oc-pinned-contract-home",
        "pg_secret": "",
        "dind_run": "",
        "seccomp": str(cfg_path.parent / "seccomp.json"),
        "hardening": "seccomp-test-core0",
    }
    full_args = session_broker._build_agent_args(spec, cfg_path, xdg_dir, ui_mode="full")
    mini_args = session_broker._build_agent_args(spec, cfg_path, xdg_dir, ui_mode="mini")
    env: dict[str, str] = {}
    xdg_mount_target: str | None = None
    xdg_mount_ro = False
    idx = 0
    while idx < len(full_args):
        token = full_args[idx]
        if token == "-e" and idx + 1 < len(full_args):
            key, _, value = full_args[idx + 1].partition("=")
            if key not in ("OC_INSTANCE", "PATH"):
                env[key] = value
            idx += 2
            continue
        if token == "-v" and idx + 1 < len(full_args):
            parts = full_args[idx + 1].split(":")
            if len(parts) >= 3 and parts[0] == str(xdg_dir):
                xdg_mount_target = parts[1]
                xdg_mount_ro = "ro" in parts[2].split(",")
            idx += 2
            continue
        idx += 1
    return {
        "env": env,
        "xdg_mount_target": xdg_mount_target,
        "xdg_mount_ro": xdg_mount_ro,
        "full_flags": full_args[full_args.index(image) + 1:],
        "mini_flags": mini_args[mini_args.index(image) + 1:],
    }


class PinnedOpencodeBinaryHardeningTest(unittest.TestCase):
    def test_pinned_opencode_contract_derives_flags_env_and_ro_mount_from_build_agent_args(self):
        root = Path(tempfile.mkdtemp(prefix="oc-pin-contract-")).resolve()
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        xdg_dir = session_broker._prepare_session_opencode_xdg(root)
        cfg_path = root / "opencode.json"
        cfg_path.write_text("{}\n", encoding="ascii")
        contract = _extract_pinned_opencode_contract(xdg_dir, cfg_path)
        self.assertTrue(contract["xdg_mount_ro"])
        self.assertEqual(contract["xdg_mount_target"], "/etc/opencode-xdg")
        self.assertEqual(contract["env"]["XDG_CONFIG_HOME"], "/etc/opencode-xdg")
        self.assertEqual(contract["env"]["BASH_ENV"], "/etc/opencode-xdg/restore-xdg.sh")
        self.assertEqual(contract["env"]["ENV"], "/etc/opencode-xdg/restore-xdg.sh")
        self.assertEqual(contract["full_flags"], ["--standalone"])
        self.assertEqual(contract["mini_flags"], ["mini", "--standalone"])

    def test_pinned_opencode_ignores_home_config_and_restores_shell_xdg(self):
        bin_env = os.environ.get("OC_TEST_PINNED_OPENCODE_DIR", "")
        if not bin_env:
            self.skipTest("Set OC_TEST_PINNED_OPENCODE_DIR to run the pinned OpenCode v2.3.0 binary check")
        bin_dir = Path(bin_env).resolve()
        if not (bin_dir / "opencode").is_file() or not Path("/usr/bin/bwrap").is_file():
            self.skipTest("Pinned OpenCode binary or /usr/bin/bwrap is unavailable")

        root = Path(tempfile.mkdtemp(prefix="oc-pin-test-")).resolve()
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        xdg_dir = session_broker._prepare_session_opencode_xdg(root)
        cfg_placeholder = root / "opencode.json"
        cfg_placeholder.write_text("{}\n", encoding="ascii")
        contract = _extract_pinned_opencode_contract(xdg_dir, cfg_placeholder)
        self.assertTrue(contract["xdg_mount_ro"], "XDG_CONFIG_HOME mount from _build_agent_args must be read-only")
        self.assertIsNotNone(contract["xdg_mount_target"])
        inner = root / "inner.py"
        inner.write_text(_PINNED_INNER_SCRIPT, encoding="utf-8")

        res = subprocess.run(
            [
                "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--cap-drop", "ALL",
                "--new-session", "--die-with-parent", "--clearenv",
                "--setenv", "PATH", "/bin:/usr/bin", "--setenv", "LANG", "C.UTF-8", "--setenv", "TMPDIR", "/tmp",
                "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib64", "/lib64",
                "--ro-bind", str(bin_dir), "/lib",
                "--ro-bind", str(bin_dir / "opencode"), "/bin/opencode",
                "--ro-bind", str(xdg_dir), str(contract["xdg_mount_target"]),
                "--ro-bind", str(inner), "/run/inner.py",
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                "--", sys.executable, "-IBS", "/run/inner.py", json.dumps(contract),
            ],
            capture_output=True, text=True, timeout=60, check=True,
        )
        data = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(
            data["models"],
            ["google--personal/gemini-2.5-pro", "openai--personal/gpt-5.4", "openai--work/gpt-5.4"],
        )
        self.assertEqual(data["run_shell_rc"], 0)
        self.assertNotEqual(data["run_rogue_rc"], 0)
        self.assertEqual(data["rogue_reqs"], 0)
        self.assertFalse(data["plugin_ran"])
        self.assertFalse(data["dot_plugin_ran"])
        self.assertEqual(data["ignored_markers_found"], [])
        self.assertIn("XDG=<unset>", data["shell_out"])
        self.assertIn("GIT=XdgGitUser", data["shell_out"])
        self.assertTrue(data["full_has_all3"])
        self.assertFalse(data["full_has_rogue"])
        self.assertTrue(data["mini_has_all3"])
        self.assertFalse(data["mini_has_rogue"])

    def test_pinned_opencode_accepts_generated_effort_config_dedups_picker_and_sends_max(self):
        bin_env = os.environ.get("OC_TEST_PINNED_OPENCODE_DIR", "")
        if not bin_env:
            self.skipTest("Set OC_TEST_PINNED_OPENCODE_DIR to run the pinned OpenCode v2.3.0 effort check")
        bin_dir = Path(bin_env).resolve()
        if not (bin_dir / "opencode").is_file() or not Path("/usr/bin/bwrap").is_file():
            self.skipTest("Pinned OpenCode binary or /usr/bin/bwrap is unavailable")

        root = Path(tempfile.mkdtemp(prefix="oc-pin-effort-")).resolve()
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        cfg = generate_opencode_config(worker_token="tok-effort-test", models=("gpt-6-luna", "gpt-5.4-mini"))
        cfg_file = root / "cfg.json"
        cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
        inner = root / "inner_effort.py"
        inner.write_text(
            r"""
import fcntl, json, os, pty, re, select, signal, struct, subprocess, termios, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

records = []
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n).decode())
        records.append({"model": body.get("model"), "reasoning": body.get("reasoning")})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        events = [
            {"type": "response.created", "response": {"id": "resp_e", "status": "in_progress"}},
            {"type": "response.output_item.added", "output_index": 0, "item": {"id": "m1", "type": "message", "role": "assistant", "status": "in_progress", "content": []}},
            {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "ok"},
            {"type": "response.output_text.done", "output_index": 0, "content_index": 0, "text": "ok"},
            {"type": "response.completed", "response": {"id": "resp_e", "status": "completed", "output": [{"id": "m1", "type": "message", "role": "assistant", "status": "completed", "content": [{"type": "output_text", "text": "ok"}]}], "usage": {"input_tokens": 5, "output_tokens": 1, "total_tokens": 6}}},
        ]
        for ev in events:
            self.wfile.write(f"event: {ev['type']}\ndata: {json.dumps(ev)}\n\n".encode())
        self.wfile.flush()

srv = HTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
cfg = json.loads(Path("/run/cfg.json").read_text())
cfg["providers"]["local"]["settings"]["baseURL"] = f"http://127.0.0.1:{port}/v1"
cfg["model"] = "local/gpt-6-luna"
cfg_p = Path("/tmp/opencode.json")
cfg_p.write_text(json.dumps(cfg))
work = Path("/tmp/work"); work.mkdir(parents=True, exist_ok=True)
home = Path("/tmp/home"); home.mkdir(parents=True, exist_ok=True)
env = {
    "PATH": "/bin:/usr/bin", "LANG": "C.UTF-8", "TERM": "xterm-256color", "HOME": str(home),
    "OPENCODE_CONFIG": str(cfg_p), "OPENCODE_CONFIG_PROJECT_DISABLE": "true",
    "OPENCODE_DISABLE_MODELS_FETCH": "true", "OPENCODE_DISABLE_FREE_MODELS": "true",
    "OPENCODE_DISABLE_AUTOUPDATE": "true", "OPENCODE_DISABLE_CLAUDE_CODE": "true",
}
try:
    models = subprocess.run(["/bin/opencode", "models", "--standalone"], env=env, cwd=str(work), capture_output=True, text=True, timeout=20)
    subprocess.run(["/bin/opencode", "run", "--standalone", "--model", "local/gpt-6-luna#max", "--format", "json", "hi"], env=env, cwd=str(work), capture_output=True, text=True, timeout=25)
    subprocess.run(["/bin/opencode", "run", "--standalone", "--model", "local/gpt-5.4-mini#max", "--format", "json", "hi"], env=env, cwd=str(work), capture_output=True, text=True, timeout=25)

    def cycle_efforts(model_id, steps):
        cfg2 = dict(cfg, model=model_id)
        cfg_p.write_text(json.dumps(cfg2))
        mfd, sfd = pty.openpty()
        fcntl.ioctl(sfd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))
        p = subprocess.Popen(["/bin/opencode", "--standalone"], stdin=sfd, stdout=sfd, stderr=sfd, env=env, cwd=str(work), start_new_session=True)
        os.close(sfd); os.set_blocking(mfd, False)
        seen = []
        def drain(sec):
            buf = bytearray(); end = time.monotonic() + sec
            while time.monotonic() < end:
                if select.select([mfd], [], [], 0.05)[0]:
                    try: d = os.read(mfd, 65536)
                    except OSError: break
                    if not d: break
                    buf.extend(d)
            return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07", " ", buf.decode("utf-8", "replace"))
        try:
            drain(2.2)
            for _ in range(steps):
                os.write(mfd, b"\x14")
                chunk = drain(0.45)
                found = re.findall(r"\b(none|minimal|low|medium|high|xhigh|max)\b", chunk)
                if found:
                    seen.append(found[-1])
        finally:
            try: os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except OSError: pass
            try: p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(os.getpgid(p.pid), signal.SIGKILL); p.wait(timeout=2)
            os.close(mfd)
        return seen

    luna_cycle = cycle_efforts("local/gpt-6-luna", 7)
    mini_cycle = cycle_efforts("local/gpt-5.4-mini", 6)
    print(json.dumps({
        "models_rc": models.returncode,
        "models": models.stdout.strip().splitlines(),
        "records": records,
        "luna_cycle": luna_cycle,
        "mini_cycle": mini_cycle,
    }))
finally:
    srv.shutdown()
""",
            encoding="utf-8",
        )
        res = subprocess.run(
            [
                "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--cap-drop", "ALL",
                "--new-session", "--die-with-parent", "--clearenv",
                "--setenv", "PATH", "/bin:/usr/bin", "--setenv", "LANG", "C.UTF-8", "--setenv", "TMPDIR", "/tmp",
                "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib64", "/lib64",
                "--ro-bind", str(bin_dir), "/lib",
                "--ro-bind", str(bin_dir / "opencode"), "/bin/opencode",
                "--ro-bind", str(inner), "/run/inner_effort.py",
                "--ro-bind", str(cfg_file), "/run/cfg.json",
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                "--", sys.executable, "-IBS", "/run/inner_effort.py",
            ],
            capture_output=True, text=True, timeout=90, check=True,
        )
        data = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(data["models_rc"], 0)
        self.assertEqual(data["models"], ["local/gpt-5.4-mini", "local/gpt-6-luna"])
        self.assertTrue(
            any(r["model"] == "gpt-6-luna" and (r["reasoning"] or {}).get("effort") == "max" for r in data["records"])
        )
        self.assertFalse(
            any(r["model"] == "gpt-5.4-mini" and (r["reasoning"] or {}).get("effort") == "max" for r in data["records"])
        )
        self.assertIn("max", data["luna_cycle"])
        self.assertNotIn("max", data["mini_cycle"])
        # Verify no adjacent duplicates from declaring both capabilities.reasoning and variants.
        for seq in (data["luna_cycle"], data["mini_cycle"]):
            for a, b in zip(seq, seq[1:]):
                self.assertNotEqual(a, b, f"duplicate effort step in cycle: {seq}")


class OpenAIEffortAndBookingRegressionTests(unittest.TestCase):
    """Regressions for M1 (LOCK_EX busy retry + non-starvation), M2 (delivered booking), M3 (plan effort refusal), M4 (600s/630s)."""

    def _raw_post(self, token: str, payload: dict) -> bytes:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return (
            "POST /v1/responses HTTP/1.1\r\n"
            "Host: 127.0.0.1:8401\r\n"
            f"Authorization: Bearer {token}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body

    def _make_live_broker(self, root: Path, conn, *, hold_on_ambiguity: bool = True,
                          authorization=None, is_selected=None, lease_ttl_s: float = 1200.0, proof_gate=None):
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        sock_path = root / "broker.sock"
        usage_dir = root / "usage"
        usage_dir.mkdir(mode=0o700, exist_ok=True)
        hold_dir = root / "holds"
        hold_dir.mkdir(mode=0o700, exist_ok=True)
        proof = b"p" * relay_mod.PROOF_SIZE
        token = "t" * 43
        status = Mock(return_value="active")
        lease = SimpleNamespace(
            status=status,
            active=lambda: status() == "active",
            fence=contextlib.nullcontext,
            deadline_ns=time.monotonic_ns() + int(lease_ttl_s * 10**9),
        )
        budget = _l1_test_budget()
        hold_kwargs = _l2_test_hold(hold_dir)
        hold_kwargs["hold_on_ambiguity"] = hold_on_ambiguity
        broker = SessionBroker(
            socket_path=sock_path,
            relay_proof=proof,
            worker_token=token,
            lease=lease,
            connection=conn,
            binding=SimpleNamespace(generation=1),
            models=("gpt-6-luna",),
            profile_label="personal",
            usage_dir=usage_dir,
            policy=SessionPolicy(
                authorization=authorization,
                is_selected=is_selected,
                request_budget=budget,
                proof_gate=proof_gate,
                **hold_kwargs,
            ),
        )
        broker.start()
        self.addCleanup(broker.close)
        return broker, sock_path, usage_dir, hold_dir, proof, token, lease, status, budget

    @staticmethod
    def _tls_end(kind, raw):
        """One end of a TLS connection between two ends of ours. It needs no certificate."""
        context = ssl.SSLContext(kind)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("AECDH-AES256-SHA:@SECLEVEL=0")
        return context.wrap_socket(raw, server_side=kind == ssl.PROTOCOL_TLS_SERVER, suppress_ragged_eofs=False)

    def _openai_says(self, raw, parts, before_the_last, after):
        """OpenAI reads the request, answers and closes the connection cleanly."""
        raw.settimeout(8)
        with raw, contextlib.suppress(OSError), self._tls_end(ssl.PROTOCOL_TLS_SERVER, raw) as tls:
            with tls.makefile("rb") as request:
                size = 0
                while (line := request.readline()).strip():
                    if line.lower().startswith(b"content-length:"):
                        size = int(line.split(b":")[1])
                request.read(size)
            tls.sendall(b"".join(parts[:-1]))
            before_the_last()
            tls.sendall(parts[-1])
            after(tls)
            tls.unwrap()

    def _answer_of(self, *events, http_error=None, proof_gate=None, change=lambda broker: None, times=1, goes_on=True,
                   before_the_last=lambda: None, after=lambda tls: tls.sendall(b"0\r\n\r\n")):
        """What OpenCode gets for this answer of OpenAI, and what is booked.

        change: something to change in the broker first. goes_on: whether the next question goes through.
        before_the_last: called before OpenAI sends its last event. after: what OpenAI does then.
        """
        from oc_openai.responses import Cancellation, OpenAITransport

        def on_the_wire(*parts):
            chunks = [b"data: " + json.dumps(part).encode() + b"\n\n" for part in parts]
            return [b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                    *(b"%x\r\n%b\r\n" % (len(chunk), chunk) for chunk in chunks)]

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)
        about = {"id": "resp_2", "status": "in_progress"}
        usage = {"input_tokens": 12, "output_tokens": 4, "total_tokens": 16}
        good = on_the_wire(
            {"type": "response.created", "response": about},
            {"type": "response.completed", "response": {**about, "status": "completed", "output": [], "usage": usage}})
        nothing = (lambda: None, lambda tls: None)
        wires = [(on_the_wire(*events), before_the_last, after)] * times + [([*good, b"0\r\n\r\n"], *nothing)]
        if http_error is not None:
            body = json.dumps({"error": {"code": http_error, "message": "raw text of OpenAI"}}).encode()
            wires[0] = ([b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%b"
                         % (len(body), body)], *nothing)
        openai_says, tls_end = self._openai_says, self._tls_end

        class _Conn:
            """The real transport; only OpenAI at the other end is made up."""

            def require_active(self, _binding):
                return None

            @contextlib.contextmanager
            def active_fence(self, _binding):
                yield

            @contextlib.contextmanager
            def interactive_responses(self, _binding, body, before_send=None, *, write_fence=None, limits, cancelled,
                                      **_kwargs):
                def dispatch(write):
                    with write_fence():
                        before_send()
                        return write()

                here, openai = socket.socketpair()
                peer = threading.Thread(target=openai_says, args=(openai, *wires.pop(0)))
                peer.start()
                here.settimeout(8)
                try:
                    with (tls_end(ssl.PROTOCOL_TLS_CLIENT, here) as tls,
                          patch("oc_openai.responses._connect", lambda *_: contextlib.nullcontext(tls)),
                          OpenAITransport().responses(  # the settings of the product
                              body, "token", Cancellation(time.monotonic() + 8, cancelled), dispatch, limits=limits,
                              strict_terminal=True, allow_missing_media=True, require_tls_close=True) as answer):
                        yield answer
                finally:
                    here.close()
                    peer.join(8)

        broker, sock_path, _usage, holds, proof, token, lease, _status, budget = self._make_live_broker(
            root, _Conn(), hold_on_ambiguity=False, proof_gate=proof_gate)  # no hold, as in the product
        change(broker)
        self.last_broker = broker
        raw = self._raw_post(token, {
            "model": "gpt-6-luna", "stream": True, "store": False, "input": [{"role": "user", "content": "hi"}],
        })
        for _ in range(times):
            first = _send_via_relay(sock_path, lease, proof, raw).decode("utf-8")
            _wait_broker_idle(broker)
        self.last_record = json.loads((_usage / "session_usage.jsonl").read_text().splitlines()[-1])
        noted = sorted(path.name for path in holds.rglob("*") if path.is_file() and ".lock" not in path.name)
        charged = (budget._used, budget._uncertain_charges, budget._usage_used, budget._held_reason, noted)
        second = _send_via_relay(sock_path, lease, proof, raw).decode("utf-8")
        _wait_broker_idle(broker)
        self.assertEqual("response.completed" in second, goes_on, second)
        self.assertNotIn("raw text", first)
        self.assertNotIn("resp_1", first)
        return first, charged

    CREATED = {"type": "response.created", "response": {"id": "resp_1", "status": "in_progress", "output": []}}
    TOO_LONG = {"type": "response.failed", "response": {
        "id": "resp_1", "status": "failed", "output": [], "incomplete_details": None,
        "error": {"code": "context_length_exceeded", "message": "raw text of OpenAI"}}}

    def _failed(self, **changes):
        return {**self.TOO_LONG, "response": {**self.TOO_LONG["response"], **changes}}

    def test_a_conversation_too_long_for_openai_is_said_before_the_stream(self):
        first, charged = self._answer_of(http_error="context_length_exceeded")
        self.assertTrue(first.startswith("HTTP/1.1 400 "), first)
        error = json.loads(first.split("\r\n\r\n", 1)[1])["error"]
        self.assertEqual(error["code"], "context_length_exceeded")
        self.assertIn("too long for this model", error["message"])
        self.assertEqual(charged, self._answer_of(http_error="other")[1])

    def test_a_conversation_too_long_for_openai_is_said_in_the_stream(self):
        first, charged = self._answer_of(self.CREATED, {**self.CREATED, "type": "response.in_progress"}, self.TOO_LONG)
        self.assertTrue(first.startswith("HTTP/1.1 200 OK\r\n"))
        self.assertTrue(first.endswith("0\r\n\r\n"), first)
        event = json.loads(first.split("event: response.failed\ndata: ", 1)[1].split("\n", 1)[0])
        self.assertEqual(event["response"]["error"]["code"], "context_length_exceeded")
        self.assertIn("too long for this model", event["response"]["error"]["message"])
        self.assertTrue(event["response"]["id"].startswith("resp_local_"))
        self.assertEqual(self.last_record["outcome"], "chatgpt_context_too_long")
        self.assertIsNone(self.last_record["input_tokens"])
        self.assertEqual(charged, self._answer_of(self.CREATED, self._failed(error={"code": "server_error"}))[1])

    def test_every_other_failure_in_the_stream_stays_cut_off(self):
        error = self.TOO_LONG["response"]["error"]
        begun = {"id": "msg_1", "type": "message", "role": "assistant", "status": "in_progress", "content": []}
        said = {**begun, "content": [{"type": "output_text", "text": "half an answer"}]}
        with_text = {**self.CREATED["response"], "output": [said]}
        for name, *events in (
            ("another code", self.CREATED, self._failed(error={"code": "server_error"})),
            ("no error", self.CREATED, self._failed(error=None)),
            ("error is a text", self.CREATED, self._failed(error=error["code"])),
            ("another answer", self.CREATED, self._failed(id="resp_9")),
            ("another status", self.CREATED, self._failed(status="completed")),
            ("another event", self.CREATED, {**self.TOO_LONG, "type": "response.incomplete"}),
            ("the event called error", self.CREATED, {"type": "error", **error}),
            ("nothing created", self.TOO_LONG),
            # Signs of a safety stop, anywhere in the event
            ("a sign in the answer", self.CREATED, self._failed(is_blocked=True)),
            ("a sign in the error", self.CREATED, self._failed(error={**error, "flagged": True})),
            ("a sign as type of the error", self.CREATED, self._failed(error={**error, "type": "safety_buffering"})),
            ("an error in the error", self.CREATED, self._failed(error={**error, "error": {"code": "x"}})),
            ("an error beside the answer", self.CREATED, {**self.TOO_LONG, "error": error}),
            ("incomplete details", self.CREATED, self._failed(incomplete_details={"reason": "content_filter"})),
            # Something of an answer is there already
            ("an answer has begun", self.CREATED,
             {"type": "response.output_item.added", "output_index": 0, "item": begun}, self.TOO_LONG),
            ("text when created", {**self.CREATED, "response": with_text}, self.TOO_LONG),
            ("text while in progress", self.CREATED, {"type": "response.in_progress", "response": with_text},
             self.TOO_LONG),
            ("text in the failed answer", self.CREATED, self._failed(output=[said])),
            ("no list of output", self.CREATED, self._failed(output=None)),
            ("a sign deep in the error", self.CREATED, self._failed(error={**error, "more": [{"flagged": True}]})),
            ("too much to check in both together", self.CREATED, self._failed(
                error={**error, "more": [{}] * (MAX_SCAN_NODES // 2)}, more=[{}] * (MAX_SCAN_NODES // 2))),
        ):
            with self.subTest(name):
                first, _charged = self._answer_of(*events)
                self._assert_cut_off(first)

    def _assert_cut_off(self, first):
        self.assertTrue(first.startswith("HTTP/1.1 200 OK\r\n"), first)
        for word in ("response.failed", "context_length_exceeded", "response.completed"):
            self.assertNotIn(word, first)
        self.assertFalse(first.endswith("0\r\n\r\n"))

    def test_too_long_ends_the_connection_at_once_whatever_would_follow(self):
        ended = []

        def wait_for_the_end(tls):
            try:
                ended.append(tls.recv(1))
            except TimeoutError:
                ended.append("still open")
            except OSError:
                ended.append(b"")

        def chunk(event):
            data = b"data: " + json.dumps(event).encode() + b"\n\n"
            return b"%x\r\n%b\r\n" % (len(data), data)
        _first, usual = self._answer_of(self.CREATED, self._failed(error={"code": "server_error"}))
        success = {"type": "response.completed", "response": {
            **self.CREATED["response"], "status": "completed",
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}}
        for name, after in (
            ("nothing", wait_for_the_end),
            ("the same failure", lambda tls: tls.sendall(chunk(self.TOO_LONG))),
            ("a success", lambda tls: tls.sendall(chunk(success) + b"0\r\n\r\n")),
        ):
            with self.subTest(name):
                first, charged = self._answer_of(self.CREATED, self.TOO_LONG, after=after)
                self.assertEqual(first.count("event: response.failed"), 1)
                self.assertNotIn("response.completed", first)
                self.assertEqual(charged, usual)
        self.assertEqual(ended, [b""])

    def test_a_question_cancelled_before_it_never_hears_that_it_is_too_long(self):
        def cancel():
            for cancelled in list(self.last_broker._cancels):
                cancelled.set()
        self._assert_cut_off(self._answer_of(self.CREATED, self.TOO_LONG, before_the_last=cancel)[0])

    def test_too_long_is_booked_like_every_other_failed_answer(self):
        from oc_providers.ordinary_holds import OrdinaryHoldError, OrdinaryHoldLockBusyError

        def booking_fails_once(problem):
            def change(broker):
                store = broker._ordinary_hold_store
                store.settle_pending_send = Mock(side_effect=[problem, *[DEFAULT] * 9], wraps=store.settle_pending_send)
            return change

        def hold_unclear_sends(broker):
            broker._hold_on_ambiguity = True

        def opencode_is_gone(broker):
            send = broker._send_fenced

            def send_or_fail(peer, data):
                if b"response.failed" in data:
                    raise BrokenPipeError
                send(peer, data)
            broker._send_fenced = send_or_fail
        other = self._failed(error={"code": "server_error"})
        for name, hold, options in (
            ("three times", None, {"times": 3}),
            ("OpenCode is gone", None, {"change": opencode_is_gone}),
            ("an unclear send holds the account", "ambiguous_send_hold",
             {"change": hold_unclear_sends, "goes_on": False}),
            ("the booking fails", "hold_store_untrusted",
             {"change": booking_fails_once(OrdinaryHoldError("hold_write_failed", "x")), "goes_on": False}),
            ("the booking has to wait", None,
             {"change": booking_fails_once(OrdinaryHoldLockBusyError("ordinary_hold_lock_busy", "x"))}),
        ):
            with self.subTest(name):
                first, charged = self._answer_of(self.CREATED, self.TOO_LONG, **options)
                self.assertEqual("context_length_exceeded" in first, name != "OpenCode is gone")
                self.assertEqual(charged[:2], (options.get("times", 1),) * 2)
                self.assertEqual(charged[3], hold)
                _first, usual = self._answer_of(self.CREATED, other, **options)
                self.assertEqual((charged[:4], len(charged[4])), (usual[:4], len(usual[4])))

    def test_with_a_proof_gate_the_stream_is_always_cut_off(self):
        gate = Mock(accept_with_snapshot=lambda accept: (accept(), 1))
        gate.validate_and_canonicalize.side_effect = lambda body, **_kwargs: json.loads(body)
        self._assert_cut_off(self._answer_of(self.CREATED, self.TOO_LONG, proof_gate=gate)[0])
        self.assertEqual(gate.record_delivery_complete.call_count, 1)  # only for the second question

    def test_reasoning_effort_plan_refusal_returns_400_redacted_with_zero_hold_and_zero_strike(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)
        calls = []

        class _EffortRefusalConn:
            def require_active(self, _binding):
                return None

            @contextlib.contextmanager
            def active_fence(self, _binding):
                yield

            @contextlib.contextmanager
            def interactive_responses(self, _binding, body, before_send=None, *, write_fence=None, **_kwargs):
                calls.append(body.get("reasoning"))
                fence = write_fence or contextlib.nullcontext
                with fence():
                    if before_send is not None:
                        before_send()
                if (body.get("reasoning") or {}).get("effort") == "max":
                    raise ConnectionError("chatgpt_reasoning_effort_unsupported")
                if (body.get("reasoning") or {}).get("effort") == "xhigh":
                    raise ConnectionError("chatgpt_request_unsupported")

                def events():
                    yield {"type": "response.created", "response": {"id": "resp_ok", "status": "in_progress"}}
                    yield {
                        "type": "response.completed",
                        "response": {
                            "id": "resp_ok", "status": "completed",
                            "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}],
                            "usage": {"input_tokens": 12, "output_tokens": 4, "total_tokens": 16},
                        },
                    }

                yield events()

        broker, sock_path, _usage_dir, hold_dir, proof, token, lease, _status, budget = self._make_live_broker(
            root, _EffortRefusalConn(), hold_on_ambiguity=True,
        )
        # 1) Effort 'max' refused cleanly -> HTTP 400 with allowlisted effort+model, zero hold, zero strike.
        raw_max = self._raw_post(token, {
            "model": "gpt-6-luna", "stream": True, "store": False,
            "input": [{"role": "user", "content": "think hard"}],
            "reasoning": {"effort": "max"},
        })
        resp_max = _send_via_relay(sock_path, lease, proof, raw_max).decode("utf-8")
        _wait_broker_idle(broker)
        self.assertTrue(resp_max.startswith("HTTP/1.1 400 Bad Request\r\n"))
        payload = json.loads(resp_max.split("\r\n\r\n", 1)[1])
        self.assertEqual(payload["error"]["code"], "reasoning_effort_unsupported")
        self.assertIn("'max'", payload["error"]["message"])
        self.assertIn("'gpt-6-luna'", payload["error"]["message"])
        self.assertEqual(budget._uncertain_charges, 0)
        self.assertEqual(budget._consecutive_missing_usage, 0)
        self.assertEqual(budget._usage_used, 0)
        self.assertIsNone(budget._held_reason)

        # 2) Immediately following turn at 'high' succeeds (proves no hold and no backoff).
        raw_high = self._raw_post(token, {
            "model": "gpt-6-luna", "stream": True, "store": False,
            "input": [{"role": "user", "content": "hi"}],
            "reasoning": {"effort": "high"},
        })
        resp_high = _send_via_relay(sock_path, lease, proof, raw_high).decode("utf-8")
        _wait_broker_idle(broker)
        self.assertTrue(resp_high.startswith("HTTP/1.1 200 OK\r\n"))
        self.assertIn("response.completed", resp_high)

        # 3) Contrast: unrelated 400 (chatgpt_request_unsupported) still latches ambiguous_send_hold.
        raw_other = self._raw_post(token, {
            "model": "gpt-6-luna", "stream": True, "store": False,
            "input": [{"role": "user", "content": "other"}],
            "reasoning": {"effort": "xhigh"},
        })
        resp_other = _send_via_relay(sock_path, lease, proof, raw_other).decode("utf-8")
        _wait_broker_idle(broker)
        self.assertTrue(resp_other.startswith("HTTP/1.1 400 Bad Request\r\n"))
        self.assertEqual(budget._uncertain_charges, 1)
        self.assertEqual(len(calls), 3)

    def test_a_conversation_goes_on_with_the_broker_of_a_new_start(self):
        """All but the reasoning of the earlier start goes on to OpenAI, in its order and once per question."""
        sent, history = [], []

        class _Conn:
            """A made-up OpenAI: it thinks and calls a tool, and after the result it thinks and answers."""

            def require_active(self, _binding):
                return None

            @contextlib.contextmanager
            def active_fence(self, _binding):
                yield

            @contextlib.contextmanager
            def interactive_responses(self, _binding, body, before_send=None, *, write_fence=None, **_kwargs):
                sent.append(body["input"])
                number, told = len(sent), body["input"][-1]["type"] == "function_call_output"
                with (write_fence or contextlib.nullcontext)():
                    before_send()
                text = {"type": "output_text", "text": f"answer {number}"}
                output = [
                    {"type": "reasoning", "id": f"rs_{number}", "summary": [], "encrypted_content": f"cipher_{number}"},
                    {"type": "message", "id": f"msg_{number}", "role": "assistant", "content": [text]} if told else
                    {"type": "function_call", "id": f"fc_{number}", "call_id": f"call_{number}", "name": "read",
                     "arguments": f'{{"file":{number}}}'}]
                about = {"id": f"resp_{number}", "status": "in_progress"}
                yield iter([
                    {"type": "response.created", "response": about},
                    *({"type": f"response.output_item.{kind}", "output_index": place, "item": item}
                      for place, item in enumerate(output) for kind in ("added", "done")),
                    {"type": "response.completed", "response": {
                        **about, "status": "completed", "output": output,
                        "usage": {"input_tokens": 9, "output_tokens": 1, "total_tokens": 10}}}])

        def ask(start, item):
            """One question or tool result in OpenCode's form; the answer joins the history as OpenCode keeps it."""
            broker, sock_path, _usage, _holds, proof, token, lease, _status, _budget = start
            history.append(item)
            raw = self._raw_post(token, {
                "model": "gpt-6-luna", "stream": True, "store": False, "input": history,
                "tools": [{"type": "function", "name": "read", "parameters": {}}]})
            answer = _send_via_relay(sock_path, lease, proof, raw).decode("utf-8")
            _wait_broker_idle(broker)
            line = answer.split("event: response.completed\ndata: ", 1)[1].split("\n", 1)[0]
            history.extend(json.loads(line)["response"]["output"])
            return [entry["type"] for entry in history[-2:]]

        records = []
        for name in ("first", "second"):  # each start has a broker and a store of its own
            root = Path(self.enterContext(tempfile.TemporaryDirectory()))
            root.chmod(0o700)
            start = self._make_live_broker(root, _Conn())
            question = {"role": "user", "content": [{"type": "input_text", "text": f"question of the {name} start"}]}
            self.assertEqual(ask(start, question), ["reasoning", "function_call"])
            result = {"type": "function_call_output", "call_id": history[-1]["call_id"], "output": f"file {name}"}
            self.assertEqual(ask(start, result), ["reasoning", "message"])
            records += [json.loads(line) for line in (start[2] / "session_usage.jsonl").read_text().splitlines()]

        self.assertEqual(len(sent), 4)
        self.assertEqual(history[1]["id"], history[7]["id"])  # both starts count from one
        first, second = (
            {"type": "reasoning", "id": f"rs_{number}", "summary": [], "encrypted_content": f"cipher_{number}"}
            for number in (1, 3))
        self.assertEqual([item for item in sent[1] if item["type"] == "reasoning"], [first])
        self.assertEqual([item for item in sent[3] if item["type"] == "reasoning"], [second])
        self.assertEqual([item.get("call_id") or item.get("role") or item["id"] for item in sent[3]],
                         ["user", "call_1", "call_1", "assistant", "user", "rs_3", "call_3", "call_3"])
        self.assertEqual([item["output"] for item in sent[3] if "output" in item], ["file first", "file second"])
        self.assertNotIn("oc_rs_", json.dumps(sent))
        self.assertEqual([record["reasoning_left_out"] for record in records], [0, 0, 2, 2])

    def test_high_effort_turn_timeout_600s_clamped_by_lease_and_relay_630s(self):
        from oc_openai import session_relay

        self.assertEqual(session_relay.STREAM_TIMEOUT, 630)
        self.assertEqual(session_broker.HIGH_EFFORT_TURN_TIMEOUT_SECONDS, 600)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)
        seen_deadlines: list[float] = []

        class _DeadlineConn:
            def require_active(self, _binding):
                return None

            @contextlib.contextmanager
            def active_fence(self, _binding):
                yield

            @contextlib.contextmanager
            def interactive_responses(self, _binding, _body, before_send=None, *, deadline=None, write_fence=None, **_kwargs):
                seen_deadlines.append(deadline - time.monotonic())
                fence = write_fence or contextlib.nullcontext
                with fence():
                    if before_send is not None:
                        before_send()

                def events():
                    yield {"type": "response.created", "response": {"id": "resp_d", "status": "in_progress"}}
                    yield {
                        "type": "response.completed",
                        "response": {
                            "id": "resp_d", "status": "completed", "output": [],
                            "usage": {"input_tokens": 2, "output_tokens": 1, "total_tokens": 3},
                        },
                    }

                yield events()

        broker, sock_path, _usage_dir, _hold_dir, proof, token, lease, _status, _budget = self._make_live_broker(
            root, _DeadlineConn(), hold_on_ambiguity=False, lease_ttl_s=1200.0,
        )
        for effort in ("medium", "max"):
            raw = self._raw_post(token, {
                "model": "gpt-6-luna", "stream": True, "store": False,
                "input": [{"role": "user", "content": "hi"}],
                "reasoning": {"effort": effort},
            })
            resp = _send_via_relay(sock_path, lease, proof, raw)
            _wait_broker_idle(broker)
            self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertGreater(seen_deadlines[0], 280.0)
        self.assertLess(seen_deadlines[0], 310.0)
        self.assertGreater(seen_deadlines[1], 580.0)
        self.assertLess(seen_deadlines[1], 610.0)

        # Short lease clamps the 600 s deadline strictly to lease.deadline_ns.
        lease.deadline_ns = time.monotonic_ns() + int(45.0 * 10**9)
        raw_clamped = self._raw_post(token, {
            "model": "gpt-6-luna", "stream": True, "store": False,
            "input": [{"role": "user", "content": "hi"}],
            "reasoning": {"effort": "max"},
        })
        resp_clamped = _send_via_relay(sock_path, lease, proof, raw_clamped)
        _wait_broker_idle(broker)
        self.assertTrue(resp_clamped.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertLess(seen_deadlines[2], 50.0)

    def test_transient_storage_busy_retries_while_fail_closed_errors_abort_immediately(self):
        from oc_openai.profiles import ProfileError

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)
        busy_counts = {"conn": 0, "prof": 0}

        @contextlib.contextmanager
        def flaky_auth():
            if busy_counts["prof"] < 2:
                busy_counts["prof"] += 1
                raise ProfileError("profile_storage_busy")
            yield

        class _FlakyConn:
            def __init__(self):
                self.retire_now = False

            def require_active(self, _binding):
                if self.retire_now:
                    raise ConnectionError("connection_retired")
                if busy_counts["conn"] == 0:
                    busy_counts["conn"] += 1
                    raise ConnectionError("connection_storage_busy")

            @contextlib.contextmanager
            def active_fence(self, _binding):
                if self.retire_now:
                    raise ConnectionError("connection_retired")
                if busy_counts["conn"] < 3:
                    busy_counts["conn"] += 1
                    raise ConnectionError("connection_storage_busy")
                yield

            @contextlib.contextmanager
            def interactive_responses(self, _binding, _body, before_send=None, *, write_fence=None, **_kwargs):
                fence = write_fence or contextlib.nullcontext
                with fence():
                    if before_send is not None:
                        before_send()

                def events():
                    yield {"type": "response.created", "response": {"id": "resp_b", "status": "in_progress"}}
                    yield {
                        "type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "hi",
                    }
                    yield {
                        "type": "response.completed",
                        "response": {
                            "id": "resp_b", "status": "completed",
                            "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "hi"}]}],
                            "usage": {"input_tokens": 50, "output_tokens": 7, "total_tokens": 57},
                        },
                    }

                yield events()

        conn = _FlakyConn()
        broker, sock_path, usage_dir, _hold_dir, proof, token, lease, _status, _budget = self._make_live_broker(
            root, conn, hold_on_ambiguity=False, authorization=flaky_auth,
        )
        raw = self._raw_post(token, {
            "model": "gpt-6-luna", "stream": True, "store": False,
            "input": [{"role": "user", "content": "hi"}],
        })
        resp = _send_via_relay(sock_path, lease, proof, raw).decode("utf-8")
        _wait_broker_idle(broker)
        self.assertTrue(resp.startswith("HTTP/1.1 200 OK\r\n"))
        self.assertIn("response.completed", resp)
        entries = [json.loads(line) for line in (usage_dir / "session_usage.jsonl").read_text().splitlines()]
        self.assertEqual(entries[-1]["outcome"], "completed")
        self.assertEqual((entries[-1]["input_tokens"], entries[-1]["output_tokens"]), (50, 7))

        # Fail-closed profile_storage_unavailable MUST abort immediately as session_revoked (never retried).
        @contextlib.contextmanager
        def unavailable_auth():
            raise ProfileError("profile_storage_unavailable")
            yield

        broker._authorization = unavailable_auth
        s_a, s_b = socket.socketpair()
        self.addCleanup(s_a.close)
        self.addCleanup(s_b.close)
        with self.assertRaises(StreamAborted) as err:
            broker._send_fenced(s_a, b"hello")
        self.assertEqual(err.exception.code, "session_revoked")
        s_b.setblocking(False)
        with self.assertRaises(BlockingIOError):
            s_b.recv(16)

    def test_delivered_completed_books_usage_on_trailing_close_and_post_delivery_revoke(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)

        class _StaticConn:
            def __init__(self, *, midstream_revoke=False, post_completed_revoke=False):
                self.midstream_revoke = midstream_revoke
                self.post_completed_revoke = post_completed_revoke
                self.retired = False
                self.calls = 0

            def require_active(self, _binding):
                if self.retired:
                    raise ConnectionError("connection_retired")

            @contextlib.contextmanager
            def active_fence(self, _binding):
                if self.retired:
                    raise ConnectionError("connection_retired")
                self.calls += 1
                yield

            @contextlib.contextmanager
            def interactive_responses(self, _binding, _body, before_send=None, *, write_fence=None, **_kwargs):
                fence = write_fence or contextlib.nullcontext
                with fence():
                    if before_send is not None:
                        before_send()

                def events():
                    yield {"type": "response.created", "response": {"id": "resp_u", "status": "in_progress"}}
                    if self.midstream_revoke:
                        self.retired = True
                    yield {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "hello"}
                    yield {
                        "type": "response.completed",
                        "response": {
                            "id": "resp_u", "status": "completed",
                            "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "hello"}]}],
                            "usage": {"input_tokens": 5461, "output_tokens": 5, "total_tokens": 5466},
                        },
                    }

                yield events()

        # 1) Revoke AFTER response.completed frame is delivered (on trailing b"0\r\n\r\n") -> completed + usage booked.
        conn1 = _StaticConn()
        broker1, sock1, usage1, _h1, proof1, tok1, lease1, _st1, _b1 = self._make_live_broker(
            root / "c1", conn1, hold_on_ambiguity=False,
        )
        orig_send = broker1._send_fenced

        def revoke_on_eof(peer, payload):
            if payload == b"0\r\n\r\n":
                conn1.retired = True
            return orig_send(peer, payload)

        broker1._send_fenced = revoke_on_eof
        raw1 = self._raw_post(tok1, {
            "model": "gpt-6-luna", "stream": True, "store": False,
            "input": [{"role": "user", "content": "hi"}],
        })
        resp1 = _send_via_relay(sock1, lease1, proof1, raw1).decode("utf-8")
        _wait_broker_idle(broker1)
        self.assertIn("response.completed", resp1)
        self.assertFalse(resp1.endswith("0\r\n\r\n"))  # zero post-revocation bytes emitted
        entries1 = [json.loads(line) for line in (usage1 / "session_usage.jsonl").read_text().splitlines()]
        self.assertEqual(entries1[-1]["outcome"], "completed")
        self.assertEqual((entries1[-1]["input_tokens"], entries1[-1]["output_tokens"]), (5461, 5))

        # 2) Peer closes right after response.completed before b"0\r\n\r\n" -> completed + usage booked.
        conn2 = _StaticConn()
        broker2, sock2, usage2, _h2, proof2, tok2, lease2, _st2, _b2 = self._make_live_broker(
            root / "c2", conn2, hold_on_ambiguity=False,
        )
        orig_send2 = broker2._send_fenced

        def close_on_eof(peer, payload):
            if payload == b"0\r\n\r\n":
                raise BrokenPipeError("peer closed after response.completed")
            return orig_send2(peer, payload)

        broker2._send_fenced = close_on_eof
        raw2 = self._raw_post(tok2, {
            "model": "gpt-6-luna", "stream": True, "store": False,
            "input": [{"role": "user", "content": "hi"}],
        })
        _send_via_relay(sock2, lease2, proof2, raw2)
        _wait_broker_idle(broker2)
        entries2 = [json.loads(line) for line in (usage2 / "session_usage.jsonl").read_text().splitlines()]
        self.assertEqual(entries2[-1]["outcome"], "completed")
        self.assertEqual((entries2[-1]["input_tokens"], entries2[-1]["output_tokens"]), (5461, 5))

        # 3) Real revocation BEFORE response.completed delivery still aborts as session_revoked with zero bytes after.
        conn3 = _StaticConn(midstream_revoke=True)
        broker3, sock3, usage3, _h3, proof3, tok3, lease3, _st3, _b3 = self._make_live_broker(
            root / "c3", conn3, hold_on_ambiguity=False,
        )
        raw3 = self._raw_post(tok3, {
            "model": "gpt-6-luna", "stream": True, "store": False,
            "input": [{"role": "user", "content": "hi"}],
        })
        resp3 = _send_via_relay(sock3, lease3, proof3, raw3).decode("utf-8")
        _wait_broker_idle(broker3)
        self.assertNotIn("response.completed", resp3)
        entries3 = [json.loads(line) for line in (usage3 / "session_usage.jsonl").read_text().splitlines()]
        self.assertEqual(entries3[-1]["outcome"], "session_revoked")

    def test_multithread_and_multiprocess_readers_do_not_starve_disconnect_and_zero_bytes_after_retire(self):
        import pwd
        from oc_openai.connection import Binding
        from oc_openai.connection_state import Store

        home = Path(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory(dir=home)))
        scratch.chmod(0o700)
        state_dir = scratch / "conn"
        store = Store(state_dir)
        binding = Binding(generation="gen-1", profile="prof-1")
        with store.locked(create=True) as d:
            store.write(d, {
                "version": 1, "generation": "gen-1", "profile": "prof-1", "host_id": "urn:uuid:1",
                "client": "oaiapp_test", "subject": "sub-1",
                "tokens": {"access": "tok", "refresh": "ref", "expiry": int(time.time()) + 3600},
            })
        conn = Connection(state_dir)
        stop_readers = threading.Event()
        retired_at = [0.0]
        post_retire_bytes = [0]
        reader_started = threading.Event()
        reader_lock = threading.Lock()
        lease = SimpleNamespace(
            status=lambda: "active", active=lambda: True, fence=contextlib.nullcontext,
            deadline_ns=time.monotonic_ns() + 60 * 10**9,
        )
        broker = SessionBroker(
            socket_path=scratch / "unused.sock", relay_proof=b"p" * relay_mod.PROOF_SIZE,
            worker_token="t" * 43, lease=lease, connection=conn, binding=binding,
            models=("gpt-6-luna",), profile_label="personal",
        )

        # Spawn a real child process continuously acquiring LOCK_EX via Store.locked() (simulating multi-process contention).
        child_code = (
            "import sys, time\n"
            "from pathlib import Path\n"
            "from oc_openai.connection_state import Store\n"
            "s = Store(Path(sys.argv[1]))\n"
            "end = time.monotonic() + 3.0\n"
            "while time.monotonic() < end:\n"
            "    try:\n"
            "        with s.locked() as d:\n"
            "            rec = s.read(d)\n"
            "            if rec.get('worker_retiring'):\n"
            "                break\n"
            "    except Exception:\n"
            "        pass\n"
            "    time.sleep(0.002)\n"
        )
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", child_code, str(state_dir)],
            cwd=str(SOURCE),
        )
        self.addCleanup(lambda: (child.terminate(), child.wait(timeout=5)) if child.poll() is None else None)

        def reader_thread():
            s_send, s_recv = socket.socketpair()
            s_recv.setblocking(False)
            try:
                while not stop_readers.is_set():
                    reader_started.set()
                    try:
                        broker._send_fenced(s_send, b"x")
                    except StreamAborted:
                        break
                    except OSError:
                        break
                    try:
                        data = s_recv.recv(64)
                    except BlockingIOError:
                        data = b""
                    if data and retired_at[0] > 0.0:
                        with reader_lock:
                            # Only count bytes written strictly after disconnect committed.
                            if time.monotonic() > retired_at[0] + 0.02:
                                post_retire_bytes[0] += len(data)
            finally:
                s_send.close()
                s_recv.close()

        threads = [threading.Thread(target=reader_thread, daemon=True) for _ in range(4)]
        for t in threads:
            t.start()
        self.assertTrue(reader_started.wait(2.0))
        time.sleep(0.05)

        # Writer (disconnect / retire) MUST succeed within a strict bound under multi-thread + multi-process load.
        t0 = time.monotonic()
        with store.locked() as d:
            rec = store.read(d)
            rec["worker_retiring"] = True
            rec.pop("tokens", None)
            store.write(d, rec)
            retired_at[0] = time.monotonic()
        elapsed = retired_at[0] - t0
        self.assertLess(elapsed, 1.5, f"disconnect writer starved/delayed: {elapsed:.3f}s")

        for t in threads:
            t.join(timeout=3.0)
            self.assertFalse(t.is_alive(), "reader thread did not abort after retirement")
        stop_readers.set()
        child.wait(timeout=5.0)
        self.assertEqual(post_retire_bytes[0], 0)

    def test_selected_fence_maps_profile_storage_busy_to_route_unavailable_and_cli_reason(self):
        from oc_openai import canary as canary_mod
        from oc_openai import cli as openai_cli
        from oc_openai.cli import Reason, RouteUnavailable
        from oc_openai.profile_backend import ProfileBackend
        from oc_openai.profiles import Profile, ProfileError, RegistryView

        self.assertEqual(openai_cli._PROFILE_REASONS.get("profile_storage_busy"), Reason.PROFILE_BUSY)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)
        backend = ProfileBackend(root, reviewed=True)
        prof = Profile("personal", root / "registrations" / "p1", "host-1", "epoch-1", "client-1", False, True)

        @contextlib.contextmanager
        def _busy_cm(*_args, **_kwargs):
            raise ProfileError("profile_storage_busy")
            yield

        # 1. selected_fence, active_connection, profile_connection, and _acquire_session_lease map
        #    profile_storage_busy -> RouteUnavailable(Reason.PROFILE_BUSY) rather than CONNECTION_CHANGED or unhandled ProfileError.
        with patch.object(backend.profiles, "selected_fence", _busy_cm):
            with self.assertRaises(RouteUnavailable) as err:
                with backend.selected_fence("personal", "epoch-1"):
                    pass
        self.assertEqual(err.exception.reason, Reason.PROFILE_BUSY)

        with patch.object(backend.profiles, "selected", side_effect=ProfileError("profile_storage_busy")):
            with self.assertRaises(RouteUnavailable) as err:
                backend.active_connection()
        self.assertEqual(err.exception.reason, Reason.PROFILE_BUSY)

        with patch.object(backend.profiles, "snapshot", return_value=RegistryView((prof,), prof)), \
                patch.object(backend.profiles, "profile_fence", _busy_cm):
            with self.assertRaises(RouteUnavailable) as err:
                backend.profile_connection("personal")
        self.assertEqual(err.exception.reason, Reason.PROFILE_BUSY)

        with patch.object(backend.profiles, "with_profile", side_effect=ProfileError("profile_storage_busy")):
            with self.assertRaises(RouteUnavailable) as err:
                with backend.profile_session_lease(
                    "personal", "epoch-1", object(), object(), directory=prof.directory, client_id="client-1",
                ):
                    pass
        self.assertEqual(err.exception.reason, Reason.PROFILE_BUSY)

        # 2. CanaryBroker._dispatch_single_turn handles selected_fence() profile_storage_busy via RouteUnavailable
        #    and records broker.diagnostic cleanly without escaping unhandled ProfileError.
        c_client, c_server = socket.socketpair()
        self.addCleanup(c_client.close)
        self.addCleanup(c_server.close)
        ledger = SimpleNamespace(
            reserve=lambda *_a, **_k: None,
            settle=lambda *_a, **_k: "ok_settled",
        )
        fake_conn = SimpleNamespace(
            fenced_write=lambda _binding, fence, action: _run_with_cm(fence, action),
        )

        def _run_with_cm(fence_factory, action):
            with fence_factory():
                return action()

        @contextlib.contextmanager
        def _upstream_ok(_canonical, *, before_write, deadline, cancelled):
            before_write()
            yield iter([
                {"type": "response.created", "response": {"id": "resp_c1", "model": "gpt-6.2-sol", "status": "in_progress"}},
                {"type": "response.completed", "response": {
                    "id": "resp_c1", "model": "gpt-6.2-sol", "status": "completed",
                    "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}],
                    "usage": {"input_tokens": 5, "output_tokens": 1, "total_tokens": 6},
                }},
            ])

        with patch.object(backend.profiles, "selected_fence", _busy_cm):
            cfg = canary_mod.CanaryBrokerConfig(
                proof=b"p" * canary_mod.PROOF_SIZE,
                worker_token="t" * 43,
                bound_model="gpt-6.2-sol",
                ledger=ledger,
                run_id="run-busy-1",
                binding_hash="b" * 64,
                history_digest="h" * 64,
                upstream_stream=_upstream_ok,
                fenced_client_write=lambda action: backend.canary_fenced_write("personal", "epoch-1", fake_conn, object(), action),
                check_alive=lambda: None,
            )
            cbroker = canary_mod.CanaryBroker(root / "canary.sock", cfg)
            cbroker._dispatch_single_turn(c_server, {"model": "gpt-6.2-sol"}, time.monotonic() + 5.0)
        self.assertEqual(cbroker.diagnostic, "code=profile_busy")
        self.assertEqual(cbroker.delivered_bytes, 0)

        # 3. Shared SessionBroker._binding_or_profile_is_retired() handles short busy, >=5s busy, and immediate disconnect.
        lease = SimpleNamespace(
            status=lambda: "active", active=lambda: True, fence=contextlib.nullcontext,
            deadline_ns=time.monotonic_ns() + 60 * 10**9,
        )
        conn = SimpleNamespace(require_active=Mock(side_effect=ConnectionError("connection_storage_busy")))
        broker = SessionBroker(
            socket_path=root / "unused.sock", relay_proof=b"p" * relay_mod.PROOF_SIZE,
            worker_token="t" * 43, lease=lease, connection=conn, binding=object(),
            models=("gpt-6-luna",), profile_label="personal",
        )
        self.assertFalse(broker._binding_or_profile_is_retired(now=100.0))
        self.assertFalse(broker._binding_or_profile_is_retired(now=104.9))
        self.assertTrue(broker._binding_or_profile_is_retired(now=105.0))
        conn.require_active.side_effect = None
        self.assertFalse(broker._binding_or_profile_is_retired(now=106.0))
        conn.require_active.side_effect = ConnectionError("connection_retired")
        self.assertTrue(broker._binding_or_profile_is_retired(now=106.1))

    def test_openai_watcher_thread_unexpected_exception_fails_closed_and_revokes_connection(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o700)
        revoked_cb = threading.Event()
        lease = SimpleNamespace(
            status=lambda: "active", active=lambda: True, fence=contextlib.nullcontext,
            deadline_ns=time.monotonic_ns() + 60 * 10**9,
        )
        conn = SimpleNamespace(require_active=Mock(side_effect=RuntimeError("unexpected watcher boom")))
        broker = SessionBroker(
            socket_path=root / "watch-boom.sock", relay_proof=b"p" * relay_mod.PROOF_SIZE,
            worker_token="t" * 43, lease=lease, connection=conn, binding=object(),
            models=("gpt-6-luna",), profile_label="personal",
            policy=SessionPolicy(on_revoke=revoked_cb.set),
        )
        self.addCleanup(broker.close)
        broker.start()
        self.assertTrue(revoked_cb.wait(timeout=3.0), "watcher exception failed to invoke on_revoke")
        self.assertTrue(broker._revoked.is_set(), "watcher exception failed to revoke SessionBroker")


if __name__ == "__main__":
    unittest.main()
