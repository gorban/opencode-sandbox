"""Offline supervisor tests using simulated accepts and local socketpairs."""

from collections import Counter
from contextlib import ExitStack
import os
import signal
import socket
from types import MappingProxyType
import time
import unittest
from unittest.mock import Mock, patch

import peer_origin_server as server
from peer_origin_proxy import validate_origins


_ENDPOINT = ("127.0.0.1", 18443)
_PEER = ("127.0.0.1", 59123)
_ORIGINS = validate_origins({"registry.example": ["1.1.1.1"]})


class Clock:
    def __init__(self):
        self.now = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _client():
    client = Mock()
    client.__enter__ = Mock(return_value=client)
    client.__exit__ = Mock(return_value=False)
    client.family = socket.AF_INET
    client.getsockname.return_value = _ENDPOINT
    client.getpeername.return_value = _PEER
    return client


class OriginServerTests(unittest.TestCase):
    def setUp(self):
        self.operations = ExitStack()
        self.addCleanup(self.operations.close)
        self.listener = Mock()
        self.listener.__enter__ = Mock(return_value=self.listener)
        self.listener.__exit__ = Mock(return_value=False)
        self.listener.getsockname.return_value = _ENDPOINT
        self.socket_factory = self.patch("socket.socket", return_value=self.listener)
        self.fork = self.patch("os.fork")
        self.kill = self.patch("os.kill")
        self.waitpid = self.patch("os.waitpid", side_effect=lambda pid, _: (pid, 0))
        self.signal = self.patch("signal.signal", return_value=signal.SIG_DFL)
        self.patch("_check_supervisor")
        clock = Clock()
        self.patch("time.monotonic", side_effect=clock.monotonic)
        self.sleep = self.patch("time.sleep", side_effect=clock.sleep)

    def patch(self, target, **kwargs):
        return self.operations.enter_context(patch(f"peer_origin_server.{target}", **kwargs))

    def serve(self, **options):
        return server.serve_loopback(*_ENDPOINT, _ORIGINS, **options)

    def test_requires_exact_numeric_ipv4_and_fixed_nonzero_port(self):
        for address, port in (("0.0.0.0", 18443), ("localhost", 18443),
                              ("127.0.0.2", 18443), ("::1", 18443),
                              ("127.0.0.1", 0), ("127.0.0.1", True)):
            with self.subTest(address=address, port=port), self.assertRaises(server.OriginServerError):
                server.serve_loopback(address, port, _ORIGINS)
        self.socket_factory.assert_not_called()

    def test_bind_failure_closes_listener_and_uses_no_fallback(self):
        self.listener.bind.side_effect = OSError("synthetic occupied address")
        with self.assertRaisesRegex(OSError, "occupied"):
            self.serve()
        self.socket_factory.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind.assert_called_once_with(_ENDPOINT)
        self.listener.listen.assert_not_called()
        self.listener.__exit__.assert_called_once()
        self.assertEqual(self.signal.call_count, 4)

    def test_origin_handoff_requires_the_validator_owned_mapping(self):
        unchecked = {"registry.example": ["1.1.1.1"]}
        for mapping in (unchecked, MappingProxyType(unchecked)):
            with self.subTest(shape=type(mapping)), self.assertRaisesRegex(
                    server.OriginServerError, "validated origins"):
                server.serve_loopback(*_ENDPOINT, mapping)
        self.socket_factory.assert_not_called()

    def test_unexpected_bound_endpoint_cannot_listen(self):
        self.listener.getsockname.return_value = ("0.0.0.0", _ENDPOINT[1])
        with self.assertRaisesRegex(server.OriginServerError, "did not match"):
            self.serve()
        self.listener.listen.assert_not_called()

    def test_ready_runs_after_exact_listen_and_before_first_accept(self):
        client = _client()
        self.listener.accept.return_value = (client, _PEER)
        self.fork.return_value = 100

        def on_ready():
            self.listener.bind.assert_called_once_with(_ENDPOINT)
            self.listener.listen.assert_called_once_with(1)
            self.listener.accept.assert_not_called()

        hook = Mock(side_effect=on_ready)
        self.assertEqual(self.serve(max_workers=1, max_accepted=1, on_ready=hook),
                         server.ServeOutcome(1, authorized_clean=1))
        hook.assert_called_once_with()

    def test_readiness_failure_stops_accepting_and_closes_listener(self):
        def on_ready():
            raise RuntimeError("synthetic private pipe failure")

        with self.assertRaisesRegex(RuntimeError, "pipe failure"):
            self.serve(on_ready=on_ready)
        self.listener.accept.assert_not_called()
        self.listener.__exit__.assert_called_once()
        self.fork.assert_not_called()

    def test_stop_observed_during_ready_clock_sample_prevents_readiness(self):
        readiness = Mock()
        self.listener.accept.side_effect = TimeoutError

        def monotonic():
            if self.listener.listen.called:
                self._request_stop(signal.SIGTERM)
            return 0

        self.patch("time.monotonic", side_effect=monotonic)
        self.assertEqual(self.serve(on_ready=readiness), server.ServeOutcome(0))
        readiness.assert_not_called()
        self.listener.accept.assert_not_called()
        self.listener.__exit__.assert_called_once()

    def _request_stop(self, signum):
        installed = next(call.args[1] for call in self.signal.call_args_list
                         if call.args[0] == signum)
        installed(signum, None)

    def test_installed_sigint_stops_admission_and_interrupts_after_reap(self):
        worker_exited = False
        self.fork.return_value = 100

        def accept():
            if self.listener.accept.call_count == 1:
                return _client(), _PEER
            self._request_stop(signal.SIGINT)
            raise TimeoutError

        def kill(_pid, signum):
            nonlocal worker_exited
            self.listener.__exit__.assert_called_once()
            self.assertEqual(signum, signal.SIGTERM)
            worker_exited = True

        self.listener.accept.side_effect = accept
        self.waitpid.side_effect = (
            lambda pid, _: (pid, signal.SIGTERM) if worker_exited else (0, 0)
        )
        self.kill.side_effect = kill
        with self.assertRaises(KeyboardInterrupt):
            self.serve(max_workers=2)
        self.kill.assert_called_once_with(100, signal.SIGTERM)
        self.assertTrue(worker_exited)
        self.assertEqual(self.signal.call_count, 4)

    def test_listener_teardown_cannot_replace_installed_sigint(self):
        def accept():
            self._request_stop(signal.SIGINT)
            raise TimeoutError

        self.listener.accept.side_effect = accept
        self.listener.__exit__.side_effect = OSError("synthetic teardown failure")
        stop_workers = self.patch("_stop_workers")
        with self.assertRaises(KeyboardInterrupt):
            self.serve()
        self.listener.__exit__.assert_called_once()
        stop_workers.assert_called_once()
        self.assertEqual(self.signal.call_count, 4)

    def test_off_boundary_sockets_count_but_never_start_workers(self):
        bad_local, bad_peer, wrong_identity = _client(), _client(), _client()
        bad_local.getsockname.return_value = ("0.0.0.0", _ENDPOINT[1])
        wrong_identity.getpeername.return_value = (_PEER[0], _PEER[1] + 1)
        self.listener.accept.side_effect = (
            (bad_local, _PEER), (bad_peer, ("203.0.113.1", 59123)), (wrong_identity, _PEER),
        )
        self.assertEqual(self.serve(max_accepted=3), server.ServeOutcome(3, endpoint_rejected=3))
        self.fork.assert_not_called()
        for rejected in (bad_local, bad_peer, wrong_identity):
            rejected.__exit__.assert_called_once()

    def test_capacity_waits_before_accepting_and_final_worker_drains(self):
        first, last = _client(), _client()
        self.listener.accept.side_effect = ((first, _PEER), (last, _PEER))
        self.fork.side_effect = (100, 101)

        def wait_child(pid, _options):
            if pid == 100 and not self.sleep.called:
                return (0, 0)
            if pid == 101:
                self.listener.__exit__.assert_called_once()
            return (pid, 0)

        self.waitpid.side_effect = wait_child
        self.assertEqual(self.serve(max_workers=1, max_accepted=2),
                         server.ServeOutcome(2, authorized_clean=2))
        self.listener.listen.assert_called_once_with(1)
        self.assertEqual(self.listener.accept.call_count, 2)
        self.sleep.assert_called_once()
        self.kill.assert_not_called()
        first.__exit__.assert_called_once()
        last.__exit__.assert_called_once()

    def test_signal_after_accept_closes_socket_without_starting_worker(self):
        accepted = _client()

        def accept():
            request_stop = self.signal.call_args_list[0].args[1]
            request_stop(signal.SIGTERM, None)
            return accepted, _PEER

        self.listener.accept.side_effect = accept
        self.assertEqual(self.serve(), server.ServeOutcome(1, parent_stopped=1))
        self.listener.accept.assert_called_once()
        accepted.__exit__.assert_called_once()
        self.listener.__exit__.assert_called_once()
        self.fork.assert_not_called()

    def test_fork_failure_closes_the_accepted_socket_and_listener(self):
        accepted = _client()
        self.listener.accept.return_value = (accepted, _PEER)
        self.fork.side_effect = OSError("synthetic worker start failure")
        with self.assertRaisesRegex(OSError, "worker start failure"):
            self.serve()
        accepted.__exit__.assert_called_once()
        self.listener.__exit__.assert_called_once()
        self.kill.assert_not_called()

    def test_deadline_closes_admission_then_terminates_and_reaps(self):
        worker_exited = {}
        client = _client()
        self.fork.return_value = 100
        self.listener.accept.return_value = (client, _PEER)
        self.waitpid.side_effect = (
            lambda pid, _: (pid, worker_exited[pid]) if pid in worker_exited else (0, 0)
        )

        def send_signal(pid, signum):
            self.listener.__exit__.assert_called_once()
            client.__exit__.assert_called_once()
            if signum == signal.SIGKILL:
                worker_exited[pid] = signum

        self.kill.side_effect = send_signal
        self.assertEqual(self.serve(max_workers=1, total_seconds=0.1),
                         server.ServeOutcome(1, parent_stopped=1))
        self.listener.accept.assert_called_once()
        self.assertEqual([event.args for event in self.kill.call_args_list],
                         [(100, signal.SIGTERM), (100, signal.SIGKILL)])
        self.assertEqual(worker_exited, {100: signal.SIGKILL})

    def test_unreaped_child_is_reported_after_bounded_escalation(self):
        self.fork.return_value = 100
        self.listener.accept.return_value = (_client(), _PEER)
        self.waitpid.side_effect = lambda *_: (0, 0)
        with self.assertRaisesRegex(server.OriginServerError, "worker shutdown"):
            self.serve(max_workers=1, total_seconds=0.1)
        self.assertEqual([event.args for event in self.kill.call_args_list],
                         [(100, signal.SIGTERM), (100, signal.SIGKILL)])
        self.assertLessEqual(sum(event.args[0] for event in self.sleep.call_args_list), 0.61)

    def test_child_that_is_no_longer_waitable_is_never_signalled(self):
        self.fork.return_value = 100
        self.listener.accept.return_value = (_client(), _PEER)
        self.waitpid.side_effect = ChildProcessError
        with self.assertRaisesRegex(server.OriginServerError, "Unaccounted"):
            self.serve(max_workers=1)
        self.kill.assert_not_called()

    def test_stopped_during_fork_does_not_receive_release_authority(self):
        self.listener.accept.return_value = (_client(), _PEER)
        self.waitpid.side_effect = lambda pid, _: (pid, 12 << 8)
        write_release = self.patch("os.write")
        pending = self.patch("signal.sigpending", return_value=set())
        masks = self.patch("signal.pthread_sigmask", return_value=set())

        def fork():
            masks.assert_called_once_with(signal.SIG_BLOCK, (signal.SIGTERM, signal.SIGINT))
            pending.return_value = {signal.SIGTERM}
            return 100

        self.fork.side_effect = fork
        outcome = self.serve(max_accepted=1)
        self.assertEqual(outcome, server.ServeOutcome(1, parent_stopped=1))
        self.assertEqual([event.args for event in masks.call_args_list],
                         [(signal.SIG_BLOCK, (signal.SIGTERM, signal.SIGINT)),
                          (signal.SIG_SETMASK, set())])
        write_release.assert_not_called()
        self.waitpid.assert_called_once_with(100, os.WNOHANG)

    def test_stopped_during_final_clock_sample_keeps_worker_held(self):
        self.listener.accept.return_value = (_client(), _PEER)
        self.fork.return_value = 100
        self.waitpid.side_effect = lambda pid, _: (pid, 12 << 8)
        write_release = self.patch(
            "os.write", side_effect=AssertionError("Release written after observed stop")
        )

        def monotonic():
            if self.fork.called:
                request_stop = self.signal.call_args_list[0].args[1]
                request_stop(signal.SIGTERM, None)
            return 0

        self.patch("time.monotonic", side_effect=monotonic)
        outcome = self.serve(max_accepted=1)
        self.assertEqual(outcome, server.ServeOutcome(1, parent_stopped=1))
        write_release.assert_not_called()

    def test_closed_counts_distinguish_registered_worker_results(self):
        self.listener.accept.side_effect = [(_client(), _PEER) for _ in range(3)]
        self.fork.side_effect = (100, 101, 102)
        statuses = {100: 0, 101: 10 << 8, 102: 11 << 8}
        self.waitpid.side_effect = lambda pid, _: (pid, statuses[pid])
        self.assertEqual(self.serve(max_accepted=3),
                         server.ServeOutcome(3, authorized_clean=1, policy_denied=1,
                                             operational_failure=1))

    def test_unknown_exit_or_unsent_signal_returns_no_receipt(self):
        self.listener.accept.return_value = (_client(), _PEER)
        self.fork.return_value = 100
        for status in (125 << 8, 12 << 8, signal.SIGTERM):
            with self.subTest(status=status):
                self.waitpid.side_effect = lambda pid, _, *, status=status: (pid, status)
                with self.assertRaisesRegex(server.OriginServerError, "Unaccounted"):
                    self.serve(max_accepted=1)


class WorkerTests(unittest.TestCase):
    def test_connection_worker_closes_inherited_fds_and_reaps_after_interrupt(self):
        server._check_supervisor()
        client_peer, client = socket.socketpair()
        listener_peer, listener = socket.socketpair()
        spare_peer, spare = socket.socketpair()
        with client_peer, client, listener_peer, listener, spare_peer, spare:
            workers = {}
            outcomes = Counter()
            try:
                server._start_held_worker(listener, client, _ORIGINS, workers,
                                          lambda: False, time.monotonic() + 2)
                [pid] = workers
                client.close()
                listener.close()
                spare.close()
                for peer in (listener_peer, spare_peer):
                    peer.settimeout(2)
                    self.assertEqual(peer.recv(1), b"")
                finished, _status = os.waitpid(pid, os.WNOHANG)
                if finished:
                    del workers[pid]
                    self.fail("Expected the worker to wait on the open client socket")
            finally:
                server._stop_workers(workers, outcomes)
            self.assertFalse(workers)
            self.assertEqual(outcomes, Counter(parent_stopped=1))
            client_peer.settimeout(2)
            self.assertEqual(client_peer.recv(1), b"")

    def test_real_held_denied_and_failed_workers_report_distinct_outcomes(self):
        server._check_supervisor()
        for expected in ("parent_stopped", "policy_denied", "operational_failure"):
            with self.subTest(outcome=expected):
                client_peer, client = socket.socketpair()
                listener_peer, listener = socket.socketpair()
                with client_peer, client, listener_peer, listener:
                    if expected == "operational_failure":
                        client_peer.shutdown(socket.SHUT_WR)
                    else:
                        client_peer.sendall(
                            b"CONNECT denied.example:443 HTTP/1.1\r\n"
                            b"Host: denied.example:443\r\n\r\n"
                        )
                    workers = {}
                    outcomes = Counter()
                    try:
                        server._start_held_worker(
                            listener, client, _ORIGINS, workers,
                            lambda *, expected=expected: expected == "parent_stopped",
                            time.monotonic() + 2,
                        )
                        client.close()
                        self.assertFalse(server._reap_until(workers, outcomes, time.monotonic() + 2))
                        self.assertFalse(workers)
                        self.assertEqual(outcomes, Counter({expected: 1}))
                    finally:
                        server._stop_workers(workers, outcomes)


if __name__ == "__main__":
    unittest.main()
