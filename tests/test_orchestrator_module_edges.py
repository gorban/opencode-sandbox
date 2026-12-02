"""Edge cases of the orchestrator proof modules that the scenario suite does not reach."""

from array import array
import io
import json
import os
import runpy
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from oc_orchestrator import capture as capture_mod
from oc_orchestrator import claude_fixture, claude_protocol, owner, protocol, relay
from oc_orchestrator.protocol import Refused


def _pair():
    left, right = socket.socketpair()
    return left, right


class ProtocolEdgeTests(unittest.TestCase):
    def refused(self, call, *args, **kwargs):
        with self.assertRaises(Refused):
            call(*args, **kwargs)

    def test_parsing_refuses_duplicates_expired_deadlines_and_closed_peers(self):
        self.refused(protocol.unique, [("a", 1), ("a", 2)])
        left, right = _pair()
        with left, right:
            self.refused(protocol.recv, left, 1, time.monotonic() - 1)
            right.close()
            self.refused(protocol.recv, left, 1, time.monotonic() + 5)

    def request(self, raw, port=8401):
        left, right = _pair()
        with left, right:
            right.sendall(raw)
            right.shutdown(socket.SHUT_WR)
            return protocol.request_body(left, time.monotonic() + 5, port)

    def test_request_heads_must_be_bounded_exact_and_known(self):
        good = (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
                b"Authorization: Bearer offline-fixture\r\nContent-Type: application/json\r\n"
                b"Content-Length: 2\r\n\r\n{}")
        self.assertEqual(self.request(good), b"{}")
        for raw in (b"x" * protocol.HEADER_LIMIT,
                    good.replace(b"POST /v1/chat", b"GET /v1/chat"),
                    good.replace(b"Host:", b"X-Unknown: 1\r\nHost:"),
                    good.replace(b"Content-Length: 2", b"Content-Length: 0")):
            with self.subTest(raw=raw[:40]):
                self.refused(self.request, raw)

    def test_text_requests_need_an_object_and_one_dated_system_message(self):
        self.refused(protocol.accept_text, b"[]")
        system = {"role": "system", "content": "no date"}
        for first in ([], system):
            body = {**protocol.OPTIONS, "messages": [first, {"role": "user", "content": protocol.PROMPT}]}
            with self.subTest(first=first):
                self.refused(protocol.accept_text, json.dumps(body).encode())

    def test_only_one_loopback_tcp_client_is_accepted(self):
        control, peer = _pair()
        extra_a, extra_b = _pair()
        with control, peer, extra_a, extra_b:
            rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [extra_a.fileno(), extra_b.fileno()]))
            peer.sendmsg([b"F"], [rights])
            self.refused(protocol.receive_client, control, 8401)
        control, peer = _pair()
        with control, peer:
            control.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            peer.sendmsg([b"F"])
            self.refused(protocol.receive_client, control, 8401)
        control, peer = _pair()
        unix_a, unix_b = _pair()
        with control, peer, unix_a, unix_b:
            peer.sendmsg([b"F"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [unix_a.fileno()]))])
            self.refused(protocol.receive_client, control, 8401)

    def test_replies_are_bounded_before_the_fixed_transcript_check(self):
        self.refused(protocol.reply_bytes, (b"{}",) * 129)
        self.refused(protocol.reply_bytes, (b" " * (protocol.FRAME_LIMIT + 1),))


class RecordingFakeEdgeTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.address = Path(directory.name) / "provider.sock"

    def test_a_failed_bind_closes_the_listener(self):
        self.address.write_bytes(b"taken")
        with patch.object(socket.socket, "close", autospec=True, side_effect=socket.socket.close) as closed, \
                self.assertRaises(OSError):
            protocol.RecordingFake(self.address, b"p" * 32)
        self.assertEqual(closed.call_count, 1)

    def test_an_idle_broker_keeps_waiting_until_revoked(self):
        with protocol.RecordingFake(self.address, b"p" * 32) as broker:
            time.sleep(0.5)
            self.assertTrue(broker.thread.is_alive())
        self.assertFalse(broker.thread.is_alive())

    def test_a_broker_that_cannot_stop_is_reported(self):
        broker = protocol.RecordingFake(self.address, b"p" * 32)
        broker.thread = SimpleNamespace(join=lambda timeout: None, is_alive=lambda: True)
        with self.assertRaises(RuntimeError):
            broker.__exit__(None, None, None)

    def test_an_unauthorized_connection_is_refused_and_counted(self):
        with protocol.RecordingFake(self.address, b"p" * 32, authorized=lambda: False) as broker:
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(str(self.address))
                client.recv(1)
            deadline = time.monotonic() + 5
            while broker.receipt()[1] == 0 and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertEqual(broker.receipt(), (0, 1, "unsent", None))

    def test_a_short_send_is_refused(self):
        broker = protocol.RecordingFake(self.address, b"p" * 32)
        self.addCleanup(broker.listener.close)
        client = SimpleNamespace(setblocking=lambda flag: None, send=lambda data: len(data) - 1)
        with self.assertRaises(Refused):
            broker.write(client, b"response")


class CaptureEdgeTests(unittest.TestCase):
    def test_stderr_is_drained_but_not_returned(self):
        result = capture_mod.capture(["/bin/sh", "-c", "echo out; echo err >&2"], env={"PATH": "/usr/bin:/bin"},
                                     timeout=5, limit=1024)
        self.assertEqual((result.returncode, result.stdout), (0, b"out\n"))

    def test_a_command_that_outlives_its_deadline_is_killed(self):
        with self.assertRaises(capture_mod.CaptureError):
            capture_mod.capture(["/bin/sh", "-c", "exec sleep 5"], env={"PATH": "/usr/bin:/bin"}, timeout=0.3,
                                limit=1024)

    def test_owner_loss_kills_the_group_and_runs_the_revoke_hook(self):
        revoked = []
        for hook in (lambda: revoked.append("hook"), None):
            with self.subTest(hook=hook):
                result = capture_mod.capture(["/bin/sh", "-c", "exec sleep 5"], env={"PATH": "/usr/bin:/bin"},
                                             timeout=3, limit=1024, lifeline=_LossAtStart(), on_revoke=hook)
                self.assertEqual(result.returncode, -9)
        self.assertEqual(revoked, ["hook"])


class _LossAtStart:
    """A lifeline whose owner is already gone when the command starts."""

    def revoke_on_loss(self, revoke):
        class _Scope:
            def __enter__(self):
                revoke()
                return self

            def __exit__(self, *_):
                return False

        return _Scope()


class RelayEdgeTests(unittest.TestCase):
    def test_a_short_rights_message_fails_the_handoff(self):
        with TemporaryDirectory() as directory:
            address = Path(directory) / "broker.sock"
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(address))
                listener.listen(1)
                with (socket.socket() as client,
                      patch.object(socket.socket, "sendmsg", return_value=0)):
                    with self.assertRaises(OSError):
                        relay.handoff(client, address, b"p" * 32)

    def test_main_refuses_a_bad_proof_and_stops_at_its_lifetime(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "proof").write_bytes(b"short")
            with patch.object(relay, "Path", return_value=root), self.assertRaises(SystemExit):
                relay.main()
            (root / "proof").write_bytes(b"p" * 32)
            with patch.object(relay, "Path", return_value=root), patch.object(relay, "PORT", 0), \
                    patch.object(relay, "LIFETIME", 0.2):
                start = time.monotonic()
                relay.main()
                self.assertLess(time.monotonic() - start, 2)
            with patch.object(relay, "Path", return_value=root), patch.object(relay, "PORT", 0), \
                    patch.object(relay, "LIFETIME", -1):
                relay.main()

    def test_the_module_runs_main_when_executed(self):
        with self.assertRaises(FileNotFoundError):
            runpy.run_path(relay.__file__, run_name="__main__")

    def test_main_hands_each_client_over_and_survives_a_failed_handoff(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "proof").write_bytes(b"p" * 32)
            handed = []

            def accept_once(listener_self):
                if handed:
                    raise TimeoutError()
                a, b = socket.socketpair()
                handed.append(b)
                return a, None

            def fail(client, address, proof):
                handed.append((address, proof))
                raise OSError("broker gone")

            with patch.object(relay, "Path", return_value=root), patch.object(relay, "PORT", 0), \
                    patch.object(socket.socket, "accept", accept_once), patch.object(relay, "handoff", fail):
                relay.main()
            handed[0].close()
            self.assertEqual(handed[1], (root / "provider.sock", b"p" * 32))


class OwnerEdgeTests(unittest.TestCase):
    def test_loss_revokes_once_and_check_refuses_afterwards(self):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        lifeline = owner.Lifeline(read_fd)
        revoked = []
        with lifeline.revoke_on_loss(lambda: revoked.append(1)):
            os.close(write_fd)
            self.assertTrue(lifeline.lost.wait(5))
        self.assertEqual(revoked, [1])
        self.assertFalse(lifeline.active())
        with self.assertRaises(owner.OwnerLost):
            lifeline.check()

    def test_a_watcher_read_error_still_counts_as_loss(self):
        lifeline = owner.Lifeline.__new__(owner.Lifeline)
        lifeline.lost = owner.threading.Event()
        lifeline.lock = owner.threading.Lock()
        lifeline.revoke = None
        with patch.object(owner.os, "read", side_effect=OSError("closed")):
            lifeline.watch(-1)
        self.assertTrue(lifeline.lost.is_set())

    def test_supervise_and_accept_launch_hand_over_the_lifeline(self):
        with TemporaryDirectory() as directory:
            script = Path(directory) / "owner.py"
            script.write_text(
                "import sys\n"
                f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})\n"
                "from oc_orchestrator.owner import accept_launch\n"
                "lifeline = accept_launch()\n"
                "lifeline.check()\n"
                "import os; os.write(1, b'done:' + sys.argv[2].encode())\n")
            self.assertEqual(owner.supervise(script, "arg"), 0)
            self.assertEqual(owner.supervise(script, "arg", output=True), (0, b"done:arg"))
            refused = Path(directory) / "refuse.py"
            refused.write_text("raise SystemExit(3)\n")
            self.assertEqual(owner.supervise(refused), 3)

    def test_supervise_closes_the_lifeline_on_interrupt(self):
        with TemporaryDirectory() as directory:
            script = Path(directory) / "wait.py"
            script.write_text("import os, sys\nos.write(1, b'R')\nos.read(0, 1)\nos.read(0, 1)\n")
            with patch.object(owner.subprocess.Popen, "wait", side_effect=[KeyboardInterrupt(), 0]), \
                    self.assertRaises(KeyboardInterrupt):
                owner.supervise(script)

    def test_accept_launch_returns_the_lifeline_on_stdin(self):
        fifo = os.stat_result((0o010600,) + (0,) * 9)
        with patch.object(owner.os, "fstat", return_value=fifo), patch.object(owner.os, "write") as wrote, \
                patch.object(owner.os, "read", return_value=b"S"), patch.object(owner, "Lifeline") as lifeline:
            self.assertIs(owner.accept_launch(), lifeline.return_value)
        wrote.assert_called_once_with(1, b"R")
        lifeline.assert_called_once_with(0)

    def test_accept_launch_needs_pipes_and_a_start_byte(self):
        with patch.object(owner.os, "fstat", return_value=os.stat_result((0o100600,) + (0,) * 9)), \
                self.assertRaises(owner.OwnerLost):
            owner.accept_launch()
        fifo = os.stat_result((0o010600,) + (0,) * 9)
        with patch.object(owner.os, "fstat", return_value=fifo), patch.object(owner.os, "write"), \
                patch.object(owner.os, "read", return_value=b"X"), self.assertRaises(owner.OwnerLost):
            owner.accept_launch()


class ClaudeFixtureEdgeTests(unittest.TestCase):
    def test_control_replies_are_fixed_per_subtype(self):
        for subtype, body in (("get_context_usage", {"rawMaxTokens": 1048576}), ("set_model", {})):
            with self.subTest(subtype=subtype):
                reply = claude_protocol.control_reply({"request_id": "r", "request": {"subtype": subtype}})
                self.assertEqual(reply["response"]["response"], body)
