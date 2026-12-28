"""Finite offline ACP exchange and isolated subprocess regression coverage."""

from contextlib import ExitStack
import os
import selectors
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import google_acp_fixture_owner as fixture_owner
from google_acp_fixture_owner import FixtureOwner, namespace_available
from oc_google import _offline_acp as wire


class ProtocolTests(unittest.TestCase):
    def pipes(self, stack):
        stdin_read, stdin_write = os.pipe()
        stdout_read, stdout_write = os.pipe()
        stderr_read, stderr_write = os.pipe()
        for descriptor in (stdin_read, stdout_write, stderr_write):
            stack.callback(os.close, descriptor)
        process = SimpleNamespace(
            stdin=stack.enter_context(os.fdopen(stdin_write, "wb")),
            stdout=stack.enter_context(os.fdopen(stdout_read, "rb")),
            stderr=stack.enter_context(os.fdopen(stderr_read, "rb")),
        )
        selector = stack.enter_context(selectors.DefaultSelector())
        return process, selector, stdin_read, stdout_write

    def test_frame_requires_unique_jsonrpc_object_and_strict_utf8(self):
        packets = (
            b'[]', b'null', b'{"jsonrpc":true}', b'{"jsonrpc":"2.0","v":NaN}',
            b'{"jsonrpc":"2.0","v":{"id":1,"id":1}}', b'{"jsonrpc":"2.0","v":"\xff"}',
        )
        for packet in packets:
            with self.subTest(packet=packet), self.assertRaises(wire.FixtureRefused):
                wire._decode(packet)

    def test_result_requires_an_exact_integer_type(self):
        for supplied in (True, 1.0, "1"):
            message = {"jsonrpc": "2.0", "id": supplied, "result": {}}
            with self.subTest(ident=supplied), self.assertRaises(wire.FixtureRefused):
                wire._result(message, 1)
        self.assertEqual(wire._result({"jsonrpc": "2.0", "id": 1, "result": {}}, 1), {})

    def test_update_binds_session_and_the_entire_prompt_frame(self):
        binding = {
            "sessionId": "session", "fixtureChallenge": "a" * 64,
            "fixturePromptSha256": "b" * 64,
        }
        params = {**binding, "update": {
            "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ok"},
        }}
        message = {"jsonrpc": "2.0", "method": "session/update", "params": params}
        self.assertEqual(wire._update(message, binding), b"ok")
        for key in binding:
            wrong = {**params, key: "stale"}
            with self.subTest(key=key), self.assertRaises(wire.FixtureRefused):
                wire._update({**message, "params": wrong}, binding)

    def test_early_frames_cannot_pass_after_the_last_stdout_poll(self):
        for exchange in (poll_only_prompt, wire._prompt):
            with self.subTest(exchange=exchange.__name__), ExitStack() as stack:
                process, selector, _, stdout_write = self.pipes(stack)
                pipes = wire._FixturePipes(process, selector, time.monotonic() + 2, lambda: True)

                def queue_early_frames(descriptor=stdout_write):
                    os.write(descriptor, (
                        b'{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"fixture-session",'
                        b'"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"ok"}}}}\n'
                        b'{"jsonrpc":"2.0","id":4,"result":{"sessionId":"fixture-session","stopReason":"end_turn"}}\n'
                    ))

                args = (pipes, process, "fixture-session", lambda: True, queue_early_frames)
                if exchange is poll_only_prompt:
                    self.assertEqual(exchange(*args), "ok")
                else:
                    with self.assertRaises(wire.FixtureRefused):
                        exchange(*args)

    def test_authority_callback_cannot_carry_prompt_past_deadline(self):
        now = 9
        before_prompt = False

        def pause():
            nonlocal before_prompt
            before_prompt = True

        def authority():
            nonlocal now
            if before_prompt:
                now = 11
            return True

        with ExitStack() as stack, patch.object(wire, "time", SimpleNamespace(monotonic=lambda: now)):
            process, selector, stdin_read, _ = self.pipes(stack)
            pipes = wire._FixturePipes(process, selector, 10, authority)
            with self.assertRaises(wire.FixtureRefused):
                pipes.send(b"fixed prompt frame\n", before_write=pause)
            self.assertEqual(now, 11)
            os.set_blocking(stdin_read, False)
            with self.assertRaises(BlockingIOError):
                os.read(stdin_read, 1)

    def test_send_drains_stderr_while_waiting_and_an_empty_pipe_read_is_not_an_error(self):
        with ExitStack() as stack:
            process, selector, stdin_read, _ = self.pipes(stack)
            pipes = wire._FixturePipes(process, selector, time.monotonic() + 2, lambda: True)
            pipes._read(process.stdout.fileno())
            self.assertEqual((pipes._input, pipes._stdout_done), (bytearray(), False))
            stderr = selector.get_key(process.stderr.fileno())
            stdin = SimpleNamespace(fd=process.stdin.fileno())
            with patch.object(pipes, "_poll", side_effect=[[(stderr, None)], [(stdin, None)]]), \
                    patch.object(pipes, "_read") as read:
                pipes.send(b"frame\n")
            read.assert_called_once_with(process.stderr.fileno())
            self.assertEqual(os.read(stdin_read, 6), b"frame\n")

    def test_an_unusable_process_pipe_refuses_the_exchange(self):
        def detached():
            raise OSError("pipe detached")

        pipe = SimpleNamespace(fileno=detached)
        process = SimpleNamespace(stdin=pipe, stdout=pipe, stderr=pipe)
        with self.assertRaisesRegex(wire.FixtureRefused, "did not settle"):
            wire._offline_exchange(process, owner_current=lambda: True, claim=lambda: True,
                                   retired=lambda: True, deadline=time.monotonic() + 2)

    def test_a_complete_exchange_over_real_pipes_returns_the_text(self):
        # The namespace tests run the real fixture, which needs Bubblewrap. This peer speaks the
        # same dialogue in a thread, so the full exchange also runs where namespaces are absent.
        import hashlib
        import json
        import threading

        requests_read, requests_write = os.pipe()
        replies_read, replies_write = os.pipe()
        errors_read, errors_write = os.pipe()

        def reply(ident, result):
            os.write(replies_write, json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}).encode() + b"\n")

        failures = []

        def peer():
            # A failed check here closes the replies, so the exchange ends at once, and the
            # failure is raised again after the join instead of surfacing as a timeout.
            try:
                dialogue()
            except BaseException as failure:
                failures.append(failure)
            finally:
                os.close(replies_write)
                os.close(errors_write)

        def dialogue():
            with os.fdopen(requests_read, "rb") as requests:
                lines = iter(requests.readline, b"")
                session = "fixture-session"
                next(lines)
                reply(1, {"protocolVersion": 1})
                next(lines)
                os.write(errors_write, b"fixture diagnostics\n")
                reply(2, {"sessionId": session, "modelOption": {"id": "model", "values": [wire.MODEL]}})
                next(lines)
                reply(3, {"sessionId": session, "model": wire.MODEL})
                prompt = next(lines)
                params = json.loads(prompt)["params"]
                binding = {"sessionId": session, "fixtureChallenge": params["fixtureChallenge"],
                           "fixturePromptSha256": hashlib.sha256(prompt).hexdigest()}
                update = {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ok"}}
                os.write(replies_write, json.dumps({"jsonrpc": "2.0", "method": "session/update",
                                                    "params": {**binding, "update": update}}).encode() + b"\n")
                reply(4, {**binding, "stopReason": "end_turn"})
                self.assertEqual(requests.read(), b"")

        process = SimpleNamespace(
            stdin=os.fdopen(requests_write, "wb", buffering=0), stdout=os.fdopen(replies_read, "rb"),
            stderr=os.fdopen(errors_read, "rb"), returncode=0, wait=lambda timeout: 0,
        )
        thread = threading.Thread(target=peer)
        thread.start()
        try:
            text = wire._offline_exchange(process, owner_current=lambda: True, claim=lambda: True,
                                          retired=lambda: True, deadline=time.monotonic() + 5)
        finally:
            # Closing the requests first ends the peer at once if the exchange failed early.
            process.stdin.close()
            thread.join(5)
            for stream in (process.stdout, process.stderr):
                stream.close()
        if failures:
            raise failures[0]
        self.assertEqual(text, "ok")


def poll_only_prompt(pipes, process, session_id, claim, before_prompt_write):
    """Review control for the prior design, with only phase and session checks."""
    assert claim() is True
    packet = wire._request(4, "session/prompt", {
        "sessionId": session_id, "prompt": [{"type": "text", "text": wire.PROMPT}],
    })
    pipes.send(packet, before_write=before_prompt_write)
    process.stdin.close()
    binding = {"sessionId": session_id}
    text = wire._update(pipes.frame(), binding)
    assert wire._result(pipes.frame(), 4) == {**binding, "stopReason": "end_turn"}
    return text.decode("utf-8")


class NamespaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not namespace_available():
            raise unittest.SkipTest("rootless Bubblewrap PID and network namespaces unavailable")

    def fixture(self, case, **kwargs):
        owner = FixtureOwner(case, **kwargs)
        self.addCleanup(owner.release)
        return owner

    def test_exact_text_after_full_retirement(self):
        claims = []

        def claim():
            claims.append(True)
            return True

        owner = self.fixture("good")
        self.assertEqual(owner.exchange(claim=claim), "ok")
        with self.assertRaises(wire.FixtureRefused):
            owner.exchange(claim=claim)
        self.assertEqual(claims, [True])
        self.assertTrue(owner._retirement_confirmed)

    def test_failed_setup_verification_never_signals_candidate_or_starts_fixture(self):
        owner = self.fixture("good")
        with patch.object(fixture_owner, "_verify_namespace", side_effect=RuntimeError("identity rejected")), \
                patch.object(fixture_owner.signal, "pidfd_send_signal") as send_signal:
            with self.assertRaisesRegex(RuntimeError, "^identity rejected$"):
                owner.exchange()
        self.assertEqual(send_signal.call_count, 0)
        self.assertFalse((owner.scratch / "fixture-started").exists())
        self.assertTrue(owner._retirement_confirmed)

    def test_unrecognized_setup_byte_cannot_start_fixture(self):
        owner = self.fixture("good")
        with patch.object(fixture_owner, "_SETUP_ACCEPT", b"\x00"):
            with self.assertRaises(wire.FixtureRefused):
                owner.exchange()
        self.assertFalse((owner.scratch / "fixture-started").exists())
        self.assertTrue(owner._retirement_confirmed)

    def test_bad_phase_binding_limits_and_incomplete_delivery_refuse_text(self):
        cases = (
            "bool_id", "bool_version", "duplicate", "wrong_session_id", "wrong_phase", "wrong_model",
            "large_frame", "frame_count", "stdout_limit", "stderr_overflow", "text_limit", "callback",
            "tool_event", "cross_session", "stale_challenge", "bad_digest", "bad_terminal", "late", "bad_exit",
        )
        for case in cases:
            owner = self.fixture(case)
            with self.subTest(case=case):
                with self.assertRaises(wire.FixtureRefused):
                    owner.exchange()
                self.assertTrue(owner._retirement_confirmed)

    def test_queued_pre_prompt_update_exercises_poll_only_race(self):
        def pause_after_poll(owner):
            def checkpoint():
                (owner.scratch / "send-early").touch()
                while not (owner.scratch / "queued").exists():
                    self.assertLess(time.monotonic(), owner.deadline)
                    time.sleep(.005)
            return checkpoint

        old = self.fixture("early")
        with patch.object(wire, "_prompt", poll_only_prompt):
            self.assertEqual(old.exchange(before_prompt_write=pause_after_poll(old)), "ok")
        new = self.fixture("early")
        before_prompt_write = pause_after_poll(new)
        with self.assertRaises(wire.FixtureRefused):
            new.exchange(before_prompt_write=before_prompt_write)
        self.assertTrue((new.scratch / "queued").is_file())
        self.assertTrue(new._retirement_confirmed)

    def test_cancellation_before_prompt_write_refuses_and_does_not_send(self):
        owner = self.fixture("no_prompt")
        actual_write = os.write
        sent = []
        current = True

        def record(fd, packet):
            if b'"session/prompt"' in packet:
                sent.append(True)
            return actual_write(fd, packet)

        def cancel():
            nonlocal current
            current = False

        with patch.object(wire.os, "write", side_effect=record):
            with self.assertRaises(wire.FixtureRefused):
                owner.exchange(owner_current=lambda: current, before_prompt_write=cancel)
        self.assertEqual(sent, [])

    def test_short_prompt_write_has_no_retry(self):
        owner = self.fixture("no_prompt")
        actual_write = os.write
        attempts = []

        def short(fd, packet):
            if b'"session/prompt"' in packet:
                attempts.append(True)
                return len(packet) - 1
            return actual_write(fd, packet)

        with patch.object(wire.os, "write", side_effect=short):
            with self.assertRaises(wire.FixtureRefused):
                owner.exchange()
        self.assertEqual(attempts, [True])

    def test_refused_claim_sends_no_prompt(self):
        owner = self.fixture("no_prompt")
        with self.assertRaises(wire.FixtureRefused):
            owner.exchange(claim=lambda: False, before_prompt_write=self.fail)

    def test_descendant_keeps_output_open_until_namespace_retirement(self):
        owner = self.fixture("child_keeps_stdout", seconds=.6)
        with self.assertRaises(wire.FixtureRefused):
            owner.exchange()
        self.assertTrue((owner.scratch / "descendant").is_file())
        self.assertTrue(owner._retirement_confirmed)

    def test_missing_retirement_evidence_prevents_projection(self):
        owner = self.fixture("good")
        with patch.object(owner, "retired", side_effect=(False, True)):
            with self.assertRaises(wire.FixtureRefused):
                owner.exchange()
        self.assertTrue(owner._retirement_confirmed)

    def test_authority_callback_cannot_carry_projection_past_deadline(self):
        owner = self.fixture("good")
        check_retirement = owner.retired
        projecting = False
        expired = False

        def retired():
            nonlocal projecting
            projecting = check_retirement()
            return projecting

        def authority():
            nonlocal expired
            if projecting:
                expired = True
            return True

        def clock():
            return owner.deadline + 1 if expired else time.monotonic()

        with patch.object(owner, "retired", retired), patch.object(wire, "time", SimpleNamespace(monotonic=clock)):
            with self.assertRaises(wire.FixtureRefused):
                owner.exchange(owner_current=authority)
        self.assertTrue(expired)
        self.assertTrue(owner._retirement_confirmed)


class VirtualMcpBridgeServerTests(unittest.TestCase):
    def _send_raw_unix(self, sock_path, payload: bytes, *, wait_close: bool = True) -> bytes:
        import socket

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
            cli.settimeout(3.0)
            cli.connect(str(sock_path))
            cli.sendall(payload)
            if not wait_close:
                return b""
            out = bytearray()
            while True:
                chunk = cli.recv(4096)
                if not chunk:
                    break
                out.extend(chunk)
            return bytes(out)

    def _http_post(self, port: int, token: str, obj: dict, *, path: str = "/mcp", ctype: str = "application/json") -> bytes:
        import json

        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {token}\r\n"
            f"Content-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + body

    def test_pure_mcp_helpers_arg_bounds_truncation_and_http_validation(self):
        from oc_google import mcp_bridge as mb

        self.assertEqual(
            mb.strip_agy_injected_args({"path": "a", "toolAction": "read", "toolSummary": "read a"}),
            {"path": "a"},
        )
        self.assertEqual(mb.canonicalize_mcp_args({"b": 1, "a": 2}), '{"a":2,"b":1}')
        for bad_args in (
            "not-a-dict",
            {"toolAction": "injected"},
            {"toolSummary": "injected"},
            {"bad": float("nan")},
            {"big": "x" * (mb.MAX_MCP_ARG_BYTES + 1)},
        ):
            with self.subTest(bad_args=type(bad_args).__name__), self.assertRaises(mb.McpBridgeFault):
                mb.canonicalize_mcp_args(bad_args)

        self.assertEqual(mb.bound_mcp_result_text("short", max_bytes=100), "short")
        multi = "é" * 100
        bounded = mb.bound_mcp_result_text(multi, max_bytes=80)
        self.assertLessEqual(len(bounded.encode("utf-8")), 80)
        self.assertIn("[OC_TOOL_OUTPUT_SHORTENED original_bytes=200]", bounded)

        tok = "tok-123"
        for probe in ("/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"):
            act, _, _ = mb.parse_mcp_http_request(
                f"GET {probe} HTTP/1.1\r\nHost: 127.0.0.1:9000".encode("ascii"),
                b"",
                expected_port=9000,
                expected_token=tok,
            )
            self.assertEqual(act, "well_known_404")

        self.assertEqual(
            mb.parse_mcp_http_request(
                b"GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer tok-123\r\nContent-Length: 0",
                b"",
                expected_port=9000,
                expected_token=tok,
            )[0],
            "get_405",
        )
        self.assertEqual(
            mb.parse_mcp_http_request(
                b"DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer tok-123",
                b"",
                expected_port=9000,
                expected_token=tok,
            )[0],
            "delete_200",
        )
        self.assertEqual(
            mb.parse_mcp_http_request(
                b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer tok-123\r\n"
                b"Content-Type: application/json; charset=utf-8\r\nContent-Length: 2",
                b"{}",
                expected_port=9000,
                expected_token=tok,
            )[0],
            "post_mcp",
        )
        bad_http_cases = (
            (b"A" * (mb.MAX_MCP_HEADER_BYTES + 1), b""),
            (b"POST /mcp HTTP/1.0\r\nHost: 127.0.0.1:9000", b""),
            (b"POST /mcp HTTP/1.1\r\nBadHeaderNoColon", b""),
            (b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nHost: 127.0.0.1:9000", b""),
            (b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nTransfer-Encoding: chunked", b""),
            (b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9999", b""),
            (b"GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nContent-Length: 1", b"x"),
            (b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000", b"{}"),
            (b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer wrong", b"{}"),
            (b"PUT /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer tok-123", b""),
            (b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer tok-123\r\nContent-Type: text/plain\r\nContent-Length: 2", b"{}"),
            (b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer tok-123\r\nContent-Type: application/json\r\nContent-Length: 0", b""),
            (b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:9000\r\nAuthorization: Bearer tok-123\r\nContent-Type: application/json\r\nContent-Length: 3", b"{}"),
        )
        for idx, (head, body) in enumerate(bad_http_cases):
            with self.subTest(bad_http=idx), self.assertRaises(mb.McpBridgeFault):
                mb.parse_mcp_http_request(head, body, expected_port=9000, expected_token=tok)

        class _ChunkSock:
            def __init__(self, chunks):
                self._chunks = list(chunks)

            def settimeout(self, _t):
                pass

            def recv(self, _n):
                return self._chunks.pop(0) if self._chunks else b""

        with self.assertRaises(mb.McpBridgeFault):
            mb._read_http_frame(_ChunkSock([b"x" * (mb.MAX_MCP_HEADER_BYTES + 10)]))
        with self.assertRaises(mb.McpBridgeFault):
            mb._read_http_frame(_ChunkSock([b"partial-no-delim", b""]))
        with self.assertRaises(mb.McpBridgeFault):
            mb._read_http_frame(_ChunkSock([b"A" * (mb.MAX_MCP_HEADER_BYTES + 1) + b"\r\n\r\n"]))
        with self.assertRaises(mb.McpBridgeFault):
            mb._read_http_frame(_ChunkSock([b"POST /mcp HTTP/1.1\r\nContent-Length: 999999\r\n\r\n"]))
        with self.assertRaises(mb.McpBridgeFault):
            mb._read_http_frame(_ChunkSock([b"POST /mcp HTTP/1.1\r\nContent-Length: 2\r\n\r\n123"]))
        with self.assertRaises(mb.McpBridgeFault):
            mb._read_http_frame(_ChunkSock([b"POST /mcp HTTP/1.1\r\nContent-Length: 5\r\n\r\n12", b""]))
        self.assertEqual(
            mb._read_http_frame(_ChunkSock([b"POST /mcp HTTP/1.1\r\nContent-Length: 4\r\n\r\n12", b"34"])),
            (b"POST /mcp HTTP/1.1\r\nContent-Length: 4", b"1234"),
        )
        with self.assertRaises(mb.McpBridgeFault):
            mb._decode_rpc_object(b"{broken")
        with self.assertRaises(mb.McpBridgeFault):
            mb._decode_rpc_object(b'{"jsonrpc":"1.0"}')

    def test_virtual_mcp_bridge_server_lifecycle_correlation_single_slot_and_faults(self):
        from collections import Counter
        from contextlib import contextmanager
        from pathlib import Path
        import socket as _sock
        import tempfile
        import threading
        from oc_google import mcp_bridge as mb
        from oc_google.native_peer import NativePeerError

        @contextmanager
        def _admit_ok(_conn, *, expected_group, read_cgroup):
            del expected_group, read_cgroup
            yield SimpleNamespace(active=lambda: True)

        with tempfile.TemporaryDirectory(prefix="oc-mcp-srv-") as td:
            sock_path = Path(td) / "mcp.sock"
            calls = []
            faults = []
            canaries = [b"CANARY_SECRET_99"]
            srv = mb.VirtualMcpBridgeServer(
                sock_path=sock_path,
                on_tool_call=calls.append,
                on_fault=faults.append,
                canary_fn=lambda: tuple(canaries),
                peer_admitter=_admit_ok,
            )
            self.addCleanup(srv.close)
            srv.bind_cgroup(b"0::/unit.service")
            srv.configure_session(
                (mb.McpToolSpec("read", "Read file", {"type": "object", "properties": {"path": {"type": "string"}}}),),
                session_token="sess-tok-abc",
                mcp_port=18765,
            )

            self.assertIn(b"404 Not Found", self._send_raw_unix(
                sock_path, b"GET /.well-known/oauth-protected-resource/mcp HTTP/1.1\r\nHost: 127.0.0.1:18765\r\n\r\n"
            ))
            self.assertIn(b"405 Method Not Allowed", self._send_raw_unix(
                sock_path, b"GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:18765\r\nAuthorization: Bearer sess-tok-abc\r\n\r\n"
            ))
            self.assertIn(b"200 OK", self._send_raw_unix(
                sock_path, b"DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1:18765\r\nAuthorization: Bearer sess-tok-abc\r\n\r\n"
            ))
            disc = self._send_raw_unix(sock_path, self._http_post(18765, "sess-tok-abc", {"jsonrpc": "2.0", "id": 1, "method": "server/discover"}))
            self.assertIn(b'"code":-32601', disc)
            self.assertEqual(faults, [])

            init_resp = self._send_raw_unix(
                sock_path, self._http_post(18765, "sess-tok-abc", {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
            )
            self.assertIn(b'"capabilities":{"tools":{}}', init_resp)
            self.assertIn(b"202 Accepted", self._send_raw_unix(
                sock_path, self._http_post(18765, "sess-tok-abc", {"jsonrpc": "2.0", "method": "notifications/initialized"})
            ))
            self.assertIn(b'"result":{}', self._send_raw_unix(
                sock_path, self._http_post(18765, "sess-tok-abc", {"jsonrpc": "2.0", "id": 3, "method": "ping"})
            ))
            tlist = self._send_raw_unix(sock_path, self._http_post(18765, "sess-tok-abc", {"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
            self.assertIn(b'"name":"read"', tlist)

            srv.arm_step_calls(Counter({("read", '{"path":"a.py"}'): 1, ("read", '{"path":"b.py"}'): 1}))
            self.assertEqual(srv.remaining_calls(), 2)
            resp1_box = []
            t1 = threading.Thread(
                target=lambda: resp1_box.append(
                    self._send_raw_unix(
                        sock_path,
                        self._http_post(
                            18765,
                            "sess-tok-abc",
                            {
                                "jsonrpc": "2.0",
                                "id": 5,
                                "method": "tools/call",
                                "params": {
                                    "name": "read",
                                    "arguments": {"path": "a.py"},
                                    "_meta": {"antigravity.google/artifacts_dir": "/run/oc-proof/secret"},
                                },
                            },
                        ),
                    )
                ),
                daemon=True,
            )
            t1.start()
            deadline = time.monotonic() + 2.0
            while not calls and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0].opencode_name, "read")
            self.assertEqual(calls[0].arguments_json, '{"path":"a.py"}')

            conc = self._send_raw_unix(
                sock_path,
                self._http_post(18765, "sess-tok-abc", {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "b.py"}}}),
            )
            self.assertIn(b"403 Forbidden", conc)
            self.assertTrue(faults)
            faults.clear()

            calls[0].result_text = "contents-of-a"
            calls[0].is_error = False
            calls[0].resume_event.set()
            t1.join(timeout=2.0)
            self.assertIn(b"contents-of-a", resp1_box[0])
            self.assertEqual(srv.remaining_calls(), 1)

            srv.arm_next_sequential_call()
            resp2_box = []
            t2 = threading.Thread(
                target=lambda: resp2_box.append(
                    self._send_raw_unix(
                        sock_path,
                        self._http_post(18765, "sess-tok-abc", {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "b.py"}}}),
                    )
                ),
                daemon=True,
            )
            t2.start()
            deadline = time.monotonic() + 2.0
            while len(calls) < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            calls[1].result_text = "leak CANARY_SECRET_99"
            calls[1].resume_event.set()
            t2.join(timeout=2.0)
            self.assertTrue(any(f.canary_hit for f in faults))
            faults.clear()

            for bad_obj in (
                {"jsonrpc": "2.0", "id": 8},
                {"jsonrpc": "2.0", "method": "notifications/rogue"},
                {"jsonrpc": "2.0", "id": 9, "method": "resources/list"},
                {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": "bad"},
                {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": ""}},
                {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "read", "arguments": {"k": "CANARY_SECRET_99"}}},
                {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "surplus"}}},
            ):
                srv.arm_step_calls(Counter({("read", '{"path":"other"}'): 1}))
                res = self._send_raw_unix(sock_path, self._http_post(18765, "sess-tok-abc", bad_obj))
                self.assertIn(b"403 Forbidden", res)

            srv.arm_step_calls(Counter({("read", '{"path":"c.py"}'): 1}))
            t3 = threading.Thread(
                target=lambda: self._send_raw_unix(
                    sock_path,
                    self._http_post(18765, "sess-tok-abc", {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "c.py"}}}),
                ),
                daemon=True,
            )
            t3.start()
            deadline = time.monotonic() + 2.0
            while len(calls) < 3 and time.monotonic() < deadline:
                time.sleep(0.01)
            srv.clear_step_calls()
            t3.join(timeout=2.0)

            srv.arm_step_calls(Counter({("read", '{"path":"e.py"}'): 1}))
            orig_on_call = srv._on_tool_call
            srv._on_tool_call = lambda p: setattr(
                p, "resume_event", SimpleNamespace(wait=lambda _t: (srv._stop.set(), False)[1], set=lambda: None)
            )
            self.assertIsNone(srv._handle_tool_call(16, {"name": "read", "arguments": {"path": "e.py"}}, session_id="s"))
            srv._on_tool_call = orig_on_call

            sa, sb = _sock.socketpair(_sock.AF_UNIX, _sock.SOCK_STREAM)
            sb.close()
            srv._cgroup_ready.clear()
            with patch.object(srv._cgroup_ready, "wait", return_value=False):
                srv._handle_conn(sa)
            srv._cgroup_ready.set()

            @contextmanager
            def _admit_inactive(_c, **_kw):
                yield SimpleNamespace(active=lambda: False)

            sa2, sb2 = _sock.socketpair(_sock.AF_UNIX, _sock.SOCK_STREAM)
            sb2.close()
            srv._peer_admitter = _admit_inactive
            srv._handle_conn(sa2)

            def _admit_err(_c, **_kw):
                raise NativePeerError("wrong cgroup")

            sa3, sb3 = _sock.socketpair(_sock.AF_UNIX, _sock.SOCK_STREAM)
            sb3.close()
            srv._peer_admitter = _admit_err
            srv._handle_conn(sa3)

            srv._stop.clear()
            fake_conn = SimpleNamespace(fileno=lambda: 0, close=lambda: srv._stop.set())
            with patch.object(srv, "_listener", SimpleNamespace(accept=lambda: (fake_conn, None))), \
                    patch.object(mb.os, "set_inheritable"), \
                    patch.object(srv._conn_slots, "acquire", return_value=False):
                srv._serve()


class LiveAcpClientToolsAndDriverTests(unittest.TestCase):
    def _pipe_client(self):
        from oc_google.live_acp_client import LiveAcpClient

        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        proc = SimpleNamespace(
            stdin=os.fdopen(in_w, "wb", buffering=0),
            stdout=os.fdopen(out_r, "rb", buffering=0),
        )
        self.addCleanup(proc.stdin.close)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(lambda: os.close(in_r))
        self.addCleanup(lambda: os.close(out_w))
        return LiveAcpClient(proc), in_r, out_w

    def test_new_session_mcp_payload_send_cancel_and_permission_evaluator(self):
        from collections import Counter
        import json
        from oc_google import live_acp_client as lac

        client, in_r, out_w = self._pipe_client()
        with self.assertRaisesRegex(lac.LiveAcpError, "bearer token"):
            client.new_session(deadline=time.monotonic() + 2.0, mcp_url="http://127.0.0.1:18765/mcp", mcp_token="")

        os.write(out_w, b'{"jsonrpc":"2.0","id":1,"result":{"sessionId":"sid-mcp-1"}}\n')
        sid = client.new_session(
            deadline=time.monotonic() + 2.0,
            mcp_url="http://127.0.0.1:18765/mcp",
            mcp_token="tok-xyz",
            mcp_max_output_bytes=262_144,
        )
        self.assertEqual(sid, "sid-mcp-1")
        sent = json.loads(os.read(in_r, 4096).decode("utf-8"))
        self.assertEqual(sent["params"]["_meta"]["antigravity"]["enabledTools"], [])
        self.assertEqual(sent["params"]["_meta"]["antigravity"]["eagerMcpServers"], ["oc"])
        self.assertEqual(sent["params"]["_meta"]["antigravity"]["mcpMaxOutputBytes"], 262_144)
        self.assertEqual(sent["params"]["mcpServers"][0]["headers"], [{"name": "Authorization", "value": "Bearer tok-xyz"}])

        client.send_cancel("sid-mcp-1", deadline=time.monotonic() + 2.0)
        cancel_msg = json.loads(os.read(in_r, 4096).decode("utf-8"))
        self.assertEqual(cancel_msg, {"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": "sid-mcp-1"}})
        req_id = client.start_prompt("sid-mcp-1", "hi", deadline=time.monotonic() + 2.0)
        self.assertEqual(req_id, 2)
        prompt_msg = json.loads(os.read(in_r, 4096).decode("utf-8"))
        self.assertEqual(prompt_msg["method"], "session/prompt")

        tc_frame = {"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": "sid-mcp-1", "update": {"sessionUpdate": "tool_call", "toolCallId": "1"}}}
        self.assertEqual(lac._extract_chunk_or_fault(tc_frame, "sid-mcp-1", allow_tool_updates=True), "")
        with self.assertRaises(lac.AcpToolFaultError):
            lac._extract_chunk_or_fault(tc_frame, "sid-mcp-1", allow_tool_updates=False)

        self.assertIsNone(lac.find_permission_option_id("bad", kind="allow_once"))
        opts = [
            {"optionId": "allow_always", "kind": "allow_always"},
            {"optionId": "allow", "kind": "allow_once"},
            {"optionId": "deny", "kind": "reject_once"},
        ]
        self.assertEqual(lac.find_permission_option_id(opts, kind="allow_once"), "allow")
        self.assertEqual(lac.find_permission_option_id(opts, kind="reject_once"), "deny")

        perms = Counter({("read", '{"path":"a"}'): 1, ("echo", "{}"): 1})
        res_denials = Counter({"list_resources": 1})
        good_frame = {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "session/request_permission",
            "params": {
                "sessionId": "sid-mcp-1",
                "toolCall": {
                    "title": "oc_read",
                    "rawInput": {"arguments": {"path": "a"}},
                    "_meta": {"is_mcp_tool_call": True, "mcp": {"server": "oc", "tool": "read"}},
                },
                "options": opts,
            },
        }
        self.assertEqual(
            lac.evaluate_permission_request(good_frame, session_id="sid-mcp-1", pending_permissions=perms, pending_resource_denials=res_denials, permission_in_flight=False),
            ("allow_once", "allow"),
        )
        no_raw_frame = {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "session/request_permission",
            "params": {
                "sessionId": "sid-mcp-1",
                "toolCall": {"title": "oc_echo", "_meta": {"is_mcp_tool_call": True, "mcp": {"server": "oc", "tool": "echo"}}},
                "options": opts,
            },
        }
        self.assertEqual(
            lac.evaluate_permission_request(no_raw_frame, session_id="sid-mcp-1", pending_permissions=perms, pending_resource_denials=res_denials, permission_in_flight=False),
            ("allow_once", "allow"),
        )
        lr_frame = {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "session/request_permission",
            "params": {
                "sessionId": "sid-mcp-1",
                "toolCall": {"title": "Run list_resources?"},
                "options": opts,
            },
        }
        self.assertEqual(
            lac.evaluate_permission_request(lr_frame, session_id="sid-mcp-1", pending_permissions=perms, pending_resource_denials=res_denials, permission_in_flight=False),
            ("reject_resource", "deny"),
        )

        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(good_frame, session_id="sid-mcp-1", pending_permissions=Counter({("read", '{"path":"a"}'): 1}), pending_resource_denials=Counter(), permission_in_flight=True)
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(good_frame, session_id="other-sid", pending_permissions=Counter({("read", '{"path":"a"}'): 1}), pending_resource_denials=Counter(), permission_in_flight=False)
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request({"id": 99, "params": {"sessionId": "sid-mcp-1", "toolCall": "bad"}}, session_id="sid-mcp-1", pending_permissions=Counter(), pending_resource_denials=Counter(), permission_in_flight=False)
        only_always = json.loads(json.dumps(good_frame))
        only_always["params"]["options"] = [{"optionId": "allow_always", "kind": "allow_always"}]
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(only_always, session_id="sid-mcp-1", pending_permissions=Counter({("read", '{"path":"a"}'): 1}), pending_resource_denials=Counter(), permission_in_flight=False)
        lr_no_reject = json.loads(json.dumps(lr_frame))
        lr_no_reject["params"]["options"] = [{"optionId": "allow", "kind": "allow_once"}]
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(lr_no_reject, session_id="sid-mcp-1", pending_permissions=Counter(), pending_resource_denials=Counter({"list_resources": 1}), permission_in_flight=False)
        bad_raw = json.loads(json.dumps(good_frame))
        bad_raw["params"]["toolCall"]["rawInput"]["arguments"] = {"toolAction": "bad"}
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(bad_raw, session_id="sid-mcp-1", pending_permissions=Counter({("read", "{}"): 1}), pending_resource_denials=Counter(), permission_in_flight=False)
        wrong_srv = json.loads(json.dumps(good_frame))
        wrong_srv["params"]["toolCall"]["_meta"]["mcp"] = {"server": "other", "tool": "read"}
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(wrong_srv, session_id="sid-mcp-1", pending_permissions=Counter({("read", '{"path":"a"}'): 1}), pending_resource_denials=Counter(), permission_in_flight=False)
        empty_tool = json.loads(json.dumps(good_frame))
        empty_tool["params"]["toolCall"]["_meta"]["mcp"] = {"server": "oc", "tool": ""}
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(empty_tool, session_id="sid-mcp-1", pending_permissions=Counter(), pending_resource_denials=Counter(), permission_in_flight=False)
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(no_raw_frame, session_id="sid-mcp-1", pending_permissions=Counter({("other", "{}"): 1}), pending_resource_denials=Counter(), permission_in_flight=False)

    def test_acp_turn_driver_happy_resource_deny_cancel_and_fault_paths(self):
        from collections import Counter
        import json
        import select as _sel
        import threading
        from oc_google import live_acp_client as lac

        client, in_r, out_w = self._pipe_client()
        done_ev = threading.Event()
        completed = []
        faults = []
        res_hooks = []
        driver = lac.AcpTurnDriver(
            client,
            session_id="sid-1",
            prompt_req_id=5,
            on_complete=lambda txt: (completed.append(txt), done_ev.set()),
            on_fault=lambda exc: (faults.append(exc), done_ev.set()),
            on_before_resource_deny=lambda: res_hooks.append("renew"),
        )
        driver.arm_step_permissions(Counter({("read", '{"path":"x"}'): 1}), Counter({"list_resources": 1}))
        opts = [
            {"optionId": "allow", "kind": "allow_once"},
            {"optionId": "deny", "kind": "reject_once"},
        ]
        frames = [
            {"jsonrpc": "2.0", "id": 100, "method": "session/request_permission", "params": {
                "sessionId": "sid-1",
                "toolCall": {"title": "oc_read", "rawInput": {"arguments": {"path": "x"}}, "_meta": {"is_mcp_tool_call": True, "mcp": {"server": "oc", "tool": "read"}}},
                "options": opts,
            }},
            {"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "sid-1", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "hello "}},
            }},
        ]
        os.write(out_w, b"".join(json.dumps(f).encode() + b"\n" for f in frames))
        reply1 = json.loads(os.read(in_r, 4096).decode())
        self.assertEqual(reply1["result"]["outcome"]["optionId"], "allow")
        driver.clear_permission_in_flight()
        os.write(out_w, (
            json.dumps({"jsonrpc": "2.0", "id": 101, "method": "session/request_permission", "params": {
                "sessionId": "sid-1", "toolCall": {"title": "Run list_resources?"}, "options": opts,
            }}).encode() + b"\n"
            + json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {
                "sessionId": "sid-1", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "world"}},
            }}).encode() + b"\n"
            + json.dumps({"jsonrpc": "2.0", "id": 5, "result": {"stopReason": "end_turn"}}).encode() + b"\n"
        ))
        reply2 = json.loads(os.read(in_r, 4096).decode())
        self.assertEqual(reply2["result"]["outcome"]["optionId"], "deny")
        self.assertTrue(done_ev.wait(2.0))
        driver.join(timeout=2.0)
        self.assertEqual(completed, ["hello world"])
        self.assertEqual(res_hooks, ["renew"])
        self.assertEqual(faults, [])

        client2, in_r2, out_w2 = self._pipe_client()
        driver2 = lac.AcpTurnDriver(
            client2, session_id="sid-2", prompt_req_id=6, on_complete=lambda _t: None, on_fault=lambda _e: None,
        )

        def _respond_cancel():
            msg = json.loads(os.read(in_r2, 4096).decode())
            self.assertEqual(msg["method"], "session/cancel")
            os.write(out_w2, (
                b'{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sid-2","update":{"sessionUpdate":"plan"}}}\n'
                b'{"jsonrpc":"2.0","id":6,"result":{"stopReason":"cancelled"}}\n'
            ))

        tc = threading.Thread(target=_respond_cancel, daemon=True)
        tc.start()
        self.assertTrue(driver2.request_cancel(timeout_s=2.0))
        tc.join(timeout=2.0)

        client3, _in_r3, _out_w3 = self._pipe_client()
        driver3 = lac.AcpTurnDriver(
            client3, session_id="sid-3", prompt_req_id=7, on_complete=lambda _t: None, on_fault=lambda _e: None,
        )
        self.assertFalse(driver3.request_cancel(timeout_s=0.05))
        driver3.join(timeout=2.0)

        client4, in_r4, out_w4 = self._pipe_client()
        f4 = []
        ev4 = threading.Event()
        driver4 = lac.AcpTurnDriver(
            client4, session_id="sid-4", prompt_req_id=8, on_complete=lambda _t: None,
            on_fault=lambda exc: (f4.append(exc), ev4.set()),
        )
        os.write(out_w4, json.dumps({
            "jsonrpc": "2.0", "id": 200, "method": "session/request_permission",
            "params": {"sessionId": "sid-4", "toolCall": {"title": "Bash"}, "options": opts},
        }).encode() + b"\n")
        self.assertTrue(ev4.wait(2.0))
        driver4.join(timeout=2.0)
        self.assertIsInstance(f4[0], lac.AcpToolFaultError)
        self.assertEqual(json.loads(os.read(in_r4, 4096).decode())["result"]["outcome"]["optionId"], "deny")

        for payload, expected_exc in (
            (b'{"jsonrpc":"2.0","id":9,"result":{"stopReason":"max_tokens"}}\n', lac.AcpUpstreamError),
            (b'{"jsonrpc":"2.0","id":999,"result":{"stopReason":"end_turn"}}\n', lac.LiveAcpError),
        ):
            c_err, _ir, ow = self._pipe_client()
            got = []
            ev = threading.Event()
            d_err = lac.AcpTurnDriver(
                c_err, session_id="sid-e", prompt_req_id=9, on_complete=lambda _t: None,
                on_fault=lambda exc: (got.append(exc), ev.set()),
            )
            os.write(ow, payload)
            self.assertTrue(ev.wait(2.0))
            d_err.join(timeout=2.0)
            self.assertIsInstance(got[0], expected_exc)

        c_nb, _ir_nb, ow_nb = self._pipe_client()
        d_nb = lac.AcpTurnDriver(c_nb, session_id="sid-nb", prompt_req_id=10, on_complete=lambda _t: None, on_fault=lambda _e: None)
        d_nb.stop()
        d_nb.join(timeout=2.0)
        self.assertIsNone(d_nb._read_next_frame_nonblocking())
        os.write(ow_nb, b'{"partial":')
        self.assertIsNone(d_nb._read_next_frame_nonblocking())
        with patch.object(lac.os, "read", side_effect=OSError("bad fd")), self.assertRaises(lac.LiveAcpError):
            d_nb._read_next_frame_nonblocking()
        with patch.object(lac.os, "read", return_value=b""), self.assertRaises(lac.LiveAcpError):
            d_nb._read_next_frame_nonblocking()
        with patch.object(lac, "_FRAME_LIMIT", 5), patch.object(lac.os, "read", return_value=b"123456"), self.assertRaises(lac.LiveAcpError):
            c_nb._buffer.clear()
            d_nb._read_next_frame_nonblocking()

        c_hup, _ir_h, _ow_h = self._pipe_client()
        f_hup = []
        ev_hup = threading.Event()
        fake_poll = SimpleNamespace(register=lambda *_a: None, poll=lambda _ms: [(c_hup._output, _sel.POLLHUP)])
        d_hup = lac.AcpTurnDriver(
            c_hup, session_id="sid-h", prompt_req_id=11, on_complete=lambda _t: None,
            on_fault=lambda exc: (f_hup.append(exc), ev_hup.set()),
            poll_factory=lambda: fake_poll,
        )
        self.assertTrue(ev_hup.wait(2.0))
        d_hup.join(timeout=2.0)
        self.assertIsInstance(f_hup[0], lac.LiveAcpError)

        c_cerr, _ir_ce, _ow_ce = self._pipe_client()
        fake_poll_ce = SimpleNamespace(register=lambda *_a: None, poll=lambda _ms: [(c_cerr._output, _sel.POLLHUP)])
        d_ce = lac.AcpTurnDriver(
            c_cerr, session_id="sid-ce", prompt_req_id=12, on_complete=lambda _t: None, on_fault=lambda _e: None,
            poll_factory=lambda: fake_poll_ce,
        )
        self.assertFalse(d_ce.request_cancel(timeout_s=1.0))

    def test_mcp_bridge_and_turn_driver_remaining_branch_edges(self):
        from collections import Counter
        import json
        from pathlib import Path
        import select as _sel
        import shutil
        import tempfile
        import threading
        from oc_google import live_acp_client as lac
        from oc_google import mcp_bridge as mb

        # 1. mcp_bridge branch edges:
        #    - arm_next_sequential_call when empty (306->exit)
        #    - _serve TimeoutError continue then OSError exit (345)
        #    - duplicate identical call count 2 -> 1 (464->466)
        #    - _handle_tool_call resume_event.wait returns False once while _stop unset, then True (479->478)
        root = Path(tempfile.mkdtemp(prefix="oc-mcp-edge-"))
        self.addCleanup(shutil.rmtree, root, True)
        calls: list[mb.PendingMcpCall] = []
        srv = mb.VirtualMcpBridgeServer(
            sock_path=root / "mcp.sock",
            on_tool_call=calls.append,
            on_fault=lambda _f: None,
            canary_fn=lambda: (),
            peer_admitter=lambda *_a, **_kw: SimpleNamespace(__enter__=lambda s: SimpleNamespace(active=lambda: True), __exit__=lambda *_x: False),
        )
        self.addCleanup(srv.close)
        srv.arm_next_sequential_call()  # empty pending_calls -> False branch
        srv.arm_step_calls(Counter({("read", '{"path":"a"}'): 2}))
        pending1 = srv._admit_tool_call({"name": "read", "arguments": {"path": "a"}})
        self.assertEqual(srv.remaining_calls(), 1)
        srv.arm_next_sequential_call()  # in-flight non-None -> False branch
        srv.clear_step_calls()
        self.assertEqual(pending1.opencode_name, "read")

        # _serve TimeoutError -> continue -> OSError -> return
        seq = iter([TimeoutError("idle"), OSError("closed")])
        def _raise_accept():
            raise next(seq)
        srv._stop.clear()
        with patch.object(srv, "_listener", SimpleNamespace(accept=_raise_accept, close=lambda: None)):
            srv._serve()
        srv._stop.set()

        # _handle_tool_call wait returns False once then True
        class _OnceFalseEvent:
            def __init__(self):
                self._n = 0

            def wait(self, _t):
                self._n += 1
                return self._n >= 2

            def set(self):
                pass

        srv._stop.clear()
        srv.arm_step_calls(Counter({("echo", "{}"): 1}))

        def _on_call_fake(p: mb.PendingMcpCall):
            p.resume_event = _OnceFalseEvent()  # type: ignore[assignment]
            p.result_text = "ok-after-poll"

        srv._on_tool_call = _on_call_fake
        resp = srv._handle_tool_call(7, {"name": "echo", "arguments": {}}, session_id="sid-e")
        self.assertIn(b"ok-after-poll", resp or b"")
        srv._stop.set()

        # 2. live_acp_client branch edges:
        #    - _extract_resource_tool_name with non-str title
        self.assertIsNone(lac._extract_resource_tool_name({"title": 123}))
        #    - _consume_counter_key count 2 -> 1 (non-zero branch)
        c_dup = Counter({("read", '{"path":"a"}'): 2})
        lac._consume_counter_key(c_dup, ("read", '{"path":"a"}'))
        self.assertEqual(c_dup[("read", '{"path":"a"}')], 1)
        #    - _handle_permission_frame unauthorized without reject_once option (reject_id is None)
        c_nr, _ir_nr, ow_nr = self._pipe_client()
        f_nr = []
        ev_nr = threading.Event()
        d_nr = lac.AcpTurnDriver(
            c_nr, session_id="sid-nr", prompt_req_id=20, on_complete=lambda _t: None,
            on_fault=lambda exc: (f_nr.append(exc), ev_nr.set()),
        )
        os.write(ow_nr, json.dumps({
            "jsonrpc": "2.0", "id": 300, "method": "session/request_permission",
            "params": {"sessionId": "sid-nr", "toolCall": {"title": "Bash"}, "options": []},
        }).encode() + b"\n")
        self.assertTrue(ev_nr.wait(2.0))
        d_nr.join(timeout=2.0)
        self.assertIsInstance(f_nr[0], lac.AcpToolFaultError)

        #    - _handle_frame with empty delta (ignored/tool_call update) and completion via POLLIN path
        c_pi, _ir_pi, ow_pi = self._pipe_client()
        done_pi = threading.Event()
        comp_pi = []
        d_pi = lac.AcpTurnDriver(
            c_pi, session_id="sid-pi", prompt_req_id=21,
            on_complete=lambda txt: (comp_pi.append(txt), done_pi.set()),
            on_fault=lambda _e: done_pi.set(),
        )
        os.write(ow_pi, json.dumps({
            "jsonrpc": "2.0", "method": "session/update",
            "params": {"sessionId": "sid-pi", "update": {"sessionUpdate": "tool_call", "toolCallId": "tc1"}},
        }).encode() + b"\n")
        # Send end_turn as a separate write after a brief pause so POLLIN branch (not pre-buffered) returns True.
        time.sleep(0.02)
        os.write(ow_pi, b'{"jsonrpc":"2.0","id":21,"result":{"stopReason":"end_turn"}}\n')
        self.assertTrue(done_pi.wait(2.0))
        d_pi.join(timeout=2.0)
        self.assertEqual(comp_pi, [""])

        #    - _process_poll_events with mask=0 (neither POLLIN nor POLLHUP/ERR/NVAL)
        c_m0, _ir_m0, _ow_m0 = self._pipe_client()
        d_m0 = lac.AcpTurnDriver(c_m0, session_id="sid-m0", prompt_req_id=22, on_complete=lambda _t: None, on_fault=lambda _e: None)
        d_m0.stop()
        d_m0.join(timeout=2.0)
        self.assertFalse(d_m0._process_poll_events([(c_m0._output, 0)], cancelling=False))

        #    - cancel_sent=True exception path (pipe closes AFTER cancel_sent=True -> _cancel_done.set())
        c_ce2, _ir_ce2, _ow_ce2 = self._pipe_client()
        cancel_dispatched = threading.Event()
        real_send_cancel = c_ce2.send_cancel

        def _track_cancel(sid, *, deadline):
            real_send_cancel(sid, deadline=deadline)
            cancel_dispatched.set()

        c_ce2.send_cancel = _track_cancel  # type: ignore[method-assign]

        def _poll_after_cancel(_ms):
            if cancel_dispatched.is_set():
                return [(c_ce2._output, _sel.POLLHUP)]
            return []

        fake_poll_ce2 = SimpleNamespace(register=lambda *_a: None, poll=_poll_after_cancel)
        d_ce2 = lac.AcpTurnDriver(
            c_ce2, session_id="sid-ce2", prompt_req_id=23, on_complete=lambda _t: None, on_fault=lambda _e: None,
            poll_factory=lambda: fake_poll_ce2,
        )
        self.assertFalse(d_ce2.request_cancel(timeout_s=2.0))
        d_ce2.join(timeout=2.0)

        # 3. Hardening checks: lone surrogates, bool JSON-RPC IDs, and prompt_blocked error message.
        self.assertEqual(mb.bound_mcp_result_text("cut \ud83d ok \U0001f600"), "cut \ufffd ok \U0001f600")
        with self.assertRaises(mb.McpBridgeFault):
            mb.canonicalize_mcp_args({"p": "\ud800"})
        with self.assertRaisesRegex(mb.McpBridgeFault, "JSON-RPC id"):
            srv._dispatch_rpc({"jsonrpc": "2.0", "id": True, "method": "ping"}, session_id="sid-e")
        with self.assertRaisesRegex(mb.McpBridgeFault, "JSON-RPC id"):
            srv._dispatch_rpc({"jsonrpc": "2.0", "id": "bad\ud800", "method": "ping"}, session_id="sid-e")
        self.assertIsNotNone(srv._dispatch_rpc({"jsonrpc": "2.0", "id": "req-str-1", "method": "ping"}, session_id="sid-e"))
        init_res = srv._initialize_result({"params": {"protocolVersion": "bad\ud800"}})
        self.assertEqual(init_res["protocolVersion"], "2025-03-26")

        from oc_google.metadata_destination import InferenceForwardReceipt, parse_inference_sse_receipt
        from oc_google.metadata_ingress import TurnPermit
        p_blk = TurnPermit(expected_model="gemini-2.5-pro")
        p_blk.receipt = InferenceForwardReceipt(
            status=200, raw_sse=b"", complete_200_sse=False, finish_reason=None,
            prompt_tokens=8, candidates_tokens=0, thoughts_tokens=0, total_tokens=8,
            saw_function_call=False, saw_malformed_frame=False, prompt_blocked=True,
        )
        with self.assertRaisesRegex(lac.AcpUpstreamError, "Google declined this prompt"):
            lac._verify_turn_receipt(p_blk)

        # Extra unknown key inside functionCall (e.g. willContinue) logs the sanitized key name and raises
        # AcpUpstreamError (NOT AcpToolFaultError, zero strike), while a clean unallowed tool call still raises AcpToolFaultError.
        sse_will_continue = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":['
            b'{"functionCall":{"name":"mcp_oc_read","args":{"path":"x"},"willContinue":true}}'
            b']},"finishReason":"STOP"}]}}\r\n\r\n'
        )
        with self.assertLogs("oc_google.metadata_destination", level="WARNING") as fc_logs:
            rec_wc = parse_inference_sse_receipt(200, sse_will_continue, allow_function_calls=True)
        self.assertTrue(rec_wc.malformed_function_call)
        self.assertEqual(rec_wc.unknown_part_key, "willContinue")
        self.assertIn("willContinue", "\n".join(fc_logs.output))
        p_wc = TurnPermit(expected_model="gemini-2.5-pro")
        p_wc.receipt = rec_wc
        with self.assertRaisesRegex(lac.AcpUpstreamError, "malformed functionCall"):
            lac._verify_turn_receipt(p_wc)
        # Clean disallowed functionCall (malformed_function_call=False, saw_function_call=True) still raises AcpToolFaultError.
        sse_disallowed = (
            b'data: {"response":{"candidates":[{"content":{"role":"model","parts":['
            b'{"functionCall":{"name":"run_command","args":{"cmd":"ls"}}}'
            b']},"finishReason":"STOP"}]}}\r\n\r\n'
        )
        p_dis = TurnPermit(expected_model="gemini-2.5-pro")
        p_dis.receipt = parse_inference_sse_receipt(200, sse_disallowed)
        with self.assertRaises(lac.AcpToolFaultError):
            lac._verify_turn_receipt(p_dis)

        # LiveAcpClient rejects bool JSON-RPC id (True != 1) cleanly.
        c_bool, _ir_b, ow_b = self._pipe_client()
        os.write(ow_b, b'{"jsonrpc":"2.0","id":true,"result":{"stopReason":"end_turn"}}\n')
        with self.assertRaisesRegex(lac.LiveAcpError, "Unexpected standalone Google ACP response id"):
            c_bool._read_reply(1, time.monotonic() + 2.0)

    def test_pr1c2_r2_security_and_general_regressions(self):
        from collections import Counter
        import json
        from pathlib import Path
        import select as _sel
        import shutil
        import tempfile
        import threading
        from oc_google import live_acp_client as lac
        from oc_google import mcp_bridge as mb

        # P1-1: strict ASCII request line, RFC 9112 headers (no whitespace before ':', ASCII values),
        # and strict raw-bytes bearer comparison (no errors='ignore').
        good_body = b"{}"
        for bad_head in (
            b"P\xffOST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18765\r\nAuthorization: Bearer tok-123\r\nContent-Type: application/json\r\nContent-Length: 2",
            b"POST /\x80mcp HTTP/1.1\r\nHost: 127.0.0.1:18765\r\nAuthorization: Bearer tok-123\r\nContent-Type: application/json\r\nContent-Length: 2",
            b"POST /mcp HTTP/1.1\r\nHost : 127.0.0.1:18765\r\nAuthorization: Bearer tok-123\r\nContent-Type: application/json\r\nContent-Length: 2",
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18765\r\nAuthorization: Bearer \xff\xfetok-123\x80\r\nContent-Type: application/json\r\nContent-Length: 2",
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18765\r\nAuthorization: Bearer tok-123\r\nX-Extra: \xff\r\nContent-Type: application/json\r\nContent-Length: 2",
        ):
            with self.assertRaises(mb.McpBridgeFault):
                mb.parse_mcp_http_request(bad_head, good_body, expected_port=18765, expected_token="tok-123")
        with self.assertRaises(mb.McpBridgeFault):
            mb.parse_mcp_http_request(
                b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:18765\r\nAuthorization: Bearer tok\r\nContent-Type: application/json\r\nContent-Length: 2",
                good_body,
                expected_port=18765,
                expected_token="tok-\u00e9",
            )

        # P2-4: total monotonic deadline in _read_http_frame and bounded ASCII protocolVersion.
        now = [100.0]

        class _SlowSock:
            def __init__(self):
                self.timeouts: list[float] = []

            def settimeout(self, t: float) -> None:
                self.timeouts.append(t)

            def recv(self, _n: int) -> bytes:
                now[0] += 3.0
                return b"POST /mcp HTTP/1.1\r\n"

        with self.assertRaises(mb.McpBridgeFault):
            mb._read_http_frame(_SlowSock(), clock=lambda: now[0])  # type: ignore[arg-type]

        root = Path(tempfile.mkdtemp(prefix="oc-mcp-r2-"))
        self.addCleanup(shutil.rmtree, root, True)
        canary = b"SECRET_BOUNDARY_CANARY_42_XYZ"
        srv = mb.VirtualMcpBridgeServer(
            sock_path=root / "mcp.sock",
            on_tool_call=lambda _p: None,
            on_fault=lambda _f: None,
            canary_fn=lambda: (canary,),
            peer_admitter=lambda *_a, **_kw: SimpleNamespace(__enter__=lambda s: SimpleNamespace(active=lambda: True), __exit__=lambda *_x: False),
        )
        self.addCleanup(srv.close)
        self.assertEqual(srv._initialize_result({"params": {"protocolVersion": "a" * 65}})["protocolVersion"], "2025-03-26")
        self.assertEqual(srv._initialize_result({"params": {"protocolVersion": "2025\x00"}})["protocolVersion"], "2025-03-26")
        self.assertEqual(srv._initialize_result({"params": {"protocolVersion": "2025-06-18"}})["protocolVersion"], "2025-06-18")

        # P2-1: canary straddling 48,000-byte truncation cutoff trips canary_hit=True BEFORE truncation,
        # and _on_tool_call exceptions always clear _in_flight_call.
        srv._stop.clear()
        srv.arm_step_calls(Counter({("read", '{"path":"big"}'): 1}))

        def _set_straddling_canary(pending: mb.PendingMcpCall) -> None:
            pending.result_text = ("a" * 47_950) + canary.decode("ascii")
            pending.resume_event.set()

        srv._on_tool_call = _set_straddling_canary
        with self.assertRaises(mb.McpBridgeFault) as cm_canary:
            srv._handle_tool_call(1, {"name": "read", "arguments": {"path": "big"}}, session_id="sid-r2")
        self.assertTrue(cm_canary.exception.canary_hit)
        self.assertIsNone(srv._in_flight_call)

        srv.arm_step_calls(Counter({("read", '{"path":"boom"}'): 1}))

        def _boom(_pending: mb.PendingMcpCall) -> None:
            raise RuntimeError("callback crash")

        srv._on_tool_call = _boom
        with self.assertRaisesRegex(RuntimeError, "callback crash"):
            srv._handle_tool_call(2, {"name": "read", "arguments": {"path": "boom"}}, session_id="sid-r2")
        self.assertIsNone(srv._in_flight_call)
        srv._stop.set()

        # P2-2: bool/None/empty/lone-surrogate permission req_id and lone-surrogate optionId rejected cleanly;
        # _send_fault_reject never masks AcpToolFaultError with UnicodeEncodeError.
        opts = [
            {"optionId": "allow", "kind": "allow_once"},
            {"optionId": "deny", "kind": "reject_once"},
        ]
        self.assertIsNone(lac.find_permission_option_id([{"optionId": "deny\ud800", "kind": "reject_once"}], kind="reject_once"))
        base_perm = {
            "jsonrpc": "2.0",
            "id": "perm-str-1",
            "method": "session/request_permission",
            "params": {
                "sessionId": "sid-r2",
                "toolCall": {
                    "title": "oc_read",
                    "rawInput": {"arguments": {"path": "a"}},
                    "_meta": {"is_mcp_tool_call": True, "mcp": {"server": "oc", "tool": "read"}},
                },
                "options": opts,
            },
        }
        self.assertEqual(
            lac.evaluate_permission_request(
                base_perm,
                session_id="sid-r2",
                pending_permissions=Counter({("read", '{"path":"a"}'): 1}),
                pending_resource_denials=Counter(),
                permission_in_flight=False,
            ),
            ("allow_once", "allow"),
        )
        for bad_id in (True, False, None, "", "bad\ud800"):
            bad_frame = json.loads(json.dumps(base_perm))
            bad_frame["id"] = bad_id
            with self.assertRaises(lac.AcpToolFaultError):
                lac.evaluate_permission_request(
                    bad_frame,
                    session_id="sid-r2",
                    pending_permissions=Counter({("read", '{"path":"a"}'): 1}),
                    pending_resource_denials=Counter(),
                    permission_in_flight=False,
                )

        # P2-3: non-dict rawInput refused, omitted rawInput matches ONLY (tool_name, '{}'), never non-empty args.
        non_dict_raw = json.loads(json.dumps(base_perm))
        non_dict_raw["params"]["toolCall"]["rawInput"] = "not-a-dict"
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(
                non_dict_raw,
                session_id="sid-r2",
                pending_permissions=Counter({("read", '{"path":"a"}'): 1}),
                pending_resource_denials=Counter(),
                permission_in_flight=False,
            )
        omitted_raw = json.loads(json.dumps(base_perm))
        del omitted_raw["params"]["toolCall"]["rawInput"]
        with self.assertRaises(lac.AcpToolFaultError):
            lac.evaluate_permission_request(
                omitted_raw,
                session_id="sid-r2",
                pending_permissions=Counter({("read", '{"path":"a"}'): 1}),
                pending_resource_denials=Counter(),
                permission_in_flight=False,
            )

        # Unauthorized permission with surrogate id or surrogate optionId still delivers AcpToolFaultError cleanly.
        for bad_unauth in (
            {"jsonrpc": "2.0", "id": "bad\ud800", "method": "session/request_permission",
             "params": {"sessionId": "sid-u", "toolCall": {"title": "Bash"}, "options": opts}},
            {"jsonrpc": "2.0", "id": 401, "method": "session/request_permission",
             "params": {"sessionId": "sid-u", "toolCall": {"title": "Bash"},
                        "options": [{"optionId": "deny\ud800", "kind": "reject_once"}]}},
        ):
            c_u, _ir_u, ow_u = self._pipe_client()
            f_u: list[BaseException] = []
            ev_u = threading.Event()
            d_u = lac.AcpTurnDriver(
                c_u, session_id="sid-u", prompt_req_id=30, on_complete=lambda _t: None,
                on_fault=lambda exc: (f_u.append(exc), ev_u.set()),
            )
            os.write(ow_u, (json.dumps(bad_unauth, ensure_ascii=True) + "\n").encode("ascii"))
            self.assertTrue(ev_u.wait(2.0))
            d_u.join(timeout=2.0)
            self.assertIsInstance(f_u[0], lac.AcpToolFaultError)

        # P2-3: forbidden fs/ method emitted while cancelling=True still trips AcpToolFaultError & wakes cancel.
        self.assertFalse(lac._is_forbidden_native_method(123))
        c_fc, in_r_fc, ow_fc = self._pipe_client()
        f_fc: list[BaseException] = []
        ev_fc = threading.Event()
        d_fc = lac.AcpTurnDriver(
            c_fc, session_id="sid-fc", prompt_req_id=31, on_complete=lambda _t: None,
            on_fault=lambda exc: (f_fc.append(exc), ev_fc.set()),
        )

        def _send_forbidden_on_cancel():
            msg = json.loads(os.read(in_r_fc, 4096).decode())
            self.assertEqual(msg["method"], "session/cancel")
            os.write(ow_fc, b'{"jsonrpc":"2.0","id":500,"method":"fs/read_text_file","params":{"path":"/etc/passwd"}}\n')

        t_fc = threading.Thread(target=_send_forbidden_on_cancel, daemon=True)
        t_fc.start()
        self.assertFalse(d_fc.request_cancel(timeout_s=2.0))
        t_fc.join(timeout=2.0)
        self.assertTrue(ev_fc.wait(2.0))
        d_fc.join(timeout=2.0)
        self.assertIsInstance(f_fc[0], lac.AcpToolFaultError)

        # General P3-1: if send_cancel raises (e.g. broken stdin pipe), request_cancel does not hang
        # and on_fault is NOT spuriously called.
        c_sc, _ir_sc, _ow_sc = self._pipe_client()
        f_sc: list[BaseException] = []

        def _boom_cancel(_sid: str, *, deadline: float) -> None:
            raise lac.LiveAcpError("broken pipe")

        c_sc.send_cancel = _boom_cancel  # type: ignore[method-assign]
        fake_poll_sc = SimpleNamespace(register=lambda *_a: None, poll=lambda _ms: [])
        d_sc = lac.AcpTurnDriver(
            c_sc, session_id="sid-sc", prompt_req_id=32, on_complete=lambda _t: None,
            on_fault=f_sc.append,
            poll_factory=lambda: fake_poll_sc,
        )
        t0 = time.monotonic()
        self.assertFalse(d_sc.request_cancel(timeout_s=1.0))
        self.assertLess(time.monotonic() - t0, 0.5)
        d_sc.join(timeout=2.0)
        self.assertEqual(f_sc, [])


if __name__ == "__main__":
    unittest.main()
