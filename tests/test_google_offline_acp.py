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


if __name__ == "__main__":
    unittest.main()
