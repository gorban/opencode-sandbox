"""Offline Claude native fixture protocol and dispatch controls."""

from contextlib import ExitStack
import errno
import importlib.util
import json
import os
import signal
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch

from oc_claude.native_dispatch import OfflineAuthorization, pipe_identity
from oc_claude.native_text import HolderRefused, MODEL, native_user_frame, verify_init, verify_turn


SESSION = "1e45e658-f3af-4bd0-8adc-c1200db8d020"
MESSAGE = "166ce0f9-f118-4e61-9f53-e041a71dd1c3"
GRANT = "d096a2e1ae6c46528fac43b4dab4cc95"
SECRET = "redacted-test-marker"
REFUSED = "Offline Claude holder refused the turn"


def line(data):
    return json.dumps(data).encode("utf-8") + b"\n"


def holder_fixture():
    path = Path(__file__).with_name("e2e") / "claude_native_holder.py"
    spec = importlib.util.spec_from_file_location("claude_native_holder_fixture", path)
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    return fixture


def transcript():
    usage = {"input_tokens": 7, "output_tokens": 2, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
    return [
        {"type": "stream_event", "session_id": SESSION, "event": {
            "type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"},
        }},
        {"type": "assistant", "session_id": SESSION, "parent_tool_use_id": None, "message": {
            "role": "assistant", "model": MODEL, "content": [{"type": "text", "text": "ok"}],
        }},
        {"type": "result", "subtype": "success", "is_error": False, "num_turns": 1, "session_id": SESSION,
         "stop_reason": "end_turn", "result": "ok", "user_message_uuid": MESSAGE, "usage": usage,
         "modelUsage": {MODEL: {"inputTokens": 7, "outputTokens": 2, "cacheCreationInputTokens": 0,
                               "cacheReadInputTokens": 0, "webSearchRequests": 0}}, "permission_denials": []},
    ]


class NativeTextTests(unittest.TestCase):
    def test_init_limits_tools_auth_and_model(self):
        ready = {"type": "system", "subtype": "init", "session_id": SESSION, "model": MODEL,
                 "apiKeySource": "none", "tools": [], "mcp_servers": [], "plugins": []}
        self.assertEqual(verify_init(line(ready)), SESSION)
        for field, bad in (("model", "other"), ("tools", ["Bash"]), ("apiKeySource", "apiKeyHelper"),
                           ("mcp_servers", ["extra"]), ("plugins", ["extra"]), ("session_id", "other")):
            invalid_line = line({**ready, field: bad})
            with self.subTest(field=field), self.assertRaisesRegex(HolderRefused, REFUSED):
                verify_init(invalid_line)

    def test_fixed_stdin_and_exact_ok(self):
        self.assertEqual(native_user_frame(MESSAGE), (
            b'{"type":"user","uuid":"' + MESSAGE.encode() + b'","parent_tool_use_id":null,'
            b'"message":{"role":"user","content":[{"type":"text","text":"Reply with exactly: ok"}]}}\n'
        ))
        replies = transcript()
        self.assertEqual(verify_turn(map(line, replies), SESSION, MESSAGE), replies[-1]["usage"])

    def test_invalid_encoding_and_trailing_frames_are_redacted(self):
        good = list(map(line, transcript()))
        for extra in (
            b'{"type":"result","type":"assistant"}\n', b'{"x":NaN}\n', b'{"x":"\xc3"}\n',
            b'{"x":"\\ud800"}\n', b'{"x":"a"}\r\n', b'x' * 8192 + b'\n',
            b'{"error":"' + SECRET.encode() + b'"}\n', b'{}',
        ):
            for reply in ([extra], good + [extra]):
                with self.subTest(extra=extra[:20], count=len(reply)):
                    with self.assertRaisesRegex(HolderRefused, REFUSED) as refused:
                        verify_turn(reply, SESSION, MESSAGE)
                    self.assertEqual(str(refused.exception), REFUSED)
        with self.assertRaisesRegex(HolderRefused, REFUSED):
            verify_turn(good[:-1], SESSION, MESSAGE)

    def test_events_results_and_usage_cannot_change_attribution(self):
        changes = [
            (0, {"session_id": "wrong"}),
            (0, {"event": {"type": "tool_use", "name": "Bash"}}),
            (0, {"type": "system", "subtype": "api_retry"}),
            (1, {"message": {"role": "assistant", "model": MODEL, "content": [{"type": "text", "text": "ok\n"}]}}),
            (2, {"user_message_uuid": SESSION}),
            (2, {"num_turns": True}),
            (2, {"modelUsage": {"other": {}}}),
            (2, {"permission_denials": [{"name": "Bash"}]}),
            (2, {"usage": {"input_tokens": -1}}),
        ]
        for position, fields in changes:
            replies = transcript()
            replies[position].update(fields)
            encoded = list(map(line, replies))
            with self.subTest(fields=fields), self.assertRaisesRegex(HolderRefused, REFUSED):
                verify_turn(encoded, SESSION, MESSAGE)


@unittest.skipUnless(hasattr(os, "pidfd_open"), "requires Linux pidfds")
class NativeDispatchTests(unittest.TestCase):
    def setUp(self):
        self.stack = self.enterContext(ExitStack())
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.owner_fd = os.pidfd_open(os.getpid())
        self.stack.callback(os.close, self.owner_fd)
        self.read_fd, self.write_fd = self.pipe()
        self.stdin_identity = pipe_identity(self.write_fd, os.O_WRONLY)

    def pipe(self):
        read_fd, write_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.stack.callback(os.close, read_fd)
        self.stack.callback(os.close, write_fd)
        return read_fd, write_fd

    def authorization(self, binding=b"canonical scope"):
        return OfflineAuthorization(self.directory, GRANT, binding, time.monotonic() + 10)

    def send(self, grant, check=lambda: True, holder=None, stopped=lambda: False):
        grant.send(native_user_frame(MESSAGE), owner_fd=self.owner_fd, holder_fd=holder or self.owner_fd,
                   stdin_fd=self.write_fd, stdin_identity=self.stdin_identity, check_binding=check, stopped=stopped)

    def no_write(self):
        with self.assertRaises(BlockingIOError):
            os.read(self.read_fd, 4096)

    def restart_refused(self, *args):
        with self.assertRaisesRegex(HolderRefused, REFUSED), self.authorization(*args):
            self.fail("the same authorization restarted")

    def test_durable_write_and_restart_refusal(self):
        with self.authorization() as grant:
            self.send(grant)
            self.assertEqual(os.read(self.read_fd, 8192), native_user_frame(MESSAGE))
            sent = json.loads((self.directory / GRANT / "possibly-sent").read_text())
            self.assertEqual(sent["authorization"], GRANT)
            self.assertEqual(sent["request_size"], len(native_user_frame(MESSAGE)))
            with self.assertRaisesRegex(HolderRefused, REFUSED):
                self.send(grant)
            self.no_write()
        for binding in (b"canonical scope", b"different job", b"replacement owner", b"new epoch", b"alias"):
            with self.subTest(binding=binding):
                self.restart_refused(binding)

    def test_incomplete_claim_publication_holds_after_restart(self):
        with self.authorization() as grant:
            real_publish = grant._publish

            def failed(name, data):
                if name == "possibly-sent":
                    raise OSError(errno.EIO, SECRET)
                return real_publish(name, data)

            with patch.object(grant, "_publish", side_effect=failed), self.assertRaisesRegex(HolderRefused, REFUSED):
                self.send(grant)
            self.assertTrue(grant.spent)
            self.no_write()
        self.assertFalse((self.directory / GRANT / "possibly-sent").exists())
        self.restart_refused()

    def test_sticky_stop_after_claim_forbids_write(self):
        with self.authorization() as grant:
            publisher = grant._publish

            def stop(name, data):
                publisher(name, data)
                grant.cancel()

            with patch.object(grant, "_publish", side_effect=stop), self.assertRaisesRegex(HolderRefused, REFUSED):
                self.send(grant)
            self.no_write()
            self.assertTrue((self.directory / GRANT / "possibly-sent").exists())

    def test_real_sigterm_inside_final_evidence_writes_no_bytes(self):
        stop = False
        samples = 0

        def latch(_signum, _frame):
            nonlocal stop
            stop = True

        def evidence():
            nonlocal samples
            samples += 1
            if samples == 2:
                self.assertTrue((self.directory / GRANT / "possibly-sent").is_file())
                signal.raise_signal(signal.SIGTERM)
            return True

        previous = signal.signal(signal.SIGTERM, latch)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        with self.authorization() as grant:
            with self.assertRaisesRegex(HolderRefused, REFUSED):
                self.send(grant, check=evidence, stopped=lambda: stop)
            self.assertTrue(stop and samples == 2)
            self.no_write()
        self.restart_refused()

    def test_real_sigterm_during_binding_publication_sends_no_admission_marker(self):
        fixture = holder_fixture()
        stopped = False

        def latch(_signum, _frame):
            nonlocal stopped
            stopped = True

        previous = signal.signal(signal.SIGTERM, latch)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        journal = self.directory / "journal"
        journal.mkdir(mode=0o700)
        stderr, _ = self.pipe()
        io = (self.write_fd, self.read_fd, stderr)
        channel = Mock()
        publish = OfflineAuthorization._publish

        def interrupted_publish(grant, name, data):
            publish(grant, name, data)
            if name == "binding":
                signal.raise_signal(signal.SIGTERM)

        deadline = time.monotonic() + 10
        with (patch.object(OfflineAuthorization, "_publish", interrupted_publish),
              patch.object(fixture, "bounded_receive", side_effect=HolderRefused())):
            with self.assertRaisesRegex(HolderRefused, REFUSED):
                fixture.owner_turn(None, self.directory, io, channel, "ordinary", GRANT,
                                   deadline, lambda: stopped)
        self.assertTrue(stopped)
        channel.send.assert_not_called()
        self.assertTrue(journal.joinpath(GRANT, "binding").is_file())
        self.assertFalse(journal.joinpath(GRANT, "possibly-sent").exists())
        restart = OfflineAuthorization(journal, GRANT, b"synthetic", time.monotonic() + 10)
        with self.assertRaisesRegex(HolderRefused, REFUSED), restart:
            self.fail("cancelled pre-admission restarted")

    def test_custodian_samples_stop_before_clone_and_both_release_writes(self):
        fixture = holder_fixture()
        profile = self.directory / "profile"
        profile.touch()
        stopped = False

        def latch(_signum, _frame):
            nonlocal stopped
            stopped = True

        def interrupt(*_args, **_kwargs):
            signal.raise_signal(signal.SIGTERM)

        previous = signal.signal(signal.SIGTERM, latch)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        cut_points = {
            "before clone": ("bounded_receive", [b"admitted", b"armed"], []),
            "before first release": ("put_uid_map", [b"admitted", b"armed"], []),
            "before second release": ("process_evidence", [b"admitted", b"armed"], [call(24, b"1")]),
        }
        for name, (point, packets, expected_writes) in cut_points.items():
            with self.subTest(name=name), ExitStack() as stack:
                stopped = False
                leaf = Mock()
                leaf.empty.return_value = True
                fake_os = Mock()
                fake_os.fstat.return_value = profile.stat()
                fake_os.write.return_value = 1
                fake_channel = Mock()
                fake_channel.send.side_effect = HolderRefused()
                for function, value in (
                    ("os", fake_os), ("pipe_identity", Mock(return_value=(1, 1))),
                    ("freeze_fd", Mock(return_value=31)), ("live", Mock(return_value=True)),
                    ("stage_ready", Mock(return_value=True)), ("retire", Mock(return_value=-9)),
                    ("mounts", Mock()), ("put_uid_map", Mock()), ("process_evidence", Mock()),
                ):
                    stack.enter_context(patch.object(fixture, function, value))
                stack.enter_context(patch.object(fixture.socket, "send_fds"))
                clone = stack.enter_context(patch.object(fixture, "start_native", return_value=(33, 34)))
                receive = stack.enter_context(patch.object(fixture, "bounded_receive", side_effect=packets))
                if point == "bounded_receive":
                    def cancelled_packet(*_args):
                        interrupt()
                        return b"admitted"

                    receive.side_effect = cancelled_packet
                else:
                    getattr(fixture, point).side_effect = interrupt
                deadline = time.monotonic() + 10
                with self.assertRaisesRegex(HolderRefused, REFUSED):
                    fixture.custodian(None, leaf, self.directory, profile, (20, 21, 22),
                                      (23, 24, 25, 26), fake_channel, None, 27, "ordinary",
                                      deadline, lambda: stopped)
                self.assertTrue(stopped)
                self.assertEqual(clone.call_count, int(point != "bounded_receive"))
                self.assertEqual(fake_os.write.call_args_list, expected_writes)
                fake_channel.send.assert_not_called()

    def test_real_sigterm_during_settlement_readback_refuses_success(self):
        stopped = False

        def latch(_signum, _frame):
            nonlocal stopped
            stopped = True

        previous = signal.signal(signal.SIGTERM, latch)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        usage = transcript()[-1]["usage"]
        possibly_sent = self.directory / GRANT / "possibly-sent"
        settled = self.directory / GRANT / "settled"
        with self.authorization() as grant:
            keepalive_read, keepalive_write = os.pipe2(os.O_CLOEXEC)
            pid = os.fork()
            if pid == 0:
                os.close(keepalive_write)
                os._exit(0 if os.read(keepalive_read, 1) == b"" else 1)
            os.close(keepalive_read)
            try:
                holder = os.pidfd_open(pid)
                self.stack.callback(os.close, holder)
                self.send(grant, holder=holder)
            finally:
                os.close(keepalive_write)
                _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            claim = possibly_sent.read_bytes()
            readback = grant._readback

            def stop_in_readback(name, data, expected=None):
                readback(name, data, expected)
                if name == "settled":
                    signal.raise_signal(signal.SIGTERM)

            with patch.object(grant, "_readback", side_effect=stop_in_readback):
                with self.assertRaisesRegex(HolderRefused, REFUSED):
                    grant.settle(usage, holder_fd=holder, retirement_verified=lambda: True,
                                 stopped=lambda: stopped)
            self.assertTrue(stopped)
            self.assertTrue(settled.is_file())
            self.assertEqual(possibly_sent.read_bytes(), claim)
            with self.assertRaisesRegex(HolderRefused, REFUSED):
                grant.settle(usage, holder_fd=holder, retirement_verified=lambda: True,
                             stopped=lambda: stopped)
        self.restart_refused()

    def test_stop_pending_in_final_mask_writes_no_bytes(self):
        stopped = False

        def latch(_signum, _frame):
            nonlocal stopped
            stopped = True

        def stop_during_final_sample():
            if signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, set()):
                signal.raise_signal(signal.SIGTERM)
                self.assertIn(signal.SIGTERM, signal.sigpending())
            return stopped

        previous = signal.signal(signal.SIGTERM, latch)
        self.addCleanup(signal.signal, signal.SIGTERM, previous)
        with self.authorization() as grant:
            with self.assertRaisesRegex(HolderRefused, REFUSED):
                self.send(grant, stopped=stop_during_final_sample)
            self.assertTrue(stopped)
            self.no_write()
        self.restart_refused()

    def test_substituted_pipe_after_claim_forbids_write(self):
        with self.authorization() as grant:
            publisher = grant._publish
            second_read, second_write = self.pipe()

            def replace(name, data):
                publisher(name, data)
                os.dup2(second_write, self.write_fd)

            with patch.object(grant, "_publish", side_effect=replace), self.assertRaisesRegex(HolderRefused, REFUSED):
                self.send(grant)
            with self.assertRaises(BlockingIOError):
                os.read(second_read, 4096)

    def test_negative_syscall_result_is_never_retried(self):
        with self.authorization() as grant:
            with patch("oc_claude.native_dispatch._WRITE", return_value=-1) as write:
                with self.assertRaisesRegex(HolderRefused, REFUSED):
                    self.send(grant)
                write.assert_called_once()
            with self.assertRaisesRegex(HolderRefused, REFUSED):
                self.send(grant)
            self.no_write()

    def test_blocked_pipe_fails_without_reissue(self):
        while True:
            try:
                os.write(self.write_fd, b"x" * 4096)
            except BlockingIOError:
                break
        with self.authorization() as grant:
            for _ in range(2):
                with self.assertRaisesRegex(HolderRefused, REFUSED):
                    self.send(grant)
            drained = bytearray()
            while True:
                try:
                    drained.extend(os.read(self.read_fd, 4096))
                except BlockingIOError:
                    break
            self.assertTrue(drained and set(drained) == {ord("x")})

    def test_dead_holder_forbids_any_claim(self):
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        dead = os.pidfd_open(pid)
        self.stack.callback(os.close, dead)
        os.waitpid(pid, 0)
        with self.authorization() as grant:
            with self.assertRaisesRegex(HolderRefused, REFUSED):
                self.send(grant, holder=dead)
            self.assertFalse((self.directory / GRANT / "possibly-sent").exists())
            self.no_write()


class StageReadyTests(unittest.TestCase):
    def test_stage_ready_treats_proc_exit_races_as_not_ready(self):
        fixture = holder_fixture()
        with tempfile.TemporaryDirectory() as directory:
            process = Path(directory)
            (process / "fd").mkdir()
            (process / "fd/3").touch()
            with patch.object(fixture.os, "readlink", return_value="/state"):
                self.assertTrue(fixture.stage_ready(process))
            with patch.object(fixture.os, "readlink", return_value="/"):
                self.assertFalse(fixture.stage_ready(process))
            for error in (
                FileNotFoundError(errno.ENOENT, "No such file or directory"),
                PermissionError(errno.EACCES, "Permission denied"),
                ProcessLookupError(errno.ESRCH, "No such process"),
            ):
                with self.subTest(phase="readlink", error=type(error).__name__):
                    with patch.object(fixture.os, "readlink", side_effect=error):
                        self.assertFalse(fixture.stage_ready(process))
                with self.subTest(phase="fd_exists", error=type(error).__name__):
                    with patch.object(fixture.os, "readlink", return_value="/state"), \
                            patch.object(Path, "exists", side_effect=error):
                        self.assertFalse(fixture.stage_ready(process))
